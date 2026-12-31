#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the zswap shrinker count and floor helpers with simulated J715 pressure."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

PRELUDE = r"""
#include <assert.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#define CONFIG_MEMCG 1
#define PAGE_SHIFT 14
#define PAGE_COUNTER_MAX (LONG_MAX >> PAGE_SHIFT)
#define READ_ONCE(x) (x)
#define mult_frac(x, n, d) ((x) * (n) / (d))
static unsigned long min(unsigned long a, unsigned long b) { return a < b ? a : b; }
static unsigned long max(unsigned long a, unsigned long b) { return a > b ? a : b; }

typedef atomic_ulong atomic_long_t;
#define atomic_long_read atomic_load
#define atomic_long_set atomic_store
#define atomic_long_try_cmpxchg atomic_compare_exchange_strong
struct lruvec { struct { atomic_long_t nr_disk_swapins; } zswap_lruvec_state; };
static struct lruvec lv;
#define mem_cgroup_lruvec(cg, node) (&lv)
#define credits lv.zswap_lruvec_state.nr_disk_swapins

struct mem_cgroup {
    unsigned long zswap_max;
    struct { unsigned long max, high, usage; } memory;
    struct mem_cgroup *parent;
};
struct shrinker;
struct shrink_control { struct mem_cgroup *memcg; };
#define mem_cgroup_disabled() false
#define mem_cgroup_is_root(cg) (!(cg)->parent)
#define parent_mem_cgroup(cg) ((cg)->parent)
#define page_counter_read(p) ((p)->usage)
#define mem_cgroup_flush_stats_ratelimited(cg) ((void)0)
#define mem_cgroup_zswap_writeback_enabled(cg) true
#define gfp_has_io_fs(mask) true

/* The child owns 1,000 entries occupying 500 compressed pages. */
enum { MEMCG_ZSWAP_B, MEMCG_ZSWAPPED };
#define memcg_page_state(cg, stat) ((stat) == MEMCG_ZSWAP_B ? 500UL << PAGE_SHIFT : 1000UL)
#define list_lru_shrink_count(lru, sc) 1000UL
static atomic_long_t zswap_stored_pages = 20000;
static unsigned long pool_pages = 10000;
#define zswap_total_pages() pool_pages
static bool zswap_shrinker_enabled = true;
static unsigned int zswap_max_pool_percent = 30, zswap_shrinker_min_pool_percent = 50;

enum { NR_FILE_DIRTY, NR_WRITEBACK };
static unsigned long stats[2];
static long available = 98865;
#define global_node_page_state(stat) stats[stat]
#define si_mem_available() available
#define totalram_pages() 988011UL
enum zone_type { ZONE_DMA, ZONE_NORMAL };
struct zone { bool managed, above_low; };
typedef struct { struct zone node_zones[2]; } pg_data_t;
static pg_data_t node = { .node_zones[ZONE_DMA] = {true, true} };
#define NODE_DATA(nid) (&node)
#define gfp_zone(mask) ZONE_NORMAL
#define managed_zone(z) ((z)->managed)
#define zone_watermark_ok(z, order, mark, idx, flags) ((z)->above_low)
"""

CASES = r"""
static void check_emergency(struct shrink_control *sc)
{
    credits = 90000;
    assert(zswap_shrinker_count(NULL, sc) == 500);
    assert(credits == 0);
}

int main(void)
{
    struct mem_cgroup root = {0};
    struct mem_cgroup parent = {PAGE_COUNTER_MAX, {20000, 10000, 8999}, &root};
    struct mem_cgroup child = {PAGE_COUNTER_MAX, {PAGE_COUNTER_MAX, PAGE_COUNTER_MAX, 0}, &parent};
    struct shrink_control sc = {&child};

    /* Anonymous swap writes are already absent from the available estimate.
     * 98,865 pages leave 64 pages above the threshold, despite 128 in flight.
     */
    stats[NR_WRITEBACK] = 128;
    assert(zswap_shrinker_count(NULL, &sc) == 0);
    credits = 1500;
    assert(zswap_shrinker_count(NULL, &sc) == 0);
    assert(credits == 500);
    assert(zswap_shrinker_count(NULL, &sc) == 0);
    assert(credits == 0);
    credits = 90000;
    assert(zswap_shrinker_count(NULL, &sc) == 0);
    assert(credits == 1000);

    stats[NR_WRITEBACK] = 0;
    stats[NR_FILE_DIRTY] = 64;
    assert(zswap_shrinker_count(NULL, &sc) == 0);
    stats[NR_FILE_DIRTY] = 65;
    check_emergency(&sc);
    stats[NR_FILE_DIRTY] = 100000;
    check_emergency(&sc);
    stats[NR_FILE_DIRTY] = 0;
    available = 98800;
    check_emergency(&sc);
    available = 98865;
    node.node_zones[ZONE_DMA].above_low = false;
    check_emergency(&sc);
    node.node_zones[ZONE_DMA].above_low = true;
    parent.memory.usage = 9000;
    check_emergency(&sc);

    /* At twice the floor, discount credits before scaling by 1/2 twice. */
    parent.memory.usage = 8999;
    pool_pages = 2 * (zswap_max_pages() / 2);
    credits = 200;
    assert(zswap_shrinker_count(NULL, &sc) == 200);
    assert(credits == 0);
    puts("zswap headroom and swap-in credit checks passed");
    return 0;
}
"""

MUTATIONS = {
    "charge-writeback": ("global_node_page_state(NR_FILE_DIRTY)",
                         "global_node_page_state(NR_FILE_DIRTY) + global_node_page_state(NR_WRITEBACK)"),
    "ignore-high": ("READ_ONCE(cur->memory.high)", "PAGE_COUNTER_MAX"),
    "drop-credits": ("if (low_headroom) {", "if (low_headroom || !scale_ppm) {"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutation", choices=MUTATIONS)
    args = parser.parse_args()
    source = (ROOT / "mm/zswap.c").read_text()
    start = source.index("static unsigned long zswap_max_pages(void)")
    body = source[start:source.index("\n}", start) + 2] + "\n"
    start = source.index("#define ZSWAP_SHRINKER_SCALE_PPM")
    body += source[start:source.index("static struct shrinker *zswap_alloc_shrinker(", start)]
    if args.mutation:
        before, after = MUTATIONS[args.mutation]
        if body.count(before) != 1:
            parser.error(f"expected one mutation site for {args.mutation}")
        body = body.replace(before, after)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "zswap.c"
        path.write_text(PRELUDE + body + CASES)
        exe = path.with_suffix("")
        subprocess.run([os.environ.get("HOSTCC", "cc"), "-std=c11", "-Wall", "-Werror",
                        str(path), "-o", str(exe)], check=True)
        return int(subprocess.run([str(exe)]).returncode != 0)


if __name__ == "__main__":
    raise SystemExit(main())
