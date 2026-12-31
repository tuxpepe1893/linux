#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Exercise PCIe-C admission and s2idle domain-hold policy using production C."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

# python3 -I, as run-host-tests.py runs it, leaves this directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcie_apple_source import pcie_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def function(source, name, allow_inline=False):
    inline = r'(?:inline\s+)?' if allow_inline else ''
    start = re.search(r'^(?:static\s+)?' + inline + r'(?:bool|int|u16|u32|size_t|ssize_t|umode_t|unsigned long|void|pci_ers_result_t|struct\s+\w+\s*\*)\s*(?:__weak\s+)?' + name + r'\([^{;]*\)\s*\{',
                      source, re.M).start()
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint16_t u16;
typedef uint32_t u32;
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((~0U << (l)) & (~0U >> (31 - (h))))
struct device_node {
    const char *compat[3];
    bool kernel_init, tunables;
    int status, refs;
    struct device_node *dart, *child;
};
struct of_device_id { const char *compatible; const void *data; };
struct of_phandle_args { struct device_node *np; };
static int maps;
static bool of_device_is_compatible(const struct device_node *np, const char *compat)
{
    for (int i = 0; np && i < 3 && np->compat[i]; i++)
        if (!strcmp(np->compat[i], compat))
            return true;
    return false;
}
static const struct of_device_id *of_match_node(const struct of_device_id *ids,
                                                struct device_node *np)
{
    for (int i = 0; np && i < 3 && np->compat[i]; i++)
        for (const struct of_device_id *id = ids; id->compatible; id++)
            if (!strcmp(np->compat[i], id->compatible))
                return id;
    return NULL;
}
static bool of_property_read_bool(struct device_node *np, const char *name)
{
    assert(!strcmp(name, "apple,pciec-kernel-init"));
    return np->kernel_init;
}
static bool of_property_present(struct device_node *np, const char *name)
{
    assert(!strcmp(name, "apple,tunable"));
    return np->tunables;
}
static int of_property_read_u32(struct device_node *np, const char *name, u32 *v)
{
    assert(!strcmp(name, "apple,pciec-preinit-status"));
    if (np->status < 0)
        return -1;
    *v = np->status;
    return 0;
}
static int of_map_iommu_id(struct device_node *np, int rid, struct of_phandle_args *a)
{
    assert(rid == 0);
    maps++;
    if (!np->dart)
        return -1;
    a->np = np->dart;
    a->np->refs++;
    return 0;
}
static void of_node_put(struct device_node *np) { assert(np->refs > 0); np->refs--; }
#define pr_warn_once(...) ((void)0)
#define for_each_available_child_of_node_scoped(parent, child) \
    for (struct device_node *child = (parent)->child; child; child = NULL)
/* PRODUCTION */
static void expect(struct device_node *host, bool cold, bool admitted)
{
    struct device_node parent = { .child = host };
    maps = 0;
    assert(apple_pcie_tunnel_needs_cold_init(host) == cold);
    assert(apple_cio_pcie_tunnel_is_preinitialized(&parent) == admitted);
    assert(!host->dart || host->dart->refs == 0);
    if (!host->kernel_init || host->status == 1)
        assert(maps == 0);
}
int main(void)
{
    struct device_node dart = { .tunables = true };
    const char *intr2axi[] = { "apple,t8112-pciec", "apple,t6000-pciec",
                              "apple,t8142-pciec" };
    for (unsigned int i = 0; i < 3; i++) {
        /* M2 must win over its T8103 fallback, without a board allowlist. */
        struct device_node host = { .compat = { intr2axi[i], i < 2 ? "apple,t8103-pciec" : NULL },
                                   .status = -1, .dart = &dart };
        const struct of_device_id *id = of_match_node(apple_pcie_of_match, &host);
        assert(id && ((const struct hw_info *)id->data)->tunnel_intr2axi);
        expect(&host, false, false);  /* No implicit cold reset. */
        host.kernel_init = true;
        expect(&host, true, true);
        dart.tunables = false;
        expect(&host, false, false); /* Do not let the fallback bypass DART admission. */
        host.status = 1;
        expect(&host, false, true);  /* Preserve a firmware handoff. */
        host.status = 0;
        expect(&host, false, false);
        dart.tunables = true;
        expect(&host, true, true);  /* Failed/missing handoff can be initialized. */
        host.dart = NULL;
        expect(&host, false, false);
    }
    struct device_node m1 = { .compat = { "apple,t8103-pciec" }, .status = -1 };
    expect(&m1, false, false);
    m1.kernel_init = true;
    expect(&m1, true, true);        /* Original M1 does not need T8110 DART tunables. */
    m1.status = 1;
    expect(&m1, false, true);
    struct device_node regular = { .compat = { "apple,pcie" }, .kernel_init = true,
                                  .status = -1 };
    expect(&regular, false, false);
    regular.compat[0] = "apple,unknown-pciec";
    expect(&regular, false, false);
    puts("PASS: M1, M1 Pro, M2, native T8142, firmware handoff, missing DART and DT opt-in");
    return 0;
}
'''

S2IDLE_FIXTURE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((~0U << (l)) & (~0U >> (31 - (h))))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define FIELD_GET(mask, reg) (((reg) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, val) (((u32)(val) << __builtin_ctz(mask)) & (mask))
#define FIELD_MAX(mask) ((u32)((mask) >> __builtin_ctz(mask)))
#define NSEC_PER_USEC 1000U
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define PCI_POSSIBLE_ERROR(val) ((val) == (typeof(val))~0U)
#define max(a, b) ((a) > (b) ? (a) : (b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define BUG_ON(cond) assert(!(cond))
#define U16_MAX ((u16)~0U)
#define U32_MAX ((u32)~0U)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, val) ((x) = (val))
#define smp_mb() ((void)0)
#define smp_mb__after_atomic() ((void)0)
#define CONFIG_PCIEASPM 1
#define IS_ENABLED(x) (x)
#define GFP_KERNEL 0
#define HZ 100
typedef unsigned short umode_t;
#define sysfs_emit(buf, fmt, ...) snprintf((buf), 64, (fmt), ##__VA_ARGS__)
struct kobject {
    struct device *dev;
};
struct attribute {
    umode_t mode;
};
struct device_attribute {
    struct attribute attr;
};
struct attribute_group {
    const char *name;
};
static const struct attribute_group aspm_ctrl_attr_group = { .name = "link" };
static int kstrtobool(const char *s, bool *res)
{
    if (!s)
        return -EINVAL;
    if (s[0] == '1' || s[0] == 'y' || s[0] == 'Y') {
        *res = true;
        return 0;
    }
    if (s[0] == '0' || s[0] == 'n' || s[0] == 'N') {
        *res = false;
        return 0;
    }
    return -EINVAL;
}
static unsigned long jiffies = 1000;
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#define kzalloc_obj(x) calloc(1, sizeof(x))
#define kmalloc_array(n, sz, gfp) calloc((n), (sz))
#define GFP_ATOMIC 0
#define kfree(p) free(p)
#define NOTIFY_OK 0x0001
#define NOTIFY_STOP_MASK 0x8000
#define GENPD_NOTIFY_PRE_OFF 0
#define GENPD_NOTIFY_ON 1
#define PM_SUSPEND_ON 0
#define PM_SUSPEND_TO_IDLE 1
#define PM_SUSPEND_MEM 3
#define PCI_VENDOR_ID           0x00
#define PCI_DEVFN(slot, func)   ((((slot) & 0x1f) << 3) | ((func) & 0x07))
#define PCI_SLOT(devfn)         (((devfn) >> 3) & 0x1f)
#define PCI_FUNC(devfn)         ((devfn) & 0x07)
#define PCI_PM_CTRL             4
#define PCI_PM_CTRL_STATE_MASK  0x0003
#define PCI_PM_CTRL_NO_SOFT_RESET 0x0008
#define PCI_DEV_FLAGS_NO_PM_RESET (1U << 7)
#define PCIE_RESET_READY_POLL_MS 60000
#define PCI_PM_D3_WAIT          10
#define PCI_PM_D2_DELAY         200
#define PCI_CAP_ID_EXP          0x10
#define PCI_EXP_DEVCAP_L0S      0x000001c0
#define PCI_EXP_DEVCAP_L1       0x00000e00
#define PCI_EXP_DEVCTL          0x08
#define PCI_EXP_DEVCTL_BCR_FLR  0x8000
#define PCI_EXP_LNKCAP          0x0c
#define PCI_EXP_LNKCAP_L0SEL    0x00007000
#define PCI_EXP_LNKCAP_L1EL     0x00038000
#define PCI_EXP_TYPE_ENDPOINT   0x0
#define PCI_EXP_TYPE_LEG_END    0x1
#define PCI_EXP_TYPE_ROOT_PORT  0x4
#define PCI_EXP_TYPE_PCI_BRIDGE 0x7
#define PCI_EXP_TYPE_PCIE_BRIDGE 0x8
#define PCI_EXP_LNKCTL          0x10
#define PCI_EXP_LNKCTL_CLKREQ_EN 0x0100
#define PCI_EXP_SLTCTL          0x18
#define PCI_EXP_RTCTL           0x1c
#define PCI_EXP_DEVCAP2         0x24
#define PCI_EXP_DEVCAP2_LTR     0x00000800
#define PCI_EXP_DEVCTL2         0x28
#define PCI_EXP_DEVCTL2_LTR_EN  0x0400
#define PCI_EXP_LNKCTL2         0x30
#define PCI_EXP_SLTCTL2         0x38
#define PCI_EXP_LNKCTL_ASPM_L0S 0x0001
#define PCI_EXP_LNKCTL_ASPM_L1  0x0002
#define PCI_EXP_LNKCTL_ASPMC    0x0003
#define PCI_L1SS_CAP            0x04
#define PCI_L1SS_CAP_PCIPM_L1_2 0x00000001
#define PCI_L1SS_CAP_PCIPM_L1_1 0x00000002
#define PCI_L1SS_CAP_ASPM_L1_2  0x00000004
#define PCI_L1SS_CAP_ASPM_L1_1  0x00000008
#define PCI_L1SS_CAP_L1_PM_SS   0x00000010
#define PCI_L1SS_CAP_CM_RESTORE_TIME 0x0000ff00
#define PCI_L1SS_CAP_P_PWR_ON_SCALE 0x00030000
#define PCI_L1SS_CAP_P_PWR_ON_VALUE 0x00f80000
#define PCI_L1SS_CTL1           0x08
#define PCI_L1SS_CTL2           0x0c
#define PCI_L1SS_CTL1_PCIPM_L1_2 0x00000001
#define PCI_L1SS_CTL1_PCIPM_L1_1 0x00000002
#define PCI_L1SS_CTL1_ASPM_L1_2  0x00000004
#define PCI_L1SS_CTL1_ASPM_L1_1  0x00000008
#define PCI_L1SS_CTL1_L1SS_MASK 0x0000000f
#define PCI_L1SS_CTL1_L1_2_MASK 0x00000005
#define PCI_L1SS_CTL1_CM_RESTORE_TIME 0x0000ff00
#define PCI_L1SS_CTL1_LTR_L12_TH_VALUE 0x03ff0000
#define PCI_L1SS_CTL1_LTR_L12_TH_SCALE 0xe0000000
#define PCI_L1SS_CTL2_T_PWR_ON_SCALE 0x00000003
#define PCI_L1SS_CTL2_T_PWR_ON_VALUE 0x000000f8
#define PCI_EXT_CAP_ID_LTR      0x0018
#define PCI_LTR_MAX_SNOOP_LAT   0x04
#define PCI_EXT_CAP_ID_L1SS     0x001e
typedef int pci_power_t;
#define PCI_D0          0
#define PCI_D1          1
#define PCI_D2          2
#define PCI_D3hot       3
#define PCI_D3cold      4
#define PCI_UNKNOWN     5
#define BUS_NOTIFY_DEL_DEVICE 0x0002
#define NOTIFY_DONE     0x0000
#define pci_fixup_resume_early 0
#define PCIE_LINK_STATE_L0S_UP     BIT(0)
#define PCIE_LINK_STATE_L0S_DW     BIT(1)
#define PCIE_LINK_STATE_L0S        (PCIE_LINK_STATE_L0S_UP | PCIE_LINK_STATE_L0S_DW)
#define PCIE_LINK_STATE_L1         BIT(2)
#define PCIE_LINK_STATE_L1_1       BIT(3)
#define PCIE_LINK_STATE_L1_2       BIT(4)
#define PCIE_LINK_STATE_L1_1_PCIPM BIT(5)
#define PCIE_LINK_STATE_L1_2_PCIPM BIT(6)
#define PCIE_LINK_STATE_L1_2_MASK  (PCIE_LINK_STATE_L1_2 | PCIE_LINK_STATE_L1_2_PCIPM)
#define PCIE_LINK_STATE_L1_SS_PCIPM (PCIE_LINK_STATE_L1_1_PCIPM | PCIE_LINK_STATE_L1_2_PCIPM)
#define PCIE_LINK_STATE_L1SS       (PCIE_LINK_STATE_L1_1 | PCIE_LINK_STATE_L1_1_PCIPM | \
                                    PCIE_LINK_STATE_L1_2 | PCIE_LINK_STATE_L1_2_PCIPM)
struct hlist_node {
    struct hlist_node *next;
};
struct hlist_head {
    struct hlist_node *first;
};
#define hlist_for_each_entry(pos, head, member) \
    for ((pos) = (head)->first ? container_of((head)->first, typeof(*(pos)), member) : NULL; \
         (pos); \
         (pos) = (pos)->member.next ? container_of((pos)->member.next, typeof(*(pos)), member) : NULL)
static inline int notifier_from_errno(int err)
{
    return err ? (NOTIFY_STOP_MASK | (NOTIFY_OK - err)) : NOTIFY_OK;
}
static inline int notifier_to_errno(int ret)
{
    ret &= ~NOTIFY_STOP_MASK;
    return ret > NOTIFY_OK ? NOTIFY_OK - ret : 0;
}
struct of_device_id { const char *compatible; const void *data; };
struct notifier_block;
typedef int (*notifier_fn_t)(struct notifier_block *nb,
                             unsigned long action, void *data);
struct notifier_block { notifier_fn_t notifier_call; };
struct device;
struct dev_pm_ops {
    int (*runtime_resume)(struct device *dev);
};
struct device_driver {
    const struct dev_pm_ops *pm;
};
struct device {
    struct apple_pcie *pcie;
    struct notifier_block *genpd_nb;
    const struct device_driver *driver;
    struct kobject kobj;
    bool registered;
    unsigned int sysfs_updates;
    bool genpd_on;
    int genpd_add_ret;
    int rpm_usage;
    unsigned int rpm_barriers;
    void (*rpm_inflight_cb)(struct device *dev);
    unsigned int add_calls, remove_calls;
};
static struct device *kobj_to_dev(struct kobject *k) { return k->dev; }
static bool device_is_registered(struct device *d) { return d->registered; }
static int pci_rescan_remove_depth;
static int pci_bus_sem_depth;
static void pm_runtime_get_noresume(struct device *dev)
{
    dev->rpm_usage++;
}
static int pm_runtime_put(struct device *dev)
{
    assert(dev->rpm_usage > 0);
    dev->rpm_usage--;
    return 0;
}
static int pm_runtime_barrier(struct device *dev)
{
    assert(pci_rescan_remove_depth == 0 && pci_bus_sem_depth == 0);
    assert(dev->rpm_usage > 0);
    dev->rpm_barriers++;
    if (dev->rpm_inflight_cb) {
        void (*cb)(struct device *) = dev->rpm_inflight_cb;

        dev->rpm_inflight_cb = NULL;
        cb(dev);
    }
    return 0;
}
struct apple_pcie_pd {
    struct device *dev;
    struct notifier_block nb;
    unsigned int vetoed;
};
struct apple_dart_cio { int dummy; };
struct hw_info;
struct list_head {
    struct list_head *next, *prev;
};
#define list_for_each_entry(pos, head, member)     for (pos = container_of((head)->next, typeof(*pos), member);          &pos->member != (head);          pos = container_of(pos->member.next, typeof(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member)     for (pos = container_of((head)->next, typeof(*pos), member),          n = container_of(pos->member.next, typeof(*pos), member);          &pos->member != (head);          pos = n, n = container_of(n->member.next, typeof(*n), member))
static void list_init(struct list_head *head)
{
    head->next = head;
    head->prev = head;
}
#define INIT_LIST_HEAD(h) list_init(h)
static bool list_empty(const struct list_head *head)
{
    return head->next == head;
}
static void list_add(struct list_head *entry, struct list_head *head)
{
    entry->next = head->next;
    entry->prev = head;
    head->next->prev = entry;
    head->next = entry;
}
static void list_add_tail(struct list_head *entry, struct list_head *head)
{
    entry->next = head;
    entry->prev = head->prev;
    head->prev->next = entry;
    head->prev = entry;
}
static void list_del(struct list_head *entry)
{
    entry->next->prev = entry->prev;
    entry->prev->next = entry->next;
    entry->next = NULL;
    entry->prev = NULL;
}
static void list_del_init(struct list_head *entry)
{
    entry->next->prev = entry->prev;
    entry->prev->next = entry->next;
    list_init(entry);
}
static void list_splice_init(struct list_head *list, struct list_head *head)
{
    if (!list_empty(list)) {
        struct list_head *first = list->next;
        struct list_head *last = list->prev;
        struct list_head *at = head->next;

        first->prev = head;
        head->next = first;
        last->next = at;
        at->prev = last;
        list_init(list);
    }
}
#define LIST_HEAD(name) struct list_head name = { &(name), &(name) }
#define list_first_entry_or_null(ptr, type, member) \
    (!list_empty(ptr) ? container_of((ptr)->next, type, member) : NULL)
typedef struct { int v; } atomic_t;
static void atomic_set(atomic_t *a, int v) { a->v = v; }
static int atomic_read(const atomic_t *a) { return a->v; }
static void atomic_inc(atomic_t *a) { a->v++; }
static void atomic_dec(atomic_t *a) { assert(a->v > 0); a->v--; }
typedef struct { bool held; } spinlock_t;
#define DEFINE_SPINLOCK(x) static spinlock_t x = { false }
static int atomic_ctx_depth;
static bool spin_is_locked(const spinlock_t *l) { return l->held; }
#define lockdep_assert_held(l) do { \
    if ((void *)(l) == (void *)&pci_bus_sem) \
        assert(pci_bus_sem_depth > 0); \
    else \
        assert(((const spinlock_t *)(l))->held); \
} while (0)
#define spin_lock_irqsave(lock, flags) do { \
    (flags) = 0; \
    assert(!(lock)->held); \
    (lock)->held = true; \
    atomic_ctx_depth++; \
} while (0)
#define spin_unlock_irqrestore(lock, flags) do { \
    (void)(flags); \
    assert((lock)->held && atomic_ctx_depth > 0); \
    (lock)->held = false; \
    atomic_ctx_depth--; \
} while (0)
struct mutex {
    bool held;
};
static void mutex_init(struct mutex *lock)
{
    lock->held = false;
}
struct work_struct {
    void (*func)(struct work_struct *work);
    struct work_struct *next;
    bool pending;
    unsigned long deadline;
};
struct delayed_work {
    struct work_struct work;
};
struct workqueue_struct { int id; };
static struct workqueue_struct system_freezable_wq_obj = { 1 };
static __attribute__((unused)) struct workqueue_struct system_dfl_wq_obj = { 2 };
#define system_freezable_wq (&system_freezable_wq_obj)
#define system_dfl_wq (&system_dfl_wq_obj)
#define INIT_WORK(w, f) do { (w)->func = (f); (w)->next = NULL; (w)->pending = false; (w)->deadline = 0; } while (0)
#define INIT_DELAYED_WORK(dw, f) INIT_WORK(&(dw)->work, (f))
#define to_delayed_work(w) container_of((w), struct delayed_work, work)
static struct work_struct *work_head, *work_tail;
static unsigned int queued_works;
static bool queue_work(struct workqueue_struct *wq, struct work_struct *work)
{
    assert(wq == system_freezable_wq);
    if (work->pending)
        return false;
    work->pending = true;
    work->next = NULL;
    if (work_tail)
        work_tail->next = work;
    else
        work_head = work;
    work_tail = work;
    queued_works++;
    return true;
}
static bool queue_delayed_work(struct workqueue_struct *wq,
                               struct delayed_work *dwork,
                               unsigned long delay)
{
    assert(wq == system_freezable_wq);
    if (dwork->work.pending)
        return false;
    dwork->work.deadline = jiffies + delay;
    return queue_work(wq, &dwork->work);
}
static bool mod_delayed_work(struct workqueue_struct *wq,
                             struct delayed_work *dwork,
                             unsigned long delay)
{
    assert(wq == system_freezable_wq);
    dwork->work.deadline = jiffies + delay;
    if (dwork->work.pending)
        return true;
    return queue_work(wq, &dwork->work);
}
struct apple_pcie_port {
    struct list_head entry;
    unsigned int idx;
    unsigned int pme_irq;
    bool pme_irq_disabled;
    bool link_failed;
    bool supports_clkreq;
    u8 regs[0x900];
};
static void disable_irq(unsigned int irq) { (void)irq; }
static void enable_irq(unsigned int irq) { (void)irq; }
struct pci_host_bridge;
struct apple_pcie {
    struct device *dev;
    const struct hw_info *hw;
    u8 *base;
    struct list_head ports;
    struct list_head hib_l1ss;
    struct list_head hib_l1ss_pending;
    struct list_head hib_l1ss_rpm;
    struct mutex hib_l1ss_lock;
    struct mutex l1ss_hold_lock;
    unsigned int l1ss_hold_count;
    bool hib_l1ss_held;
    struct delayed_work hib_l1ss_work;
    atomic_t hib_l1ss_pending_cnt;
    bool hib_l1ss_closing;
    struct notifier_block hib_l1ss_pci_nb;
    struct pci_host_bridge *bridge;
    bool power_retained, kernel_init, tunnel_cold_init, t8122_native;
    bool bus_stopped, resume_failed, link_kept;
    struct apple_pcie_pd *pds;
    unsigned int num_pds, pd_held;
    struct apple_dart_cio *cio_dart;
    bool cio_prepared, neo_sleep_armed, t6050_down;
    unsigned int managed_sids;
    struct apple_pcie_port *t6050_port;
    void *t6050_dart, *piodma_supplier;
    bool t6050_woke, t6050_warm_done, t6050_keep_alive, t6050_lost;
    u8 t6050_reset_slot, t6050_retired_fns;
    u32 t6050_parked;
};
static bool s2idle_keep_link = true;
static int pm_suspend_target_state = PM_SUSPEND_TO_IDLE;
static bool suspend_via_firmware;
static bool link_healthy = true;
static unsigned int radio_prepare_calls, radio_complete_calls, warn_calls;
static unsigned long t8122_failed_ports;
static u32 readl(const void *addr)
{
    u32 v;

    memcpy(&v, addr, sizeof(v));
    return v;
}
static void writel(u32 v, void *addr)
{
    memcpy(addr, &v, sizeof(v));
}
static u32 apple_pcie_port_readl(struct apple_pcie_port *port, u32 reg)
{
    assert(reg + sizeof(u32) <= sizeof(port->regs));
    return readl(port->regs + reg);
}
static bool pm_suspend_no_platform(void)
{
    return pm_suspend_target_state == PM_SUSPEND_TO_IDLE;
}
static bool pm_suspend_via_firmware(void)
{
    return suspend_via_firmware;
}
static struct apple_pcie *apple_pcie_lookup(struct device *dev)
{
    return dev ? dev->pcie : NULL;
}
static bool apple_pcie_tunnel_link_healthy(struct apple_pcie *pcie)
{
    (void)pcie;
    return link_healthy;
}
static unsigned long apple_sleep_t8122_failed_ports(void)
{
    return t8122_failed_ports;
}
static int apple_pcie_radio_prepare(struct device *dev)
{
    (void)dev;
    radio_prepare_calls++;
    return 0;
}
static void apple_pcie_radio_complete(struct device *dev)
{
    (void)dev;
    radio_complete_calls++;
}
struct pci_host_bridge;
struct pci_bus {
    struct list_head devices;
    struct pci_dev *self;
    struct pci_bus *parent;
    struct pci_host_bridge *bridge;
};
struct pci_cap_saved_data {
    unsigned int size;
    u32 data[7];
};
struct pci_cap_saved_state {
    struct hlist_node next;
    void *staged;
    bool staged_valid;
    struct pci_cap_saved_data cap;
};
struct pcie_link_state;
struct pci_dev {
    struct list_head bus_list;
    struct pci_bus *bus;
    struct pci_bus *subordinate;
    struct pcie_link_state *link_state;
    struct delayed_work aspm_pm_work;
    struct hlist_head saved_cap_space;
    u32 saved_config_space[16];
    bool state_saved;
    u8 saved_state_valid;
    u8 lnkctl_saved;
    u8 devctl2_saved;
    u8 devctl2_restored;
    u8 ltr_saved;
    u8 ltr_restored;
    u8 ltr_lat_restore_pending;
    u8 ltr_devctl2_restore_pending;
    u8 ltr_restore_failed;
    u8 l1ss_timing_saved;
    u8 l1ss_restore_failed;
    u8 l1ss_timing_failed;
    u8 l1ss_unmanaged_restore_pending;
    u8 l1ss_recovery_failed;
    u8 l1ss_driver_failed;
    u8 aspm_unmanaged_saved_aspmc;
    u8 l1ss_reset_deferred;
    u8 pm_save_retry_count;
    u8 pm_resume_failed;
    unsigned int l1ss_reset_count;
    u32 l1ss_reset_gen;
    u32 l1ss_link_gen;
    u32 l1ss_recovery_fail_gen;
    u32 l1ss_driver_fail_gen;
    u32 aspm_unmanaged_cache_gen;
    struct pci_dev *l1ss_canon_child;
    atomic_t l1ss_wake_gen;
    u8 aspm_retry_count;
    u8 aspm_pcipm_deferred;
    u8 aspm_l1ss_resync;
    bool multifunction;
    bool is_virtfn;
    bool ltr_path;
    u32 devcap;
    u32 lnkcap;
    u32 devcap2;
    u16 vendor, device;
    u8 hdr_type;
    bool dt_no_l0s, dt_no_l1, dt_no_l1ss, dt_clkreq;
    spinlock_t pcie_cap_lock;
    struct device dev;
    void *driver;
    pci_power_t current_state;
    u32 dev_flags;
    u8 devfn;
    u8 pm_cap;
    u16 l1ss;
    u16 ltr_cap;
    u16 lnkctl;
    u16 devctl2;
    u16 pmcsr;
    bool d1_support, d2_support;
    bool refuse_low_power;
    bool downstream_port;
    bool disconnected;
    bool power_up_fail;
    int cfg_read_err;
    unsigned int refs;
    unsigned int restore_calls;
    u32 cfg[128];
    u32 ctl1_sticky_mask;
    struct pci_cap_saved_state saved_l1ss;
    struct pci_cap_saved_state saved_exp;
    struct pci_cap_saved_state saved_ltr;
    u32 first_ctl1_write;
    bool saw_ctl1_write;
    unsigned int lnkctl_read_calls;
    unsigned int fail_lnkctl_read_on_call;
    unsigned int lnkctl_write_calls;
    unsigned int fail_lnkctl_write_on_call;
    unsigned int fail_lnkctl_write_count;
    unsigned int devctl2_read_calls;
    unsigned int fail_devctl2_read_on_call;
    unsigned int devctl2_write_calls;
    unsigned int fail_devctl2_write_on_call;
    bool fail_devctl2_write_always;
    bool devctl2_sticky_zero;
    unsigned int cfg_read_calls;
    unsigned int fail_cfg_read_on_call;
    unsigned int cfg_write_calls;
    unsigned int fail_cfg_write_on_call;
};
#define to_pci_dev(d) container_of(d, struct pci_dev, dev)
struct pci_host_bridge {
    struct pci_bus *bus;
    void *priv;
    bool native_ltr;
    void (*pm_state_change)(struct pci_host_bridge *bridge, struct pci_dev *dev);
};
static int pci_bus_sem;
static struct mutex aspm_lock;
static LIST_HEAD(link_list);
static bool aspm_support_enabled = true;
DEFINE_SPINLOCK(aspm_l1ss_hw_lock);
static bool aspm_disabled;
static bool require_topology_lock;
static bool require_hw_lock_on_lnkctl;
static bool require_hw_lock_on_lnkctl_read;
static bool require_hw_lock_on_pmcsr;
static bool require_hw_lock_on_l1ss_read;
static void (*aspm_lock_pre_hook)(void);
static void (*cfg_read_hook)(struct pci_dev *pdev, int pos);
static void (*cfg_write_hook)(struct pci_dev *pdev, int pos);
static void (*pmcsr_write_hook)(struct pci_dev *pdev);
static void pci_lock_rescan_remove(void)
{
    assert(atomic_ctx_depth == 0);
    assert(pci_rescan_remove_depth == 0);
    assert(pci_bus_sem_depth == 0 && !aspm_lock.held);
    pci_rescan_remove_depth++;
}
static void pci_unlock_rescan_remove(void)
{
    assert(pci_rescan_remove_depth == 1);
    pci_rescan_remove_depth--;
}
static unsigned int pci_bus_sem_acquires;
static void down_read(int *sem)
{
    assert(atomic_ctx_depth == 0);
    assert(sem == &pci_bus_sem);
    assert(pci_bus_sem_depth == 0);
    pci_bus_sem_depth++;
    pci_bus_sem_acquires++;
}
static void up_read(int *sem)
{
    assert(sem == &pci_bus_sem);
    assert(pci_bus_sem_depth == 1);
    pci_bus_sem_depth--;
}
static void lockdep_assert_held_read(int *sem)
{
    assert(sem == &pci_bus_sem && pci_bus_sem_depth > 0);
}
static void mutex_lock(struct mutex *lock)
{
    assert(atomic_ctx_depth == 0);
    if (lock == &aspm_lock && aspm_lock_pre_hook) {
        void (*hook)(void) = aspm_lock_pre_hook;

        aspm_lock_pre_hook = NULL;
        hook();
    }
    assert(!lock->held);
    lock->held = true;
}
static void mutex_unlock(struct mutex *lock)
{
    assert(lock->held);
    lock->held = false;
}
static struct work_struct *detach_earliest_due_work(void)
{
    struct work_struct *best = NULL, *best_prev = NULL;
    struct work_struct *cur = work_head, *prev = NULL;

    while (cur) {
        if (!time_after(cur->deadline, jiffies) &&
            (!best || time_before(cur->deadline, best->deadline))) {
            best = cur;
            best_prev = prev;
        }
        prev = cur;
        cur = cur->next;
    }
    if (!best)
        return NULL;
    if (best_prev)
        best_prev->next = best->next;
    else
        work_head = best->next;
    if (work_tail == best)
        work_tail = best_prev;
    best->next = NULL;
    best->pending = false;
    return best;
}
static void run_due_work(void)
{
    struct work_struct *work;

    assert(pci_rescan_remove_depth == 0 && pci_bus_sem_depth == 0 &&
           !aspm_lock.held && atomic_ctx_depth == 0);
    while ((work = detach_earliest_due_work()) != NULL)
        work->func(work);
}
static void run_queued_work(void)
{
    struct work_struct *cur;
    unsigned long min_deadline;

    assert(pci_rescan_remove_depth == 0 && pci_bus_sem_depth == 0 &&
           !aspm_lock.held && atomic_ctx_depth == 0);
    if (!work_head)
        return;
    min_deadline = work_head->deadline;
    for (cur = work_head->next; cur; cur = cur->next) {
        if (time_before(cur->deadline, min_deadline))
            min_deadline = cur->deadline;
    }
    if (time_after(min_deadline, jiffies))
        jiffies = min_deadline;
    run_due_work();
}
static bool pci_dev_is_disconnected(const struct pci_dev *pdev)
{
    return pdev->disconnected;
}
static bool pci_channel_offline(const struct pci_dev *pdev)
{
    return pdev->disconnected;
}
static int pci_pcie_type(const struct pci_dev *dev)
{
    return dev->downstream_port ? 4 : 0;
}
static int pci_find_ext_capability(struct pci_dev *dev, int cap)
{
    if (cap == PCI_EXT_CAP_ID_L1SS)
        return dev->l1ss;
    if (cap == PCI_EXT_CAP_ID_LTR)
        return dev->ltr_cap;
    return 0;
}
static struct pci_host_bridge *pci_host_bridge_from_priv(struct apple_pcie *pcie)
{
    return pcie->bridge;
}
static void *pci_host_bridge_priv(struct pci_host_bridge *bridge)
{
    return bridge->priv;
}
static struct pci_host_bridge *pci_find_host_bridge(struct pci_bus *bus)
{
    while (bus && bus->self && bus->self->bus)
        bus = bus->self->bus;
    return bus ? bus->bridge : NULL;
}
static struct pci_dev *pci_upstream_bridge(struct pci_dev *dev)
{
    return dev && dev->bus ? dev->bus->self : NULL;
}
static struct pci_cap_saved_state *pci_find_saved_cap(struct pci_dev *dev, char cap)
{
    assert(cap == PCI_CAP_ID_EXP);
    return &dev->saved_exp;
}
static struct pci_cap_saved_state *pci_find_saved_ext_cap(struct pci_dev *dev, u16 cap)
{
    if (cap == PCI_EXT_CAP_ID_LTR)
        return dev->ltr_cap ? &dev->saved_ltr : NULL;
    assert(cap == PCI_EXT_CAP_ID_L1SS);
    return dev->l1ss ? &dev->saved_l1ss : NULL;
}
static bool pcie_downstream_port(const struct pci_dev *pdev)
{
    return pdev->downstream_port;
}
static struct pci_dev *pci_dev_get(struct pci_dev *pdev)
{
    if (pdev)
        pdev->refs++;
    return pdev;
}
static void pci_dev_put(struct pci_dev *pdev)
{
    if (pdev) {
        assert(pdev->refs > 0);
        pdev->refs--;
    }
}
static int pcibios_err_to_errno(int err)
{
    return err;
}
static int pci_read_config_word(struct pci_dev *pdev, int pos, u16 *val)
{
    assert(pdev->pm_cap && pos == pdev->pm_cap + PCI_PM_CTRL);
    *val = pdev->pmcsr;
    return 0;
}
static int pci_write_config_word(struct pci_dev *pdev, int pos, u16 val)
{
    assert(pdev->pm_cap && pos == pdev->pm_cap + PCI_PM_CTRL);
    if (require_hw_lock_on_pmcsr)
        assert(spin_is_locked(&aspm_l1ss_hw_lock));
    if (pmcsr_write_hook)
        pmcsr_write_hook(pdev);
    if (!pdev->refuse_low_power)
        pdev->pmcsr = val;
    return 0;
}
static int pci_read_config_dword(struct pci_dev *pdev, int pos, u32 *val)
{
    if (require_topology_lock)
        assert(pci_rescan_remove_depth > 0);
    if (require_hw_lock_on_l1ss_read && pdev->l1ss &&
        (pos == pdev->l1ss + PCI_L1SS_CTL1 || pos == pdev->l1ss + PCI_L1SS_CTL2))
        assert(spin_is_locked(&aspm_l1ss_hw_lock));
    if (cfg_read_hook)
        cfg_read_hook(pdev, pos);
    assert((pos & 3) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(pdev->cfg));
    pdev->cfg_read_calls++;
    if (pdev->fail_cfg_read_on_call &&
        pdev->cfg_read_calls == pdev->fail_cfg_read_on_call)
        return pdev->cfg_read_err ? pdev->cfg_read_err : -EIO;
    *val = pdev->cfg[pos >> 2];
    return 0;
}
static int pci_write_config_dword(struct pci_dev *pdev, int pos, u32 val)
{
    if (require_topology_lock)
        assert(pci_rescan_remove_depth > 0);
    if (cfg_write_hook)
        cfg_write_hook(pdev, pos);
    assert((pos & 3) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(pdev->cfg));
    pdev->cfg_write_calls++;
    if (pdev->l1ss && pos == pdev->l1ss + PCI_L1SS_CTL1 && !pdev->saw_ctl1_write) {
        pdev->first_ctl1_write = val;
        pdev->saw_ctl1_write = true;
    }
    if (pdev->fail_cfg_write_on_call &&
        pdev->cfg_write_calls == pdev->fail_cfg_write_on_call)
        return -EIO;
    if (pdev->l1ss && pos == pdev->l1ss + PCI_L1SS_CTL1 && pdev->ctl1_sticky_mask)
        val |= pdev->ctl1_sticky_mask;
    pdev->cfg[pos >> 2] = val;
    return 0;
}
static int pci_clear_and_set_config_dword(struct pci_dev *pdev, int pos,
                                          u32 clear, u32 set)
{
    u32 val;
    int ret = pci_read_config_dword(pdev, pos, &val);

    if (ret)
        return ret;
    val = (val & ~clear) | set;
    return pci_write_config_dword(pdev, pos, val);
}
static int pcie_capability_read_word(struct pci_dev *pdev, int pos, u16 *val)
{
    if (pos == PCI_EXP_LNKCTL) {
        if (require_hw_lock_on_lnkctl_read)
            assert(spin_is_locked(&aspm_l1ss_hw_lock));
        pdev->lnkctl_read_calls++;
        if (pdev->fail_lnkctl_read_on_call &&
            pdev->lnkctl_read_calls == pdev->fail_lnkctl_read_on_call)
            return -EIO;
        *val = pdev->lnkctl;
    } else if (pos == PCI_EXP_DEVCTL2) {
        if (++pdev->devctl2_read_calls == pdev->fail_devctl2_read_on_call)
            return -EIO;
        *val = pdev->devctl2;
    } else {
        *val = 0;
    }
    return 0;
}
static int pcie_capability_read_dword(struct pci_dev *pdev, int pos, u32 *val)
{
    if (pos == PCI_EXP_DEVCTL2) {
        *val = pdev->devctl2;
        return 0;
    }
    if (pos == PCI_EXP_DEVCAP2) {
        *val = pdev->devcap2;
        return 0;
    }
    if (pos == PCI_EXP_LNKCAP) {
        *val = pdev->lnkcap;
        return 0;
    }
    *val = 0;
    return 0;
}
static int pcie_capability_write_word(struct pci_dev *pdev, int pos, u16 val)
{
    if (pos == PCI_EXP_LNKCTL) {
        if (require_hw_lock_on_lnkctl)
            assert(spin_is_locked(&aspm_l1ss_hw_lock));
        pdev->lnkctl_write_calls++;
        if (pdev->fail_lnkctl_write_on_call) {
            unsigned int n = pdev->fail_lnkctl_write_count ? pdev->fail_lnkctl_write_count : 1;
            if (pdev->lnkctl_write_calls >= pdev->fail_lnkctl_write_on_call &&
                pdev->lnkctl_write_calls < pdev->fail_lnkctl_write_on_call + n)
                return -EIO;
        }
        pdev->lnkctl = val;
    } else if (pos == PCI_EXP_DEVCTL2) {
        pdev->devctl2_write_calls++;
        if (pdev->fail_devctl2_write_always ||
            (pdev->fail_devctl2_write_on_call &&
             pdev->devctl2_write_calls == pdev->fail_devctl2_write_on_call))
            return -EIO;
        pdev->devctl2 = pdev->devctl2_sticky_zero ? 0 : val;
    }
    return 0;
}
static int sysfs_update_group(struct kobject *kobj,
                              const struct attribute_group *grp)
{
    (void)grp;
    /* R10-09: sysfs refresh MUST run outside pci_bus_sem and aspm_lock! */
    assert(pci_bus_sem_depth == 0 && !aspm_lock.held);
    kobj->dev->sysfs_updates++;
    return 0;
}
static int pcie_capability_clear_and_set_word(struct pci_dev *pdev, int pos,
                                              u16 clear, u16 set)
{
    u16 val;
    int ret = pcie_capability_read_word(pdev, pos, &val);

    if (ret)
        return ret;
    val = (val & ~clear) | set;
    return pcie_capability_write_word(pdev, pos, val);
}
static int pcie_capability_set_word(struct pci_dev *pdev, int pos, u16 set)
{
    return pcie_capability_clear_and_set_word(pdev, pos, 0, set);
}
static int pci_bridge_reconfigure_ltr(struct pci_dev *dev);
static bool pcie_aspm_upstream_ltr_ready_locked(struct pci_dev *dev);
static int pci_restore_bars_checked(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_verify_bars(struct pci_dev *dev) { (void)dev; return 0; }
static void pci_update_current_state(struct pci_dev *dev, pci_power_t state)
{
    if (!dev->pm_cap)
        dev->current_state = state;
    else if (PCI_POSSIBLE_ERROR(dev->pmcsr))
        dev->current_state = PCI_D3cold;
    else
        dev->current_state = dev->pmcsr & PCI_PM_CTRL_STATE_MASK;
}
static void pci_restore_bars(struct pci_dev *dev) { (void)dev; }
static bool pci_is_pcie(const struct pci_dev *dev) { (void)dev; return true; }
static int pci_dev_reset_iommu_prepare(struct pci_dev *dev) { (void)dev; return 0; }
static void pci_dev_reset_iommu_done(struct pci_dev *dev) { (void)dev; }
static int pci_dev_wait(struct pci_dev *dev, char *reset_type, int timeout)
{
    (void)dev;
    (void)reset_type;
    (void)timeout;
    return 0;
}
static int pci_save_pcix_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_vc_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_dpc_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_aer_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_ptm_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_tph_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_state(struct pci_dev *dev);
static int pci_save_pcie_state(struct pci_dev *dev)
{
    return pci_save_state(dev);
}
static bool dt_populated;
static bool of_have_populated_dt(void) { return dt_populated; }
static bool device_property_present(struct device *dev, const char *prop)
{
    struct pci_dev *pdev = to_pci_dev(dev);

    if (!strcmp(prop, "aspm-no-l0s"))
        return pdev->dt_no_l0s;
    if (!strcmp(prop, "aspm-no-l1"))
        return pdev->dt_no_l1;
    if (!strcmp(prop, "aspm-no-l1ss"))
        return pdev->dt_no_l1ss;
    if (!strcmp(prop, "supports-clkreq"))
        return pdev->dt_clkreq;
    return false;
}
static void pci_restore_pcie_state(struct pci_dev *dev);
static void pci_dev_d3_sleep(struct pci_dev *dev) { (void)dev; }
static void udelay(unsigned long usecs) { (void)usecs; }
static const char *pci_power_name(pci_power_t state)
{
    return state == PCI_D0 ? "D0" : "D3hot";
}
#define pci_dbg(dev, fmt, ...) ((void)(dev))
#define pci_info(dev, fmt, ...) ((void)(dev))
#define pci_err(dev, fmt, ...) ((void)(dev))
#define pci_warn_once(dev, fmt, ...) ((void)(dev))
#define pci_info_ratelimited(dev, fmt, ...) ((void)(dev))
#define FLAG(x, y, d) (((x) & (PCIE_LINK_STATE_##y)) ? d : "")
static int pci_pm_power_up_and_verify_state(struct pci_dev *pci_dev)
{
    if (!pci_dev->power_up_fail) {
        pci_dev->current_state = PCI_D0;
        return 0;
    }
    pci_dev->current_state = PCI_D3cold;
    return -EIO;
}
static void pci_restore_state(struct pci_dev *pci_dev)
{
    if (!READ_ONCE(pci_dev->saved_state_valid))
        return;
    pci_dev->restore_calls++;
    pci_restore_pcie_state(pci_dev);
}
static void pci_pme_restore(struct pci_dev *pci_dev) { (void)pci_dev; }
static void pci_resume_ptm(struct pci_dev *pci_dev) { (void)pci_dev; }
static void pci_fixup_device(int pass, struct pci_dev *pci_dev) { (void)pass; (void)pci_dev; }
static void pci_pm_default_resume(struct pci_dev *pci_dev) { (void)pci_dev; }
static void pci_pm_bridge_power_up_actions(struct pci_dev *pci_dev) { (void)pci_dev; }
static void pci_warn(const struct pci_dev *pdev, const char *fmt, ...)
{
    (void)pdev;
    (void)fmt;
    warn_calls++;
}
static bool pci_walk_bus_rec(struct pci_bus *top,
                             int (*cb)(struct pci_dev *, void *), void *userdata)
{
    struct pci_dev *dev;

    list_for_each_entry(dev, &top->devices, bus_list) {
        if (cb(dev, userdata))
            return true;
        if (dev->subordinate && pci_walk_bus_rec(dev->subordinate, cb, userdata))
            return true;
    }
    return false;
}
static void pci_walk_bus(struct pci_bus *top,
                         int (*cb)(struct pci_dev *, void *), void *userdata)
{
    down_read(&pci_bus_sem);
    pci_walk_bus_rec(top, cb, userdata);
    up_read(&pci_bus_sem);
}
static int dev_pm_genpd_add_notifier(struct device *dev,
                                     struct notifier_block *nb)
{
    dev->add_calls++;
    if (dev->genpd_add_ret)
        return dev->genpd_add_ret;
    assert(!dev->genpd_nb);
    dev->genpd_nb = nb;
    return 0;
}
static int dev_pm_genpd_remove_notifier(struct device *dev)
{
    dev->remove_calls++;
    assert(dev->genpd_nb != NULL);
    dev->genpd_nb = NULL;
    return 0;
}
static bool dev_pm_genpd_is_on(struct device *dev) { return dev->genpd_on; }
static inline void dev_dbg(struct device *dev, const char *fmt, ...)
{
    (void)dev;
    (void)fmt;
}
static inline void dev_warn(struct device *dev, const char *fmt, ...)
{
    (void)dev;
    (void)fmt;
    warn_calls++;
}
#define WARN_ON_ONCE(cond) ({ bool __c = !!(cond); if (__c) warn_calls++; __c; })
/* PRODUCTION */
static const struct hw_info *match_compat(const char *compat)
{
    for (const struct of_device_id *id = apple_pcie_of_match;
         id->compatible; id++)
        if (!strcmp(id->compatible, compat))
            return id->data;
    return NULL;
}
static void reset_host(struct device *dev, struct apple_pcie *pcie,
                       struct apple_pcie_pd *pd, const struct hw_info *hw,
                       struct apple_dart_cio *cio_dart)
{
    memset(dev, 0, sizeof(*dev));
    memset(pcie, 0, sizeof(*pcie));
    memset(pd, 0, sizeof(*pd));
    dev->pcie = pcie;
    dev->genpd_on = true;
    pd->dev = dev;
    pcie->dev = dev;
    pcie->hw = hw;
    pcie->kernel_init = true;
    pcie->pds = pd;
    pcie->num_pds = 1;
    pcie->cio_dart = cio_dart;
    list_init(&pcie->ports);
    list_init(&pcie->hib_l1ss);
    list_init(&pcie->hib_l1ss_pending);
    list_init(&pcie->hib_l1ss_rpm);
    mutex_init(&pcie->hib_l1ss_lock);
    mutex_init(&pcie->l1ss_hold_lock);
    pcie->l1ss_hold_count = 0;
    pcie->hib_l1ss_held = false;
    INIT_DELAYED_WORK(&pcie->hib_l1ss_work, apple_pcie_hib_l1ss_work_fn);
    atomic_set(&pcie->hib_l1ss_pending_cnt, 0);
    pcie->hib_l1ss_closing = false;
    s2idle_keep_link = true;
    pm_suspend_target_state = PM_SUSPEND_TO_IDLE;
    suspend_via_firmware = false;
    link_healthy = true;
    radio_prepare_calls = 0;
    radio_complete_calls = 0;
    warn_calls = 0;
    aspm_disabled = false;
    aspm_support_enabled = true;
    dt_populated = false;
    list_init(&link_list);
    jiffies = 1000;
    pci_bus_sem_depth = 0;
    pci_bus_sem_acquires = 0;
    pci_rescan_remove_depth = 0;
    atomic_ctx_depth = 0;
    require_topology_lock = false;
    require_hw_lock_on_lnkctl = false;
    require_hw_lock_on_lnkctl_read = false;
    require_hw_lock_on_pmcsr = false;
    require_hw_lock_on_l1ss_read = false;
    aspm_lock.held = false;
    aspm_l1ss_hw_lock.held = false;
    work_head = NULL;
    work_tail = NULL;
    queued_works = 0;
    aspm_lock_pre_hook = NULL;
    cfg_read_hook = NULL;
    cfg_write_hook = NULL;
    pmcsr_write_hook = NULL;
}
/* Concurrent events, injected at the point the real code would race. */
static struct pci_dev *race_pdev;
static struct pcie_link_state *race_link;
static struct apple_pcie *race_pcie;
static struct pci_dev *race_dev;
static bool race_saw_lock;
static bool race_saw_rescan_lock;
static int race_pending_cnt_on_retry;
static void race_free_link_hook(void)
{
    if (race_link->sibling.next && race_link->sibling.prev)
        list_del_init(&race_link->sibling);
    memset(race_link, 0, sizeof(*race_link));
    race_pdev->link_state = NULL;
}
static void race_d0_cfg_write_hook(struct pci_dev *pdev, int pos)
{
    if (pdev != race_dev || pos != pdev->l1ss + PCI_L1SS_CTL1 ||
        pdev->cfg_write_calls < 2)
        return;
    cfg_write_hook = NULL;
    race_dev->current_state = PCI_D0;
    apple_pcie_pm_state_change(race_pcie->bridge, race_dev);
}
static void race_snapshot_read_hook(struct pci_dev *pdev, int pos)
{
    if (!pdev->l1ss || pos != pdev->l1ss + PCI_L1SS_CTL2)
        return;
    cfg_read_hook = NULL;
    /* Verify hib_l1ss_lock and rescan_remove lock are held before reading CTL2/CTL1. */
    race_saw_lock = race_pcie->hib_l1ss_lock.held;
    race_saw_rescan_lock = (pci_rescan_remove_depth > 0);
}
static void race_retry_d0_read_hook(struct pci_dev *pdev, int pos)
{
    /* Fire when worker checks link1 (ep1) while link0 (fn0) was moved to retry. */
    if (pdev != race_pdev || pos != PCI_VENDOR_ID)
        return;
    cfg_read_hook = NULL;
    race_pending_cnt_on_retry = atomic_read(&race_pcie->hib_l1ss_pending_cnt);
    race_dev->current_state = PCI_D0;
    apple_pcie_pm_state_change(race_pcie->bridge, race_dev);
}
static u32 inflight_rpm_saved_ctl1;
static struct pci_dev *inflight_rpm_pdev;
static struct pci_bus *hotplug_root_bus;
static struct pci_dev *hotplug_rp;
static struct pci_dev *hotplug_chain_rps[8];
static unsigned int hotplug_chain_next;
static void inflight_rpm_save_ctl1(struct device *dev)
{
    (void)dev;
    inflight_rpm_saved_ctl1 =
        inflight_rpm_pdev->cfg[(inflight_rpm_pdev->l1ss + PCI_L1SS_CTL1) >> 2];
}
static void hotplug_during_barrier(struct device *dev)
{
    (void)dev;
    /* Simulate pciehp enumerating a new L1SS port+endpoint while rescan lock is dropped. */
    list_add_tail(&hotplug_rp->bus_list, &hotplug_root_bus->devices);
}
static void hotplug_chain_during_barrier(struct device *dev)
{
    (void)dev;
    if (hotplug_chain_next < 8)
        list_add_tail(&hotplug_chain_rps[hotplug_chain_next++]->bus_list,
                      &hotplug_root_bus->devices);
}
static void race_pmcsr_check_hook(struct pci_dev *pdev)
{
    /* Verify dev->current_state is already updated out of D0 before writing PMCSR. */
    assert(pdev->current_state == PCI_D3hot);
    assert(spin_is_locked(&aspm_l1ss_hw_lock));
    pmcsr_write_hook = NULL;
    require_hw_lock_on_pmcsr = false;
}
int main(void)
{
    struct apple_dart_cio cio_dart = { 1 };
    struct device dev;
    struct apple_pcie pcie;
    struct apple_pcie_pd pd;
    const struct hw_info *t6050 = match_compat("apple,t6050-pciec");
    const struct hw_info *t8152 = match_compat("apple,t8152-pciec");
    const struct hw_info *t8132 = match_compat("apple,t8132-pciec");
    const struct hw_info *t6040 = match_compat("apple,t6040-pciec");
    const struct hw_info *t8103 = match_compat("apple,t8103-pciec");
    const struct hw_info *t8122 = match_compat("apple,t8122-pciec");
    int nret;

    /* T8103, T6050 and T8152 PCIe-C opt into s2idle_hold_domain like T8132 and T6040. */
    assert(t6050 && t6050->tunneled && t6050->s2idle_hold_domain);
    assert(t8152 && t8152->tunneled && t8152->s2idle_hold_domain);
    assert(t8132 && t8132->s2idle_hold_domain);
    assert(t6040 && t6040->s2idle_hold_domain);
    assert(t8103 && t8103->tunneled && t8103->s2idle_hold_domain);
    assert(t8122 && t8122->tunneled && !t8122->s2idle_hold_domain);

    /* Non-retained T8103 kernel_init host holds domain across s2idle and releases. */
    reset_host(&dev, &pcie, &pd, t8103, NULL);
    assert(apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_keep_link(&pcie));
    assert(pcie.pd_held == 1 && dev.genpd_nb == &pd.nb);
    nret = dev.genpd_nb->notifier_call(dev.genpd_nb, GENPD_NOTIFY_PRE_OFF, NULL);
    assert(notifier_to_errno(nret) == -EBUSY && pd.vetoed == 1);
    apple_pcie_release_domains(&pcie);
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    /* Non-retained T8152 kernel_init host holds domain across s2idle and releases. */
    reset_host(&dev, &pcie, &pd, t8152, NULL);
    assert(apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_keep_link(&pcie));
    assert(pcie.pd_held == 1 && dev.genpd_nb == &pd.nb);
    nret = dev.genpd_nb->notifier_call(dev.genpd_nb, GENPD_NOTIFY_PRE_OFF, NULL);
    assert(notifier_to_errno(nret) == -EBUSY && pd.vetoed == 1);
    apple_pcie_release_domains(&pcie);
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    /* Non-retained T6050 cio_dart host (tunnel_cold_init) holds domain in s2idle and releases. */
    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.kernel_init = false;
    pcie.tunnel_cold_init = true;
    assert(apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == 0);
    assert(radio_prepare_calls == 1 && warn_calls == 0);
    assert(apple_pcie_keep_link(&pcie));
    assert(pcie.pd_held == 1 && dev.genpd_nb == &pd.nb);
    assert(dev.add_calls == 1 && dev.remove_calls == 0);
    assert(dev.genpd_nb->notifier_call(dev.genpd_nb, GENPD_NOTIFY_ON, NULL) == NOTIFY_OK);
    assert(pd.vetoed == 0);
    nret = dev.genpd_nb->notifier_call(dev.genpd_nb, GENPD_NOTIFY_PRE_OFF, NULL);
    assert(notifier_to_errno(nret) == -EBUSY && pd.vetoed == 1);
    apple_pcie_release_domains(&pcie);
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    /* A port lost in a T8122 wake refuses the T8122 host's next sleep, and no other host's. */
    reset_host(&dev, &pcie, &pd, t8132, &cio_dart);
    t8122_failed_ports = 2;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1);
    pcie.t8122_native = true;
    assert(apple_pcie_prepare(&dev) == -EIO && radio_prepare_calls == 1);
    t8122_failed_ports = 0;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 2);

    /* Non-retained T8132 cio_dart host (kernel_init) also passes prepare and holds domain. */
    reset_host(&dev, &pcie, &pd, t8132, &cio_dart);
    assert(apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(apple_pcie_keep_link(&pcie) && pcie.pd_held == 1 && dev.add_calls == 1);
    apple_pcie_release_domains(&pcie);
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    /* Domain already off or unhealthy link passes prepare and cleans up notifier in keep_link. */
    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.kernel_init = false;
    pcie.tunnel_cold_init = true;
    dev.genpd_on = false;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(!apple_pcie_keep_link(&pcie));
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.kernel_init = false;
    pcie.tunnel_cold_init = true;
    link_healthy = false;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(!apple_pcie_keep_link(&pcie));
    assert(pcie.pd_held == 0 && dev.genpd_nb == NULL && dev.remove_calls == 1);

    /* Deep sleep is untouched: unprepared refuses early, prepared passes without holding. */
    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pm_suspend_target_state = PM_SUSPEND_MEM;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    pcie.cio_prepared = true;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.genpd_nb == NULL);

    /* PM_SUSPEND_ON (non-sleep) does not refuse in prepare even without cio_prepared. */
    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pm_suspend_target_state = PM_SUSPEND_ON;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    /* Every pre-suspend refusal term in apple_pcie_can_keep_link() refuses early in prepare. */
    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    s2idle_keep_link = false;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.kernel_init = false;
    pcie.tunnel_cold_init = false;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.bus_stopped = true;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    reset_host(&dev, &pcie, &pd, t6050, &cio_dart);
    pcie.resume_failed = true;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    /* Non-retained cio_dart host without s2idle_hold_domain refuses early in prepare. */
    reset_host(&dev, &pcie, &pd, t8122, &cio_dart);
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    /* Non-cio_dart host is not refused in prepare (noirq falls back to stop_for_sleep). */
    reset_host(&dev, &pcie, &pd, t8103, NULL);
    pcie.bus_stopped = true;
    assert(!apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(!apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    /* Retained power domain on a non-holding host passes prepare and keeps link without hold. */
    reset_host(&dev, &pcie, &pd, t8122, &cio_dart);
    pcie.power_retained = true;
    assert(apple_pcie_can_keep_link(&pcie));
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(apple_pcie_keep_link(&pcie) && pcie.pd_held == 0 && dev.add_calls == 0);

    /* Adopted T6050 host: s2idle and firmware-suspend refusals in prepare. */
    const struct hw_info *t6050_adopt = match_compat("apple,t6050-pcie");
    assert(t6050_adopt && t6050_adopt->adopt_link);

    u8 rc_regs[0x100];
    struct apple_pcie_port p0, p1;
    int dummy_dart = 1;

    #define RESET_ADOPTED() do {         reset_host(&dev, &pcie, &pd, t6050_adopt, NULL);         memset(rc_regs, 0, sizeof(rc_regs));         pcie.base = rc_regs;         writel(CORE_RC_CTL_RUN, rc_regs + CORE_RC_CTL);         writel(CORE_RC_STAT_READY, rc_regs + CORE_RC_STAT);         memset(&p0, 0, sizeof(p0));         p0.idx = 0;         writel(PORT_STATUS_READY, p0.regs + PORT_STATUS);         writel(PORT_LINKSTS_UP, p0.regs + PORT_LINKSTS);         list_add_tail(&p0.entry, &pcie.ports);         memset(&p1, 0, sizeof(p1));         p1.idx = 1;         writel(PORT_STATUS_READY, p1.regs + PORT_STATUS);         writel(PORT_LINKSTS_UP, p1.regs + PORT_LINKSTS);         list_add_tail(&p1.entry, &pcie.ports);     } while (0)

    /* Healthy adopted host passes s2idle prepare. */
    RESET_ADOPTED();
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    /* Non-s2idle without firmware suspend refuses with -EBUSY in prepare. */
    RESET_ADOPTED();
    pm_suspend_target_state = PM_SUSPEND_MEM;
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);

    /* Root complex not running or not ready refuses with -ENOLINK. */
    RESET_ADOPTED();
    writel(0, rc_regs + CORE_RC_CTL);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    writel(0, rc_regs + CORE_RC_STAT);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    /* Unparked port link_failed / not ready / link down / interrupt refuses with -ENOLINK. */
    RESET_ADOPTED();
    p1.link_failed = true;
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    writel(0, p1.regs + PORT_STATUS);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    writel(PORT_LINKSTS_UP | PORT_LINKSTS_BUSY, p1.regs + PORT_LINKSTS);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    /* CLKREQ#-capable port tolerates ASPM L1 BUSY, but still refuses L2. */
    RESET_ADOPTED();
    p1.supports_clkreq = true;
    writel(PORT_LINKSTS_UP | PORT_LINKSTS_BUSY, p1.regs + PORT_LINKSTS);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    RESET_ADOPTED();
    p1.supports_clkreq = true;
    writel(PORT_LINKSTS_UP | PORT_LINKSTS_L2, p1.regs + PORT_LINKSTS);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    writel(BIT(PORT_INT_LINK_DOWN), p1.regs + PORT_INTSTAT);
    assert(apple_pcie_prepare(&dev) == -ENOLINK && radio_prepare_calls == 0 && warn_calls == 1);

    /* Parked port with dead link registers is skipped and passes prepare. */
    RESET_ADOPTED();
    p1.link_failed = true;
    writel(0, p1.regs + PORT_STATUS);
    writel(0, p1.regs + PORT_LINKSTS);
    writel(BIT(PORT_INT_LINK_DOWN), p1.regs + PORT_INTSTAT);
    pcie.t6050_parked = BIT(p1.idx);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    /* Firmware suspend refuses without both t6050_port and t6050_dart, passes with both. */
    RESET_ADOPTED();
    pm_suspend_target_state = PM_SUSPEND_MEM;
    suspend_via_firmware = true;
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    pm_suspend_target_state = PM_SUSPEND_MEM;
    suspend_via_firmware = true;
    pcie.t6050_port = &p0;
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    pm_suspend_target_state = PM_SUSPEND_MEM;
    suspend_via_firmware = true;
    pcie.t6050_dart = &dummy_dart;
    assert(apple_pcie_prepare(&dev) == -EBUSY && radio_prepare_calls == 0 && warn_calls == 1);

    RESET_ADOPTED();
    pm_suspend_target_state = PM_SUSPEND_MEM;
    suspend_via_firmware = true;
    pcie.t6050_port = &p0;
    pcie.t6050_dart = &dummy_dart;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    /* Already-down, managed-radio, or NEO/CIO-prepared adopted host bypasses adopted check. */
    RESET_ADOPTED();
    writel(0, rc_regs + CORE_RC_CTL);
    pcie.t6050_down = true;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    RESET_ADOPTED();
    writel(0, rc_regs + CORE_RC_CTL);
    pcie.managed_sids = 1;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);

    #undef RESET_ADOPTED

    /* Conventional reinit host: L1SS disable/restore and one-shot ASPM restore write failure. */
    const struct hw_info *t8103_conv = match_compat("apple,pcie");
    assert(t8103_conv && !t8103_conv->tunneled && !t8103_conv->root_bus_only);

    struct pci_host_bridge bridge;
    struct pci_bus root_bus, sub0_bus, sub1_bus;
    struct pci_dev rp0, fn0, fn1, rp1, ep1;

    #define INIT_DEV(d, dfn, l1off, sub, dsp, vid, ctl1, ctl2, lctl) do { \
        memset(&(d), 0, sizeof(d)); \
        (d).devfn = (dfn); \
        (d).l1ss = (l1off); \
        (d).subordinate = (sub); \
        (d).downstream_port = (dsp); \
        (d).vendor = (u16)((vid) & 0xffff); \
        (d).device = (u16)(((vid) >> 16) & 0xffff); \
        (d).hdr_type = (dsp) ? 1 : 0; \
        (d).devcap = PCI_EXP_DEVCAP_L0S | PCI_EXP_DEVCAP_L1; \
        (d).devcap2 = PCI_EXP_DEVCAP2_LTR; \
        (d).ltr_path = true; \
        (d).dev.kobj.dev = &(d).dev; \
        (d).dev.registered = true; \
        (d).refs = 1; \
        (d).lnkctl = (lctl); \
        (d).devctl2 = PCI_EXP_DEVCTL2_LTR_EN; \
        (d).saved_state_valid = 1; \
        (d).lnkctl_saved = 1; \
        (d).devctl2_saved = 1; \
        (d).devctl2_restored = 1; \
        ((u16 *)&(d).saved_exp.cap.data[0])[1] = (lctl); \
        ((u16 *)&(d).saved_exp.cap.data[0])[4] = PCI_EXP_DEVCTL2_LTR_EN; \
        (d).cfg[PCI_VENDOR_ID >> 2] = (vid); \
        (d).cfg[1] = 0x0007; \
        (d).cfg[3] = ((u32)(d).hdr_type) << 16; \
        if (l1off) { \
            (d).l1ss_timing_saved = 1; \
            (d).cfg[((l1off) + PCI_L1SS_CAP) >> 2] = PCI_L1SS_CAP_L1_PM_SS; \
            (d).cfg[((l1off) + PCI_L1SS_CTL1) >> 2] = (ctl1); \
            (d).cfg[((l1off) + PCI_L1SS_CTL2) >> 2] = (ctl2); \
            (d).saved_l1ss.cap.data[0] = (ctl2); \
            (d).saved_l1ss.cap.data[1] = (ctl1); \
        } \
    } while (0)

    #define RESET_L1SS(two_links) do { \
        reset_host(&dev, &pcie, &pd, t8103_conv, NULL); \
        pm_suspend_target_state = PM_SUSPEND_MEM; \
        list_init(&root_bus.devices); \
        list_init(&sub0_bus.devices); \
        list_init(&sub1_bus.devices); \
        root_bus.self = NULL; \
        root_bus.parent = NULL; \
        root_bus.bridge = &bridge; \
        sub0_bus.self = &rp0; \
        sub0_bus.parent = &root_bus; \
        sub0_bus.bridge = NULL; \
        sub1_bus.self = &rp1; \
        sub1_bus.parent = &root_bus; \
        sub1_bus.bridge = NULL; \
        bridge.bus = &root_bus; \
        bridge.priv = &pcie; \
        bridge.native_ltr = true; \
        bridge.pm_state_change = apple_pcie_pm_state_change; \
        pcie.bridge = &bridge; \
        pcie.hib_l1ss_pci_nb.notifier_call = apple_pcie_hib_l1ss_pci_notify; \
        INIT_DEV(rp0, 0x00, 0x150, &sub0_bus, true, 0x106b, 0x000000ff, 0x28, 0x0042); \
        INIT_DEV(fn0, 0x00, 0x160, NULL, false, 0x14e4, 0x000000ff, 0x28, 0x0042); \
        INIT_DEV(fn1, 0x01, 0, NULL, false, 0x14e4, 0, 0, 0x0043); \
        rp0.bus = &root_bus; \
        fn0.bus = &sub0_bus; \
        fn1.bus = &sub0_bus; \
        fn0.pm_cap = 0x48; \
        ((u16 *)&fn0.saved_exp.cap.data[0])[1] = 0x0042; \
        pcie_aspm_init_dev(&rp0); \
        pcie_aspm_init_dev(&fn0); \
        pcie_aspm_init_dev(&fn1); \
        list_add_tail(&rp0.bus_list, &root_bus.devices); \
        list_add_tail(&fn0.bus_list, &sub0_bus.devices); \
        list_add_tail(&fn1.bus_list, &sub0_bus.devices); \
        if (two_links) { \
            INIT_DEV(rp1, 0x08, 0x150, &sub1_bus, true, 0x106b, 0x0000005f, 0x14, 0x0042); \
            INIT_DEV(ep1, 0x00, 0x160, NULL, false, 0x14e4, 0x0000005f, 0x14, 0x0042); \
            rp1.bus = &root_bus; \
            ep1.bus = &sub1_bus; \
            ep1.pm_cap = 0x48; \
            ((u16 *)&ep1.saved_exp.cap.data[0])[1] = 0x0042; \
            pcie_aspm_init_dev(&rp1); \
            pcie_aspm_init_dev(&ep1); \
            list_add_tail(&rp1.bus_list, &root_bus.devices); \
            list_add_tail(&ep1.bus_list, &sub1_bus.devices); \
        } \
    } while (0)

    /* s2idle leaves L1SS and Link Control untouched on a conventional reinit host. */
    RESET_L1SS(false);
    pm_suspend_target_state = PM_SUSPEND_TO_IDLE;
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    apple_pcie_complete(&dev);
    assert(radio_complete_calls == 1);

    /* Deep sleep clears L1SS on prepare, preserves ASPM, and restores L1SS on complete. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    assert(!list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);
    assert(radio_complete_calls == 1 && warn_calls == 0);

    /* Normal completion preserves PCI core's resume-time ASPM policy instead of replaying saved bits. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    rp0.lnkctl = 0x0041;
    fn0.lnkctl = 0x0041;
    fn1.lnkctl = 0x0042; /* L1 on child without parent L1 must be masked per PCIe spec. */
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.lnkctl == 0x0041 && fn0.lnkctl == 0x0041 && fn1.lnkctl == 0x0040);

    /* Valid resume-time ASPM policy with parent L0s+L1 preserves per-function L0s/L1 bits. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    rp0.lnkctl = 0x0043;
    fn0.lnkctl = 0x0041;
    fn1.lnkctl = 0x0042;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.lnkctl == 0x0043 && fn0.lnkctl == 0x0041 && fn1.lnkctl == 0x0042);

    /* Normal completion also preserves ASPM disabled (0) set during resume. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0 && radio_prepare_calls == 1 && warn_calls == 0);
    rp0.lnkctl = 0x0040;
    fn0.lnkctl = 0x0040;
    fn1.lnkctl = 0x0040;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.lnkctl == 0x0040 && fn0.lnkctl == 0x0040 && fn1.lnkctl == 0x0040);

    /* One-shot failure on parent ASPM restore write: rollback must restore original ASPM and L1SS. */
    RESET_L1SS(false);
    rp0.fail_lnkctl_write_on_call = 2; /* 1 = ASPM clear succeeds, 2 = restore_aspm write fails once */
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);
    assert(radio_complete_calls == 1 && warn_calls == 0);

    /* One-shot failure on downstream function ASPM restore write: rollback restores original ASPM. */
    RESET_L1SS(false);
    fn1.fail_lnkctl_write_on_call = 2; /* 1 = ASPM clear succeeds, 2 = restore_aspm write fails once */
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);
    assert(radio_complete_calls == 1 && warn_calls == 0);

    /* Multi-link one-shot restore failure on second link unwinds both links cleanly. */
    RESET_L1SS(true);
    rp1.fail_lnkctl_write_on_call = 2;
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp1.lnkctl == 0x0042 && ep1.lnkctl == 0x0042);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp1.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
    assert(ep1.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1 && rp1.refs == 1 && ep1.refs == 1);
    assert(radio_complete_calls == 1 && warn_calls == 0);

    /* Suspend recheck clears L1SS replayed by pci_restore_state() after prepare(). */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    /* Simulate runtime resume during pci_pm_suspend() replaying saved L1SS enables. */
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    require_topology_lock = true;
    assert(apple_pcie_suspend(&dev) == 0);
    require_topology_lock = false;
    assert(pci_rescan_remove_depth == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    require_topology_lock = true;
    apple_pcie_complete(&dev);
    require_topology_lock = false;
    assert(pci_rescan_remove_depth == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Complete clears live CTL1 enables before writing saved timing, and masks PCI-PM if not D0. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    /* Firmware/resume left different timing bits in live CTL1 and endpoint in D3hot. */
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000a5;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000b5;
    rp0.saw_ctl1_write = false;
    fn0.saw_ctl1_write = false;
    fn0.current_state = PCI_D3hot;
    require_topology_lock = true;
    apple_pcie_complete(&dev);
    require_topology_lock = false;
    assert(fn0.saw_ctl1_write && fn0.first_ctl1_write == 0x000000b0);
    assert(rp0.saw_ctl1_write && rp0.first_ctl1_write == 0x000000a0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL2) >> 2] == 0x28);
    apple_pcie_hib_free_l1ss(&pcie);
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* One-shot failure on child's final CTL1 write unwinds L1SS symmetrically and retains recovery record. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.cfg_write_calls = 0;
    /* enable writes on child: 1=clear CTL1, 2=CTL2, 3=CTL1 sans L1.2, 4=final CTL1 with L1.2 */
    fn0.fail_cfg_write_on_call = 4;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(warn_calls == 1);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    /* Retry via D0 notification recovers L1SS cleanly and frees the pending record. */
    fn0.fail_cfg_write_on_call = 0;
    apple_pcie_pm_state_change(&bridge, &fn0);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Removed link (cleared subordinate or unlinked child) is skipped safely during complete(). */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    rp0.subordinate = NULL;
    rp0.cfg_write_calls = 0;
    fn0.cfg_write_calls = 0;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
    assert(rp0.cfg_write_calls == 0 && fn0.cfg_write_calls == 0);
    assert(rp0.refs == 1 && fn0.refs == 1);

    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    list_del(&fn0.bus_list);
    rp0.cfg_write_calls = 0;
    fn0.cfg_write_calls = 0;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
    assert(rp0.cfg_write_calls == 0 && fn0.cfg_write_calls == 0);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Suspend recheck failure on one-shot ASPM restore write restores pre-recheck ASPM before returning error. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2; /* 1=clear ASPM, 2=restore_aspm fails once */
    assert(apple_pcie_suspend(&dev) == -EIO);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    apple_pcie_complete(&dev);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Suspend recheck catches a link whose L1SS was off during prepare() and enabled before suspend(). */
    RESET_L1SS(false);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(list_empty(&pcie.hib_l1ss));
    /* Endpoint runtime-resumed during pci_pm_suspend() and replayed L1SS enables. */
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    assert(apple_pcie_suspend(&dev) == 0);
    assert(!list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Suspend recheck propagates config read errors on a present link instead of skipping it. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 1; /* PCI_VENDOR_ID read error */
    assert(apple_pcie_suspend(&dev) == -EIO);
    fn0.fail_cfg_read_on_call = 0;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Unmanaged fallback: D3hot endpoint syncs saved state, defers PCI-PM, and restores via freezable work. */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    rp0.saved_l1ss.cap.data[0] = 0x28;
    rp0.saved_l1ss.cap.data[1] = 0x000000ff;
    fn0.saved_l1ss.cap.data[0] = 0x28;
    fn0.saved_l1ss.cap.data[1] = 0x000000ff;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(rp0.saved_l1ss.cap.data[1] == 0x000000f0 && fn0.saved_l1ss.cap.data[1] == 0x000000f0);
    /* A PCI restore during the sleep window (even from atomic context!) must not sleep or replay stale PCI-PM enables. */
    atomic_ctx_depth = 1;
    require_hw_lock_on_lnkctl = true;
    pci_save_aspm_l1ss_state(&fn0);
    pci_restore_state(&fn0);
    require_hw_lock_on_lnkctl = false;
    atomic_ctx_depth = 0;
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    assert(rp0.saved_l1ss.cap.data[1] == 0x000000fc && fn0.saved_l1ss.cap.data[1] == 0x000000fc);
    /* Runtime resume under pci_bus_sem queues hib_l1ss_work without taking locks inline. */
    pci_bus_sem_depth = 1;
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    pci_bus_sem_depth = 0;
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    require_topology_lock = true;
    require_hw_lock_on_lnkctl = true;
    run_queued_work();
    require_hw_lock_on_lnkctl = false;
    require_topology_lock = false;
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.saved_l1ss.cap.data[1] == 0x000000ff && fn0.saved_l1ss.cap.data[1] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* pci_set_low_power_state() holds aspm_l1ss_hw_lock across current_state + PMCSR write and notifies on refused D0. */
    RESET_L1SS(false);
    fn0.current_state = PCI_D0;
    fn0.pmcsr = PCI_D0;
    require_hw_lock_on_pmcsr = true;
    pmcsr_write_hook = race_pmcsr_check_hook;
    assert(pci_set_low_power_state(&fn0, PCI_D3hot, false) == 0);
    pmcsr_write_hook = NULL;
    require_hw_lock_on_pmcsr = false;
    assert(fn0.current_state == PCI_D3hot && (fn0.pmcsr & PCI_PM_CTRL_STATE_MASK) == PCI_D3hot);
    /* Refused D3hot leaving device in D0 returns -EIO and triggers pm_state_change notification. */
    fn0.current_state = PCI_D0;
    fn0.pmcsr = PCI_D0;
    fn0.refuse_low_power = true;
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    fn0.current_state = PCI_D0;
    queued_works = 0;
    assert(pci_set_low_power_state(&fn0, PCI_D3hot, false) == -EIO);
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    run_queued_work();
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Unmanaged fallback across two sleeps in D3hot preserves original PCI-PM bits. */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(!list_empty(&pcie.hib_l1ss_pending));
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(!list_empty(&pcie.hib_l1ss_pending));
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Snapshot vs D0-worker & hot-removal race: rescan lock + hib_l1ss_lock are held before reading CTL1. */
    RESET_L1SS(false);
    aspm_disabled = true;
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f3;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f3;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(!list_empty(&pcie.hib_l1ss_pending));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    race_pcie = &pcie;
    race_dev = &fn0;
    race_saw_lock = false;
    race_saw_rescan_lock = false;
    cfg_read_hook = race_snapshot_read_hook;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(race_saw_lock && race_saw_rescan_lock);
    assert(!list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    fn0.current_state = PCI_D0;
    apple_pcie_complete(&dev);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f3);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f3);

    /* Worker retry-list race: hib_l1ss_pending_cnt stays >0 while a D3hot record sits on retry so D0 is never lost. */
    RESET_L1SS(true);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    ep1.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 2);
    /* Wake ep1 first; while worker handles ep1 and fn0 is on retry, wake fn0 and fire pm_state_change! */
    ep1.current_state = PCI_D0;
    race_pcie = &pcie;
    race_pdev = &ep1;
    race_dev = &fn0;
    race_pending_cnt_on_retry = -1;
    cfg_read_hook = race_retry_d0_read_hook;
    queued_works = 0;
    apple_pcie_pm_state_change(&bridge, &ep1);
    run_queued_work();
    assert(race_pending_cnt_on_retry == 2);
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp1.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
    assert(ep1.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
    assert(rp0.refs == 1 && fn0.refs == 1 && rp1.refs == 1 && ep1.refs == 1);

    /* BUS_NOTIFY_DEL_DEVICE purges BOTH hib_l1ss and hib_l1ss_pending cleanly; hib_l1ss_rpm pins release on complete/free. */
    RESET_L1SS(false);
    aspm_disabled = true;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(!list_empty(&pcie.hib_l1ss) && rp0.refs == 3 && fn0.refs == 3);
    assert(rp0.dev.rpm_usage == 1 && fn0.dev.rpm_usage == 1 && fn1.dev.rpm_usage == 1);
    assert(apple_pcie_hib_l1ss_pci_notify(&pcie.hib_l1ss_pci_nb, BUS_NOTIFY_DEL_DEVICE, &fn0.dev) == NOTIFY_DONE);
    assert(list_empty(&pcie.hib_l1ss) && rp0.refs == 2 && fn0.refs == 2 && fn1.refs == 2);
    apple_pcie_complete(&dev);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(!list_empty(&pcie.hib_l1ss_pending) && rp0.refs == 2 && fn0.refs == 2);
    assert(apple_pcie_hib_l1ss_pci_notify(&pcie.hib_l1ss_pci_nb, BUS_NOTIFY_DEL_DEVICE, &fn0.dev) == NOTIFY_DONE);
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Core-managed link tests: sleep suppression, D3hot deferral, coalesced freezable work, restore sync, timing error retention. */
    struct pcie_link_state link0;
    #define ATTACH_LINK(l, up, dn, sup, en, def, dis) do { \
        memset(&(l), 0, sizeof(l)); \
        INIT_LIST_HEAD(&(l).sibling); \
        list_add(&(l).sibling, &link_list); \
        (l).pdev = (up); \
        (l).downstream = (dn); \
        (l).root = &(l); \
        (l).aspm_support = (sup); \
        (l).aspm_capable = (sup); \
        (l).aspm_enabled = (en); \
        (l).aspm_hw_l1ss = (en) & PCIE_LINK_STATE_L1SS; \
        (l).aspm_default = (def); \
        (l).aspm_disable = (dis); \
        (up)->link_state = &(l); \
        (up)->l1ss_canon_child = (dn); \
        (up)->aspm_pcipm_deferred = 0; \
    } while (0)
    #define ALL_L1_STATES (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS)

    /* Core-managed normal D0 sleep/resume preserves policy and blocks mid-sleep restore replay. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(link0.aspm_enabled == PCIE_LINK_STATE_L1);
    assert(rp0.saved_l1ss.cap.data[1] == 0x000000f0 && fn0.saved_l1ss.cap.data[1] == 0x000000f0);
    /* Even if stale saved_l1ss had enables, pci_restore_state() masks them during sleep (and is atomic-safe). */
    rp0.saved_l1ss.cap.data[1] = 0x000000ff;
    fn0.saved_l1ss.cap.data[1] = 0x000000ff;
    atomic_ctx_depth = 1;
    pci_restore_state(&fn0);
    atomic_ctx_depth = 0;
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(link0.aspm_enabled == PCIE_LINK_STATE_L1);
    pcie_aspm_pm_state_change(&rp0, false);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    apple_pcie_complete(&dev);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.aspm_pcipm_deferred == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    /* When aspm_pcipm_deferred == 0, runtime resume queues ZERO ASPM work items. */
    queued_works = 0;
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    assert(queued_works == 0);

    /* Core-managed D3hot endpoint sets aspm_pcipm_deferred, coalesces work, and avoids desync with pci_restore_state(). */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.current_state = PCI_D3hot;
    apple_pcie_complete(&dev);
    assert(link0.aspm_sleep_disable == 0);
    assert(rp0.aspm_pcipm_deferred == 1);
    assert(link0.aspm_enabled == (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_1 | PCIE_LINK_STATE_L1_2));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000fc);
    /* Failed power-up leaves device out of D0, skips restore, returns -EIO, and queues no work. */
    fn0.power_up_fail = true;
    fn0.restore_calls = 0;
    assert(pci_pm_runtime_resume(&fn0.dev) == -EIO);
    assert(fn0.current_state == PCI_D3cold && fn0.restore_calls == 0 && queued_works == 0);
    fn0.power_up_fail = false;
    fn0.restore_calls = 0;
    /* Error recovery runtime resume with pci_bus_sem held queues preallocated coalesced work. */
    pci_bus_sem_depth = 1;
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    pci_bus_sem_depth = 0;
    assert(fn0.current_state == PCI_D0 && fn0.restore_calls == 2);
    assert(queued_works == 1 && rp0.refs == 2);
    run_queued_work();
    assert(rp0.refs == 1 && fn0.refs == 1 && rp0.aspm_pcipm_deferred == 0);
    assert(link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    /* If a later pci_restore_state() replays stale masked CTL1, atomic restore sets aspm_l1ss_resync (without mutating bitfields) and queues deferred recheck! */
    rp0.saved_l1ss.cap.data[1] = 0x000000fc;
    fn0.saved_l1ss.cap.data[1] = 0x000000fc;
    queued_works = 0;
    pci_restore_state(&fn0);
    assert(link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.aspm_l1ss_resync == 1 && rp0.aspm_pcipm_deferred == 1 && queued_works == 1);
    run_queued_work();
    assert(link0.aspm_enabled == ALL_L1_STATES && rp0.aspm_l1ss_resync == 0 && rp0.aspm_pcipm_deferred == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Core-managed transient vendor-ID -EIO with both ends ALREADY in D0 queues bounded retry automatically! */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    assert(rp0.dev.rpm_usage == 1 && fn0.dev.rpm_usage == 1 && fn1.dev.rpm_usage == 1);
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 1; /* transient PCI_VENDOR_ID -EIO while both ends are already D0 */
    queued_works = 0;
    apple_pcie_complete(&dev);
    assert(warn_calls == 1);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 1); /* bounded retry queued without requiring another D0 transition */
    fn0.fail_cfg_read_on_call = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* Config-read -ENODEV on a still-present link retains recovery and keeps aspm_sleep_disable armed! */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.cfg_read_calls = 0;
    fn0.cfg_read_err = -ENODEV;
    fn0.fail_cfg_read_on_call = 1;
    queued_works = 0;
    apple_pcie_complete(&dev);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 1);
    fn0.fail_cfg_read_on_call = 0;
    fn0.cfg_read_err = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && link0.aspm_sleep_disable == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Still-enumerated D3cold endpoint returning 0xffffffff retains recovery until D0 resume! */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.current_state = PCI_D3cold;
    fn0.cfg[PCI_VENDOR_ID >> 2] = U32_MAX;
    queued_works = 0;
    apple_pcie_complete(&dev);
    assert(warn_calls == 0);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 0);
    /* Endpoint powers back up to D0 and becomes readable again. */
    fn0.cfg[PCI_VENDOR_ID >> 2] = 0x14e4;
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Unmanaged failed prepare LNKCTL restore + transient rollback failure preserves rollback intent in worker! */
    RESET_L1SS(false);
    aspm_disabled = true;
    /* Link0 prepare fails on parent ASPM restore (leaves rp0.lnkctl == 0x0040); rollback fails on VID read! */
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2; /* 1=clear ASPM, 2=prepare restore_aspm fails */
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 4; /* 1=prepare VID, 2=CTL2, 3=CTL1, 4=rollback VID fails */
    queued_works = 0;
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(rp0.lnkctl == 0x0040);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 1);
    fn0.fail_cfg_read_on_call = 0;
    rp0.fail_lnkctl_write_on_call = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* pci_save_pcie_state() and prepare/recheck L1SS snapshots hold aspm_l1ss_hw_lock across LNKCTL + CTL2/CTL1 reads! */
    RESET_L1SS(false);
    require_hw_lock_on_lnkctl_read = true;
    require_hw_lock_on_l1ss_read = true;
    assert(pci_save_pcie_state(&fn0) == 0);
    assert(apple_pcie_prepare(&dev) == 0);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    assert(apple_pcie_suspend(&dev) == 0);
    require_hw_lock_on_lnkctl_read = false;
    require_hw_lock_on_l1ss_read = false;
    apple_pcie_complete(&dev);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* pci_pm_reset() serializes D3hot entry under aspm_l1ss_hw_lock and notifies D0 when ready again! */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    fn0.current_state = PCI_D0;
    fn0.pmcsr = PCI_D0;
    queued_works = 0;
    require_hw_lock_on_pmcsr = true;
    pmcsr_write_hook = race_pmcsr_check_hook;
    assert(pci_pm_reset(&fn0, false) == 0);
    pmcsr_write_hook = NULL;
    require_hw_lock_on_pmcsr = false;
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    run_queued_work();
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Suspend recheck partial error after clearing L1SS on a link missed by prepare() MUST preserve recovery snapshot! */
    RESET_L1SS(false);
    aspm_disabled = true;
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(list_empty(&pcie.hib_l1ss));
    /* Endpoint replayed L1SS after prepare; suspend recheck clears child+parent CTL1 then fails on ASPM restore! */
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2; /* 1=clear ASPM, 2=restore_aspm fails once */
    assert(apple_pcie_suspend(&dev) == -EIO);
    assert(!list_empty(&pcie.hib_l1ss)); /* recovery snapshot MUST NOT be dropped after modifying hardware! */
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    rp0.fail_lnkctl_write_on_call = 0;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* In-flight runtime-suspend callback is drained by pm_runtime_barrier() OUTSIDE PCI locks BEFORE L1SS is cleared! */
    RESET_L1SS(false);
    inflight_rpm_saved_ctl1 = 0;
    inflight_rpm_pdev = &fn0;
    fn0.dev.rpm_inflight_cb = inflight_rpm_save_ctl1;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(fn0.dev.rpm_barriers == 1 && rp0.dev.rpm_barriers == 1 && fn1.dev.rpm_barriers == 1);
    assert(inflight_rpm_saved_ctl1 == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    apple_pcie_complete(&dev);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* One-shot LNKCTL restore failure in complete() retries parent and downstream function ASPM. */
    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2;
    apple_pcie_complete(&dev);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    apple_pcie_hib_free_l1ss(&pcie);

    RESET_L1SS(false);
    assert(apple_pcie_prepare(&dev) == 0);
    fn1.lnkctl_write_calls = 0;
    fn1.fail_lnkctl_write_on_call = 2;
    apple_pcie_complete(&dev);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    apple_pcie_hib_free_l1ss(&pcie);

    /* Failed prepare rollback ALSO retains recovery record and keeps aspm_sleep_disable armed until recovery! */
    RESET_L1SS(true);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    /* Fail link1 prepare -> triggers rollback of link0, whose CTL2 timing write fails transiently. */
    rp1.fail_lnkctl_write_on_call = 2;
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 3; /* 1=prepare clear CTL1, 2=rollback clear CTL1, 3=rollback CTL2 write */
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    fn0.fail_cfg_write_on_call = 0;
    apple_pcie_pm_state_change(&bridge, &fn0);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(rp0.refs == 1 && fn0.refs == 1 && rp1.refs == 1 && ep1.refs == 1);

    /*
     * Dark wake: after the warm reset only function 0 answers, so the first
     * sleep's restore stays pending. Suspending again takes the record over,
     * also after another port refused a sleep and its rollback failed here.
     */
    for (int managed = 0; managed < 2; managed++) {
        RESET_L1SS(true);
        if (managed)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;
        assert(apple_pcie_prepare(&dev) == 0);
        fn1.lnkctl = 0xffff;
        apple_pcie_complete(&dev);
        assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        assert(apple_pcie_prepare(&dev) == 0);
        assert(apple_pcie_suspend(&dev) == 0);
        apple_pcie_complete(&dev);
        assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        /* rp1 refuses: 1=clear ASPM, 2=put it back. */
        rp1.lnkctl_write_calls = 0;
        rp1.fail_lnkctl_write_on_call = 2;
        assert(apple_pcie_prepare(&dev) == -EIO);
        assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        rp1.fail_lnkctl_write_on_call = 0;
        for (int i = 0; i < 2; i++) {
            assert(apple_pcie_prepare(&dev) == 0);
            assert(apple_pcie_suspend(&dev) == 0);
            apple_pcie_complete(&dev);
            assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        }
        /* The functions are probed again after thaw. */
        fn1.lnkctl = 0x0043;
        apple_pcie_pm_state_change(&bridge, &fn0);
        run_queued_work();
        assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
        /* A core-managed link gets its ASPM from the policy, here L1 only. */
        assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042);
        assert(fn1.lnkctl == (managed ? 0x0042 : 0x0043));
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL2) >> 2] == 0x28);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL2) >> 2] == 0x28);
        assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1 && rp1.refs == 1 && ep1.refs == 1);
    }

    /* An ASPM rollback pending from a failed prepare survives such a sleep. */
    RESET_L1SS(false);
    aspm_disabled = true;
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2; /* 1=clear ASPM, 2=prepare restore_aspm fails */
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 4; /* 1=prepare VID, 2=CTL2, 3=CTL1, 4=rollback VID fails */
    assert(apple_pcie_prepare(&dev) == -EIO);
    assert(rp0.lnkctl == 0x0040 && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    fn0.fail_cfg_read_on_call = 0;
    rp0.fail_lnkctl_write_on_call = 0;
    fn1.lnkctl = 0xffff;
    assert(apple_pcie_prepare(&dev) == 0);
    fn1.lnkctl = 0x0040;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Core-managed timing restore failure keeps aspm_sleep_disable armed and retains recovery record! */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 2; /* fail child CTL2 timing write */
    apple_pcie_complete(&dev);
    assert(warn_calls == 1);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(link0.aspm_enabled == PCIE_LINK_STATE_L1);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    /* A policy recheck must NOT enable L1.2 against incomplete timing. */
    pcie_aspm_pm_state_change(&rp0, false);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    /* Subsequent D0 work retries timing restore, clears aspm_sleep_disable, and enables full L1SS. */
    fn0.fail_cfg_write_on_call = 0;
    apple_pcie_pm_state_change(&bridge, &fn0);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL2) >> 2] == 0x28);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* Core-managed link starting with L1SS disabled still installs sleep mask against mid-sleep enable. */
    RESET_L1SS(false);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, PCIE_LINK_STATE_L1, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    assert(!list_empty(&pcie.hib_l1ss) && link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    pcie_aspm_pm_state_change(&rp0, false);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000f0);
    apple_pcie_complete(&dev);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* Core-managed link: pre-existing aspm_disable bits stay disabled after resume. */
    RESET_L1SS(false);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000fe;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000fe;
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES,
                ALL_L1_STATES & ~PCIE_LINK_STATE_L1_2_PCIPM,
                ALL_L1_STATES, PCIE_LINK_STATE_L1_2_PCIPM);
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(link0.aspm_disable == PCIE_LINK_STATE_L1_2_PCIPM);
    assert(link0.aspm_enabled == (ALL_L1_STATES & ~PCIE_LINK_STATE_L1_2_PCIPM));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000fe);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000fe);

    /* A link freed between queueing and running the work item is skipped, not dereferenced. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    rp0.aspm_pcipm_deferred = 1;
    queued_works = 0;
    fn0.current_state = PCI_D0;
    assert(pci_pm_runtime_resume(&fn0.dev) == 0);
    assert(queued_works == 1 && rp0.refs == 2);
    race_pdev = &rp0;
    race_link = &link0;
    aspm_lock_pre_hook = race_free_link_hook;
    run_queued_work();
    assert(rp0.link_state == NULL && rp0.refs == 1 && !aspm_lock.held);
    assert(aspm_lock_pre_hook == NULL);

    /* Removal of the link between unlocked hint and aspm_lock must not be dereferenced. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    race_pdev = &rp0;
    race_link = &link0;
    aspm_lock_pre_hook = race_free_link_hook;
    pcie_aspm_pm_state_change(&rp0, false);
    assert(rp0.link_state == NULL && aspm_lock_pre_hook == NULL && !aspm_lock.held);

    /* Unmanaged D0 transition mid-restore during complete() is caught by post-publish D0 recheck. */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    race_pcie = &pcie;
    race_dev = &fn0;
    cfg_write_hook = race_d0_cfg_write_hook;
    apple_pcie_complete(&dev);
    assert(cfg_write_hook == NULL && fn0.current_state == PCI_D0);
    assert(queued_works == 1);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && !pcie.hib_l1ss_lock.held);

    /* Hotplugging a new L1SS link during the unlocked barrier window re-pins and drains it before clearing L1SS. */
    RESET_L1SS(true);
    list_del(&rp1.bus_list);
    hotplug_root_bus = &root_bus;
    hotplug_rp = &rp1;
    fn0.dev.rpm_inflight_cb = hotplug_during_barrier;
    assert(apple_pcie_prepare(&dev) == 0);
    assert(rp1.dev.rpm_usage == 1 && rp1.dev.rpm_barriers == 1);
    assert(ep1.dev.rpm_usage == 1 && ep1.dev.rpm_barriers == 1);
    assert(rp1.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x00000050);
    assert(ep1.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x00000050);
    apple_pcie_complete(&dev);
    assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
    assert(rp1.dev.rpm_usage == 0 && ep1.dev.rpm_usage == 0);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1 && rp1.refs == 1 && ep1.refs == 1);

    /* R4-1: Double-failed LNKCTL restore during normal complete() retains intended ASPM and recovers on retry. */
    RESET_L1SS(false);
    aspm_disabled = true;
    assert(apple_pcie_prepare(&dev) == 0);
    /* Resume policy kept L1 (0x0042) on rp0 and L0s+L1 (0x0043) on fn1. */
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 2; /* 1=clear, 2=first restore, 3=immediate retry */
    rp0.fail_lnkctl_write_count = 2;
    apple_pcie_complete(&dev);
    /* Both restore attempts failed so rp0 LNKCTL is temporarily cleared, but record is retained and queued. */
    assert(rp0.lnkctl == 0x0040);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 1);
    rp0.fail_lnkctl_write_on_call = 0;
    rp0.fail_lnkctl_write_count = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042 && fn1.lnkctl == 0x0043);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);

    /* R4-2: System resume_noirq / restore_noirq (pci_pm_default_resume_early) wakes deferred unmanaged + core work. */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.current_state = PCI_D3hot;
    assert(apple_pcie_prepare(&dev) == 0);
    apple_pcie_complete(&dev);
    assert(!list_empty(&pcie.hib_l1ss_pending) && queued_works == 0);
    pci_pm_default_resume_early(&fn0);
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* R4-3: D3cold 0xffffffff reads in pci_save_aspm_l1ss_state_locked() must not corrupt valid saved timing. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    pci_save_aspm_l1ss_state(&fn0);
    assert(fn0.saved_l1ss.cap.data[0] == 0x28 && fn0.saved_l1ss.cap.data[1] == 0x000000ff);
    assert(rp0.saved_l1ss.cap.data[0] == 0x28 && rp0.saved_l1ss.cap.data[1] == 0x000000ff);
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0xffffffffu;
    pci_save_aspm_l1ss_state(&fn0);
    assert(fn0.saved_l1ss.cap.data[0] == 0x28 && fn0.saved_l1ss.cap.data[1] == 0x000000ff);
    assert(rp0.saved_l1ss.cap.data[0] == 0x28 && rp0.saved_l1ss.cap.data[1] == 0x000000ff);

    /* R4-4: Core-managed pcie_config_aspm_l1ss() child CTL1 write failure unwinds, re-arms, retains, and retries. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    /* During complete(): driver writes child CTL1(clear), CTL2, CTL1(timing) = 3 writes;
     * core pcie_config_aspm_l1ss() writes child CTL1(disable) = 4, child CTL1(enable) = 5. */
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 5;
    apple_pcie_complete(&dev);
    /* Core unwound parent CTL1, re-armed aspm_sleep_disable, and driver retained record + queued worker. */
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(queued_works == 1);
    fn0.fail_cfg_write_on_call = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0);
    assert(link0.aspm_enabled == ALL_L1_STATES && link0.aspm_hw_l1ss == PCIE_LINK_STATE_L1SS);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1);

    /* R4-5: Stale saved_l1ss restoring ASPM L1.1 when policy permits plain L1 only forces resync reprogramming. */
    RESET_L1SS(false);
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, PCIE_LINK_STATE_L1, PCIE_LINK_STATE_L1, 0);
    rp0.saved_l1ss.cap.data[0] = 0x28;
    rp0.saved_l1ss.cap.data[1] = 0x000000f0 | PCI_L1SS_CTL1_ASPM_L1_1;
    fn0.saved_l1ss.cap.data[0] = 0x28;
    fn0.saved_l1ss.cap.data[1] = 0x000000f0 | PCI_L1SS_CTL1_ASPM_L1_1;
    queued_works = 0;
    atomic_ctx_depth = 1;
    pci_restore_aspm_l1ss_state(&fn0);
    atomic_ctx_depth = 0;
    assert(rp0.aspm_l1ss_resync == 1 && rp0.aspm_pcipm_deferred == 1 && queued_works == 1);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == PCI_L1SS_CTL1_ASPM_L1_1);
    run_queued_work();
    assert(rp0.aspm_l1ss_resync == 0 && rp0.aspm_pcipm_deferred == 0);
    assert(link0.aspm_enabled == PCIE_LINK_STATE_L1 && link0.aspm_hw_l1ss == 0);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);

    /* R5-1: D3hot policy recheck after atomic restore masked PCI-PM must NOT re-enable PCI-PM in D3hot. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    pci_save_aspm_l1ss_state(&fn0);
    fn0.current_state = PCI_D3hot;
    atomic_ctx_depth = 1;
    pci_restore_aspm_l1ss_state(&fn0);
    atomic_ctx_depth = 0;
    assert(rp0.aspm_l1ss_resync == 1 && rp0.aspm_pcipm_deferred == 1);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & APPLE_PCIE_L1SS_PCIPM_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & APPLE_PCIE_L1SS_PCIPM_MASK) == 0);
    /* Policy recheck while fn0 is still in D3hot must keep PCI-PM off and keep aspm_pcipm_deferred armed. */
    pcie_aspm_pm_state_change(&rp0, false);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & APPLE_PCIE_L1SS_PCIPM_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & APPLE_PCIE_L1SS_PCIPM_MASK) == 0);
    assert(rp0.aspm_pcipm_deferred == 1);
    /* Once fn0 enters D0, deferred D0 notification restores PCI-PM L1.1/L1.2 cleanly. */
    queued_works = 0;
    pci_pm_default_resume_early(&fn0);
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    run_queued_work();
    assert(rp0.aspm_pcipm_deferred == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* R5-2: Transient CTL1 error in deferred D0 worker preserves aspm_pcipm_deferred and schedules bounded retry. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    fn0.current_state = PCI_D3hot;
    apple_pcie_complete(&dev);
    assert(list_empty(&pcie.hib_l1ss_pending) && rp0.aspm_pcipm_deferred == 1);
    queued_works = 0;
    pci_pm_default_resume_early(&fn0);
    assert(fn0.current_state == PCI_D0 && queued_works == 1);
    /* Inject transient failure on child CTL1 enable write during deferred D0 worker. */
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 2; /* 1=disable, 2=enable */
    run_queued_work();
    assert(rp0.aspm_l1ss_resync == 1 && rp0.aspm_pcipm_deferred == 1);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert(work_head != NULL && rp0.aspm_retry_count == 1);
    /* Bounded delayed retry recovers automatically once error clears. */
    fn0.fail_cfg_write_on_call = 0;
    run_queued_work();
    assert(rp0.aspm_pcipm_deferred == 0 && rp0.aspm_l1ss_resync == 0);
    assert(link0.aspm_enabled == ALL_L1_STATES && link0.aspm_hw_l1ss == PCIE_LINK_STATE_L1SS);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

    /* R5-3: Core LNKCTL double-failure after pcie_config_aspm_l1ss() succeeded unwinds CTL1 child-first under suppression. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    /* During complete(): driver writes rp0 LNKCTL 2x (clear+restore); core writes rp0 LNKCTL clear (3), restore (4), retry (5). */
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 4;
    rp0.fail_lnkctl_write_count = 2;
    apple_pcie_complete(&dev);
    /* Both CTL1 registers must be unwound to 0 while aspm_sleep_disable is re-armed, and driver retains record. */
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
    assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
    assert(!list_empty(&pcie.hib_l1ss_pending) && queued_works == 1);
    rp0.fail_lnkctl_write_on_call = 0;
    rp0.fail_lnkctl_write_count = 0;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042);

    /* R6-1: Preserve aspm_l1ss_resync across sleep_end() retry when endpoint enters D3hot after LNKCTL failure. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    /* Fail core's parent LNKCTL restore (calls 4, 5, and unwind restore call 7) so rp0 ends at 0x0040. */
    rp0.lnkctl_write_calls = 0;
    rp0.fail_lnkctl_write_on_call = 4;
    rp0.fail_lnkctl_write_count = 4; /* 4=restore, 5=retry, 6=unwind clear, 7=unwind restore */
    apple_pcie_complete(&dev);
    assert(rp0.lnkctl == 0x0040 && rp0.aspm_l1ss_resync == 1);
    assert(!list_empty(&pcie.hib_l1ss_pending) && queued_works == 1);
    /* Endpoint enters D3hot before worker retry; masking PCI-PM leaves state == PCIE_LINK_STATE_L1 == aspm_enabled. */
    rp0.fail_lnkctl_write_on_call = 0;
    rp0.fail_lnkctl_write_count = 0;
    fn0.current_state = PCI_D3hot;
    run_queued_work();
    assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042);
    assert(rp0.aspm_pcipm_deferred == 1 && rp0.aspm_l1ss_resync == 0);
    /* Returning to D0 completes PCI-PM L1.2 enable. */
    queued_works = 0;
    pci_pm_default_resume_early(&fn0);
    assert(queued_works == 1);
    run_queued_work();
    assert(rp0.aspm_pcipm_deferred == 0);
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_PCIPM_L1_2) != 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_PCIPM_L1_2) != 0);

    /* R6-1b: Preserving aspm_l1ss_resync in sleep_end() reconciles hardware even when link->aspm_enabled already equals L1. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM,
                PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1_2_PCIPM, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    rp0.lnkctl = 0x0040;
    fn0.lnkctl = 0x0040;
    rp0.aspm_l1ss_resync = 1;
    fn0.current_state = PCI_D3hot;
    apple_pcie_complete(&dev);
    assert(rp0.lnkctl == 0x0042 && fn0.lnkctl == 0x0042);
    assert(rp0.aspm_pcipm_deferred == 1 && rp0.aspm_l1ss_resync == 0);

    /* Sustained hotplug churn exhausting the 8-pass pin/drain limit returns -EBUSY (not -EAGAIN). */
    {
        struct pci_bus ch_sub[8];
        struct pci_dev ch_rp[8], ch_ep[8];
        RESET_L1SS(false);
        hotplug_root_bus = &root_bus;
        hotplug_chain_next = 0;
        for (int ci = 0; ci < 8; ci++) {
            list_init(&ch_sub[ci].devices);
            INIT_DEV(ch_rp[ci], (u8)(0x10 + ci * 8), 0x150, &ch_sub[ci], true, 0x106b, 0x0000005f, 0x14, 0x0042);
            INIT_DEV(ch_ep[ci], 0x00, 0x160, NULL, false, 0x14e4, 0x0000005f, 0x14, 0x0042);
            ch_rp[ci].bus = &root_bus;
            ch_ep[ci].bus = &ch_sub[ci];
            list_add_tail(&ch_ep[ci].bus_list, &ch_sub[ci].devices);
            ch_ep[ci].dev.rpm_inflight_cb = hotplug_chain_during_barrier;
            hotplug_chain_rps[ci] = &ch_rp[ci];
        }
        fn0.dev.rpm_inflight_cb = hotplug_chain_during_barrier;
        assert(apple_pcie_prepare(&dev) == -EBUSY);
        assert(hotplug_chain_next == 8 && radio_complete_calls == 1);
        assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_rpm));
        assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);
        assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1);
        for (int ci = 0; ci < 8; ci++) {
            assert(ch_rp[ci].dev.rpm_usage == 0 && ch_ep[ci].dev.rpm_usage == 0);
            assert(ch_rp[ci].refs == 1 && ch_ep[ci].refs == 1);
        }
    }

    /*
     * T6050 deep sleep whose wake warm-reset the radio: only function 0
     * answers in ROM until rewake_worker removes the stale functions and
     * rescans. L1SS restore must skip that link cleanly (-ENODEV) without
     * warning (-5) or queueing retry work, keep any sibling port working,
     * handle dark-wake re-suspend cleanly, and clear t6050_retired_fns when
     * the stale functions are removed so later cycles restore L1SS normally.
     */
    for (int managed = 0; managed < 2; managed++) {
        RESET_L1SS(true);
        pcie.hw = t6050_adopt;
        suspend_via_firmware = true;
        memset(&p0, 0, sizeof(p0));
        p0.idx = 0;
        pcie.t6050_port = &p0;
        pcie.t6050_dart = &dummy_dart;
        if (managed)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;

        assert(apple_pcie_prepare(&dev) == 0);
        if (managed) {
            /* centauri_t6050_quiesce() holds ROM out of L0s/L1. */
            link0.aspm_sleep_disable |= PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1;
            link0.aspm_enabled = 0;
        }
        /* Wake warm-reset leaves fn0 in ROM and retires fn1/fn2. */
        pcie.t6050_woke = true;
        pcie.t6050_warm_done = true;
        pcie.t6050_keep_alive = false;
        pcie.t6050_reset_slot = 0;
        pcie.t6050_retired_fns = BIT(1) | BIT(2);
        fn1.lnkctl = 0xffff;
        queued_works = 0;
        apple_pcie_complete(&dev);
        assert(warn_calls == 0);
        assert(queued_works == 0);
        assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
        assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
        assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
        assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
        if (managed)
            assert(link0.aspm_sleep_disable == (PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1));
        /* Sibling port rp1 <-> ep1 still restores L1SS normally. */
        assert(rp1.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
        assert(ep1.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
        assert(rp0.refs == 1 && fn0.refs == 1 && fn1.refs == 1 && rp1.refs == 1 && ep1.refs == 1);
        assert(rp0.dev.rpm_usage == 0 && fn0.dev.rpm_usage == 0 && fn1.dev.rpm_usage == 0);

        /*
         * Dark-wake re-suspend: L1SS is already off (hw_cleared == false).
         * Even if aspm_l1ss_resync is armed on rp0, complete() must return
         * -ENODEV before core ASPM tries to touch retired fn1.
         */
        assert(apple_pcie_prepare(&dev) == 0);
        assert(apple_pcie_suspend(&dev) == 0);
        if (managed)
            rp0.aspm_l1ss_resync = 1;
        fn1.lnkctl_write_calls = 0;
        queued_works = 0;
        apple_pcie_complete(&dev);
        assert(warn_calls == 0 && queued_works == 0);
        assert(fn1.lnkctl_write_calls == 0 && fn1.lnkctl == 0xffff);
        assert(list_empty(&pcie.hib_l1ss) && list_empty(&pcie.hib_l1ss_pending));
        if (managed) {
            assert(rp0.aspm_l1ss_resync == 0);
            assert(link0.aspm_sleep_disable == (PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1));
        }

        /*
         * Removing the stale functions clears t6050_retired_fns so a later
         * cycle on the freshly rescanned device restores L1SS even without
         * PM_SUSPEND_PREPARE clearing t6050_woke/t6050_warm_done.
         */
        assert(apple_pcie_hib_l1ss_pci_notify(&pcie.hib_l1ss_pci_nb,
                                              BUS_NOTIFY_DEL_DEVICE, &fn1.dev) == NOTIFY_DONE);
        assert(pcie.t6050_retired_fns == BIT(2));
        assert(apple_pcie_hib_l1ss_pci_notify(&pcie.hib_l1ss_pci_nb,
                                              BUS_NOTIFY_DEL_DEVICE, &fn0.dev) == NOTIFY_DONE);
        assert(pcie.t6050_retired_fns == 0);

        /* Freshly rescanned device with L1SS active restores normally. */
        rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
        fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000ff;
        fn1.lnkctl = 0x0043;
        if (managed) {
            link0.aspm_sleep_disable = 0;
            link0.aspm_enabled = ALL_L1_STATES;
            link0.aspm_hw_l1ss = PCIE_LINK_STATE_L1SS;
        }
        assert(apple_pcie_prepare(&dev) == 0);
        apple_pcie_complete(&dev);
        assert(warn_calls == 0);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        if (managed)
            assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);

        /* Keep-alive sleep does NOT skip restore and still catches a real -EIO. */
        pcie.t6050_keep_alive = true;
        pcie.t6050_warm_done = false;
        assert(apple_pcie_prepare(&dev) == 0);
        fn1.lnkctl = 0xffff;
        apple_pcie_complete(&dev);
        assert(warn_calls == 1 && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        fn1.lnkctl = 0x0043;
        run_queued_work();
        assert(list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    }

    /* R8-01: Standard-header validation via real pci_save_state() accepts SR-IOV VFs (saved_cfg[0] == U32_MAX). */
    RESET_L1SS(false);
    {
        struct pci_dev vf;

        INIT_DEV(vf, 0x08, 0, NULL, false, 0x443314e4, 0, 0, 0x0040);
        vf.is_virtfn = true;
        vf.cfg[0] = U32_MAX; /* Per SR-IOV spec, VF Vendor/Device ID read as all ones. */
        assert(pci_save_state(&vf) == 0);
        assert(vf.state_saved && vf.saved_state_valid);
        /* Non-VF with all-ones VID/DID must still be rejected. */
        vf.is_virtfn = false;
        assert(pci_save_state(&vf) == -EIO);
        /* VF with invalid PCI_COMMAND (0xffff) or mismatched hdr_type must still be rejected. */
        vf.is_virtfn = true;
        vf.cfg[1] = 0x0000ffff;
        assert(pci_save_state(&vf) == -EIO);
        vf.cfg[1] = 0x0007;
        vf.cfg[3] = 0x00010000; /* hdr_type 1 != cached 0 */
        assert(pci_save_state(&vf) == -EIO);
    }

    /* R8-08 / R9-10: Root Port (LTR mechanism, NO LTR latency cap) DEVCTL2-only write failure recovers L1.2 even when endpoint is untouched. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    rp0.ltr_path = true;
    rp0.ltr_cap = 0; /* Root Port has no max-latency extended capability. */
    fn0.ltr_path = true;
    fn0.ltr_cap = 0x180;
    fn0.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] = 0x10031003;
    assert(pci_save_state(&rp0) == 0 && pci_save_state(&fn0) == 0);
    assert(rp0.ltr_saved == 0 && fn0.ltr_saved == 1);
    assert(fn0.saved_ltr.cap.data[0] == 0x10031003);
    /* Mark endpoint untouched (no prior restore history) and clear L1.2 in HW. */
    fn0.devctl2_restored = 0;
    fn0.ltr_restored = 0;
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
    link0.aspm_enabled &= ~PCIE_LINK_STATE_L1_2;
    /* Inject single DEVCTL2 write failure on Root Port restore. */
    rp0.devctl2 = 0;
    rp0.devctl2_write_calls = 0;
    rp0.fail_devctl2_write_on_call = 1;
    queued_works = 0;
    pci_restore_state(&rp0);
    assert(rp0.ltr_devctl2_restore_pending == 1 && rp0.ltr_lat_restore_pending == 0);
    assert(rp0.ltr_restore_failed == 1 && fn0.ltr_restore_failed == 0);
    assert(link0.aspm_l1_2_ltr_pending == 1 && link0.aspm_l1_2_restore_failed == 1);
    assert(rp0.devctl2_restored == 0 && !pci_l1ss_ltr_ready(&rp0, &fn0));
    assert(queued_works == 1);
    /* Ordinary save on Root Port MUST SUCCEED and preserve desired LTR_EN despite ltr_saved == 0! */
    assert(pci_save_state(&rp0) == 0);
    assert((((u16 *)&rp0.saved_exp.cap.data[0])[4] & PCI_EXP_DEVCTL2_LTR_EN) != 0);
    /* pci_bridge_reconfigure_ltr() must delegate through pending restore and propagate error. */
    rp0.devctl2_write_calls = 0;
    rp0.fail_devctl2_write_on_call = 1;
    assert(pci_bridge_reconfigure_ltr(&fn0) == -EIO);
    assert(rp0.ltr_devctl2_restore_pending == 1 && (rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
    /* R9-11: Failing upstream pci_bridge_reconfigure_ltr() blocks pci_configure_ltr() on hot-added child. */
    fn1.devctl2 = 0;
    fn1.ltr_path = false;
    rp0.devctl2_write_calls = 0;
    rp0.fail_devctl2_write_on_call = 1;
    pci_configure_ltr(&fn1);
    assert(!fn1.ltr_path && (fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
    /* Once error clears, deferred ASPM worker retries Root Port DEVCTL2 and restores BOTH LTR_EN AND hardware ASPM L1.2. */
    rp0.fail_devctl2_write_on_call = 0;
    run_queued_work();
    assert(rp0.ltr_devctl2_restore_pending == 0 && rp0.devctl2_restored == 1);
    assert((rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0 && pci_l1ss_ltr_ready(&rp0, &fn0));
    assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2) != 0);
    assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2) != 0);
    assert((link0.aspm_enabled & PCIE_LINK_STATE_L1_2) != 0);
    assert(link0.aspm_l1_2_ltr_pending == 0 && link0.aspm_l1_2_restore_failed == 0);
    assert(rp0.ltr_restore_failed == 0 && rp0.l1ss_restore_failed == 0 && fn0.l1ss_restore_failed == 0);

    /* R8-08b: Endpoint with LTR max-latency cap: failing latency write masks DEVCTL2.LTR_EN and recovers latency-first. */
    fn0.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] = 0;
    fn0.devctl2 = 0;
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 1; /* Fail PCI_LTR_MAX_SNOOP_LAT write */
    pci_restore_state(&fn0);
    assert(fn0.ltr_lat_restore_pending == 1 && fn0.ltr_devctl2_restore_pending == 1);
    assert((fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0 && !pci_l1ss_ltr_ready(&rp0, &fn0));
    /* Ordinary save must preserve trusted saved latency and desired LTR_EN. */
    assert(pci_save_state(&fn0) == 0);
    assert(fn0.saved_ltr.cap.data[0] == 0x10031003);
    assert((((u16 *)&fn0.saved_exp.cap.data[0])[4] & PCI_EXP_DEVCTL2_LTR_EN) != 0);
    fn0.fail_cfg_write_on_call = 0;
    run_queued_work();
    assert(fn0.ltr_lat_restore_pending == 0 && fn0.ltr_devctl2_restore_pending == 0);
    assert(fn0.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] == 0x10031003);
    assert((fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0 && pci_l1ss_ltr_ready(&rp0, &fn0));

    /* R9-11: Multifunction LTR restore failure on function 1 (without L1SS) recovers in BOTH managed and unmanaged modes. */
    for (int um = 0; um < 2; um++) {
        RESET_L1SS(false);
        if (!um)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;
        rp0.ltr_path = true;
        fn1.l1ss = 0;
        fn1.ltr_path = true;
        fn1.ltr_cap = 0x180;
        fn1.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] = 0x20042004;
        assert(pci_save_state(&fn1) == 0 && fn1.ltr_saved == 1);
        fn1.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] = 0;
        fn1.devctl2 = 0;
        fn1.cfg_write_calls = 0;
        fn1.fail_cfg_write_on_call = 1;
        pci_restore_state(&fn1);
        assert(fn1.ltr_lat_restore_pending == 1 && fn1.ltr_devctl2_restore_pending == 1);
        assert((fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
        assert(rp0.aspm_pm_work.work.pending);
        fn1.fail_cfg_write_on_call = 0;
        run_queued_work();
        assert(fn1.ltr_lat_restore_pending == 0 && fn1.ltr_devctl2_restore_pending == 0);
        assert(fn1.cfg[(0x180 + PCI_LTR_MAX_SNOOP_LAT) >> 2] == 0x20042004);
        assert((fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0);
    }

    /* R10-16 (R10-19 #8): Persistent upstream LTR failure keeps fn1 DEVCTL2 masked & pending in BOTH managed and unmanaged modes; pci_configure_ltr() verifies readback before publishing ltr_path! */
    for (int um = 0; um < 2; um++) {
        RESET_L1SS(false);
        if (!um)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;
        rp0.ltr_path = true;
        rp0.ltr_cap = 0;
        fn1.l1ss = 0;
        fn1.ltr_path = true;
        fn1.ltr_cap = 0;
        assert(pci_save_state(&rp0) == 0 && pci_save_state(&fn1) == 0);
        /* Fail RP DEVCTL2 restore persistently so upstream LTR stays disabled. */
        rp0.devctl2 = 0;
        rp0.fail_devctl2_write_always = true;
        pci_restore_state(&rp0);
        assert(rp0.ltr_devctl2_restore_pending == 1 && (rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
        /* Restore fn1 while upstream RP LTR is down -> fn1 MUST mask LTR_EN and stay pending! */
        fn1.devctl2 = 0;
        pci_restore_state(&fn1);
        assert(fn1.ltr_devctl2_restore_pending == 1 && (fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
        /* Deferred retry runs while RP STILL fails -> fn1 MUST NOT regain LTR_EN! */
        run_queued_work();
        assert(rp0.ltr_devctl2_restore_pending == 1 && (rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
        assert(fn1.ltr_devctl2_restore_pending == 1 && (fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) == 0);
        /* Once RP recovers, BOTH RP and fn1 restore DEVCTL2.LTR_EN cleanly! */
        rp0.fail_devctl2_write_always = false;
        run_queued_work();
        assert(rp0.ltr_devctl2_restore_pending == 0 && (rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0);
        assert(fn1.ltr_devctl2_restore_pending == 0 && (fn1.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0);
    }
    /* F5: child-only restore after link-down, with no pending parent restore. */
    for (int mode = 0; mode < 4; mode++) {
        bool unmanaged = mode & 1, failed_readback = mode & 2;

        RESET_L1SS(false);
        list_del(&fn1.bus_list);
        if (!unmanaged)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;
        assert(pci_save_state(&fn0) == 0);
        rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
        fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
        rp0.devctl2 = fn0.devctl2 = 0;
        assert(!rp0.ltr_devctl2_restore_pending);
        if (failed_readback)
            rp0.devctl2_sticky_zero = true;
        else
            rp0.fail_devctl2_write_on_call = 1;
        pci_restore_state(&fn0);
        assert(rp0.devctl2_write_calls == 1 && !rp0.ltr_devctl2_restore_pending);
        assert(fn0.ltr_devctl2_restore_pending && !(fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN));
        assert(rp0.aspm_pm_work.work.pending);
        rp0.devctl2_sticky_zero = false;
        run_queued_work();
        assert(rp0.devctl2_write_calls == 2 && pci_l1ss_ltr_ready(&rp0, &fn0));
        assert(!fn0.ltr_devctl2_restore_pending && fn0.devctl2_restored);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
    }
    /* An NVMe reset_done save must retain both temporarily suppressed L1.2 enables. */
    for (int miss = 3; miss <= 5; miss += 2) {
        RESET_L1SS(false);
        list_del(&fn1.bus_list);
        aspm_disabled = true;
        assert(pci_save_state(&fn0) == 0);
        pcie_aspm_reset_begin(&fn0);
        rp0.devctl2 = fn0.devctl2 = 0;
        /* Miss either the bridge write verification or the final live L1.2 check. */
        rp0.fail_devctl2_read_on_call = rp0.devctl2_read_calls + miss;
        pci_restore_state(&fn0);
        assert(rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN);
        if (miss == 3)
            assert(fn0.ltr_devctl2_restore_pending && !(fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN));
        else
            assert(!fn0.ltr_devctl2_restore_pending && (fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN));
        assert(rp0.l1ss_unmanaged_restore_pending && !rp0.aspm_pm_work.work.pending);
        assert(!(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2));
        assert(!(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2));
        assert(pci_save_state(&fn0) == 0);
        assert(rp0.saved_l1ss.cap.data[1] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(fn0.saved_l1ss.cap.data[1] & PCI_L1SS_CTL1_ASPM_L1_2);
        pcie_aspm_reset_end(&fn0);
        assert(rp0.aspm_pm_work.work.pending);
        run_queued_work();
        assert(pci_l1ss_ltr_ready(&rp0, &fn0) && !rp0.l1ss_unmanaged_restore_pending);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
    }

    /* Unmanaged multifunction work retries a failed verification only for saved L1.2. */
    for (int want = 0; want <= 1; want++) {
        RESET_L1SS(false);
        aspm_disabled = true;
        fn0.multifunction = true;
        if (!want) {
            rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
            fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] &= ~PCI_L1SS_CTL1_ASPM_L1_2;
        }
        assert(pci_save_state(&fn0) == 0);
        pci_restore_aspm_l1ss_state(&fn0);
        assert(rp0.aspm_pm_work.work.pending);
        rp0.fail_devctl2_read_on_call = rp0.devctl2_read_calls + 1;
        run_queued_work();
        assert(!(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2));
        assert(rp0.aspm_pm_work.work.pending == want && rp0.aspm_retry_count == want);
        if (want) {
            run_queued_work();
            assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
            assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
        }
        assert(!rp0.l1ss_unmanaged_restore_pending && !rp0.aspm_pm_work.work.pending);
    }

    /* Successful restore followed by a single failed live verification in managed work. */
    for (int multi = 0; multi <= 1; multi++) {
        RESET_L1SS(false);
        if (multi)
            fn0.multifunction = true;
        else
            list_del(&fn1.bus_list);
        ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        assert(pci_save_state(&fn0) == 0);
        pcie_aspm_reset_begin(&fn0);
        rp0.devctl2 = fn0.devctl2 = 0;
        pci_restore_state(&fn0);
        assert(pci_l1ss_ltr_ready(&rp0, &fn0));
        assert(fn0.l1ss_timing_failed == multi && rp0.l1ss_timing_failed == multi);
        pcie_aspm_reset_end(&fn0);
        assert(rp0.aspm_pm_work.work.pending);
        rp0.fail_devctl2_read_on_call = rp0.devctl2_read_calls + 1;
        run_queued_work();
        assert(!fn0.l1ss_timing_failed && !rp0.l1ss_timing_failed);
        assert(link0.aspm_l1_2_ltr_pending == multi);
        assert(!(link0.aspm_enabled & PCIE_LINK_STATE_L1_2));
        assert(!(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2));
        assert(!(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2));
        assert(rp0.aspm_pm_work.work.pending && rp0.aspm_retry_count == 1);
        run_queued_work();
        assert(!rp0.aspm_pm_work.work.pending && !rp0.aspm_retry_count);
        assert(link0.aspm_enabled & PCIE_LINK_STATE_L1_2);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(!link0.aspm_l1_2_ltr_pending && !link0.aspm_l1_2_restore_failed);
        assert(!fn0.l1ss_restore_failed && !rp0.l1ss_restore_failed);
        assert(rp0.saved_l1ss.cap.data[1] & PCI_L1SS_CTL1_ASPM_L1_2);
        assert(fn0.saved_l1ss.cap.data[1] & PCI_L1SS_CTL1_ASPM_L1_2);
    }

    /* Firmware-owned LTR must remain untouched, even on deferred retry. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    bridge.native_ltr = false;
    assert(pci_save_state(&fn0) == 0);
    rp0.devctl2 = fn0.devctl2 = 0;
    pci_restore_state(&fn0);
    run_queued_work();
    assert(!rp0.devctl2_write_calls && fn0.ltr_devctl2_restore_pending);
    assert(!(fn0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN));
    /* pci_configure_ltr() on Root Port MUST NOT publish ltr_path when DEVCTL2 write fails or readback stays 0! */
    RESET_L1SS(false);
    rp0.ltr_path = false;
    rp0.devctl2 = 0;
    rp0.fail_devctl2_write_always = true;
    pci_configure_ltr(&rp0);
    assert(!rp0.ltr_path);
    rp0.fail_devctl2_write_always = false;
    rp0.devctl2_sticky_zero = true;
    pci_configure_ltr(&rp0);
    assert(!rp0.ltr_path);
    rp0.devctl2_sticky_zero = false;
    pci_configure_ltr(&rp0);
    assert(rp0.ltr_path && (rp0.devctl2 & PCI_EXP_DEVCTL2_LTR_EN) != 0);

    /* R8-06 / R9-13: Real aspm_calc_l12_info() failure arms cleanup; DT teardown verifies CTL1 enables actually cleared before committing baseline. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, PCIE_LINK_STATE_L1, PCIE_LINK_STATE_L1, PCIE_LINK_STATE_L1, 0);
    dt_populated = true;
    fn0.ltr_path = true;
    rp0.dt_no_l1ss = true;
    rp0.l1ss_timing_saved = 0;
    fn0.l1ss_timing_saved = 0;
    rp0.cfg[(0x150 + PCI_L1SS_CAP) >> 2] = PCI_L1SS_CAP_L1_PM_SS | PCI_L1SS_CAP_ASPM_L1_2 | PCI_L1SS_CAP_PCIPM_L1_2;
    fn0.cfg[(0x160 + PCI_L1SS_CAP) >> 2] = PCI_L1SS_CAP_L1_PM_SS | PCI_L1SS_CAP_ASPM_L1_2 | PCI_L1SS_CAP_PCIPM_L1_2;
    /* Asymmetric firmware enable on parent only must still trigger DT teardown. */
    rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] = 0x000000f0 | PCI_L1SS_CTL1_ASPM_L1_1;
    fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] = 0x000000f0;
    /* Fail read 3 on fn0 (inside real aspm_calc_l12_info after CAP and CTL1 reads in aspm_l1ss_init). */
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 3;
    {
        bool fw_l1ss_en = false;
        int init_err = aspm_l1ss_init(&link0, true, &fw_l1ss_en);

        fn0.fail_cfg_read_on_call = 0;
        assert(init_err == -EIO && fw_l1ss_en);
        assert(link0.aspm_l1ss_cleanup_pending == 1 && link0.aspm_l1ss_timing_failed == 1);
        assert(rp0.l1ss_timing_failed == 1 && fn0.l1ss_timing_failed == 1);
        /* Without DT teardown, pci_save_state() fails because no timing snapshot exists. */
        assert(pci_save_state(&fn0) == -EIO);
        /* R9-13: If parent CTL1 enable bit fails to clear in HW, teardown MUST reject commit and retain cleanup_pending. */
        rp0.ctl1_sticky_mask = PCI_L1SS_CTL1_ASPM_L1_1;
        assert(pcie_aspm_override_default_link_state(&link0, true, init_err, fw_l1ss_en) == -EIO);
        assert(link0.aspm_l1ss_cleanup_pending == 1 && link0.aspm_l1ss_timing_failed == 1);
        assert(rp0.l1ss_timing_saved == 0 && fn0.l1ss_timing_saved == 0);
        assert(rp0.aspm_l1ss_resync == 1);
        /* Once HW clears cleanly, DT teardown verifies CTL1==0, commits disabled baseline, and clears timing_failed. */
        rp0.ctl1_sticky_mask = 0;
        assert(pcie_aspm_override_default_link_state(&link0, true, init_err, fw_l1ss_en) == 0);
        assert(link0.aspm_l1ss_cleanup_pending == 0 && link0.aspm_l1ss_timing_failed == 0);
        assert(rp0.l1ss_timing_failed == 0 && fn0.l1ss_timing_failed == 0);
        assert(rp0.l1ss_timing_saved == 1 && fn0.l1ss_timing_saved == 1);
        assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
        assert(pci_save_state(&fn0) == 0);
    }

    /* R8-07 / R9-08: Managed AND unmanaged sleep-end snapshot failure on fn1 suppresses HW child-first AND preserves entire pre-snapshot intact. */
    for (int um = 0; um < 2; um++) {
        u32 pre_rp_l1ss[2], pre_fn0_l1ss[2];
        u32 pre_rp_exp[7], pre_fn0_exp[7], pre_fn1_exp[7];

        RESET_L1SS(false);
        if (!um)
            ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        else
            aspm_disabled = true;
        assert(apple_pcie_prepare(&dev) == 0);
        /* Distinct sentinel values in saved snapshots after prepare (L1SS off = 0xf0, LNKCTL preserved). */
        ((u16 *)&rp0.saved_exp.cap.data[0])[1] = 0x0040;
        ((u16 *)&fn0.saved_exp.cap.data[0])[1] = 0x0040;
        ((u16 *)&fn1.saved_exp.cap.data[0])[1] = 0x0040;
        memcpy(pre_rp_l1ss, rp0.saved_l1ss.cap.data, sizeof(pre_rp_l1ss));
        memcpy(pre_fn0_l1ss, fn0.saved_l1ss.cap.data, sizeof(pre_fn0_l1ss));
        memcpy(pre_rp_exp, rp0.saved_exp.cap.data, sizeof(pre_rp_exp));
        memcpy(pre_fn0_exp, fn0.saved_exp.cap.data, sizeof(pre_fn0_exp));
        memcpy(pre_fn1_exp, fn1.saved_exp.cap.data, sizeof(pre_fn1_exp));
        /*
         * Fail fn1's LNKCTL read strictly during the final atomic snapshot:
         * - Managed: driver(1), core disable(2), core enable(3), snapshot(4) -> fail call 4!
         * - Unmanaged: driver(1), snapshot(2) -> fail call 2!
         */
        fn1.lnkctl_read_calls = 0;
        fn1.fail_lnkctl_read_on_call = um ? 2 : 4;
        queued_works = 0;
        apple_pcie_complete(&dev);
        /* Immediate child-first hardware suppression across LNKCTL and L1SS! */
        assert((rp0.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0);
        assert((fn0.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0);
        assert((fn1.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0);
        assert((rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
        assert((fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] & PCI_L1SS_CTL1_L1SS_MASK) == 0);
        /* Previous coherent snapshots (L1SS + ALL functions' LNKCTL) MUST remain completely untouched! */
        assert(memcmp(pre_rp_l1ss, rp0.saved_l1ss.cap.data, sizeof(pre_rp_l1ss)) == 0);
        assert(memcmp(pre_fn0_l1ss, fn0.saved_l1ss.cap.data, sizeof(pre_fn0_l1ss)) == 0);
        assert(memcmp(pre_rp_exp, rp0.saved_exp.cap.data, sizeof(pre_rp_exp)) == 0);
        assert(memcmp(pre_fn0_exp, fn0.saved_exp.cap.data, sizeof(pre_fn0_exp)) == 0);
        assert(memcmp(pre_fn1_exp, fn1.saved_exp.cap.data, sizeof(pre_fn1_exp)) == 0);
        if (!um) {
            assert(link0.aspm_enabled == 0 && link0.aspm_hw_l1ss == 0);
            assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);
            assert(!rp0.aspm_pm_work.work.pending); /* Core work MUST NOT be scheduled on sleep_end failure! */
        }
        assert(!list_empty(&pcie.hib_l1ss_pending) && atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
        assert(pcie.hib_l1ss_work.work.pending); /* Apple owns the delayed retry! */
        if (um) {
            /* R10-15: Mutate an unrelated LNKCTL bit (0x0080) while ASPMC is 0; retry must merge intended ASPMC (RP=2, fn0=2, fn1=3) with fresh unrelated bits! */
            rp0.lnkctl = 0x00c0;
            fn0.lnkctl = 0x00c0;
            fn1.lnkctl = 0x00c0;
        }
        fn1.fail_lnkctl_read_on_call = 0;
        run_queued_work();
        assert(list_empty(&pcie.hib_l1ss_pending));
        if (!um) {
            assert(link0.aspm_sleep_disable == 0 && link0.aspm_enabled == ALL_L1_STATES);
        } else {
            /* R10-15 / R10-19 #7: Verify BOTH live AND saved ASPMC values (RP=0x2, fn0=0x2, fn1=0x3) plus preserved unrelated bit 0x00c0! */
            assert((rp0.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0x2 && rp0.lnkctl == 0x00c2);
            assert((fn0.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0x2 && fn0.lnkctl == 0x00c2);
            assert((fn1.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0x3 && fn1.lnkctl == 0x00c3);
            assert((((u16 *)&rp0.saved_exp.cap.data[0])[1] & PCI_EXP_LNKCTL_ASPMC) == 0x2);
            assert((((u16 *)&fn0.saved_exp.cap.data[0])[1] & PCI_EXP_LNKCTL_ASPMC) == 0x2);
            assert((((u16 *)&fn1.saved_exp.cap.data[0])[1] & PCI_EXP_LNKCTL_ASPMC) == 0x3);
        }
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
        assert(fn0.cfg[(0x160 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    }

    /* R8-04 / R8-05 / R9-07: Recovery failure isolation, overlapping recovery+ordinary reset, and link replacement generation isolation. */
    RESET_L1SS(false);
    ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
    assert(apple_pcie_prepare(&dev) == 0);
    {
        u32 g1 = 0, lg1 = 0, g2 = 0, lg2 = 0, g3 = 0, lg3 = 0, g_old = 0, lg_old = 0;

        pcie_aspm_recovery_begin(&rp0, &g1, &lg1);
        /* R8-05: While reset guard is active, pcie_aspm_pm_state_change() MUST NOT acquire pci_bus_sem. */
        pci_bus_sem_acquires = 0;
        pcie_aspm_pm_state_change(&rp0, false);
        assert(pci_bus_sem_acquires == 0 && rp0.l1ss_reset_deferred == 1);

        /* Overlapping recovery g2 fails; older g1 finishing with recovered=true MUST NOT clear l1ss_recovery_failed! */
        pcie_aspm_recovery_begin(&rp0, &g2, &lg2);
        pcie_aspm_recovery_end(&rp0, false, g2, lg2);
        pcie_aspm_recovery_end(&rp0, true, g1, lg1);
        assert(rp0.l1ss_reset_count == 0 && rp0.l1ss_recovery_failed == 1);

        /* Apple complete() sees l1ss_recovery_failed: must NOT touch hardware and must NOT spin retries. */
        rp0.cfg_write_calls = 0;
        fn0.cfg_write_calls = 0;
        queued_works = 0;
        apple_pcie_complete(&dev);
        assert(rp0.cfg_write_calls == 0 && fn0.cfg_write_calls == 0);
        assert(!list_empty(&pcie.hib_l1ss_pending) && !pcie.hib_l1ss_work.work.pending);
        assert(link0.aspm_sleep_disable == PCIE_LINK_STATE_L1SS);

        /* R9-07 #1: Newer recovery g3 overlaps an ordinary reset and succeeds FIRST; ordinary reset finishes LAST and reconciles cleanly. */
        pcie_aspm_recovery_begin(&rp0, &g3, &lg3);
        pcie_aspm_reset_begin(&rp0);
        pcie_aspm_recovery_end(&rp0, true, g3, lg3);
        assert(rp0.l1ss_reset_count == 1 && rp0.l1ss_recovery_failed == 0);
        assert(!pcie.hib_l1ss_work.work.pending); /* Still held until ordinary reset finishes! */
        pcie_aspm_reset_end(&rp0);
        assert(rp0.l1ss_reset_count == 0 && rp0.l1ss_recovery_failed == 0 && pcie.hib_l1ss_work.work.pending);
        run_queued_work();
        assert(list_empty(&pcie.hib_l1ss_pending) && link0.aspm_sleep_disable == 0);
        assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);

        /* R9-07 #2: Old-generation recovery failure after canonical fn0 replacement MUST NOT poison the replacement link! */
        {
            struct pci_dev fn0_new;
            struct pcie_link_state *new_link;

            INIT_DEV(fn0_new, 0x00, 0x160, NULL, false, 0x14e4, 0x000000ff, 0x28, 0x0042);
            fn0_new.bus = &sub0_bus;
            pcie_aspm_recovery_begin(&rp0, &g_old, &lg_old);
            /* Remove old fn0 (retires link0 -> bumps l1ss_link_gen) and attach replacement fn0_new. */
            down_read(&pci_bus_sem);
            /* Allocate heap link so free_link_state()'s kfree() is valid under ASan! */
            list_del(&link0.sibling);
            rp0.link_state = NULL;
            up_read(&pci_bus_sem);
            pcie_aspm_exit_link_state(&fn0);
            list_del(&fn0.bus_list);
            list_add(&fn0_new.bus_list, &sub0_bus.devices);
            down_read(&pci_bus_sem);
            mutex_lock(&aspm_lock);
            new_link = alloc_pcie_link_state(&rp0);
            mutex_unlock(&aspm_lock);
            up_read(&pci_bus_sem);
            assert(new_link && rp0.l1ss_link_gen != lg_old);
            /* Obsolete recovery fails on old generation -> replacement link MUST NOT be poisoned! */
            pcie_aspm_recovery_end(&rp0, false, g_old, lg_old);
            assert(rp0.l1ss_reset_count == 0 && rp0.l1ss_recovery_failed == 0);
            /* Clean up heap link before next test. */
            pcie_aspm_exit_link_state(&fn0_new);
            list_del(&fn0_new.bus_list);
        }

        /* R9-07 #3: Unmanaged sibling fn1 scan MUST preserve physical-link generation and recovery-failed latch. */
        RESET_L1SS(false);
        aspm_support_enabled = false;
        rp0.l1ss_canon_child = &fn0;
        rp0.l1ss_link_gen = 42;
        pcie_aspm_recovery_mark_failed(&rp0);
        assert(rp0.l1ss_recovery_failed == 1);
        pcie_aspm_init_link_state(&rp0);
        assert(rp0.l1ss_link_gen == 42 && rp0.l1ss_recovery_failed == 1);
        aspm_support_enabled = true;
    }

    /* R9-05 / R10-09 (R10-19 #5): Missing function 0 removal safety with surviving function 1, pending ASPM work, AND surviving ASPM sysfs readers/writers! */
    {
        struct pcie_link_state *dyn_link;
        struct attribute attr = { .mode = 0644 };
        char buf[64];
        bool link_freed;

        RESET_L1SS(false);
        down_read(&pci_bus_sem);
        mutex_lock(&aspm_lock);
        dyn_link = alloc_pcie_link_state(&rp0);
        assert(dyn_link && dyn_link->downstream == &fn0);
        dyn_link->aspm_support = ALL_L1_STATES;
        dyn_link->aspm_capable = ALL_L1_STATES;
        dyn_link->aspm_default = ALL_L1_STATES;
        dyn_link->aspm_enabled = ALL_L1_STATES;
        dyn_link->clkpm_capable = 1;
        dyn_link->clkpm_enabled = 1;
        mutex_unlock(&aspm_lock);
        up_read(&pci_bus_sem);

        /* Before fn0 removal, fn1 sysfs accessors see live link state cleanly (n=0 clkpm, n=2 L1). */
        assert(pcie_aspm_enabled(&fn1));
        assert(aspm_attr_show_common(&fn1.dev, NULL, buf, PCIE_LINK_STATE_L1) > 0 && buf[0] == '1');
        assert(clkpm_show(&fn1.dev, NULL, buf) > 0 && buf[0] == '1');
        assert(aspm_ctrl_attrs_are_visible(&fn1.dev.kobj, &attr, 0) == 0644);
        assert(aspm_ctrl_attrs_are_visible(&fn1.dev.kobj, &attr, 2) == 0644);

        /* Queue deferred ASPM work, then atomically retire link and remove fn0 while fn1 survives. */
        rp0.aspm_pcipm_deferred = 1;
        pcie_aspm_pm_state_change_deferred(&rp0);
        assert(rp0.aspm_pm_work.work.pending);
        down_read(&pci_bus_sem);
        link_freed = pcie_aspm_exit_link_state_locked(&fn0);
        list_del(&fn0.bus_list);
        up_read(&pci_bus_sem);
        assert(link_freed && rp0.link_state == NULL);
        /* Refresh surviving fn1 sysfs visibility OUTSIDE pci_bus_sem and aspm_lock! */
        fn1.dev.sysfs_updates = 0;
        pcie_aspm_refresh_sysfs_visibility(&rp0);
        assert(fn1.dev.sysfs_updates == 1);
        /* R10-09: Surviving fn1 ASPM/CLKPM sysfs show/store/visible/enabled MUST return -ENODEV / 0 / false without NULL deref! */
        assert(!pcie_aspm_enabled(&fn1));
        assert(aspm_attr_show_common(&fn1.dev, NULL, buf, PCIE_LINK_STATE_L1) == -ENODEV);
        assert(aspm_attr_store_common(&fn1.dev, NULL, "1", 1, PCIE_LINK_STATE_L1) == -ENODEV);
        assert(clkpm_show(&fn1.dev, NULL, buf) == -ENODEV);
        assert(clkpm_store(&fn1.dev, NULL, "1", 1) == -ENODEV);
        assert(aspm_ctrl_attrs_are_visible(&fn1.dev.kobj, &attr, 0) == 0);
        assert(aspm_ctrl_attrs_are_visible(&fn1.dev.kobj, &attr, 2) == 0);
        /* Pending ASPM worker runs with surviving fn1 and absent fn0 -> ZERO NULL deref! */
        run_queued_work();
        /* alloc_pcie_link_state() MUST refuse allocation when only fn1 remains (no fn0)! */
        down_read(&pci_bus_sem);
        mutex_lock(&aspm_lock);
        assert(alloc_pcie_link_state(&rp0) == NULL);
        mutex_unlock(&aspm_lock);
        up_read(&pci_bus_sem);
        /* Even if pcie_aspm_check_latency() is invoked on fn1 when fn0 vanished from bus->devices, it safely skips! */
        ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        pcie_aspm_check_latency(&fn1);
        assert(link0.aspm_capable == ALL_L1_STATES);
    }

    /* R10-18: Driver-originated failure suppression is independent from AER l1ss_recovery_failed and clears cleanly on driver reinit! */
    {
        u32 rg = 0, rlg = 0;

        RESET_L1SS(false);
        ATTACH_LINK(link0, &rp0, &fn0, ALL_L1_STATES, ALL_L1_STATES, ALL_L1_STATES, 0);
        assert(apple_pcie_prepare(&dev) == 0);
        pcie_aspm_reset_begin(&fn0);
        pcie_aspm_driver_mark_failed(&fn0);
        pcie_aspm_reset_end(&fn0);
        assert(rp0.l1ss_driver_failed == 1 && rp0.l1ss_recovery_failed == 0);
        /* Apple complete() sees driver-originated block and does NOT touch HW or spin! */
        rp0.cfg_write_calls = 0;
        fn0.cfg_write_calls = 0;
        apple_pcie_complete(&dev);
        assert(rp0.cfg_write_calls == 0 && fn0.cfg_write_calls == 0);
        assert(!list_empty(&pcie.hib_l1ss_pending) && !pcie.hib_l1ss_work.work.pending);
        /* Successful subsequent driver reset clears ONLY driver suppression and wakes reconciliation + Apple worker! */
        pcie_aspm_reset_begin(&fn0);
        pcie_aspm_driver_clear_failed(&fn0);
        pcie_aspm_reset_end(&fn0);
        assert(rp0.l1ss_driver_failed == 0 && pcie.hib_l1ss_work.work.pending);
        run_queued_work();
        assert(list_empty(&pcie.hib_l1ss_pending) && link0.aspm_enabled == ALL_L1_STATES);

        /* With an active AER l1ss_recovery_failed, driver_clear_failed() MUST NOT clear AER failure or wake work! */
        pcie_aspm_recovery_begin(&rp0, &rg, &rlg);
        pcie_aspm_recovery_end(&rp0, false, rg, rlg);
        assert(rp0.l1ss_recovery_failed == 1);
        pcie_aspm_reset_begin(&fn0);
        pcie_aspm_driver_mark_failed(&fn0);
        pcie_aspm_driver_clear_failed(&fn0);
        pcie_aspm_reset_end(&fn0);
        assert(rp0.l1ss_driver_failed == 0 && rp0.l1ss_recovery_failed == 1);
        assert(!rp0.aspm_pm_work.work.pending && !pcie.hib_l1ss_work.work.pending);
    }

    /* R8-16 / R9-12: Unmanaged pre-disable ASPMC cache keeps precedence during active retry, and is invalidated on recovery cancellation. */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.multifunction = true;
    fn1.multifunction = true;
    fn1.lnkctl = 0x0043;
    fn1.lnkctl_saved = 0;
    fn1.saved_state_valid = 0;
    ((u16 *)&fn1.saved_exp.cap.data[0])[1] = 0;
    /* Trigger unmanaged multifunction deferral, then fail child L1SS write on first worker attempt after fn1 is disabled. */
    pci_restore_aspm_l1ss_state(&fn0);
    assert(rp0.l1ss_unmanaged_restore_pending == 1 && rp0.aspm_pm_work.work.pending);
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 1;
    run_queued_work();
    assert((fn1.aspm_unmanaged_saved_aspmc & 0x80) != 0);
    assert((fn1.aspm_unmanaged_saved_aspmc & PCI_EXP_LNKCTL_ASPMC) == 0x3);
    assert(fn1.lnkctl == 0x0040);
    /* Intervening first save while fn1 is temporarily disabled MUST merge cached ASPMC=3 (not 0). */
    assert(pci_save_state(&fn1) == 0);
    assert(fn1.lnkctl_saved == 1);
    assert((((u16 *)&fn1.saved_exp.cap.data[0])[1] & PCI_EXP_LNKCTL_ASPMC) == 0x3);
    /* Retry recovers fn1 ASPMC=3 and clears pre-disable cache. */
    fn0.fail_cfg_write_on_call = 0;
    run_queued_work();
    assert(fn1.lnkctl == 0x0043 && fn1.aspm_unmanaged_saved_aspmc == 0);
    assert(rp0.l1ss_unmanaged_restore_pending == 0);

    /* R9-12: Recovery cancellation invalidates cached ASPMC on siblings so subsequent save does NOT merge stale cache! */
    RESET_L1SS(false);
    aspm_disabled = true;
    fn0.multifunction = true;
    fn1.multifunction = true;
    fn1.lnkctl = 0x0043;
    fn1.lnkctl_saved = 0;
    fn1.saved_state_valid = 0;
    ((u16 *)&fn1.saved_exp.cap.data[0])[1] = 0;
    pci_restore_aspm_l1ss_state(&fn0);
    fn0.cfg_write_calls = 0;
    fn0.fail_cfg_write_on_call = 1;
    run_queued_work();
    assert((fn1.aspm_unmanaged_saved_aspmc & 0x80) != 0 && fn1.lnkctl == 0x0040);
    /* Recovery failure cancels unmanaged restore and bumps aspm_unmanaged_cache_gen! */
    {
        u32 rg = 0, rlg = 0;

        pcie_aspm_recovery_begin(&rp0, &rg, &rlg);
        pcie_aspm_recovery_end(&rp0, false, rg, rlg);
    }
    assert(rp0.l1ss_recovery_failed == 1 && rp0.l1ss_unmanaged_restore_pending == 0);
    /* Subsequent ordinary save MUST NOT merge stale fn1.aspm_unmanaged_saved_aspmc=3; must record live 0! */
    assert(pci_save_state(&fn1) == 0);
    assert((((u16 *)&fn1.saved_exp.cap.data[0])[1] & PCI_EXP_LNKCTL_ASPMC) == 0);

    /* R8-17: Per-link wake generation & individual retry deadlines prevent cross-link exhaustion reset or premature wake. */
    RESET_L1SS(true);
    aspm_disabled = true;
    assert(apple_pcie_prepare(&dev) == 0);
    /* Fail link0 persistently; keep link1 in D3hot so link1 waits for D0. */
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 1;
    ep1.current_state = PCI_D3hot;
    apple_pcie_complete(&dev);
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 2);
    /* Exhaust link0's 8 delayed retries. */
    for (int try_i = 0; try_i < 8; try_i++) {
        fn0.cfg_read_calls = 0;
        fn0.fail_cfg_read_on_call = 1;
        run_queued_work();
    }
    assert(!pcie.hib_l1ss_work.work.pending);
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 2);
    /* Link1 D0 event MUST restore link1 WITHOUT touching or rearming exhausted link0! */
    fn0.cfg_read_calls = 0;
    fn0.fail_cfg_read_on_call = 0;
    ep1.current_state = PCI_D0;
    apple_pcie_pm_state_change(&bridge, &ep1);
    run_due_work();
    assert(fn0.cfg_read_calls == 0); /* Exhausted link0 was NOT retried on link1's wake! */
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 1);
    assert(rp1.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x0000005f);
    assert(!pcie.hib_l1ss_work.work.pending);
    /* Link0's own D0 notification rearms link0 and restores it cleanly. */
    apple_pcie_pm_state_change(&bridge, &fn0);
    run_due_work();
    assert(atomic_read(&pcie.hib_l1ss_pending_cnt) == 0);
    assert(rp0.cfg[(0x150 + PCI_L1SS_CTL1) >> 2] == 0x000000ff);
    assert(rp0.refs == 1 && fn0.refs == 1 && rp1.refs == 1 && ep1.refs == 1);

    #undef ALL_L1_STATES
    #undef ATTACH_LINK
    #undef RESET_L1SS
    #undef INIT_DEV

    puts("PASS: T6050 PCIe-C s2idle domain hold, release, deep sleep, L1SS rollback and prepare refusal");
    return 0;
}
'''


def run_cases(out, cases, extra_flags=()):
    for name, body in cases.items():
        source = out / (name + '.c')
        source.write_text(body)
        binary = out / name
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Werror',
                        '-Wno-unused-function', *extra_flags,
                        str(source), '-o', str(binary)], check=True)
        run = subprocess.run([str(binary)], capture_output=True, text=True)
        (out / (name + '.log')).write_text(run.stdout + run.stderr)
        if name.endswith('production'):
            assert run.returncode == 0, run.stderr
            print(run.stdout, end='')
        else:
            caught = (
                (run.returncode < 0 and 'Assertion' in run.stderr) or
                (run.returncode != 0 and
                 ('AddressSanitizer' in run.stderr or
                  'runtime error:' in run.stderr))
            )
            assert caught, (name, run.returncode, run.stderr)
            print('PASS negative control:', name)


def pm_registration(source, start, end):
    first = source.index(start)
    return source[first:source.index(end, first) + len(end)]


PM_FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
struct notifier_block { int (*notifier_call)(void); int priority; };
struct apple_cio_hw { bool phy_shared_with_dwc3; };
struct apple_cio { const struct apple_cio_hw *hw; struct notifier_block pm_notifier; };
struct dwc3_apple { struct notifier_block pm_nb; };
static const struct apple_cio_hw apple_cio_t8142_hw = { .phy_shared_with_dwc3 = true };
static struct notifier_block *chain[2];
static int count;
static bool busy, phy_off, pci_off;
static int register_pm_notifier(struct notifier_block *nb)
{
    int i = count++;
    assert(count <= 2);
    while (i && chain[i - 1]->priority < nb->priority) {
        chain[i] = chain[i - 1];
        i--;
    }
    chain[i] = nb;
    return 0;
}
static int apple_cio_pm_notify(void)
{
    /* An open disk must be rejected while its PCIe link still works. */
    assert(!phy_off);
    if (busy)
        return 1;
    pci_off = true;
    return 0;
}
static int dwc3_apple_pm_notify(void)
{
    assert(pci_off);
    phy_off = true;
    return 0;
}
static void add_cio(struct apple_cio *acio)
{
    /* ACIO_REGISTRATION */
}
static void add_dwc(struct dwc3_apple *appledwc)
{
    int ret;
    /* DWC_REGISTRATION */
    assert(!ret);
}
int main(void)
{
    struct apple_cio acio = { .hw = &apple_cio_t8142_hw };
    struct dwc3_apple dwc = { 0 };
    /* DWC3 probes first on J813. Equal priority reproduces the failure. */
    add_dwc(&dwc);
    add_cio(&acio);
    for (int open = 0; open < 2; open++) {
        busy = open;
        phy_off = pci_off = false;
        for (int i = 0; i < count; i++)
            if (chain[i]->notifier_call())
                break;
        assert(phy_off == !busy && pci_off == !busy);
    }
    puts("PASS: T8142 refuses an open disk before PHY shutdown; idle PCIe stops first");
    return 0;
}
'''


def test_pm_order(out, acio):
    dwc = (ROOT / 'drivers/usb/dwc3/dwc3-apple.c').read_text()
    code = PM_FIXTURE.replace('/* ACIO_REGISTRATION */', pm_registration(
        acio, 'acio->pm_notifier.notifier_call = apple_cio_pm_notify;',
        'register_pm_notifier(&acio->pm_notifier);'))
    code = code.replace('/* DWC_REGISTRATION */', pm_registration(
        dwc, 'appledwc->pm_nb.notifier_call = dwc3_apple_pm_notify;',
        'ret = register_pm_notifier(&appledwc->pm_nb);'))
    mutation = code.replace('acio->pm_notifier.priority = 40;',
                            'acio->pm_notifier.priority = 0;')
    assert mutation != code
    for name, body in [('pm-order', code), ('phy-before-pcie', mutation)]:
        source, binary = out / (name + '.c'), out / name
        source.write_text(body)
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Werror', str(source),
                        '-o', str(binary)], check=True)
        run = subprocess.run([str(binary)], capture_output=True, text=True)
        (out / (name + '.log')).write_text(run.stdout + run.stderr)
        if name == 'pm-order':
            assert run.returncode == 0, run.stderr
            print(run.stdout, end='')
        else:
            assert run.returncode < 0 and 'Assertion' in run.stderr
            print('PASS negative control:', name)


T8122_SLEEP_FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
struct apple_dpin_policy { int unused; };
static const struct apple_dpin_policy apple_dpin_m1, apple_dpin_m2,
    apple_dpin_m3 __attribute__((unused));
struct apple_cio_hw {
    bool sleep_removes_domains;
    bool restart_on_wake;
    bool phy_shared_with_dwc3;
    bool strict_power_cycle;
    bool mxwrap;
    bool lstx_explicit;
    bool strict_fw_ready;
    bool psd_power_cycle;
    bool stop_at_reboot;
    bool sleep_router_on_stop;
    bool sleep_displays_first;
    const struct apple_dpin_policy *dp;
};
struct notifier_block { int (*notifier_call)(void); int priority; };
struct apple_cio { const struct apple_cio_hw *hw; struct notifier_block pm_notifier; };
struct dwc3_apple { struct notifier_block pm_nb; };
struct match_entry { const char *compatible; const struct apple_cio_hw *data; };
static bool default_s2idle, no_platform;
static bool pm_suspend_default_s2idle(void) { return default_s2idle; }
static bool pm_suspend_no_platform(void) { return no_platform; }
/* PRODUCTION_HW */
static const struct match_entry match_table[] = {
/* MATCH_ENTRIES */
    { NULL, NULL },
};
/* PRODUCTION_FN */
static const struct apple_cio_hw *match_of(const char *const *compat)
{
    for (size_t i = 0; compat[i]; i++)
        for (size_t j = 0; match_table[j].compatible; j++)
            if (!strcmp(compat[i], match_table[j].compatible))
                return match_table[j].data;
    return NULL;
}
static struct notifier_block *chain[2];
static int count;
static bool phy_off, pci_off;
static int register_pm_notifier(struct notifier_block *nb)
{
    int i = count++;
    assert(count <= 2);
    while (i && chain[i - 1]->priority < nb->priority) {
        chain[i] = chain[i - 1];
        i--;
    }
    chain[i] = nb;
    return 0;
}
static int apple_cio_pm_notify(void)
{
    assert(!phy_off);
    pci_off = true;
    return 0;
}
static int dwc3_apple_pm_notify(void)
{
    assert(pci_off);
    phy_off = true;
    return 0;
}
static void add_cio(struct apple_cio *acio)
{
    /* ACIO_REGISTRATION */
}
static void add_dwc(struct dwc3_apple *appledwc)
{
    int ret;
    /* DWC_REGISTRATION */
    assert(!ret);
}
int main(void)
{
    static const char *const t8122_compat[] = {
        "apple,t8122-usb4-acio", "apple,t8103-usb4-acio", NULL
    };
    static const char *const t8103_compat[] = {
        "apple,t8103-usb4-acio", NULL
    };
    static const char *const t6020_compat[] = {
        "apple,t6020-usb4-acio", "apple,t8103-usb4-acio", NULL
    };
    const struct apple_cio_hw *t8122 = match_of(t8122_compat);
    const struct apple_cio_hw *t8103 = match_of(t8103_compat);
    const struct apple_cio_hw *t6020 = match_of(t6020_compat);
    assert(t8122 == &apple_cio_t8122_hw);
    assert(t8103 == &apple_cio_t8103_hw);
    assert(t6020 == &apple_cio_t6020_hw);
    assert(t8122->sleep_removes_domains && t8103->sleep_removes_domains);
    assert(t8122->restart_on_wake && t8103->restart_on_wake);
    assert(t8122->phy_shared_with_dwc3 && t8103->phy_shared_with_dwc3);
    assert(t8103->psd_power_cycle && t8103->stop_at_reboot && t8103->sleep_router_on_stop);
    assert(t8122->dp == &apple_dpin_SOC_DP && t8103->dp == &apple_dpin_m1);
    assert(!t8122->sleep_displays_first && !t8103->sleep_displays_first);
    assert(t6020->sleep_removes_domains && t6020->restart_on_wake);
    assert(t6020->phy_shared_with_dwc3 && t6020->stop_at_reboot && t6020->sleep_router_on_stop);
    assert(t6020->sleep_displays_first && !t6020->psd_power_cycle);
    assert(t6020->dp == &apple_dpin_m2);

    struct apple_cio acio_t8122 = { .hw = t8122 };
    struct apple_cio acio_t8103 = { .hw = t8103 };
    struct apple_cio acio_t6020 = { .hw = t6020 };

    /* mem_sleep=deep + mem tears down T8103, T8122 and T6020 ACIO. */
    default_s2idle = false;
    no_platform = false;
    assert(apple_cio_sleep_removes_domains(&acio_t8122));
    assert(apple_cio_sleep_removes_domains(&acio_t8103));
    assert(apple_cio_sleep_removes_domains(&acio_t6020));

    /* s2idle keeps the port up. */
    default_s2idle = true;
    no_platform = false;
    assert(!apple_cio_sleep_removes_domains(&acio_t8122));
    assert(!apple_cio_sleep_removes_domains(&acio_t8103));
    assert(!apple_cio_sleep_removes_domains(&acio_t6020));

    /* freeze keeps the port up even when mem_sleep=deep is the default. */
    default_s2idle = false;
    no_platform = true;
    assert(!apple_cio_sleep_removes_domains(&acio_t8122));
    assert(!apple_cio_sleep_removes_domains(&acio_t8103));
    assert(!apple_cio_sleep_removes_domains(&acio_t6020));

    /* Shared ATC PHY: ACIO PM notifier must run before DWC3's. */
    struct dwc3_apple dwc = { 0 };
    add_dwc(&dwc);
    add_cio(&acio_t8122);
    for (int i = 0; i < count; i++)
        assert(!chain[i]->notifier_call());
    assert(pci_off && phy_off);

    puts("PASS: T8103/T8122/T6020 ACIO deep-sleep teardown, freeze/s2idle preservation, and DWC3 PM order");
    return 0;
}
'''


def test_shared_phy_cio_sleep(out, acio, soc):
    dwc = (ROOT / 'drivers/usb/dwc3/dwc3-apple.c').read_text()
    hw_sym = f'apple_cio_{soc}_hw'
    compat = f'apple,{soc}-usb4-acio'
    hw_defs = []
    for sym in ('apple_cio_t8103_hw', hw_sym, 'apple_cio_t6020_hw'):
        m = re.search(r'^static const struct apple_cio_hw ' + sym +
                      r' = \{.*?\n\};', acio, re.M | re.S)
        assert m, sym
        hw_defs.append(m.group())
    match_block = re.search(
        r'static const struct of_device_id apple_acio_match\[\] = \{.*?\n\};',
        acio, re.S)
    assert match_block
    entries = re.findall(
        r'\.compatible\s*=\s*"([^"]+)"\s*,\s*\.data\s*=\s*(&apple_cio_\w+_hw)',
        match_block.group())
    match_lines = [f'    {{ "{c}", {d} }},' for c, d in entries
                   if c in (compat, 'apple,t6020-usb4-acio', 'apple,t8103-usb4-acio')]
    assert len(match_lines) == 3, match_lines
    code = T8122_SLEEP_FIXTURE.replace('t8122', soc).replace('T8122', soc.upper())
    # T8122 routers take the M3 DP IN policy (same ATC generation as T6030); T8112 keeps M1.
    code = code.replace('SOC_DP', {'t8122': 'm3', 't8112': 'm1'}[soc])
    code = code.replace('/* PRODUCTION_HW */', '\n'.join(hw_defs))
    code = code.replace('/* MATCH_ENTRIES */', '\n'.join(match_lines))
    code = code.replace('/* PRODUCTION_FN */',
                        function(acio, 'apple_cio_sleep_removes_domains'))
    code = code.replace('/* ACIO_REGISTRATION */', pm_registration(
        acio, 'acio->pm_notifier.notifier_call = apple_cio_pm_notify;',
        'register_pm_notifier(&acio->pm_notifier);'))
    code = code.replace('/* DWC_REGISTRATION */', pm_registration(
        dwc, 'appledwc->pm_nb.notifier_call = dwc3_apple_pm_notify;',
        'ret = register_pm_notifier(&appledwc->pm_nb);'))
    muts = {
        f'{soc}-drop-match': (f'    {{ "{compat}", &{hw_sym} }},', ''),
        f'{soc}-drop-sleep-removes-domains': (
            f'static const struct apple_cio_hw {hw_sym} = {{\n'
            '\t.sleep_removes_domains = true,\n',
            f'static const struct apple_cio_hw {hw_sym} = {{\n'),
        't6020-drop-sleep-removes-domains': (
            'static const struct apple_cio_hw apple_cio_t6020_hw = {\n'
            '\t.sleep_removes_domains = true,\n',
            'static const struct apple_cio_hw apple_cio_t6020_hw = {\n'),
        't6020-drop-displays-first': ('\t.sleep_displays_first = true,\n', ''),
        f'{soc}-drop-phy-shared': (
            f'static const struct apple_cio_hw {hw_sym} = {{\n'
            '\t.sleep_removes_domains = true,\n'
            '\t.restart_on_wake = true,\n'
            '\t.phy_shared_with_dwc3 = true,\n',
            f'static const struct apple_cio_hw {hw_sym} = {{\n'
            '\t.sleep_removes_domains = true,\n'
            '\t.restart_on_wake = true,\n'),
    }
    if soc == 't8122':
        muts['t8103-drop-sleep-removes-domains'] = (
            'static const struct apple_cio_hw apple_cio_t8103_hw = {\n'
            '\t.sleep_removes_domains = true,\n',
            'static const struct apple_cio_hw apple_cio_t8103_hw = {\n')
    base_name = f'{soc}-cio-sleep'
    cases = {base_name: code}
    for name, (old, new) in muts.items():
        assert code.count(old) == 1, name
        cases[name] = code.replace(old, new)
    for name, body in cases.items():
        source, binary = out / (name + '.c'), out / name
        source.write_text(body)
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                        str(source), '-o', str(binary)], check=True)
        run = subprocess.run([str(binary)], capture_output=True, text=True)
        (out / (name + '.log')).write_text(run.stdout + run.stderr)
        if name == base_name:
            assert run.returncode == 0, run.stderr
            print(run.stdout, end='')
        else:
            assert run.returncode < 0 and 'Assertion' in run.stderr, (
                name, run.returncode, run.stderr)
            print('PASS negative control:', name)


CIO_STOP_FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
typedef uint64_t u64;
typedef struct { int v; } atomic_t;
#define atomic_read(a) ((a)->v)
#define atomic_set(a, val) ((a)->v = (val))
#define ENODEV 19
#define EIO 5
#define APPLE_DPIN_MAX 2
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define lockdep_assert_held(l) ((void)(l))
#define scoped_guard(type, lock) if ((void)(lock), 1)
#define dev_err(dev, ...) ((void)(dev), errs++)
#define dev_warn(dev, ...) ((void)(dev))
#define readl(addr) ((void)(addr), 0u)
#define APPLE_CIO_M3_CTRL 0
#define APPLE_CIO_LSTX_CTRL_LEVEL 1u
struct device { int unused; };
struct platform_device { struct device dev; };
struct apple_dpin_ctx {
    int lock, work, retry, poll, irq;
    bool irq_enabled;
    void *regs;
    struct { bool alive; } state;
    struct { u64 requested; } tokens;
};
struct apple_cio_hw { bool sleep_router_on_stop; bool lstx_after_boot; };
struct apple_cio {
    const struct apple_cio_hw *hw;
    int lock, pcie_tunnel_lock, pcie_req_lock, dp_wq;
    struct device *dev;
    struct platform_device *nhi_pdev;
    unsigned int current_cable_info, target_cable_info;
    unsigned int dpin_count;
    struct apple_dpin_ctx dpin[APPLE_DPIN_MAX];
    bool pcie_tunnel_populated, pcie_quiesce_pending;
    bool resume_link_failed, link_lost_restart, link_lost_recheck;
    bool wake_restart_owed, wake_restart_refused, wake_restart_degraded;
    unsigned int link_lost_cycles;
    u64 link_lost_cycle_activity;
    atomic_t fw_dead_end, fw_dead_end_logged;
    void *rtk;
    bool rtk_off;
    void *lstx_gpio;
    bool lstx_high;
    void *t6040_phy;
    char *rc_base;
};
static int errs, sleep_ret, sleeps, reopens, destroyed, depopulated;
static int poweroffs, freed, released, phy_stops;
static bool apple_cio_stop_pcie_tunnel(struct apple_cio *acio) { (void)acio; return true; }
static int apple_cio_sleep_router_for_stop(struct apple_cio *acio) { (void)acio; sleeps++; return sleep_ret; }
static void apple_cio_reopen_pcie_tunnel(struct apple_cio *acio, bool pcie) { (void)acio; assert(pcie); reopens++; }
static void of_platform_device_destroy(struct device *dev, void *data) { (void)dev; (void)data; destroyed++; }
static void flush_workqueue(int wq) { (void)wq; }
static void queue_work(int wq, int *w) { (void)wq; (void)w; }
static void cancel_delayed_work_sync(int *w) { (void)w; }
static void synchronize_irq(int irq) { (void)irq; }
static void apple_dpin_request(struct apple_dpin_ctx *c, u64 gen, bool up) { (void)c; (void)gen; (void)up; }
static void apple_dpin_irq_stop(struct apple_dpin_ctx *c) { (void)c; }
static void of_platform_depopulate(struct device *dev) { (void)dev; depopulated++; }
static int apple_rtkit_poweroff(void *rtk) { (void)rtk; poweroffs++; return 0; }
static void apple_rtkit_mailbox_off(void *rtk) { (void)rtk; }
static void apple_rtkit_free(void *rtk) { (void)rtk; freed++; }
static void apple_cio_cpu_halt(struct apple_cio *acio) { (void)acio; }
static void apple_cio_lstx_hold(struct apple_cio *acio, bool high) { (void)acio; (void)high; }
static void apple_cio_release_domains(struct apple_cio *acio) { (void)acio; released++; }
static void apple_cio_power_down(struct apple_cio *acio) { apple_cio_release_domains(acio); }
/* The PHY hears of the stop only once the domains are released. */
static void apple_t6040_cio_router_stopped(void *phy) { (void)phy; assert(released); phy_stops++; }
/* PRODUCTION */
static struct device dev;
static struct platform_device nhi;
static int rtk;
static int stop(const struct apple_cio_hw *hw, int ret, enum apple_cio_awake awake,
                struct apple_cio *acio)
{
    *acio = (struct apple_cio){ .hw = hw, .dev = &dev, .nhi_pdev = &nhi,
                                .current_cable_info = 0x51, .rtk = &rtk };
    errs = sleeps = reopens = destroyed = depopulated = poweroffs = freed = released = 0;
    phy_stops = 0;
    sleep_ret = ret;
    return apple_cio_stop(acio, awake);
}
int main(void)
{
    static const struct apple_cio_hw sleeps_first = { .sleep_router_on_stop = true };
    static const struct apple_cio_hw plain = { 0 };
    struct apple_cio acio;

    /* A router that sleeps: the complex goes off whatever the caller. */
    for (int awake = APPLE_CIO_AWAKE_KEEP; awake <= APPLE_CIO_AWAKE_FORCE; awake++) {
        assert(stop(&sleeps_first, 0, awake, &acio) == 0);
        assert(sleeps == 1 && destroyed == 1 && depopulated == 1 && !reopens);
        assert(poweroffs == 1 && freed == 1 && released == 1 && !acio.current_cable_info);
        assert(phy_stops == 1);
    }
    /* No sleep needed: unchanged. */
    assert(stop(&plain, -EIO, APPLE_CIO_AWAKE_KEEP, &acio) == 0);
    assert(!sleeps && destroyed == 1 && released == 1 && !acio.current_cable_info);

    /* Sleep or cable change: the port stays up with its NHI and domains. */
    assert(stop(&sleeps_first, -EIO, APPLE_CIO_AWAKE_KEEP, &acio) == -EIO);
    assert(reopens == 1 && !destroyed && !depopulated && !poweroffs && !freed && !released);
    assert(acio.current_cable_info == 0x51 && acio.rtk == &rtk && errs);
    assert(!phy_stops);

    /* Reboot: the children go, the co-processor and the domains stay. */
    assert(stop(&sleeps_first, -ENODEV, APPLE_CIO_AWAKE_HOLD, &acio) == -ENODEV);
    assert(!reopens && destroyed == 1 && depopulated == 1);
    assert(!poweroffs && !freed && !released && acio.rtk == &rtk && errs);
    assert(!phy_stops);

    /* Removal: the device and its domains go. */
    assert(stop(&sleeps_first, -EIO, APPLE_CIO_AWAKE_FORCE, &acio) == 0);
    assert(!reopens && destroyed == 1 && released == 1 && freed == 1 && errs);

    /* Link-lost restart records a post-start re-check; normal stop clears it. */
    acio = (struct apple_cio){ .hw = &plain, .dev = &dev, .nhi_pdev = &nhi,
                               .current_cable_info = 0x51, .rtk = &rtk,
                               .link_lost_restart = true,
                               .link_lost_cycles = 2 };
    assert(apple_cio_stop(&acio, APPLE_CIO_AWAKE_KEEP) == 0);
    assert(!acio.link_lost_restart && acio.link_lost_recheck);
    assert(acio.link_lost_cycles == 2);
    acio.current_cable_info = 0x51;
    acio.rtk = &rtk;
    assert(apple_cio_stop(&acio, APPLE_CIO_AWAKE_KEEP) == 0);
    assert(!acio.link_lost_restart && !acio.link_lost_recheck);
    assert(acio.link_lost_cycles == 0);

    puts("PASS: ACIO stop keeps the port or its domains up for a router that does not sleep");
    return 0;
}
'''


def test_cio_stop(out, acio):
    enum = re.search(r'^enum apple_cio_awake \{.*?\n\};', acio, re.M | re.S)
    assert enum
    production = '\n'.join((enum.group(),
                            function(acio, 'apple_cio_remove_children'),
                            function(acio, 'apple_cio_stop')))
    code = CIO_STOP_FIXTURE.replace('/* PRODUCTION */', production)
    muts = {
        'cio-stop-ignore-sleep-error': (
            'ret = apple_cio_sleep_router_for_stop(acio);\n'
            '\t\tif (ret && awake == APPLE_CIO_AWAKE_KEEP) {',
            'ret = apple_cio_sleep_router_for_stop(acio);\n'
            '\t\tif (false) {'),
        'cio-stop-no-reopen': (
            'apple_cio_reopen_pcie_tunnel(acio, pcie);', '(void)pcie;'),
        'cio-stop-hold-powers-off': (
            'if (ret && awake == APPLE_CIO_AWAKE_HOLD) {', 'if (false) {'),
        'cio-stop-keep-powers-off': (
            'if (ret && awake == APPLE_CIO_AWAKE_KEEP) {\n'
            '\t\tdev_err(acio->dev, "the port stays up',
            'if (false) {\n'
            '\t\tdev_err(acio->dev, "the port stays up'),
        'cio-stop-drop-link-lost-recheck': (
            'acio->link_lost_recheck = acio->link_lost_restart;',
            'acio->link_lost_recheck = false;'),
        'cio-stop-phy-not-told': (
            'apple_t6040_cio_router_stopped(acio->t6040_phy);', '(void)acio;'),
    }
    cases = {'cio-stop-production': code}
    for name, (old, new) in muts.items():
        assert code.count(old) == 1, name
        cases[name] = code.replace(old, new)
    run_cases(out, cases, extra_flags=('-Wextra', '-Wno-unused-parameter'))


CIO_SWITCH_RECHECK_FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { int v; } atomic_t;
#define atomic_read(a) ((a)->v)
#define EBUSY 16
#define EINVAL 22
#define EOPNOTSUPP 95
#define ESHUTDOWN 108
#define ETIMEDOUT 110
#define EHOSTDOWN 112
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define guard(type) (void)
#define dev_dbg(dev, ...) ((void)(dev))
#define dev_info(dev, ...) ((void)(dev))
#define dev_err(dev, ...) ((void)(dev))
#define FIELD_GET(mask, reg) (((reg) & (mask)) >> __builtin_ctz(mask))
#define TYPEC_THUNDERBOLT_SWITCH_OFF 0
#define TYPEC_THUNDERBOLT_SWITCH_TBT 1
#define TYPEC_THUNDERBOLT_SWITCH_USB4 2
#define TYPEC_THUNDERBOLT_SWITCH_SLEEP 3
#define TYPEC_THUNDERBOLT_SWITCH_WAKE 4
#define TYPEC_ORIENTATION_NORMAL 0
#define TYPEC_ORIENTATION_REVERSE 1
#define TB_VSE_CAP_APPLE_CABLE_INFO_PRESENT 0x01u
#define TB_VSE_CAP_APPLE_CABLE_INFO_TBT2_3 0x02u
#define TB_VSE_CAP_APPLE_CABLE_INFO_ACTIVE_CABLE 0x04u
#define TB_VSE_CAP_APPLE_CABLE_INFO_BIDIR_LSRX 0x08u
#define TB_VSE_CAP_APPLE_CABLE_INFO_LEGACY_ADAPTER 0x10u
#define TB_VSE_CAP_APPLE_CABLE_INFO_20_GBPS 0x20u
#define TB_VSE_CAP_APPLE_CABLE_INFO_GEN4 0x40u
#define TB_VSE_CAP_APPLE_CABLE_INFO_ORIENTATION_REVERSE 0x80u
#define TBT_CABLE_ACTIVE_PASSIVE 0x1u
#define TBT_CABLE_LINK_TRAINING 0x2u
#define TBT_ADAPTER(v) ((v) & 1u)
#define TBT_CABLE_SPEED(v) (((v) >> 2) & 0x3u)
#define TBT_CABLE_10_AND_20GBPS 2u
#define EUDO_CABLE_TYPE_MASK 0x3u
#define EUDO_CABLE_TYPE_PASSIVE 0u
#define EUDO_CABLE_SPEED_MASK 0xcu
#define EUDO_CABLE_SPEED_USB4_GEN3 2u
#define APPLE_EUDO_CABLE_SPEED_USB4_GEN4 3u
#define APPLE_CIO_LINK_LOST_MS 3000u
#define APPLE_CIO_LINK_RECHECK_MS 10000u
#define msecs_to_jiffies(ms) (ms)
enum apple_cio_sleep_phase {
    APPLE_CIO_SLEEP_OPEN,
    APPLE_CIO_SLEEP_CLOSED,
    APPLE_CIO_SLEEP_RESUMED,
};
enum apple_cio_awake { APPLE_CIO_AWAKE_KEEP };
struct device { int unused; };
struct platform_device { struct device dev; void *drvdata; };
struct apple_nhi { int tb; };
struct typec_thunderbolt_switch_dev { void *drvdata; };
struct typec_thunderbolt_switch_data {
    int state;
    int orientation;
    struct { u32 cable_mode, device_mode, enter_vdo; } tbt;
    struct { u32 eudo; } usb4;
};
struct apple_cio_hw { bool strict_power_cycle; };
struct apple_cio {
    const struct apple_cio_hw *hw;
    struct device *dev;
    struct platform_device *nhi_pdev;
    int lock, link_lost_work, resume_link_work;
    enum apple_cio_sleep_phase sleep_phase;
    unsigned int current_cable_info, target_cable_info;
    u64 start_gen, link_lost_gen;
    bool removing, native_sleep, reset_failed;
    bool sleep_restart_owed, sleep_peer_wanted;
    bool resume_recovery_active, resume_recovery_failed;
    bool link_lost_restart, link_lost_recheck;
    atomic_t fw_dead_end;
};
static int system_freezable_wq;
static int start_ret, start_calls, stop_calls;
static unsigned int mod_calls, last_mod_delay;
static void *typec_thunderbolt_switch_get_drvdata(struct typec_thunderbolt_switch_dev *sw)
{
    return sw->drvdata;
}
static void *platform_get_drvdata(struct platform_device *pdev)
{
    return pdev->drvdata;
}
static int tb_apple_sleep_quiesce(int tb) { (void)tb; return 0; }
static void cancel_delayed_work_sync(int *w) { (void)w; }
static bool mod_delayed_work(int wq, int *w, unsigned int delay)
{
    (void)wq;
    (void)w;
    mod_calls++;
    last_mod_delay = delay;
    return true;
}
static int apple_cio_check_connection(struct apple_cio *acio) { (void)acio; return 0; }
static bool apple_cio_recovering(struct apple_cio *acio)
{
    return acio->resume_recovery_active;
}
/* linux#6133: WAKE re-exposes the idle-port standby domain. */
static void apple_cio_standby_start(struct apple_cio *acio) { (void)acio; }
static int apple_cio_stop(struct apple_cio *acio, enum apple_cio_awake awake)
{
    (void)awake;
    stop_calls++;
    acio->current_cable_info = 0;
    acio->link_lost_recheck = acio->link_lost_restart;
    acio->link_lost_restart = false;
    return 0;
}
static int apple_cio_start(struct apple_cio *acio)
{
    start_calls++;
    if (start_ret)
        return start_ret;
    acio->current_cable_info = acio->target_cable_info;
    acio->start_gen++;
    return 0;
}
/* PRODUCTION */
int main(void)
{
    static const struct apple_cio_hw plain = { .strict_power_cycle = false };
    static const struct apple_cio_hw strict = { .strict_power_cycle = true };
    struct device dev = { 0 };
    struct typec_thunderbolt_switch_data usb4 = {
        .state = TYPEC_THUNDERBOLT_SWITCH_USB4,
        .orientation = TYPEC_ORIENTATION_NORMAL,
        .usb4 = { .eudo = 0 },
    };
    struct typec_thunderbolt_switch_data off = {
        .state = TYPEC_THUNDERBOLT_SWITCH_OFF,
    };
    struct typec_thunderbolt_switch_data sleep = {
        .state = TYPEC_THUNDERBOLT_SWITCH_SLEEP,
    };
    struct apple_cio acio;
    struct typec_thunderbolt_switch_dev sw;

    /* 1. First start succeeds: arms 10 s recheck and consumes flag. */
    acio = (struct apple_cio){ .hw = &plain, .dev = &dev, .link_lost_recheck = true };
    sw.drvdata = &acio;
    start_ret = 0; start_calls = stop_calls = 0; mod_calls = last_mod_delay = 0;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == 0);
    assert(start_calls == 1 && !acio.link_lost_recheck);
    assert(mod_calls == 1 && last_mod_delay == APPLE_CIO_LINK_RECHECK_MS);
    assert(acio.link_lost_gen == acio.start_gen);

    /* 2. Retryable -ETIMEDOUT start failure preserves recheck across CD321x retry. */
    acio = (struct apple_cio){ .hw = &plain, .dev = &dev, .link_lost_recheck = true };
    sw.drvdata = &acio;
    start_ret = -ETIMEDOUT; start_calls = stop_calls = 0; mod_calls = last_mod_delay = 0;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == -ETIMEDOUT);
    assert(start_calls == 1 && acio.link_lost_recheck && !mod_calls);
    /* CD321x sends OFF while current_cable_info == 0 on retry: must preserve recheck. */
    assert(apple_cio_tbt_switch_set(&sw, &off) == 0);
    assert(acio.link_lost_recheck && !stop_calls);
    start_ret = 0;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == 0);
    assert(start_calls == 2 && !acio.link_lost_recheck);
    assert(mod_calls == 1 && last_mod_delay == APPLE_CIO_LINK_RECHECK_MS);
    assert(acio.link_lost_gen == acio.start_gen);

    /* 3. Terminal recovery failures consume link_lost_recheck. */
    acio = (struct apple_cio){ .hw = &plain, .dev = &dev,
                               .link_lost_recheck = true,
                               .resume_recovery_active = true };
    sw.drvdata = &acio;
    start_ret = -ETIMEDOUT; mod_calls = last_mod_delay = 0;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == -EHOSTDOWN);
    assert(acio.resume_recovery_failed && !acio.link_lost_recheck && !mod_calls);

    acio = (struct apple_cio){ .hw = &plain, .dev = &dev,
                               .link_lost_recheck = true,
                               .resume_recovery_failed = true };
    sw.drvdata = &acio;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == -EHOSTDOWN);
    assert(!acio.link_lost_recheck && !mod_calls);

    acio = (struct apple_cio){ .hw = &plain, .dev = &dev,
                               .link_lost_recheck = true };
    sw.drvdata = &acio;
    start_ret = -EHOSTDOWN;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == -EHOSTDOWN);
    assert(!acio.link_lost_recheck && !mod_calls);

    /* 4. Sleep closes the session and clears pending recheck. */
    acio = (struct apple_cio){ .hw = &strict, .dev = &dev,
                               .link_lost_recheck = true };
    sw.drvdata = &acio;
    assert(apple_cio_tbt_switch_set(&sw, &sleep) == 0);
    assert(!acio.link_lost_recheck);

    /* 5. Strict power-cycle host consumes recheck without scheduling 10 s work. */
    acio = (struct apple_cio){ .hw = &strict, .dev = &dev,
                               .link_lost_recheck = true };
    sw.drvdata = &acio;
    start_ret = 0; mod_calls = last_mod_delay = 0;
    assert(apple_cio_tbt_switch_set(&sw, &usb4) == 0);
    assert(!acio.link_lost_recheck && !mod_calls);

    puts("PASS: ACIO switch start preserves link_lost_recheck across retryable failures");
    return 0;
}
'''


def test_cio_tbt_switch_recheck(out, acio):
    production = function(acio, 'apple_cio_tbt_switch_set')
    code = CIO_SWITCH_RECHECK_FIXTURE.replace('/* PRODUCTION */', production)
    muts = {
        'cio-switch-clear-recheck-before-start': (
            '\t\tret = apple_cio_start(acio);\n'
            '\t\tif (!ret) {\n'
            '\t\t\tbool recheck = acio->link_lost_recheck;\n'
            '\n'
            '\t\t\tacio->link_lost_recheck = false;',
            '\t\tbool recheck = acio->link_lost_recheck;\n'
            '\t\tacio->link_lost_recheck = false;\n'
            '\t\tret = apple_cio_start(acio);\n'
            '\t\tif (!ret) {'),
        'cio-switch-keep-recheck-on-ehostdown': (
            '\t\tif (ret == -EHOSTDOWN)\n'
            '\t\t\tacio->link_lost_recheck = false;',
            ''),
        'cio-switch-drop-recheck-arm': (
            '\t\t\t} else if (recheck && !acio->hw->strict_power_cycle &&\n'
            '\t\t\t\t   !atomic_read(&acio->fw_dead_end)) {',
            '\t\t\t} else if (false && recheck && !acio->hw->strict_power_cycle) {'),
    }
    cases = {'cio-switch-recheck-production': code}
    for name, (old, new) in muts.items():
        assert code.count(old) == 1, name
        cases[name] = code.replace(old, new)
    run_cases(out, cases, extra_flags=('-Wextra', '-Wno-unused-parameter'))


CIO_LINK_RETRY_FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
typedef unsigned long long u64;
typedef struct { int v; } atomic_t;
#define atomic_read(a) ((a)->v)
struct work_struct { int unused; };
struct apple_cio {
    struct work_struct link_lost_work;
    int lock, tbt_switch, sleep_phase, link_lost_limit;
    unsigned current_cable_info, target_cable_info, start_gen, link_lost_gen;
    unsigned link_lost_cycles;
    u64 link_lost_cycle_activity;
    atomic_t fw_dead_end;
    bool removing, resume_recovery_failed, sleep_peer_wanted, link_lost_restart;
    bool wake_restart_owed;
};
#define container_of(p, type, member) ((type *)(p))
#define to_delayed_work(w) (w)
#define APPLE_CIO_SLEEP_OPEN 0
#define APPLE_CIO_LINK_LOST_CYCLES 3
#define APPLE_CIO_LINK_LOST_INTERVAL 10000
#define APPLE_CIO_LINK_LOST_MS 3000
#define APPLE_CIO_WAKE_RESTART_RETRY_MS 50
#define system_freezable_wq 1
#define msecs_to_jiffies(ms) (ms)
#define dev_info(...) ((void)0)
#define dev_warn(...) ((void)0)
#define __ratelimit(p) true
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v, x) ((v) = (x))
#define scoped_cond_guard(name, fail, p) if (*(p)) { fail; } else
static int pending, probes, notifications;
static bool apple_cio_has_peer(struct apple_cio *acio, u64 *activity)
{
    assert(!acio->lock);
    probes++;
    *activity = 42;
    return false;
}
static void typec_thunderbolt_switch_notify(int sw) { notifications++; }
static void typec_thunderbolt_switch_notify_restore(int sw) { notifications++; }
static void queue_delayed_work(int wq, struct work_struct *work, int ms)
{
    assert(ms > 0);
    if (!pending)
        pending = ms;
}
static void mod_delayed_work(int wq, struct work_struct *work, int ms) { pending = ms; }
/* PRODUCTION */
int main(void)
{
    struct apple_cio port = { .lock = 1, .current_cable_info = 1,
                              .target_cable_info = 1, .start_gen = 4, .link_lost_gen = 4 };

    apple_cio_link_lost_work(&port.link_lost_work);
    assert(pending == APPLE_CIO_LINK_LOST_MS && !probes && !notifications);
    assert(!port.link_lost_cycles);
    pending = 1; /* A newer event has already queued an earlier check. */
    apple_cio_link_lost_work(&port.link_lost_work);
    assert(pending == 1);
    pending = port.lock = 0;
    port.start_gen++;
    apple_cio_link_lost_work(&port.link_lost_work);
    assert(!pending && !probes && !notifications);
    port.link_lost_gen = port.start_gen;
    apple_cio_link_lost_work(&port.link_lost_work);
    assert(probes == 1 && notifications == 1 && port.link_lost_cycles == 1);
    puts("PASS: busy CIO link check defers without replacing newer work");
    return 0;
}
'''


T8103_TUNNEL_RESTART_FIXTURE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
#define BIT(n) (1U << (n))
#define __iomem
#define WRITE_ONCE(x, v) ((x) = (v))
#define wmb() do { } while (0)
#define dev_err(dev, ...) do { (void)(dev); } while (0)
#define dev_info(dev, ...) do { (void)(dev); } while (0)
#define dev_warn(dev, ...) do { (void)(dev); warn_calls++; } while (0)

#define PORT_STATUS             0x00004
#define PORT_STATUS_READY       BIT(0)
#define PORT_PERST              0x00048
#define PORT_PERST_OFF          BIT(0)
#define PORT_LTSSMCTL           0x00080
#define PORT_LTSSMCTL_START     BIT(0)
#define PORT_INTMSK             0x00100
#define PORT_INTSTAT            0x00104
#define PORT_INT_LINK_UP        12
#define PORT_INT_LINK_DOWN      14
#define PORT_INT_TUNNEL_ERR     15
#define PORT_LINKSTS            0x00208
#define PORT_LINKSTS_UP         BIT(0)
#define PORT_APPCLK             0x00800
#define PORT_APPCLK_EN          BIT(0)
#define PORT_APPCLK_CGDIS       BIT(8)
#define PORT_COUNTER_CTRL       0x00814
#define PORT_COUNTER_ENABLE     BIT(0)

struct list_head { struct list_head *next, *prev; };
static inline void list_init(struct list_head *h) { h->next = h->prev = h; }
static inline void list_add_tail(struct list_head *n, struct list_head *h)
{
    n->next = h;
    n->prev = h->prev;
    h->prev->next = n;
    h->prev = n;
}
#define container_of(p, t, m) ((t *)((char *)(p) - __builtin_offsetof(t, m)))
#define list_for_each_entry(pos, head, member) \
    for (pos = container_of((head)->next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.next, typeof(*pos), member))

#define for_each_set_bit(bit, addr, size) \
    for ((bit) = 0; (bit) < (int)(size); (bit)++) \
        if ((addr)[0] & (1UL << (bit)))

struct device { struct apple_pcie *pcie; };
struct device_node { const char *name; };
struct apple_tunable { const char *tag; };
struct pci_config_window { void __iomem *win; };
struct hw_info { u32 port_perst; };

struct apple_pcie {
    struct device *dev;
    const struct hw_info *hw;
    struct pci_config_window *cfg;
    void __iomem *debug_base;
    void __iomem *fabric_base;
    void __iomem *oe_fabric_base;
    struct apple_tunable *debug_tunable;
    struct apple_tunable *fabric_tunable;
    struct apple_tunable *oe_fabric_tunable;
    struct apple_tunable *rc_tunable;
    void *reset;
    bool kernel_init;
    bool power_retained;
    bool bus_stopped;
    bool resume_failed;
    bool reset_on_resume;
    struct list_head ports;
};

struct apple_pcie_port {
    struct apple_pcie *pcie;
    struct device_node *np;
    void __iomem *base;
    struct apple_tunable *tunable;
    unsigned long sid_map[1];
    unsigned int sid_map_sz;
    u32 saved_rid2sid[4];
    u32 saved_intmask;
    bool started;
    bool needs_stop;
    struct list_head entry;
};

static int warn_calls;
static int dart_save_rc;
static int dart_save_calls;
static int tunnel_stop_rc;
static int hierarchy_lost_calls;
static int reset_hw_calls;
static int pulse_intr2axi_calls;
static int release_reset_calls;
static int restore_irq_calls;
static int rid2sid_writes;
static int msleep_100_calls;
static int ltssm_starts;
static int transient_link_down_left;
static bool link_up_after_ltssm;
static bool ready_seen;
static int step_seq;
static int seq_cgdis_clear;
static int seq_oe_fabric;
static int seq_rc_tunable;
static int seq_ready_poll;
static u32 reg_linksts;
static u32 reg_intstat;
static u32 reg_intmask;

static struct apple_pcie *apple_pcie_lookup(struct device *dev) { return dev->pcie; }
static int apple_dart_save_tunnel_state(struct device *dev) { (void)dev; return 0; }
static int apple_pcie_walk_tunnel_darts(struct apple_pcie *pcie,
                                        int (*fn)(struct device *), bool all)
{
    (void)pcie; (void)fn; (void)all;
    dart_save_calls++;
    return dart_save_rc;
}
static void apple_pcie_port_disable_irq(struct apple_pcie_port *port) { (void)port; }
static int apple_pcie_tunnel_stop(struct apple_pcie_port *port)
{
    port->started = false;
    port->needs_stop = false;
    return tunnel_stop_rc;
}
static void apple_pcie_tunnel_hierarchy_lost(struct device *dev)
{
    (void)dev;
    hierarchy_lost_calls++;
}
static u32 port_rid2sid_offset(struct apple_pcie_port *port, int i)
{
    (void)port;
    return 0x400 + (u32)i * 4;
}
static void apple_pcie_rid2sid_write(struct apple_pcie_port *port, int i, u32 val)
{
    (void)port; (void)i; (void)val;
    rid2sid_writes++;
}
static void apple_pcie_tunnel_pulse_intr2axi(struct apple_pcie *pcie)
{
    (void)pcie;
    pulse_intr2axi_calls++;
}
static void apple_pcie_tunnel_reset_hardware(struct apple_pcie_port *port)
{
    (void)port;
    reset_hw_calls++;
}
static void apple_pcie_tunnel_restore_irq_hw(struct apple_pcie_port *port)
{
    (void)port;
    restore_irq_calls++;
}
static int apple_pcie_tunnel_release_reset(struct apple_pcie_port *port)
{
    (void)port;
    release_reset_calls++;
    return 0;
}
static void apple_pcie_tunnel_link_up(struct apple_pcie *pcie) { (void)pcie; }
static void usleep_range(unsigned long a, unsigned long b) { (void)a; (void)b; }
static void msleep(unsigned int ms)
{
    if (ms == 100)
        msleep_100_calls++;
}

static void apple_pcie_tunnel_apply_tunable(void __iomem *base,
                                            struct apple_tunable *tunable)
{
    assert(base != NULL && tunable != NULL);
    step_seq++;
    if (strcmp(tunable->tag, "oe_fabric") == 0)
        seq_oe_fabric = step_seq;
    else if (strcmp(tunable->tag, "rc") == 0)
        seq_rc_tunable = step_seq;
}

static u32 apple_pcie_port_readl(struct apple_pcie_port *port, u32 offset)
{
    (void)port;
    if (offset == PORT_STATUS) {
        step_seq++;
        if (!seq_ready_poll)
            seq_ready_poll = step_seq;
        ready_seen = true;
        return PORT_STATUS_READY;
    }
    if (offset == PORT_INTSTAT)
        return reg_intstat;
    if (offset == PORT_LINKSTS)
        return reg_linksts;
    return 0x100 + offset;
}

static void apple_pcie_port_writel(struct apple_pcie_port *port, u32 val, u32 offset)
{
    (void)port;
    if (offset == PORT_INTSTAT) {
        reg_intstat &= ~val;
    } else if (offset == PORT_LTSSMCTL && (val & PORT_LTSSMCTL_START)) {
        ltssm_starts++;
        if (transient_link_down_left > 0) {
            transient_link_down_left--;
            reg_intstat |= BIT(PORT_INT_LINK_DOWN);
            reg_linksts = 0;
        } else if (link_up_after_ltssm) {
            reg_intstat |= BIT(PORT_INT_LINK_UP);
            reg_linksts = PORT_LINKSTS_UP;
        }
    } else if (offset == PORT_INTMSK) {
        reg_intmask = val;
    }
}

static void apple_pcie_port_rmw_set(struct apple_pcie_port *port, u32 set, u32 offset)
{
    (void)port; (void)set; (void)offset;
}

static void apple_pcie_port_rmw_clear(struct apple_pcie_port *port, u32 clr, u32 offset)
{
    (void)port;
    if (offset == PORT_APPCLK && (clr & PORT_APPCLK_CGDIS)) {
        step_seq++;
        seq_cgdis_clear = step_seq;
    }
}

#define read_poll_timeout_atomic(op, val, cond, delay_us, timeout_us, sleep_before, args...) \
    ({ (void)(delay_us); (void)(timeout_us); (void)(sleep_before); \
       (val) = op(args); (cond) ? 0 : -ETIMEDOUT; })

/* PRODUCTION */

static void reset_env(struct device *dev, struct apple_pcie *pcie,
                      struct apple_pcie_port *port, struct pci_config_window *cfg,
                      const struct hw_info *hw,
                      struct apple_tunable *t_dbg, struct apple_tunable *t_fab,
                      struct apple_tunable *t_oe, struct apple_tunable *t_rc,
                      struct apple_tunable *t_port)
{
    static int dummy_dbg, dummy_fab, dummy_oe, dummy_rc, dummy_port, dummy_rst;
    static struct device_node np = { .name = "pci@0,0" };

    warn_calls = dart_save_calls = hierarchy_lost_calls = 0;
    dart_save_rc = tunnel_stop_rc = 0;
    reset_hw_calls = pulse_intr2axi_calls = release_reset_calls = 0;
    restore_irq_calls = rid2sid_writes = msleep_100_calls = ltssm_starts = 0;
    transient_link_down_left = 0;
    link_up_after_ltssm = true;
    ready_seen = false;
    step_seq = seq_cgdis_clear = seq_oe_fabric = seq_rc_tunable = seq_ready_poll = 0;
    reg_linksts = reg_intstat = reg_intmask = 0;

    memset(dev, 0, sizeof(*dev));
    memset(pcie, 0, sizeof(*pcie));
    memset(port, 0, sizeof(*port));
    memset(cfg, 0, sizeof(*cfg));
    dev->pcie = pcie;
    cfg->win = &dummy_rc;
    pcie->dev = dev;
    pcie->hw = hw;
    pcie->cfg = cfg;
    pcie->debug_base = &dummy_dbg;
    pcie->fabric_base = &dummy_fab;
    pcie->oe_fabric_base = &dummy_oe;
    pcie->debug_tunable = t_dbg;
    pcie->fabric_tunable = t_fab;
    pcie->oe_fabric_tunable = t_oe;
    pcie->rc_tunable = t_rc;
    pcie->reset = &dummy_rst;
    list_init(&pcie->ports);

    port->pcie = pcie;
    port->np = &np;
    port->base = &dummy_port;
    port->tunable = t_port;
    port->sid_map[0] = 0x3;
    port->sid_map_sz = 2;
    port->saved_intmask = 0xdeadbeefU;
    list_add_tail(&port->entry, &pcie->ports);
}

int main(void)
{
    struct device dev;
    struct apple_pcie pcie;
    struct apple_pcie_port port;
    struct pci_config_window cfg;
    const struct hw_info hw = { .port_perst = PORT_PERST };
    struct apple_tunable t_dbg = { "debug" }, t_fab = { "fabric" };
    struct apple_tunable t_oe = { "oe_fabric" }, t_rc = { "rc" }, t_port = { "port" };

    /* 1. Non-retained T8103 (kernel_init, !power_retained, cold_restored=false):
     *    must apply oe_fabric_tunable and clear APPCLK_CGDIS before READY poll,
     *    then run M1 3x LTSSM retry recovering transient LINK_DOWN + msleep(100). */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = true;
    pcie.power_retained = false;
    transient_link_down_left = 1;
    assert(apple_pcie_tunnel_start(&port, false) == 0);
    assert(reset_hw_calls == 1);
    assert(seq_cgdis_clear > 0 && seq_oe_fabric > seq_cgdis_clear);
    assert(seq_rc_tunable > seq_oe_fabric && seq_ready_poll > seq_rc_tunable);
    assert(restore_irq_calls == 1 && rid2sid_writes == 2 && release_reset_calls == 1);
    assert(ltssm_starts == 2 && msleep_100_calls == 1);
    assert(port.started && reg_intmask == 0xdeadbeefU);

    /* 2. Non-retained T8103 after apple_pcie_reset_for_resume (cold_restored=true):
     *    must NOT replay reset_hardware() and must use M1 activation + retry. */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = true;
    pcie.power_retained = false;
    transient_link_down_left = 1;
    assert(apple_pcie_tunnel_start(&port, true) == 0);
    assert(reset_hw_calls == 0 && seq_oe_fabric == 0);
    assert(pulse_intr2axi_calls == 1 && release_reset_calls == 1);
    assert(ltssm_starts == 2 && msleep_100_calls == 1 && port.started);

    /* 3. Non-retained Intr2AXI host (!kernel_init, e.g. J416c/T600x):
     *    must still poll READY before rc_tunable and use single-shot LTSSM start. */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = false;
    pcie.power_retained = false;
    pcie.oe_fabric_base = NULL;
    pcie.oe_fabric_tunable = NULL;
    assert(apple_pcie_tunnel_start(&port, false) == 0);
    assert(reset_hw_calls == 1);
    assert(seq_ready_poll > 0 && seq_rc_tunable > seq_ready_poll);
    assert(seq_cgdis_clear > seq_rc_tunable);
    assert(ltssm_starts == 1 && msleep_100_calls == 0 && port.started);

    /* 4. stop_for_sleep() enables can_reset on non-retained T8103 (DART_T8020 ok). */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = true;
    pcie.power_retained = false;
    port.started = true;
    apple_pcie_stop_for_sleep(&dev);
    assert(dart_save_calls == 1 && warn_calls == 0);
    assert(pcie.reset_on_resume == true && hierarchy_lost_calls == 1);

    /* 5. stop_for_sleep() stays quiet on -EOPNOTSUPP (non-T8020 DART like T8122/T8132). */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = true;
    pcie.power_retained = false;
    port.started = true;
    dart_save_rc = -EOPNOTSUPP;
    apple_pcie_stop_for_sleep(&dev);
    assert(dart_save_calls == 1 && warn_calls == 0 && pcie.reset_on_resume == false);

    /* 6. stop_for_sleep() still warns on genuine DART save failures. */
    reset_env(&dev, &pcie, &port, &cfg, &hw, &t_dbg, &t_fab, &t_oe, &t_rc, &t_port);
    pcie.kernel_init = true;
    pcie.power_retained = false;
    port.started = true;
    dart_save_rc = -EIO;
    apple_pcie_stop_for_sleep(&dev);
    assert(dart_save_calls == 1 && warn_calls == 1 && pcie.reset_on_resume == false);

    puts("PASS: T8103 non-retained tunnel restart, oe-fabric tunable, M1 retry, and stop_for_sleep can_reset");
    return 0;
}
'''


def test_t8103_tunnel_restart(out, pci):
    prod = '\n'.join((
        function(pci, 'apple_pcie_tunnel_train_m1'),
        function(pci, 'apple_pcie_tunnel_start'),
        function(pci, 'apple_pcie_stop_for_sleep'),
    ))
    base = T8103_TUNNEL_RESTART_FIXTURE.replace('/* PRODUCTION */', prod)
    muts = {
        't8103-restart-drop-oe-fabric': (
            'if (pcie->oe_fabric_base && pcie->oe_fabric_tunable)\n'
            '\t\t\tapple_pcie_tunnel_apply_tunable(pcie->oe_fabric_base,\n'
            '\t\t\t\t\t\t\tpcie->oe_fabric_tunable);',
            ''),
        't8103-restart-drop-can-reset': (
            'can_reset = pcie->kernel_init && pcie->reset &&',
            'can_reset = pcie->kernel_init && pcie->power_retained && pcie->reset &&'),
        't8103-restart-drop-m1-retry': (
            '\tif (pcie->kernel_init) {\n'
            '\t\tret = apple_pcie_tunnel_train_m1(port);\n'
            '\t\tif (ret)\n'
            '\t\t\treturn ret;\n'
            '\t} else {',
            '\tif (false) {\n'
            '\t\tret = apple_pcie_tunnel_train_m1(port);\n'
            '\t\tif (ret)\n'
            '\t\t\treturn ret;\n'
            '\t} else {'),
        't8103-restart-drop-cold-restored': (
            'bool state_retained = pcie->power_retained || cold_restored;',
            'bool state_retained = pcie->power_retained; (void)cold_restored;'),
        't8103-restart-warn-eopnotsupp': (
            'if (ret != -EOPNOTSUPP)\n'
            '\t\t\t\tdev_warn(dev, "PCIe-C cold resume unavailable: DART save failed: %d\\n",',
            'if (true)\n'
            '\t\t\t\tdev_warn(dev, "PCIe-C cold resume unavailable: DART save failed: %d\\n",'),
    }
    cases = {'t8103-restart-production': base}
    for name, (old, new) in muts.items():
        assert base.count(old) == 1, name
        cases[name] = base.replace(old, new)
    run_cases(out, cases,
              extra_flags=('-Wextra', '-Wno-unused-parameter', '-g',
                           '-fsanitize=address,undefined'))

def test_cio_link_retry(out, acio):
    worker = function(acio, 'apple_cio_link_lost_work')
    cases = {
        'cio-link-retry-production': worker,
        'cio-link-drop-retry': worker.replace('goto retry', 'return').replace('retry:', ''),
        'cio-link-replace-newer': worker.replace('queue_delayed_work(', 'mod_delayed_work('),
        'cio-link-ignore-generation': worker.replace('acio->start_gen != READ_ONCE(acio->link_lost_gen)', 'false'),
    }
    run_cases(out, {k: CIO_LINK_RETRY_FIXTURE.replace('/* PRODUCTION */', v)
                    for k, v in cases.items()})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    pci = pcie_source()
    aspm = (ROOT / 'drivers/pci/pcie/aspm.c').read_text()
    pci_core = (ROOT / 'drivers/pci/pci.c').read_text()
    pci_drv = (ROOT / 'drivers/pci/pci-driver.c').read_text()
    acio = (ROOT / 'drivers/thunderbolt/apple.c').read_text()
    defines = '\n'.join(re.findall(r'^#define (?:[^\n]*\\\n)*[^\n]*$', pci, re.M))
    info = re.search(r'^struct hw_info \{.*?\n\};\n', pci, re.M | re.S)[0]
    info += pci[pci.index('static const struct hw_info t8103_hw = {'):
                pci.index('static const struct of_device_id apple_pcie_of_match[];')]
    matches = re.search(r'static const struct of_device_id apple_pcie_of_match\[\] = \{.*?\n\};', pci, re.S)[0]
    production = '\n'.join((defines, info, matches,
                            function(pci, 'apple_pcie_tunnel_needs_cold_init'),
                            function(acio, 'apple_cio_pciec_eligible'),
                            function(acio, 'apple_cio_pcie_tunnel_is_preinitialized')))
    code = FIXTURE.replace('/* PRODUCTION */', production)
    aspm_struct = re.search(r'^struct pcie_link_state \{.*?\n\};', aspm, re.M | re.S)[0]
    aspm_helpers = '''
#define PCIE_ASPM_RETRY_DELAY (HZ / 10)
#define PCIE_ASPM_MAX_RETRIES 8
#define PCIE_ASPM_SNAP_STACK_MAX 8
struct pcie_aspm_lnkctl_stage {
    struct pci_dev *dev;
    u16 lnkctl;
};
static int policy_to_aspm_state(struct pcie_link_state *link)
{
    return link->aspm_default;
}
static int policy_to_clkpm_state(struct pcie_link_state *link)
{
    return link->clkpm_default;
}
static int aspm_policy;
#define POLICY_POWERSAVE 2
#define POLICY_POWER_SUPERSAVE 3
static int pcie_aspm_sanity_check(struct pci_dev *pdev) { (void)pdev; return 0; }
static void pcie_aspm_cap_init(struct pcie_link_state *link, int blacklist) { (void)link; (void)blacklist; }
static void pcie_clkpm_cap_init(struct pcie_link_state *link, int blacklist) { (void)link; (void)blacklist; }
static void pcie_clkpm_override_default_link_state(struct pcie_link_state *link) { (void)link; }
static bool pcie_aspm_port_suppressed_locked(struct pci_dev *parent);
static int pcie_reconfigure_bridge_ltr_locked(struct pci_dev *bridge, bool deferred);
static bool pcie_aspm_link_managed(struct pci_dev *parent,
                                   struct pci_dev *pdev);
static void pcie_aspm_restore_l1ss_mask(struct pci_dev *parent,
                                        struct pci_dev *pdev,
                                        u32 *pl_ctl1, u32 *cl_ctl1);
static bool pcie_aspm_restore_l1_2_update(struct pci_dev *parent,
                                          struct pci_dev *pdev,
                                          bool ltr_failed, bool timing_failed);
static void pcie_aspm_restore_l1ss_sync(struct pci_dev *parent,
                                        struct pci_dev *pdev,
                                        u32 pl_ctl1, u32 cl_ctl1,
                                        bool force_resync, bool invalidate_hw);
static void pcie_aspm_pm_state_change_deferred(struct pci_dev *pdev);
static void pci_restore_ltr_failed_locked(struct pci_dev *dev);
static void pci_restore_aspm_lnkctl_failed_locked(struct pci_dev *dev);
static void pcie_aspm_devctl2_saved_locked(struct pci_dev *dev);
static void apple_pcie_hib_l1ss_work_fn(struct work_struct *work);
'''
    pci_hdr = (ROOT / 'drivers/pci/pci.h').read_text()
    aspm_prod = '\n'.join((aspm_struct, aspm_helpers,
                           function(pci_hdr, 'pci_aspm_unmanaged_cache_valid', allow_inline=True),
                           function(pci_hdr, 'pci_dev_ltr_path', allow_inline=True),
                           *(function(aspm, n) for n in (
                               'pci_read_ltr_state_locked',
                               'pci_commit_ltr_state_locked',
                               'pci_restore_ltr_state_locked',
                               'pcie_aspm_l1ss_hw_lock_irqsave',
                               'pcie_aspm_l1ss_hw_unlock_irqrestore',
                               'pcie_l1ss_ctl_update',
                               'pcie_l1ss_ctl1_update',
                               'pci_function_0',
                               'pcie_aspm_ltr_pending',
                               'pcie_aspm_ltr_lat_restored',
                               'pcie_aspm_partner_ltr_ok',
                               'pcie_aspm_retry_ltr_restore_locked',
                               'pci_update_aspm_saved_state_val',
                               'pcie_aspm_queue_work',
                               'pcie_lnkctl_clear_and_set_word',
                               'pcie_aspm_suppress_bus_hw_locked',
                               'pcie_aspm_l1_2_ltr_ready',
                               'pci_l1ss_ltr_ready',
                               'pcie_aspm_request_unmanaged_restore_locked',
                               'pci_read_aspm_l1ss_raw_locked',
                               'pci_commit_aspm_l1ss_state_vals_locked',
                               'pci_read_aspm_l1ss_state_locked',
                               'pci_commit_aspm_l1ss_state_locked',
                               'pci_commit_aspm_l1ss_disabled_locked',
                               'pci_save_aspm_l1ss_state_locked',
                               'pci_save_aspm_l1ss_state',
                               'pcie_aspm_snapshot_bus_locked',
                               'pci_restore_aspm_l1ss_state_locked',
                               'pci_restore_aspm_l1ss_state',
                               'pcie_aspm_link_managed',
                               'pcie_aspm_schedule_retry_locked',
                               'pcie_set_clkpm_nocheck_locked',
                               'pcie_set_clkpm',
                               'calc_l0s_latency',
                               'calc_l0s_acceptable',
                               'calc_l1_latency',
                               'calc_l1_acceptable',
                               'calc_l12_pwron',
                               'encode_l12_threshold',
                               'pcie_aspm_check_latency',
                               'aspm_calc_l12_info',
                               'aspm_l1ss_init',
                               'pcie_config_aspm_l1ss',
                               'pcie_link_has_aspm_override',
                               'pcie_aspm_override_default_link_state',
                               'pcie_config_aspm_dev',
                               'pcie_aspm_l1ss_ctl1_to_state',
                               'pcie_aspm_restore_l1ss_mask',
                               'pcie_aspm_restore_l1_2_update',
                               'pcie_aspm_restore_l1ss_timing_locked',
                               'pcie_aspm_restore_l1ss_sync',
                               'pcie_aspm_snapshot_link_locked',
                               '__pcie_config_aspm_link_locked',
                               'pcie_config_aspm_link_locked',
                               'pcie_config_aspm_link',
                               'pcie_config_aspm_path',
                               'free_link_state',
                               'alloc_pcie_link_state',
                               'pcie_aspm_refresh_sysfs_visibility',
                               'pcie_aspm_init_link_state',
                               'pci_configure_ltr',
                               'pcie_update_aspm_capable',
                               'pcie_aspm_exit_link_state_locked',
                               'pcie_aspm_exit_link_state',
                               'pcie_aspm_pm_state_change',
                               'pcie_aspm_get_link',
                               'pcie_aspm_enabled',
                               'aspm_attr_show_common',
                               'aspm_attr_store_common',
                               'clkpm_show',
                               'clkpm_store',
                               'aspm_ctrl_attrs_are_visible',
                               'pcie_aspm_port_suppressed_locked',
                               'pcie_aspm_upstream_ltr_ready_locked',
                               'pcie_reconfigure_bridge_ltr_locked',
                               'pci_bridge_reconfigure_ltr',
                               'pcie_aspm_unmanaged_target_aspmc',
                               'pcie_aspm_clear_unmanaged_cache_locked',
                               'pcie_aspm_unmanaged_l1ss_restore',
                               'pcie_aspm_pm_work_fn',
                               'pcie_aspm_init_dev',
                               'pcie_aspm_pm_state_change_deferred',
                               'pcie_aspm_reset_port',
                               'pcie_aspm_reset_begin',
                               'pcie_aspm_recovery_begin',
                               'pcie_aspm_recovery_mark_failed',
                               'pcie_aspm_driver_mark_failed',
                               'pcie_aspm_driver_clear_failed',
                               'pci_restore_ltr_failed_locked',
                               'pci_restore_aspm_lnkctl_failed_locked',
                               'pcie_aspm_devctl2_saved_locked',
                               'pcie_aspm_l1ss_recovery_blocked_locked',
                               'pcie_aspm_l1ss_disconnected_locked',
                               'pcie_aspm_reset_release',
                               'pcie_aspm_reset_end',
                               'pcie_aspm_recovery_end',
                               'pcie_aspm_l1ss_hw_exec',
                               'pcie_aspm_l1ss_sleep_begin_locked',
                               'pcie_aspm_l1ss_sleep_end')),
                           function(pci_core, 'pci_pm_notify_host'),
                           function(pci_core, 'pci_pm_notify_state_change'),
                           function(pci_core, 'pci_pm_notify_resume'),
                           function(pci_core, 'pci_set_low_power_state'),
                           function(pci_core, 'pcie_cap_read_saved_word'),
                           function(pci_core, 'pci_save_pcie_state_commit'),
                           function(pci_core, 'pci_save_state'),
                           function(pci_core, 'pci_restore_pcie_state'),
                           function(pci_core, 'pci_pm_reset'),
                           function(pci_drv, 'pci_pm_default_resume_early'),
                           function(pci_drv, 'pci_pm_runtime_resume')))
    l1ss_structs = pci[pci.index('struct apple_pcie_hib_l1ss {'):
                       pci.index('static int apple_pcie_cfg_read_u32(')]
    s2idle_prod = '\n'.join((defines, info, matches, aspm_prod, l1ss_structs,
                             function(pci, 'apple_pcie_adopted_link_up', allow_inline=True),
                             *(function(pci, n) for n in (
                                 'apple_pcie_pd_notify',
                                 'apple_pcie_release_domains',
                                 'apple_pcie_hold_domains',
                                 'apple_pcie_can_keep_link',
                                 'apple_pcie_keep_link',
                                 'apple_pcie_links_live',
                                 'apple_pcie_adopted_links_ready',
                                 'apple_pcie_adopted_sleep_host',
                                 'apple_pcie_cfg_read_u32',
                                 'apple_pcie_cfg_write_u32',
                                 'apple_pcie_lnkctl_read',
                                 'apple_pcie_lnkctl_write',
                                 'apple_pcie_hib_save_lnkctl',
                                 'apple_pcie_hib_merge_aspm',
                                 'apple_pcie_hib_orig_fn_lnkctl',
                                 'apple_pcie_hib_link_present',
                                 'apple_pcie_t6050_link_warm_reset',
                                 'apple_pcie_hib_rpm_add',
                                 'apple_pcie_hib_rpm_pin_cb',
                                 'apple_pcie_hib_rpm_release',
                                 'apple_pcie_hib_restore_aspm',
                                 'apple_pcie_link_set_l1ss_hw',
                                 'apple_pcie_link_set_l1ss',
                                 'apple_pcie_hib_disable_l1ss_hw',
                                 'apple_pcie_hib_disable_l1ss_link',
                                 'apple_pcie_hib_restore_l1ss_link',
                                 'apple_pcie_hib_disable_l1ss_cb',
                                 'apple_pcie_hib_free_l1ss',
                                 'apple_pcie_hib_retain_failed',
                                 'apple_pcie_hib_restore_l1ss_locked',
                                 'apple_pcie_hib_restore_l1ss',
                                 'apple_pcie_hib_l1ss_work_fn',
                                 'apple_pcie_pm_state_change',
                                 'apple_pcie_hib_l1ss_pci_notify',
                                 'apple_pcie_hib_recheck_l1ss_hw',
                                 'apple_pcie_hib_recheck_l1ss_link',
                                 'apple_pcie_hib_recheck_l1ss_cb',
                                 'apple_pcie_hib_recheck_l1ss',
                                 'apple_pcie_s2r_reinit',
                                 'apple_pcie_l1ss_hold',
                                 'apple_pcie_l1ss_release',
                                 'apple_pcie_prepare',
                                 'apple_pcie_suspend',
                                 'apple_pcie_complete'))))
    s2idle_code = S2IDLE_FIXTURE.replace('/* PRODUCTION */', s2idle_prod)
    t8103_old = '\t.posted_endpoint_bars\t= true,\n\t.s2idle_hold_domain\t= true,\n};'
    t6050_old = ('\t.mps_timers\t\t= true,\n\t.s2idle_hold_domain\t= true,\n'
                 '\t.egpu_max_mrrs\t\t= 128,\n')
    t8152_old = '\t.mps_timers\t\t= true,\n\t.s2idle_hold_domain\t= true,\n};'
    s2idle_muts = {
        'drop-t8103-hold': (t8103_old, '\t.posted_endpoint_bars\t= true,\n};'),
        'drop-t6050-hold': (t6050_old, '\t.mps_timers\t\t= true,\n\t.egpu_max_mrrs\t\t= 128,\n'),
        'drop-t8152-hold': (t8152_old, '\t.mps_timers\t\t= true,\n};'),
        'drop-prepare-guard': (
            'pm_suspend_target_state != PM_SUSPEND_ON &&\n'
            '\t    !apple_pcie_can_keep_link(pcie)',
            'pm_suspend_target_state != PM_SUSPEND_ON &&\n\t    false'),
        'drop-keep-link-param': (
            'if (!READ_ONCE(s2idle_keep_link) || !pm_suspend_no_platform())',
            'if (!pm_suspend_no_platform())'),
        'drop-no-platform-check': (
            'if (!READ_ONCE(s2idle_keep_link) || !pm_suspend_no_platform())',
            'if (!READ_ONCE(s2idle_keep_link))'),
        'drop-init-check': (
            'if (!(pcie->kernel_init || pcie->tunnel_cold_init))',
            'if (false)'),
        'drop-bus-stopped-check': (
            'if (pcie->bus_stopped || pcie->resume_failed)',
            'if (pcie->resume_failed)'),
        'drop-resume-failed-check': (
            'if (pcie->bus_stopped || pcie->resume_failed)',
            'if (pcie->bus_stopped)'),
        'drop-domain-policy-check': (
            'if (!pcie->power_retained && !pcie->hw->s2idle_hold_domain)',
            'if (false)'),
        'skip-domain-release': (
            'dev_pm_genpd_remove_notifier(pd->dev);', '(void)pd;'),
        'ignore-domain-off': (
            'if (!dev_pm_genpd_is_on(pd->dev)) {', 'if (false) {'),
        'drop-adopted-prepare-guard': (
            'if (pcie && pm_suspend_target_state != PM_SUSPEND_ON &&\n'
            '\t    apple_pcie_adopted_sleep_host(pcie)) {',
            'if (false) {'),
        'drop-adopted-fw-sleep-guard': (
            'ret = pcie->t6050_port && pcie->t6050_dart ? 0 : -EBUSY;',
            'ret = 0;'),
        'drop-adopted-parked-skip': (
            'if (pcie->t6050_parked & BIT(port->idx))\n\t\t\tcontinue;',
            'if (false)\n\t\t\tcontinue;'),
        'drop-l1ss-parent-lnkctl-retain': (
            'restore_plnkctl =\n'
            '\t\t\t\tapple_pcie_hib_merge_aspm(plnkctl, saved->pl_lnkctl);',
            'restore_plnkctl = plnkctl;'),
        'drop-l1ss-fn-lnkctl-retain': (
            'restore_fn_lnkctl[nfn] =\n'
            '\t\t\t\t\tapple_pcie_hib_merge_aspm(fn_lnkctl[nfn], orig);',
            '(void)orig;\n\t\t\t\trestore_fn_lnkctl[nfn] = fn_lnkctl[nfn];'),
        'merge-l1ss-parent-aspm-on-complete': (
            'if (rollback)\n'
            '\t\t\trestore_plnkctl =\n'
            '\t\t\t\tapple_pcie_hib_merge_aspm(plnkctl, saved->pl_lnkctl);',
            'if (true)\n'
            '\t\t\trestore_plnkctl =\n'
            '\t\t\t\tapple_pcie_hib_merge_aspm(plnkctl, saved->pl_lnkctl);'),
        'merge-l1ss-fn-aspm-on-complete': (
            'if (rollback) {\n'
            '\t\t\t\tu16 orig = apple_pcie_hib_orig_fn_lnkctl(saved,',
            'if (true) {\n'
            '\t\t\t\tu16 orig = apple_pcie_hib_orig_fn_lnkctl(saved,'),
        'drop-suspend-l1ss-recheck': (
            'if (pcie && apple_pcie_s2r_reinit(pcie) &&\n'
            '\t    pm_suspend_target_state != PM_SUSPEND_TO_IDLE &&\n'
            '\t    pm_suspend_target_state != PM_SUSPEND_ON)\n'
            '\t\treturn apple_pcie_hib_recheck_l1ss(pcie);',
            'if (false)\n'
            '\t\treturn apple_pcie_hib_recheck_l1ss(pcie);'),
        'drop-recheck-aspm-restore': (
            '\tif (ret && hw->restore_aspm_on_err)\n'
            '\t\tapple_pcie_hib_restore_aspm(parent, saved);',
            '\tif (false)\n'
            '\t\tapple_pcie_hib_restore_aspm(parent, saved);'),
        'drop-recheck-vid-err': (
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret) {\n'
            '\t\twalk->err = ret;\n'
            '\t\treturn 1;\n'
            '\t}\n'
            '\tif (id == U32_MAX)\n'
            '\t\treturn 0;\n\n'
            '\trctx = (struct apple_pcie_l1ss_recheck_ctx){',
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret || id == U32_MAX)\n'
            '\t\treturn 0;\n\n'
            '\trctx = (struct apple_pcie_l1ss_recheck_ctx){'),
        'drop-pcipm-d0-mask': (
            '\t\t\tif (((pl_ctl1 | cl_ctl1) & APPLE_PCIE_L1SS_PCIPM_MASK) &&\n'
            '\t\t\t    (READ_ONCE(parent->current_state) != PCI_D0 ||\n'
            '\t\t\t     READ_ONCE(child->current_state) != PCI_D0)) {',
            '\t\t\tif (false) {'),
        'drop-live-ctl1-clear': (
            'ret = apple_pcie_cfg_write_u32(child, child->l1ss + PCI_L1SS_CTL1,\n'
            '\t\t\t\t\t       cur_cl_ctl1 & ~PCI_L1SS_CTL1_L1SS_MASK);',
            'ret = apple_pcie_cfg_write_u32(child, child->l1ss + PCI_L1SS_CTL1,\n'
            '\t\t\t\t\t       cl_ctl1 & ~PCI_L1SS_CTL1_L1SS_MASK);'),
        'drop-partial-enable-unwind': (
            'unwind_l1ss:\n'
            '\t/* Only clear parent L1SS enables if child clear succeeded (child-first). */\n'
            '\tif (apple_pcie_cfg_write_u32(child, child->l1ss + PCI_L1SS_CTL1,\n'
            '\t\t\t\t     cl_ctl1 & ~PCI_L1SS_CTL1_L1SS_MASK) ||\n'
            '\t    apple_pcie_cfg_write_u32(parent, parent->l1ss + PCI_L1SS_CTL1,\n'
            '\t\t\t\t     pl_ctl1 & ~PCI_L1SS_CTL1_L1SS_MASK))\n'
            '\t\tl1ss_unwind_failed = true;',
            'unwind_l1ss:'),
        'drop-restore-rescan-lock': (
            '\tpci_lock_rescan_remove();\n'
            '\tapple_pcie_hib_restore_l1ss_locked(pcie, rollback);',
            '\tapple_pcie_hib_restore_l1ss_locked(pcie, rollback);'),
        'drop-restore-link-present': (
            '\tif (!apple_pcie_hib_link_present(parent, child))\n'
            '\t\treturn -ENODEV;',
            '\tif (!parent->subordinate)\n'
            '\t\treturn -ENODEV;'),
        'drop-restore-vid-err-retain': (
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret)\n'
            '\t\treturn ret == -ENODEV ? -EIO : ret;',
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret)\n'
            '\t\treturn -ENODEV;'),
        'drop-config-enodev-remap': (
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret)\n'
            '\t\treturn ret == -ENODEV ? -EIO : ret;\n'
            '\tif (id == U32_MAX)',
            '\tret = pcibios_err_to_errno(pci_read_config_dword(child, PCI_VENDOR_ID, &id));\n'
            '\tif (ret)\n'
            '\t\treturn ret;\n'
            '\tif (id == U32_MAX)'),
        'drop-d3cold-ff-retain': (
            '\tif (id == U32_MAX) {\n'
            '\t\tctx->id_unavail = true;\n'
            '\t\treturn -EAGAIN;\n'
            '\t}\n\n'
            '\t/*',
            '\tif (id == U32_MAX) {\n'
            '\t\tctx->id_unavail = true;\n'
            '\t\treturn -ENODEV;\n'
            '\t}\n\n'
            '\t/*'),
        'drop-d0-timing-requeue': (
            '\t\tif (!recovery_blocked && !reset_deferred && both_d0) {\n'
            '\t\t\tif (saved->retry_count < APPLE_PCIE_L1SS_MAX_RETRIES) {',
            '\t\tif (false && !recovery_blocked && !reset_deferred && both_d0) {\n'
            '\t\t\tif (saved->retry_count < APPLE_PCIE_L1SS_MAX_RETRIES) {'),
        'drop-worker-rollback-intent': (
            '\t\tctx = (struct apple_pcie_l1ss_restore_ctx){\n'
            '\t\t\t.saved = saved,\n'
            '\t\t\t.rollback = saved->rollback_pending,\n'
            '\t\t\t.from_work = true,\n'
            '\t\t};',
            '\t\tctx = (struct apple_pcie_l1ss_restore_ctx){\n'
            '\t\t\t.saved = saved,\n'
            '\t\t\t.from_work = true,\n'
            '\t\t};'),
        'drop-rollback-retain-timing': (
            '\tif (!READ_ONCE(pcie->hib_l1ss_closing)) {\n'
            '\t\tbool both_d0 = READ_ONCE(saved->parent->current_state) == PCI_D0 &&\n'
            '\t\t\t       READ_ONCE(saved->child->current_state) == PCI_D0;\n\n'
            '\t\tsaved->timing_pending = true;',
            '\tif (!ctx->rollback && !READ_ONCE(pcie->hib_l1ss_closing)) {\n'
            '\t\tbool both_d0 = READ_ONCE(saved->parent->current_state) == PCI_D0 &&\n'
            '\t\t\t       READ_ONCE(saved->child->current_state) == PCI_D0;\n\n'
            '\t\tsaved->timing_pending = true;'),
        'drop-core-d0-check': (
            '\tif (READ_ONCE(parent->current_state) != PCI_D0 ||\n'
            '\t    READ_ONCE(child->current_state) != PCI_D0) {\n'
            '\t\tu32 deferred_state;',
            '\tif (false) {\n'
            '\t\tu32 deferred_state;'),
        'copy-stale-pcipm-on-d3hot-resync': (
            '\t\tdeferred_state = state & ~PCIE_LINK_STATE_L1_SS_PCIPM;\n'
            '\t\tif (wanted & PCIE_LINK_STATE_L1_SS_PCIPM) {',
            '\t\tdeferred_state = (state & ~PCIE_LINK_STATE_L1_SS_PCIPM) |\n'
            '\t\t\t\t (link->aspm_enabled & PCIE_LINK_STATE_L1_SS_PCIPM);\n'
            '\t\tif ((wanted & PCIE_LINK_STATE_L1_SS_PCIPM) & ~deferred_state) {'),
        'drop-worker-err-rearm-deferred': (
            '\t\tlink->aspm_enabled = 0;\n'
            '\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);\n'
            '\t\tWRITE_ONCE(parent->aspm_l1ss_resync, 1);\n'
            '\t\tif (schedule_retry)\n'
            '\t\t\tpcie_aspm_schedule_retry_locked(parent, link);\n'
            '\t\treturn ret;',
            '\t\tlink->aspm_enabled = 0;\n'
            '\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);\n'
            '\t\tWRITE_ONCE(parent->aspm_l1ss_resync, 1);\n'
            '\t\t(void)schedule_retry;\n'
            '\t\treturn ret;'),
        'drop-lnkctl-err-l1ss-unwind': (
            '\t\tpcie_aspm_suppress_bus_hw_locked(parent, child, l1ss_programmed);',
            '\t\tpcie_aspm_suppress_bus_hw_locked(parent, child, false);'),
        'clear-resync-before-sleep-end-retry': (
            '\t\t} else if (!ret) {\n'
            '\t\t\tbool did_snapshot = false;\n\n'
            '\t\t\tlink->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;\n'
            '\t\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);',
            '\t\t} else if (!ret) {\n'
            '\t\t\tbool did_snapshot = false;\n\n'
            '\t\t\tlink->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;\n'
            '\t\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);\n'
            '\t\t\tWRITE_ONCE(pdev->aspm_l1ss_resync, 0);'),
        'drop-aspm-sleep-disable-mask': (
            'state &= (link->aspm_capable & ~link->aspm_disable &\n'
            '\t\t  ~READ_ONCE(link->aspm_sleep_disable));',
            'state &= (link->aspm_capable & ~link->aspm_disable);'),
        'drop-default-resume-early-notify': (
            '\tpci_pme_restore(pci_dev);\n'
            '\tpci_pm_notify_resume(pci_dev);',
            '\tpci_pme_restore(pci_dev);'),
        'sync-default-resume-early-notify': (
            '\tpci_pme_restore(pci_dev);\n'
            '\tpci_pm_notify_resume(pci_dev);',
            '\tpci_pme_restore(pci_dev);\n'
            '\tpci_pm_notify_state_change(pci_dev, false);'),
        'prelock-link-read': [
            ('\tstruct pcie_link_state *link;\n'
             '\tunsigned long flags;\n'
             '\tbool reset_active = false;\n\n'
             '\t/* Unlocked hint only; pdev->link_state is validated under aspm_lock. */\n'
             '\tif (aspm_disabled || !READ_ONCE(pdev->link_state))',
             '\tstruct pcie_link_state *link = pdev->link_state;\n'
             '\tunsigned long flags;\n'
             '\tbool reset_active = false;\n\n'
             '\tif (aspm_disabled || !link)'),
            ('\t/* free_link_state() clears pdev->link_state under aspm_lock. */\n'
             '\tlink = pdev->link_state;\n',
             ''),
        ],
        'drop-restore-l1ss-sync': (
            '\tif (pcie_aspm_link_managed(parent, pdev)) {\n'
            '\t\tpcie_aspm_restore_l1ss_sync(parent, pdev,\n'
            '\t\t\t\t\t    pl_ctl1 | pl_l1_2_enable,\n'
            '\t\t\t\t\t    cl_ctl1 | cl_l1_2_enable,\n'
            '\t\t\t\t\t    l1_2_recovered ||\n'
            '\t\t\t\t\t    had_timing_failed ||\n'
            '\t\t\t\t\t    ltr_restore_failed ||\n'
            '\t\t\t\t\t    child_l1_masked,\n'
            '\t\t\t\t\t    false);\n'
            '\t}',
            '\tif (false) {\n'
            '\t\tpcie_aspm_restore_l1ss_sync(parent, pdev,\n'
            '\t\t\t\t\t    pl_ctl1 | pl_l1_2_enable,\n'
            '\t\t\t\t\t    cl_ctl1 | cl_l1_2_enable,\n'
            '\t\t\t\t\t    l1_2_recovered ||\n'
            '\t\t\t\t\t    had_timing_failed ||\n'
            '\t\t\t\t\t    ltr_restore_failed ||\n'
            '\t\t\t\t\t    child_l1_masked,\n'
            '\t\t\t\t\t    false);\n'
            '\t}'),
        'drop-restore-l1ss-mask': (
            '\tpcie_aspm_restore_l1ss_mask(parent, pdev, &pl_ctl1, &cl_ctl1);',
            ''),
        'drop-deferred-flag-gate': (
            '\t    || (!aspm_disabled && READ_ONCE(pdev->aspm_pcipm_deferred))',
            '\t    || (!aspm_disabled && READ_ONCE(pdev->link_state))'),
        'drop-freezable-wq': (
            '\tif (!queue_delayed_work(system_freezable_wq, &pdev->aspm_pm_work,\n'
            '\t\t\t\tdelay))',
            '\tif (!queue_delayed_work(system_dfl_wq, &pdev->aspm_pm_work,\n'
            '\t\t\t\tdelay))'),
        'clear-sleep-disable-on-timing-err': (
            '\t\t} else {\n'
            '\t\t\tif (pdev->l1ss_reset_count)\n'
            '\t\t\t\tpdev->l1ss_reset_deferred = 1;\n'
            '\t\t\tlink->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;\n'
            '\t\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);\n'
            '\t\t\tWRITE_ONCE(link->aspm_sleep_disable,\n'
            '\t\t\t\t   READ_ONCE(link->aspm_sleep_disable) |\n'
            '\t\t\t\t   PCIE_LINK_STATE_L1SS);',
            '\t\t} else {\n'
            '\t\t\tif (pdev->l1ss_reset_count)\n'
            '\t\t\t\tpdev->l1ss_reset_deferred = 1;\n'
            '\t\t\tlink->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;\n'
            '\t\t\tWRITE_ONCE(link->aspm_hw_l1ss, 0);\n'
            '\t\t\tWRITE_ONCE(link->aspm_sleep_disable,\n'
            '\t\t\t\t   READ_ONCE(link->aspm_sleep_disable) &\n'
            '\t\t\t\t   ~PCIE_LINK_STATE_L1SS);'),
        'drop-retain-timing-pending': (
            '\tif (!READ_ONCE(pcie->hib_l1ss_closing)) {\n'
            '\t\tbool both_d0 = READ_ONCE(saved->parent->current_state) == PCI_D0 &&\n'
            '\t\t\t       READ_ONCE(saved->child->current_state) == PCI_D0;\n\n'
            '\t\tsaved->timing_pending = true;',
            '\tif (false) {\n'
            '\t\tbool both_d0 = false;\n\n'
            '\t\tsaved->timing_pending = true;'),
        'drop-notify-purge-hib-l1ss': (
            '\tlist_for_each_entry_safe(saved, tmp, &pcie->hib_l1ss, entry) {\n'
            '\t\tif (saved->parent != pdev && saved->child != pdev)\n'
            '\t\t\tcontinue;\n'
            '\t\tlist_del_init(&saved->entry);\n'
            '\t\tpci_dev_put(saved->child);\n'
            '\t\tpci_dev_put(saved->parent);\n'
            '\t\tkfree(saved);\n'
            '\t}',
            ''),
        'drop-work-rescan-lock': (
            '\tpci_lock_rescan_remove();\n\n'
            '\tfor (;;) {',
            '\tfor (;;) {'),
        'drop-retry-pending-cnt': (
            '\t\tsaved = list_first_entry_or_null(&pcie->hib_l1ss_pending,\n'
            '\t\t\t\t\t\t struct apple_pcie_hib_l1ss,\n'
            '\t\t\t\t\t\t entry);\n'
            '\t\tif (saved)\n'
            '\t\t\tlist_del_init(&saved->entry);\n'
            '\t\tmutex_unlock(&pcie->hib_l1ss_lock);',
            '\t\tsaved = list_first_entry_or_null(&pcie->hib_l1ss_pending,\n'
            '\t\t\t\t\t\t struct apple_pcie_hib_l1ss,\n'
            '\t\t\t\t\t\t entry);\n'
            '\t\tif (saved) {\n'
            '\t\t\tlist_del_init(&saved->entry);\n'
            '\t\t\tatomic_dec(&pcie->hib_l1ss_pending_cnt);\n'
            '\t\t}\n'
            '\t\tmutex_unlock(&pcie->hib_l1ss_lock);'),
        'drop-pmcsr-hw-lock': (
            '\tflags = pcie_aspm_l1ss_hw_lock_irqsave();\n'
            '\tWRITE_ONCE(dev->current_state, state);\n'
            '\tret = pcibios_err_to_errno(\n'
            '\t\tpci_write_config_word(dev, dev->pm_cap + PCI_PM_CTRL, pmcsr));\n'
            '\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);',
            '\t(void)flags;\n'
            '\tret = pcibios_err_to_errno(\n'
            '\t\tpci_write_config_word(dev, dev->pm_cap + PCI_PM_CTRL, pmcsr));'),
        'drop-pm-reset-d0-interlock': (
            '\tflags = pcie_aspm_l1ss_hw_lock_irqsave();\n'
            '\tWRITE_ONCE(dev->current_state, PCI_D3hot);\n'
            '\tcsr &= ~PCI_PM_CTRL_STATE_MASK;\n'
            '\tcsr |= PCI_D3hot;\n'
            '\tret = pcibios_err_to_errno(\n'
            '\t\tpci_write_config_word(dev, dev->pm_cap + PCI_PM_CTRL, csr));\n'
            '\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);',
            '\t(void)flags;\n'
            '\tcsr &= ~PCI_PM_CTRL_STATE_MASK;\n'
            '\tcsr |= PCI_D3hot;\n'
            '\tret = pcibios_err_to_errno(\n'
            '\t\tpci_write_config_word(dev, dev->pm_cap + PCI_PM_CTRL, csr));'),
        'drop-save-pcie-hw-lock': [
            ('\tflags = pcie_aspm_l1ss_hw_lock_irqsave();\n'
             '\tif (pci_is_pcie(dev)) {\n'
             '\t\tlnkctl_ret = pcie_cap_read_saved_word(dev, PCI_EXP_LNKCTL,',
             '\tflags = 0;\n'
             '\tif (pci_is_pcie(dev)) {\n'
             '\t\tlnkctl_ret = pcie_cap_read_saved_word(dev, PCI_EXP_LNKCTL,'),
            ('\tWRITE_ONCE(dev->saved_state_valid, 1);\n'
             '\tdev->state_saved = true;\n'
             '\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);',
             '\tWRITE_ONCE(dev->saved_state_valid, 1);\n'
             '\tdev->state_saved = true;\n'
             '\t(void)flags;'),
        ],
        'drop-restore-pcie-hw-lock': (
            '\t\tr = pcibios_err_to_errno(\n'
            '\t\t\tpcie_capability_write_word(dev, PCI_EXP_LNKCTL, lnkctl));\n'
            '\t\tif (!lnkctl_ret)\n'
            '\t\t\tlnkctl_ret = r;\n'
            '\t\tif (lnkctl_ret || parent_aspm_missing)\n'
            '\t\t\tpci_restore_aspm_lnkctl_failed_locked(dev);\n'
            '\t}\n'
            '\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);',
            '\t\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);\n'
            '\t\tr = pcibios_err_to_errno(\n'
            '\t\t\tpcie_capability_write_word(dev, PCI_EXP_LNKCTL, lnkctl));\n'
            '\t\tif (!lnkctl_ret)\n'
            '\t\t\tlnkctl_ret = r;\n'
            '\t\tif (lnkctl_ret || parent_aspm_missing)\n'
            '\t\t\tpci_restore_aspm_lnkctl_failed_locked(dev);\n'
            '\t\tflags = pcie_aspm_l1ss_hw_lock_irqsave();\n'
            '\t}\n'
            '\tpcie_aspm_l1ss_hw_unlock_irqrestore(flags);'),
        'mutex-in-save-aspm-l1ss': (
            '\tspin_lock_irqsave(&aspm_l1ss_hw_lock, flags);\n'
            '\tpci_save_aspm_l1ss_state_locked(pdev);\n'
            '\tspin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);',
            '\t(void)flags;\n'
            '\tmutex_lock(&aspm_lock);\n'
            '\tpci_save_aspm_l1ss_state_locked(pdev);\n'
            '\tmutex_unlock(&aspm_lock);'),
        'drop-disable-hw-lock': (
            '\tret = pcie_aspm_l1ss_hw_exec(child, true, apple_pcie_hib_disable_l1ss_hw,\n'
            '\t\t\t\t     &dhw);',
            '\tret = apple_pcie_hib_disable_l1ss_hw(&dhw);'),
        'drop-complete-parent-aspm-retry': (
            '\t\t\tif (r && enable)\n'
            '\t\t\t\tr = apple_pcie_lnkctl_write(parent,\n'
            '\t\t\t\t\t\t\t    restore_plnkctl);',
            '\t\t\tif (false)\n'
            '\t\t\t\tr = apple_pcie_lnkctl_write(parent,\n'
            '\t\t\t\t\t\t\t    restore_plnkctl);'),
        'drop-complete-fn-aspm-retry': (
            '\t\t\t\t\tif (r && enable)\n'
            '\t\t\t\t\t\tr = apple_pcie_lnkctl_write(fns[i],\n'
            '\t\t\t\t\t\t\t\t\t    fn_val);',
            '\t\t\t\t\tif (false)\n'
            '\t\t\t\t\t\tr = apple_pcie_lnkctl_write(fns[i],\n'
            '\t\t\t\t\t\t\t\t\t    fn_val);'),
        'drop-complete-aspm-lost-save': (
            '\tif (hw.aspm_lost) {\n'
            '\t\tsaved->pl_lnkctl = hw.restore_plnkctl;',
            '\tif (false) {\n'
            '\t\tsaved->pl_lnkctl = hw.restore_plnkctl;'),
        'drop-save-l1ss-validate': (
            '\tif (!ret && (PCI_POSSIBLE_ERROR(vals[0]) ||\n'
            '\t\t     PCI_POSSIBLE_ERROR(vals[1]) ||\n'
            '\t\t     PCI_POSSIBLE_ERROR(vals[2]) ||\n'
            '\t\t     PCI_POSSIBLE_ERROR(vals[3])))',
            '\tif (false)'),
        'drop-core-enable-err-retain': (
            '\t\tif (ret && ret != -ENODEV) {\n'
            '\t\t\tapple_pcie_hib_retain_failed(pcie, saved, &ctx, ret);\n'
            '\t\t} else if (!ret && ctx.keep_pending) {',
            '\t\tif (false && ret && ret != -ENODEV) {\n'
            '\t\t\tapple_pcie_hib_retain_failed(pcie, saved, &ctx, ret);\n'
            '\t\t} else if (!ret && ctx.keep_pending) {'),
        'drop-core-l1ss-err-rearm': (
            '\t\t\tif (ret) {\n'
            '\t\t\t\tif (ret == -ENODEV)\n'
            '\t\t\t\t\tret = -EIO;\n'
            '\t\t\t\tWRITE_ONCE(link->aspm_sleep_disable,\n'
            '\t\t\t\t\t   READ_ONCE(link->aspm_sleep_disable) |\n'
            '\t\t\t\t\t   PCIE_LINK_STATE_L1SS);\n'
            '\t\t\t}',
            '\t\t\tif (false) {\n'
            '\t\t\t\tWRITE_ONCE(link->aspm_sleep_disable,\n'
            '\t\t\t\t\t   READ_ONCE(link->aspm_sleep_disable) |\n'
            '\t\t\t\t\t   PCIE_LINK_STATE_L1SS);\n'
            '\t\t\t}'),
        'drop-resync-force-reprogram': (
            '\t/* Nothing to do if hardware and cache already match the requested state */\n'
            '\tif (!resync && link->aspm_enabled == state) {',
            '\t/* Nothing to do if hardware and cache already match the requested state */\n'
            '\tif (link->aspm_enabled == state) {'),
        'drop-hib-rpm-get': (
            '\t\tpci_walk_bus(bridge->bus, apple_pcie_hib_rpm_pin_cb, &walk);',
            '\t\t(void)rpm;'),
        'drop-hib-rpm-barrier': (
            '\t\t\tif (!rpm->drained) {\n'
            '\t\t\t\tpm_runtime_barrier(&rpm->pdev->dev);\n'
            '\t\t\t\trpm->drained = true;\n'
            '\t\t\t}',
            '\t\t\trpm->drained = true;'),
        'drop-hib-rpm-recheck-loop': (
            '\t\tif (!walk.added)\n'
            '\t\t\tbreak;',
            '\t\tif (tries > 0 || !walk.added)\n'
            '\t\t\tbreak;'),
        'exhaust-returns-eagain': (
            '\tif (walk.added) {\n'
            '\t\tapple_pcie_hib_rpm_release(pcie);\n'
            '\t\tret = -EBUSY;\n'
            '\t\tgoto out_unlock;\n'
            '\t}',
            '\tif (walk.added) {\n'
            '\t\tapple_pcie_hib_rpm_release(pcie);\n'
            '\t\tret = -EAGAIN;\n'
            '\t\tgoto out_unlock;\n'
            '\t}'),
        'drop-recheck-keep-snapshot-on-err': (
            '\tif (rhw.had_l1ss) {\n'
            '\t\tif (!saved) {',
            '\tif (!ret && rhw.had_l1ss) {\n'
            '\t\tif (!saved) {'),
        'drop-d0-recheck-after-publish': (
            '\t\t\t\t/* Pair with smp_mb() in pci_pm_notify_host(). */\n'
            '\t\t\t\tsmp_mb__after_atomic();\n'
            '\t\t\t\tif (READ_ONCE(parent->current_state) == PCI_D0 &&\n'
            '\t\t\t\t    READ_ONCE(child->current_state) == PCI_D0)\n'
            '\t\t\t\t\trequeue_d0 = true;',
            ''),
        'pending-record-counts-as-teardown': (
            '\tif (live) {\n'
            '\t\tret = apple_pcie_hib_save_lnkctl(parent, saved);',
            '\tif (live || pend) {\n'
            '\t\tret = apple_pcie_hib_save_lnkctl(parent, saved);'),
        'pending-rollback-counts-as-teardown': (
            '\tif (live) {\n'
            '\t\tret = apple_pcie_hib_save_lnkctl(parent, saved);',
            '\tif (live || dhw->pend_rollback) {\n'
            '\t\tret = apple_pcie_hib_save_lnkctl(parent, saved);'),
        'r10-15-drop-unmanaged-aspmc-retain': (
            '\t\tif (ctx->rollback || ctx->restore_ran)\n'
            '\t\t\tsaved->rollback_pending = true;',
            '\t\tif (ctx->rollback)\n'
            '\t\t\tsaved->rollback_pending = true;'),
        'r10-16-skip-upstream-ltr-on-retry': (
            '\t\tif ((cap[4] & PCI_EXP_DEVCTL2_LTR_EN) &&\n'
            '\t\t    !pcie_aspm_upstream_ltr_ready_locked(dev)) {',
            '\t\tif (false) {'),
        'f5-skip-bridge-reenable-on-retry': (
            'if (deferred && (pcie_aspm_ltr_pending(bridge) ||',
            'if (deferred && (true || pcie_aspm_ltr_pending(bridge) ||'),
        'f5-overwrite-unmanaged-l1-2': (
            'if (has_l1ss && READ_ONCE(dev->l1ss_restore_failed) &&',
            'if (false && READ_ONCE(dev->l1ss_restore_failed) &&'),
        'f5-forget-live-ltr-retry': (
            'if (!timing_failed && pcie_aspm_partner_ltr_ok(parent) &&',
            'if (false && pcie_aspm_partner_ltr_ok(parent) &&'),
        'f5-forget-post-timing-ltr-retry': (
            'if (suppressed_l1_2 && partners_ready)',
            'if (false && partners_ready)'),
        'f5-forget-unmanaged-live-ltr-retry': (
            'if (cl && pl && ((cl->cap.data[1] | pl->cap.data[1]) &',
            'if (false && cl && pl && ((cl->cap.data[1] | pl->cap.data[1]) &'),
        'r10-18-clear-aer-on-driver-clear': (
            '\tWRITE_ONCE(parent->l1ss_driver_failed, 0);\n'
            '\tif (!READ_ONCE(parent->l1ss_recovery_failed)) {',
            '\tWRITE_ONCE(parent->l1ss_driver_failed, 0);\n'
            '\tWRITE_ONCE(parent->l1ss_recovery_failed, 0);\n'
            '\tif (!READ_ONCE(parent->l1ss_recovery_failed)) {'),
        'drop-pending-rollback-lnkctl': (
            '\t\tsaved->nfn = dhw->pend.nfn;\n',
            ''),
        'drop-zero-l1ss-sleep-suppress': (
            '\tif (!live) {\n'
            '\t\t/* Already off: only take over what the pending record puts back. */\n'
            '\t\tsaved->active = dhw->core_managed || dhw->pend_rollback || pend;',
            '\tif (!live) {\n'
            '\t\t/* Already off: only take over what the pending record puts back. */\n'
            '\t\tsaved->active = false;'),
        'drop-t6050-warm-reset-skip': (
            '\tif (apple_pcie_t6050_link_warm_reset(pcie, parent, child))\n'
            '\t\treturn -ENODEV;',
            ''),
        'check-t6050-warm-reset-after-hw-cleared': (
            '\tif (apple_pcie_t6050_link_warm_reset(pcie, parent, child))\n'
            '\t\treturn -ENODEV;\n\n'
            '\tif (!saved->hw_cleared)\n'
            '\t\treturn 0;',
            '\tif (!saved->hw_cleared)\n'
            '\t\treturn 0;\n\n'
            '\tif (apple_pcie_t6050_link_warm_reset(pcie, parent, child))\n'
            '\t\treturn -ENODEV;'),
        'drop-t6050-retired-clear-on-del': (
            '\tif (pcie->t6050_port && pdev->bus && pdev->bus->self) {',
            '\tif (false && pcie->t6050_port && pdev->bus && pdev->bus->self) {'),
    }
    s2idle_cases = {'s2idle-production': s2idle_code}
    for name, edits in s2idle_muts.items():
        mutated = s2idle_code
        for old, new in ([edits] if isinstance(edits, tuple) else edits):
            assert mutated.count(old) == 1, name
            mutated = mutated.replace(old, new)
        s2idle_cases[name] = mutated
    with tempfile.TemporaryDirectory(prefix='pciec-policy-') as tmp:
        out = args.out or Path(tmp)
        out.mkdir(parents=True, exist_ok=True)
        test_pm_order(out, acio)
        test_shared_phy_cio_sleep(out, acio, 't8122')
        test_shared_phy_cio_sleep(out, acio, 't8112')
        test_cio_stop(out, acio)
        test_cio_tbt_switch_recheck(out, acio)
        test_cio_link_retry(out, acio)
        test_t8103_tunnel_restart(out, pci)
        test_pci_reset_pm_caps(out, pci_core, pci_drv, pci_hdr)
        cases = {
            'production': code,
            'm2-fallback': code.replace(
                '{ .compatible = "apple,t8112-pciec",\t.data = &t8112_pciec_hw },', ''),
            't8142-admission': code.replace(
                'of_device_is_compatible(np, "apple,t8142-pciec")', 'false'),
            'dart-bypass': code.replace(
                'tunables = of_property_present(iommu_spec.np, "apple,tunable");',
                'tunables = true;'),
        }
        run_cases(out, cases)
        run_cases(out, s2idle_cases,
                  extra_flags=('-Wextra', '-Wno-unused-parameter', '-g',
                               '-fsanitize=address,undefined'))


PCI_RESET_PM_CAPS_FIXTURE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;

#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((~0U << (l)) & (~0U >> (31 - (h))))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define ALIGN(x, a) (((x) + ((a) - 1)) & ~((a) - 1))
#define FIELD_GET(mask, reg) (((reg) & (mask)) >> __builtin_ctz(mask))
#define U16_MAX ((u16)~0U)
#define U32_MAX ((u32)~0U)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, val) ((x) = (val))
#define PCI_POSSIBLE_ERROR(val) ((val) == (typeof(val))~0U)
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#define kzalloc(sz, gfp) calloc(1, (sz))
#define kzalloc_obj(x, ...) calloc(1, sizeof(x))
#define kfree(p) free(p)
#define GFP_KERNEL 0
#define __free(fn) __attribute__((cleanup(cleanup_##fn)))
#define __weak
#define EXPORT_SYMBOL(x)
#define EXPORT_SYMBOL_GPL(x)
#define might_sleep() ((void)0)
#define ENOTSUPP 524
#define IRQF_SHARED 0
#define CONFIG_PCIE_DPC 1

#define max(a, b) ((a) > (b) ? (a) : (b))

typedef int pci_power_t;
#define PCI_D0          0
#define PCI_D1          1
#define PCI_D2          2
#define PCI_D3hot       3
#define PCI_D3cold      4
#define PCI_UNKNOWN     5
#define PCI_POWER_ERROR (-1)

typedef unsigned int pci_channel_state_t;
#define pci_channel_io_normal       1
#define pci_channel_io_frozen       2
#define pci_channel_io_perm_failure 3

typedef unsigned int pci_ers_result_t;
enum pci_ers_result {
    PCI_ERS_RESULT_NONE = 1,
    PCI_ERS_RESULT_CAN_RECOVER = 2,
    PCI_ERS_RESULT_NEED_RESET = 3,
    PCI_ERS_RESULT_DISCONNECT = 4,
    PCI_ERS_RESULT_RECOVERED = 5,
    PCI_ERS_RESULT_NO_AER_DRIVER = 6,
};

#define PCI_VENDOR_ID           0x00
#define PCI_COMMAND             0x04
#define PCI_COMMAND_IO          0x0001
#define PCI_COMMAND_MEMORY      0x0002
#define PCI_COMMAND_MASTER      0x0004
#define PCI_COMMAND_INTX_DISABLE 0x0400
#define PCI_HEADER_TYPE_NORMAL  0
#define PCI_HEADER_TYPE_BRIDGE  1
#define PCI_BRIDGE_CONTROL      0x3e
#define PCI_BRIDGE_CTL_BUS_RESET 0x0040
#define PCI_PM_CTRL             4
#define PCI_PM_CTRL_STATE_MASK  0x0003
#define PCI_PM_CTRL_NO_SOFT_RESET 0x0008
#define PCI_PM_D2_DELAY         200
#define PCI_CAP_ID_EXP          0x10
#define PCI_CAP_ID_PCIX         0x07
#define PCI_EXP_DEVCTL          0x08
#define PCI_EXP_DEVCTL_BCR_FLR  0x8000
#define PCI_EXP_LNKCTL          0x10
#define PCI_EXP_LNKSTA          0x12
#define PCI_EXP_LNKSTA_DLLLA    0x2000
#define PCI_EXP_SLTCTL          0x18
#define PCI_EXP_RTCTL           0x1c
#define PCI_EXP_DEVCTL2         0x28
#define PCI_EXP_DEVCTL2_LTR_EN  0x0400
#define PCI_EXP_LNKCTL2         0x30
#define PCI_EXP_SLTCTL2         0x38
#define PCI_EXP_LNKCTL_ASPM_L0S 0x0001
#define PCI_EXP_LNKCTL_ASPM_L1  0x0002
#define PCI_EXP_LNKCTL_ASPMC    0x0003
#define PCI_EXP_TYPE_ENDPOINT   0x0
#define PCI_EXP_TYPE_ROOT_PORT  0x4
#define PCI_EXP_TYPE_UPSTREAM   0x5
#define PCI_EXP_TYPE_DOWNSTREAM 0x6
#define PCI_EXP_TYPE_PCI_BRIDGE 0x7
#define PCI_EXP_TYPE_RC_END     0x9
#define PCI_EXP_TYPE_RC_EC      0xa
#define PCI_EXT_CAP_ID_LTR      0x0018
#define PCI_EXT_CAP_ID_L1SS     0x001e
#define PCI_L1SS_CTL1_ASPM_L1_2 0x00000004
#define PCI_EXT_CAP_ID_DPC      0x001d
#define PCI_EXT_CAP_ID_TPH      0x0017
#define PCI_EXP_DPC_CAP         0x04
#define PCI_EXP_DPC_CTL         0x06
#define PCI_EXP_DPC_IRQ         0x001f
#define PCI_EXP_DPC_CAP_RP_EXT  0x0020
#define PCI_EXP_DPC_CAP_POISONED_TLP 0x0040
#define PCI_EXP_DPC_CAP_SW_TRIGGER 0x0080
#define PCI_EXP_DPC_CAP_DL_ACTIVE 0x1000
#define PCI_EXP_DPC_CTL_EN_FATAL 0x0001
#define PCI_EXP_DPC_CTL_EN_NONFATAL 0x0002
#define PCI_EXP_DPC_CTL_EN_MASK (PCI_EXP_DPC_CTL_EN_FATAL | PCI_EXP_DPC_CTL_EN_NONFATAL)
#define PCI_EXP_DPC_CTL_INT_EN  0x0008
#define PCI_EXP_DPC_STATUS      0x08
#define PCI_EXP_DPC_STATUS_INTERRUPT 0x0008
#define PCI_INTERRUPT_PIN       0x3d
#define PCI_TPH_CAP             0x04
#define PCI_TPH_CAP_LOC_MASK    0x00000600
#define PCI_TPH_LOC_NONE        0x00000000
#define PCI_TPH_LOC_CAP         0x00000400
#define PCI_TPH_LOC_MSIX        0x00000600
#define PCI_TPH_CAP_ST_MASK     0x07ff0000
#define PCI_TPH_CTRL            0x08
#define PCI_TPH_BASE_SIZEOF     0x0c
#define PCI_DEV_FLAGS_NO_D3     (1U << 3)
#define PCI_DEV_FLAGS_NO_BUS_RESET (1U << 6)
#define PCI_DEV_FLAGS_NO_PM_RESET (1U << 7)
#define PCI_NUM_RESET_METHODS   8
#define PCI_RESET_DO_RESET      false
#define PCI_RESET_PROBE         true
#define PCI_RESET_WAIT          1000
#define PCIE_RESET_READY_POLL_MS 60000
#define PCIE_SPEED_5_0GT        2
#define IORESOURCE_IO           0x00000100
#define IORESOURCE_MEM          0x00000200
#define PCI_ROM_RESOURCE        6
#define PCI_BRIDGE_RESOURCES    7
#define PCI_NUM_RESOURCES       11
#define DEVICE_COUNT_RESOURCE   PCI_NUM_RESOURCES
#define FLAG(x, y) (((x) & (y)) ? '+' : '-')
#define pci_fixup_enable        0
#define pci_fixup_suspend       1
#define pci_fixup_resume_early  2
#define pci_fixup_resume        3
#define PMSG_SUSPEND            0

typedef struct { int v; } atomic_t;
#define ATOMIC_INIT(x) { (x) }
static int atomic_read(const atomic_t *a) { return a->v; }
static void atomic_inc(atomic_t *a) { a->v++; }
static int atomic_inc_return(atomic_t *a) { return ++a->v; }
static void atomic_dec(atomic_t *a) { a->v--; }
struct pci_dev;
struct pci_reset_fn_method {
    int (*reset_fn)(struct pci_dev *pdev, bool probe);
    char *name;
};

struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD(name) struct list_head name = { &(name), &(name) }
#define LIST_HEAD_INIT(name) { &(name), &(name) }
static void list_init(struct list_head *h) { h->next = h; h->prev = h; }
static bool list_empty(const struct list_head *h) { return h->next == h; }
static void list_add_tail(struct list_head *e, struct list_head *h)
{
    e->next = h;
    e->prev = h->prev;
    h->prev->next = e;
    h->prev = e;
}
static void list_del(struct list_head *e)
{
    e->next->prev = e->prev;
    e->prev->next = e->next;
    e->next = e->prev = NULL;
}
static void list_splice_tail_init(struct list_head *list, struct list_head *head)
{
    if (!list_empty(list)) {
        struct list_head *first = list->next, *last = list->prev;
        struct list_head *at = head->prev;

        first->prev = at;
        at->next = first;
        last->next = head;
        head->prev = last;
        list_init(list);
    }
}
#define list_first_entry(ptr, type, member) \
    container_of((ptr)->next, type, member)
#define list_for_each_entry(pos, head, member) \
    for (pos = container_of((head)->next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.next, typeof(*pos), member))
#define list_for_each_entry_reverse(pos, head, member) \
    for (pos = container_of((head)->prev, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.prev, typeof(*pos), member))
#define list_for_each_entry_continue_reverse(pos, head, member) \
    for (pos = container_of(pos->member.prev, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.prev, typeof(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member) \
    for (pos = container_of((head)->next, typeof(*pos), member), \
         n = container_of(pos->member.next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = n, n = container_of(n->member.next, typeof(*n), member))
#define list_for_each_entry_safe_reverse(pos, n, head, member) \
    for (pos = container_of((head)->prev, typeof(*pos), member), \
         n = container_of(pos->member.prev, typeof(*pos), member); \
         &pos->member != (head); \
         pos = n, n = container_of(n->member.prev, typeof(*n), member))

struct hlist_node { struct hlist_node *next; };
struct hlist_head { struct hlist_node *first; };
static void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
    n->next = h->first;
    h->first = n;
}
#define hlist_for_each_entry(pos, head, member) \
    for ((pos) = (head)->first ? container_of((head)->first, typeof(*(pos)), member) : NULL; \
         (pos); \
         (pos) = (pos)->member.next ? container_of((pos)->member.next, typeof(*(pos)), member) : NULL)

struct resource { unsigned long flags; struct resource *parent; };
struct pci_dev;
struct pci_bus;
struct pci_slot;
struct hotplug_slot;
struct hotplug_slot_ops {
    int (*reset_slot)(struct hotplug_slot *slot, bool probe);
};
struct hotplug_slot {
    const struct hotplug_slot_ops *ops;
    void *owner;
    struct pci_dev *bridge;
};
struct pci_slot {
    struct pci_bus *bus;
    struct hotplug_slot *hotplug;
    bool per_func_slot;
};
struct pci_error_handlers {
    pci_ers_result_t (*error_detected)(struct pci_dev *dev, pci_channel_state_t error);
    pci_ers_result_t (*mmio_enabled)(struct pci_dev *dev);
    pci_ers_result_t (*slot_reset)(struct pci_dev *dev);
    void (*resume)(struct pci_dev *dev);
    void (*reset_prepare)(struct pci_dev *dev);
    void (*reset_done)(struct pci_dev *dev);
};
struct device;
struct dev_pm_ops {
    int (*suspend)(struct device *dev);
    int (*resume_noirq)(struct device *dev);
    int (*resume_early)(struct device *dev);
    int (*resume)(struct device *dev);
    int (*freeze_noirq)(struct device *dev);
    int (*thaw_noirq)(struct device *dev);
    int (*thaw)(struct device *dev);
    int (*restore_noirq)(struct device *dev);
    int (*restore)(struct device *dev);
    int (*runtime_suspend)(struct device *dev);
    int (*runtime_resume)(struct device *dev);
};
struct device_driver {
    const struct dev_pm_ops *pm;
};
struct pci_driver {
    const struct pci_error_handlers *err_handler;
    struct device_driver driver;
};
struct device {
    const struct device_driver *driver;
    bool locked;
    int rpm_usage;
    int rpm_get_err;
    int rpm_resume_ret;
    bool rpm_run_real_resume;
    int runtime_error;
    unsigned int last_busy_marks;
};
struct pci_host_bridge {
    bool native_aer;
    int (*reset_root_port)(struct pci_host_bridge *host, struct pci_dev *dev);
};
struct pci_bus {
    struct list_head devices;
    struct pci_dev *self;
    struct pci_host_bridge *host;
    struct pci_bus *parent;
    struct list_head children, node;
    u32 topology_gen;
    unsigned int pins;
};
struct pci_cap_saved_data {
    u16 cap_nr;
    bool cap_extended;
    unsigned int size;
    u32 data[];
};
struct pci_cap_saved_state {
    struct hlist_node next;
    void *staged;
    bool staged_valid;
    struct pci_cap_saved_data cap;
};
struct pcie_device {
    struct pci_dev *port;
    struct device device;
    int irq;
};
struct pcie_port_service_driver {
    int (*slot_reset)(struct pcie_device *dev);
};
struct pci_dev {
    struct list_head bus_list;
    struct pci_bus *bus;
    struct pci_bus *subordinate;
    struct pci_slot *slot;
    struct pci_driver *driver;
    struct device dev;
    struct hlist_head saved_cap_space;
    struct resource resource[PCI_NUM_RESOURCES];
    u32 saved_config_space[16];
    u32 cfg[256];
    u16 vendor, device;
    u8 hdr_type;
    u8 pm_cap;
    u16 dpc_cap;
    u16 tph_cap;
    u8 dpc_save_required;
    u8 dpc_saved;
    u8 dpc_rp_log_size;
    bool tph_enabled;
    bool is_virtfn;
    bool no_command_memory;
    bool is_busmaster;
    bool enabled;
    bool skip_bus_pm;
    bool msi_enabled;
    bool msix_enabled;
    bool d1_support, d2_support;
    atomic_t enable_cnt;
    u8 reset_methods[PCI_NUM_RESET_METHODS];
    bool state_saved;
    bool block_cfg_access;
    bool multifunction;
    bool link_active_reporting;
    u8 saved_state_valid;
    u8 lnkctl_saved;
    u8 devctl2_saved;
    u8 devctl2_restored;
    u8 ltr_saved;
    u8 ltr_restored;
    u8 ltr_lat_restore_pending;
    u8 ltr_devctl2_restore_pending;
    u8 ltr_restore_failed;
    u8 l1ss_timing_saved;
    u8 l1ss_timing_failed;
    u8 l1ss_restore_failed;
    u8 l1ss_unmanaged_restore_pending;
    u8 l1ss_recovery_failed;
    u8 l1ss_driver_failed;
    u8 aspm_unmanaged_saved_aspmc;
    u8 pm_save_retry_count;
    u8 pm_resume_failed;
    u8 pm_required_cmd_valid;
    u16 pm_required_cmd;
    u8 reset_sec_wait_valid;
    u32 aspm_unmanaged_cache_gen;
    struct pci_dev *reset_sec_child;
    int reset_sec_delay;
    int d3cold_delay;
    u32 dev_flags;
    int pcie_type;
    pci_power_t current_state;
    pci_channel_state_t error_state;
    int refs;
    int aspm_reset_count;
    /* Fault injection & observability */
    bool refuse_d0;
    bool refuse_d3hot;
    unsigned int pmcsr_reads, pmcsr_writes;
    unsigned int fail_pmcsr_first, fail_pmcsr_count;
    bool pmcsr_all_ones;
    bool internal_reset_on_d0;
    bool fail_cmd_write;
    bool fail_cmd_restore;
    bool fail_dev_wait;
    bool fail_pm_reset_d0;
    bool fail_cfg_read;
    bool fail_bar_restore;
    bool fail_bar_verify;
    bool fail_dpc_enable;
    bool reset_supported;
    int reset_fn_ret;
    int rt_suspend_override_ret;
    bool fail_save_ebusy;
    unsigned int bars_restored;
    unsigned int bars_verified;
    unsigned int restore_calls;
    unsigned int msix_writes;
    unsigned int slot_reset_calls;
    unsigned int iommu_prepare_calls;
    unsigned int iommu_done_calls;
    unsigned int resume_early_calls;
    unsigned int resume_calls;
    unsigned int thaw_calls;
    unsigned int reset_prepare_calls;
    unsigned int reset_done_calls;
    unsigned int ptm_suspend_calls;
    unsigned int ptm_resume_calls;
    unsigned int dpc_enable_calls;
    unsigned int dpc_disable_calls;
    unsigned int dpc_ctl_writes;
    unsigned int cfg_writes;
    unsigned int err_detected_frozen_calls;
    unsigned int err_detected_perm_calls;
    bool saw_recovery_failed_at_perm;
};
#define to_pci_dev(d) container_of(d, struct pci_dev, dev)

static int pci_bus_sem;
static int pci_bus_sem_depth;
static int device_lock_depth;
static bool pci_bus_sem_writer_waiting;
static bool pcie_ports_dpc_native = true;
static int fail_kzalloc_on_call;
static int kzalloc_calls;
static bool pcie_aspm_hw_locked;

#define pci_dbg(dev, fmt, ...) ((void)(dev))
#define pci_info(dev, fmt, ...) ((void)(dev))
#define pci_warn(dev, fmt, ...) ((void)(dev))
#define pci_err(dev, fmt, ...) ((void)(dev))
#define pci_warn_once(dev, fmt, ...) ((void)(dev))
#define pci_WARN_ONCE(dev, cond, fmt, ...) ((void)(dev), (void)(cond))
#define pci_info_ratelimited(dev, fmt, ...) ((void)(dev))
#define suspend_report_result(d, fn, e) ((void)(d), (void)(fn), (void)(e))

static void *tracked_kzalloc(size_t sz)
{
    kzalloc_calls++;
    if (fail_kzalloc_on_call && kzalloc_calls == fail_kzalloc_on_call)
        return NULL;
    return calloc(1, sz);
}
#undef kzalloc
#undef kzalloc_obj
#define kzalloc(sz, gfp) tracked_kzalloc(sz)
#define kzalloc_obj(x, ...) tracked_kzalloc(sizeof(x))

/* Strict lockdep enforcement: down_read(&pci_bus_sem) MUST NEVER run under device_lock or recursively! */
static void down_read(int *sem)
{
    assert(sem == &pci_bus_sem);
    assert(device_lock_depth == 0);
    assert(pci_bus_sem_depth == 0);
    assert(!pci_bus_sem_writer_waiting);
    pci_bus_sem_depth++;
}
static int down_read_trylock(int *sem)
{
    assert(sem == &pci_bus_sem);
    if (pci_bus_sem_writer_waiting)
        return 0;
    pci_bus_sem_depth++;
    return 1;
}
static void up_read(int *sem)
{
    assert(sem == &pci_bus_sem && pci_bus_sem_depth > 0);
    pci_bus_sem_depth--;
}
static void lockdep_assert_held(int *sem)
{
    assert(sem == &pci_bus_sem && pci_bus_sem_depth > 0);
}
static struct pci_bus *pci_bus_get(struct pci_bus *bus)
{
    lockdep_assert_held(&pci_bus_sem);
    if (bus)
        bus->pins++;
    return bus;
}
static void cleanup_pci_bus_put(struct pci_bus **bus)
{
    if (*bus) {
        assert((*bus)->pins);
        (*bus)->pins--;
    }
}
static struct pci_dev *hotplug_at_lock;
static bool hotplug_remove, topology_writer;
static void lockdep_assert_held_write(int *sem)
{
    assert(sem == &pci_bus_sem && topology_writer);
}
void pci_bus_topology_changed(struct pci_bus *bus);
static void hotplug_after_collection(void)
{
    struct pci_dev *dev = hotplug_at_lock;

    if (!dev)
        return;
    assert(!pci_bus_sem_depth && !device_lock_depth);
    topology_writer = true;
    if (hotplug_remove)
        list_del(&dev->bus_list);
    else
        list_add_tail(&dev->bus_list, &dev->bus->devices);
    pci_bus_topology_changed(dev->bus);
    topology_writer = false;
    hotplug_at_lock = NULL;
}
static void device_lock(struct device *d)
{
    hotplug_after_collection();
    assert(!d->locked);
    d->locked = true;
    device_lock_depth++;
}
static bool device_trylock(struct device *d)
{
    hotplug_after_collection();
    if (d->locked)
        return false;
    d->locked = true;
    device_lock_depth++;
    return true;
}
static void device_unlock(struct device *d)
{
    assert(d->locked && device_lock_depth > 0);
    d->locked = false;
    device_lock_depth--;
}
static void device_lock_assert(struct device *d) { assert(d->locked); }
static void pci_cfg_access_lock(struct pci_dev *dev) { dev->block_cfg_access = true; }
static bool pci_cfg_access_trylock(struct pci_dev *dev)
{
    if (dev->block_cfg_access)
        return false;
    dev->block_cfg_access = true;
    return true;
}
static void pci_cfg_access_unlock(struct pci_dev *dev) { dev->block_cfg_access = false; }
static void pci_dev_lock(struct pci_dev *dev)
{
    device_lock(&dev->dev);
    pci_cfg_access_lock(dev);
}
static int pci_dev_trylock(struct pci_dev *dev)
{
    if (device_trylock(&dev->dev)) {
        if (pci_cfg_access_trylock(dev))
            return 1;
        device_unlock(&dev->dev);
    }
    return 0;
}
static void pci_dev_unlock(struct pci_dev *dev)
{
    pci_cfg_access_unlock(dev);
    device_unlock(&dev->dev);
}
static struct pci_dev *pci_dev_get(struct pci_dev *dev)
{
    if (dev)
        dev->refs++;
    return dev;
}
static void pci_dev_put(struct pci_dev *dev)
{
    if (dev) {
        assert(dev->refs > 0);
        dev->refs--;
    }
}
static void cleanup_pci_dev_put(struct pci_dev **devp)
{
    pci_dev_put(*devp);
}
static unsigned long pcie_aspm_l1ss_hw_lock_irqsave(void)
{
    assert(!pcie_aspm_hw_locked);
    pcie_aspm_hw_locked = true;
    return 0;
}
static void pcie_aspm_l1ss_hw_unlock_irqrestore(unsigned long flags)
{
    (void)flags;
    assert(pcie_aspm_hw_locked);
    pcie_aspm_hw_locked = false;
}
static bool pci_is_pcie(const struct pci_dev *dev) { return dev != NULL; }
static int pci_pcie_type(const struct pci_dev *dev) { return dev->pcie_type; }
static bool pcie_downstream_port(const struct pci_dev *dev)
{
    return dev->pcie_type == PCI_EXP_TYPE_ROOT_PORT ||
           dev->pcie_type == PCI_EXP_TYPE_DOWNSTREAM;
}
static bool pci_is_bridge(const struct pci_dev *dev)
{
    return dev->hdr_type == PCI_HEADER_TYPE_BRIDGE || dev->subordinate != NULL;
}
static bool pci_is_root_bus(const struct pci_bus *bus) { return !bus->self; }
static struct pci_dev *pci_upstream_bridge(struct pci_dev *dev)
{
    return dev->bus ? dev->bus->self : NULL;
}
static struct pci_host_bridge *pci_find_host_bridge(struct pci_bus *bus)
{
    while (bus && bus->self && bus->self->bus)
        bus = bus->self->bus;
    return bus ? bus->host : NULL;
}
static bool pci_dev_is_disconnected(const struct pci_dev *dev)
{
    return dev->error_state == pci_channel_io_perm_failure;
}
static bool pci_channel_offline(const struct pci_dev *dev)
{
    return dev->error_state != pci_channel_io_normal;
}
static bool pci_dev_set_io_state(struct pci_dev *dev, pci_channel_state_t new_st)
{
    if (new_st == pci_channel_io_perm_failure) {
        dev->error_state = pci_channel_io_perm_failure;
        return true;
    }
    if (dev->error_state == pci_channel_io_perm_failure)
        return false;
    dev->error_state = new_st;
    return true;
}
static int pci_dev_set_disconnected(struct pci_dev *dev, void *unused)
{
    (void)unused;
    pci_dev_set_io_state(dev, pci_channel_io_perm_failure);
    return 0;
}
static int pcibios_err_to_errno(int err) { return err; }
static bool pci_is_enabled(struct pci_dev *dev) { return dev->enabled || atomic_read(&dev->enable_cnt) > 0; }
static void pci_set_master(struct pci_dev *dev)
{
    dev->is_busmaster = true;
    dev->cfg[PCI_COMMAND >> 2] |= PCI_COMMAND_MASTER;
}
static int pci_read_config_byte(struct pci_dev *dev, int pos, u8 *val)
{
    (void)dev; (void)pos;
    *val = 0;
    return 0;
}
static void pcie_aspm_powersave_config_link(struct pci_dev *b) { (void)b; }
static int pci_host_bridge_enable_device(struct pci_dev *d) { (void)d; return 0; }
static void pci_host_bridge_disable_device(struct pci_dev *d) { (void)d; }
static int pcibios_enable_device(struct pci_dev *d, int bars)
{
    (void)bars;
    d->enabled = true;
    return 0;
}
static bool pci_no_d1d2(struct pci_dev *d) { (void)d; return false; }
static int pci_platform_power_transition(struct pci_dev *d, pci_power_t s)
{
    (void)d; (void)s;
    return -ENOSYS;
}
static void __pci_bus_set_current_state(struct pci_bus *b, pci_power_t s, bool l)
{
    (void)b; (void)s; (void)l;
}
static pci_power_t pci_target_state(struct pci_dev *d, bool w) { (void)d; (void)w; return PCI_D3hot; }
static bool device_can_wakeup(struct device *d) { (void)d; return false; }
static bool pci_dev_run_wake(struct pci_dev *d) { (void)d; return false; }
static int __pci_enable_wake(struct pci_dev *d, pci_power_t s, bool e) { (void)d; (void)s; (void)e; return 0; }
static int pci_enable_wake(struct pci_dev *d, pci_power_t s, bool e) { (void)d; (void)s; (void)e; return 0; }
static bool dev_pm_skip_resume(struct device *d) { (void)d; return false; }
static bool dev_pm_smart_suspend(struct device *d) { (void)d; return false; }
static bool pci_dev_need_resume(struct pci_dev *d) { (void)d; return true; }
static void pci_dev_adjust_pme(struct pci_dev *d) { (void)d; }
static bool pci_pm_config_unavailable(struct pci_dev *d) { (void)d; return false; }
static bool pm_suspend_no_platform(void) { return false; }
static int pm_generic_resume_noirq(struct device *d) { (void)d; return 0; }
static int pm_generic_resume_early(struct device *d)
{
    const struct dev_pm_ops *pm = d->driver ? d->driver->pm : NULL;

    return (pm && pm->resume_early) ? pm->resume_early(d) : 0;
}
static int pm_generic_resume(struct device *d)
{
    const struct dev_pm_ops *pm = d->driver ? d->driver->pm : NULL;

    return (pm && pm->resume) ? pm->resume(d) : 0;
}
static void pcie_pme_root_status_cleanup(struct pci_dev *d) { (void)d; }
static void pci_pm_default_suspend(struct pci_dev *d) { (void)d; }
static void pci_pm_reenable_device(struct pci_dev *d) { (void)d; }
static int pci_legacy_suspend(struct device *d, int s) { (void)d; (void)s; return 0; }
static int pci_legacy_resume(struct device *d) { (void)d; return 0; }
static int pm_runtime_resume(struct device *d) { return d->rpm_resume_ret; }
static int pci_dev_specific_reset(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int pci_dev_acpi_reset(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int pcie_reset_flr(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int pci_af_flr(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int pci_reset_bus_function(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int cxl_reset_bus_function(struct pci_dev *d, bool p) { (void)d; (void)p; return -ENOTTY; }
static int pci_update_resource_checked(struct pci_dev *dev, int resno)
{
    if (resno == 0)
        dev->bars_restored++;
    return dev->fail_bar_restore ? -EIO : 0;
}
static int pci_verify_bars(struct pci_dev *dev)
{
    dev->bars_verified++;
    return dev->fail_bar_verify ? -EIO : 0;
}
static void pci_update_resource(struct pci_dev *dev, int resno)
{
    pci_update_resource_checked(dev, resno);
}
static bool pci_resource_is_optional(struct pci_dev *dev, int i)
{
    (void)dev; (void)i;
    return false;
}
#define pci_dev_for_each_resource(dev, r, i) \
    for ((i) = 0, (r) = &(dev)->resource[0]; (i) < PCI_NUM_RESOURCES; (i)++, (r) = &(dev)->resource[i])

static int pci_find_capability(struct pci_dev *dev, int cap)
{
    if (cap == PCI_CAP_ID_EXP)
        return 0x70;
    (void)dev;
    return 0;
}
static int pci_find_ext_capability(struct pci_dev *dev, int cap)
{
    if (cap == PCI_EXT_CAP_ID_DPC)
        return dev->dpc_cap;
    if (cap == PCI_EXT_CAP_ID_TPH)
        return dev->tph_cap;
    return 0;
}
static int pci_read_config_dword(struct pci_dev *dev, int pos, u32 *val)
{
    if (dev->fail_cfg_read) {
        *val = U32_MAX;
        return -EIO;
    }
    assert((pos & 3) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(dev->cfg));
    *val = dev->cfg[pos >> 2];
    return 0;
}
static int pci_write_config_dword(struct pci_dev *dev, int pos, u32 val)
{
    assert((pos & 3) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(dev->cfg));
    dev->cfg_writes++;
    dev->cfg[pos >> 2] = val;
    return 0;
}
static int pci_read_config_word(struct pci_dev *dev, int pos, u16 *val)
{
    u32 dw;

    if (dev->pm_cap && pos == dev->pm_cap + PCI_PM_CTRL) {
        dev->pmcsr_reads++;
        if (dev->pmcsr_reads - dev->fail_pmcsr_first < dev->fail_pmcsr_count) {
            *val = dev->pmcsr_all_ones ? U16_MAX : 0;
            return dev->pmcsr_all_ones ? 0 : -EIO;
        }
    }
    if (dev->fail_cfg_read) {
        *val = U16_MAX;
        return -EIO;
    }
    assert((pos & 1) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(dev->cfg));
    dw = dev->cfg[pos >> 2];
    *val = (pos & 2) ? (u16)(dw >> 16) : (u16)(dw & 0xffff);
    return 0;
}
static int pci_write_config_word(struct pci_dev *dev, int pos, u16 val)
{
    u32 dw;

    assert((pos & 1) == 0 && (size_t)(pos >> 2) < ARRAY_SIZE(dev->cfg));
    dev->cfg_writes++;
    if (pos == PCI_COMMAND && dev->fail_cmd_write)
        return -EIO;
    if (dev->dpc_cap && pos == dev->dpc_cap + PCI_EXP_DPC_CTL) {
        dev->dpc_ctl_writes++;
        if (dev->fail_dpc_enable && (val & PCI_EXP_DPC_CTL_EN_FATAL))
            val = 0;
    }
    if (dev->pm_cap && pos == dev->pm_cap + PCI_PM_CTRL) {
        u16 old = (pos & 2) ? (u16)(dev->cfg[pos >> 2] >> 16) : (u16)dev->cfg[pos >> 2];
        dev->pmcsr_writes++;
        if ((val & PCI_PM_CTRL_STATE_MASK) == PCI_D0) {
            if (dev->refuse_d0 || dev->fail_pm_reset_d0)
                val = (val & ~PCI_PM_CTRL_STATE_MASK) | (old & PCI_PM_CTRL_STATE_MASK);
            else if (dev->internal_reset_on_d0 && !(old & PCI_PM_CTRL_NO_SOFT_RESET))
                dev->cfg[PCI_COMMAND >> 2] &= ~0xffffU;
        } else if ((val & PCI_PM_CTRL_STATE_MASK) == PCI_D3hot) {
            if (dev->refuse_d3hot)
                val = (val & ~PCI_PM_CTRL_STATE_MASK) | (old & PCI_PM_CTRL_STATE_MASK);
        }
    }
    dw = dev->cfg[pos >> 2];
    if (pos & 2)
        dw = (dw & 0x0000ffffU) | ((u32)val << 16);
    else
        dw = (dw & 0xffff0000U) | val;
    dev->cfg[pos >> 2] = dw;
    return 0;
}
static int pcie_capability_read_word(struct pci_dev *dev, int pos, u16 *val)
{
    if (pos == PCI_EXP_LNKSTA) {
        *val = PCI_EXP_LNKSTA_DLLLA;
        return 0;
    }
    *val = 0;
    return 0;
}
static int pcie_capability_write_word(struct pci_dev *dev, int pos, u16 val)
{
    (void)dev; (void)pos; (void)val;
    return 0;
}
static int platform_pci_set_power_state(struct pci_dev *dev, pci_power_t t)
{
    (void)dev; (void)t;
    return 0;
}
static pci_power_t platform_pci_get_power_state(struct pci_dev *dev)
{
    (void)dev;
    return PCI_UNKNOWN;
}
static void pci_dev_d3_sleep(struct pci_dev *dev) { (void)dev; }
static void udelay(unsigned long us) { (void)us; }
static void msleep(unsigned int ms) { (void)ms; }
static const char *pci_power_name(pci_power_t s)
{
    return s == PCI_D0 ? "D0" : "D3hot";
}
static int pci_dev_wait(struct pci_dev *dev, char *reset_type, int timeout)
{
    (void)reset_type; (void)timeout;
    return dev->fail_dev_wait ? -ENOTTY : 0;
}
static int pcie_get_speed_cap(struct pci_dev *dev) { (void)dev; return PCIE_SPEED_5_0GT; }
static bool pcie_wait_for_link_delay(struct pci_dev *dev, bool active, int delay)
{
    (void)dev; (void)active; (void)delay;
    return true;
}
static void pci_pm_notify_state_change(struct pci_dev *dev, bool locked) { (void)dev; (void)locked; }
static void pci_pm_notify_resume(struct pci_dev *dev) { (void)dev; }
static void pcie_aspm_pm_state_change(struct pci_dev *dev, bool locked) { (void)dev; (void)locked; }
static int pci_read_ltr_state_locked(struct pci_dev *dev, u32 *v, bool *has) { (void)dev; *v = 0; *has = false; return 0; }
static void pci_commit_ltr_state_locked(struct pci_dev *dev, u32 v) { (void)dev; (void)v; }
static int pci_read_aspm_l1ss_state_locked(struct pci_dev *dev, u32 v[4], bool *has) { (void)dev; (void)v; *has = false; return 0; }
static void pci_commit_aspm_l1ss_state_vals_locked(struct pci_dev *dev, const u32 v[4]) { (void)dev; (void)v; }
static void pcie_aspm_devctl2_saved_locked(struct pci_dev *dev) { (void)dev; }
static void pcie_aspm_reset_begin(struct pci_dev *dev) { dev->aspm_reset_count++; }
static void pcie_aspm_reset_end(struct pci_dev *dev) { assert(dev->aspm_reset_count > 0); dev->aspm_reset_count--; }
static void pcie_aspm_recovery_begin(struct pci_dev *dev, u32 *rg, u32 *lg) { dev->aspm_reset_count++; *rg = 1; *lg = 1; }
static void pcie_aspm_recovery_end(struct pci_dev *dev, bool rec, u32 rg, u32 lg)
{
    (void)rg; (void)lg;
    assert(dev->aspm_reset_count > 0);
    dev->aspm_reset_count--;
    if (!rec)
        dev->l1ss_recovery_failed = 1;
}
static void pcie_aspm_recovery_mark_failed(struct pci_dev *dev) { dev->l1ss_recovery_failed = 1; }
static bool pci_reset_supported(struct pci_dev *dev) { return dev->reset_supported; }
static int pci_dev_reset_iommu_prepare(struct pci_dev *dev) { dev->iommu_prepare_calls++; return 0; }
static void pci_dev_reset_iommu_done(struct pci_dev *dev) { dev->iommu_done_calls++; }
static bool try_module_get(void *m) { (void)m; return true; }
static void module_put(void *m) { (void)m; }
static int pci_save_pcix_state(struct pci_dev *dev) { return dev->fail_save_ebusy ? -EBUSY : 0; }
static int pci_save_vc_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_aer_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_ptm_state(struct pci_dev *dev) { (void)dev; return 0; }
static int pci_save_dpc_state(struct pci_dev *dev);
static int pci_save_tph_state(struct pci_dev *dev);
static void pci_restore_dpc_state(struct pci_dev *dev);
static void pci_restore_tph_state(struct pci_dev *dev);
static void pci_suspend_ptm(struct pci_dev *dev) { dev->ptm_suspend_calls++; }
static void pci_resume_ptm(struct pci_dev *dev) { dev->ptm_resume_calls++; }
static void pci_pme_restore(struct pci_dev *dev) { (void)dev; }
static void pci_fixup_device(int pass, struct pci_dev *dev) { (void)pass; (void)dev; }
static bool pci_has_legacy_pm_support(struct pci_dev *dev) { (void)dev; return false; }
static int pci_legacy_suspend_late(struct device *dev) { (void)dev; return 0; }
static void pci_pm_set_unknown_state(struct pci_dev *dev) { if (dev->current_state == PCI_D0) dev->current_state = PCI_UNKNOWN; }
static void pm_runtime_mark_last_busy(struct device *dev) { dev->last_busy_marks++; }
static int pci_pm_runtime_resume(struct device *dev);
static int pm_runtime_get_sync(struct device *dev)
{
    dev->rpm_usage++;
    if (dev->rpm_run_real_resume)
        return pci_pm_runtime_resume(dev);
    return dev->rpm_get_err;
}
static int pm_runtime_put(struct device *dev)
{
    assert(dev->rpm_usage > 0);
    dev->rpm_usage--;
    return 0;
}
static int __pci_resume_one(struct pci_dev *d, void *ign) { (void)d; (void)ign; return 0; }
static void pci_walk_bus(struct pci_bus *top,
                         int (*cb)(struct pci_dev *, void *), void *data);
static void pci_resume_bus(struct pci_bus *bus)
{
    if (bus)
        pci_walk_bus(bus, __pci_resume_one, NULL);
}
static void pci_uevent_ers(struct pci_dev *dev, enum pci_ers_result err_type) { (void)dev; (void)err_type; }
static void pcie_clear_device_status(struct pci_dev *dev) { (void)dev; }
static void pci_aer_clear_nonfatal_status(struct pci_dev *dev) { (void)dev; }
static bool pcie_aer_is_native(struct pci_dev *dev) { (void)dev; return true; }
static int dpc_irq(int irq, void *ctx) { (void)irq; (void)ctx; return 0; }
static int dpc_handler(int irq, void *ctx) { (void)irq; (void)ctx; return 0; }
static int devm_request_threaded_irq(struct device *d, int irq,
                                     int (*h)(int, void *), int (*t)(int, void *),
                                     unsigned long f, const char *n, void *ctx)
{
    (void)d; (void)irq; (void)h; (void)t; (void)f; (void)n; (void)ctx;
    return 0;
}
static int pcie_port_device_iter(struct device *dev, void *data) { (void)dev; (void)data; return 0; }
static int device_for_each_child(struct device *dev, void *data,
                                 int (*fn)(struct device *, void *))
{
    (void)dev; (void)data; (void)fn;
    return 0;
}
static int __pci_walk_bus_rec(struct pci_bus *top,
                              int (*cb)(struct pci_dev *, void *), void *data)
{
    struct pci_dev *dev;
    int ret = 0;

    list_for_each_entry(dev, &top->devices, bus_list) {
        ret = cb(dev, data);
        if (ret)
            break;
        if (dev->subordinate) {
            ret = __pci_walk_bus_rec(dev->subordinate, cb, data);
            if (ret)
                break;
        }
    }
    return ret;
}
static void pci_walk_bus(struct pci_bus *top,
                         int (*cb)(struct pci_dev *, void *), void *data)
{
    down_read(&pci_bus_sem);
    __pci_walk_bus_rec(top, cb, data);
    up_read(&pci_bus_sem);
}
static void pci_restore_state(struct pci_dev *dev)
{
    if (!READ_ONCE(dev->saved_state_valid))
        return;
    dev->restore_calls++;
    pci_restore_dpc_state(dev);
    pci_restore_tph_state(dev);
    if (!dev->fail_cmd_restore)
        dev->cfg[PCI_COMMAND >> 2] = dev->saved_config_space[PCI_COMMAND >> 2];
    else
        dev->cfg[PCI_COMMAND >> 2] = 0;
    if (dev->msix_enabled)
        dev->msix_writes++;
    dev->state_saved = false;
}
static int pci_set_power_state(struct pci_dev *dev, pci_power_t state);
static int pci_enable_device(struct pci_dev *dev);

/* Minimal managed radio transaction for the real endpoint receipt path. */
struct apple_radio_function { struct pci_dev *pdev; u64 resumed; int error; };
struct apple_radio_sleep { struct apple_radio_function fn[1]; u64 generation; };
static struct apple_radio_sleep *apple_pcie_radio_active;
static struct apple_radio_function *apple_radio_endpoint(struct device *dev)
{
    struct apple_radio_sleep *s = apple_pcie_radio_active;
    return s && &s->fn[0].pdev->dev == dev ? &s->fn[0] : NULL;
}
#define smp_store_release(p, value) (*(p) = (value))

/* PRODUCTION */

/* Faithful PM-core rpm_suspend() persistent runtime_error model (drivers/base/power/runtime.c:749-768). */
static int rpm_suspend_model(struct device *dev)
{
    int ret;

    if (dev->runtime_error)
        return -EINVAL;
    ret = pci_pm_runtime_suspend(dev);
    if (ret && ret != -EAGAIN && ret != -EBUSY)
        dev->runtime_error = ret;
    return ret;
}

/* Simulated pciehp_reset_slot() calling real pci_bridge_secondary_bus_reset(). */
static int test_pciehp_reset_slot(struct hotplug_slot *slot, bool probe)
{
    if (probe)
        return 0;
    return pci_bridge_secondary_bus_reset(slot->bridge);
}
static const struct hotplug_slot_ops test_hp_ops = {
    .reset_slot = test_pciehp_reset_slot,
};

static void test_reset_prepare(struct pci_dev *dev) { dev->reset_prepare_calls++; }
static void test_reset_done(struct pci_dev *dev) { dev->reset_done_calls++; }
static pci_ers_result_t test_err_detected(struct pci_dev *dev, pci_channel_state_t st)
{
    /* R10-01: Driver error callbacks MUST NEVER run with pci_bus_sem held! */
    assert(pci_bus_sem_depth == 0);
    if (st == pci_channel_io_frozen)
        dev->err_detected_frozen_calls++;
    else if (st == pci_channel_io_perm_failure) {
        dev->err_detected_perm_calls++;
        if (dev->bus && dev->bus->self)
            dev->saw_recovery_failed_at_perm = dev->bus->self->l1ss_recovery_failed;
    }
    return PCI_ERS_RESULT_NEED_RESET;
}
static pci_ers_result_t test_slot_reset(struct pci_dev *dev)
{
    assert(pci_bus_sem_depth == 0);
    dev->slot_reset_calls++;
    return PCI_ERS_RESULT_RECOVERED;
}
static pci_ers_result_t test_port_slot_reset(struct pci_dev *dev)
{
    assert(pci_bus_sem_depth == 0);
    dev->slot_reset_calls++;
    return pcie_portdrv_slot_reset(dev);
}

static unsigned int freeze_thaw_calls, rt_suspend_calls, rt_resume_calls;
static bool freeze_puts_d3hot;
static int rt_resume_ret;
static int test_resume_early(struct device *dev)
{
    to_pci_dev(dev)->resume_early_calls++;
    return 0;
}
static int test_resume_cb(struct device *dev)
{
    to_pci_dev(dev)->resume_calls++;
    apple_radio_sleep_endpoint_resumed(dev, 0);
    return 0;
}
static int test_thaw_cb(struct device *dev)
{
    to_pci_dev(dev)->thaw_calls++;
    return 0;
}
static int test_freeze_noirq(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);

    if (freeze_puts_d3hot) {
        pci_write_config_word(pdev, pdev->pm_cap + PCI_PM_CTRL, PCI_D3hot);
        pdev->current_state = PCI_D3hot;
    }
    return 0;
}
static int test_thaw_noirq(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);

    assert(pdev->current_state == PCI_D0);
    freeze_thaw_calls++;
    return 0;
}
static int test_rt_suspend(struct device *dev)
{
    struct pci_dev *pdev = to_pci_dev(dev);

    rt_suspend_calls++;
    return pdev->rt_suspend_override_ret;
}
static int test_rt_resume(struct device *dev)
{
    (void)dev;
    rt_resume_calls++;
    return rt_resume_ret;
}

static const struct dev_pm_ops test_pm_ops = {
    .resume_early = test_resume_early,
    .resume = test_resume_cb,
    .freeze_noirq = test_freeze_noirq,
    .thaw_noirq = test_thaw_noirq,
    .thaw = test_thaw_cb,
    .runtime_suspend = test_rt_suspend,
    .runtime_resume = test_rt_resume,
};
static const struct pci_error_handlers test_err_handlers = {
    .error_detected = test_err_detected,
    .slot_reset = test_slot_reset,
    .reset_prepare = test_reset_prepare,
    .reset_done = test_reset_done,
};
static const struct pci_error_handlers test_port_err_handlers = {
    .error_detected = test_err_detected,
    .slot_reset = test_port_slot_reset,
    .reset_prepare = test_reset_prepare,
    .reset_done = test_reset_done,
};
static struct pci_driver test_pci_drv = {
    .err_handler = &test_err_handlers,
    .driver = { .pm = &test_pm_ops },
};
static struct pci_driver test_port_drv = {
    .err_handler = &test_port_err_handlers,
    .driver = { .pm = &test_pm_ops },
};
static int host_rp_reset_ret;
static bool host_rp_reset_breaks_link;
static int test_host_reset_rp(struct pci_host_bridge *host, struct pci_dev *rp)
{
    (void)host;
    if (host_rp_reset_breaks_link && rp->subordinate) {
        struct pci_dev *c;

        list_for_each_entry(c, &rp->subordinate->devices, bus_list)
            c->fail_cfg_read = true;
    }
    return host_rp_reset_ret;
}
static pci_ers_result_t dummy_reset_subordinates(struct pci_dev *pdev)
{
    (void)pdev;
    return PCI_ERS_RESULT_RECOVERED;
}

static void init_test_dev(struct pci_dev *d, u16 vid, u16 did, u8 hdr, int ptype)
{
    memset(d, 0, sizeof(*d));
    d->vendor = vid;
    d->device = did;
    d->hdr_type = hdr;
    d->pcie_type = ptype;
    d->pm_cap = 0x40;
    d->current_state = PCI_D0;
    d->error_state = pci_channel_io_normal;
    d->d3cold_delay = 100;
    d->refs = 1;
    d->reset_supported = true;
    d->reset_methods[0] = 5; /* pci_pm_reset */
    d->cfg[0] = ((u32)did << 16) | vid;
    d->cfg[1] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    d->cfg[3] = ((u32)hdr) << 16;
    d->cfg[(0x40 + PCI_PM_CTRL) >> 2] = 0x00000000; /* PMCSR = D0 */
    assert(pci_add_cap_save_buffer(d, PCI_CAP_ID_EXP, 7 * sizeof(u16)) == 0);
}

static void free_cap_list(struct pci_dev *d)
{
    struct hlist_node *n = d->saved_cap_space.first;

    while (n) {
        struct pci_cap_saved_state *ss = container_of(n, struct pci_cap_saved_state, next);
        n = n->next;
        kfree(ss);
    }
    d->saved_cap_space.first = NULL;
}

int main(void)
{
    struct pci_host_bridge host = { .native_aer = true };
    struct pci_bus root_bus = {0}, sub1_bus = { .parent = &root_bus };
    struct pci_bus sub2_bus = { .parent = &sub1_bus };
    struct pci_dev rp, br1, ep1;
    struct hotplug_slot hp_slot;
    struct pci_slot slot;

    /* 1. R9-01: Full bridge reset rollback call chain MUST NEVER acquire blocking pci_bus_sem under device_lock! */
    list_init(&root_bus.children);
    list_init(&root_bus.devices);
    list_init(&sub1_bus.devices);
    root_bus.self = NULL;
    root_bus.host = &host;
    sub1_bus.self = &br1;
    init_test_dev(&br1, 0x106b, 0x2000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_DOWNSTREAM);
    init_test_dev(&ep1, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
    br1.bus = &root_bus;
    br1.subordinate = &sub1_bus;
    br1.driver = &test_pci_drv;
    ep1.bus = &sub1_bus;
    ep1.driver = &test_pci_drv;
    list_add_tail(&br1.bus_list, &root_bus.devices);
    list_add_tail(&ep1.bus_list, &sub1_bus.devices);

    /* A detached subordinate cannot be pinned through a stale bridge. */
    assert(pci_reset_function(&br1) == -EAGAIN);
    assert(!sub1_bus.pins && !br1.reset_prepare_calls);
    list_add_tail(&sub1_bus.node, &root_bus.children);

    /* Bridge pci_reset_function() failing disable AND failing bridge rollback disconnects br1 + ep1 without pci_bus_sem under device_lock! */
    br1.fail_cmd_write = true;
    br1.fail_cmd_restore = true;
    assert(pci_reset_function(&br1) == -EIO);
    assert(br1.error_state == pci_channel_io_perm_failure);
    assert(ep1.error_state == pci_channel_io_perm_failure);
    assert(br1.reset_prepare_calls == 1 && br1.reset_done_calls == 1);
    assert(device_lock_depth == 0 && pci_bus_sem_depth == 0);
    assert(br1.refs == 1 && ep1.refs == 1);

    /* Externally locked pci_reset_function_locked() with waiting topology writer returns -EAGAIN BEFORE touching HW! */
    br1.error_state = pci_channel_io_normal;
    ep1.error_state = pci_channel_io_normal;
    br1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    br1.cfg_writes = 0;
    br1.reset_prepare_calls = 0;
    pci_bus_sem_writer_waiting = true;
    device_lock(&br1.dev);
    assert(pci_reset_function_locked(&br1) == -EAGAIN);
    device_unlock(&br1.dev);
    assert(br1.cfg_writes == 0 && br1.reset_prepare_calls == 0);
    /* Once writer clears, pci_reset_function_locked() succeeds rollback with ZERO blocking down_read under device_lock. */
    pci_bus_sem_writer_waiting = false;
    device_lock(&br1.dev);
    assert(pci_reset_function_locked(&br1) == -EIO);
    device_unlock(&br1.dev);
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    assert(device_lock_depth == 0 && pci_bus_sem_depth == 0);

    /* Slot reset via simulated pciehp_reset_slot -> pci_bridge_secondary_bus_reset -> pci_bridge_wait_for_secondary_bus: ZERO pci_bus_sem under device_lock! */
    free_cap_list(&br1);
    free_cap_list(&ep1);
    list_init(&root_bus.devices);
    list_init(&sub1_bus.devices);
    init_test_dev(&rp, 0x106b, 0x1000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_ROOT_PORT);
    init_test_dev(&br1, 0x106b, 0x2000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_DOWNSTREAM);
    init_test_dev(&ep1, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
    rp.bus = &root_bus;
    rp.subordinate = &sub1_bus;
    sub1_bus.self = &rp;
    list_init(&sub2_bus.devices);
    sub2_bus.self = &br1;
    list_init(&sub1_bus.children);
    list_add_tail(&sub2_bus.node, &sub1_bus.children);
    br1.bus = &sub1_bus;
    br1.subordinate = &sub2_bus;
    br1.driver = &test_pci_drv;
    ep1.bus = &sub2_bus;
    ep1.driver = &test_pci_drv;
    memset(&hp_slot, 0, sizeof(hp_slot));
    hp_slot.ops = &test_hp_ops;
    hp_slot.bridge = &rp;
    memset(&slot, 0, sizeof(slot));
    slot.bus = &sub1_bus;
    slot.hotplug = &hp_slot;
    br1.slot = &slot;
    list_add_tail(&rp.bus_list, &root_bus.devices);
    list_add_tail(&br1.bus_list, &sub1_bus.devices);
    list_add_tail(&ep1.bus_list, &sub2_bus.devices);

    /* F3: Trigger a real list change between reset collection and locking.
     * A different root or sibling branch must not abort this AER reset.
     * Adding or removing a grandchild must reject the stale snapshot. */
    {
        struct pci_bus other_root = {0}, sibling = { .parent = &root_bus };
        struct pci_dev added = { .bus = &other_root };
        unsigned int before;

        list_init(&other_root.devices);
        list_init(&sibling.devices);
        hotplug_at_lock = &added;
        assert(pci_bus_reset(&sub1_bus, PCI_RESET_DO_RESET) == 0);
        assert(!hotplug_at_lock && other_root.topology_gen == 1);
        hotplug_remove = true;
        hotplug_at_lock = &added;
        assert(pci_slot_reset(&slot, PCI_RESET_DO_RESET) == 0);
        assert(!hotplug_at_lock && other_root.topology_gen == 2);
        added.bus = &sibling;
        hotplug_remove = false;
        hotplug_at_lock = &added;
        assert(pci_bus_reset(&sub1_bus, PCI_RESET_DO_RESET) == 0);
        assert(!hotplug_at_lock && root_bus.topology_gen == 1);
        list_del(&added.bus_list);

        before = rp.cfg_writes;
        added.bus = &sub2_bus;
        hotplug_at_lock = &added;
        assert(pci_bus_reset(&sub1_bus, PCI_RESET_DO_RESET) == -EAGAIN);
        assert(!hotplug_at_lock && sub1_bus.topology_gen == 1);
        hotplug_remove = true;
        hotplug_at_lock = &added;
        assert(pci_slot_reset(&slot, PCI_RESET_DO_RESET) == -EAGAIN);
        assert(!hotplug_at_lock && sub1_bus.topology_gen == 2);
        hotplug_remove = false;
        hotplug_at_lock = &added;
        assert(pci_try_reset_bus(&sub1_bus) == -EAGAIN);
        hotplug_remove = true;
        hotplug_at_lock = &added;
        assert(pci_try_reset_slot(&slot) == -EAGAIN);
        assert(!hotplug_at_lock && sub1_bus.topology_gen == 4);
        assert(!added.refs && !sub1_bus.pins && !sub2_bus.pins);
        assert(rp.cfg_writes == before && !br1.reset_prepare_calls);
        assert(!device_lock_depth && !pci_bus_sem_depth);
        assert(rp.refs == 1 && br1.refs == 1 && ep1.refs == 1);
    }
    assert(pci_try_reset_slot(&slot) == 0);
    assert(br1.restore_calls == 1 && ep1.restore_calls == 1);
    assert(br1.reset_done_calls == 1 && ep1.reset_done_calls == 1);
    assert(device_lock_depth == 0 && pci_bus_sem_depth == 0);
    assert(rp.refs == 1 && br1.refs == 1 && ep1.refs == 1);

    /* 2. R9-02: Ordinary hierarchy restore behind failed bridge skips descendant restore, disconnects subtree, notifies reset_done once! */
    br1.restore_calls = 0; ep1.restore_calls = 0;
    br1.reset_prepare_calls = 0; ep1.reset_prepare_calls = 0;
    br1.reset_done_calls = 0; ep1.reset_done_calls = 0;
    br1.fail_cmd_restore = true;
    assert(pci_try_reset_bus(&sub1_bus) == -EIO);
    assert(br1.restore_calls == 1 && ep1.restore_calls == 0); /* Descendant MSI-X MMIO skipped! */
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    assert(br1.reset_done_calls == 1 && ep1.reset_done_calls == 1);

    /* R9-02b: Bridge command OK, secondary-bus wait returns -ENOTTY -> skips descendant restore and propagates -ENOTTY! */
    br1.fail_cmd_restore = false;
    br1.error_state = pci_channel_io_normal;
    ep1.error_state = pci_channel_io_normal;
    ep1.msix_enabled = true;
    br1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    ep1.fail_dev_wait = true;
    br1.restore_calls = 0; ep1.restore_calls = 0; ep1.msix_writes = 0;
    br1.reset_done_calls = 0; ep1.reset_done_calls = 0;
    assert(pci_try_reset_bus(&sub1_bus) == -ENOTTY);
    assert(br1.restore_calls == 1 && ep1.restore_calls == 0 && ep1.msix_writes == 0);
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    assert(br1.reset_done_calls == 1 && ep1.reset_done_calls == 1);
    ep1.fail_dev_wait = false;

    /* R10-03 (R10-19 #1): Top-level bus AND slot secondary-bus wait failure skips ALL descendant restore & MSI-X writes! */
    br1.error_state = pci_channel_io_normal;
    ep1.error_state = pci_channel_io_normal;
    br1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    ep1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    br1.fail_dev_wait = true; /* Top bridge rp waits on br1 -> fails! */
    br1.restore_calls = 0; ep1.restore_calls = 0; ep1.msix_writes = 0;
    br1.reset_done_calls = 0; ep1.reset_done_calls = 0;
    assert(pci_try_reset_bus(&sub1_bus) == -ENOTTY);
    assert(br1.restore_calls == 0 && ep1.restore_calls == 0 && ep1.msix_writes == 0);
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    assert(!br1.state_saved && !ep1.state_saved);
    assert(br1.reset_done_calls == 1 && ep1.reset_done_calls == 1);

    /* Same for top-level slot reset failure! */
    br1.error_state = pci_channel_io_normal;
    ep1.error_state = pci_channel_io_normal;
    br1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    ep1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    br1.restore_calls = 0; ep1.restore_calls = 0; ep1.msix_writes = 0;
    br1.reset_done_calls = 0; ep1.reset_done_calls = 0;
    assert(pci_try_reset_slot(&slot) == -ENOTTY);
    assert(br1.restore_calls == 0 && ep1.restore_calls == 0 && ep1.msix_writes == 0);
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    assert(!br1.state_saved && !ep1.state_saved);
    assert(br1.reset_done_calls == 1 && ep1.reset_done_calls == 1);
    br1.fail_dev_wait = false;

    /* R10-05 & R10-03: host->reset_root_port() error is NEVER masked by a passing wait; accessible vs broken link handled distinctly! */
    host.reset_root_port = test_host_reset_rp;
    host_rp_reset_ret = -EIO;
    host_rp_reset_breaks_link = false; /* Link stays accessible -> error propagated AND rollback runs! */
    br1.error_state = pci_channel_io_normal;
    ep1.error_state = pci_channel_io_normal;
    br1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    ep1.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
    br1.restore_calls = 0; ep1.restore_calls = 0; ep1.msix_writes = 0;
    assert(pci_try_reset_bus(&sub1_bus) == -EIO);
    assert(br1.restore_calls == 1 && ep1.restore_calls == 1);

    host_rp_reset_breaks_link = true; /* Link dead -> error propagated AND ZERO descendant restore/MSI-X! */
    br1.restore_calls = 0; ep1.restore_calls = 0; ep1.msix_writes = 0;
    assert(pci_try_reset_bus(&sub1_bus) == -EIO);
    assert(br1.restore_calls == 0 && ep1.restore_calls == 0 && ep1.msix_writes == 0);
    assert(br1.error_state == pci_channel_io_perm_failure && ep1.error_state == pci_channel_io_perm_failure);
    br1.fail_cfg_read = false;
    host.reset_root_port = NULL;

    /* 3. R9-03 / R10-04 / R10-05 (R10-19 #2): Real __pci_reset_function_locked() + pci_pm_reset() + pci_dev_restore_devs()! */
    free_cap_list(&rp);
    free_cap_list(&br1);
    free_cap_list(&ep1);
    init_test_dev(&ep1, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
    ep1.driver = &test_pci_drv;
    ep1.current_state = PCI_D0; /* Stale cached D0! */
    ep1.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot; /* Hardware actually in D3hot! */
    ep1.refuse_d0 = true;
    device_lock(&ep1.dev);
    assert(pci_dev_save_and_disable_devs(&ep1, NULL) == -EIO);
    device_unlock(&ep1.dev);
    assert(ep1.current_state == PCI_D3hot);
    assert(ep1.reset_prepare_calls == 1 && ep1.reset_done_calls == 1);

    /* R10-05: D3hot entry refusal in real pci_reset_function() MUST return -EIO (NOT 0!), balance IOMMU once, and roll back cleanly in D0! */
    free_cap_list(&ep1);
    init_test_dev(&ep1, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
    ep1.driver = &test_pci_drv;
    ep1.msix_enabled = true;
    ep1.refuse_d3hot = true;
    assert(pci_reset_function(&ep1) == -EIO);
    assert(ep1.iommu_prepare_calls == 1 && ep1.iommu_done_calls == 1);
    assert(ep1.current_state == PCI_D0 && ep1.error_state == pci_channel_io_normal);
    assert(ep1.restore_calls == 1 && ep1.reset_done_calls == 1);

    /* R10-04: D0 return refusal across ALL THREE function-reset wrappers MUST skip restoration & MSI-X MMIO and disconnect! */
    for (int w = 0; w < 3; w++) {
        free_cap_list(&ep1);
        init_test_dev(&ep1, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        ep1.driver = &test_pci_drv;
        ep1.msix_enabled = true;
        ep1.fail_pm_reset_d0 = true;
        ep1.refuse_d0 = true;
        if (w == 0) {
            assert(pci_reset_function(&ep1) == -EIO);
        } else if (w == 1) {
            device_lock(&ep1.dev);
            assert(pci_reset_function_locked(&ep1) == -EIO);
            device_unlock(&ep1.dev);
        } else {
            assert(pci_try_reset_function(&ep1) == -EIO);
        }
        assert(ep1.iommu_prepare_calls == 1 && ep1.iommu_done_calls == 1);
        assert(ep1.current_state == PCI_D3hot);
        assert(ep1.restore_calls == 0 && ep1.msix_writes == 0);
        assert(!ep1.state_saved && ep1.error_state == pci_channel_io_perm_failure);
        assert(ep1.reset_prepare_calls == 1 && ep1.reset_done_calls == 1);
    }
    free_cap_list(&ep1);

    /* R10-06: do_pci_enable_device() propagates PM-capable D0 refusal (-EIO) and pci_enable_bridge() unwinds child enable_cnt! */
    {
        struct pci_bus en_root, en_sub;
        struct pci_dev en_br, en_ep;

        list_init(&en_root.devices);
        list_init(&en_sub.devices);
        en_root.self = NULL; en_root.host = &host;
        en_sub.self = &en_br;
        init_test_dev(&en_br, 0x106b, 0x2000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_ROOT_PORT);
        init_test_dev(&en_ep, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        en_br.bus = &en_root; en_br.subordinate = &en_sub;
        en_ep.bus = &en_sub;
        en_br.current_state = PCI_D3hot;
        en_br.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot;
        en_br.refuse_d0 = true;
        assert(pci_enable_device(&en_ep) == -EIO);
        assert(atomic_read(&en_ep.enable_cnt) == 0 && atomic_read(&en_br.enable_cnt) == 0);
        assert(!en_br.is_busmaster);
        free_cap_list(&en_br);
        free_cap_list(&en_ep);
    }

    /* 4. R9-04 / R10-07 / R10-08 / R10-13 / R10-14 (R10-19 #6): Checked freeze/system/runtime rollback, mixed IO+MEM decode, BAR verify, and finish_runtime_suspend! */
    {
        struct resource parent_mem = { .flags = IORESOURCE_MEM };
        struct resource parent_io = { .flags = IORESOURCE_IO };
        struct pci_dev pmdev;

        /* Freeze rollback Case A: D3hot->D0 internal reset flag (ret==1), decode intact -> BARs restored BEFORE thaw_noirq(). */
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.dpc_cap = 0x1a0;
        pmdev.dpc_save_required = 1; /* Missing DPC save buffer -> pci_save_state() returns -ENOMEM! */
        freeze_puts_d3hot = true;
        freeze_thaw_calls = 0;
        assert(pci_pm_freeze_noirq(&pmdev.dev) == -ENOMEM);
        assert(pmdev.bars_restored == 1 && freeze_thaw_calls == 1);

        /* Freeze rollback Case B: internal reset cleared PCI_COMMAND to 0 on enabled MEM device -> thaw_noirq() MUST NOT run! */
        pmdev.bars_restored = 0;
        freeze_thaw_calls = 0;
        pmdev.internal_reset_on_d0 = true;
        assert(pci_pm_freeze_noirq(&pmdev.dev) == -ENOMEM);
        assert(pmdev.bars_restored == 1 && freeze_thaw_calls == 0);

        /* R10-08 (R10-19 #6): Mixed IO+MEM device loses ONLY PCI_COMMAND_MEMORY (retaining IO|MASTER) -> MUST REJECT rollback! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_IO;
        pmdev.resource[0].parent = &parent_io;
        pmdev.resource[1].flags = IORESOURCE_MEM;
        pmdev.resource[1].parent = &parent_mem;
        pmdev.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
        pci_pm_record_required_cmd(&pmdev);
        assert(pmdev.pm_required_cmd_valid && pmdev.pm_required_cmd == (PCI_COMMAND_IO | PCI_COMMAND_MEMORY));
        /* Drop ONLY PCI_COMMAND_MEMORY while retaining IO | MASTER -> rollback MUST fail! */
        pmdev.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_IO | PCI_COMMAND_MASTER;
        assert(pci_pm_rollback_prepare_d0(&pmdev, false) == -EIO);
        /* Memory-only enabled device with both IO and MEM assigned -> pm_required_cmd records MEM only and PASSES! */
        pmdev.cfg[PCI_COMMAND >> 2] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
        pci_pm_record_required_cmd(&pmdev);
        assert(pci_pm_rollback_prepare_d0(&pmdev, false) == 0);
        /* Failed BAR restoration readback blocks rollback! */
        pmdev.current_state = PCI_D3hot;
        pmdev.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot;
        pmdev.fail_bar_restore = true;
        assert(pci_pm_rollback_prepare_d0(&pmdev, false) == -EIO);
        pmdev.fail_bar_restore = false;

        /* F1: transient PMCSR failure before, during or after a D3hot -> D0 reset. */
        for (int miss = 1; miss <= 3; miss++) {
            for (int ones = 0; ones <= 1; ones++) {
                struct apple_radio_sleep radio = { .fn[0].pdev = &pmdev, .generation = 19 };

                free_cap_list(&pmdev);
                init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
                pmdev.driver = &test_pci_drv;
                pmdev.dev.driver = &test_pci_drv.driver;
                assert(pci_save_state(&pmdev) == 0);
                pmdev.current_state = PCI_D3hot;
                pmdev.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot;
                pmdev.fail_pmcsr_first = miss;
                pmdev.fail_pmcsr_count = 1;
                pmdev.pmcsr_all_ones = ones;
                apple_pcie_radio_active = &radio;
                assert(pci_pm_resume_noirq(&pmdev.dev) == 0);
                assert(pmdev.pmcsr_reads == 4 && pmdev.pmcsr_writes == 1);
                assert(!pmdev.pm_resume_failed && pmdev.current_state == PCI_D0);
                assert(pmdev.restore_calls == 1 && pmdev.bars_verified == 1);
                assert(pci_pm_resume_early(&pmdev.dev) == 0 && pmdev.resume_early_calls == 1);
                assert(!radio.fn[0].resumed);
                assert(pci_pm_resume(&pmdev.dev) == 0 && pmdev.resume_calls == 1);
                assert(pmdev.restore_calls == 1 && radio.fn[0].resumed == radio.generation);
                assert(radio.fn[0].error == 0);
                apple_pcie_radio_active = NULL;
            }
        }
        /* Persistent final read failure must exhaust the bounded retry without callbacks. */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        assert(pci_save_state(&pmdev) == 0);
        pmdev.current_state = PCI_D3hot;
        pmdev.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot;
        pmdev.fail_pmcsr_first = 3;
        pmdev.fail_pmcsr_count = 10;
        assert(pci_pm_resume_noirq(&pmdev.dev) == -EIO);
        assert(pmdev.pmcsr_reads == 5 && pmdev.pmcsr_writes == 1);
        assert(pmdev.pm_resume_failed && !pmdev.restore_calls && !pmdev.bars_verified);
        assert(pci_pm_resume_early(&pmdev.dev) == -EIO && !pmdev.resume_early_calls);
        assert(pci_pm_resume(&pmdev.dev) == -EIO && !pmdev.resume_calls);

        /* R10-07: Failed noirq resume/thaw latches pm_resume_failed and blocks resume_early/resume/thaw; failed pm_runtime_resume in suspend preserves state_saved! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.state_saved = true;
        pmdev.dev.rpm_resume_ret = -EIO;
        assert(pci_pm_suspend(&pmdev.dev) == -EIO);
        assert(pmdev.state_saved); /* Must NOT clear state_saved on failed pm_runtime_resume! */
        pmdev.dev.rpm_resume_ret = 0;
        pmdev.current_state = PCI_D3hot;
        pmdev.cfg[(0x40 + PCI_PM_CTRL) >> 2] = PCI_D3hot;
        pmdev.refuse_d0 = true;
        assert(pci_pm_resume_noirq(&pmdev.dev) == -EIO);
        assert(pmdev.pm_resume_failed == 1);
        assert(pci_pm_resume_early(&pmdev.dev) == -EIO && pmdev.resume_early_calls == 0);
        assert(pci_pm_resume(&pmdev.dev) == -EIO && pmdev.resume_calls == 0);
        assert(pci_pm_thaw_noirq(&pmdev.dev) == -EIO && pmdev.pm_resume_failed == 1);
        assert(pci_pm_thaw(&pmdev.dev) == -EIO && pmdev.thaw_calls == 0);

        /* R10-13: Real pci_finish_runtime_suspend() / pci_set_low_power_state() D3hot refusal routes through rollback + bounded retries! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.refuse_d3hot = true; /* pci_set_low_power_state() refuses D3hot -> returns -EIO! */
        rt_suspend_calls = 0; rt_resume_calls = 0; rt_resume_ret = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(pmdev.dev.runtime_error == 0 && pmdev.restore_calls == 1 && rt_resume_calls == 1 && pmdev.ptm_resume_calls == 1);
        /* Exhausting 3 bounded retries converts to -EIO! */
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(rpm_suspend_model(&pmdev.dev) == -EIO && pmdev.dev.runtime_error == -EIO);

        /* R10-14: Native -EBUSY save error is bounded by PCI_PM_SAVE_MAX_RETRIES and converts to -EIO once exhausted! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.fail_save_ebusy = true;
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(rpm_suspend_model(&pmdev.dev) == -EIO && pmdev.dev.runtime_error == -EIO);

        /* R10-13: Driver returning -EBUSY when device is NOT operational in D0 converts to -EIO! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.rt_suspend_override_ret = -EBUSY;
        pmdev.cfg[PCI_COMMAND >> 2] = 0; /* Non-operational D0! */
        assert(rpm_suspend_model(&pmdev.dev) == -EIO && pmdev.dev.runtime_error == -EIO);
        pmdev.rt_suspend_override_ret = 0;

        /* Runtime suspend via real rpm_suspend() model: structural -ENOMEM returns -ENOMEM immediately (NO -EBUSY) on BOTH bound and unbound! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.dpc_cap = 0x1a0;
        pmdev.dpc_save_required = 1; /* Missing required buffer => structural -ENOMEM */
        rt_suspend_calls = 0; rt_resume_calls = 0; rt_resume_ret = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -ENOMEM);
        assert(pmdev.dev.runtime_error == -ENOMEM);
        assert(rt_suspend_calls == 1 && rt_resume_calls == 1);
        assert(pmdev.ptm_suspend_calls == 1 && pmdev.ptm_resume_calls == 1);

        /* Unbound device structural -ENOMEM also returns -ENOMEM immediately and resumes PTM once. */
        pmdev.driver = NULL;
        pmdev.dev.driver = NULL;
        pmdev.dev.runtime_error = 0;
        pmdev.ptm_suspend_calls = 0; pmdev.ptm_resume_calls = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -ENOMEM);
        assert(pmdev.dev.runtime_error == -ENOMEM && pmdev.ptm_resume_calls == 1);

        /* Bound device transient -EIO (invalid cmd read during save, operational D0 after): returns -EBUSY up to 3 times, then -EIO! */
        free_cap_list(&pmdev);
        init_test_dev(&pmdev, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.enabled = true;
        pmdev.is_busmaster = true;
        pmdev.resource[0].flags = IORESOURCE_MEM;
        pmdev.resource[0].parent = &parent_mem;
        pmdev.cfg[3] = 0x00010000; /* Header type mismatch -> transient -EIO in pci_save_state() while PCI_COMMAND/PMCSR are healthy! */
        for (int i = 0; i < 3; i++) {
            pmdev.ptm_suspend_calls = 0; pmdev.ptm_resume_calls = 0;
            assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
            assert(pmdev.dev.runtime_error == 0 && pmdev.ptm_resume_calls == 1);
        }
        /* 4th consecutive transient failure hits bounded retry limit and returns -EIO! */
        pmdev.ptm_suspend_calls = 0; pmdev.ptm_resume_calls = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -EIO);
        assert(pmdev.dev.runtime_error == -EIO && pmdev.ptm_resume_calls == 1);

        /* Unbound device transient -EIO with operational D0 also gets bounded -EBUSY classification! */
        pmdev.driver = NULL;
        pmdev.dev.driver = NULL;
        pmdev.dev.runtime_error = 0;
        pmdev.pm_save_retry_count = 0;
        pmdev.ptm_suspend_calls = 0; pmdev.ptm_resume_calls = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -EBUSY);
        assert(pmdev.dev.runtime_error == 0 && pmdev.ptm_resume_calls == 1);

        /* Bound device failed rollback (PCI_COMMAND lost decode): pm->runtime_resume MUST NOT be called! */
        pmdev.driver = &test_pci_drv;
        pmdev.dev.driver = &test_pci_drv.driver;
        pmdev.cfg[PCI_COMMAND >> 2] = 0;
        rt_resume_calls = 0;
        assert(rpm_suspend_model(&pmdev.dev) == -EIO);
        assert(rt_resume_calls == 0 && pmdev.dev.runtime_error == -EIO);
        free_cap_list(&pmdev);
    }

    /* 5. R9-14 & R9-15: Real DPC ownership + odd-length 6-byte TPH + 2-byte DPC staging & serialization under UBSan! */
    {
        struct pci_dev capdev;
        struct pcie_device pdev_svc;
        struct pci_cap_saved_state *dpc_ss, *tph_ss;
        struct pci_saved_state *stored;

        /* dpc_probe() with missing dpc_cap MUST fail -ENOMEM without enabling DPC! */
        init_test_dev(&capdev, 0x106b, 0x3000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_ROOT_PORT);
        memset(&pdev_svc, 0, sizeof(pdev_svc));
        pdev_svc.port = &capdev;
        assert(dpc_probe(&pdev_svc) == -ENOMEM);
        assert(capdev.dpc_enable_calls == 0 && capdev.dpc_save_required == 0);

        /* Real dpc_probe() (2-byte cap) + real pci_tph_init() (1 ST entry -> odd 6-byte cap!) */
        capdev.dpc_cap = 0x1a0;
        capdev.tph_cap = 0x1c0;
        capdev.tph_enabled = true;
        capdev.cfg[(0x1c0 + PCI_TPH_CAP) >> 2] = PCI_TPH_LOC_CAP; /* ST table size = 0 => 1 entry => 6 bytes! */
        capdev.cfg[(0x1c0 + PCI_TPH_CTRL) >> 2] = 0x00000103;
        capdev.cfg[(0x1c0 + PCI_TPH_BASE_SIZEOF) >> 2] = 0x0000abcd; /* ST entry 0 = 0xabcd */
        assert(dpc_probe(&pdev_svc) == 0);
        pci_tph_init(&capdev);
        /* R10-17: Real dpc_enable() in dpc_probe() verifies live enable AND seeds saved DPC control! */
        assert(capdev.dpc_save_required == 1 && capdev.dpc_saved == 1);

        dpc_ss = pci_find_saved_ext_cap(&capdev, PCI_EXT_CAP_ID_DPC);
        tph_ss = pci_find_saved_ext_cap(&capdev, PCI_EXT_CAP_ID_TPH);
        assert(dpc_ss && dpc_ss->cap.size == 2);
        assert(tph_ss && tph_ss->cap.size == 6);
        /* R9-15: Both 2-byte DPC and 6-byte TPH staged pointers MUST be u32-aligned! */
        assert(((uintptr_t)dpc_ss->staged % _Alignof(u32)) == 0);
        assert(((uintptr_t)tph_ss->staged % _Alignof(u32)) == 0);

        /* Save, serialize (store), clear, reload (load), and restore under UBSan! */
        assert(pci_save_state(&capdev) == 0);
        assert(capdev.dpc_saved == 1);
        stored = pci_store_saved_state(&capdev);
        assert(stored != NULL);

        /* Wipe live registers and device saved state, then reload from aligned serialized records. */
        capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] = 0;
        capdev.cfg[(0x1c0 + PCI_TPH_CTRL) >> 2] = 0;
        capdev.cfg[(0x1c0 + PCI_TPH_BASE_SIZEOF) >> 2] = 0;
        assert(pci_load_saved_state(&capdev, NULL) == 0);
        assert(capdev.dpc_saved == 0 && capdev.saved_state_valid == 0);
        assert(pci_load_saved_state(&capdev, stored) == 0);
        assert(capdev.dpc_saved == 1 && capdev.saved_state_valid == 1);
        pci_restore_state(&capdev);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) ==
               (PCI_EXP_DPC_CTL_EN_FATAL | PCI_EXP_DPC_CTL_INT_EN));
        assert(capdev.cfg[(0x1c0 + PCI_TPH_CTRL) >> 2] == 0x00000103);
        assert((capdev.cfg[(0x1c0 + PCI_TPH_BASE_SIZEOF) >> 2] & 0xffff) == 0xabcd);
        kfree(stored);

        /* R9-14: dpc_remove() invalidates ownership & saved DPC state; subsequent pci_restore_state() MUST NOT re-enable DPC! */
        dpc_remove(&pdev_svc);
        assert(capdev.dpc_save_required == 0 && capdev.dpc_saved == 0);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) == 0);
        capdev.dpc_ctl_writes = 0;
        pci_restore_state(&capdev);
        assert(capdev.dpc_ctl_writes == 0);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) == 0);

        /* Reprobe re-establishes ownership cleanly. */
        assert(dpc_probe(&pdev_svc) == 0 && capdev.dpc_save_required == 1 && capdev.dpc_saved == 1);
        assert(pci_save_state(&capdev) == 0 && capdev.dpc_saved == 1);

        /* R10-17 (R10-19 #9): DPC suspend -> pci_save_state() (disabled!) -> restore -> dpc_resume() -> subsequent AER slot_reset() MUST preserve enabled DPC! */
        assert(dpc_suspend(&pdev_svc) == 0);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) == 0);
        assert(pci_save_state(&capdev) == 0 && capdev.saved_state_valid == 1);
        pci_restore_state(&capdev);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) == 0);
        assert(dpc_resume(&pdev_svc) == 0);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) ==
               (PCI_EXP_DPC_CTL_EN_FATAL | PCI_EXP_DPC_CTL_INT_EN));
        /* Simulate subsequent upstream AER reset wiping live DPC control -> slot_reset() replays refreshed enabled DPC! */
        capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] = 0;
        assert(pcie_portdrv_slot_reset(&capdev) == PCI_ERS_RESULT_RECOVERED);
        assert((capdev.cfg[(0x1a0 + PCI_EXP_DPC_CTL) >> 2] >> 16) ==
               (PCI_EXP_DPC_CTL_EN_FATAL | PCI_EXP_DPC_CTL_INT_EN));
        /* Failed dpc_resume() verification invalidates dpc_saved! */
        capdev.fail_dpc_enable = true;
        assert(dpc_resume(&pdev_svc) == -EIO && capdev.dpc_saved == 0);
        capdev.fail_dpc_enable = false;
        free_cap_list(&capdev);
    }

    /* 6. R9-06 / R10-01 / R10-02 / R10-10 (R10-19 #3, #4): Pinned AER recovery with ZERO recursive pci_bus_sem, D3cold bridge resume, and bridge DISCONNECT! */
    {
        struct pci_bus sw_bus, ep_bus;
        struct pci_dev sw_up, sw_dn, ep_leaf;

        list_init(&root_bus.devices);
        list_init(&sub1_bus.devices);
        list_init(&sw_bus.devices);
        list_init(&ep_bus.devices);
        root_bus.self = NULL; root_bus.host = &host;
        sub1_bus.self = &rp;
        sw_bus.self = &sw_up;
        ep_bus.self = &sw_dn;
        init_test_dev(&rp, 0x106b, 0x1000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_ROOT_PORT);
        init_test_dev(&sw_up, 0x10b5, 0x2000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_UPSTREAM);
        init_test_dev(&sw_dn, 0x10b5, 0x2001, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_DOWNSTREAM);
        init_test_dev(&ep_leaf, 0x14e4, 0x4433, PCI_HEADER_TYPE_NORMAL, PCI_EXP_TYPE_ENDPOINT);
        rp.bus = &root_bus; rp.subordinate = &sub1_bus;
        sw_up.bus = &sub1_bus; sw_up.subordinate = &sw_bus;
        sw_dn.bus = &sw_bus; sw_dn.subordinate = &ep_bus;
        sw_dn.driver = &test_port_drv;
        ep_leaf.bus = &ep_bus; ep_leaf.driver = &test_pci_drv;
        list_add_tail(&rp.bus_list, &root_bus.devices);
        list_add_tail(&sw_up.bus_list, &sub1_bus.devices);
        list_add_tail(&sw_dn.bus_list, &sw_bus.devices);
        list_add_tail(&ep_leaf.bus_list, &ep_bus.devices);

        /* R10-01 (R10-19 #3): D3cold bridge runtime resume inside AER calls REAL pci_pm_bridge_power_up_actions() -> pci_bridge_wait_for_secondary_bus() with ZERO recursive pci_bus_sem! */
        assert(pci_save_state(&sw_dn) == 0);
        sw_dn.current_state = PCI_D3cold;
        sw_dn.dev.rpm_run_real_resume = true;
        assert(pcie_do_recovery(&rp, pci_channel_io_frozen, dummy_reset_subordinates) ==
               PCI_ERS_RESULT_RECOVERED);
        assert(sw_dn.slot_reset_calls == 1 && ep_leaf.slot_reset_calls == 1);
        assert(sw_up.dev.rpm_usage == 0 && sw_dn.dev.rpm_usage == 0 && ep_leaf.dev.rpm_usage == 0);
        assert(pci_bus_sem_depth == 0 && device_lock_depth == 0);
        sw_dn.dev.rpm_run_real_resume = false;

        /* R10-10 (R10-19 #4): Bridge slot_reset() returning DISCONNECT skips ALL descendant slot_reset() callbacks and balances PM puts! */
        sw_dn.fail_cmd_restore = true;
        sw_dn.slot_reset_calls = 0;
        ep_leaf.slot_reset_calls = 0;
        ep_leaf.error_state = pci_channel_io_normal;
        assert(pcie_do_recovery(&rp, pci_channel_io_frozen, dummy_reset_subordinates) ==
               PCI_ERS_RESULT_DISCONNECT);
        assert(sw_dn.slot_reset_calls == 1 && ep_leaf.slot_reset_calls == 0);
        assert(ep_leaf.error_state == pci_channel_io_perm_failure);
        assert(sw_up.dev.rpm_usage == 0 && sw_dn.dev.rpm_usage == 0 && ep_leaf.dev.rpm_usage == 0);
        assert(rp.l1ss_recovery_failed == 1 && sw_dn.l1ss_recovery_failed == 1);
        sw_dn.fail_cmd_restore = false;
        sw_dn.error_state = pci_channel_io_normal;
        ep_leaf.error_state = pci_channel_io_normal;
        rp.l1ss_recovery_failed = 0; sw_dn.l1ss_recovery_failed = 0;

        /* Fail 2nd allocation (sw_up) -> allocation-independent marking marks BOTH rp AND sw_dn failed and disconnects hierarchy with ZERO sleeping callbacks under pci_bus_sem! */
        kzalloc_calls = 0;
        fail_kzalloc_on_call = 2;
        assert(pcie_do_recovery(&rp, pci_channel_io_frozen, dummy_reset_subordinates) ==
               PCI_ERS_RESULT_DISCONNECT);
        fail_kzalloc_on_call = 0;
        assert(rp.l1ss_recovery_failed == 1 && sw_dn.l1ss_recovery_failed == 1);
        assert(ep_leaf.error_state == pci_channel_io_perm_failure);
        assert(rp.refs == 1 && sw_dn.refs == 1);

        /* Negative pm_runtime_get_sync() on sw_dn aborts before ep_leaf PM get and balances ONLY acquired rpm_usage refs! */
        rp.l1ss_recovery_failed = 0; sw_dn.l1ss_recovery_failed = 0;
        sw_dn.error_state = pci_channel_io_normal;
        ep_leaf.error_state = pci_channel_io_normal;
        ep_leaf.err_detected_frozen_calls = 0;
        ep_leaf.err_detected_perm_calls = 0;
        sw_dn.dev.rpm_get_err = -EIO;
        assert(pcie_do_recovery(&rp, pci_channel_io_frozen, dummy_reset_subordinates) ==
               PCI_ERS_RESULT_DISCONNECT);
        assert(ep_leaf.err_detected_frozen_calls == 0 && ep_leaf.err_detected_perm_calls == 1);
        assert(sw_up.dev.rpm_usage == 0 && sw_dn.dev.rpm_usage == 0 && ep_leaf.dev.rpm_usage == 0);
        assert(rp.l1ss_recovery_failed == 1 && sw_dn.l1ss_recovery_failed == 1);
        free_cap_list(&rp);
        free_cap_list(&sw_up);
        free_cap_list(&sw_dn);
        free_cap_list(&ep_leaf);
    }

    /* 7. R9-17: pcie_portdrv_slot_reset() rejects missing snapshot and failed PCI_COMMAND restore verification! */
    {
        struct pci_dev port;

        init_test_dev(&port, 0x106b, 0x1000, PCI_HEADER_TYPE_BRIDGE, PCI_EXP_TYPE_ROOT_PORT);
        assert(pcie_portdrv_slot_reset(&port) == PCI_ERS_RESULT_DISCONNECT);
        assert(pci_save_state(&port) == 0 && port.saved_state_valid == 1);
        port.fail_cmd_restore = true;
        assert(pcie_portdrv_slot_reset(&port) == PCI_ERS_RESULT_DISCONNECT);
        port.fail_cmd_restore = false;
        assert(pcie_portdrv_slot_reset(&port) == PCI_ERS_RESULT_RECOVERED);
        free_cap_list(&port);
    }

    puts("PASS: PCI reset lockdep (R9-01/02/03), PM freeze/runtime rollback (R9-04/16), AER hierarchy (R9-06), DPC/TPH alignment (R9-14/15), portdrv (R9-17)");
    return 0;
}
'''


def test_pci_reset_pm_caps(out, pci_core, pci_drv, pci_hdr):
    radio = (ROOT / 'drivers/pci/controller/pcie-apple-radio.c').read_text()
    dpc = (ROOT / 'drivers/pci/pcie/dpc.c').read_text()
    tph = (ROOT / 'drivers/pci/tph.c').read_text()
    err = (ROOT / 'drivers/pci/pcie/err.c').read_text()
    portdrv = (ROOT / 'drivers/pci/pcie/portdrv.c').read_text()
    saved_struct = re.search(r'^struct pci_saved_state \{.*?\n\};', pci_core, re.M | re.S)[0]
    sec_wait_struct = re.search(r'^struct pci_bridge_sec_wait_saved \{.*?\n\};', pci_core, re.M | re.S)[0]
    reset_entry_struct = re.search(r'^struct pci_reset_dev_entry \{.*?\n\};', pci_core, re.M | re.S)[0]
    reset_methods_arr = re.search(r'^const struct pci_reset_fn_method pci_reset_fn_methods\[\] = \{.*?\n\};', pci_core, re.M | re.S)[0]
    err_structs = re.search(r'^struct pcie_recovery_dev \{.*?\n\};', err, re.M | re.S)[0]
    prod = '\n'.join((
        function(pci_core, 'pci_bus_topology_changed'),
        function(pci_hdr, 'pci_aspm_unmanaged_cache_valid', allow_inline=True),
        function(pci_core, 'pci_dev_config_accessible'),
        function(pci_core, 'pci_restore_bars'),
        function(pci_core, 'pci_restore_bars_checked'),
        function(radio, 'apple_radio_sleep_endpoint_resumed'),
        function(pci_core, 'pci_read_pmcsr_checked'),
        function(pci_core, 'pci_update_current_state'),
        function(pci_core, 'pci_power_up'),
        function(pci_core, 'pci_set_full_power_state'),
        function(pci_core, 'pci_set_low_power_state'),
        function(pci_core, '__pci_set_power_state'),
        function(pci_core, 'pci_set_power_state'),
        function(pci_core, '_pci_find_saved_cap'),
        function(pci_core, 'pci_find_saved_cap'),
        function(pci_core, 'pci_find_saved_ext_cap'),
        function(pci_core, 'pci_add_saved_cap'),
        function(pci_core, '_pci_add_cap_save_buffer'),
        function(pci_core, 'pci_add_cap_save_buffer'),
        function(pci_core, 'pci_add_ext_cap_save_buffer'),
        function(pci_core, 'pcie_cap_read_saved_word'),
        function(pci_core, 'pci_save_pcie_state_commit'),
        function(pci_core, 'pci_save_state'),
        saved_struct,
        function(pci_core, 'pci_cap_saved_record_len', allow_inline=True),
        function(pci_core, 'pci_store_saved_state'),
        function(pci_core, 'pci_load_saved_state'),
        function(pci_core, 'do_pci_enable_device'),
        function(pci_core, 'pci_enable_bridge'),
        function(pci_core, 'pci_enable_device_flags'),
        function(pci_core, 'pci_enable_device'),
        function(pci_core, 'pci_finish_runtime_suspend'),
        function(pci_core, 'pci_pm_power_up_and_verify_state'),
        function(pci_core, 'pci_pm_reset'),
        function(pci_core, 'pci_bus_max_d3cold_delay'),
        sec_wait_struct,
        function(pci_core, 'pci_bridge_set_reset_sec_wait'),
        function(pci_core, 'pci_bridge_clear_reset_sec_wait'),
        function(pci_core, '__pci_bridge_wait_for_secondary_bus'),
        function(pci_core, 'pci_bridge_wait_for_secondary_bus'),
        function(pci_core, 'pci_reset_secondary_bus'),
        function(pci_core, 'pcibios_reset_secondary_bus'),
        function(pci_core, 'pci_do_reset_secondary_bus'),
        function(pci_core, 'pci_bridge_secondary_bus_reset_child'),
        function(pci_core, 'pci_bridge_secondary_bus_reset'),
        function(pci_core, 'pci_parent_bus_reset'),
        function(pci_core, 'pci_reset_hotplug_slot'),
        function(pci_core, 'pci_dev_reset_done_notify'),
        reset_entry_struct,
        function(pci_core, 'pci_reset_devs_free'),
        function(pci_core, 'pci_bus_collect_reset_devs_locked'),
        function(pci_core, 'pci_collect_reset_subordinates'),
        function(pci_core, 'pci_dev_prepare_and_save'),
        function(pci_core, 'pci_dev_disable_for_reset'),
        function(pci_core, 'pci_bridge_rollback_restore'),
        function(pci_core, 'pci_reset_devs_disconnect'),
        function(pci_core, 'pci_dev_restore_devs'),
        function(pci_core, 'pci_dev_save_and_disable_devs'),
        reset_methods_arr,
        function(pci_core, '__pci_reset_function_locked'),
        function(pci_core, 'pci_reset_function'),
        function(pci_core, 'pci_reset_function_locked'),
        function(pci_core, 'pci_try_reset_function'),
        function(pci_core, 'pci_bus_resettable'),
        function(pci_core, 'pci_slot_resettable'),
        function(pci_core, 'pci_reset_devs_lock'),
        function(pci_core, 'pci_reset_devs_unlock'),
        function(pci_core, 'pci_reset_devs_trylock'),
        function(pci_core, 'pci_reset_devs_aspm_begin'),
        function(pci_core, 'pci_reset_devs_aspm_end'),
        function(pci_core, 'pci_reset_has_failed_ancestor'),
        function(pci_core, 'pci_reset_devs_save_and_disable'),
        function(pci_core, 'pci_reset_devs_restore'),
        function(pci_core, 'pci_slot_reset'),
        function(pci_core, 'pci_try_reset_slot'),
        function(pci_core, 'pci_bus_reset'),
        function(pci_core, 'pci_try_reset_bus'),
        function(dpc, 'pci_save_dpc_state'),
        function(dpc, 'pci_restore_dpc_state'),
        function(dpc, 'dpc_enable'),
        function(dpc, 'dpc_disable'),
        function(dpc, 'dpc_probe'),
        function(dpc, 'dpc_suspend'),
        function(dpc, 'dpc_resume'),
        function(dpc, 'dpc_remove'),
        function(tph, 'pcie_tph_read_cap_layout'),
        function(tph, 'pci_restore_tph_state'),
        function(tph, 'pci_save_tph_state'),
        function(tph, 'pci_tph_init'),
        function(pci_drv, 'pci_restore_standard_config'),
        function(pci_drv, 'pci_pm_record_required_cmd'),
        function(pci_drv, 'pci_pm_command_decode_ok'),
        function(pci_drv, 'pci_pm_device_operational_d0'),
        function(pci_drv, 'pci_pm_rollback_prepare_d0'),
        function(pci_drv, 'pci_pm_default_resume'),
        function(pci_drv, 'pci_pm_default_resume_early'),
        function(pci_drv, 'pci_pm_bridge_power_up_actions'),
        function(pci_drv, 'pci_pm_suspend'),
        function(pci_drv, 'pci_pm_resume_noirq'),
        function(pci_drv, 'pci_pm_resume_early'),
        function(pci_drv, 'pci_pm_resume'),
        function(pci_drv, 'pci_pm_freeze_noirq'),
        function(pci_drv, 'pci_pm_thaw_noirq'),
        function(pci_drv, 'pci_pm_thaw'),
        '#define PCI_PM_SAVE_MAX_RETRIES 3',
        function(pci_drv, 'pci_pm_save_error_retryable'),
        function(pci_drv, 'pci_pm_classify_save_error'),
        function(pci_drv, 'pci_pm_runtime_suspend'),
        function(pci_drv, 'pci_pm_runtime_resume'),
        function(err, 'merge_result'),
        function(err, 'report_error_detected'),
        function(err, 'report_frozen_detected'),
        function(err, 'report_normal_detected'),
        function(err, 'report_perm_failure_detected'),
        function(err, 'report_mmio_enabled'),
        function(err, 'report_slot_reset_dev'),
        function(err, 'report_resume'),
        err_structs,
        function(err, 'pcie_recovery_free'),
        function(err, 'pcie_recovery_collect_bus_locked'),
        function(err, 'pcie_recovery_collect'),
        function(err, 'pcie_recovery_walk_devs'),
        function(err, 'pcie_recovery_has_skipped_ancestor'),
        function(err, 'pcie_recovery_run_slot_reset'),
        function(err, 'pcie_recovery_mark_dev_failed'),
        function(err, 'pcie_recovery_mark_hierarchy_failed'),
        function(err, 'pcie_recovery_finish'),
        function(err, 'pcie_do_recovery'),
        function(portdrv, 'pcie_portdrv_slot_reset'),
    ))
    base = PCI_RESET_PM_CAPS_FIXTURE.replace('/* PRODUCTION */', prod)
    muts = {
        'f3-ignore-subordinate-hotplug': (
            '\tfor (; bus; bus = bus->parent)',
            '\tfor (; bus; bus = NULL)'),
        'r9-01-walk-bus-in-rollback': (
            '\t\t\t\tpci_dev_set_disconnected(dev, NULL);\n'
            '\t\t\t\tpci_reset_devs_disconnect(sub_devs);',
            '\t\t\t\tpci_dev_set_disconnected(dev, NULL);\n'
            '\t\t\t\tif (dev->subordinate)\n'
            '\t\t\t\t\tpci_walk_bus(dev->subordinate, pci_dev_set_disconnected, NULL);'),
        'r9-02-skip-bridge-check-on-restore': (
            '\t\t\tint berr = pci_bridge_rollback_restore(entry->dev);',
            '\t\t\tint berr = 0; pci_restore_state(entry->dev);'),
        'r9-14-ignore-dpc-ownership': (
            '\tif (READ_ONCE(dev->dpc_save_required) && READ_ONCE(dev->dpc_saved)) {',
            '\tif (true) {'),
        'r9-15-unaligned-staging': (
            '\tunsigned int stride = ALIGN(size, __alignof__(u32));',
            '\tunsigned int stride = size;'),
        'r10-03-restore-after-top-wait-fail': (
            '\tif (!top_accessible) {',
            '\tif (false && !top_accessible) {'),
        'r10-05-skip-d3hot-verify': (
            '\tif ((cur_csr & PCI_PM_CTRL_STATE_MASK) != PCI_D3hot) {',
            '\tif (false) {'),
        'r10-08-accept-io-without-mem': (
            '\treturn (cmd & required_mask) == required_mask;',
            '\treturn !!(cmd & required_mask);'),
        'f1-drop-final-pmcsr-retry': (
            'pci_read_pmcsr_checked(dev, &pmcsr, state == PCI_D0)',
            'pci_read_pmcsr_checked(dev, &pmcsr, false)'),
        'r10-10-descend-past-bridge-disconnect': (
            '\t\tif (entry->slot_reset_skipped ||\n'
            '\t\t    pcie_recovery_has_skipped_ancestor(entry->dev, devs)) {',
            '\t\tif (false) {'),
        'r10-17-skip-dpc-resume-refresh': (
            '\t} else if (READ_ONCE(pdev->dpc_save_required)) {\n'
            '\t\t*(u16 *)&save_state->cap.data[0] = verify;\n'
            '\t\tWRITE_ONCE(pdev->dpc_saved, 1);',
            '\t} else if (false) {\n'
            '\t\t*(u16 *)&save_state->cap.data[0] = verify;\n'
            '\t\tWRITE_ONCE(pdev->dpc_saved, 1);'),
    }
    cases = {'pci-reset-pm-caps-production': base}
    for name, (old, new) in muts.items():
        assert base.count(old) == 1, name
        cases[name] = base.replace(old, new)
    run_cases(out, cases,
              extra_flags=('-Wextra', '-Wno-unused-parameter', '-g',
                           '-fsanitize=address,undefined',
                           '-fno-sanitize-recover=all'))


if __name__ == '__main__':
    main()
