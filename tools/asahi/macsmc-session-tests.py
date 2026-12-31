#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Exercise SMC restore and the PMP rail cache with a mock transport."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sleep_test_utils import function  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

STUBS = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

typedef uint32_t __le32;
typedef int32_t s32;
struct device_node { int dummy; };
struct device { bool driver, locked; };
struct platform_device { struct device dev; };
struct apple_smc {
	uint64_t bind_gen;
	int boot_stage, mutex, rx_lock;
	uint16_t outstanding_ids;
	bool reply_ready, wake_on_progress, atomic_pending;
};
struct apple_smc_key_info { int size, type_code, flags; };

static struct platform_device supplier = { .dev.driver = true };
static struct device_node node;
static struct apple_smc chip;
static struct {
	uint64_t validated_smc_gen;
	unsigned int pressure_key, pressure_failures, pressure_retry_skip;
	enum apple_pmp_pressure_state pressure_state;
} pmp_thermal;
static uint64_t apple_smc_bind_gen;
static bool apple_smc_handed_over, bad_type;
static bool notifications = true;
static int count_error, start_error, wake_error, reinit_error;
static unsigned int queries, reads, pressure_queries, pressure_reads;
static unsigned int rx_resets, starts;
static const unsigned int apple_pmp_power_keys[] = { 0, 1, 2 };

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define EPROBE_DEFER 517
#define APPLE_SMC_BOOTING 0
#define APPLE_SMC_INITIALIZED 1
#define APPLE_SMC_READABLE 1
#define APPLE_PMP_PRESSURE_NONE (-1)
#define BIT(n) (1U << (n))
#define _SMC_KEY(key) 1
#define __SMC_KEY(a, b, c, d) 2
#define atomic64_inc_return(p) (++*(p))
#define dev_err_probe(dev, err, ...) (err)
#define dev_err(...) ((void)0)
#define dev_dbg(...) ((void)0)
#define dev_get_drvdata(dev) ((void)(dev), &chip)
#define pm_hibernate_is_loading() true
#define apple_rtkit_is_running(rtk) true
#define apple_rtkit_quiesce(rtk) (assert(!notifications && !chip.mutex && !chip.rx_lock), 0)
#define apple_rtkit_reinit(rtk) (assert(!chip.mutex && !chip.rx_lock), reinit_error)
#define apple_rtkit_wake(rtk) (assert(chip.mutex && !chip.rx_lock), wake_error)
#define apple_rtkit_start_ep(rtk, ep) start_endpoint()
#define reinit_completion(done) ((void)0)
#define apple_rtkit_send_message(...) 0
#define wait_for_completion_timeout(...) (chip.boot_stage = APPLE_SMC_INITIALIZED)
#define apple_smc_read_key_count(smc) (assert(!(smc)->mutex && !(smc)->rx_lock), count_error)
#define apple_smc_write_flag(smc, key, val) do { \
	assert(!(smc)->mutex && !(smc)->rx_lock); notifications = (val); \
} while (0)
#define of_find_compatible_node(...) (&node)
#define of_find_device_by_node(np) (&supplier)
#define of_node_put(np) ((void)0)
#define WRITE_ONCE(x, val) ((x) = (val))
#define mutex_lock(m) do { assert(*(m) == 0); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m) == 1); *(m) = 0; } while (0)
#define device_lock(dev) do { assert(!(dev)->locked); (dev)->locked = true; } while (0)
#define device_unlock(dev) do { assert((dev)->locked); (dev)->locked = false; } while (0)
#define put_device(dev) assert(!(dev)->locked)
#define le32_to_cpu(x) (x)
#define apple_pmp_power_decode(bits, dest) (*(dest) = (bits), true)

/* The RX state is reset under the IRQ-safe lock, before sleeping in RTKit. */
static int *spinlock_irqsave(int *lock)
{
	assert(lock == &chip.rx_lock && chip.mutex && !*lock);
	*lock = 1;
	return lock;
}

static void rx_unlock(int *lock)
{
	assert(*lock && !chip.outstanding_ids && !chip.reply_ready);
	assert(!chip.wake_on_progress && !chip.atomic_pending);
	*lock = 0;
	rx_resets++;
}

#define scoped_guard(kind, lock) \
	for (int *held = kind(lock); held; rx_unlock(held), held = 0)

static int start_endpoint(void)
{
	assert(chip.boot_stage == APPLE_SMC_BOOTING);
	assert(chip.mutex && !chip.rx_lock && rx_resets == starts + 1);
	starts++;
	return start_error;
}

static int apple_smc_get_key_info(struct apple_smc *smc, unsigned int key,
				  struct apple_smc_key_info *info)
{
	assert(smc == &chip && supplier.dev.locked);
	info->size = 4;
	info->flags = APPLE_SMC_READABLE;
	if (key == pmp_thermal.pressure_key) {
		pressure_queries++;
		info->type_code = __SMC_KEY('s', 'i', '3', '2');
	} else {
		queries++;
		info->type_code = bad_type && key == 2 ? 0 : _SMC_KEY("flt ");
	}
	return 0;
}

static int apple_smc_read(struct apple_smc *smc, unsigned int key, __le32 *bits, unsigned int size)
{
	assert(smc == &chip && supplier.dev.locked && size == sizeof(*bits));
	if (key == pmp_thermal.pressure_key)
		pressure_reads++;
	else
		reads++;
	*bits = key + 1;
	return size;
}
'''

CASES = r'''
int main(void)
{
	unsigned int mw[3];
	int pressure;

	pmp_thermal.pressure_key = 3;
	/* The image contains a bound supplier and a warm cache. */
	chip.boot_stage = APPLE_SMC_INITIALIZED;
	chip.bind_gen = ++apple_smc_bind_gen;
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(apple_smc_thaw(&supplier.dev) == 0);
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(queries == 3 && reads == 6);
	assert(pressure == 4 && pressure_queries == 1 && pressure_reads == 2);

	/* Same key count, but one key changed type in the next session. */
	bad_type = true;
	chip.outstanding_ids = BIT(4);
	chip.reply_ready = true;
	chip.wake_on_progress = true;
	assert(apple_smc_restore(&supplier.dev) == 0);
	assert(apple_pmp_power_read_rails(mw, &pressure) == -EINVAL);
	assert(queries == 6 && reads == 6);
	assert(pressure == APPLE_PMP_PRESSURE_NONE);
	assert(pmp_thermal.pressure_state == APPLE_PMP_PRESSURE_UNVALIDATED);
	bad_type = false;
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(queries == 9 && reads == 12);

	/* Thaw after handover starts a new session, unlike ordinary thaw. */
	assert(apple_smc_freeze(&supplier.dev) == 0);
	assert(apple_smc_handed_over && !notifications);
	chip.atomic_pending = true;
	assert(apple_smc_thaw(&supplier.dev) == 0);
	assert(!apple_smc_handed_over && notifications);
	assert(apple_smc_thaw(&supplier.dev) == 0);
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(queries == 12 && reads == 15);
	assert(pressure == 4 && pressure_queries == 3 && pressure_reads == 5);

	/* A failed key count read does not bring the previous session back. */
	count_error = -EIO;
	assert(apple_smc_restore(&supplier.dev) == -EIO);
	assert(apple_pmp_power_read_rails(mw, &pressure) == 0);
	assert(queries == 15 && reads == 18);
	count_error = 0;
	start_error = -ETIMEDOUT;
	assert(apple_smc_restore(&supplier.dev) == -ETIMEDOUT);
	assert(chip.bind_gen == 0);
	assert(chip.mutex == 0);
	assert(!chip.rx_lock && rx_resets == 4 && starts == 4);

	/* Failures before endpoint start leave both locks available. */
	start_error = 0;
	wake_error = -EIO;
	assert(apple_smc_restore(&supplier.dev) == -EIO);
	wake_error = 0;
	reinit_error = -EBUSY;
	assert(apple_smc_restore(&supplier.dev) == -EBUSY);
	assert(!chip.mutex && !chip.rx_lock && !chip.bind_gen && starts == 4);

	/* Unbind invalidates both rail and pressure metadata. */
	supplier.dev.driver = false;
	assert(apple_pmp_power_read_rails(mw, &pressure) == -EPROBE_DEFER);
	assert(!supplier.dev.locked && !pmp_thermal.validated_smc_gen);
	assert(pmp_thermal.pressure_state == APPLE_PMP_PRESSURE_UNVALIDATED);
	assert(pressure == APPLE_PMP_PRESSURE_NONE && queries == 15 && reads == 18);
	return 0;
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path)
    parser.add_argument('--mutation', choices=['stale-generation', 'skip-rail-check'])
    args = parser.parse_args()
    smc = (ROOT / 'drivers/mfd/macsmc.c').read_text()
    thermal = (ROOT / 'drivers/thermal/apple-pmp-thermal.c').read_text()
    enum_start = thermal.index('enum apple_pmp_pressure_state {')
    states = thermal[enum_start:thermal.index('};', enum_start) + 2] + '\n'
    body = ''.join(function(smc, name) for name in
                   ('apple_smc_start', 'apple_smc_freeze', 'apple_smc_restore', 'apple_smc_thaw'))
    body += ''.join(function(thermal, name) for name in
                    ('apple_pmp_pressure_reset', 'apple_pmp_power_read_pressure',
                     'apple_pmp_power_read_rails'))
    if args.mutation == 'stale-generation':
        body = body.replace('smc->bind_gen = atomic64_inc_return(&apple_smc_bind_gen);', '')
        body = body.replace('smc->bind_gen = 0;', '')
    if args.mutation == 'skip-rail-check':
        body = body.replace('smc->bind_gen != pmp_thermal.validated_smc_gen',
                            '!pmp_thermal.validated_smc_gen')

    def run(out):
        out.mkdir(parents=True, exist_ok=True)
        src, exe = out / 'session.c', out / 'session'
        src.write_text(states + STUBS + body + CASES)
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(exe)],
                       check=True)
        result = subprocess.run([str(exe)])
        print(f'"exit": {result.returncode}')
        return result.returncode

    if args.out:
        return run(args.out)
    with tempfile.TemporaryDirectory(prefix='macsmc-session-') as temp:
        return run(Path(temp))


if __name__ == '__main__':
    sys.exit(main())
