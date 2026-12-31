#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run hci_bcm4377 autonomous peripheral sleep & runtime-PM recovery tests on the host."""
from pathlib import Path
import re
import subprocess
import tempfile

DRIVER = Path(__file__).resolve().parents[2] / "drivers/bluetooth/hci_bcm4377.c"

FIXTURE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CONFIG_PM 1

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint64_t dma_addr_t;
typedef uint64_t pci_bus_addr_t;
typedef int pci_power_t;
typedef int spinlock_t;
typedef int wait_queue_head_t;
typedef int atomic_t;
typedef int irqreturn_t;

#define IRQ_HANDLED 1
#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define __packed __attribute__((packed))
#define __iomem
#define BIT(n) (1UL << (n))
#define GENMASK(h, l) (((~0U) - (1U << (l)) + 1) & (~0U >> (31 - (h))))
#define FIELD_PREP(mask, val) (((u32)(val) << __builtin_ctz(mask)) & (mask))
#define FIELD_GET(mask, reg) (((u32)(reg) & (mask)) >> __builtin_ctz(mask))
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define unlikely(x) (x)
#define dma_rmb() __atomic_thread_fence(__ATOMIC_ACQUIRE)
#define le16_to_cpu(x) (x)
#define cpu_to_le16(x) (x)
#define le32_to_cpu(x) (x)
#define cpu_to_le32(x) (x)
#define cpu_to_le64(x) (x)
#define lower_32_bits(n) ((u32)((n) & 0xffffffffULL))
#define upper_32_bits(n) ((u32)(((n) >> 16) >> 16))
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define dev_dbg(...) ((void)0)
#define dev_info(...) ((void)0)
#define dev_warn(...) ((void)0)
#define dev_err(...) ((void)0)
#define dev_err_once(...) ((void)0)
#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))
#define for_each_set_bit(bit, addr, size) \
	for ((bit) = 0; (bit) < (size); (bit)++) if (*(addr) & BIT(bit))

#define BCM4377_TIMEOUT 1000
#define BCM4377_PERIPH_WAKE_TIMEOUT 50
static unsigned long jiffies;
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define BCM4377_N_TRANSFER_RINGS 9
#define BCM4377_N_COMPLETION_RINGS 6
#define BCM4377_MAX_RING_SIZE 256
#define BCM4377_MAX_DOORBELLS 8
#define BCM4377_MSGID_GENERATION GENMASK(15, 8)
#define BCM4377_MSGID_ID GENMASK(7, 0)
#define BCM4377_PCIECFG_BAR0_WINDOW1 0x80
#define BCM4377_PCIECFG_BAR0_WINDOW2 0x70
#define BCM4377_PCIECFG_BAR0_CORE2_WINDOW1 0x74
#define BCM4377_PCIECFG_BAR0_CORE2_WINDOW2 0x78
#define BCM4377_PCIECFG_BAR2_WINDOW 0x84
#define BCM4377_PCIECFG_BAR0_CORE2_WINDOW1_DEFAULT 0x18011000
#define BCM4377_PCIECFG_BAR2_WINDOW_DEFAULT 0x19000000
#define BCM4377_PCIECFG_SUBSYSTEM_CTRL 0x88
#define BCM4377_BAR0_SLEEP_CONTROL 0x150
#define BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE 0
#define BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP 1
#define BCM4377_BAR0_SLEEP_CONTROL_AWAKE 2
#define BCM4377_BAR0_SLEEP_CONTROL_QUIESCE 3
#define BCM4377_BAR0_DOORBELL 0x174
#define BCM4377_BAR0_DOORBELL_VALUE GENMASK(31, 16)
#define BCM4377_BAR0_DOORBELL_IDX GENMASK(15, 8)
#define BCM4377_BAR0_DOORBELL_RING BIT(5)
#define BCM4377_BAR2_BOOTSTAGE 0x00
#define BCM4377_BAR2_RTI_STATUS 0x04

#define PCI_COMMAND 0x04
#define PCI_COMMAND_MEMORY 0x02
#define PCI_COMMAND_MASTER 0x04
#define PCI_BASE_ADDRESS_0 0x10
#define PCI_BASE_ADDRESS_MEM_MASK (~0x0fUL)
#define PCI_PM_CTRL 0x04
#define PCI_PM_CTRL_STATE_MASK 0x0003
#define PCI_D0 0
#define PCI_D3hot 3
#define PCI_ERROR_RESPONSE (~0ULL)
#define PCI_POSSIBLE_ERROR(val) ((val) == ((typeof(val))PCI_ERROR_RESPONSE))

#define IORESOURCE_MEM 0x00000200UL
#define IORESOURCE_MEM_64 0x00100000UL
#define IORESOURCE_UNSET 0x20000000UL
#define IORESOURCE_PCI_FIXED 0x80000000UL

#define HCI_UP 0

enum pci_channel_state {
	pci_channel_io_normal = 1,
	pci_channel_io_frozen = 2,
	pci_channel_io_perm_failure = 3,
};

enum rpm_status {
	RPM_ACTIVE = 0,
	RPM_RESUMING,
	RPM_SUSPENDED,
	RPM_SUSPENDING,
};

struct completion { int done; };
#define DECLARE_COMPLETION_ONSTACK(name) struct completion name = { 0 }
static unsigned long wait_for_completion_timeout(struct completion *c, unsigned long t)
{
	(void)t;
	return c->done ? 1 : 0;
}

static unsigned int wake_up_calls, pm_wake_events;
static void wake_up_all(wait_queue_head_t *q) { (void)q; wake_up_calls++; }
static void atomic_inc(atomic_t *v) { __atomic_add_fetch(v, 1, __ATOMIC_RELAXED); }

struct work_struct {
	bool queued;
	void (*func)(struct work_struct *);
};
#define system_freezable_wq ((void *)0x1)
static bool work_pending(struct work_struct *w) { return w->queued; }
static bool queue_work(void *wq, struct work_struct *w)
{
	(void)wq;
	if (w->queued)
		return false;
	w->queued = true;
	return true;
}
static unsigned int cancel_work_calls;
static bool cancel_work_sync(struct work_struct *w)
{
	bool was = w->queued;

	cancel_work_calls++;
	w->queued = false;
	return was;
}

struct resource {
	u64 start;
	u64 end;
	unsigned long flags;
};

struct dev_pm_info {
	enum rpm_status runtime_status;
	enum rpm_status last_status;
	int runtime_error;
	unsigned int disable_depth;
	int usage_count;
	int child_count;
	bool runtime_auto;
	bool use_autosuspend;
};

struct pci_dev;
struct device {
	struct device *parent;
	struct pci_dev *pci;
	struct dev_pm_info power;
};

struct pci_bus {
	int dummy;
};

struct pci_dev {
	struct device dev;
	struct pci_bus *bus;
	int irq;
	u8 pm_cap;
	pci_power_t current_state;
	enum pci_channel_state error_state;
	bool state_saved;
	struct resource resource[6];
	void *drvdata;
};

static struct pci_dev *to_pci_dev(struct device *dev) { return dev->pci; }
static void *pci_get_drvdata(struct pci_dev *pdev) { return pdev->drvdata; }
static int pci_channel_offline(struct pci_dev *pdev)
{
	return pdev->error_state != pci_channel_io_normal;
}
static u64 pci_resource_len(struct pci_dev *pdev, int bar)
{
	struct resource *r = &pdev->resource[bar];

	if (!r->flags || r->end < r->start)
		return 0;
	return r->end - r->start + 1;
}
static pci_bus_addr_t pci_bus_address(struct pci_dev *pdev, int bar)
{
	return pdev->resource[bar].start;
}

static void pm_wakeup_dev_event(struct device *d, unsigned int msec, bool hard)
{
	(void)d; (void)msec; (void)hard;
	pm_wake_events++;
}

struct bcm4377_hw {
	u32 bar0_window1;
	u32 bar0_window2;
	u32 bar0_core2_window2;
	u32 bar2_offset;
	bool has_bar0_core2_window2;
	bool clear_pciecfg_subsystem_ctrl_bit19;
	bool disable_aspm;
	bool supports_periph_sleep;
	bool pci_d3_sleep;
};

struct bcm4377_xfer_ring_entry {
#define BCM4377_XFER_RING_FLAG_PAYLOAD_MAPPED BIT(0)
#define BCM4377_XFER_RING_FLAG_PAYLOAD_IN_FOOTER BIT(1)
	u8 flags;
	__le16 len;
	u8 _unk0;
	__le64 payload;
	__le16 id;
	u8 _unk1[2];
} __packed;

struct bcm4377_peripheral_info {
	__le32 bootstage;
	__le32 rti_status;
	__le32 sleep_state;
	__le32 _reserved[5];
} __packed;

struct bcm4377_ring_state {
	__le16 completion_ring_head[BCM4377_N_COMPLETION_RINGS];
	__le16 completion_ring_tail[BCM4377_N_COMPLETION_RINGS];
	__le16 xfer_ring_head[BCM4377_N_TRANSFER_RINGS];
	__le16 xfer_ring_tail[BCM4377_N_TRANSFER_RINGS];
};

struct bcm4377_transfer_ring {
	u8 ring_id;
	u8 doorbell;
	size_t payload_size;
	size_t mapped_payload_size;
	u16 n_entries;
	u16 head;
	u8 generation;
	bool sync;
	bool virtual;
	bool allow_wait;
	void *ring;
	void *payloads;
	dma_addr_t payloads_dma;
	struct completion **events;
	unsigned long msgids[4];
	spinlock_t lock;
};

struct bcm4377_completion_ring {
	u16 tail;
	bool enabled;
};

struct bcm4377_data;
struct hci_dev {
	struct bcm4377_data *drvdata;
	unsigned long flags;
};

static void *hci_get_drvdata(struct hci_dev *hdev) { return hdev->drvdata; }
static bool test_bit(int bit, const unsigned long *addr)
{
	return (*addr & (1UL << bit)) != 0;
}

struct bcm4377_data {
	struct pci_dev *pdev;
	struct hci_dev *hdev;
	const struct bcm4377_hw *hw;
	u8 *bar0;
	u8 *bar2;
	u32 bootstage;
	u32 rti_status;
	dma_addr_t dma_window_base;
	bool needs_reset;
	bool rom_ready;
	bool irq_blocked;
	bool own_reset;
	bool reset_with_pci_lock;
	bool cal_needed;
	bool cal_loaded;
	bool power_lost_booting;
	bool removing;
	struct work_struct power_lost_work;
	bool running;
	bool rpm_enabled;
	bool rpm_suspended;
	bool hci_rpm_held;
	bool rpm_recovery_inited;
	bool rpm_recovery_pending;
	u8 rpm_save_retries;
	struct work_struct rpm_recovery_work;
	bool wake_armed;
	bool quiesced;
	bool hci_quiesced;
	bool unquiesce_pending;
	atomic_t irq_count;
	wait_queue_head_t event;
	spinlock_t sleep_lock;
	u32 sleep_state;
	bool periph_wake_pending;
	bool periph_sleep_pinned;
	unsigned long periph_wake_jiffies;
	u8 pending_doorbells;
	u16 pending_doorbell_val[BCM4377_MAX_DOORBELLS];
	struct bcm4377_peripheral_info *peripheral_info;
	struct bcm4377_ring_state *ring_state;
	struct bcm4377_completion_ring control_ack_ring, hci_acl_event_ring,
		hci_acl_ack_ring, sco_ack_ring, sco_event_ring;
	struct bcm4377_transfer_ring control_h2d_ring;
};

static u32 sleep_writes[32];
static unsigned int sleep_write_cnt;
static u32 doorbell_writes[32];
static unsigned int doorbell_write_cnt;
static struct bcm4377_data *active_dev;
static bool auto_wake_on_awake;
static bool bar0_read_ff;

static u32 pci_cfg[64];
static u32 saved_pci_cfg[64];
static bool pci_present = true;
static int pci_save_err;
static int pci_cfg_read_err;
static int pci_cfg_write_err;
static int pci_set_power_err;
static bool pci_d3_refuse_pmcsr;
static int pci_d0_rollback_err;
static bool pci_d0_refuse_pmcsr;
static int pcim_enable_err;
static u8 *pcim_bar0_ptr;
static u8 *pcim_bar2_ptr;
static int parent_resume_err;
static bool verify_parent_pinned;
static struct device *tracked_parent;
static int flr_err;
static bool flr_restores_bootrom = true;
static bool flr_keeps_live_fw;
static int boot_err;
static int rti_err;
static int open_rings_err;

static unsigned int flr_calls, boot_calls, rti_calls, open_rings_calls;
static unsigned int pci_restore_calls, parent_put_noidle_calls, parent_put_sync_calls;
static unsigned int rebind_calls, sync_irq_calls, sync_irq_saw_blocked;
static unsigned int irq_disable_calls, irq_enable_calls;
static unsigned int rpm_barrier_calls, rpm_autosuspend_reqs, rpm_forbid_calls;
static unsigned int rpm_dont_use_autosuspend_calls, rpm_last_busy_calls;
static bool req_locked;

static void iowrite32(u32 val, void *addr)
{
	if (addr == active_dev->bar0 + BCM4377_BAR0_SLEEP_CONTROL) {
		assert(sleep_write_cnt < 32);
		sleep_writes[sleep_write_cnt++] = val;
		if (auto_wake_on_awake && val == BCM4377_BAR0_SLEEP_CONTROL_AWAKE) {
			active_dev->peripheral_info->sleep_state =
				BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE;
			active_dev->sleep_state =
				BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE;
			active_dev->periph_wake_pending = false;
		}
	} else if (addr == active_dev->bar0 + BCM4377_BAR0_DOORBELL) {
		assert(doorbell_write_cnt < 32);
		doorbell_writes[doorbell_write_cnt++] = val;
	}
	memcpy(addr, &val, sizeof(val));
}

static u32 ioread32(void *addr)
{
	u32 v;

	if (bar0_read_ff && addr == active_dev->bar0 + BCM4377_BAR0_SLEEP_CONTROL)
		return U32_MAX;
	memcpy(&v, addr, sizeof(v));
	return v;
}

#define wait_event_timeout(wq, cond, timeout) ({ (void)(wq); (void)(timeout); (cond) ? 1UL : 0UL; })

static void bitmap_zero(unsigned long *dst, unsigned int nbits)
{
	memset(dst, 0, ((nbits + 63) / 64) * sizeof(unsigned long));
}

static int bitmap_find_free_region(unsigned long *bm, unsigned int bits, int order)
{
	unsigned int i;

	(void)order;
	for (i = 0; i < bits; i++) {
		if (!(bm[i / 64] & (1UL << (i % 64)))) {
			bm[i / 64] |= (1UL << (i % 64));
			return i;
		}
	}
	return -1;
}

static int pcibios_err_to_errno(int err) { return err ? -EIO : 0; }
static bool pci_device_is_present(struct pci_dev *pdev)
{
	(void)pdev;
	return pci_present;
}
static int pci_read_config_word(struct pci_dev *pdev, int where, u16 *val)
{
	u32 word;

	(void)pdev;
	if (pci_cfg_read_err)
		return pci_cfg_read_err;
	word = pci_cfg[where / 4];
	*val = (u16)((word >> ((where & 2) * 8)) & 0xffffU);
	return 0;
}
static int pci_read_config_dword(struct pci_dev *pdev, int where, u32 *val)
{
	(void)pdev;
	if (pci_cfg_read_err)
		return pci_cfg_read_err;
	*val = pci_cfg[where / 4];
	return 0;
}
static int pci_write_config_dword(struct pci_dev *pdev, int where, u32 val)
{
	(void)pdev;
	if (pci_cfg_write_err)
		return pci_cfg_write_err;
	pci_cfg[where / 4] = val;
	return 0;
}
static void pci_set_master(struct pci_dev *pdev)
{
	(void)pdev;
	pci_cfg[PCI_COMMAND / 4] |= PCI_COMMAND_MASTER;
}
static int pci_save_state(struct pci_dev *pdev)
{
	pdev->state_saved = true;
	memcpy(saved_pci_cfg, pci_cfg, sizeof(pci_cfg));
	return pci_save_err;
}
static void pci_restore_state(struct pci_dev *pdev)
{
	pci_restore_calls++;
	memcpy(pci_cfg, saved_pci_cfg, sizeof(pci_cfg));
	pdev->state_saved = false;
}
static int pcim_enable_device(struct pci_dev *pdev)
{
	(void)pdev;
	return pcim_enable_err;
}
static void __iomem *pcim_iomap(struct pci_dev *pdev, int bar, unsigned long max)
{
	(void)pdev; (void)max;
	if (bar == 0)
		return pcim_bar0_ptr;
	if (bar == 2)
		return pcim_bar2_ptr;
	return NULL;
}
static void pci_enable_wake(struct pci_dev *pdev, pci_power_t state, bool en)
{
	(void)pdev; (void)state; (void)en;
}
static void pci_pme_active(struct pci_dev *pdev, bool en)
{
	(void)pdev; (void)en;
}
static int pci_set_power_state(struct pci_dev *pdev, pci_power_t state)
{
	if (state == PCI_D3hot && pci_set_power_err)
		return pci_set_power_err;
	if (state == PCI_D0 && pci_d0_rollback_err)
		return pci_d0_rollback_err;
	pdev->current_state = state;
	if (pdev->pm_cap) {
		pci_power_t hw_state = state;
		u32 reg = pci_cfg[(pdev->pm_cap + PCI_PM_CTRL) / 4];
		u32 shift = ((pdev->pm_cap + PCI_PM_CTRL) & 2) * 8;

		if (state == PCI_D3hot && pci_d3_refuse_pmcsr)
			hw_state = PCI_D0;
		else if (state == PCI_D0 && pci_d0_refuse_pmcsr)
			hw_state = PCI_D3hot;
		reg &= ~(PCI_PM_CTRL_STATE_MASK << shift);
		reg |= ((u32)(hw_state & PCI_PM_CTRL_STATE_MASK) << shift);
		pci_cfg[(pdev->pm_cap + PCI_PM_CTRL) / 4] = reg;
	}
	return 0;
}
static int pci_irq_vector(struct pci_dev *pdev, unsigned int nr)
{
	(void)nr;
	return pdev->irq;
}
static void disable_irq(int irq)
{
	assert(irq > 0 && irq_disable_calls == irq_enable_calls);
	irq_disable_calls++;
}
static void enable_irq(int irq)
{
	assert(irq > 0 && irq_disable_calls == irq_enable_calls + 1);
	irq_enable_calls++;
}
static void synchronize_irq(int irq)
{
	assert(irq > 0);
	sync_irq_calls++;
	if (smp_load_acquire(&active_dev->irq_blocked))
		sync_irq_saw_blocked++;
}
static void msleep(unsigned int ms) { assert(ms == 100); }

static void hci_req_sync_lock(struct hci_dev *hdev)
{
	(void)hdev;
	assert(!req_locked);
	req_locked = true;
}
static void hci_req_sync_unlock(struct hci_dev *hdev)
{
	(void)hdev;
	assert(req_locked);
	req_locked = false;
}

static void bcm4377_disable_aspm(struct bcm4377_data *bcm4377)
{
	(void)bcm4377;
}
static int rpm_core_suspend(struct device *dev);
static void assert_parent_pinned_against_autosuspend(void)
{
	if (!verify_parent_pinned || !tracked_parent)
		return;
	assert(tracked_parent->power.runtime_status == RPM_ACTIVE);
	assert(tracked_parent->power.usage_count > 0);
	/* Racing parent autosuspend MUST be rejected while recovery holds parent ref. */
	assert(rpm_core_suspend(tracked_parent) == -EAGAIN);
	assert(tracked_parent->power.runtime_status == RPM_ACTIVE);
}

static int bcm4377_reset_function(struct bcm4377_data *bcm4377, bool pci_locked)
{
	u32 z = 0;

	(void)pci_locked;
	assert(READ_ONCE(bcm4377->own_reset));
	assert(smp_load_acquire(&bcm4377->irq_blocked));
	assert_parent_pinned_against_autosuspend();
	flr_calls++;
	if (flr_err)
		return flr_err;
	if (flr_restores_bootrom && !flr_keeps_live_fw) {
		memcpy(bcm4377->bar2 + bcm4377->hw->bar2_offset +
		       BCM4377_BAR2_BOOTSTAGE, &z, sizeof(z));
		memcpy(bcm4377->bar2 + bcm4377->hw->bar2_offset +
		       BCM4377_BAR2_RTI_STATUS, &z, sizeof(z));
	}
	return 0;
}
static int bcm4377_boot(struct bcm4377_data *bcm4377)
{
	u32 st = 2;

	assert(!smp_load_acquire(&bcm4377->irq_blocked));
	assert_parent_pinned_against_autosuspend();
	boot_calls++;
	if (boot_err)
		return boot_err;
	WRITE_ONCE(bcm4377->bootstage, st);
	memcpy(bcm4377->bar2 + bcm4377->hw->bar2_offset +
	       BCM4377_BAR2_BOOTSTAGE, &st, sizeof(st));
	return 0;
}
static int bcm4377_setup_rti(struct bcm4377_data *bcm4377)
{
	u32 st = 2;

	assert_parent_pinned_against_autosuspend();
	rti_calls++;
	if (rti_err)
		return rti_err;
	WRITE_ONCE(bcm4377->rti_status, st);
	memcpy(bcm4377->bar2 + bcm4377->hw->bar2_offset +
	       BCM4377_BAR2_RTI_STATUS, &st, sizeof(st));
	WRITE_ONCE(bcm4377->control_ack_ring.enabled, true);
	WRITE_ONCE(bcm4377->running, true);
	return 0;
}
static int bcm4377_hci_open_rings(struct bcm4377_data *bcm4377)
{
	(void)bcm4377;
	open_rings_calls++;
	return open_rings_err;
}
static void bcm4377_queue_rebind(struct bcm4377_data *bcm4377,
				 const char *why, bool failure)
{
	assert(bcm4377 == active_dev && why && failure);
	assert(!bcm4377->dma_window_base);
	rebind_calls++;
}

static void bcm4377_set_xfer_head(struct bcm4377_data *bcm4377,
				  struct bcm4377_transfer_ring *ring, u16 head)
{
	ring->head = head;
	bcm4377->ring_state->xfer_ring_head[ring->ring_id] = cpu_to_le16(head);
}

static void bcm4377_update_state(struct bcm4377_data *bcm4377,
				 u32 bootstage, u32 rti_status)
{
	bcm4377->bootstage = bootstage;
	bcm4377->rti_status = rti_status;
}

static void bcm4377_poll_completion_ring(struct bcm4377_data *bcm4377,
					 struct bcm4377_completion_ring *ring)
{
	(void)bcm4377;
	(void)ring;
}

/*
 * Faithful model of drivers/base/power/runtime.c persistent runtime_error,
 * status transitions, disable_depth, parent child_count, and set_active.
 */
static int bcm4377_runtime_suspend(struct device *dev);
static int bcm4377_runtime_resume(struct device *dev);

static bool pm_runtime_suspended(struct device *dev)
{
	return dev->power.runtime_status == RPM_SUSPENDED &&
	       !dev->power.disable_depth;
}

static void pm_runtime_mark_last_busy(struct device *dev)
{
	(void)dev;
	rpm_last_busy_calls++;
}

static int pm_request_autosuspend(struct device *dev)
{
	(void)dev;
	rpm_autosuspend_reqs++;
	return 0;
}

static void pm_runtime_barrier(struct device *dev)
{
	(void)dev;
	rpm_barrier_calls++;
}

static void pm_runtime_disable(struct device *dev)
{
	if (!dev->power.disable_depth++)
		dev->power.last_status = dev->power.runtime_status;
}

static void pm_runtime_enable(struct device *dev)
{
	assert(dev->power.disable_depth > 0);
	dev->power.disable_depth--;
}

static int pm_runtime_set_active(struct device *dev)
{
	struct device *parent = dev->parent;

	assert_parent_pinned_against_autosuspend();

	/* Mirrors __pm_runtime_set_status() in drivers/base/power/runtime.c. */
	if (!dev->power.runtime_error && !dev->power.disable_depth)
		return -EAGAIN;

	dev->power.disable_depth++;
	if (dev->power.runtime_status != RPM_ACTIVE && parent) {
		if (!parent->power.disable_depth &&
		    parent->power.runtime_status != RPM_ACTIVE) {
			pm_runtime_enable(dev);
			return -EBUSY;
		}
		if (dev->power.runtime_status == RPM_SUSPENDED)
			parent->power.child_count++;
	}
	dev->power.runtime_status = RPM_ACTIVE;
	dev->power.runtime_error = 0;
	pm_runtime_enable(dev);
	return 0;
}

static int rpm_core_suspend(struct device *dev)
{
	int ret = 0;

	if (dev->power.runtime_error)
		return -EINVAL;
	if (dev->power.disable_depth > 0)
		return -EACCES;
	if (dev->power.usage_count > 0)
		return -EAGAIN;
	if (dev->power.child_count > 0)
		return -EBUSY;
	if (dev->power.runtime_status == RPM_SUSPENDED)
		return 1;

	dev->power.runtime_status = RPM_SUSPENDING;
	if (dev->pci)
		ret = bcm4377_runtime_suspend(dev);
	if (ret) {
		dev->power.runtime_status = RPM_ACTIVE;
		/* Mirrors runtime.c:755-756 persistent runtime_error latch. */
		if (ret != -EAGAIN && ret != -EBUSY)
			dev->power.runtime_error = ret;
		return ret;
	}
	dev->power.runtime_status = RPM_SUSPENDED;
	if (dev->parent && dev->parent->power.child_count > 0)
		dev->parent->power.child_count--;
	return 0;
}

static int rpm_core_resume(struct device *dev, bool get)
{
	int ret = 0;

	if (get)
		dev->power.usage_count++;

	/* Mirrors runtime.c:800-808 runtime_error and disable_depth checks. */
	if (dev->power.runtime_error)
		return -EINVAL;
	if (dev->power.disable_depth > 0) {
		if (dev->power.runtime_status == RPM_ACTIVE &&
		    dev->power.last_status == RPM_ACTIVE)
			return 1;
		return -EACCES;
	}
	if (dev->power.runtime_status == RPM_ACTIVE)
		return 1;

	dev->power.runtime_status = RPM_RESUMING;
	if (dev->pci)
		ret = bcm4377_runtime_resume(dev);
	else
		ret = parent_resume_err;
	if (ret) {
		dev->power.runtime_status = RPM_SUSPENDED;
		return ret;
	}
	dev->power.runtime_status = RPM_ACTIVE;
	if (dev->parent)
		dev->parent->power.child_count++;
	return 0;
}

static void pm_runtime_put_noidle(struct device *dev)
{
	if (dev == tracked_parent)
		parent_put_noidle_calls++;
	if (dev->power.usage_count > 0)
		dev->power.usage_count--;
}

static int pm_runtime_put_sync(struct device *dev)
{
	if (dev == tracked_parent)
		parent_put_sync_calls++;
	if (dev->power.usage_count > 0)
		dev->power.usage_count--;
	return 0;
}

static int pm_runtime_resume_and_get(struct device *dev)
{
	int ret = rpm_core_resume(dev, true);

	if (ret < 0) {
		if (dev->power.usage_count > 0)
			dev->power.usage_count--;
		return ret;
	}
	return 0;
}

static int pm_runtime_get_sync(struct device *dev)
{
	return rpm_core_resume(dev, true);
}

static int pm_runtime_put_autosuspend(struct device *dev)
{
	if (dev->power.usage_count > 0)
		dev->power.usage_count--;
	rpm_autosuspend_reqs++;
	return 0;
}

static void pm_runtime_forbid(struct device *dev)
{
	rpm_forbid_calls++;
	if (!dev->power.runtime_auto)
		return;
	dev->power.runtime_auto = false;
	dev->power.usage_count++;
	(void)rpm_core_resume(dev, false);
}

static void pm_runtime_dont_use_autosuspend(struct device *dev)
{
	rpm_dont_use_autosuspend_calls++;
	dev->power.use_autosuspend = false;
}

#define BCM4377_RPM_SAVE_MAX_RETRIES 3

static bool bcm4377_mmio_ready(struct pci_dev *pdev);
static bool bcm4377_pci_ready(struct bcm4377_data *bcm4377);
static bool bcm4377_rpm_has_error(struct device *dev);
static int bcm4377_init_cfg(struct bcm4377_data *bcm4377);
static int bcm4377_rpm_resume_and_get(struct bcm4377_data *bcm4377);
static void bcm4377_rpm_recovery_cancel(struct bcm4377_data *bcm4377);
"""

CASES = r"""
static void setup_healthy_pci(struct pci_dev *pdev, const struct bcm4377_hw *hw,
			      u8 *bar2)
{
	u32 live = 2;

	memset(pci_cfg, 0, sizeof(pci_cfg));
	pci_present = true;
	pci_save_err = 0;
	pci_cfg_read_err = 0;
	pci_cfg_write_err = 0;
	pci_set_power_err = 0;
	pci_d3_refuse_pmcsr = false;
	pci_d0_rollback_err = 0;
	pci_d0_refuse_pmcsr = false;
	pcim_enable_err = 0;
	parent_resume_err = 0;
	verify_parent_pinned = false;
	flr_err = 0;
	flr_restores_bootrom = true;
	flr_keeps_live_fw = false;
	boot_err = 0;
	rti_err = 0;
	open_rings_err = 0;
	bar0_read_ff = false;

	pdev->irq = 17;
	pdev->pm_cap = 0x48;
	pdev->current_state = PCI_D0;
	pdev->error_state = pci_channel_io_normal;
	pdev->state_saved = false;

	/* Program 64-bit BAR0 and BAR2 resources + config registers. */
	pdev->resource[0] = (struct resource){
		.start = 0x580000000ULL,
		.end = 0x580007fffULL,
		.flags = IORESOURCE_MEM | IORESOURCE_MEM_64,
	};
	pdev->resource[2] = (struct resource){
		.start = 0x580400000ULL,
		.end = 0x5807fffffULL,
		.flags = IORESOURCE_MEM | IORESOURCE_MEM_64,
	};
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	pci_cfg[PCI_BASE_ADDRESS_0 / 4] = 0x80000004U;
	pci_cfg[(PCI_BASE_ADDRESS_0 + 4) / 4] = 0x00000005U;
	pci_cfg[(PCI_BASE_ADDRESS_0 + 8) / 4] = 0x80400004U;
	pci_cfg[(PCI_BASE_ADDRESS_0 + 12) / 4] = 0x00000005U;
	pci_cfg[(pdev->pm_cap + PCI_PM_CTRL) / 4] = PCI_D0;
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = hw->bar0_window1;
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW2 / 4] = hw->bar0_window2;
	pci_cfg[BCM4377_PCIECFG_BAR0_CORE2_WINDOW1 / 4] =
		BCM4377_PCIECFG_BAR0_CORE2_WINDOW1_DEFAULT;
	pci_cfg[BCM4377_PCIECFG_BAR0_CORE2_WINDOW2 / 4] = hw->bar0_core2_window2;
	pci_cfg[BCM4377_PCIECFG_BAR2_WINDOW / 4] =
		BCM4377_PCIECFG_BAR2_WINDOW_DEFAULT;
	pci_cfg[BCM4377_PCIECFG_SUBSYSTEM_CTRL / 4] = BIT(16);

	memcpy(bar2 + hw->bar2_offset + BCM4377_BAR2_BOOTSTAGE, &live, sizeof(live));
	memcpy(bar2 + hw->bar2_offset + BCM4377_BAR2_RTI_STATUS, &live, sizeof(live));
}

int main(void)
{
	struct pci_bus bus = {};
	struct device parent_dev = {
		.power = { .runtime_status = RPM_ACTIVE, .child_count = 1 },
	};
	struct pci_dev pdev = { .bus = &bus };
	struct bcm4377_hw hw = {
		.bar0_window1 = 0x18002000,
		.bar0_window2 = 0x18109000,
		.bar0_core2_window2 = 0x18106000,
		.has_bar0_core2_window2 = true,
		.supports_periph_sleep = true,
		.pci_d3_sleep = true,
	};
	struct bcm4377_hw legacy_hw = { .supports_periph_sleep = false };
	struct bcm4377_peripheral_info pinfo = {};
	struct bcm4377_ring_state rstate = {};
	u8 bar0[0x200] = {}, bar2[0x10] = {};
	u8 ring_buf[16 * (sizeof(struct bcm4377_xfer_ring_entry) + 16)] = {};
	struct bcm4377_transfer_ring ring = {
		.ring_id = 1,
		.doorbell = 1,
		.payload_size = 16,
		.n_entries = 16,
		.ring = ring_buf,
	};
	struct hci_dev hdev = {};
	struct bcm4377_data d = {
		.pdev = &pdev,
		.hdev = &hdev,
		.hw = &hw,
		.bar0 = bar0,
		.bar2 = bar2,
		.peripheral_info = &pinfo,
		.ring_state = &rstate,
		.control_h2d_ring = { .n_entries = 16 },
	};
	u8 payload[4] = { 1, 2, 3, 4 };
	u32 tmp;
	int irq_before;

	pdev.dev.pci = &pdev;
	pdev.dev.parent = &parent_dev;
	tracked_parent = &parent_dev;
	pcim_bar0_ptr = bar0;
	pcim_bar2_ptr = bar2;
	pdev.drvdata = &d;
	hdev.drvdata = &d;
	active_dev = &d;
	tmp = 2;
	memcpy(bar2 + BCM4377_BAR2_BOOTSTAGE, &tmp, sizeof(tmp));
	memcpy(bar2 + BCM4377_BAR2_RTI_STATUS, &tmp, sizeof(tmp));

	/* 1. Active enqueue writes doorbell directly and does NOT write AWAKE. */
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(sleep_write_cnt == 0);
	assert(doorbell_write_cnt == 1);
	assert(FIELD_GET(BCM4377_BAR0_DOORBELL_VALUE, doorbell_writes[0]) == 1);

	/* 2. Firmware requests peripheral sleep (1): IRQ acks with 1. */
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP;
	bcm4377_irq(0, &d);
	assert(d.sleep_state == BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP);
	assert(sleep_write_cnt == 1 && sleep_writes[0] == BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP);

	/* 3. Two enqueues while asleep defer doorbell and emit exactly one AWAKE (2). */
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(doorbell_write_cnt == 1);
	assert(sleep_write_cnt == 2 && sleep_writes[1] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	assert(d.periph_wake_pending);
	assert(d.pending_doorbells == BIT(1));
	assert(d.pending_doorbell_val[1] == 3);

	/* 3b. After wake timeout, another enqueue retries AWAKE if firmware is still asleep. */
	jiffies += BCM4377_PERIPH_WAKE_TIMEOUT + 1;
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(doorbell_write_cnt == 1);
	assert(sleep_write_cnt == 3 && sleep_writes[2] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	assert(d.pending_doorbell_val[1] == 4);

	/* 4. Firmware wakes to ACTIVE (0): IRQ writes 0 and flushes latest doorbell (4). */
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE;
	bcm4377_irq(0, &d);
	assert(d.sleep_state == BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE);
	assert(!d.periph_wake_pending);
	assert(d.pending_doorbells == 0);
	assert(sleep_write_cnt == 4 && sleep_writes[3] == BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE);
	assert(doorbell_write_cnt == 2);
	assert(FIELD_GET(BCM4377_BAR0_DOORBELL_VALUE, doorbell_writes[1]) == 4);
	assert(wake_up_calls == 1);

	/* 4b. Lost wake MSI recovery: firmware wrote ACTIVE (0) without IRQ, timeout flushes. */
	sleep_write_cnt = 0;
	doorbell_write_cnt = 0;
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP;
	bcm4377_irq(0, &d);
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(d.periph_wake_pending && doorbell_write_cnt == 0);
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE;
	jiffies += BCM4377_PERIPH_WAKE_TIMEOUT + 1;
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(d.sleep_state == BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE);
	assert(!d.periph_wake_pending && d.pending_doorbells == 0);
	assert(doorbell_write_cnt == 1);
	assert(FIELD_GET(BCM4377_BAR0_DOORBELL_VALUE, doorbell_writes[0]) == 6);
	assert(wake_up_calls == 2);

	/* 4c. Command timeout re-pokes AWAKE when still waiting for peripheral wake. */
	sleep_write_cnt = 0;
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP;
	bcm4377_irq(0, &d);
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(sleep_write_cnt == 2 && sleep_writes[1] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	bcm4377_sleep_poke_awake(&d);
	assert(sleep_write_cnt == 3 && sleep_writes[2] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE;
	bcm4377_irq(0, &d);

	/* 5. Remote wake s2idle pin: writes AWAKE, rejects sleep requests, keeps IRQ wakeup, unpins on resume. */
	sleep_write_cnt = 0;
	pm_wake_events = 0;
	bcm4377_sleep_pin_awake(&d);
	assert(d.periph_sleep_pinned);
	assert(sleep_write_cnt == 1 && sleep_writes[0] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	d.wake_armed = true;
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP;
	bcm4377_irq(0, &d);
	assert(d.sleep_state == BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE);
	assert(sleep_write_cnt == 2 && sleep_writes[1] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	assert(pm_wake_events == 1);
	d.wake_armed = false;
	bcm4377_sleep_unpin_awake(&d);
	assert(!d.periph_sleep_pinned);
	assert(sleep_write_cnt == 3 && sleep_writes[2] == BCM4377_BAR0_SLEEP_CONTROL_UNQUIESCE);

	/* 6. Quiesce while in PERIPH_SLEEP wakes with AWAKE (2) before writing QUIESCE (3). */
	sleep_write_cnt = 0;
	pinfo.sleep_state = BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP;
	bcm4377_irq(0, &d);
	assert(d.sleep_state == BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP);
	assert(sleep_write_cnt == 1 && sleep_writes[0] == BCM4377_BAR0_SLEEP_CONTROL_PERIPH_SLEEP);
	auto_wake_on_awake = true;
	bcm4377_sleep_quiesce(&d, &d.quiesced);
	assert(d.quiesced);
	assert(sleep_write_cnt == 3);
	assert(sleep_writes[1] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);
	assert(sleep_writes[2] == BCM4377_BAR0_SLEEP_CONTROL_QUIESCE);

	/* 7. Legacy chip (supports_periph_sleep = false) keeps per-enqueue AWAKE poke. */
	d.quiesced = false;
	d.hw = &legacy_hw;
	auto_wake_on_awake = false;
	sleep_write_cnt = 0;
	assert(bcm4377_enqueue(&d, &ring, payload, sizeof(payload), false) == 0);
	assert(sleep_write_cnt == 1 && sleep_writes[0] == BCM4377_BAR0_SLEEP_CONTROL_AWAKE);

	/*
	 * 8. Runtime-suspend failed rollback -> persistent runtime_error ->
	 *    process-context recovery worker (failure keeps IRQ blocked and
	 *    runtime_error latched; success verifies D0/channel/BARs/MMIO/config/
	 *    boot/RTI before opening IRQ admission and repairing runtime PM).
	 */
	d.hw = &hw;
	d.rpm_enabled = true;
	d.rpm_recovery_inited = true;
	d.running = true;
	d.hci_quiesced = false;
	d.quiesced = false;
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = false;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	d.removing = false;
	d.dma_window_base = 0;
	hdev.flags = 0;
	pdev.dev.power = (struct dev_pm_info){
		.runtime_status = RPM_ACTIVE,
		.runtime_auto = true,
		.use_autosuspend = true,
	};
	setup_healthy_pci(&pdev, &hw, bar2);

	/* Fail pci_save_state AND BAR0 rollback readback -> !operational -> -EIO. */
	pci_save_err = -EIO;
	bar0_read_ff = true;
	sleep_write_cnt = 0;
	sync_irq_calls = 0;
	sync_irq_saw_blocked = 0;
	assert(rpm_core_suspend(&pdev.dev) == -EIO);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(!pdev.state_saved);
	assert(d.needs_reset);
	assert(smp_load_acquire(&d.irq_blocked));
	assert(!smp_load_acquire(&d.rpm_suspended));
	assert(sync_irq_calls == 2 && sync_irq_saw_blocked == 1);
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);

	/* Raw pm_runtime_resume_and_get() fails with -EINVAL while runtime_error is latched. */
	assert(pm_runtime_resume_and_get(&pdev.dev) == -EINVAL);
	assert(pdev.dev.power.usage_count == 0);

	/* IRQ admission stays closed while irq_blocked is set. */
	irq_before = d.irq_count;
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED);
	assert(d.irq_count == irq_before);

	/*
	 * Failed worker recovery (memory decoding lost): keeps IRQ admission
	 * closed, leaves persistent runtime_error unrepaired, escalates to rebind.
	 */
	bar0_read_ff = false;
	pci_save_err = 0;
	pci_cfg[PCI_COMMAND / 4] = 0;
	d.rpm_recovery_work.queued = false;
	flr_calls = boot_calls = rti_calls = rebind_calls = rpm_barrier_calls = 0;
	bcm4377_rpm_recovery_work(&d.rpm_recovery_work);
	assert(rpm_barrier_calls == 1);
	assert(flr_calls == 1 && boot_calls == 0 && rti_calls == 0);
	assert(smp_load_acquire(&d.irq_blocked));
	assert(d.needs_reset && d.rpm_recovery_pending);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(pdev.dev.power.disable_depth == 0);
	assert(rebind_calls == 1);
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/*
	 * Failed worker recovery when firmware boot fails: re-blocks IRQ admission
	 * and keeps runtime_error latched.
	 */
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	boot_err = -ETIMEDOUT;
	bcm4377_rpm_recovery_work(&d.rpm_recovery_work);
	assert(flr_calls == 2 && boot_calls == 1 && rti_calls == 0);
	assert(smp_load_acquire(&d.irq_blocked));
	assert(d.needs_reset && d.rpm_recovery_pending);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(rebind_calls == 2);
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/*
	 * Successful worker recovery: verifies D0/channel/BARs/MMIO/config/ROM,
	 * boots firmware & RTI, clears runtime_error via pm_runtime_set_active(),
	 * opens IRQ admission, quiesces closed HCI, and requests autosuspend.
	 */
	boot_err = 0;
	sleep_write_cnt = 0;
	rpm_autosuspend_reqs = 0;
	bcm4377_rpm_recovery_work(&d.rpm_recovery_work);
	assert(flr_calls == 3 && boot_calls == 2 && rti_calls == 1);
	assert(!d.needs_reset && !d.rpm_recovery_pending);
	assert(!smp_load_acquire(&d.irq_blocked));
	assert(d.running && d.cal_needed && !d.cal_loaded);
	assert(pdev.dev.power.runtime_error == 0);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(pdev.dev.power.disable_depth == 0);
	assert(d.hci_quiesced && rpm_autosuspend_reqs == 1);
	assert(rebind_calls == 2);

	/* IRQ admission is open again, and HCI open succeeds cleanly. */
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before + 1);
	open_rings_calls = 0;
	req_locked = true;
	assert(bcm4377_hci_open(&hdev) == 0);
	req_locked = false;
	assert(d.hci_rpm_held && pdev.dev.power.usage_count == 1);
	assert(!d.hci_quiesced && open_rings_calls == 1);

	/*
	 * 9. Direct bcm4377_hci_open() recovery BEFORE rpm_recovery_work runs:
	 *    persistent runtime_error no longer causes permanent -EINVAL!
	 */
	d.hci_rpm_held = false;
	pdev.dev.power.usage_count = 0;
	d.hci_quiesced = true;
	setup_healthy_pci(&pdev, &hw, bar2);
	pci_save_err = -EIO;
	/* Lost memory decoding makes rollback non-operational -> -EIO -> runtime_error. */
	pci_cfg[PCI_COMMAND / 4] = 0;
	assert(rpm_core_suspend(&pdev.dev) == -EIO);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(d.needs_reset && d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	assert(smp_load_acquire(&d.irq_blocked));
	pci_save_err = 0;

	/* Still missing BAR2 programming -> open fails closed, runtime_error stays latched. */
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	pci_cfg[(PCI_BASE_ADDRESS_0 + 8) / 4] = 0;
	flr_calls = boot_calls = rti_calls = open_rings_calls = 0;
	req_locked = true;
	assert(bcm4377_hci_open(&hdev) == -EIO);
	req_locked = false;
	assert(flr_calls == 1 && boot_calls == 0 && open_rings_calls == 0);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(pdev.dev.power.usage_count == 0);
	assert(smp_load_acquire(&d.irq_blocked));
	assert(d.needs_reset && d.rpm_recovery_pending);

	/* Restore BAR2 -> open triggers bcm4377_pci_reset(), clears runtime_error, opens rings! */
	pci_cfg[(PCI_BASE_ADDRESS_0 + 8) / 4] = 0x80400004U;
	req_locked = true;
	assert(bcm4377_hci_open(&hdev) == 0);
	req_locked = false;
	assert(flr_calls == 2 && boot_calls == 1 && rti_calls == 1 && open_rings_calls == 1);
	assert(pdev.dev.power.runtime_error == 0);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(pdev.dev.power.usage_count == 1 && d.hci_rpm_held);
	assert(!d.needs_reset && !d.rpm_recovery_pending && !smp_load_acquire(&d.irq_blocked));
	assert(d.cal_needed && !d.cal_loaded);

	/* Stale queued rpm_recovery_work sees recovery already done and is a no-op. */
	hdev.flags = BIT(HCI_UP);
	d.rpm_recovery_work.queued = false;
	bcm4377_rpm_recovery_work(&d.rpm_recovery_work);
	assert(flr_calls == 2 && !d.hci_quiesced);

	/*
	 * 10. Runtime resume MUST reject inaccessible PCI/MMIO/BAR/PMCSR/sentinel
	 *     states with negative -EIO (never publishing RPM_ACTIVE!), block
	 *     IRQs, and queue recovery, while preserving explicit ROM-ready
	 *     deferred firmware boot when PCI/BAR/MMIO readiness is valid.
	 */
	hdev.flags = 0;
	d.hci_rpm_held = false;
	pdev.dev.power.usage_count = 0;
	setup_healthy_pci(&pdev, &hw, bar2);
	sleep_write_cnt = 0;
	assert(rpm_core_suspend(&pdev.dev) == 0);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(smp_load_acquire(&d.rpm_suspended));
	assert(!smp_load_acquire(&d.irq_blocked));

	/* 10a. Unchanged BAR0_WINDOW1, PCI_COMMAND_MEMORY lost -> -EIO, stays RPM_SUSPENDED, blocks IRQ, queues recovery! */
	pci_set_power_state(&pdev, PCI_D0);
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = hw.bar0_window1;
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MASTER; /* no PCI_COMMAND_MEMORY */
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	sync_irq_calls = 0;
	sync_irq_saw_blocked = 0;
	assert(rpm_core_resume(&pdev.dev, false) == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(d.needs_reset && !d.rom_ready);
	assert(smp_load_acquire(&d.irq_blocked));
	assert(!smp_load_acquire(&d.rpm_suspended));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	assert(sync_irq_calls == 1 && sync_irq_saw_blocked == 1);
	irq_before = d.irq_count;
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/* 10b. Unchanged BAR0_WINDOW1, PCI channel offline -> -EIO, stays RPM_SUSPENDED, blocks IRQ, queues recovery! */
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	pdev.error_state = pci_channel_io_frozen;
	assert(rpm_core_resume(&pdev.dev, false) == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/* 10c. Unchanged BAR0_WINDOW1, cached D0 but live PMCSR == D3hot -> -EIO, stays RPM_SUSPENDED, blocks IRQ! */
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pdev.error_state = pci_channel_io_normal;
	pdev.current_state = PCI_D0;
	pci_cfg[(pdev.pm_cap + PCI_PM_CTRL) / 4] = PCI_D3hot;
	assert(rpm_core_resume(&pdev.dev, false) == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/* 10d. Unchanged BAR0_WINDOW1, BAR0 wiped -> -EIO, stays RPM_SUSPENDED, blocks IRQ! */
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pci_cfg[(pdev.pm_cap + PCI_PM_CTRL) / 4] = PCI_D0;
	pci_cfg[PCI_BASE_ADDRESS_0 / 4] = 0;
	assert(rpm_core_resume(&pdev.dev, false) == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before);

	/* 10e. Changed BAR0_WINDOW1 with U32_MAX BAR2 sentinel -> -EIO, stays RPM_SUSPENDED, queues recovery! */
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pci_cfg[PCI_BASE_ADDRESS_0 / 4] = 0x80000004U;
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = 0;
	tmp = U32_MAX;
	memcpy(bar2 + BCM4377_BAR2_BOOTSTAGE, &tmp, sizeof(tmp));
	assert(rpm_core_resume(&pdev.dev, false) == -EIO);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(d.needs_reset && !d.rom_ready && smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);

	/* 10f. Changed BAR0_WINDOW1 with valid PCI/BAR/MMIO and boot ROM (0/0) -> explicit ROM-ready deferred boot (returns 0). */
	d.needs_reset = false;
	d.rom_ready = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	d.running = true;
	d.hci_quiesced = true;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = 0;
	tmp = 0;
	memcpy(bar2 + BCM4377_BAR2_BOOTSTAGE, &tmp, sizeof(tmp));
	memcpy(bar2 + BCM4377_BAR2_RTI_STATUS, &tmp, sizeof(tmp));
	assert(rpm_core_resume(&pdev.dev, false) == 0);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(d.needs_reset && d.rom_ready && !d.running && !d.hci_quiesced);
	assert(smp_load_acquire(&d.irq_blocked) && !smp_load_acquire(&d.rpm_suspended));
	assert(!d.rpm_recovery_pending && !d.rpm_recovery_work.queued);

	/* 10g. Unchanged BAR0_WINDOW1 with full readiness -> admits IRQ cleanly. */
	d.needs_reset = false;
	d.rom_ready = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.running = true;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	tmp = 2;
	memcpy(bar2 + BCM4377_BAR2_BOOTSTAGE, &tmp, sizeof(tmp));
	memcpy(bar2 + BCM4377_BAR2_RTI_STATUS, &tmp, sizeof(tmp));
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = hw.bar0_window1;
	assert(rpm_core_resume(&pdev.dev, false) == 0);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(!d.needs_reset && !smp_load_acquire(&d.irq_blocked));
	assert(!smp_load_acquire(&d.rpm_suspended));
	assert(bcm4377_irq(0, &d) == IRQ_HANDLED && d.irq_count == irq_before + 1);

	/* 10h. Failed runtime_resume (config read error) recovers via hci_open and updates parent child_count. */
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = true;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	d.hci_rpm_held = false;
	pdev.dev.power.usage_count = 0;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	parent_dev.power.child_count = 0;
	pci_cfg_read_err = 0x87;
	flr_calls = boot_calls = rti_calls = open_rings_calls = 0;
	req_locked = true;
	/* First open fails while config reads fail; runtime_status remains RPM_SUSPENDED. */
	assert(bcm4377_hci_open(&hdev) == -EIO);
	req_locked = false;
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(parent_dev.power.child_count == 0);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);
	/* Restore config reads -> open recovers RPM_SUSPENDED -> RPM_ACTIVE and opens rings. */
	pci_cfg_read_err = 0;
	req_locked = true;
	assert(bcm4377_hci_open(&hdev) == 0);
	req_locked = false;
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(parent_dev.power.child_count == 1);
	assert(pdev.dev.power.usage_count == 1 && d.hci_rpm_held);
	assert(!d.needs_reset && !d.rpm_recovery_pending && !smp_load_acquire(&d.irq_blocked));
	assert(open_rings_calls == 1);

	/*
	 * 11. R10-11: Parent bridge runtime PM lifetime across bcm4377_recover_rpm_error():
	 *     parent is woken and pinned against racing autosuspend across FLR,
	 *     boot, RTI, and pm_runtime_set_active(), and balanced on EVERY path!
	 */
	setup_healthy_pci(&pdev, &hw, bar2);
	d.needs_reset = true;
	d.irq_blocked = true;
	d.rpm_recovery_pending = true;
	d.removing = false;
	d.dma_window_base = 0;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	pdev.dev.power.runtime_error = 0;
	parent_dev.power.runtime_status = RPM_SUSPENDED;
	parent_dev.power.usage_count = 0;
	parent_dev.power.child_count = 0;
	parent_put_noidle_calls = parent_put_sync_calls = 0;

	/* 11a. Parent resume failure balances via pm_runtime_put_noidle() and does not touch hardware. */
	parent_resume_err = -EIO;
	flr_calls = boot_calls = rti_calls = 0;
	assert(bcm4377_recover_rpm_error(&d) == -EIO);
	assert(flr_calls == 0 && boot_calls == 0 && rti_calls == 0);
	assert(parent_dev.power.usage_count == 0 && parent_put_noidle_calls == 1);
	assert(parent_dev.power.runtime_status == RPM_SUSPENDED);
	assert(pdev.dev.power.disable_depth == 0);

	/* 11b. Racing parent autosuspend during FLR/boot/RTI/set_active is rejected; ref balanced on exit. */
	parent_resume_err = 0;
	verify_parent_pinned = true;
	assert(bcm4377_recover_rpm_error(&d) == 0);
	verify_parent_pinned = false;
	assert(flr_calls == 1 && boot_calls == 1 && rti_calls == 1);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(parent_dev.power.runtime_status == RPM_ACTIVE);
	assert(parent_dev.power.child_count == 1);
	assert(parent_dev.power.usage_count == 0 && parent_put_sync_calls == 1);
	assert(pdev.dev.power.disable_depth == 0);

	/* 11c. Failed recovery (boot failure) still balances parent ref via pm_runtime_put_sync(). */
	d.needs_reset = true;
	d.irq_blocked = true;
	d.rpm_recovery_pending = true;
	pdev.dev.power.runtime_status = RPM_SUSPENDED;
	parent_dev.power.runtime_status = RPM_SUSPENDED;
	parent_dev.power.usage_count = 0;
	parent_dev.power.child_count = 0;
	boot_err = -ETIMEDOUT;
	verify_parent_pinned = true;
	assert(bcm4377_recover_rpm_error(&d) == -ETIMEDOUT);
	verify_parent_pinned = false;
	boot_err = 0;
	assert(parent_dev.power.usage_count == 0 && parent_put_sync_calls == 2);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);
	assert(pdev.dev.power.disable_depth == 0);
	assert(smp_load_acquire(&d.irq_blocked));

	/*
	 * 12. R10-13: pci_set_power_state(PCI_D3hot) error and live PMCSR refusal
	 *     route through checked D0 rollback.
	 */
	setup_healthy_pci(&pdev, &hw, bar2);
	parent_dev.power.runtime_status = RPM_ACTIVE;
	parent_dev.power.child_count = 1;
	pdev.dev.power = (struct dev_pm_info){
		.runtime_status = RPM_ACTIVE,
		.runtime_auto = true,
		.use_autosuspend = true,
	};
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = false;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	d.rpm_save_retries = 0;
	d.hci_quiesced = false;
	d.running = true;

	/* 12a. Live PMCSR refuses D3hot -> rolls back to verified D0 + pci_restore_state() -> -EBUSY (1st retry). */
	pci_d3_refuse_pmcsr = true;
	pci_restore_calls = 0;
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY);
	assert(pdev.dev.power.runtime_error == 0);
	assert(pdev.dev.power.runtime_status == RPM_ACTIVE);
	assert(pdev.current_state == PCI_D0 && !pdev.state_saved);
	assert(pci_restore_calls == 1);
	assert(!d.needs_reset && !smp_load_acquire(&d.irq_blocked) && !smp_load_acquire(&d.rpm_suspended));
	assert(!d.hci_quiesced && d.rpm_save_retries == 1);

	/* 12b. D3hot fails AND D0 rollback fails -> skips pci_restore_state(), blocks IRQ, queues recovery, latches -EIO! */
	pci_d3_refuse_pmcsr = false;
	pci_set_power_err = -EIO;
	pci_d0_rollback_err = -EIO;
	pci_restore_calls = 0;
	assert(rpm_core_suspend(&pdev.dev) == -EIO);
	assert(pci_restore_calls == 0);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked) && !smp_load_acquire(&d.rpm_suspended));
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);

	/* 12c. D3hot fails AND D0 rollback returns 0 while live PMCSR stays D3hot -> skips pci_restore_state(), latches -EIO! */
	setup_healthy_pci(&pdev, &hw, bar2);
	pdev.dev.power.runtime_error = 0;
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	pci_set_power_err = -EIO;
	pci_d0_refuse_pmcsr = true;
	pci_restore_calls = 0;
	assert(rpm_core_suspend(&pdev.dev) == -EIO);
	assert(pci_restore_calls == 0);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(d.needs_reset && smp_load_acquire(&d.irq_blocked) && d.rpm_recovery_pending);

	/*
	 * 13. R10-14: Save-error classification & bounded retries (max 3):
	 *     structural -ENOMEM/-EINVAL propagate immediately after safe rollback;
	 *     transient errors retry at most 3 times then return -EIO & schedule recovery.
	 */
	setup_healthy_pci(&pdev, &hw, bar2);
	pdev.dev.power.runtime_error = 0;
	pdev.dev.power.runtime_status = RPM_ACTIVE;
	d.needs_reset = false;
	d.irq_blocked = false;
	d.rpm_suspended = false;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	d.rpm_save_retries = 0;
	d.hci_quiesced = false;

	/* 13a. Structural -ENOMEM rolls back cleanly and propagates -ENOMEM immediately (no retry loop). */
	pci_save_err = -ENOMEM;
	assert(rpm_core_suspend(&pdev.dev) == -ENOMEM);
	assert(pdev.dev.power.runtime_error == -ENOMEM);
	assert(!d.hci_quiesced && !smp_load_acquire(&d.rpm_suspended) && !smp_load_acquire(&d.irq_blocked));
	assert(d.rpm_save_retries == 0);

	/* 13b. Structural -EINVAL propagates -EINVAL immediately. */
	pdev.dev.power.runtime_error = 0;
	pci_save_err = -EINVAL;
	assert(rpm_core_suspend(&pdev.dev) == -EINVAL);
	assert(pdev.dev.power.runtime_error == -EINVAL);
	assert(d.rpm_save_retries == 0);

	/* 13c. Transient save error retries exactly 3 times, then exhausts into non-retryable -EIO + recovery! */
	pdev.dev.power.runtime_error = 0;
	pci_save_err = -EIO;
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY && d.rpm_save_retries == 1 && pdev.dev.power.runtime_error == 0);
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY && d.rpm_save_retries == 2 && pdev.dev.power.runtime_error == 0);
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY && d.rpm_save_retries == 3 && pdev.dev.power.runtime_error == 0);
	/* Even a native -EBUSY save failure on the 4th attempt MUST exhaust to non-retryable -EIO! */
	pci_save_err = -EBUSY;
	assert(rpm_core_suspend(&pdev.dev) == -EIO && d.rpm_save_retries == 4);
	assert(pdev.dev.power.runtime_error == -EIO);
	assert(d.rpm_recovery_pending && d.rpm_recovery_work.queued);

	/* Worker recovery clears rpm_save_retries and runtime_error back to 0. */
	pci_save_err = 0;
	d.rpm_recovery_work.queued = false;
	bcm4377_rpm_recovery_work(&d.rpm_recovery_work);
	assert(d.rpm_save_retries == 0 && pdev.dev.power.runtime_error == 0);
	assert(!d.rpm_recovery_pending && !d.needs_reset && !smp_load_acquire(&d.irq_blocked));

	/* A successful suspend after 2 transient failures also resets rpm_save_retries to 0. */
	pci_save_err = -ETIMEDOUT;
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY && d.rpm_save_retries == 1);
	assert(rpm_core_suspend(&pdev.dev) == -EBUSY && d.rpm_save_retries == 2);
	pci_save_err = 0;
	assert(rpm_core_suspend(&pdev.dev) == 0 && d.rpm_save_retries == 0);
	assert(pdev.dev.power.runtime_status == RPM_SUSPENDED);

	/*
	 * 14. R10-06: bcm4377_probe_enable_mmio() verifies full PCI readiness
	 *     after pcim_enable_device() + BAR0/BAR2 mapping and BEFORE bus
	 *     mastering / OTP MMIO!
	 */
	setup_healthy_pci(&pdev, &hw, bar2);
	/* Live PMCSR stuck in D3hot even though pcim_enable_device() returned 0 -> -EIO, no MASTER set! */
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY;
	pci_cfg[(pdev.pm_cap + PCI_PM_CTRL) / 4] = PCI_D3hot;
	assert(bcm4377_probe_enable_mmio(&d) == -EIO);
	assert(!(pci_cfg[PCI_COMMAND / 4] & PCI_COMMAND_MASTER));
	/* Missing PCI_COMMAND_MEMORY -> -EIO! */
	pci_cfg[(pdev.pm_cap + PCI_PM_CTRL) / 4] = PCI_D0;
	pci_cfg[PCI_COMMAND / 4] = 0;
	assert(bcm4377_probe_enable_mmio(&d) == -EIO);
	/* Unprogrammed BAR2 -> -EIO! */
	pci_cfg[PCI_COMMAND / 4] = PCI_COMMAND_MEMORY;
	pci_cfg[(PCI_BASE_ADDRESS_0 + 8) / 4] = 0;
	assert(bcm4377_probe_enable_mmio(&d) == -EIO);
	/* All ready -> enables master, programs & verifies BAR0_WINDOW1, returns 0! */
	pci_cfg[(PCI_BASE_ADDRESS_0 + 8) / 4] = 0x80400004U;
	pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] = 0;
	assert(bcm4377_probe_enable_mmio(&d) == 0);
	assert(pci_cfg[PCI_COMMAND / 4] & PCI_COMMAND_MASTER);
	assert(pci_cfg[BCM4377_PCIECFG_BAR0_WINDOW1 / 4] == hw.bar0_window1);

	/*
	 * 15. High-DMA-window reset restrictions remain intact, and
	 *     bcm4377_remove() cancels rpm_recovery_work before teardown
	 *     without clearing an unrecovered runtime_error.
	 */
	d.dma_window_base = 1ULL << 40;
	d.rom_ready = false;
	d.rpm_recovery_pending = false;
	d.rpm_recovery_work.queued = false;
	flr_calls = 0;
	assert(bcm4377_runtime_suspend(&pdev.dev) == -EBUSY);
	assert(!d.rpm_recovery_pending && !d.rpm_recovery_work.queued);
	assert(bcm4377_recover_rpm_error(&d) == -EIO && flr_calls == 0);
	assert(bcm4377_pci_reset(&d) == -EIO && flr_calls == 0);

	d.dma_window_base = 0;
	d.rpm_enabled = true;
	d.rpm_recovery_pending = true;
	d.rpm_recovery_work.queued = true;
	pdev.dev.power.runtime_error = -EIO;
	cancel_work_calls = rpm_forbid_calls = rpm_dont_use_autosuspend_calls = 0;
	bcm4377_remove(&pdev);
	assert(d.removing);
	assert(cancel_work_calls == 1 && !d.rpm_recovery_work.queued);
	assert(!d.rpm_enabled);
	assert(rpm_forbid_calls == 1 && rpm_dont_use_autosuspend_calls == 1);
	assert(pdev.dev.power.runtime_error == -EIO);

	puts("PASS: bcm4377 peripheral sleep, probe readiness, parent PM lifetime, D3hot rollback, bounded save retries, and runtime-resume readiness");
	return 0;
}
"""


def extract(src: str, name: str) -> str:
    m = re.search(rf"^static [^\n]*\b{name}\([^;]*?\)\n\{{", src, re.M | re.S)
    if not m:
        raise ValueError(f"function not found: {name}")
    pos = src.index("{", m.start()) + 1
    depth = 1
    while depth:
        depth += (src[pos] == "{") - (src[pos] == "}")
        pos += 1
    return src[m.start():pos] + "\n"


def main() -> None:
    src = DRIVER.read_text()
    funcs = [
        "bcm4377_periph_sleep_enabled",
        "bcm4377_write_doorbell",
        "bcm4377_flush_doorbells_locked",
        "bcm4377_wake_peripheral_locked",
        "bcm4377_sleep_recover_active_locked",
        "bcm4377_sleep_poke_awake",
        "bcm4377_ring_doorbell",
        "bcm4377_sleep_reset_state",
        "bcm4377_sleep_pin_awake",
        "bcm4377_sleep_unpin_awake",
        "bcm4377_sleep_quiesce",
        "bcm4377_handle_sleep_state",
        "bcm4377_irq",
        "bcm4377_enqueue",
        "bcm4377_reset_ring_state",
        "bcm4377_init_cfg",
        "bcm4377_mmio_ready",
        "bcm4377_bar_programmed",
        "bcm4377_pci_ready",
        "bcm4377_probe_enable_mmio",
        "bcm4377_pci_reset",
        "bcm4377_rpm_has_error",
        "bcm4377_queue_rpm_recovery",
        "bcm4377_rpm_recovery_cancel",
        "bcm4377_rpm_recovery_resume",
        "bcm4377_recover_rpm_error",
        "bcm4377_rpm_recovery_work",
        "bcm4377_rpm_resume_and_get",
        "bcm4377_hci_open",
        "bcm4377_remove",
        "bcm4377_rpm_save_error_retryable",
        "bcm4377_runtime_suspend",
        "bcm4377_runtime_resume",
    ]
    extracted = "\n".join(extract(src, fn) for fn in funcs)
    with tempfile.TemporaryDirectory() as td:
        cfile = Path(td) / "test.c"
        exe = Path(td) / "test"
        cfile.write_text(FIXTURE + extracted + CASES)
        subprocess.run(
            [
                "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-parameter",
                "-fsanitize=address,undefined",
                str(cfile), "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
