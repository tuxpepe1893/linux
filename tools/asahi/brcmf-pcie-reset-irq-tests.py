#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Exercise brcmfmac PCIe reset ordering and firmware ownership during IRQ setup."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PCIE = ROOT / 'drivers/net/wireless/broadcom/brcm80211/brcmfmac/pcie.c'


def function(source, name):
    match = re.search(
        r'^(?:static\s+)?(?:void|int|bool)\s+' + name + r'\([^;]*?\)\s*\{',
        source,
        re.M,
    )
    if not match:
        raise ValueError('Missing function ' + name)
    end = source.index('{', match.start()) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end] + '\n'


PREFIX = r'''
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
typedef uintptr_t phys_addr_t;

#define BRCMF_PCIE_REG_MAP_SIZE 0x8000
#define BRCMF_PCIE_L1_HOLD_S2IDLE 1
#define PM_SUSPEND_TO_IDLE 1
static int pm_suspend_target_state;
#define smp_load_acquire(p) (*(p))
#define wait_event_timeout(q, condition, timeout) ((void)(condition))
#define device_may_wakeup(dev) true
#define apple_sleep_radio_wake_relayed() true

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_store_release(p, v) (*(p) = (v))
#define wake_up_all(w) ((void)(w))
#define brcmf_dbg(...) ((void)0)
#define brcmf_err(...) ((void)0)
#define pci_err(...) ((void)0)
#define dev_err(...) ((void)0)

#define PCI_MSI_FLAGS 2
#define PCI_MSI_FLAGS_ENABLE 1
#define PCI_COMMAND 4
#define PCI_COMMAND_MEMORY 2
#define PCI_COMMAND_MASTER 4
#define pci_dev_is_disconnected(p) ((p)->disconnected)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define BRCM_PCIE_4388_DEVICE_ID 0x4434
#define pci_dev_msi_enabled(p) ((p)->msi_enabled)
#define PCI_EXP_LNKCTL 0x10
#define PCI_EXP_LNKCTL_ASPM_L0S 0x0001
#define PCI_EXP_LNKCTL_ASPM_L1 0x0002
#define PCI_EXP_LNKCTL_ASPMC 0x0003
#define PCI_EXP_LNKCTL_CLKREQ_EN 0x0100
#define PCI_POSSIBLE_ERROR(v) ((v) == (typeof(v))~0U)

#define BRCMF_PCIE_REG_LINK_STATUS_CTRL 0xbc
#define BRCMF_PCIE_CFGREG_STATUS_CMD 0x04
#define BRCMF_PCIE_CFGREG_PM_CSR 0x4c
#define BRCMF_PCIE_CFGREG_MSI_CAP 0x58
#define BRCMF_PCIE_CFGREG_MSI_ADDR_L 0x5c
#define BRCMF_PCIE_CFGREG_MSI_ADDR_H 0x60
#define BRCMF_PCIE_CFGREG_MSI_DATA 0x64
#define BRCMF_PCIE_CFGREG_LINK_STATUS_CTRL2 0xdc
#define BRCMF_PCIE_CFGREG_RBAR_CTRL 0x228
#define BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 0x248
#define BRCMF_PCIE_CFGREG_REG_BAR2_CONFIG 0x4e0
#define BRCMF_PCIE_CFGREG_REG_BAR3_CONFIG 0x4f4
#define BRCMF_PCIE_LINK_STATUS_CTRL_ASPM_ENAB 3
#define BRCMF_PCIE_PCIE2REG_CONFIGADDR 0x120
#define BRCMF_PCIE_PCIE2REG_CONFIGDATA 0x124
#define BCMA_CORE_PCIE2 0x83c
#define BCMA_CORE_CHIPCOMMON 0x800
#define CC_WD_SSRESET_PCIE_F0_EN (1U << 28)
#define CC_WD_SSRESET_PCIE_ALL_FN_EN (1U << 29)
#define CC_WD_ENABLE_MASK 0x70000000U
#define CC_WD_COUNTER_MASK 0x0fffffffU
#define PCIE_LINK_STATE_L1 1
#define BRCMF_PCIE_L1_HOLD_UNASSOC 2
#define BRCMF_PCIE_L1_HOLD_ALL 3

enum brcmf_bus_state { BRCMF_BUS_DOWN, BRCMF_BUS_UP };
enum brcmf_pcie_state { BRCMFMAC_PCIE_STATE_DOWN, BRCMFMAC_PCIE_STATE_UP };

struct mutex { int held; };
struct work_struct { void (*func)(struct work_struct *); };
struct delayed_work { struct work_struct work; };
struct device { void *drvdata; bool locked; };
static struct delayed_work *pending;
static bool in_reset, reset_queued;
#define device_lock(dev) do { assert(!(dev)->locked); (dev)->locked = true; } while (0)
#define device_trylock(dev) (!(dev)->locked && ((dev)->locked = true))
#define device_unlock(dev) do { assert((dev)->locked); (dev)->locked = false; } while (0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define to_delayed_work(w) container_of(w, struct delayed_work, work)
#define system_freezable_wq 1
#define msecs_to_jiffies(ms) (ms)
static bool queue_delayed_work(int wq, struct delayed_work *w, int delay)
{
	assert(wq == system_freezable_wq && delay >= 250 && delay <= 30000 && !pending);
	pending = w;
	return true;
}
struct pci_dev {
	struct device dev;
	int irq;
	bool msi_enabled;
	bool msi_unreadable, msi_stuck;
	u16 msi_control, msi_cap, device;
	unsigned msi_reads, msi_writes;
	bool state_saved;
	bool no_master;
	bool disconnected, outage, hw_master, firmware_alive, dma_routed, rx_mapped;
	bool master_stuck;
	int enable_cnt, enable_error;
	unsigned long bar_size;
	u16 saved_lnkctl;
	u16 lnkctl;
	u8 l1ss_timing_failed;
	u8 l1ss_recovery_failed;
	struct pci_dev *upstream;
};
struct brcmf_core { u32 id; u32 rev; };
struct brcmf_chip { struct brcmf_core cc; struct brcmf_core pcie2; };
struct brcmf_pcie_reginfo { u32 mailboxint; u32 mailboxmask; };
#define BRCMF_NROF_COMMON_MSGRINGS 5
struct brcmf_commonring { int dummy; };
struct ring { struct brcmf_commonring commonring; };
struct firmware { const u8 *data; u32 size; };
struct brcmf_pciedev_info {
	bool fw_dead;
	bool d3_suspended;
	bool pci_enabled;
	struct delayed_work reset_retry_work;
	unsigned reset_retry_ms;
	bool sleep_reset_blocked, mbdata_completed, d3_unacked;
	bool wowl_enabled, wowl_deep, fwseed;
	void *regs, *tcm;
	size_t tcm_size;
	struct {
		struct ring *commonrings[BRCMF_NROF_COMMON_MSGRINGS], *flowrings;
		u32 rx_dataoffset, max_rxbufpost, max_flowrings;
	} shared;
	enum brcmf_pcie_state state;
	struct pci_dev *pdev;
	struct brcmf_chip *ci;
	const struct brcmf_pcie_reginfo *reginfo;
	bool irq_allocated;
	bool in_irq;
	bool wakeup_created;
	bool wakeup_capable;
	bool wowl_irq;
	bool wowl_deep_hot;
	bool reset_wanted;
	bool setup_complete;
	bool setup_failed;
	int setup_wait;
	struct work_struct l1_hold_work;
	u16 saved_aspmc;
	bool saved_aspmc_valid;
	bool link_active;
	const struct firmware *clm_fw;
	const struct firmware *txcap_fw;
	void *settings;
};
struct brcmf_pciedev { struct brcmf_pciedev_info *devinfo; };
struct brcmf_msgbuf {
	struct brcmf_commonring *commonrings[BRCMF_NROF_COMMON_MSGRINGS], **flowrings;
	u32 rx_dataoffset, max_rxbufpost, max_flowrings;
};
struct brcmf_if { void *ndev; };
struct brcmf_pub { struct mutex proto_block; struct brcmf_if *iflist[1]; };
struct brcmf_bus {
	struct brcmf_pub *drvr;
	struct brcmf_msgbuf *msgbuf;
	bool wowl_s2idle_only;
	bool setup_running;
	bool dark_held, wowl_deep_relay;
	struct { struct brcmf_pciedev *pcie; } bus_priv;
};
struct brcmf_fw_request {
	struct {
		const struct firmware *binary;
		struct { void *data; u32 len; } nv_data;
	} items[5];
};

enum ev_kind {
	EV_FREE_IRQ,
	EV_DISABLE_MSI,
	EV_WD_WRITE,
	EV_PCI_SAVE,
	EV_PCI_RESTORE,
	EV_DETACH,
	EV_FREE,
	EV_FW_REQ,
};

struct event {
	enum ev_kind kind;
	bool msi_enabled;
	bool detached;
};

static struct event log_ev[64];
static unsigned log_n;
static bool detached_state;
static bool reset_work_cancelled;
static bool pci_lsc_written;
static unsigned aspm_reset_depth, aspm_reset_begins, aspm_reset_ends;
static unsigned aspm_driver_mark_failed_calls, aspm_driver_clear_failed_calls;
static bool aspm_driver_failed, aspm_recovery_failed;
static bool aspm_policy_deferred, aspm_policy_reopened;
static unsigned chip_passives, lnkctl_writes;
static unsigned pci_saves, lnkctl_reads;
static bool transient;
static struct pci_dev *tracking;
static void check_dma(struct pci_dev *p)
{
	if (p && p == tracking && p->hw_master && p->dma_routed && p->firmware_alive)
		assert(p->rx_mapped);
}
static int pci_save_error, lnkctl_read_error, lnkctl_write_error, lnkctl_restore_error;
static u32 cc_watchdog;
static u32 cc_intstatus;
static u32 pcie2_cfg_addr;
static u32 pcie2_cfg_regs[0x200];
static unsigned pcie2_cfg_reads, pcie2_cfg_writes;
static bool pcie2_cfg_wrote_bad;

static void record(enum ev_kind k, struct pci_dev *pdev)
{
	assert(log_n < ARRAY_SIZE(log_ev));
	if (k == EV_WD_WRITE && pdev->msi_cap) {
		assert(!pdev->outage);
		if (cc_watchdog & CC_WD_COUNTER_MASK)
			pdev->firmware_alive = false;
		assert(!pdev->msi_enabled && !(pdev->msi_control & PCI_MSI_FLAGS_ENABLE));
		assert(pdev->msi_reads > pdev->msi_writes);
	}
	log_ev[log_n].kind = k;
	log_ev[log_n].msi_enabled = pdev ? pdev->msi_enabled : false;
	log_ev[log_n].detached = detached_state;
	log_n++;
}

static struct brcmf_bus *dev_get_drvdata(struct device *d) { return d->drvdata; }
static void dev_set_drvdata(struct device *d, void *p) { d->drvdata = p; }
static void mutex_lock(struct mutex *m) { m->held++; }
static void mutex_unlock(struct mutex *m) { m->held--; }
static void msleep(unsigned ms) { (void)ms; }
static void kfree(const void *p) { (void)p; }
static bool managed_sleep;
static unsigned prepared, suspended;
static bool apple_radio_sleep_owned(struct device *d) { return managed_sleep; }
#define BRCMF_MAX_IFS 1
#define dev_info(...) ((void)0)
#define brcmf_txflowblock_if(...) ((void)0)
#define netif_tx_disable(...) ((void)0)
#define brcmf_msgbuf_suspend(...) ((void)0)
#define brcmf_msgbuf_resume(...) ((void)0)
#define brcmf_pcie_l1_hold_sync(...) ((void)0)
#define brcmf_pcie_wowl_sleep(...) (abort(), -EINVAL)
#define brcmf_pcie_s2idle_sleep(...) (abort(), -EINVAL)
#define brcmf_pcie_send_mb_data(d, msg) ((d)->mbdata_completed = true)
#define brcmf_pcie_unblock_reset(...) abort()
#define brcmf_pcie_pm_leave_D3(...) abort()
#define apple_sleep_radio_wake_set(...) abort()
#define apple_radio_sleep_endpoint_prepare(dev, finish) (prepared++, 0)
static int apple_radio_sleep_endpoint_suspended(struct device *dev)
{
	struct brcmf_pciedev_info *d = dev_get_drvdata(dev)->bus_priv.pcie->devinfo;

	assert(managed_sleep && prepared == 1 && !suspended);
	assert(d->mbdata_completed && d->sleep_reset_blocked && d->d3_suspended);
	assert(d->state == BRCMFMAC_PCIE_STATE_DOWN);
	suspended++;
	return 0;
}

static void brcmf_pcie_bus_console_read(struct brcmf_pciedev_info *d, bool e) { (void)d; (void)e; }
static void brcmf_pcie_fwcon_timer(struct brcmf_pciedev_info *d, bool a) { (void)d; (void)a; }
static void brcmf_pcie_intr_disable(struct brcmf_pciedev_info *d) { (void)d; }
static void brcmf_pcie_disable_irq_wake(struct brcmf_pciedev_info *d) { (void)d; }
static void synchronize_irq(int irq) { (void)irq; }
static void device_wakeup_disable(struct device *d) { (void)d; }
static void device_set_wakeup_capable(struct device *d, bool c) { (void)d; (void)c; }
static void brcmf_bus_change_state(struct brcmf_bus *b, enum brcmf_bus_state s) { (void)b; (void)s; }
static void brcmf_bus_cancel_reset_work(struct brcmf_bus *b)
{
	assert(!in_reset);
	reset_work_cancelled = true;
	reset_queued = false;
}
static void brcmf_bus_setup_begin(struct brcmf_bus *b) { b->setup_running = true; }
static void brcmf_bus_setup_end(struct brcmf_bus *b) { b->setup_running = false; }
static void brcmf_bus_schedule_reset(struct brcmf_bus *b)
{
	assert(!b->setup_running && !reset_work_cancelled && !reset_queued);
	reset_queued = true;
}
static void cancel_delayed_work_sync(struct delayed_work *w)
{
	assert(reset_work_cancelled);
	if (pending == w)
		pending = NULL;
}
static bool cancel_work_sync(struct work_struct *w) { (void)w; return false; }
static int brcmf_pcie_l1_hold_update(struct brcmf_pciedev_info *d, unsigned int m, bool h) { (void)d; (void)m; (void)h; return 0; }
static void brcmf_pcie_release_scratchbuffers(struct brcmf_pciedev_info *d) { (void)d; }
static void brcmf_pcie_release_ringbuffers(struct brcmf_pciedev_info *d) { (void)d; }
static int pci_enable_device(struct pci_dev *pdev)
{
	if (pdev->enable_error)
		return pdev->enable_error;
	pdev->enable_cnt++;
	pdev->dma_routed = true;
	check_dma(pdev);
	return 0;
}
static void pci_set_master(struct pci_dev *pdev)
{
	assert(pdev->enable_cnt > 0);
	pdev->no_master = false;
	if (!pdev->outage && !pdev->master_stuck)
		pdev->hw_master = true;
	check_dma(pdev);
}
static void pci_disable_device(struct pci_dev *pdev)
{
	assert(pdev->enable_cnt > 0);
	pdev->enable_cnt--;
	pdev->dma_routed = false;
}
#define pci_resource_start(pdev, bar) (0x10000UL * ((bar) + 1))
#define pci_resource_len(pdev, bar) ((pdev)->bar_size)
#define ioremap(addr, size) ((void *)(addr))
#define iounmap(ptr) ((void)(ptr))
static const struct firmware code, sig, clm, txcap;
static u8 nvram;
static unsigned int code_puts, sig_puts, nvram_puts, crashes, unbinds;
static int ram_error, irq_error, download_error = -ETIMEDOUT;

static void release_firmware(const struct firmware *fw)
{
	if (fw == &code)
		code_puts++;
	else if (fw == &sig)
		sig_puts++;
	else
		assert(!fw);
}

static void brcmf_fw_nvram_free(void *data)
{
	if (data) {
		assert(data == &nvram);
		nvram_puts++;
	}
}
static void brcmf_chip_detach(struct brcmf_chip *ci) { (void)ci; }
static void brcmf_release_module_param(void *s) { (void)s; }
static void brcmf_pcie_select_core(struct brcmf_pciedev_info *d, u32 id) { (void)d; (void)id; }
static u32 brcmf_pcie_read_pcie32(struct brcmf_pciedev_info *d, u32 r)
{
	(void)d;
	if (r == BRCMF_PCIE_PCIE2REG_CONFIGDATA) {
		pcie2_cfg_reads++;
		assert((pcie2_cfg_addr & 3) == 0 &&
		       (pcie2_cfg_addr >> 2) < ARRAY_SIZE(pcie2_cfg_regs));
		return pcie2_cfg_regs[pcie2_cfg_addr >> 2];
	}
	return 0;
}
static void brcmf_pcie_write_pcie32(struct brcmf_pciedev_info *d, u32 r, u32 v)
{
	(void)d;
	if (r == BRCMF_PCIE_PCIE2REG_CONFIGADDR) {
		pcie2_cfg_addr = v;
	} else if (r == BRCMF_PCIE_PCIE2REG_CONFIGDATA) {
		pcie2_cfg_writes++;
		assert((pcie2_cfg_addr & 3) == 0 &&
		       (pcie2_cfg_addr >> 2) < ARRAY_SIZE(pcie2_cfg_regs));
		if (pcie2_cfg_addr != BRCMF_PCIE_CFGREG_MSI_ADDR_H &&
		    pcie2_cfg_addr != BRCMF_PCIE_CFGREG_MSI_DATA &&
		    v == 0xffffffffU)
			pcie2_cfg_wrote_bad = true;
		pcie2_cfg_regs[pcie2_cfg_addr >> 2] = v;
	}
}
static struct brcmf_core *brcmf_chip_get_chipcommon(struct brcmf_chip *ci) { return &ci->cc; }
static struct brcmf_core *brcmf_chip_get_core(struct brcmf_chip *ci, u32 id) { (void)id; return &ci->pcie2; }
static int pcibios_err_to_errno(int err) { return err; }
static struct pci_dev *pci_upstream_bridge(struct pci_dev *p) { return p ? p->upstream : NULL; }
static void pci_clear_master(struct pci_dev *p)
{
	p->no_master = true;
	if (!p->outage)
		p->hw_master = false;
	check_dma(p);
}
static void brcmf_chip_set_passive(struct brcmf_chip *ci)
{
	assert(ci);
	chip_passives++;
	if (tracking && !tracking->outage)
		tracking->firmware_alive = false;
}
static void pcie_aspm_reset_begin(struct pci_dev *p) { (void)p; aspm_reset_depth++; aspm_reset_begins++; }
static void pcie_aspm_driver_mark_failed(struct pci_dev *p)
{
	(void)p;
	aspm_driver_mark_failed_calls++;
	aspm_driver_failed = true;
	aspm_policy_deferred = false;
}
static void pcie_aspm_driver_clear_failed(struct pci_dev *p)
{
	(void)p;
	aspm_driver_clear_failed_calls++;
	if (!aspm_driver_failed)
		return;
	aspm_driver_failed = false;
	if (!aspm_recovery_failed)
		aspm_policy_deferred = true;
}
static void pcie_aspm_reset_end(struct pci_dev *p)
{
	assert(aspm_reset_depth > 0);
	aspm_reset_depth--;
	aspm_reset_ends++;
	if (!aspm_reset_depth && aspm_policy_deferred &&
	    !aspm_recovery_failed && !aspm_driver_failed) {
		p->lnkctl |= PCI_EXP_LNKCTL_ASPM_L1;
		aspm_policy_reopened = true;
	}
}
static int pcie_capability_read_word(struct pci_dev *p, int pos, u16 *val)
{
	assert(pos == PCI_EXP_LNKCTL);
	if (p->upstream)
		lnkctl_reads++;
	if (lnkctl_read_error && p->upstream && (!transient || lnkctl_reads == 1)) {
		*val = 0;
		return lnkctl_read_error;
	}
	*val = p->lnkctl;
	return 0;
}
static int pcie_capability_write_word(struct pci_dev *p, int pos, u16 val)
{
	assert(pos == PCI_EXP_LNKCTL);
	lnkctl_writes++;
	if (lnkctl_writes == 1 && lnkctl_write_error) {
		/* A failed config write may still have reached the function. */
		p->lnkctl = val;
		return lnkctl_write_error;
	}
	if (lnkctl_writes > 1 && lnkctl_restore_error)
		return lnkctl_restore_error;
	p->lnkctl = val;
	pci_lsc_written = true;
	return 0;
}
static int pci_read_config_dword(struct pci_dev *p, int w, u32 *v) { (void)p; (void)w; *v = 2; return 0; }
static int pci_write_config_dword(struct pci_dev *p, int w, u32 v) { (void)p; (void)w; (void)v; pci_lsc_written = true; return 0; }

static void free_irq(int irq, void *dev_id)
{
	struct brcmf_pciedev_info *d = dev_id;
	(void)irq;
	record(EV_FREE_IRQ, d->pdev);
}

static int pci_read_config_word(struct pci_dev *p, int pos, u16 *val)
{
	if (pos == PCI_COMMAND) {
		*val = p->outage ? 0xffff : PCI_COMMAND_MEMORY |
			(p->hw_master ? PCI_COMMAND_MASTER : 0);
		return 0;
	}
	assert(pos == p->msi_cap + PCI_MSI_FLAGS);
	p->msi_reads++;
	*val = p->outage || p->msi_unreadable ? 0xffff : p->msi_control;
	return 0;
}

static int pci_write_config_word(struct pci_dev *p, int pos, u16 val)
{
	assert(pos == p->msi_cap + PCI_MSI_FLAGS);
	assert(val == (p->msi_control & ~PCI_MSI_FLAGS_ENABLE));
	p->msi_writes++;
	if (!p->outage && !p->msi_stuck)
		p->msi_control = val;
	return 0;
}

static void pci_disable_msi(struct pci_dev *pdev)
{
	/* The software flag clears even if shutdown missed the endpoint. */
	if (!pdev->outage && !pci_save_error)
		pdev->msi_control &= ~PCI_MSI_FLAGS_ENABLE;
	pdev->msi_enabled = false;
	record(EV_DISABLE_MSI, pdev);
}

static int pci_save_state(struct pci_dev *pdev)
{
	record(EV_PCI_SAVE, pdev);
	pci_saves++;
	if (pci_save_error && (!transient || pci_saves == 1))
		return pci_save_error;
	pdev->saved_lnkctl = pdev->lnkctl;
	pdev->state_saved = true;
	return 0;
}

static void pci_restore_state(struct pci_dev *pdev)
{
	assert(pdev->state_saved);
	pdev->state_saved = false;
	pdev->lnkctl = pdev->saved_lnkctl;
	record(EV_PCI_RESTORE, pdev);
}

#define READCC32(d, reg) ((void)(d), cc_##reg)
#define WRITECC32(d, reg, val) do { \
	cc_##reg = (val); \
	if (strcmp(#reg, "watchdog") == 0) \
		record(EV_WD_WRITE, (d)->pdev); \
} while (0)

static void brcmf_detach(struct device *dev)
{
	struct brcmf_bus *bus = dev_get_drvdata(dev);
	if (tracking) {
		assert(!tracking->firmware_alive);
		tracking->rx_mapped = false;
		check_dma(tracking);
	}
	detached_state = true;
	record(EV_DETACH, bus ? bus->bus_priv.pcie->devinfo->pdev : NULL);
}

static void brcmf_free(struct device *dev)
{
	struct brcmf_bus *bus = dev_get_drvdata(dev);
	record(EV_FREE, bus ? bus->bus_priv.pcie->devinfo->pdev : NULL);
}

static struct brcmf_fw_request fw_req_stub;
static struct brcmf_fw_request *brcmf_pcie_prepare_fw_request(struct brcmf_pciedev_info *d)
{
	(void)d;
	return &fw_req_stub;
}

#define brcmf_pcie_attach(d) ((void)(d))
#define brcmf_chip_get_raminfo(ci) ram_error
#define brcmf_pcie_adjust_ramsize(d, data, size) ((void)(d))
static int brcmf_pcie_request_irq(struct brcmf_pciedev_info *d)
{
	assert(!d->irq_allocated && !d->pdev->msi_enabled);
	if (irq_error)
		return irq_error;
	d->irq_allocated = d->pdev->msi_enabled = true;
	d->pdev->msi_control |= PCI_MSI_FLAGS_ENABLE;
	return 0;
}
#define brcmf_fw_crashed(dev) (crashes++)
#define device_release_driver(dev) (unbinds++)
static int brcmf_pcie_init_ringbuffers(struct brcmf_pciedev_info *d)
{
	static struct ring rings[BRCMF_NROF_COMMON_MSGRINGS + 1];

	assert(d->irq_allocated && !d->pdev->no_master);
	for (unsigned i = 0; i < BRCMF_NROF_COMMON_MSGRINGS; i++)
		d->shared.commonrings[i] = &rings[i];
	d->shared.flowrings = &rings[BRCMF_NROF_COMMON_MSGRINGS];
	d->shared.max_flowrings = 1;
	return 0;
}
#define brcmf_pcie_init_scratchbuffers(d) 0
#define kzalloc_objs(obj, count) calloc(count, sizeof(obj))
#define init_waitqueue_head(q) ((void)0)
#define brcmf_attach(dev) 0

/* Download consumes all three inputs even if firmware boot times out. */
static int brcmf_pcie_download_fw_nvram(struct brcmf_pciedev_info *d,
					const struct firmware *fw,
					const struct firmware *signature,
					void *data, u32 len)
{
	assert(!ram_error && !irq_error && !code_puts && !sig_puts && !nvram_puts);
	release_firmware(fw);
	release_firmware(signature);
	brcmf_fw_nvram_free(data);
	return download_error;
}

static void (*fw_callback)(struct device *, int, struct brcmf_fw_request *);

static int brcmf_fw_get_firmwares(struct device *d, struct brcmf_fw_request *f,
				  void (*cb)(struct device *, int, struct brcmf_fw_request *))
{
	struct brcmf_bus *bus = dev_get_drvdata(d);
	assert(f == &fw_req_stub);
	fw_callback = cb;
	record(EV_FW_REQ, bus ? bus->bus_priv.pcie->devinfo->pdev : NULL);
	return 0;
}
'''

TESTS = r'''
static int find_event(enum ev_kind k)
{
	for (unsigned i = 0; i < log_n; i++)
		if (log_ev[i].kind == k)
			return (int)i;
	return -1;
}

static void reset_log(void)
{
	tracking = NULL;
	assert(!pending && !reset_queued);
	log_n = 0;
	managed_sleep = false;
	prepared = suspended = 0;
	detached_state = false;
	reset_work_cancelled = false;
	pci_lsc_written = false;
	aspm_reset_depth = 0;
	aspm_reset_begins = 0;
	aspm_reset_ends = 0;
	aspm_driver_mark_failed_calls = 0;
	aspm_driver_clear_failed_calls = 0;
	aspm_driver_failed = false;
	aspm_recovery_failed = false;
	aspm_policy_deferred = false;
	aspm_policy_reopened = false;
	chip_passives = 0;
	lnkctl_writes = lnkctl_reads = pci_saves = 0;
	transient = false;
	fw_callback = NULL;
	pci_save_error = 0;
	lnkctl_read_error = 0;
	lnkctl_write_error = 0;
	lnkctl_restore_error = 0;
	cc_watchdog = 0;
	cc_intstatus = 0;
	pcie2_cfg_addr = 0;
	memset(pcie2_cfg_regs, 0, sizeof(pcie2_cfg_regs));
	pcie2_cfg_reads = 0;
	pcie2_cfg_writes = 0;
	pcie2_cfg_wrote_bad = false;
}

static void check_remove(u32 cc_rev, bool has_ci)
{
	struct brcmf_pcie_reginfo reginfo = { .mailboxint = 0x10, .mailboxmask = 0x14 };
	struct brcmf_chip chip = { .cc = { BCMA_CORE_CHIPCOMMON, cc_rev },
				   .pcie2 = { BCMA_CORE_PCIE2, 66 } };
	struct pci_dev parent = { .lnkctl = PCI_EXP_LNKCTL_ASPM_L1 };
	struct pci_dev pdev = {
		.irq = 42,
		.msi_enabled = true,
		.msi_cap = cc_rev >= 65 ? 0x58 : 0, .msi_control = 0x81,
		.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1,
		.upstream = &parent,
	};
	struct brcmf_pub drvr = { 0 };
	struct brcmf_msgbuf msgbuf = { 0 };
	struct brcmf_pciedev_info devinfo = {
		.state = BRCMFMAC_PCIE_STATE_UP,
		.pdev = &pdev,
		.ci = has_ci ? &chip : NULL,
		.reginfo = &reginfo,
		.irq_allocated = true,
	};
	struct brcmf_pciedev buspub = { .devinfo = &devinfo };
	struct brcmf_bus bus = {
		.drvr = &drvr,
		.msgbuf = &msgbuf,
		.bus_priv = { .pcie = &buspub },
	};

	reset_log();
	pdev.dev.drvdata = &bus;
	brcmf_pcie_remove(&pdev);

	assert(reset_work_cancelled);
	assert(!devinfo.irq_allocated);
	assert(!pdev.msi_enabled);

	int idx_msi = find_event(EV_DISABLE_MSI);
	int idx_detach = find_event(EV_DETACH);
	assert(idx_msi >= 0);
	assert(idx_detach >= 0);

	if (has_ci) {
		int idx_wd = find_event(EV_WD_WRITE);
		assert(idx_wd >= 0);
		assert(idx_msi < idx_wd);
		assert(idx_wd < idx_detach);
		assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);
		if (cc_rev < 65)
			assert(pdev.lnkctl == (PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1));
		for (unsigned i = 0; i < log_n; i++) {
			if (log_ev[i].kind == EV_WD_WRITE) {
				assert(!log_ev[i].msi_enabled);
				assert(!log_ev[i].detached);
			}
			if (log_ev[i].kind == EV_PCI_RESTORE)
				assert(!log_ev[i].msi_enabled);
		}
	} else {
		assert(find_event(EV_WD_WRITE) < 0);
	}
}

static void check_enable_ownership(void)
{
	struct pci_dev pdev = { .no_master = true, .enable_error = -EIO };
	struct brcmf_pciedev_info info = { .pdev = &pdev };
	struct brcmf_pciedev link = { .devinfo = &info };
	struct brcmf_msgbuf msgbuf = {};
	struct brcmf_bus bus = { .bus_priv.pcie = &link, .msgbuf = &msgbuf };

	reset_log();
	assert(!pdev.enable_cnt);
	assert(brcmf_pcie_buscoreprep(&info) == -EIO);
	brcmf_pcie_release_resource(&info);
	assert(!pdev.enable_cnt && !info.pci_enabled && pdev.no_master);

	/* Failure after a successful enable must drop exactly that reference. */
	pdev.enable_error = 0;
	assert(brcmf_pcie_buscoreprep(&info) == -EINVAL);
	assert(pdev.enable_cnt == 1 && info.pci_enabled);
	brcmf_pcie_release_resource(&info);
	assert(!pdev.enable_cnt && !info.pci_enabled);

	pdev.bar_size = 0x10000;
	assert(!brcmf_pcie_buscoreprep(&info));
	assert(pdev.enable_cnt == 1 && info.pci_enabled && !pdev.no_master);
	pdev.dev.drvdata = &bus;
	brcmf_pcie_remove(&pdev);
	assert(!pdev.enable_cnt && !info.pci_enabled);
}

enum retry_case { NO_RETRY, SAVE, LINK_READ, LINK_WRITE };

static void check_reset(u32 cc_rev, enum retry_case retry)
{
	struct brcmf_pcie_reginfo reginfo = { .mailboxint = 0x10, .mailboxmask = 0x14 };
	struct brcmf_chip chip = { .cc = { BCMA_CORE_CHIPCOMMON, cc_rev },
				   .pcie2 = { BCMA_CORE_PCIE2, 66 } };
	struct pci_dev parent = { .lnkctl = PCI_EXP_LNKCTL_ASPM_L1 };
	struct pci_dev pdev = {
		.irq = 42,
		.msi_enabled = true,
		.msi_cap = cc_rev >= 65 ? 0x58 : 0, .msi_control = 0x81,
		.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1,
		.upstream = &parent,
	};
	struct brcmf_pub drvr = { 0 };
	struct brcmf_msgbuf msgbuf = { 0 };
	struct brcmf_pciedev_info devinfo = {
		.state = BRCMFMAC_PCIE_STATE_UP,
		.pdev = &pdev,
		.ci = &chip,
		.reginfo = &reginfo,
		.irq_allocated = true,
	};
	struct brcmf_pciedev buspub = { .devinfo = &devinfo };
	struct brcmf_bus bus = {
		.drvr = &drvr,
		.msgbuf = &msgbuf,
		.bus_priv = { .pcie = &buspub },
	};

	reset_log();
	pdev.dev.drvdata = &bus;
	devinfo.setup_complete = devinfo.fw_dead = devinfo.reset_wanted = true;
	transient = retry != NO_RETRY;
	pci_save_error = retry == SAVE ? -EIO : 0;
	lnkctl_read_error = retry == LINK_READ ? -EIO : 0;
	lnkctl_write_error = retry == LINK_WRITE ? -EIO : 0;
	assert(brcmf_pcie_reset(&pdev.dev) == 0);
	/* The firmware load it started ends the setup. */
	assert(bus.setup_running);

	assert(!devinfo.irq_allocated);
	assert(!pdev.msi_enabled);

	int idx_msi = find_event(EV_DISABLE_MSI);
	int idx_wd = find_event(EV_WD_WRITE);
	int idx_detach = find_event(EV_DETACH);
	int idx_fw = find_event(EV_FW_REQ);

	assert(idx_msi >= 0 && idx_wd >= 0 && idx_detach >= 0 && idx_fw >= 0);
	assert(idx_msi < idx_wd);
	assert(idx_wd < idx_detach);
	assert(idx_detach < idx_fw);
	assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);
	assert(pdev.lnkctl == (PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1));

	unsigned watchdog_writes = 0;
	for (unsigned i = 0; i < log_n; i++) {
		if (log_ev[i].kind == EV_WD_WRITE) {
			watchdog_writes++;
			assert(!log_ev[i].msi_enabled);
			assert(!log_ev[i].detached);
		}
		if (log_ev[i].kind == EV_PCI_RESTORE)
			assert(!log_ev[i].msi_enabled);
	}
	assert(watchdog_writes == (cc_rev >= 65 ? 2 : 1));
	if (!transient)
		return;

	assert(pci_saves == (retry == SAVE ? 2 : 1));
	if (retry == SAVE)
		assert(pdev.msi_writes == 1 && pdev.msi_reads == 2 && pdev.msi_control == 0x80);
	assert(lnkctl_reads == (retry == SAVE ? 1 : 2));
	assert(lnkctl_writes == (retry == LINK_WRITE ? 2 : 1));
	assert(!pdev.no_master && !pdev.state_saved && !chip_passives);
	assert(!devinfo.setup_complete && !devinfo.setup_failed && !devinfo.reset_wanted);
	assert(devinfo.fw_dead && fw_callback == brcmf_pcie_setup);

	/* Let the actual asynchronous callback republish suspend admission. */
	fw_req_stub.items[BRCMF_PCIE_FW_CODE].binary = &code;
	fw_req_stub.items[BRCMF_PCIE_FW_SIG].binary = &sig;
	fw_req_stub.items[BRCMF_PCIE_FW_NVRAM].nv_data.data = &nvram;
	code_puts = sig_puts = nvram_puts = 0;
	download_error = 0;
	fw_callback(&pdev.dev, 0, &fw_req_stub);
	assert(devinfo.setup_complete && !bus.setup_running && !devinfo.setup_failed);
	assert(!devinfo.fw_dead && devinfo.state == BRCMFMAC_PCIE_STATE_UP);
	assert(devinfo.irq_allocated && pdev.msi_enabled && msgbuf.flowrings);
	assert(!unbinds && !crashes && !pdev.no_master);
	pm_suspend_target_state = PM_SUSPEND_TO_IDLE;
	assert(brcmf_pcie_pm_prepare(&pdev.dev) == 0);
	pm_suspend_target_state = 2;
	assert(brcmf_pcie_pm_prepare(&pdev.dev) == 0);
	free(msgbuf.flowrings);
}

static void check_setup(int ram, int irq)
{
	struct pci_dev pdev = {};
	struct brcmf_pciedev_info info = { .pdev = &pdev };
	struct brcmf_pciedev link = { .devinfo = &info };
	struct brcmf_bus bus = { .bus_priv.pcie = &link, .setup_running = true };
	struct brcmf_fw_request req = {};

	pdev.dev.drvdata = &bus;
	req.items[BRCMF_PCIE_FW_CODE].binary = &code;
	req.items[BRCMF_PCIE_FW_SIG].binary = &sig;
	req.items[BRCMF_PCIE_FW_NVRAM].nv_data.data = &nvram;
	req.items[BRCMF_PCIE_FW_CLM].binary = &clm;
	req.items[BRCMF_PCIE_FW_TXCAP].binary = &txcap;
	download_error = -ETIMEDOUT;
	ram_error = ram;
	irq_error = irq;
	code_puts = sig_puts = nvram_puts = crashes = unbinds = 0;
	brcmf_pcie_setup(&pdev.dev, 0, &req);
	assert(info.setup_failed && unbinds == 1);
	/* No reset may start while the driver is unbound. */
	assert(bus.setup_running);
	assert(info.clm_fw == &clm && info.txcap_fw == &txcap);
	assert(crashes == (!ram && !irq));
	assert(code_puts == 1 && sig_puts == 1 && nvram_puts == 1);
}

static void check_msi_blocked(bool unreadable)
{
	struct pci_dev pdev = {
		.msi_cap = 0x58, .msi_control = 0x81, .device = BRCM_PCIE_4388_DEVICE_ID,
		.msi_unreadable = unreadable, .msi_stuck = !unreadable,
	};
	struct brcmf_chip chip = { .cc.rev = 68, .pcie2.rev = 66 };
	struct brcmf_pciedev_info d = { .pdev = &pdev, .ci = &chip };

	reset_log();
	assert(brcmf_pcie_reset_device(&d) == -EIO);
	assert(pdev.msi_reads == (unreadable ? 3 : 6));
	assert(pdev.msi_writes == (unreadable ? 0 : 3));
	assert(find_event(EV_WD_WRITE) < 0 && !pdev.state_saved && !aspm_reset_depth);
}

enum recovery_case {
	SAVE_OUTAGE, LINK_OUTAGE, REMOVE, RETRY_AWAKE, RETRY_SUSPEND, SHUTDOWN,
	DISCONNECTED, MASTER_STUCK, MSI_STUCK, LOCK_BUSY, RETRY_SAVE,
};

static void run_retry(void)
{
	struct delayed_work *work = pending;

	assert(work && !reset_queued);
	pending = NULL;
	work->work.func(&work->work);
}

static int run_reset(struct pci_dev *pdev)
{
	int err;

	assert(!pending && !pdev->dev.locked);
	reset_queued = false;
	in_reset = true;
	err = brcmf_pcie_reset(&pdev->dev);
	in_reset = false;
	return err;
}

static void check_deferred_reset(enum recovery_case scenario)
{
	struct pci_dev parent = { .lnkctl = PCI_EXP_LNKCTL_ASPM_L1 };
	struct pci_dev pdev = {
		.irq = 42, .msi_enabled = true, .hw_master = true,
		.firmware_alive = true, .dma_routed = true, .rx_mapped = true,
		.msi_cap = 0x58, .msi_control = 0x81, .device = BRCM_PCIE_4388_DEVICE_ID,
		.enable_cnt = 1, .bar_size = 0x10000, .upstream = &parent,
		.lnkctl = scenario == LINK_OUTAGE ? 0xffff : PCI_EXP_LNKCTL_ASPM_L1,
		.outage = scenario == RETRY_AWAKE || scenario == RETRY_SUSPEND,
	};
	struct brcmf_pcie_reginfo regs = {};
	struct brcmf_chip chip = { .cc.rev = 68, .pcie2.rev = 66 };
	struct brcmf_pciedev_info info = {
		.pdev = &pdev, .ci = &chip, .reginfo = &regs,
		.pci_enabled = true, .irq_allocated = true, .setup_complete = true,
		.fw_dead = true, .reset_wanted = true, .state = BRCMFMAC_PCIE_STATE_UP,
		.reset_retry_work.work.func = brcmf_pcie_reset_retry_work,
	};
	struct brcmf_pciedev link = { .devinfo = &info };
	struct brcmf_msgbuf msgbuf = {};
	struct brcmf_pub drvr = {};
	struct brcmf_bus bus = { .msgbuf = &msgbuf, .bus_priv.pcie = &link, .drvr = &drvr };

	reset_log();
	tracking = &pdev;
	pdev.dev.drvdata = &bus;
	pci_save_error = scenario == LINK_OUTAGE ? 0 : -EIO;
	assert(run_reset(&pdev) == -EIO);
	assert(find_event(EV_WD_WRITE) < 0 && find_event(EV_FW_REQ) < 0);
	assert(find_event(EV_DETACH) < 0 && !reset_work_cancelled);
	assert(!aspm_reset_depth && aspm_reset_begins == 1 && aspm_reset_ends == 1);
	assert(pdev.no_master && !chip_passives && !pdev.state_saved);
	assert(info.setup_failed && !info.setup_complete && bus.setup_running);
	assert(pci_saves == (scenario == LINK_OUTAGE ? 1 : 3));
	assert(lnkctl_reads == (scenario == LINK_OUTAGE ? 3 : 0) && !lnkctl_writes);
	assert(pending == &info.reset_retry_work && info.reset_retry_ms == 250);
	assert(!pdev.msi_enabled && pdev.firmware_alive && pdev.rx_mapped);
	if (scenario != LINK_OUTAGE)
		assert(pdev.msi_control & PCI_MSI_FLAGS_ENABLE);
	if (scenario == RETRY_SUSPEND) {
		managed_sleep = true;
		assert(brcmf_pcie_pm_prepare(&pdev.dev) == -EBUSY);
		run_retry();
		assert(pending && !reset_queued);
		managed_sleep = false;
	}

	/* A single link outage spans all short retries and reaches capped backoff. */
	if (pdev.outage) {
		for (unsigned i = 0; i < 12; i++) {
			run_retry();
			assert(pending && !reset_queued && !pdev.dev.locked);
			assert(pdev.dev.drvdata == &bus && pdev.enable_cnt == 1);
			assert(pdev.hw_master && pdev.firmware_alive && pdev.dma_routed);
			assert(pdev.rx_mapped && !detached_state && !fw_callback);
			assert(pci_saves == 3 && find_event(EV_WD_WRITE) < 0);
		}
		assert(info.reset_retry_ms == 30000);
		pdev.outage = false;
	}
	/* Only the hardware recovers. Software flags remain driver-owned. */
	if (scenario != RETRY_SAVE)
		pci_save_error = 0;
	pdev.lnkctl = PCI_EXP_LNKCTL_ASPM_L1;
	if (scenario == REMOVE || scenario == SHUTDOWN) {
		device_lock(&pdev.dev);
		if (scenario == REMOVE)
			brcmf_pcie_remove(&pdev);
		else
			brcmf_pcie_shutdown(&pdev);
		device_unlock(&pdev.dev);
		assert(!pending && reset_work_cancelled && !reset_queued);
		assert(pdev.enable_cnt == (scenario == SHUTDOWN));
		assert(!fw_callback);
		return;
	}
	if (scenario == DISCONNECTED) {
		pdev.disconnected = true;
		run_retry();
		assert(!pending && !reset_queued && !fw_callback && !pdev.dev.locked);
		return;
	}
	if (scenario == LOCK_BUSY) {
		device_lock(&pdev.dev);
		run_retry();
		assert(pending && pdev.dev.locked && !reset_queued);
		device_unlock(&pdev.dev);
	}
	if (scenario == MSI_STUCK) {
		pdev.msi_stuck = true;
		run_retry();
		assert(pending && !reset_queued && find_event(EV_WD_WRITE) < 0);
		pdev.msi_stuck = false;
	}
	if (scenario == MASTER_STUCK || scenario == RETRY_SAVE) {
		pdev.master_stuck = scenario == MASTER_STUCK;
		run_retry();
		assert(reset_queued && run_reset(&pdev) == -EIO);
		assert(pending && !fw_callback && info.setup_failed && bus.setup_running);
		assert(!detached_state && pdev.rx_mapped && !pdev.hw_master);
		pdev.master_stuck = false;
		pci_save_error = 0;
	}
	run_retry();
	assert(!pending && !pdev.dev.locked && !bus.setup_running && reset_queued);
	assert(run_reset(&pdev) == 0);
	assert(!reset_work_cancelled && !info.reset_retry_ms);
	assert(find_event(EV_WD_WRITE) >= 0 && find_event(EV_WD_WRITE) < find_event(EV_DETACH));
	assert(!pdev.firmware_alive && !pdev.rx_mapped && pdev.hw_master && pdev.dma_routed);
	if (scenario != LINK_OUTAGE)
		assert(pdev.msi_writes == (scenario == MSI_STUCK ? 2 : 1) && pdev.msi_control == 0x80);
	assert(pdev.dev.drvdata == &bus && fw_callback == brcmf_pcie_setup);
	assert(pdev.enable_cnt == 1 && info.pci_enabled && !pdev.no_master);
	fw_req_stub.items[BRCMF_PCIE_FW_CODE].binary = &code;
	fw_req_stub.items[BRCMF_PCIE_FW_SIG].binary = &sig;
	fw_req_stub.items[BRCMF_PCIE_FW_NVRAM].nv_data.data = &nvram;
	code_puts = sig_puts = nvram_puts = download_error = 0;
	fw_callback(&pdev.dev, 0, &fw_req_stub);
	assert(info.setup_complete && !info.setup_failed && !bus.setup_running);
	assert(!info.fw_dead && info.irq_allocated && pdev.msi_enabled && msgbuf.flowrings);
	pm_suspend_target_state = PM_SUSPEND_TO_IDLE;
	assert(!brcmf_pcie_pm_prepare(&pdev.dev));
	pm_suspend_target_state = 2;
	managed_sleep = true;
	assert(!brcmf_pcie_pm_prepare(&pdev.dev));
	assert(!brcmf_pcie_pm_enter_D3(&pdev.dev));
	assert(prepared == 1 && suspended == 1);
	free(msgbuf.flowrings);
}

static void check_reset_failures(void)
{
	struct brcmf_pcie_reginfo reginfo = { .mailboxint = 0x10, .mailboxmask = 0x14 };
	struct brcmf_chip chip = { .cc = { BCMA_CORE_CHIPCOMMON, 68 },
				   .pcie2 = { BCMA_CORE_PCIE2, 66 } };
	struct pci_dev parent = { .lnkctl = 0 };
	struct pci_dev pdev = {
		.irq = 42,
		.msi_enabled = true,
		.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1,
		.upstream = &parent,
	};
	struct brcmf_pub drvr = { 0 };
	struct brcmf_msgbuf msgbuf = { 0 };
	struct brcmf_pciedev_info devinfo = {
		.state = BRCMFMAC_PCIE_STATE_UP,
		.pdev = &pdev,
		.ci = &chip,
		.reginfo = &reginfo,
		.irq_allocated = true,
	};
	struct brcmf_pciedev buspub = { .devinfo = &devinfo };
	struct brcmf_bus bus = {
		.drvr = &drvr,
		.msgbuf = &msgbuf,
		.bus_priv = { .pcie = &buspub },
	};

	pdev.dev.drvdata = &bus;
	/* Older chip (!fn_reset) masks L1 when parent lacks L1 while preserving CLKREQ_EN. */
	reset_log();
	chip.cc.rev = 54;
	pdev.no_master = false;
	pdev.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1;
	parent.lnkctl = 0;
	devinfo.setup_failed = false;
	assert(brcmf_pcie_reset(&pdev.dev) == 0);
	assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);
	assert(pdev.lnkctl == PCI_EXP_LNKCTL_CLKREQ_EN);

	/*
	 * PCIe core rev <= 13: valid indirect CONFIGDATA refresh replays all
	 * 11 offsets (allowing legitimate all-ones MSI_ADDR_H / MSI_DATA) and
	 * restores LNKCTL with balanced ASPM reset bracketing.
	 */
	reset_log();
	chip.cc.rev = 54;
	chip.pcie2.rev = 13;
	parent.lnkctl = PCI_EXP_LNKCTL_ASPM_L1;
	pdev.no_master = false;
	pdev.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1;
	devinfo.setup_failed = false;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_STATUS_CMD >> 2] = 0x00100006;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PM_CSR >> 2] = 0x00000008;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_CAP >> 2] = 0x00810005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_L >> 2] = 0xfee00000;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_H >> 2] = 0xffffffffU;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_DATA >> 2] = 0xffffffffU;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_LINK_STATUS_CTRL2 >> 2] = 0x00000001;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_RBAR_CTRL >> 2] = 0x00000400;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 >> 2] = 0x0000000f;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR2_CONFIG >> 2] = 0x00000005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR3_CONFIG >> 2] = 0x00000001;
	assert(brcmf_pcie_reset(&pdev.dev) == 0);
	assert(pcie2_cfg_reads == 11 && pcie2_cfg_writes == 11 && !pcie2_cfg_wrote_bad);
	assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);
	assert(pdev.lnkctl == (PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1));

	/*
	 * PCIe core rev <= 13: invalid U32_MAX control register read aborts
	 * before ANY replay write, latches driver-originated ASPM suppression
	 * (distinct from AER failure) so deferred policy work cannot reopen
	 * ASPM, preserves pre-failure ASPMC, balances ASPM reset guard, and
	 * returns -EIO.
	 */
	reset_log();
	chip.cc.rev = 54;
	chip.pcie2.rev = 13;
	parent.lnkctl = PCI_EXP_LNKCTL_ASPM_L1;
	parent.l1ss_recovery_failed = 0;
	pdev.no_master = false;
	pdev.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1;
	devinfo.setup_failed = false;
	devinfo.saved_aspmc = 0;
	devinfo.saved_aspmc_valid = false;
	aspm_policy_deferred = true;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_STATUS_CMD >> 2] = 0x00100006;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PM_CSR >> 2] = 0x00000008;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_CAP >> 2] = 0x00810005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_L >> 2] = 0xfee00000;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_H >> 2] = 0x00000000;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_DATA >> 2] = 0x00000040;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_LINK_STATUS_CTRL2 >> 2] = 0x00000001;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_RBAR_CTRL >> 2] = 0x00000400;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 >> 2] = 0xffffffffU;
	assert(brcmf_pcie_reset(&pdev.dev) == -EIO);
	assert(!pcie2_cfg_wrote_bad && pcie2_cfg_reads == 9 && pcie2_cfg_writes == 0);
	assert(aspm_driver_failed && aspm_driver_mark_failed_calls == 1 && !aspm_recovery_failed);
	assert(!aspm_policy_reopened && (pdev.lnkctl & PCI_EXP_LNKCTL_ASPMC) == 0);
	assert(devinfo.saved_aspmc_valid && devinfo.saved_aspmc == PCI_EXP_LNKCTL_ASPM_L1);
	assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);
	assert(pdev.no_master && chip_passives == 1 && devinfo.setup_failed && !bus.setup_running);

	/*
	 * R10-18 / R10-19 #12: Subsequent verified full rev-13 reinitialization
	 * clears driver-originated suppression, requests link reconciliation,
	 * and restores the preserved pre-failure ASPMC bits even though live
	 * LNKCTL started with ASPMC == 0.
	 */
	log_n = 0;
	aspm_reset_begins = 0;
	aspm_reset_ends = 0;
	aspm_driver_clear_failed_calls = 0;
	aspm_policy_deferred = false;
	aspm_policy_reopened = false;
	lnkctl_writes = 0;
	pcie2_cfg_reads = 0;
	pcie2_cfg_writes = 0;
	pcie2_cfg_wrote_bad = false;
	pdev.no_master = false;
	devinfo.setup_failed = false;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 >> 2] = 0x0000000f;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR2_CONFIG >> 2] = 0x00000005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR3_CONFIG >> 2] = 0x00000001;
	assert(brcmf_pcie_reset(&pdev.dev) == 0);
	assert(pcie2_cfg_reads == 11 && pcie2_cfg_writes == 11 && !pcie2_cfg_wrote_bad);
	assert(!aspm_driver_failed && aspm_driver_clear_failed_calls == 1);
	assert(aspm_policy_reopened && !devinfo.saved_aspmc_valid);
	assert(pdev.lnkctl == (PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1));
	assert(aspm_reset_depth == 0 && aspm_reset_begins == 1 && aspm_reset_ends == 1);

	/*
	 * R10-18: Successful Broadcom reset clears ONLY driver-originated
	 * suppression and MUST NOT clear an unrelated AER l1ss_recovery_failed
	 * latch or re-enable L1 while AER recovery remains failed.
	 */
	reset_log();
	parent.lnkctl = PCI_EXP_LNKCTL_ASPM_L1;
	parent.l1ss_recovery_failed = 1;
	aspm_recovery_failed = true;
	pdev.no_master = false;
	pdev.lnkctl = PCI_EXP_LNKCTL_CLKREQ_EN | PCI_EXP_LNKCTL_ASPM_L1;
	devinfo.setup_failed = false;
	devinfo.saved_aspmc = 0;
	devinfo.saved_aspmc_valid = false;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_STATUS_CMD >> 2] = 0x00100006;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PM_CSR >> 2] = 0x00000008;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_CAP >> 2] = 0x00810005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_L >> 2] = 0xfee00000;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_ADDR_H >> 2] = 0x00000000;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_MSI_DATA >> 2] = 0x00000040;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_LINK_STATUS_CTRL2 >> 2] = 0x00000001;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_RBAR_CTRL >> 2] = 0x00000400;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 >> 2] = 0xffffffffU;
	assert(brcmf_pcie_reset(&pdev.dev) == -EIO);
	assert(aspm_driver_failed && aspm_recovery_failed);
	log_n = 0;
	aspm_reset_begins = 0;
	aspm_reset_ends = 0;
	aspm_driver_clear_failed_calls = 0;
	aspm_policy_deferred = false;
	aspm_policy_reopened = false;
	lnkctl_writes = 0;
	pcie2_cfg_reads = 0;
	pcie2_cfg_writes = 0;
	pdev.no_master = false;
	devinfo.setup_failed = false;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_PML1_SUB_CTRL1 >> 2] = 0x0000000f;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR2_CONFIG >> 2] = 0x00000005;
	pcie2_cfg_regs[BRCMF_PCIE_CFGREG_REG_BAR3_CONFIG >> 2] = 0x00000001;
	assert(brcmf_pcie_reset(&pdev.dev) == 0);
	assert(!aspm_driver_failed && aspm_driver_clear_failed_calls == 1);
	assert(aspm_recovery_failed && !aspm_policy_reopened);
	assert((pdev.lnkctl & PCI_EXP_LNKCTL_ASPM_L1) == 0);
}

int main(void)
{
	check_remove(68, true);
	check_remove(54, true);
	check_remove(68, false);
	check_enable_ownership();
	check_reset(68, NO_RETRY);
	check_reset(54, NO_RETRY);
	check_reset(68, SAVE);
	check_reset(68, LINK_READ);
	check_reset(68, LINK_WRITE);
	for (int i = SAVE_OUTAGE; i <= RETRY_SAVE; i++)
		check_deferred_reset(i);
	check_msi_blocked(true);
	check_msi_blocked(false);
	check_reset_failures();
	check_setup(-EINVAL, 0);
	check_setup(0, -EIO);
	check_setup(0, 0);
	printf("26/26 brcmf PCIe enable, reset, remove, firmware setup and PM controls PASS\n");
	return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    parser.add_argument(
        '--mutation',
        choices=['remove-irq-after-reset', 'reset-irq-after-reset', 'remove-reset-after-detach'],
    )
    args = parser.parse_args()
    source = PCIE.read_text()

    cfgreg_valid = function(source, 'brcmf_pcie_cfgreg_val_valid')
    reset_device = function(source, 'brcmf_pcie_check_msi_disabled')
    reset_device += function(source, 'brcmf_pcie_prepare_reset')
    reset_device += function(source, 'brcmf_pcie_reset_device')
    resource = function(source, 'brcmf_pcie_get_resource')
    resource += function(source, 'brcmf_pcie_release_resource')
    resource += function(source, 'brcmf_pcie_buscoreprep')
    prepare = function(source, 'brcmf_pcie_pm_prepare')
    prepare += function(source, 'brcmf_pcie_pm_enter_D3')
    release_irq = function(source, 'brcmf_pcie_release_irq')
    pcie_reset = function(source, 'brcmf_pcie_defer_reset')
    pcie_reset += function(source, 'brcmf_pcie_reset')
    recovery = function(source, 'brcmf_pcie_reset_retry_work')
    pcie_remove = function(source, 'brcmf_pcie_shutdown')
    pcie_remove += function(source, 'brcmf_pcie_remove')

    if args.mutation == 'remove-irq-after-reset':
        assert '\tbrcmf_pcie_release_irq(devinfo);\n' in pcie_remove
        pcie_remove = pcie_remove.replace('\tbrcmf_pcie_release_irq(devinfo);\n', '', 1)
        pcie_remove = pcie_remove.replace(
            '\tbrcmf_free(&pdev->dev);\n',
            '\tbrcmf_free(&pdev->dev);\n\tbrcmf_pcie_release_irq(devinfo);\n',
            1,
        )
    elif args.mutation == 'reset-irq-after-reset':
        assert '\tbrcmf_pcie_release_irq(devinfo);\n' in pcie_reset
        pcie_reset = pcie_reset.replace('\tbrcmf_pcie_release_irq(devinfo);\n', '', 1)
        pcie_reset = pcie_reset.replace(
            '\tbrcmf_detach(dev);\n',
            '\tbrcmf_detach(dev);\n\tbrcmf_pcie_release_irq(devinfo);\n',
            1,
        )
    elif args.mutation == 'remove-reset-after-detach':
        anchor = (
            '\tif (brcmf_pcie_reset_device(devinfo)) {\n'
            '\t\tpci_clear_master(pdev);\n'
            '\t\tif (devinfo->ci)\n'
            '\t\t\tbrcmf_chip_set_passive(devinfo->ci);\n'
            '\t}\n'
        )
        assert anchor in pcie_remove
        pcie_remove = pcie_remove.replace(anchor, '', 1)
        pcie_remove = pcie_remove.replace(
            '\tbrcmf_detach(&pdev->dev);\n',
            '\tbrcmf_detach(&pdev->dev);\n' + anchor,
            1,
        )

    items = re.findall(r'^#define BRCMF_PCIE_FW_(?:CODE|NVRAM|CLM|TXCAP|SIG)\s+\d+$',
                       source, re.M)
    setup = '\n'.join(items) + '\n' + function(source, 'brcmf_pcie_setup_done')
    setup += function(source, 'brcmf_pcie_setup')
    code = (PREFIX + resource + setup + cfgreg_valid + reset_device + release_irq +
            pcie_reset + pcie_remove + recovery + prepare + TESTS)

    def run(out):
        out.mkdir(parents=True, exist_ok=True)
        cfile = out / 'controls.c'
        cfile.write_text(code)
        exe = out / 'controls'
        subprocess.run(
            ['clang', '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
             '-fno-sanitize-recover=all', str(cfile), '-o', str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], capture_output=True, text=True)
        receipt = {'exit': res.returncode, 'stdout': res.stdout, 'stderr': res.stderr}
        (out / 'results.json').write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps(receipt))
        return res.returncode

    if args.out:
        raise SystemExit(run(args.out))
    with tempfile.TemporaryDirectory(prefix='brcmf-pcie-reset-irq-') as temp:
        raise SystemExit(run(Path(temp)))


if __name__ == '__main__':
    main()
