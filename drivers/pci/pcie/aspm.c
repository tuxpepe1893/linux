// SPDX-License-Identifier: GPL-2.0
/*
 * Enable PCIe link L0s/L1 state and Clock Power Management
 *
 * Copyright (C) 2007 Intel
 * Copyright (C) Zhang Yanmin (yanmin.zhang@intel.com)
 * Copyright (C) Shaohua Li (shaohua.li@intel.com)
 */

#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/math.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/pci_regs.h>
#include <linux/errno.h>
#include <linux/pm.h>
#include <linux/init.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/time.h>
#include <linux/workqueue.h>

#include "../pci.h"

int pci_read_ltr_state_locked(struct pci_dev *dev, u32 *val_out, bool *has_ltr)
{
	struct pci_cap_saved_state *save_state;
	int ltr, ret;
	u32 val = 0;

	*has_ltr = false;
	*val_out = 0;
	if (!pci_is_pcie(dev))
		return 0;

	save_state = pci_find_saved_ext_cap(dev, PCI_EXT_CAP_ID_LTR);
	ltr = pci_find_ext_capability(dev, PCI_EXT_CAP_ID_LTR);
	if (!save_state && !ltr)
		return 0;

	/*
	 * Preserve the last trusted LTR max-latency snapshot whenever a prior
	 * LTR latency restore failed until deferred recovery restores it.
	 * Only devices implementing the LTR extended capability require a
	 * saved latency snapshot; DEVCTL2-only failures on ports without an
	 * LTR capability do not block ordinary saves.
	 */
	if (READ_ONCE(dev->ltr_lat_restore_pending))
		return (save_state && READ_ONCE(dev->ltr_saved)) ? 0 : -EIO;

	if (!save_state) {
		pci_err(dev, "no suspend buffer for LTR; ASPM issues possible after resume\n");
		return -ENOMEM;
	}
	if (!ltr)
		return -EIO;

	/* Some broken devices only support dword access to LTR */
	ret = pcibios_err_to_errno(
		pci_read_config_dword(dev, ltr + PCI_LTR_MAX_SNOOP_LAT, &val));
	if (!ret && (PCI_POSSIBLE_ERROR(val) ||
		     PCI_POSSIBLE_ERROR((u16)val) ||
		     PCI_POSSIBLE_ERROR((u16)(val >> 16))))
		ret = -EIO;
	if (ret)
		return ret;

	*has_ltr = true;
	*val_out = val;
	return 0;
}

void pci_commit_ltr_state_locked(struct pci_dev *dev, u32 val)
{
	struct pci_cap_saved_state *save_state;

	save_state = pci_find_saved_ext_cap(dev, PCI_EXT_CAP_ID_LTR);
	if (!save_state)
		return;

	save_state->cap.data[0] = val;
	WRITE_ONCE(dev->ltr_saved, 1);
}

int pci_restore_ltr_state_locked(struct pci_dev *dev)
{
	struct pci_cap_saved_state *save_state;
	int ltr, ret;
	u32 val;

	WRITE_ONCE(dev->ltr_restored, 0);
	if (!pci_is_pcie(dev)) {
		WRITE_ONCE(dev->ltr_lat_restore_pending, 0);
		return 0;
	}

	save_state = pci_find_saved_ext_cap(dev, PCI_EXT_CAP_ID_LTR);
	ltr = pci_find_ext_capability(dev, PCI_EXT_CAP_ID_LTR);
	if (!save_state && !ltr) {
		WRITE_ONCE(dev->ltr_lat_restore_pending, 0);
		return 0;
	}
	if (!save_state || !READ_ONCE(dev->ltr_saved)) {
		WRITE_ONCE(dev->ltr_lat_restore_pending, 1);
		return -EINVAL;
	}
	if (!ltr) {
		WRITE_ONCE(dev->ltr_lat_restore_pending, 1);
		return -EIO;
	}

	/* Some broken devices only support dword access to LTR */
	val = save_state->cap.data[0];
	ret = pcibios_err_to_errno(
		pci_write_config_dword(dev, ltr + PCI_LTR_MAX_SNOOP_LAT, val));
	if (!ret) {
		WRITE_ONCE(dev->ltr_restored, 1);
		WRITE_ONCE(dev->ltr_lat_restore_pending, 0);
	} else {
		WRITE_ONCE(dev->ltr_lat_restore_pending, 1);
	}
	return ret;
}

void pci_configure_aspm_l1ss(struct pci_dev *pdev)
{
	int rc;

	pdev->l1ss = pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_L1SS);

	rc = pci_add_ext_cap_save_buffer(pdev, PCI_EXT_CAP_ID_L1SS,
					 2 * sizeof(u32));
	if (rc)
		pci_err(pdev, "unable to allocate ASPM L1SS save buffer (%pe)\n",
			ERR_PTR(rc));
}

/*
 * Atomic-safe leaf lock serializing L1SS/LNKCTL/PMCSR hardware transactions
 * and saved-state updates across CONFIG_PCIEASPM=y and CONFIG_PCIEASPM=n,
 * including callers such as pci_save_state()/pci_restore_state() that may run
 * with interrupts disabled.
 *
 * Lock order: pci_rescan_remove_lock -> pci_bus_sem -> aspm_lock ->
 *             driver lock -> aspm_l1ss_hw_lock -> pci_lock.
 */
static DEFINE_SPINLOCK(aspm_l1ss_hw_lock);

unsigned long pcie_aspm_l1ss_hw_lock_irqsave(void)
{
	unsigned long flags;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	return flags;
}

void pcie_aspm_l1ss_hw_unlock_irqrestore(unsigned long flags)
{
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}

static int pcie_l1ss_ctl_update(struct pci_dev *pdev, int offset,
				u32 clear, u32 set)
{
	u32 val;
	int ret;

	ret = pcibios_err_to_errno(pci_read_config_dword(pdev,
							 pdev->l1ss + offset,
							 &val));
	if (ret)
		return ret;
	if (PCI_POSSIBLE_ERROR(val))
		return -EIO;
	val = (val & ~clear) | set;
	return pcibios_err_to_errno(pci_write_config_dword(pdev,
							   pdev->l1ss + offset,
							   val));
}

static int pcie_l1ss_ctl1_update(struct pci_dev *pdev, u32 clear, u32 set)
{
	return pcie_l1ss_ctl_update(pdev, PCI_L1SS_CTL1, clear, set);
}

/*
 * The L1 PM substate capability is only implemented in function 0 in a
 * multi function device.
 */
static struct pci_dev *pci_function_0(struct pci_bus *linkbus)
{
	struct pci_dev *child;

	if (!linkbus)
		return NULL;

	list_for_each_entry(child, &linkbus->devices, bus_list)
		if (PCI_FUNC(child->devfn) == 0)
			return child;
	return NULL;
}

static bool pcie_aspm_ltr_pending(struct pci_dev *pdev)
{
	return pdev && (READ_ONCE(pdev->ltr_lat_restore_pending) ||
			READ_ONCE(pdev->ltr_devctl2_restore_pending));
}

static bool pcie_aspm_ltr_lat_restored(struct pci_dev *pdev)
{
	if (!pci_find_saved_ext_cap(pdev, PCI_EXT_CAP_ID_LTR) &&
	    !pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_LTR))
		return true;

	return READ_ONCE(pdev->ltr_saved) && READ_ONCE(pdev->ltr_restored) &&
	       !READ_ONCE(pdev->ltr_lat_restore_pending);
}

#ifdef CONFIG_PCIEASPM
static bool pcie_aspm_partner_ltr_ok(struct pci_dev *pdev)
{
	if (!pdev)
		return false;
	if (pcie_aspm_ltr_pending(pdev))
		return false;
	if (READ_ONCE(pdev->ltr_restore_failed))
		return READ_ONCE(pdev->devctl2_saved) &&
		       READ_ONCE(pdev->devctl2_restored) &&
		       pcie_aspm_ltr_lat_restored(pdev);
	return true;
}
#endif

static bool pcie_aspm_port_suppressed_locked(struct pci_dev *parent);
static int pcie_reconfigure_bridge_ltr_locked(struct pci_dev *bridge, bool deferred);

static int pcie_aspm_retry_ltr_restore_locked(struct pci_dev *dev)
{
	struct pci_cap_saved_state *save_state;
	u16 *cap, cur = 0;
	int ret = 0;

	if (!pcie_aspm_ltr_pending(dev))
		return 0;

	if (READ_ONCE(dev->ltr_lat_restore_pending)) {
		ret = pci_restore_ltr_state_locked(dev);
		if (ret)
			return ret;
	}

	if (READ_ONCE(dev->ltr_devctl2_restore_pending)) {
		save_state = pci_find_saved_cap(dev, PCI_CAP_ID_EXP);
		if (!save_state || !READ_ONCE(dev->devctl2_saved)) {
			WRITE_ONCE(dev->ltr_devctl2_restore_pending, 0);
			return -EINVAL;
		}
		cap = (u16 *)&save_state->cap.data[0];
		if ((cap[4] & PCI_EXP_DEVCTL2_LTR_EN) &&
		    !pcie_aspm_upstream_ltr_ready_locked(dev)) {
			/*
			 * Link-down can clear LTR_EN on a bridge whose own
			 * config was never restored. Retry the native upstream
			 * enable before unmasking the downstream function.
			 */
			ret = pcie_reconfigure_bridge_ltr_locked(pci_upstream_bridge(dev),
								 true);
			if (ret || !pcie_aspm_upstream_ltr_ready_locked(dev)) {
				WRITE_ONCE(dev->devctl2_restored, 0);
				return ret ?: -EAGAIN;
			}
		}
		ret = pcibios_err_to_errno(
			pcie_capability_write_word(dev, PCI_EXP_DEVCTL2,
						   cap[4]));
		if (!ret) {
			ret = pcibios_err_to_errno(
				pcie_capability_read_word(dev, PCI_EXP_DEVCTL2,
							  &cur));
			if (!ret &&
			    (PCI_POSSIBLE_ERROR(cur) ||
			     ((cur & PCI_EXP_DEVCTL2_LTR_EN) !=
			      (cap[4] & PCI_EXP_DEVCTL2_LTR_EN))))
				ret = -EIO;
		}
		if (ret) {
			WRITE_ONCE(dev->devctl2_restored, 0);
			return ret;
		}
		WRITE_ONCE(dev->ltr_devctl2_restore_pending, 0);
		WRITE_ONCE(dev->devctl2_restored, 1);
	}
	if (!pcie_aspm_ltr_pending(dev) && pcie_aspm_ltr_lat_restored(dev) &&
	    (!READ_ONCE(dev->devctl2_saved) ||
	     READ_ONCE(dev->devctl2_restored)))
		WRITE_ONCE(dev->ltr_restore_failed, 0);
	return 0;
}

static int pci_update_aspm_saved_state_val(struct pci_dev *dev, u16 lnkctl)
{
	struct pci_cap_saved_state *save_state;
	u16 mask = PCI_EXP_LNKCTL_ASPMC | PCI_EXP_LNKCTL_CLKREQ_EN;
	u16 *cap;

	save_state = pci_find_saved_cap(dev, PCI_CAP_ID_EXP);
	if (!save_state)
		return 0;

	if (PCI_POSSIBLE_ERROR(lnkctl))
		return -EIO;

	/*
	 * Merge only ASPM and CLKREQ bits into saved LNKCTL so unrelated
	 * control bits (e.g. CCC, RCB, ExtSynch) in the snapshot are never
	 * clobbered by a transient or reset-default read.
	 * Depends on pci_save_pcie_state(): cap[1] is LNKCTL.
	 */
	cap = (u16 *)&save_state->cap.data[0];
	cap[1] = (cap[1] & ~mask) | (lnkctl & mask);
	return 0;
}

#define PCIE_ASPM_SNAP_STACK_MAX	8

struct pcie_aspm_lnkctl_stage {
	struct pci_dev *dev;
	u16 lnkctl;
};

static int pcie_aspm_snapshot_bus_locked(struct pci_dev *parent,
					 struct pci_dev *canon_child,
					 bool save_l1ss)
{
	struct pcie_aspm_lnkctl_stage stack_buf[PCIE_ASPM_SNAP_STACK_MAX];
	struct pcie_aspm_lnkctl_stage *stage = stack_buf;
	struct pcie_aspm_lnkctl_stage *heap_buf = NULL;
	struct pci_dev *fn;
	u32 l1ss_vals[4] = { 0 };
	bool has_l1ss = false;
	bool has_parent_exp = false;
	u16 plnkctl = 0;
	unsigned int nfn = 0, idx = 0, i;
	int ret = 0;

	if (!parent)
		return 0;

	if (save_l1ss && canon_child) {
		ret = pci_read_aspm_l1ss_state_locked(canon_child, l1ss_vals,
						      &has_l1ss);
		if (ret)
			return ret;
	}

	if (pci_find_saved_cap(parent, PCI_CAP_ID_EXP)) {
		ret = pcibios_err_to_errno(
			pcie_capability_read_word(parent, PCI_EXP_LNKCTL,
						  &plnkctl));
		if (!ret && PCI_POSSIBLE_ERROR(plnkctl))
			ret = -EIO;
		if (ret)
			return ret;
		has_parent_exp = true;
	}

	if (parent->subordinate) {
		list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
			if (pci_find_saved_cap(fn, PCI_CAP_ID_EXP))
				nfn++;
		}
		if (nfn > PCIE_ASPM_SNAP_STACK_MAX) {
			heap_buf = kmalloc_array(nfn, sizeof(*heap_buf),
						 GFP_ATOMIC);
			if (!heap_buf)
				return -ENOMEM;
			stage = heap_buf;
		}
		list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
			u16 val = 0;

			if (!pci_find_saved_cap(fn, PCI_CAP_ID_EXP))
				continue;
			ret = pcibios_err_to_errno(
				pcie_capability_read_word(fn, PCI_EXP_LNKCTL,
							  &val));
			if (!ret && PCI_POSSIBLE_ERROR(val))
				ret = -EIO;
			if (ret) {
				kfree(heap_buf);
				return ret;
			}
			stage[idx].dev = fn;
			stage[idx].lnkctl = val;
			idx++;
		}
	}

	/* Commit the aggregate snapshot only after every read succeeded. */
	if (has_l1ss)
		pci_commit_aspm_l1ss_state_vals_locked(canon_child, l1ss_vals);
	if (has_parent_exp)
		pci_update_aspm_saved_state_val(parent, plnkctl);
	for (i = 0; i < idx; i++)
		pci_update_aspm_saved_state_val(stage[i].dev, stage[i].lnkctl);

	kfree(heap_buf);
	return 0;
}

#define PCIE_ASPM_RETRY_DELAY	(HZ / 10)
#define PCIE_ASPM_MAX_RETRIES	8

static void pcie_aspm_queue_work(struct pci_dev *pdev, unsigned long delay)
{
	pci_dev_get(pdev);
	if (!queue_delayed_work(system_freezable_wq, &pdev->aspm_pm_work,
				delay))
		pci_dev_put(pdev);
}

static int pcie_lnkctl_clear_and_set_word(struct pci_dev *pdev,
					  u16 clear, u16 set,
					  u16 *programmed_out)
{
	unsigned long flags;
	u16 val = 0;
	int ret;

	spin_lock_irqsave(&pdev->pcie_cap_lock, flags);
	ret = pcibios_err_to_errno(pcie_capability_read_word(pdev,
							     PCI_EXP_LNKCTL,
							     &val));
	if (!ret && PCI_POSSIBLE_ERROR(val))
		ret = -EIO;
	if (!ret) {
		val = (val & ~clear) | set;
		ret = pcibios_err_to_errno(pcie_capability_write_word(pdev,
								      PCI_EXP_LNKCTL,
								      val));
	}
	spin_unlock_irqrestore(&pdev->pcie_cap_lock, flags);

	if (!ret && programmed_out)
		*programmed_out = val;
	return ret;
}

static void pcie_aspm_suppress_bus_hw_locked(struct pci_dev *parent,
					     struct pci_dev *canon_child,
					     bool clear_l1ss)
{
	struct pci_dev *fn;
	bool all_children_cleared = true;

	if (!parent)
		return;

	if (parent->subordinate) {
		list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
			if (pcie_lnkctl_clear_and_set_word(fn,
							   PCI_EXP_LNKCTL_ASPMC,
							   0, NULL))
				all_children_cleared = false;
		}
	}
	if (all_children_cleared &&
	    !pcie_lnkctl_clear_and_set_word(parent, PCI_EXP_LNKCTL_ASPMC,
					    0, NULL) &&
	    clear_l1ss && parent->l1ss && canon_child && canon_child->l1ss) {
		if (!pcie_l1ss_ctl1_update(canon_child,
					   PCI_L1SS_CTL1_L1SS_MASK, 0))
			pcie_l1ss_ctl1_update(parent,
					      PCI_L1SS_CTL1_L1SS_MASK, 0);
	}
}

static bool pcie_aspm_l1_2_ltr_ready(struct pci_dev *parent,
				     struct pci_dev *pdev,
				     u16 *pdevctl2_out, int *pret_out,
				     u16 *cdevctl2_out, int *cret_out)
{
	u16 cdevctl2 = 0, pdevctl2 = 0;
	int cret, pret;

	cret = pcie_capability_read_word(pdev, PCI_EXP_DEVCTL2, &cdevctl2);
	pret = pcie_capability_read_word(parent, PCI_EXP_DEVCTL2, &pdevctl2);
	if (cdevctl2_out)
		*cdevctl2_out = cdevctl2;
	if (cret_out)
		*cret_out = cret;
	if (pdevctl2_out)
		*pdevctl2_out = pdevctl2;
	if (pret_out)
		*pret_out = pret;

	if (cret || pret ||
	    PCI_POSSIBLE_ERROR(cdevctl2) || PCI_POSSIBLE_ERROR(pdevctl2) ||
	    pcie_aspm_ltr_pending(parent) || pcie_aspm_ltr_pending(pdev) ||
	    !pcie_aspm_upstream_ltr_ready_locked(parent))
		return false;

	return (cdevctl2 & PCI_EXP_DEVCTL2_LTR_EN) &&
	       (pdevctl2 & PCI_EXP_DEVCTL2_LTR_EN);
}

bool pci_l1ss_ltr_ready(struct pci_dev *parent, struct pci_dev *pdev)
{
	if (!parent || !pdev ||
	    pcie_aspm_ltr_pending(parent) || pcie_aspm_ltr_pending(pdev))
		return false;

	return pcie_aspm_l1_2_ltr_ready(parent, pdev, NULL, NULL, NULL, NULL);
}
EXPORT_SYMBOL_GPL(pci_l1ss_ltr_ready);

static void pcie_aspm_request_unmanaged_restore_locked(struct pci_dev *parent,
						       struct pci_dev *pdev)
{
	bool already_pending;

	if (!parent || (!pcie_aspm_ltr_pending(parent) &&
			(!pdev || (!pcie_aspm_ltr_pending(pdev) &&
				   (!parent->l1ss || !pdev->l1ss)))))
		return;
	if (pcie_aspm_port_suppressed_locked(parent) ||
	    pci_channel_offline(parent) ||
	    (pdev && pci_channel_offline(pdev)))
		return;

	already_pending = READ_ONCE(parent->l1ss_unmanaged_restore_pending);
	WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 1);
	if (parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
	} else if (!already_pending) {
		/* Pair with smp_mb() in pcie_aspm_pm_state_change_deferred(). */
		smp_mb();
		if (READ_ONCE(parent->current_state) == PCI_D0 &&
		    (!pdev || READ_ONCE(pdev->current_state) == PCI_D0)) {
			WRITE_ONCE(parent->aspm_retry_count, 0);
			pcie_aspm_queue_work(parent, 0);
		}
	}
}

#ifdef CONFIG_PCIEASPM
static DEFINE_MUTEX(aspm_lock);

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
#else
static inline bool pcie_aspm_link_managed(struct pci_dev *parent,
					  struct pci_dev *pdev)
{
	return false;
}
static inline void pcie_aspm_restore_l1ss_mask(struct pci_dev *parent,
					       struct pci_dev *pdev,
					       u32 *pl_ctl1, u32 *cl_ctl1) { }
static inline bool pcie_aspm_restore_l1_2_update(struct pci_dev *parent,
						 struct pci_dev *pdev,
						 bool ltr_failed,
						 bool timing_failed)
{
	return false;
}
static inline void pcie_aspm_restore_l1ss_sync(struct pci_dev *parent,
					       struct pci_dev *pdev,
					       u32 pl_ctl1, u32 cl_ctl1,
					       bool force_resync,
					       bool invalidate_hw) { }
#endif

static int pci_read_aspm_l1ss_raw_locked(struct pci_dev *pdev, u32 vals[4],
					 bool *has_l1ss)
{
	struct pci_dev *parent = pdev->bus ? pdev->bus->self : NULL;
	struct pci_cap_saved_state *cl_save_state, *pl_save_state;
	int ret;

	*has_l1ss = false;
	if (pcie_downstream_port(pdev) || !parent)
		return 0;

	if (!pdev->l1ss || !parent->l1ss)
		return 0;

	cl_save_state = pci_find_saved_ext_cap(pdev, PCI_EXT_CAP_ID_L1SS);
	pl_save_state = pci_find_saved_ext_cap(parent, PCI_EXT_CAP_ID_L1SS);
	if (!cl_save_state || !pl_save_state)
		return -ENOMEM;

	/*
	 * Validate all four reads before committing so an inaccessible D3cold
	 * or failing link cannot overwrite valid timing with 0xffffffff.
	 */
	ret = pcibios_err_to_errno(
		pci_read_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL2,
				      &vals[0]));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL1,
					      &vals[1]));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(parent,
					      parent->l1ss + PCI_L1SS_CTL2,
					      &vals[2]));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(parent,
					      parent->l1ss + PCI_L1SS_CTL1,
					      &vals[3]));
	if (!ret && (PCI_POSSIBLE_ERROR(vals[0]) ||
		     PCI_POSSIBLE_ERROR(vals[1]) ||
		     PCI_POSSIBLE_ERROR(vals[2]) ||
		     PCI_POSSIBLE_ERROR(vals[3])))
		ret = -EIO;
	if (ret)
		return ret;

	*has_l1ss = true;
	return 0;
}

void pci_commit_aspm_l1ss_state_vals_locked(struct pci_dev *pdev,
					    const u32 vals[4])
{
	struct pci_dev *parent = pdev->bus ? pdev->bus->self : NULL;
	struct pci_cap_saved_state *cl_save_state, *pl_save_state;
	u32 *cap;

	if (pcie_downstream_port(pdev) || !parent || !pdev->l1ss || !parent->l1ss)
		return;

	cl_save_state = pci_find_saved_ext_cap(pdev, PCI_EXT_CAP_ID_L1SS);
	pl_save_state = pci_find_saved_ext_cap(parent, PCI_EXT_CAP_ID_L1SS);
	if (!cl_save_state || !pl_save_state)
		return;

	cap = &cl_save_state->cap.data[0];
	*cap++ = vals[0];
	*cap = vals[1];

	cap = &pl_save_state->cap.data[0];
	*cap++ = vals[2];
	*cap = vals[3];

	WRITE_ONCE(pdev->l1ss_timing_saved, 1);
	WRITE_ONCE(parent->l1ss_timing_saved, 1);
}

int pci_read_aspm_l1ss_state_locked(struct pci_dev *pdev, u32 vals[4],
				    bool *has_l1ss)
{
	struct pci_dev *parent = pdev->bus ? pdev->bus->self : NULL;

	*has_l1ss = false;
	if (pcie_downstream_port(pdev) || !parent)
		return 0;

	if (!pdev->l1ss || !parent->l1ss)
		return 0;

	/*
	 * Preserve the last known-good timing snapshot whenever a prior L1SS
	 * timing restore failed until both partners complete recovery. If no
	 * valid initial timing snapshot exists yet, report an error so callers
	 * do not proceed into a destructive reset or suspend.
	 */
	if (READ_ONCE(pdev->l1ss_timing_failed) ||
	    READ_ONCE(parent->l1ss_timing_failed))
		return (READ_ONCE(pdev->l1ss_timing_saved) &&
			READ_ONCE(parent->l1ss_timing_saved)) ? 0 : -EIO;

	return pci_read_aspm_l1ss_raw_locked(pdev, vals, has_l1ss);
}

#ifdef CONFIG_PCIEASPM
static int pci_commit_aspm_l1ss_state_locked(struct pci_dev *pdev)
{
	u32 vals[4] = { 0 };
	bool has_l1ss = false;
	int ret;

	ret = pci_read_aspm_l1ss_raw_locked(pdev, vals, &has_l1ss);
	if (!ret && has_l1ss)
		pci_commit_aspm_l1ss_state_vals_locked(pdev, vals);
	return ret;
}

static int pci_commit_aspm_l1ss_disabled_locked(struct pci_dev *pdev)
{
	u32 vals[4] = { 0 };
	bool has_l1ss = false;
	int ret;

	ret = pci_read_aspm_l1ss_raw_locked(pdev, vals, &has_l1ss);
	if (ret)
		return ret;
	if (!has_l1ss)
		return -ENODEV;
	if ((vals[1] | vals[3]) & PCI_L1SS_CTL1_L1SS_MASK)
		return -EIO;

	pci_commit_aspm_l1ss_state_vals_locked(pdev, vals);
	return 0;
}
#endif

int pci_save_aspm_l1ss_state_locked(struct pci_dev *pdev)
{
	u32 vals[4] = { 0 };
	bool has_l1ss = false;
	int ret;

	ret = pci_read_aspm_l1ss_state_locked(pdev, vals, &has_l1ss);
	if (!ret && has_l1ss)
		pci_commit_aspm_l1ss_state_vals_locked(pdev, vals);
	return ret;
}

void pci_save_aspm_l1ss_state(struct pci_dev *pdev)
{
	struct pci_dev *parent = pdev->bus->self;
	unsigned long flags;

	if (pcie_downstream_port(pdev) || !parent || !pdev->l1ss || !parent->l1ss)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	pci_save_aspm_l1ss_state_locked(pdev);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}
EXPORT_SYMBOL_GPL(pci_save_aspm_l1ss_state);

void pci_restore_aspm_l1ss_state_locked(struct pci_dev *pdev)
{
	struct pci_cap_saved_state *pl_save_state, *cl_save_state;
	struct pci_dev *parent = pdev->bus->self;
	u32 *cap, pl_ctl1, pl_ctl2, pl_l1_2_enable;
	u32 cl_ctl1, cl_ctl2, cl_l1_2_enable;
	u16 clnkctl = 0, plnkctl = 0;
	u16 cdevctl2 = 0, pdevctl2 = 0;
	int cret = 0, pret = 0;
	int l1ss_err = 0;
	bool clnkctl_valid = false;
	bool plnkctl_valid = false;
	bool child_lnkctl_disabled = false;
	bool parent_lnkctl_disabled = false;
	bool child_aspm_cleared = false;
	bool child_l1_masked = false;
	bool had_timing_failed, ltr_ready, ltr_lat_ok, ltr_restore_failed;
	bool l1_2_recovered, l1_2_suppressed = false;

	/*
	 * In case BIOS enabled L1.2 when resuming, we need to disable it first
	 * on the downstream component before the upstream. So, don't attempt to
	 * restore either until we are at the downstream component.
	 */
	if (pcie_downstream_port(pdev) || !parent)
		return;

	if (!pdev->l1ss || !parent->l1ss)
		return;

	had_timing_failed = READ_ONCE(pdev->l1ss_timing_failed) ||
			    READ_ONCE(parent->l1ss_timing_failed);

	cl_save_state = pci_find_saved_ext_cap(pdev, PCI_EXT_CAP_ID_L1SS);
	pl_save_state = pci_find_saved_ext_cap(parent, PCI_EXT_CAP_ID_L1SS);
	if (!cl_save_state || !pl_save_state)
		return;

	if (!READ_ONCE(pdev->l1ss_timing_saved) ||
	    !READ_ONCE(parent->l1ss_timing_saved)) {
		l1ss_err = -EINVAL;
		goto fail_l1ss;
	}

	cap = &cl_save_state->cap.data[0];
	cl_ctl2 = *cap++;
	cl_ctl1 = *cap;
	cap = &pl_save_state->cap.data[0];
	pl_ctl2 = *cap++;
	pl_ctl1 = *cap;

	pcie_aspm_restore_l1ss_mask(parent, pdev, &pl_ctl1, &cl_ctl1);

	/*
	 * ASPM L1.2 requires LTR max-latency and DEVCTL2 (with LTR_EN) to be
	 * validly saved and restored on the endpoint and LTR_EN active on both
	 * link partners (PCIe r6.0, secs 5.5.4, 6.18). Suppress ASPM L1.2 on
	 * both ends on failure while preserving PCI-PM L1.1/L1.2 and ASPM L1.1.
	 */
	ltr_ready = pcie_aspm_l1_2_ltr_ready(parent, pdev, &pdevctl2, &pret,
					     &cdevctl2, &cret);
	ltr_lat_ok = pcie_aspm_ltr_lat_restored(pdev);
	ltr_restore_failed = !READ_ONCE(pdev->devctl2_saved) ||
			     !READ_ONCE(pdev->devctl2_restored) ||
			     pcie_aspm_ltr_pending(parent) ||
			     pcie_aspm_ltr_pending(pdev) ||
			     !ltr_lat_ok || !ltr_ready;
	if (!READ_ONCE(pdev->devctl2_saved) ||
	    !READ_ONCE(pdev->devctl2_restored) ||
	    pcie_aspm_ltr_pending(pdev) || !ltr_lat_ok)
		WRITE_ONCE(pdev->ltr_restore_failed, 1);
	else if (ltr_ready && !pcie_aspm_ltr_pending(parent))
		WRITE_ONCE(pdev->ltr_restore_failed, 0);
	if (((pl_ctl1 | cl_ctl1) & PCI_L1SS_CTL1_ASPM_L1_2) &&
	    ltr_restore_failed) {
		pci_warn(pdev,
			 "suppressing ASPM L1.2 restore: LTR not ready (saved=%u restored=%u lat=%u dev=%#06x/%d parent=%#06x/%d)\n",
			 READ_ONCE(pdev->devctl2_saved),
			 READ_ONCE(pdev->devctl2_restored),
			 ltr_lat_ok, cdevctl2, cret, pdevctl2, pret);
		pl_ctl1 &= ~PCI_L1SS_CTL1_ASPM_L1_2;
		cl_ctl1 &= ~PCI_L1SS_CTL1_ASPM_L1_2;
		l1_2_suppressed = true;
	}

	/* Make sure L0s/L1 are disabled before updating L1SS config */
	if (pcie_capability_read_word(pdev, PCI_EXP_LNKCTL, &clnkctl) ||
	    PCI_POSSIBLE_ERROR(clnkctl)) {
		l1ss_err = -EIO;
		goto fail_l1ss;
	}
	clnkctl_valid = true;
	if (pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &plnkctl) ||
	    PCI_POSSIBLE_ERROR(plnkctl)) {
		l1ss_err = -EIO;
		goto fail_l1ss;
	}
	plnkctl_valid = true;

	/*
	 * On a multifunction endpoint, atomic restore cannot enumerate sibling
	 * functions without pci_bus_sem. If the upstream port still has ASPM
	 * enabled (e.g. a sibling function holds L1 during a runtime reset of
	 * function 0), do not disable parent L1 ahead of siblings; suppress
	 * this function's ASPM/L1SS (only touching CTL1 after LNKCTL disable
	 * succeeds) and defer link-wide recovery to aspm_pm_work under
	 * pci_bus_sem (via managed ASPM or the policy-independent unmanaged
	 * multifunction restorer).
	 */
	if (pdev->multifunction && FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl)) {
		bool child_disabled = !FIELD_GET(PCI_EXP_LNKCTL_ASPMC, clnkctl);

		if (!child_disabled &&
		    !pcie_capability_write_word(pdev, PCI_EXP_LNKCTL,
						clnkctl & ~PCI_EXP_LNKCTL_ASPMC))
			child_disabled = true;
		if (child_disabled)
			pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0);
		WRITE_ONCE(pdev->l1ss_timing_failed, 1);
		WRITE_ONCE(parent->l1ss_timing_failed, 1);
		WRITE_ONCE(pdev->l1ss_restore_failed, 1);
		WRITE_ONCE(parent->l1ss_restore_failed, 1);
		if (pcie_aspm_link_managed(parent, pdev)) {
			pcie_aspm_restore_l1_2_update(parent, pdev,
						      ltr_restore_failed, true);
			pcie_aspm_restore_l1ss_sync(parent, pdev, 0, 0,
						    true, true);
		} else {
			pcie_aspm_request_unmanaged_restore_locked(parent, pdev);
		}
		return;
	}

	if (FIELD_GET(PCI_EXP_LNKCTL_ASPMC, clnkctl) ||
	    FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl)) {
		if (pcie_capability_write_word(pdev, PCI_EXP_LNKCTL,
					       clnkctl & ~PCI_EXP_LNKCTL_ASPMC)) {
			l1ss_err = -EIO;
			goto fail_l1ss;
		}
		child_lnkctl_disabled = true;
		if (FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl)) {
			if (pcie_capability_write_word(parent, PCI_EXP_LNKCTL,
						       plnkctl & ~PCI_EXP_LNKCTL_ASPMC)) {
				l1ss_err = -EIO;
				goto fail_l1ss;
			}
			parent_lnkctl_disabled = true;
		}
	}

	/*
	 * Disable L1SS enables on this downstream endpoint device first,
	 * followed by the upstream port before touching timing fields.
	 */
	l1ss_err = pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (l1ss_err)
		goto fail_l1ss;
	l1ss_err = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (l1ss_err)
		goto fail_l1ss;

	/*
	 * In addition, Common_Mode_Restore_Time and LTR_L1.2_THRESHOLD
	 * in PCI_L1SS_CTL1 must be programmed *before* setting the L1.2
	 * enable bits, even though they're all in PCI_L1SS_CTL1.
	 */
	pl_l1_2_enable = pl_ctl1 & PCI_L1SS_CTL1_L1_2_MASK;
	pl_ctl1 &= ~PCI_L1SS_CTL1_L1_2_MASK;
	cl_l1_2_enable = cl_ctl1 & PCI_L1SS_CTL1_L1_2_MASK;
	cl_ctl1 &= ~PCI_L1SS_CTL1_L1_2_MASK;

	/* Write back without L1.2 enables first (above we cleared enables) */
	l1ss_err = pcibios_err_to_errno(
		pci_write_config_dword(parent, parent->l1ss + PCI_L1SS_CTL2,
				       pl_ctl2));
	if (l1ss_err)
		goto fail_l1ss;
	l1ss_err = pcibios_err_to_errno(
		pci_write_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL2,
				       cl_ctl2));
	if (l1ss_err)
		goto fail_l1ss;
	l1ss_err = pcibios_err_to_errno(
		pci_write_config_dword(parent, parent->l1ss + PCI_L1SS_CTL1,
				       pl_ctl1));
	if (l1ss_err)
		goto fail_l1ss;
	l1ss_err = pcibios_err_to_errno(
		pci_write_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL1,
				       cl_ctl1));
	if (l1ss_err)
		goto fail_l1ss;

	/* Then write back the enables only after timing programming succeeded */
	if (pl_l1_2_enable || cl_l1_2_enable) {
		l1ss_err = pcibios_err_to_errno(
			pci_write_config_dword(parent,
					       parent->l1ss + PCI_L1SS_CTL1,
					       pl_ctl1 | pl_l1_2_enable));
		if (l1ss_err)
			goto fail_l1ss;
		l1ss_err = pcibios_err_to_errno(
			pci_write_config_dword(pdev,
					       pdev->l1ss + PCI_L1SS_CTL1,
					       cl_ctl1 | cl_l1_2_enable));
		if (l1ss_err)
			goto fail_l1ss;
	}

	/* Restore parent L0s/L1 before child and check both writes. */
	if (parent_lnkctl_disabled &&
	    pcie_capability_write_word(parent, PCI_EXP_LNKCTL, plnkctl)) {
		l1ss_err = -EIO;
		goto fail_l1ss;
	}
	if (child_lnkctl_disabled) {
		u16 restore_clnkctl = clnkctl;

		if ((restore_clnkctl & PCI_EXP_LNKCTL_ASPM_L1) &&
		    !(plnkctl & PCI_EXP_LNKCTL_ASPM_L1)) {
			restore_clnkctl &= ~PCI_EXP_LNKCTL_ASPM_L1;
			child_l1_masked = true;
		}
		if (pcie_capability_write_word(pdev, PCI_EXP_LNKCTL,
					       restore_clnkctl)) {
			l1ss_err = -EIO;
			goto fail_l1ss;
		}
	}

	/*
	 * Clear timing-failure state only after both partners' timing, enable,
	 * and LNKCTL programming succeeded, and clear L1.2 suppression only
	 * when DEVCTL2/LTR verification also succeeded.
	 */
	WRITE_ONCE(pdev->l1ss_timing_failed, 0);
	WRITE_ONCE(parent->l1ss_timing_failed, 0);
	WRITE_ONCE(pdev->l1ss_restore_failed, ltr_restore_failed ? 1 : 0);
	WRITE_ONCE(parent->l1ss_restore_failed, ltr_restore_failed ? 1 : 0);
	l1_2_recovered = pcie_aspm_restore_l1_2_update(parent, pdev,
						       ltr_restore_failed,
						       false);

	if (pcie_aspm_link_managed(parent, pdev)) {
		pcie_aspm_restore_l1ss_sync(parent, pdev,
					    pl_ctl1 | pl_l1_2_enable,
					    cl_ctl1 | cl_l1_2_enable,
					    l1_2_recovered ||
					    had_timing_failed ||
					    ltr_restore_failed ||
					    child_l1_masked,
					    false);
	} else if (l1_2_suppressed || pcie_aspm_ltr_pending(parent) ||
		   pcie_aspm_ltr_pending(pdev) || child_l1_masked) {
		pcie_aspm_request_unmanaged_restore_locked(parent, pdev);
	}
	return;

fail_l1ss:
	pci_warn(pdev, "L1SS restore failed (%d); suppressing ASPM/L1SS\n",
		 l1ss_err);
	/* Keep both ends symmetrically disabled (child-first) on partial failure. */
	if (!clnkctl_valid &&
	    !pcie_capability_read_word(pdev, PCI_EXP_LNKCTL, &clnkctl) &&
	    !PCI_POSSIBLE_ERROR(clnkctl))
		clnkctl_valid = true;
	if (!plnkctl_valid &&
	    !pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &plnkctl) &&
	    !PCI_POSSIBLE_ERROR(plnkctl))
		plnkctl_valid = true;
	if (clnkctl_valid) {
		if (!child_lnkctl_disabled &&
		    !FIELD_GET(PCI_EXP_LNKCTL_ASPMC, clnkctl))
			child_aspm_cleared = true;
		else if (!pcie_capability_write_word(pdev, PCI_EXP_LNKCTL,
						     clnkctl & ~PCI_EXP_LNKCTL_ASPMC))
			child_aspm_cleared = true;
	}
	/*
	 * On multifunction devices where parent ASPM was not disabled by us,
	 * leave parent LNKCTL/L1SS untouched so live sibling functions are not
	 * exposed to an out-of-order upstream disable; defer link recovery.
	 */
	if (child_aspm_cleared && plnkctl_valid &&
	    (!pdev->multifunction || parent_lnkctl_disabled) &&
	    (parent_lnkctl_disabled || FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl)))
		pcie_capability_write_word(parent, PCI_EXP_LNKCTL,
					   plnkctl & ~PCI_EXP_LNKCTL_ASPMC);
	if (child_aspm_cleared &&
	    !pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0) &&
	    (!pdev->multifunction || parent_lnkctl_disabled ||
	     (plnkctl_valid && !FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl))))
		pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);

	WRITE_ONCE(pdev->l1ss_timing_failed, 1);
	WRITE_ONCE(parent->l1ss_timing_failed, 1);
	WRITE_ONCE(pdev->l1ss_restore_failed, 1);
	WRITE_ONCE(parent->l1ss_restore_failed, 1);
	if (pcie_aspm_link_managed(parent, pdev)) {
		pcie_aspm_restore_l1_2_update(parent, pdev, true, true);
		pcie_aspm_restore_l1ss_sync(parent, pdev, 0, 0, true, true);
	} else {
		pcie_aspm_request_unmanaged_restore_locked(parent, pdev);
	}
}

void pci_restore_aspm_l1ss_state(struct pci_dev *pdev)
{
	struct pci_dev *parent = pdev->bus->self;
	unsigned long flags;

	if (pcie_downstream_port(pdev) || !parent || !pdev->l1ss || !parent->l1ss)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	pci_restore_aspm_l1ss_state_locked(pdev);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}

#ifdef CONFIG_PCIEASPM

#ifdef MODULE_PARAM_PREFIX
#undef MODULE_PARAM_PREFIX
#endif
#define MODULE_PARAM_PREFIX "pcie_aspm."

/* Note: these are not register definitions */
#define PCIE_LINK_STATE_L0S_UP	BIT(0)	/* Upstream direction L0s state */
#define PCIE_LINK_STATE_L0S_DW	BIT(1)	/* Downstream direction L0s state */
static_assert(PCIE_LINK_STATE_L0S == (PCIE_LINK_STATE_L0S_UP | PCIE_LINK_STATE_L0S_DW));

#define PCIE_LINK_STATE_L1_SS_PCIPM	(PCIE_LINK_STATE_L1_1_PCIPM |\
					 PCIE_LINK_STATE_L1_2_PCIPM)
#define PCIE_LINK_STATE_L1_2_MASK	(PCIE_LINK_STATE_L1_2 |\
					 PCIE_LINK_STATE_L1_2_PCIPM)
#define PCIE_LINK_STATE_L1SS		(PCIE_LINK_STATE_L1_1 |\
					 PCIE_LINK_STATE_L1_1_PCIPM |\
					 PCIE_LINK_STATE_L1_2_MASK)

struct pcie_link_state {
	struct pci_dev *pdev;		/* Upstream component of the Link */
	struct pci_dev *downstream;	/* Downstream component, function 0 */
	struct pcie_link_state *root;	/* pointer to the root port link */
	struct pcie_link_state *parent;	/* pointer to the parent Link state */
	struct list_head sibling;	/* node in link_list */

	/* ASPM state */
	u32 aspm_support:7;		/* Supported ASPM state */
	u32 aspm_enabled:7;		/* Enabled ASPM state */
	u32 aspm_capable:7;		/* Capable ASPM state with latency */
	u32 aspm_default:7;		/* Default ASPM state by BIOS or
					   override */
	u32 aspm_disable:7;		/* Disabled ASPM state */

	/* Clock PM state */
	u32 clkpm_capable:1;		/* Clock PM capable? */
	u32 clkpm_enabled:1;		/* Current Clock PM state */
	u32 clkpm_default:1;		/* Default Clock PM state by BIOS */
	u32 clkpm_disable:1;		/* Clock PM disabled */

	/*
	 * Separate bytes outside the aspm_lock bitfield word so atomic restore
	 * under aspm_l1ss_hw_lock never shares RMW storage with aspm_capable.
	 */
	u32 l1ss_cap_parent;		/* Cached parent L1SS capabilities */
	u32 l1ss_cap_child;		/* Cached child L1SS capabilities */
	u8 l1ss_caps_valid;		/* Cached L1SS capabilities are valid */
	u8 aspm_sleep_disable;		/* Temporarily disabled during sleep */
	u8 aspm_hw_l1ss;		/* Policy-programmed L1SS shadow */
	u8 aspm_l1_2_restore_failed;	/* Last restore failed DEVCTL2/LTR check */
	u8 aspm_l1_2_ltr_pending;	/* Timing recovered while DEVCTL2/LTR unresolved */
	u8 aspm_l1ss_timing_failed;	/* Last restore left L1SS timing incomplete */
	u8 aspm_l1ss_cleanup_pending;	/* DT aspm-no-l1ss hardware teardown pending */
	u8 clkpm_resync;		/* Hardware Clock PM needs reconciliation */
};

static bool aspm_disabled, aspm_force;
static bool aspm_support_enabled = true;
static LIST_HEAD(link_list);

static bool pcie_aspm_link_managed(struct pci_dev *parent, struct pci_dev *pdev)
{
	return !aspm_disabled && parent->link_state &&
	       parent->link_state->downstream == pdev;
}

static void pcie_aspm_schedule_retry_locked(struct pci_dev *parent,
					    struct pcie_link_state *link)
{
	if (aspm_disabled || !parent || !link || parent->l1ss_reset_count ||
	    pcie_aspm_port_suppressed_locked(parent))
		return;
	if (pci_channel_offline(parent) ||
	    (link->downstream && pci_channel_offline(link->downstream)))
		return;
	if (READ_ONCE(link->aspm_sleep_disable) &
	    (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))
		return;

	WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
	if (READ_ONCE(parent->current_state) != PCI_D0)
		return;
	if (link->downstream &&
	    READ_ONCE(link->downstream->current_state) != PCI_D0)
		return;
	if (READ_ONCE(parent->aspm_retry_count) >= PCIE_ASPM_MAX_RETRIES)
		return;

	WRITE_ONCE(parent->aspm_retry_count,
		   READ_ONCE(parent->aspm_retry_count) + 1);
	pcie_aspm_queue_work(parent, PCIE_ASPM_RETRY_DELAY);
}

#define POLICY_DEFAULT 0	/* BIOS default setting */
#define POLICY_PERFORMANCE 1	/* high performance */
#define POLICY_POWERSAVE 2	/* high power saving */
#define POLICY_POWER_SUPERSAVE 3 /* possibly even more power saving */

#ifdef CONFIG_PCIEASPM_PERFORMANCE
static int aspm_policy = POLICY_PERFORMANCE;
#elif defined CONFIG_PCIEASPM_POWERSAVE
static int aspm_policy = POLICY_POWERSAVE;
#elif defined CONFIG_PCIEASPM_POWER_SUPERSAVE
static int aspm_policy = POLICY_POWER_SUPERSAVE;
#else
static int aspm_policy;
#endif

static const char *policy_str[] = {
	[POLICY_DEFAULT] = "default",
	[POLICY_PERFORMANCE] = "performance",
	[POLICY_POWERSAVE] = "powersave",
	[POLICY_POWER_SUPERSAVE] = "powersupersave"
};

static int policy_to_aspm_state(struct pcie_link_state *link)
{
	switch (aspm_policy) {
	case POLICY_PERFORMANCE:
		/* Disable ASPM and Clock PM */
		return 0;
	case POLICY_POWERSAVE:
		/* Enable ASPM L0s/L1 */
		return PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1;
	case POLICY_POWER_SUPERSAVE:
		/* Enable Everything */
		return PCIE_LINK_STATE_ASPM_ALL;
	case POLICY_DEFAULT:
		return link->aspm_default;
	}
	return 0;
}

static int policy_to_clkpm_state(struct pcie_link_state *link)
{
	switch (aspm_policy) {
	case POLICY_PERFORMANCE:
		/* Disable ASPM and Clock PM */
		return 0;
	case POLICY_POWERSAVE:
	case POLICY_POWER_SUPERSAVE:
		/* Enable Clock PM */
		return 1;
	case POLICY_DEFAULT:
		return link->clkpm_default;
	}
	return 0;
}

static void pcie_set_clkpm_nocheck_locked(struct pcie_link_state *link,
					  int enable)
{
	struct pci_dev *child, *parent = link->pdev;
	struct pci_bus *linkbus = parent->subordinate;
	u16 val = enable ? PCI_EXP_LNKCTL_CLKREQ_EN : 0;
	bool failed = false;

	lockdep_assert_held(&aspm_l1ss_hw_lock);

	if (parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
		WRITE_ONCE(link->clkpm_resync, 1);
		return;
	}
	if (pcie_aspm_port_suppressed_locked(parent) ||
	    pci_channel_offline(parent) ||
	    (link->downstream && pci_channel_offline(link->downstream)))
		return;

	WRITE_ONCE(link->clkpm_resync, 0);
	list_for_each_entry(child, &linkbus->devices, bus_list) {
		u16 programmed = 0;

		if (pcie_lnkctl_clear_and_set_word(child,
						   PCI_EXP_LNKCTL_CLKREQ_EN,
						   val, &programmed) ||
		    pci_update_aspm_saved_state_val(child, programmed)) {
			failed = true;
			continue;
		}
	}
	if (failed) {
		WRITE_ONCE(link->clkpm_resync, 1);
		pcie_aspm_schedule_retry_locked(parent, link);
	} else {
		link->clkpm_enabled = !!enable;
		if (!READ_ONCE(parent->aspm_l1ss_resync))
			WRITE_ONCE(parent->aspm_retry_count, 0);
	}
}

static void pcie_set_clkpm(struct pcie_link_state *link, int enable)
{
	unsigned long flags;

	/*
	 * Don't enable Clock PM if the link is not Clock PM capable
	 * or Clock PM is disabled
	 */
	if (!link->clkpm_capable || link->clkpm_disable)
		enable = 0;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	/* Need nothing if hardware and cached state already match */
	if (!READ_ONCE(link->clkpm_resync) && link->clkpm_enabled == enable) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return;
	}
	pcie_set_clkpm_nocheck_locked(link, enable);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}

static void pcie_clkpm_cap_init(struct pcie_link_state *link, int blacklist)
{
	int capable = 1, enabled = 1;
	u32 reg32;
	u16 reg16;
	struct pci_dev *child;
	struct pci_bus *linkbus = link->pdev->subordinate;

	/* All functions should have the same cap and state, take the worst */
	list_for_each_entry(child, &linkbus->devices, bus_list) {
		pcie_capability_read_dword(child, PCI_EXP_LNKCAP, &reg32);
		if (!(reg32 & PCI_EXP_LNKCAP_CLKPM)) {
			capable = 0;
			enabled = 0;
			break;
		}
		pcie_capability_read_word(child, PCI_EXP_LNKCTL, &reg16);
		if (!(reg16 & PCI_EXP_LNKCTL_CLKREQ_EN))
			enabled = 0;
	}
	link->clkpm_enabled = enabled;
	link->clkpm_default = enabled;
	link->clkpm_capable = capable;
	link->clkpm_disable = blacklist ? 1 : 0;
}

/*
 * pcie_aspm_configure_common_clock: check if the 2 ends of a link
 *   could use common clock. If they are, configure them to use the
 *   common clock. That will reduce the ASPM state exit latency.
 */
static void pcie_aspm_configure_common_clock(struct pcie_link_state *link)
{
	int same_clock = 1;
	u16 reg16, ccc, parent_old_ccc, child_old_ccc[8];
	struct pci_dev *child, *parent = link->pdev;
	struct pci_bus *linkbus = parent->subordinate;
	/*
	 * All functions of a slot should have the same Slot Clock
	 * Configuration, so just check one function
	 */
	child = list_entry(linkbus->devices.next, struct pci_dev, bus_list);
	BUG_ON(!pci_is_pcie(child));

	/* Check downstream component if bit Slot Clock Configuration is 1 */
	pcie_capability_read_word(child, PCI_EXP_LNKSTA, &reg16);
	if (!(reg16 & PCI_EXP_LNKSTA_SLC))
		same_clock = 0;

	/* Check upstream component if bit Slot Clock Configuration is 1 */
	pcie_capability_read_word(parent, PCI_EXP_LNKSTA, &reg16);
	if (!(reg16 & PCI_EXP_LNKSTA_SLC))
		same_clock = 0;

	/* Port might be already in common clock mode */
	pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &reg16);
	parent_old_ccc = reg16 & PCI_EXP_LNKCTL_CCC;
	if (same_clock && (reg16 & PCI_EXP_LNKCTL_CCC)) {
		bool consistent = true;

		list_for_each_entry(child, &linkbus->devices, bus_list) {
			pcie_capability_read_word(child, PCI_EXP_LNKCTL,
						  &reg16);
			if (!(reg16 & PCI_EXP_LNKCTL_CCC)) {
				consistent = false;
				break;
			}
		}
		if (consistent)
			return;
		pci_info(parent, "ASPM: current common clock configuration is inconsistent, reconfiguring\n");
	}

	ccc = same_clock ? PCI_EXP_LNKCTL_CCC : 0;
	/* Configure downstream component, all functions */
	list_for_each_entry(child, &linkbus->devices, bus_list) {
		pcie_capability_read_word(child, PCI_EXP_LNKCTL, &reg16);
		child_old_ccc[PCI_FUNC(child->devfn)] = reg16 & PCI_EXP_LNKCTL_CCC;
		pcie_capability_clear_and_set_word(child, PCI_EXP_LNKCTL,
						   PCI_EXP_LNKCTL_CCC, ccc);
	}

	/* Configure upstream component */
	pcie_capability_clear_and_set_word(parent, PCI_EXP_LNKCTL,
					   PCI_EXP_LNKCTL_CCC, ccc);

	if (pcie_retrain_link(link->pdev, true)) {

		/* Training failed. Restore common clock configurations */
		pci_err(parent, "ASPM: Could not configure common clock\n");
		list_for_each_entry(child, &linkbus->devices, bus_list)
			pcie_capability_clear_and_set_word(child, PCI_EXP_LNKCTL,
							   PCI_EXP_LNKCTL_CCC,
							   child_old_ccc[PCI_FUNC(child->devfn)]);
		pcie_capability_clear_and_set_word(parent, PCI_EXP_LNKCTL,
						   PCI_EXP_LNKCTL_CCC, parent_old_ccc);
	}
}

/* Convert L0s latency encoding to ns */
static u32 calc_l0s_latency(u32 lnkcap)
{
	u32 encoding = FIELD_GET(PCI_EXP_LNKCAP_L0SEL, lnkcap);

	if (encoding == 0x7)
		return 5 * NSEC_PER_USEC;	/* > 4us */
	return (64 << encoding);
}

/* Convert L0s acceptable latency encoding to ns */
static u32 calc_l0s_acceptable(u32 encoding)
{
	if (encoding == 0x7)
		return U32_MAX;
	return (64 << encoding);
}

/* Convert L1 latency encoding to ns */
static u32 calc_l1_latency(u32 lnkcap)
{
	u32 encoding = FIELD_GET(PCI_EXP_LNKCAP_L1EL, lnkcap);

	if (encoding == 0x7)
		return 65 * NSEC_PER_USEC;	/* > 64us */
	return NSEC_PER_USEC << encoding;
}

/* Convert L1 acceptable latency encoding to ns */
static u32 calc_l1_acceptable(u32 encoding)
{
	if (encoding == 0x7)
		return U32_MAX;
	return NSEC_PER_USEC << encoding;
}

/* Convert L1SS T_pwr encoding to usec */
static u32 calc_l12_pwron(struct pci_dev *pdev, u32 scale, u32 val)
{
	switch (scale) {
	case 0:
		return val * 2;
	case 1:
		return val * 10;
	case 2:
		return val * 100;
	}
	pci_err(pdev, "%s: Invalid T_PwrOn scale: %u\n", __func__, scale);
	return 0;
}

/**
 * pcie_encode_t_power_on - Encode T_POWER_ON into scale and value fields
 * @t_power_on_us: T_POWER_ON time in microseconds
 * @scale: Encoded T_POWER_ON Scale (0..2)
 * @value: Encoded T_POWER_ON Value
 *
 * T_POWER_ON is encoded as:
 *   T_POWER_ON(us) = scale_unit(us) * value
 *
 * where scale_unit is selected by @scale:
 *   0: 2us
 *   1: 10us
 *   2: 100us
 *
 * If @t_power_on_us exceeds the maximum representable value, the result
 * is clamped to the largest encodable T_POWER_ON.
 *
 * See PCIe r7.0, sec 7.8.3.2.
 */
void pcie_encode_t_power_on(u32 t_power_on_us, u8 *scale, u8 *value)
{
	u8 maxv = FIELD_MAX(PCI_L1SS_CAP_P_PWR_ON_VALUE);

	/* T_POWER_ON_Value ("value") is a 5-bit field with max value of 31. */
	if (t_power_on_us <= 2 * maxv) {
		*scale = 0; /* Value times 2us */
		*value = DIV_ROUND_UP(t_power_on_us, 2);
	} else if (t_power_on_us <= 10 * maxv) {
		*scale = 1; /* Value times 10us */
		*value = DIV_ROUND_UP(t_power_on_us, 10);
	} else if (t_power_on_us <= 100 * maxv) {
		*scale = 2; /* value times 100us */
		*value = DIV_ROUND_UP(t_power_on_us, 100);
	} else {
		*scale = 2;
		*value = maxv;
	}
}
EXPORT_SYMBOL(pcie_encode_t_power_on);

/*
 * Encode an LTR_L1.2_THRESHOLD value for the L1 PM Substates Control 1
 * register.  Ports enter L1.2 when the most recent LTR value is greater
 * than or equal to LTR_L1.2_THRESHOLD, so we round up to make sure we
 * don't enter L1.2 too aggressively.
 *
 * See PCIe r6.0, sec 5.5.1, 6.18, 7.8.3.3.
 */
static void encode_l12_threshold(u32 threshold_us, u32 *scale, u32 *value)
{
	u64 threshold_ns = (u64)threshold_us * NSEC_PER_USEC;

	/*
	 * LTR_L1.2_THRESHOLD_Value ("value") is a 10-bit field with max
	 * value of 0x3ff.
	 */
	if (threshold_ns <= 1 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 0;		/* Value times 1ns */
		*value = threshold_ns;
	} else if (threshold_ns <= 32 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 1;		/* Value times 32ns */
		*value = roundup(threshold_ns, 32) / 32;
	} else if (threshold_ns <= 1024 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 2;		/* Value times 1024ns */
		*value = roundup(threshold_ns, 1024) / 1024;
	} else if (threshold_ns <= 32768 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 3;		/* Value times 32768ns */
		*value = roundup(threshold_ns, 32768) / 32768;
	} else if (threshold_ns <= 1048576 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 4;		/* Value times 1048576ns */
		*value = roundup(threshold_ns, 1048576) / 1048576;
	} else if (threshold_ns <= (u64)33554432 * FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE)) {
		*scale = 5;		/* Value times 33554432ns */
		*value = roundup(threshold_ns, 33554432) / 33554432;
	} else {
		*scale = 5;
		*value = FIELD_MAX(PCI_L1SS_CTL1_LTR_L12_TH_VALUE);
	}
}

static void pcie_aspm_check_latency(struct pci_dev *endpoint)
{
	u32 latency, encoding, lnkcap_up, lnkcap_dw;
	u32 l1_switch_latency = 0, latency_up_l0s;
	u32 latency_up_l1, latency_dw_l0s, latency_dw_l1;
	u32 acceptable_l0s, acceptable_l1;
	struct pcie_link_state *link;

	/* Device not in D0 doesn't need latency check */
	if ((endpoint->current_state != PCI_D0) &&
	    (endpoint->current_state != PCI_UNKNOWN))
		return;

	if (!endpoint->bus || !endpoint->bus->self)
		return;

	link = endpoint->bus->self->link_state;

	/* Calculate endpoint L0s acceptable latency */
	encoding = FIELD_GET(PCI_EXP_DEVCAP_L0S, endpoint->devcap);
	acceptable_l0s = calc_l0s_acceptable(encoding);

	/* Calculate endpoint L1 acceptable latency */
	encoding = FIELD_GET(PCI_EXP_DEVCAP_L1, endpoint->devcap);
	acceptable_l1 = calc_l1_acceptable(encoding);

	while (link) {
		struct pci_dev *dev = link->pdev->subordinate ?
			pci_function_0(link->pdev->subordinate) : NULL;

		if (!dev || dev != link->downstream) {
			link = link->parent;
			continue;
		}

		/* Read direction exit latencies */
		pcie_capability_read_dword(link->pdev, PCI_EXP_LNKCAP,
					   &lnkcap_up);
		pcie_capability_read_dword(dev, PCI_EXP_LNKCAP,
					   &lnkcap_dw);
		latency_up_l0s = calc_l0s_latency(lnkcap_up);
		latency_up_l1 = calc_l1_latency(lnkcap_up);
		latency_dw_l0s = calc_l0s_latency(lnkcap_dw);
		latency_dw_l1 = calc_l1_latency(lnkcap_dw);

		/* Check upstream direction L0s latency */
		if ((link->aspm_capable & PCIE_LINK_STATE_L0S_UP) &&
		    (latency_up_l0s > acceptable_l0s))
			link->aspm_capable &= ~PCIE_LINK_STATE_L0S_UP;

		/* Check downstream direction L0s latency */
		if ((link->aspm_capable & PCIE_LINK_STATE_L0S_DW) &&
		    (latency_dw_l0s > acceptable_l0s))
			link->aspm_capable &= ~PCIE_LINK_STATE_L0S_DW;
		/*
		 * Check L1 latency.
		 * Every switch on the path to root complex need 1
		 * more microsecond for L1. Spec doesn't mention L0s.
		 *
		 * The exit latencies for L1 substates are not advertised
		 * by a device.  Since the spec also doesn't mention a way
		 * to determine max latencies introduced by enabling L1
		 * substates on the components, it is not clear how to do
		 * a L1 substate exit latency check.  We assume that the
		 * L1 exit latencies advertised by a device include L1
		 * substate latencies (and hence do not do any check).
		 */
		latency = max_t(u32, latency_up_l1, latency_dw_l1);
		if ((link->aspm_capable & PCIE_LINK_STATE_L1) &&
		    (latency + l1_switch_latency > acceptable_l1))
			link->aspm_capable &= ~PCIE_LINK_STATE_L1;
		l1_switch_latency += NSEC_PER_USEC;

		link = link->parent;
	}
}

/* Calculate and program L1.2 PM substate timing parameters */
static int aspm_calc_l12_info(struct pcie_link_state *link,
			      u32 parent_l1ss_cap, u32 child_l1ss_cap)
{
	struct pci_dev *child = link->downstream, *parent = link->pdev;
	u32 val1, val2, scale1, scale2;
	u32 t_common_mode, t_power_on, l1_2_threshold, scale, value;
	u32 ctl1 = 0, ctl2 = 0;
	u32 pctl1 = 0, pctl2 = 0, cctl1 = 0, cctl2 = 0;
	u32 pl1_2_enables, cl1_2_enables;
	int ret;

	/* Choose the greater of the two Port Common_Mode_Restore_Times */
	val1 = FIELD_GET(PCI_L1SS_CAP_CM_RESTORE_TIME, parent_l1ss_cap);
	val2 = FIELD_GET(PCI_L1SS_CAP_CM_RESTORE_TIME, child_l1ss_cap);
	t_common_mode = max(val1, val2);

	/* Choose the greater of the two Port T_POWER_ON times */
	val1   = FIELD_GET(PCI_L1SS_CAP_P_PWR_ON_VALUE, parent_l1ss_cap);
	scale1 = FIELD_GET(PCI_L1SS_CAP_P_PWR_ON_SCALE, parent_l1ss_cap);
	val2   = FIELD_GET(PCI_L1SS_CAP_P_PWR_ON_VALUE, child_l1ss_cap);
	scale2 = FIELD_GET(PCI_L1SS_CAP_P_PWR_ON_SCALE, child_l1ss_cap);

	if (calc_l12_pwron(parent, scale1, val1) >
	    calc_l12_pwron(child, scale2, val2)) {
		ctl2 |= FIELD_PREP(PCI_L1SS_CTL2_T_PWR_ON_SCALE, scale1) |
			FIELD_PREP(PCI_L1SS_CTL2_T_PWR_ON_VALUE, val1);
		t_power_on = calc_l12_pwron(parent, scale1, val1);
	} else {
		ctl2 |= FIELD_PREP(PCI_L1SS_CTL2_T_PWR_ON_SCALE, scale2) |
			FIELD_PREP(PCI_L1SS_CTL2_T_PWR_ON_VALUE, val2);
		t_power_on = calc_l12_pwron(child, scale2, val2);
	}

	/*
	 * Set LTR_L1.2_THRESHOLD to the time required to transition the
	 * Link from L0 to L1.2 and back to L0 so we enter L1.2 only if
	 * downstream devices report (via LTR) that they can tolerate at
	 * least that much latency.
	 *
	 * Based on PCIe r3.1, sec 5.5.3.3.1, Figures 5-16 and 5-17, and
	 * Table 5-11.  T(POWER_OFF) is at most 2us and T(L1.2) is at
	 * least 4us.
	 */
	l1_2_threshold = 2 + 4 + t_common_mode + t_power_on;
	encode_l12_threshold(l1_2_threshold, &scale, &value);
	ctl1 |= FIELD_PREP(PCI_L1SS_CTL1_CM_RESTORE_TIME, t_common_mode) |
		FIELD_PREP(PCI_L1SS_CTL1_LTR_L12_TH_VALUE, value) |
		FIELD_PREP(PCI_L1SS_CTL1_LTR_L12_TH_SCALE, scale);

	/* Some broken devices only support dword access to L1 SS */
	ret = pcibios_err_to_errno(
		pci_read_config_dword(parent, parent->l1ss + PCI_L1SS_CTL1,
				      &pctl1));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(parent,
					      parent->l1ss + PCI_L1SS_CTL2,
					      &pctl2));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(child,
					      child->l1ss + PCI_L1SS_CTL1,
					      &cctl1));
	if (!ret)
		ret = pcibios_err_to_errno(
			pci_read_config_dword(child,
					      child->l1ss + PCI_L1SS_CTL2,
					      &cctl2));
	if (!ret && (PCI_POSSIBLE_ERROR(pctl1) || PCI_POSSIBLE_ERROR(pctl2) ||
		     PCI_POSSIBLE_ERROR(cctl1) || PCI_POSSIBLE_ERROR(cctl2)))
		ret = -EIO;
	if (ret)
		return ret;

	if (ctl1 == pctl1 && ctl1 == cctl1 &&
	    ctl2 == pctl2 && ctl2 == cctl2)
		return 0;

	/* Disable L1.2 child-first while updating. PCIe r5.0, secs 5.5.4, 7.8.3.3 */
	pl1_2_enables = pctl1 & PCI_L1SS_CTL1_L1_2_MASK;
	cl1_2_enables = cctl1 & PCI_L1SS_CTL1_L1_2_MASK;

	if (pl1_2_enables || cl1_2_enables) {
		ret = pcie_l1ss_ctl1_update(child, PCI_L1SS_CTL1_L1_2_MASK, 0);
		if (ret)
			goto unwind;
		ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1_2_MASK, 0);
		if (ret)
			goto unwind;
	}

	/* Program T_POWER_ON times in both ports */
	ret = pcie_l1ss_ctl_update(parent, PCI_L1SS_CTL2,
				   PCI_L1SS_CTL2_T_PWR_ON_VALUE |
				   PCI_L1SS_CTL2_T_PWR_ON_SCALE, ctl2);
	if (ret)
		goto unwind;
	ret = pcie_l1ss_ctl_update(child, PCI_L1SS_CTL2,
				   PCI_L1SS_CTL2_T_PWR_ON_VALUE |
				   PCI_L1SS_CTL2_T_PWR_ON_SCALE, ctl2);
	if (ret)
		goto unwind;

	/* Program Common_Mode_Restore_Time in upstream device */
	ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_CM_RESTORE_TIME,
				    ctl1 & PCI_L1SS_CTL1_CM_RESTORE_TIME);
	if (ret)
		goto unwind;

	/* Program LTR_L1.2_THRESHOLD time in both ports */
	ret = pcie_l1ss_ctl1_update(parent,
				    PCI_L1SS_CTL1_LTR_L12_TH_VALUE |
				    PCI_L1SS_CTL1_LTR_L12_TH_SCALE,
				    ctl1 & (PCI_L1SS_CTL1_LTR_L12_TH_VALUE |
					    PCI_L1SS_CTL1_LTR_L12_TH_SCALE));
	if (ret)
		goto unwind;
	ret = pcie_l1ss_ctl1_update(child,
				    PCI_L1SS_CTL1_LTR_L12_TH_VALUE |
				    PCI_L1SS_CTL1_LTR_L12_TH_SCALE,
				    ctl1 & (PCI_L1SS_CTL1_LTR_L12_TH_VALUE |
					    PCI_L1SS_CTL1_LTR_L12_TH_SCALE));
	if (ret)
		goto unwind;

	if (pl1_2_enables || cl1_2_enables) {
		ret = pcie_l1ss_ctl1_update(parent, 0, pl1_2_enables);
		if (ret)
			goto unwind;
		ret = pcie_l1ss_ctl1_update(child, 0, cl1_2_enables);
		if (ret)
			goto unwind;
	}

	return 0;

unwind:
	/* Only clear parent L1.2 enables if child clear succeeded (child-first). */
	if (!pcie_l1ss_ctl1_update(child, PCI_L1SS_CTL1_L1_2_MASK, 0))
		pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1_2_MASK, 0);
	return ret;
}

static int aspm_l1ss_init(struct pcie_link_state *link, bool l1_disabled,
			  bool *fw_l1ss_en)
{
	struct pci_dev *child = link->downstream, *parent = link->pdev;
	u32 parent_l1ss_cap = 0, child_l1ss_cap = 0;
	u32 parent_l1ss_ctl1 = 0, child_l1ss_ctl1 = 0;
	int pret, cret;

	*fw_l1ss_en = false;
	if (!parent->l1ss || !child->l1ss)
		return 0;

	/* Setup L1 substate */
	pret = pcibios_err_to_errno(
		pci_read_config_dword(parent, parent->l1ss + PCI_L1SS_CAP,
				      &parent_l1ss_cap));
	cret = pcibios_err_to_errno(
		pci_read_config_dword(child, child->l1ss + PCI_L1SS_CAP,
				      &child_l1ss_cap));
	if (pret || cret || PCI_POSSIBLE_ERROR(parent_l1ss_cap) ||
	    PCI_POSSIBLE_ERROR(child_l1ss_cap))
		goto fail_timing;

	if (!(parent_l1ss_cap & PCI_L1SS_CAP_L1_PM_SS))
		parent_l1ss_cap = 0;
	if (!(child_l1ss_cap & PCI_L1SS_CAP_L1_PM_SS))
		child_l1ss_cap = 0;

	if (parent_l1ss_cap && child_l1ss_cap) {
		link->l1ss_cap_parent = parent_l1ss_cap;
		link->l1ss_cap_child = child_l1ss_cap;
		link->l1ss_caps_valid = 1;
	}

	/*
	 * If we don't have LTR for the entire path from the Root Complex
	 * to this device, we can't use ASPM L1.2 because it relies on the
	 * LTR_L1.2_THRESHOLD.  See PCIe r4.0, secs 5.5.4, 6.18.
	 */
	if (!child->ltr_path)
		child_l1ss_cap &= ~PCI_L1SS_CAP_ASPM_L1_2;

	if (parent_l1ss_cap & child_l1ss_cap & PCI_L1SS_CAP_ASPM_L1_1)
		link->aspm_support |= PCIE_LINK_STATE_L1_1;
	if (parent_l1ss_cap & child_l1ss_cap & PCI_L1SS_CAP_ASPM_L1_2)
		link->aspm_support |= PCIE_LINK_STATE_L1_2;
	if (parent_l1ss_cap & child_l1ss_cap & PCI_L1SS_CAP_PCIPM_L1_1)
		link->aspm_support |= PCIE_LINK_STATE_L1_1_PCIPM;
	if (parent_l1ss_cap & child_l1ss_cap & PCI_L1SS_CAP_PCIPM_L1_2)
		link->aspm_support |= PCIE_LINK_STATE_L1_2_PCIPM;

	if (parent_l1ss_cap) {
		pret = pcibios_err_to_errno(
			pci_read_config_dword(parent,
					      parent->l1ss + PCI_L1SS_CTL1,
					      &parent_l1ss_ctl1));
		if (pret || PCI_POSSIBLE_ERROR(parent_l1ss_ctl1))
			goto fail_timing;
	}
	if (child_l1ss_cap) {
		cret = pcibios_err_to_errno(
			pci_read_config_dword(child,
					      child->l1ss + PCI_L1SS_CTL1,
					      &child_l1ss_ctl1));
		if (cret || PCI_POSSIBLE_ERROR(child_l1ss_ctl1))
			goto fail_timing;
	}

	if ((parent_l1ss_ctl1 | child_l1ss_ctl1) & PCI_L1SS_CTL1_L1SS_MASK)
		*fw_l1ss_en = true;

	if (parent_l1ss_ctl1 & child_l1ss_ctl1 & PCI_L1SS_CTL1_ASPM_L1_1)
		link->aspm_enabled |= PCIE_LINK_STATE_L1_1;
	if (parent_l1ss_ctl1 & child_l1ss_ctl1 & PCI_L1SS_CTL1_ASPM_L1_2)
		link->aspm_enabled |= PCIE_LINK_STATE_L1_2;
	if (parent_l1ss_ctl1 & child_l1ss_ctl1 & PCI_L1SS_CTL1_PCIPM_L1_1)
		link->aspm_enabled |= PCIE_LINK_STATE_L1_1_PCIPM;
	if (parent_l1ss_ctl1 & child_l1ss_ctl1 & PCI_L1SS_CTL1_PCIPM_L1_2)
		link->aspm_enabled |= PCIE_LINK_STATE_L1_2_PCIPM;

	if (link->aspm_support & PCIE_LINK_STATE_L1_2_MASK) {
		if (!l1_disabled ||
		    aspm_calc_l12_info(link, parent_l1ss_cap, child_l1ss_cap))
			goto fail_timing;
	}

	return 0;

fail_timing:
	WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 1);
	WRITE_ONCE(link->aspm_l1ss_timing_failed, 1);
	WRITE_ONCE(child->l1ss_timing_failed, 1);
	WRITE_ONCE(parent->l1ss_timing_failed, 1);
	link->aspm_enabled &= ~PCIE_LINK_STATE_L1_2_MASK;
	return -EIO;
}

#define FLAG(x, y, d)	(((x) & (PCIE_LINK_STATE_##y)) ? d : "")

/* Configure the ASPM L1 substates. Caller must disable L1 first. */
static int pcie_config_aspm_l1ss(struct pcie_link_state *link, u32 state)
{
	u32 val = 0;
	struct pci_dev *child = link->downstream, *parent = link->pdev;
	int ret;

	if (state & PCIE_LINK_STATE_L1_1)
		val |= PCI_L1SS_CTL1_ASPM_L1_1;
	if (state & PCIE_LINK_STATE_L1_2)
		val |= PCI_L1SS_CTL1_ASPM_L1_2;
	if (state & PCIE_LINK_STATE_L1_1_PCIPM)
		val |= PCI_L1SS_CTL1_PCIPM_L1_1;
	if (state & PCIE_LINK_STATE_L1_2_PCIPM)
		val |= PCI_L1SS_CTL1_PCIPM_L1_2;

	/*
	 * PCIe r6.2, sec 5.5.4, rules for enabling L1 PM Substates:
	 * - Clear L1.x enable bits at child first, then at parent
	 * - Set L1.x enable bits at parent first, then at child
	 * - ASPM/PCIPM L1.2 must be disabled while programming timing
	 *   parameters
	 */

	/* Disable all L1 substates */
	ret = pcie_l1ss_ctl1_update(child, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (ret)
		goto unwind;
	ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (ret)
		goto unwind;

	/* Enable what we need to enable */
	ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, val);
	if (ret)
		goto unwind;
	ret = pcie_l1ss_ctl1_update(child, PCI_L1SS_CTL1_L1SS_MASK, val);
	if (ret)
		goto unwind;

	return 0;

unwind:
	/* Only clear parent L1SS enables if child clear succeeded (child-first). */
	if (!pcie_l1ss_ctl1_update(child, PCI_L1SS_CTL1_L1SS_MASK, 0))
		pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
	return ret;
}

static bool pcie_link_has_aspm_override(const struct pcie_link_state *link,
					const char *aspm)
{
	return (device_property_present(&link->pdev->dev, aspm) ||
		device_property_present(&link->downstream->dev, aspm));
}

static int pcie_aspm_override_default_link_state(struct pcie_link_state *link,
						 bool l1_disabled,
						 int l1ss_init_err,
						 bool fw_l1ss_en)
{
	struct pci_dev *pdev = link->downstream;
	u32 override;
	int ret = 0;

	/* For devicetree platforms, enable L0s and L1 by default */
	if (of_have_populated_dt()) {
		bool no_l0s = pcie_link_has_aspm_override(link, "aspm-no-l0s");
		bool no_l1 = pcie_link_has_aspm_override(link, "aspm-no-l1");
		bool no_l1ss = pcie_link_has_aspm_override(link, "aspm-no-l1ss");

		if (no_l0s) {
			link->aspm_support &= ~PCIE_LINK_STATE_L0S;
			link->aspm_default &= ~PCIE_LINK_STATE_L0S;
			link->aspm_enabled &= ~PCIE_LINK_STATE_L0S;
		}

		/*
		 * Clear L1SS in hardware before updating aspm_support. Once
		 * aspm_capable is derived from aspm_support, pcie_config_aspm_link()
		 * skips pcie_config_aspm_l1ss() unless aspm_l1ss_cleanup_pending
		 * records that hardware teardown still needs to run. Use the
		 * union of upstream/downstream firmware enable bits (fw_l1ss_en)
		 * and also arm teardown whenever L1SS init failed so asymmetric
		 * or unknown firmware CTL1 enables cannot remain active under
		 * newly enabled L1. After verified teardown, commit a valid
		 * disabled timing baseline before clearing failure flags.
		 */
		if ((no_l1 || no_l1ss) && link->pdev->l1ss && pdev->l1ss &&
		    ((link->aspm_enabled & PCIE_LINK_STATE_L1SS) ||
		     fw_l1ss_en || l1ss_init_err)) {
			if (!l1_disabled)
				ret = -EIO;
			else
				ret = pcie_config_aspm_l1ss(link, 0);
			if (!ret) {
				unsigned long hw_flags;

				spin_lock_irqsave(&aspm_l1ss_hw_lock, hw_flags);
				ret = pci_commit_aspm_l1ss_disabled_locked(pdev);
				if (!ret) {
					WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 0);
					WRITE_ONCE(link->aspm_l1ss_timing_failed, 0);
					WRITE_ONCE(pdev->l1ss_timing_failed, 0);
					WRITE_ONCE(link->pdev->l1ss_timing_failed, 0);
				}
				spin_unlock_irqrestore(&aspm_l1ss_hw_lock, hw_flags);
			}
			if (ret) {
				WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 1);
				WRITE_ONCE(link->pdev->aspm_l1ss_resync, 1);
			}
		}

		if (no_l1) {
			link->aspm_support &= ~(PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS);
			link->aspm_default &= ~(PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS);
			link->aspm_enabled &= ~(PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS);
		} else if (no_l1ss) {
			link->aspm_support &= ~PCIE_LINK_STATE_L1SS;
			link->aspm_default &= ~PCIE_LINK_STATE_L1SS;
			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
		}

		if (link->aspm_support & PCIE_LINK_STATE_L0S)
			link->aspm_default |= PCIE_LINK_STATE_L0S;
		if (link->aspm_support & PCIE_LINK_STATE_L1)
			link->aspm_default |= PCIE_LINK_STATE_L1;
		/*
		 * L1 PM Substates need CLKREQ# between the two ports. Enable
		 * them by default only on links whose devicetree node says the
		 * signal is routed.
		 */
		if (pcie_link_has_aspm_override(link, "supports-clkreq"))
			link->aspm_default |= link->aspm_support & PCIE_LINK_STATE_L1SS;
		override = link->aspm_default & ~link->aspm_enabled;
		if (override)
			pci_info(pdev, "ASPM: default states%s%s%s%s%s%s\n",
				 FLAG(override, L0S, " L0s"),
				 FLAG(override, L1, " L1"),
				 FLAG(override, L1_1, " ASPM-L1.1"),
				 FLAG(override, L1_2, " ASPM-L1.2"),
				 FLAG(override, L1_1_PCIPM, " PCI-PM-L1.1"),
				 FLAG(override, L1_2_PCIPM, " PCI-PM-L1.2"));
	}

	return ret;
}

/*
 * Clock PM, like the L1 PM Substates, needs CLKREQ#. On devicetree platforms,
 * enable it by default on links whose node says the signal is routed.
 */
static void pcie_clkpm_override_default_link_state(struct pcie_link_state *link)
{
	if (!of_have_populated_dt() || !link->clkpm_capable ||
	    link->clkpm_disable || link->clkpm_default)
		return;
	if (!pcie_link_has_aspm_override(link, "supports-clkreq"))
		return;

	link->clkpm_default = 1;
	pci_dbg(link->downstream, "ASPM: default Clock PM (supports-clkreq)\n");
}

static void pcie_aspm_cap_init(struct pcie_link_state *link, int blacklist)
{
	struct pci_dev *child = link->downstream, *parent = link->pdev;
	struct pci_dev *fn;
	u16 parent_lnkctl = 0, child_lnkctl = 0;
	struct pci_bus *linkbus = parent->subordinate;
	bool l1_disabled = true;
	bool fw_l1ss_en = false;
	bool l1ss_unresolved;
	int ret = 0, l1ss_init_err = 0, override_err = 0;

	if (blacklist) {
		/* Set enabled/disable so that we will disable ASPM later */
		link->aspm_enabled = PCIE_LINK_STATE_ASPM_ALL;
		link->aspm_disable = PCIE_LINK_STATE_ASPM_ALL;
		return;
	}

	/*
	 * If ASPM not supported, don't mess with the clocks and link,
	 * bail out now.
	 */
	if (!(parent->aspm_l0s_support && child->aspm_l0s_support) &&
	    !(parent->aspm_l1_support && child->aspm_l1_support))
		return;

	/* Configure common clock before checking latencies */
	pcie_aspm_configure_common_clock(link);

	/*
	 * Re-read upstream/downstream components' register state after
	 * clock configuration.  L0s & L1 exit latencies in the otherwise
	 * read-only Link Capabilities may change depending on common clock
	 * configuration (PCIe r5.0, sec 7.5.3.6).
	 */
	if (pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &parent_lnkctl) ||
	    PCI_POSSIBLE_ERROR(parent_lnkctl) ||
	    pcie_capability_read_word(child, PCI_EXP_LNKCTL, &child_lnkctl) ||
	    PCI_POSSIBLE_ERROR(child_lnkctl)) {
		if (parent->l1ss && child->l1ss) {
			WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 1);
			WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		}
		return;
	}

	/* Disable L0s/L1 on all downstream functions BEFORE upstream. */
	if (FIELD_GET(PCI_EXP_LNKCTL_ASPMC, child_lnkctl) ||
	    FIELD_GET(PCI_EXP_LNKCTL_ASPMC, parent_lnkctl)) {
		list_for_each_entry(fn, &linkbus->devices, bus_list) {
			if (pcie_lnkctl_clear_and_set_word(fn,
							   PCI_EXP_LNKCTL_ASPMC,
							   0, NULL))
				l1_disabled = false;
		}
		if (l1_disabled &&
		    pcie_lnkctl_clear_and_set_word(parent,
						   PCI_EXP_LNKCTL_ASPMC,
						   0, NULL))
			l1_disabled = false;
	}

	/*
	 * Setup L0s state
	 *
	 * Note that we must not enable L0s in either direction on a
	 * given link unless components on both sides of the link each
	 * support L0s.
	 */
	if (parent->aspm_l0s_support && child->aspm_l0s_support)
		link->aspm_support |= PCIE_LINK_STATE_L0S;

	if (child_lnkctl & PCI_EXP_LNKCTL_ASPM_L0S)
		link->aspm_enabled |= PCIE_LINK_STATE_L0S_UP;
	if (parent_lnkctl & PCI_EXP_LNKCTL_ASPM_L0S)
		link->aspm_enabled |= PCIE_LINK_STATE_L0S_DW;

	/* Setup L1 state */
	if (parent->aspm_l1_support && child->aspm_l1_support)
		link->aspm_support |= PCIE_LINK_STATE_L1;

	if (parent_lnkctl & child_lnkctl & PCI_EXP_LNKCTL_ASPM_L1)
		link->aspm_enabled |= PCIE_LINK_STATE_L1;

	l1ss_init_err = aspm_l1ss_init(link, l1_disabled, &fw_l1ss_en);

	/* Save default state */
	link->aspm_default = link->aspm_enabled;

	override_err = pcie_aspm_override_default_link_state(link, l1_disabled,
							     l1ss_init_err,
							     fw_l1ss_en);
	WRITE_ONCE(link->aspm_hw_l1ss, link->aspm_enabled & PCIE_LINK_STATE_L1SS);

	l1ss_unresolved = override_err ||
			  READ_ONCE(link->aspm_l1ss_timing_failed) ||
			  READ_ONCE(link->aspm_l1ss_cleanup_pending);

	/*
	 * Restore L0s/L1 parent-first only if L1 was disabled cleanly and L1SS
	 * timing init and DT teardown both succeeded (or DT teardown committed
	 * a verified disabled timing baseline).
	 */
	if (l1_disabled && !l1ss_unresolved &&
	    (FIELD_GET(PCI_EXP_LNKCTL_ASPMC, child_lnkctl) ||
	     FIELD_GET(PCI_EXP_LNKCTL_ASPMC, parent_lnkctl))) {
		u16 pval, cval;

		if (!(link->aspm_support & PCIE_LINK_STATE_L0S)) {
			child_lnkctl &= ~PCI_EXP_LNKCTL_ASPM_L0S;
			parent_lnkctl &= ~PCI_EXP_LNKCTL_ASPM_L0S;
		}
		if (!(link->aspm_support & PCIE_LINK_STATE_L1)) {
			child_lnkctl &= ~PCI_EXP_LNKCTL_ASPM_L1;
			parent_lnkctl &= ~PCI_EXP_LNKCTL_ASPM_L1;
		}
		pval = parent_lnkctl & PCI_EXP_LNKCTL_ASPMC;
		cval = child_lnkctl & PCI_EXP_LNKCTL_ASPMC;
		if ((cval & PCI_EXP_LNKCTL_ASPM_L1) &&
		    !(pval & PCI_EXP_LNKCTL_ASPM_L1))
			cval &= ~PCI_EXP_LNKCTL_ASPM_L1;
		ret = pcie_lnkctl_clear_and_set_word(parent,
						     PCI_EXP_LNKCTL_ASPMC,
						     pval, NULL);
		if (!ret) {
			list_for_each_entry(fn, &linkbus->devices, bus_list) {
				int r = pcie_lnkctl_clear_and_set_word(fn,
								       PCI_EXP_LNKCTL_ASPMC,
								       cval, NULL);
				if (!ret)
					ret = r;
			}
		}
		if (ret) {
			bool all_cleared = true;

			list_for_each_entry(fn, &linkbus->devices, bus_list) {
				if (pcie_lnkctl_clear_and_set_word(fn,
								   PCI_EXP_LNKCTL_ASPMC,
								   0, NULL))
					all_cleared = false;
			}
			if (all_cleared)
				pcie_lnkctl_clear_and_set_word(parent,
							       PCI_EXP_LNKCTL_ASPMC,
							       0, NULL);
			link->aspm_enabled = 0;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		}
	} else if (!l1_disabled || l1ss_unresolved) {
		link->aspm_enabled = 0;
		WRITE_ONCE(link->aspm_hw_l1ss, 0);
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
	}

	/* Setup initial capable state. Will be updated later */
	link->aspm_capable = link->aspm_support;

	/* Get and check endpoint acceptable latencies */
	list_for_each_entry(child, &linkbus->devices, bus_list) {
		if (pci_pcie_type(child) != PCI_EXP_TYPE_ENDPOINT &&
		    pci_pcie_type(child) != PCI_EXP_TYPE_LEG_END)
			continue;

		pcie_aspm_check_latency(child);
	}
}

static int pcie_config_aspm_dev(struct pci_dev *pdev, u32 val)
{
	return pcie_lnkctl_clear_and_set_word(pdev, PCI_EXP_LNKCTL_ASPMC,
					      val, NULL);
}

static u32 pcie_aspm_l1ss_ctl1_to_state(u32 ctl1)
{
	u32 state = 0;

	if (ctl1 & PCI_L1SS_CTL1_ASPM_L1_1)
		state |= PCIE_LINK_STATE_L1_1;
	if (ctl1 & PCI_L1SS_CTL1_ASPM_L1_2)
		state |= PCIE_LINK_STATE_L1_2;
	if (ctl1 & PCI_L1SS_CTL1_PCIPM_L1_1)
		state |= PCIE_LINK_STATE_L1_1_PCIPM;
	if (ctl1 & PCI_L1SS_CTL1_PCIPM_L1_2)
		state |= PCIE_LINK_STATE_L1_2_PCIPM;
	return state;
}

static void pcie_aspm_restore_l1ss_mask(struct pci_dev *parent,
					struct pci_dev *pdev,
					u32 *pl_ctl1, u32 *cl_ctl1)
{
	struct pcie_link_state *link = parent->link_state;

	if (aspm_disabled || !link || link->downstream != pdev)
		return;

	if (READ_ONCE(link->aspm_sleep_disable) &
	    (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS)) {
		*pl_ctl1 &= ~PCI_L1SS_CTL1_L1SS_MASK;
		*cl_ctl1 &= ~PCI_L1SS_CTL1_L1SS_MASK;
		return;
	}

	if (READ_ONCE(parent->current_state) != PCI_D0 ||
	    READ_ONCE(pdev->current_state) != PCI_D0) {
		*pl_ctl1 &= ~(PCI_L1SS_CTL1_PCIPM_L1_1 | PCI_L1SS_CTL1_PCIPM_L1_2);
		*cl_ctl1 &= ~(PCI_L1SS_CTL1_PCIPM_L1_1 | PCI_L1SS_CTL1_PCIPM_L1_2);
	}
}

static bool pcie_aspm_restore_l1_2_update(struct pci_dev *parent,
					  struct pci_dev *pdev,
					  bool ltr_failed, bool timing_failed)
{
	struct pcie_link_state *link = parent->link_state;
	bool failed = ltr_failed || timing_failed;
	u8 prev;

	if (aspm_disabled || !link || link->downstream != pdev)
		return false;

	prev = READ_ONCE(link->aspm_l1_2_restore_failed);
	WRITE_ONCE(link->aspm_l1_2_ltr_pending,
		   (ltr_failed && !timing_failed) ? 1 : 0);
	WRITE_ONCE(link->aspm_l1ss_timing_failed, timing_failed ? 1 : 0);
	WRITE_ONCE(link->aspm_l1_2_restore_failed, failed ? 1 : 0);
	return prev && !failed;
}

static int pcie_aspm_restore_l1ss_timing_locked(struct pcie_link_state *link)
{
	struct pci_dev *parent = link->pdev, *pdev = link->downstream;
	struct pci_cap_saved_state *pl_save_state, *cl_save_state;
	u32 *cap, pl_ctl1, pl_ctl2, cl_ctl1, cl_ctl2;
	int ret;

	if (!pdev->l1ss || !parent->l1ss)
		return -ENODEV;

	cl_save_state = pci_find_saved_ext_cap(pdev, PCI_EXT_CAP_ID_L1SS);
	pl_save_state = pci_find_saved_ext_cap(parent, PCI_EXT_CAP_ID_L1SS);
	if (!cl_save_state || !pl_save_state)
		return -ENODEV;

	/*
	 * If no initial valid timing snapshot exists yet, derive and program
	 * verified timing from trusted L1SS capability registers and commit a
	 * fresh snapshot so the link is not permanently trapped.
	 */
	if (!READ_ONCE(pdev->l1ss_timing_saved) ||
	    !READ_ONCE(parent->l1ss_timing_saved)) {
		u32 p_cap = 0, c_cap = 0;

		if (link->l1ss_caps_valid) {
			p_cap = link->l1ss_cap_parent;
			c_cap = link->l1ss_cap_child;
		} else {
			ret = pcibios_err_to_errno(
				pci_read_config_dword(parent,
						      parent->l1ss + PCI_L1SS_CAP,
						      &p_cap));
			if (!ret)
				ret = pcibios_err_to_errno(
					pci_read_config_dword(pdev,
							      pdev->l1ss + PCI_L1SS_CAP,
							      &c_cap));
			if (!ret && (PCI_POSSIBLE_ERROR(p_cap) ||
				     PCI_POSSIBLE_ERROR(c_cap)))
				ret = -EIO;
			if (ret)
				return ret;
			if ((p_cap & PCI_L1SS_CAP_L1_PM_SS) &&
			    (c_cap & PCI_L1SS_CAP_L1_PM_SS)) {
				link->l1ss_cap_parent = p_cap;
				link->l1ss_cap_child = c_cap;
				link->l1ss_caps_valid = 1;
			}
		}

		ret = pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0);
		if (ret)
			goto fail;
		ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
		if (ret)
			goto fail;

		if (link->aspm_support & PCIE_LINK_STATE_L1_2_MASK) {
			ret = aspm_calc_l12_info(link, p_cap, c_cap);
			if (ret)
				goto fail;
		}

		ret = pci_commit_aspm_l1ss_state_locked(pdev);
		if (ret)
			goto fail;
		return 0;
	}

	cap = &cl_save_state->cap.data[0];
	cl_ctl2 = *cap++;
	cl_ctl1 = *cap & ~PCI_L1SS_CTL1_L1SS_MASK;
	cap = &pl_save_state->cap.data[0];
	pl_ctl2 = *cap++;
	pl_ctl1 = *cap & ~PCI_L1SS_CTL1_L1SS_MASK;

	/* Disable all L1SS enables child-first before touching timing fields. */
	ret = pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (ret)
		goto fail;
	ret = pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
	if (ret)
		goto fail;

	ret = pcibios_err_to_errno(
		pci_write_config_dword(parent, parent->l1ss + PCI_L1SS_CTL2,
				       pl_ctl2));
	if (ret)
		goto fail;
	ret = pcibios_err_to_errno(
		pci_write_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL2,
				       cl_ctl2));
	if (ret)
		goto fail;
	ret = pcibios_err_to_errno(
		pci_write_config_dword(parent, parent->l1ss + PCI_L1SS_CTL1,
				       pl_ctl1));
	if (ret)
		goto fail;
	ret = pcibios_err_to_errno(
		pci_write_config_dword(pdev, pdev->l1ss + PCI_L1SS_CTL1,
				       cl_ctl1));
	if (ret)
		goto fail;

	return 0;

fail:
	/* Only clear parent L1SS enables if child clear succeeded (child-first). */
	if (!pcie_l1ss_ctl1_update(pdev, PCI_L1SS_CTL1_L1SS_MASK, 0))
		pcie_l1ss_ctl1_update(parent, PCI_L1SS_CTL1_L1SS_MASK, 0);
	return ret;
}

static void pcie_aspm_restore_l1ss_sync(struct pci_dev *parent,
					struct pci_dev *pdev,
					u32 pl_ctl1, u32 cl_ctl1,
					bool force_resync, bool invalidate_hw)
{
	struct pcie_link_state *link = parent->link_state;
	u8 pl_en, cl_en, expected;

	if (aspm_disabled || !link || link->downstream != pdev)
		return;

	if (invalidate_hw)
		WRITE_ONCE(link->aspm_hw_l1ss, 0);

	/*
	 * If a link/function reset is in progress, defer reconciliation until
	 * pcie_aspm_reset_end() releases suppression after restore completes.
	 */
	if (parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		return;
	}

	/*
	 * Defer cache/policy reconciliation out of the atomic restore path so
	 * link->aspm_enabled (which shares bitfield storage with aspm_capable
	 * under aspm_lock) is never mutated without aspm_lock. Compare both
	 * ends against the policy-programmed shadow byte so both missing and
	 * stale-enabled substates trigger forced reprogramming.
	 */
	pl_en = pcie_aspm_l1ss_ctl1_to_state(pl_ctl1);
	cl_en = pcie_aspm_l1ss_ctl1_to_state(cl_ctl1);
	expected = READ_ONCE(link->aspm_hw_l1ss);
	if (force_resync || pl_en != expected || cl_en != expected) {
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (!(READ_ONCE(link->aspm_sleep_disable) &
		      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			/*
			 * Pairs with smp_mb() in
			 * pcie_aspm_pm_state_change_deferred().
			 */
			smp_mb();
			if (READ_ONCE(parent->current_state) == PCI_D0 &&
			    READ_ONCE(pdev->current_state) == PCI_D0)
				pcie_aspm_pm_state_change_deferred(parent);
		}
	}
}

static int pcie_aspm_snapshot_link_locked(struct pcie_link_state *link)
{
	return pcie_aspm_snapshot_bus_locked(link->pdev, link->downstream,
					     !READ_ONCE(link->aspm_l1ss_timing_failed));
}

static int __pcie_config_aspm_link_locked(struct pcie_link_state *link,
					  u32 state, bool schedule_retry,
					  bool *did_snapshot)
{
	u32 upstream = 0, dwstream = 0, wanted;
	struct pci_dev *child = link->downstream, *parent = link->pdev;
	struct pci_bus *linkbus = parent->subordinate;
	struct pci_dev *fn;
	bool resync = READ_ONCE(parent->aspm_l1ss_resync);
	bool cleanup_pending = READ_ONCE(link->aspm_l1ss_cleanup_pending);
	bool timing_failed = READ_ONCE(link->aspm_l1ss_timing_failed) ||
			     READ_ONCE(child->l1ss_timing_failed) ||
			     READ_ONCE(parent->l1ss_timing_failed);
	bool timing_restored = false;
	bool ltr_recovered = false;
	bool ltr_retry_failed = false;
	bool any_ltr_pending = false;
	bool suppressed_l1_2 = false;
	bool l1ss_programmed = false;
	int ret = 0, r, snap_ret;

	if (did_snapshot)
		*did_snapshot = false;

	if (!linkbus || pci_function_0(linkbus) != child)
		return 0;

	/*
	 * Defer policy programming and saved-context updates while a function
	 * or link reset owns the pre-reset PCI snapshot, and never touch
	 * disconnected or unrecovered devices during error recovery.
	 */
	if (parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		return 0;
	}
	if (pcie_aspm_port_suppressed_locked(parent) ||
	    pci_channel_offline(parent) || pci_channel_offline(child))
		return 0;

	if (timing_failed || cleanup_pending)
		resync = true;

	/* Retry pending LTR/DEVCTL2 upstream before every online D0 child fn. */
	if (pcie_aspm_ltr_pending(parent)) {
		if (READ_ONCE(parent->current_state) != PCI_D0)
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
		else if (pcie_aspm_retry_ltr_restore_locked(parent))
			ltr_retry_failed = true;
		else
			resync = true;
	}
	list_for_each_entry(fn, &linkbus->devices, bus_list) {
		if (!pcie_aspm_ltr_pending(fn) || pci_channel_offline(fn))
			continue;
		if (READ_ONCE(fn->current_state) != PCI_D0) {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			continue;
		}
		if (pcie_aspm_retry_ltr_restore_locked(fn))
			ltr_retry_failed = true;
		else if (fn == child)
			resync = true;
	}

	if (READ_ONCE(link->aspm_l1_2_ltr_pending) && !timing_failed &&
	    pcie_aspm_partner_ltr_ok(parent) &&
	    pcie_aspm_partner_ltr_ok(child) &&
	    pcie_aspm_l1_2_ltr_ready(parent, child, NULL, NULL, NULL, NULL)) {
		ltr_recovered = true;
		resync = true;
	}

	if (resync)
		WRITE_ONCE(parent->aspm_l1ss_resync, 0);

	/* Enable only the states that were not explicitly disabled */
	state &= (link->aspm_capable & ~link->aspm_disable &
		  ~READ_ONCE(link->aspm_sleep_disable));

	/* Can't enable any substates if L1 is not enabled */
	if (!(state & PCIE_LINK_STATE_L1))
		state &= ~PCIE_LINK_STATE_L1SS;

	/*
	 * ASPM L1.2 requires verified DEVCTL2/LTR_EN on both link partners and
	 * complete saved L1SS timing restoration (PCIe r6.0, secs 5.5.4, 6.18).
	 * Suppress ASPM L1.2 before computing wanted state or taking any fast
	 * path whenever a prior restore failed or live LTR_EN cannot be
	 * confirmed.
	 */
	if ((state & PCIE_LINK_STATE_L1_2) && !ltr_recovered &&
	    (timing_failed ||
	     READ_ONCE(link->aspm_l1_2_restore_failed) ||
	     READ_ONCE(child->l1ss_restore_failed) ||
	     READ_ONCE(parent->l1ss_restore_failed) ||
	     !pcie_aspm_l1_2_ltr_ready(parent, child, NULL, NULL, NULL, NULL))) {
		pci_warn_once(child,
			      "suppressing ASPM L1.2 config: LTR/L1SS not ready (restore_failed=%u timing_failed=%u)\n",
			      READ_ONCE(link->aspm_l1_2_restore_failed) ||
			      READ_ONCE(child->l1ss_restore_failed) ||
			      READ_ONCE(parent->l1ss_restore_failed),
			      timing_failed);
		state &= ~PCIE_LINK_STATE_L1_2;
		suppressed_l1_2 = true;
		/*
		 * A live DEVCTL2 read can fail even when neither partner
		 * has a pending restore.  Use the same bounded retry path
		 * before accepting the suppressed state as final.
		 */
		if (!timing_failed && pcie_aspm_partner_ltr_ok(parent) &&
		    pcie_aspm_partner_ltr_ok(child))
			ltr_retry_failed = true;
	}

	wanted = state;

	/* Spec says both ports must be in D0 before enabling PCI PM substates*/
	if (READ_ONCE(parent->current_state) != PCI_D0 ||
	    READ_ONCE(child->current_state) != PCI_D0) {
		u32 deferred_state;

		if (!resync && link->aspm_enabled == state) {
			if (ltr_retry_failed) {
				WRITE_ONCE(parent->aspm_l1ss_resync, 1);
				if (schedule_retry)
					pcie_aspm_schedule_retry_locked(parent,
									link);
			} else {
				WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
			}
			return 0;
		}
		deferred_state = state & ~PCIE_LINK_STATE_L1_SS_PCIPM;
		if (wanted & PCIE_LINK_STATE_L1_SS_PCIPM) {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			/*
			 * Order publishing aspm_pcipm_deferred before re-checking
			 * current_state; pairs with smp_mb() in
			 * pcie_aspm_pm_state_change_deferred().
			 */
			smp_mb();
			if (READ_ONCE(parent->current_state) == PCI_D0 &&
			    READ_ONCE(child->current_state) == PCI_D0) {
				WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
			} else {
				state = deferred_state;
			}
		} else {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
			state = deferred_state;
		}
	} else if (!ltr_retry_failed) {
		WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
	}

	/* Nothing to do if hardware and cache already match the requested state */
	if (!resync && link->aspm_enabled == state) {
		if (ltr_retry_failed) {
			WRITE_ONCE(parent->aspm_l1ss_resync, 1);
			if (schedule_retry)
				pcie_aspm_schedule_retry_locked(parent, link);
		}
		return 0;
	}
	/* Convert ASPM state to upstream/downstream ASPM register state */
	if (state & PCIE_LINK_STATE_L0S_UP)
		dwstream |= PCI_EXP_LNKCTL_ASPM_L0S;
	if (state & PCIE_LINK_STATE_L0S_DW)
		upstream |= PCI_EXP_LNKCTL_ASPM_L0S;
	if (state & PCIE_LINK_STATE_L1) {
		upstream |= PCI_EXP_LNKCTL_ASPM_L1;
		dwstream |= PCI_EXP_LNKCTL_ASPM_L1;
	}

	/*
	 * Per PCIe r6.2, sec 5.5.4, setting either or both of the enable
	 * bits for ASPM L1 PM Substates must be done while ASPM L1 is
	 * disabled. Disable L1 here and apply new configuration after L1SS
	 * configuration has been completed.
	 *
	 * Per sec 7.5.3.7, when disabling ASPM L1, software must disable
	 * it in the Downstream component prior to disabling it in the
	 * Upstream component, and ASPM L1 must be enabled in the Upstream
	 * component prior to enabling it in the Downstream component.
	 *
	 * Sec 7.5.3.7 also recommends programming the same ASPM Control
	 * value for all functions of a multi-function device.
	 */
	/* Disable all downstream functions BEFORE disabling upstream. */
	list_for_each_entry(fn, &linkbus->devices, bus_list) {
		r = pcie_config_aspm_dev(fn, 0);
		if (!ret)
			ret = r;
	}
	if (!ret)
		ret = pcie_config_aspm_dev(parent, 0);

	if (!ret && ((link->aspm_capable & PCIE_LINK_STATE_L1SS) ||
		     cleanup_pending)) {
		if (cleanup_pending) {
			ret = pcie_config_aspm_l1ss(link, 0);
			if (!ret && !(link->aspm_capable & PCIE_LINK_STATE_L1SS)) {
				ret = pci_commit_aspm_l1ss_disabled_locked(child);
				if (!ret) {
					WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 0);
					if (timing_failed) {
						WRITE_ONCE(link->aspm_l1ss_timing_failed, 0);
						WRITE_ONCE(child->l1ss_timing_failed, 0);
						WRITE_ONCE(parent->l1ss_timing_failed, 0);
						timing_failed = false;
					}
				}
			} else if (!ret) {
				u32 vals[4] = { 0 };
				bool has_l1ss = false;

				ret = pci_read_aspm_l1ss_raw_locked(child, vals,
								    &has_l1ss);
				if (!ret && has_l1ss &&
				    ((vals[1] | vals[3]) &
				     PCI_L1SS_CTL1_L1SS_MASK))
					ret = -EIO;
				if (!ret)
					WRITE_ONCE(link->aspm_l1ss_cleanup_pending, 0);
			}
		}
		if (!ret && (link->aspm_capable & PCIE_LINK_STATE_L1SS)) {
			if (timing_failed) {
				ret = pcie_aspm_restore_l1ss_timing_locked(link);
				if (!ret)
					timing_restored = true;
			}
			if (!ret) {
				ret = pcie_config_aspm_l1ss(link, state);
				if (!ret && (state & PCIE_LINK_STATE_L1SS))
					l1ss_programmed = true;
			}
		}
	}

	/* Enable upstream BEFORE enabling any downstream function. */
	if (!ret) {
		r = pcie_config_aspm_dev(parent, upstream);
		if (r)
			r = pcie_config_aspm_dev(parent, upstream);
		ret = r;
	}
	if (!ret) {
		list_for_each_entry(fn, &linkbus->devices, bus_list) {
			r = pcie_config_aspm_dev(fn, dwstream);
			if (r)
				r = pcie_config_aspm_dev(fn, dwstream);
			if (!ret)
				ret = r;
		}
	}

	if (ret) {
		/*
		 * On any failure, symmetrically suppress ASPM child-first
		 * without unchecked re-enables, clear L1SS enables if
		 * programmed, invalidate cached state, and request resync.
		 */
		pcie_aspm_suppress_bus_hw_locked(parent, child, l1ss_programmed);
		link->aspm_enabled = 0;
		WRITE_ONCE(link->aspm_hw_l1ss, 0);
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (schedule_retry)
			pcie_aspm_schedule_retry_locked(parent, link);
		return ret;
	}

	if (timing_restored) {
		bool partners_ready = pcie_aspm_partner_ltr_ok(parent) &&
				      pcie_aspm_partner_ltr_ok(child);
		bool ltr_ok = partners_ready &&
			      pcie_aspm_l1_2_ltr_ready(parent, child,
						       NULL, NULL, NULL, NULL);

		WRITE_ONCE(link->aspm_l1ss_timing_failed, 0);
		WRITE_ONCE(child->l1ss_timing_failed, 0);
		WRITE_ONCE(parent->l1ss_timing_failed, 0);
		if (ltr_ok) {
			WRITE_ONCE(link->aspm_l1_2_ltr_pending, 0);
			WRITE_ONCE(link->aspm_l1_2_restore_failed, 0);
			WRITE_ONCE(child->ltr_restore_failed, 0);
			WRITE_ONCE(parent->ltr_restore_failed, 0);
			WRITE_ONCE(child->l1ss_restore_failed, 0);
			WRITE_ONCE(parent->l1ss_restore_failed, 0);
			if (suppressed_l1_2) {
				WRITE_ONCE(parent->aspm_l1ss_resync, 1);
				if (schedule_retry &&
				    !(READ_ONCE(link->aspm_sleep_disable) &
				      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
					WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
					/*
					 * Pairs with smp_mb() in
					 * pcie_aspm_pm_state_change_deferred().
					 */
					smp_mb();
					if (READ_ONCE(parent->current_state) == PCI_D0 &&
					    READ_ONCE(child->current_state) == PCI_D0)
						pcie_aspm_pm_state_change_deferred(parent);
				}
			}
		} else {
			/*
			 * Timing recovered while DEVCTL2/LTR validity remains
			 * unresolved: retain an explicit pending LTR
			 * reconciliation state alongside L1.2 suppression
			 * until DEVCTL2/LTR validity is established.
			 */
			WRITE_ONCE(link->aspm_l1_2_ltr_pending, 1);
			WRITE_ONCE(link->aspm_l1_2_restore_failed, 1);
			WRITE_ONCE(child->l1ss_restore_failed, 1);
			WRITE_ONCE(parent->l1ss_restore_failed, 1);
			if (suppressed_l1_2 && partners_ready)
				ltr_retry_failed = true;
		}
	} else if (ltr_recovered) {
		WRITE_ONCE(link->aspm_l1_2_ltr_pending, 0);
		WRITE_ONCE(link->aspm_l1_2_restore_failed, 0);
		WRITE_ONCE(child->ltr_restore_failed, 0);
		WRITE_ONCE(parent->ltr_restore_failed, 0);
		WRITE_ONCE(child->l1ss_restore_failed, 0);
		WRITE_ONCE(parent->l1ss_restore_failed, 0);
	}

	/*
	 * Update latest ASPM/L1SS configuration in saved context atomically.
	 * On failure, previous saved snapshots remain untouched, hardware is
	 * suppressed child-first, and enabled hardware shadows are invalidated.
	 */
	snap_ret = pcie_aspm_snapshot_link_locked(link);
	if (did_snapshot)
		*did_snapshot = true;
	if (snap_ret) {
		pcie_aspm_suppress_bus_hw_locked(parent, child,
						 (link->aspm_capable &
						  PCIE_LINK_STATE_L1SS) ||
						 l1ss_programmed);
		link->aspm_enabled = 0;
		WRITE_ONCE(link->aspm_hw_l1ss, 0);
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (schedule_retry)
			pcie_aspm_schedule_retry_locked(parent, link);
		return snap_ret;
	}

	link->aspm_enabled = state;
	WRITE_ONCE(link->aspm_hw_l1ss, state & PCIE_LINK_STATE_L1SS);

	if (ltr_retry_failed) {
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (schedule_retry)
			pcie_aspm_schedule_retry_locked(parent, link);
	}
	if (pcie_aspm_ltr_pending(parent))
		any_ltr_pending = true;
	list_for_each_entry(fn, &linkbus->devices, bus_list) {
		if (!pci_channel_offline(fn) && pcie_aspm_ltr_pending(fn)) {
			any_ltr_pending = true;
			if (READ_ONCE(fn->current_state) != PCI_D0)
				WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
		}
	}
	if (!READ_ONCE(parent->aspm_l1ss_resync) &&
	    !READ_ONCE(link->clkpm_resync) && !any_ltr_pending)
		WRITE_ONCE(parent->aspm_retry_count, 0);
	return 0;
}

static int pcie_config_aspm_link_locked(struct pcie_link_state *link, u32 state)
{
	return __pcie_config_aspm_link_locked(link, state, true, NULL);
}

static void pcie_config_aspm_link(struct pcie_link_state *link, u32 state)
{
	unsigned long flags;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	pcie_config_aspm_link_locked(link, state);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}

static void pcie_config_aspm_path(struct pcie_link_state *link)
{
	while (link) {
		pcie_config_aspm_link(link, policy_to_aspm_state(link));
		link = link->parent;
	}
}

static void free_link_state(struct pcie_link_state *link)
{
	struct pci_dev *pdev = link->pdev;
	unsigned long flags;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	WRITE_ONCE(pdev->aspm_l1ss_resync, 0);
	WRITE_ONCE(pdev->aspm_pcipm_deferred, 0);
	WRITE_ONCE(pdev->l1ss_unmanaged_restore_pending, 0);
	pdev->aspm_unmanaged_saved_aspmc = 0;
	pdev->aspm_unmanaged_cache_gen++;
	pdev->l1ss_canon_child = NULL;
	WRITE_ONCE(pdev->l1ss_recovery_failed, 0);
	WRITE_ONCE(pdev->l1ss_driver_failed, 0);
	pdev->l1ss_link_gen++;
	pdev->link_state = NULL;
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	kfree(link);
}

static int pcie_aspm_sanity_check(struct pci_dev *pdev)
{
	struct pci_dev *child;
	u32 reg32;

	/*
	 * Some functions in a slot might not all be PCIe functions,
	 * very strange. Disable ASPM for the whole slot
	 */
	list_for_each_entry(child, &pdev->subordinate->devices, bus_list) {
		if (!pci_is_pcie(child))
			return -EINVAL;

		/*
		 * If ASPM is disabled then we're not going to change
		 * the BIOS state. It's safe to continue even if it's a
		 * pre-1.1 device
		 */

		if (aspm_disabled)
			continue;

		/*
		 * Disable ASPM for pre-1.1 PCIe device, we follow MS to use
		 * RBER bit to determine if a function is 1.1 version device
		 */
		pcie_capability_read_dword(child, PCI_EXP_DEVCAP, &reg32);
		if (!(reg32 & PCI_EXP_DEVCAP_RBER) && !aspm_force) {
			pci_info(child, "disabling ASPM on pre-1.1 PCIe device.  You can enable it with 'pcie_aspm=force'\n");
			return -EINVAL;
		}
	}
	return 0;
}

static struct pcie_link_state *alloc_pcie_link_state(struct pci_dev *pdev)
{
	struct pcie_link_state *link;
	struct pci_dev *fn0;

	fn0 = pdev->subordinate ? pci_function_0(pdev->subordinate) : NULL;
	if (!fn0)
		return NULL;

	link = kzalloc_obj(*link);
	if (!link)
		return NULL;

	INIT_LIST_HEAD(&link->sibling);
	link->pdev = pdev;
	link->downstream = fn0;

	/*
	 * Root Ports and PCI/PCI-X to PCIe Bridges are roots of PCIe
	 * hierarchies.  Note that some PCIe host implementations omit
	 * the root ports entirely, in which case a downstream port on
	 * a switch may become the root of the link state chain for all
	 * its subordinate endpoints.
	 */
	if (pci_pcie_type(pdev) == PCI_EXP_TYPE_ROOT_PORT ||
	    pci_pcie_type(pdev) == PCI_EXP_TYPE_PCIE_BRIDGE ||
	    !pdev->bus->parent->self) {
		link->root = link;
	} else {
		struct pcie_link_state *parent;

		parent = pdev->bus->parent->self->link_state;
		if (!parent) {
			kfree(link);
			return NULL;
		}

		link->parent = parent;
		link->root = link->parent->root;
	}

	list_add(&link->sibling, &link_list);
	{
		unsigned long flags;

		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pdev->l1ss_canon_child != fn0) {
			pdev->l1ss_canon_child = fn0;
			pdev->l1ss_link_gen++;
			WRITE_ONCE(pdev->l1ss_recovery_failed, 0);
			WRITE_ONCE(pdev->l1ss_driver_failed, 0);
			WRITE_ONCE(pdev->l1ss_timing_failed, 0);
			WRITE_ONCE(pdev->l1ss_restore_failed, 0);
			WRITE_ONCE(pdev->l1ss_unmanaged_restore_pending, 0);
			pdev->aspm_unmanaged_saved_aspmc = 0;
			pdev->aspm_unmanaged_cache_gen++;
		}
		pdev->link_state = link;
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	}
	return link;
}

void pcie_aspm_refresh_sysfs_visibility(struct pci_dev *parent)
{
	struct pci_dev *stack_devs[PCIE_ASPM_SNAP_STACK_MAX];
	struct pci_dev **devs = stack_devs;
	struct pci_dev **heap_devs = NULL;
	struct pci_dev *child;
	unsigned int ndevs = 0, i = 0;

	if (!parent)
		return;

	down_read(&pci_bus_sem);
	if (parent->subordinate) {
		list_for_each_entry(child, &parent->subordinate->devices,
				    bus_list)
			ndevs++;
		if (ndevs > PCIE_ASPM_SNAP_STACK_MAX) {
			heap_devs = kmalloc_array(ndevs, sizeof(*heap_devs),
						  GFP_KERNEL);
			if (heap_devs)
				devs = heap_devs;
			else
				ndevs = PCIE_ASPM_SNAP_STACK_MAX;
		}
		list_for_each_entry(child, &parent->subordinate->devices,
				    bus_list) {
			if (i >= ndevs)
				break;
			devs[i++] = pci_dev_get(child);
		}
	}
	up_read(&pci_bus_sem);

	for (ndevs = 0; ndevs < i; ndevs++) {
		if (device_is_registered(&devs[ndevs]->dev))
			sysfs_update_group(&devs[ndevs]->dev.kobj,
					   &aspm_ctrl_attr_group);
		pci_dev_put(devs[ndevs]);
	}
	kfree(heap_devs);
}

/*
 * pcie_aspm_init_link_state: Initiate PCI express link state.
 * It is called after the pcie and its children devices are scanned.
 * @pdev: the root port or switch downstream port
 */
void pcie_aspm_init_link_state(struct pci_dev *pdev)
{
	struct pcie_link_state *link;
	bool refresh_sysfs = false;
	int blacklist;

	if (!aspm_support_enabled) {
		if (pdev && pcie_downstream_port(pdev) && pdev->subordinate) {
			struct pci_dev *fn0;

			down_read(&pci_bus_sem);
			fn0 = pci_function_0(pdev->subordinate);
			if (fn0) {
				unsigned long flags;

				spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
				if (pdev->l1ss_canon_child != fn0) {
					pdev->l1ss_canon_child = fn0;
					pdev->l1ss_link_gen++;
					WRITE_ONCE(pdev->l1ss_recovery_failed, 0);
					WRITE_ONCE(pdev->l1ss_driver_failed, 0);
					WRITE_ONCE(pdev->l1ss_timing_failed, 0);
					WRITE_ONCE(pdev->l1ss_restore_failed, 0);
					WRITE_ONCE(pdev->l1ss_unmanaged_restore_pending, 0);
					pdev->aspm_unmanaged_saved_aspmc = 0;
					pdev->aspm_unmanaged_cache_gen++;
				}
				spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
			}
			up_read(&pci_bus_sem);
		}
		return;
	}

	blacklist = !!pcie_aspm_sanity_check(pdev);

	if (pdev->link_state) {
		WRITE_ONCE(pdev->aspm_l1ss_resync, 1);
		return;
	}

	/*
	 * We allocate pcie_link_state for the component on the upstream
	 * end of a Link, so there's nothing to do unless this device is
	 * downstream port.
	 */
	if (!pcie_downstream_port(pdev))
		return;

	/* VIA has a strange chipset, root port is under a bridge */
	if (pci_pcie_type(pdev) == PCI_EXP_TYPE_ROOT_PORT &&
	    pdev->bus->self)
		return;

	down_read(&pci_bus_sem);
	if (list_empty(&pdev->subordinate->devices))
		goto out;

	mutex_lock(&aspm_lock);
	link = alloc_pcie_link_state(pdev);
	if (!link)
		goto unlock;
	/*
	 * Setup initial ASPM state. Note that we need to configure
	 * upstream links also because capable state of them can be
	 * update through pcie_aspm_cap_init().
	 */
	pcie_aspm_cap_init(link, blacklist);

	/* Setup initial Clock PM state */
	pcie_clkpm_cap_init(link, blacklist);
	pcie_clkpm_override_default_link_state(link);

	/*
	 * At this stage drivers haven't had an opportunity to change the
	 * link policy setting. Enabling ASPM on broken hardware can cripple
	 * it even before the driver has had a chance to disable ASPM, so
	 * default to a safe level right now. If we're enabling ASPM beyond
	 * the BIOS's expectation, we'll do so once pci_enable_device() is
	 * called.
	 */
	if (aspm_policy != POLICY_POWERSAVE &&
	    aspm_policy != POLICY_POWER_SUPERSAVE) {
		pcie_config_aspm_path(link);
		pcie_set_clkpm(link, policy_to_clkpm_state(link));
	}

	refresh_sysfs = true;

unlock:
	mutex_unlock(&aspm_lock);
out:
	up_read(&pci_bus_sem);
	if (refresh_sysfs)
		pcie_aspm_refresh_sysfs_visibility(pdev);
}

void pci_configure_ltr(struct pci_dev *pdev)
{
	struct pci_host_bridge *host = pci_find_host_bridge(pdev->bus);
	struct pci_dev *bridge;
	unsigned long flags;
	u32 cap = 0;
	u16 ctl = 0, verify = 0;
	int ret;

	if (!pci_is_pcie(pdev))
		return;

	ret = pcibios_err_to_errno(
		pcie_capability_read_dword(pdev, PCI_EXP_DEVCAP2, &cap));
	if (ret || PCI_POSSIBLE_ERROR(cap) || !(cap & PCI_EXP_DEVCAP2_LTR))
		return;

	ret = pcibios_err_to_errno(
		pcie_capability_read_word(pdev, PCI_EXP_DEVCTL2, &ctl));
	if (ret || PCI_POSSIBLE_ERROR(ctl))
		return;

	if (ctl & PCI_EXP_DEVCTL2_LTR_EN) {
		if (pci_pcie_type(pdev) == PCI_EXP_TYPE_ROOT_PORT) {
			pdev->ltr_path = 1;
			return;
		}

		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pcie_aspm_upstream_ltr_ready_locked(pdev))
			pdev->ltr_path = 1;
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return;
	}

	if (!host->native_ltr)
		return;

	/*
	 * Software must not enable LTR in an Endpoint unless the Root
	 * Complex and all intermediate Switches indicate support for LTR.
	 * PCIe r4.0, sec 6.18.
	 */
	if (pci_pcie_type(pdev) == PCI_EXP_TYPE_ROOT_PORT) {
		if (!pcibios_err_to_errno(
			pcie_capability_set_word(pdev, PCI_EXP_DEVCTL2,
						 PCI_EXP_DEVCTL2_LTR_EN)) &&
		    !pcibios_err_to_errno(
			pcie_capability_read_word(pdev, PCI_EXP_DEVCTL2,
						  &verify)) &&
		    !PCI_POSSIBLE_ERROR(verify) &&
		    (verify & PCI_EXP_DEVCTL2_LTR_EN))
			pdev->ltr_path = 1;
		return;
	}

	/*
	 * If we're configuring a hot-added device, LTR was likely
	 * disabled in the upstream bridge, so re-enable it before enabling
	 * it in the new device.
	 */
	bridge = pci_upstream_bridge(pdev);
	if (bridge && bridge->ltr_path) {
		if (pci_bridge_reconfigure_ltr(pdev)) {
			pci_warn(pdev,
				 "skipping LTR enable: upstream bridge LTR reconfiguration failed\n");
			return;
		}
		if (!pcibios_err_to_errno(
			pcie_capability_set_word(pdev, PCI_EXP_DEVCTL2,
						 PCI_EXP_DEVCTL2_LTR_EN)) &&
		    !pcibios_err_to_errno(
			pcie_capability_read_word(pdev, PCI_EXP_DEVCTL2,
						  &verify)) &&
		    !PCI_POSSIBLE_ERROR(verify) &&
		    (verify & PCI_EXP_DEVCTL2_LTR_EN))
			pdev->ltr_path = 1;
	}
}

/* Recheck latencies and update aspm_capable for links under the root */
static void pcie_update_aspm_capable(struct pcie_link_state *root)
{
	struct pcie_link_state *link;
	BUG_ON(root->parent);
	list_for_each_entry(link, &link_list, sibling) {
		if (link->root != root)
			continue;
		link->aspm_capable = link->aspm_support;
	}
	list_for_each_entry(link, &link_list, sibling) {
		struct pci_dev *child;
		struct pci_bus *linkbus = link->pdev->subordinate;
		if (link->root != root)
			continue;
		if (!linkbus || pci_function_0(linkbus) != link->downstream)
			continue;
		list_for_each_entry(child, &linkbus->devices, bus_list) {
			if ((pci_pcie_type(child) != PCI_EXP_TYPE_ENDPOINT) &&
			    (pci_pcie_type(child) != PCI_EXP_TYPE_LEG_END))
				continue;
			pcie_aspm_check_latency(child);
		}
	}
}

/* @pdev: the endpoint device; caller holds pci_bus_sem */
bool pcie_aspm_exit_link_state_locked(struct pci_dev *pdev)
{
	struct pci_dev *parent = pdev->bus ? pdev->bus->self : NULL;
	struct pcie_link_state *link, *root, *parent_link;
	bool link_freed = false;

	lockdep_assert_held(&pci_bus_sem);

	if (!parent)
		return false;
	if (!parent->link_state) {
		unsigned long flags;

		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		pdev->aspm_unmanaged_saved_aspmc = 0;
		if (pdev == parent->l1ss_canon_child ||
		    (!parent->l1ss_canon_child && PCI_FUNC(pdev->devfn) == 0)) {
			parent->l1ss_canon_child = NULL;
			WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
			parent->aspm_unmanaged_saved_aspmc = 0;
			parent->aspm_unmanaged_cache_gen++;
			WRITE_ONCE(parent->l1ss_recovery_failed, 0);
			WRITE_ONCE(parent->l1ss_driver_failed, 0);
			parent->l1ss_link_gen++;
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return false;
	}

	mutex_lock(&aspm_lock);

	link = parent->link_state;
	if (!link)
		goto out;
	root = link->root;
	parent_link = link->parent;

	/*
	 * Free the parent link state, no later than function 0 (i.e.
	 * link->downstream) being removed.
	 *
	 * Do not free the link state any earlier. If function 0 is a
	 * switch upstream port, this link state is parent_link to all
	 * subordinate ones.
	 */
	if (pdev != link->downstream) {
		pdev->aspm_unmanaged_saved_aspmc = 0;
		goto out;
	}

	pcie_config_aspm_link(link, 0);
	list_del(&link->sibling);
	free_link_state(link);
	link_freed = true;

	/* Recheck latencies and configure upstream links */
	if (parent_link) {
		pcie_update_aspm_capable(root);
		pcie_config_aspm_path(parent_link);
	}

 out:
	mutex_unlock(&aspm_lock);
	return link_freed;
}

/* @pdev: the endpoint device */
void pcie_aspm_exit_link_state(struct pci_dev *pdev)
{
	struct pci_dev *parent = NULL;
	bool link_freed;

	down_read(&pci_bus_sem);
	link_freed = pcie_aspm_exit_link_state_locked(pdev);
	if (link_freed && pdev->bus && pdev->bus->self)
		parent = pci_dev_get(pdev->bus->self);
	up_read(&pci_bus_sem);

	if (parent) {
		pcie_aspm_refresh_sysfs_visibility(parent);
		pci_dev_put(parent);
	}
}

/*
 * @pdev: the root port or switch downstream port
 * @locked: whether pci_bus_sem is held
 */
void pcie_aspm_pm_state_change(struct pci_dev *pdev, bool locked)
{
	struct pcie_link_state *link;
	unsigned long flags;
	bool reset_active = false;

	/* Unlocked hint only; pdev->link_state is validated under aspm_lock. */
	if (aspm_disabled || !READ_ONCE(pdev->link_state))
		return;

	/*
	 * Never take pci_bus_sem synchronously while a reset guard is active
	 * on this port (which may run under device_lock): defer ASPM
	 * reconciliation under aspm_l1ss_hw_lock so the final reset release
	 * schedules aspm_pm_work outside device_lock.
	 */
	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (pdev->l1ss_reset_count) {
		pdev->l1ss_reset_deferred = 1;
		WRITE_ONCE(pdev->aspm_l1ss_resync, 1);
		reset_active = true;
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	if (reset_active)
		return;

	/*
	 * Devices changed PM state, we should recheck if latency
	 * meets all functions' requirement
	 */
	if (!locked)
		down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	/* free_link_state() clears pdev->link_state under aspm_lock. */
	link = pdev->link_state;
	if (link && link->pdev->subordinate &&
	    pci_function_0(link->pdev->subordinate) == link->downstream) {
		struct pcie_link_state *cur;

		pcie_update_aspm_capable(link->root);
		pcie_config_aspm_path(link);
		for (cur = link; cur; cur = cur->parent)
			pcie_set_clkpm(cur, policy_to_clkpm_state(cur));
	}
	mutex_unlock(&aspm_lock);
	if (!locked)
		up_read(&pci_bus_sem);
}

void pcie_aspm_powersave_config_link(struct pci_dev *pdev)
{
	struct pcie_link_state *link;

	if (aspm_disabled || !READ_ONCE(pdev->link_state))
		return;

	if (aspm_policy != POLICY_POWERSAVE &&
	    aspm_policy != POLICY_POWER_SUPERSAVE)
		return;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pdev->link_state;
	if (link) {
		pcie_config_aspm_path(link);
		pcie_set_clkpm(link, policy_to_clkpm_state(link));
	}
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);
}

static struct pcie_link_state *pcie_aspm_get_link(struct pci_dev *pdev)
{
	struct pci_dev *bridge;

	if (!pci_is_pcie(pdev))
		return NULL;

	bridge = pci_upstream_bridge(pdev);
	if (!bridge || !pci_is_pcie(bridge))
		return NULL;

	return bridge->link_state;
}

static u8 pci_calc_aspm_disable_mask(int state)
{
	state &= ~PCIE_LINK_STATE_CLKPM;

	/* L1 PM substates require L1 */
	if (state & PCIE_LINK_STATE_L1)
		state |= PCIE_LINK_STATE_L1SS;

	return state;
}

static u8 pci_calc_aspm_enable_mask(int state)
{
	state &= ~PCIE_LINK_STATE_CLKPM;

	/* L1 PM substates require L1 */
	if (state & PCIE_LINK_STATE_L1SS)
		state |= PCIE_LINK_STATE_L1;

	return state;
}

static int __pci_disable_link_state(struct pci_dev *pdev, int state, bool locked)
{
	struct pcie_link_state *link;

	if (!locked)
		down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		if (!locked)
			up_read(&pci_bus_sem);
		return -EINVAL;
	}
	/*
	 * A driver requested that ASPM be disabled on this device, but
	 * if we might not have permission to manage ASPM (e.g., on ACPI
	 * systems we have to observe the FADT ACPI_FADT_NO_ASPM bit and
	 * the _OSC method), previously we chose to not honor disable
	 * request in that case. Windows has a similar mechanism using
	 * "PciASPMOptOut", which is also ignored in this situation.
	 *
	 * Not honoring the requests to disable ASPM, however, led to
	 * drivers forcing ASPM off on their own. As such changes of ASPM
	 * state are not tracked by this service driver, the state kept here
	 * became out of sync.
	 *
	 * Therefore, honor ASPM disable requests even when OS does not have
	 * ASPM control. Plain disable for ASPM is assumed to be slightly
	 * safer than fully managing it.
	 */
	if (aspm_disabled)
		pci_warn(pdev, "OS doesn't have ASPM control, disabling ASPM anyway\n");

	link->aspm_disable |= pci_calc_aspm_disable_mask(state);
	pcie_config_aspm_link(link, policy_to_aspm_state(link));

	if (state & PCIE_LINK_STATE_CLKPM)
		link->clkpm_disable = 1;
	pcie_set_clkpm(link, policy_to_clkpm_state(link));
	mutex_unlock(&aspm_lock);
	if (!locked)
		up_read(&pci_bus_sem);

	return 0;
}

int pci_disable_link_state_locked(struct pci_dev *pdev, int state)
{
	lockdep_assert_held_read(&pci_bus_sem);

	return __pci_disable_link_state(pdev, state, true);
}
EXPORT_SYMBOL(pci_disable_link_state_locked);

/**
 * pci_disable_link_state - Disable device's link state
 * @pdev: PCI device
 * @state: ASPM link state to disable
 *
 * Disable device's link state so the link will never enter specific states.
 *
 * Return: 0 or a negative errno
 */
int pci_disable_link_state(struct pci_dev *pdev, int state)
{
	return __pci_disable_link_state(pdev, state, false);
}
EXPORT_SYMBOL(pci_disable_link_state);

static int __pci_enable_link_state(struct pci_dev *pdev, int state, bool locked)
{
	struct pcie_link_state *link;

	/*
	 * A driver requested that ASPM be enabled on this device, but
	 * if we don't have permission to manage ASPM (e.g., on ACPI
	 * systems we have to observe the FADT ACPI_FADT_NO_ASPM bit and
	 * the _OSC method), we can't honor that request.
	 */
	if (aspm_disabled) {
		pci_warn(pdev, "can't override BIOS ASPM; OS doesn't have ASPM control\n");
		return -EPERM;
	}

	if (!locked)
		down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		if (!locked)
			up_read(&pci_bus_sem);
		return -EINVAL;
	}
	link->aspm_default = pci_calc_aspm_enable_mask(state);
	pcie_config_aspm_link(link, policy_to_aspm_state(link));

	link->clkpm_default = (state & PCIE_LINK_STATE_CLKPM) ? 1 : 0;
	pcie_set_clkpm(link, policy_to_clkpm_state(link));
	mutex_unlock(&aspm_lock);
	if (!locked)
		up_read(&pci_bus_sem);

	return 0;
}

/**
 * pci_enable_link_state - Clear and set the default device link state so that
 * the link may be allowed to enter the specified states. Note that if the
 * BIOS didn't grant ASPM control to the OS, this does nothing because we can't
 * touch the LNKCTL register. Also note that this does not enable states
 * disabled by pci_disable_link_state(). Return 0 or a negative errno.
 *
 * Note: Ensure devices are in D0 before enabling PCI-PM L1 PM Substates, per
 * PCIe r6.0, sec 5.5.4.
 *
 * @pdev: PCI device
 * @state: Mask of ASPM link states to enable
 */
int pci_enable_link_state(struct pci_dev *pdev, int state)
{
	return __pci_enable_link_state(pdev, state, false);
}
EXPORT_SYMBOL(pci_enable_link_state);

/**
 * pci_enable_link_state_locked - Clear and set the default device link state
 * so that the link may be allowed to enter the specified states. Note that if
 * the BIOS didn't grant ASPM control to the OS, this does nothing because we
 * can't touch the LNKCTL register. Also note that this does not enable states
 * disabled by pci_disable_link_state(). Return 0 or a negative errno.
 *
 * Note: Ensure devices are in D0 before enabling PCI-PM L1 PM Substates, per
 * PCIe r6.0, sec 5.5.4.
 *
 * @pdev: PCI device
 * @state: Mask of ASPM link states to enable
 *
 * Context: Caller holds pci_bus_sem read lock.
 */
int pci_enable_link_state_locked(struct pci_dev *pdev, int state)
{
	lockdep_assert_held_read(&pci_bus_sem);

	return __pci_enable_link_state(pdev, state, true);
}
EXPORT_SYMBOL(pci_enable_link_state_locked);

void pcie_aspm_remove_cap(struct pci_dev *pdev, u32 lnkcap)
{
	if (lnkcap & PCI_EXP_LNKCAP_ASPM_L0S)
		pdev->aspm_l0s_support = 0;
	if (lnkcap & PCI_EXP_LNKCAP_ASPM_L1)
		pdev->aspm_l1_support = 0;

	pci_info(pdev, "ASPM: Link Capabilities%s%s treated as unsupported to avoid device defect\n",
		 lnkcap & PCI_EXP_LNKCAP_ASPM_L0S ? " L0s" : "",
		 lnkcap & PCI_EXP_LNKCAP_ASPM_L1 ? " L1" : "");

}
EXPORT_SYMBOL_GPL(pcie_aspm_remove_cap);

static int pcie_aspm_set_policy(const char *val,
				const struct kernel_param *kp)
{
	int i;
	struct pcie_link_state *link;

	if (aspm_disabled)
		return -EPERM;
	i = sysfs_match_string(policy_str, val);
	if (i < 0)
		return i;
	if (i == aspm_policy)
		return 0;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	aspm_policy = i;
	list_for_each_entry(link, &link_list, sibling) {
		WRITE_ONCE(link->pdev->aspm_retry_count, 0);
		pcie_config_aspm_link(link, policy_to_aspm_state(link));
		pcie_set_clkpm(link, policy_to_clkpm_state(link));
	}
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);
	return 0;
}

static int pcie_aspm_get_policy(char *buffer, const struct kernel_param *kp)
{
	int i, cnt = 0;
	for (i = 0; i < ARRAY_SIZE(policy_str); i++)
		if (i == aspm_policy)
			cnt += sprintf(buffer + cnt, "[%s] ", policy_str[i]);
		else
			cnt += sprintf(buffer + cnt, "%s ", policy_str[i]);
	cnt += sprintf(buffer + cnt, "\n");
	return cnt;
}

module_param_call(policy, pcie_aspm_set_policy, pcie_aspm_get_policy,
	NULL, 0644);

/**
 * pcie_aspm_enabled - Check if PCIe ASPM has been enabled for a device.
 * @pdev: Target device.
 *
 * Relies on the upstream bridge's link_state being valid.  The link_state
 * is deallocated only when the last child of the bridge (i.e., @pdev or a
 * sibling) is removed, and the caller should be holding a reference to
 * @pdev, so this should be safe.
 */
bool pcie_aspm_enabled(struct pci_dev *pdev)
{
	struct pcie_link_state *link;
	unsigned long flags;
	bool enabled;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	link = pcie_aspm_get_link(pdev);
	enabled = link ? !!link->aspm_enabled : false;
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	return enabled;
}
EXPORT_SYMBOL_GPL(pcie_aspm_enabled);

static ssize_t aspm_attr_show_common(struct device *dev,
				     struct device_attribute *attr,
				     char *buf, u8 state)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pcie_link_state *link;
	bool enabled;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		up_read(&pci_bus_sem);
		return -ENODEV;
	}
	enabled = !!(link->aspm_enabled & state);
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);

	return sysfs_emit(buf, "%d\n", enabled ? 1 : 0);
}

static ssize_t aspm_attr_store_common(struct device *dev,
				      struct device_attribute *attr,
				      const char *buf, size_t len, u8 state)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pcie_link_state *link;
	bool state_enable;

	if (kstrtobool(buf, &state_enable) < 0)
		return -EINVAL;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		up_read(&pci_bus_sem);
		return -ENODEV;
	}

	if (state_enable) {
		link->aspm_disable &= ~state;
		/* need to enable L1 for substates */
		if (state & PCIE_LINK_STATE_L1SS)
			link->aspm_disable &= ~PCIE_LINK_STATE_L1;
	} else {
		link->aspm_disable |= state;
		if (state & PCIE_LINK_STATE_L1)
			link->aspm_disable |= PCIE_LINK_STATE_L1SS;
	}

	WRITE_ONCE(link->pdev->aspm_retry_count, 0);
	pcie_config_aspm_link(link, policy_to_aspm_state(link));

	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);

	return len;
}

#define ASPM_ATTR(_f, _s)						\
static ssize_t _f##_show(struct device *dev,				\
			 struct device_attribute *attr, char *buf)	\
{ return aspm_attr_show_common(dev, attr, buf, PCIE_LINK_STATE_##_s); }	\
									\
static ssize_t _f##_store(struct device *dev,				\
			  struct device_attribute *attr,		\
			  const char *buf, size_t len)			\
{ return aspm_attr_store_common(dev, attr, buf, len, PCIE_LINK_STATE_##_s); }

ASPM_ATTR(l0s_aspm, L0S)
ASPM_ATTR(l1_aspm, L1)
ASPM_ATTR(l1_1_aspm, L1_1)
ASPM_ATTR(l1_2_aspm, L1_2)
ASPM_ATTR(l1_1_pcipm, L1_1_PCIPM)
ASPM_ATTR(l1_2_pcipm, L1_2_PCIPM)

static ssize_t clkpm_show(struct device *dev,
			  struct device_attribute *attr, char *buf)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pcie_link_state *link;
	int enabled;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		up_read(&pci_bus_sem);
		return -ENODEV;
	}
	enabled = link->clkpm_enabled;
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);

	return sysfs_emit(buf, "%d\n", enabled);
}

static ssize_t clkpm_store(struct device *dev,
			   struct device_attribute *attr,
			   const char *buf, size_t len)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pcie_link_state *link;
	bool state_enable;

	if (kstrtobool(buf, &state_enable) < 0)
		return -EINVAL;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (!link) {
		mutex_unlock(&aspm_lock);
		up_read(&pci_bus_sem);
		return -ENODEV;
	}

	link->clkpm_disable = !state_enable;
	WRITE_ONCE(link->pdev->aspm_retry_count, 0);
	pcie_set_clkpm(link, policy_to_clkpm_state(link));

	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);

	return len;
}

static DEVICE_ATTR_RW(clkpm);
static DEVICE_ATTR_RW(l0s_aspm);
static DEVICE_ATTR_RW(l1_aspm);
static DEVICE_ATTR_RW(l1_1_aspm);
static DEVICE_ATTR_RW(l1_2_aspm);
static DEVICE_ATTR_RW(l1_1_pcipm);
static DEVICE_ATTR_RW(l1_2_pcipm);

static struct attribute *aspm_ctrl_attrs[] = {
	&dev_attr_clkpm.attr,
	&dev_attr_l0s_aspm.attr,
	&dev_attr_l1_aspm.attr,
	&dev_attr_l1_1_aspm.attr,
	&dev_attr_l1_2_aspm.attr,
	&dev_attr_l1_1_pcipm.attr,
	&dev_attr_l1_2_pcipm.attr,
	NULL
};

static umode_t aspm_ctrl_attrs_are_visible(struct kobject *kobj,
					   struct attribute *a, int n)
{
	struct device *dev = kobj_to_dev(kobj);
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pcie_link_state *link;
	unsigned long flags;
	bool visible;
	static const u8 aspm_state_map[] = {
		PCIE_LINK_STATE_L0S,
		PCIE_LINK_STATE_L1,
		PCIE_LINK_STATE_L1_1,
		PCIE_LINK_STATE_L1_2,
		PCIE_LINK_STATE_L1_1_PCIPM,
		PCIE_LINK_STATE_L1_2_PCIPM,
	};

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	link = pcie_aspm_get_link(pdev);
	if (aspm_disabled || !link) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return 0;
	}
	visible = (n == 0) ? !!link->clkpm_capable :
		  !!(link->aspm_capable & aspm_state_map[n - 1]);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	return visible ? a->mode : 0;
}

const struct attribute_group aspm_ctrl_attr_group = {
	.name = "link",
	.attrs = aspm_ctrl_attrs,
	.is_visible = aspm_ctrl_attrs_are_visible,
};

static int __init pcie_aspm_disable(char *str)
{
	if (!strcmp(str, "off")) {
		aspm_policy = POLICY_DEFAULT;
		aspm_disabled = true;
		aspm_support_enabled = false;
		pr_info("PCIe ASPM is disabled\n");
	} else if (!strcmp(str, "force")) {
		aspm_force = true;
		pr_info("PCIe ASPM is forcibly enabled\n");
	}
	return 1;
}

__setup("pcie_aspm=", pcie_aspm_disable);

void pcie_no_aspm(void)
{
	/*
	 * Disabling ASPM is intended to prevent the kernel from modifying
	 * existing hardware state, not to clear existing state. To that end:
	 * (a) set policy to POLICY_DEFAULT in order to avoid changing state
	 * (b) prevent userspace from changing policy
	 */
	if (!aspm_force) {
		aspm_policy = POLICY_DEFAULT;
		aspm_disabled = true;
	}
}

bool pcie_aspm_support_enabled(void)
{
	return aspm_support_enabled;
}

/**
 * pcie_aspm_sleep_disable - Temporarily suppress ASPM states (sleep or runtime hold)
 * @pdev: PCI device whose upstream link should avoid @state while held
 * @state: ASPM link states to suppress (PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1)
 *
 * Temporarily masks @state out of the link's active ASPM configuration via
 * link->aspm_sleep_disable (used across system sleep and for runtime driver
 * holds) without altering link->aspm_disable, link->aspm_default, or sysfs
 * overrides. Suppressing PCIE_LINK_STATE_L1 also disables L1 PM Substates
 * per PCIe r6.2 sec 5.5.4 while preserving L1SS-only suppression owned by
 * pcie_aspm_l1ss_sleep_begin_locked().
 *
 * Return: 0 on success (including when ASPM is disabled or unavailable),
 * or a negative errno on hardware error.
 */
int pcie_aspm_sleep_disable(struct pci_dev *pdev, int state)
{
	struct pcie_link_state *link;
	unsigned long flags;
	bool reconcile_clkpm = false;
	u8 mask, added;
	int ret = 0;

	mask = state & (PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1);
	if (!mask)
		return 0;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (aspm_disabled || !link || !link->downstream)
		goto out_unlock;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	added = mask & ~READ_ONCE(link->aspm_sleep_disable);
	WRITE_ONCE(link->aspm_sleep_disable,
		   READ_ONCE(link->aspm_sleep_disable) | mask);
	ret = pcie_config_aspm_link_locked(link, policy_to_aspm_state(link));
	if (ret && added) {
		WRITE_ONCE(link->aspm_sleep_disable,
			   READ_ONCE(link->aspm_sleep_disable) & ~added);
		if (!(READ_ONCE(link->aspm_sleep_disable) &
		      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
			if (READ_ONCE(link->pdev->aspm_l1ss_resync) ||
			    READ_ONCE(link->clkpm_resync))
				pcie_aspm_schedule_retry_locked(link->pdev,
								link);
			reconcile_clkpm = READ_ONCE(link->clkpm_resync);
		}
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	if (reconcile_clkpm)
		pcie_set_clkpm(link, policy_to_clkpm_state(link));

out_unlock:
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);
	return ret;
}
EXPORT_SYMBOL_GPL(pcie_aspm_sleep_disable);

/**
 * pcie_aspm_sleep_restore - Restore ASPM states suppressed by pcie_aspm_sleep_disable()
 * @pdev: PCI device whose upstream link was suppressed
 * @state: ASPM link states previously passed to pcie_aspm_sleep_disable()
 *
 * Clears @state from link->aspm_sleep_disable (ending a system-sleep or
 * runtime driver hold) and re-applies the link's configured ASPM policy
 * (including L1SS when permitted and both link ends are in PCI_D0).
 */
void pcie_aspm_sleep_restore(struct pci_dev *pdev, int state)
{
	struct pcie_link_state *link;
	unsigned long flags;
	bool reconcile_clkpm = false;
	u8 mask;

	mask = state & (PCIE_LINK_STATE_L0S | PCIE_LINK_STATE_L1);
	if (!mask)
		return;

	down_read(&pci_bus_sem);
	mutex_lock(&aspm_lock);
	link = pcie_aspm_get_link(pdev);
	if (aspm_disabled || !link || !link->downstream)
		goto out_unlock;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	WRITE_ONCE(link->aspm_sleep_disable,
		   READ_ONCE(link->aspm_sleep_disable) & ~mask);
	pcie_config_aspm_link_locked(link, policy_to_aspm_state(link));
	if (!(READ_ONCE(link->aspm_sleep_disable) &
	      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS)))
		reconcile_clkpm = READ_ONCE(link->clkpm_resync);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	if (reconcile_clkpm)
		pcie_set_clkpm(link, policy_to_clkpm_state(link));

out_unlock:
	mutex_unlock(&aspm_lock);
	up_read(&pci_bus_sem);
}
EXPORT_SYMBOL_GPL(pcie_aspm_sleep_restore);

#else /* !CONFIG_PCIEASPM */

void pcie_aspm_init_link_state(struct pci_dev *pdev)
{
	struct pci_dev *fn0;
	unsigned long flags;

	if (!pdev || !pcie_downstream_port(pdev) || !pdev->subordinate)
		return;

	down_read(&pci_bus_sem);
	fn0 = pci_function_0(pdev->subordinate);
	if (fn0) {
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pdev->l1ss_canon_child != fn0) {
			pdev->l1ss_canon_child = fn0;
			pdev->l1ss_link_gen++;
			WRITE_ONCE(pdev->l1ss_recovery_failed, 0);
			WRITE_ONCE(pdev->l1ss_driver_failed, 0);
			WRITE_ONCE(pdev->l1ss_timing_failed, 0);
			WRITE_ONCE(pdev->l1ss_restore_failed, 0);
			WRITE_ONCE(pdev->l1ss_unmanaged_restore_pending, 0);
			pdev->aspm_unmanaged_saved_aspmc = 0;
			pdev->aspm_unmanaged_cache_gen++;
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	}
	up_read(&pci_bus_sem);
}

bool pcie_aspm_exit_link_state_locked(struct pci_dev *pdev)
{
	struct pci_dev *parent = pdev->bus ? pdev->bus->self : NULL;
	unsigned long flags;

	if (!parent)
		return false;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	pdev->aspm_unmanaged_saved_aspmc = 0;
	if (pdev == parent->l1ss_canon_child ||
	    (!parent->l1ss_canon_child && PCI_FUNC(pdev->devfn) == 0)) {
		parent->l1ss_canon_child = NULL;
		WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
		parent->aspm_unmanaged_saved_aspmc = 0;
		parent->aspm_unmanaged_cache_gen++;
		WRITE_ONCE(parent->l1ss_recovery_failed, 0);
		WRITE_ONCE(parent->l1ss_driver_failed, 0);
		parent->l1ss_link_gen++;
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	return false;
}

void pcie_aspm_exit_link_state(struct pci_dev *pdev)
{
	pcie_aspm_exit_link_state_locked(pdev);
}

#endif /* CONFIG_PCIEASPM */

static bool pcie_aspm_port_suppressed_locked(struct pci_dev *parent)
{
	return parent && (READ_ONCE(parent->l1ss_recovery_failed) ||
			  READ_ONCE(parent->l1ss_driver_failed));
}

bool pcie_aspm_upstream_ltr_ready_locked(struct pci_dev *dev)
{
	struct pci_dev *bridge;

	for (bridge = pci_upstream_bridge(dev); bridge;
	     bridge = pci_upstream_bridge(bridge)) {
		u16 ctl = 0;
		int ret;

		if (!pci_is_pcie(bridge) || !pci_dev_ltr_path(bridge))
			return false;
		if (pci_channel_offline(bridge) ||
		    pcie_aspm_ltr_pending(bridge))
			return false;

		ret = pcibios_err_to_errno(
			pcie_capability_read_word(bridge, PCI_EXP_DEVCTL2,
						  &ctl));
		if (ret || PCI_POSSIBLE_ERROR(ctl) ||
		    !(ctl & PCI_EXP_DEVCTL2_LTR_EN))
			return false;
	}
	return true;
}

static int pcie_reconfigure_bridge_ltr_locked(struct pci_dev *bridge, bool deferred)
{
	struct pci_dev *parent;
	u16 ctl = 0;
	int ret;

	if (!bridge || !pci_is_pcie(bridge))
		return 0;

	/* Leave a bridge's own pending restore to its parent-first worker. */
	if (deferred && (pcie_aspm_ltr_pending(bridge) ||
			 READ_ONCE(bridge->current_state) != PCI_D0 ||
			 READ_ONCE(bridge->l1ss_reset_count) ||
			 pcie_aspm_port_suppressed_locked(bridge)))
		return -EAGAIN;

	if (IS_ENABLED(CONFIG_PCIEASPM)) {
		if (!pci_dev_ltr_path(bridge))
			return 0;
	} else {
		u32 cap = 0;

		ret = pcibios_err_to_errno(
			pcie_capability_read_dword(bridge, PCI_EXP_DEVCAP2,
						   &cap));
		if (ret || PCI_POSSIBLE_ERROR(cap))
			return ret ?: -EIO;
		if (!(cap & PCI_EXP_DEVCAP2_LTR))
			return -EIO;
	}

	parent = pci_upstream_bridge(bridge);
	if (parent) {
		ret = pcie_reconfigure_bridge_ltr_locked(parent, deferred);
		if (ret)
			return ret;
	}

	if (pci_channel_offline(bridge))
		return -EIO;

	if (pcie_aspm_ltr_pending(bridge)) {
		ret = pcie_aspm_retry_ltr_restore_locked(bridge);
		if (ret)
			return ret;
	}

	ret = pcibios_err_to_errno(
		pcie_capability_read_word(bridge, PCI_EXP_DEVCTL2, &ctl));
	if (!ret && PCI_POSSIBLE_ERROR(ctl))
		ret = -EIO;
	if (ret)
		return ret;

	if (!(ctl & PCI_EXP_DEVCTL2_LTR_EN)) {
		struct pci_host_bridge *host = pci_find_host_bridge(bridge->bus);

		if (host && !host->native_ltr)
			return -EIO;
		pci_dbg(bridge, "re-enabling LTR\n");
		ret = pcibios_err_to_errno(
			pcie_capability_set_word(bridge, PCI_EXP_DEVCTL2,
						 PCI_EXP_DEVCTL2_LTR_EN));
		if (ret)
			return ret;
		ret = pcibios_err_to_errno(
			pcie_capability_read_word(bridge, PCI_EXP_DEVCTL2,
						  &ctl));
		if (!ret && (PCI_POSSIBLE_ERROR(ctl) ||
			     !(ctl & PCI_EXP_DEVCTL2_LTR_EN)))
			ret = -EIO;
	}

	return ret;
}

int pci_bridge_reconfigure_ltr(struct pci_dev *pdev)
{
	struct pci_dev *bridge;
	unsigned long flags;
	int ret;

	bridge = pci_upstream_bridge(pdev);
	if (!bridge)
		return 0;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	ret = pcie_reconfigure_bridge_ltr_locked(bridge, false);
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	return ret;
}

/*
 * Policy-independent, topology-protected multifunction L1SS/ASPM restoration
 * used when managed ASPM reconciliation is unavailable (CONFIG_PCIEASPM=n,
 * pcie_aspm=off, or no link_state). Runs on aspm_pm_work under pci_bus_sem
 * so sibling functions can be disabled child-first before disabling parent L1.
 */
static u16 pcie_aspm_unmanaged_target_aspmc(struct pci_dev *dev)
{
	if (pci_aspm_unmanaged_cache_valid(dev))
		return READ_ONCE(dev->aspm_unmanaged_saved_aspmc) &
		       PCI_EXP_LNKCTL_ASPMC;
	if (READ_ONCE(dev->lnkctl_saved)) {
		struct pci_cap_saved_state *ps =
			pci_find_saved_cap(dev, PCI_CAP_ID_EXP);

		if (ps) {
			u16 *cap = (u16 *)&ps->cap.data[0];

			return cap[1] & PCI_EXP_LNKCTL_ASPMC;
		}
	}
	return 0;
}

static void pcie_aspm_clear_unmanaged_cache_locked(struct pci_dev *parent)
{
	struct pci_dev *fn;

	parent->aspm_unmanaged_saved_aspmc = 0;
	parent->aspm_unmanaged_cache_gen++;
	if (!parent->subordinate)
		return;
	list_for_each_entry(fn, &parent->subordinate->devices, bus_list)
		fn->aspm_unmanaged_saved_aspmc = 0;
}

static void pcie_aspm_unmanaged_l1ss_restore(struct pci_dev *parent)
{
	struct pci_dev *fn, *child = NULL;
	u16 plnkctl = 0, p_aspmc;
	unsigned long flags;
	bool retry = false;
	bool requeue_d0 = false;
	bool wait_fn_d0 = false;
	bool has_l1ss;
	int ret = 0;

	if (!parent || !READ_ONCE(parent->l1ss_unmanaged_restore_pending))
		return;

	down_read(&pci_bus_sem);
	if (!parent->subordinate ||
	    pcie_aspm_port_suppressed_locked(parent) ||
	    pci_channel_offline(parent)) {
		up_read(&pci_bus_sem);
		return;
	}

	list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
		if (!child && fn->l1ss)
			child = fn;
	}

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (!READ_ONCE(parent->l1ss_unmanaged_restore_pending))
		goto out_unlock;
	if (pcie_aspm_port_suppressed_locked(parent)) {
		pcie_aspm_clear_unmanaged_cache_locked(parent);
		WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
		goto out_unlock;
	}
	if (parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
		goto out_unlock;
	}
	if (child && pcie_aspm_link_managed(parent, child)) {
		pcie_aspm_clear_unmanaged_cache_locked(parent);
		WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
		goto out_unlock;
	}

	has_l1ss = child && parent->l1ss && child->l1ss &&
		   !pci_channel_offline(child);
	if (!has_l1ss) {
		if (pcie_aspm_ltr_pending(parent)) {
			if (READ_ONCE(parent->current_state) != PCI_D0) {
				/* Pair with smp_mb() in pcie_aspm_pm_state_change_deferred(). */
				smp_mb();
				if (READ_ONCE(parent->current_state) == PCI_D0)
					requeue_d0 = true;
				goto out_unlock;
			}
			if (pcie_aspm_retry_ltr_restore_locked(parent))
				retry = true;
		}
		list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
			if (!pcie_aspm_ltr_pending(fn) ||
			    pci_channel_offline(fn))
				continue;
			if (READ_ONCE(fn->current_state) != PCI_D0) {
				wait_fn_d0 = true;
				continue;
			}
			if (pcie_aspm_retry_ltr_restore_locked(fn))
				retry = true;
		}
		if (!retry && !wait_fn_d0) {
			pcie_aspm_clear_unmanaged_cache_locked(parent);
			WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
			WRITE_ONCE(parent->aspm_retry_count, 0);
		}
		goto out_unlock;
	}

	if (READ_ONCE(parent->current_state) != PCI_D0 ||
	    READ_ONCE(child->current_state) != PCI_D0) {
		/* Pair with smp_mb() in pcie_aspm_pm_state_change_deferred(). */
		smp_mb();
		if (READ_ONCE(parent->current_state) == PCI_D0 &&
		    READ_ONCE(child->current_state) == PCI_D0)
			requeue_d0 = true;
		goto out_unlock;
	}

	/*
	 * Capture pre-disable ASPMC on parent and untouched siblings once per
	 * restore generation so transient retries preserve pre-disable policy.
	 */
	ret = pcibios_err_to_errno(
		pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &plnkctl));
	if (!ret && PCI_POSSIBLE_ERROR(plnkctl))
		ret = -EIO;
	if (ret) {
		retry = true;
		goto out_unlock;
	}
	if (!READ_ONCE(parent->lnkctl_saved) &&
	    !pci_aspm_unmanaged_cache_valid(parent))
		parent->aspm_unmanaged_saved_aspmc =
			0x80 | FIELD_GET(PCI_EXP_LNKCTL_ASPMC, plnkctl);

	list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
		u16 cur = 0;

		ret = pcibios_err_to_errno(
			pcie_capability_read_word(fn, PCI_EXP_LNKCTL, &cur));
		if (!ret && PCI_POSSIBLE_ERROR(cur))
			ret = -EIO;
		if (ret) {
			retry = true;
			goto out_unlock;
		}
		if (!READ_ONCE(fn->lnkctl_saved) &&
		    !pci_aspm_unmanaged_cache_valid(fn)) {
			fn->aspm_unmanaged_cache_gen =
				parent->aspm_unmanaged_cache_gen;
			fn->aspm_unmanaged_saved_aspmc =
				0x80 | FIELD_GET(PCI_EXP_LNKCTL_ASPMC, cur);
		}
	}

	/* Disable all downstream functions before disabling upstream. */
	list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
		ret = pcie_lnkctl_clear_and_set_word(fn, PCI_EXP_LNKCTL_ASPMC,
						     0, NULL);
		if (ret) {
			retry = true;
			goto out_unlock;
		}
	}
	ret = pcie_lnkctl_clear_and_set_word(parent, PCI_EXP_LNKCTL_ASPMC,
					     0, NULL);
	if (ret) {
		retry = true;
		goto out_unlock;
	}

	/*
	 * Retry pending LTR/DEVCTL2 restore upstream then on every online D0
	 * downstream function before canonical fn 0 L1SS restoration.
	 */
	if (pcie_aspm_ltr_pending(parent) &&
	    pcie_aspm_retry_ltr_restore_locked(parent))
		retry = true;
	list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
		if (!pcie_aspm_ltr_pending(fn) || pci_channel_offline(fn))
			continue;
		if (READ_ONCE(fn->current_state) != PCI_D0) {
			wait_fn_d0 = true;
			continue;
		}
		if (pcie_aspm_retry_ltr_restore_locked(fn))
			retry = true;
	}

	/* Now parent LNKCTL has ASPMC == 0 so L1SS restores synchronously. */
	pci_restore_aspm_l1ss_state_locked(child);
	if (READ_ONCE(child->l1ss_timing_failed) ||
	    READ_ONCE(parent->l1ss_timing_failed)) {
		retry = true;
		goto out_unlock;
	}
	/* Retry a missed live LTR check only if the saved link wanted L1.2. */
	if (READ_ONCE(child->l1ss_restore_failed)) {
		struct pci_cap_saved_state *cl, *pl;

		cl = pci_find_saved_ext_cap(child, PCI_EXT_CAP_ID_L1SS);
		pl = pci_find_saved_ext_cap(parent, PCI_EXT_CAP_ID_L1SS);
		if (cl && pl && ((cl->cap.data[1] | pl->cap.data[1]) &
				 PCI_L1SS_CTL1_ASPM_L1_2))
			retry = true;
	}

	/* Re-enable parent L0s/L1 before downstream functions. */
	p_aspmc = pcie_aspm_unmanaged_target_aspmc(parent);
	ret = pcie_lnkctl_clear_and_set_word(parent, PCI_EXP_LNKCTL_ASPMC,
					     p_aspmc, NULL);
	if (!ret) {
		list_for_each_entry(fn, &parent->subordinate->devices, bus_list) {
			u16 f_aspmc = pcie_aspm_unmanaged_target_aspmc(fn);

			if ((f_aspmc & PCI_EXP_LNKCTL_ASPM_L1) &&
			    !(p_aspmc & PCI_EXP_LNKCTL_ASPM_L1))
				f_aspmc &= ~PCI_EXP_LNKCTL_ASPM_L1;
			ret = pcie_lnkctl_clear_and_set_word(fn,
							     PCI_EXP_LNKCTL_ASPMC,
							     f_aspmc, NULL);
			if (ret)
				break;
		}
	}
	if (ret) {
		pcie_aspm_suppress_bus_hw_locked(parent, child, false);
		WRITE_ONCE(child->l1ss_timing_failed, 1);
		WRITE_ONCE(parent->l1ss_timing_failed, 1);
		WRITE_ONCE(child->l1ss_restore_failed, 1);
		WRITE_ONCE(parent->l1ss_restore_failed, 1);
		retry = true;
		goto out_unlock;
	}

	if (!retry && !wait_fn_d0) {
		pcie_aspm_clear_unmanaged_cache_locked(parent);
		WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
		WRITE_ONCE(parent->aspm_retry_count, 0);
	}

out_unlock:
	if (requeue_d0 && !parent->l1ss_reset_count) {
		WRITE_ONCE(parent->aspm_retry_count, 0);
		pcie_aspm_queue_work(parent, 0);
	} else if (retry && !parent->l1ss_reset_count &&
		   READ_ONCE(parent->current_state) == PCI_D0 &&
		   (!has_l1ss || READ_ONCE(child->current_state) == PCI_D0) &&
		   READ_ONCE(parent->aspm_retry_count) < PCIE_ASPM_MAX_RETRIES) {
		WRITE_ONCE(parent->aspm_retry_count,
			   READ_ONCE(parent->aspm_retry_count) + 1);
		pcie_aspm_queue_work(parent, PCIE_ASPM_RETRY_DELAY);
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	up_read(&pci_bus_sem);
}

static void pcie_aspm_pm_work_fn(struct work_struct *work)
{
	struct pci_dev *pdev = container_of(to_delayed_work(work),
					    struct pci_dev, aspm_pm_work);

	/*
	 * Runs on system_freezable_wq with no PCI lock held. @pdev is pinned by
	 * the queueing caller and state is revalidated under PCI locks so a
	 * removed device or link is skipped safely without cancel_work_sync()
	 * under PCI locks.
	 */
#ifdef CONFIG_PCIEASPM
	pcie_aspm_pm_state_change(pdev, false);
#endif
	if (READ_ONCE(pdev->l1ss_unmanaged_restore_pending))
		pcie_aspm_unmanaged_l1ss_restore(pdev);
	pci_dev_put(pdev);
}

void pcie_aspm_init_dev(struct pci_dev *pdev)
{
	INIT_DELAYED_WORK(&pdev->aspm_pm_work, pcie_aspm_pm_work_fn);
}

/**
 * pcie_aspm_pm_state_change_deferred - Recheck ASPM from a freezable work item
 * @pdev: the root port or switch downstream port
 *
 * For callers that may run with pci_bus_sem held for read, such as runtime
 * resume reached from pci_walk_bus() in error recovery. Queues work when the
 * port has deferred PCI-PM L1SS or unmanaged multifunction L1SS recovery
 * waiting for D0; work is preallocated in struct pci_dev and coalesced per
 * port on system_freezable_wq.
 */
void pcie_aspm_pm_state_change_deferred(struct pci_dev *pdev)
{
	/* Order dev->current_state = PCI_D0 before checking deferred flags. */
	smp_mb();
	if (READ_ONCE(pdev->l1ss_unmanaged_restore_pending)
#ifdef CONFIG_PCIEASPM
	    || (!aspm_disabled && READ_ONCE(pdev->aspm_pcipm_deferred))
#endif
	   ) {
		WRITE_ONCE(pdev->aspm_retry_count, 0);
		pcie_aspm_queue_work(pdev, 0);
	}
}

static struct pci_dev *pcie_aspm_reset_port(struct pci_dev *pdev)
{
	if (!pdev || !pci_is_pcie(pdev))
		return NULL;
	if (pcie_downstream_port(pdev))
		return pdev;
	return pdev->bus ? pdev->bus->self : NULL;
}

/**
 * pcie_aspm_reset_begin - Defer ASPM policy programming during a link/fn reset
 * @pdev: Endpoint or downstream port entering a save/reset/restore sequence
 *
 * Prevents concurrent ASPM policy rechecks from programming reset-default
 * hardware or overwriting the pre-reset saved L1SS/LNKCTL snapshot while the
 * caller resets and restores the function. Safe to nest; does not hold
 * aspm_l1ss_hw_lock across the reset delay.
 */
void pcie_aspm_reset_begin(struct pci_dev *pdev)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	unsigned long flags;

	if (!parent)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	parent->l1ss_reset_count++;
	parent->l1ss_reset_gen++;
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}
EXPORT_SYMBOL_GPL(pcie_aspm_reset_begin);

void pcie_aspm_recovery_begin(struct pci_dev *pdev, u32 *reset_gen,
			      u32 *link_gen)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	unsigned long flags;

	if (!parent) {
		*reset_gen = 0;
		*link_gen = 0;
		return;
	}

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	parent->l1ss_reset_count++;
	*reset_gen = ++parent->l1ss_reset_gen;
	*link_gen = parent->l1ss_link_gen;
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}

void pcie_aspm_recovery_mark_failed(struct pci_dev *pdev)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	unsigned long flags;

	if (!parent)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	WRITE_ONCE(parent->l1ss_recovery_failed, 1);
	parent->l1ss_recovery_fail_gen = ++parent->l1ss_reset_gen;
	parent->l1ss_reset_deferred = 0;
	WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
	parent->aspm_unmanaged_saved_aspmc = 0;
	parent->aspm_unmanaged_cache_gen++;
#ifdef CONFIG_PCIEASPM
	WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
	WRITE_ONCE(parent->aspm_l1ss_resync, 0);
	if (parent->link_state)
		WRITE_ONCE(parent->link_state->clkpm_resync, 0);
#endif
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}
EXPORT_SYMBOL_GPL(pcie_aspm_recovery_mark_failed);

void pcie_aspm_driver_mark_failed(struct pci_dev *pdev)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	unsigned long flags;

	if (!parent)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	WRITE_ONCE(parent->l1ss_driver_failed, 1);
	parent->l1ss_driver_fail_gen = parent->l1ss_link_gen;
	parent->l1ss_reset_deferred = 0;
	WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
	parent->aspm_unmanaged_saved_aspmc = 0;
	parent->aspm_unmanaged_cache_gen++;
#ifdef CONFIG_PCIEASPM
	WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
	WRITE_ONCE(parent->aspm_l1ss_resync, 0);
	if (parent->link_state)
		WRITE_ONCE(parent->link_state->clkpm_resync, 0);
#endif
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
}
EXPORT_SYMBOL_GPL(pcie_aspm_driver_mark_failed);

void pcie_aspm_driver_clear_failed(struct pci_dev *pdev)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	struct pci_host_bridge *bridge;
	unsigned long flags;
	bool reconcile = false;
	bool notify_host = false;

	if (!parent)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (!READ_ONCE(parent->l1ss_driver_failed) ||
	    parent->l1ss_driver_fail_gen != parent->l1ss_link_gen) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return;
	}

	WRITE_ONCE(parent->l1ss_driver_failed, 0);
	if (!READ_ONCE(parent->l1ss_recovery_failed)) {
		if (parent->l1ss_reset_count) {
			parent->l1ss_reset_deferred = 1;
		} else {
			reconcile = true;
			notify_host = true;
#ifdef CONFIG_PCIEASPM
			if (!aspm_disabled && parent->link_state) {
				WRITE_ONCE(parent->aspm_retry_count, 0);
				WRITE_ONCE(parent->aspm_l1ss_resync, 1);
				WRITE_ONCE(parent->link_state->clkpm_resync, 1);
				WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			}
#endif
		}
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	if (reconcile)
		pcie_aspm_pm_state_change_deferred(parent);

	if (notify_host) {
		/* Order l1ss_driver_failed == 0 before host pending checks. */
		smp_mb();
		bridge = parent->bus ? pci_find_host_bridge(parent->bus) : NULL;
		if (bridge && bridge->pm_state_change)
			bridge->pm_state_change(bridge, parent);
	}
}
EXPORT_SYMBOL_GPL(pcie_aspm_driver_clear_failed);

void pci_restore_ltr_failed_locked(struct pci_dev *dev)
{
	struct pci_dev *parent = pcie_aspm_reset_port(dev);

	if (!dev || !parent)
		return;

	WRITE_ONCE(dev->ltr_restore_failed, 1);

#ifdef CONFIG_PCIEASPM
	if (!aspm_disabled && parent->link_state) {
		struct pcie_link_state *link = parent->link_state;
		bool affects_l1_2 = (dev == parent) ||
				    (dev == link->downstream);

		if (affects_l1_2) {
			WRITE_ONCE(parent->l1ss_restore_failed, 1);
			if (dev != parent)
				WRITE_ONCE(dev->l1ss_restore_failed, 1);
			WRITE_ONCE(link->aspm_l1_2_restore_failed, 1);
			if (!READ_ONCE(link->aspm_l1ss_timing_failed))
				WRITE_ONCE(link->aspm_l1_2_ltr_pending, 1);
		}
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (parent->l1ss_reset_count) {
			parent->l1ss_reset_deferred = 1;
		} else if (!(READ_ONCE(link->aspm_sleep_disable) &
			     (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			/*
			 * Pairs with smp_mb() in
			 * pcie_aspm_pm_state_change_deferred().
			 */
			smp_mb();
			if (READ_ONCE(parent->current_state) == PCI_D0 &&
			    (READ_ONCE(dev->current_state) == PCI_D0 ||
			     !link->downstream ||
			     READ_ONCE(link->downstream->current_state) == PCI_D0))
				pcie_aspm_pm_state_change_deferred(parent);
		}
		return;
	}
#endif
	if (dev == parent || dev->l1ss) {
		WRITE_ONCE(parent->l1ss_restore_failed, 1);
		if (dev != parent)
			WRITE_ONCE(dev->l1ss_restore_failed, 1);
	}
	pcie_aspm_request_unmanaged_restore_locked(parent,
						   pcie_downstream_port(dev) ?
						   NULL : dev);
}

void pci_restore_aspm_lnkctl_failed_locked(struct pci_dev *dev)
{
	struct pci_dev *parent;
	u16 lnkctl = 0;

	if (!dev || !pci_is_pcie(dev))
		return;

	parent = pcie_downstream_port(dev) ? dev :
		 (dev->bus ? dev->bus->self : NULL);

	/*
	 * Keep the failing downstream function out of ASPM without touching
	 * parent ASPM while sibling functions (e.g. function 0) may still
	 * have ASPM enabled. Defer multifunction link-wide ASPM and Clock PM
	 * reconciliation to aspm_pm_work under pci_bus_sem + aspm_lock, and
	 * do not set L1SS timing-failure markers on noncanonical functions.
	 */
	if (!pcie_downstream_port(dev) &&
	    !pcie_capability_read_word(dev, PCI_EXP_LNKCTL, &lnkctl) &&
	    !PCI_POSSIBLE_ERROR(lnkctl) &&
	    FIELD_GET(PCI_EXP_LNKCTL_ASPMC, lnkctl))
		pcie_capability_write_word(dev, PCI_EXP_LNKCTL,
					   lnkctl & ~PCI_EXP_LNKCTL_ASPMC);

	if (!parent)
		return;

#ifdef CONFIG_PCIEASPM
	if (!aspm_disabled && parent->link_state) {
		struct pcie_link_state *link = parent->link_state;
		struct pci_dev *canon_child = link->downstream;

		WRITE_ONCE(link->aspm_hw_l1ss, 0);
		WRITE_ONCE(link->clkpm_resync, 1);
		WRITE_ONCE(parent->aspm_l1ss_resync, 1);
		if (parent->l1ss_reset_count) {
			parent->l1ss_reset_deferred = 1;
		} else if (!(READ_ONCE(link->aspm_sleep_disable) &
			     (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
			WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			/*
			 * Pairs with smp_mb() in
			 * pcie_aspm_pm_state_change_deferred().
			 */
			smp_mb();
			if (READ_ONCE(parent->current_state) == PCI_D0 &&
			    (READ_ONCE(dev->current_state) == PCI_D0 ||
			     !canon_child ||
			     READ_ONCE(canon_child->current_state) == PCI_D0))
				pcie_aspm_pm_state_change_deferred(parent);
		}
		return;
	}
#endif
	if (pcie_downstream_port(dev)) {
		if (!pcie_capability_read_word(parent, PCI_EXP_LNKCTL,
					       &lnkctl) &&
		    !PCI_POSSIBLE_ERROR(lnkctl) &&
		    FIELD_GET(PCI_EXP_LNKCTL_ASPMC, lnkctl))
			pcie_capability_write_word(parent, PCI_EXP_LNKCTL,
						   lnkctl &
						   ~PCI_EXP_LNKCTL_ASPMC);
	} else {
		pcie_aspm_request_unmanaged_restore_locked(parent, dev);
	}
}

void pcie_aspm_devctl2_saved_locked(struct pci_dev *dev)
{
#ifdef CONFIG_PCIEASPM
	struct pci_dev *parent;
	struct pcie_link_state *link;

	if (aspm_disabled || !dev || !pci_is_pcie(dev) ||
	    pcie_downstream_port(dev))
		return;

	parent = dev->bus ? dev->bus->self : NULL;
	link = parent ? parent->link_state : NULL;
	if (!link || link->downstream != dev)
		return;

	if (!READ_ONCE(link->aspm_l1_2_ltr_pending) ||
	    !pcie_aspm_partner_ltr_ok(parent) ||
	    !pcie_aspm_partner_ltr_ok(dev))
		return;

	WRITE_ONCE(parent->aspm_l1ss_resync, 1);
	if (!(READ_ONCE(link->aspm_sleep_disable) &
	      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
		WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
		/*
		 * Pairs with smp_mb() in
		 * pcie_aspm_pm_state_change_deferred().
		 */
		smp_mb();
		if (READ_ONCE(parent->current_state) == PCI_D0 &&
		    READ_ONCE(dev->current_state) == PCI_D0)
			pcie_aspm_pm_state_change_deferred(parent);
	}
#endif
}

/**
 * pcie_aspm_reset_end - Release reset-in-progress ASPM suppression
 * @pdev: Endpoint or downstream port leaving a save/reset/restore sequence
 *
 * When the last active reset on the link finishes, triggers deferred ASPM
 * policy reconciliation if any policy update or restore occurred while reset
 * suppression was active.
 */
static bool pcie_aspm_l1ss_recovery_blocked_locked(struct pci_dev *parent,
						   struct pci_dev *child)
{
	if (parent && (pcie_aspm_port_suppressed_locked(parent) ||
		       pci_channel_offline(parent)))
		return true;
	if (child && (pcie_aspm_port_suppressed_locked(child) ||
		      pci_channel_offline(child)))
		return true;
	return false;
}

static bool pcie_aspm_l1ss_disconnected_locked(struct pci_dev *parent,
					       struct pci_dev *child)
{
	return (parent && pci_dev_is_disconnected(parent)) ||
	       (child && pci_dev_is_disconnected(child));
}

static void pcie_aspm_reset_release(struct pci_dev *pdev,
				    bool reconcile_allowed,
				    bool is_recovery,
				    u32 begin_gen, u32 link_gen)
{
	struct pci_dev *parent = pcie_aspm_reset_port(pdev);
	struct pci_host_bridge *bridge;
	unsigned long flags;
	bool reconcile = false;
	bool unmanaged_pending = false;
	bool notify_host = false;

	if (!parent)
		return;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (WARN_ON_ONCE(!parent->l1ss_reset_count)) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return;
	}
	parent->l1ss_reset_gen++;

	/*
	 * Record recovery outcome strictly against the matching physical-link
	 * generation and independently of whether overlapping ordinary resets
	 * keep l1ss_reset_count nonzero. An obsolete recovery finishing after
	 * link replacement must neither poison nor clear the replacement link.
	 */
	if (is_recovery) {
		if (link_gen == parent->l1ss_link_gen) {
			if (!reconcile_allowed) {
				WRITE_ONCE(parent->l1ss_recovery_failed, 1);
				parent->l1ss_recovery_fail_gen =
					parent->l1ss_reset_gen;
				parent->l1ss_reset_deferred = 0;
				WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
				parent->aspm_unmanaged_saved_aspmc = 0;
				parent->aspm_unmanaged_cache_gen++;
#ifdef CONFIG_PCIEASPM
				WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
				WRITE_ONCE(parent->aspm_l1ss_resync, 0);
				if (parent->link_state)
					WRITE_ONCE(parent->link_state->clkpm_resync, 0);
#endif
			} else if ((s32)(begin_gen - parent->l1ss_recovery_fail_gen) > 0) {
				WRITE_ONCE(parent->l1ss_recovery_failed, 0);
			}
		}
	} else if (!reconcile_allowed) {
		WRITE_ONCE(parent->l1ss_recovery_failed, 1);
		parent->l1ss_recovery_fail_gen = parent->l1ss_reset_gen;
	}

	parent->l1ss_reset_count--;
	if (!parent->l1ss_reset_count) {
		if (pcie_aspm_port_suppressed_locked(parent)) {
			parent->l1ss_reset_deferred = 0;
			WRITE_ONCE(parent->l1ss_unmanaged_restore_pending, 0);
			parent->aspm_unmanaged_saved_aspmc = 0;
			parent->aspm_unmanaged_cache_gen++;
#ifdef CONFIG_PCIEASPM
			WRITE_ONCE(parent->aspm_pcipm_deferred, 0);
			WRITE_ONCE(parent->aspm_l1ss_resync, 0);
			if (parent->link_state)
				WRITE_ONCE(parent->link_state->clkpm_resync, 0);
#endif
		} else {
			reconcile = parent->l1ss_reset_deferred;
			parent->l1ss_reset_deferred = 0;
			unmanaged_pending =
				READ_ONCE(parent->l1ss_unmanaged_restore_pending);
			notify_host = true;
#ifdef CONFIG_PCIEASPM
			if (reconcile && !aspm_disabled && parent->link_state) {
				WRITE_ONCE(parent->aspm_retry_count, 0);
				WRITE_ONCE(parent->aspm_l1ss_resync, 1);
				WRITE_ONCE(parent->link_state->clkpm_resync, 1);
				WRITE_ONCE(parent->aspm_pcipm_deferred, 1);
			}
#endif
			if (unmanaged_pending)
				WRITE_ONCE(parent->aspm_retry_count, 0);
		}
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	if (reconcile || unmanaged_pending)
		pcie_aspm_pm_state_change_deferred(parent);

	if (notify_host) {
		/* Order l1ss_reset_count == 0 before host pending checks. */
		smp_mb();
		bridge = parent->bus ? pci_find_host_bridge(parent->bus) : NULL;
		if (bridge && bridge->pm_state_change)
			bridge->pm_state_change(bridge, parent);
	}
}

void pcie_aspm_reset_end(struct pci_dev *pdev)
{
	pcie_aspm_reset_release(pdev, true, false, 0, 0);
}
EXPORT_SYMBOL_GPL(pcie_aspm_reset_end);

void pcie_aspm_recovery_end(struct pci_dev *pdev, bool recovered,
			    u32 reset_gen, u32 link_gen)
{
	pcie_aspm_reset_release(pdev, recovered, true, reset_gen, link_gen);
}

int pcie_aspm_l1ss_hw_exec(struct pci_dev *child, bool save_state,
			   int (*fn)(void *data), void *data)
{
	struct pci_dev *parent = pcie_aspm_reset_port(child);
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (pcie_aspm_l1ss_recovery_blocked_locked(parent, child)) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return -EIO;
	}
	if (parent && parent->l1ss_reset_count) {
		parent->l1ss_reset_deferred = 1;
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		return -EAGAIN;
	}
	ret = fn(data);
	if (!ret && save_state && child) {
		int save_ret = pci_save_aspm_l1ss_state_locked(child);

		if (save_ret) {
#ifdef CONFIG_PCIEASPM
			if (parent)
				WRITE_ONCE(parent->aspm_l1ss_resync, 1);
#endif
			ret = (save_ret == -ENODEV) ? -EIO : save_ret;
		}
	}
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	return ret;
}
EXPORT_SYMBOL_GPL(pcie_aspm_l1ss_hw_exec);

/**
 * pcie_aspm_l1ss_sleep_begin_locked - Serialize sleep L1SS teardown with ASPM
 * @pdev: Upstream port (Root Port or Switch Downstream Port) of the link
 * @child: Downstream function holding the link's L1SS capability, or NULL
 * @disable_fn: Driver callback that clears hardware L1SS enables
 * @data: Opaque argument passed to @disable_fn
 *
 * Serializes hardware L1SS teardown with aspm_lock (when CONFIG_PCIEASPM is
 * enabled), records temporary sleep suppression without altering
 * link->aspm_disable or link->aspm_default, and keeps link->aspm_enabled and
 * saved L1SS state in sync across suspend/resume in both CONFIG_PCIEASPM=y
 * and CONFIG_PCIEASPM=n builds.
 *
 * Context: Caller holds pci_bus_sem read lock.
 */
int pcie_aspm_l1ss_sleep_begin_locked(struct pci_dev *pdev,
				      struct pci_dev *child,
				      int (*disable_fn)(void *data,
							bool core_managed),
				      void *data)
{
	bool core_managed = false;
	struct pci_dev *eff_child = child;
	unsigned long flags;
	u32 reset_gen;
	int ret;
#ifdef CONFIG_PCIEASPM
	struct pcie_link_state *link;
	bool was_suppressed = false;
#endif

	lockdep_assert_held_read(&pci_bus_sem);

#ifdef CONFIG_PCIEASPM
	mutex_lock(&aspm_lock);
	link = pdev->link_state;
	core_managed = !aspm_disabled && link && link->downstream;
	if (core_managed)
		eff_child = link->downstream;
#endif
	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, eff_child)) {
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		ret = -EIO;
		goto out_unlock;
	}
	if (pdev->l1ss_reset_count) {
		pdev->l1ss_reset_deferred = 1;
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		ret = -EAGAIN;
		goto out_unlock;
	}
	reset_gen = pdev->l1ss_reset_gen;
#ifdef CONFIG_PCIEASPM
	if (core_managed) {
		was_suppressed = !!(READ_ONCE(link->aspm_sleep_disable) &
				    PCIE_LINK_STATE_L1SS);
		WRITE_ONCE(link->aspm_sleep_disable,
			   READ_ONCE(link->aspm_sleep_disable) |
			   PCIE_LINK_STATE_L1SS);
	}
#endif
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	ret = disable_fn(data, core_managed);
	if (!ret) {
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, eff_child)) {
			ret = -EIO;
		} else if (pdev->l1ss_reset_count ||
			   pdev->l1ss_reset_gen != reset_gen) {
			/*
			 * A link/function reset ran or is running before sleep
			 * entry finished: preserve suppression, deferred flags,
			 * and pre-reset snapshot.
			 */
			if (pdev->l1ss_reset_count)
				pdev->l1ss_reset_deferred = 1;
			ret = -EAGAIN;
		} else {
			int save_ret = 0;
#ifdef CONFIG_PCIEASPM
			if (core_managed) {
				link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
				WRITE_ONCE(link->aspm_hw_l1ss, 0);
				save_ret = pci_save_aspm_l1ss_state_locked(link->downstream);
				if (!save_ret &&
				    !READ_ONCE(link->clkpm_resync) &&
				    !READ_ONCE(link->aspm_l1ss_timing_failed)) {
					WRITE_ONCE(pdev->aspm_l1ss_resync, 0);
					WRITE_ONCE(pdev->aspm_pcipm_deferred, 0);
				} else if (save_ret) {
					WRITE_ONCE(pdev->aspm_l1ss_resync, 1);
				}
			} else if (child) {
				save_ret = pci_save_aspm_l1ss_state_locked(child);
			}
#else
			if (child)
				save_ret = pci_save_aspm_l1ss_state_locked(child);
#endif
			if (save_ret)
				ret = (save_ret == -ENODEV) ? -EIO : save_ret;
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	} else {
#ifdef CONFIG_PCIEASPM
		bool reconcile_clkpm = false;
#endif
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pdev->l1ss_reset_count)
			pdev->l1ss_reset_deferred = 1;
#ifdef CONFIG_PCIEASPM
		if (core_managed && !was_suppressed) {
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) &
				   ~PCIE_LINK_STATE_L1SS);
			if (!pcie_aspm_l1ss_recovery_blocked_locked(pdev, eff_child) &&
			    !(READ_ONCE(link->aspm_sleep_disable) &
			      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS))) {
				if (READ_ONCE(pdev->aspm_l1ss_resync) ||
				    READ_ONCE(link->clkpm_resync))
					pcie_aspm_schedule_retry_locked(pdev,
									link);
				reconcile_clkpm = READ_ONCE(link->clkpm_resync);
			}
		}
#endif
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
#ifdef CONFIG_PCIEASPM
		if (reconcile_clkpm)
			pcie_set_clkpm(link, policy_to_clkpm_state(link));
#endif
	}
out_unlock:
#ifdef CONFIG_PCIEASPM
	mutex_unlock(&aspm_lock);
#endif

	return ret;
}
EXPORT_SYMBOL_GPL(pcie_aspm_l1ss_sleep_begin_locked);

/**
 * pcie_aspm_l1ss_sleep_end - Restore L1SS after sleep via the PCI core ASPM path
 * @pdev: Upstream port (Root Port or Switch Downstream Port) of the link
 * @child: Downstream function holding the link's L1SS capability, or NULL
 * @restore_fn: Driver callback restoring L1SS timing (and enables if unmanaged)
 * @data: Opaque argument passed to @restore_fn
 *
 * Serializes restoration with pci_bus_sem and aspm_lock (in both
 * CONFIG_PCIEASPM=y and CONFIG_PCIEASPM=n). When the link is managed by the
 * ASPM core and @restore_fn succeeds, clears temporary sleep suppression and
 * lets pcie_config_aspm_link() re-apply policy-permitted L1SS enables,
 * deferring PCI-PM L1.1/L1.2 until both ends of the link are in PCI_D0. If
 * @restore_fn fails transiently (ret != 0 && ret != -ENODEV), keeps
 * link->aspm_sleep_disable armed so policy rechecks cannot enable L1.2
 * against incomplete timing.
 */
int pcie_aspm_l1ss_sleep_end(struct pci_dev *pdev, struct pci_dev *child,
			     int (*restore_fn)(void *data, bool core_managed),
			     void *data)
{
	bool core_managed = false;
	bool reconcile_clkpm = false;
	struct pci_dev *eff_child = child;
	unsigned long flags;
	u32 reset_gen;
	int ret;
#ifdef CONFIG_PCIEASPM
	struct pcie_link_state *link;
#endif

	down_read(&pci_bus_sem);
#ifdef CONFIG_PCIEASPM
	mutex_lock(&aspm_lock);
	link = pdev->link_state;
	core_managed = !aspm_disabled && link && link->downstream;
	if (core_managed)
		eff_child = link->downstream;
#endif
	spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
	if (pcie_aspm_l1ss_disconnected_locked(pdev, eff_child)) {
#ifdef CONFIG_PCIEASPM
		if (core_managed) {
			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) &
				   ~PCIE_LINK_STATE_L1SS);
			WRITE_ONCE(pdev->aspm_l1ss_resync, 0);
			WRITE_ONCE(pdev->aspm_pcipm_deferred, 0);
		}
#endif
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		ret = -ENODEV;
		goto out_unlock;
	}
	if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, eff_child)) {
#ifdef CONFIG_PCIEASPM
		if (core_managed)
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) |
				   PCIE_LINK_STATE_L1SS);
#endif
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		ret = -EIO;
		goto out_unlock;
	}
	if (pdev->l1ss_reset_count) {
		pdev->l1ss_reset_deferred = 1;
#ifdef CONFIG_PCIEASPM
		if (core_managed)
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) |
				   PCIE_LINK_STATE_L1SS);
#endif
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		ret = -EAGAIN;
		goto out_unlock;
	}
	reset_gen = pdev->l1ss_reset_gen;
	spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);

	ret = restore_fn(data, core_managed);
#ifdef CONFIG_PCIEASPM
	if (core_managed) {
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (ret == -ENODEV ||
		    pcie_aspm_l1ss_disconnected_locked(pdev, eff_child)) {
			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) &
				   ~PCIE_LINK_STATE_L1SS);
			WRITE_ONCE(pdev->aspm_l1ss_resync, 0);
			WRITE_ONCE(pdev->aspm_pcipm_deferred, 0);
			ret = -ENODEV;
		} else if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, eff_child)) {
			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) |
				   PCIE_LINK_STATE_L1SS);
			ret = -EIO;
		} else if (!ret && (pdev->l1ss_reset_count ||
				    pdev->l1ss_reset_gen != reset_gen)) {
			if (pdev->l1ss_reset_count)
				pdev->l1ss_reset_deferred = 1;
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) |
				   PCIE_LINK_STATE_L1SS);
			ret = -EAGAIN;
		} else if (!ret) {
			bool did_snapshot = false;

			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) &
				   ~PCIE_LINK_STATE_L1SS);
			ret = __pcie_config_aspm_link_locked(link,
							     policy_to_aspm_state(link),
							     false,
							     &did_snapshot);
			if (!ret && !did_snapshot) {
				ret = pcie_aspm_snapshot_link_locked(link);
				if (ret) {
					pcie_aspm_suppress_bus_hw_locked(pdev,
									 link->downstream,
									 true);
					link->aspm_enabled = 0;
					WRITE_ONCE(link->aspm_hw_l1ss, 0);
					WRITE_ONCE(pdev->aspm_l1ss_resync, 1);
				}
			}
			if (ret) {
				if (ret == -ENODEV)
					ret = -EIO;
				WRITE_ONCE(link->aspm_sleep_disable,
					   READ_ONCE(link->aspm_sleep_disable) |
					   PCIE_LINK_STATE_L1SS);
			} else {
				if (READ_ONCE(pdev->aspm_l1ss_resync) &&
				    !(READ_ONCE(link->aspm_sleep_disable) &
				      (PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L1SS)))
					pcie_aspm_schedule_retry_locked(pdev,
									link);
				reconcile_clkpm = true;
			}
		} else {
			if (pdev->l1ss_reset_count)
				pdev->l1ss_reset_deferred = 1;
			link->aspm_enabled &= ~PCIE_LINK_STATE_L1SS;
			WRITE_ONCE(link->aspm_hw_l1ss, 0);
			WRITE_ONCE(link->aspm_sleep_disable,
				   READ_ONCE(link->aspm_sleep_disable) |
				   PCIE_LINK_STATE_L1SS);
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
		if (reconcile_clkpm)
			pcie_set_clkpm(link, policy_to_clkpm_state(link));
	} else if (ret != -ENODEV) {
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pcie_aspm_l1ss_disconnected_locked(pdev, child)) {
			ret = -ENODEV;
		} else if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, child)) {
			ret = -EIO;
		} else if (pdev->l1ss_reset_count ||
			   pdev->l1ss_reset_gen != reset_gen) {
			if (pdev->l1ss_reset_count)
				pdev->l1ss_reset_deferred = 1;
			if (!ret)
				ret = -EAGAIN;
		} else if (!ret && child) {
			int save_ret = pcie_aspm_snapshot_bus_locked(pdev, child,
								     true);

			if (save_ret) {
				pcie_aspm_suppress_bus_hw_locked(pdev, child,
								 true);
				ret = (save_ret == -ENODEV) ? -EIO : save_ret;
			}
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	}
out_unlock:
	mutex_unlock(&aspm_lock);
#else
	(void)reconcile_clkpm;
	if (ret != -ENODEV) {
		spin_lock_irqsave(&aspm_l1ss_hw_lock, flags);
		if (pcie_aspm_l1ss_disconnected_locked(pdev, child)) {
			ret = -ENODEV;
		} else if (pcie_aspm_l1ss_recovery_blocked_locked(pdev, child)) {
			ret = -EIO;
		} else if (pdev->l1ss_reset_count ||
			   pdev->l1ss_reset_gen != reset_gen) {
			if (pdev->l1ss_reset_count)
				pdev->l1ss_reset_deferred = 1;
			if (!ret)
				ret = -EAGAIN;
		} else if (!ret && child) {
			int save_ret = pcie_aspm_snapshot_bus_locked(pdev, child,
								     true);

			if (save_ret) {
				pcie_aspm_suppress_bus_hw_locked(pdev, child,
								 true);
				ret = (save_ret == -ENODEV) ? -EIO : save_ret;
			}
		}
		spin_unlock_irqrestore(&aspm_l1ss_hw_lock, flags);
	}
out_unlock:
#endif
	up_read(&pci_bus_sem);

	return ret;
}
EXPORT_SYMBOL_GPL(pcie_aspm_l1ss_sleep_end);
