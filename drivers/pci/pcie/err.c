// SPDX-License-Identifier: GPL-2.0
/*
 * This file implements the error recovery as a core part of PCIe error
 * reporting. When a PCIe error is delivered, an error message will be
 * collected and printed to console, then, an error recovery procedure
 * will be executed by following the PCI error recovery rules.
 *
 * Copyright (C) 2006 Intel Corp.
 *	Tom Long Nguyen (tom.l.nguyen@intel.com)
 *	Zhang Yanmin (yanmin.zhang@intel.com)
 */

#define dev_fmt(fmt) "AER: " fmt

#include <linux/pci.h>
#include <linux/pm_runtime.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/aer.h>
#include "portdrv.h"
#include "../pci.h"

static pci_ers_result_t merge_result(enum pci_ers_result orig,
				  enum pci_ers_result new)
{
	if (new == PCI_ERS_RESULT_NO_AER_DRIVER)
		return PCI_ERS_RESULT_NO_AER_DRIVER;

	if (new == PCI_ERS_RESULT_NONE)
		return orig;

	switch (orig) {
	case PCI_ERS_RESULT_CAN_RECOVER:
	case PCI_ERS_RESULT_RECOVERED:
		orig = new;
		break;
	case PCI_ERS_RESULT_DISCONNECT:
		if (new == PCI_ERS_RESULT_NEED_RESET)
			orig = PCI_ERS_RESULT_NEED_RESET;
		break;
	default:
		break;
	}

	return orig;
}

static int report_error_detected(struct pci_dev *dev,
				 pci_channel_state_t state,
				 enum pci_ers_result *result)
{
	struct pci_driver *pdrv;
	pci_ers_result_t vote;
	const struct pci_error_handlers *err_handler;

	device_lock(&dev->dev);
	pdrv = dev->driver;
	if (pci_dev_is_disconnected(dev)) {
		vote = PCI_ERS_RESULT_DISCONNECT;
	} else if (!pci_dev_set_io_state(dev, state)) {
		pci_info(dev, "can't recover (state transition %u -> %u invalid)\n",
			dev->error_state, state);
		vote = PCI_ERS_RESULT_NONE;
	} else if (!pdrv || !pdrv->err_handler ||
		   !pdrv->err_handler->error_detected) {
		/*
		 * If any device in the subtree does not have an error_detected
		 * callback, PCI_ERS_RESULT_NO_AER_DRIVER prevents subsequent
		 * error callbacks of "any" device in the subtree, and will
		 * exit in the disconnected error state.
		 */
		if (dev->hdr_type != PCI_HEADER_TYPE_BRIDGE) {
			vote = PCI_ERS_RESULT_NO_AER_DRIVER;
			pci_info(dev, "can't recover (no error_detected callback)\n");
		} else {
			vote = PCI_ERS_RESULT_NONE;
		}
	} else {
		err_handler = pdrv->err_handler;
		vote = err_handler->error_detected(dev, state);
	}
	pci_uevent_ers(dev, vote);
	*result = merge_result(*result, vote);
	device_unlock(&dev->dev);
	return 0;
}

static int report_frozen_detected(struct pci_dev *dev, void *data)
{
	return report_error_detected(dev, pci_channel_io_frozen, data);
}

static int report_normal_detected(struct pci_dev *dev, void *data)
{
	return report_error_detected(dev, pci_channel_io_normal, data);
}

static int report_perm_failure_detected(struct pci_dev *dev, void *data)
{
	struct pci_driver *pdrv;
	const struct pci_error_handlers *err_handler;

	device_lock(&dev->dev);
	pdrv = dev->driver;
	if (!pdrv || !pdrv->err_handler || !pdrv->err_handler->error_detected)
		goto out;

	err_handler = pdrv->err_handler;
	err_handler->error_detected(dev, pci_channel_io_perm_failure);
out:
	pci_uevent_ers(dev, PCI_ERS_RESULT_DISCONNECT);
	device_unlock(&dev->dev);
	return 0;
}

static int report_mmio_enabled(struct pci_dev *dev, void *data)
{
	struct pci_driver *pdrv;
	pci_ers_result_t vote, *result = data;
	const struct pci_error_handlers *err_handler;

	device_lock(&dev->dev);
	pdrv = dev->driver;
	if (!pdrv || !pdrv->err_handler || !pdrv->err_handler->mmio_enabled)
		goto out;

	err_handler = pdrv->err_handler;
	vote = err_handler->mmio_enabled(dev);
	*result = merge_result(*result, vote);
out:
	device_unlock(&dev->dev);
	return 0;
}

static pci_ers_result_t report_slot_reset_dev(struct pci_dev *dev,
					      enum pci_ers_result *result)
{
	struct pci_driver *pdrv;
	pci_ers_result_t vote = PCI_ERS_RESULT_NONE;
	const struct pci_error_handlers *err_handler;

	device_lock(&dev->dev);
	pdrv = dev->driver;
	if (!pci_dev_set_io_state(dev, pci_channel_io_normal)) {
		vote = PCI_ERS_RESULT_DISCONNECT;
		*result = merge_result(*result, vote);
		goto out;
	}
	if (!pdrv || !pdrv->err_handler || !pdrv->err_handler->slot_reset)
		goto out;

	err_handler = pdrv->err_handler;
	vote = err_handler->slot_reset(dev);
	*result = merge_result(*result, vote);
out:
	device_unlock(&dev->dev);
	return vote;
}

static int report_resume(struct pci_dev *dev, void *data)
{
	struct pci_driver *pdrv;
	const struct pci_error_handlers *err_handler;

	device_lock(&dev->dev);
	pdrv = dev->driver;
	if (!pci_dev_set_io_state(dev, pci_channel_io_normal) ||
	    !pdrv || !pdrv->err_handler || !pdrv->err_handler->resume)
		goto out;

	err_handler = pdrv->err_handler;
	err_handler->resume(dev);
out:
	pci_uevent_ers(dev, PCI_ERS_RESULT_RECOVERED);
	device_unlock(&dev->dev);
	return 0;
}

struct pcie_recovery_dev {
	struct list_head node;
	struct pci_dev *dev;
	bool is_walk_dev;
	bool is_aspm_port;
	bool pm_acquired;
	bool slot_reset_skipped;
	u32 reset_gen;
	u32 link_gen;
};

static void pcie_recovery_free(struct list_head *devs)
{
	struct pcie_recovery_dev *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, devs, node) {
		list_del(&entry->node);
		pci_dev_put(entry->dev);
		kfree(entry);
	}
}

static int pcie_recovery_collect_bus_locked(struct pci_bus *bus,
					    struct list_head *devs)
{
	struct pci_dev *pdev;

	lockdep_assert_held(&pci_bus_sem);

	list_for_each_entry(pdev, &bus->devices, bus_list) {
		struct pcie_recovery_dev *entry;
		int rc;

		entry = kzalloc_obj(*entry, GFP_KERNEL);
		if (!entry)
			return -ENOMEM;

		entry->dev = pci_dev_get(pdev);
		entry->is_walk_dev = true;
		entry->is_aspm_port = pci_is_pcie(pdev) &&
				      pcie_downstream_port(pdev);
		list_add_tail(&entry->node, devs);

		if (pdev->subordinate) {
			rc = pcie_recovery_collect_bus_locked(pdev->subordinate,
							      devs);
			if (rc)
				return rc;
		}
	}
	return 0;
}

/*
 * Collect a single ordered, reference-counted recovery hierarchy under
 * pci_bus_sem and release pci_bus_sem before synchronous runtime PM,
 * device_lock(), or driver callbacks run. This eliminates pci_bus_sem ->
 * device_lock lock inversions and recursive pci_bus_sem reads while ensuring
 * balanced runtime-PM references across the exact same device set.
 */
static int pcie_recovery_collect(struct pci_dev *bridge,
				 struct list_head *devs)
{
	struct pcie_recovery_dev *entry;
	int rc = 0;

	if (!bridge)
		return 0;

	down_read(&pci_bus_sem);
	if (bridge->subordinate) {
		if (pci_is_pcie(bridge) && pcie_downstream_port(bridge)) {
			entry = kzalloc_obj(*entry, GFP_KERNEL);
			if (!entry) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			entry->dev = pci_dev_get(bridge);
			entry->is_aspm_port = true;
			list_add_tail(&entry->node, devs);
		}
		rc = pcie_recovery_collect_bus_locked(bridge->subordinate,
						      devs);
	} else {
		entry = kzalloc_obj(*entry, GFP_KERNEL);
		if (!entry) {
			rc = -ENOMEM;
			goto out_unlock;
		}
		entry->dev = pci_dev_get(bridge);
		entry->is_walk_dev = true;
		entry->is_aspm_port = pci_is_pcie(bridge) &&
				      pcie_downstream_port(bridge);
		list_add_tail(&entry->node, devs);
	}
out_unlock:
	up_read(&pci_bus_sem);

	if (rc)
		pcie_recovery_free(devs);
	return rc;
}

static void pcie_recovery_walk_devs(struct list_head *devs,
				    int (*cb)(struct pci_dev *, void *),
				    void *userdata)
{
	struct pcie_recovery_dev *entry;

	list_for_each_entry(entry, devs, node) {
		if (entry->is_walk_dev)
			cb(entry->dev, userdata);
	}
}

static bool pcie_recovery_has_skipped_ancestor(struct pci_dev *dev,
					       struct list_head *devs)
{
	struct pci_dev *parent;

	for (parent = dev->bus ? dev->bus->self : NULL; parent;
	     parent = parent->bus ? parent->bus->self : NULL) {
		struct pcie_recovery_dev *entry;

		list_for_each_entry(entry, devs, node) {
			if (entry->dev == parent) {
				if (entry->slot_reset_skipped)
					return true;
				break;
			}
		}
	}
	return false;
}

static void pcie_recovery_run_slot_reset(struct list_head *devs,
					 enum pci_ers_result *status)
{
	struct pcie_recovery_dev *entry;

	list_for_each_entry(entry, devs, node) {
		pci_ers_result_t vote;

		if (!entry->is_walk_dev)
			continue;

		if (entry->slot_reset_skipped ||
		    pcie_recovery_has_skipped_ancestor(entry->dev, devs)) {
			entry->slot_reset_skipped = true;
			pci_dev_set_disconnected(entry->dev, NULL);
			continue;
		}

		vote = report_slot_reset_dev(entry->dev, status);
		if ((entry->dev->subordinate ||
		     entry->dev->hdr_type == PCI_HEADER_TYPE_BRIDGE) &&
		    vote == PCI_ERS_RESULT_DISCONNECT) {
			entry->slot_reset_skipped = true;
			pci_dev_set_disconnected(entry->dev, NULL);
		}
	}
}

static int pcie_recovery_mark_dev_failed(struct pci_dev *pdev, void *data)
{
	if (pci_is_pcie(pdev) && pcie_downstream_port(pdev))
		pcie_aspm_recovery_mark_failed(pdev);
	pci_dev_set_disconnected(pdev, NULL);
	return 0;
}

/*
 * Allocation-independent failure marking for -ENOMEM collection failure.
 * Takes only pci_bus_sem + leaf aspm_l1ss_hw_lock; never acquires device_lock
 * or invokes sleeping driver callbacks under pci_bus_sem.
 */
static void pcie_recovery_mark_hierarchy_failed(struct pci_dev *bridge)
{
	if (!bridge)
		return;

	if (pci_is_pcie(bridge) && pcie_downstream_port(bridge))
		pcie_aspm_recovery_mark_failed(bridge);
	if (bridge->subordinate)
		pci_walk_bus(bridge->subordinate,
			     pcie_recovery_mark_dev_failed, NULL);
	else
		pci_dev_set_disconnected(bridge, NULL);
}

static void pcie_recovery_finish(struct list_head *devs, bool recovered)
{
	struct pcie_recovery_dev *entry;

	list_for_each_entry_reverse(entry, devs, node) {
		if (entry->is_aspm_port)
			pcie_aspm_recovery_end(entry->dev, recovered,
					       entry->reset_gen,
					       entry->link_gen);
	}
	list_for_each_entry_reverse(entry, devs, node) {
		if (entry->pm_acquired)
			pm_runtime_put(&entry->dev->dev);
	}
	pcie_recovery_free(devs);
}

pci_ers_result_t pcie_do_recovery(struct pci_dev *dev,
		pci_channel_state_t state,
		pci_ers_result_t (*reset_subordinates)(struct pci_dev *pdev))
{
	int type = pci_pcie_type(dev);
	struct pci_dev *bridge;
	struct pcie_recovery_dev *entry;
	pci_ers_result_t status = PCI_ERS_RESULT_CAN_RECOVER;
	struct pci_host_bridge *host = pci_find_host_bridge(dev->bus);
	int pm_err = 0;
	LIST_HEAD(devs);

	/*
	 * If the error was detected by a Root Port, Downstream Port, RCEC,
	 * or RCiEP, recovery runs on the device itself.  For Ports, that
	 * also includes any subordinate devices.
	 *
	 * If it was detected by another device (Endpoint, etc), recovery
	 * runs on the device and anything else under the same Port, i.e.,
	 * everything under "bridge".
	 */
	if (type == PCI_EXP_TYPE_ROOT_PORT ||
	    type == PCI_EXP_TYPE_DOWNSTREAM ||
	    type == PCI_EXP_TYPE_RC_EC ||
	    type == PCI_EXP_TYPE_RC_END)
		bridge = dev;
	else
		bridge = pci_upstream_bridge(dev);

	/*
	 * Snapshot and pin the affected hierarchy once under pci_bus_sem,
	 * then release pci_bus_sem before guarding ASPM, resuming runtime PM,
	 * locking devices, or invoking driver callbacks.
	 */
	if (pcie_recovery_collect(bridge, &devs)) {
		pcie_recovery_mark_hierarchy_failed(bridge);
		status = PCI_ERS_RESULT_DISCONNECT;
		goto failed;
	}

	/*
	 * Guard ASPM/Clock PM across the entire error-recovery lifecycle,
	 * including the initial runtime-PM resume walk, so deferred workers
	 * cannot program or snapshot reset-default endpoints before
	 * report_slot_reset() / report_resume() complete.
	 */
	list_for_each_entry(entry, &devs, node) {
		if (entry->is_aspm_port)
			pcie_aspm_recovery_begin(entry->dev, &entry->reset_gen,
						 &entry->link_gen);
	}

	list_for_each_entry(entry, &devs, node) {
		int ret;

		if (!entry->is_walk_dev)
			continue;
		ret = pm_runtime_get_sync(&entry->dev->dev);
		entry->pm_acquired = true;
		if (ret < 0) {
			pm_err = ret;
			break;
		}
	}
	if (pm_err) {
		pci_err(bridge,
			"failed to runtime-resume hierarchy for error recovery (%d)\n",
			pm_err);
		status = PCI_ERS_RESULT_DISCONNECT;
		goto failed;
	}

	pci_dbg(bridge, "broadcast error_detected message\n");
	if (state == pci_channel_io_frozen)
		pcie_recovery_walk_devs(&devs, report_frozen_detected, &status);
	else
		pcie_recovery_walk_devs(&devs, report_normal_detected, &status);

	if (status == PCI_ERS_RESULT_CAN_RECOVER) {
		status = PCI_ERS_RESULT_RECOVERED;
		pci_dbg(bridge, "broadcast mmio_enabled message\n");
		pcie_recovery_walk_devs(&devs, report_mmio_enabled, &status);
	}

	if (status == PCI_ERS_RESULT_NEED_RESET ||
	    state == pci_channel_io_frozen) {
		if (reset_subordinates(bridge) != PCI_ERS_RESULT_RECOVERED) {
			pci_warn(bridge, "subordinate device reset failed\n");
			status = PCI_ERS_RESULT_DISCONNECT;
			goto failed;
		}
	}

	if (status == PCI_ERS_RESULT_NEED_RESET) {
		status = PCI_ERS_RESULT_RECOVERED;
		pci_dbg(bridge, "broadcast slot_reset message\n");
		pcie_recovery_run_slot_reset(&devs, &status);
	}

	if (status != PCI_ERS_RESULT_RECOVERED)
		goto failed;

	pci_dbg(bridge, "broadcast resume message\n");
	pcie_recovery_walk_devs(&devs, report_resume, &status);

	/*
	 * If we have native control of AER, clear error status in the device
	 * that detected the error.  If the platform retained control of AER,
	 * it is responsible for clearing this status.  In that case, the
	 * signaling device may not even be visible to the OS.
	 */
	if (host->native_aer) {
		pcie_clear_device_status(dev);
		pci_aer_clear_nonfatal_status(dev);
	}

	pcie_recovery_finish(&devs, true);

	pci_info(bridge, "device recovery successful\n");
	return status;

failed:
	if (status == PCI_ERS_RESULT_RECOVERED)
		status = PCI_ERS_RESULT_DISCONNECT;
	pcie_recovery_walk_devs(&devs, report_perm_failure_detected, NULL);

	pcie_recovery_finish(&devs, false);

	pci_info(bridge, "device recovery failed\n");

	return status;
}
EXPORT_SYMBOL_GPL(pcie_do_recovery);
