// SPDX-License-Identifier: GPL-2.0-only OR MIT

//! M4 submit pipes, the device-control ring, receive rings and doorbells.
//!
//! Twelve submit pairs use 256 x 0x18 records. State cells remain ASC-uncached while
//! submit arrays are cached. The device-control ring is 256 x 0x40; its generation is
//! published through SGX+0xd60000 before its producer and the 0x0084 policy doorbell.
//! Nine log threads and event/statistics receive records use the M4 0x48-byte ABI.

use kernel::{
    prelude::*,
    sync::Arc,
    time::{delay::fsleep, Delta, Instant, Monotonic},
};

use super::boot::Session;
use super::event::Events;
use super::fw::channels::{DevCtl, SubmitRecord, RING_SLOTS, STATE_READ, STATE_WRITE};
use super::fw::initdata::TxLayout;
use super::hw::{self, rings};
use super::initdata::InitData;
use super::object::{Class, FwObject, Objects, Placement, Request};
use super::regs::{rmb, wmb};
use super::Firmware;

/// A submit channel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Channel {
    Ta = 0,
    Fs = 1,
    Compute = 2,
}

/// A ring and its state block.
pub(crate) struct Ring {
    pub(crate) state: Arc<FwObject>,
    pub(crate) ring: Arc<FwObject>,
    completion: usize,
    header: usize,
}

impl Ring {
    pub(crate) fn new(
        state: Arc<FwObject>,
        ring: Arc<FwObject>,
        tx: TxLayout,
        control: bool,
    ) -> Self {
        Self {
            state,
            ring,
            completion: tx.completion(),
            header: tx.ring_header(control),
        }
    }

    /// The consumer's read index (state +0x00).
    pub(crate) fn read(&self) -> Result<u32> {
        self.state.r32(STATE_READ)
    }

    /// The completion index in the channel's state block.
    pub(crate) fn completion(&self) -> Result<u32> {
        // Submit rings with a producer header retire at the consumer's read cursor.
        if self.header != 0 {
            self.read()
        } else {
            self.state.r32(self.completion)
        }
    }

    /// The producer's write index, either in state or at the start of the ring.
    pub(crate) fn write(&self) -> Result<u32> {
        if self.header == 0 {
            self.state.r32(STATE_WRITE)
        } else {
            self.ring.r32(0)
        }
    }

    fn set_write(&self, value: u32) -> Result {
        if self.header == 0 {
            self.state.w32(STATE_WRITE, value)
        } else {
            self.ring.w32(0, value)
        }
    }
}

/// Failure of a device-control submission, distinguishing whether the record became visible
/// to firmware (`set_write` + `wmb` + `devctl_producer = next`) and whether its doorbell
/// notification was delivered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum DevctlSubmitError {
    /// Failed before advancing the device-control producer: firmware cannot observe the record,
    /// so any speculative backing globals update may be rolled back safely.
    Unpublished(Error),
    /// Producer advanced (record published), but the doorbell notification could not be sent
    /// within the retry window. `Channels::devctl_doorbell_pending` remains set so subsequent
    /// drains/reconciliations retry that existing doorbell without advancing `devctl_producer`
    /// again; callers must not roll back backing globals.
    NotifyFailed(Error),
    /// Failed at or after advancing the device-control producer (uncertain `set_write`,
    /// firmware halt while awaiting completion, or completion timeout). Callers must not roll
    /// back backing globals to a contradicting value.
    Published(Error),
}

impl DevctlSubmitError {
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::Unpublished(error) | Self::NotifyFailed(error) | Self::Published(error) => {
                error
            }
        }
    }

    pub(crate) fn is_published(self) -> bool {
        !matches!(self, Self::Unpublished(_))
    }
}

/// Whether a mailbox doorbell error reflects retryable TX FIFO backpressure rather than
/// a permanent transport or device failure.
pub(crate) fn is_retryable_doorbell_error(error: Error) -> bool {
    error == ETIMEDOUT || error == EBUSY || error == EAGAIN
}

/// Outcome of a non-blocking idle power-off policy update ([`Firmware::try_set_idle_power_off`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdlePolicyOutcome {
    /// Policy was not published (ring busy, firmware halted, or pre-publication idle gate);
    /// host hold state is unchanged and the caller may retry later.
    Deferred,
    /// Policy took effect (published and doorbell delivered, or idle-gated release proven by
    /// the PPL handoff powered byte).
    Applied,
    /// Policy record was published (`devctl_producer` and `GLOBALS_IDLE_POWER_OFF` updated),
    /// but the non-blocking doorbell send hit retryable mailbox TX backpressure.
    /// `Channels::devctl_doorbell_pending` stays set so delayed polling retries that existing
    /// doorbell without advancing `devctl_producer` or fail-stopping the GPU.
    DoorbellPending,
}

/// Last idle-power-off policy command posted on the device-control ring, tracked separately
/// from host hold policy (`Power::idle_hold`) so host transitions (`released()`, `reset()`)
/// never erase evidence of an in-flight or unconfirmed firmware devctl command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevctlIdlePolicy {
    /// `allow_idle` value of the last published (or confirmed idle-gated) command.
    pub(crate) allow_idle: bool,
    /// `true` until firmware confirms `read == devctl_producer && completion == devctl_producer`.
    pub(crate) pending: bool,
}

/// Maximum firmware log entries printed per recovery before suppressing excess entries.
pub(crate) const RECOVERY_FWLOG_CAP: usize = 32;

/// The channels and rings.
pub(crate) struct Channels {
    /// The 12 submit channels (TA, FS and compute are used).
    pub(crate) submit: KVec<Ring>,
    pub(crate) devctl: Ring,
    pub(crate) event: Ring,
    /// The nine log sub-rings share one state object (9 x 0x30) and one ring object.
    pub(crate) log: Ring,
    /// Backing payload buffer (`LOG_DATA`, 9 x 256 x 0xd8) indexed by firmware log records.
    log_data: Arc<FwObject>,
    pub(crate) trace: Ring,
    pub(crate) stats: Ring,
    /// Allocated for the firmware; the host never uses it.
    _fwctl: Ring,
    /// Host producers of channels 0 TA, 1 FS, 2 compute.
    producer: [u32; 3],
    /// Host producer of the device-control ring.
    devctl_producer: u32,
    /// Last idle-power-off policy command published to firmware (independent of host hold state).
    idle_policy_posted: Option<DevctlIdlePolicy>,
    /// `true` if `devctl.set_write()` itself errored, leaving firmware visibility indeterminate
    /// until firmware restarts cleanly.
    devctl_uncertain: bool,
    /// `true` when `devctl_producer` was published but its doorbell notification has not yet
    /// been accepted by the mailbox transport; retried without advancing `devctl_producer`.
    devctl_doorbell_pending: bool,
    /// Publication timestamp of the currently pending doorbell (`devctl_producer`).
    /// Retained for the lifetime of that published producer and cleared only on
    /// successful doorbell delivery, confirmed completion, or warm firmware restart.
    devctl_doorbell_since: Option<Instant<Monotonic>>,
}

fn fw_object(objects: &mut Objects, size: usize, cached: bool) -> Result<Arc<FwObject>> {
    objects.alloc(Request {
        size,
        class: if cached { Class::FwCached } else { Class::Fw },
        placement: Placement::Anywhere,
        offset: 0,
        client: None,
        lower: None,
        cpu: true,
    })
}

impl Channels {
    /// Attach the six rings from the 31-object graph and allocate the twelve submit pairs.
    /// Their state is uncached; the submit records use the qualified ASC-cached class.
    pub(crate) fn alloc_submit_and_attach(
        objects: &mut Objects,
        tx: TxLayout,
        devctl: Ring,
        event: Ring,
        log: Ring,
        log_data: Arc<FwObject>,
        trace: Ring,
        stats: Ring,
        fwctl: Ring,
    ) -> Result<Self> {
        let mut submit = KVec::with_capacity(rings::CHANNELS as usize, GFP_KERNEL)?;
        for _ in 0..rings::CHANNELS {
            submit.push(
                Ring::new(
                    fw_object(objects, rings::STATE_SIZE, false)?,
                    fw_object(
                        objects,
                        rings::CHANNEL_RING_SIZE + tx.ring_header(false),
                        tx == TxLayout::StateBlock,
                    )?,
                    tx,
                    false,
                ),
                GFP_KERNEL,
            )?;
        }
        Ok(Self {
            submit,
            devctl,
            event,
            log,
            log_data,
            trace,
            stats,
            _fwctl: fwctl,
            producer: [0; 3],
            devctl_producer: 0,
            idle_policy_posted: None,
            devctl_uncertain: false,
            devctl_doorbell_pending: false,
            devctl_doorbell_since: None,
        })
    }

    /// Whether a published device-control record still has an undelivered doorbell notification.
    pub(crate) fn devctl_doorbell_pending(&self) -> bool {
        self.devctl_doorbell_pending
    }

    /// Whether the device-control ring has confirmed both consumption (`read == producer`) and
    /// completion (`completion == producer`) of every published record, with no uncertain write.
    pub(crate) fn devctl_idle(&self) -> Result<bool> {
        if self.devctl_uncertain {
            return Err(EIO);
        }
        Ok(self.devctl.read()? == self.devctl_producer
            && self.devctl.completion()? == self.devctl_producer)
    }

    /// Marks any previously posted idle-policy command as settled once `devctl_idle()` holds.
    pub(crate) fn note_devctl_settled(&mut self) {
        if !self.devctl_uncertain {
            self.devctl_doorbell_pending = false;
            self.devctl_doorbell_since = None;
            if let Some(policy) = self.idle_policy_posted.as_mut() {
                policy.pending = false;
            }
        }
    }

    /// Records the latest firmware-visible idle-power-off policy command and whether its
    /// completion is still pending.
    pub(crate) fn note_idle_policy_posted(&mut self, allow_idle: bool, pending: bool) {
        self.idle_policy_posted = Some(DevctlIdlePolicy {
            allow_idle,
            pending: pending || self.devctl_uncertain || self.devctl_doorbell_pending,
        });
    }

    /// Whether a published idle-power-off command still awaits confirmed firmware completion.
    pub(crate) fn idle_policy_pending(&self) -> bool {
        self.devctl_uncertain
            || self.devctl_doorbell_pending
            || self
                .idle_policy_posted
                .is_some_and(|policy| policy.pending)
    }

    /// Last firmware-visible idle-power-off policy recorded on the device-control ring, if any.
    pub(crate) fn posted_idle_policy(&self) -> Option<DevctlIdlePolicy> {
        self.idle_policy_posted
    }

    /// Clears host-tracked devctl idle-policy state after a warm firmware restart.
    pub(crate) fn reset_idle_policy_after_restart(&mut self) {
        self.idle_policy_posted = None;
        self.devctl_uncertain = false;
        self.devctl_doorbell_pending = false;
        self.devctl_doorbell_since = None;
    }

    /// Empties the submit rings and forgets the producers. The other rings are in the initdata
    /// graph. No firmware may run.
    pub(crate) fn hib_reset(&mut self) -> Result {
        for ring in &self.submit {
            ring.state.fill(0, 0, ring.state.size)?;
            ring.ring.fill(0, 0, ring.ring.size)?;
        }
        self.producer = [0; 3];
        self.devctl_producer = 0;
        self.reset_idle_policy_after_restart();
        Ok(())
    }

    /// A submit channel's ring.
    pub(crate) fn channel(&self, channel: Channel) -> &Ring {
        &self.submit[channel as usize]
    }

    /// The host producer of `channel`.
    pub(crate) fn producer(&self, channel: Channel) -> u32 {
        self.producer[channel as usize]
    }

    /// The firmware's read index of `channel`.
    pub(crate) fn read(&self, channel: Channel) -> Result<u32> {
        self.channel(channel).read()
    }

    /// The channel's producer.
    pub(crate) fn write_cell(&self, channel: Channel) -> Result<u32> {
        self.channel(channel).write()
    }

    /// Writes one submit record at the channel's producer and advances it, only if every earlier
    /// record was consumed. Returns the new producer: the read index at which this record has
    /// been consumed.
    pub(crate) fn post(&mut self, channel: Channel, record: &SubmitRecord) -> Result<u32> {
        self.post_inner(channel, record, false)
    }

    /// Like [`Self::post`], but behind unconsumed records while fewer than
    /// [`hw::sizes::AHEAD_RECORDS`] are outstanding.
    #[allow(dead_code)]
    pub(crate) fn post_ahead(&mut self, channel: Channel, record: &SubmitRecord) -> Result<u32> {
        self.post_inner(channel, record, true)
    }

    fn post_inner(&mut self, channel: Channel, record: &SubmitRecord, ahead: bool) -> Result<u32> {
        let ch = channel as usize;
        let producer = self.producer[ch];
        let ring = &self.submit[ch];
        let consumer = ring.read()?;
        if consumer >= RING_SLOTS || producer >= RING_SLOTS {
            return Err(super::boot::eproto());
        }
        // Never over an unconsumed record: behind them only with room (ahead).
        let busy = if ahead {
            producer.wrapping_sub(consumer) % RING_SLOTS >= hw::sizes::AHEAD_RECORDS
        } else {
            consumer != producer
        };
        if busy || ring.write()? != producer {
            return Err(EBUSY);
        }
        ring.ring.write(
            ring.header + producer as usize * rings::CHANNEL_RECORD,
            &record.to_bytes(),
        )?;
        wmb();
        let producer = (producer + 1) % RING_SLOTS;
        ring.set_write(producer)?;
        wmb();
        self.producer[ch] = producer;
        Ok(producer)
    }

    /// Stage the boot NOP (the firmware ABI's consume-only `nop` opcode) before the initdata
    /// root is handed to the firmware.
    pub(crate) fn stage_boot_nop(&mut self, session: &Session, nop: u32) -> Result {
        if self.devctl_producer != 0
            || self.devctl.read()? != 0
            || self.devctl.completion()? != 0
            || self.devctl.write()? != 0
        {
            return Err(super::boot::eproto());
        }
        self.devctl.ring.write(0, &DevCtl::op(nop).to_bytes())?;
        wmb();
        session.set_generation(1)?;
        self.devctl.set_write(1)?;
        wmb();
        self.devctl_producer = 1;
        Ok(())
    }

    /// The one error line for a stop during the boot sequence: why, the device-control indices
    /// and the FirmwareData recovery words. Reads host RAM only, never a GPU register.
    pub(crate) fn log_stop(&self, session: &Session, init: &InitData, why: &str) {
        let ix = |r: Result<u32>| r.unwrap_or(u32::MAX);
        let fd = init.firmware_data();
        let word = |o: usize| init.control.as_ref().map_or(u32::MAX, |c| ix(c.r32(o)));
        dev_err!(
            session.dev,
            "G16 boot stopped: {}: devctl read {} completion {} write {} producer {}; phase {:#x} scheduler {:#x} ready {:#x}\n",
            why,
            ix(self.devctl.read()),
            ix(self.devctl.completion()),
            ix(self.devctl.write()),
            self.devctl_producer,
            word(fd.phase),
            word(fd.scheduler),
            ix(init.readiness())
        );
    }

    /// Drains one firmware log sub-ring. Outside recovery (`budget` is `None`), advances the
    /// consumer directly without touching the payload pages. During recovery (`Some(remaining)`),
    /// prints up to the last `*remaining` entries and counts any older/excess entries suppressed.
    #[inline(never)]
    fn drain_log_ring(
        &self,
        dev: &kernel::device::Device,
        thread: usize,
        budget: Option<&mut usize>,
        suppressed: &mut usize,
    ) -> Result {
        let offset = thread * 0x30;
        let producer = self.log.state.r32(offset + STATE_WRITE)?;
        let mut consumer = self.log.state.r32(offset + STATE_READ)?;
        if producer >= RING_SLOTS || consumer >= RING_SLOTS {
            return Err(super::boot::eproto());
        }
        if consumer == producer {
            return Ok(());
        }
        if let Some(remaining) = budget {
            rmb();
            let pending = producer.wrapping_sub(consumer) % RING_SLOTS;
            if (pending as usize) > *remaining {
                let skip = pending as usize - *remaining;
                *suppressed = suppressed.saturating_add(skip);
                consumer = (consumer + skip as u32) % RING_SLOTS;
            }
            while consumer != producer {
                let entry_off =
                    (thread * RING_SLOTS as usize + consumer as usize) * rings::EVENT_RECORD;
                let kind = self.log.ring.r32(entry_off)?;
                let slot = self.log.ring.r32(entry_off + 8)?;
                let payload_idx = thread * RING_SLOTS as usize + (slot & 255) as usize;
                let payload_off = payload_idx * rings::LOG_PAYLOAD_SIZE;
                let ptype = self.log_data.r32(payload_off)?;
                let seq = self.log_data.r32(payload_off + 4)?;
                let mut text = [0u8; rings::LOG_PAYLOAD_TEXT_SIZE];
                self.log_data
                    .read(payload_off + rings::LOG_PAYLOAD_TEXT_OFFSET, &mut text)?;
                let len = text.iter().position(|&b| b == 0).unwrap_or(text.len());
                let line = core::str::from_utf8(&text[..len])
                    .ok()
                    .map(|s| s.trim_end_matches(['\r', '\n']));
                match line {
                    Some(msg) if !msg.is_empty() && kind == 2 && ptype == 3 => {
                        dev_warn!(
                            dev,
                            "G16: fwlog[{}] seq={} slot={}: {}\n",
                            thread,
                            seq,
                            slot,
                            msg
                        );
                    }
                    Some(msg) if !msg.is_empty() => {
                        dev_warn!(
                            dev,
                            "G16: fwlog[{}] kind={} ptype={} seq={} slot={}: {}\n",
                            thread,
                            kind,
                            ptype,
                            seq,
                            slot,
                            msg
                        );
                    }
                    _ => {
                        dev_warn!(
                            dev,
                            "G16: fwlog[{}] kind={} ptype={} seq={} slot={} (non-text len={})\n",
                            thread,
                            kind,
                            ptype,
                            seq,
                            slot,
                            len
                        );
                    }
                }
                *remaining = remaining.saturating_sub(1);
                consumer = (consumer + 1) % RING_SLOTS;
            }
        }
        self.log.state.w32(offset + STATE_READ, producer)?;
        wmb();
        Ok(())
    }

    pub(crate) fn drain_statistics(
        &self,
        dev: &kernel::device::Device,
        events: &mut Events,
    ) -> Result {
        events.drain_statistics(dev, &self.stats)
    }

    pub(crate) fn stats_ring(&self) -> &Ring {
        &self.stats
    }

    /// Drains the event and statistics receive rings, which carry completion notifications and
    /// firmware recovery announcements. Hot retirement passes use this to avoid polling the
    /// auxiliary log and trace rings on every flight; periodic housekeeping drains the rest.
    pub(crate) fn drain_events_and_stats(
        &self,
        dev: &kernel::device::Device,
        events: &mut Events,
    ) -> Result {
        let mut result = events.drain(dev, &self.event);
        let stats = events.drain_statistics(dev, &self.stats);
        if result.is_ok() {
            result = stats;
        }
        result
    }

    /// Drains the nine log sub-rings and the ktrace receive ring. When `fwlog_budget` is `Some`,
    /// prints drained firmware log records up to the remaining budget.
    pub(crate) fn drain_auxiliary_rings_with_log(
        &self,
        dev: &kernel::device::Device,
        mut fwlog_budget: Option<&mut usize>,
    ) -> Result {
        let mut result = Ok(());
        let mut suppressed = 0usize;
        let mut keep = |r: Result| {
            if result.is_ok() {
                result = r;
            }
        };
        for i in 0..rings::LOG_RINGS {
            keep(self.drain_log_ring(dev, i, fwlog_budget.as_deref_mut(), &mut suppressed));
        }
        if suppressed != 0 {
            dev_warn!(
                dev,
                "G16: fwlog: suppressed {} additional entries during recovery\n",
                suppressed
            );
        }
        keep(self.drain_trace(dev));
        result
    }

    /// Drains the nine log sub-rings and the ktrace receive ring silently.
    pub(crate) fn drain_auxiliary_rings(&self, dev: &kernel::device::Device) -> Result {
        self.drain_auxiliary_rings_with_log(dev, None)
    }

    /// Drains every receive ring: events (decoded into `events`), the nine log sub-rings, trace
    /// and stats, whatever another ring reported. The firmware waits while its event ring is
    /// full, so one bad record must never leave a ring undrained. The first error is returned
    /// once all are done.
    pub(crate) fn drain_rings(&self, dev: &kernel::device::Device, events: &mut Events) -> Result {
        let mut result = self.drain_events_and_stats(dev, events);
        let aux = self.drain_auxiliary_rings(dev);
        if result.is_ok() {
            result = aux;
        }
        result
    }

    /// Ktrace has twice the capacity of the other receive rings. A record of another type than
    /// the qualified one (5) is logged and consumed, then reported.
    fn drain_trace(&self, dev: &kernel::device::Device) -> Result {
        let producer = self.trace.write()?;
        let mut consumer = self.trace.read()?;
        if producer >= 512 || consumer >= 512 {
            return Err(super::boot::eproto());
        }
        rmb();
        let mut result = Ok(());
        while consumer != producer {
            let kind = self.trace.ring.r32(consumer as usize * 0x48)?;
            if kind != 5 && result.is_ok() {
                dev_err!(
                    dev,
                    "unexpected M4 firmware trace record type {} at {}\n",
                    kind,
                    consumer
                );
                result = Err(super::boot::eproto());
            }
            consumer = (consumer + 1) % 512;
            self.trace.state.w32(STATE_READ, consumer)?;
            wmb();
        }
        result
    }
}

/// Delivers (or retries) the device-control doorbell notification for the already-published
/// `channels.devctl_producer` without advancing the producer again. Preserves the producer's
/// original `channels.devctl_doorbell_since` deadline across retries (including synchronous
/// draining on suspend), checks that deadline before every attempt, and uses non-blocking
/// `send_nowait()` with bounded 1 ms polling while draining receive rings and checking
/// firmware health.
fn deliver_devctl_doorbell(
    session: &mut Session,
    channels: &mut Channels,
    events: &mut Events,
    init: &InitData,
    start: &Instant<Monotonic>,
) -> Result {
    let dev = session.dev.clone();
    let producer = channels.devctl_producer;
    let origin = *channels.devctl_doorbell_since.get_or_insert(*start);
    let expired = || origin.elapsed() > Delta::from_millis(2000);
    loop {
        if channels.devctl.read()? == producer && channels.devctl.completion()? == producer {
            channels.devctl_doorbell_pending = false;
            channels.note_devctl_settled();
            return Ok(());
        }
        if init.halted()? {
            channels.log_stop(
                session,
                init,
                "firmware halted awaiting device-control doorbell",
            );
            return Err(EBUSY);
        }
        if expired() {
            session.check()?;
            return Err(ETIMEDOUT);
        }
        match session.send_nowait(hw::ep::DOORBELL, hw::engine::DEVCTL_DOORBELL) {
            Ok(()) => {
                channels.devctl_doorbell_pending = false;
                channels.devctl_doorbell_since = None;
                return Ok(());
            }
            Err(error) => {
                channels.devctl_doorbell_pending = true;
                channels.drain_rings(&dev, events)?;
                session.check()?;
                if init.halted()? {
                    channels.log_stop(
                        session,
                        init,
                        "firmware halted awaiting device-control doorbell",
                    );
                    return Err(EBUSY);
                }
                if !is_retryable_doorbell_error(error) {
                    return Err(error);
                }
                if expired() {
                    return Err(ETIMEDOUT);
                }
                fsleep(Delta::from_micros(1000));
            }
        }
    }
}

/// Bounded wait until every previously published device-control record has been both consumed
/// (`read == producer`) and completed (`completion == producer`), first retrying any pending
/// doorbell notification without advancing the producer, draining receive rings, and checking
/// firmware health on every iteration. Returns `EBUSY` if firmware halts for recovery,
/// `ETIMEDOUT` on deadline expiry, or `EIO` if a prior producer write failed uncertainly.
pub(crate) fn drain_devctl(
    session: &mut Session,
    channels: &mut Channels,
    events: &mut Events,
    init: &InitData,
    why_opcode: Option<u32>,
    start: &Instant<Monotonic>,
) -> Result {
    if channels.devctl_uncertain {
        return Err(EIO);
    }
    if channels.devctl_doorbell_pending {
        deliver_devctl_doorbell(session, channels, events, init, start)?;
    }
    let dev = session.dev.clone();
    let producer = channels.devctl_producer;
    let expired = || start.elapsed() > Delta::from_millis(2000);
    while channels.devctl.read()? != producer || channels.devctl.completion()? != producer {
        channels.drain_rings(&dev, events)?;
        session.check()?;
        if init.halted()? {
            channels.log_stop(
                session,
                init,
                "firmware halted awaiting device-control completion",
            );
            return Err(EBUSY);
        }
        if expired() {
            let read = channels.devctl.read().unwrap_or(u32::MAX);
            let completion = channels.devctl.completion().unwrap_or(u32::MAX);
            if let Some(opcode) = why_opcode {
                dev_err!(
                    dev,
                    "control {:#x}: earlier record not completed (read={} completion={} producer={})\n",
                    opcode,
                    read,
                    completion,
                    producer
                );
            } else {
                dev_err!(
                    dev,
                    "devctl drain timed out (read={} completion={} producer={})\n",
                    read,
                    completion,
                    producer
                );
            }
            return Err(ETIMEDOUT);
        }
        fsleep(Delta::from_micros(1000));
    }
    channels.note_devctl_settled();
    Ok(())
}

/// Posts one 0x40-byte device-control record (EP 0x21 `0x0084000000000011`) behind the earlier
/// ones (waiting for both consumption and completion of any earlier async record first) and,
/// with `wait`, waits for its consumption and completion. Distinguishes failures conclusively
/// before publication (`DevctlSubmitError::Unpublished`), doorbell delivery failures after
/// publication (`DevctlSubmitError::NotifyFailed`, retried within the bounded deadline without
/// advancing `devctl_producer` again), and post-publication completion failures
/// (`DevctlSubmitError::Published`). Callers serialize under the device lock once running.
pub(crate) fn devctl_submit_tracked(
    session: &mut Session,
    channels: &mut Channels,
    events: &mut Events,
    init: &InitData,
    record: &DevCtl,
    wait: bool,
) -> core::result::Result<(), DevctlSubmitError> {
    let dev = session.dev.clone();
    let start = Instant::<Monotonic>::now();
    let expired = || start.elapsed() > Delta::from_millis(2000);
    let opcode = record.opcode();
    drain_devctl(session, channels, events, init, Some(opcode), &start)
        .map_err(DevctlSubmitError::Unpublished)?;
    let producer = channels.devctl_producer;
    let next = (producer + 1) % RING_SLOTS;
    channels
        .devctl
        .ring
        .write(producer as usize * rings::DEVCTL_RECORD, &record.to_bytes())
        .map_err(DevctlSubmitError::Unpublished)?;
    wmb();
    session
        .set_generation(next)
        .map_err(DevctlSubmitError::Unpublished)?;
    if let Err(error) = channels.devctl.set_write(next) {
        channels.devctl_uncertain = true;
        return Err(DevctlSubmitError::Published(error));
    }
    wmb();
    channels.devctl_producer = next;
    channels.devctl_doorbell_pending = true;
    // Record retry start at publication (before the first send) and retain it across
    // runtime retries, firmware recovery, and synchronous drains for this producer.
    channels.devctl_doorbell_since = Some(Instant::<Monotonic>::now());
    if !wait {
        // Non-blocking runtime path: use `send_nowait()` (`apple_mbox_send_nowait()`) so a
        // full TX FIFO never blocks under `Shared::state` for the 500 ms synchronous timeout.
        match session.send_nowait(hw::ep::DOORBELL, hw::engine::DEVCTL_DOORBELL) {
            Ok(()) => {
                channels.devctl_doorbell_pending = false;
                channels.devctl_doorbell_since = None;
                return Ok(());
            }
            Err(error) => {
                return Err(DevctlSubmitError::NotifyFailed(error));
            }
        }
    }
    deliver_devctl_doorbell(session, channels, events, init, &start)
        .map_err(DevctlSubmitError::NotifyFailed)?;
    loop {
        channels
            .drain_rings(&dev, events)
            .map_err(DevctlSubmitError::Published)?;
        session.check().map_err(DevctlSubmitError::Published)?;
        if channels
            .devctl
            .read()
            .map_err(DevctlSubmitError::Published)?
            == next
            && channels
                .devctl
                .completion()
                .map_err(DevctlSubmitError::Published)?
                == next
        {
            channels.note_devctl_settled();
            return Ok(());
        }
        if init.halted().map_err(DevctlSubmitError::Published)? {
            channels.log_stop(session, init, "firmware halted awaiting a control");
            return Err(DevctlSubmitError::Published(EBUSY));
        }
        if expired() {
            dev_err!(
                dev,
                "control {:#x}: read={} completion={} producer={}\n",
                opcode,
                channels.devctl.read().unwrap_or(u32::MAX),
                channels.devctl.completion().unwrap_or(u32::MAX),
                next
            );
            return Err(DevctlSubmitError::Published(ETIMEDOUT));
        }
        fsleep(Delta::from_micros(1000));
    }
}

/// Posts one 0x40-byte device-control record (EP 0x21 `0x0084000000000011`) behind the earlier
/// ones and, with `wait`, waits for its consumption and completion.
pub(crate) fn devctl_submit(
    session: &mut Session,
    channels: &mut Channels,
    events: &mut Events,
    init: &InitData,
    record: &DevCtl,
    wait: bool,
) -> Result {
    devctl_submit_tracked(session, channels, events, init, record, wait)
        .map_err(DevctlSubmitError::into_error)
}

impl Firmware {
    /// Waits within the bounded device-control deadline for every published devctl record to
    /// confirm both consumption (`read == producer`) and completion (`completion == producer`),
    /// draining firmware receive rings and checking firmware health along the way.
    pub(crate) fn drain_devctl_locked(&mut self) -> Result {
        let start = Instant::<Monotonic>::now();
        drain_devctl(
            &mut self.session,
            &mut self.channels,
            &mut self.events,
            &self.init,
            None,
            &start,
        )
    }

    /// Posts a device-control record with explicit pre-/post-publication failure classification.
    pub(crate) fn devctl_tracked(
        &mut self,
        record: &DevCtl,
        wait: bool,
    ) -> core::result::Result<(), DevctlSubmitError> {
        devctl_submit_tracked(
            &mut self.session,
            &mut self.channels,
            &mut self.events,
            &self.init,
            record,
            wait,
        )
    }

    /// Posts a device-control record; with `wait` waits for its consumption and completion,
    /// otherwise returns once posted. EBUSY while the firmware is halted; the transport error if
    /// the session failed.
    #[allow(dead_code)]
    pub(crate) fn devctl(&mut self, record: &DevCtl, wait: bool) -> Result {
        self.devctl_tracked(record, wait)
            .map_err(DevctlSubmitError::into_error)
    }

    /// Whether a published device-control record still has an undelivered doorbell notification.
    pub(crate) fn devctl_doorbell_pending(&self) -> bool {
        self.channels.devctl_doorbell_pending()
    }

    /// Non-blocking retry of a previously published device-control record whose doorbell hit
    /// retryable mailbox backpressure. Returns `Ok(true)` when no doorbell remains pending,
    /// `Ok(false)` while retryable backpressure persists (within the bounded retry window) or
    /// firmware is halted for recovery, and `Err(error)` on uncertain writes, dead transport,
    /// non-retryable mailbox errors, or permanently exhausted retry window.
    pub(crate) fn service_pending_devctl_doorbell(&mut self) -> Result<bool> {
        if self.channels.devctl_uncertain {
            return Err(EIO);
        }
        if !self.channels.devctl_doorbell_pending {
            return Ok(true);
        }
        if self.channels.devctl_idle()? {
            self.channels.note_devctl_settled();
            return Ok(true);
        }
        if self.init.halted()? {
            return Ok(false);
        }
        // Enforce the producer's original 2,000 ms retry window BEFORE attempting another
        // non-blocking send so total elapsed retry time stays strictly bounded.
        let started = *self
            .channels
            .devctl_doorbell_since
            .get_or_insert_with(Instant::<Monotonic>::now);
        if started.elapsed() > Delta::from_millis(2000) {
            self.session.transport()?;
            return Err(ETIMEDOUT);
        }
        match self
            .session
            .send_nowait(hw::ep::DOORBELL, hw::engine::DEVCTL_DOORBELL)
        {
            Ok(()) => {
                self.channels.devctl_doorbell_pending = false;
                self.channels.devctl_doorbell_since = None;
                Ok(true)
            }
            Err(error) => {
                self.session.transport()?;
                if self.init.halted()? {
                    return Ok(false);
                }
                if is_retryable_doorbell_error(error) {
                    if started.elapsed() > Delta::from_millis(2000) {
                        return Err(ETIMEDOUT);
                    }
                    return Ok(false);
                }
                Err(error)
            }
        }
    }

    /// Non-blocking update of the firmware idle power-off policy (`DevCtl::idle_power_off`).
    /// Keeps `GLOBALS_IDLE_POWER_OFF` synchronized for firmware re-import and skips posting if
    /// the device-control ring still has an unconsumed or incomplete record, firmware is halted,
    /// or the GPU cores are currently idle-power-gated (`Session::set_generation()` returns
    /// `EAGAIN`).
    ///
    /// Only failures conclusively before publication (`DevctlSubmitError::Unpublished`) roll back
    /// `GLOBALS_IDLE_POWER_OFF`. Once a command is published, retryable mailbox backpressure
    /// returns `Ok(IdlePolicyOutcome::DoorbellPending)` so delayed polling retries the existing
    /// doorbell without advancing `devctl_producer` or fail-stopping the GPU. Uncertain writes,
    /// dead transport, and unrecoverable mailbox errors still propagate `Err(error)`.
    pub(crate) fn try_set_idle_power_off(&mut self, allow_idle: bool) -> Result<IdlePolicyOutcome> {
        if !self.service_pending_devctl_doorbell()? {
            return Ok(IdlePolicyOutcome::Deferred);
        }
        if self.init.halted()? || !self.channels.devctl_idle()? {
            return Ok(IdlePolicyOutcome::Deferred);
        }
        self.channels.note_devctl_settled();
        let prev = {
            let globals = self.init.globals.as_ref().ok_or(ENODEV)?;
            let prev = globals.r32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF)?;
            globals.w32(
                super::fw::initdata::GLOBALS_IDLE_POWER_OFF,
                u32::from(allow_idle),
            )?;
            prev
        };
        wmb();
        match self.devctl_tracked(&DevCtl::idle_power_off(allow_idle), false) {
            Ok(()) => {
                self.channels.note_idle_policy_posted(allow_idle, true);
                Ok(IdlePolicyOutcome::Applied)
            }
            Err(DevctlSubmitError::Unpublished(error)) if error == EAGAIN => {
                // `Session::set_generation()` saw `while_powered()` return `None` and returned
                // before advancing the devctl producer or ringing the doorbell. Only layouts with
                // a PPL handoff powered byte prove the cores are actually off (non-handoff
                // `AutoPmHold` can also return `EAGAIN` on transient PMGR `EBUSY` while powered).
                if allow_idle && self.session.has_handoff_powered() {
                    self.channels.note_idle_policy_posted(true, false);
                    return Ok(IdlePolicyOutcome::Applied);
                }
                if let Some(globals) = self.init.globals.as_ref() {
                    let _ = globals.w32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF, prev);
                    wmb();
                }
                Ok(IdlePolicyOutcome::Deferred)
            }
            Err(DevctlSubmitError::Unpublished(error)) if error == EBUSY => {
                // Firmware halted before posting: restore `GLOBALS` so recovery can run.
                if let Some(globals) = self.init.globals.as_ref() {
                    let _ = globals.w32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF, prev);
                    wmb();
                }
                Ok(IdlePolicyOutcome::Deferred)
            }
            Err(DevctlSubmitError::Unpublished(error)) => {
                if let Some(globals) = self.init.globals.as_ref() {
                    let _ = globals.w32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF, prev);
                    wmb();
                }
                Err(error)
            }
            Err(DevctlSubmitError::NotifyFailed(error)) => {
                // Producer already advanced: keep `GLOBALS_IDLE_POWER_OFF` aligned with the posted
                // command and retain `devctl_doorbell_since`. Retryable mailbox backpressure (or a
                // concurrent halt for recovery) recovers via delayed polling instead of
                // fail-stopping the GPU; dead transport or hard errors still propagate.
                self.channels.note_idle_policy_posted(allow_idle, true);
                self.session.transport()?;
                if self.init.halted()? {
                    return Ok(IdlePolicyOutcome::DoorbellPending);
                }
                if is_retryable_doorbell_error(error) {
                    return Ok(IdlePolicyOutcome::DoorbellPending);
                }
                Err(error)
            }
            Err(DevctlSubmitError::Published(error)) => {
                // Uncertain `set_write`: keep `GLOBALS_IDLE_POWER_OFF` aligned and fail-stop.
                self.channels.note_idle_policy_posted(allow_idle, true);
                Err(error)
            }
        }
    }

    /// Synchronously updates firmware idle power-off policy, first draining any earlier
    /// device-control record to confirmed completion and only rolling back
    /// `GLOBALS_IDLE_POWER_OFF` when submission failed conclusively before publication.
    pub(crate) fn set_idle_power_off_sync(
        &mut self,
        allow_idle: bool,
    ) -> core::result::Result<(), DevctlSubmitError> {
        self.drain_devctl_locked()
            .map_err(DevctlSubmitError::Unpublished)?;
        let prev = {
            let globals = self
                .init
                .globals
                .as_ref()
                .ok_or(DevctlSubmitError::Unpublished(ENODEV))?;
            let prev = globals
                .r32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF)
                .map_err(DevctlSubmitError::Unpublished)?;
            globals
                .w32(
                    super::fw::initdata::GLOBALS_IDLE_POWER_OFF,
                    u32::from(allow_idle),
                )
                .map_err(DevctlSubmitError::Unpublished)?;
            prev
        };
        wmb();
        match self.devctl_tracked(&DevCtl::idle_power_off(allow_idle), true) {
            Ok(()) => {
                self.channels.note_idle_policy_posted(allow_idle, false);
                Ok(())
            }
            Err(DevctlSubmitError::Unpublished(error))
                if allow_idle && error == EAGAIN && self.session.has_handoff_powered() =>
            {
                self.channels.note_idle_policy_posted(true, false);
                Ok(())
            }
            Err(DevctlSubmitError::Unpublished(error)) => {
                if let Some(globals) = self.init.globals.as_ref() {
                    let _ = globals.w32(super::fw::initdata::GLOBALS_IDLE_POWER_OFF, prev);
                    wmb();
                }
                Err(DevctlSubmitError::Unpublished(error))
            }
            Err(err @ (DevctlSubmitError::NotifyFailed(_) | DevctlSubmitError::Published(_))) => {
                // Already published (or uncertain at `set_write`): retain the posted policy in
                // `GLOBALS_IDLE_POWER_OFF` and mark completion pending for later reconciliation.
                self.channels.note_idle_policy_posted(allow_idle, true);
                Err(err)
            }
        }
    }

    /// The latched transport error: an RTKit crash or a refused RTKit buffer. The register
    /// and UAT checks of [`Session::check`] run once per pass, in its callers.
    pub(crate) fn transport_error(&self) -> Option<Error> {
        self.session.transport().err()
    }

    /// Drains the receive rings and decodes events. Called on full housekeeping and idle passes.
    pub(crate) fn drain_rings(&mut self) -> Result {
        if !self.events.stats_powered {
            self.observe_statistics_power();
        }
        let dev = self.session.dev.clone();
        let mut result = self.channels.drain_events_and_stats(&dev, &mut self.events);
        let aux = self.drain_auxiliary_rings();
        if result.is_ok() {
            result = aux;
        }
        if self.channels.idle_policy_pending() && self.channels.devctl_idle().unwrap_or(false) {
            self.channels.note_devctl_settled();
        }
        result
    }

    /// Drains only the event and statistics rings on the hot retirement path.
    pub(crate) fn drain_events_and_stats(&mut self) -> Result {
        if !self.events.stats_powered {
            self.observe_statistics_power();
        }
        let dev = self.session.dev.clone();
        self.channels.drain_events_and_stats(&dev, &mut self.events)
    }

    /// Drains only the statistics ring, for on-demand sysfs/fdinfo telemetry reads.
    pub(crate) fn drain_statistics_only(&mut self) -> Result {
        let dev = self.session.dev.clone();
        self.channels.drain_statistics(&dev, &mut self.events)
    }

    /// Drains the auxiliary log and trace rings on periodic housekeeping passes. Prints firmware
    /// log records (bounded per recovery) whenever a firmware recovery is pending or running.
    pub(crate) fn drain_auxiliary_rings(&mut self) -> Result {
        let dev = self.session.dev.clone();
        let log_fwlog = self.recovery.receipt_fault || self.recovery_pending().unwrap_or(false);
        let budget = log_fwlog.then_some(&mut self.recovery.fwlog_remaining);
        self.channels.drain_auxiliary_rings_with_log(&dev, budget)
    }
}
