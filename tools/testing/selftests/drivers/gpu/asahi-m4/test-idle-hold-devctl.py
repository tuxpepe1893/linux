#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Host tests for g16 devctl publication tracking, non-blocking doorbell retry, drain, and sleep."""
import subprocess
from common import kernel_root, output_dir, rustc

ROOT = kernel_root()
OUT = output_dir()
CHANNEL = (ROOT / 'drivers/gpu/drm/asahi/g16/channel.rs').read_text()
POWER = (ROOT / 'drivers/gpu/drm/asahi/g16/power.rs').read_text()
SLEEP = (ROOT / 'drivers/gpu/drm/asahi/g16/sleep.rs').read_text()
POLL = (ROOT / 'drivers/gpu/drm/asahi/g16/poll.rs').read_text()
BOOT = (ROOT / 'drivers/gpu/drm/asahi/g16/boot.rs').read_text()
RTKIT_H = (ROOT / 'include/linux/soc/apple/rtkit.h').read_text()
RTKIT_C = (ROOT / 'drivers/soc/apple/rtkit.c').read_text()
POLICY = ROOT / 'drivers/gpu/drm/asahi/g16/power/policy.rs'


def extract_item(source, marker):
    start = source.index(marker)
    i = source.index('{', start)
    depth = 0
    while i < len(source):
        c = source[i]
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
        i += 1
    raise AssertionError(f'unclosed {marker}')


# Verify sleep.rs wiring: wait_quiet checks engine quiet (so a pending devctl doorbell does not
# block a subsequent suspend before reaching release_idle_hold_for_sleep), while final quiescence
# after join_workers checks engine quiet, drains/releases idle hold (even when holding() is false),
# and re-checks full sleep_quiet() including devctl.
wait_quiet_fn = extract_item(SLEEP, '    fn wait_quiet(')
assert 'if firmware.sleep_engine_quiet()? {' in wait_quiet_fn, \
    'wait_quiet must check sleep_engine_quiet() so pending devctl retry is reachable on next suspend'
assert 'sleep_quiet' not in wait_quiet_fn, \
    'wait_quiet must not require devctl-level sleep_quiet() before release_idle_hold_for_sleep()'

sleep_down_fn = extract_item(SLEEP, '    fn sleep_down(')
assert (
    sleep_down_fn.index('.sleep_engine_quiet()')
    < sleep_down_fn.index('firmware.release_idle_hold_for_sleep()')
    < sleep_down_fn.index('firmware.sleep_quiet()')
    < sleep_down_fn.index('self.leave_for_commit(')
), 'sleep_down must check engine quiet, drain/release idle hold, and verify sleep_quiet before commit'

sleep_restart_fn = extract_item(SLEEP, '    fn sleep_restart(')
assert (
    sleep_restart_fn.index('self.channels.reset_idle_policy_after_restart();')
    < sleep_restart_fn.index('super::channel::devctl_submit_tracked(')
), 'sleep_restart must reset tracked devctl idle policy before post-sleep re-arm'

# R4-06: Verify poll_step forces full idle housekeeping (calling service_power -> service_idle_hold)
# while a devctl doorbell is pending, and arm_idle_power_poll rearms a delayed poll independently
# of new submissions and IdleHoldAction::None.
poll_step_fn = extract_item(POLL, '    pub(crate) fn poll_step(')
assert '|| self.devctl_doorbell_pending()' in poll_step_fn, \
    'poll_step must run idle service_power() while a devctl doorbell is pending'
arm_idle_poll_fn = extract_item(POLL, '    fn arm_idle_power_poll(')
assert '.devctl_doorbell_pending()' in arm_idle_poll_fn, \
    'arm_idle_power_poll must rearm delayed polling while a devctl doorbell is pending'

# R5-08 + R6-10 + R6-11: Verify non-blocking RTKit transport wiring, READ_ONCE/WRITE_ONCE
# synchronization in rtkit.c, and original-deadline preservation + send_nowait() in channel.rs.
assert 'int apple_rtkit_send_message_nowait(' in RTKIT_H
rtkit_nowait_fn = extract_item(RTKIT_C, 'int apple_rtkit_send_message_nowait(')
assert 'READ_ONCE(rtk->crashed)' in rtkit_nowait_fn
assert 'dma_wmb();' in rtkit_nowait_fn and 'apple_mbox_send_nowait(rtk->mbox, msg)' in rtkit_nowait_fn
assert 'EXPORT_SYMBOL_GPL(apple_rtkit_send_message_nowait);' in RTKIT_C
rtkit_running_fn = extract_item(RTKIT_C, 'bool apple_rtkit_is_running(')
assert 'READ_ONCE(rtk->crashed)' in rtkit_running_fn
assert 'READ_ONCE(rtk->iop_power_state)' in rtkit_running_fn
assert 'READ_ONCE(rtk->ap_power_state)' in rtkit_running_fn
assert 'WRITE_ONCE(rtk->crashed, true);' in RTKIT_C
assert 'bindings::apple_rtkit_send_message_nowait(' in BOOT
devctl_tracked_fn = extract_item(CHANNEL, 'pub(crate) fn devctl_submit_tracked(')
assert 'session.send_nowait(' in devctl_tracked_fn
service_pending_fn = extract_item(CHANNEL, '    pub(crate) fn service_pending_devctl_doorbell(')
assert '.send_nowait(' in service_pending_fn and '.send(' not in service_pending_fn
assert service_pending_fn.count('devctl_doorbell_since = None') == 1, \
    'service_pending_devctl_doorbell must only clear devctl_doorbell_since on delivery Ok(())'
try_set_fn = extract_item(CHANNEL, '    pub(crate) fn try_set_idle_power_off(')
assert 'devctl_doorbell_since = None' not in try_set_fn, \
    'try_set_idle_power_off must never clear devctl_doorbell_since on halt'
deliver_fn = extract_item(CHANNEL, 'fn deliver_devctl_doorbell(')
assert 'session.send_nowait(' in deliver_fn and 'session.send(' not in deliver_fn, \
    'deliver_devctl_doorbell must use send_nowait() with bounded polling (never blocking send())'
assert 'channels.devctl_doorbell_since' in deliver_fn, \
    'deliver_devctl_doorbell must preserve the producer original devctl_doorbell_since deadline'
assert deliver_fn.index('if expired()') < deliver_fn.index('session.send_nowait('), \
    'deliver_devctl_doorbell must check original deadline BEFORE attempting send_nowait()'

channel_types = '\n'.join([
    '#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n' + extract_item(CHANNEL, 'pub(crate) enum DevctlSubmitError {'),
    extract_item(CHANNEL, 'impl DevctlSubmitError {'),
    extract_item(CHANNEL, 'pub(crate) fn is_retryable_doorbell_error('),
    '#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n' + extract_item(CHANNEL, 'pub(crate) enum IdlePolicyOutcome {'),
    '#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n' + extract_item(CHANNEL, 'pub(crate) struct DevctlIdlePolicy {'),
])

channel_methods = '\n'.join([
    extract_item(CHANNEL, '    pub(crate) fn devctl_doorbell_pending(&self) -> bool {'),
    extract_item(CHANNEL, '    pub(crate) fn devctl_idle(&self) -> Result<bool> {'),
    extract_item(CHANNEL, '    pub(crate) fn note_devctl_settled(&mut self) {'),
    extract_item(CHANNEL, '    pub(crate) fn note_idle_policy_posted(&mut self, allow_idle: bool, pending: bool) {'),
    extract_item(CHANNEL, '    pub(crate) fn idle_policy_pending(&self) -> bool {'),
    extract_item(CHANNEL, '    pub(crate) fn posted_idle_policy(&self) -> Option<DevctlIdlePolicy> {'),
    extract_item(CHANNEL, '    pub(crate) fn reset_idle_policy_after_restart(&mut self) {'),
])

channel_fns = '\n'.join([
    extract_item(CHANNEL, 'fn deliver_devctl_doorbell('),
    extract_item(CHANNEL, 'pub(crate) fn drain_devctl('),
    extract_item(CHANNEL, 'pub(crate) fn devctl_submit_tracked('),
    extract_item(CHANNEL, 'pub(crate) fn devctl_submit('),
])

fw_channel_src = CHANNEL[CHANNEL.index('impl Firmware {'):]
fw_channel_methods = '\n'.join([
    extract_item(fw_channel_src, '    pub(crate) fn drain_devctl_locked(&mut self) -> Result {'),
    extract_item(fw_channel_src, '    pub(crate) fn devctl_tracked('),
    extract_item(fw_channel_src, '    pub(crate) fn devctl(&mut self, record: &DevCtl, wait: bool) -> Result {'),
    extract_item(fw_channel_src, '    pub(crate) fn devctl_doorbell_pending(&self) -> bool {'),
    extract_item(fw_channel_src, '    pub(crate) fn service_pending_devctl_doorbell(&mut self) -> Result<bool> {'),
    extract_item(fw_channel_src, '    pub(crate) fn try_set_idle_power_off(&mut self, allow_idle: bool) -> Result<IdlePolicyOutcome> {'),
    extract_item(fw_channel_src, '    pub(crate) fn set_idle_power_off_sync('),
])

fw_power_methods = '\n'.join([
    extract_item(POWER, '    pub(crate) fn service_idle_hold(&mut self, now: u64) -> Result {')
        .replace('super::channel::IdlePolicyOutcome', 'IdlePolicyOutcome'),
    extract_item(POWER, '    pub(crate) fn release_idle_hold_for_sleep(&mut self) -> Result {')
        .replace('super::channel::DevctlSubmitError', 'DevctlSubmitError'),
])

fw_sleep_methods = '\n'.join([
    extract_item(SLEEP, '    fn sleep_engine_quiet(&mut self) -> Result<bool> {')
        .replace('    fn sleep_engine_quiet(', '    pub(crate) fn sleep_engine_quiet(', 1),
    extract_item(SLEEP, '    fn sleep_quiet(&mut self) -> Result<bool> {')
        .replace('    fn sleep_quiet(', '    pub(crate) fn sleep_quiet(', 1),
    extract_item(SLEEP, '    fn sleep_restart(&mut self, held: bool) -> Result {')
        .replace('    fn sleep_restart(', '    pub(crate) fn sleep_restart(', 1)
        .replace('super::channel::', 'crate::channel::')
        .replace('super::fw::channels::DevCtl', 'DevCtl')
        .replace('super::fw::initdata::GLOBALS_IDLE_POWER_OFF', 'fw::initdata::GLOBALS_IDLE_POWER_OFF'),
])

shared_poll_methods = arm_idle_poll_fn \
    .replace('    fn arm_idle_power_poll(', '    pub(crate) fn arm_idle_power_poll(', 1) \
    .replace('super::power::policy::', 'policy::')

HARNESS = f'''
#![allow(dead_code, unused_variables)]
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{{AtomicBool, AtomicU32, Ordering}};
use std::sync::Arc;

#[path = "{POLICY}"]
mod policy;

type Error = i32;
type Result<T = ()> = std::result::Result<T, Error>;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const EIO: i32 = 5;
const ENODEV: i32 = 19;
const ETIMEDOUT: i32 = 110;

const RING_SLOTS: u32 = 256;
const ASC_RUN: u32 = 1 << 4;

mod kernel {{
    pub mod time {{
        pub fn msecs_to_jiffies(ms: u32) -> u64 {{ u64::from(ms) }}
    }}
}}

mod regs {{
    pub fn mb() {{}}
    pub fn wmb() {{}}
}}

mod hw {{
    pub mod ep {{
        pub const DOORBELL: u8 = 0x21;
    }}
    pub mod engine {{
        pub const DEVCTL_DOORBELL: u64 = 0x0084_0000_0000_0011;
    }}
    pub mod rings {{
        pub const DEVCTL_RECORD: usize = 0x40;
    }}
}}
use hw::rings;

mod fw {{
    pub mod initdata {{
        pub const GLOBALS_IDLE_POWER_OFF: usize = 0x30;
    }}
}}

static IDLE_HOLD_MS: AtomicU32 = AtomicU32::new(policy::FIRMWARE_IDLE_OFF_MS);
fn idle_hold_policy() -> (u32, bool) {{
    policy::decode_idle_hold_policy(IDLE_HOLD_MS.load(Ordering::Relaxed))
}}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DevCtl {{
    allow_idle: bool,
}}

impl DevCtl {{
    fn idle_power_off(allow_idle: bool) -> Self {{
        Self {{ allow_idle }}
    }}
    fn opcode(&self) -> u32 {{
        if self.allow_idle {{ 0x19 }} else {{ 0x18 }}
    }}
    fn to_bytes(&self) -> [u8; 0x40] {{
        let mut b = [0u8; 0x40];
        b[0] = u8::from(self.allow_idle);
        b
    }}
}}

thread_local! {{
    static CLOCK_US: Cell<u64> = const {{ Cell::new(0) }};
}}

fn now_ns() -> u64 {{
    CLOCK_US.with(|c| c.get()) * 1000
}}

fn advance_ms(ms: u64) {{
    CLOCK_US.with(|c| c.set(c.get() + ms * 1000));
}}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Delta(u64);
impl Delta {{
    fn from_millis(ms: u64) -> Self {{ Self(ms * 1000) }}
    fn from_micros(us: u64) -> Self {{ Self(us) }}
}}

#[derive(Copy, Clone)]
struct Monotonic;
#[derive(Copy, Clone)]
struct Instant<T>(u64, core::marker::PhantomData<T>);
impl Instant<Monotonic> {{
    fn now() -> Self {{
        Self(CLOCK_US.with(|c| c.get()), core::marker::PhantomData)
    }}
    fn elapsed(&self) -> Delta {{
        Delta(CLOCK_US.with(|c| c.get()).saturating_sub(self.0))
    }}
}}

fn fsleep(d: Delta) {{
    CLOCK_US.with(|c| c.set(c.get() + d.0));
}}

fn wmb() {{}}

macro_rules! dev_err {{
    ($($t:tt)*) => {{}};
}}
macro_rules! dev_warn {{
    ($($t:tt)*) => {{}};
}}
macro_rules! dev_info {{
    ($($t:tt)*) => {{}};
}}

unsafe fn apple_rtkit_resume_rx(_rtk: *mut core::ffi::c_void) {{}}

#[derive(Clone)]
struct Dev;
impl Dev {{
    fn as_ref(&self) -> &Self {{ self }}
}}

struct Shared {{
    sleeping: AtomicBool,
    crashed: AtomicBool,
    wedged: AtomicBool,
    mod_poll_calls: AtomicU32,
    last_mod_poll_jiffies: AtomicU32,
}}

impl Shared {{
    fn new() -> Arc<Self> {{
        Arc::new(Self {{
            sleeping: AtomicBool::new(false),
            crashed: AtomicBool::new(false),
            wedged: AtomicBool::new(false),
            mod_poll_calls: AtomicU32::new(0),
            last_mod_poll_jiffies: AtomicU32::new(0),
        }})
    }}
    fn mod_poll(&self, jiffies: u64) {{
        self.mod_poll_calls.fetch_add(1, Ordering::Relaxed);
        self.last_mod_poll_jiffies.store(jiffies as u32, Ordering::Relaxed);
    }}
    fn fail_stop(&self, _err: Error) {{
        self.crashed.store(true, Ordering::Release);
        self.wedged.store(true, Ordering::Release);
    }}
    {shared_poll_methods}
}}

struct Rtkit;
impl Rtkit {{
    fn warm_restart(&mut self) -> Result {{ Ok(()) }}
    fn boot(&mut self) -> Result {{ Ok(()) }}
    fn as_raw(&self) -> *mut core::ffi::c_void {{ core::ptr::null_mut() }}
}}

struct Regs;
impl Regs {{
    fn asc_control(&self) -> Result<u32> {{ Ok(0) }}
    fn set_asc_control(&self, _v: u32) -> Result {{ Ok(()) }}
}}

struct Globals {{
    idle_power_off: Cell<u32>,
    writes: Cell<u32>,
}}

impl Globals {{
    fn r32(&self, offset: usize) -> Result<u32> {{
        assert_eq!(offset, fw::initdata::GLOBALS_IDLE_POWER_OFF);
        Ok(self.idle_power_off.get())
    }}
    fn w32(&self, offset: usize, value: u32) -> Result {{
        assert_eq!(offset, fw::initdata::GLOBALS_IDLE_POWER_OFF);
        self.idle_power_off.set(value);
        self.writes.set(self.writes.get() + 1);
        Ok(())
    }}
}}

struct InitData {{
    halted: std::rc::Rc<Cell<bool>>,
    globals: Option<Globals>,
}}

impl InitData {{
    fn halted(&self) -> Result<bool> {{
        Ok(self.halted.get())
    }}
}}

#[derive(Default)]
struct RingBuf {{
    fail_write: Cell<Option<Error>>,
    writes: Cell<u32>,
}}

impl RingBuf {{
    fn write(&self, _off: usize, _bytes: &[u8]) -> Result {{
        if let Some(err) = self.fail_write.take() {{
            return Err(err);
        }}
        self.writes.set(self.writes.get() + 1);
        Ok(())
    }}
}}

struct Ring {{
    ring: RingBuf,
    read_idx: Cell<u32>,
    comp_idx: Cell<u32>,
    write_idx: Cell<u32>,
    fail_set_write: Cell<Option<Error>>,
}}

impl Ring {{
    fn new(idx: u32) -> Self {{
        Self {{
            ring: RingBuf::default(),
            read_idx: Cell::new(idx),
            comp_idx: Cell::new(idx),
            write_idx: Cell::new(idx),
            fail_set_write: Cell::new(None),
        }}
    }}
    fn read(&self) -> Result<u32> {{ Ok(self.read_idx.get()) }}
    fn completion(&self) -> Result<u32> {{ Ok(self.comp_idx.get()) }}
    fn set_write(&self, value: u32) -> Result {{
        if let Some(err) = self.fail_set_write.take() {{
            return Err(err);
        }}
        self.write_idx.set(value);
        Ok(())
    }}
}}

#[derive(Copy, Clone, Debug)]
enum DrainStep {{
    AdvanceRead(u32),
    AdvanceComp(u32),
    AdvanceBoth(u32),
    Noop,
}}

struct Events {{
    drain_calls: u32,
    script: VecDeque<DrainStep>,
    fail_drain: Option<Error>,
    require_doorbell: bool,
    doorbells_consumed: u32,
    halt_on_drain: bool,
    halted: std::rc::Rc<Cell<bool>>,
}}

impl Events {{
    fn new(halted: std::rc::Rc<Cell<bool>>) -> Self {{
        Self {{
            drain_calls: 0,
            script: VecDeque::new(),
            fail_drain: None,
            require_doorbell: false,
            doorbells_consumed: 0,
            halt_on_drain: false,
            halted,
        }}
    }}
}}

#[derive(Copy, Clone, Debug)]
enum DoorbellBehavior {{
    Ok,
    FailOnce(Error),
    FailTimes(u32, Error),
    FailAlways(Error),
}}

struct Session {{
    dev: Dev,
    shared: Arc<Shared>,
    rtkit: Rtkit,
    regs: Regs,
    handoff_powered: bool,
    allow_idle_policy: bool,
    fail_set_generation: Cell<Option<Error>>,
    doorbell_mode: Cell<DoorbellBehavior>,
    fail_check: Cell<Option<Error>>,
    fail_transport: Cell<Option<Error>>,
    gen_values: std::cell::RefCell<Vec<u32>>,
    doorbells_sent: Cell<u32>,
    doorbell_attempts: Cell<u32>,
    blocking_send_attempts: Cell<u32>,
    nowait_send_attempts: Cell<u32>,
    checks: Cell<u32>,
    doorbell_delivered_counter: std::rc::Rc<Cell<u32>>,
}}

impl Session {{
    fn has_handoff_powered(&self) -> bool {{ self.handoff_powered }}
    fn idle_power_off(&self) -> bool {{ self.allow_idle_policy }}
    fn set_generation(&self, value: u32) -> Result {{
        if let Some(err) = self.fail_set_generation.take() {{
            return Err(err);
        }}
        self.gen_values.borrow_mut().push(value);
        Ok(())
    }}
    fn send_common(&mut self, ep: u8, msg: u64, blocking: bool) -> Result {{
        assert_eq!(ep, hw::ep::DOORBELL);
        assert_eq!(msg, hw::engine::DEVCTL_DOORBELL);
        self.doorbell_attempts.set(self.doorbell_attempts.get() + 1);
        if blocking {{
            self.blocking_send_attempts.set(self.blocking_send_attempts.get() + 1);
        }} else {{
            self.nowait_send_attempts.set(self.nowait_send_attempts.get() + 1);
        }}
        match self.doorbell_mode.get() {{
            DoorbellBehavior::Ok => {{}}
            DoorbellBehavior::FailOnce(err) => {{
                self.doorbell_mode.set(DoorbellBehavior::Ok);
                if blocking && err == ETIMEDOUT {{
                    advance_ms(500);
                }}
                return Err(err);
            }}
            DoorbellBehavior::FailTimes(n, err) => {{
                if n > 1 {{
                    self.doorbell_mode.set(DoorbellBehavior::FailTimes(n - 1, err));
                }} else {{
                    self.doorbell_mode.set(DoorbellBehavior::Ok);
                }}
                if blocking && err == ETIMEDOUT {{
                    advance_ms(500);
                }}
                return Err(err);
            }}
            DoorbellBehavior::FailAlways(err) => {{
                if blocking && err == ETIMEDOUT {{
                    advance_ms(500);
                }}
                return Err(err);
            }}
        }}
        self.doorbells_sent.set(self.doorbells_sent.get() + 1);
        self.doorbell_delivered_counter
            .set(self.doorbell_delivered_counter.get() + 1);
        Ok(())
    }}
    fn send(&mut self, ep: u8, msg: u64) -> Result {{
        self.send_common(ep, msg, true)
    }}
    fn send_nowait(&mut self, ep: u8, msg: u64) -> Result {{
        self.send_common(ep, msg, false)
    }}
    fn transport(&self) -> Result {{
        if let Some(err) = self.fail_transport.get() {{
            return Err(err);
        }}
        Ok(())
    }}
    fn check(&self) -> Result {{
        self.checks.set(self.checks.get() + 1);
        self.transport()?;
        if let Some(err) = self.fail_check.take() {{
            return Err(err);
        }}
        Ok(())
    }}
}}

struct Channels {{
    devctl: Ring,
    devctl_producer: u32,
    idle_policy_posted: Option<DevctlIdlePolicy>,
    devctl_uncertain: bool,
    devctl_doorbell_pending: bool,
    devctl_doorbell_since: Option<Instant<Monotonic>>,
    stops: std::cell::RefCell<Vec<&'static str>>,
    doorbell_delivered_counter: std::rc::Rc<Cell<u32>>,
}}

impl Channels {{
    fn drain_rings(&self, _dev: &Dev, events: &mut Events) -> Result {{
        events.drain_calls += 1;
        if let Some(err) = events.fail_drain.take() {{
            return Err(err);
        }}
        if events.halt_on_drain {{
            events.halt_on_drain = false;
            events.halted.set(true);
        }}
        if events.require_doorbell {{
            let delivered = self.doorbell_delivered_counter.get();
            if delivered > events.doorbells_consumed {{
                events.doorbells_consumed = delivered;
                let w = self.devctl.write_idx.get();
                self.devctl.read_idx.set(w);
                self.devctl.comp_idx.set(w);
            }}
            return Ok(());
        }}
        if let Some(step) = events.script.pop_front() {{
            match step {{
                DrainStep::AdvanceRead(v) => self.devctl.read_idx.set(v),
                DrainStep::AdvanceComp(v) => self.devctl.comp_idx.set(v),
                DrainStep::AdvanceBoth(v) => {{
                    self.devctl.read_idx.set(v);
                    self.devctl.comp_idx.set(v);
                }}
                DrainStep::Noop => {{}}
            }}
        }}
        Ok(())
    }}

    fn log_stop(&self, _session: &Session, _init: &InitData, why: &'static str) {{
        self.stops.borrow_mut().push(why);
    }}
}}

struct Engine {{
    flights: Vec<u32>,
    pending: Vec<u32>,
    frozen: bool,
}}

struct Slots {{
    scrubbing: bool,
}}
impl Slots {{
    fn scrubbing_active(&self) -> bool {{ self.scrubbing }}
    fn restart_compute_uma(&mut self) {{}}
}}

struct Pools;
impl Pools {{
    fn invalidate(&mut self) {{}}
}}

struct Recovery {{
    error: Option<Error>,
}}
impl Recovery {{
    fn failed(&self) -> Option<Error> {{ self.error }}
}}

struct Power {{
    idle_hold: policy::IdleHold,
    utilization: policy::Governor,
}}
impl Power {{
    fn needs_drain_poll(&self) -> bool {{ false }}
    fn backstop_releasing(&self) -> bool {{ false }}
    fn startup_poll_ms(&self) -> u32 {{ 0 }}
    fn idle_hold_recheck_ns(&self, now: u64, allow_idle: bool) -> Option<u64> {{
        if !allow_idle {{
            return None;
        }}
        let (configured_ms, user_overridden) = idle_hold_policy();
        self.idle_hold
            .recheck_ns(now, configured_ms, user_overridden)
    }}
}}

struct Firmware {{
    session: Session,
    init: InitData,
    channels: Channels,
    events: Events,
    engine: Engine,
    slots: Slots,
    pools: Pools,
    recovery: Recovery,
    power: Power,
    recovery_idle_val: bool,
}}

impl Firmware {{
    fn new(initial_globals: u32) -> Self {{
        IDLE_HOLD_MS.store(policy::FIRMWARE_IDLE_OFF_MS, Ordering::Relaxed);
        let delivered = std::rc::Rc::new(Cell::new(0));
        let halted = std::rc::Rc::new(Cell::new(false));
        let shared = Shared::new();
        Self {{
            session: Session {{
                dev: Dev,
                shared,
                rtkit: Rtkit,
                regs: Regs,
                handoff_powered: true,
                allow_idle_policy: true,
                fail_set_generation: Cell::new(None),
                doorbell_mode: Cell::new(DoorbellBehavior::Ok),
                fail_check: Cell::new(None),
                fail_transport: Cell::new(None),
                gen_values: std::cell::RefCell::new(Vec::new()),
                doorbells_sent: Cell::new(0),
                doorbell_attempts: Cell::new(0),
                blocking_send_attempts: Cell::new(0),
                nowait_send_attempts: Cell::new(0),
                checks: Cell::new(0),
                doorbell_delivered_counter: delivered.clone(),
            }},
            init: InitData {{
                halted: halted.clone(),
                globals: Some(Globals {{
                    idle_power_off: Cell::new(initial_globals),
                    writes: Cell::new(0),
                }}),
            }},
            channels: Channels {{
                devctl: Ring::new(4),
                devctl_producer: 4,
                idle_policy_posted: None,
                devctl_uncertain: false,
                devctl_doorbell_pending: false,
                devctl_doorbell_since: None,
                stops: std::cell::RefCell::new(Vec::new()),
                doorbell_delivered_counter: delivered,
            }},
            events: Events::new(halted),
            engine: Engine {{
                flights: Vec::new(),
                pending: Vec::new(),
                frozen: false,
            }},
            slots: Slots {{ scrubbing: false }},
            pools: Pools,
            recovery: Recovery {{ error: None }},
            power: Power {{
                idle_hold: policy::IdleHold::new(),
                utilization: policy::Governor::new(),
            }},
            recovery_idle_val: true,
        }}
    }}

    fn drain_rings(&mut self) -> Result {{
        let dev = self.session.dev.clone();
        let result = self.channels.drain_rings(&dev, &mut self.events);
        if self.channels.idle_policy_pending() && self.channels.devctl_idle().unwrap_or(false) {{
            self.channels.note_devctl_settled();
        }}
        result
    }}

    fn recovery_idle(&self) -> Result<bool> {{
        Ok(self.recovery_idle_val)
    }}

    fn globals_val(&self) -> u32 {{
        self.init.globals.as_ref().unwrap().idle_power_off.get()
    }}

    fn globals_writes(&self) -> u32 {{
        self.init.globals.as_ref().unwrap().writes.get()
    }}

    fn fail_stop(&mut self, err: Error) {{
        self.recovery.error = Some(err);
    }}

    /// Mirrors production `poll::run_poll` idle pass + error handling:
    /// runs `poll_step`'s idle full-housekeeping path (`service_idle_hold` + `drain_rings`),
    /// calls `fail_stop` on `Err`, and calls production `Shared::arm_idle_power_poll` on `Ok`.
    fn run_idle_poll_pass(&mut self) -> Result {{
        let shared = self.session.shared.clone();
        let res = (|| -> Result {{
            self.session.transport()?;
            if self.devctl_doorbell_pending() || self.power.idle_hold.holding() {{
                self.session.check()?;
                self.service_idle_hold(now_ns())?;
                self.drain_rings()?;
            }}
            Ok(())
        }})();
        match res {{
            Ok(()) => {{
                shared.arm_idle_power_poll(self);
                Ok(())
            }}
            Err(err) => {{
                self.fail_stop(err);
                shared.fail_stop(err);
                Err(err)
            }}
        }}
    }}

    /// Mirrors production `poll::submit_locked` calling `service_idle_hold()` + error handling.
    fn run_submit_idle_hold(&mut self) -> Result {{
        let shared = self.session.shared.clone();
        match self.service_idle_hold(now_ns()) {{
            Ok(()) => {{
                if self.engine.flights.is_empty() {{
                    shared.arm_idle_power_poll(self);
                }}
                Ok(())
            }}
            Err(err) => {{
                self.fail_stop(err);
                shared.fail_stop(err);
                Err(err)
            }}
        }}
    }}

    /// Mirrors `Shared::wait_quiet()` + `Shared::sleep_down()` post-worker-join sequence.
    fn run_suspend_attempt(&mut self) -> Result {{
        if !self.sleep_engine_quiet()? {{
            return Err(EBUSY);
        }}
        if !self.sleep_engine_quiet()? {{
            return Err(EBUSY);
        }}
        self.release_idle_hold_for_sleep()?;
        if !self.sleep_quiet()? {{
            return Err(EBUSY);
        }}
        Ok(())
    }}
}}

mod channel {{
    use super::*;

{channel_types}

    impl Channels {{
{channel_methods}
    }}

{channel_fns}

    impl Firmware {{
{fw_channel_methods}
{fw_power_methods}
{fw_sleep_methods}
    }}
}}

use channel::{{DevctlIdlePolicy, DevctlSubmitError, IdlePolicyOutcome}};

fn main() {{
    // 1. Async Assert advances producer/write_idx and tracks posted pending policy separately
    //    from host hold state; lagging completion blocks further async updates until settled.
    let mut fw = Firmware::new(1);
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Applied));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.write_idx.get(), 5);
    assert_eq!(fw.session.doorbells_sent.get(), 1);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert_eq!(
        fw.channels.posted_idle_policy(),
        Some(DevctlIdlePolicy {{ allow_idle: false, pending: true }})
    );
    assert!(fw.channels.idle_policy_pending());
    fw.channels.devctl.read_idx.set(5);
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Deferred));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 5);
    fw.channels.devctl.comp_idx.set(5);
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Applied));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 6);
    assert_eq!(
        fw.channels.posted_idle_policy(),
        Some(DevctlIdlePolicy {{ allow_idle: true, pending: true }})
    );

    // 2. Pre-publication EAGAIN on Assert rolls back GLOBALS and never advances producer.
    let mut fw = Firmware::new(1);
    fw.session.fail_set_generation.set(Some(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Deferred));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 4);
    assert_eq!(fw.channels.devctl.write_idx.get(), 4);
    assert_eq!(fw.session.doorbells_sent.get(), 0);

    // 3. Pre-publication EAGAIN on Release (handoff vs non-handoff).
    let mut fw = Firmware::new(0);
    fw.session.fail_set_generation.set(Some(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Applied));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 4);
    assert!(!fw.channels.idle_policy_pending());

    let mut fw = Firmware::new(0);
    fw.session.handoff_powered = false;
    fw.session.fail_set_generation.set(Some(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Deferred));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 4);

    // 4. Pre-publication error rolls back GLOBALS in both async and sync paths.
    let mut fw = Firmware::new(0);
    fw.channels.devctl.ring.fail_write.set(Some(EIO));
    assert_eq!(fw.try_set_idle_power_off(true), Err(EIO));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 4);

    let mut fw = Firmware::new(0);
    fw.session.fail_set_generation.set(Some(EIO));
    assert_eq!(fw.set_idle_power_off_sync(true), Err(DevctlSubmitError::Unpublished(EIO)));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 4);

    // 5. F06 + R2-05: Hard doorbell error (EIO) returns NotifyFailed(EIO), does NOT roll back
    //    GLOBALS, and sets devctl_doorbell_pending.
    let mut fw = Firmware::new(0);
    fw.session.doorbell_mode.set(DoorbellBehavior::FailOnce(EIO));
    assert_eq!(fw.set_idle_power_off_sync(true), Err(DevctlSubmitError::NotifyFailed(EIO)));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.write_idx.get(), 5);
    assert!(fw.channels.devctl_doorbell_pending);

    // 6. R2-05 (a) + R6-10: Sync doorbell-gated retry recovers via send_nowait() without
    //    advancing producer again and never uses blocking session.send().
    let mut fw = Firmware::new(0);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailTimes(3, ETIMEDOUT));
    assert_eq!(fw.set_idle_power_off_sync(true), Ok(()));
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.read_idx.get(), 5);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 5);
    assert_eq!(fw.session.doorbell_attempts.get(), 4);
    assert_eq!(fw.session.nowait_send_attempts.get(), 4);
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert_eq!(fw.session.doorbells_sent.get(), 1);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.devctl_doorbell_since.is_none());
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.globals_val(), 1);

    // 7. R2-05 (b) + R3-03: Two complete suspend attempts with recovery within the producer's
    //    retry budget and zero intervening submissions. Producer stays at 5; second suspend
    //    reaches release_idle_hold_for_sleep() (via sleep_engine_quiet()) and succeeds cleanly.
    let mut fw = Firmware::new(0);
    fw.events.require_doorbell = true;
    fw.events.halt_on_drain = true;
    fw.power.idle_hold.asserted();
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    assert_eq!(fw.run_suspend_attempt(), Err(EBUSY));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.read_idx.get(), 4);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 4);
    assert!(fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.devctl_doorbell_since.is_some());
    assert!(fw.channels.idle_policy_pending());
    assert!(!fw.power.idle_hold.holding());
    assert_eq!(fw.sleep_quiet(), Ok(false));
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    fw.init.halted.set(false);
    fw.session.doorbell_mode.set(DoorbellBehavior::Ok);
    advance_ms(100);
    assert_eq!(fw.run_suspend_attempt(), Ok(()));
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.read_idx.get(), 5);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 5);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.devctl_doorbell_since.is_none());
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert_eq!(fw.sleep_quiet(), Ok(true));

    // 7b. R4-06: Runtime async backpressure (EAGAIN, EBUSY, ETIMEDOUT) through PRODUCTION
    //     service_idle_hold() + poll/submit error handling + arm_idle_power_poll():
    //     - Does NOT block/sleep 2 s in wait==false devctl_submit_tracked
    //     - Does NOT trigger fail_stop (crashed/wedged stay false!)
    //     - Keeps host idle_hold aligned with published command
    //     - Rearms delayed idle polling EVEN when flights.is_empty(), holding()==false (Release),
    //       IdleHoldAction::None, and ZERO new submissions arrive
    //     - Retries the original producer (5) to completion once mailbox recovers!
    for transient_err in [EAGAIN, EBUSY, ETIMEDOUT] {{
        // (i) Runtime Assert hits transient mailbox backpressure on submit_locked.
        let mut fw = Firmware::new(1);
        IDLE_HOLD_MS.store(40 | policy::IDLE_HOLD_USER_OVERRIDE_BIT, Ordering::Relaxed);
        fw.events.require_doorbell = true;
        fw.engine.flights.push(1);
        fw.power.idle_hold.note_busy(now_ns());
        fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(transient_err));
        let t_before = now_ns();
        assert_eq!(fw.run_submit_idle_hold(), Ok(()), "transient {{transient_err}} must NOT fail-stop");
        assert_eq!(now_ns(), t_before, "wait==false must NOT sleep (uses send_nowait)");
        assert_eq!(fw.session.blocking_send_attempts.get(), 0, "runtime path must NEVER call blocking send()");
        assert_eq!(fw.session.nowait_send_attempts.get(), 1, "runtime path must call send_nowait()");
        assert!(!fw.session.shared.crashed.load(Ordering::Acquire));
        assert!(!fw.session.shared.wedged.load(Ordering::Acquire));
        assert!(fw.recovery.failed().is_none());
        assert_eq!(fw.channels.devctl_producer, 5);
        assert_eq!(fw.globals_val(), 0);
        assert!(fw.power.idle_hold.holding(), "host hold stays aligned with published Assert");
        assert!(fw.devctl_doorbell_pending());
        // Flight drains -> idle poll runs with IdleHoldAction::None/Recheck while mailbox still busy.
        fw.engine.flights.clear();
        fw.power.idle_hold.note_idle(now_ns());
        advance_ms(2);
        let polls_before = fw.session.shared.mod_poll_calls.load(Ordering::Relaxed);
        assert_eq!(fw.run_idle_poll_pass(), Ok(()));
        assert_eq!(fw.session.blocking_send_attempts.get(), 0, "delayed retry must NEVER call blocking send()");
        assert_eq!(fw.session.nowait_send_attempts.get(), 2, "delayed retry must use send_nowait()");
        assert!(!fw.session.shared.wedged.load(Ordering::Acquire));
        assert!(fw.session.shared.mod_poll_calls.load(Ordering::Relaxed) > polls_before, "must rearm delayed poll");
        assert_eq!(fw.channels.devctl_producer, 5);
        // Mailbox recovers with zero new submissions -> next idle poll delivers doorbell for 5!
        fw.session.doorbell_mode.set(DoorbellBehavior::Ok);
        advance_ms(2);
        assert_eq!(fw.run_idle_poll_pass(), Ok(()));
        assert_eq!(fw.session.blocking_send_attempts.get(), 0);
        assert_eq!(fw.session.nowait_send_attempts.get(), 3);
        assert!(!fw.session.shared.wedged.load(Ordering::Acquire));
        assert!(!fw.devctl_doorbell_pending());
        assert_eq!(fw.channels.devctl_producer, 5, "original producer must complete without advancing");
        assert_eq!(fw.channels.devctl.read_idx.get(), 5);
        assert_eq!(fw.channels.devctl.comp_idx.get(), 5);

        // (ii) Runtime Release hits transient backpressure -> holding() becomes false AND
        //      flights.is_empty(), yet arm_idle_power_poll STILL rearms delayed polling with zero
        //      new submissions and IdleHoldAction::None until doorbell succeeds!
        fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(transient_err));
        advance_ms(50); // past 40 ms hold window -> IdleHoldAction::Release
        let polls_before = fw.session.shared.mod_poll_calls.load(Ordering::Relaxed);
        assert_eq!(fw.run_idle_poll_pass(), Ok(()), "transient Release backpressure must NOT fail-stop");
        assert_eq!(fw.session.blocking_send_attempts.get(), 0);
        assert!(!fw.session.shared.crashed.load(Ordering::Acquire));
        assert!(!fw.session.shared.wedged.load(Ordering::Acquire));
        assert!(!fw.power.idle_hold.holding(), "host hold aligned with published Release");
        assert_eq!(fw.globals_val(), 1);
        assert_eq!(fw.channels.devctl_producer, 6);
        assert!(fw.devctl_doorbell_pending());
        assert!(
            fw.session.shared.mod_poll_calls.load(Ordering::Relaxed) > polls_before,
            "must rearm delayed poll even with holding()==false and zero submissions"
        );
        // Next idle poll (IdleHoldAction::None, zero submissions) with mailbox recovered completes 6!
        fw.session.doorbell_mode.set(DoorbellBehavior::Ok);
        advance_ms(2);
        assert_eq!(fw.run_idle_poll_pass(), Ok(()));
        assert_eq!(fw.session.blocking_send_attempts.get(), 0);
        assert!(!fw.devctl_doorbell_pending());
        assert!(!fw.channels.idle_policy_pending());
        assert_eq!(fw.channels.devctl_producer, 6);
        assert_eq!(fw.channels.devctl.read_idx.get(), 6);
        assert_eq!(fw.channels.devctl.comp_idx.get(), 6);
        // Once settled with holding()==false, no further delayed poll is armed.
        let polls_settled = fw.session.shared.mod_poll_calls.load(Ordering::Relaxed);
        advance_ms(2);
        assert_eq!(fw.run_idle_poll_pass(), Ok(()));
        assert_eq!(fw.session.shared.mod_poll_calls.load(Ordering::Relaxed), polls_settled);
    }}

    // 7c. R4-06 + R5-08 fail-stop preservation & pre-retry deadline enforcement:
    //     - Unrecoverable mailbox error (EIO / ENODEV) still fail-stops immediately.
    //     - Expired 2000 ms retry window fails BEFORE attempting another send_nowait() call!
    let mut fw = Firmware::new(1);
    IDLE_HOLD_MS.store(40 | policy::IDLE_HOLD_USER_OVERRIDE_BIT, Ordering::Relaxed);
    fw.engine.flights.push(1);
    fw.power.idle_hold.note_busy(now_ns());
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EIO));
    assert_eq!(fw.run_submit_idle_hold(), Err(EIO));
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert!(fw.session.shared.crashed.load(Ordering::Acquire));
    assert!(fw.session.shared.wedged.load(Ordering::Acquire));

    let mut fw = Firmware::new(1);
    IDLE_HOLD_MS.store(40 | policy::IDLE_HOLD_USER_OVERRIDE_BIT, Ordering::Relaxed);
    fw.engine.flights.push(1);
    fw.power.idle_hold.note_busy(now_ns());
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    assert_eq!(fw.run_submit_idle_hold(), Ok(()));
    assert_eq!(fw.session.nowait_send_attempts.get(), 1);
    fw.engine.flights.clear();
    fw.power.idle_hold.note_idle(now_ns());
    advance_ms(2001); // exceeds 2000 ms budget measured from publication!
    assert_eq!(fw.run_idle_poll_pass(), Err(ETIMEDOUT));
    assert_eq!(
        fw.session.nowait_send_attempts.get(),
        1,
        "expired deadline must fail BEFORE attempting another send_nowait()"
    );
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert!(fw.session.shared.crashed.load(Ordering::Acquire));
    assert!(fw.session.shared.wedged.load(Ordering::Acquire));

    // 7d. R6-10 (a): Firmware halt/recovery at 1,900 ms MUST NOT clear devctl_doorbell_since
    //     or restart the 2,000 ms budget; post-recovery poll past original 2,000 ms deadline
    //     fails promptly with ETIMEDOUT WITHOUT calling send_nowait() again!
    let mut fw = Firmware::new(1);
    IDLE_HOLD_MS.store(40 | policy::IDLE_HOLD_USER_OVERRIDE_BIT, Ordering::Relaxed);
    fw.events.require_doorbell = true;
    fw.engine.flights.push(1);
    fw.power.idle_hold.note_busy(now_ns());
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    assert_eq!(fw.run_submit_idle_hold(), Ok(()));
    assert_eq!(fw.session.nowait_send_attempts.get(), 1);
    assert!(fw.channels.devctl_doorbell_since.is_some());
    fw.engine.flights.clear();
    fw.power.idle_hold.note_idle(now_ns());
    advance_ms(1900);
    fw.init.halted.set(true);
    assert_eq!(fw.run_idle_poll_pass(), Ok(()));
    assert!(!fw.session.shared.wedged.load(Ordering::Acquire));
    assert_eq!(fw.session.nowait_send_attempts.get(), 1, "must not send while halted");
    assert!(
        fw.channels.devctl_doorbell_since.is_some(),
        "halt during recovery must preserve original devctl_doorbell_since"
    );
    // Firmware recovers at 2,050 ms (past original 2,000 ms budget): even if mailbox is ready,
    // the expired producer must fail immediately WITHOUT retrying send_nowait().
    fw.init.halted.set(false);
    fw.session.doorbell_mode.set(DoorbellBehavior::Ok);
    advance_ms(150);
    assert_eq!(fw.run_idle_poll_pass(), Err(ETIMEDOUT));
    assert_eq!(
        fw.session.nowait_send_attempts.get(),
        1,
        "expired deadline after halt/resume must NOT restart budget or retry send_nowait()"
    );
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert!(fw.session.shared.crashed.load(Ordering::Acquire));
    assert!(fw.session.shared.wedged.load(Ordering::Acquire));

    // Also verify halt during initial NotifyFailed in try_set_idle_power_off preserves timestamp.
    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    fw.init.halted.set(false);
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::DoorbellPending));
    assert!(fw.channels.devctl_doorbell_since.is_some());
    fw.init.halted.set(true);
    assert_eq!(fw.service_pending_devctl_doorbell(), Ok(false));
    assert!(fw.channels.devctl_doorbell_since.is_some());
    fw.init.halted.set(false);
    advance_ms(2001);
    assert_eq!(fw.service_pending_devctl_doorbell(), Err(ETIMEDOUT));
    assert_eq!(fw.session.nowait_send_attempts.get(), 1);
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);

    // 7e. R6-10 (b): Suspend entry (drain_devctl_locked() / run_suspend_attempt()) MUST honor
    //     the producer's original devctl_doorbell_since deadline and NEVER call blocking send().
    // (i) Suspend enters AFTER original 2,000 ms deadline expired: fails immediately in 0 ms
    //     without restarting the timer or attempting another send!
    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::DoorbellPending));
    fw.power.idle_hold.asserted();
    assert_eq!(fw.session.nowait_send_attempts.get(), 1);
    advance_ms(2001);
    fw.session.doorbell_mode.set(DoorbellBehavior::Ok);
    let t_before = now_ns();
    assert_eq!(fw.run_suspend_attempt(), Err(ETIMEDOUT));
    assert_eq!(now_ns(), t_before, "expired suspend drain must fail promptly with zero sleep");
    assert_eq!(
        fw.session.nowait_send_attempts.get(),
        1,
        "expired suspend drain must fail BEFORE attempting send_nowait()"
    );
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    // An actual warm firmware restart (from a quiet ring) clears devctl_doorbell_since and recovers.
    fw.channels.devctl.read_idx.set(5);
    fw.channels.devctl.comp_idx.set(5);
    assert_eq!(fw.sleep_restart(false), Ok(()));
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.devctl_doorbell_since.is_none());
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);

    // (ii) Suspend enters at 1,950 ms (50 ms left in original budget) while mailbox stays full:
    //      polls send_nowait() ONLY for the remaining ~50 ms, never a fresh 2,000 ms!
    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::DoorbellPending));
    fw.power.idle_hold.asserted();
    advance_ms(1950);
    let t_before = now_ns();
    assert_eq!(fw.run_suspend_attempt(), Err(ETIMEDOUT));
    let elapsed_ms = (now_ns() - t_before) / 1_000_000;
    assert!(
        elapsed_ms <= 60,
        "suspend drain must use remaining ~50 ms budget, not fresh 2000 ms (got {{elapsed_ms}} ms)"
    );
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert!(fw.session.nowait_send_attempts.get() > 1);
    // Subsequent suspend attempt without restart also fails immediately at 0 ms with no extra send.
    let attempts_after = fw.session.nowait_send_attempts.get();
    let t_before2 = now_ns();
    assert_eq!(fw.run_suspend_attempt(), Err(ETIMEDOUT));
    assert_eq!(now_ns(), t_before2);
    assert_eq!(fw.session.nowait_send_attempts.get(), attempts_after);
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);

    // 8. F06: Sync release completion timeout (Published(ETIMEDOUT)) during suspend MUST NOT roll
    //    back GLOBALS=1, aligns idle_hold to released, refuses sleep, blocks conflicting updates
    //    while firmware lags, and reconciles cleanly once firmware completes record 5.
    let mut fw = Firmware::new(0);
    fw.power.idle_hold.asserted();
    fw.events.script.push_back(DrainStep::AdvanceRead(5));
    assert_eq!(fw.release_idle_hold_for_sleep(), Err(ETIMEDOUT));
    assert_eq!(fw.globals_val(), 1);
    assert!(!fw.power.idle_hold.holding());
    assert_eq!(fw.channels.devctl_producer, 5);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.idle_policy_pending());
    assert_eq!(fw.sleep_quiet(), Ok(false));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Deferred));
    assert_eq!(fw.globals_val(), 1);
    fw.channels.devctl.comp_idx.set(5);
    assert_eq!(fw.sleep_quiet(), Ok(true));
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Applied));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.channels.devctl_producer, 6);

    // 9. F06: Uncertain set_write error keeps GLOBALS at posted value, sets devctl_uncertain,
    //    fail-stops runtime path and refuses sleep with EIO until real sleep_restart() clears it.
    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    fw.channels.devctl.fail_set_write.set(Some(EIO));
    assert_eq!(fw.try_set_idle_power_off(false), Err(EIO));
    assert_eq!(fw.globals_val(), 0);
    assert!(fw.channels.devctl_uncertain);
    assert!(fw.channels.idle_policy_pending());
    assert_eq!(fw.release_idle_hold_for_sleep(), Err(EIO));
    assert_eq!(fw.sleep_restart(false), Ok(()));
    assert!(!fw.channels.devctl_uncertain);
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.globals_val(), 1);

    // 10. F05: Async idle_power_off(true) posted + released() ALREADY called (holding() == false!),
    //     with read==producer but completion lagging.
    let mut fw = Firmware::new(0);
    fw.power.idle_hold.asserted();
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Applied));
    fw.power.idle_hold.released();
    assert!(!fw.power.idle_hold.holding());
    assert!(fw.channels.idle_policy_pending());
    fw.channels.devctl.read_idx.set(5);
    assert_eq!(fw.sleep_quiet(), Ok(false));
    fw.events.script.push_back(DrainStep::Noop);
    fw.events.script.push_back(DrainStep::Noop);
    fw.events.script.push_back(DrainStep::AdvanceComp(5));
    let before_drains = fw.events.drain_calls;
    let before_checks = fw.session.checks.get();
    assert_eq!(fw.release_idle_hold_for_sleep(), Ok(()));
    assert!(fw.events.drain_calls > before_drains);
    assert!(fw.session.checks.get() > before_checks);
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.sleep_quiet(), Ok(true));

    let mut fw = Firmware::new(0);
    fw.power.idle_hold.asserted();
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Applied));
    fw.power.idle_hold.released();
    fw.channels.devctl.read_idx.set(5);
    assert_eq!(fw.release_idle_hold_for_sleep(), Err(ETIMEDOUT));
    assert!(fw.channels.idle_policy_pending());
    assert_eq!(fw.sleep_quiet(), Ok(false));

    let mut fw = Firmware::new(0);
    fw.power.idle_hold.asserted();
    assert_eq!(fw.try_set_idle_power_off(true), Ok(IdlePolicyOutcome::Applied));
    fw.power.idle_hold.released();
    fw.channels.devctl.read_idx.set(5);
    fw.init.halted.set(true);
    assert_eq!(fw.release_idle_hold_for_sleep(), Err(EBUSY));

    // 11. F05: Synchronous idle-policy change waits for BOTH read and completion of earlier record.
    let mut fw = Firmware::new(1);
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Applied));
    fw.channels.devctl.read_idx.set(5);
    fw.events.script.push_back(DrainStep::Noop);
    fw.events.script.push_back(DrainStep::AdvanceComp(5));
    fw.events.script.push_back(DrainStep::AdvanceRead(6));
    fw.events.script.push_back(DrainStep::AdvanceComp(6));
    assert_eq!(fw.set_idle_power_off_sync(true), Ok(()));
    assert_eq!(fw.channels.devctl_producer, 6);
    assert_eq!(fw.channels.devctl.read_idx.get(), 6);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 6);
    assert_eq!(fw.globals_val(), 1);
    assert!(!fw.channels.idle_policy_pending());

    // 12. R2-05 real sleep_restart() tests: transient recovery, persistent failure propagation,
    //     completion timeout propagation, and repeated suspend/resume with handoff EAGAIN.
    let mut fw = Firmware::new(0);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailTimes(2, ETIMEDOUT));
    assert_eq!(fw.sleep_restart(false), Ok(()));
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.read_idx.get(), 5);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 5);
    assert_eq!(fw.session.doorbell_attempts.get(), 3);
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert_eq!(fw.session.doorbells_sent.get(), 1);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.devctl_doorbell_since.is_none());
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.sleep_quiet(), Ok(true));

    let mut fw = Firmware::new(0);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailAlways(ETIMEDOUT));
    assert_eq!(fw.sleep_restart(false), Err(ETIMEDOUT));
    assert_eq!(fw.session.blocking_send_attempts.get(), 0);
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.channels.devctl.read_idx.get(), 4);
    assert!(fw.channels.devctl_doorbell_pending);
    assert!(fw.channels.idle_policy_pending());
    assert_eq!(fw.globals_val(), 1);

    let mut fw = Firmware::new(0);
    fw.events.script.push_back(DrainStep::AdvanceRead(5));
    assert_eq!(fw.sleep_restart(false), Err(ETIMEDOUT));
    assert_eq!(fw.channels.devctl_producer, 5);
    assert!(fw.channels.idle_policy_pending());

    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    assert_eq!(fw.try_set_idle_power_off(false), Ok(IdlePolicyOutcome::Applied));
    fw.power.idle_hold.asserted();
    assert_eq!(fw.drain_rings(), Ok(()));
    fw.session.fail_set_generation.set(Some(EAGAIN));
    assert_eq!(fw.release_idle_hold_for_sleep(), Ok(()));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.sleep_quiet(), Ok(true));
    fw.session.fail_set_generation.set(Some(EAGAIN));
    assert_eq!(fw.sleep_restart(false), Ok(()));
    assert_eq!(fw.globals_val(), 1);
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.sleep_quiet(), Ok(true));

    // 13. Prior post-publication Assert doorbell failure reconciles on sleep release.
    let mut fw = Firmware::new(1);
    fw.events.require_doorbell = true;
    fw.session.doorbell_mode.set(DoorbellBehavior::FailOnce(EIO));
    assert_eq!(fw.try_set_idle_power_off(false), Err(EIO));
    assert!(!fw.power.idle_hold.holding());
    assert_eq!(fw.globals_val(), 0);
    assert!(fw.channels.devctl_doorbell_pending);
    assert_eq!(fw.channels.devctl_producer, 5);
    assert_eq!(fw.release_idle_hold_for_sleep(), Ok(()));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.channels.devctl_producer, 6);
    assert_eq!(fw.channels.devctl.read_idx.get(), 6);
    assert_eq!(fw.channels.devctl.comp_idx.get(), 6);
    assert!(!fw.channels.devctl_doorbell_pending);
    assert!(!fw.channels.idle_policy_pending());
    assert_eq!(fw.sleep_quiet(), Ok(true));

    println!("all g16 devctl non-blocking backpressure, doorbell-retry, completion-drain, sleep and restart cases pass");
}}
'''

src = OUT / 'check-idle-hold-devctl.rs'
bin_path = OUT / 'check-idle-hold-devctl'
src.write_text(HARNESS)
subprocess.run(rustc() + ['--edition', '2021', '-D', 'warnings', str(src), '-o', str(bin_path)], check=True)
subprocess.run([str(bin_path)], check=True)
