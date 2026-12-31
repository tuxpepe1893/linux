#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Regression tests for F02: G16 render pass-slot capacity-compatible lifetime exhaustion.

Executes production Geometry::new_for / validate_capacity (encode.rs), Lifetime
(pools/lifetime.rs), Slots::{render_exhausted_in_mask, pass_available_in_mask, pick_pass_in_for}
(slots.rs), Prepared::render_compatible_mask (resources.rs), and
Firmware::{publish_checked, render_compatible_mask, blocked_on_slot_headroom, can_queue_behind}
(engine.rs).
"""
import subprocess
from common import kernel_root, output_dir, rustc

ROOT = kernel_root()
OUT = output_dir()
ENCODE = (ROOT / 'drivers/gpu/drm/asahi/g16/encode.rs').read_text()
SLOTS = (ROOT / 'drivers/gpu/drm/asahi/g16/slots.rs').read_text()
RESOURCES = (ROOT / 'drivers/gpu/drm/asahi/g16/resources.rs').read_text()
ENGINE = (ROOT / 'drivers/gpu/drm/asahi/g16/engine.rs').read_text()
LIFETIME = ROOT / 'drivers/gpu/drm/asahi/g16/pools/lifetime.rs'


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


# Verify defense-in-depth in publish_prefix_body as well.
prefix_body = extract_item(ENGINE, '    fn publish_prefix_body(')
assert 'let compatible = job.resources.render_compatible_mask(&geometry)?;' in prefix_body
assert 'if compatible == 0 {\n                    return Err(E2BIG);' in prefix_body
assert 'if self.slots.render_exhausted_in_mask(compatible) {\n                    return Err(ECANCELED);' in prefix_body

encode_items = '\n'.join([
    extract_item(ENCODE, 'const fn div_round_up('),
    extract_item(ENCODE, 'const fn align('),
    'const TILE_STATE_BASE_G15: u64 = 0x36011;',
    'const TILE_STATE_BASE_G16: u64 = 0x3717f;',
    'const TILE_STATE_ENABLE_BIT: u64 = 1 << 37;',
    '#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]\n' + extract_item(ENCODE, 'pub(crate) struct Geometry {'),
    extract_item(ENCODE, 'impl Geometry {'),
])

prepared_compat = extract_item(
    RESOURCES,
    '    pub(crate) fn render_compatible_mask(&self, geometry: &super::encode::Geometry) -> Result<u64> {',
).replace('super::encode::Geometry', 'Geometry').replace('super::hw::sizes::', 'sizes::')

slots_methods = '\n'.join([
    extract_item(SLOTS, '    pub(crate) fn render_exhausted(&self) -> bool {'),
    extract_item(SLOTS, '    pub(crate) fn render_exhausted_within(&self, n: usize) -> bool {'),
    extract_item(SLOTS, '    pub(crate) fn render_exhausted_in_mask(&self, mask: u64) -> bool {'),
    extract_item(SLOTS, '    pub(crate) fn pass_available_in_mask(&self, mask: u64) -> bool {'),
    extract_item(SLOTS, '    pub(crate) fn pass_available(&self, n: usize) -> bool {'),
    extract_item(SLOTS, '    pub(crate) fn pick_pass_in_for(')
        .replace('super::resources::Prepared', 'Prepared'),
])

engine_methods = '\n'.join([
    extract_item(ENGINE, '    pub(crate) fn publish_checked(&mut self, done: &mut Completions) -> Result {'),
    extract_item(ENGINE, '    fn needs_engine_drain(&self, job: &Arc<Job>) -> bool {'),
    extract_item(ENGINE, '    fn render_compatible_mask(&self, job: &Job, r: &RenderCommand) -> Result<u64> {'),
    extract_item(ENGINE, '    fn blocked_on_slot_headroom(&self, job: &Arc<Job>) -> bool {'),
    extract_item(ENGINE, '    fn can_queue_behind(&self, job: &Arc<Job>) -> bool {'),
]).replace('super::command::', 'command::') \
  .replace('super::recovery::', 'recovery::') \
  .replace('super::hw::', 'hw::')

HARNESS = f'''
#![allow(dead_code, unused_variables, non_upper_case_globals, non_camel_case_types, non_snake_case)]
use std::cell::Cell;
use std::sync::{{
    atomic::{{AtomicBool, AtomicU32, AtomicU64, Ordering}},
    Arc,
}};

#[path = "{LIFETIME}"]
mod lifetime;

type Error = i32;
type Result<T = ()> = std::result::Result<T, Error>;
const E2BIG: i32 = 7;
const EAGAIN: i32 = 11;
const ECANCELED: i32 = 125;
const EINVAL: i32 = 22;
const EIO: i32 = 5;
const EOVERFLOW: i32 = 75;
const ETIMEDOUT: i32 = 110;

macro_rules! dev_err {{
    ($($t:tt)*) => {{}};
}}

mod uapi {{
    pub const drm_asahi_render_flags_DRM_ASAHI_RENDER_PROCESS_EMPTY_TILES: u32 = 1 << 0;
    pub const drm_asahi_render_flags_DRM_ASAHI_RENDER_FEW_PRIMITIVES: u32 = 1 << 1;

    #[derive(Copy, Clone, Default)]
    pub struct drm_asahi_cmd_render {{
        pub width_px: u16,
        pub height_px: u16,
        pub layers: u16,
        pub samples: u8,
        pub utile_width_px: u8,
        pub utile_height_px: u8,
        pub sample_size_B: u16,
        pub flags: u32,
    }}
}}

mod command {{
    pub const RENDER: usize = 0;
    pub const COMPUTE: usize = 1;
}}

mod hw {{
    pub mod sizes {{
        pub const RENDER_SLOTS: usize = 48;
        pub const FLIGHTS: usize = 64;
        pub const COMPUTE_UNITS: usize = 64;
    }}
    pub mod client {{
        pub const TPC_SIZE: usize = 2 * 1024 * 1024;
        pub const TILEMAP_SIZE: usize = 1024 * 1024;
        pub const TPC_SLOT_SIZE: usize = 1024 * 1024;
        pub const TILEMAP_SLOT_SIZE: usize = 512 * 1024;
    }}
}}
use hw::sizes;

mod params {{
    pub fn compute_flights() -> usize {{ 16 }}
    pub fn render_flights() -> usize {{ 47 }}
    pub fn deadline_ms() -> u32 {{ 5000 }}
    pub fn compute_deadline_ms() -> u32 {{ 5000 }}
}}

mod recovery {{
    pub mod logic {{
        pub fn next_ordinal(v: u64) -> Option<u64> {{ v.checked_add(1) }}
        pub fn renew(now: u64, ms: u32, _cms: u32) -> (u64, u64) {{
            let d = now.saturating_add(u64::from(ms) * 1_000_000);
            (d, d)
        }}
        pub fn expired(now: u64, deadline: u64) -> bool {{ now >= deadline }}
    }}
}}

thread_local! {{
    static CLOCK_NS: Cell<u64> = const {{ Cell::new(1_000_000) }};
}}
fn now_ns() -> u64 {{ CLOCK_NS.with(|c| c.get()) }}

{encode_items}

struct FwObject {{
    size: usize,
}}

struct PassDirty {{
    tilemap: AtomicU64,
    tilemap_clean: AtomicU64,
    heap: AtomicU64,
    ct_meta: AtomicU64,
}}

impl PassDirty {{
    fn clean() -> Self {{
        Self {{
            tilemap: AtomicU64::new(0),
            tilemap_clean: AtomicU64::new(0),
            heap: AtomicU64::new(0),
            ct_meta: AtomicU64::new(0),
        }}
    }}
}}

struct Prepared {{
    passes: Vec<(Arc<FwObject>, Arc<FwObject>, PassDirty)>,
    compute_mask: u64,
}}

impl Prepared {{
    fn new_m4_vm(n_slots: usize, has_large_passes: bool) -> Self {{
        let mut passes = Vec::with_capacity(n_slots);
        for k in 0..n_slots {{
            let (tpc_sz, tm_sz) = if k < 2 && has_large_passes {{
                (hw::client::TPC_SIZE, hw::client::TILEMAP_SIZE)
            }} else {{
                (hw::client::TPC_SLOT_SIZE, hw::client::TILEMAP_SLOT_SIZE)
            }};
            passes.push((
                Arc::new(FwObject {{ size: tpc_sz }}),
                Arc::new(FwObject {{ size: tm_sz }}),
                PassDirty::clean(),
            ));
        }}
        Self {{
            passes,
            compute_mask: 0b11,
        }}
    }}

    fn render_passes(&self) -> Result<usize> {{ Ok(self.passes.len()) }}
    fn render_pass_tpc_tilemap(&self, k: usize) -> Result<(&Arc<FwObject>, &Arc<FwObject>)> {{
        self.passes.get(k).map(|(t, m, _)| (t, m)).ok_or(EINVAL)
    }}
    fn render_pass_dirty(&self, k: usize) -> Result<&PassDirty> {{
        self.passes.get(k).map(|(_, _, d)| d).ok_or(EINVAL)
    }}
    fn compute_slot_mask(&self) -> Result<u64> {{ Ok(self.compute_mask) }}
    fn compute_scs(&self) -> bool {{ false }}
    fn compute_uma_mask(&self) -> u32 {{ 1 }}
    fn render_scs(&self) -> bool {{ false }}
    fn pb_slot_mask(&self) -> Result<(u32, usize)> {{ Ok((0b11, 0)) }}
    fn pb_stranded(&self, _vm: &Arc<Vm>) -> Result<bool> {{ Err(EIO) }}

{prepared_compat}
}}

struct Scrub {{
    scrubbing: AtomicU64,
    clean: AtomicU64,
    waiter: AtomicBool,
}}

impl Scrub {{
    fn new() -> Self {{
        Self {{
            scrubbing: AtomicU64::new(0),
            clean: AtomicU64::new(u64::MAX),
            waiter: AtomicBool::new(false),
        }}
    }}
    fn is_scrubbing(&self, k: usize) -> bool {{
        (self.scrubbing.load(Ordering::Acquire) & (1u64 << k)) != 0
    }}
    fn is_clean(&self, k: usize) -> bool {{
        (self.clean.load(Ordering::Acquire) & (1u64 << k)) != 0
    }}
}}

struct Owner {{
    id: u64,
}}

struct RenderTrack {{
    lifetime: lifetime::Lifetime<{{ sizes::RENDER_SLOTS }}>,
    owner: Vec<Option<Owner>>,
    scrub_full: Vec<bool>,
}}

struct Slots {{
    render: RenderTrack,
    scrub: Scrub,
    pass_busy: u64,
    pass_cursor: u8,
    compute_exhausted_val: bool,
}}

impl Slots {{
    fn new() -> Self {{
        Self {{
            render: RenderTrack {{
                lifetime: lifetime::Lifetime::new(true).ordered().reserve(1),
                owner: (0..sizes::RENDER_SLOTS).map(|_| None).collect(),
                scrub_full: vec![false; sizes::RENDER_SLOTS],
            }},
            scrub: Scrub::new(),
            pass_busy: 0,
            pass_cursor: 0,
            compute_exhausted_val: false,
        }}
    }}
    fn compute_exhausted(&self) -> bool {{ self.compute_exhausted_val }}
    fn compute_exhausted_in_mask(&self, mask: u64) -> bool {{ self.compute_exhausted_val || mask == 0 }}
    fn compute_uma_quarantined(&self, _mask: u32) -> bool {{ false }}
{slots_methods}
}}

struct Status(AtomicU32);
impl Status {{ fn get(&self) -> u32 {{ self.0.load(Ordering::Relaxed) }} }}

struct Vm {{
    id: u64,
    slot: u32,
    status: Status,
}}

struct Queue {{
    turn: AtomicU64,
}}

struct Progress {{
    sent: AtomicU32,
    count: u32,
}}
impl Progress {{
    fn sent(&self) -> u32 {{ self.sent.load(Ordering::Relaxed) }}
    fn count(&self) -> u32 {{ self.count }}
}}

#[derive(Copy, Clone)]
struct ComputeCommand {{
    query_access: bool,
}}
impl ComputeCommand {{
    fn is_rt(&self) -> bool {{ false }}
}}

#[derive(Copy, Clone)]
struct RenderCommand {{
    cmd: uapi::drm_asahi_cmd_render,
}}
impl RenderCommand {{
    fn mesh_output(&self) -> bool {{ false }}
}}

#[derive(Copy, Clone)]
enum Command {{
    Compute(ComputeCommand),
    Render(RenderCommand),
}}

struct Order {{
    sequence: u64,
    wait_through: [Option<u64>; 2],
}}

struct FwWait {{
    queue: Arc<Queue>,
    last_ordinal: [Option<u64>; 2],
}}

struct Job {{
    id: u32,
    vm: Arc<Vm>,
    queue: Arc<Queue>,
    progress: Progress,
    commands: Vec<Command>,
    resources: Prepared,
    fw_waits: Vec<FwWait>,
    terminal_marked: AtomicBool,
}}

impl Job {{
    fn check_command_dependencies(&self, _index: u32) -> Result {{ Ok(()) }}
    fn mark_terminal_retired(&self) -> Result {{
        self.terminal_marked.store(true, Ordering::Relaxed);
        Ok(())
    }}
    fn command_order(&self, _index: u32) -> Option<Order> {{ None }}
}}

fn command(job: &Job, k: u32) -> Option<&Command> {{
    job.commands.get(k as usize)
}}

type Completions = Vec<(u32, Result)>;
fn complete(done: &mut Completions, job: &Arc<Job>, res: Result) {{
    done.push((job.id, res));
}}

enum PublicationError {{
    Unpublished(Error),
    Uncertain(Error),
}}

struct Flight {{
    job: Arc<Job>,
    first: usize,
    renders: u32,
    computes: u32,
    slot: Option<usize>,
    mesh_output: bool,
    doomed: bool,
    recovery_suspect: bool,
    initbm: bool,
    has_timestamps: bool,
}}

#[derive(Default)]
struct Stats {{
    hold: [u64; 3],
    grouped: u64,
}}

struct Engine {{
    pending: Vec<Arc<Job>>,
    flights: Vec<Flight>,
    frozen: bool,
    turn: u64,
    draw: u64,
    ordinal: u64,
    stats: Stats,
    chan_wait: bool,
    slot_wait: bool,
    held_wait: bool,
    handoff_avoid_pipes: u32,
    handoff_avoid_pairs: u8,
    coalesce_deadline_ns: u64,
}}

impl Engine {{
    fn pick(&self) -> Option<usize> {{
        (!self.pending.is_empty()).then_some(0)
    }}
    fn rank(&self, job: &Arc<Job>) -> u64 {{ job.id as u64 }}
    fn unpend(&mut self, job: &Arc<Job>) {{
        self.pending.retain(|j| !Arc::ptr_eq(j, job));
    }}
}}

struct Shared {{ sleeping: AtomicBool }}
struct Session {{ shared: Shared }}
impl Session {{ fn transport(&self) -> Result {{ Ok(()) }} }}

struct Recovery {{
    error: Option<Error>,
    publication_wait_deadline: Option<u64>,
}}
impl Recovery {{ fn failed(&self) -> Option<Error> {{ self.error }} }}

struct Pools;
impl Pools {{
    fn exhausted(&self) -> bool {{ false }}
    fn exhausted_for_mask_mode(&self, _vm: &Vm, _mask: u32, _home: usize, _scs: bool) -> bool {{ false }}
}}

struct Power;
impl Power {{
    fn sample_due(&self, _now: u64) -> bool {{ false }}
    fn report_publishing(&mut self) {{}}
    fn report_work(&mut self, _busy: bool) {{}}
}}

struct Dev;
struct Graph {{ dev: Dev }}
impl Dev {{ fn as_ref(&self) -> &Self {{ self }} }}

struct Cfg {{
    num_clusters: u32,
    gpu_generation: u32,
}}

fn scs_compute_conflict(_f: &Flight, _vm: &Vm, _scs: bool) -> bool {{ false }}
fn compute_uma_conflict(_f: &Flight, _vm: &Vm, _mask: u32) -> bool {{ false }}
fn cross_vm_render_conflict(_f: &Flight, _vm: &Vm, _pair: usize, _mesh: bool) -> bool {{ false }}

struct Firmware {{
    cfg: Cfg,
    session: Session,
    graph: Graph,
    engine: Engine,
    recovery: Recovery,
    slots: Slots,
    pools: Pools,
    power: Power,
    published_log: Vec<(u32, Option<usize>)>,
}}

impl Firmware {{
    fn new_t8132() -> Self {{
        Self {{
            cfg: Cfg {{ num_clusters: 1, gpu_generation: 16 }},
            session: Session {{ shared: Shared {{ sleeping: AtomicBool::new(false) }} }},
            graph: Graph {{ dev: Dev }},
            engine: Engine {{
                pending: Vec::new(),
                flights: Vec::new(),
                frozen: false,
                turn: 0,
                draw: 0,
                ordinal: 0,
                stats: Stats::default(),
                chan_wait: false,
                slot_wait: false,
                held_wait: false,
                handoff_avoid_pipes: 0,
                handoff_avoid_pairs: 0,
                coalesce_deadline_ns: 0,
            }},
            recovery: Recovery {{ error: None, publication_wait_deadline: None }},
            slots: Slots::new(),
            pools: Pools,
            power: Power,
            published_log: Vec::new(),
        }}
    }}

    fn note_gpu_idle_if_any(&mut self) {{}}
    fn note_hold(&mut self, _job: &Arc<Job>, _drain: bool) {{}}
    fn compute_handoff_pipe(&self, _job: &Arc<Job>) -> Option<usize> {{ None }}
    fn render_handoff_pair(&self, _job: &Arc<Job>) -> Option<usize> {{ None }}
    fn render_pair_for(&self, _vm: &Vm) -> Option<usize> {{ Some(0) }}
    fn render_can_pipeline(&self, _job: &Arc<Job>) -> bool {{ true }}
    fn render_compute_conflict(&self, _f: &Flight, _job: &Arc<Job>) -> bool {{ false }}
    fn has_compute_pipe_for_vm(&self, _vm: &Vm, mask: u64, _scs: bool) -> bool {{ mask != 0 }}
    fn mark_class_unavailable(&mut self, _class: usize, _err: Error) {{}}
    fn service_power(&mut self) -> Result {{ Ok(()) }}
    fn flush_doorbells(&mut self, pending_rings: &mut u8) -> Result {{ *pending_rings = 0; Ok(()) }}
    fn retain(&mut self, _job: &Arc<Job>) {{}}
    fn fail_stop(&mut self, err: Error, _done: &mut Completions) {{ self.recovery.error = Some(err); }}

    fn publish_prefix(
        &mut self,
        job: &Arc<Job>,
        _done: &mut Completions,
        _pending_rings: &mut u8,
    ) -> std::result::Result<(), PublicationError> {{
        let idx = job.progress.sent();
        match command(job, idx) {{
            Some(Command::Render(r)) => {{
                let geometry =
                    Geometry::new_for(&r.cmd, 0, self.cfg.num_clusters, self.cfg.gpu_generation);
                let compatible = job
                    .resources
                    .render_compatible_mask(&geometry)
                    .map_err(PublicationError::Unpublished)?;
                if compatible == 0 {{
                    return Err(PublicationError::Unpublished(E2BIG));
                }}
                if self.slots.render_exhausted_in_mask(compatible) {{
                    return Err(PublicationError::Unpublished(ECANCELED));
                }}
                let Some(k) =
                    self.slots
                        .pick_pass_in_for(&job.resources, &geometry, 0, Some(job.vm.id))
                else {{
                    self.engine.slot_wait = true;
                    return Err(PublicationError::Unpublished(EAGAIN));
                }};
                assert!(self.slots.render.lifetime.claim(k));
                assert!(self.slots.render.lifetime.publish_on(k, 0));
                self.slots.pass_busy |= 1u64 << k;
                self.engine.draw += 1;
                job.progress.sent.store(idx + 1, Ordering::Relaxed);
                self.published_log.push((job.id, Some(k)));
                self.engine.flights.push(Flight {{
                    job: job.clone(),
                    first: idx as usize,
                    renders: 1,
                    computes: 0,
                    slot: Some(k),
                    mesh_output: false,
                    doomed: false,
                    recovery_suspect: false,
                    initbm: false,
                    has_timestamps: false,
                }});
                Ok(())
            }}
            Some(Command::Compute(_)) => {{
                self.engine.ordinal += 1;
                job.progress.sent.store(idx + 1, Ordering::Relaxed);
                self.published_log.push((job.id, None));
                self.engine.flights.push(Flight {{
                    job: job.clone(),
                    first: idx as usize,
                    renders: 0,
                    computes: 1,
                    slot: None,
                    mesh_output: false,
                    doomed: false,
                    recovery_suspect: false,
                    initbm: false,
                    has_timestamps: false,
                }});
                Ok(())
            }}
            None => Err(PublicationError::Unpublished(EINVAL)),
        }}
    }}

    fn retire_flight(&mut self, slot: usize) {{
        assert!(self.slots.render.lifetime.retire(slot));
        self.slots.pass_busy &= !(1u64 << slot);
        self.engine.flights.retain(|f| f.slot != Some(slot));
    }}

{engine_methods}
}}

fn large_render_cmd() -> RenderCommand {{
    // Exact Codex F02 geometry: 8192x4096, 4 layers, 32x32 utiles, 1 cluster (T8132).
    RenderCommand {{
        cmd: uapi::drm_asahi_cmd_render {{
            width_px: 8192,
            height_px: 4096,
            layers: 4,
            samples: 1,
            utile_width_px: 32,
            utile_height_px: 32,
            sample_size_B: 4,
            flags: 0,
        }},
    }}
}}

fn small_render_cmd() -> RenderCommand {{
    RenderCommand {{
        cmd: uapi::drm_asahi_cmd_render {{
            width_px: 1920,
            height_px: 1080,
            layers: 1,
            samples: 1,
            utile_width_px: 32,
            utile_height_px: 32,
            sample_size_B: 4,
            flags: 0,
        }},
    }}
}}

fn make_job(id: u32, vm: &Arc<Vm>, queue: &Arc<Queue>, cmd: Command, n_slots: usize, large: bool) -> Arc<Job> {{
    Arc::new(Job {{
        id,
        vm: vm.clone(),
        queue: queue.clone(),
        progress: Progress {{ sent: AtomicU32::new(0), count: 1 }},
        commands: vec![cmd],
        resources: Prepared::new_m4_vm(n_slots, large),
        fw_waits: Vec::new(),
        terminal_marked: AtomicBool::new(false),
    }})
}}

fn setup_f02_slot_state(fw: &mut Firmware) {{
    // Put Base 0 in Retired (undisplaced) and Base 1 in Abandoned, Extensions 2..7 Fresh,
    // with NO flights in flight.
    assert!(fw.slots.render.lifetime.claim(0));
    assert!(fw.slots.render.lifetime.publish_on(0, 0));
    assert!(fw.slots.render.lifetime.retire(0));
    assert!(fw.slots.render.lifetime.claim(1));
    assert!(fw.slots.render.lifetime.publish_on(1, 0));
    fw.slots.render.lifetime.abandon(1);
    assert!(!fw.slots.render.lifetime.available(0), "Base 0 must be retired & undisplaced");
    assert!(!fw.slots.render.lifetime.available(1), "Base 1 must be abandoned");
    for k in 2..8 {{
        assert!(fw.slots.render.lifetime.available(k), "Extension {{k}} must be fresh");
    }}
    assert_eq!(fw.slots.render.lifetime.published(), 0);
}}

fn main() {{
    // 0. Verify exact Codex F02 geometry math for 8192x4096 4-layer 32x32 utile 1-cluster T8132.
    let large_cmd = large_render_cmd();
    let geo_large = Geometry::new_for(&large_cmd.cmd, 0, 1, 16);
    assert_eq!(geo_large.e, 32_768);
    assert_eq!(geo_large.tilemap_bytes, 655_360, "640 KiB tilemap");
    assert_eq!(geo_large.tpc_bytes, 1_048_576, "1 MiB TPC");
    assert!(geo_large.validate_capacity(hw::client::TPC_SIZE as u64, hw::client::TILEMAP_SIZE as u64).is_ok());
    assert!(geo_large.validate_capacity(hw::client::TPC_SLOT_SIZE as u64, hw::client::TILEMAP_SLOT_SIZE as u64).is_err());

    let vm = Arc::new(Vm {{ id: 1, slot: 0, status: Status(AtomicU32::new(0)) }});

    // 1. Exact Codex F02 regression:
    //    Base 0 retired (undisplaced), Base 1 abandoned, Extensions 2..7 fresh (1 MiB / 512 KiB),
    //    no flights in flight. Queue: [large render, small render, compute].
    //    Must cancel large render immediately (ECANCELED) with NO EAGAIN spin / NO ETIMEDOUT
    //    fail-stop, publish small render on extension slot 2, and publish compute too!
    let mut fw = Firmware::new_t8132();
    setup_f02_slot_state(&mut fw);
    let q_large = Arc::new(Queue {{ turn: AtomicU64::new(0) }});
    let q_small = Arc::new(Queue {{ turn: AtomicU64::new(1) }});
    let q_comp = Arc::new(Queue {{ turn: AtomicU64::new(2) }});
    let job_large = make_job(10, &vm, &q_large, Command::Render(large_cmd), 8, true);
    let job_small = make_job(11, &vm, &q_small, Command::Render(small_render_cmd()), 8, true);
    let job_comp = make_job(12, &vm, &q_comp, Command::Compute(ComputeCommand {{ query_access: false }}), 8, true);
    assert_eq!(fw.render_compatible_mask(&job_large, &large_cmd), Ok(0b0000_0011));
    assert_eq!(fw.render_compatible_mask(&job_small, &small_render_cmd()), Ok(0b1111_1111));
    assert!(!fw.slots.render_exhausted_within(8), "old check erroneously returned false");
    assert!(fw.slots.render_exhausted_in_mask(0b11), "mask check catches permanent exhaustion");

    fw.engine.pending.push(job_large.clone());
    fw.engine.pending.push(job_small.clone());
    fw.engine.pending.push(job_comp.clone());
    let mut done = Completions::new();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(done, vec![(10, Err(ECANCELED))], "large render cancelled immediately");
    assert!(job_large.terminal_marked.load(Ordering::Relaxed));
    assert!(fw.recovery.publication_wait_deadline.is_none(), "never entered 5s ETIMEDOUT wait");
    assert!(fw.recovery.failed().is_none(), "no GPU-wide fail-stop");
    assert_eq!(fw.published_log, vec![(11, Some(2)), (12, None)], "small render and compute progress");

    // Retiring the small render on slot 2 displaces Base 0 AND releases Abandoned Base 1,
    // allowing a subsequent large render to succeed cleanly!
    fw.retire_flight(2);
    fw.engine.flights.clear();
    assert!(fw.slots.render.lifetime.available(0), "Base 0 displaced by slot 2 retirement");
    assert!(fw.slots.render.lifetime.available(1), "Base 1 released by slot 2 retirement");
    let job_large_after = make_job(13, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_large_after);
    done.clear();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty());
    assert_eq!(fw.published_log.last(), Some(&(13, Some(0))));

    // 2. Compatible == 0 (no LargePassBuffers promoted): reject immediately with E2BIG,
    //    smaller render behind it still runs with no timeout.
    let mut fw = Firmware::new_t8132();
    let job_impossible = make_job(20, &vm, &q_large, Command::Render(large_cmd), 8, false);
    let job_ok = make_job(21, &vm, &q_small, Command::Render(small_render_cmd()), 8, false);
    assert_eq!(fw.render_compatible_mask(&job_impossible, &large_cmd), Ok(0));
    fw.engine.pending.push(job_impossible.clone());
    fw.engine.pending.push(job_ok);
    let mut done = Completions::new();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(done, vec![(20, Err(E2BIG))]);
    assert!(job_impossible.terminal_marked.load(Ordering::Relaxed));
    assert!(fw.recovery.publication_wait_deadline.is_none());
    assert_eq!(fw.published_log, vec![(21, Some(0))]);

    // 3. Temporary busy state: Base 0 retired (undisplaced), Base 1 PUBLISHED (in flight),
    //    Extensions 2..7 fresh. Large render MUST NOT be cancelled; can_queue_behind returns false
    //    for large render (preventing HOL blocking of small render), and once Base 1 retires,
    //    large render publishes cleanly on Base 0!
    let mut fw = Firmware::new_t8132();
    assert!(fw.slots.render.lifetime.claim(0));
    assert!(fw.slots.render.lifetime.publish_on(0, 0));
    assert!(fw.slots.render.lifetime.retire(0));
    let job_inflight = make_job(30, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_inflight);
    let mut done = Completions::new();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(fw.published_log, vec![(30, Some(1))]);

    let job_large_wait = make_job(31, &vm, &q_large, Command::Render(large_cmd), 8, true);
    let job_small_alt = make_job(32, &vm, &q_small, Command::Render(small_render_cmd()), 8, true);
    assert!(!fw.slots.render_exhausted_in_mask(0b11), "Base 1 in flight -> temporary busy");
    assert!(!fw.can_queue_behind(&job_large_wait), "no compatible base slot available yet");
    assert!(fw.blocked_on_slot_headroom(&job_large_wait));
    assert!(fw.can_queue_behind(&job_small_alt), "small render can pipeline on extension slot");

    fw.engine.pending.push(job_large_wait.clone());
    fw.engine.pending.push(job_small_alt);
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty(), "waiting large render must NOT be cancelled while Base 1 is busy");
    assert_eq!(fw.published_log, vec![(30, Some(1)), (32, Some(2))]);
    // Retire Base 1 (displacing Base 0) -> waiting large render now publishes on Base 0!
    fw.retire_flight(1);
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty());
    assert_eq!(fw.published_log.last(), Some(&(31, Some(0))));

    // 4. Temporary busy on an extension slot (Slot 2 published) with Base 0 retired/undisplaced
    //    and Base 1 abandoned: large render must wait (NOT cancel!), then succeed once Slot 2 retires.
    let mut fw = Firmware::new_t8132();
    setup_f02_slot_state(&mut fw);
    let job_s2 = make_job(40, &vm, &q_small, Command::Render(small_render_cmd()), 8, true);
    fw.engine.pending.push(job_s2);
    let mut done = Completions::new();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(fw.published_log, vec![(40, Some(2))]);

    let job_l_wait = make_job(41, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_l_wait);
    assert!(!fw.slots.render_exhausted_in_mask(0b11));
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty(), "must wait for in-flight slot 2 to displace Base 0 / release Base 1");
    fw.retire_flight(2);
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty());
    assert_eq!(fw.published_log.last(), Some(&(41, Some(0))));

    // 5. Temporary scrub state: Base 0 displaced/available but actively scrubbing, Base 1 abandoned,
    //    Extensions 2..7 fresh, no flights. Must retry (NOT cancel) and publish once scrub clears!
    let mut fw = Firmware::new_t8132();
    assert!(fw.slots.render.lifetime.claim(0));
    assert!(fw.slots.render.lifetime.publish_on(0, 0));
    assert!(fw.slots.render.lifetime.retire(0));
    assert!(fw.slots.render.lifetime.claim(2));
    assert!(fw.slots.render.lifetime.publish_on(2, 0));
    assert!(fw.slots.render.lifetime.retire(2)); // displaces Base 0
    assert!(fw.slots.render.lifetime.claim(1));
    assert!(fw.slots.render.lifetime.publish_on(1, 0));
    fw.slots.render.lifetime.abandon(1);
    assert!(fw.slots.render.lifetime.available(0));
    fw.slots.scrub.scrubbing.store(1u64 << 0, Ordering::Release);

    let job_scrub = make_job(50, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_scrub);
    let mut done = Completions::new();
    assert!(!fw.slots.render_exhausted_in_mask(0b11));
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty(), "scrubbing compatible slot must defer, not cancel");
    assert!(fw.slots.scrub.waiter.load(Ordering::Acquire));
    assert!(fw.engine.chan_wait);
    assert_eq!(fw.engine.pending.len(), 1);
    // Scrub finishes -> publishes immediately on Base 0 and clears publication_wait_deadline.
    fw.slots.scrub.scrubbing.store(0, Ordering::Release);
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty());
    assert!(fw.recovery.publication_wait_deadline.is_none());
    assert_eq!(fw.published_log, vec![(50, Some(0))]);

    // 6. Permanently quarantined compatible slots (Base 0 + Base 1 both Quarantined) are
    //    exhausted immediately even while an unrelated small render runs on Slot 2.
    let mut fw = Firmware::new_t8132();
    fw.slots.render.lifetime.quarantine(0);
    fw.slots.render.lifetime.quarantine(1);
    assert!(fw.slots.render.lifetime.claim(2));
    assert!(fw.slots.render.lifetime.publish_on(2, 0));
    assert!(fw.slots.render_exhausted_in_mask(0b11), "all-quarantined mask cannot recover");
    assert!(!fw.slots.render_exhausted_in_mask(0b1111_1111), "extension slots remain healthy");

    // 7. R2-03: Permanently stranded large render (Base 0 retired/undisplaced, Base 1 abandoned,
    //    Extensions 2..7 fresh) behind a real nonempty compute flight on the same VM with a
    //    continuously eligible alternate compute queue MUST trigger needs_engine_drain(), drain
    //    existing flights once without dispatching the alternate compute queue ahead of it, and
    //    fail promptly with ECANCELED once flights drain (never starving behind compute!).
    let mut fw = Firmware::new_t8132();
    setup_f02_slot_state(&mut fw);
    let q_c1 = Arc::new(Queue {{ turn: AtomicU64::new(0) }});
    let q_c2 = Arc::new(Queue {{ turn: AtomicU64::new(1) }});
    let job_c1 = make_job(70, &vm, &q_c1, Command::Compute(ComputeCommand {{ query_access: false }}), 8, true);
    let job_c2 = make_job(71, &vm, &q_c2, Command::Compute(ComputeCommand {{ query_access: false }}), 8, true);
    let job_stranded = make_job(72, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_c1);
    let mut done = Completions::new();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(fw.engine.flights.len(), 1, "c1 is actively in flight");
    assert_eq!(fw.published_log, vec![(70, None)]);

    // Queue stranded render ahead of continuously eligible alternate compute job c2.
    fw.engine.pending.push(job_stranded.clone());
    fw.engine.pending.push(job_c2.clone());
    assert!(!fw.can_queue_behind(&job_stranded));
    assert!(fw.can_queue_behind(&job_c2), "c2 would continuously starve head if drain did not fire");
    assert!(fw.needs_engine_drain(&job_stranded), "real needs_engine_drain must stop alt bypass");
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(fw.published_log, vec![(70, None)], "must NOT dispatch c2 ahead of draining stranded render");
    assert!(done.is_empty(), "must wait for c1 retirement before failing stranded render (aggregate-fence ordering)");

    // Once c1 finishes, the stranded render immediately fails with ECANCELED and c2 proceeds.
    fw.engine.flights.clear();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(done, vec![(72, Err(ECANCELED))]);
    assert!(job_stranded.terminal_marked.load(Ordering::Relaxed));
    assert!(fw.recovery.publication_wait_deadline.is_none());
    assert_eq!(fw.published_log, vec![(70, None), (71, None)], "alternate compute runs right after cancel");

    // 7b. R2-03 E2BIG variant (compatible == 0) behind active compute + eligible alternate compute.
    let mut fw = Firmware::new_t8132();
    let job_c3 = make_job(73, &vm, &q_c1, Command::Compute(ComputeCommand {{ query_access: false }}), 8, false);
    let job_c4 = make_job(74, &vm, &q_c2, Command::Compute(ComputeCommand {{ query_access: false }}), 8, false);
    let job_too_big = make_job(75, &vm, &q_large, Command::Render(large_cmd), 8, false);
    fw.engine.pending.push(job_c3);
    done.clear();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    fw.engine.pending.push(job_too_big.clone());
    fw.engine.pending.push(job_c4);
    assert!(fw.needs_engine_drain(&job_too_big), "compatible == 0 must also drain before alt bypass");
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(fw.published_log, vec![(73, None)], "must NOT publish c4 ahead of E2BIG drain");
    assert!(done.is_empty());
    fw.engine.flights.clear();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert_eq!(done, vec![(75, Err(E2BIG))]);
    assert_eq!(fw.published_log, vec![(73, None), (74, None)]);

    // 7c. Temporary waits (in-flight render owner or active scrub) MUST NOT trigger needs_engine_drain:
    //     alternate compute continues pipelining without unnecessary engine drain.
    let mut fw = Firmware::new_t8132();
    assert!(fw.slots.render.lifetime.claim(0));
    assert!(fw.slots.render.lifetime.publish_on(0, 0));
    assert!(fw.slots.render.lifetime.retire(0));
    assert!(fw.slots.render.lifetime.claim(2));
    assert!(fw.slots.render.lifetime.publish_on(2, 0));
    assert!(fw.slots.render.lifetime.retire(2)); // Base 0 displaced -> available
    assert!(fw.slots.render.lifetime.claim(1));
    assert!(fw.slots.render.lifetime.publish_on(1, 0));
    fw.slots.render.lifetime.abandon(1);
    fw.slots.scrub.scrubbing.store(1u64 << 0, Ordering::Release);
    let job_c5 = make_job(76, &vm, &q_c1, Command::Compute(ComputeCommand {{ query_access: false }}), 8, true);
    let job_c6 = make_job(77, &vm, &q_c2, Command::Compute(ComputeCommand {{ query_access: false }}), 8, true);
    let job_scrub_wait = make_job(78, &vm, &q_large, Command::Render(large_cmd), 8, true);
    fw.engine.pending.push(job_c5);
    done.clear();
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    fw.engine.pending.push(job_scrub_wait.clone());
    fw.engine.pending.push(job_c6);
    assert!(!fw.needs_engine_drain(&job_scrub_wait), "active scrub is temporary, must NOT drain");
    assert_eq!(fw.publish_checked(&mut done), Ok(()));
    assert!(done.is_empty());
    assert_eq!(fw.published_log, vec![(76, None), (77, None)], "alternate compute pipelines while Base 0 scrubs");

    println!("all 7 F02+R2-03 render slot capacity-compatible exhaustion & drain regression cases pass");
}}
'''

src = OUT / 'check-render-slot-capacity.rs'
bin_path = OUT / 'check-render-slot-capacity'
src.write_text(HARNESS)
subprocess.run(rustc() + ['--edition', '2021', '-D', 'warnings', str(src), '-o', str(bin_path)], check=True)
subprocess.run([str(bin_path)], check=True)
