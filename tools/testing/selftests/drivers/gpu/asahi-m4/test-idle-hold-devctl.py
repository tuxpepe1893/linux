#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Host tests for g16::channel Firmware::{try_set_idle_power_off, set_idle_power_off_sync}."""
import subprocess
from common import kernel_root, output_dir, rustc

ROOT = kernel_root()
OUT = output_dir()
CHANNEL = (ROOT / 'drivers/gpu/drm/asahi/g16/channel.rs').read_text()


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


methods = '\n'.join([
    extract_item(CHANNEL, '    pub(crate) fn try_set_idle_power_off(&mut self, allow_idle: bool) -> Result<bool> {'),
    extract_item(CHANNEL, '    pub(crate) fn set_idle_power_off_sync(&mut self, allow_idle: bool) -> Result {'),
])

HARNESS = f'''
#![allow(dead_code, unused_variables)]
use std::cell::Cell;

type Result<T = ()> = std::result::Result<T, i32>;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const EIO: i32 = 5;
const ENODEV: i32 = 19;

mod fw {{
    pub mod initdata {{
        pub const GLOBALS_IDLE_POWER_OFF: usize = 0x30;
    }}
}}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DevCtl {{
    allow_idle: bool,
}}

impl DevCtl {{
    fn idle_power_off(allow_idle: bool) -> Self {{
        Self {{ allow_idle }}
    }}
}}

fn wmb() {{}}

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
    halted: bool,
    globals: Option<Globals>,
}}

impl InitData {{
    fn halted(&self) -> Result<bool> {{
        Ok(self.halted)
    }}
}}

struct Ring {{
    read_idx: u32,
}}

impl Ring {{
    fn read(&self) -> Result<u32> {{
        Ok(self.read_idx)
    }}
}}

struct Channels {{
    devctl: Ring,
    devctl_producer: u32,
}}

struct Firmware {{
    init: InitData,
    channels: Channels,
    devctl_rc: Result,
    devctl_calls: Vec<(bool, bool)>,
}}

impl Firmware {{
    fn new(initial_globals: u32, devctl_rc: Result) -> Self {{
        Self {{
            init: InitData {{
                halted: false,
                globals: Some(Globals {{
                    idle_power_off: Cell::new(initial_globals),
                    writes: Cell::new(0),
                }}),
            }},
            channels: Channels {{
                devctl: Ring {{ read_idx: 4 }},
                devctl_producer: 4,
            }},
            devctl_rc,
            devctl_calls: Vec::new(),
        }}
    }}

    fn devctl(&mut self, record: &DevCtl, wait: bool) -> Result {{
        self.devctl_calls.push((record.allow_idle, wait));
        self.devctl_rc
    }}

    fn globals_val(&self) -> u32 {{
        self.init.globals.as_ref().unwrap().idle_power_off.get()
    }}

    fn globals_writes(&self) -> u32 {{
        self.init.globals.as_ref().unwrap().writes.get()
    }}
}}

mod channel {{
    use super::*;

    impl Firmware {{
{methods}
    }}
}}

fn main() {{
    // 1. Assert succeeds when GPU is powered.
    let mut fw = Firmware::new(1, Ok(()));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(true));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.devctl_calls, vec![(false, false)]);

    // 2. Assert when GPU cores are idle-power-gated (EAGAIN from set_generation):
    //    must defer cleanly (Ok(false)), never fail-stop, and restore GLOBALS_IDLE_POWER_OFF.
    let mut fw = Firmware::new(1, Err(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(false));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.devctl_calls, vec![(false, false)]);

    // 3. Assert when firmware halts mid-call (EBUSY): defers cleanly and restores GLOBALS.
    let mut fw = Firmware::new(1, Err(EBUSY));
    assert_eq!(fw.try_set_idle_power_off(false), Ok(false));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.devctl_calls, vec![(false, false)]);

    // 4. Halted or busy devctl ring skips GLOBALS write and devctl entirely.
    let mut fw = Firmware::new(1, Ok(()));
    fw.init.halted = true;
    assert_eq!(fw.try_set_idle_power_off(false), Ok(false));
    assert_eq!(fw.globals_writes(), 0);
    assert!(fw.devctl_calls.is_empty());

    let mut fw = Firmware::new(1, Ok(()));
    fw.channels.devctl.read_idx = 3;
    assert_eq!(fw.try_set_idle_power_off(false), Ok(false));
    assert_eq!(fw.globals_writes(), 0);
    assert!(fw.devctl_calls.is_empty());

    // 5. Real transport/hardware errors (EIO) still propagate.
    let mut fw = Firmware::new(1, Err(EIO));
    assert_eq!(fw.try_set_idle_power_off(false), Err(EIO));

    // 6. Release succeeds when GPU is powered.
    let mut fw = Firmware::new(0, Ok(()));
    assert_eq!(fw.try_set_idle_power_off(true), Ok(true));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.devctl_calls, vec![(true, false)]);

    // 7. Release when GPU cores are already idle-power-gated (EAGAIN) with empty devctl ring:
    //    keeps GLOBALS=1 and returns Ok(true) so host hold releases without idle spin.
    let mut fw = Firmware::new(0, Err(EAGAIN));
    assert_eq!(fw.try_set_idle_power_off(true), Ok(true));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.devctl_calls, vec![(true, false)]);

    // 8. Release when firmware halts mid-call (EBUSY): restores GLOBALS=0 and defers.
    let mut fw = Firmware::new(0, Err(EBUSY));
    assert_eq!(fw.try_set_idle_power_off(true), Ok(false));
    assert_eq!(fw.globals_val(), 0);
    assert_eq!(fw.devctl_calls, vec![(true, false)]);

    // 9. Pre-sleep sync release tolerates EAGAIN (cores already powered off) and keeps GLOBALS=1.
    let mut fw = Firmware::new(0, Err(EAGAIN));
    assert_eq!(fw.set_idle_power_off_sync(true), Ok(()));
    assert_eq!(fw.globals_val(), 1);
    assert_eq!(fw.devctl_calls, vec![(true, true)]);

    // 10. Pre-sleep sync release still propagates non-EAGAIN failures (EIO) and sync assert keeps EAGAIN.
    let mut fw = Firmware::new(0, Err(EIO));
    assert_eq!(fw.set_idle_power_off_sync(true), Err(EIO));
    let mut fw = Firmware::new(1, Err(EAGAIN));
    assert_eq!(fw.set_idle_power_off_sync(false), Err(EAGAIN));

    println!("10 g16::channel idle_power_off devctl EAGAIN/EBUSY cases pass");
}}
'''

src = OUT / 'check-idle-hold-devctl.rs'
bin_path = OUT / 'check-idle-hold-devctl'
src.write_text(HARNESS)
subprocess.run(rustc() + ['--edition', '2021', '-D', 'warnings', str(src), '-o', str(bin_path)], check=True)
subprocess.run([str(bin_path)], check=True)
