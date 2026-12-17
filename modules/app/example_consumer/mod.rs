//! Example replicated consumer module: the reference for building a
//! state machine on a Clustor replica group with
//! `modules/common/committed_core.rs`.
//!
//! One instance serves every partition the group hosts: state, cursor,
//! captures and installs are kept per partition, and each snapshot frame
//! is for the partition its envelope names. What it does:
//!
//! - Applies each `MSG_COMMITTED_ENTRY` from `consensus.committed_entries`
//!   in index order. Each frame is peeked, judged by the core and
//!   discarded only once applied (or a duplicate), so a frame the
//!   state machine has not taken stays in the channel: no retain buffer.
//! - Keeps, per partition, a xor-accumulator over every committed body:
//!   deterministic, so every replica reaches the same value at the same
//!   index.
//! - Installs images durability sends on `snapshot_ctl` (a follower's
//!   catch-up, or the node's own snapshot at boot) through the core,
//!   which owns the cursor jump, and acknowledges each on `install_ack`.
//! - Answers durability's capture requests on `snapshot_export` with its
//!   state, stamped with its own applied position (authoritative: the
//!   request's position is a hint).
//! - Logs `[example] p=<n> acc=<hex8> idx=<n>` for each partition each
//!   second, which the e2e compares across replicas.
//!
//! Wire shape:
//!
//!   in[0]  committed_entries  <- consensus.committed_entries
//!   in[1]  snapshot_ctl       <- durability.app_snapshot_ctl
//!   out[0] snapshot_export    -> durability.app_snapshot_body
//!   out[1] install_ack        -> durability.app_install_ack
//!
//! Non-essential to the cluster: it never proposes, never gates
//! anything. Strip it from a graph and the cluster runs unchanged.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

#[path = "../../common/replica_facade.rs"]
pub mod replica_facade;

#[path = "../../common/committed_core.rs"]
pub mod committed_core;

#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;

use committed_core::{Capture, CommittedCore, Install, Next};
use wire_channels::Read;

// The facade's command limit is the WAL's entry body limit by definition.
const _: () = assert!(replica_facade::MAX_COMMAND_BYTES == wal_frame::MAX_ENTRY_BODY);

/// The most partitions one instance serves: as many as one `consensus`
/// and `durability` pair hosts.
const MAX_PARTITIONS: usize = 64;

const HEARTBEAT_INTERVAL_MS: u64 = 1000;
/// Entries applied per step at most.
const APPLY_PER_STEP: usize = 16;
/// Frame staging: the longer of a committed entry and an image chunk.
const SCRATCH_BUF_BYTES: usize = wire::APP_SNAPSHOT_FRAME_MAX;
const _: () =
    assert!(SCRATCH_BUF_BYTES >= replica_facade::COMMITTED_ENTRY_HDR + wal_frame::MAX_ENTRY_LEN);

/// One partition's state, and what it owes durability.
#[derive(Clone, Copy)]
struct Part {
    partition_id: u16,
    /// The state: a xor over every applied body. Same entries, same
    /// value, on every replica.
    accumulator: u32,
    /// An installed image's index whose acknowledgement is still owed
    /// (0: none).
    ack_owed: u64,
    /// A capture request not yet answered (its channel was full, or an
    /// image was half-fed).
    export_owed: Option<Capture>,
}

const NO_PART: Part = Part {
    partition_id: 0,
    accumulator: 0,
    ack_owed: 0,
    export_owed: None,
};

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_entries: i32,          // in[0]: MSG_COMMITTED_ENTRY
    in_snapshot_ctl: i32,     // in[1]: MSG_APP_SNAPSHOT_REQUEST / _RESET / _CHUNK
    out_snapshot_export: i32, // out[0]: MSG_APP_SNAPSHOT_CHUNK
    out_install_ack: i32,     // out[1]: MSG_APP_SNAPSHOT_INSTALLED

    /// Cursors and installs: what each frame is to this state machine.
    core: CommittedCore<MAX_PARTITIONS>,

    /// The partitions seen so far, `parts[..used]`.
    parts: [Part; MAX_PARTITIONS],
    used: usize,

    applied_count: u32,
    /// Steps a gap held the stream (an image may still close it).
    gap_steps: u32,
    installs: u32,
    snapshot_chunks_out: u32,
    last_heartbeat_ms: u64,

    msg_buf: [u8; SCRATCH_BUF_BYTES],
}

fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        out 0 SNAPSHOT_EXPORT_MAX_RECORD = wire::PARTITIONED_HDR + wire::APP_SNAPSHOT_HDR + 4,
        out 1 INSTALL_ACK_MAX_RECORD = wire::PARTITIONED_HDR + committed_core::INSTALL_ACK_LEN,
    ],
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }
        let s = &mut *(state as *mut ModuleState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        s.in_entries = in_chan;
        s.in_snapshot_ctl = dev_channel_port(sys, 0, 1);
        s.out_snapshot_export = out_chan;
        s.out_install_ack = dev_channel_port(sys, 1, 1);
        s.core = CommittedCore::new();
        s.parts = [NO_PART; MAX_PARTITIONS];
        s.used = 0;
        s.applied_count = 0;
        s.gap_steps = 0;
        s.installs = 0;
        s.snapshot_chunks_out = 0;
        s.last_heartbeat_ms = 0;
        dev_log(sys, 3, b"[example] init".as_ptr(), 14);
        0
    }
}

/// The state of `partition_id`, made empty on first sight. `None` past
/// `MAX_PARTITIONS`.
fn part(s: &mut ModuleState, partition_id: u16) -> Option<usize> {
    if let Some(i) = s.parts[..s.used]
        .iter()
        .position(|p| p.partition_id == partition_id)
    {
        return Some(i);
    }
    let i = s.used;
    let slot = s.parts.get_mut(i)?;
    *slot = Part {
        partition_id,
        ..NO_PART
    };
    s.used += 1;
    Some(i)
}

/// Fold `bytes` into the accumulator.
fn fold(acc: &mut u32, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        *acc ^= (b as u32).rotate_left((i & 0x1f) as u32);
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;
        let mut worked = false;

        // 1) Images and capture requests first: an image that closes a
        //    gap lets the held entry apply in this same step.
        worked |= drain_snapshot_ctl(s, sys);
        answer(s, sys);

        // 2) Committed entries: peek, judge, apply, then take the frame.
        for _ in 0..APPLY_PER_STEP {
            let (msg_type, plen) = match wire_channels::peek_msg(sys, s.in_entries, &mut s.msg_buf)
            {
                Read::Frame(mt, n) => (mt, n),
                Read::Empty => break,
                // Dropped whole by the reader; the core sees the gap.
                Read::Oversize(_) => continue,
            };
            let mut take = true;
            let judged = if msg_type == wire::MSG_COMMITTED_ENTRY {
                s.core.next(&s.msg_buf[..plen as usize])
            } else {
                Ok(Next::Duplicate {
                    partition_id: 0,
                    index: 0,
                })
            };
            match judged {
                Ok(Next::Apply(entry)) => {
                    let pid = entry.partition_id;
                    let mut bits = 0;
                    fold(&mut bits, entry.command);
                    let _ = s.core.applied(&entry);
                    if let Some(i) = part(s, pid) {
                        s.parts[i].accumulator ^= bits;
                    }
                    s.applied_count = s.applied_count.saturating_add(1);
                }
                Ok(Next::Duplicate { .. }) => {}
                Ok(Next::Gap { .. }) => {
                    // Leave it: an image may be on its way. Counted per
                    // step so a stream that truly lost entries shows.
                    s.gap_steps = s.gap_steps.saturating_add(1);
                    take = false;
                }
                Ok(Next::Hold { .. }) => take = false,
                // A frame no partition can place, or a producer that
                // broke order: drop it and say so.
                Err(_) => dev_log(sys, 1, b"[example] bad entry".as_ptr(), 19),
            }
            if !take {
                break;
            }
            wire_channels::discard_msg(sys, s.in_entries, plen);
            worked = true;
        }

        heartbeat(s, sys);

        if worked {
            dev_report_step_effect(sys, step_effect::WORK_DONE);
        }
        StepReturn::Continue
    }
}

/// Drain image frames and capture requests. True when a frame was taken.
///
/// # Safety
/// `sys` must reach live kernel routines.
unsafe fn drain_snapshot_ctl(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    for _ in 0..4 {
        // A partition's state must not change under a capture it owes, so
        // the next frame waits for that, unless its image is half-fed: the
        // capture waits for that instead (`answer`), and the image must be
        // let finish.
        answer(s, sys);
        if s.parts[..s.used]
            .iter()
            .any(|p| p.export_owed.is_some() && !s.core.holding(p.partition_id))
        {
            break;
        }
        if !wire_channels::readable(sys, s.in_snapshot_ctl) {
            break;
        }
        let (pid, msg_type, plen) =
            match wire_channels::read_partitioned(sys, s.in_snapshot_ctl, &mut s.msg_buf) {
                Read::Frame((pid, mt), n) => (pid, mt, n as usize),
                Read::Empty => break,
                Read::Oversize(_) => continue,
            };
        worked = true;
        let Some(i) = part(s, pid) else {
            dev_log(sys, 1, b"[example] too many partitions".as_ptr(), 29);
            continue;
        };
        if let Some(capture) = committed_core::capture_request(msg_type, &s.msg_buf[..plen]) {
            s.parts[i].export_owed = Some(capture);
            continue;
        }
        match s.core.install(pid, msg_type, &s.msg_buf[..plen]) {
            Ok(Some(Install::Begin { .. })) => s.parts[i].accumulator = 0,
            // The image is the accumulator, 4 bytes LE, in one chunk
            // (`answer`): a chunk short of the end is no image of ours.
            Ok(Some(Install::Chunk { .. })) => {
                dev_log(sys, 1, b"[example] bad image".as_ptr(), 19);
            }
            Ok(Some(Install::Reset {
                base_index, body, ..
            })) => {
                let Ok(acc) = <[u8; 4]>::try_from(body) else {
                    dev_log(sys, 1, b"[example] bad image".as_ptr(), 19);
                    continue;
                };
                s.parts[i].accumulator = u32::from_le_bytes(acc);
                s.parts[i].ack_owed = base_index;
                s.installs = s.installs.saturating_add(1);
                let mut line = [0u8; 32];
                let mut n = put(&mut line, 0, b"[example] installed p=");
                n = put_decimal(&mut line, n, u64::from(pid));
                dev_log(sys, 3, line.as_ptr(), n);
            }
            Ok(Some(Install::Held { base_index, .. })) => s.parts[i].ack_owed = base_index,
            Ok(Some(Install::Abandoned { .. })) => {
                dev_log(sys, 2, b"[example] install abandoned".as_ptr(), 27);
            }
            Ok(None) => {}
            Err(_) => dev_log(sys, 1, b"[example] bad image".as_ptr(), 19),
        }
    }
    worked
}

/// Send what each partition owes durability: a capture, the whole state in
/// one chunk labelled with that partition's applied position, and an
/// installed image's acknowledgement. What does not fit stays owed.
///
/// # Safety
/// `sys` must reach live kernel routines.
unsafe fn answer(s: &mut ModuleState, sys: &SyscallTable) {
    for i in 0..s.used {
        let p = s.parts[i];
        // An image half-fed is no state to capture.
        if let (Some(capture), false) = (p.export_owed, s.core.holding(p.partition_id)) {
            let mut out = [0u8; wire::APP_SNAPSHOT_HDR + 4];
            let framed = committed_core::encode_capture_chunk(
                &mut out,
                capture,
                s.core.last_term(p.partition_id),
                s.core.cursor(p.partition_id),
                0,
                true,
                &p.accumulator.to_le_bytes(),
            );
            let sent = framed.is_some_and(|(msg_type, n)| {
                wire_channels::channel_write_partitioned(
                    sys,
                    s.out_snapshot_export,
                    p.partition_id,
                    msg_type,
                    &out[..n],
                ) > 0
            });
            if sent {
                s.snapshot_chunks_out = s.snapshot_chunks_out.saturating_add(1);
            }
            if sent || s.out_snapshot_export < 0 {
                s.parts[i].export_owed = None;
            }
        }
        if p.ack_owed != 0
            && s.out_install_ack >= 0
            && wire_channels::channel_write_partitioned(
                sys,
                s.out_install_ack,
                p.partition_id,
                wire::MSG_APP_SNAPSHOT_INSTALLED,
                &committed_core::encode_install_ack(p.ack_owed),
            ) > 0
        {
            s.parts[i].ack_owed = 0;
        }
    }
}

/// Copy `bytes` into `line` at `n`; the new length.
fn put(line: &mut [u8], n: usize, bytes: &[u8]) -> usize {
    line[n..n + bytes.len()].copy_from_slice(bytes);
    n + bytes.len()
}

/// Write `v` in decimal into `line` at `n`; the new length.
fn put_decimal(line: &mut [u8], n: usize, mut v: u64) -> usize {
    let mut digits = [0u8; 20];
    let mut d = digits.len();
    loop {
        d -= 1;
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    put(line, n, &digits[d..])
}

/// Once a second, each partition's state as
/// `[example] p=<n> acc=<hex8> idx=<n>`.
///
/// # Safety
/// `sys` must reach live kernel routines.
unsafe fn heartbeat(s: &mut ModuleState, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_heartbeat_ms) < HEARTBEAT_INTERVAL_MS {
        return;
    }
    s.last_heartbeat_ms = now;
    for p in &s.parts[..s.used] {
        let mut line = [0u8; 64];
        let mut n = put(&mut line, 0, b"[example] p=");
        n = put_decimal(&mut line, n, u64::from(p.partition_id));
        n = put(&mut line, n, b" acc=");
        for k in (0..8).rev() {
            line[n] = b"0123456789abcdef"[((p.accumulator >> (k * 4)) & 0xf) as usize];
            n += 1;
        }
        n = put(&mut line, n, b" idx=");
        n = put_decimal(&mut line, n, s.core.cursor(p.partition_id));
        dev_log(sys, 3, line.as_ptr(), n);
    }
}
