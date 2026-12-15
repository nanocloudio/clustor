//! Example replicated consumer module: the reference for building a
//! state machine on a Clustor replica group with
//! `modules/common/committed_core.rs`.
//!
//! What it does:
//!
//! - Applies each `MSG_COMMITTED_ENTRY` from `consensus.committed_entries`
//!   in index order. Each frame is peeked, judged by the core and
//!   discarded only once applied (or a duplicate), so a frame the
//!   state machine has not taken stays in the channel: no retain buffer.
//! - Keeps a xor-accumulator over every committed body: deterministic,
//!   so every replica reaches the same value at the same index.
//! - Installs images durability sends on `snapshot_ctl` (a follower's
//!   catch-up, or the node's own snapshot at boot) through the core,
//!   which owns the cursor jump, and acknowledges each on `install_ack`.
//! - Answers durability's capture requests on `snapshot_export` with its
//!   state, stamped with its own applied position (authoritative: the
//!   request's position is a hint).
//! - Logs `[example] acc=<hex8> idx=<n>` each second, which the e2e
//!   compares across replicas, and emits a heartbeat metric.
//!
//! Wire shape:
//!
//!   in[0]  committed_entries  <- consensus.committed_entries
//!   in[1]  snapshot_ctl       <- durability.app_snapshot_ctl
//!   out[0] metrics            -> (optional)
//!   out[1] snapshot_export    -> durability.app_snapshot_body
//!   out[2] install_ack        -> durability.app_install_ack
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

/// The partition this example follows. Its graphs host one, and the
/// image stream it installs from names none, so an image is this
/// partition's.
const PARTITION: u16 = 0;

const HEARTBEAT_INTERVAL_MS: u64 = 1000;
/// Entries applied per step at most.
const APPLY_PER_STEP: usize = 16;
/// Frame staging: the larger of a committed entry (`MAX_ENTRY_LEN` plus
/// its 18-byte header) and an image chunk (durability's
/// `app_snapshot_ctl` `max_record`, 4124).
const SCRATCH_BUF_BYTES: usize = 4128;
const _: () =
    assert!(SCRATCH_BUF_BYTES >= replica_facade::COMMITTED_ENTRY_HDR + wal_frame::MAX_ENTRY_LEN);

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    in_entries: i32,          // in[0]: MSG_COMMITTED_ENTRY
    in_snapshot_ctl: i32,     // in[1]: MSG_APP_SNAPSHOT_REQUEST / _RESET / _CHUNK
    out_metrics: i32,         // out[0]
    out_snapshot_export: i32, // out[1]: MSG_APP_SNAPSHOT_CHUNK
    out_install_ack: i32,     // out[2]: MSG_APP_SNAPSHOT_INSTALLED

    /// Cursors and installs: what each frame is to this state machine.
    core: CommittedCore,

    /// The state: a xor over every applied body. Same entries, same
    /// value, on every replica.
    accumulator: u32,
    /// An installed image's index whose acknowledgement is still owed.
    ack_owed: u64,
    /// A capture request not yet answered (its channel was full, or an
    /// image was half-fed).
    export_owed: Option<Capture>,

    applied_count: u32,
    /// Steps a gap held the stream (an image may still close it).
    gap_steps: u32,
    installs: u32,
    snapshot_chunks_out: u32,
    last_metrics_ms: u64,

    msg_buf: [u8; SCRATCH_BUF_BYTES],
}

fluxor_rt::module_facts! { state: ModuleState }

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
        s.out_metrics = out_chan;
        s.out_snapshot_export = dev_channel_port(sys, 1, 1);
        s.out_install_ack = dev_channel_port(sys, 1, 2);
        s.core = CommittedCore::new();
        s.accumulator = 0;
        s.ack_owed = 0;
        s.export_owed = None;
        s.applied_count = 0;
        s.gap_steps = 0;
        s.installs = 0;
        s.snapshot_chunks_out = 0;
        s.last_metrics_ms = 0;
        dev_log(sys, 3, b"[example] init".as_ptr(), 14);
        0
    }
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
        if let Some(capture) = s.export_owed {
            export(s, sys, capture);
        }
        if s.ack_owed != 0 && s.out_install_ack >= 0 {
            let ack = committed_core::encode_install_ack(PARTITION, s.ack_owed);
            if wire_channels::channel_write_msg(
                sys,
                s.out_install_ack,
                wire::MSG_APP_SNAPSHOT_INSTALLED,
                &ack,
            ) > 0
            {
                s.ack_owed = 0;
            }
        }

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
                    partition_id: PARTITION,
                    index: 0,
                })
            };
            match judged {
                Ok(Next::Apply(entry)) => {
                    let mut acc = s.accumulator;
                    fold(&mut acc, entry.command);
                    s.accumulator = acc;
                    let _ = s.core.applied(&entry);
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
        // The state must not change under an owed capture, so images
        // wait for it, unless one is half-fed: the capture waits for
        // that instead (`export`), and the image must be let finish.
        if s.export_owed.is_some() && !s.core.holding(PARTITION) {
            break;
        }
        let Some((msg_type, plen)) =
            wire_channels::next_msg(sys, s.in_snapshot_ctl, &mut s.msg_buf)
        else {
            break;
        };
        worked = true;
        if let Some(capture) =
            committed_core::capture_request(msg_type, &s.msg_buf[..plen as usize])
        {
            s.export_owed = Some(capture);
            continue;
        }
        match s
            .core
            .install(PARTITION, msg_type, &s.msg_buf[..plen as usize])
        {
            Ok(Some(Install::Begin { .. })) => s.accumulator = 0,
            // The image is the accumulator, 4 bytes LE, in one chunk
            // (`export`): a chunk short of the end is no image of ours.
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
                s.accumulator = u32::from_le_bytes(acc);
                s.ack_owed = base_index;
                s.installs = s.installs.saturating_add(1);
                dev_log(sys, 3, b"[example] installed".as_ptr(), 19);
            }
            Ok(Some(Install::Held { base_index, .. })) => s.ack_owed = base_index,
            Ok(Some(Install::Abandoned { .. })) => {
                dev_log(sys, 2, b"[example] install abandoned".as_ptr(), 27);
            }
            Ok(None) => {}
            Err(_) => dev_log(sys, 1, b"[example] bad image".as_ptr(), 19),
        }
    }
    worked
}

/// Answer a capture request: the whole state in one chunk, labelled
/// with this replica's applied position.
///
/// # Safety
/// `sys` must reach live kernel routines.
unsafe fn export(s: &mut ModuleState, sys: &SyscallTable, capture: Capture) {
    if s.out_snapshot_export < 0 {
        s.export_owed = None;
        return;
    }
    // An image half-fed is no state to capture.
    if s.core.holding(PARTITION) {
        return;
    }
    let body = s.accumulator.to_le_bytes();
    let mut out = [0u8; wire::APP_SNAPSHOT_HDR + 4];
    let Some((msg_type, n)) = committed_core::encode_capture_chunk(
        &mut out,
        capture,
        s.core.last_term(PARTITION),
        s.core.cursor(PARTITION),
        0,
        true,
        &body,
    ) else {
        s.export_owed = None;
        return;
    };
    if wire_channels::channel_write_msg(sys, s.out_snapshot_export, msg_type, &out[..n]) > 0 {
        s.export_owed = None;
        s.snapshot_chunks_out = s.snapshot_chunks_out.saturating_add(1);
    }
}

/// Once a second: the state as `[example] acc=<hex8> idx=<n>`, and the
/// heartbeat metric `(cursor:u64, applied:u32, acc:u32, gap_steps:u32,
/// installs:u32)`.
///
/// # Safety
/// `sys` must reach live kernel routines.
unsafe fn heartbeat(s: &mut ModuleState, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_metrics_ms) < HEARTBEAT_INTERVAL_MS {
        return;
    }
    s.last_metrics_ms = now;
    let cursor = s.core.cursor(PARTITION);
    let mut line = [0u8; 48];
    let head = b"[example] acc=";
    line[..head.len()].copy_from_slice(head);
    let mut n = head.len();
    for k in (0..8).rev() {
        line[n] = b"0123456789abcdef"[((s.accumulator >> (k * 4)) & 0xf) as usize];
        n += 1;
    }
    for &b in b" idx=" {
        line[n] = b;
        n += 1;
    }
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = cursor;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        line[n] = digits[d];
        n += 1;
    }
    dev_log(sys, 3, line.as_ptr(), n);

    if s.out_metrics >= 0 && wire_channels::writable(sys, s.out_metrics) {
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(&cursor.to_le_bytes());
        buf[8..12].copy_from_slice(&s.applied_count.to_le_bytes());
        buf[12..16].copy_from_slice(&s.accumulator.to_le_bytes());
        buf[16..20].copy_from_slice(&s.gap_steps.to_le_bytes());
        buf[20..24].copy_from_slice(&s.installs.to_le_bytes());
        wire_channels::channel_write_msg(sys, s.out_metrics, wire::MSG_METRICS, &buf);
    }
}
