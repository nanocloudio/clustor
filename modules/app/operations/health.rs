//! health — what this node answers for the partitions it hosts.
//!
//! Takes in `MSG_PARTITION_STATE` and `MSG_TIMING_STATE`, keeps the newest
//! of each per partition ([`partitions`](super::partitions)), and judges
//! readiness from them when asked. The verdicts also go out on `readyz` and
//! `why` every `emit_interval_ms`, for a graph that reads them off a channel.

use super::abi::SyscallTable;
use super::partitions::{self, Partitions};
use super::{wire, wire_channels};

/// How often `readyz` and `why` are said, unless `emit_interval_ms` differs.
pub const EMIT_INTERVAL_MS_DEFAULT: u16 = 1000;

/// Records taken in per step. A node hosts up to 64 partitions and each
/// reports four times a second, so this is far from the bound.
const DRAIN_MAX: usize = 16;

#[repr(C)]
pub struct Health {
    pub in_state: i32,   // in: partition and timing state
    pub out_readyz: i32, // out: readyz
    pub out_why: i32,    // out: why

    pub emit_interval_ms: u64,
    last_emit_ms: u64,

    pub partitions: Partitions,
}

pub fn init(h: &mut Health) {
    h.in_state = -1;
    h.out_readyz = -1;
    h.out_why = -1;
    h.emit_interval_ms = u64::from(EMIT_INTERVAL_MS_DEFAULT);
    h.last_emit_ms = 0;
    partitions::init(&mut h.partitions);
}

/// What `/readyz` and `/why` answer.
#[derive(Clone, Copy)]
pub struct Verdict {
    pub ready: bool,
    /// `[wire::WHY_VERSION][timing_pause_reason][raft_hold_reason]`, each the
    /// highest any partition gives (`wire::TIMING_PAUSE_*`,
    /// `wire::RAFT_HOLD_*`) and 0 when none does.
    pub why: [u8; wire::WHY_LEN],
}

#[must_use]
pub fn verdict(h: &Health, now: u64) -> Verdict {
    Verdict {
        ready: partitions::ready(&h.partitions, now),
        why: [
            wire::WHY_VERSION,
            partitions::timing_pause(&h.partitions),
            partitions::raft_hold(&h.partitions),
        ],
    }
}

/// Take in one record.
pub fn on_record(h: &mut Health, msg_type: u8, payload: &[u8], now: u64) {
    match msg_type {
        wire::MSG_PARTITION_STATE => {
            if let Some(state) = wire::state::decode_partition_state(payload) {
                partitions::on_state(&mut h.partitions, &state, now);
            }
        }
        wire::MSG_TIMING_STATE => {
            if let Some((partition_id, reason)) = wire::state::decode_timing_state(payload) {
                partitions::on_timing(&mut h.partitions, partition_id, reason);
            }
        }
        _ => {}
    }
}

/// When `readyz` and `why` are next said, while a port for either is
/// wired.
pub fn next_emit_at(h: &Health) -> Option<u64> {
    (h.out_readyz >= 0 || h.out_why >= 0).then(|| h.last_emit_ms.saturating_add(h.emit_interval_ms))
}

/// Per-step bound: [`DRAIN_MAX`] records, and one write on each of `readyz`
/// and `why` when they are due.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Health` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(h: &mut Health, sys: &SyscallTable, now: u64) {
    if h.in_state >= 0 {
        for _ in 0..DRAIN_MAX {
            let mut buf = [0u8; wire::state::PARTITION_STATE_LEN];
            let Some((msg_type, len)) = wire_channels::next_msg(sys, h.in_state, &mut buf) else {
                break;
            };
            on_record(h, msg_type, &buf[..len as usize], now);
        }
    }

    if now.wrapping_sub(h.last_emit_ms) < h.emit_interval_ms {
        return;
    }
    h.last_emit_ms = now;
    let v = verdict(h, now);
    if h.out_readyz >= 0 {
        wire_channels::channel_write_msg(sys, h.out_readyz, wire::MSG_READYZ, &[u8::from(v.ready)]);
    }
    if h.out_why >= 0 {
        wire_channels::channel_write_msg(sys, h.out_why, wire::MSG_WHY, &v.why);
    }
}
