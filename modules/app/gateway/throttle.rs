//! throttle — admission control point.
//!
//! Consumes credit tokens from the admission module's flow controller
//! and admits or rejects tagged client proposals delivered by the
//! [`codec`](super::codec) component. Admitted proposals leave on the
//! module's `proposals_tagged` port; rejections return to the codec
//! (which frames the wire-facing reject) and additionally publish on
//! the `rejected` port for external observers.

use super::abi::SyscallTable;
use super::{ring_metrics, wire, wire_channels};

#[repr(C)]
pub struct Throttle {
    pub in_credits: i32,   // in: ThrottleCredits / ThrottleRefill
    pub in_proposals: i32, // in: tagged proposals from external producers
    pub out_admitted: i32, // out: admitted ClientProposal
    pub out_rejected: i32, // out: rejection tee for external observers

    entry_credits: i32,
    byte_credits: i32,
    admitted_count: u32,
    rejected_count: u32,
    msg_buf: [u8; 2048],
}

pub unsafe fn init(t: &mut Throttle) {
    t.in_credits = -1;
    t.in_proposals = -1;
    t.out_admitted = -1;
    t.out_rejected = -1;
    // Start with generous credits until the flow controller takes over
    t.entry_credits = 4096;
    t.byte_credits = 64 * 1024;
    t.admitted_count = 0;
    t.rejected_count = 0;
}

/// Drain credit updates (keep latest / accumulate refills).
/// Per-step bound: ≤16 credit frames. The external-proposals loop is
/// driven by the dispatch table through [`next_external`] /
/// [`on_proposal`].
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Throttle` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn drain_credits(t: &mut Throttle, sys: &SyscallTable) {
    if t.in_credits >= 0 {
        for _ in 0..16 {
            let Some((msg_type, plen)) = wire_channels::next_msg(sys, t.in_credits, &mut t.msg_buf)
            else {
                break;
            };
            let credits = if msg_type == wire::MSG_THROTTLE_CREDITS {
                wire::decode_credits(&t.msg_buf[..plen as usize])
            } else {
                None
            };
            if let Some((entry, byte)) = credits {
                t.entry_credits = entry;
                t.byte_credits = byte;
            } else if msg_type == wire::MSG_THROTTLE_REFILL
                && plen as usize >= wire::THROTTLE_REFILL_LEN
            {
                if let Some((entry, byte, entry_cap, byte_cap)) =
                    wire::decode_throttle_refill(&t.msg_buf[..plen as usize])
                {
                    t.entry_credits = t.entry_credits.saturating_add(entry);
                    t.byte_credits = t.byte_credits.saturating_add(byte);
                    let entry_cap = entry_cap.max(0);
                    let byte_cap = byte_cap.max(0);
                    if t.entry_credits > entry_cap {
                        t.entry_credits = entry_cap;
                    }
                    if t.byte_credits > byte_cap {
                        t.byte_credits = byte_cap;
                    }
                }
            }
        }
    }
}

/// Read ONE external tagged proposal off the `proposals` port (bench
/// injectors, the operations module's /propose and admin-PROPOSE
/// bridges) into `out`. Returns `None` when the port is empty or a
/// terminal route cannot be guaranteed. The dispatch table drives the
/// ≤16/step loop — sized to drain at least one full wall-clock refill
/// quantum: the flow controller publishes an absolute grant; stopping
/// short could leave valid tokens unused, and the next update would
/// overwrite them, turning the loop bound into an accidental
/// throughput ceiling.
///
/// Every consumed proposal must have a terminal route: require the
/// rejection tee (when wired) to be writable before reading, and —
/// when we hold credits we intend to spend — the admitted channel
/// too, so raft/WAL backpressure keeps frames queued upstream rather
/// than being read here and dropped. `Some(0)` marks a consumed
/// non-proposal frame the caller counts and skips.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Throttle` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn next_external(
    t: &mut Throttle,
    sys: &SyscallTable,
    out: &mut [u8; 2048],
) -> Option<usize> {
    if t.in_proposals < 0 {
        return None;
    }
    if t.out_rejected >= 0 && !wire_channels::writable(sys, t.out_rejected) {
        return None;
    }
    if t.entry_credits > 0 && t.out_admitted >= 0 && !wire_channels::writable(sys, t.out_admitted) {
        return None;
    }
    if !wire_channels::readable(sys, t.in_proposals) {
        return None;
    }
    let (msg_type, plen) = wire_channels::channel_read_msg(sys, t.in_proposals, &mut t.msg_buf);
    if msg_type != wire::MSG_CLIENT_PROPOSAL || plen == 0 {
        return Some(0);
    }
    let pl = plen as usize;
    out[..pl].copy_from_slice(&t.msg_buf[..pl]);
    Some(pl)
}

/// Admit or reject one tagged proposal `[correlation_id:u64 LE][body]`.
/// Every delivered proposal gets a terminal route: an atomic write to
/// `proposals_tagged`, or a rejection — teed on `rejected` here and returned
/// as the internal envelope for the dispatch table to hand to the codec
/// (which resolves conn_id and frames the wire-facing reject). A `<= 0`
/// admitted write means raft's channel filled and NOTHING was written — the
/// proposal falls through to a throttled reject rather than being dropped
/// silently, so the client retries. A body beginning `0xFF` is refused
/// `CLIENT_REJECT_RESERVED`, which is final.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Throttle` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn on_proposal(
    t: &mut Throttle,
    sys: &SyscallTable,
    frame: &[u8],
) -> Option<[u8; wire::CLIENT_REJECT_INTERNAL_LEN]> {
    let payload_len = frame.len();
    // Tagged-proposal convention: the codec stamps every proposal with
    // `[correlation_id:u64 LE][body]`. We need the correlation_id so
    // rejections map back to a conn_id; drop frames that are too short to be
    // tagged.
    if payload_len < wire::TAGGED_PROPOSAL_HDR {
        return None;
    }
    let correlation_id = u64::from_le_bytes([
        frame[0], frame[1], frame[2], frame[3], frame[4], frame[5], frame[6], frame[7],
    ]);

    // A body that begins as clustor's own entries do is refused for good:
    // only clustor proposes those, and not through here.
    if wire::is_reserved(&frame[wire::TAGGED_PROPOSAL_HDR..]) {
        return Some(refuse(
            t,
            sys,
            correlation_id,
            wire::CLIENT_REJECT_RESERVED,
            0,
        ));
    }

    // A graph without a flow controller (credit port unwired) runs
    // unthrottled — credits are the flow controller's lever, and with
    // no supplier the bootstrap pool must not become a hidden write
    // ceiling.
    let unlimited = t.in_credits < 0;
    let mut admitted = false;
    if (unlimited || (t.entry_credits > 0 && t.byte_credits >= payload_len as i32))
        && t.out_admitted >= 0
        && wire_channels::writable(sys, t.out_admitted)
    {
        let written =
            wire_channels::channel_write_msg(sys, t.out_admitted, wire::MSG_CLIENT_PROPOSAL, frame);
        if written > 0 {
            if !unlimited {
                t.entry_credits -= 1;
                t.byte_credits -= payload_len as i32;
            }
            t.admitted_count += 1;
            admitted = true;
        }
    }
    if admitted {
        return None;
    }
    let retry_ms: u16 = if t.entry_credits > 0 { 5 } else { 50 };
    Some(refuse(
        t,
        sys,
        correlation_id,
        wire::CLIENT_REJECT_THROTTLED,
        retry_ms,
    ))
}

/// Refuse one proposal with the internal envelope,
/// `[correlation_id][...]`: teed on `rejected` for observers (e.g. the
/// operations module's proposal-rejection feedback), best effort, and
/// returned to the dispatch table, which hands it to the codec
/// (correlation_id → conn_id) and then the surface for the wire-facing
/// `MSG_CLIENT_REJECT`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Throttle` and a valid
/// `&SyscallTable` per the module ABI.
unsafe fn refuse(
    t: &mut Throttle,
    sys: &SyscallTable,
    correlation_id: u64,
    status: u8,
    retry_ms: u16,
) -> [u8; wire::CLIENT_REJECT_INTERNAL_LEN] {
    let mut env = [0u8; wire::CLIENT_REJECT_INTERNAL_LEN];
    let entry_clamped = t.entry_credits.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
    wire::encode_client_reject_internal(
        &mut env,
        correlation_id,
        status,
        retry_ms,
        entry_clamped,
        t.byte_credits,
    );
    if t.out_rejected >= 0 && wire_channels::writable(sys, t.out_rejected) {
        wire_channels::channel_write_msg(
            sys,
            t.out_rejected,
            wire::MSG_CLIENT_REJECT_INTERNAL,
            &env,
        );
    }
    t.rejected_count += 1;
    env
}

pub fn work_count(t: &Throttle) -> u32 {
    t.admitted_count.wrapping_add(t.rejected_count)
}

/// Readings in [`samples`].
pub const METRICS: usize = 2;

/// What this component reports, in the order the manifest lists it.
#[must_use]
pub fn samples(t: &Throttle) -> [ring_metrics::Sample; METRICS] {
    [
        ring_metrics::counter("throttle_admitted", i64::from(t.admitted_count)),
        ring_metrics::counter("throttle_rejected", i64::from(t.rejected_count)),
    ]
}
