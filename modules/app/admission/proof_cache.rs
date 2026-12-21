//! proof_cache — CP proof Fresh/Cached/Stale/Expired state machine.
//!
//! Tracks proof age and emits CacheState + FallbackSignal
//! transitions. Proofs arrive on either the `proof` or `input` port
//! (same contract; both are drained latest-wins). State transitions
//! publish on `cache_state` and `fresh_state` (same payload) and are
//! delivered to the [`read_gate`](super::read_gate) component
//! in-module.

use super::abi::SyscallTable;
use super::{types, wire, wire_channels};

#[repr(C)]
pub struct ProofCache {
    pub in_proof: i32,        // in: CpProof
    pub in_input: i32,        // in: CpProof (second attach point, same contract)
    pub out_cache_state: i32, // out: CacheState
    pub out_fresh_state: i32, // out: CacheState (second attach point, same payload)
    pub out_fallback: i32,    // out: FallbackSignal

    // Config
    pub fresh_threshold_ms: u64,
    pub grace_period_ms: u64,

    // State
    last_proof_ms: u64,
    current_state: u8,
    last_emitted_state: u8,

    msg_buf: [u8; 32],
}

pub unsafe fn init(p: &mut ProofCache, sys: &SyscallTable) {
    p.in_proof = -1;
    p.in_input = -1;
    p.out_cache_state = -1;
    p.out_fresh_state = -1;
    p.out_fallback = -1;
    p.fresh_threshold_ms = 60_000;
    p.grace_period_ms = 120_000;
    p.current_state = types::CP_FRESH;
    p.last_emitted_state = 0xFF; // force first emit
    p.last_proof_ms = super::dev_millis(sys);
}

/// When the cache next moves down its ladder (Fresh → Cached → Stale →
/// Expired) with no new proof; `None` once Expired.
pub fn next_transition_at(p: &ProofCache) -> Option<u64> {
    let cached_until_ms =
        p.fresh_threshold_ms + p.grace_period_ms.saturating_sub(p.fresh_threshold_ms) / 2;
    let after = match p.current_state {
        types::CP_FRESH => p.fresh_threshold_ms,
        types::CP_CACHED => cached_until_ms,
        types::CP_STALE => p.grace_period_ms,
        _ => return None,
    };
    Some(p.last_proof_ms.saturating_add(after))
}

/// Per-step bound: both proof ports drained latest-wins (≤8 frames
/// each), one state-ladder evaluation, at most one transition emit.
///
/// Returns the new cache state on a transition (`None` otherwise);
/// the dispatch table delivers it to the read-gate component —
/// cross-component routing is owned there, not here.
///
/// # Safety
///
/// Caller must hold exclusive component borrows and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(p: &mut ProofCache, sys: &SyscallTable, now: u64) -> Option<u8> {
    // 1. Drain proofs (latest wins) from both attach points.
    drain_proofs(p, sys, now, 0);
    drain_proofs(p, sys, now, 1);

    // 2. Compute cache state from proof age. The CACHED band covers
    //    the first half of the fresh→grace window and STALE the second
    //    half, so with defaults (fresh=60s, grace=120s) the ladder is
    //    Fresh <60s, Cached 60–90s, Stale 90–120s, Expired ≥120s. The
    //    boundary is derived from BOTH thresholds — a bare
    //    `grace_period_ms / 2` leaves the CACHED band empty whenever
    //    fresh_threshold_ms >= grace_period_ms / 2 (true for the
    //    defaults), jumping Fresh→Stale at exactly the fresh threshold
    //    and blocking linearizable reads instead of degrading.
    let age = now.wrapping_sub(p.last_proof_ms);
    let cached_until_ms =
        p.fresh_threshold_ms + p.grace_period_ms.saturating_sub(p.fresh_threshold_ms) / 2;
    let new_state = if age < p.fresh_threshold_ms {
        types::CP_FRESH
    } else if age < cached_until_ms {
        types::CP_CACHED
    } else if age < p.grace_period_ms {
        types::CP_STALE
    } else {
        types::CP_EXPIRED
    };

    p.current_state = new_state;

    // 3. Emit on state change
    if new_state != p.last_emitted_state {
        p.last_emitted_state = new_state;

        let mut buf = [0u8; 1];
        wire::encode_cache_state(&mut buf, new_state);
        for chan in [p.out_cache_state, p.out_fresh_state] {
            if chan < 0 {
                continue;
            }
            if wire_channels::writable(sys, chan) {
                wire_channels::channel_write_msg(sys, chan, wire::MSG_CACHE_STATE, &buf[..1]);
            }
        }

        // Emit FallbackSignal when entering/leaving strict fallback
        if p.out_fallback >= 0 {
            let fallback = new_state >= types::CP_STALE;
            if wire_channels::writable(sys, p.out_fallback) {
                let buf = [fallback as u8];
                wire_channels::channel_write_msg(
                    sys,
                    p.out_fallback,
                    wire::MSG_FALLBACK_SIGNAL,
                    &buf[..1],
                );
            }
        }
        return Some(new_state);
    }
    None
}

unsafe fn drain_proofs(p: &mut ProofCache, sys: &SyscallTable, now: u64, which: u8) {
    let chan = if which == 0 { p.in_proof } else { p.in_input };
    if chan < 0 {
        return;
    }
    for _ in 0..8 {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, chan, &mut p.msg_buf) else {
            break;
        };
        if msg_type == wire::MSG_CP_PROOF && plen >= 8 {
            p.last_proof_ms = now;
        }
    }
}
