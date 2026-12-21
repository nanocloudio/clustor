//! read_gate — linearizable read permits from CP cache state.
//!
//! The cache state arrives from the [`proof_cache`](super::proof_cache)
//! component on every transition; while the cache is Fresh or Cached
//! the gate emits a standing `MSG_READ_PERMIT` on each transition and
//! every [`PERMIT_REFRESH_MS`] after, well inside the apply component's
//! permit lifetime, so it knows reads are allowed. Stale and Expired block
//! linearizable reads.

use super::abi::SyscallTable;
use super::{types, wire, wire_channels};

/// How often a standing permit is re-sent: a third of the apply
/// component's permit lifetime (`READ_PERMIT_TTL_MS`, 3 s), so one lost to
/// a full channel does not lapse reads.
pub const PERMIT_REFRESH_MS: u64 = 1_000;

#[repr(C)]
pub struct ReadGate {
    pub out_permits: i32, // out: ReadPermit to consensus
    cache_state: u8,      // CP_FRESH..CP_EXPIRED
    /// A transition not yet answered with a permit.
    changed: bool,
    last_permit_ms: u64,
}

pub unsafe fn init(g: &mut ReadGate) {
    g.out_permits = -1;
    g.cache_state = types::CP_FRESH; // optimistic until CP tells us otherwise
    g.changed = true;
    g.last_permit_ms = 0;
}

/// Deliver the latest cache state (proof_cache transition).
pub fn on_cache_state(g: &mut ReadGate, state: u8) {
    g.cache_state = state;
    g.changed = true;
}

/// Whether the gate issues permits: the cache is Fresh or Cached (Stale and
/// Expired block linearizable reads) and the port is wired.
fn permitting(g: &ReadGate) -> bool {
    g.cache_state <= types::CP_CACHED && g.out_permits >= 0
}

/// Per-step bound: at most one permit emit.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ReadGate` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(g: &mut ReadGate, sys: &SyscallTable, now: u64) {
    if !permitting(g) {
        g.changed = false;
        return;
    }
    let due = g.changed || now.wrapping_sub(g.last_permit_ms) >= PERMIT_REFRESH_MS;
    if due && wire_channels::writable(sys, g.out_permits) {
        let buf = [g.cache_state];
        if wire_channels::channel_write_msg(sys, g.out_permits, wire::MSG_READ_PERMIT, &buf[..1])
            > 0
        {
            g.changed = false;
            g.last_permit_ms = now;
        }
    }
}

/// When the next permit is due, while the gate issues them. One the port
/// refused waits for the port to drain.
pub fn next_permit_at(g: &ReadGate) -> Option<u64> {
    (permitting(g) && !g.changed).then(|| g.last_permit_ms.saturating_add(PERMIT_REFRESH_MS))
}
