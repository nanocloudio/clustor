//! Committed time: the leader samples the wall clock and proposes it, and
//! everyone applies what the log says.

use super::*;

/// Who leads this directory's own group: the fence for the time producer.
/// The leader hint beside it speaks for group 0 alone.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_leader(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_leader_state >= 0 {
        for _ in 0..8 {
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_leader_state, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            if msg_type != wire::MSG_MEMBERSHIP_STATE {
                continue;
            }
            if let Some(m) = wire::decode_membership_state(&s.msg_buf[..plen as usize]) {
                if m.partition_id == s.partition_id {
                    s.leader_id = m.leader.unwrap_or(0xFF);
                    s.leader_term = m.term;
                }
            }
        }
    }
    worked
}

/// Deterministic time production, leader-fenced. Only the
/// current leader samples wall time and proposes TimeAdvance /
/// TimeDrain; an idle index proposes nothing (idle
/// coalescing); an unhealthy clock makes deadlines late
/// rather than firing from an untrusted source.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn produce_time(s: &mut ModuleState, sys: &SyscallTable) {
    if !is_leader(s) {
        s.pause_reason = wire::TIMING_PAUSE_NOT_LEADER;
        s.last_unix_ms = 0;
    } else {
        let mono = dev_millis(sys);
        let unix = dev_unix_millis(sys);
        s.last_unix_ms = unix;
        let health = s.clock_guard.sample(mono, unix);
        let logical = s.registry.timing.logical_now_ms();
        if health != ClockHealth::Healthy {
            s.pause_reason = wire::TIMING_PAUSE_CLOCK_ALARM;
        } else if s.registry.timing.has_due() {
            // Committed due backlog: continue with drain entries
            // through the already-committed time fence. Advancing
            // pauses so due work stays within apply budgets.
            s.pause_reason = wire::TIMING_PAUSE_DRAIN_BACKLOG;
            if mono.wrapping_sub(s.last_drain_propose_ms) >= 50 {
                let mut body = [0u8; wire::TIMING_ENTRY_LEN];
                let n = wire::encode_time_entry(&mut body, wire::TIMING_OP_DRAIN, logical);
                if n > 0 && propose_raw(s, &body[..n]).is_some() {
                    s.last_drain_propose_ms = mono;
                }
            }
        } else if s.registry.timing.live > 0 || s.reservations.horizon_pending(logical) {
            // Live deadlines, or a reservation horizon still to pass:
            // committed time must keep moving for either to end.
            s.pause_reason = wire::TIMING_PAUSE_NONE;
            if mono.wrapping_sub(s.last_advance_propose_ms) >= s.time_advance_period_ms as u64 {
                if let Some(t) = s.clock_guard.propose_time(logical, unix) {
                    let mut body = [0u8; wire::TIMING_ENTRY_LEN];
                    let n = wire::encode_time_entry(&mut body, wire::TIMING_OP_ADVANCE, t);
                    if n > 0 && propose_raw(s, &body[..n]).is_some() {
                        s.last_advance_propose_ms = mono;
                    }
                }
            }
        } else {
            // No live deadlines: idle tick coalescing.
            s.pause_reason = wire::TIMING_PAUSE_IDLE;
        }
    }
}
