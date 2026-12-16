//! Readings, log lines and monitor events.

use super::*;

/// The directory's counters and applied position, in the order the
/// manifest lists them; [`timing_samples`] follows them there.
#[must_use]
pub(super) fn samples(s: &ModuleState) -> [ring_metrics::Sample; METRICS] {
    [
        ring_metrics::counter("sdir_applied_ok", i64::from(s.applied_ok)),
        ring_metrics::counter("sdir_applied_rejected", i64::from(s.applied_rejected)),
        ring_metrics::counter("sdir_requests_in", i64::from(s.requests_in)),
        ring_metrics::counter("sdir_replies_out", i64::from(s.replies_out)),
        ring_metrics::counter("sdir_stream_gaps", i64::from(s.stream_gaps)),
        ring_metrics::gauge("sdir_recovery_epoch", i64::from(s.registry.recovery_epoch)),
        // The last index the directory applied.
        ring_metrics::gauge(
            "sdir_applied_index",
            s.subscriber.cursor(s.partition_id) as i64,
        ),
    ]
}

/// The deterministic-timing series.
#[must_use]
pub(super) fn timing_samples(s: &ModuleState) -> [ring_metrics::Sample; 9] {
    let logical = s.registry.timing.logical_now_ms();
    let lag = if is_leader(s) && s.last_unix_ms > 0 {
        s.last_unix_ms.saturating_sub(logical)
    } else {
        0
    };
    [
        // Committed PRG logical time (ms since epoch).
        ring_metrics::gauge("timing_logical_time_ms", logical as i64),
        // Disciplined wall time minus logical time on the leader (staleness /
        // lateness signal). 0 on followers.
        ring_metrics::gauge("timing_logical_lag_ms", lag as i64),
        // Committed TimeAdvance entries applied.
        ring_metrics::counter("timing_advance_total", s.time_advance_applied as i64),
        // Committed TimeDrain entries applied.
        ring_metrics::counter("timing_drain_total", s.time_drain_applied as i64),
        // Live deadlines in the index.
        ring_metrics::gauge("timing_deadlines_active", s.registry.timing.live as i64),
        // Due-but-undelivered backlog (drain depth).
        ring_metrics::gauge("timing_due_depth", s.registry.timing.due_depth() as i64),
        // Due handlers that performed their domain transition.
        ring_metrics::counter("timing_fired_total", s.registry.deadlines_fired as i64),
        // Due handlers that were deterministic no-ops (generation mismatch /
        // object gone).
        ring_metrics::counter("timing_noop_total", s.registry.deadline_noop as i64),
        // Why time production is paused on this node (`TIMING_PAUSE_*`), 0 =
        // producing / not applicable.
        ring_metrics::gauge("timing_pause_reason", s.pause_reason as i64),
    ]
}

pub(super) fn fmt_u32(mut v: u32, out: &mut [u8; 12]) -> &[u8] {
    let mut i = 12;
    if v == 0 {
        i -= 1;
        out[i] = b'0';
    }
    while v > 0 {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &out[i..]
}

/// One log line per contract verdict, in the vocabulary every
/// `session.directory` provider logs, so a rig reads this directory and
/// any other the same way:
///
///   [directory] bound epoch=<e>
///   [directory] stale epoch=<e>
///   [directory] detached epoch=<e>
///   [directory] granted start=<s> len=<l>
pub(super) unsafe fn log_face(s: &ModuleState, face: u8, reply: &SessionReply) {
    let sys = &*s.syscalls;
    let mut a = [0u8; 12];
    let mut b = [0u8; 12];
    let mut line = [0u8; 80];
    let parts: [&[u8]; 4] = match (face, reply.status) {
        (FACE_GRANT, SR_ST_OK) => [
            b"[directory] granted start=",
            fmt_u32(reply.a as u32, &mut a),
            b" len=",
            fmt_u32(reply.b as u32, &mut b),
        ],
        (FACE_GRANT, _) => return,
        (FACE_DETACH, SR_ST_OK) => [
            b"[directory] detached epoch=",
            fmt_u32(reply.epoch, &mut a),
            b"",
            b"",
        ],
        (_, SR_ST_OK) => [
            b"[directory] bound epoch=",
            fmt_u32(reply.epoch, &mut a),
            b"",
            b"",
        ],
        (_, SR_ST_STALE_EPOCH) => [
            b"[directory] stale epoch=",
            fmt_u32(reply.epoch, &mut a),
            b"",
            b"",
        ],
        _ => [
            b"[directory] refused epoch=",
            fmt_u32(reply.epoch, &mut a),
            b"",
            b"",
        ],
    };
    let mut p = 0usize;
    for part in parts {
        let n = part.len().min(80 - p);
        line[p..p + n].copy_from_slice(&part[..n]);
        p += n;
    }
    dev_log(sys, 3, line.as_ptr(), p);
}

/// Emit a MON_SESSION line for a committed registry transition.
pub(super) unsafe fn mon_reply(s: &mut ModuleState, reply: &SessionReply) {
    let sys = &*s.syscalls;
    if s.self_idx == 0xFF {
        let idx = dev_self_index(sys);
        if idx >= 0 {
            s.self_idx = idx as u8;
        }
    }
    let (event, reason): (u8, &[u8]) = if reply.status != SR_ST_OK {
        let reason: &[u8] = match reply.status {
            SR_ST_STALE_EPOCH => b"stale_epoch",
            SR_ST_RECOVERY_VOID => b"recovery_void",
            SR_ST_FENCE_REQUIRED => b"fence_required",
            SR_ST_FENCE_STALE => b"fence_stale",
            SR_ST_FLOOR_REGRESSION => b"floor_regression",
            SR_ST_UNKNOWN_SESSION => b"unknown_session",
            SR_ST_NO_CAPACITY => b"no_capacity",
            SR_ST_RECOVERY_STALE => b"recovery_stale",
            SR_ST_DEADLINE_CAPACITY => b"deadline_capacity",
            SR_ST_CONTEXT_MISMATCH => b"context_mismatch",
            SR_ST_GRANT_INVALID => b"grant_invalid",
            SR_ST_RESERVATION_BEHIND => b"reservation_behind",
            SR_ST_MIRROR_REGRESSION => b"mirror_regression",
            SR_ST_LEASE_LAPSED => b"lease_lapsed",
            _ => b"malformed",
        };
        (MON_EV_REJECTED, reason)
    } else {
        match reply.op {
            // A first binding attaches; a binding advanced to a new
            // generation relocated.
            SR_OP_BIND if reply.a == 0 => (MON_EV_ATTACHED, b""),
            SR_OP_BIND => (MON_EV_RELOCATED, b""),
            SR_OP_EPOCH_BUMP => (MON_EV_EPOCH_BUMP, b""),
            SR_OP_RESERVE => (MON_EV_RESERVATION_GRANTED, b""),
            SR_OP_FENCE_REQUEST => (MON_EV_FENCE_INITIATED, b""),
            SR_OP_FENCE_CONFIRM => (MON_EV_FENCE_CONFIRMED, b""),
            // The fenced takeover: the attachment's anchor moved, which
            // is what lets the address follow it.
            SR_OP_ACTIVATE => (MON_EV_VIP_MOVED, b""),
            SR_OP_UNBIND => (MON_EV_DETACHED, b""),
            SR_OP_RECOVERY_MARK => (MON_EV_UNSAFE_RECOVERY_EPOCH_VOID, b""),
            // Key custody (KEY_PUT, KEY_PUT_BOUND, KEY_WIPE, transfer
            // grants and their consumption) is deliberately silent: it
            // must not leak activity patterns to the log. RX_FLOOR,
            // MIRROR_MARK and COUNTER_FLOOR are high-rate checkpoints.
            _ => return,
        }
    };
    let status: &[u8] = if reply.status == SR_ST_OK { b"ok" } else { b"" };
    let mon_ptr = s.mon_buf.as_mut_ptr();
    let session = MonSession {
        self_idx: s.self_idx,
        session_id: reply.session_id.as_ptr(),
        epoch: reply.epoch,
    };
    let ev = MonSessionEvent {
        event,
        anchor_id: core::ptr::null(),
        worker_id: core::ptr::null(),
        reason,
        status,
    };
    let _ = dev_mon_session(sys, &session, &ev, mon_ptr, 192);
}

/// Say why logical time is paused, for `/why`, and report on the ring.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn report(s: &mut ModuleState, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if s.out_timing_state >= 0 && now.wrapping_sub(s.last_timing_state_ms) >= 1000 {
        s.last_timing_state_ms = now;
        let mut buf = [0u8; wire::state::TIMING_STATE_LEN];
        wire::state::encode_timing_state(&mut buf, s.partition_id, s.pause_reason);
        wire_channels::channel_write_msg(sys, s.out_timing_state, wire::MSG_TIMING_STATE, &buf);
    }
    if let Some(report) = s.ring.due(sys, now, 1) {
        let node = ring_metrics::NODE;
        report.run(sys, 0, node, &samples(s));
        report.run(sys, METRICS, node, &timing_samples(s));
    }
}
