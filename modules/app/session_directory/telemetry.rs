//! Readings, log lines and monitor events.

use super::*;

/// The directory's counters and applied position, in the order the
/// manifest lists them; [`timing_samples`] follows them there.
#[must_use]
pub(super) fn samples(s: &ModuleState) -> [(u16, u8, i64); METRICS] {
    let kc = wire::METRIC_KIND_COUNTER;
    let kg = wire::METRIC_KIND_GAUGE;
    [
        (
            wire::metric_ids::SDIR_APPLIED_OK,
            kc,
            i64::from(s.applied_ok),
        ),
        (
            wire::metric_ids::SDIR_APPLIED_REJECTED,
            kc,
            i64::from(s.applied_rejected),
        ),
        (
            wire::metric_ids::SDIR_REQUESTS_IN,
            kc,
            i64::from(s.requests_in),
        ),
        (
            wire::metric_ids::SDIR_REPLIES_OUT,
            kc,
            i64::from(s.replies_out),
        ),
        (
            wire::metric_ids::SDIR_STREAM_GAPS,
            kc,
            i64::from(s.stream_gaps),
        ),
        (
            wire::metric_ids::SDIR_RECOVERY_EPOCH,
            kg,
            i64::from(s.registry.recovery_epoch),
        ),
        (
            wire::metric_ids::SDIR_APPLIED_INDEX,
            kg,
            s.subscriber.cursor(s.partition_id) as i64,
        ),
    ]
}

/// The deterministic-timing series. The metrics channel and the telemetry
/// ring both publish this.
#[must_use]
pub(super) fn timing_samples(s: &ModuleState) -> [(u16, u8, i64); 9] {
    let logical = s.registry.timing.logical_now_ms();
    let lag = if is_leader(s) && s.last_unix_ms > 0 {
        s.last_unix_ms.saturating_sub(logical)
    } else {
        0
    };
    [
        (
            wire::metric_ids::TIMING_LOGICAL_TIME_MS,
            wire::METRIC_KIND_GAUGE,
            logical as i64,
        ),
        (
            wire::metric_ids::TIMING_LOGICAL_LAG_MS,
            wire::METRIC_KIND_GAUGE,
            lag as i64,
        ),
        (
            wire::metric_ids::TIMING_ADVANCE_TOTAL,
            wire::METRIC_KIND_COUNTER,
            s.time_advance_applied as i64,
        ),
        (
            wire::metric_ids::TIMING_DRAIN_TOTAL,
            wire::METRIC_KIND_COUNTER,
            s.time_drain_applied as i64,
        ),
        (
            wire::metric_ids::TIMING_DEADLINES_ACTIVE,
            wire::METRIC_KIND_GAUGE,
            s.registry.timing.live as i64,
        ),
        (
            wire::metric_ids::TIMING_DUE_DEPTH,
            wire::METRIC_KIND_GAUGE,
            s.registry.timing.due_depth() as i64,
        ),
        (
            wire::metric_ids::TIMING_FIRED_TOTAL,
            wire::METRIC_KIND_COUNTER,
            s.registry.deadlines_fired as i64,
        ),
        (
            wire::metric_ids::TIMING_NOOP_TOTAL,
            wire::METRIC_KIND_COUNTER,
            s.registry.deadline_noop as i64,
        ),
        (
            wire::metric_ids::TIMING_PAUSE_REASON,
            wire::METRIC_KIND_GAUGE,
            s.pause_reason as i64,
        ),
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

/// Heartbeat metrics.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn report(s: &mut ModuleState, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_metrics_ms) >= 1000 && s.out_metrics >= 0 {
        s.last_metrics_ms = now;
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&s.subscriber.cursor(s.partition_id).to_le_bytes());
        buf[8..12].copy_from_slice(&s.applied_ok.to_le_bytes());
        buf[12..16].copy_from_slice(&s.applied_rejected.to_le_bytes());
        buf[16..20].copy_from_slice(&s.requests_in.to_le_bytes());
        buf[20..24].copy_from_slice(&s.replies_out.to_le_bytes());
        buf[24..28].copy_from_slice(&s.stream_gaps.to_le_bytes());
        buf[28..32].copy_from_slice(&s.registry.recovery_epoch.to_le_bytes());
        if wire_channels::writable(sys, s.out_metrics) {
            wire_channels::channel_write_msg(sys, s.out_metrics, wire::MSG_METRICS, &buf);
        }

        wire_channels::emit_metrics(
            sys,
            s.out_metrics,
            wire::SOURCE_ID_TIMING,
            0,
            &timing_samples(s),
        );
    }
    if let Some(report) = s.ring.due(sys, now, 1) {
        let node = ring_metrics::NODE;
        report.run(sys, 0, node, &samples(s));
        report.run(sys, METRICS, node, &timing_samples(s));
    }
}
