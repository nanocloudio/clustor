//! What raft reports about itself.

use super::*;

/// What this component reports, in the order the manifest lists it. The
/// metrics channel and the telemetry ring both publish this.
#[must_use]
pub fn samples(s: &Raft) -> [(u16, u8, i64); METRICS] {
    let kc = wire::METRIC_KIND_COUNTER;
    let kg = wire::METRIC_KIND_GAUGE;
    // Readiness sub-signal behind `/readyz`: boot replay done, metadata
    // loaded, and consensus established (we lead, or we know the leader).
    // A node holding an unacknowledged truncation NACKs every
    // AppendEntries, so it is not carrying replication and must not
    // advertise that it is.
    let raft_ready = (s.meta_refused == META_REFUSED_NONE
        && !s.awaiting_replay
        && !s.meta_load_pending
        && !s.truncate_pending
        && !s.repairing
        && (s.role == ROLE_LEADER || s.leader_id >= 0)) as i64;
    [
        // RAFT_READY leads the array: the emit loop stops at a full
        // metrics channel, so readiness must be the last casualty under
        // backpressure, not the first.
        (wire::metric_ids::RAFT_READY, kg, raft_ready),
        // Why not ready, when raft is the reason (`wire::RAFT_HOLD_*`).
        (
            wire::metric_ids::RAFT_HOLD_REASON,
            kg,
            if s.meta_refused != META_REFUSED_NONE {
                wire::RAFT_HOLD_META as i64
            } else if s.repairing {
                wire::RAFT_HOLD_REPAIRING as i64
            } else {
                wire::RAFT_HOLD_NONE as i64
            },
        ),
        (
            wire::metric_ids::RAFT_LAST_LOG_INDEX,
            kg,
            s.last_log_index as i64,
        ),
        (
            wire::metric_ids::RAFT_COMMIT_INDEX,
            kg,
            s.commit_index as i64,
        ),
        (wire::metric_ids::RAFT_ROLE, kg, s.role as i64),
        (
            wire::metric_ids::RAFT_CURRENT_TERM,
            kg,
            s.current_term as i64,
        ),
        (
            wire::metric_ids::RAFT_PROPOSALS_RECEIVED,
            kc,
            s.proposals_received as i64,
        ),
        (
            wire::metric_ids::RAFT_ENTRIES_APPENDED,
            kc,
            s.entries_appended as i64,
        ),
        (
            wire::metric_ids::RAFT_ELECTIONS_STARTED,
            kc,
            s.elections_started as i64,
        ),
        (
            wire::metric_ids::RAFT_PROPOSALS_DROPPED_FROZEN,
            kc,
            s.proposals_dropped_frozen as i64,
        ),
        (
            wire::metric_ids::RAFT_PROPOSALS_DROPPED_STRICT,
            kc,
            s.proposals_dropped_strict as i64,
        ),
        (wire::metric_ids::RAFT_FROZEN_FLAG, kg, s.frozen as i64),
        (
            wire::metric_ids::RAFT_STRICT_FALLBACK_FLAG,
            kg,
            s.strict_fallback as i64,
        ),
        (
            wire::metric_ids::RAFT_FLUSHES_DEFERRED,
            kc,
            s.flushes_deferred as i64,
        ),
        (
            wire::metric_ids::RAFT_UNCOMMITTED_INFLIGHT,
            kg,
            s.last_log_index.saturating_sub(s.commit_index) as i64,
        ),
        (
            wire::metric_ids::RAFT_AWAITING_REPLAY,
            kg,
            s.awaiting_replay as i64,
        ),
        (
            wire::metric_ids::RAFT_REPLAY_HW,
            kg,
            s.replay_hw_received as i64,
        ),
        (
            wire::metric_ids::RAFT_META_HINT,
            kg,
            s.meta_hint_loaded as i64,
        ),
        (
            wire::metric_ids::RAFT_LOG_TRUNCATIONS,
            kc,
            s.log_truncations as i64,
        ),
        (wire::metric_ids::RAFT_WAL_RESYNCS, kc, s.wal_resyncs as i64),
        (
            wire::metric_ids::RAFT_WAL_UNACKED_HOLDS,
            kc,
            s.wal_unacked_holds as i64,
        ),
        (
            wire::metric_ids::RAFT_AE_NONCONTIGUOUS,
            kc,
            s.ae_noncontiguous as i64,
        ),
        (wire::metric_ids::RAFT_REPAIRING, kg, s.repairing as i64),
        (wire::metric_ids::RAFT_LEADER_ID, kg, i64::from(s.leader_id)),
        (
            wire::metric_ids::RAFT_VOTERS,
            kg,
            i64::from(s.current_voters.0.count_ones()),
        ),
        (
            wire::metric_ids::RAFT_LEARNERS,
            kg,
            i64::from(s.learners.0.count_ones()),
        ),
        (
            wire::metric_ids::RAFT_VOTER_SET,
            kg,
            i64::from(s.current_voters.0),
        ),
        (
            wire::metric_ids::RAFT_LEARNER_SET,
            kg,
            i64::from(s.learners.0),
        ),
        (
            wire::metric_ids::RAFT_JOINT_SET,
            kg,
            if s.joint_active {
                i64::from(s.joint_voters.0)
            } else {
                0
            },
        ),
        (
            wire::metric_ids::RAFT_REPLAY_LOST_ENTRIES,
            kg,
            s.replay_lost_entries as i64,
        ),
        (
            wire::metric_ids::RAFT_BATCH_REFUSALS,
            kc,
            s.batch_refusals_sent as i64,
        ),
        (
            wire::metric_ids::RAFT_PROPOSALS_UNANSWERED,
            kc,
            s.proposals_unanswered as i64,
        ),
        (
            wire::metric_ids::RAFT_AE_UNVERIFIED,
            kc,
            s.ae_unverified as i64,
        ),
        (
            wire::metric_ids::RAFT_META_WRITE_ERRORS,
            kc,
            s.meta_write_errors as i64,
        ),
        (
            wire::metric_ids::RAFT_NAME_FENCE,
            kg,
            i64::from(s.name_fence_probe),
        ),
        (
            wire::metric_ids::RAFT_NAME_UNFENCED,
            kc,
            s.name_unfenced as i64,
        ),
        (
            wire::metric_ids::RAFT_TRUNCATE_HOLDS,
            kc,
            s.truncate_holds as i64,
        ),
        (
            wire::metric_ids::RAFT_TRUNCATE_NACKS,
            kc,
            s.truncate_nacks as i64,
        ),
        (
            wire::metric_ids::RAFT_CLUSTER_EPOCH,
            kg,
            i64::from(s.cluster_epoch),
        ),
        (
            wire::metric_ids::RAFT_EPOCH_REFUSED,
            kc,
            i64::from(s.epoch_refused),
        ),
    ]
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn emit_metrics(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.out_metrics < 0 {
        return;
    }
    if now.wrapping_sub(s.last_metrics_ms) < 1000 {
        return;
    }
    s.last_metrics_ms = now;

    // Typed metric samples: each metric goes out as its own
    // `MSG_METRIC_SAMPLE`, so the telemetry component aggregates them
    // without a module-specific parser. The packed `MSG_METRICS`
    // envelope follows at the end, carrying the same values in one
    // frame for consumers that read that shape.
    let mod_id = wire::SOURCE_ID_RAFT;
    let pid = s.partition_id;
    wire_channels::emit_metrics(sys, s.out_metrics, mod_id, pid, &samples(s));

    wire_channels::emit_buckets(
        sys,
        s.out_metrics,
        mod_id,
        pid,
        wire::hist::HIST_BASE,
        &s.commit_latency_buckets,
    );

    // Legacy MSG_METRICS shape — still emitted so observers that parse it
    // (test scaffolding, the e2e harness) keep working. Same byte layout.
    let mut buf = [0u8; 30];
    buf[0] = s.role;
    buf[1..9].copy_from_slice(&s.current_term.to_le_bytes());
    buf[9..13].copy_from_slice(&s.proposals_received.to_le_bytes());
    buf[13..17].copy_from_slice(&s.entries_appended.to_le_bytes());
    buf[17..21].copy_from_slice(&s.elections_started.to_le_bytes());
    buf[21..25].copy_from_slice(&s.proposals_dropped_frozen.to_le_bytes());
    buf[25..29].copy_from_slice(&s.proposals_dropped_strict.to_le_bytes());
    let mut flags = 0u8;
    if s.frozen {
        flags |= 0x01;
    }
    if s.strict_fallback {
        flags |= 0x02;
    }
    buf[29] = flags;

    if wire_channels::writable(sys, s.out_metrics) {
        wire_channels::channel_write_msg(sys, s.out_metrics, wire::MSG_METRICS, &buf[..30]);
    }
}
