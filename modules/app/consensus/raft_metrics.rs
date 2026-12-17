//! What raft reports about itself.

use super::*;

/// Whether raft can carry this partition: boot replay is done, metadata is
/// loaded, nothing is being repaired, and we lead or know who does. A node
/// holding an unacknowledged truncation refuses every AppendEntries, so it is
/// not carrying replication and does not say that it is.
fn ready(s: &Raft) -> bool {
    s.meta_refused == META_REFUSED_NONE
        && !s.awaiting_replay
        && !s.meta_load_pending
        && !s.truncate_pending
        && !s.repairing
        && (s.role == ROLE_LEADER || s.leader_id >= 0)
}

/// Why raft holds this partition not ready (`wire::RAFT_HOLD_*`).
fn hold_reason(s: &Raft) -> u8 {
    if s.meta_refused != META_REFUSED_NONE {
        wire::RAFT_HOLD_META
    } else if s.repairing {
        wire::RAFT_HOLD_REPAIRING
    } else {
        wire::RAFT_HOLD_NONE
    }
}

/// The voters being moved to during a joint change, 0 outside one.
fn joint_set(s: &Raft) -> u8 {
    if s.joint_active {
        s.joint_voters.0
    } else {
        0
    }
}

/// Raft's part of the partition's state record. The dispatch table adds what
/// commit, apply and the replicator know.
#[must_use]
pub fn partition_state(s: &Raft) -> wire::state::PartitionState {
    wire::state::PartitionState {
        partition_id: s.partition_id,
        raft_ready: ready(s),
        caught_up: false,
        hold: hold_reason(s),
        role: s.role,
        leader: u8::try_from(s.leader_id).ok(),
        term: s.current_term,
        last_index: s.last_log_index,
        commit_index: s.commit_index,
        applied_index: 0,
        durable_index: None,
        voters: s.current_voters.0,
        learners: s.learners.0,
        joint: joint_set(s),
        lag: [None; MAX_NODES],
    }
}

/// What this component reports, in the order the manifest lists it.
#[must_use]
pub fn samples(s: &Raft) -> [ring_metrics::Sample; METRICS] {
    [
        // 1 while raft can carry this partition ([`ready`]).
        ring_metrics::gauge("raft_ready", i64::from(ready(s))),
        // Why it does not (`RAFT_HOLD_*`), 0 when nothing holds it.
        ring_metrics::gauge("raft_hold_reason", i64::from(hold_reason(s))),
        // Raft's `last_log_index` (highest appended index). After a
        // crash-recovery boot this reflects whether raft RESUMED its index
        // from the persisted metadata (high) or restarted fresh (low) — the L4
        // recovery-coherence diagnostic.
        ring_metrics::gauge("raft_last_log_index", s.last_log_index as i64),
        // Raft's own `commit_index` view (fed from consensus).
        ring_metrics::gauge("raft_commit_index", s.commit_index as i64),
        ring_metrics::gauge("raft_role", s.role as i64),
        ring_metrics::gauge("raft_current_term", s.current_term as i64),
        ring_metrics::counter("raft_proposals_received", s.proposals_received as i64),
        ring_metrics::counter("raft_entries_appended", s.entries_appended as i64),
        ring_metrics::counter("raft_elections_started", s.elections_started as i64),
        ring_metrics::counter(
            "raft_proposals_dropped_frozen",
            s.proposals_dropped_frozen as i64,
        ),
        ring_metrics::counter(
            "raft_proposals_dropped_strict",
            s.proposals_dropped_strict as i64,
        ),
        ring_metrics::gauge("raft_frozen_flag", s.frozen as i64),
        ring_metrics::gauge("raft_strict_fallback_flag", s.strict_fallback as i64),
        // Proposal-batch flushes deferred because `wal.entries` (out_log) had
        // no write space — the durability-backpressure signal. Non-zero means
        // raft held the log at WAL durability rather than over-producing;
        // sustained growth = WAL-bound plateau.
        ring_metrics::counter("raft_flushes_deferred", s.flushes_deferred as i64),
        // Uncommitted-inflight window (`last_log_index - commit_index`).
        // Sitting at `MAX_UNCOMMITTED_INFLIGHT` means the leader is holding
        // intake to keep the log from running past quorum-durable commit.
        ring_metrics::gauge(
            "raft_uncommitted_inflight",
            s.last_log_index.saturating_sub(s.commit_index) as i64,
        ),
        // 1 while raft is holding proposal intake awaiting the WAL's
        // replay-complete high-water (recovery boot), else 0. Diagnostic.
        ring_metrics::gauge("raft_awaiting_replay", s.awaiting_replay as i64),
        // The WAL replay high-water raft last RESUMED at via
        // MSG_WAL_REPLAY_COMPLETE (0 if none received). Diagnostic.
        ring_metrics::gauge("raft_replay_hw", s.replay_hw_received as i64),
        // Log index raft loaded from its metadata slots at boot (0 = fresh).
        ring_metrics::gauge("raft_meta_hint", s.meta_hint_loaded as i64),
        // Raft §5.3 conflict-repair truncations driven (divergent suffix
        // discarded). Steady-state replication should hold this at 0; non-zero
        // marks log divergence + repair (e.g. post-failover).
        ring_metrics::counter("raft_log_truncations", s.log_truncations as i64),
        // WAL continuity rejections repaired — times raft rolled its tip back
        // to the index the WAL actually holds (`MSG_WAL_REJECT`). Steady state
        // is 0. Non-zero means raft's log had claimed entries the WAL never
        // persisted; sustained growth means something upstream is repeatedly
        // desynchronising the two.
        ring_metrics::counter("raft_wal_resyncs", s.wal_resyncs as i64),
        // Appends held because the log was already `MAX_WAL_UNACKED` ahead of
        // the local durable index. Non-zero = the WAL is the bottleneck and
        // durability backpressure is engaging (healthy under load); it is what
        // keeps the log from diverging from the WAL.
        ring_metrics::counter("raft_wal_unacked_holds", s.wal_unacked_holds as i64),
        // AppendEntries refused because the carried `entry_index` was not
        // `last_log_index + 1` even though `prev_log_*` matched — i.e. the
        // leader shipped a mis-sequenced entry. Refusing turns what would have
        // been an unrepairable WAL hole into ordinary Raft log repair.
        ring_metrics::counter("raft_ae_noncontiguous", s.ae_noncontiguous as i64),
        // 1 while raft is in its repairing posture (replay lost entries; no
        // votes, no campaigns, no reads), else 0.
        ring_metrics::gauge("raft_repairing", s.repairing as i64),
        // The replica this node takes for leader, -1 while unknown.
        ring_metrics::gauge("raft_leader_id", i64::from(s.leader_id)),
        // Voters in the current configuration (the old set, during a joint
        // change).
        ring_metrics::gauge("raft_voters", i64::from(s.current_voters.0.count_ones())),
        // Learners in the current configuration.
        ring_metrics::gauge("raft_learners", i64::from(s.learners.0.count_ones())),
        // The voters as a bitmask of replica ids.
        ring_metrics::gauge("raft_voter_set", i64::from(s.current_voters.0)),
        // The learners as a bitmask of replica ids.
        ring_metrics::gauge("raft_learner_set", i64::from(s.learners.0)),
        // During a joint change, the voters being moved to, as a bitmask of
        // replica ids; 0 otherwise.
        ring_metrics::gauge("raft_joint_set", i64::from(joint_set(s))),
        // Entries recovery found missing below the persisted durable mark
        // (`durable_hint - replay_high_water`, 0 when replay skipped segments
        // it could not count). Stays at the boot value.
        ring_metrics::gauge("raft_replay_lost_entries", s.replay_lost_entries as i64),
        // Tagged proposals refused `NOT_LEADER` because a role change
        // discarded the batch holding them before it was appended.
        ring_metrics::counter("raft_batch_refusals", s.batch_refusals_sent as i64),
        // Tagged proposals read off their channel and refused whose refusal
        // found `proposal_assigned` full — the one case consensus leaves a
        // tagged proposal unanswered. Should stay 0.
        ring_metrics::counter("raft_proposals_unanswered", s.proposals_unanswered as i64),
        // AppendEntries answered without a verdict because the follower's tail
        // ring held no term for the index the leader named. The follower keeps
        // its log and reports its tip; the leader's next append past that tip
        // resolves it. Steady state 0; a climbing value on a node that just
        // restarted means its WAL replay acks are not reaching raft.
        ring_metrics::counter("raft_ae_unverified", s.ae_unverified as i64),
        // Hard Raft metadata persist failures (term/vote/durable hint could
        // not be written). Steady state 0. Non-zero means the node's stable
        // term/vote store is broken: vote grants and election starts are being
        // withheld (they gate on the persist), so the node follows and serves
        // but cannot move elections. Transient FS-initialising outcomes are
        // not counted.
        ring_metrics::counter("raft_meta_write_errors", s.meta_write_errors as i64),
        // The provider's name-publication disposition for the
        // election-metadata slots. `0` = not probed, `1` = `caps::FSYNC_NAME`
        // advertised and each slot's name is fenced when it is created, `2` =
        // absent.
        ring_metrics::gauge("raft_name_fence", i64::from(s.name_fence_probe)),
        // Metadata slot names published without a name fence because the
        // provider does not advertise `caps::FSYNC_NAME`. In the strict
        // posture this is always 0 — the publication is refused instead, so a
        // non-zero value is the auto posture reporting what it could not
        // fence.
        ring_metrics::counter("raft_name_unfenced", s.name_unfenced as i64),
        // AppendEntries held (`busy`) because a conflict-repair truncation was
        // still unacknowledged by the WAL. Non-zero means log repair is
        // waiting on durability, which is the fail-closed behaviour; sustained
        // growth means the WAL cannot complete the truncation and this node is
        // stuck out of the repair path.
        ring_metrics::counter("raft_truncate_holds", s.truncate_holds as i64),
        // Truncation requests the WAL refused as not durable. Steady state 0.
        // Non-zero means the new log tail could not be persisted; the old tip
        // is retained and the request is re-sent.
        ring_metrics::counter("raft_truncate_nacks", s.truncate_nacks as i64),
        // The cluster epoch this replica takes part in: 0, and one more for
        // each forced reconfiguration.
        ring_metrics::gauge("raft_cluster_epoch", i64::from(s.cluster_epoch)),
        // Raft frames refused for carrying another cluster epoch. Rising after
        // a forced reconfiguration means a replica it left behind is still
        // running.
        ring_metrics::counter("raft_epoch_refused", i64::from(s.epoch_refused)),
        // Local snapshots the log was not trimmed for, because a state
        // machine is fed from it and the snapshot carries none of its state.
        // Rising means the log only grows: wire the app snapshot ports.
        ring_metrics::counter("raft_trims_refused", i64::from(s.trims_refused)),
        // Times this node left office because no quorum answered it for an
        // election timeout. Rising means its links to the other voters fail.
        ring_metrics::counter("raft_quorum_losses", i64::from(s.quorum_losses)),
        // Tagged proposals refused because the partition had stopped taking
        // them and was holding up the channel it shares with others.
        ring_metrics::counter("raft_proposals_stalled", i64::from(s.proposals_stalled)),
        // Untagged proposals dropped because the partition had stopped taking
        // them: no leader, or none that can append. They have no answer, so
        // this is the record of the loss.
        ring_metrics::counter(
            "raft_proposals_dropped_stalled",
            i64::from(s.proposals_dropped_stalled),
        ),
        // Untagged proposals lost between a follower and its leader: the link
        // refused the relay, or the node it reached could not append it.
        ring_metrics::counter("raft_forwards_dropped", i64::from(s.forwards_dropped)),
    ]
}
