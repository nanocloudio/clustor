// Host-side tables, so in no PIC module: the names of what `/metrics`
// carries as numbers.

use crate::wire::{self, hist, metric_ids};

/// Every reading the `/metrics` export and `MSG_METRIC_SAMPLE` carry, by
/// source: `(module_id, metric_id, name)`, the name the `metric_ids`
/// constant's. `REPL_FOLLOWER_LAG` is the first of one id per replica.
/// `tests/metric_names.rs` holds the table to `wire.rs`.
///
/// `SDIR_*` and `FRONT_*` are not here: their modules report them on the
/// telemetry ring only, under no source id.
macro_rules! names {
    ($($source:ident: $($id:ident),+ $(,)?;)+) => {
        pub const METRIC_NAMES: &[(u8, u16, &str)] = &[
            $($((wire::$source, metric_ids::$id, stringify!($id)),)+)+
        ];
    };
}

names! {
    SOURCE_ID_RAFT:
        RAFT_ROLE,
        RAFT_CURRENT_TERM,
        RAFT_PROPOSALS_RECEIVED,
        RAFT_ENTRIES_APPENDED,
        RAFT_ELECTIONS_STARTED,
        RAFT_PROPOSALS_DROPPED_FROZEN,
        RAFT_PROPOSALS_DROPPED_STRICT,
        RAFT_FROZEN_FLAG,
        RAFT_STRICT_FALLBACK_FLAG,
        RAFT_FLUSHES_DEFERRED,
        RAFT_UNCOMMITTED_INFLIGHT,
        RAFT_LAST_LOG_INDEX,
        RAFT_COMMIT_INDEX,
        RAFT_AWAITING_REPLAY,
        RAFT_REPLAY_HW,
        RAFT_META_HINT,
        RAFT_LOG_TRUNCATIONS,
        RAFT_READY,
        RAFT_WAL_RESYNCS,
        RAFT_WAL_UNACKED_HOLDS,
        RAFT_AE_NONCONTIGUOUS,
        RAFT_META_WRITE_ERRORS,
        RAFT_TRUNCATE_HOLDS,
        RAFT_TRUNCATE_NACKS,
        RAFT_NAME_FENCE,
        RAFT_NAME_UNFENCED,
        RAFT_AE_UNVERIFIED,
        RAFT_HOLD_REASON,
        RAFT_REPAIRING,
        RAFT_REPLAY_LOST_ENTRIES,
        RAFT_BATCH_REFUSALS,
        RAFT_PROPOSALS_UNANSWERED,
        RAFT_LEADER_ID,
        RAFT_VOTERS,
        RAFT_LEARNERS,
        RAFT_VOTER_SET,
        RAFT_LEARNER_SET,
        RAFT_JOINT_SET,
        RAFT_CLUSTER_EPOCH,
        RAFT_EPOCH_REFUSED,
    ;
    SOURCE_ID_WAL:
        WAL_ENTRIES_WRITTEN,
        WAL_BYTES_WRITTEN,
        WAL_SEGMENT_SEQ,
        WAL_PENDING_DEPTH,
        WAL_OPEN_RC,
        WAL_STEPS,
        WAL_REPLAY_HW,
        WAL_REPLAYED,
        WAL_REPLAY_FSIZE,
        WAL_ENTRYREQ_SERVED,
        WAL_ENTRYREQ_NOTFOUND,
        WAL_WRITE_ERRORS,
        WAL_CHECKSUM_FAILURES,
        WAL_TRUNCATIONS,
        WAL_INPUT_BUDGET_BYTES,
        WAL_PUMP_RECORDS,
        WAL_CONTINUITY_ERRORS,
        WAL_STASHED_HOLDS,
        WAL_CURRENT_INDEX,
        WAL_FAULT_EXPECTED,
        WAL_FAULT_GOT,
        WAL_TRUNCATE_FAILURES,
        WAL_SEGMENT_MODE,
        WAL_PREALLOCATE_FAILURES,
        WAL_PREALLOCATE_ERRNO,
        WAL_NAME_FENCE,
        WAL_NAME_UNFENCED,
        WAL_COMPACT_FLOORED,
        WAL_NO_SPACE,
        WAL_RESERVE_PRESENT,
        WAL_RESERVE_BYTES,
        WAL_RESERVE_RELEASES,
        WAL_FLOOR_SLOTS_USED,
        WAL_FLOOR_OVERFLOW,
        WAL_COMPACT_FLOOR,
        WAL_REFETCH_HEADROOM,
    ;
    SOURCE_ID_REPLICATOR:
        REPL_RPCS_SENT,
        REPL_ACKS_RECEIVED,
        REPL_NACKS_RECEIVED,
        REPL_CATCHUP_SENT,
        REPL_INFLIGHT_DEPTH,
        REPL_BACKPRESSURE,
        REPL_TIP_UNRESOLVED,
        REPL_SNAPSHOT_DROPPED,
        REPL_EPOCH_REFUSED,
        REPL_FOLLOWER_LAG,
    ;
    SOURCE_ID_COMMIT:
        COMMIT_INDEX,
        COMMIT_ADVANCES,
        COMMIT_DURABLE_INDEX,
    ;
    SOURCE_ID_APPLY:
        APPLY_ENTRIES_APPLIED,
        APPLY_DEDUP_DROPS,
        APPLY_QUEUE_DEPTH,
        APPLY_REFETCHED,
        APPLY_CAUGHT_UP,
        APPLY_ENTRIES_EVICTED,
        APPLY_READS_EVICTED,
        APPLY_DELIVERY_STALLS,
        APPLY_INDEX,
    ;
    SOURCE_ID_SNAPSHOT:
        SNAP_SNAPSHOTS_TAKEN,
        SNAP_CHUNKS_IMPORTED,
        SNAP_TRIGGERS_DEFERRED,
        SNAP_BYTES_WRITTEN,
        SNAP_INSTALL_FAILURES,
        SNAP_APP_BODIES_RECEIVED,
        SNAP_APP_CAPTURES_TIMED_OUT,
        SNAP_NAME_FENCE,
        SNAP_NAME_UNFENCED,
        SNAP_PTR_REFUSED,
        SNAP_LAST_BYTES,
    ;
    SOURCE_ID_HTTP:
        HTTP_CORRELATIONS_INFLIGHT,
        HTTP_INDICES_INFLIGHT,
        HTTP_INFLIGHT_HIGH_WATER,
        HTTP_PROPOSAL_TIMEOUTS,
        HTTP_COMMIT_TIMEOUTS,
        HTTP_ASSIGNMENTS_UNMATCHED,
        HTTP_ASSIGNMENTS_NO_SLOT,
        HTTP_APPLIES_UNMATCHED,
        HTTP_REJECTIONS,
        HTTP_QUEUE_UNAVAILABLE,
        HTTP_COMMITTED,
        HTTP_REQUESTS,
        HTTP_REQUESTS_404,
        HTTP_RESPONSES_DROPPED,
        HTTP_ADMIN_DROPPED,
    ;
    SOURCE_ID_THROTTLE:
        THROTTLE_ADMITTED,
        THROTTLE_REJECTED,
    ;
    SOURCE_ID_SURFACE:
        SURFACE_RESPONSES_DROPPED,
        SURFACE_CLIENT_REPLIES_DISCARDED,
    ;
    SOURCE_ID_FLOW:
        FLOW_ENTRY_CREDITS,
        FLOW_BYTE_CREDITS,
        FLOW_LAG,
    ;
    SOURCE_ID_PEER_ROUTER:
        PEER_CONNECTIONS_OPEN,
        PEER_BYTES_IN,
        PEER_BYTES_OUT,
        PEER_FRAMES_DROPPED,
        PEER_TX_REFUSED,
        PEER_CLIENT_REFUSED,
        PEER_SURFACE_REFUSED,
    ;
    SOURCE_ID_TELEMETRY:
        TELE_MESSAGES_INGESTED,
        TELE_TYPED_SAMPLES,
        TELE_METRIC_SLOTS_USED,
        TELE_METRICS_EVICTED,
        TELE_RECORDS_DROPPED,
    ;
    SOURCE_ID_NVME_BENCH:
        NVBENCH_PHASE,
        NVBENCH_BYTES_WRITTEN,
        NVBENCH_SEQ_KBPS,
        NVBENCH_RAND_KBPS,
        NVBENCH_FSYNCS,
        NVBENCH_STEPS,
        NVBENCH_OPEN_RC,
        NVBENCH_OPEN_RETRIES,
        NVBENCH_VERIFY_FAIL,
        NVBENCH_IO_ERRORS,
        NVBENCH_IO_MODE,
        NVBENCH_FENCES_SUBMITTED,
        NVBENCH_FENCES_DONE,
        NVBENCH_FENCES_OUTSTANDING,
        NVBENCH_WRITE_AGAIN,
        NVBENCH_FENCE_AGAIN,
    ;
    SOURCE_ID_CONSENSUS_BENCH:
        CBENCH_PHASE,
        CBENCH_PROPOSALS_SENT,
        CBENCH_BLOCKED,
    ;
    SOURCE_ID_TIMING:
        TIMING_LOGICAL_TIME_MS,
        TIMING_LOGICAL_LAG_MS,
        TIMING_ADVANCE_TOTAL,
        TIMING_DRAIN_TOTAL,
        TIMING_DEADLINES_ACTIVE,
        TIMING_DUE_DEPTH,
        TIMING_FIRED_TOTAL,
        TIMING_NOOP_TOTAL,
        TIMING_PAUSE_REASON,
    ;
}

/// Every source id and the component it names.
pub const SOURCE_NAMES: &[(u8, &str)] = &[
    (wire::SOURCE_ID_RAFT, "raft"),
    (wire::SOURCE_ID_WAL, "wal"),
    (wire::SOURCE_ID_REPLICATOR, "replicator"),
    (wire::SOURCE_ID_COMMIT, "commit"),
    (wire::SOURCE_ID_LEDGER, "ledger"),
    (wire::SOURCE_ID_APPLY, "apply"),
    (wire::SOURCE_ID_SNAPSHOT, "snapshot"),
    (wire::SOURCE_ID_PROOF_CACHE, "proof_cache"),
    (wire::SOURCE_ID_READ_GATE, "read_gate"),
    (wire::SOURCE_ID_THROTTLE, "throttle"),
    (wire::SOURCE_ID_FLOW, "flow"),
    (wire::SOURCE_ID_CODEC, "codec"),
    (wire::SOURCE_ID_SURFACE, "surface"),
    (wire::SOURCE_ID_PEER_ROUTER, "peer_router"),
    (wire::SOURCE_ID_PARTITION_ROUTER, "partition_router"),
    (wire::SOURCE_ID_PLACEMENT, "placement"),
    (wire::SOURCE_ID_ADMIN, "admin"),
    (wire::SOURCE_ID_RBAC, "rbac"),
    (wire::SOURCE_ID_KEYS, "keys"),
    (wire::SOURCE_ID_CP, "cp"),
    (wire::SOURCE_ID_TELEMETRY, "telemetry"),
    (wire::SOURCE_ID_NVME_BENCH, "nvme_bench"),
    (wire::SOURCE_ID_CONSENSUS_BENCH, "consensus_bench"),
    (wire::SOURCE_ID_HTTP, "http"),
    (wire::SOURCE_ID_TIMING, "timing"),
];

/// The component `module_id` names.
#[must_use]
pub fn source_name(module_id: u8) -> Option<&'static str> {
    SOURCE_NAMES
        .iter()
        .find(|(id, _)| *id == module_id)
        .map(|(_, name)| *name)
}

/// What one exported record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The `metric_ids` constant, or the histogram's name.
    pub name: &'static str,
    /// The replica a per-replica gauge is about, or the histogram bucket.
    pub index: Option<u16>,
}

/// Histograms a source reports at `hist::HIST_BASE`: one each, with its
/// bucket count.
const HISTOGRAMS: &[(u8, &str, usize)] = &[
    (
        wire::SOURCE_ID_WAL,
        "FSYNC_LATENCY_US",
        hist::FSYNC_LATENCY_US.len() + 1,
    ),
    (
        wire::SOURCE_ID_RAFT,
        "COMMIT_LATENCY_US",
        hist::COMMIT_LATENCY_US.len() + 1,
    ),
    (
        wire::SOURCE_ID_APPLY,
        "APPLY_BATCH_US",
        hist::APPLY_BATCH_US.len() + 1,
    ),
    (
        wire::SOURCE_ID_SNAPSHOT,
        "SNAPSHOT_MS",
        hist::SNAPSHOT_MS.len() + 1,
    ),
    (
        wire::SOURCE_ID_NVME_BENCH,
        "FSYNC_LATENCY_US",
        hist::FSYNC_LATENCY_US.len() + 1,
    ),
    (wire::SOURCE_ID_TELEMETRY, "KERNEL_STEP_US", STEP_BUCKETS),
];
const STEP_BUCKETS: usize = hist::COMP_STEP_US.len() + 1;

/// Bucket `metric_id` names of a histogram at `base`, if it names one.
fn bucket(metric_id: u16, base: u16, buckets: usize) -> Option<u16> {
    metric_id
        .checked_sub(base)
        .filter(|i| usize::from(*i) < buckets)
}

/// Name a record of the export: `None` for one this table does not know.
#[must_use]
pub fn reading(module_id: u8, metric_id: u16) -> Option<Reading> {
    let lag = metric_ids::REPL_FOLLOWER_LAG;
    if module_id == wire::SOURCE_ID_REPLICATOR {
        if let Some(replica) = bucket(metric_id, lag, crate::types::MAX_NODES) {
            return Some(Reading {
                name: "REPL_FOLLOWER_LAG",
                index: Some(replica),
            });
        }
    }
    if let Some((_, _, name)) = METRIC_NAMES
        .iter()
        .find(|(source, id, _)| (*source, *id) == (module_id, metric_id))
    {
        return Some(Reading { name, index: None });
    }
    if let Some(b) = bucket(metric_id, hist::COMP_STEP_BASE, STEP_BUCKETS) {
        return Some(Reading {
            name: "STEP_US",
            index: Some(b),
        });
    }
    if module_id == wire::SOURCE_ID_TELEMETRY {
        // `partition_id` is the scheduler's module index.
        if let Some(b) = bucket(metric_id, hist::STEP_PERMOD_BASE, STEP_BUCKETS) {
            return Some(Reading {
                name: "KERNEL_MODULE_STEP_US",
                index: Some(b),
            });
        }
    }
    let (_, name, buckets) = HISTOGRAMS.iter().find(|(id, _, _)| *id == module_id)?;
    bucket(metric_id, hist::HIST_BASE, *buckets).map(|b| Reading {
        name,
        index: Some(b),
    })
}
