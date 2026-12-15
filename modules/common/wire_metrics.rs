//! Metric ids, histogram ladders and the records that carry readings.

use super::*;

/// Per-module metric ids. Each module owns a small private space
/// (0x00..0xFF). Documented next to the module's metric emission.
pub mod metric_ids {
    // consensus — raft component (source_id = 0x01)
    pub const RAFT_ROLE: u16 = 0x0001;
    pub const RAFT_CURRENT_TERM: u16 = 0x0002;
    pub const RAFT_PROPOSALS_RECEIVED: u16 = 0x0003;
    pub const RAFT_ENTRIES_APPENDED: u16 = 0x0004;
    pub const RAFT_ELECTIONS_STARTED: u16 = 0x0005;
    pub const RAFT_PROPOSALS_DROPPED_FROZEN: u16 = 0x0006;
    pub const RAFT_PROPOSALS_DROPPED_STRICT: u16 = 0x0007;
    pub const RAFT_FROZEN_FLAG: u16 = 0x0008;
    pub const RAFT_STRICT_FALLBACK_FLAG: u16 = 0x0009;
    /// Counter: proposal-batch flushes deferred because `wal.entries`
    /// (out_log) had no write space — the durability-backpressure signal.
    /// Non-zero means raft held the log at WAL durability rather than
    /// over-producing; sustained growth = WAL-bound plateau.
    pub const RAFT_FLUSHES_DEFERRED: u16 = 0x000A;
    /// Gauge: uncommitted-inflight window (`last_log_index - commit_index`).
    /// Sitting at `MAX_UNCOMMITTED_INFLIGHT` means the leader is holding
    /// intake to keep the log from running past quorum-durable commit.
    pub const RAFT_UNCOMMITTED_INFLIGHT: u16 = 0x000B;
    /// Gauge: raft's `last_log_index` (highest appended index). After a
    /// crash-recovery boot this reflects whether raft RESUMED its index from
    /// the persisted metadata (high) or restarted fresh (low) — the L4
    /// recovery-coherence diagnostic.
    pub const RAFT_LAST_LOG_INDEX: u16 = 0x000C;
    /// Gauge: raft's own `commit_index` view (fed from consensus).
    pub const RAFT_COMMIT_INDEX: u16 = 0x000D;
    /// Gauge: 1 while raft is holding proposal intake awaiting the WAL's
    /// replay-complete high-water (recovery boot), else 0. Diagnostic.
    pub const RAFT_AWAITING_REPLAY: u16 = 0x000E;
    /// Gauge: the WAL replay high-water raft last RESUMED at via
    /// MSG_WAL_REPLAY_COMPLETE (0 if none received). Diagnostic.
    pub const RAFT_REPLAY_HW: u16 = 0x000F;
    /// Gauge: log index raft loaded from its metadata slots at boot
    /// (0 = fresh).
    pub const RAFT_META_HINT: u16 = 0x0010;
    /// Counter: Raft §5.3 conflict-repair truncations driven (divergent
    /// suffix discarded). Steady-state replication should hold this at 0;
    /// non-zero marks log divergence + repair (e.g. post-failover).
    pub const RAFT_LOG_TRUNCATIONS: u16 = 0x0011;
    /// Gauge (readiness sub-signal): 1 once boot replay is complete,
    /// metadata is loaded, no truncation is outstanding (a node holding
    /// one refuses every AppendEntries, so it is not carrying
    /// replication), and consensus is established (we are leader, or we
    /// know the leader). Consumed by operations to drive a real
    /// `/readyz` instead of a fixed boot timer. 0 until all four hold.
    pub const RAFT_READY: u16 = 0x0012;
    /// Counter: WAL continuity rejections repaired — times raft rolled its
    /// tip back to the index the WAL actually holds (`MSG_WAL_REJECT`).
    /// Steady state is 0. Non-zero means raft's log had claimed entries the
    /// WAL never persisted; sustained growth means something upstream is
    /// repeatedly desynchronising the two.
    pub const RAFT_WAL_RESYNCS: u16 = 0x0013;
    /// Counter: appends held because the log was already `MAX_WAL_UNACKED`
    /// ahead of the local durable index. Non-zero = the WAL is the
    /// bottleneck and durability backpressure is engaging (healthy under
    /// load); it is what keeps the log from diverging from the WAL.
    pub const RAFT_WAL_UNACKED_HOLDS: u16 = 0x0014;
    /// Counter: AppendEntries refused because the carried `entry_index` was
    /// not `last_log_index + 1` even though `prev_log_*` matched — i.e. the
    /// leader shipped a mis-sequenced entry. Refusing turns what would have
    /// been an unrepairable WAL hole into ordinary Raft log repair.
    pub const RAFT_AE_NONCONTIGUOUS: u16 = 0x0015;
    /// Counter: hard Raft metadata persist failures (term/vote/durable
    /// hint could not be written). Steady state 0. Non-zero means the
    /// node's stable term/vote store is broken: vote grants and
    /// election starts are being withheld (they gate on the persist),
    /// so the node follows and serves but cannot move elections.
    /// Transient FS-initialising outcomes are not counted.
    pub const RAFT_META_WRITE_ERRORS: u16 = 0x0016;
    /// Counter: AppendEntries held (`busy`) because a conflict-repair
    /// truncation was still unacknowledged by the WAL. Non-zero means
    /// log repair is waiting on durability, which is the fail-closed
    /// behaviour; sustained growth means the WAL cannot complete the
    /// truncation and this node is stuck out of the repair path.
    pub const RAFT_TRUNCATE_HOLDS: u16 = 0x0017;
    /// Counter: truncation requests the WAL refused as not durable.
    /// Steady state 0. Non-zero means the new log tail could not be
    /// persisted; the old tip is retained and the request is re-sent.
    pub const RAFT_TRUNCATE_NACKS: u16 = 0x0018;
    /// Gauge: the provider's name-publication disposition for the
    /// election-metadata slots. `0` = not probed, `1` =
    /// `caps::FSYNC_NAME` advertised and each slot's name is fenced
    /// when it is created, `2` = absent.
    pub const RAFT_NAME_FENCE: u16 = 0x0019;
    /// Counter: metadata slot names published without a name fence
    /// because the provider does not advertise `caps::FSYNC_NAME`. In
    /// the strict posture this is always 0 — the publication is
    /// refused instead, so a non-zero value is the auto posture
    /// reporting what it could not fence.
    pub const RAFT_NAME_UNFENCED: u16 = 0x001A;
    /// Counter: AppendEntries answered without a verdict because the
    /// follower's tail ring held no term for the index the leader named.
    /// The follower keeps its log and reports its tip; the leader's next
    /// append past that tip resolves it. Steady state 0; a climbing value
    /// on a node that just restarted means its WAL replay acks are not
    /// reaching raft.
    pub const RAFT_AE_UNVERIFIED: u16 = 0x001B;
    /// Gauge: why raft holds this node not ready (`RAFT_HOLD_*`), 0 when
    /// it does not. Served in `GET /why`.
    pub const RAFT_HOLD_REASON: u16 = 0x001C;
    /// Gauge: 1 while raft is in its repairing posture (replay lost
    /// entries; no votes, no campaigns, no reads), else 0.
    pub const RAFT_REPAIRING: u16 = 0x001D;
    /// Gauge: entries recovery found missing below the persisted durable
    /// mark (`durable_hint - replay_high_water`, 0 when replay skipped
    /// segments it could not count). Stays at the boot value.
    pub const RAFT_REPLAY_LOST_ENTRIES: u16 = 0x001E;
    /// Counter: tagged proposals refused `NOT_LEADER` because a role change
    /// discarded the batch holding them before it was appended.
    pub const RAFT_BATCH_REFUSALS: u16 = 0x001F;
    /// Counter: tagged proposals read off their channel and refused whose
    /// refusal found `proposal_assigned` full — the one case consensus
    /// leaves a tagged proposal unanswered. Should stay 0.
    pub const RAFT_PROPOSALS_UNANSWERED: u16 = 0x0020;
    /// Gauge: the replica this node takes for leader, -1 while unknown.
    pub const RAFT_LEADER_ID: u16 = 0x0021;
    /// Gauge: voters in the current configuration (the old set, during a
    /// joint change).
    pub const RAFT_VOTERS: u16 = 0x0022;
    /// Gauge: learners in the current configuration.
    pub const RAFT_LEARNERS: u16 = 0x0023;
    /// Gauge: the voters as a bitmask of replica ids.
    pub const RAFT_VOTER_SET: u16 = 0x0024;
    /// Gauge: the learners as a bitmask of replica ids.
    pub const RAFT_LEARNER_SET: u16 = 0x0025;
    /// Gauge: during a joint change, the voters being moved to, as a
    /// bitmask of replica ids; 0 otherwise.
    pub const RAFT_JOINT_SET: u16 = 0x0026;
    /// Gauge: the cluster epoch this replica takes part in: 0, and one
    /// more for each forced reconfiguration.
    pub const RAFT_CLUSTER_EPOCH: u16 = 0x0027;
    /// Counter: Raft frames refused for carrying another cluster epoch.
    /// Rising after a forced reconfiguration means a replica it left
    /// behind is still running.
    pub const RAFT_EPOCH_REFUSED: u16 = 0x0028;

    // wal (module_id = 0x02)
    pub const WAL_ENTRIES_WRITTEN: u16 = 0x0001;
    pub const WAL_BYTES_WRITTEN: u16 = 0x0002;
    pub const WAL_SEGMENT_SEQ: u16 = 0x0003;
    /// UpDownCounter: entries written but not yet group-fsynced.
    pub const WAL_PENDING_DEPTH: u16 = 0x0004;
    /// Gauge: last FS_OPEN_CREATE return (>=0 = disk file, <0 = answer;
    /// in-memory fallback diagnostic).
    pub const WAL_OPEN_RC: u16 = 0x0005;
    /// Counter: module_step invocations (frozen = not being stepped).
    pub const WAL_STEPS: u16 = 0x0006;
    /// Gauge: high-water (current_index) the WAL handed raft in
    /// MSG_WAL_REPLAY_COMPLETE (0 until emitted). Diagnostic.
    pub const WAL_REPLAY_HW: u16 = 0x0007;
    /// Counter: entries re-emitted during boot replay. Diagnostic — lets a
    /// scraper tell replayed entries apart from fresh appends in
    /// `entries_written`.
    pub const WAL_REPLAYED: u16 = 0x0008;
    /// Gauge: FS_STAT size (bytes) of the FIRST segment opened during replay.
    /// Diagnostic — distinguishes a physically-truncated on-disk segment from
    /// a read-back that stops at a cluster boundary.
    pub const WAL_REPLAY_FSIZE: u16 = 0x0009;
    /// Counter: entry-request lookups that hit (served a body). Diagnostic.
    pub const WAL_ENTRYREQ_SERVED: u16 = 0x000A;
    /// Counter: entry-request lookups that returned NOT_FOUND (below ring /
    /// disk read failed). Diagnostic for the apply-refetch stall.
    pub const WAL_ENTRYREQ_NOTFOUND: u16 = 0x000B;
    /// Counter: durable-write failures (FS_WRITE short/error, FS_FSYNC error,
    /// or segment open failure). Non-zero means entries went un-acked rather
    /// than being falsely reported durable.
    pub const WAL_WRITE_ERRORS: u16 = 0x000C;
    /// Counter: WAL replay entries rejected because the stored CRC32C did not
    /// match the recomputed payload checksum (torn / corrupt entry). A torn
    /// tail stops replay at that point rather than replaying garbage.
    pub const WAL_CHECKSUM_FAILURES: u16 = 0x000D;
    /// Counter: WAL log-suffix truncations applied (Raft §5.3 conflict
    /// repair discarded a divergent uncommitted tail).
    pub const WAL_TRUNCATIONS: u16 = 0x000E;
    /// Gauge: live byte grant resolved from the classed WAL input edge.
    pub const WAL_INPUT_BUDGET_BYTES: u16 = 0x000F;
    /// Gauge: records persisted by the most recent non-empty input pump.
    pub const WAL_PUMP_RECORDS: u16 = 0x0010;
    /// Counter: non-contiguous append indices observed at the WAL input.
    pub const WAL_CONTINUITY_ERRORS: u16 = 0x0011;
    /// Counter: records consumed from the input channel that could not be
    /// staged this step and were STASHED for re-drive rather than dropped.
    /// Non-zero is healthy backpressure at the WAL; it is what keeps the
    /// index sequence contiguous. (Dropping them was the cause of the
    /// continuity faults this counter now prevents.)
    pub const WAL_STASHED_HOLDS: u16 = 0x0012;
    /// Gauge: the WAL's own `current_index` — the value continuity is
    /// compared against. Distinct from `entries_written` (a count, which
    /// diverges from the index across replay/ephemeral paths).
    pub const WAL_CURRENT_INDEX: u16 = 0x0013;
    /// Gauge: index the WAL expected / actually got at the first continuity
    /// break. The pair IS the diagnosis.
    pub const WAL_FAULT_EXPECTED: u16 = 0x0014;
    pub const WAL_FAULT_GOT: u16 = 0x0015;
    /// Counter: truncation requests refused because the new tail could
    /// not be made durable. Nothing was published for these: the
    /// high-water is unchanged and the requester keeps its old tip.
    pub const WAL_TRUNCATE_FAILURES: u16 = 0x0016;
    /// Gauge: how the current segment file is being written.
    /// `0` = dynamically grown because fixed segments were not
    /// requested, `1` = protected fixed-capacity operation
    /// (`PREALLOCATE` active), `2` = compatibility fallback — fixed
    /// segments were requested but the provider has no `PREALLOCATE`,
    /// so the segment grows dynamically. `2` is the only value where
    /// the configured mode and the achieved mode differ.
    pub const WAL_SEGMENT_MODE: u16 = 0x0017;
    /// Counter: segment admissions refused because `PREALLOCATE`
    /// reported an allocation or device failure rather than a missing
    /// opcode. A full disk or a failing device never becomes a
    /// different segment mode; the segment stays unopened and entries
    /// go un-acked.
    pub const WAL_PREALLOCATE_FAILURES: u16 = 0x0018;
    /// Gauge: the answer of the most recent `PREALLOCATE` refusal
    /// (negative), or `0` when preallocation has never been refused.
    /// Pairs with `WAL_SEGMENT_MODE` to say WHY a node is not in
    /// protected fixed-segment operation.
    pub const WAL_PREALLOCATE_ERRNO: u16 = 0x0019;
    /// Gauge: the provider's name-publication disposition. `0` = not
    /// probed yet, `1` = `caps::FSYNC_NAME` advertised and every
    /// segment name is fenced, `2` = absent.
    pub const WAL_NAME_FENCE: u16 = 0x001A;
    /// Counter: segment names created or retired without a name fence
    /// because the provider does not advertise `caps::FSYNC_NAME`. In
    /// the strict posture this is always 0 — the publication is
    /// refused instead.
    pub const WAL_NAME_UNFENCED: u16 = 0x001B;
    /// Counter: compactions whose trim point a retention floor (an
    /// application's window, or the slowest voter's match) pulled
    /// below the snapshot index. Rising means the floor, not the
    /// snapshot cadence, bounds disk.
    pub const WAL_COMPACT_FLOORED: u16 = 0x001C;
    /// Gauge: 1 while the WAL is out of disk space (a write or a segment
    /// preallocation answered `NO_SPACE`), else 0.
    pub const WAL_NO_SPACE: u16 = 0x001D;
    /// Gauge: 1 while the disk reserve file is in place, else 0.
    pub const WAL_RESERVE_PRESENT: u16 = 0x001E;
    /// Gauge: size in bytes of the reserve in place (0 when absent).
    pub const WAL_RESERVE_BYTES: u16 = 0x001F;
    /// Counter: reserve releases (each one a disk-full recovery).
    pub const WAL_RESERVE_RELEASES: u16 = 0x0020;
    /// Gauge: retention-floor table slots holding a floor.
    pub const WAL_FLOOR_SLOTS_USED: u16 = 0x0021;
    /// Gauge: 1 while the retention-floor table has overflowed (compaction
    /// retires nothing until it settles), else 0.
    pub const WAL_FLOOR_OVERFLOW: u16 = 0x0022;
    /// Gauge: the compaction floor. Entries below it are gone, so a
    /// follower whose next entry is below it needs an install. A
    /// follower's retention headroom is its position less this.
    pub const WAL_COMPACT_FLOOR: u16 = 0x0023;
    /// Gauge: how close refetches came to the oldest entry this log holds,
    /// over the last metrics interval: 1 is the oldest itself, 0 an entry
    /// already gone (its reader needs an install), -1 no refetch at all.
    pub const WAL_REFETCH_HEADROOM: u16 = 0x0024;

    // replicator (module_id = 0x03)
    pub const REPL_RPCS_SENT: u16 = 0x0001;
    pub const REPL_ACKS_RECEIVED: u16 = 0x0002;
    pub const REPL_NACKS_RECEIVED: u16 = 0x0003;
    pub const REPL_CATCHUP_SENT: u16 = 0x0004;
    /// UpDownCounter: AppendEntries RPCs in flight (sent, not yet acked).
    pub const REPL_INFLIGHT_DEPTH: u16 = 0x0005;
    /// Counter: failure responses caused by follower WAL backpressure (busy),
    /// as distinct from log-divergence NACKs. Retire an in-flight RPC without
    /// rolling next_index back.
    pub const REPL_BACKPRESSURE: u16 = 0x0006;
    /// Gauge: consecutive leader steps that replicated nothing because the
    /// WAL has not answered a tip probe (`last_emitted_index == 0`). 0 in
    /// steady state INCLUDING an idle leader with nothing to ship; sustained
    /// non-zero on a leader means it is silently not replicating at all.
    pub const REPL_TIP_UNRESOLVED: u16 = 0x0007;
    /// Counter: snapshot-install escalations dropped because the
    /// `snapshot_request` port is unwired. Non-zero = a follower has fallen
    /// past this WAL's read-back retention and this graph cannot recover it.
    pub const REPL_SNAPSHOT_DROPPED: u16 = 0x0008;
    /// Counter: `RAFT_EPOCH_REFUSED` for the frames the replicator reads,
    /// AppendEntries answers and snapshot installs.
    pub const REPL_EPOCH_REFUSED: u16 = 0x0009;
    /// Gauge, one per follower at `REPL_FOLLOWER_LAG + replica_id`: entries
    /// between the leader's log tip and the last this follower
    /// acknowledged. Emitted by a leader only.
    pub const REPL_FOLLOWER_LAG: u16 = 0x0010;

    // consensus — commit component (source_id = 0x04)
    pub const COMMIT_INDEX: u16 = 0x0001;
    pub const COMMIT_ADVANCES: u16 = 0x0002;
    /// Gauge: the highest index proven durable. Absent in `relaxed`, where
    /// nothing proves one.
    pub const COMMIT_DURABLE_INDEX: u16 = 0x0003;

    // durability (module_id = 0x07)
    pub const SNAP_SNAPSHOTS_TAKEN: u16 = 0x0001;
    pub const SNAP_CHUNKS_IMPORTED: u16 = 0x0002;
    pub const SNAP_TRIGGERS_DEFERRED: u16 = 0x0003;
    /// Counter: snapshot body bytes durably written to disk.
    pub const SNAP_BYTES_WRITTEN: u16 = 0x0004;
    /// Counter: durable-install failures (short write / fsync error) — the
    /// install signal was withheld so consensus never trusts a torn body.
    pub const SNAP_INSTALL_FAILURES: u16 = 0x0005;
    /// Counter: complete app-snapshot bodies received from the state
    /// machine.
    pub const SNAP_APP_BODIES_RECEIVED: u16 = 0x0006;
    /// Counter: app-snapshot captures that timed out with no body — the
    /// app refused (capacity denial) or is wedged; either way the WAL
    /// cannot compact until a capture completes.
    pub const SNAP_APP_CAPTURES_TIMED_OUT: u16 = 0x0007;
    /// Gauge: the provider's name-publication disposition for snapshot
    /// artefacts and pointer slots. `0` = not probed, `1` =
    /// `caps::FSYNC_NAME` advertised, `2` = absent.
    pub const SNAP_NAME_FENCE: u16 = 0x0008;
    /// Counter: snapshot names published or retired without a name
    /// fence. Non-zero means a recovery root's discoverability rests
    /// on the provider's own flushing policy; the strict posture
    /// refuses the publication instead and leaves this at 0.
    pub const SNAP_NAME_UNFENCED: u16 = 0x0009;
    /// Gauge: boot refused this replica's snapshot pointer
    /// (`snapshot::PTR_REFUSED_*`: 1 another build's record, 2 both slots
    /// damaged); boot holds while non-zero.
    pub const SNAP_PTR_REFUSED: u16 = 0x000A;
    /// Gauge: body bytes of the last local snapshot made durable (0 until
    /// one is). The disk reserve is sized from it.
    pub const SNAP_LAST_BYTES: u16 = 0x000B;

    // consensus — apply component (source_id = 0x06)
    pub const APPLY_ENTRIES_APPLIED: u16 = 0x0001;
    pub const APPLY_DEDUP_DROPS: u16 = 0x0002;
    /// UpDownCounter: committed entries queued, not yet delivered.
    pub const APPLY_QUEUE_DEPTH: u16 = 0x0003;
    /// Counter: committed entries refetched from the WAL after the lossy
    /// `log_observe` fan-out dropped the body under overdrive (apply-side
    /// gap recovery). Non-zero means the observer stream gapped but apply
    /// stayed lossless by reading the durable entry back from the WAL.
    pub const APPLY_REFETCHED: u16 = 0x0004;
    /// Gauge (readiness sub-signal): 1 when the apply cursor has caught up to
    /// the committed horizon (`apply_index >= commit_horizon`). Consumed by
    /// the operations module's real `/readyz`.
    pub const APPLY_CAUGHT_UP: u16 = 0x0005;
    /// Counter: pending committed entries evicted from the body buffer before
    /// they could be applied (overdrive backpressure surfaced as a drop).
    pub const APPLY_ENTRIES_EVICTED: u16 = 0x0006;
    /// Counter: refetch read-back slots evicted before consumption.
    pub const APPLY_READS_EVICTED: u16 = 0x0007;
    /// Counter: apply passes that ended holding a committed entry one of
    /// its destinations refused (client ack, admin seam, or the
    /// per-entry stream). NOT a loss count — the entry keeps its buffer
    /// slot and is re-offered on the next step, and `apply_index` is
    /// deliberately frozen behind it. A value climbing steadily means a
    /// consumer has stopped draining; `APPLY_CAUGHT_UP` will read 0 for
    /// the same reason.
    pub const APPLY_DELIVERY_STALLS: u16 = 0x0008;
    /// Gauge: the highest index applied.
    pub const APPLY_INDEX: u16 = 0x0009;

    // the http component (module_id = 0x18)
    pub const HTTP_CORRELATIONS_INFLIGHT: u16 = 0x0001;
    pub const HTTP_INDICES_INFLIGHT: u16 = 0x0002;
    pub const HTTP_INFLIGHT_HIGH_WATER: u16 = 0x0003;
    pub const HTTP_PROPOSAL_TIMEOUTS: u16 = 0x0004;
    pub const HTTP_COMMIT_TIMEOUTS: u16 = 0x0005;
    pub const HTTP_ASSIGNMENTS_UNMATCHED: u16 = 0x0006;
    pub const HTTP_ASSIGNMENTS_NO_SLOT: u16 = 0x0007;
    pub const HTTP_APPLIES_UNMATCHED: u16 = 0x0008;
    pub const HTTP_REJECTIONS: u16 = 0x0009;
    pub const HTTP_QUEUE_UNAVAILABLE: u16 = 0x000A;
    pub const HTTP_COMMITTED: u16 = 0x000B;
    pub const HTTP_REQUESTS: u16 = 0x000C;
    pub const HTTP_REQUESTS_404: u16 = 0x000D;
    pub const HTTP_RESPONSES_DROPPED: u16 = 0x000E;
    pub const HTTP_ADMIN_DROPPED: u16 = 0x000F;

    // the gateway's throttle (module_id = 0x0A)
    pub const THROTTLE_ADMITTED: u16 = 0x0001;
    pub const THROTTLE_REJECTED: u16 = 0x0002;

    // the gateway's surface (module_id = 0x0D)
    /// Counter: responses dropped because the retry slot still held one.
    pub const SURFACE_RESPONSES_DROPPED: u16 = 0x0001;
    /// Counter: replies to `client_requests` producers that read none,
    /// discarded.
    pub const SURFACE_CLIENT_REPLIES_DISCARDED: u16 = 0x0002;

    // admission (module_id = 0x0B)
    /// UpDownCounter: remaining entry-credit pool.
    pub const FLOW_ENTRY_CREDITS: u16 = 0x0001;
    /// UpDownCounter: remaining byte-credit pool.
    pub const FLOW_BYTE_CREDITS: u16 = 0x0002;
    /// Gauge: the lag, in entries, the pools are being steered by.
    pub const FLOW_LAG: u16 = 0x0003;

    // peer_router (module_id = 0x0E)
    /// UpDownCounter: open peer connections.
    pub const PEER_CONNECTIONS_OPEN: u16 = 0x0001;
    /// Counter: total data bytes received from the network.
    pub const PEER_BYTES_IN: u16 = 0x0002;
    /// Counter: total data bytes sent to the network.
    pub const PEER_BYTES_OUT: u16 = 0x0003;
    /// Counter: frames the router dropped (oversize chunk / route
    /// frame / undeliverable response).
    pub const PEER_FRAMES_DROPPED: u16 = 0x0004;
    /// Counter: outbound peer writes `net_out` refused and retried. A
    /// rising count means the peer net edge is undersized for the
    /// traffic; nothing was lost.
    pub const PEER_TX_REFUSED: u16 = 0x0005;
    /// Counter: client chunks the `cleartext` consumer refused and the
    /// router retained (see `peer_router::client_stash`). A refusal
    /// used as a drop corrupts that connection's protocol stream for
    /// good — the codec parses a continuous byte stream — so the chunk
    /// is held and inbound draining pauses until it lands. Steady
    /// state 0; a climbing value means the codec's input edge is too
    /// small for the connection count.
    pub const PEER_CLIENT_REFUSED: u16 = 0x0006;
    /// Counter: peer links refused because the peer's surface digest
    /// differs from ours (or its record was malformed). Such a link
    /// carries no raft record for its life.
    pub const PEER_SURFACE_REFUSED: u16 = 0x0007;

    // operations (module_id = 0x15) — the aggregator's self-metrics.
    pub const TELE_MESSAGES_INGESTED: u16 = 0x0001;
    pub const TELE_TYPED_SAMPLES: u16 = 0x0002;
    pub const TELE_METRIC_SLOTS_USED: u16 = 0x0003;
    /// Counter: metric-table slots evicted (oldest-write LRU) because the
    /// fixed table filled. Non-zero means the table is undersized for the
    /// live metric cardinality — surfaces silent loss before it bites.
    pub const TELE_METRICS_EVICTED: u16 = 0x0004;
    /// Counter: export records dropped this scrape because the ~8 KiB channel
    /// ring budget was hit (table tail or per-module step histograms). Makes
    /// export truncation observable instead of silent.
    pub const TELE_RECORDS_DROPPED: u16 = 0x0005;

    // nvme_bench (module_id = 0x16) — L0 NVMe floor bench.
    pub const NVBENCH_PHASE: u16 = 0x0001;
    pub const NVBENCH_BYTES_WRITTEN: u16 = 0x0002;
    pub const NVBENCH_SEQ_KBPS: u16 = 0x0003;
    pub const NVBENCH_RAND_KBPS: u16 = 0x0004;
    pub const NVBENCH_FSYNCS: u16 = 0x0005;
    pub const NVBENCH_STEPS: u16 = 0x0006;
    pub const NVBENCH_OPEN_RC: u16 = 0x0007;
    pub const NVBENCH_OPEN_RETRIES: u16 = 0x0008;
    pub const NVBENCH_VERIFY_FAIL: u16 = 0x0009;
    /// Counter: failed FS_WRITE/FS_SEEK/FS_FSYNC ops (short write, answer).
    /// Non-zero invalidates the throughput figures for the run.
    pub const NVBENCH_IO_ERRORS: u16 = 0x000A;
    /// Gauge: 0 = synchronous QD1 tier, 1 = pipelined async-fence tier.
    pub const NVBENCH_IO_MODE: u16 = 0x000B;
    /// Counter: durability fences opened (`FS_FSYNC_SUBMIT`).
    pub const NVBENCH_FENCES_SUBMITTED: u16 = 0x000C;
    /// Counter: durability fences reaped durable (`FS_FSYNC_POLL` == 0).
    pub const NVBENCH_FENCES_DONE: u16 = 0x000D;
    /// Gauge: fences currently in flight. Sitting below the configured
    /// depth with no backpressure means the bench, not the device, is
    /// the limiter.
    pub const NVBENCH_FENCES_OUTSTANDING: u16 = 0x000E;
    /// Counter: `FS_WRITE_ASYNC` backpressure events (answer::RETRY or short).
    pub const NVBENCH_WRITE_AGAIN: u16 = 0x000F;
    /// Counter: `FS_FSYNC_SUBMIT` backpressure events (answer::RETRY).
    pub const NVBENCH_FENCE_AGAIN: u16 = 0x0010;

    // consensus_bench (module_id = 0x17) — L2 consensus load injector.
    pub const CBENCH_PHASE: u16 = 0x0001;
    pub const CBENCH_PROPOSALS_SENT: u16 = 0x0002;
    pub const CBENCH_BLOCKED: u16 = 0x0003;

    // session_directory's own counters. Reported on the telemetry ring;
    // the metrics channel carries them in the packed `MSG_METRICS` body.
    pub const SDIR_APPLIED_OK: u16 = 0x0001;
    pub const SDIR_APPLIED_REJECTED: u16 = 0x0002;
    pub const SDIR_REQUESTS_IN: u16 = 0x0003;
    pub const SDIR_REPLIES_OUT: u16 = 0x0004;
    pub const SDIR_STREAM_GAPS: u16 = 0x0005;
    pub const SDIR_RECOVERY_EPOCH: u16 = 0x0006;
    /// Gauge: the last index the directory applied.
    pub const SDIR_APPLIED_INDEX: u16 = 0x0007;

    // directory_front, likewise.
    pub const FRONT_ADMITTED: u16 = 0x0001;
    pub const FRONT_REFUSED: u16 = 0x0002;
    pub const FRONT_ANSWERED: u16 = 0x0003;
    pub const FRONT_RESENT: u16 = 0x0004;
    pub const FRONT_FOREIGN: u16 = 0x0005;
    pub const FRONT_IN_FLIGHT: u16 = 0x0006;

    // timing (source_id = 0x19) — deterministic replicated timing, emitted
    // by the deadline-enabled consumer module (the session directory).
    /// Gauge: committed PRG logical time (ms since epoch).
    pub const TIMING_LOGICAL_TIME_MS: u16 = 0x0001;
    /// Gauge: disciplined wall time minus logical time on the leader
    /// (staleness / lateness signal). 0 on followers.
    pub const TIMING_LOGICAL_LAG_MS: u16 = 0x0002;
    /// Counter: committed TimeAdvance entries applied.
    pub const TIMING_ADVANCE_TOTAL: u16 = 0x0003;
    /// Counter: committed TimeDrain entries applied.
    pub const TIMING_DRAIN_TOTAL: u16 = 0x0004;
    /// Gauge: live deadlines in the index.
    pub const TIMING_DEADLINES_ACTIVE: u16 = 0x0005;
    /// Gauge: due-but-undelivered backlog (drain depth).
    pub const TIMING_DUE_DEPTH: u16 = 0x0006;
    /// Counter: due handlers that performed their domain transition.
    pub const TIMING_FIRED_TOTAL: u16 = 0x0007;
    /// Counter: due handlers that were deterministic no-ops
    /// (generation mismatch / object gone).
    pub const TIMING_NOOP_TOTAL: u16 = 0x0008;
    /// Gauge: why time production is paused on this node
    /// (`TIMING_PAUSE_*`), 0 = producing / not applicable.
    pub const TIMING_PAUSE_REASON: u16 = 0x0009;
}

/// Fixed-bucket histograms.
///
/// Each histogram occupies a contiguous per-module `metric_id` range
/// starting at [`hist::HIST_BASE`]: bucket `i` is emitted as a
/// `METRIC_KIND_HISTOGRAM` sample at `metric_id = HIST_BASE + i`,
/// `value = cumulative count in that bucket` (monotone high-water).
/// There are `bounds.len() + 1` buckets — the final one is the implicit
/// `+Inf` overflow bucket, so saturation of the top bucket is itself a
/// signal. Bounds are stored in the producer's native sampling unit
/// (µs or ms) so classification stays integer-only in `no_std`.
pub mod hist {
    /// First `metric_id` of any histogram bucket range. Chosen above the
    /// scalar `metric_ids` space so the two never collide within a module.
    pub const HIST_BASE: u16 = 0x1000;

    /// First `metric_id` for the operations module's PER-MODULE kernel step-timing
    /// histogram. Each scheduler module's 8 step buckets are
    /// emitted under `module_id = SOURCE_ID_TELEMETRY`,
    /// `partition_id = scheduler_module_idx`, `metric_id = STEP_PERMOD_BASE + i`
    /// — distinct from the global step histogram (which uses HIST_BASE,
    /// partition 0) so the two never collide.
    pub const STEP_PERMOD_BASE: u16 = 0x1100;

    /// `clustor.wal.fsync_latency_ms` — inclusive upper bounds, microseconds.
    pub const FSYNC_LATENCY_US: [u64; 15] = [
        250, 500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000,
        60_000, 80_000, 100_000,
    ];
    /// `clustor.raft.commit_latency_ms` — inclusive upper bounds, microseconds.
    pub const COMMIT_LATENCY_US: [u64; 14] = [
        500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000, 60_000,
        80_000, 100_000,
    ];
    /// `clustor.flow.apply_batch_latency_ms` — inclusive upper bounds, microseconds.
    pub const APPLY_BATCH_US: [u64; 8] = [250, 500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000];
    /// `clustor.snapshot.transfer_seconds` — inclusive upper bounds, milliseconds.
    pub const SNAPSHOT_MS: [u64; 9] = [
        1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000,
    ];

    // ── Kernel-ring (METRIC_HISTOGRAM_16) ladders ──────────────────────
    //
    // The fluxor ring's 16-bucket kind takes EXACTLY 15 declared bounds.
    // `FSYNC_LATENCY_US` already has 15, so the fsync histogram rides both
    // wires off one ladder; the commit, apply and snapshot ladders above
    // have 14, 8 and 9. Padding those to 15 would declare resolution that
    // does not exist, and widening them would shift the binary /metrics
    // bucket ranges that recorded baselines pin — so those three carry
    // their OWN ring ladders and their own accumulators, and the classify
    // sites bucket twice, once per wire, at commit/apply/snapshot event
    // rates where the extra scan is noise. Each ring ladder deliberately
    // reaches further than its channel counterpart: commit adds a 200 ms top
    // bound, apply the fsync tail above its 10 ms ceiling, snapshot a
    // sub-second low end and a 4096 s top (the u32-µs blob ceiling).

    /// `commit_latency_us` on the kernel ring — 15 bounds, µs.
    pub const COMMIT_LATENCY_RING_US: [u64; 15] = [
        500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000, 60_000,
        80_000, 100_000, 200_000,
    ];
    /// `apply_batch_us` on the kernel ring — 15 bounds, µs.
    pub const APPLY_BATCH_RING_US: [u64; 15] = [
        250, 500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000,
        60_000, 80_000, 100_000,
    ];
    /// `snapshot_transfer_us` on the kernel ring — 15 bounds, µs.
    pub const SNAPSHOT_RING_US: [u64; 15] = [
        250_000,
        500_000,
        1_000_000,
        2_000_000,
        4_000_000,
        8_000_000,
        16_000_000,
        32_000_000,
        64_000_000,
        128_000_000,
        256_000_000,
        512_000_000,
        1_024_000_000,
        2_048_000_000,
        4_096_000_000,
    ];

    /// Per-component step-time histogram (fluxor-modules.md §8 rule 8)
    /// — inclusive upper bounds, microseconds. Mirrors the kernel
    /// scheduler's per-module step bucket edges (`<2, <4, <8, <16,
    /// <32, <64, <256 µs, +Inf` expressed as inclusive integer-µs
    /// bounds) so component and module histograms compare directly.
    pub const COMP_STEP_US: [u64; 7] = [1, 3, 7, 15, 31, 63, 255];

    /// First `metric_id` of the per-component step histogram range.
    /// Bucket i is emitted at `COMP_STEP_BASE + i` under
    /// `module_id = SOURCE_ID_<component>` — distinct from HIST_BASE
    /// (module-scalar histograms) and STEP_PERMOD_BASE (kernel
    /// per-slot step histograms) so the three never collide.
    pub const COMP_STEP_BASE: u16 = 0x1200;

    /// Classify `v` (same unit as `bounds`) into a bucket index in
    /// `0..=bounds.len()`. The returned index is the first bound `v`
    /// is `<=`; `bounds.len()` is the `+Inf` overflow bucket.
    #[inline]
    #[must_use]
    pub fn bucket(bounds: &[u64], v: u64) -> usize {
        let mut i = 0usize;
        while i < bounds.len() {
            if v <= bounds[i] {
                return i;
            }
            i += 1;
        }
        bounds.len()
    }
}

/// `/metrics` export payload (operations → the http component → `GET /metrics`).
///
/// Layout: `[magic:u8=0xC7][version:u8=1][record_count:u16 LE]` followed by
/// `record_count` 14-byte records, each identical to the
/// [`MSG_METRIC_SAMPLE`] body (`encode_metric_sample`): `module_id:u8`,
/// `partition_id:u16 LE`, `metric_id:u16 LE`, `kind:u8`, `value:i64 LE`.
/// A scraper iterates fixed-width records with no per-module parser.
pub const METRICS_EXPORT_MAGIC: u8 = 0xC7;

pub const METRICS_EXPORT_VERSION: u8 = 1;

pub const METRICS_EXPORT_HDR: usize = 4;

pub const METRICS_RECORD_LEN: usize = METRIC_SAMPLE_LEN;

/// `MSG_METRIC_SAMPLE` payload size (14 bytes).
pub const METRIC_SAMPLE_LEN: usize = 14;

#[inline]
pub fn encode_metric_sample(
    buf: &mut [u8; METRIC_SAMPLE_LEN],
    module_id: u8,
    partition_id: u16,
    metric_id: u16,
    kind: u8,
    value: i64,
) {
    Writer::new(buf)
        .u8(module_id)
        .u16(partition_id)
        .u16(metric_id)
        .u8(kind)
        .i64(value);
}

#[inline]
pub fn decode_metric_sample(buf: &[u8]) -> Option<(u8, u16, u16, u8, i64)> {
    let mut r = Reader::new(buf, METRIC_SAMPLE_LEN)?;
    let module_id = r.u8();
    let partition_id = r.u16();
    let metric_id = r.u16();
    let kind = r.u8();
    let value = r.i64();
    Some((module_id, partition_id, metric_id, kind, value))
}
