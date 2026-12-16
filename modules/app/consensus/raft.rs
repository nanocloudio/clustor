//! raft — core Raft consensus state machine component.
//!
//! Implements leader election (with pre-vote), log replication dispatch,
//! proposal batching, and heartbeat generation. Role-dependent step logic
//! drives the follower/candidate/leader state machine. Persists
//! term/vote/durable-index metadata into two generational CRC-sealed
//! slots (`RAFT<pppp>.M<slot>` on bare-metal FAT32, `<meta_dir>/meta<slot>`
//! otherwise, `meta_dir` defaulting to `raft`) via the FS contract.
//!
//! Seams (owned here, drained by the dispatch table in `mod.rs`):
//! AppendEntries outbox ring → replicator; log-body outbox ring →
//! apply; commit-horizon in-latch from commit; apply-horizon/reset
//! out-latches → apply; read-probe reply queue → apply; voter-set
//! latch → commit + replicator; §5.4.2 term-fence latch → commit. Probe
//! requests and committed admin entries are consumed from apply's queues
//! at the top of this step; a deposed-leader term hint arrives from the
//! replicator via `on_peer_term`.
//!
//! Per-step bound (Discipline §5): ≤8 RPCs, ≤4 each of admin /
//! snapshot-installed / probe / admin-committed / replay drains, ≤8
//! WAL-flushed acks, ≤4×16 proposal reads, plus O(1) role logic.
//! Metadata persistence is bounded per DRAINED RPC, not per step: a
//! vote grant or a term adoption writes one 64-byte slot record
//! (seek+write+fsync+seek+read) each, so a step draining 8 vote
//! requests can issue 8 — plus, once per slot, the name fence, and once
//! per boot in dir mode an `FS_MKDIR` and one retried open. Any step
//! that touched metadata is reported Burst (`meta_fs_step`), which is
//! what keeps the guard honest rather than the count.

#[path = "raft_admin.rs"]
mod admin;
#[path = "raft_config.rs"]
mod config;
#[path = "raft_election.rs"]
mod election;
#[path = "raft_forward.rs"]
mod forward;
#[path = "raft_log.rs"]
mod log_tail;
#[path = "raft_meta.rs"]
mod meta;
#[path = "raft_metrics.rs"]
pub mod metrics;
#[path = "raft_propose.rs"]
mod propose;
#[path = "raft_reads.rs"]
mod reads;

use admin::*;
pub use config::*;
use election::*;
use forward::*;
use log_tail::*;
pub use meta::*;
pub use propose::append_entry;
use propose::*;
use reads::*;

use super::abi::SyscallTable;
use super::inbox;
use super::ring_metrics;
use fluxor_abi::answer;
// The fs syscall seam, mounted at the crate root (`mod.rs`).
use super::fs_seam;
use super::fs_step;
pub use super::meta_slot::*;
use super::seam::{HorizonLatch, SeamRing, PROBE_QUEUE_SLOTS};
use super::store_dir::{StoreDir, STORE_DIR_MAX};
use super::store_names::{self, Record, NAME_MAX};
use super::types::*;
use super::{
    dev_log, dev_micros, dev_millis, dev_report_step_effect, step_effect, wal_frame, wire,
    wire_channels,
};
use fs_seam::{Fs, SysFs, WriteOp};
use fs_step::{later, Io};

/// One coalesced batch = one WAL entry body. Derived from the shared
/// frame contract so the write path can never exceed what replay
/// accepts (`wal_frame::MAX_ENTRY_LEN = ENTRY_PROLOGUE + MAX_ENTRY_BODY`).
const PROPOSAL_BATCH_CAP: usize = wal_frame::MAX_ENTRY_BODY;
/// `correlation_origin` value meaning "this node's own ring". Not 0,
/// which is a valid replica id.
const ORIGIN_LOCAL: u8 = 0xFF;

/// Per-batch correlation slot count. The slot is set non-zero only for
/// proposals that arrived via the tagged port; proposals from the
/// untagged port leave the slot zero and produce no MSG_PROPOSAL_ASSIGNED.
const MAX_BATCH_PROPOSALS: usize = 256;
/// What `owed_kind` says the owed correlation ids are owed.
const OWED_NONE: u8 = 0;
const OWED_ASSIGNED: u8 = 1;
const OWED_REFUSED: u8 = 2;

/// In-flight strict-ReadIndex probes the leader tracks at once. With N
/// mixed-load client connections each holding one fence, concurrent
/// probes ≈ connection count, so the table must exceed the typical
/// connection count or newcomers get rejected at the boundary. Slots
/// are 48 bytes; 32 is cheap.
const MAX_INFLIGHT_PROBES: usize = 32;

/// Probe replies raft may owe apply at once: one per read it has taken
/// off the E7 queue and not yet handed back on E8 — a local probe slot,
/// a forwarded read, or a reply waiting in `reply_backlog`. Raft takes
/// no further read off the E7 queue while this many are owed, so the
/// backlog can never overflow and no confirmation is ever dropped; the
/// reads behind it wait on the E7 queue, and apply stops taking
/// submissions while that queue is full (backpressure to the reader).
const PROBE_REPLIES_OWED_MAX: usize = 2 * MAX_INFLIGHT_PROBES;

/// How long a strict-ReadIndex probe may wait for majority replies
/// before we give up and answer the read with fallback. Sized to the
/// election-timeout floor so a slow follower can't trick us.
const PROBE_TIMEOUT_MS: u64 = 1500;
/// Durability-backpressure window. The leader stops pulling new proposals
/// once its log runs this many entries ahead of `commit_index` (i.e. ahead
/// of quorum-durable state).
///
/// The channel alone gives no backpressure here: in WAL group-fsync mode
/// the WAL absorbs writes faster than they commit, so the raft→wal channel
/// never fills and raft races ahead, overflowing the `log_observe` fanout
/// and apply's body buffer until it evicts un-applied entries.
///
/// Bounds: must stay ≤ apply's `PENDING_ENTRY_SLOTS` (64) so a full backlog
/// never forces an eviction, and within `TAIL_TERM_RING` / `COMMIT_TS_RING`
/// (64). Little's Law sizing: sustained throughput ≈ window / commit
/// latency; 48 is the knee for the Pi 5 NVMe path — deep enough to hide
/// fsync latency behind the WAL's pipelined durability fences (wal
/// `fence_depth`), past which the device's serial fsync-barrier rate
/// (~1000/s) dominates and a wider window only adds latency. Uncommitted
/// entries are WAL-fsynced-before-ack, so the window trades memory, not
/// durability.
const MAX_UNCOMMITTED_INFLIGHT: u64 = 48;

/// How far `last_log_index` may run ahead of `local_durable_index` — i.e. how
/// many appends may sit in the WAL's input channel unacknowledged — before we
/// stop accepting more. Bounds the log-vs-WAL divergence that
/// `channel_write_msg` success cannot detect (see the durability bound in
/// `handle_append_entries`). Generous enough not to throttle healthy
/// pipelining on a disk-backed WAL, small enough that a stalled WAL is caught
/// long before the divergence covers committed entries.
const MAX_WAL_UNACKED: u64 = 256;

/// How many election timeouts a conflict-repair truncation may stay
/// unacknowledged before the request is abandoned. The hold NACKs every
/// AppendEntries, refuses candidacy and suspends the no-op, so a WAL that
/// never answers — a latched failure, an unopenable segment, a graph with
/// only one direction of the pair wired — would otherwise take the node
/// out of replication for good. Wide enough that ordinary fsync latency
/// and a re-sent request never reach it.
const TRUNCATE_HOLD_TIMEOUTS: u64 = 3;

/// Recent (index → term) ring for follower-side log matching and Raft §5.3
/// conflict repair. Only the *uncommitted* tail can ever diverge (committed
/// entries are immutable and identical cluster-wide), and that tail is
/// bounded by `MAX_UNCOMMITTED_INFLIGHT`, so a small power-of-two ring covers
/// every index a conflict check can legitimately target: a leader's
/// `prev_log_index` is never more than that many entries below this
/// node's tip, because the leader holds every committed entry and this
/// node's tip runs at most the inflight window past commit. Indices
/// at/below `commit_index` are trusted to match without a ring hit.
///
/// The ring is filled from two sources: this node's own appends, and
/// every fsync ack the WAL raises — which is how a restarted node
/// recovers the terms of its replayed log. After a restart
/// `commit_index` is 0, so without the replay fill the whole log reads
/// as an unverifiable tail. An index the ring cannot answer for is
/// reported to the leader as unverified, never treated as a conflict:
/// truncating on ignorance discards entries this node acknowledged, and
/// does so one entry per round trip, which peels a restarted node's log
/// to nothing. `tests/raft_fault_matrix.rs` is the gate on that.
const TAIL_TERM_RING: usize = 64;
const TAIL_TERM_MASK: u64 = (TAIL_TERM_RING as u64) - 1;

#[derive(Clone, Copy)]
#[repr(C)]
struct TailTerm {
    /// 0 means the slot is empty.
    index: Index,
    term: Term,
}

/// Slots in the append→commit timestamp ring. Sized to cover in-flight
/// uncommitted entries on the leader; a wrap before commit just drops that
/// sample (the equality check guards it).
const COMMIT_TS_RING: usize = 64;

#[derive(Clone, Copy)]
#[repr(C)]
struct ProbeSlot {
    /// 0 = slot empty.
    probe_id: u64,
    /// The apply-side correlation id we'll echo back.
    correlation_id: u64,
    /// commit_index sampled at the moment the probe was issued.
    snapshot_commit: u64,
    /// Term of the probe (so stale replies after a leader change get dropped).
    term: u64,
    /// Replicas that have confirmed our leadership (includes self).
    votes: NodeSet,
    /// Wall-clock deadline; if we don't reach majority by then we
    /// reply with confirmed=0.
    deadline_ms: u64,
    /// The peer broadcast actually landed on `out_rpc`. Without this,
    /// a probe whose broadcast hit backpressure becomes a zombie slot
    /// (occupied, nothing in flight, guaranteed timeout-reject);
    /// `expire_probes` re-attempts unsent broadcasts each step.
    broadcast_sent: bool,
    /// Who the answer goes to: `ORIGIN_LOCAL` for this node's own apply
    /// queue (`correlation_id` is apply's), or the replica id of a
    /// follower that forwarded the read (`correlation_id` is that
    /// follower's `read_id`).
    origin: u8,
    /// The confirm round has begun: `snapshot_commit` is sampled and the
    /// probe may be broadcast. A slot taken before this leader has
    /// committed an entry of its own term waits unstarted (see
    /// `read_index_ready`); the deadline still runs.
    started: bool,
}

impl ProbeSlot {
    const fn empty() -> Self {
        Self {
            probe_id: 0,
            correlation_id: 0,
            snapshot_commit: 0,
            term: 0,
            votes: NodeSet::empty(),
            deadline_ms: 0,
            broadcast_sent: false,
            origin: ORIGIN_LOCAL,
            started: false,
        }
    }
}

/// A linearizable read this FOLLOWER forwarded to its leader
/// (`MSG_READ_INDEX_REQ`), waiting for the leader's read index.
#[derive(Clone, Copy)]
#[repr(C)]
struct ForwardedRead {
    /// 0 = slot empty. Our handle on the wire; never apply's id.
    read_id: u64,
    /// Apply's correlation id, answered through the probe reply seam.
    correlation_id: u64,
    /// The term in which `leader` was asked. An answer is honoured only
    /// while this node is still a follower of `leader` in this term.
    term: u64,
    leader: u8,
    deadline_ms: u64,
    /// The request landed on `out_rpc`; unsent ones are re-offered each
    /// step until they land or the deadline refuses the read.
    sent: bool,
}

impl ForwardedRead {
    const fn empty() -> Self {
        Self {
            read_id: 0,
            correlation_id: 0,
            term: 0,
            leader: 0,
            deadline_ms: 0,
            sent: false,
        }
    }
}

/// Response-owed writes this follower may have forwarded and not yet
/// answered, per group — a sliding window over the forward sequence: a
/// forward takes slot `seq % FWD_WINDOW` and only once the forward
/// `FWD_WINDOW` before it is resolved, so the leader's per-origin
/// record of the same width always still holds every forward the
/// follower can ask about. A full window is backpressure: the next
/// proposal stays queued upstream.
const FWD_WINDOW: usize = 16;
/// How often an unanswered forward is asked after: the leader's answer
/// rides a best-effort rpc write, so a lost one is recovered by a status
/// query to the same leader rather than by proposing the write again.
const FWD_QUERY_MS: u64 = 250;
/// How long a forward waits for its leader (or, once deposed, that same
/// node) to say whether it appended it before the write is refused as
/// `CLIENT_REJECT_OUTCOME_UNKNOWN`. Below the proposers' own reclaim
/// windows (the directory's 10 s, the gateway's 30 s).
const FWD_DEADLINE_MS: u64 = 4_000;
/// How long a write waits on its channel for a leader to appear before it
/// is refused NOT_LEADER: the longer of this and two election timeouts. A
/// group forming at boot, or re-electing through split votes, takes a few
/// election rounds; held this long the write is still proposed when a
/// leader appears, and refused before the proposers' own reclaim windows
/// (the directory's 10 s) give up on it silently.
const NO_LEADER_HOLD_MS: u64 = 8_000;

/// `pending_transfer_to` when no leadership transfer is pending. Replica
/// ids are `0..MAX_NODES`, so `0xFF` is never a target.
const NO_TRANSFER: u8 = 0xFF;
/// Terms this node led since boot whose forward record it can still
/// answer from, newest first.
const LED_TERMS: usize = 4;

/// Longest admin op `[op_code][op_body]` a partition takes: the largest is
/// two bytes.
const ADMIN_OP_LEN: usize = 64;
/// An admin entry's bytes before its op code: the magic and the command id.
const ADMIN_ENTRY_HDR: usize = 12;

/// A replicated admin op this leader has accepted and not yet appended: the
/// WAL channel was full, or the log too far ahead of its commit.
#[derive(Clone, Copy)]
struct StagedAdmin {
    /// Length of `op`; 0 = none.
    len: u8,
    /// The replica that was asked, which is answered.
    origin: u8,
    command_id: u32,
    op: [u8; ADMIN_OP_LEN],
}

impl StagedAdmin {
    const fn empty() -> Self {
        Self {
            len: 0,
            origin: 0,
            command_id: 0,
            op: [0; ADMIN_OP_LEN],
        }
    }
}

/// Leader-only admin ops a follower may have forwarded to its leader and
/// not yet heard back about. A full table answers the next one
/// `ADMIN_STATUS_NOT_LEADER` (retryable) rather than queueing it.
const ADMIN_FWD_SLOTS: usize = 4;
/// How long a forwarded admin op waits for its leader's answer before it
/// is answered `ADMIN_STATUS_NOT_LEADER`. Every op it can carry is
/// idempotent at the leader (re-adding a learner or voter it already
/// has answers OK), so a retry after a lost answer is safe.
const ADMIN_FWD_DEADLINE_MS: u64 = 2_000;
/// Least time between two `MSG_MEMBERSHIP_STATE` records that differ only
/// in which learners have caught up.
const CAUGHT_UP_EVERY_MS: u64 = 100;

/// A leader-only admin op forwarded to the leader.
#[derive(Clone, Copy)]
struct ForwardedAdmin {
    /// 0 = empty; the operations command id it answers.
    command_id: u32,
    /// The op replicates: once the leader has it in the log, the answer
    /// comes from applying it here.
    replicated: bool,
    deadline_ms: u64,
    /// The status owed on `admin_applied`, once known (`answered`).
    status: u8,
    answered: bool,
}

impl ForwardedAdmin {
    const fn empty() -> Self {
        Self {
            command_id: 0,
            replicated: false,
            deadline_ms: 0,
            status: 0,
            answered: false,
        }
    }
}

/// `ForwardedWrite::state`.
const FW_WAIT: u8 = 1;
const FW_OWED_ASSIGN: u8 = 2;
const FW_OWED_REFUSE: u8 = 3;

/// A response-owed write this follower forwarded to the leader of its
/// term, waiting for the outcome its proposer is owed.
#[derive(Clone, Copy)]
struct ForwardedWrite {
    /// 0 = slot empty. `(incarnation << 32) | seq`.
    fwd_id: u64,
    /// The proposer's correlation id, answered on `proposal_assigned`.
    correlation_id: u64,
    /// The term whose leader was asked, and that leader: the only node
    /// that can have appended it, so the only one ever asked about it.
    term: Term,
    leader: u8,
    state: u8,
    /// `CLIENT_REJECT_*` for `FW_OWED_REFUSE`.
    status: u8,
    /// `(index, term)` the leader appended it at, for `FW_OWED_ASSIGN`.
    index: Index,
    entry_term: Term,
    deadline_ms: u64,
    next_query_ms: u64,
}

impl ForwardedWrite {
    const fn empty() -> Self {
        Self {
            fwd_id: 0,
            correlation_id: 0,
            term: 0,
            leader: 0,
            state: 0,
            status: 0,
            index: 0,
            entry_term: 0,
            deadline_ms: 0,
            next_query_ms: 0,
        }
    }
}

/// A leader's record of one forwarded write: what it answered, so a
/// status query (or a duplicate) gets the same answer and a forward it
/// refused can never be appended later.
#[derive(Clone, Copy)]
struct FwdSeen {
    fwd_id: u64,
    term: Term,
    index: Index,
    /// `wire::FWD_STATUS_ACCEPTED` or a `CLIENT_REJECT_*` refusal.
    status: u8,
}

impl FwdSeen {
    const fn empty() -> Self {
        Self {
            fwd_id: 0,
            term: 0,
            index: 0,
            status: 0,
        }
    }
}

use fluxor_abi::contracts::storage::fs::caps;

/// `name_fence` postures — 0 = auto (fence where the provider
/// advertises `caps::FSYNC_NAME`, meter the publications it cannot
/// fence), 1 = strict (refuse to create a slot whose name the provider
/// cannot fence).
const NAME_FENCE_STRICT: u8 = 1;

/// `name_fence_probe` / `raft_name_fence` dispositions.
const NAME_FENCE_UNPROBED: u8 = 0;
const NAME_FENCE_PRESENT: u8 = 1;
const NAME_FENCE_ABSENT: u8 = 2;

/// Outcome of a metadata persist attempt. Voting-relevant callers gate
/// on `Persisted`; `Transient` (FS provider initialising) carries no
/// error accounting; `Failed` counts into `meta_write_errors` and
/// invalidates the cached file so the next attempt reopens.
#[derive(Clone, Copy, PartialEq)]
enum PersistOutcome {
    Persisted,
    Transient,
    Failed,
}

// Metadata file path scheme:
//   partition 0:     <meta_dir>/meta<slot>
//   partition N > 0: <meta_dir>/p<NNNN>/meta<slot>
// (`meta_dir` param, default `raft`)
// Width is enough for u16; we'll never have more than 65k partitions
// per node and the volatile-FS provider keys files by hash of path.

/// The store marker says another build wrote `meta_dir`
/// (`store_marker.rs`).
pub const META_REFUSED_FOREIGN_STORE: u8 = 4;
/// The store marker is torn or damaged.
pub const META_REFUSED_STORE_DAMAGED: u8 = 5;

/// The engine's store marker verdict, handed to every slot before its
/// metadata load (`store_gate`).
pub const STORE_PENDING: u8 = 0;
pub const STORE_READY: u8 = 1;
pub const STORE_FOREIGN: u8 = 2;
pub const STORE_DAMAGED: u8 = 3;

/// Longest metadata path: the `meta_dir` directory, its `/`, and the
/// longest store name. Derived, so a builder never truncates a name.
const META_PATH_MAX: usize = STORE_DIR_MAX + 1 + NAME_MAX;
/// Persist metadata on the durable-ack path at most once per this many
/// durable-index advances (a crash loses at most this much of the durable
/// *hint*; the WAL replay re-derives the exact durable index on recovery).
const META_PERSIST_STRIDE: Index = 64;

/// Compile-time bound on `Raft`, held once per hosted group.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (40_776 B): fields fit, another table does not.
const RAFT_FOOTPRINT_BUDGET: usize = 44 * 1024;
const _: () = assert!(
    core::mem::size_of::<Raft>() <= RAFT_FOOTPRINT_BUDGET,
    "Raft exceeds RAFT_FOOTPRINT_BUDGET",
);

#[repr(C)]
pub struct Raft {
    // ── Channels ────────────────────────────────────────────
    /// Per-slot inbox for peer RPC. The engine reads `in_rpc` once,
    /// routes each frame by its envelope `partition_id`, and this slot
    /// drains only its own — so K groups can share the channel without
    /// one consuming another's frames, and without a backed-up group
    /// blocking the channel head (see `inbox.rs`).
    pub inbox_rpc: inbox::Inbox,
    /// Forwarded proposals from followers, kept apart from the RPC
    /// inbox. They are held on a full inbox (a write has no retransmit)
    /// while RPCs are dropped; sharing one inbox let a relay burst of
    /// sixteen fill it exactly and drop the AppendEntries responses
    /// behind, so commit waited for the next heartbeat — measured at
    /// K=64 as a 114 ms QoS 1 round trip on a follower.
    pub inbox_fwd: inbox::Inbox,
    /// Same, for partitioned client proposals (untagged / tagged).
    pub inbox_prop_p: inbox::Inbox,
    pub inbox_prop_pt: inbox::Inbox,
    /// Durability's per-partition replies: fsync acks / rejects /
    /// truncate acks, and the replay-complete handover. These edges
    /// carry the partitioned envelope: one durability instance serves
    /// K groups, so the partition cannot be inferred from the wiring
    /// and the producer states it.
    pub inbox_flushed: inbox::Inbox,
    pub inbox_replay: inbox::Inbox,
    /// Snapshot-install notices from durability, likewise partitioned.
    pub inbox_snap: inbox::Inbox,
    /// Admin commands targeted at this group.
    pub inbox_admin: inbox::Inbox,
    pub in_rpc: i32,                   // in[0]: RPC from peers (via peer_router)
    pub in_proposals: i32,             // in[1]: ClientProposal (untagged)
    pub in_admin: i32,                 // in[2]: AdminCommand from operations
    pub in_proposals_tagged: i32,      // in[3]: ClientProposal with 8-byte correlation_id prefix
    pub in_proposals_partitioned: i32, // in[4]: ClientProposal in 5-byte partitioned envelope
    pub in_proposals_partitioned_tagged: i32, // in[5]: partitioned + correlation_id
    pub in_snapshot_installed: i32,    // in[6]: MSG_SNAPSHOT_INSTALLED from durability
    pub in_wal_flushed: i32,           // in[7]: MSG_FSYNC_ACK from local wal.flushed
    pub in_wal_replay_complete: i32,   // in[8]: MSG_WAL_REPLAY_COMPLETE (recovery resume)
    pub out_rpc: i32,                  // out[0]: Vote/Heartbeat RPC to peer_router
    pub out_log: i32,                  // out[2]: WalEntry to wal
    pub out_proposal_assigned: i32,    // out[4]: MSG_PROPOSAL_ASSIGNED back to proposer
    pub out_leader_state: i32,         // out[5]: MSG_LEADER_HINT (leader_id, term)
    pub out_admin_applied: i32,        // out[6]: MSG_ADMIN_APPLIED back to operations
    pub out_wal_compact: i32,          // out[7]: MSG_WAL_COMPACT_BEFORE to wal

    // ── Seams (drained by the mod.rs dispatch table) ────────
    /// E1: AppendEntries outbox → replicator.
    /// All-or-nothing push; a full ring drops the frame whole — the
    /// heartbeat / catch-up paths re-cover it.
    pub outbox_ae: SeamRing<8192>,
    /// E5: appended-entry body fanout → apply.
    /// Fail-open drop-on-full preserved.
    pub outbox_bodies: SeamRing<8192>,
    /// E3: quorum commit horizon from commit. Consumed by
    /// `drain_commit_in` — next step relative to commit's raise
    /// (one-tick feedback).
    pub commit_in: HorizonLatch,
    /// E6: apply-horizon advance → apply. Always deliverable.
    pub apply_horizon_out: HorizonLatch,
    /// E6 RESET: snapshot-install apply reset → apply. Latched
    /// `(term, index)`; consumed at the top of apply's step.
    pub apply_reset_out: Option<(Term, Index)>,
    /// The log was cut after this index (`None`: not since apply last
    /// looked). Apply buffers bodies as they are appended, and must not
    /// meet a commit index with one the group has since replaced.
    pub apply_cut_out: Option<Index>,
    /// E8: strict-ReadIndex probe replies → apply.
    /// `(correlation_id, confirmed_commit, confirmed)`. Apply drains the
    /// whole queue every step; a reply that finds it full waits in
    /// `reply_backlog`, in order, and is moved in at the next step.
    pub probe_reply_out: [(u64, u64, u8); PROBE_QUEUE_SLOTS],
    pub probe_reply_count: u8,
    /// Replies owed to apply that did not fit `probe_reply_out` this
    /// step, oldest first. Bounded by `PROBE_REPLIES_OWED_MAX` through
    /// the E7 admission in `drain_read_probes`.
    reply_backlog: [(u64, u64, u8); PROBE_REPLIES_OWED_MAX],
    reply_backlog_len: u8,
    /// E10: voter-set update → commit + replicator.
    /// `(current, joint, joint_active, learners)` bitmasks, delivered in
    /// the same step the configuration changes.
    pub voter_out: Option<(u8, u8, u8, u8)>,
    /// A `MSG_QUORUM_CONFIG` owed to durability on `out_log`. Delivered
    /// ahead of the next WAL entry: no entry write proceeds while one is
    /// owed (see `deliver_quorum_config`).
    quorum_owed: bool,
    /// The group's configuration before any config entry: its first
    /// `initial_voters` ids. Fixed at `arm`, unlike `voter_count`, which
    /// follows the current set.
    initial_voters: u8,

    // ── Partition slot (multi-Raft) ─────────────────────────
    // 0 for single-partition graphs. Drives META path and is exposed
    // in metrics so cross-partition logs are disambiguable.
    pub partition_id: u16,

    // ── Raft persistent state ───────────────────────────────
    current_term: Term,
    voted_for: i8, // -1 = none, 0..6 = replica id
    pub self_id: ReplicaId,

    // ── Volatile state ──────────────────────────────────────
    role: u8,      // ROLE_FOLLOWER / CANDIDATE / LEADER
    leader_id: i8, // -1 = unknown
    pub voter_count: u8,

    /// Current Raft voter set. Initially populated from `voter_count` (ids
    /// 0..voter_count). Updated as committed `CONFIG_CHANGE` entries flow
    /// through `drain_admin_committed`.
    current_voters: NodeSet,
    /// Joint-consensus transition set. `Some` only while a
    /// `C_old,new` entry has been committed and `C_new` has not yet.
    /// While `Some`, quorum requires majority over BOTH `current`
    /// and `joint` sets.
    /// Replicas that receive the log but count toward NO quorum: not
    /// the commit tally, not the durability tally, not an election.
    ///
    /// Persisted with the voter sets: the config entry that named them may
    /// be compacted away, and replay passes over it if not.
    learners: NodeSet,
    /// The config entry the sets above came from (0: none yet), and the
    /// cluster epoch of the last forced reconfiguration among them. Replay
    /// passes over every config entry up to it. With a term of 0 it is the
    /// last entry of a group `clustor force-group` ended, and this
    /// replica, once leader, owes the log the entry that says so.
    config_index: Index,
    config_term: Term,
    config_epoch: u32,
    /// The epoch this group's peer frames carry and must carry
    /// (`admit_epoch`): `config_epoch`, or a later one this replica joined
    /// with an empty log and has not applied up to.
    cluster_epoch: u32,
    /// Peer frames dropped for another epoch.
    epoch_refused: u32,
    joint_voters: NodeSet,
    /// The voters' sites and the fewest distinct sites a quorum spans
    /// (`site_map`, `min_sites`): elections and ReadIndex probes need a
    /// majority that is also that wide, as commit does. Flat by default.
    pub sites: SiteMap,
    /// True iff `joint_voters` is the active overlay (so we don't
    /// have to encode "Some via a sentinel" inside a NodeSet bitmask).
    joint_active: bool,
    /// A freshly-elected leader owes the log a current-term no-op entry
    /// (Raft §5.4.2): prior-term entries must never be committed by
    /// counting replicas directly, and the no-op is what lets them
    /// commit transitively. Set in `become_leader`, cleared once
    /// `append_noop` lands the entry in the WAL.
    noop_pending: bool,
    /// E12 seam: (term, first index of that term) for the commit
    /// component's §5.4.2 gate. Latched by `append_noop`; drained by the
    /// dispatch table into `commit::on_term_fence`.
    pub commit_fence_out: Option<(Term, Index)>,
    /// Set on a leader once a `CONFIG_CHANGE_OP_JOINT` entry commits;
    /// the next `step_leader` tick auto-proposes the matching
    /// `CONFIG_CHANGE_OP_NEW` entry to complete the joint-consensus
    /// transition. Cleared after the proposal is emitted.
    pending_new_voters: NodeSet,
    pending_new_voters_set: bool,
    /// Learner set an admin op asked for, awaiting its own log entry.
    /// Same shape as `pending_new_voters`: the admin op does not mutate
    /// state, it queues a config entry, so every replica applies the
    /// change from the committed log and replay is deterministic.
    pending_learners: NodeSet,
    pending_learners_set: bool,
    /// Voter set an ADD_VOTER / REMOVE_VOTER asked for, awaiting its
    /// `CONFIG_CHANGE_OP_JOINT` entry. Applying that entry starts joint
    /// consensus and auto-queues the matching C_new.
    pending_joint_voters: NodeSet,
    pending_joint_set: bool,
    /// Per-replica match index, mirrored from the replicator's coalesced
    /// E2 array (the same values `commit` tallies).
    ///
    /// Raft needs these for exactly one decision: whether a learner has
    /// caught up enough to be promoted to voter. Promotion is the moment
    /// a replica starts counting toward quorum, so it must not happen
    /// while the replica is far behind — a cold voter can make the new
    /// majority unmeetable and stall commit.
    peer_match: [Index; MAX_NODES],
    /// Maximum log lag, in entries, at which a learner may be promoted.
    /// Operator-tunable; the default is deliberately tight because the
    /// window between the gate check and the C_new apply is short.
    pub catchup_lag_max: u64,
    /// Learner mode: this replica is not in the current voter set —
    /// typically because a `CONFIG_CHANGE_OP_NEW` committed that removed
    /// `self_id`. While in learner mode the node still replicates the log
    /// and serves reads, but does NOT start elections; it still answers
    /// vote requests (see `handle_vote_request`). The flag clears if a later config change re-adds the node to
    /// the voter set.
    learner_mode: bool,
    /// Opt-in (param 20). When set, a FOLLOWER relays untagged client
    /// proposals to the leader instead of leaving them to stall in the
    /// channel. Default off: without it `drain_proposals` runs only from
    /// `step_leader`, so a proposal that lands on a follower is never
    /// drained at all.
    pub forward_proposals: bool,

    // ── Election ────────────────────────────────────────────
    pub election_timeout_ms: u16,
    election_deadline_ms: u64,
    pub heartbeat_interval_ms: u16,
    last_heartbeat_ms: u64,
    /// Commit index the followers were last told about; a heartbeat
    /// goes out as soon as `commit_index` passes it.
    commit_announced: u64,
    /// Clock at the last AppendEntries accepted from a leader, so an
    /// election start can say how long this group went unheard-from.
    last_ae_ms: u64,
    /// Heartbeats a leader could not send because `out_rpc` was full.
    /// A skipped heartbeat is a follower timeout waiting to happen.
    pub heartbeats_skipped: u32,
    /// RPC writes `out_rpc` refused. `writable` promises one free byte,
    /// not a frame, so only the write's own result says whether a vote,
    /// a heartbeat or a response actually left this group. Measured at
    /// K=64: a channel sized for one group refused whole rounds of
    /// heartbeats with every guard in the path reporting success.
    pub rpc_refused: u32,
    /// RPC frames this group has taken off its inbox, any type. Logged
    /// at each election start so "no AppendEntries for a second" can be
    /// told apart from "no frames at all for a second".
    rpc_total: u32,
    /// AppendEntries rejected as stale (`term < current_term`), counted
    /// and logged sparsely: a follower whose term ran ahead of its
    /// leader rejects every heartbeat while looking, to itself, deaf.
    ae_stale: u32,
    votes_granted: NodeSet,
    votes_rejected: NodeSet,
    pre_vote_active: bool,

    // ── Log tracking ────────────────────────────────────────
    last_log_index: Index,
    last_log_term: Term,
    commit_index: Index,
    /// Recent (index → term) ring (see `TAIL_TERM_RING`). Written whenever
    /// `last_log_index` advances (leader flush, follower accept); read by the
    /// follower log-match / conflict-repair path. Zero-initialised (empty).
    tail_terms: [TailTerm; TAIL_TERM_RING],
    /// Count of Raft §5.3 conflict-repair truncations this node has driven
    /// (divergent suffix discarded). Emitted as `raft.log_truncations`.
    log_truncations: u32,

    // ── Pending WAL truncation (Raft §5.3 conflict repair) ──
    /// A truncation the WAL has been asked for but has NOT yet reported
    /// durable. The tip is NOT rewound while this is set: until the
    /// correlated ack arrives, this node still holds the old suffix, so
    /// it must not accept a replacement one, must not stand for
    /// election on a tip it has agreed to discard, and must not let a
    /// repeated or newer AppendEntries overtake the request.
    truncate_pending: bool,
    /// The WAL is out of disk space (`MSG_WAL_NO_SPACE`). A leader in
    /// this state refuses tagged writes `CLIENT_REJECT_NO_SPACE` and
    /// leaves untagged ones on their channel; a follower forwards as
    /// usual, since its leader's disk is the one that takes the write.
    wal_no_space: bool,
    /// Keep-through index of the pending request.
    truncate_keep: Index,
    /// Correlation id of the pending request. Only an ack carrying this
    /// id and this keep index releases the rewind.
    truncate_req_id: u32,
    /// Monotone source for `truncate_req_id`.
    truncate_req_seq: u32,
    /// Wall-clock bound on the pending request (`TRUNCATE_HOLD_TIMEOUTS`
    /// election timeouts). Past it the request is abandoned and the node
    /// returns to the conservative posture: the log is left whole and the
    /// leader is NACKed into retrying.
    truncate_deadline_ms: u64,
    /// The request could not be written to the control channel (full,
    /// short write, or a hard error). It is re-emitted every step until
    /// it lands: a dropped emit must never silently permit the rewind.
    truncate_emit_pending: bool,
    /// A `MSG_WAL_COMPACT_BEFORE` waiting on apply to pass it, or on the
    /// control channel (`0` = none). It is raised once, by a snapshot
    /// install or a local snapshot, and by nothing else until the next
    /// one, so a dropped signal would leave the WAL holding every retired
    /// segment until then: it is offered each step until it lands.
    compact_before_pending: u64,
    /// The highest floor asked for while that one waits.
    compact_before_next: u64,
    /// A state machine is fed committed entries (`committed_entries` is
    /// wired): the log is trimmed only behind a snapshot that carries its
    /// state, since nothing else could rebuild it.
    pub feeds_app: bool,
    /// Trims refused for that reason.
    pub trims_refused: u32,
    /// A committed admin op whose `MSG_ADMIN_APPLIED` status the channel
    /// has not taken yet. The op is already applied by the time the ack
    /// is written, so this is not re-applied — it is re-ANNOUNCED, and
    /// `drain_admin_committed` refuses to pop the next admin record
    /// while it is set, which is what keeps the seam's own retention
    /// from being undone by a lost status.
    admin_ack_pending: bool,
    /// `ADMIN_OP_SNAPSHOT` was applied and the trigger not yet handed
    /// on: the consensus composite emits `MSG_SNAPSHOT_TRIGGER` on the
    /// replicator's `snapshot_request` port (`take_snapshot_owed`).
    snapshot_owed: bool,
    /// The composite set this at arm: `snapshot_request` is wired, so an
    /// `ADMIN_OP_SNAPSHOT` can reach durability. Unwired, the op answers
    /// UNSUPPORTED rather than acknowledging a snapshot nobody takes.
    pub snapshot_port_wired: bool,
    admin_ack_id: u32,
    admin_ack_status: u8,
    /// The pending request reached the WAL's control channel at least
    /// once. Until it has, the WAL cannot have begun retiring anything
    /// for it and the hold may be released; once it has, only a
    /// correlated ack may release it — the WAL's retirement runs across
    /// many steps, so silence is indistinguishable from work in
    /// progress.
    truncate_delivered: bool,
    /// Truncation requests the WAL refused as not durable. Diagnostic.
    truncate_nacks: u32,
    /// AppendEntries held (`busy` NACK) because a truncation was still
    /// unacknowledged. Diagnostic.
    truncate_holds: u32,
    /// WAL continuity rejections repaired (`MSG_WAL_REJECT` → tip rollback).
    /// Emitted as `raft.wal_resyncs`; steady state 0.
    wal_resyncs: u32,
    /// Appends held because our log was already `MAX_WAL_UNACKED` ahead of
    /// `local_durable_index`. Non-zero means the WAL is the bottleneck and
    /// backpressure is doing its job — not an error.
    wal_unacked_holds: u32,
    /// AppendEntries refused because `entry_index != last_log_index + 1` while
    /// `prev_log_*` matched — a leader shipping a mis-sequenced entry. Steady
    /// state 0; non-zero means log repair ran instead of a WAL hole.
    ae_noncontiguous: u32,
    /// AppendEntries answered without a verdict because the tail ring
    /// holds no term for the index the leader named. The response
    /// carries our tip and truncates nothing; the leader's next entry
    /// past our tip resolves it. Steady state 0.
    ae_unverified: u32,
    /// Highest index the leader of `matched_term` has compared with this
    /// log: the `prev_log_index` or entry of an AppendEntries that
    /// agreed. Read it through `verified_index`, never alone. The tip is
    /// not evidence of agreement: after a restart or a leader change it
    /// can carry a suffix the leader will overwrite.
    matched_index: Index,
    matched_term: Term,

    /// Replica-local WAL-durable watermark (`local_wal_durable_index`),
    /// tracked from MSG_FSYNC_ACK on the local `wal.flushed` port. On
    /// followers this value is stamped into every AppendEntriesResponse,
    /// so the leader's durability ledger can compute quorum-fsync
    /// durability across replicas without each follower owning a
    /// peer-bound side channel.
    local_durable_index: Index,
    /// Term of the entry AT `local_durable_index`, taken from the WAL's
    /// own fsync ack / replay high-water. The metadata record must pair
    /// the durable index with THIS term: `last_log_term` describes the
    /// volatile tip, which can be newer than anything on disk, and a
    /// record claiming (durable index, newer term) over-states how
    /// up-to-date the recovered log is in an election.
    local_durable_term: Term,

    // ── Persistent metadata (term/vote/durable index) ───────
    /// 1 = persist metadata to ROOT-level 8.3 files (`RAFT<pppp>.M<slot>`)
    /// via FS_OPEN_CREATE, mirroring `wal.root_path`. Required on bare-metal
    /// FAT32 (no mkdir, so `<meta_dir>` can't be created). Default 0
    /// keeps the `<meta_dir>/meta<slot>` layout for the linux volatile-FS provider.
    pub meta_root_path: u8,
    /// The `meta_dir` param: the directory the metadata slots live in when
    /// `meta_root_path = 0` (default `raft`).
    pub meta_dir: StoreDir,
    /// Cached file per metadata slot (both path modes): opened once with
    /// FS_OPEN_CREATE and reused for every persist, so a save never pays
    /// a cold dir-scan re-open. -1 = not yet opened. Invalidated (closed
    /// and reset to -1) on any write/fsync failure so a transiently
    /// broken path never permanently disenfranchises the node.
    meta_files: [i32; META_SLOTS],
    /// Slot index (0/1) holding the record with the highest valid
    /// generation. The next persist targets the OTHER slot, so a torn
    /// write can never damage the record recovery would fall back to.
    meta_slot: u8,
    /// Generation of the record in `meta_slot`. Monotone; boot picks the
    /// highest generation that validates.
    meta_generation: u64,
    /// 0 = no metadata persistence at all (the declared volatile
    /// posture: no load, no saves, boot vote hold-off + term floor
    /// instead). 1 (default) = persist via the FS contract.
    pub persist_meta: u8,
    /// Hard metadata persist failures (counter; metric
    /// raft_meta_write_errors). Transient answer::RETRY outcomes are not
    /// counted.
    meta_write_errors: u32,
    /// One-shot guard for the `[raft] meta write fail` log.
    meta_fail_logged: bool,
    /// One-shot guard for the dir-mode `raft/` parent self-heal.
    meta_mkdir_attempted: bool,
    /// One-shot guard for the `[raft] no name fence` log: the condition
    /// is permanent for the life of the provider and recurs on every
    /// persist attempt.
    name_fence_logged: bool,
    /// One-shot guard for the `[raft] name fence FAIL` log.
    name_fence_fail_logged: bool,
    /// Counter behind `raft_name_unfenced`: slot names published without
    /// a fence because the provider does not advertise the capability.
    /// Zero under the strict posture, which refuses instead.
    name_unfenced: u32,
    /// FS `caps::FSYNC_NAME` probe cache: `NAME_FENCE_UNPROBED`,
    /// `NAME_FENCE_PRESENT`, `NAME_FENCE_ABSENT`.
    name_fence_probe: u8,
    /// Param `name_fence` (0 = auto, 1 = strict).
    pub name_fence: u8,
    /// Per-slot record of whether this boot has already fenced that
    /// slot's directory entry. A slot file is created once and
    /// overwritten in place thereafter, so the fence is paid on the
    /// creation that mints the name, not on every persist.
    meta_name_published: [bool; META_SLOTS],
    /// Both slot files exist at full size with their names fenced, so
    /// every later persist is a pure in-place data overwrite. See
    /// `materialize_meta_slots` for why this must be true before the
    /// first generation is adopted.
    meta_slots_materialized: bool,
    /// Error-side backoff: steps remaining during which the throttled
    /// durable-hint persist is skipped after a hard failure. The
    /// vote/election persist sites always attempt regardless.
    meta_backoff_steps: u16,
    /// Volatile posture only: wall-clock until which real vote grants
    /// and real election starts are held off after boot (0 = inactive).
    holdoff_until_ms: u64,
    /// One-shot guard for the `[raft] holdoff over` log.
    holdoff_over_logged: bool,
    /// Volatile posture only: highest term observed in AppendEntries
    /// traffic since boot. Real vote grants require a term strictly
    /// above this floor — a restarted memoryless node that has heard
    /// the current leader can never re-vote in that leader's election.
    vote_floor_term: Term,
    /// Highest `local_durable_index` already persisted to the metadata file.
    /// Throttles the durable-path persist so we don't fsync metadata on every
    /// single durable-index advance (which would double the WAL fsync load).
    meta_persisted_durable: Index,
    /// True while the boot-time metadata load is still waiting on the FS
    /// provider (FS_OPEN returned answer::RETRY at module_new — fat32 not ready
    /// yet). The step retries `load_metadata` until it resolves, or a
    /// recovering node restarts fresh instead of picking up its persisted
    /// term/vote/durable-index.
    meta_load_pending: bool,
    /// Recovery intake hold. Set at init whenever the dedicated
    /// `wal_replay_complete` edge is wired (a disk-recovery graph) —
    /// deliberately INDEPENDENT of the persisted meta hint, which can read
    /// back as 0 (throttled / early-save) and must not be the thing that
    /// decides whether to wait. While true, `step_leader` does NOT drain
    /// proposals — raft must not append new entries before it learns the
    /// WAL's true on-disk high-water, or they collide with the index space
    /// the WAL is still re-acking from replay. Cleared when
    /// `drain_wal_replay_complete` receives that high-water and resumes
    /// `last_log_index` there (the WAL's replayed high-water is
    /// AUTHORITATIVE, overriding the meta hint). See
    /// `wire::MSG_WAL_REPLAY_COMPLETE`.
    awaiting_replay: bool,
    /// Diagnostic: the WAL replay high-water raft last resumed at (0 if none).
    replay_hw_received: Index,
    /// Diagnostic: the log index raft loaded from its metadata at boot
    /// (0 = none / fresh). Exposes whether the persisted hint is present.
    meta_hint_loaded: Index,
    /// Repairing posture (`types::replay_lost`): recovery lost entries
    /// this replica may have acknowledged. While set the node neither
    /// grants votes nor campaigns nor serves reads (`replay_hold`), but
    /// still accepts AppendEntries so the leader can repair it. Cleared
    /// by `check_repaired`.
    repairing: bool,
    /// Index the current leader must have verified on this node, and the
    /// WAL fsynced, before repairing ends: the pre-crash durable mark,
    /// raised to the first leader's commit index heard while repairing.
    repair_target: Index,
    /// The first AppendEntries of a leader while repairing has raised
    /// `repair_target` to that leader's commit index.
    repair_leader_seen: bool,
    /// Entries recovery found missing below the durable mark (gauge).
    replay_lost_entries: Index,

    // ── Non-blocking fs: metadata I/O in flight ─────────────
    //
    // No fs call waits on the device, so the load, the slot
    // materialisation and every persist are step machines that keep
    // their request here and resume it on a later step.
    ml_slot: u8,
    ml_file: i32,
    ml_got: u8,
    ml_buf: [u8; META_SLOT_SIZE],
    ml_best: Option<(u8, MetaRecord)>,
    /// What each slot held, once read (`SlotState`).
    ml_slots: [SlotState; META_SLOTS],
    /// An inconclusive open or read was logged this boot.
    ml_held_logged: bool,
    /// `META_REFUSED_*`: raft refused to boot on its metadata. Held for
    /// the life of the process: no votes, no campaigns, no persists, not
    /// ready.
    pub meta_refused: u8,
    /// `STORE_*`: the engine's store marker verdict. The metadata load
    /// waits on it, and a refused store refuses the slot.
    pub store_gate: u8,
    /// Frames a refused slot drained and discarded so they do not hold
    /// shared channels its sibling slots read.
    meta_refused_drops: u32,
    /// Slot materialisation: phase (`MZ_*`), slot, bytes read/written.
    mz_phase: u8,
    mz_slot: u8,
    mz_got: u8,
    mz_moved: u8,
    /// Directories this boot minted (`META_DIR_*`) whose names are not
    /// fenced yet.
    meta_dirs_unfenced: u8,
    /// The persist in flight (`MJ_*`): its slot, the record it adopts,
    /// bytes written and read back, and the encoded and read-back bytes.
    mj_phase: u8,
    mj_slot: u8,
    mj_moved: u8,
    mj_got: u8,
    mj_gen: u64,
    mj_durable: Index,
    mj_buf: [u8; META_SLOT_SIZE],
    mj_check: [u8; META_SLOT_SIZE],
    /// The record the persist in flight adopts, and the record last
    /// adopted (generation aside): a persist of exactly what is already
    /// durable has nothing to write.
    mj_rec: MetaRecord,
    meta_last: Option<MetaRecord>,
    /// A save was asked for while another record's persist was in
    /// flight: the current record is persisted once that one lands.
    meta_dirty: bool,
    /// A vote grant waiting on its durable record: the grant is answered
    /// only once `(vote_wait_term, candidate)` is persisted.
    vote_wait: bool,
    vote_wait_cand: u8,
    vote_wait_term: Term,
    /// A candidacy waiting on its durable self-vote at this term (0 =
    /// none): the term is adopted and the election begun only once it is
    /// persisted.
    cand_wait_term: Term,

    // ── Proposal batching ───────────────────────────────────
    proposal_batch: [u8; PROPOSAL_BATCH_CAP],
    proposal_batch_len: u16,
    proposal_batch_count: u16,
    pub proposal_batch_max: u16,
    proposal_batch_start_ms: u64,
    pub proposal_batch_timeout_ms: u16,

    /// Durability backpressure. Set true when `flush_proposal_batch` could
    /// not write to `out_log` (the WAL is mid-fsync or overloaded). While
    /// true, the batch is held pending — `last_log_index` is NOT advanced,
    /// so raft's log never diverges from the WAL — and proposal intake is
    /// suspended (`drain_proposals` returns early), leaving proposals queued
    /// in their input channels so the upstream proposer backpressures rather
    /// than loses them. Cleared on the next successful flush, and on every
    /// role transition (the batch it describes is discarded there).
    flush_deferred: bool,
    /// Count of flush deferrals — emitted as raft_flushes_deferred.
    flushes_deferred: u32,
    /// Tagged proposals refused `NOT_LEADER` because a role change
    /// discarded the batch holding them.
    pub batch_refusals_sent: u32,
    /// Tagged proposals read and refused whose refusal found
    /// `proposal_assigned` full: the one case left unanswered.
    pub proposals_unanswered: u32,

    /// Parallel array indexed [0..proposal_batch_count). 0 means the
    /// proposal was untagged (no MSG_PROPOSAL_ASSIGNED to emit). Non-zero
    /// is the per-proposal correlation_id supplied by the proposer on the
    /// tagged input port.
    correlation_ids: [u64; MAX_BATCH_PROPOSALS],
    /// Which node's proposer ring owns `correlation_ids[i]`.
    /// `ORIGIN_LOCAL` for our own proposals (the overwhelming case);
    /// a replica id for one relayed to us by a follower, whose
    /// assignment must travel back there rather than be emitted here.
    correlation_origin: [u8; MAX_BATCH_PROPOSALS],
    /// Answers still owed for `correlation_ids[owed_from..owed_count]`:
    /// `OWED_ASSIGNED` (appended at `owed_index`/`owed_term`) once
    /// `proposal_assigned` was full when the batch flushed, or
    /// `OWED_REFUSED` (never appended: `NOT_LEADER`) for a batch a role
    /// change discarded. Every tagged proposal consensus takes is answered
    /// once; while answers are owed the arrays are theirs, so intake holds.
    owed_kind: u8,
    owed_from: u16,
    owed_count: u16,
    owed_index: Index,
    owed_term: Term,

    // ── Strict fallback ─────────────────────────────────────
    strict_fallback: bool,

    // ── In-flight strict-ReadIndex probes ───────────────────
    probes: [ProbeSlot; MAX_INFLIGHT_PROBES],
    next_probe_id: u64,
    /// Follower ReadIndex: reads forwarded to the leader, awaiting its
    /// read index. Ids come from `next_probe_id` too.
    fwd_reads: [ForwardedRead; MAX_INFLIGHT_PROBES],
    /// Response-owed writes forwarded to the leader (follower side),
    /// slot `seq % FWD_WINDOW`.
    fwd_writes: [ForwardedWrite; FWD_WINDOW],
    /// High half of every `fwd_id` this boot mints (CSPRNG, drawn at the
    /// first forward), so a restarted follower's ids never match the
    /// ones a leader recorded for its previous run. 0 = not drawn yet.
    fwd_incarnation: u32,
    /// Low half of the next `fwd_id`; never 0.
    fwd_next_seq: u32,
    /// When this node last saw no leader (0 = it has one): writes are held
    /// on their channel through an election and refused past
    /// `NO_LEADER_HOLD_MS` (or two election timeouts) without one.
    no_leader_since_ms: u64,
    /// Leader side: per origin replica, the answers given to its last
    /// `FWD_WINDOW` forwards, slot `seq % FWD_WINDOW`.
    fwd_seen: [[FwdSeen; FWD_WINDOW]; MAX_NODES],
    /// Terms this node led since boot (newest first, 0 = none): the
    /// terms its forward record is authoritative for.
    led_terms: [Term; LED_TERMS],
    /// Forwarded writes this node, as follower, answered refused or
    /// outcome-unknown; and, as leader, refused.
    pub fwd_writes_refused: u32,
    pub fwd_writes_unknown: u32,
    /// Leader-only admin ops forwarded to the leader (follower side).
    admin_fwd: [ForwardedAdmin; ADMIN_FWD_SLOTS],
    staged_admin: StagedAdmin,
    /// Index of the last config entry this leader queued (0 none).
    config_fence: Index,
    /// Apply's applied index, handed in by the dispatch table before each
    /// step (`config_settled`).
    pub apply_index_hint: Index,
    /// Apply's admin seam held nothing unprocessed when last looked at.
    admin_seam_empty: bool,
    /// Index of this leader's current-term no-op, 0 until it lands.
    /// A leader answers no ReadIndex until `commit_index` reaches it:
    /// before that its commit index may trail entries the previous
    /// leader already acknowledged (Raft §6.4, step 1).
    term_first_index: Index,

    // ── Admin-induced state ─────────────────────────────────
    /// Set by `ADMIN_OP_FREEZE`; cleared by `ADMIN_OP_THAW`. While
    /// frozen, the proposal-intake paths drop new client proposals
    /// silently (client times out via the codec retry). Existing
    /// in-flight entries continue to replicate.
    frozen: bool,

    /// Set when this step performed a synchronous metadata FS write
    /// (vote/term persist). The composite returns Burst for such a step:
    /// the write is bounded and one-shot per election event, and charging
    /// it against the normal step deadline reads as a scheduler budget
    /// overrun that delays heartbeats into a spurious election. Same
    /// classification wal uses for its cold-FS path.
    pub meta_fs_step: bool,
    /// The `DUR_*` mode the group was composed with, which `commit` runs
    /// under. `ADMIN_OP_DURABILITY_MODE` does not change it: whether a
    /// commit is a durability promise follows from how it was reached.
    pub durability_mode: u8,
    /// out[15]: this node's quorum-durable horizon, as
    /// MSG_DURABILITY_PROOF. See the manifest for why consensus emits a
    /// signal `durability` already produces: the ledger's version exists
    /// only on the leader.
    pub out_durable_horizon: i32,
    /// Target of a leadership transfer under way, or [`NO_TRANSFER`].
    /// While set, the leader takes in no writes. Replica 0 is a real
    /// replica, so "none" cannot be 0.
    pending_transfer_to: u8,
    /// `MSG_TIMEOUT_NOW` has gone to the target.
    transfer_sent: bool,
    /// When a transfer that has not deposed this leader is given up; 0
    /// until its first step.
    transfer_deadline_ms: u64,

    // ── Metrics ─────────────────────────────────────────────
    proposals_received: u32,
    entries_appended: u32,
    elections_started: u32,
    /// Proposals dropped because ADMIN_OP_FREEZE is in effect.
    proposals_dropped_frozen: u32,
    /// Proposals dropped because `strict_fallback` is in effect
    /// (CP-cache lost or expired). Distinct from the frozen counter so
    /// operators can tell admin freeze vs control-plane fallback apart.
    proposals_dropped_strict: u32,
    /// Proposals a follower relayed here that this node dropped: not the
    /// leader (any more), frozen, or its uncommitted log full. The
    /// relay is fire-and-forget, so a proposer offers again; this is the
    /// count that says how often it has to.
    pub forwards_dropped: u32,
    /// Append→commit timestamp ring for `commit_latency_us`.
    /// Keyed by `log_index % COMMIT_TS_RING`; the parallel `commit_ts_us`
    /// array holds the leader-local `dev_micros` stamp taken when the entry
    /// was appended. On commit-advance the matching slot's age is folded
    /// into `commit_latency_buckets` and cleared.
    commit_ts_index: [Index; COMMIT_TS_RING],
    commit_ts_us: [u64; COMMIT_TS_RING],
    pub commit_latency_buckets: [u32; wire::hist::COMMIT_LATENCY_US.len() + 1],

    // ── Leader-state hint ───────────────────────────────────
    // Last (leader_id, term) we broadcast on `leader_state`. Re-emit
    // only on change so the channel doesn't burn cycles on steady
    // state. -2 means "never broadcast yet".
    last_hint_leader_id: i8,
    last_hint_term: Term,
    /// Where `MSG_MEMBERSHIP_STATE` goes: the `leader_state` port, from
    /// every slot (the record names its partition; the hint does not).
    pub out_membership_state: i32,
    /// The last one written, all zero before the first.
    last_membership_state: [u8; wire::MEMBERSHIP_STATE_LEN],
    last_membership_ms: u64,

    // ── Scratch ─────────────────────────────────────────────
    msg_buf: [u8; 4096],
}

/// When this replica next campaigns if it hears no leader: the election
/// timeout plus a random share of half of it (rounded up to a power of
/// two).
///
/// Replicas, and the groups one engine hosts, draw at the same
/// millisecond as a matter of course: a heartbeat resets every follower
/// at once and a rack boots together. The ids are all that tells their
/// draws apart then, and the draw keeps only its low bits, so the mix must
/// carry each id into them, and differently each time. A mix that is
/// linear over XOR (xorshift) gives two ids the same XOR distance at every
/// draw, so a pair that draws close once ties for ever; the multiplies
/// here are what prevent that.
pub fn election_deadline(now: u64, timeout_ms: u16, self_id: u8, partition_id: u16) -> u64 {
    let timeout = u32::from(timeout_ms);
    let ids = u32::from(self_id) << 16 | u32::from(partition_id);
    let mut x = (now as u32) ^ ids.wrapping_add(1).wrapping_mul(0x9E37_79B9);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    x = x.wrapping_mul(0xC2B2_AE35);
    x ^= x >> 16;
    let range = (timeout / 2).max(1).next_power_of_two();
    now + u64::from(timeout + (x & (range - 1)))
}

/// Initialise every field to its pre-param default. Channel handles
/// and params are assigned by `mod.rs` afterwards; `arm` runs the
/// post-param boot logic.
pub fn init(s: &mut Raft) {
    s.inbox_rpc = inbox::Inbox::new();
    s.inbox_fwd = inbox::Inbox::new();
    s.inbox_prop_p = inbox::Inbox::new();
    s.inbox_prop_pt = inbox::Inbox::new();
    s.inbox_flushed = inbox::Inbox::new();
    s.inbox_replay = inbox::Inbox::new();
    s.inbox_snap = inbox::Inbox::new();
    s.inbox_admin = inbox::Inbox::new();
    s.in_rpc = -1;
    s.in_proposals = -1;
    s.in_admin = -1;
    s.in_proposals_tagged = -1;
    s.in_proposals_partitioned = -1;
    s.in_proposals_partitioned_tagged = -1;
    s.in_snapshot_installed = -1;
    s.in_wal_flushed = -1;
    s.in_wal_replay_complete = -1;
    s.out_rpc = -1;
    s.out_log = -1;
    s.out_proposal_assigned = -1;
    s.out_leader_state = -1;
    s.out_admin_applied = -1;
    s.out_wal_compact = -1;

    s.outbox_ae.reset();
    s.outbox_bodies.reset();
    s.commit_in = HorizonLatch::new();
    s.apply_horizon_out = HorizonLatch::new();
    s.apply_reset_out = None;
    s.apply_cut_out = None;
    s.probe_reply_out = [(0u64, 0u64, 0u8); PROBE_QUEUE_SLOTS];
    s.probe_reply_count = 0;
    s.reply_backlog_len = 0;
    s.voter_out = None;
    s.quorum_owed = false;
    s.initial_voters = 1;

    s.partition_id = 0;
    s.current_term = 0;
    s.self_id = 0;
    s.role = ROLE_FOLLOWER;
    s.leader_id = REPLICA_NONE;
    s.voter_count = 1;
    s.probes = [ProbeSlot::empty(); MAX_INFLIGHT_PROBES];
    s.next_probe_id = 1;
    s.fwd_reads = [ForwardedRead::empty(); MAX_INFLIGHT_PROBES];
    s.fwd_writes = [ForwardedWrite::empty(); FWD_WINDOW];
    s.fwd_incarnation = 0;
    s.fwd_next_seq = 1;
    s.no_leader_since_ms = 0;
    s.fwd_seen = [[FwdSeen::empty(); FWD_WINDOW]; MAX_NODES];
    s.led_terms = [0; LED_TERMS];
    s.fwd_writes_refused = 0;
    s.fwd_writes_unknown = 0;
    s.admin_fwd = [ForwardedAdmin::empty(); ADMIN_FWD_SLOTS];
    s.staged_admin = StagedAdmin::empty();
    s.config_fence = 0;
    s.apply_index_hint = 0;
    s.admin_seam_empty = true;
    s.term_first_index = 0;
    s.current_voters = NodeSet::empty();
    s.learners = NodeSet::empty();
    s.joint_voters = NodeSet::empty();
    s.joint_active = false;
    s.config_index = 0;
    s.config_term = 0;
    s.config_epoch = 0;
    s.cluster_epoch = 0;
    s.epoch_refused = 0;
    s.sites = SiteMap::flat();
    s.noop_pending = false;
    s.commit_fence_out = None;
    s.pending_new_voters = NodeSet::empty();
    s.pending_new_voters_set = false;
    s.pending_learners = NodeSet::empty();
    s.pending_learners_set = false;
    s.pending_joint_voters = NodeSet::empty();
    s.pending_joint_set = false;
    s.peer_match = [0; MAX_NODES];
    s.catchup_lag_max = 64;
    s.learner_mode = false;
    s.forward_proposals = false;
    s.election_timeout_ms = 1000;
    s.election_deadline_ms = 0;
    s.heartbeat_interval_ms = 150;
    s.last_heartbeat_ms = 0;
    s.commit_announced = 0;
    s.last_ae_ms = 0;
    s.heartbeats_skipped = 0;
    s.rpc_refused = 0;
    s.rpc_total = 0;
    s.ae_stale = 0;
    s.votes_granted = NodeSet::empty();
    s.votes_rejected = NodeSet::empty();
    s.pre_vote_active = false;
    s.last_log_index = 0;
    s.last_log_term = 0;
    s.commit_index = 0;
    s.tail_terms = [TailTerm { index: 0, term: 0 }; TAIL_TERM_RING];
    s.log_truncations = 0;
    s.truncate_pending = false;
    s.wal_no_space = false;
    s.truncate_keep = 0;
    s.truncate_req_id = 0;
    s.truncate_req_seq = 0;
    s.truncate_deadline_ms = 0;
    s.truncate_emit_pending = false;
    s.compact_before_pending = 0;
    s.compact_before_next = 0;
    s.feeds_app = false;
    s.trims_refused = 0;
    s.admin_ack_pending = false;
    s.snapshot_owed = false;
    s.snapshot_port_wired = false;
    s.admin_ack_id = 0;
    s.admin_ack_status = 0;
    s.truncate_delivered = false;
    s.truncate_nacks = 0;
    s.truncate_holds = 0;
    s.wal_resyncs = 0;
    s.wal_unacked_holds = 0;
    s.ae_noncontiguous = 0;
    s.ae_unverified = 0;
    s.matched_index = 0;
    s.matched_term = 0;
    s.local_durable_index = 0;
    s.local_durable_term = 0;
    s.meta_root_path = 0;
    s.meta_dir = StoreDir::named(b"raft");
    s.meta_files = [-1; META_SLOTS];
    s.meta_slot = 0;
    s.meta_generation = 0;
    s.persist_meta = 1;
    s.meta_write_errors = 0;
    s.meta_fail_logged = false;
    s.meta_mkdir_attempted = false;
    s.name_fence_logged = false;
    s.name_fence_fail_logged = false;
    s.name_unfenced = 0;
    s.name_fence_probe = NAME_FENCE_UNPROBED;
    // Matches the declared param default: an unconfigured graph waits on
    // the capability rather than publishing a name it cannot fence.
    s.name_fence = NAME_FENCE_STRICT;
    s.meta_name_published = [false; META_SLOTS];
    s.meta_slots_materialized = false;
    s.meta_backoff_steps = 0;
    s.holdoff_until_ms = 0;
    s.holdoff_over_logged = true;
    s.vote_floor_term = 0;
    s.meta_persisted_durable = 0;
    s.meta_load_pending = false;
    s.store_gate = STORE_READY;
    s.awaiting_replay = false;
    s.replay_hw_received = 0;
    s.meta_hint_loaded = 0;
    s.repairing = false;
    s.repair_target = 0;
    s.repair_leader_seen = false;
    s.replay_lost_entries = 0;
    s.proposal_batch = [0u8; PROPOSAL_BATCH_CAP];
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
    s.proposal_batch_max = 1;
    s.proposal_batch_start_ms = 0;
    s.proposal_batch_timeout_ms = 10;
    s.flush_deferred = false;
    s.flushes_deferred = 0;
    s.batch_refusals_sent = 0;
    s.proposals_unanswered = 0;
    s.correlation_ids = [0u64; MAX_BATCH_PROPOSALS];
    s.correlation_origin = [ORIGIN_LOCAL; MAX_BATCH_PROPOSALS];
    s.owed_kind = OWED_NONE;
    s.owed_from = 0;
    s.owed_count = 0;
    s.owed_index = 0;
    s.owed_term = 0;
    s.strict_fallback = false;
    s.voted_for = REPLICA_NONE;
    s.frozen = false;
    s.meta_fs_step = false;
    s.ml_slot = 0;
    s.ml_file = -1;
    s.ml_got = 0;
    s.ml_buf = [0; META_SLOT_SIZE];
    s.ml_best = None;
    s.ml_slots = [SlotState::Absent; META_SLOTS];
    s.ml_held_logged = false;
    s.meta_refused = META_REFUSED_NONE;
    s.meta_refused_drops = 0;
    s.mz_phase = MZ_START;
    s.mz_slot = 0;
    s.mz_got = 0;
    s.mz_moved = 0;
    s.meta_dirs_unfenced = 0;
    s.mj_phase = MJ_IDLE;
    s.mj_slot = 0;
    s.mj_moved = 0;
    s.mj_got = 0;
    s.mj_gen = 0;
    s.mj_durable = 0;
    s.mj_buf = [0; META_SLOT_SIZE];
    s.mj_check = [0; META_SLOT_SIZE];
    s.mj_rec = MetaRecord {
        generation: 0,
        term: 0,
        voted_for: 0,
        durable_index: 0,
        durable_term: 0,
        membership: wire::Membership::default(),
        cluster_epoch: 0,
    };
    s.meta_last = None;
    s.meta_dirty = false;
    s.vote_wait = false;
    s.vote_wait_cand = 0;
    s.vote_wait_term = 0;
    s.cand_wait_term = 0;
    s.durability_mode = 0;
    s.out_durable_horizon = -1;
    s.pending_transfer_to = NO_TRANSFER;
    s.transfer_sent = false;
    s.transfer_deadline_ms = 0;
    s.proposals_received = 0;
    s.entries_appended = 0;
    s.elections_started = 0;
    s.proposals_dropped_frozen = 0;
    s.proposals_dropped_strict = 0;
    s.forwards_dropped = 0;
    s.commit_ts_index = [0; COMMIT_TS_RING];
    s.commit_ts_us = [0; COMMIT_TS_RING];
    s.commit_latency_buckets = [0u32; wire::hist::COMMIT_LATENCY_US.len() + 1];
    s.last_hint_leader_id = -2;
    s.last_hint_term = 0;
    s.out_membership_state = -1;
    s.last_membership_state = [0; wire::MEMBERSHIP_STATE_LEN];
    s.last_membership_ms = 0;
    for b in s.msg_buf.iter_mut() {
        *b = 0;
    }
}

/// Post-param boot logic: clamps, initial voter seed, recovery hold,
/// metadata load, election deadline. Called by `mod.rs` after channel
/// handles and params are in place.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub unsafe fn arm(s: &mut Raft, sys: &SyscallTable) {
    // `voter_count` is operator-supplied; clamp both ends. Above
    // MAX_NODES the initial-voter loop and every later `quorum_index`
    // would index out of range; at 0 the voter set is empty and no
    // quorum — election, ReadIndex or commit — can ever be reached.
    if (s.voter_count as usize) > MAX_NODES {
        // Said out loud: a cluster larger than the replica-id space is
        // a misconfiguration, and silently running seven voters of the
        // eight configured is a quorum the operator did not ask for.
        dev_log(
            sys,
            1,
            b"[raft] voter_count above MAX_NODES; clamped".as_ptr(),
            41,
        );
        s.voter_count = MAX_NODES as u8;
    }
    if s.voter_count == 0 {
        s.voter_count = 1;
    }

    // Group commit is config-gated via `proposal_batch_max` (see the
    // param table for the consumer contract N>1 imposes). Clamp to the
    // correlation-slot capacity so a batch always fits downstream; 0 is
    // meaningless and reads as "no batching".
    if s.proposal_batch_max == 0 {
        s.proposal_batch_max = 1;
    }
    if s.proposal_batch_max as usize > MAX_BATCH_PROPOSALS {
        s.proposal_batch_max = MAX_BATCH_PROPOSALS as u16;
    }

    // Initial voter set. `voter_count` came from the param table; seed
    // `current_voters` with ids 0..voter_count. Joint state is inactive at
    // startup; it activates only when a `CONFIG_CHANGE_OP_JOINT` entry
    // commits via `drain_admin_committed`.
    for i in 0..s.voter_count {
        s.current_voters.insert(i);
    }
    s.initial_voters = s.voter_count;
    // A replica outside the initial voter set is joining: it boots as a
    // learner — it does not campaign — until the group's
    // configuration, from its log or a snapshot, says what it is.
    if !s.current_voters.contains(s.self_id) {
        s.learner_mode = true;
        dev_log(sys, 3, b"[raft] joining as learner".as_ptr(), 25);
    }
    // Publish the seeded configuration: commit and the replicator take
    // it in the first step, durability ahead of the first WAL entry. A
    // persisted configuration, once loaded, is published over it.
    publish_configuration(s, sys);

    // Hold proposal intake from boot whenever the recovery edge is wired,
    // so raft never appends before the WAL hands over its authoritative
    // on-disk high-water. Independent of the meta hint (which can be 0).
    s.awaiting_replay = s.in_wal_replay_complete >= 0;

    let now = dev_millis(sys);

    if s.persist_meta == 0 {
        // Declared volatile posture: no metadata file exists or is
        // wanted — no load, no retry hold. A memoryless node cannot
        // know whether it voted in an election still in flight across
        // its restart, so real votes and real elections are held off
        // for one full election timeout after boot. A single-voter set
        // has no second voter to double-vote with: skip the hold-off
        // so a restarted single-node graph resumes immediately.
        let single_voter = s.current_voters.count() == 1
            && s.current_voters.contains(s.self_id)
            && !s.joint_active;
        if !single_voter {
            s.holdoff_until_ms = now + s.election_timeout_ms as u64;
            s.holdoff_over_logged = false;
            dev_log(sys, 3, b"[raft] holdoff".as_ptr(), 14);
        }
    } else {
        // Restore persistent state from the metadata slots. At cold boot
        // the FS provider may not be ready (answer::RETRY); the load reports
        // that and the step retries until it resolves. Waiting is not a
        // layout question — both path modes have slots to read, and a
        // graph that persists nothing took the branch above — so an
        // inconclusive answer holds in either. Booting fresh instead
        // would discard a term and vote that are still on disk. Behind a
        // store marker still being checked, the load waits for `step`.
        s.meta_load_pending = s.store_gate != STORE_READY || load_metadata(s, sys);
    }

    // Set initial election deadline, jittered per node AND per hosted
    // group: an unjittered first deadline synchronises the first
    // election wave whenever a whole cluster (re)boots together, and an
    // engine hosting K groups would otherwise start K elections on the
    // same tick.
    reset_election_deadline(s, now);
    s.last_heartbeat_ms = now;

    dev_log(sys, 3, b"[raft] init".as_ptr(), 11);
}

/// Current leadership state, for the dispatch table's E11 delivery
/// to the replicator (the in-module form of the `leader_state` hint
/// raft already publishes externally).
/// Take an owed `ADMIN_OP_SNAPSHOT` trigger as `(term, commit_index)`,
/// for the composite to send as `MSG_SNAPSHOT_TRIGGER` once the port has
/// room (`restore_snapshot_owed` puts it back when it has not).
pub fn take_snapshot_owed(s: &mut Raft) -> Option<(u64, u64)> {
    if !s.snapshot_owed {
        return None;
    }
    s.snapshot_owed = false;
    Some((s.current_term, s.commit_index))
}

/// The trigger could not be sent this step; keep it owed.
pub fn restore_snapshot_owed(s: &mut Raft) {
    s.snapshot_owed = true;
}

pub fn is_leader(s: &Raft) -> bool {
    s.role == ROLE_LEADER
}

/// The local log tip (`last_log_index`), for the dispatch table's
/// relaxed-mode self-match seed into commit: with no durability
/// barrier, "self has the entry" is exactly "self appended the entry".
pub fn log_tip(s: &Raft) -> Index {
    s.last_log_index
}

/// Leadership snapshot for the replicator's E11 hint: (is_leader,
/// current_term, commit_index). Catch-up AEs must carry the LEADER's
/// term, not a read-back entry's term, and `commit_index` is the only
/// value `leader_commit` may carry.
pub fn leader_hint(s: &Raft) -> (bool, Term, Index) {
    (s.role == ROLE_LEADER, s.current_term, s.commit_index)
}

/// Deliver a higher term observed by the replicator in an
/// AppendEntriesResponse (E13). Raft §5.1: a server seeing a larger term
/// reverts to follower — otherwise a deposed leader that can still reach
/// followers, but not the new leader, stays "leader" forever and
/// black-holes proposals.
///
/// Mirror one replica's match index. Fed from the same coalesced E2
/// array the commit tracker tallies, so raft's promotion gate and the
/// commit horizon read the same progress. Monotone: match indices only
/// advance.
pub fn on_match(s: &mut Raft, replica: u8, index: Index) {
    let i = replica as usize;
    if i < MAX_NODES && index > s.peer_match[i] {
        s.peer_match[i] = index;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn on_peer_term(s: &mut Raft, sys: &SyscallTable, term: Term) {
    // Until the metadata load resolves (or after it refused) there is no
    // term to compare against, and adopting one would persist it over the
    // records still being read.
    if s.meta_load_pending || s.meta_refused != META_REFUSED_NONE {
        return;
    }
    if term > s.current_term {
        log_p(
            sys,
            2,
            b"[raft] deposed p=",
            s.partition_id,
            (b" t=", s.current_term.min(u32::MAX as u64) as u32),
            (b" resp_t=", term.min(u32::MAX as u64) as u32),
        );
        become_follower(s, sys, term);
    }
}

/// One raft step. `admin_in` and `probes_in` are apply-owned seams
/// (E9 committed admin/config ring, E7 probe-request queue) consumed
/// here at the top of the dispatch — one step after apply filled them,
/// preserving the channel edges' next-step timing.
///
/// # Safety
///
/// Caller must hold exclusive component borrows and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub unsafe fn step(
    s: &mut Raft,
    sys: &SyscallTable,
    now: u64,
    admin_in: &mut SeamRing<4096>,
    probes_in: &mut [u64; PROBE_QUEUE_SLOTS],
    probes_count: &mut u8,
) {
    let work_before = s.proposals_received.wrapping_add(s.entries_appended);
    // Before anything can judge a membership op (a forwarded one is
    // judged in `process_rpc`): whether apply's admin seam holds config
    // records raft has not taken in yet (`config_settled`).
    s.admin_seam_empty = admin_in.is_empty();

    // 0a. Boot-time metadata load retry. At cold boot the fat32 provider
    //     isn't ready when module_new ran (FS_OPEN -> answer::RETRY), so retry
    //     each step until the FS resolves.
    if s.meta_load_pending {
        // The store marker first: a store another build wrote is refused,
        // never read as absent (which would boot at term 0 with no vote).
        match s.store_gate {
            STORE_PENDING => return,
            STORE_FOREIGN | STORE_DAMAGED => {
                s.meta_load_pending = false;
                let reason = if s.store_gate == STORE_FOREIGN {
                    META_REFUSED_FOREIGN_STORE
                } else {
                    META_REFUSED_STORE_DAMAGED
                };
                refuse_meta(s, sys, reason);
                step_meta_refused(s, sys, now);
                return;
            }
            _ => {}
        }
        s.meta_load_pending = load_metadata(s, sys);
        // Until the persisted state is in hand, hold the whole step: no
        // elections, no append/intake. Otherwise raft assigns FRESH log
        // indices that collide when the loaded last_log_index lands. The FS
        // resolves within a few steps of cold boot; a fresh deploy (no meta
        // file) resolves immediately.
        if s.meta_load_pending {
            return;
        }
    }
    // 0a'. A slot that refused its metadata takes no part in the group.
    if s.meta_refused != META_REFUSED_NONE {
        step_meta_refused(s, sys, now);
        return;
    }

    // 0b. An owed quorum configuration goes out now, not only ahead of
    //     the next entry: durability proves nothing until it has one.
    deliver_quorum_config(s, sys);

    check_repaired(s, sys);

    // 0a'. Metadata I/O in flight: the persist, and the grant, candidacy
    //      or save waiting on it.
    drive_meta(s, sys, now);

    // 0b. Metadata persist-error backoff drains one step at a time
    //     (consulted only by the throttled durable-hint save).
    if s.meta_backoff_steps > 0 {
        s.meta_backoff_steps -= 1;
    }

    // 0c. Volatile posture: one-shot marker when the boot vote
    //     hold-off window ends, so the window is externally visible.
    if !s.holdoff_over_logged && now >= s.holdoff_until_ms {
        s.holdoff_over_logged = true;
        dev_log(sys, 3, b"[raft] holdoff over".as_ptr(), 19);
    }

    // 1. Process inbound RPCs (all roles)
    process_rpc(s, sys, now);

    // 1a. Forwarded writes owed an outcome, in every role: a node that
    //     forwarded as a follower keeps asking that leader until it
    //     answers, whatever this node has become since.
    service_forwarded_writes(s, sys, now);

    // 2. The fallback signal is delivered by the dispatch table's
    //    cp_state demux via `on_fallback` before this step runs.

    // 3. Process admin commands (local effects only).
    drain_admin(s, sys, now);

    // 3a. Absorb quorum-commit feedback from the commit component so the
    //     leader's heartbeats/AEs carry the right `leader_commit`.
    drain_commit_in(s, sys);

    // 3b. Process snapshot install completions from the snapshot side.
    drain_snapshot_installed(s, sys);

    // 3c. Drain strict-ReadIndex probe requests from apply
    //     and time-out any probes that didn't reach majority.
    drain_read_probes(s, sys, probes_in, probes_count, now);
    expire_probes(s, sys, now);

    // 3d. Apply committed admin entries. On every
    //     replica, when a Raft-replicated admin entry passes commit,
    //     apply echoes the body here and we run the op.
    drain_admin_committed(s, sys, admin_in);

    // 3e. Track local WAL fsync acks so followers can stamp their
    //     `local_wal_durable_index` into every AppendEntriesResponse.
    //     Cheap drain — leader and follower both run it, but only the
    //     follower's value flows over the wire.
    drain_wal_flushed(s, sys);

    // 3f. Boot-time recovery resume: if the WAL has finished replay and
    //     handed us its exact on-disk high-water, resume `last_log_index`
    //     there (overriding the stale persisted hint), re-seed
    //     apply, and release the proposal-intake hold.
    drain_wal_replay_complete(s, sys);

    // 3g. Re-send a truncation request the control channel could not
    //     take. Backpressure must delay the truncation, never cancel
    //     it: the tip stays held until the WAL answers, so a request
    //     that quietly stopped being re-sent would hold this node out
    //     of the log-repair path indefinitely.
    //
    //     A request that never reached the channel expires, because the
    //     WAL provably never saw it. One that did is held until the WAL
    //     answers, however long that takes: its retirement runs over
    //     many steps, so silence there means "in progress" just as
    //     readily as "lost", and resuming on a timer would let this node
    //     campaign on a suffix the WAL is in the middle of removing.
    if s.truncate_pending {
        if now >= s.truncate_deadline_ms && !s.truncate_delivered {
            abandon_truncate(s, sys);
        } else if s.truncate_emit_pending {
            emit_wal_truncate_after(s, sys);
        }
    }
    // Re-offer a compact-before the control channel refused. Nothing
    // else will raise it again before the next snapshot, so this is its
    // only route back.
    flush_wal_compact_before(s, sys);

    // 3b. Answers owed to tagged proposers, before anything new is taken.
    drain_owed_answers(s, sys);

    // 4. Role-specific logic
    match s.role {
        ROLE_FOLLOWER => step_follower(s, sys, now),
        ROLE_CANDIDATE => step_candidate(s, sys, now),
        ROLE_LEADER => step_leader(s, sys, now),
        _ => {}
    }

    // 5. Carry a leadership transfer on.
    drive_transfer(s, sys, now);

    // 7. Broadcast a leader-state hint on every change so the codec
    //    can short-circuit non-leader proposals with CLIENT_REJECT_NOT_LEADER.
    emit_leader_hint(s, sys);
    emit_membership_state(s, sys, now);
    if s.proposals_received.wrapping_add(s.entries_appended) != work_before {
        let effect = if wire_channels::readable(sys, s.in_proposals_tagged) {
            step_effect::RUNNABLE_BACKLOG
        } else {
            step_effect::WORK_DONE
        };
        dev_report_step_effect(sys, effect);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// The change latch moves only on a confirmed write. This is emitted
/// ONLY when `(leader_id, term)` differs from the last one latched, so a
/// hint recorded as sent but never written is never re-offered — every
/// consumer of `MSG_LEADER_HINT` would keep routing to the previous
/// leader for the whole of this term, and nothing would correct it until
/// the next leadership change.
unsafe fn emit_leader_hint(s: &mut Raft, sys: &SyscallTable) {
    if s.out_leader_state < 0 {
        return;
    }
    if s.leader_id == s.last_hint_leader_id && s.current_term == s.last_hint_term {
        return;
    }
    let mut buf = [0u8; 9];
    buf[0] = if s.leader_id < 0 {
        0xFFu8
    } else {
        s.leader_id as u8
    };
    buf[1..9].copy_from_slice(&s.current_term.to_le_bytes());
    // No poll pre-check: it reports >=1 byte free, not room for this
    // frame. A refused write leaves the latch alone, so the next step
    // re-offers the same hint.
    let n = wire_channels::channel_write_msg(sys, s.out_leader_state, wire::MSG_LEADER_HINT, &buf);
    if n > 0 {
        s.last_hint_leader_id = s.leader_id;
        s.last_hint_term = s.current_term;
    }
}

// ── RPC processing (all roles) ──────────────────────────────

unsafe fn process_rpc(s: &mut Raft, sys: &SyscallTable, now: u64) {
    process_forwards(s, sys, now);
    // Process up to one inbox depth of RPCs per step, so an inbox the
    // engine filled this step is empty by the next and a burst — a
    // catch-up run of AppendEntries, forwarded proposals from two
    // followers — cannot pile up across steps. Inbound shape is
    // the 5-byte partitioned envelope (`[partition_id:u16 LE][msg_type:u8]
    // [len:u16 LE]`); peer_router fans the channel out to every per-
    // partition consensus instance and each instance filters by its own
    // partition_id, so cross-partition RPCs from peers (and stray
    // client frames stamped with the wrong partition) are dropped
    // here.
    for _ in 0..inbox::INBOX_DEPTH {
        // Frames arrive pre-routed in this slot's inbox: the engine has
        // already read the shared channel and matched the envelope's
        // partition_id, so nothing here can belong to another group.
        let Some((msg_type, plen)) = s.inbox_rpc.next(sys, &mut s.msg_buf) else {
            break;
        };
        if plen == 0 && msg_type == 0 {
            break;
        }
        s.rpc_total = s.rpc_total.wrapping_add(1);
        let Some(plen) = admit_epoch(s, sys, msg_type, plen) else {
            continue;
        };

        match msg_type {
            wire::MSG_REQUEST_VOTE | wire::MSG_PRE_VOTE => {
                dev_log(sys, 3, b"[raft] rv in".as_ptr(), 12);
                handle_vote_request(s, sys, msg_type, plen);
            }
            wire::MSG_REQUEST_VOTE_RESP | wire::MSG_PRE_VOTE_RESP => {
                dev_log(sys, 3, b"[raft] rv resp".as_ptr(), 14);
                handle_vote_response(s, sys, msg_type, plen);
            }
            wire::MSG_APPEND_ENTRIES => {
                handle_append_entries(s, sys, plen, now);
            }
            wire::MSG_APPEND_ENTRIES_RESP => {
                // Handled by the replicator component, not raft. Shouldn't
                // arrive here but ignore gracefully.
            }
            wire::MSG_PROPOSAL_FORWARD => {
                handle_proposal_forward(s, sys, plen, now);
            }
            wire::MSG_PROPOSAL_FORWARD_TAGGED => {
                handle_proposal_forward_tagged(s, sys, plen, now);
            }
            wire::MSG_PROPOSAL_ASSIGNED_REMOTE => {
                handle_proposal_assigned_remote(s, sys, plen);
            }
            wire::MSG_TIMEOUT_NOW => {
                handle_timeout_now(s, sys, plen, now);
            }
            wire::MSG_READ_INDEX_PROBE => {
                handle_read_index_probe(s, sys, plen);
            }
            wire::MSG_READ_INDEX_PROBE_RESP => {
                handle_read_index_probe_resp(s, sys, plen);
            }
            wire::MSG_READ_INDEX_REQ => {
                handle_read_index_req(s, sys, plen, now);
            }
            wire::MSG_READ_INDEX_RESP => {
                handle_read_index_resp(s, sys, plen);
            }
            wire::MSG_ADMIN_FORWARD => {
                handle_admin_forward(s, sys, plen);
            }
            wire::MSG_ADMIN_FORWARD_RESP => {
                handle_admin_forward_resp(s, plen);
            }
            _ => {}
        }
    }
}

/// One fixed log line.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn log_static(sys: &SyscallTable, m: &[u8]) {
    dev_log(sys, 3, m.as_ptr(), m.len());
}

// ── Follower step ───────────────────────────────────────────

/// Write one routed RPC for this group on `out_rpc`, and count a
/// refusal. Every RPC send goes through here so a full channel is a
/// number on a dashboard rather than a follower that "randomly" timed
/// out. Raft re-covers a lost RPC on its own — the next heartbeat, the
/// next campaign, the replicator's retry — so nothing is retained.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn rpc_send(
    s: &mut Raft,
    sys: &SyscallTable,
    target: u8,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    rpc_send_on(
        sys,
        s.out_rpc,
        (s.partition_id, s.cluster_epoch),
        &mut s.rpc_refused,
        target,
        msg_type,
        payload,
    )
}

/// `rpc_send` over the fields it touches, for a payload that lives in
/// `s.msg_buf`: the counter and the buffer are disjoint borrows of the
/// same state, which the whole-struct form cannot express. `group` is the
/// partition and the cluster epoch the frame carries.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn rpc_send_on(
    sys: &SyscallTable,
    out_rpc: i32,
    (partition_id, cluster_epoch): (u16, u32),
    refused: &mut u32,
    target: u8,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    if out_rpc < 0 {
        return false;
    }
    let n = wire_channels::channel_write_rpc(
        sys,
        out_rpc,
        target,
        partition_id,
        msg_type,
        payload,
        cluster_epoch,
    );
    if n > 0 {
        return true;
    }
    *refused = refused.wrapping_add(1);
    if *refused & 0x3F == 1 {
        log_p(
            sys,
            2,
            b"[raft] rpc refused p=",
            partition_id,
            (b" n=", *refused),
            (b" mt=", u32::from(msg_type)),
        );
    }
    false
}

/// One partition-tagged, two-field log line:
/// `<tag><partition><f1><v1><f2><v2>`. Every raft log line that marks a
/// role change or a log-matching failure goes through this, because at
/// K>1 a line without its partition cannot be attributed to a group and
/// an election storm cannot be read off the log at all.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn log_p(
    sys: &SyscallTable,
    level: u8,
    tag: &[u8],
    partition: u16,
    (f1, v1): (&[u8], u32),
    (f2, v2): (&[u8], u32),
) {
    let mut line = [0u8; 80];
    let mut pos = super::log_fmt::log_field(&mut line, 0, tag, partition as u32);
    pos = super::log_fmt::log_field(&mut line, pos, f1, v1);
    pos = super::log_fmt::log_field(&mut line, pos, f2, v2);
    dev_log(sys, level, line.as_ptr(), pos);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn step_follower(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // Relay client proposals to the leader before considering an
    // election: a follower never calls `drain_proposals`, so without
    // this they sit in the channel until this node happens to win a
    // term. Only runs when the leader is known — with no leader there
    // is nowhere to send, and the election below is the right response.
    // A learner relays too: it holds no vote, but its clients write.
    // Response-owed writes are always forwarded (and refused when no
    // leader appears); the fire-and-forget relay is opt-in.
    forward_tagged_proposals(s, sys, now);
    if s.forward_proposals && s.leader_id >= 0 {
        forward_proposals_to_leader(s, sys);
    }
    // Learner-mode followers (self removed from voter set via
    // CONFIG_CHANGE_OP_NEW) MUST NOT start elections. Re-arm the
    // deadline so we don't fire as soon as we exit learner mode.
    if s.learner_mode {
        reset_election_deadline(s, now);
        return;
    }
    if now >= s.election_deadline_ms {
        // Election timeout — start pre-vote
        start_election(s, sys, now, true);
    }
}

// ── Leader step ─────────────────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn step_leader(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // 0. Joint-consensus completeness: if a C_old,new entry has
    //    committed (apply_config_change set `pending_new_voters_set`),
    //    or this leader took office in a joint configuration
    //    (`become_leader`), auto-propose the matching C_new entry. We
    //    only emit when the proposal batch is empty so the C_new entry
    //    gets its own clean log slot — important for replication
    //    correctness — and after the term's no-op, which is the first
    //    entry of every term.
    let handing_over = s.pending_transfer_to != NO_TRANSFER;
    // The survivor of a forced reconfiguration owes the log the entry that
    // records it, before any other change: `config_settled` refuses those
    // until it applies. Owed again after a restart that beats it there; a
    // second copy applies as nothing.
    if membership(s).forced()
        && s.config_fence == 0
        && !s.noop_pending
        && s.proposal_batch_count == 0
    {
        emit_config_force(s, sys, now);
    }
    if s.pending_new_voters_set && !handing_over && !s.noop_pending && s.proposal_batch_count == 0 {
        emit_pending_c_new(s, sys, now);
    }

    // 0a. Learner-set change requested by an admin op. Same empty-batch
    //     condition as the C_new path, and ordered after it so a
    //     membership transition already in flight completes first.
    if s.pending_learners_set
        && !handing_over
        && !s.pending_new_voters_set
        && s.proposal_batch_count == 0
    {
        emit_pending_learners(s, sys, now);
    }

    // 0b. Membership change requested by ADD_VOTER / REMOVE_VOTER. The
    //     JOINT entry is what starts the transition; applying it enters
    //     joint consensus and auto-queues the matching C_new, so both
    //     halves of the change go through the log and every replica sees
    //     the same sequence.
    if s.pending_joint_set
        && !handing_over
        && !s.pending_new_voters_set
        && !s.pending_learners_set
        && s.proposal_batch_count == 0
    {
        emit_pending_joint(s, sys, now);
    }

    // 0b. Current-term no-op (§5.4.2). Must precede proposal intake so
    //     the fence index lands as the first entry of this term; a full
    //     WAL channel just retries next tick (`noop_pending` stays set).
    if s.noop_pending
        && !s.awaiting_replay
        && !s.truncate_pending
        && s.proposal_batch_count == 0
        && !s.flush_deferred
    {
        append_noop(s, sys);
    }

    // 1. Drain proposals into batch — gated by two durability-backpressure
    //    conditions:
    //    (a) not holding a WAL-deferred batch (`flush_deferred`): a prior
    //        flush couldn't write to `out_log`; reading more would coalesce
    //        onto the held index or drop it.
    //    (b) the uncommitted-inflight window is under `MAX_UNCOMMITTED_INFLIGHT`:
    //        the log must not run too far ahead of quorum-durable
    //        `commit_index`, or the WAL group-fsync path lets raft race past
    //        what commits, overflowing the observer fanout / apply buffer.
    //    When either gate is closed, proposals stay queued in their input
    //    channels and the upstream proposer (throttle / injector)
    //    backpressures — a plateau at commit throughput, not a cliff.
    //    (c) not holding for boot-time recovery resume (`awaiting_replay`):
    //        until the WAL hands us its exact on-disk high-water we'd append
    //        at a STALE persisted hint and collide with the replayed index
    //        space. Proposals stay queued upstream until the signal lands.
    //    (d) no unacknowledged truncation (`truncate_pending`): the tip is
    //        still the pre-truncation one and the WAL is about to shorten
    //        the segment under it, so a new entry would be appended into
    //        the region being discarded.
    //    (e) no answers owed to tagged proposers (`answers_owed`): they
    //        hold the batch's id arrays until they are sent.
    //    (f) no leadership transfer under way: the target must hold the
    //        whole log, and an entry it lacks would lose it the election.
    let inflight = s.last_log_index.saturating_sub(s.commit_index);
    if !s.flush_deferred
        && !handing_over
        && !answers_owed(s)
        && !s.awaiting_replay
        && !s.truncate_pending
        && inflight < MAX_UNCOMMITTED_INFLIGHT
    {
        drain_proposals(s, sys, now);
    }

    // 2. Flush batch if ready. A deferred batch is always "ready" — it
    //    retries the WAL write every tick until `out_log` has space.
    let batch_elapsed = now.wrapping_sub(s.proposal_batch_start_ms);
    let should_flush = s.proposal_batch_count > 0
        && (s.flush_deferred
            || s.proposal_batch_count >= s.proposal_batch_max
            || batch_elapsed >= s.proposal_batch_timeout_ms as u64);

    if should_flush {
        flush_proposal_batch(s, sys);
    }

    // 3. Send heartbeats on the interval, and the moment the commit
    //    index moves. The empty AppendEntries is how followers learn
    //    `leader_commit`, and a follower serving a response-owed write
    //    acks it only once its own commit passes the entry; waiting for
    //    the scheduled interval taxed every such ack by up to one
    //    interval (measured at K=64 as 235 ms against 9 ms on the
    //    leader). An empty AppendEntries at the tip is a log-match probe
    //    as well, so this relies on a follower answering an index it
    //    cannot judge with `unverified` rather than a truncation (see
    //    `TAIL_TERM_RING`).
    let since_hb = now.wrapping_sub(s.last_heartbeat_ms);
    if since_hb >= s.heartbeat_interval_ms as u64 || s.commit_index > s.commit_announced {
        // A leader that reaches this point late has not been STEPPED:
        // the interval check runs every step, so a gap of two
        // intervals means the engine did not visit this slot, which
        // the follower will read as a dead leader.
        if since_hb >= 2 * s.heartbeat_interval_ms as u64 {
            log_p(
                sys,
                2,
                b"[raft] hb late p=",
                s.partition_id,
                (b" gap=", since_hb.min(u32::MAX as u64) as u32),
                (b" t=", s.current_term.min(u32::MAX as u64) as u32),
            );
        }
        send_heartbeat(s, sys);
        s.last_heartbeat_ms = now;
        // A leader's own election deadline moves with its heartbeats, as
        // its followers' do, so that once deposed it waits its turn.
        reset_election_deadline(s, now);
        s.commit_announced = s.commit_index;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn send_heartbeat(s: &mut Raft, sys: &SyscallTable) {
    // Heartbeats are AppendEntries with an empty body (entry_index = 0).
    // They double as log-matching probes: a follower whose tail
    // disagrees with prev_log_* rejects the AE, prompting the
    // replicator's conflict-repair retry to roll its next_index back.
    let mut hb = [0u8; wire::AE_HDR_LEN];
    let _ = wire::encode_append_entries(
        &mut hb,
        &wire::AppendEntriesHdr {
            term: s.current_term,
            leader_id: s.self_id,
            prev_log_index: s.last_log_index,
            prev_log_term: s.last_log_term,
            leader_commit: s.commit_index,
            entry_term: 0,
            entry_index: 0,
        },
        &[],
    );

    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(
            s,
            sys,
            wire::TARGET_BROADCAST,
            wire::MSG_APPEND_ENTRIES,
            &hb,
        );
    } else {
        s.heartbeats_skipped = s.heartbeats_skipped.wrapping_add(1);
        log_p(
            sys,
            2,
            b"[raft] hb skipped p=",
            s.partition_id,
            (b" n=", s.heartbeats_skipped),
            (b" t=", s.current_term.min(u32::MAX as u64) as u32),
        );
    }
}

// ── Fallback signal ─────────────────────────────────────────

/// Deliver one MSG_FALLBACK_SIGNAL frame from the shared `cp_state`
/// fan-in (dispatch-table demux). Sets `strict_fallback` from the
/// byte.
pub fn on_fallback(s: &mut Raft, msg: &[u8], plen: u16) {
    if plen >= 1 {
        s.strict_fallback = msg[0] != 0;
    }
}

// ── Metrics ─────────────────────────────────────────────────

/// Readings in [`samples`].
pub const METRICS: usize = 41;
