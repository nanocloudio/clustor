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

use super::abi::SyscallTable;
use super::collections::Crc32c;
use super::inbox;
use fluxor_abi::answer;
#[path = "../../common/fs_step.rs"]
pub mod fs_step;
// The `meta_dir` param's validated directory (shared with durability's
// `wal_dir`).
#[path = "../../common/store_dir.rs"]
pub mod store_dir;
use super::seam::{HorizonLatch, SeamRing, PROBE_QUEUE_SLOTS};
use super::types::*;
use super::{
    dev_log, dev_micros, dev_millis, dev_report_step_effect, step_effect, wal_frame, wire,
    wire_channels,
};
use fs_step::{later, Io};
use store_dir::{StoreDir, STORE_DIR_MAX};

/// One coalesced batch = one WAL entry body. Derived from the shared
/// frame contract so the write path can never exceed what replay
/// accepts (`wal_frame::MAX_ENTRY_LEN = ENTRY_PROLOGUE + MAX_ENTRY_BODY`).
const PROPOSAL_BATCH_CAP: usize = wal_frame::MAX_ENTRY_BODY;
/// `correlation_origin` value meaning "this node's own ring". Not 0,
/// which is a valid replica id.
const ORIGIN_LOCAL: u8 = 0xFF;

/// Per-batch correlation slot count. The slot is set non-zero only for
/// proposals that arrived via the tagged port; legacy proposals from the
/// untagged port leave the slot zero and produce no MSG_PROPOSAL_ASSIGNED.
const MAX_BATCH_PROPOSALS: usize = 256;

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

/// Leader-only admin ops a follower may have forwarded to its leader and
/// not yet heard back about. A full table answers the next one
/// `ADMIN_STATUS_NOT_LEADER` (retryable) rather than queueing it.
const ADMIN_FWD_SLOTS: usize = 4;
/// How long a forwarded admin op waits for its leader's answer before it
/// is answered `ADMIN_STATUS_NOT_LEADER`. Every op it can carry is
/// idempotent at the leader (re-adding a learner or voter it already
/// has answers OK), so a retry after a lost answer is safe.
const ADMIN_FWD_DEADLINE_MS: u64 = 2_000;

/// A leader-only admin op forwarded to the leader.
#[derive(Clone, Copy)]
struct ForwardedAdmin {
    /// 0 = empty; the operations command id it answers.
    command_id: u32,
    deadline_ms: u64,
    /// The status owed on `admin_applied`, once known (`answered`).
    status: u8,
    answered: bool,
}

impl ForwardedAdmin {
    const fn empty() -> Self {
        Self {
            command_id: 0,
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

use super::abi::contracts::storage::fs::seek;
// FS opcodes
const FS_OPEN: u32 = super::abi::registry::fs::OPEN;
/// Write-side opener: creates the file if absent (FS_OPEN is read-only-
/// if-exists). Required for the root-level metadata file on bare-metal
/// FAT32, which has no mkdir for the default `raft/meta` parent.
const FS_OPEN_CREATE: u32 = super::abi::registry::fs::OPEN_CREATE;
/// FS answer::RETRY: provider present but still initialising (fat32 reading the BPB
/// on a pi5 cold boot). `load_metadata` must retry rather than treat this as
/// "no metadata" — otherwise a recovering node restarts fresh.
const FS_WRITE: u32 = super::abi::registry::fs::WRITE;
const FS_FSYNC: u32 = super::abi::registry::fs::FSYNC;
const FS_CLOSE: u32 = super::abi::registry::fs::CLOSE;
const FS_SEEK: u32 = super::abi::registry::fs::SEEK;
/// Directory create (single-level, EXISTS-idempotent on the linux
/// provider; bare-metal FAT32 answers UNKNOWN_OP). Used once per boot to
/// self-heal a missing `raft/` parent in dir-mode persistence.
const FS_MKDIR: u32 = super::abi::registry::fs::MKDIR;
/// Durable publication of a parent-directory entry
/// (`modules/sdk/contracts/storage/fs.rs::{FSYNC_NAME, caps::FSYNC_NAME}`).
/// `FS_FSYNC` makes a slot's bytes durable through its descriptor; the
/// name that lets the next boot open the slot at all is a separate
/// fence, and it is the one that matters on first creation.
const FS_FSYNC_NAME: u32 = super::abi::registry::fs::FSYNC_NAME;
const FS_CAPS: u32 = super::abi::registry::fs::CAPS;
const FS_CAP_FSYNC_NAME: u32 = 1 << 11;

/// `name_fence` postures — 0 = auto (fence where the provider
/// advertises `caps::FSYNC_NAME`, meter the publications it cannot
/// fence), 1 = strict (refuse to create a slot whose name the provider
/// cannot fence).
const NAME_FENCE_STRICT: u8 = 1;

/// `name_fence_probe` / `RAFT_NAME_FENCE` dispositions.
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
//   single-partition graphs (partition_id = 0):  <meta_dir>/meta
//   per-partition graphs   (partition_id = N>0): <meta_dir>/p<NNNN>/meta
// (`meta_dir` param, default `raft`)
// Width is enough for u16; we'll never have more than 65k partitions
// per node and the volatile-FS provider keys files by hash of path.
//
/// Number of metadata slots. Each slot is a SEPARATE FILE so that the
/// two records never share a read-modify-write unit: a persist rewrites
/// one file's data cluster, and a torn or lost sector there damages
/// that slot alone. Two records packed into one file share that unit
/// and fail together — one failure unit wearing two names, not
/// redundancy.
///
/// The records are only half of it: the namespace that finds them has
/// its own failure unit. On FAT32 a directory entry is 32 bytes inside
/// a 512-byte directory sector, and two entries in one directory
/// routinely share one — so minting the second name mutates a sector
/// the first name already occupies.
///
/// `materialize_meta_slots` therefore creates BOTH files, sizes both,
/// and fences both names before any non-neutral generation is adopted.
/// That is what makes the pair independent from the first adopted
/// generation onward: every later persist seeks to 0 and overwrites
/// fixed-size data in a file that already has its size and its cluster
/// chain, so no publication ever touches the directory again. Doing it
/// lazily instead would put the second name's creation AFTER the first
/// generation was adopted and durable, which is precisely when there is
/// something to lose.
const META_SLOTS: usize = 2;

/// Slot record magic and format id.
const META_MAGIC: u32 = 0x4D54_4652;
const META_FORMAT_ID: u16 = 1;

/// Slot record size.
///
/// Layout (64 bytes):
///   `[magic:u32][format:u16][pad:u16][generation:u64][term:u64]
///    [voted_for:i8][current_voters:u8][joint_voters:u8][joint_active:u8]
///    [durable_index:u64][durable_term:u64][reserved:16][crc32c:u32]`
///
/// The CRC covers bytes `0..60`. The pad (`6..8`) and the reserved bytes
/// (`44..60`) are zero in every record this build writes; a record that
/// carries anything there was written by another build.
const META_SLOT_SIZE: usize = 64;
const META_CRC_OFF: usize = 60;

/// What one metadata slot holds, decided from its bytes alone. The checks
/// run magic → CRC → format id and pad, so an intact record from another
/// build (`Unknown`) is told apart from a torn or foreign file
/// (`Damaged`).
#[derive(Clone, Copy)]
enum SlotState {
    /// `FS_OPEN` answered NOT_FOUND.
    Absent,
    /// Magic, CRC, format id and pad all check out.
    Valid(MetaRecord),
    /// Magic and CRC check out, but the format id is not this build's or
    /// the pad is not zero: an intact record another build wrote.
    Unknown,
    /// Present but short, with the wrong magic, or failing its CRC.
    Damaged,
}

/// How the boot load resolves from the two slots.
enum MetaDecision {
    /// Adopt this slot's record: the highest valid generation.
    Adopt(u8, MetaRecord),
    /// Nothing to adopt and nothing refused: fresh, unless a legacy flat
    /// record is present (the caller checks).
    Fresh,
    /// Refuse to boot (`META_REFUSED_*`).
    Refuse(u8),
}

/// Why raft refused to boot on its metadata (`meta_refused`); 0 = it did
/// not. Recovery is replace-node: no local action can recover the term
/// and vote the record held.
pub const META_REFUSED_NONE: u8 = 0;
/// Slot 0 holds an intact record of another format (slot 1: `+1`).
pub const META_REFUSED_UNKNOWN_SLOT0: u8 = 1;
pub const META_REFUSED_UNKNOWN_SLOT1: u8 = 2;
/// Both slots are damaged. The two-slot scheme writes one at a time, so
/// this is media damage, not a crash.
pub const META_REFUSED_DAMAGED: u8 = 3;
/// No slot, but a legacy flat record (`RAFT<pppp>.MET` / `<dir>/meta`):
/// a store this build has no decode path for.
pub const META_REFUSED_FLAT: u8 = 4;

/// Longest metadata path: the `meta_dir` directory and the longest name
/// built under it (`/p<NNNN>/meta<slot>`, 12 bytes). Derived from
/// `STORE_DIR_MAX`, so a builder never truncates a name.
const META_PATH_MAX: usize = STORE_DIR_MAX + 16;
/// Persist metadata on the durable-ack path at most once per this many
/// durable-index advances (a crash loses at most this much of the durable
/// *hint*; the WAL replay re-derives the exact durable index on recovery).
const META_PERSIST_STRIDE: Index = 64;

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
    pub out_metrics: i32,              // out[3]: MetricsPayload (shared module port)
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
    /// Deliberately NOT persisted in the meta slot. Meta carries
    /// election-safety state, and a learner is already barred from
    /// campaigning by its absence from `current_voters`. The learner
    /// set is leader-side replication state and is restored by
    /// replaying `CONFIG_CHANGE_OP_LEARNER` entries from the log, which
    /// happens before this node can lead.
    learners: NodeSet,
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
    /// and serves reads, but does NOT trigger election timeouts or grant
    /// votes. The flag clears if a later config change re-adds the node to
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
    /// A `MSG_WAL_COMPACT_BEFORE` the control channel has not taken yet
    /// (`0` = none). Edge-triggered — it is raised once, by a snapshot
    /// install or a local snapshot, and nothing raises it again until
    /// the NEXT snapshot. A dropped one therefore leaves the WAL holding
    /// every retired segment until then, so it is retried each step
    /// instead. Highest index wins: the floor is monotone, so a later
    /// signal supersedes an earlier one that has not landed.
    compact_before_pending: u64,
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
    /// Highest index verified against the current leader's log: the
    /// index of the last AppendEntries this node answered with success.
    /// Everything at or below it is known to agree with the leader, so
    /// a durability report may name it; the tip may not, because after
    /// a restart or a leader change the tip can carry a suffix the
    /// leader will overwrite. Reset to `commit_index` when the leader
    /// or the term changes.
    matched_index: Index,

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
    /// 1 = persist metadata to a ROOT-level 8.3 file (`RAFT<pppp>.MET`)
    /// via FS_OPEN_CREATE, mirroring `wal.root_path`. Required on bare-metal
    /// FAT32 (no mkdir, so the `raft/meta` path can't be created). Default 0
    /// keeps the `raft/meta` layout for the linux volatile-FS provider.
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
    /// RAFT_META_WRITE_ERRORS). Transient answer::RETRY outcomes are not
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
    /// Counter behind `RAFT_NAME_UNFENCED`: slot names published without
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
    /// Set true by load_metadata on a recovery boot (persisted durable
    /// index > 0). On the first step after the WAL hands over its high-water, raft
    /// raises the apply horizon to the recovered durable base so apply seeds
    /// its horizon there — otherwise it would gap (expecting index 1 while
    /// the WAL replay re-acks committed entries at the recovered base) and
    /// never apply post-recovery commits. Cleared once the raise lands.
    /// (The recovery floor here is the durable index; a state machine with a
    /// persisted *applied* snapshot index would seed from that instead.)
    pending_recovery_reset: bool,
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
    /// Diagnostic: the log index raft loaded from RAFT0000.MET at boot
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
    /// Boot load: phase (`ML_*`), next slot, descriptor, bytes read, the
    /// buffer, and the best record seen so far.
    ml_phase: u8,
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
    /// Count of flush deferrals — emitted as RAFT_FLUSHES_DEFERRED.
    flushes_deferred: u32,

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
    /// Cluster-wide durability mode hint (Strict=0 / GroupFsync=1 / Relaxed=2).
    /// Currently informational — not yet plumbed through the commit component.
    durability_mode: u8,
    /// out[15]: this node's quorum-durable horizon, as
    /// MSG_DURABILITY_PROOF. See the manifest for why consensus emits a
    /// signal `durability` already produces: the ledger's version exists
    /// only on the leader.
    pub out_durable_horizon: i32,
    /// Target of a pending `TimeoutNow` leadership transfer, or
    /// [`NO_TRANSFER`]. The leader emits MSG_TIMEOUT_NOW once it next
    /// reaches the heartbeat path, then clears this slot. Replica 0 is a
    /// real replica, so "none" cannot be 0.
    pending_transfer_to: u8,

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
    last_metrics_ms: u64,
    /// Append→commit timestamp ring for `clustor.raft.commit_latency_ms`.
    /// Keyed by `log_index % COMMIT_TS_RING`; the parallel `commit_ts_us`
    /// array holds the leader-local `dev_micros` stamp taken when the entry
    /// was appended. On commit-advance the matching slot's age is folded
    /// into `commit_latency_buckets` and cleared.
    commit_ts_index: [Index; COMMIT_TS_RING],
    commit_ts_us: [u64; COMMIT_TS_RING],
    commit_latency_buckets: [u32; wire::hist::COMMIT_LATENCY_US.len() + 1],
    /// Kernel-ring twin of the above: the same latencies classified against
    /// `COMMIT_LATENCY_RING_US` (16 buckets, its own deliberate ladder —
    /// see wire::hist), emitted per slot as a METRIC_HISTOGRAM_16.
    pub ring_commit_buckets: [u64; wire::hist::COMMIT_LATENCY_RING_US.len() + 1],

    // ── Leader-state hint ───────────────────────────────────
    // Last (leader_id, term) we broadcast on `leader_state`. Re-emit
    // only on change so the channel doesn't burn cycles on steady
    // state. -2 means "never broadcast yet".
    last_hint_leader_id: i8,
    last_hint_term: Term,

    // ── Scratch ─────────────────────────────────────────────
    msg_buf: [u8; 4096],
}

// ── Simple PRNG for election jitter (xorshift32) ────────────
fn xorshift32(state: &mut u32) -> u32 {
    let mut x = *state;
    if x == 0 {
        x = 0xDEAD_BEEF;
    }
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x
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
    s.out_metrics = -1;
    s.out_proposal_assigned = -1;
    s.out_leader_state = -1;
    s.out_admin_applied = -1;
    s.out_wal_compact = -1;

    s.outbox_ae.reset();
    s.outbox_bodies.reset();
    s.commit_in = HorizonLatch::new();
    s.apply_horizon_out = HorizonLatch::new();
    s.apply_reset_out = None;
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
    s.config_fence = 0;
    s.apply_index_hint = 0;
    s.admin_seam_empty = true;
    s.term_first_index = 0;
    s.current_voters = NodeSet::empty();
    s.learners = NodeSet::empty();
    s.joint_voters = NodeSet::empty();
    s.joint_active = false;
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
    s.pending_recovery_reset = false;
    s.meta_load_pending = false;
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
    s.correlation_ids = [0u64; MAX_BATCH_PROPOSALS];
    s.correlation_origin = [ORIGIN_LOCAL; MAX_BATCH_PROPOSALS];
    s.strict_fallback = false;
    s.voted_for = REPLICA_NONE;
    s.frozen = false;
    s.meta_fs_step = false;
    s.ml_phase = ML_SLOTS;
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
        current_voters: 0,
        joint_voters: 0,
        joint_active: false,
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
    s.proposals_received = 0;
    s.entries_appended = 0;
    s.elections_started = 0;
    s.proposals_dropped_frozen = 0;
    s.proposals_dropped_strict = 0;
    s.forwards_dropped = 0;
    s.last_metrics_ms = 0;
    s.commit_ts_index = [0; COMMIT_TS_RING];
    s.commit_ts_us = [0; COMMIT_TS_RING];
    s.commit_latency_buckets = [0u32; wire::hist::COMMIT_LATENCY_US.len() + 1];
    s.ring_commit_buckets = [0u64; wire::hist::COMMIT_LATENCY_RING_US.len() + 1];
    s.last_hint_leader_id = -2;
    s.last_hint_term = 0;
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
    // learner — it neither campaigns nor votes — until the group's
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
        // would discard a term and vote that are still on disk.
        s.meta_load_pending = load_metadata(s, sys);
    }

    // Set initial election deadline, jittered per node AND per hosted
    // group: an unjittered first deadline synchronises the first
    // election wave whenever a whole cluster (re)boots together, and an
    // engine hosting K groups would otherwise start K elections on the
    // same tick.
    let mut seed =
        (now as u32) ^ ((s.self_id as u32) << 16) ^ ((s.partition_id as u32) << 8) ^ 0xBEEF;
    let half_timeout = (s.election_timeout_ms as u32 / 2).max(1);
    let jitter = (xorshift32(&mut seed) & (half_timeout.next_power_of_two() - 1)) as u64;
    s.election_deadline_ms = now + s.election_timeout_ms as u64 + jitter;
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

    // 0. Recovery seeding: fast-forward apply to the recovery BASE so it
    //    resumes applying post-recovery commits instead of gapping from
    //    apply_index=0. The base is the FIXED recovered high-water
    //    (`replay_hw_received` for the WAL-handshake path, or the
    //    persisted hint `last_log_index` for the legacy no-edge path)
    //    — NOT the live `last_log_index`, which would drift forward once
    //    intake resumes and make apply skip freshly-appended bodies.
    //    Crucially, on the WAL-handshake path we keep `awaiting_replay`
    //    set until THIS raise, so no new entry is appended before apply
    //    has been seeded to the base; that keeps the post-recovery body
    //    stream gap-free in order. The horizon latch is always
    //    deliverable, so it collapses to
    //    one raise.
    if s.pending_recovery_reset {
        let high_water = if s.replay_hw_received > 0 {
            s.replay_hw_received
        } else {
            s.last_log_index
        };
        // Crash recovery is NOT a snapshot install: the committed
        // entries up to `high_water` still live in the WAL and their
        // bodies must be REPLAYED into the (volatile) apply consumers,
        // not skipped. So we advance apply's commit_horizon to
        // `high_water` with a normal horizon raise (which leaves
        // its apply_index at the recovery floor — 0, or a snapshot
        // index if one was installed first); its refetch loop then
        // pulls each body back from the WAL and applies it in order.
        // Using the apply RESET latch here (snapshot semantics)
        // would jump apply_index past the bodies and the state machine
        // would never see the recovered entries.
        s.apply_horizon_out.raise(s.last_log_term, high_water);
        s.pending_recovery_reset = false;
        // Horizon is seeded — now it is safe to accept new proposals.
        s.awaiting_replay = false;
    }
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

    // 4. Role-specific logic
    match s.role {
        ROLE_FOLLOWER => step_follower(s, sys, now),
        ROLE_CANDIDATE => step_candidate(s, sys, now),
        ROLE_LEADER => step_leader(s, sys, now),
        _ => {}
    }

    // 5. If we're stepping down via leader transfer, fire TimeoutNow.
    emit_timeout_now_if_pending(s, sys);

    // 6. Emit metrics periodically
    emit_metrics(s, sys, now);

    // 7. Broadcast a leader-state hint on every change so the codec
    //    can short-circuit non-leader proposals with CLIENT_REJECT_NOT_LEADER.
    emit_leader_hint(s, sys);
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

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Drain forwarded proposals from their own inbox. Leader-only work —
/// the handlers refuse on a follower — bounded by one inbox depth per
/// step, matching what a follower relays per step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn process_forwards(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for _ in 0..inbox::INBOX_DEPTH {
        let Some((msg_type, plen)) = s.inbox_fwd.next(sys, &mut s.msg_buf) else {
            break;
        };
        if plen == 0 && msg_type == 0 {
            break;
        }
        s.rpc_total = s.rpc_total.wrapping_add(1);
        match msg_type {
            wire::MSG_PROPOSAL_FORWARD => handle_proposal_forward(s, sys, plen, now),
            wire::MSG_PROPOSAL_FORWARD_TAGGED => handle_proposal_forward_tagged(s, sys, plen, now),
            _ => {}
        }
    }
}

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

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn handle_read_index_probe(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let pl = plen as usize;
    let (probe_id, term) = match wire::decode_read_index_probe(&s.msg_buf[..pl]) {
        Some(v) => v,
        None => return,
    };
    // A follower acknowledges the probe iff the caller's term is at
    // least our own term. If it's higher, we step down — same rule as
    // for AE. A stale probe (term < ours) is dropped silently.
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    if term < s.current_term {
        return;
    }
    if s.out_rpc < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_rpc) {
        return;
    }
    let mut resp = [0u8; 17];
    wire::encode_read_index_probe_resp(&mut resp, probe_id, s.current_term, s.self_id);
    let target = if s.leader_id >= 0 {
        s.leader_id as u8
    } else {
        wire::TARGET_BROADCAST
    };
    rpc_send(s, sys, target, wire::MSG_READ_INDEX_PROBE_RESP, &resp);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn handle_read_index_probe_resp(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    if s.role != ROLE_LEADER {
        return;
    }
    let pl = plen as usize;
    let (probe_id, term, replica) = match wire::decode_read_index_probe_resp(&s.msg_buf[..pl]) {
        Some(v) => v,
        None => return,
    };
    if term > s.current_term {
        become_follower(s, sys, term);
        return;
    }
    if (replica as usize) >= MAX_NODES {
        return;
    }
    // Same ballot rule as elections: only active voters confirm a
    // ReadIndex fence (and both sets must confirm while joint).
    let in_ballot =
        s.current_voters.contains(replica) || (s.joint_active && s.joint_voters.contains(replica));
    if !in_ballot {
        return;
    }
    for i in 0..MAX_INFLIGHT_PROBES {
        let probe_id_slot = s.probes[i].probe_id;
        if probe_id_slot == 0 || probe_id_slot != probe_id {
            continue;
        }
        if !s.probes[i].started || s.probes[i].term != s.current_term {
            continue;
        }
        s.probes[i].votes.insert(replica);
        if set_majority(
            s.probes[i].votes,
            s.current_voters,
            s.joint_voters,
            s.joint_active,
            s.sites,
        ) {
            let commit = s.probes[i].snapshot_commit;
            finish_probe(s, sys, i, commit, true);
        }
        return;
    }
}

/// Leader side of follower ReadIndex: a follower forwarded a
/// linearizable read. Served by the same leadership-confirm round as a
/// local read; the answer travels back to `origin` instead of to this
/// node's apply queue. Refused at once when this node does not lead
/// the follower's term — the follower refuses its read retryably.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn handle_read_index_req(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let pl = plen as usize;
    let Some((read_id, term, origin)) = wire::decode_read_index_req(&s.msg_buf[..pl]) else {
        return;
    };
    if read_id == 0 || (origin as usize) >= MAX_NODES || origin == s.self_id {
        return;
    }
    // Raft §5.1 holds for this RPC as for every other.
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    if s.role != ROLE_LEADER || term != s.current_term {
        log_static(sys, b"[raft] read fwd refused: not leader of term");
        send_read_index_resp(s, sys, origin, read_id, s.current_term, 0, false);
        return;
    }
    open_probe(s, sys, origin, read_id, now);
}

/// Follower side of follower ReadIndex: the leader's answer to a read
/// this node forwarded. Armed only while this node is still a follower
/// of the same leader in the same term it asked in; anything else —
/// a refusal, an answer from a deposed leader, a term that moved
/// underneath the read — refuses the read retryably. Never stale: the
/// index is the leader's quorum-confirmed commit index, and apply holds
/// the read until this node has applied through it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn handle_read_index_resp(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let pl = plen as usize;
    let Some((read_id, term, read_index, granted)) = wire::decode_read_index_resp(&s.msg_buf[..pl])
    else {
        return;
    };
    if read_id == 0 {
        return;
    }
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    let Some(i) = s.fwd_reads.iter().position(|f| f.read_id == read_id) else {
        return;
    };
    let f = s.fwd_reads[i];
    s.fwd_reads[i] = ForwardedRead::empty();
    let honoured = granted
        && term == f.term
        && s.current_term == f.term
        && s.role == ROLE_FOLLOWER
        && s.leader_id == f.leader as i8;
    if !honoured {
        log_static(sys, b"[raft] read fwd refused");
    }
    emit_read_probe_reply(
        s,
        sys,
        f.correlation_id,
        if honoured { read_index } else { 0 },
        honoured,
    );
}

/// Drain strict-ReadIndex probe requests from apply's probe queue
/// (seam E7), ≤4 per step.
///
/// # Safety
///
/// Caller must hold exclusive borrows and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
unsafe fn drain_read_probes(
    s: &mut Raft,
    sys: &SyscallTable,
    probes_in: &mut [u64; PROBE_QUEUE_SLOTS],
    probes_count: &mut u8,
    now: u64,
) {
    flush_reply_backlog(s);
    for _ in 0..4 {
        if *probes_count == 0 {
            break;
        }
        // Admission: every read taken here is owed exactly one reply, so
        // take one only while a reply slot is free for it. What stays on
        // the queue is picked up once apply drains replies.
        if probe_replies_owed(s) >= PROBE_REPLIES_OWED_MAX {
            break;
        }
        let correlation_id = probes_in[0];
        let n = *probes_count as usize;
        for i in 1..n {
            probes_in[i - 1] = probes_in[i];
        }
        *probes_count -= 1;
        if correlation_id == 0 {
            continue;
        }
        start_probe(s, sys, correlation_id, now);
    }
}

/// A linearizable read from this node's apply queue. The leader runs
/// the confirm round itself; a follower that knows its leader forwards
/// the read there (follower ReadIndex); a node with no leader refuses
/// at once so apply rejects the read retryably.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn start_probe(s: &mut Raft, sys: &SyscallTable, correlation_id: u64, now: u64) {
    if s.repairing {
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
    } else if s.role == ROLE_LEADER {
        open_probe(s, sys, ORIGIN_LOCAL, correlation_id, now);
    } else if s.role == ROLE_FOLLOWER && s.leader_id >= 0 && s.leader_id as u8 != s.self_id {
        forward_read(s, sys, correlation_id, now);
    } else {
        dev_log(sys, 3, b"[raft] probe nolead".as_ptr(), 19);
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
    }
}

/// Take a probe slot for a read owed to `origin` (`ORIGIN_LOCAL` or a
/// forwarding follower) and start its round when this leader may.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn open_probe(s: &mut Raft, sys: &SyscallTable, origin: u8, correlation_id: u64, now: u64) {
    let Some(slot_idx) = s.probes.iter().position(|p| p.probe_id == 0) else {
        // Probe table full — refuse, caller retries.
        dev_log(sys, 3, b"[raft] probe full".as_ptr(), 17);
        if origin == ORIGIN_LOCAL {
            emit_read_probe_reply(s, sys, correlation_id, 0, false);
        } else {
            send_read_index_resp(s, sys, origin, correlation_id, s.current_term, 0, false);
        }
        return;
    };
    let probe_id = s.next_probe_id;
    s.next_probe_id = s.next_probe_id.wrapping_add(1).max(1);
    s.probes[slot_idx] = ProbeSlot {
        probe_id,
        correlation_id,
        snapshot_commit: 0,
        term: s.current_term,
        votes: NodeSet::empty(),
        deadline_ms: now + PROBE_TIMEOUT_MS,
        broadcast_sent: false,
        origin,
        started: false,
    };
    advance_probe(s, sys, slot_idx);
}

/// Whether this leader's commit index may serve as a read index: its
/// current-term no-op has committed. Until then the commit index can
/// trail entries the previous leader acknowledged, so a round started
/// now could answer below a completed write. A graph with no WAL edge
/// never lands the no-op and keeps the old behaviour.
fn read_index_ready(s: &Raft) -> bool {
    s.out_log < 0 || (s.term_first_index != 0 && s.commit_index >= s.term_first_index)
}

/// Start probe slot `i`'s round once the leader may answer reads, then
/// push its broadcast. Safe to call every step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn advance_probe(s: &mut Raft, sys: &SyscallTable, i: usize) {
    if !s.probes[i].started {
        if !read_index_ready(s) {
            return;
        }
        let mut votes = NodeSet::empty();
        votes.insert(s.self_id);
        s.probes[i].votes = votes;
        s.probes[i].snapshot_commit = s.commit_index;
        s.probes[i].started = true;
        // Single-voter group: self is the majority.
        if set_majority(
            votes,
            s.current_voters,
            s.joint_voters,
            s.joint_active,
            s.sites,
        ) {
            let commit = s.commit_index;
            finish_probe(s, sys, i, commit, true);
            return;
        }
    }
    // On backpressure the slot stays `broadcast_sent = false` and
    // `expire_probes` retries every step until it lands or the
    // deadline rejects it — never a zombie.
    if !s.probes[i].broadcast_sent {
        broadcast_probe(s, sys, i);
    }
}

/// Answer probe slot `i` to its origin and free the slot.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn finish_probe(s: &mut Raft, sys: &SyscallTable, i: usize, read_index: u64, granted: bool) {
    let slot = s.probes[i];
    s.probes[i] = ProbeSlot::empty();
    if slot.origin == ORIGIN_LOCAL {
        emit_read_probe_reply(s, sys, slot.correlation_id, read_index, granted);
    } else {
        send_read_index_resp(
            s,
            sys,
            slot.origin,
            slot.correlation_id,
            slot.term,
            read_index,
            granted,
        );
    }
}

/// Send the leader's answer to a forwarded read. A write the channel
/// refuses is not retried: the follower's own deadline refuses the
/// read, which is retryable and never stale.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn send_read_index_resp(
    s: &mut Raft,
    sys: &SyscallTable,
    target: u8,
    read_id: u64,
    term: u64,
    read_index: u64,
    granted: bool,
) {
    let mut buf = [0u8; wire::READ_INDEX_RESP_LEN];
    let index = if granted { read_index } else { 0 };
    wire::encode_read_index_resp(&mut buf, read_id, term, index, granted);
    let _ = rpc_send(s, sys, target, wire::MSG_READ_INDEX_RESP, &buf);
}

/// Forward a read to the leader this follower knows for its current
/// term (follower ReadIndex).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn forward_read(s: &mut Raft, sys: &SyscallTable, correlation_id: u64, now: u64) {
    let Some(i) = s.fwd_reads.iter().position(|f| f.read_id == 0) else {
        log_static(sys, b"[raft] read fwd full");
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
        return;
    };
    let read_id = s.next_probe_id;
    s.next_probe_id = s.next_probe_id.wrapping_add(1).max(1);
    s.fwd_reads[i] = ForwardedRead {
        read_id,
        correlation_id,
        term: s.current_term,
        leader: s.leader_id as u8,
        deadline_ms: now + PROBE_TIMEOUT_MS,
        sent: false,
    };
    send_forwarded_read(s, sys, i);
}

/// Offer forwarded read `i` to its leader; marks it sent on success.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn send_forwarded_read(s: &mut Raft, sys: &SyscallTable, i: usize) {
    let f = s.fwd_reads[i];
    let mut buf = [0u8; wire::READ_INDEX_REQ_LEN];
    wire::encode_read_index_req(&mut buf, f.read_id, f.term, s.self_id);
    if rpc_send(s, sys, f.leader, wire::MSG_READ_INDEX_REQ, &buf) {
        s.fwd_reads[i].sent = true;
    }
}

/// Attempt the routed peer broadcast for probe slot `i`; marks the slot
/// sent on success. Safe to call repeatedly.
unsafe fn broadcast_probe(s: &mut Raft, sys: &SyscallTable, i: usize) -> bool {
    if s.out_rpc < 0 {
        return false;
    }
    if !wire_channels::writable(sys, s.out_rpc) {
        return false;
    }
    let mut buf = [0u8; 16];
    wire::encode_read_index_probe(&mut buf, s.probes[i].probe_id, s.probes[i].term);
    if rpc_send(
        s,
        sys,
        wire::TARGET_BROADCAST,
        wire::MSG_READ_INDEX_PROBE,
        &buf,
    ) {
        s.probes[i].broadcast_sent = true;
        true
    } else {
        false
    }
}

/// Refuse every read whose round can no longer be answered — past its
/// deadline, or (leader side) from a term this node no longer leads, or
/// (follower side) asked of a leader this node no longer follows in
/// that term — and push the rest along.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn expire_probes(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..MAX_INFLIGHT_PROBES {
        let slot = s.probes[i];
        if slot.probe_id == 0 {
            continue;
        }
        if now >= slot.deadline_ms || s.role != ROLE_LEADER || slot.term != s.current_term {
            finish_probe(s, sys, i, 0, false);
            continue;
        }
        advance_probe(s, sys, i);
    }
    for i in 0..MAX_INFLIGHT_PROBES {
        let f = s.fwd_reads[i];
        if f.read_id == 0 {
            continue;
        }
        if now >= f.deadline_ms
            || s.role != ROLE_FOLLOWER
            || s.current_term != f.term
            || s.leader_id != f.leader as i8
        {
            s.fwd_reads[i] = ForwardedRead::empty();
            log_static(sys, b"[raft] read fwd expired");
            emit_read_probe_reply(s, sys, f.correlation_id, 0, false);
            continue;
        }
        if !f.sent {
            send_forwarded_read(s, sys, i);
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

/// Replies raft owes apply: reads it holds in a local probe slot or a
/// forwarded-read slot, plus replies queued or backlogged for apply.
/// A probe slot a follower's forwarded read holds is owed to that
/// follower over the wire, not to apply, and is not counted.
fn probe_replies_owed(s: &Raft) -> usize {
    let local = s
        .probes
        .iter()
        .filter(|p| p.probe_id != 0 && p.origin == ORIGIN_LOCAL)
        .count();
    let forwarded = s.fwd_reads.iter().filter(|f| f.read_id != 0).count();
    local + forwarded + s.reply_backlog_len as usize + s.probe_reply_count as usize
}

/// Move backlogged replies into the E8 queue, oldest first, while it has
/// room.
fn flush_reply_backlog(s: &mut Raft) {
    let n = s.reply_backlog_len as usize;
    let mut moved = 0usize;
    while moved < n && (s.probe_reply_count as usize) < PROBE_QUEUE_SLOTS {
        s.probe_reply_out[s.probe_reply_count as usize] = s.reply_backlog[moved];
        s.probe_reply_count += 1;
        moved += 1;
    }
    if moved == 0 {
        return;
    }
    s.reply_backlog.copy_within(moved..n, 0);
    s.reply_backlog_len = (n - moved) as u8;
}

/// Queue a probe reply for apply (seam E8). Lossless: a reply that finds
/// the queue full (or replies already waiting ahead of it) waits in
/// `reply_backlog`, which the E7 admission keeps from overflowing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
unsafe fn emit_read_probe_reply(
    s: &mut Raft,
    sys: &SyscallTable,
    correlation_id: u64,
    confirmed_commit: u64,
    confirmed: bool,
) {
    let reply = (correlation_id, confirmed_commit, confirmed as u8);
    if s.reply_backlog_len == 0 && (s.probe_reply_count as usize) < PROBE_QUEUE_SLOTS {
        s.probe_reply_out[s.probe_reply_count as usize] = reply;
        s.probe_reply_count += 1;
        return;
    }
    let n = s.reply_backlog_len as usize;
    if n < PROBE_REPLIES_OWED_MAX {
        s.reply_backlog[n] = reply;
        s.reply_backlog_len += 1;
    } else {
        // Unreachable while the E7 admission holds; logged rather than
        // assumed, so a broken invariant is visible.
        log_static(sys, b"[raft] probe reply overflow");
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// React to a leader-transfer TimeoutNow: bump term immediately and
/// start an election. Drop stale requests where the sender's term is
/// behind ours.
unsafe fn handle_timeout_now(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let plen = plen as usize;
    if plen < 8 {
        return;
    }
    let caller_term = u64::from_le_bytes([
        s.msg_buf[0],
        s.msg_buf[1],
        s.msg_buf[2],
        s.msg_buf[3],
        s.msg_buf[4],
        s.msg_buf[5],
        s.msg_buf[6],
        s.msg_buf[7],
    ]);
    if caller_term < s.current_term {
        return;
    }
    // A transfer cannot make an unrecovered tip safe to campaign on.
    // Refused here as well as in `start_election` so the deadline is
    // never pulled into the past on this node's behalf: leaving it
    // where it is means the ordinary timeout applies once the WAL has
    // answered, instead of an election firing the moment it does.
    if replay_hold(s) {
        dev_log(sys, 2, b"[raft] timeout_now held".as_ptr(), 23);
        return;
    }
    dev_log(sys, 3, b"[raft] timeout_now".as_ptr(), 18);
    // Force-start an election by advancing the deadline into the past
    // and clearing votes. The normal candidate path will pick up.
    s.election_deadline_ms = now;
    s.votes_granted.clear();
    s.votes_rejected.clear();
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn drain_snapshot_installed(s: &mut Raft, sys: &SyscallTable) {
    if s.in_snapshot_installed < 0 {
        return;
    }
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_snap.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type != wire::MSG_SNAPSHOT_INSTALLED {
            continue;
        }
        let (term, last_idx, last_term, membership, state) =
            match wire::decode_snapshot_installed(&s.msg_buf[..plen as usize]) {
                Some(t) => t,
                None => continue,
            };
        // At or past this snapshot point already → this is a LOCAL
        // snapshot of our own log (the leader/steady-state path: wal's
        // rotation trigger → snapshot component → installed_local), not a
        // peer install. No state fast-forward is owed — the log already
        // covers the snapshot — but the WAL compaction floor is: without
        // this leg a leader never retires segments (the follower-install
        // path below is unreachable for own-log snapshots, so `[wal]
        // compacted` never fired on a leader). Clamp the floor to
        // `commit_index`: the trigger carries the rotation-time APPEND
        // high-water, and an uncommitted suffix can still be truncated by
        // conflict repair (§5.3) — compaction must never outrun commit.
        // `compact_before` is idempotent/monotonic, so duplicate or
        // out-of-order installs are harmless here.
        if last_idx <= s.last_log_index {
            // A snapshot that carries application state is captured at an
            // applied index, so everything at or below `last_idx` is
            // committed and the state machine already holds it. When that
            // sits above `commit_index`, commit is at least there and apply
            // starts above it. The case is a boot restore: `load_metadata`
            // seeds `last_log_index` from the persisted durable watermark,
            // above the snapshot the state was rebuilt from, while
            // `commit_index` is still 0; left there, apply asks for the log
            // below the snapshot, which the floor retired, and the replay
            // wedges. A manifest alone must not base anything: its index
            // is where a rotation reached, which can run ahead of commit,
            // and only the floor clamp below applies to it.
            if state && last_idx > s.commit_index {
                dev_log(sys, 3, b"[raft] snap base".as_ptr(), 16);
                advance_follower_commit(s, sys, last_idx);
                emit_apply_reset(s, sys, last_term, last_idx);
            }
            let floor = if last_idx < s.commit_index {
                last_idx
            } else {
                s.commit_index
            };
            if floor > 0 {
                dev_log(sys, 3, b"[raft] snap local".as_ptr(), 17);
                emit_wal_compact_before(s, sys, floor);
            }
            continue;
        }
        // A peer's snapshot from an old term: ignore. (An own-log
        // snapshot took the branch above whatever its term: a boot
        // restores one captured in an earlier term, and it is this log's
        // own state all the same.)
        if term < s.current_term {
            continue;
        }
        dev_log(sys, 3, b"[raft] snap install".as_ptr(), 19);
        s.last_log_index = last_idx;
        s.last_log_term = last_term;
        // The snapshot subsumes every entry up to `last_idx`; the local
        // WAL never held them and can never ack them. Without this
        // fast-forward the unacked-window gate (MAX_WAL_UNACKED)
        // compares a post-install log tip against a durable index of 0
        // and answers `busy` to every catch-up append forever — a
        // rebuilt follower would install the image and then never
        // resume the replication stream.
        if last_idx > s.local_durable_index {
            s.local_durable_index = last_idx;
            s.local_durable_term = last_term;
        }
        if last_idx > s.commit_index {
            // Mirror the follower-commit path so apply learns about the
            // fast-forward. advance_follower_commit must observe the OLD
            // commit_index (its monotone guard returns early otherwise)
            // — it performs the `commit_index = last_idx` update itself.
            advance_follower_commit(s, sys, last_idx);
        }
        // The snapshot subsumes the config entries up to `last_idx` too,
        // which this replica will never apply: its configuration is the
        // snapshot's.
        adopt_membership(s, sys, membership);
        save_metadata(s, sys);
        // Emit the apply-pipeline reset and the WAL compact-before
        // signal. Both are post-snapshot housekeeping; ignore
        // unwired ports.
        emit_apply_reset(s, sys, last_term, last_idx);
        emit_wal_compact_before(s, sys, last_idx);
    }
}

/// E6 RESET seam (was MSG_APPLY_PIPELINE_RESET on `commit_advanced`):
/// latch the snapshot-install reset for apply, which consumes it at
/// the top of its step. Always deliverable.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
unsafe fn emit_apply_reset(s: &mut Raft, _sys: &SyscallTable, term: u64, index: u64) {
    s.apply_reset_out = Some((term, index));
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn emit_wal_compact_before(s: &mut Raft, sys: &SyscallTable, before_index: u64) {
    if s.out_wal_compact < 0 {
        return;
    }
    if before_index > s.compact_before_pending {
        s.compact_before_pending = before_index;
    }
    flush_wal_compact_before(s, sys);
}

/// Re-offer the outstanding compact-before signal. Called every step so
/// a refused one is not lost until the next snapshot happens to raise
/// another.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn flush_wal_compact_before(s: &mut Raft, sys: &SyscallTable) {
    if s.compact_before_pending == 0 || s.out_wal_compact < 0 {
        return;
    }
    let buf = s.compact_before_pending.to_le_bytes();
    let n = wire_channels::channel_write_msg(
        sys,
        s.out_wal_compact,
        wire::MSG_WAL_COMPACT_BEFORE,
        &buf,
    );
    if n > 0 {
        s.compact_before_pending = 0;
    }
}

/// Ask the WAL to discard every entry strictly after `truncate_keep`
/// (Raft §5.3). Rides the shared `wal.compact_before` control channel.
///
/// This is a REQUEST, not an effect: the tip is rewound only when the
/// correlated `MSG_WAL_TRUNCATE_ACK` reports the new tail durable. A
/// channel that cannot take the frame, or takes only part of it, leaves
/// `truncate_emit_pending` set so the next step re-sends — the request
/// is never silently dropped, because dropping it while the tip stayed
/// rewound is exactly how a node accepts a replacement suffix the WAL
/// never made room for.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and a `&SyscallTable` whose
/// function pointers reach live kernel routines per the module ABI.
unsafe fn emit_wal_truncate_after(s: &mut Raft, sys: &SyscallTable) {
    if !s.truncate_pending || s.out_wal_compact < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_wal_compact) {
        s.truncate_emit_pending = true;
        return;
    }
    let mut buf = [0u8; wire::WAL_TRUNCATE_AFTER_LEN];
    wire::encode_wal_truncate_after(&mut buf, s.truncate_keep, s.truncate_req_id);
    let n = wire_channels::channel_write_msg(
        sys,
        s.out_wal_compact,
        wire::MSG_WAL_TRUNCATE_AFTER,
        &buf,
    );
    s.truncate_emit_pending = n <= 0;
    if n > 0 {
        s.truncate_delivered = true;
    }
}

/// Give up on a truncation the control channel never accepted. Only
/// callable while the request is undelivered, which is what makes it
/// safe: the WAL never received this request id, so it cannot be
/// retiring anything for it, and both sides still hold the same suffix.
/// The log keeps that suffix, so the only thing this node can honestly
/// do with the leader's replacement entries is refuse them — which the
/// ordinary log-match NACK does once the hold is gone. Counted as a
/// refusal (`RAFT_TRUNCATE_NACKS`): the new tail was never persisted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn abandon_truncate(s: &mut Raft, sys: &SyscallTable) {
    s.truncate_pending = false;
    s.truncate_emit_pending = false;
    s.truncate_nacks = s.truncate_nacks.saturating_add(1);
    dev_log(sys, 2, b"[raft] truncate abandon".as_ptr(), 23);
}

/// Apply a correlated truncation ack. Only an ack naming the pending
/// request's id AND keep index releases the rewind; a stale or
/// mismatched ack is ignored, so a repeated or reordered answer can
/// never authorise a truncation that was not the one still in flight.
///
/// A `durable = false` answer means the WAL published nothing: the old
/// suffix is still on disk and still ours, so the request stays pending
/// and is re-sent.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn apply_truncate_ack(
    s: &mut Raft,
    sys: &SyscallTable,
    keep_through: Index,
    req_id: u32,
    durable: bool,
) {
    if !s.truncate_pending || req_id != s.truncate_req_id || keep_through != s.truncate_keep {
        return;
    }
    if !durable {
        s.truncate_nacks = s.truncate_nacks.saturating_add(1);
        s.truncate_emit_pending = true;
        dev_log(sys, 2, b"[raft] truncate nack".as_ptr(), 20);
        return;
    }
    s.truncate_pending = false;
    s.truncate_emit_pending = false;
    // Ordering: every fsync ack for an entry this truncation discards
    // was written to `wal.flushed` ahead of the truncate ack and is
    // consumed by the same FIFO drain, so none can land after the clamp
    // below and undo it. The manifest's `wal_flushed` port records why
    // the two must never be split onto separate edges.
    //
    // The durable watermark counts entries the WAL fsynced, committed or
    // not, so it can sit above the entries this truncation discarded.
    // Left there it would be stamped into every AppendEntriesResponse (the
    // leader credits durability for entries that are gone) and written
    // into the metadata record (the next boot stands for election on a log
    // it does not hold), so it comes down with the tip. The paired term is
    // the one held AT the new tail; unknown reads as 0 rather than
    // inheriting the discarded suffix's term.
    if s.local_durable_index > keep_through {
        s.local_durable_index = keep_through;
        s.local_durable_term = ring_term_at(s, keep_through).unwrap_or(0);
        // The throttled durable-hint persist fires only once the watermark
        // runs a stride ahead of what is on disk; without this the record
        // keeps naming a discarded entry until the log grows back past it.
        if s.meta_persisted_durable > keep_through {
            s.meta_persisted_durable = keep_through;
        }
    }
    if s.last_log_index <= keep_through {
        return;
    }
    // Evict the now-stale ring slots in (keep_through, last_log_index].
    let mut i = keep_through + 1;
    let bound = keep_through + TAIL_TERM_RING as u64 + 1;
    while i <= s.last_log_index && i <= bound {
        let slot = (i & TAIL_TERM_MASK) as usize;
        if s.tail_terms[slot].index == i {
            s.tail_terms[slot].index = 0;
        }
        i += 1;
    }
    s.last_log_index = keep_through;
    s.last_log_term = ring_term_at(s, keep_through).unwrap_or(s.last_log_term);
    s.log_truncations = s.log_truncations.saturating_add(1);
    dev_log(sys, 3, b"[raft] log truncate".as_ptr(), 19);
}

/// Record the term we hold at `index` in the tail ring (called whenever
/// `last_log_index` advances).
#[inline]
fn record_tail_term(s: &mut Raft, index: Index, term: Term) {
    if index == 0 {
        return;
    }
    let slot = (index & TAIL_TERM_MASK) as usize;
    s.tail_terms[slot] = TailTerm { index, term };
}

/// Term stored at `index` in the tail ring, if still resident. `None` means
/// the index is not in the ring window (too old / never seen).
#[inline]
fn ring_term_at(s: &Raft, index: Index) -> Option<Term> {
    if index == 0 {
        return Some(0);
    }
    let slot = (index & TAIL_TERM_MASK) as usize;
    let t = s.tail_terms[slot];
    if t.index == index {
        Some(t.term)
    } else {
        None
    }
}

/// Verdict of a log-matching check (Raft §5.3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogMatch {
    /// Our entry at the index has the leader's term.
    Same,
    /// Our entry at the index has a different term: a divergent suffix
    /// starts at or before it.
    Conflict,
    /// We hold the index but the tail ring has no term for it. Not a
    /// conflict — nothing is known either way — so nothing may be
    /// truncated on it.
    Unverified,
}

/// Compare the entry we hold at `index` with the leader's `term`.
/// Index 0 (before the log) and committed indices match by definition —
/// committed entries are immutable and identical across the cluster, so a
/// disagreement there is impossible in correct Raft.
#[inline]
fn log_term_match(s: &Raft, index: Index, term: Term) -> LogMatch {
    if index == 0 || index <= s.commit_index {
        return LogMatch::Same;
    }
    match ring_term_at(s, index) {
        Some(t) if t == term => LogMatch::Same,
        Some(_) => LogMatch::Conflict,
        None => LogMatch::Unverified,
    }
}

/// Discard the divergent suffix: keep entries through `keep_through`, drop the
/// rest from both our log pointers and the WAL. Refuses to touch committed
/// state (a defensive no-op — callers never request it).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and a `&SyscallTable`
/// whose function pointers reach live kernel routines per the module ABI.
unsafe fn truncate_log_after(s: &mut Raft, sys: &SyscallTable, keep_through: Index, now: u64) {
    if s.last_log_index <= keep_through {
        return;
    }
    // SAFETY INVARIANT: committed entries are immutable. Never truncate at or
    // below commit_index. The log-match checks only ever flag conflicts in the
    // uncommitted tail, so this clamp should be unreachable — it exists so a
    // future caller bug degrades to "do nothing" rather than data loss.
    if keep_through < s.commit_index {
        return;
    }
    // If the WAL truncate request or the ack path is unwired (single-node
    // graphs, or a config that hasn't added the edges), we MUST NOT roll our
    // in-memory log back: doing so without the WAL also discarding the suffix
    // would let the WAL replay both the stale and the re-sent entry, and
    // without the ack edge there is no way to learn that it did. Degrade to
    // the conservative behaviour — leave the log as-is; the caller still
    // NACKs and the leader retries (the pre-conflict-repair path). Truncation
    // is opt-in via wiring.
    if s.out_wal_compact < 0 || s.in_wal_flushed < 0 {
        return;
    }
    s.truncate_keep = keep_through;
    s.truncate_req_seq = s.truncate_req_seq.wrapping_add(1);
    s.truncate_req_id = s.truncate_req_seq;
    s.truncate_pending = true;
    s.truncate_emit_pending = false;
    s.truncate_delivered = false;
    // Bound the wait for the channel to accept the request. The hold
    // itself is not bounded: once the WAL has the request, only its
    // correlated ack releases the tip.
    s.truncate_deadline_ms = now + TRUNCATE_HOLD_TIMEOUTS * s.election_timeout_ms as u64;
    emit_wal_truncate_after(s, sys);
}

/// Consume the quorum-commit horizon latch from the commit component
/// (seam E3). commit dispatches after raft, so this consumes the
/// previous step's raise — one tick of feedback spacing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
unsafe fn drain_commit_in(s: &mut Raft, sys: &SyscallTable) {
    if !s.commit_in.dirty {
        return;
    }
    s.commit_in.dirty = false;
    let term = s.commit_in.term;
    let index = s.commit_in.index;
    if index > s.commit_index {
        let prev = s.commit_index;
        s.commit_index = index;
        // Fold the append→commit age of EVERY entry in this newly-committed
        // range, not just the batch high-water — a group fsync commits many
        // entries at once, so recording only `index` biases the latency
        // histogram. Bounded to the ring depth: only the most recent
        // COMMIT_TS_RING stamps survive, so entries below that window have
        // no live timestamp and are skipped.
        let ring_lo = index.saturating_sub(COMMIT_TS_RING as Index - 1);
        let lo = if prev + 1 > ring_lo {
            prev + 1
        } else {
            ring_lo
        };
        let now = dev_micros(sys);
        let mut e = lo;
        while e <= index {
            let ts_slot = (e as usize) % COMMIT_TS_RING;
            if s.commit_ts_index[ts_slot] == e {
                let lat = now.wrapping_sub(s.commit_ts_us[ts_slot]);
                let b = wire::hist::bucket(&wire::hist::COMMIT_LATENCY_US, lat);
                s.commit_latency_buckets[b] = s.commit_latency_buckets[b].saturating_add(1);
                let rb = wire::hist::bucket(&wire::hist::COMMIT_LATENCY_RING_US, lat);
                s.ring_commit_buckets[rb] = s.ring_commit_buckets[rb].wrapping_add(1);
                s.commit_ts_index[ts_slot] = 0;
                // One in 32, so the append-to-commit age is readable off
                // the log under load without decoding the histogram.
                if e & 31 == 0 {
                    log_p(
                        sys,
                        3,
                        b"[raft] commit age p=",
                        s.partition_id,
                        (b" idx=", e.min(u32::MAX as u64) as u32),
                        (b" us=", lat.min(u32::MAX as u64) as u32),
                    );
                }
            }
            e += 1;
        }
        if term > s.current_term {
            // Shouldn't happen on the leader path — but a higher term
            // must be adopted through the persistence path (term + vote
            // clear + metadata save), never as a bare in-memory bump: an
            // unpersisted term bump lets this node re-vote in the old
            // term after a restart.
            become_follower(s, sys, term);
        }
        // Leader path. Redundant with `durability.quorum_durable`, which
        // agrees here by construction — emitted anyway so the signal is
        // uniform across roles rather than a follower-only special case.
        emit_durable_horizon(s, sys);
    }
}

/// Roll our log tip back to what the WAL actually holds after a continuity
/// rejection (`MSG_WAL_REJECT`, payload = the index the WAL wants next).
///
/// This repairs the divergence rather than papering over it. The discarded
/// tail is uncommitted BY CONSTRUCTION: the WAL never acked those indices, so
/// they were never quorum-durable and no `commit_index` can cover them. A
/// follower re-derives them from the leader's next AppendEntries; a leader
/// re-proposes them. The `keep_through < commit_index` clamp below is the
/// safety net — if it ever fires, the invariant is already broken upstream and
/// refusing to truncate is the conservative choice.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared `&Raft` where the
/// signature uses one) and supply a valid `&SyscallTable` whose function
/// pointers reach live kernel routines per the module ABI.
unsafe fn resync_to_wal(s: &mut Raft, sys: &SyscallTable, expected_index: Index) {
    let keep_through = expected_index.saturating_sub(1);
    if keep_through >= s.last_log_index {
        // Nothing to roll back — the reject raced a truncation that already
        // brought us to (or below) the WAL's tip.
        s.flush_deferred = false;
        return;
    }
    // DELIBERATELY NOT a log rollback. Apply has already consumed the
    // entries above the WAL's tip, so rewinding re-delivers them, and
    // evicting the tail-ring slots makes `log_term_match` disown entries
    // the leader still holds (AE-conflict storms on healthy nodes).
    //
    // The divergence is prevented at its source — the boot-handshake gate in
    // `handle_append_entries` and the `MAX_WAL_UNACKED` bound — so nothing
    // legitimate reaches here. If it does, the node stalls LOUDLY: counted
    // and logged. Clearing the stale deferral keeps intake from wedging
    // behind a flag whose batch is gone.
    s.flush_deferred = false;
    s.wal_resyncs = s.wal_resyncs.saturating_add(1);
    dev_log(sys, 1, b"[raft] wal divergence".as_ptr(), 21);
}

unsafe fn drain_wal_flushed(s: &mut Raft, sys: &SyscallTable) {
    if s.in_wal_flushed < 0 {
        return;
    }
    let mut durable_advanced = false;
    for _ in 0..8 {
        let Some((msg_type, plen)) = s.inbox_flushed.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type == wire::MSG_WAL_NO_SPACE {
            if (plen as usize) >= wire::WAL_NO_SPACE_LEN {
                let full = s.msg_buf[0] != 0;
                if full != s.wal_no_space {
                    s.wal_no_space = full;
                    if full {
                        dev_log(sys, 1, b"[raft] wal full".as_ptr(), 15);
                    } else {
                        dev_log(sys, 2, b"[raft] wal space back".as_ptr(), 21);
                    }
                }
            }
            continue;
        }
        if msg_type == wire::MSG_WAL_REJECT {
            // The WAL refused our append as discontinuous: our log claims
            // entries it never persisted. A successful `channel_write_msg`
            // only proved the frame reached its input channel, never that it
            // was accepted, so this is the ONLY authoritative signal that our
            // tip is a fiction. Resync down to what the WAL actually holds and
            // replay from there.
            if let Some(expected) = wire::decode_wal_reject(&s.msg_buf[..plen as usize]) {
                resync_to_wal(s, sys, expected);
            }
            continue;
        }
        if msg_type == wire::MSG_WAL_TRUNCATE_ACK {
            if let Some((keep, req_id, durable)) =
                wire::decode_wal_truncate_ack(&s.msg_buf[..plen as usize])
            {
                apply_truncate_ack(s, sys, keep, req_id, durable);
            }
            continue;
        }
        if msg_type != wire::MSG_FSYNC_ACK || (plen as usize) < 17 {
            continue;
        }
        // The ack's term is the term of the entry AT `index`. It is the
        // only source that pairs the two, and the metadata record needs
        // exactly that pair.
        let Some((ack_term, index, _replica)) = wire::decode_fsync_ack(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        // The WAL names the term of the entry it fsynced, so the ack is
        // also how the tail ring learns the terms of a replayed log (see
        // `TAIL_TERM_RING`). Own appends recorded the same pair already.
        if ack_term != 0 {
            record_tail_term(s, index, ack_term);
        }
        if index > s.local_durable_index {
            s.local_durable_index = index;
            s.local_durable_term = ack_term;
            durable_advanced = true;
        }
    }
    // Tell the leader the moment the durable index moves past what it
    // has heard. The leader learns follower durability only from
    // AppendEntries responses, and this node answers an AppendEntries
    // BEFORE its WAL fsyncs — so with nothing else in flight the advance
    // rode the next heartbeat, and a commit gated on quorum durability
    // waited up to an interval for it (measured at K=64: 5 ms to ack,
    // 120 ms to commit). The report is a success response at
    // `min(durable, matched)`: the durable index alone can name a
    // suffix the leader is about to overwrite (a restarted node's WAL
    // holds its old tail), and a success at such an index is quorum
    // evidence for an entry the leader never sent us.
    if durable_advanced && s.role == ROLE_FOLLOWER && s.leader_id >= 0 {
        let at = s.local_durable_index.min(s.matched_index);
        if at > 0 {
            send_append_response_at(s, sys, true, false, at);
        }
    }
    // Persist the advanced durable watermark (term/vote/durable index) on the
    // fsync-ack path — but throttled, so we don't add a metadata fsync per
    // entry (which would double the WAL's fsync load and skew throughput).
    // term/vote changes persist eagerly at their own call sites; this only
    // catches durable-index growth. META_PERSIST_STRIDE bounds how much
    // durable progress a crash can lose from the metadata hint (replay
    // re-derives the exact index from the WAL regardless).
    if s.persist_meta != 0
        && s.meta_root_path != 0
        && s.meta_backoff_steps == 0
        && s.local_durable_index >= s.meta_persisted_durable.wrapping_add(META_PERSIST_STRIDE)
    {
        save_metadata(s, sys);
    }
}

/// Consume the WAL's one-shot replay-complete signal. The WAL's reconstructed
/// on-disk high-water is the AUTHORITATIVE recovery point — the persisted
/// metadata `last_log_index` is only a throttled hint that can either lag the
/// true high-water (META_PERSIST_STRIDE rounds down) or, if a crash lost
/// un-replayable tail entries, over-count it. So on a genuine recovery boot
/// (`awaiting_replay`) `last_log_index` resumes exactly at the high-water,
/// apply is re-seeded to that base via the recovery-reset path, and the
/// proposal-intake hold is released so post-recovery traffic continues the
/// recovered index space instead of colliding with it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn drain_wal_replay_complete(s: &mut Raft, sys: &SyscallTable) {
    if s.in_wal_replay_complete < 0 {
        return;
    }
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_replay.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type != wire::MSG_WAL_REPLAY_COMPLETE || (plen as usize) < wire::REPLAY_COMPLETE_LEN
        {
            continue;
        }
        // Slice to the declared payload — see `handle_vote_request`.
        let Some((hw_term, high_water)) = wire::decode_term_index(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        let skipped = s.msg_buf[16] & wire::REPLAY_FLAG_SKIPPED != 0;
        // Only a genuine recovery boot acts on the high-water. A
        // non-recovery graph (fresh WAL emitting hw=0) must not rewind a
        // log raft is legitimately growing — so we gate on `awaiting_replay`,
        // which `load_metadata` set iff we loaded a persisted durable index.
        if s.awaiting_replay {
            // Judged against the pre-crash durable mark, before the
            // resume below overwrites it with the high-water.
            let hint = s.meta_persisted_durable;
            if replay_lost(skipped, high_water, hint, s.durability_mode) {
                enter_repairing(s, sys, high_water, hint);
            }
            s.last_log_index = high_water;
            s.last_log_term = hw_term;
            record_tail_term(s, high_water, hw_term);
            s.local_durable_index = high_water;
            s.local_durable_term = hw_term;
            s.meta_persisted_durable = high_water;
            s.replay_hw_received = high_water;
            // Re-seed apply to the recovered base via the step-0
            // path. The intake hold (`awaiting_replay`) stays SET until
            // that raise is emitted — only then does step-0 clear it — so raft
            // never appends a new entry before apply has been seeded to the
            // base. (For high_water == 0, a fresh skip_replay WAL, there is
            // nothing to seed: release intake immediately.)
            if high_water > 0 {
                s.pending_recovery_reset = true;
            } else {
                s.awaiting_replay = false;
            }
            dev_log(sys, 3, b"[raft] replay resume".as_ptr(), 20);
        }
    }
}

/// Apply committed admin/config entries from apply's seam ring (E9).
/// ≤4 per step.
///
/// # Safety
///
/// Caller must hold exclusive borrows and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
unsafe fn drain_admin_committed(s: &mut Raft, sys: &SyscallTable, admin_in: &mut SeamRing<4096>) {
    for _ in 0..4 {
        // An unannounced result blocks the drain. The ring holds the
        // records behind it, so nothing is lost by waiting, whereas
        // popping past would overwrite the pending status with the next
        // one and leave the first command with no outcome at all.
        if !flush_admin_applied(s, sys) {
            return;
        }
        let (msg_type, plen) = match admin_in.pop(&mut s.msg_buf) {
            Some(v) => v,
            None => break,
        };
        let pl = plen as usize;
        match msg_type {
            wire::MSG_ADMIN_COMMITTED => {
                if pl < 5 {
                    continue;
                }
                let command_id =
                    u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
                let op_code = s.msg_buf[4];
                let status = apply_admin_op(s, op_code, &s.msg_buf as *const _ as *const u8, pl);
                emit_admin_applied(s, sys, command_id, status);
            }
            wire::MSG_CONFIG_COMMITTED => {
                apply_config_change(s, sys, pl);
            }
            _ => {}
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn apply_config_change(s: &mut Raft, sys: &SyscallTable, plen: usize) {
    let (op_code, voters_off, voter_count) = match wire::decode_config_change(&s.msg_buf[..plen]) {
        Some(v) => v,
        None => return,
    };
    let mut new_set = NodeSet::empty();
    for i in 0..voter_count {
        let id = s.msg_buf[voters_off + i];
        if (id as usize) < MAX_NODES {
            new_set.insert(id);
        }
    }
    match op_code {
        wire::CONFIG_CHANGE_OP_JOINT => {
            // Replay dedup: applying the same joint entry twice (log
            // replay, duplicate committed-entry delivery) must not
            // re-queue a duplicate C_new proposal.
            if s.joint_active && s.joint_voters.0 == new_set.0 {
                return;
            }
            // Enter joint state: keep current voters, layer new set
            // as joint. Subsequent quorum checks require both.
            s.joint_voters = new_set;
            s.joint_active = true;
            // Joint-consensus completeness: the leader queues the C_new
            // proposal so the next `step_leader` tick emits it
            // automatically. Followers ignore this slot — they only
            // see the C_new entry once the leader replicates it.
            if s.role == ROLE_LEADER {
                s.pending_new_voters = new_set;
                s.pending_new_voters_set = true;
            }
        }
        wire::CONFIG_CHANGE_OP_NEW => {
            // Replay dedup: an identical C_new against an already-exited
            // joint state is a replayed entry — idempotent, skip.
            if !s.joint_active && s.current_voters.0 == new_set.0 {
                return;
            }
            // Exit joint state: install new voters as current,
            // clear joint overlay. If our own id was removed from the
            // new set, step down to a non-voting follower AND enter
            // learner mode so we don't start elections or grant votes.
            s.current_voters = new_set;
            s.joint_voters = NodeSet::empty();
            s.joint_active = false;
            // A promoted replica stops being a learner: it now receives
            // the log AS a voter and counts toward quorum, and leaving it
            // in both sets would only duplicate it in the replicator's
            // activation union.
            for id in 0..MAX_NODES as u8 {
                if s.current_voters.contains(id) {
                    s.learners.remove(id);
                }
            }
            // Pending was satisfied by the entry we just applied.
            s.pending_new_voters = NodeSet::empty();
            s.pending_new_voters_set = false;
            if !s.current_voters.contains(s.self_id) {
                if s.role == ROLE_LEADER {
                    s.role = ROLE_FOLLOWER;
                    s.leader_id = -1;
                }
                s.learner_mode = true;
                dev_log(sys, 3, b"[raft] removed self".as_ptr(), 19);
            } else {
                // Re-added after a previous removal: clear learner
                // mode so the node re-enters normal election
                // participation on the next tick.
                if s.learner_mode {
                    s.learner_mode = false;
                    dev_log(sys, 3, b"[raft] re-added".as_ptr(), 15);
                }
            }
        }
        wire::CONFIG_CHANGE_OP_LEARNER => {
            // The body carries the COMPLETE learner set, so a replayed
            // entry is idempotent and an identical set is a no-op.
            if s.learners.0 == new_set.0 {
                return;
            }
            // A voter is never simultaneously a learner: voters already
            // receive the log and DO count, so listing one here could
            // only confuse the replicator's activation union. Drop the
            // overlap rather than reject the entry — the entry is
            // committed and must apply deterministically on every
            // replica.
            let mut set = new_set;
            for id in 0..MAX_NODES as u8 {
                if s.current_voters.contains(id) || (s.joint_active && s.joint_voters.contains(id))
                {
                    set.remove(id);
                }
            }
            s.learners = set;
            dev_log(sys, 3, b"[raft] learners".as_ptr(), 15);
        }
        _ => return,
    }
    // Publish the new configuration: commit and the replicator take it
    // through the voter-set latch, durability's ledger as the quorum
    // configuration ahead of the next WAL entry.
    s.voter_count = s.current_voters.count();
    save_metadata(s, sys);
    publish_configuration(s, sys);
    dev_log(sys, 3, b"[raft] config applied".as_ptr(), 21);
}

/// Take on `m` as this replica's configuration (a snapshot's, installed
/// past config entries it never applied), as applying them would have
/// left it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
unsafe fn adopt_membership(s: &mut Raft, sys: &SyscallTable, m: wire::Membership) {
    if m.current == 0 {
        // No voter at all names no configuration: keep this replica's.
        return;
    }
    s.current_voters = NodeSet(m.current);
    s.joint_voters = NodeSet(m.joint);
    s.joint_active = m.joint_active();
    s.learners = NodeSet(m.learners);
    s.voter_count = s.current_voters.count();
    let voter = s.current_voters.contains(s.self_id)
        || (s.joint_active && s.joint_voters.contains(s.self_id));
    s.learner_mode = !voter;
    publish_configuration(s, sys);
    dev_log(sys, 3, b"[raft] config from snapshot".as_ptr(), 27);
}

/// Publish the configuration: latch the E10 voter-set update for
/// same-step delivery to commit + replicator by the dispatch table, and
/// owe durability its `MSG_QUORUM_CONFIG`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
unsafe fn publish_configuration(s: &mut Raft, sys: &SyscallTable) {
    s.voter_out = Some((
        s.current_voters.0,
        s.joint_voters.0,
        s.joint_active as u8,
        s.learners.0,
    ));
    s.quorum_owed = true;
    deliver_quorum_config(s, sys);
}

/// Write the owed `MSG_QUORUM_CONFIG` to `out_log`. True when nothing is
/// owed any more; false while the channel refuses it, in which case the
/// caller must not write a WAL entry either: durability tallies an
/// entry's acks under the configuration ahead of it in the stream, so an
/// entry may never overtake the configuration it follows. A graph with
/// no WAL edge owes nothing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn deliver_quorum_config(s: &mut Raft, sys: &SyscallTable) -> bool {
    if !s.quorum_owed {
        return true;
    }
    if s.out_log < 0 {
        s.quorum_owed = false;
        return true;
    }
    let mut buf = [0u8; wire::QUORUM_CONFIG_LEN];
    wire::encode_quorum_config(
        &mut buf,
        &wire::QuorumConfig {
            current: s.current_voters.0,
            joint: s.joint_voters.0,
            joint_active: s.joint_active,
            learners: s.learners.0,
            initial: s.initial_voters,
            site_map: s.sites.sites,
            min_sites: s.sites.min_sites,
        },
    );
    if wire_channels::channel_write_partitioned(
        sys,
        s.out_log,
        s.partition_id,
        wire::MSG_QUORUM_CONFIG,
        &buf,
    ) > 0
    {
        s.quorum_owed = false;
    }
    !s.quorum_owed
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn drain_admin(s: &mut Raft, sys: &SyscallTable, _now: u64) {
    if s.in_admin < 0 {
        return;
    }
    service_admin_forwards(s, sys, _now);
    for _ in 0..4 {
        // One status is announced at a time: popping past an unannounced
        // one would overwrite it and leave that command with no outcome.
        if !flush_admin_applied(s, sys) {
            return;
        }
        let Some((msg_type, plen)) = s.inbox_admin.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type != wire::MSG_ADMIN_COMMAND || (plen as usize) < 5 {
            continue;
        }
        let command_id =
            u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
        let op_code = s.msg_buf[4];
        if s.role != ROLE_LEADER && admin_op_is_leaders(op_code) {
            if let Some(leader) = forward_target(s) {
                if forward_admin(s, sys, leader, command_id, plen as usize, _now) {
                    continue;
                }
            }
            // No leader to ask, or no room to remember the ask.
            emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_NOT_LEADER);
            continue;
        }
        let status = apply_admin_op(
            s,
            op_code,
            &s.msg_buf as *const _ as *const u8,
            plen as usize,
        );
        emit_admin_applied(s, sys, command_id, status);
    }
}

/// Admin ops only the leader can run — the ones a follower forwards.
fn admin_op_is_leaders(op_code: u8) -> bool {
    matches!(
        op_code,
        wire::ADMIN_OP_TRANSFER_LEADER
            | wire::ADMIN_OP_ADD_VOTER
            | wire::ADMIN_OP_REMOVE_VOTER
            | wire::ADMIN_OP_ADD_LEARNER
            | wire::ADMIN_OP_REMOVE_LEARNER
    )
}

/// Forward the admin command in `msg_buf[..plen]`
/// (`[command_id][op_code][op_body]`) to `leader`; whether it went (and is
/// remembered for its answer).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn forward_admin(
    s: &mut Raft,
    sys: &SyscallTable,
    leader: u8,
    command_id: u32,
    plen: usize,
    now: u64,
) -> bool {
    if command_id == 0 {
        return false;
    }
    let Some(i) = s.admin_fwd.iter().position(|a| a.command_id == 0) else {
        return false;
    };
    let op_len = plen - 4;
    if op_len > 64 {
        return false;
    }
    let mut buf = [0u8; wire::ADMIN_FORWARD_HDR + 64];
    buf[0] = s.self_id;
    buf[1..5].copy_from_slice(&command_id.to_le_bytes());
    buf[5..13].copy_from_slice(&s.current_term.to_le_bytes());
    buf[13..13 + op_len].copy_from_slice(&s.msg_buf[4..plen]);
    if !rpc_send(s, sys, leader, wire::MSG_ADMIN_FORWARD, &buf[..13 + op_len]) {
        return false;
    }
    s.admin_fwd[i] = ForwardedAdmin {
        command_id,
        deadline_ms: now + ADMIN_FWD_DEADLINE_MS,
        status: 0,
        answered: false,
    };
    true
}

/// Announce forwarded admin answers (and expired asks, as NOT_LEADER) on
/// `admin_applied`, one at a time like every admin status.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn service_admin_forwards(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..ADMIN_FWD_SLOTS {
        let a = s.admin_fwd[i];
        if a.command_id == 0 {
            continue;
        }
        if !a.answered && now < a.deadline_ms {
            continue;
        }
        if !flush_admin_applied(s, sys) {
            return;
        }
        let status = if a.answered {
            a.status
        } else {
            log_static(sys, b"[raft] admin fwd expired");
            wire::ADMIN_STATUS_NOT_LEADER
        };
        s.admin_fwd[i] = ForwardedAdmin::empty();
        emit_admin_applied(s, sys, a.command_id, status);
    }
}

/// A follower's forwarded admin op: run it as a local one if this node
/// leads the term it was asked in, and answer the origin.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn handle_admin_forward(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let pl = plen as usize;
    if pl < wire::ADMIN_FORWARD_HDR + 1 {
        return;
    }
    let origin = s.msg_buf[0];
    if origin as usize >= MAX_NODES || origin == s.self_id {
        return;
    }
    let mut cid = [0u8; 4];
    cid.copy_from_slice(&s.msg_buf[1..5]);
    let mut t = [0u8; 8];
    t.copy_from_slice(&s.msg_buf[5..13]);
    let term = u64::from_le_bytes(t);
    let op_code = s.msg_buf[13];
    let status = if s.role != ROLE_LEADER || term != s.current_term || !admin_op_is_leaders(op_code)
    {
        wire::ADMIN_STATUS_NOT_LEADER
    } else {
        // `apply_admin_op` reads `[command_id:4][op_code][body]`: shift
        // the header off so the op code sits at offset 4.
        let n = pl - 9;
        s.msg_buf.copy_within(9..pl, 0);
        s.msg_buf[..4].copy_from_slice(&cid);
        apply_admin_op(s, op_code, &s.msg_buf as *const _ as *const u8, n)
    };
    let mut resp = [0u8; 5];
    resp[..4].copy_from_slice(&cid);
    resp[4] = status;
    let _ = rpc_send(s, sys, origin, wire::MSG_ADMIN_FORWARD_RESP, &resp);
}

/// The leader's answer to an admin op this node forwarded.
fn handle_admin_forward_resp(s: &mut Raft, plen: u16) {
    if (plen as usize) < 5 {
        return;
    }
    let command_id = u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
    let status = s.msg_buf[4];
    if let Some(a) = s
        .admin_fwd
        .iter_mut()
        .find(|a| a.command_id == command_id && command_id != 0 && !a.answered)
    {
        a.status = status;
        a.answered = true;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn apply_admin_op(s: &mut Raft, op_code: u8, buf_ptr: *const u8, plen: usize) -> u8 {
    // Safety: drain_admin owns the buffer for this iteration; this view
    // is read-only.
    let buf = core::slice::from_raw_parts(buf_ptr, plen);
    match op_code {
        wire::ADMIN_OP_FREEZE => {
            s.frozen = true;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_THAW => {
            s.frozen = false;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_TRANSFER_LEADER => {
            // Body: `[target_replica_id:u8]` at offset 5 (after command_id+op_code).
            if plen < 6 {
                return wire::ADMIN_STATUS_REJECTED;
            }
            // Only the leader can transfer; followers reject.
            if s.role != ROLE_LEADER {
                return wire::ADMIN_STATUS_NOT_LEADER;
            }
            let target = buf[5];
            // Only a current voter other than this leader can take over:
            // a learner or an unknown id would accept TimeoutNow and
            // campaign for nothing, leaving the group leaderless.
            if target == s.self_id
                || (target as usize) >= MAX_NODES
                || !s.current_voters.contains(target)
            {
                return wire::ADMIN_STATUS_REJECTED;
            }
            s.pending_transfer_to = target;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_DURABILITY_MODE => {
            if plen < 6 {
                return wire::ADMIN_STATUS_REJECTED;
            }
            if !matches!(buf[5], DUR_STRICT | DUR_GROUP_FSYNC | DUR_RELAXED) {
                return wire::ADMIN_STATUS_REJECTED;
            }
            s.durability_mode = buf[5];
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_ADD_VOTER | wire::ADMIN_OP_REMOVE_VOTER => {
            // Body: `[replica_id:u8]` at offset 5.
            if plen < 6 {
                return wire::ADMIN_STATUS_REJECTED;
            }
            if s.role != ROLE_LEADER {
                return wire::ADMIN_STATUS_NOT_LEADER;
            }
            let target = buf[5];
            if target as usize >= MAX_NODES {
                return wire::ADMIN_STATUS_REJECTED;
            }

            // One config change in flight at a time. A second transition
            // opened while the first is mid-flight would apply against a
            // voter set about to change underneath it, and union quorum
            // is only defined for ONE pair of configurations.
            if s.joint_active
                || s.pending_new_voters_set
                || s.pending_joint_set
                || s.pending_learners_set
                || !config_settled(s)
            {
                return wire::ADMIN_STATUS_REJECTED;
            }

            let adding = op_code == wire::ADMIN_OP_ADD_VOTER;
            let mut next = s.current_voters;
            if adding {
                if s.current_voters.contains(target) {
                    return wire::ADMIN_STATUS_OK; // already a voter
                }
                // PROMOTION GATE. A voter counts toward quorum from the
                // moment the change applies, so a cold one can make the
                // new majority unmeetable and stall commit — and if the
                // leader then fails, entries it never held can be lost.
                //
                // Two conditions, both necessary:
                //
                // 1. The target must already be a LEARNER. That is what
                //    has been shipping it the log; a replica the leader
                //    has never replicated to has no progress to judge.
                // 2. Its match index must be within `catchup_lag_max` of
                //    the leader's tip, so promotion happens at the end of
                //    catch-up rather than at the start of it.
                if !s.learners.contains(target) {
                    return wire::ADMIN_STATUS_REJECTED;
                }
                let m = s.peer_match[target as usize];
                if s.last_log_index.saturating_sub(m) > s.catchup_lag_max {
                    return wire::ADMIN_STATUS_REJECTED;
                }
                next.insert(target);
            } else {
                if !s.current_voters.contains(target) {
                    return wire::ADMIN_STATUS_OK; // already not a voter
                }
                // Never shrink below a set that can still form a quorum
                // of one. Removing the last voter leaves a group that can
                // elect nobody and commit nothing.
                if s.current_voters.count() <= 1 {
                    return wire::ADMIN_STATUS_REJECTED;
                }
                next.remove(target);
            }
            // Never onto a set that spans fewer sites than the map asks a
            // quorum to: the joint configuration would commit under the
            // old set, and then nothing could ever commit under the new
            // one — not even a change to correct it.
            if !s.sites.can_commit(next) {
                return wire::ADMIN_STATUS_REJECTED;
            }
            s.pending_joint_voters = next;
            s.pending_joint_set = true;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_ADD_LEARNER | wire::ADMIN_OP_REMOVE_LEARNER => {
            // Body: `[replica_id:u8]` at offset 5 (after command_id +
            // op_code), matching ADMIN_OP_TRANSFER_LEADER's shape.
            if plen < 6 {
                return wire::ADMIN_STATUS_REJECTED;
            }
            if s.role != ROLE_LEADER {
                return wire::ADMIN_STATUS_NOT_LEADER;
            }
            let target = buf[5];
            if target as usize >= MAX_NODES || target == s.self_id {
                return wire::ADMIN_STATUS_REJECTED;
            }
            let adding = op_code == wire::ADMIN_OP_ADD_LEARNER;
            // A voter is never also a learner: it already receives the
            // log AND counts, so listing it here would only confuse the
            // replicator's activation union. Demoting a voter is
            // ADMIN_OP_REMOVE_VOTER's job.
            if adding
                && (s.current_voters.contains(target)
                    || (s.joint_active && s.joint_voters.contains(target)))
            {
                return wire::ADMIN_STATUS_REJECTED;
            }
            // One config change in flight at a time: a learner entry
            // racing a joint transition would apply against a voter set
            // about to change underneath it.
            if s.pending_new_voters_set
                || s.joint_active
                || s.pending_learners_set
                || s.pending_joint_set
                || !config_settled(s)
            {
                return wire::ADMIN_STATUS_REJECTED;
            }
            let mut next = s.learners;
            if adding {
                next.insert(target);
            } else {
                next.remove(target);
            }
            if next.0 == s.learners.0 {
                // Already in the requested state — idempotent success,
                // no entry needed.
                return wire::ADMIN_STATUS_OK;
            }
            s.pending_learners = next;
            s.pending_learners_set = true;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_SNAPSHOT => {
            // A snapshot of this node's state, taken by durability at its
            // WAL high-water like a rotation's. OK means the trigger is
            // owed to durability, not that the snapshot has landed: a
            // snapshot already in flight defers it, as it defers a
            // rotation's.
            if !s.snapshot_port_wired {
                return wire::ADMIN_STATUS_UNSUPPORTED;
            }
            s.snapshot_owed = true;
            wire::ADMIN_STATUS_OK
        }
        _ => wire::ADMIN_STATUS_UNSUPPORTED,
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn emit_admin_applied(s: &mut Raft, sys: &SyscallTable, command_id: u32, status: u8) {
    if s.out_admin_applied < 0 {
        return;
    }
    s.admin_ack_pending = true;
    s.admin_ack_id = command_id;
    s.admin_ack_status = status;
    let _ = flush_admin_applied(s, sys);
}

/// Re-offer the outstanding admin status, reporting whether nothing is
/// owed. The op it names has already been applied, so this announces a
/// result rather than causing one; losing it would leave an operator's
/// command with no outcome at all while its effect stood.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn flush_admin_applied(s: &mut Raft, sys: &SyscallTable) -> bool {
    if !s.admin_ack_pending {
        return true;
    }
    if s.out_admin_applied < 0 {
        s.admin_ack_pending = false;
        return true;
    }
    let mut buf = [0u8; 5];
    buf[0..4].copy_from_slice(&s.admin_ack_id.to_le_bytes());
    buf[4] = s.admin_ack_status;
    let n =
        wire_channels::channel_write_msg(sys, s.out_admin_applied, wire::MSG_ADMIN_APPLIED, &buf);
    if n > 0 {
        s.admin_ack_pending = false;
    }
    !s.admin_ack_pending
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn emit_timeout_now_if_pending(s: &mut Raft, sys: &SyscallTable) {
    if s.pending_transfer_to == NO_TRANSFER {
        return;
    }
    if s.role != ROLE_LEADER {
        s.pending_transfer_to = NO_TRANSFER;
        return;
    }
    if s.out_rpc < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_rpc) {
        return;
    }
    let target = s.pending_transfer_to;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&s.current_term.to_le_bytes());
    // Use the partitioned envelope so peer_router can route by partition.
    rpc_send(s, sys, target, wire::MSG_TIMEOUT_NOW, &buf);
    dev_log(sys, 3, b"[raft] timeout_now tx".as_ptr(), 21);
    // The transfer attempt is fire-and-forget; if the target doesn't
    // actually take over we keep being leader. The op_response was
    // already acked OK as soon as the local intent was recorded.
    s.pending_transfer_to = NO_TRANSFER;
    // Help the transfer succeed by stepping down to follower right
    // after the fire. This makes our re-election delay long enough
    // for the target to start its election first.
    s.role = ROLE_FOLLOWER;
    s.leader_id = target as i8;
}

/// True while this node does not yet know where its own log ends.
///
/// Between boot and the WAL's `replay_complete`, `last_log_index` /
/// `last_log_term` hold the PERSISTED HINT, which is a lower bound and
/// nothing more: the hint is written on a throttle and records the
/// durable watermark, so the WAL can hold committed entries well above
/// it. Every ballot in Raft is decided by comparing logs, and a
/// comparison made against an understated tip is not conservative — it
/// is wrong in the unsafe direction:
///
/// - GRANTING on it elects a candidate whose log is genuinely shorter
///   than ours, and the entries between the hint and our real tip —
///   committed entries — are then overwritten. That is a Leader
///   Completeness violation, the one Raft property with no recovery.
/// - CAMPAIGNING on it advertises a tip below our own, so we can win an
///   election we should have lost, with the same outcome.
///
/// Term observation and heartbeat handling stay open, because neither
/// depends on the tip: a higher term must be adopted whenever it is
/// heard, and `handle_append_entries` already answers `busy` so the
/// leader simply retries. What closes is every path whose correctness
/// rests on the log comparison.
///
/// The hold is only as long as the WAL takes to hand over its
/// high-water — milliseconds — and is armed only where the recovery
/// edge is wired (see `s.awaiting_replay`).
///
/// The repairing posture holds the same paths for a longer time: there
/// the tip is known, but entries below the pre-crash durable mark that
/// this node may have acknowledged are gone, so a ballot comparing logs
/// from here can elect a leader missing a committed entry.
fn replay_hold(s: &Raft) -> bool {
    s.awaiting_replay || s.repairing
}

/// Enter the repairing posture after a recovery that lost entries.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn enter_repairing(s: &mut Raft, sys: &SyscallTable, high_water: Index, hint: Index) {
    s.repairing = true;
    s.repair_target = high_water.max(hint);
    s.repair_leader_seen = false;
    s.replay_lost_entries = hint.saturating_sub(high_water);
    log_p(
        sys,
        1,
        b"[raft] repairing p=",
        s.partition_id,
        (b" lost=", s.replay_lost_entries.min(u32::MAX as u64) as u32),
        (b" target=", s.repair_target.min(u32::MAX as u64) as u32),
    );
}

/// Leave the repairing posture once the current leader has verified this
/// node's log up to `repair_target` and the WAL has fsynced it: from then
/// on the log holds every entry this node acknowledged before the crash,
/// as the leader's copy, so its ballots compare the log it promised.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn check_repaired(s: &mut Raft, sys: &SyscallTable) {
    if !s.repairing || !s.repair_leader_seen || s.role != ROLE_FOLLOWER || s.leader_id < 0 {
        return;
    }
    if s.local_durable_index.min(s.matched_index) < s.repair_target {
        return;
    }
    s.repairing = false;
    log_p(
        sys,
        2,
        b"[raft] repaired p=",
        s.partition_id,
        (b" at=", s.repair_target.min(u32::MAX as u64) as u32),
        (b"", 0),
    );
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn handle_vote_request(s: &mut Raft, sys: &SyscallTable, msg_type: u8, plen: u16) {
    // Slice to the declared payload before decoding. `msg_buf` is a
    // long-lived scratch buffer: handing the decoder the whole array
    // would let a frame shorter than a vote request pass the length
    // check on the strength of whatever message occupied those bytes
    // last, and a vote is granted off the result. Every decode against
    // `msg_buf` in this graph is bounded the same way.
    let Some((term, candidate, last_index, last_term)) =
        wire::decode_vote_request(&s.msg_buf[..plen as usize])
    else {
        return;
    };

    let is_pre_vote = msg_type == wire::MSG_PRE_VOTE;

    // Step down if term is higher (only for real votes, not pre-votes).
    // IN MEMORY only: the persisted record is written exactly once
    // below, folded with the grant decision, so this path never costs
    // two metadata round-trips and never persists a state it later
    // amends.
    let term_advanced = !is_pre_vote && term > s.current_term;
    if term_advanced {
        become_follower_mem(s, term);
    }

    // Grant conditions:
    // 1. Term >= our term
    // 2. We haven't voted for someone else this term (or it's a pre-vote)
    // 3. Candidate's log is at least as up-to-date as ours
    // 4. We are a voter: learners (removed from the voter set) MUST NOT
    //    grant — an ex-voter's vote counted toward a majority is exactly
    //    how a post-downsize cluster elects two leaders.
    let term_ok = term >= s.current_term;
    // A grant still waiting on its durable record holds this term's vote
    // for its candidate exactly as an adopted one does.
    let pending = s.vote_wait && s.vote_wait_term == s.current_term;
    let vote_ok = is_pre_vote
        || (s.voted_for == REPLICA_NONE && (!pending || s.vote_wait_cand == candidate))
        || s.voted_for == candidate as i8;
    let log_ok = last_term > s.last_log_term
        || (last_term == s.last_log_term && last_index >= s.last_log_index);

    let mut granted = term_ok && vote_ok && log_ok && !s.learner_mode;

    // Pre-vote liveness (Raft dissertation §9.6): a server that is in
    // contact with a leader — it IS the leader, or it has heard an
    // AppendEntries within the election timeout — denies pre-votes. A
    // candidate that timed out because its OWN intake stalled would
    // otherwise depose a leader the rest of the cluster can hear
    // perfectly well, and a node whose groups all stall at once turns
    // into a node-wide re-election. The candidate keeps re-campaigning
    // and gets its pre-vote the moment the leader really is gone.
    if granted && is_pre_vote {
        let now = dev_millis(sys);
        let leader_live = s.role == ROLE_LEADER
            || (s.role == ROLE_FOLLOWER
                && s.leader_id >= 0
                && now.wrapping_sub(s.last_ae_ms) < s.election_timeout_ms as u64);
        if leader_live {
            granted = false;
        }
    }

    // Log comparison is only as good as our knowledge of our own log.
    // See `replay_hold`: until the WAL reports its high-water, `log_ok`
    // was computed against a lower bound, so a candidate that is
    // genuinely behind us can look ahead of us. Refuse both real votes
    // and PRE-votes — a pre-vote granted on the same bad comparison is
    // what tells the candidate its real election will succeed.
    //
    // The response still goes out, carrying our term: a candidate
    // learning it is behind is useful, and a silent drop would only
    // stall the election it is entitled to lose.
    if replay_hold(s) {
        granted = false;
    }

    // Volatile posture mitigations for real votes: no grants inside the
    // boot hold-off window (this node may have voted in an election
    // still in flight across its restart), and none in any term at or
    // below the highest term heard from a leader since boot.
    if granted && !is_pre_vote && s.persist_meta == 0 {
        let now = dev_millis(sys);
        if now < s.holdoff_until_ms || term <= s.vote_floor_term {
            granted = false;
        }
    }

    // Write-then-adopt: persist the prospective record, and only on
    // success adopt the vote in memory and answer `granted`. On
    // failure the grant is withheld and NOTHING was mutated by the
    // grant path — no rollback exists or is needed. A failed persist
    // after a term advance leaves the term adopted in memory (the
    // become_follower liveness exception) with the vote unset.
    if !is_pre_vote && (granted || term_advanced) {
        let vote = if granted {
            candidate as i8
        } else {
            s.voted_for
        };
        let current = s.current_term;
        let want = meta_record_now(s, current, vote);
        let busy_other = s.mj_phase != MJ_IDLE && !covers(&s.mj_rec, &want, false);
        match persist_meta_record(s, sys, current, vote) {
            PersistOutcome::Persisted => {
                if granted {
                    s.vote_wait = false;
                    s.voted_for = candidate as i8;
                }
            }
            PersistOutcome::Transient if granted => {
                // The grant's record is not durable yet. Nothing is
                // adopted and nothing is answered: `drive_meta` answers the
                // candidate the step the record is durable (or denies it if
                // the term moves on first). A granted response never leaves
                // ahead of its durable vote.
                s.vote_wait = true;
                s.vote_wait_cand = candidate;
                s.vote_wait_term = current;
                return;
            }
            out => {
                if out == PersistOutcome::Transient && busy_other {
                    // The term advance waits behind another record.
                    s.meta_dirty = true;
                }
                granted = false;
            }
        }
    }

    // Send response routed to the specific candidate
    let resp_type = if is_pre_vote {
        wire::MSG_PRE_VOTE_RESP
    } else {
        wire::MSG_REQUEST_VOTE_RESP
    };
    let mut resp = [0u8; 10];
    wire::encode_vote_response(&mut resp, s.current_term, granted, s.self_id);

    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, candidate, resp_type, &resp[..10]);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn handle_vote_response(s: &mut Raft, sys: &SyscallTable, msg_type: u8, plen: u16) {
    if s.role != ROLE_CANDIDATE {
        return;
    }
    let Some((term, granted, voter)) = wire::decode_vote_response(&s.msg_buf[..plen as usize])
    else {
        return;
    };

    if term > s.current_term {
        become_follower(s, sys, term);
        return;
    }

    let is_pre_vote_resp = msg_type == wire::MSG_PRE_VOTE_RESP;

    if is_pre_vote_resp != s.pre_vote_active {
        return;
    }

    // A real grant is only valid for the election it answered: the granter
    // adopts our term before responding, so its response echoes it. A
    // response at any other term is a delayed grant from another election,
    // and counting it lets two candidates assemble "majorities" sharing a
    // voter. Pre-vote responses carry the granter's own (unbumped) term, so
    // they are exempt — a stale one can at worst trigger a real,
    // term-checked election.
    if !is_pre_vote_resp && term != s.current_term {
        return;
    }

    if voter as usize >= MAX_NODES {
        return;
    }

    // Only ballots from the active voter set(s) count: a learner or an
    // ex-voter that missed its revoke must not move the tally.
    let in_ballot =
        s.current_voters.contains(voter) || (s.joint_active && s.joint_voters.contains(voter));
    if !in_ballot {
        return;
    }

    if granted {
        s.votes_granted.insert(voter);
    } else {
        s.votes_rejected.insert(voter);
    }
}

/// Quorum rule shared by elections and ReadIndex probes: `votes` ∩ current
/// voter set must reach a majority of it, and — while a joint config is
/// active — a majority of the joint set too. Election-side mirror of
/// commit's dual-median rule: a joint-phase leader must win both configs.
///
/// Under a multi-site map each majority must also span `min_sites`
/// sites (`SiteMap::quorum`), so a leader is never elected, nor a read
/// confirmed, by voters of fewer sites than a commit needs.
fn set_majority(
    votes: NodeSet,
    current: NodeSet,
    joint: NodeSet,
    joint_active: bool,
    sites: SiteMap,
) -> bool {
    if !sites.quorum(votes, current) {
        return false;
    }
    if joint_active && joint.count() > 0 && !sites.quorum(votes, joint) {
        return false;
    }
    true
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn handle_append_entries(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let pl = plen as usize;
    if pl < wire::AE_HDR_LEN {
        return;
    }
    let (term, leader, prev_log_index, prev_log_term, leader_commit, entry_term, entry_index) =
        match wire::decode_append_entries(&s.msg_buf[..pl]) {
            Some(t) => t,
            None => {
                dev_log(sys, 3, b"[raft] ae decode-fail".as_ptr(), 21);
                return;
            }
        };

    if term < s.current_term {
        // Reject: stale term. Send response with our term and current
        // last-log so the leader can decide what to do.
        s.ae_stale = s.ae_stale.wrapping_add(1);
        if s.ae_stale & 0x1F == 1 {
            log_p(
                sys,
                2,
                b"[raft] ae stale p=",
                s.partition_id,
                (b" t=", s.current_term.min(u32::MAX as u64) as u32),
                (b" ae_t=", term.min(u32::MAX as u64) as u32),
            );
        }
        send_append_response(s, sys, false, false);
        return;
    }

    // Volatile posture: remember the highest term seen from a leader —
    // real vote grants require a term strictly above this floor.
    if s.persist_meta == 0 && term > s.vote_floor_term {
        s.vote_floor_term = term;
    }

    if term > s.current_term {
        become_follower(s, sys, term);
    } else if s.role != ROLE_FOLLOWER {
        // Keep `voted_for`: the vote belongs to the TERM, not the role,
        // and the persisted record is unchanged — so no metadata write.
        step_down_same_term(s);
    }
    if s.leader_id != leader as i8 {
        // A different leader's log may disagree with ours above commit;
        // what the previous one verified no longer stands.
        s.matched_index = s.commit_index;
    }
    s.leader_id = leader as i8;
    s.last_ae_ms = now;
    reset_election_deadline(s, now);
    // A repairing node owes the first leader it hears everything that
    // leader had committed: entries this node acknowledged before the
    // crash may lie past its durable mark when replay skipped segments.
    if s.repairing && !s.repair_leader_seen {
        s.repair_leader_seen = true;
        s.repair_target = s.repair_target.max(leader_commit);
    }

    // Boot handshake gate — the follower half of the rule `step_leader`
    // already enforces (`!s.awaiting_replay`). Until the WAL hands us its
    // on-disk high-water we do not know where our log actually ends, so
    // appending now and rewinding to `replay_hw` a moment later leaves raft
    // and the WAL permanently disagreeing, and the resulting continuity
    // fault is unrepairable once commit passes it.
    //
    // `busy` (not a log mismatch): the leader retries this same entry once we
    // are ready, rather than rolling next_index back into needless repair.
    if s.awaiting_replay {
        send_append_response(s, sys, false, true);
        return;
    }

    // Pending-truncation gate. Until the WAL reports the discarded
    // suffix gone from stable storage, this node still holds it: a
    // replacement entry appended now would sit above a suffix the WAL
    // can still replay, and an ack of it would be quorum evidence for a
    // log the disk does not have. `busy` (not a log mismatch): the
    // leader retries the same entry once the truncation lands, rather
    // than rolling next_index back into needless repair.
    if s.truncate_pending {
        s.truncate_holds = s.truncate_holds.saturating_add(1);
        send_append_response(s, sys, false, true);
        return;
    }

    // ── Log matching + conflict repair (Raft §5.3) ──────────────
    // (1) Gap: we don't hold an entry as far as prev_log_index. NACK; the
    //     response carries our last_log_index so the leader (replicator)
    //     backs next_index up to it instead of decrementing one at a time.
    if prev_log_index > s.last_log_index {
        log_p(
            sys,
            3,
            b"[raft] ae gap p=",
            s.partition_id,
            (b" prev=", prev_log_index.min(u32::MAX as u64) as u32),
            (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
        );
        send_append_response(s, sys, false, false);
        return;
    }
    // (2) Term conflict at prev_log_index: our entry there disagrees with the
    //     leader's. Discard everything from prev_log_index onward (uncommitted
    //     by construction — see `log_term_match`) and NACK so the leader
    //     backs up and resends from an agreed point.
    // (3) Unverified: we hold prev_log_index but not its term. NACK with
    //     our tip and keep the log: the leader's next append past our
    //     tip carries a `prev` at the tip, which the ring always holds.
    match log_term_match(s, prev_log_index, prev_log_term) {
        LogMatch::Same => {}
        LogMatch::Conflict => {
            truncate_log_after(s, sys, prev_log_index.saturating_sub(1), now);
            log_p(
                sys,
                3,
                b"[raft] ae conflict p=",
                s.partition_id,
                (b" prev=", prev_log_index.min(u32::MAX as u64) as u32),
                (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
            );
            send_append_response(s, sys, false, false);
            return;
        }
        LogMatch::Unverified => {
            note_unverified(s, sys, prev_log_index);
            send_append_response(s, sys, false, false);
            return;
        }
    }

    // prev_log_* agrees. Accept the carried entry, if any.
    if entry_index > 0 {
        // If we already hold an entry at this index, it is either identical
        // (idempotent retransmit — do NOT re-append, that would duplicate it
        // in the WAL) or divergent (truncate + NACK so the leader resends it
        // on a later AE, after the WAL has applied the truncate — the resend
        // and the truncate must not race within one WAL step).
        if entry_index <= s.last_log_index {
            match log_term_match(s, entry_index, entry_term) {
                LogMatch::Same => {
                    advance_follower_commit(s, sys, leader_commit);
                    // Ack AT the retransmitted index, not our tip: this AE
                    // verified the log only up to `entry_index`, and a tip
                    // that still carries an old-term divergent suffix must
                    // not be quorum-counted off the back of it.
                    if entry_index > s.matched_index {
                        s.matched_index = entry_index;
                    }
                    send_append_response_at(s, sys, true, false, entry_index);
                    return;
                }
                LogMatch::Unverified => {
                    note_unverified(s, sys, entry_index);
                    send_append_response(s, sys, false, false);
                    return;
                }
                LogMatch::Conflict => {}
            }
            truncate_log_after(s, sys, entry_index.saturating_sub(1), now);
            log_p(
                sys,
                3,
                b"[raft] ae conflict p=",
                s.partition_id,
                (b" at=", entry_index.min(u32::MAX as u64) as u32),
                (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
            );
            send_append_response(s, sys, false, false);
            return;
        }

        // Durability bound, the other half of the fail-closed contract.
        // `channel_write_msg` succeeding below proves only that the
        // frame entered the WAL's input channel — never that the WAL ACCEPTED
        // it. Unbounded, our log runs arbitrarily far ahead of what is
        // persisted, and once commit passes that point the divergence covers
        // acknowledged entries and no rollback can repair it.
        //
        // Hold intake once we are too far ahead of our own durable index and
        // answer `busy`: the leader retries this same entry rather than
        // rolling next_index back into needless log repair.
        if s.last_log_index.saturating_sub(s.local_durable_index) >= MAX_WAL_UNACKED {
            s.wal_unacked_holds = s.wal_unacked_holds.saturating_add(1);
            send_append_response(s, sys, false, true);
            return;
        }

        // Clean append. The checks above validate `prev_log_*` only — nothing
        // there constrains `entry_index`, so contiguity is enforced here. A
        // leader whose per-peer `prev_log_index` bookkeeping disagrees with
        // the entry it ships (the replicator derives it from two sources: WAL
        // read-back and the per-batch tip) can present prev_log_index == our
        // tip together with an entry_index that skips; writing that punches a
        // hole in both our log and the WAL, unrepairable once commit passes
        // it.
        //
        // NACK instead. The response carries our real `last_log_index`, which
        // is what the leader needs to reset `next_index` and resend from the
        // right place — ordinary Raft log repair, no hole.
        if entry_index != s.last_log_index.saturating_add(1) {
            s.ae_noncontiguous = s.ae_noncontiguous.saturating_add(1);
            dev_log(sys, 3, b"[raft] ae noncontiguous".as_ptr(), 23);
            send_append_response(s, sys, false, false);
            return;
        }

        let entry_payload_start = wire::AE_HDR_LEN;
        let entry_len = pl.saturating_sub(entry_payload_start);

        // An entry body over the shared frame cap can never be stored
        // faithfully — truncating it here would ACK success while our
        // applied state silently diverges from the leader's. NACK with
        // `busy=false` instead: structurally invalid, not backpressure.
        if entry_len > wal_frame::MAX_ENTRY_BODY {
            s.ae_noncontiguous = s.ae_noncontiguous.saturating_add(1);
            dev_log(sys, 3, b"[raft] ae oversize entry".as_ptr(), 24);
            send_append_response(s, sys, false, false);
            return;
        }

        let mut wal_buf = [0u8; wal_frame::MAX_ENTRY_LEN];
        wire::encode_term_index(&mut wal_buf, entry_term, entry_index);
        let copy_len = entry_len;
        if copy_len > 0 {
            wal_buf[16..16 + copy_len]
                .copy_from_slice(&s.msg_buf[entry_payload_start..entry_payload_start + copy_len]);
        }

        // Fail closed on the follower too: attempt the WAL write first and
        // only advance `last_log_index` if the whole entry landed.
        // `channel_write_msg` is a single atomic frame write, so a `<= 0`
        // return means the channel was full and NOTHING was written — do NOT
        // advance (else our log would claim an entry the WAL never persisted
        // and diverge). Respond with failure so the leader retries this AE
        // once our WAL drains; normal Raft log-repair, driven by local
        // durability backpressure instead of a log mismatch.
        let written = if deliver_quorum_config(s, sys) {
            wire_channels::channel_write_partitioned(
                sys,
                s.out_log,
                s.partition_id,
                wire::MSG_WAL_ENTRY,
                &wal_buf[..16 + copy_len],
            )
        } else {
            0
        };
        if written <= 0 {
            s.flushes_deferred = s.flushes_deferred.saturating_add(1);
            // Local WAL backpressure, NOT a log mismatch: signal `busy` so the
            // leader retries this same entry once our WAL drains instead of
            // rolling next_index back (which would trigger needless log repair).
            send_append_response(s, sys, false, true);
            return;
        }

        // E5 seam: fan the accepted body out to
        // apply's body ring. Fail-open drop-on-full preserved.
        let _ = s
            .outbox_bodies
            .push(wire::MSG_WAL_ENTRY, &wal_buf[..16 + copy_len]);

        s.last_log_index = entry_index;
        s.last_log_term = entry_term;
        record_tail_term(s, entry_index, entry_term);
        s.entries_appended += 1;
    }

    // Follower commit advance: clamp leader_commit to what we actually have.
    // When the follower's commit_index moves, fan it out so the apply
    // pipeline can advance.
    advance_follower_commit(s, sys, leader_commit);

    // `prev_log_*` agreed and any carried entry is appended: the log
    // through the tip is the leader's.
    s.matched_index = s.last_log_index;
    send_append_response(s, sys, true, false);
}

/// Count and (sampled) log an AppendEntries the tail ring could not
/// judge.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn note_unverified(s: &mut Raft, sys: &SyscallTable, index: Index) {
    s.ae_unverified = s.ae_unverified.saturating_add(1);
    if s.ae_unverified & 0x1F == 1 {
        log_p(
            sys,
            2,
            b"[raft] ae unverified p=",
            s.partition_id,
            (b" at=", index.min(u32::MAX as u64) as u32),
            (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
        );
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Publish this node's quorum-durable horizon so `flow` can release
/// acknowledgements here, whether or not this node is the leader.
///
/// Under DUR_STRICT / DUR_GROUP_FSYNC the commit gate is already
/// `min(quorum_match, durable_index)`, so `commit_index` cannot run ahead
/// of quorum durability and a follower inherits the leader's
/// determination through AppendEntries. Under DUR_RELAXED the self match
/// slot seeds on append and commit CAN outrun fsync, so nothing is
/// emitted and relaxed compositions keep their existing behaviour.
///
/// Best-effort: `flow` holds a monotonic max, so a dropped frame is
/// recovered by the next commit advance.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
unsafe fn emit_durable_horizon(s: &Raft, sys: &SyscallTable) {
    if s.out_durable_horizon < 0 || s.durability_mode == DUR_RELAXED {
        return;
    }
    if !wire_channels::writable(sys, s.out_durable_horizon) {
        return;
    }
    let mut buf = [0u8; wire::DURABILITY_PROOF_LEN];
    wire::encode_durability_proof(
        &mut buf,
        s.partition_id,
        s.current_term,
        s.commit_index,
        s.self_id,
    );
    wire_channels::channel_write_msg(sys, s.out_durable_horizon, wire::MSG_DURABILITY_PROOF, &buf);
}

unsafe fn advance_follower_commit(s: &mut Raft, sys: &SyscallTable, leader_commit: u64) {
    let new_commit = leader_commit.min(s.last_log_index);
    if new_commit <= s.commit_index {
        return;
    }
    s.commit_index = new_commit;
    // E6 seam (was MSG_COMMITTED_BATCH on `commit_advanced`): raise the
    // apply-horizon latch — always deliverable, no writability gate.
    s.apply_horizon_out.raise(s.current_term, new_commit);
    emit_durable_horizon(s, sys);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn send_append_response(s: &mut Raft, sys: &SyscallTable, success: bool, busy: bool) {
    send_append_response_at(s, sys, success, busy, s.last_log_index);
}

/// As `send_append_response`, but reporting an explicit index — used by
/// the idempotent-retransmit ACK, whose verification covers only the
/// retransmitted entry, not the whole tip.
///
/// # Safety
///
/// As `send_append_response`.
unsafe fn send_append_response_at(
    s: &mut Raft,
    sys: &SyscallTable,
    success: bool,
    busy: bool,
    ack_index: Index,
) {
    let mut resp = [0u8; wire::AE_RESP_LEN];
    wire::encode_append_entries_resp(
        &mut resp,
        s.current_term,
        ack_index,
        s.self_id,
        success,
        s.local_durable_index,
        busy,
    );

    // Route back to leader
    let target = if s.leader_id >= 0 {
        s.leader_id as u8
    } else {
        wire::TARGET_BROADCAST
    };
    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, target, wire::MSG_APPEND_ENTRIES_RESP, &resp);
    }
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
        s.partition_id,
        &mut s.rpc_refused,
        target,
        msg_type,
        payload,
    )
}

/// `rpc_send` over the fields it touches, for a payload that lives in
/// `s.msg_buf`: the counter and the buffer are disjoint borrows of the
/// same state, which the whole-struct form cannot express.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn rpc_send_on(
    sys: &SyscallTable,
    out_rpc: i32,
    partition_id: u16,
    refused: &mut u32,
    target: u8,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    if out_rpc < 0 {
        return false;
    }
    let n = wire_channels::channel_write_routed_partitioned(
        sys,
        out_rpc,
        target,
        partition_id,
        msg_type,
        payload,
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

// ── Candidate step ──────────────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn step_candidate(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // No leader while campaigning: writes wait on their channel, and
    // are refused once the election has run long.
    forward_tagged_proposals(s, sys, now);
    if set_majority(
        s.votes_granted,
        s.current_voters,
        s.joint_voters,
        s.joint_active,
        s.sites,
    ) {
        if s.pre_vote_active {
            // Pre-vote succeeded — start real election
            start_election(s, sys, now, false);
        } else {
            // Real vote succeeded — become leader
            become_leader(s, sys, now);
        }
        return;
    }

    // Check election timeout
    if now >= s.election_deadline_ms {
        // Restart election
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
    if s.pending_new_voters_set && !s.noop_pending && s.proposal_batch_count == 0 {
        emit_pending_c_new(s, sys, now);
    }

    // 0a. Learner-set change requested by an admin op. Same empty-batch
    //     condition as the C_new path, and ordered after it so a
    //     membership transition already in flight completes first.
    if s.pending_learners_set && !s.pending_new_voters_set && s.proposal_batch_count == 0 {
        emit_pending_learners(s, sys, now);
    }

    // 0b. Membership change requested by ADD_VOTER / REMOVE_VOTER. The
    //     JOINT entry is what starts the transition; applying it enters
    //     joint consensus and auto-queues the matching C_new, so both
    //     halves of the change go through the log and every replica sees
    //     the same sequence.
    if s.pending_joint_set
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
    let inflight = s.last_log_index.saturating_sub(s.commit_index);
    if !s.flush_deferred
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
        s.commit_announced = s.commit_index;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Append a `CONFIG_CHANGE_OP_NEW` entry into the proposal batch,
/// completing the joint-consensus transition that
/// `apply_config_change` started. Called exclusively from
/// `step_leader` and only when `pending_new_voters_set` is true.
unsafe fn emit_pending_c_new(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // Materialise the new voter id list from the NodeSet bitmask.
    let mut voter_ids = [0u8; MAX_NODES];
    let mut n = 0usize;
    for id in 0..MAX_NODES as u8 {
        if s.pending_new_voters.contains(id) {
            voter_ids[n] = id;
            n += 1;
        }
    }
    if queue_config_entry(s, sys, now, wire::CONFIG_CHANGE_OP_NEW, &voter_ids[..n]) {
        // Clear the pending slot — flush_proposal_batch will append
        // the C_new entry to the log next time it runs.
        s.pending_new_voters_set = false;
        s.pending_new_voters = NodeSet::empty();
        dev_log(sys, 3, b"[raft] c_new queued".as_ptr(), 19);
    }
}

/// Stage a config-change entry into the proposal batch. Shared by the
/// C_new completion path and the learner-set path so both produce
/// byte-identical entry framing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn queue_config_entry(
    s: &mut Raft,
    sys: &SyscallTable,
    now: u64,
    op: u8,
    ids: &[u8],
) -> bool {
    // `encode_config_change` writes `10 + n` bytes: the 8-byte magic,
    // the op code, the count, then one id per voter. Sizing this
    // `3 + MAX_NODES` (= 10) made the encode fail for ANY non-empty id
    // list, returning 0 and silently dropping the entry — so a joint
    // transition could never complete. It went unnoticed because the
    // only caller ran behind ADD_VOTER, which is unsupported.
    let mut body = [0u8; wire::CONFIG_CHANGE_HDR + MAX_NODES];
    let body_len = wire::encode_config_change(&mut body, op, ids);
    if body_len == 0 {
        return false;
    }
    // append_to_batch copies from `s.msg_buf[off..off+len]`, so stage
    // the body there. Use an offset past anything drain_proposals
    // might be using; the scratch buffer is 2048 bytes wide so room
    // is plentiful.
    let stage_off = 1024usize;
    s.msg_buf[stage_off..stage_off + body_len].copy_from_slice(&body[..body_len]);
    if !append_to_batch(s, sys, stage_off, body_len, 0, ORIGIN_LOCAL, now) {
        return false;
    }
    // The entry's index: flushed already (`proposal_batch_max` 1), or the
    // next one (config entries are queued only into an empty batch).
    s.config_fence = if s.proposal_batch_count == 0 {
        s.last_log_index
    } else {
        s.last_log_index + 1
    };
    true
}

/// Whether this leader's view of the configuration is the log's: every
/// config entry it queued, and every one an earlier leader left in the
/// log, has applied and been taken in by raft. A config entry takes
/// effect here only when it applies, so a change judged before that
/// would be judged against a configuration about to change underneath
/// it — two transitions open at once. The term's no-op committing
/// settles every earlier term's entries; apply reaching our last config
/// entry, with apply's admin seam drained, settles ours.
fn config_settled(s: &Raft) -> bool {
    let through = s.term_first_index.max(s.config_fence);
    s.term_first_index != 0
        && s.commit_index >= s.term_first_index
        && s.apply_index_hint >= through
        && s.admin_seam_empty
}

/// Append the `CONFIG_CHANGE_OP_JOINT` entry that opens a membership
/// change. Called from `step_leader` only.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn emit_pending_joint(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let mut ids = [0u8; MAX_NODES];
    let mut n = 0usize;
    for id in 0..MAX_NODES as u8 {
        if s.pending_joint_voters.contains(id) {
            ids[n] = id;
            n += 1;
        }
    }
    if queue_config_entry(s, sys, now, wire::CONFIG_CHANGE_OP_JOINT, &ids[..n]) {
        s.pending_joint_set = false;
        s.pending_joint_voters = NodeSet::empty();
        dev_log(sys, 3, b"[raft] joint queued".as_ptr(), 19);
    }
}

/// Append a `CONFIG_CHANGE_OP_LEARNER` entry carrying the complete
/// learner set an admin op requested. Called from `step_leader` only,
/// on the same empty-batch condition as the C_new path so the entry
/// gets a clean log slot.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn emit_pending_learners(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let mut ids = [0u8; MAX_NODES];
    let mut n = 0usize;
    for id in 0..MAX_NODES as u8 {
        if s.pending_learners.contains(id) {
            ids[n] = id;
            n += 1;
        }
    }
    if queue_config_entry(s, sys, now, wire::CONFIG_CHANGE_OP_LEARNER, &ids[..n]) {
        s.pending_learners_set = false;
        s.pending_learners = NodeSet::empty();
        dev_log(sys, 3, b"[raft] learners queued".as_ptr(), 22);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Relay a follower's queued fire-and-forget client proposals (the
/// untagged channels, `in_proposals` and `in_proposals_partitioned`) to
/// the leader. Nothing here owes a response; response-owed writes go
/// through [`forward_tagged_proposals`], which answers every one.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
unsafe fn forward_proposals_to_leader(s: &mut Raft, sys: &SyscallTable) {
    // Only the RPC output is required. The untagged input is optional
    // — a graph that routes every proposal through `partition_router`
    // never wires it — and gating the whole relay on it silently
    // forwarded NOTHING once the last untagged edge left the graphs.
    if s.out_rpc < 0 {
        return;
    }
    // A frozen or strict-fallback node must not launder writes past its
    // own gate by relaying them to a leader that would accept them.
    if s.frozen || s.strict_fallback {
        return;
    }
    let target = s.leader_id as u8;
    // One inbox depth per step ACROSS the two sources: the leader
    // drains that many per step per group, so a burst relayed faster
    // than that only fills its inbox and stalls the shared channel
    // behind it. What this does not relay this step stays queued
    // upstream, which is where the client's backpressure belongs.
    let mut budget = inbox::INBOX_DEPTH;

    // Direct, untagged proposals (`in_proposals`).
    while budget > 0 && s.in_proposals >= 0 {
        budget -= 1;
        if !wire_channels::writable(sys, s.out_rpc) {
            return;
        }
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
        else {
            break;
        };
        let plen = plen as usize;
        let body_off = match msg_type {
            wire::MSG_CLIENT_PROPOSAL => 0,
            wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
            _ => continue,
        };
        if plen <= body_off {
            continue;
        }
        rpc_send_on(
            sys,
            s.out_rpc,
            s.partition_id,
            &mut s.rpc_refused,
            target,
            wire::MSG_PROPOSAL_FORWARD,
            &s.msg_buf[body_off..plen],
        );
    }

    // Proposals that arrived through `partition_router`
    // (`in_proposals_partitioned`), already demuxed to this slot. This is
    // the channel a partitioned node graph actually uses — it wires
    // `session_processor.proposals -> partition_router ->
    // consensus.proposals_partitioned` — so a relay that skipped it would
    // forward nothing at all in the configuration relaying exists for.
    if s.in_proposals_partitioned >= 0 {
        while budget > 0 {
            budget -= 1;
            if !wire_channels::writable(sys, s.out_rpc) {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_p.next(sys, &mut s.msg_buf) else {
                break;
            };
            if msg_type != wire::MSG_CLIENT_PROPOSAL || plen == 0 {
                continue;
            }
            rpc_send_on(
                sys,
                s.out_rpc,
                s.partition_id,
                &mut s.rpc_refused,
                target,
                wire::MSG_PROPOSAL_FORWARD,
                &s.msg_buf[..plen as usize],
            );
        }
    }
}

// ── Response-owed write forwarding ─────────────────────────

/// This follower's leader for the current term, if it knows one other
/// than itself.
fn forward_target(s: &Raft) -> Option<u8> {
    if s.role == ROLE_FOLLOWER && s.leader_id >= 0 && s.leader_id as u8 != s.self_id {
        Some(s.leader_id as u8)
    } else {
        None
    }
}

/// The leader this node believes in, as a `MSG_PROPOSAL_REFUSED` hint.
fn refusal_leader(s: &Raft) -> u8 {
    if s.leader_id < 0 {
        0xFF
    } else {
        s.leader_id as u8
    }
}

/// Window slot of a forward id.
fn fwd_slot(fwd_id: u64) -> usize {
    (fwd_id as u32 as usize) % FWD_WINDOW
}

/// Forward response-owed proposals from a follower (or a candidate) to
/// the leader of its term, one window slot each. With no leader they
/// wait on their channel through an election and are refused
/// `NOT_LEADER` past `NO_LEADER_HOLD_MS` (or two election timeouts, if
/// longer); a frozen or
/// strict-fallback node refuses them `FALLBACK` rather than laundering
/// them past its own gate. A full window stops intake — backpressure,
/// never a refusal.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn forward_tagged_proposals(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.in_proposals_tagged < 0 && s.in_proposals_partitioned_tagged < 0 {
        return;
    }
    let target = forward_target(s);
    let refuse = if s.meta_refused != META_REFUSED_NONE {
        Some(wire::CLIENT_REJECT_NOT_LEADER)
    } else if s.frozen || s.strict_fallback {
        Some(wire::CLIENT_REJECT_FALLBACK)
    } else if s.wal_no_space && is_leader(s) {
        Some(wire::CLIENT_REJECT_NO_SPACE)
    } else if target.is_none() {
        if s.no_leader_since_ms == 0 {
            s.no_leader_since_ms = now.max(1);
        }
        let hold = NO_LEADER_HOLD_MS.max(2 * s.election_timeout_ms as u64);
        if now.saturating_sub(s.no_leader_since_ms) < hold {
            return;
        }
        Some(wire::CLIENT_REJECT_NOT_LEADER)
    } else {
        s.no_leader_since_ms = 0;
        None
    };
    if s.fwd_incarnation == 0 {
        let mut r = [0u8; 4];
        let ok = (sys.provider_call)(
            -1,
            super::abi::kernel_abi::RANDOM_FILL,
            core::ptr::null_mut(),
            0,
            r.as_mut_ptr(),
            r.len(),
        ) == 0;
        let drawn = if ok {
            u32::from_le_bytes(r)
        } else {
            // No CSPRNG: the clock and our id still separate this boot's
            // ids from the last one's in practice.
            (dev_micros(sys) as u32) ^ ((s.self_id as u32) << 24)
        };
        s.fwd_incarnation = drawn.max(1);
    }
    let mut budget = inbox::INBOX_DEPTH;
    while budget > 0 {
        budget -= 1;
        let seq = s.fwd_next_seq;
        let slot = (seq as usize) % FWD_WINDOW;
        if s.fwd_writes[slot].fwd_id != 0 {
            break;
        }
        if refuse.is_none() && !wire_channels::writable(sys, s.out_rpc) {
            break;
        }
        // Tagged first, then partitioned + tagged.
        let pulled = if s.in_proposals_tagged >= 0 {
            wire_channels::next_msg(sys, s.in_proposals_tagged, &mut s.msg_buf)
        } else {
            None
        };
        let pulled = match pulled {
            Some(v) => Some(v),
            None if s.in_proposals_partitioned_tagged >= 0 => {
                s.inbox_prop_pt.next(sys, &mut s.msg_buf)
            }
            None => None,
        };
        let Some((msg_type, plen)) = pulled else {
            break;
        };
        let plen = plen as usize;
        let key_off = match msg_type {
            wire::MSG_CLIENT_PROPOSAL => 0,
            wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
            _ => continue,
        };
        if plen < key_off + wire::TAGGED_PROPOSAL_HDR {
            continue;
        }
        let Some((correlation_id, rel_off)) =
            wire::decode_tagged_proposal(&s.msg_buf[key_off..plen])
        else {
            continue;
        };
        let body_off = key_off + rel_off;
        if plen <= body_off || correlation_id == 0 {
            continue;
        }
        s.fwd_next_seq = seq.wrapping_add(1).max(1);
        let fwd_id = ((s.fwd_incarnation as u64) << 32) | seq as u64;
        let mut f = ForwardedWrite {
            fwd_id,
            correlation_id,
            term: s.current_term,
            leader: target.unwrap_or(0),
            state: FW_OWED_REFUSE,
            status: wire::CLIENT_REJECT_NOT_LEADER,
            index: 0,
            entry_term: 0,
            deadline_ms: now + FWD_DEADLINE_MS,
            next_query_ms: now + FWD_QUERY_MS,
        };
        let body_len = plen - body_off;
        match (refuse, target) {
            (Some(status), _) => f.status = status,
            (None, _) if body_len > PROPOSAL_BATCH_CAP => f.status = wire::CLIENT_REJECT_TOO_LARGE,
            (None, Some(leader)) => {
                let mut buf = [0u8; PROPOSAL_BATCH_CAP + wire::FORWARD_TAGGED_HDR];
                wire::encode_forward_tagged_hdr(&mut buf, s.self_id, fwd_id, s.current_term);
                buf[wire::FORWARD_TAGGED_HDR..wire::FORWARD_TAGGED_HDR + body_len]
                    .copy_from_slice(&s.msg_buf[body_off..plen]);
                let total = wire::FORWARD_TAGGED_HDR + body_len;
                if rpc_send(
                    s,
                    sys,
                    leader,
                    wire::MSG_PROPOSAL_FORWARD_TAGGED,
                    &buf[..total],
                ) {
                    f.state = FW_WAIT;
                } else {
                    // Never left this node: not appended, retry is safe.
                    f.status = wire::CLIENT_REJECT_THROTTLED;
                }
            }
            (None, None) => {}
        }
        s.fwd_writes[slot] = f;
        if f.state != FW_WAIT {
            deliver_forward_outcome(s, sys, slot);
        }
    }
}

/// Drive every forwarded write toward its outcome: ask the leader it was
/// sent to about one still unanswered, refuse one whose deadline passed
/// as `OUTCOME_UNKNOWN`, and hand owed outcomes to the proposer.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn service_forwarded_writes(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..FWD_WINDOW {
        let f = s.fwd_writes[i];
        if f.fwd_id == 0 {
            continue;
        }
        if f.state == FW_WAIT {
            if now >= f.deadline_ms {
                s.fwd_writes[i].state = FW_OWED_REFUSE;
                s.fwd_writes[i].status = wire::CLIENT_REJECT_OUTCOME_UNKNOWN;
                s.fwd_writes_unknown = s.fwd_writes_unknown.saturating_add(1);
                log_static(sys, b"[raft] fwd write unknown");
            } else {
                if now >= f.next_query_ms {
                    let mut q = [0u8; wire::FORWARD_TAGGED_HDR];
                    wire::encode_forward_tagged_hdr(&mut q, s.self_id, f.fwd_id, f.term);
                    if rpc_send(s, sys, f.leader, wire::MSG_PROPOSAL_FORWARD_TAGGED, &q) {
                        s.fwd_writes[i].next_query_ms = now + FWD_QUERY_MS;
                    }
                }
                continue;
            }
        }
        deliver_forward_outcome(s, sys, i);
    }
}

/// Hand forwarded write `i`'s owed outcome to the proposer and free the
/// slot — or keep it owed when `proposal_assigned` has no room this step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn deliver_forward_outcome(s: &mut Raft, sys: &SyscallTable, i: usize) {
    let f = s.fwd_writes[i];
    let delivered = if s.out_proposal_assigned < 0 {
        true
    } else if f.state == FW_OWED_ASSIGN {
        let mut buf = [0u8; wire::PROPOSAL_ASSIGNED_LEN];
        wire::encode_proposal_assigned(
            &mut buf,
            f.correlation_id,
            s.partition_id,
            f.index,
            f.entry_term,
        );
        wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_ASSIGNED,
            &buf,
        ) > 0
    } else if f.state == FW_OWED_REFUSE {
        let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
        wire::encode_proposal_refused(&mut buf, f.correlation_id, f.status, refusal_leader(s));
        wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_REFUSED,
            &buf,
        ) > 0
    } else {
        false
    };
    if delivered {
        if f.state == FW_OWED_REFUSE {
            s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
        }
        s.fwd_writes[i] = ForwardedWrite::empty();
    }
}

/// Whether this node's forward record speaks for `term`: it leads it, or
/// led it since it booted.
fn led_term(s: &Raft, term: Term) -> bool {
    term != 0 && ((is_leader(s) && term == s.current_term) || s.led_terms.contains(&term))
}

/// Record the answer given to `origin`'s forward `fwd_id`.
fn record_forward(s: &mut Raft, origin: u8, fwd_id: u64, term: Term, index: Index, status: u8) {
    if (origin as usize) < MAX_NODES {
        s.fwd_seen[origin as usize][fwd_slot(fwd_id)] = FwdSeen {
            fwd_id,
            term,
            index,
            status,
        };
    }
}

/// Answer `origin`'s forward `fwd_id`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn answer_forward(
    s: &mut Raft,
    sys: &SyscallTable,
    origin: u8,
    fwd_id: u64,
    index: Index,
    term: Term,
    status: u8,
) {
    let mut buf = [0u8; wire::FORWARD_ANSWER_LEN];
    wire::encode_forward_answer(&mut buf, fwd_id, s.partition_id, index, term, status);
    // Best effort: a lost answer is recovered by the origin's query.
    let _ = rpc_send(s, sys, origin, wire::MSG_PROPOSAL_ASSIGNED_REMOTE, &buf);
}

/// A follower's forwarded write, or its status query (empty body). A
/// forward is appended only by the leader of the term it names, at most
/// once; every forward and query gets an answer from the record
/// (appended at `(index, term)`, refused, or — for a term this node does
/// not speak for — unknown), and a query about a forward this node
/// never saw tombstones it, so a late copy can never append.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
unsafe fn handle_proposal_forward_tagged(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let plen = plen as usize;
    let Some((origin, fwd_id, term)) = wire::decode_forward_tagged_hdr(&s.msg_buf[..plen]) else {
        return;
    };
    // Our own id would make the answer loop back here; a forward can only
    // come from another replica.
    if fwd_id == 0 || origin as usize >= MAX_NODES || origin == s.self_id {
        return;
    }
    let body_len = plen - wire::FORWARD_TAGGED_HDR;
    let seen = s.fwd_seen[origin as usize][fwd_slot(fwd_id)];
    if seen.fwd_id == fwd_id {
        answer_forward(s, sys, origin, fwd_id, seen.index, seen.term, seen.status);
        return;
    }
    // In the batch not yet flushed: the flush answers it.
    let in_batch = (0..s.proposal_batch_count as usize)
        .any(|i| s.correlation_ids[i] == fwd_id && s.correlation_origin[i] == origin);
    if in_batch {
        return;
    }
    if body_len == 0 {
        // A query. The slot holding a later forward of the same boot means
        // ours was answered and its record overwritten: say nothing new.
        let superseded = seen.fwd_id >> 32 == fwd_id >> 32 && seen.fwd_id > fwd_id;
        if superseded || !led_term(s, term) {
            answer_forward(s, sys, origin, fwd_id, 0, term, wire::FWD_STATUS_UNKNOWN);
            return;
        }
        record_forward(s, origin, fwd_id, term, 0, wire::CLIENT_REJECT_NOT_LEADER);
        s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
        answer_forward(
            s,
            sys,
            origin,
            fwd_id,
            0,
            term,
            wire::CLIENT_REJECT_NOT_LEADER,
        );
        return;
    }
    let status = if !is_leader(s) || term != s.current_term {
        wire::CLIENT_REJECT_NOT_LEADER
    } else if s.frozen || s.strict_fallback {
        wire::CLIENT_REJECT_FALLBACK
    } else if s.wal_no_space {
        wire::CLIENT_REJECT_NO_SPACE
    } else if body_len > PROPOSAL_BATCH_CAP {
        wire::CLIENT_REJECT_TOO_LARGE
    } else if s.flush_deferred
        || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
    {
        wire::CLIENT_REJECT_THROTTLED
    } else if append_to_batch(
        s,
        sys,
        wire::FORWARD_TAGGED_HDR,
        body_len,
        fwd_id,
        origin,
        now,
    ) {
        // Answered by `emit_proposal_assignments` once the batch lands.
        return;
    } else {
        wire::CLIENT_REJECT_THROTTLED
    };
    record_forward(s, origin, fwd_id, term, 0, status);
    s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
    answer_forward(s, sys, origin, fwd_id, 0, term, status);
}

/// The leader's answer to one of our forwards (or a query about one):
/// an appended write is re-emitted to the proposer as the assignment it
/// would have had on the leader; a refusal is passed on as
/// `MSG_PROPOSAL_REFUSED`; "unknown" keeps it waiting.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
unsafe fn handle_proposal_assigned_remote(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let Some((fwd_id, _partition, index, term, status)) =
        wire::decode_forward_answer(&s.msg_buf[..plen as usize])
    else {
        return;
    };
    let i = fwd_slot(fwd_id);
    let f = s.fwd_writes[i];
    if fwd_id == 0 || f.fwd_id != fwd_id || f.state != FW_WAIT {
        return;
    }
    match status {
        wire::FWD_STATUS_UNKNOWN => return,
        wire::FWD_STATUS_ACCEPTED => {
            s.fwd_writes[i].state = FW_OWED_ASSIGN;
            s.fwd_writes[i].index = index;
            s.fwd_writes[i].entry_term = term;
        }
        refused => {
            s.fwd_writes[i].state = FW_OWED_REFUSE;
            s.fwd_writes[i].status = refused;
        }
    }
    deliver_forward_outcome(s, sys, i);
}

/// Accept a proposal relayed by a follower.
///
/// Ignored unless this node is the leader: a stale forward arriving after
/// leadership moved must not be appended by a follower, and dropping it
/// is correct — the sender re-forwards to whoever it now believes leads.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
unsafe fn handle_proposal_forward(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let plen = plen as usize;
    if plen == 0 {
        return;
    }
    // Same gates the local drain honours (a relayed proposal is an
    // ordinary client write once it lands), plus leadership: one relayed
    // to a node that has since stepped down has nowhere to go.
    let taken = is_leader(s)
        && !s.frozen
        && !s.strict_fallback
        && !s.flush_deferred
        && s.last_log_index.saturating_sub(s.commit_index) < MAX_UNCOMMITTED_INFLIGHT
        && append_to_batch(s, sys, 0, plen, 0, ORIGIN_LOCAL, now);
    if !taken {
        s.forwards_dropped = s.forwards_dropped.saturating_add(1);
    }
}

/// Whether a replicated admin envelope (`ADMIN_MAGIC` + `[command_id]
/// [op_code]...`) may still reach the log on a frozen or strict-fallback
/// node. Freeze alone exempts every admin op: freeze gates client
/// writes, and the THAW that lifts it rides this path. Strict fallback
/// exempts only the ops that recover from it: THAW, dropping the voter
/// that cannot be reached, and moving leadership elsewhere.
fn admin_envelope_exempt(op_code: u8, strict_fallback: bool) -> bool {
    !strict_fallback
        || matches!(
            op_code,
            wire::ADMIN_OP_THAW | wire::ADMIN_OP_REMOVE_VOTER | wire::ADMIN_OP_TRANSFER_LEADER
        )
}

/// The proposal drain on a frozen or strict-fallback leader. Nothing
/// owed an answer goes unanswered:
///
/// - Tagged writes are refused `FALLBACK` through the forward ledger,
///   exactly as a follower in the same state refuses them
///   (`forward_tagged_proposals`).
/// - Replicated admin envelopes that recover the node are appended
///   (subject to the durability backpressure gates); the rest are
///   refused `ADMIN_STATUS_FALLBACK` on `admin_applied`.
/// - Untagged writes have no answer channel; they are dropped and
///   counted, admin-driven (`proposals_dropped_frozen`) apart from
///   CP-driven (`proposals_dropped_strict`).
///
/// Partitioned frames come from this slot's demuxed inboxes, never the
/// shared channel, which carries sibling slots' frames too.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn drain_proposals_gated(s: &mut Raft, sys: &SyscallTable, now: u64) {
    forward_tagged_proposals(s, sys, now);
    for partitioned in [false, true] {
        for _ in 0..16 {
            // A refusal is announced on `admin_applied` one at a time;
            // with one still unannounced, leave the rest queued.
            if !flush_admin_applied(s, sys) {
                return;
            }
            let pulled = if partitioned {
                if s.in_proposals_partitioned < 0 {
                    None
                } else {
                    s.inbox_prop_p.next(sys, &mut s.msg_buf)
                }
            } else if s.in_proposals < 0 {
                None
            } else {
                wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
            };
            let Some((msg_type, plen)) = pulled else {
                break;
            };
            let pl = plen as usize;
            // Admin envelopes arrive untagged on the direct channel only.
            if !partitioned
                && msg_type == wire::MSG_CLIENT_PROPOSAL
                && pl >= 8 + 5
                && wire::has_admin_magic(&s.msg_buf[..pl])
            {
                let command_id =
                    u32::from_le_bytes([s.msg_buf[8], s.msg_buf[9], s.msg_buf[10], s.msg_buf[11]]);
                let op_code = s.msg_buf[12];
                if !admin_envelope_exempt(op_code, s.strict_fallback) {
                    emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_FALLBACK);
                    continue;
                }
                if !s.flush_deferred
                    && s.last_log_index.saturating_sub(s.commit_index) < MAX_UNCOMMITTED_INFLIGHT
                    && append_to_batch(s, sys, 0, pl, 0, ORIGIN_LOCAL, now)
                {
                    continue;
                }
            }
            if s.frozen {
                s.proposals_dropped_frozen = s.proposals_dropped_frozen.saturating_add(1);
            } else {
                s.proposals_dropped_strict = s.proposals_dropped_strict.saturating_add(1);
            }
        }
    }
}

unsafe fn drain_proposals(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.frozen || s.strict_fallback {
        drain_proposals_gated(s, sys, now);
        return;
    }
    // Out of disk: tagged writes are answered NO_SPACE; untagged ones,
    // which cannot be answered, stay on their channels (backpressure).
    if s.wal_no_space {
        forward_tagged_proposals(s, sys, now);
        return;
    }

    // Legacy / untagged proposals (in[1]). The whole payload is the body;
    // the correlation slot stays zero so flush_proposal_batch emits no
    // MSG_PROPOSAL_ASSIGNED for these.
    //
    // MSG_CLIENT_PROPOSAL_KEYED is accepted here too, and its 4-byte
    // shard prefix is discarded. A keyed proposal is normally consumed
    // by `partition_router`, which strips the prefix and rewrites the
    // type — but plenty of graphs wire a proposer straight to
    // `consensus` (no router, one partition), and some wire the untagged
    // path through a router while the tagged path goes direct.
    // Tolerating the prefix here lets a proposer emit keyed proposals
    // unconditionally, without a config flag that has to agree with the
    // graph's shape and silently drops proposals when it doesn't.
    //
    // This is not consensus routing on the shard: the value is read past
    // and never used. Placement remains `partition_router`'s alone. The
    // strip happens before batching, so the body reaching the WAL is
    // byte-identical either way — the same discipline as the tagged
    // correlation prefix below.
    if s.in_proposals >= 0 {
        for _ in 0..16 {
            // Stop pulling proposals the moment either durability-backpressure
            // gate closes: a deferred WAL flush, or the
            // uncommitted-inflight window reaching its cap. Checking inside the
            // loop (not just once per step) bounds the per-step append burst —
            // without it a single drain pass can append dozens of entries past
            // the cap before the next check, overrunning the observer fanout /
            // apply buffer and re-triggering the cliff.
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
            else {
                break;
            };
            let plen = plen as usize;
            let body_off = match msg_type {
                wire::MSG_CLIENT_PROPOSAL => 0,
                wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
                _ => continue,
            };
            if plen <= body_off {
                continue;
            }

            if !append_to_batch(s, sys, body_off, plen - body_off, 0, ORIGIN_LOCAL, now) {
                break;
            }
        }
    }

    // Tagged proposals (in[4]). Strip the 8-byte correlation_id prefix and
    // store it in the parallel array so the batch flush can emit one
    // MSG_PROPOSAL_ASSIGNED per tagged proposal.
    if s.in_proposals_tagged >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_proposals_tagged, &mut s.msg_buf)
            else {
                break;
            };
            // As on the untagged path, a keyed proposal's shard prefix
            // is discarded here so a proposer need not know whether its
            // output reaches a router.
            let plen = plen as usize;
            let key_off = match msg_type {
                wire::MSG_CLIENT_PROPOSAL => 0,
                wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
                _ => continue,
            };
            if plen < key_off + wire::TAGGED_PROPOSAL_HDR {
                continue;
            }

            let (correlation_id, rel_off) =
                match wire::decode_tagged_proposal(&s.msg_buf[key_off..plen]) {
                    Some(v) => v,
                    None => continue,
                };
            let body_off = key_off + rel_off;
            // correlation_id == 0 is reserved as "untagged"; if a producer
            // sends zero we still batch the body so the proposal isn't
            // lost, but no MSG_PROPOSAL_ASSIGNED will be emitted — same as
            // the legacy path.
            let body_len = plen - body_off;
            if !append_to_batch(
                s,
                sys,
                body_off,
                body_len,
                correlation_id,
                ORIGIN_LOCAL,
                now,
            ) {
                break;
            }
        }
    }

    // Partitioned proposals (in[5]). 5-byte partitioned envelope from
    // the partition-routing path; payload is the bare proposal body. The
    // partition_id is asserted to match this instance's configured
    // slot — a mismatch means the graph wired the wrong output to
    // this raft.
    if s.in_proposals_partitioned >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_p.next(sys, &mut s.msg_buf) else {
                break;
            };
            if msg_type != wire::MSG_CLIENT_PROPOSAL || plen == 0 {
                continue;
            }
            if !append_to_batch(s, sys, 0, plen as usize, 0, ORIGIN_LOCAL, now) {
                break;
            }
        }
    }

    // Partitioned + tagged proposals (in[6]). 5-byte partitioned
    // envelope; payload is `[correlation_id:u64 LE][body]`. Same
    // misroute-rejection semantics as in[5].
    if s.in_proposals_partitioned_tagged >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_pt.next(sys, &mut s.msg_buf) else {
                break;
            };
            let plen = plen as usize;
            let key_off = match msg_type {
                wire::MSG_CLIENT_PROPOSAL => 0,
                wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
                _ => continue,
            };
            if plen < key_off + wire::TAGGED_PROPOSAL_HDR {
                continue;
            }

            let (correlation_id, rel_off) =
                match wire::decode_tagged_proposal(&s.msg_buf[key_off..plen]) {
                    Some(v) => v,
                    None => continue,
                };
            let body_off = key_off + rel_off;
            let body_len = plen - body_off;
            if !append_to_batch(
                s,
                sys,
                body_off,
                body_len,
                correlation_id,
                ORIGIN_LOCAL,
                now,
            ) {
                break;
            }
        }
    }
}

/// Copy `&s.msg_buf[off..off+len]` into the proposal batch and record the
/// correlation_id in the parallel array. Flushes immediately once the
/// batch reaches `proposal_batch_max`, so the operator-configured cap
/// holds inside a single drain pass: two proposals drained back-to-back
/// past the cap would otherwise share a WAL index and collide in the
/// per-proposal `correlation_id → wal_index` mapping apply hands to the
/// codec. The time-based flush stays with `step_leader`'s `should_flush`.
///
/// Returns false only when the batch buffer is byte-full or the hard
/// `MAX_BATCH_PROPOSALS` slot cap is reached — callers stop draining and
/// let the next tick try again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn append_to_batch(
    s: &mut Raft,
    sys: &SyscallTable,
    off: usize,
    len: usize,
    correlation_id: u64,
    origin: u8,
    now: u64,
) -> bool {
    if len == 0 {
        return true;
    }
    let space = PROPOSAL_BATCH_CAP - s.proposal_batch_len as usize;
    if len > space {
        return false;
    }
    let count = s.proposal_batch_count as usize;
    if count >= MAX_BATCH_PROPOSALS {
        return false;
    }

    let start = s.proposal_batch_len as usize;
    s.proposal_batch[start..start + len].copy_from_slice(&s.msg_buf[off..off + len]);
    s.proposal_batch_len += len as u16;
    s.correlation_ids[count] = correlation_id;
    // Must be recorded HERE, not by the caller after the call: the
    // count-based flush at the end of this function can emit the
    // assignment before control ever returns (`proposal_batch_max`
    // defaults to 1, so every proposal flushes inline).
    s.correlation_origin[count] = origin;
    s.proposal_batch_count += 1;
    s.proposals_received += 1;
    // Acceptance signal — single choke point for all four proposal
    // ingress paths (untagged/tagged/partitioned/partitioned+tagged)
    // in `drain_proposals`. Fires once the proposal is genuinely
    // batched, not merely received off the channel. Debug level: this
    // is a per-proposal hot-path syscall (and a per-message UDP frame
    // on the bare-metal rig) — at info it throttles the very intake
    // path it instruments once rates pass a few hundred per second.
    dev_log(sys, 4, b"[raft] prop".as_ptr(), 11);

    if s.proposal_batch_count == 1 {
        s.proposal_batch_start_ms = now;
    }

    // Honour the count-based flush cap inside the drain pass.
    // `proposal_batch_max == 1` (the default; see the param table) makes
    // every proposal its own log index. Higher caps still batch up to
    // that limit, then flush so the next append starts a fresh entry.
    if s.proposal_batch_count >= s.proposal_batch_max {
        flush_proposal_batch(s, sys);
    }
    true
}

/// Append the freshly-elected leader's current-term no-op entry
/// (§5.4.2): a 16-byte term/index prologue with an empty body. Follows
/// `flush_proposal_batch`'s fail-closed WAL ordering — the log advance
/// happens only after the WAL accepts the entry — and ships the same
/// AE/observer fanout, so followers receive it like any other entry. On
/// success, latches the (term, first-index-of-term) fence for commit.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn append_noop(s: &mut Raft, sys: &SyscallTable) {
    let prev_log_index = s.last_log_index;
    let prev_log_term = if prev_log_index == 0 {
        0
    } else {
        s.last_log_term
    };
    let new_index = s.last_log_index + 1;

    let mut wal_buf = [0u8; 16];
    wire::encode_term_index(&mut wal_buf, s.current_term, new_index);
    let written = if deliver_quorum_config(s, sys) {
        wire_channels::channel_write_partitioned(
            sys,
            s.out_log,
            s.partition_id,
            wire::MSG_WAL_ENTRY,
            &wal_buf,
        )
    } else {
        0
    };
    if written <= 0 {
        return; // WAL busy — `noop_pending` stays set, retry next tick
    }

    s.last_log_index = new_index;
    s.last_log_term = s.current_term;
    record_tail_term(s, new_index, s.current_term);

    // Observer fanout (E5) — drop-on-full, as flush_proposal_batch.
    let _ = s.outbox_bodies.push(wire::MSG_WAL_ENTRY, &wal_buf);

    // Replicator fanout (E1): empty-body AE at the new tip.
    {
        let mut ae_buf = [0u8; wire::AE_HDR_LEN];
        let total = wire::encode_append_entries(
            &mut ae_buf,
            &wire::AppendEntriesHdr {
                term: s.current_term,
                leader_id: s.self_id,
                prev_log_index,
                prev_log_term,
                leader_commit: s.commit_index,
                entry_term: s.current_term,
                entry_index: new_index,
            },
            &[],
        );
        if total > 0 {
            let _ = s.outbox_ae.push(wire::MSG_APPEND_ENTRIES, &ae_buf[..total]);
        }
    }

    s.entries_appended += 1;
    s.commit_fence_out = Some((s.current_term, new_index));
    s.term_first_index = new_index;
    s.noop_pending = false;
    dev_log(sys, 3, b"[raft] noop".as_ptr(), 11);
}

/// Flush the coalesced proposal batch as one WAL entry, then fan it out
/// to the replicator (E1) and apply's observer ring (E5).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
unsafe fn flush_proposal_batch(s: &mut Raft, sys: &SyscallTable) {
    if s.proposal_batch_count == 0 {
        return;
    }

    // ── Durability backpressure: fail closed ────────────────────────
    // `last_log_index` must never advance past what the WAL accepts, so the
    // frame for the NEXT index is written FIRST and the index advance is
    // gated on that write. `channel_write_msg` is a single atomic frame
    // write (`wire_channels::write_framed`), so `<= 0` means the channel is
    // full and NOTHING was written — hold the batch and retry next tick.
    // `step_leader` suspends intake while `flush_deferred` is set, so the
    // proposals that would have filled this batch stay queued upstream
    // (proposer backpressure) rather than being dropped.
    let prev_log_index = s.last_log_index;
    let prev_log_term = if prev_log_index == 0 {
        0
    } else {
        s.last_log_term
    };
    let new_index = s.last_log_index + 1;
    let batch_len = s.proposal_batch_len as usize;

    let mut wal_buf = [0u8; PROPOSAL_BATCH_CAP + 16];
    wire::encode_term_index(&mut wal_buf, s.current_term, new_index);
    wal_buf[16..16 + batch_len].copy_from_slice(&s.proposal_batch[..batch_len]);

    let written = if deliver_quorum_config(s, sys) {
        wire_channels::channel_write_partitioned(
            sys,
            s.out_log,
            s.partition_id,
            wire::MSG_WAL_ENTRY,
            &wal_buf[..16 + batch_len],
        )
    } else {
        0
    };
    if written <= 0 {
        if !s.flush_deferred {
            s.flush_deferred = true;
            s.flushes_deferred = s.flushes_deferred.saturating_add(1);
            dev_log(sys, 3, b"[raft] wal full".as_ptr(), 15);
        }
        return;
    }
    s.flush_deferred = false;

    // The WAL write landed — commit the log advance.
    s.last_log_index = new_index;
    s.last_log_term = s.current_term;
    record_tail_term(s, new_index, s.current_term);

    // Stamp the append time for this index so commit-advance can fold its
    // age into clustor.raft.commit_latency_ms.
    let ts_slot = (s.last_log_index as usize) % COMMIT_TS_RING;
    s.commit_ts_index[ts_slot] = s.last_log_index;
    s.commit_ts_us[ts_slot] = dev_micros(sys);

    // Fan out the same entry to observers (E5 seam).
    // Same 16-byte header + body; the apply component buffers them keyed
    // by index and emits per-entry committed messages once the commit
    // horizon advances.
    {
        // Fanout: drop silently if observer ring is full — the consumer
        // is non-load-bearing for consensus, so a stuck observer must
        // never block the WAL hot path. Observer consumers MUST cope with
        // gaps and recover via the per-entry sequence numbers.
        let _ = s
            .outbox_bodies
            .push(wire::MSG_WAL_ENTRY, &wal_buf[..16 + batch_len]);
    }

    // Send to replicator (E1 seam) using the extended envelope with
    // prev_log_{index,term} so followers can verify log matching. The "prev"
    // for this entry is the index we held BEFORE this flush —
    // `last_log_index - 1` and the term we knew for that index. The leader
    // has just bumped `last_log_*`, so we recover them by subtracting the
    // increment.
    {
        let mut ae_buf = [0u8; PROPOSAL_BATCH_CAP + wire::AE_HDR_LEN];
        let total = wire::encode_append_entries(
            &mut ae_buf,
            &wire::AppendEntriesHdr {
                term: s.current_term,
                leader_id: s.self_id,
                prev_log_index,
                prev_log_term,
                leader_commit: s.commit_index,
                entry_term: s.current_term,
                entry_index: new_index,
            },
            &s.proposal_batch[..batch_len],
        );

        // Fire and forget: a full ring drops the frame whole — the
        // heartbeat / catch-up read-back paths re-cover a dropped AE.
        if total > 0 {
            let _ = s.outbox_ae.push(wire::MSG_APPEND_ENTRIES, &ae_buf[..total]);
        }
    }

    s.entries_appended += 1;
    // Metadata is deliberately NOT persisted here. Raft's durable state is
    // `currentTerm`/`votedFor` (persisted at the election/vote sites) plus
    // the log itself, which is the WAL; `last_log_index`/`last_log_term` are
    // derived from the log and reconstructed on recovery. A per-append
    // persist would also cost a synchronous FS round-trip inside the append
    // hot path, well past raft's step guard.
    // All proposals in this batch share the same wal_index. Emit one
    // MSG_PROPOSAL_ASSIGNED per tagged proposal so the proposer can bind
    // its correlation_id to the durable log index.
    emit_proposal_assignments(s, sys);

    // Reset batch
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn emit_proposal_assignments(s: &mut Raft, sys: &SyscallTable) {
    let count = s.proposal_batch_count as usize;
    let assigned_index = s.last_log_index;
    let pid = s.partition_id;
    let term = s.current_term;
    for i in 0..count {
        let cid = s.correlation_ids[i];
        let origin = s.correlation_origin[i];
        s.correlation_ids[i] = 0;
        s.correlation_origin[i] = ORIGIN_LOCAL;
        if cid == 0 {
            continue;
        }

        // Relayed proposal: the waiting inflight slot lives on the
        // ORIGIN's ring, so the assignment goes back over the peer path
        // instead of to our own proposer, which knows nothing about it.
        //
        // Recorded first, so a query (the answer is best effort) or a
        // duplicate gets the same answer.
        if origin != ORIGIN_LOCAL && origin != s.self_id {
            record_forward(
                s,
                origin,
                cid,
                term,
                assigned_index,
                wire::FWD_STATUS_ACCEPTED,
            );
            answer_forward(
                s,
                sys,
                origin,
                cid,
                assigned_index,
                term,
                wire::FWD_STATUS_ACCEPTED,
            );
            continue;
        }

        if s.out_proposal_assigned < 0 {
            continue;
        }
        if !wire_channels::writable(sys, s.out_proposal_assigned) {
            // Channel full — drop the assignment. The proposer either
            // falls back to its own heuristic or treats this as a lost
            // correlation. Cannot block here.
            continue;
        }
        let mut buf = [0u8; wire::PROPOSAL_ASSIGNED_LEN];
        wire::encode_proposal_assigned(&mut buf, cid, pid, assigned_index, term);
        wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_ASSIGNED,
            &buf,
        );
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

// ── Metadata persistence ────────────────────────────────────

/// Build the per-partition metadata path. Returns `(buf, len)`.
///   partition_id == 0 → "<meta_dir>/meta"          (legacy single-partition)
///   partition_id == N → "<meta_dir>/p<NNNN>/meta"  (multi-Raft)
fn build_meta_path(partition_id: u16, dir: &StoreDir) -> ([u8; META_PATH_MAX], usize) {
    build_meta_path_ex(partition_id, false, dir)
}

/// Build the path of metadata slot `slot` (0/1). The two slots are
/// distinct files so that a failure in one cannot reach the other.
///   root mode: `RAFT<pppp>.M<slot>` (8.3-legal: 8-char stem, 2-char ext)
///   dir mode:  `<meta_dir>/meta<slot>` / `<meta_dir>/p<NNNN>/meta<slot>`
fn build_meta_slot_path(
    partition_id: u16,
    root: bool,
    dir: &StoreDir,
    slot: u8,
) -> ([u8; META_PATH_MAX], usize) {
    let (mut buf, mut len) = build_meta_path_ex(partition_id, root, dir);
    let digit = b'0' + (slot & 1);
    if root {
        // Replace the ".MET" extension with ".M<slot>".
        len -= 2;
        buf[len] = digit;
        return (buf, len + 1);
    }
    buf[len] = digit;
    (buf, len + 1)
}

/// Metadata record contents, independent of the on-disk encoding.
#[derive(Clone, Copy)]
struct MetaRecord {
    generation: u64,
    term: Term,
    voted_for: i8,
    durable_index: Index,
    durable_term: Term,
    current_voters: u8,
    joint_voters: u8,
    joint_active: bool,
}

/// Encode a slot record into `buf` and seal it with its CRC.
fn encode_meta_slot(buf: &mut [u8; META_SLOT_SIZE], rec: &MetaRecord) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    buf[0..4].copy_from_slice(&META_MAGIC.to_le_bytes());
    buf[4..6].copy_from_slice(&META_FORMAT_ID.to_le_bytes());
    buf[8..16].copy_from_slice(&rec.generation.to_le_bytes());
    buf[16..24].copy_from_slice(&rec.term.to_le_bytes());
    buf[24] = rec.voted_for as u8;
    buf[25] = rec.current_voters;
    buf[26] = rec.joint_voters;
    buf[27] = rec.joint_active as u8;
    buf[28..36].copy_from_slice(&rec.durable_index.to_le_bytes());
    buf[36..44].copy_from_slice(&rec.durable_term.to_le_bytes());
    let mut crc = Crc32c::new();
    crc.update(&buf[..META_CRC_OFF]);
    let sum = crc.finalize();
    buf[META_CRC_OFF..META_SLOT_SIZE].copy_from_slice(&sum.to_le_bytes());
}

/// Classify a slot's `len` bytes (see [`SlotState`]).
fn classify_meta_slot(buf: &[u8], len: usize) -> SlotState {
    if len < META_SLOT_SIZE || buf.len() < META_SLOT_SIZE {
        return SlotState::Damaged;
    }
    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != META_MAGIC {
        return SlotState::Damaged;
    }
    let mut crc = Crc32c::new();
    crc.update(&buf[..META_CRC_OFF]);
    let want = u32::from_le_bytes([
        buf[META_CRC_OFF],
        buf[META_CRC_OFF + 1],
        buf[META_CRC_OFF + 2],
        buf[META_CRC_OFF + 3],
    ]);
    if crc.finalize() != want {
        return SlotState::Damaged;
    }
    let pad_zero = buf[6..8]
        .iter()
        .chain(&buf[44..META_CRC_OFF])
        .all(|&b| b == 0);
    if u16::from_le_bytes([buf[4], buf[5]]) != META_FORMAT_ID || !pad_zero {
        return SlotState::Unknown;
    }
    SlotState::Valid(MetaRecord {
        generation: u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        term: u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
        voted_for: buf[24] as i8,
        current_voters: buf[25],
        joint_voters: buf[26],
        joint_active: buf[27] != 0,
        durable_index: u64::from_le_bytes([
            buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
        ]),
        durable_term: u64::from_le_bytes([
            buf[36], buf[37], buf[38], buf[39], buf[40], buf[41], buf[42], buf[43],
        ]),
    })
}

/// Decide the boot load from both slots:
/// - any `Unknown` refuses: the store was written by another build;
/// - otherwise the highest valid generation is adopted;
/// - two `Damaged` slots refuse: one slot is written at a time, so both
///   bad is media damage, not a crash;
/// - anything else (both absent, or one torn and one absent — a torn
///   FIRST write, before which no vote was announced) is fresh.
fn decide_meta(slots: &[SlotState; META_SLOTS]) -> MetaDecision {
    if matches!(slots[0], SlotState::Unknown) {
        return MetaDecision::Refuse(META_REFUSED_UNKNOWN_SLOT0);
    }
    if matches!(slots[1], SlotState::Unknown) {
        return MetaDecision::Refuse(META_REFUSED_UNKNOWN_SLOT1);
    }
    let mut best: Option<(u8, MetaRecord)> = None;
    for (i, st) in slots.iter().enumerate() {
        if let SlotState::Valid(rec) = st {
            if best.is_none_or(|(_, b)| rec.generation > b.generation) {
                best = Some((i as u8, *rec));
            }
        }
    }
    if let Some((slot, rec)) = best {
        return MetaDecision::Adopt(slot, rec);
    }
    if slots.iter().all(|st| matches!(st, SlotState::Damaged)) {
        return MetaDecision::Refuse(META_REFUSED_DAMAGED);
    }
    MetaDecision::Fresh
}

/// Build the metadata path. When `root` is set, emit a ROOT-level 8.3
/// name (`RAFT<pppp>.MET`, e.g. `RAFT0000.MET`) — FAT32 has no mkdir, so
/// the `raft/` parent of the default path can't be created. The 8-char
/// stem (`RAFT` + 4 hex partition digits) + 3-char extension is 8.3-legal.
fn build_meta_path_ex(
    partition_id: u16,
    root: bool,
    dir: &StoreDir,
) -> ([u8; META_PATH_MAX], usize) {
    let mut buf = [0u8; META_PATH_MAX];
    if root {
        let mut i = 0usize;
        for &b in b"RAFT" {
            buf[i] = b;
            i += 1;
        }
        for digit in (0..4).rev() {
            let nibble = ((partition_id >> (digit * 4)) & 0xF) as u8;
            buf[i] = if nibble < 10 {
                b'0' + nibble
            } else {
                b'A' + nibble - 10
            };
            i += 1;
        }
        for &b in b".MET" {
            buf[i] = b;
            i += 1;
        }
        return (buf, i);
    }
    // `<meta_dir>/`: `META_PATH_MAX` holds the directory and the name.
    let Some(mut i) = dir.put_prefix(&mut buf) else {
        return (buf, 0);
    };
    if partition_id == 0 {
        for &b in b"meta" {
            buf[i] = b;
            i += 1;
        }
        return (buf, i);
    }
    // "<meta_dir>/p" + 4 hex digits + "/meta"
    buf[i] = b'p';
    i += 1;
    for digit in (0..4).rev() {
        let nibble = ((partition_id >> (digit * 4)) & 0xF) as u8;
        buf[i] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + nibble - 10
        };
        i += 1;
    }
    let suffix = b"/meta";
    for &b in suffix {
        buf[i] = b;
        i += 1;
    }
    (buf, i)
}

// Boot-load phases (`ml_phase`).
const ML_SLOTS: u8 = 0;
const ML_FLAT: u8 = 1;

// Slot-materialisation phases (`mz_phase`), per slot.
const MZ_START: u8 = 0;
const MZ_OPEN: u8 = 1;
const MZ_MKDIR_ROOT: u8 = 2;
const MZ_MKDIR_PART: u8 = 3;
const MZ_SEEK: u8 = 4;
const MZ_PROBE: u8 = 5;
const MZ_REWIND: u8 = 6;
const MZ_WRITE: u8 = 7;
const MZ_FSYNC: u8 = 8;
const MZ_NAME: u8 = 9;

// Directories `materialize_meta_slots` minted whose names are not
// fenced yet (`meta_dirs_unfenced` bits).
const META_DIR_ROOT: u8 = 1 << 0;
const META_DIR_PART: u8 = 1 << 1;

// Persist phases (`mj_phase`).
const MJ_IDLE: u8 = 0;
const MJ_SEEK: u8 = 1;
const MJ_WRITE: u8 = 2;
const MJ_FSYNC: u8 = 3;
const MJ_REWIND: u8 = 4;
const MJ_CHECK: u8 = 5;

/// Load persistent Raft state from `raft/[p<id>/]meta`.
///
/// Returns `true` while the load has not resolved and the caller must
/// RETRY on a later step: at cold boot the fat32 provider isn't ready when
/// `module_new` runs, and every open and read is non-blocking — an
/// `RETRY` or a part-delivered slot is resumed where it stopped, never
/// read as "no metadata" (a recovering node would restart fresh).
/// Returns `false` once the load resolves (loaded, or the files genuinely
/// don't exist = fresh deploy).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn load_metadata(s: &mut Raft, sys: &SyscallTable) -> bool {
    s.meta_fs_step = true;
    let root = s.meta_root_path != 0;

    // Read both slots and keep the highest generation that validates.
    // A slot that is missing, short, torn, or foreign simply does not
    // compete — recovery never adopts an unverified record.
    // Generation 0 is never written, so it is a safe "nothing yet" floor.
    // A slot that has not answered yet holds the whole load: it may hold
    // the HIGHER generation, and resolving on the other one would adopt
    // an older term and vote — a node that re-votes in a term it has
    // already voted in.
    while s.ml_phase == ML_SLOTS && (s.ml_slot as usize) < META_SLOTS {
        let slot = s.ml_slot;
        if s.ml_file < 0 {
            let (mut path, plen) = build_meta_slot_path(s.partition_id, root, &s.meta_dir, slot);
            let file = (sys.provider_call)(
                -1,
                FS_OPEN,
                path.as_mut_ptr(),
                plen,
                core::ptr::null_mut(),
                0,
            );
            if later(file) {
                return true;
            }
            if file == answer::NOT_FOUND {
                s.ml_slots[slot as usize] = SlotState::Absent;
                s.ml_slot += 1;
                continue;
            }
            if file < 0 {
                // Neither a descriptor nor "absent": nothing is known
                // about this slot, so the load holds rather than boot
                // fresh over a record it could not open.
                meta_load_held(s, sys, b"[raft] meta open held rc=", file);
                return true;
            }
            s.ml_file = file;
            s.ml_got = 0;
        }
        let mut got = s.ml_got as usize;
        let io = fs_step::read_into(
            sys.provider_call,
            s.ml_file,
            s.ml_buf.as_mut_ptr(),
            META_SLOT_SIZE,
            &mut got,
        );
        s.ml_got = got as u8;
        if io == Io::Later {
            return true;
        }
        (sys.provider_call)(
            s.ml_file,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.ml_file = -1;
        if let Io::Fail(rc) = io {
            // A failed read says nothing about the bytes: reopen and read
            // this slot again on a later step.
            meta_load_held(s, sys, b"[raft] meta read held rc=", rc);
            return true;
        }
        s.ml_slots[slot as usize] = classify_meta_slot(&s.ml_buf, got);
        s.ml_slot += 1;
    }

    let rec = match decide_meta(&s.ml_slots) {
        MetaDecision::Adopt(slot, rec) => {
            s.ml_best = Some((slot, rec));
            s.meta_slot = slot;
            s.meta_generation = rec.generation;
            s.meta_last = Some(rec);
            rec
        }
        MetaDecision::Refuse(reason) => {
            refuse_meta(s, sys, reason);
            return false;
        }
        MetaDecision::Fresh => {
            s.ml_phase = ML_FLAT;
            return match legacy_flat_present(s, sys, root) {
                None => true,
                Some(true) => {
                    refuse_meta(s, sys, META_REFUSED_FLAT);
                    false
                }
                Some(false) => false,
            };
        }
    };

    {
        let term = rec.term;
        let voted = rec.voted_for;
        let log_idx = rec.durable_index;
        let log_term = rec.durable_term;
        if term > 0 {
            s.current_term = term;
            s.voted_for = voted;
            // `log_idx` is the persisted DURABLE watermark (see save_metadata),
            // paired with the term of the entry AT that index.
            // Seed both the log index and the durable index from it so a
            // recovered node resumes at the on-disk durable point and replay
            // re-acks from there rather than re-proposing into a fresh space.
            s.last_log_index = log_idx;
            s.last_log_term = log_term;
            s.local_durable_index = log_idx;
            s.local_durable_term = log_term;
            s.meta_persisted_durable = log_idx;
            s.meta_hint_loaded = log_idx;
            // Recovery seeding. The persisted `log_idx` is only a THROTTLED
            // durable hint (META_PERSIST_STRIDE) that can lag — or, after a
            // crash that lost un-replayable tail entries, over-count — the
            // WAL's true replayed high-water. So when the dedicated
            // `wal_replay_complete` edge is wired, the intake hold is already
            // armed (in arm) and the WAL's high-water drives the
            // resume + apply-reset — we do NOTHING here. Only the legacy
            // graph (no edge) falls back to seeding apply from the
            // (stale) hint via the recovery-reset path.
            if log_idx > 0 && s.in_wal_replay_complete < 0 {
                s.pending_recovery_reset = true;
            }
            dev_log(sys, 3, b"[raft] meta ok".as_ptr(), 14);
        }
        // Joint-consensus fields. A zero `current_voters` is NOT a valid
        // persisted set — it is a record whose voter bytes were never
        // written — and adopting it would leave every quorum test
        // (elections, ReadIndex, commit) permanently unsatisfiable. Keep the
        // `voter_count` defaults seeded in `arm` in that case.
        if rec.current_voters != 0 {
            s.current_voters = NodeSet(rec.current_voters);
            s.joint_voters = NodeSet(rec.joint_voters);
            s.joint_active = rec.joint_active;
            s.voter_count = s.current_voters.count();
            s.learner_mode = !(s.current_voters.contains(s.self_id)
                || (s.joint_active && s.joint_voters.contains(s.self_id)));
            publish_configuration(s, sys);
        }
    }
    false // resolved (loaded or empty) — no retry needed
}

/// Whether a legacy flat record (`RAFT<pppp>.MET` / `<meta_dir>/meta`)
/// exists beside no slot: `Some(true)` present, `Some(false)` absent,
/// `None` not answered yet (the caller retries). Only its existence is
/// asked; this build has no decode path for it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn legacy_flat_present(s: &mut Raft, sys: &SyscallTable, root: bool) -> Option<bool> {
    let (mut path, plen) = build_meta_path_ex(s.partition_id, root, &s.meta_dir);
    let file = (sys.provider_call)(
        -1,
        FS_OPEN,
        path.as_mut_ptr(),
        plen,
        core::ptr::null_mut(),
        0,
    );
    if later(file) {
        return None;
    }
    if file == answer::NOT_FOUND {
        return Some(false);
    }
    if file < 0 {
        meta_load_held(s, sys, b"[raft] meta open held rc=", file);
        return None;
    }
    (sys.provider_call)(
        file,
        FS_CLOSE,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
    Some(true)
}

/// Log, once per boot, that the load is holding on an inconclusive
/// answer `rc`.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn meta_load_held(s: &mut Raft, sys: &SyscallTable, msg: &[u8], rc: i32) {
    if s.ml_held_logged {
        return;
    }
    s.ml_held_logged = true;
    log_p(
        sys,
        2,
        msg,
        s.partition_id,
        (b" rc=", rc.unsigned_abs()),
        (b"", 0),
    );
}

/// Enter `meta_refused` with `reason`: one log line naming it. Nothing
/// is adopted and nothing will be written.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn refuse_meta(s: &mut Raft, sys: &SyscallTable, reason: u8) {
    s.meta_refused = reason;
    s.ml_best = None;
    log_p(
        sys,
        1,
        b"[raft] meta refused p=",
        s.partition_id,
        (b" reason=", reason as u32),
        (b"", 0),
    );
}

/// One step of a slot that refused to boot on its metadata. It takes no
/// part in the group: no votes, no campaigns, no appends, no persists.
/// It keeps draining its inboxes so it holds no shared channel its
/// sibling slots read, and answers what is owed an answer: a tagged
/// write `NOT_LEADER` (another node can take it), an admin op
/// `ADMIN_STATUS_NOT_LEADER`. Everything else is discarded and counted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn step_meta_refused(s: &mut Raft, sys: &SyscallTable, now: u64) {
    forward_tagged_proposals(s, sys, now);
    for _ in 0..inbox::INBOX_DEPTH {
        if !flush_admin_applied(s, sys) {
            break;
        }
        let Some((msg_type, plen)) = s.inbox_admin.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type == wire::MSG_ADMIN_COMMAND && plen as usize >= 5 {
            let command_id =
                u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
            emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_NOT_LEADER);
        }
    }
    let mut dropped = 0u32;
    for _ in 0..inbox::INBOX_DEPTH {
        let mut any = false;
        for ib in [
            &mut s.inbox_rpc,
            &mut s.inbox_fwd,
            &mut s.inbox_prop_p,
            &mut s.inbox_flushed,
            &mut s.inbox_replay,
            &mut s.inbox_snap,
        ] {
            if ib.next(sys, &mut s.msg_buf).is_some() {
                any = true;
                dropped += 1;
            }
        }
        if !any {
            break;
        }
    }
    if s.in_proposals >= 0 {
        while dropped < 64 && wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf).is_some()
        {
            dropped += 1;
        }
    }
    s.meta_refused_drops = s.meta_refused_drops.wrapping_add(dropped);
    emit_metrics(s, sys, now);
}

/// Hard-failure accounting for a metadata persist: counter, one-shot
/// log, file invalidation (so the next attempt reopens), and the
/// error-side backoff consulted by the throttled durable-hint save.
///
/// Invalidating the file also re-arms `materialize_meta_slots`, which
/// owns the only open path: the next attempt runs it again, reopens
/// what was closed, finds the file already at full size and leaves its
/// record untouched. Leaving the flag set would strand the persist on a
/// closed descriptor for good. Any persist or materialisation in flight
/// is abandoned with it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn mark_meta_failure(s: &mut Raft, sys: &SyscallTable, slot: u8) -> PersistOutcome {
    let idx = (slot & 1) as usize;
    if s.meta_files[idx] >= 0 {
        (sys.provider_call)(
            s.meta_files[idx],
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.meta_files[idx] = -1;
    }
    s.meta_slots_materialized = false;
    s.mz_phase = MZ_START;
    s.mz_slot = 0;
    s.mj_phase = MJ_IDLE;
    s.meta_write_errors = s.meta_write_errors.saturating_add(1);
    s.meta_backoff_steps = 200;
    if !s.meta_fail_logged {
        s.meta_fail_logged = true;
        dev_log(sys, 1, b"[raft] meta write fail".as_ptr(), 22);
    }
    PersistOutcome::Failed
}

/// Fill `name_fence_probe` from the provider's capability word (once
/// per boot). `false` while the provider cannot answer yet (`RETRY`
/// while it mounts): that is never latched as "absent". A provider that
/// answers with an error is latched as lacking the capability.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn probe_name_fence(s: &mut Raft, sys: &SyscallTable) -> bool {
    if s.name_fence_probe != NAME_FENCE_UNPROBED {
        return true;
    }
    let mut caps = [0u8; 4];
    let rc = (sys.provider_call)(-1, FS_CAPS, caps.as_mut_ptr(), 4, core::ptr::null_mut(), 0);
    if later(rc) {
        return false;
    }
    let bits = if rc == 0 { u32::from_le_bytes(caps) } else { 0 };
    s.name_fence_probe = if bits & FS_CAP_FSYNC_NAME != 0 {
        NAME_FENCE_PRESENT
    } else {
        NAME_FENCE_ABSENT
    };
    true
}

/// Whether a slot name may be minted under the current posture:
/// `Persisted` yes, `Transient` while the provider cannot say yet,
/// `Failed` no. Strict on a provider with no `caps::FSYNC_NAME` refuses
/// BEFORE the open: a persist that fails at the fence has already
/// fsynced a record carrying a generation and a vote this node never
/// adopted, which the next boot would then recover.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn name_fence_permits_create(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    if !probe_name_fence(s, sys) {
        return PersistOutcome::Transient;
    }
    if s.name_fence_probe == NAME_FENCE_PRESENT || s.name_fence != NAME_FENCE_STRICT {
        return PersistOutcome::Persisted;
    }
    if !s.name_fence_logged {
        s.name_fence_logged = true;
        dev_log(sys, 2, b"[raft] no name fence".as_ptr(), 20);
    }
    PersistOutcome::Failed
}

/// Publish the parent-directory entry naming a metadata slot.
///
/// `FS_FSYNC` on the slot's descriptor covers its 64 bytes; it does not
/// make the name durable, and a slot whose name is lost is a node that
/// boots with no term and no vote — the exact state the two-generation
/// layout exists to prevent. The fence is therefore part of creating
/// the slot, not a tidy-up after it.
///
/// `Persisted` when the name may be treated as durable; `Transient`
/// while `FS_FSYNC_NAME` is undecided (re-asked, same path, next step).
/// A provider without `caps::FSYNC_NAME` cannot prove that: the strict
/// posture refuses (the persist fails, and the caller withholds the vote
/// or election that gated on it), while the auto posture proceeds and
/// leaves the disposition visible in `RAFT_NAME_FENCE`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn publish_meta_name(
    s: &mut Raft,
    sys: &SyscallTable,
    path: &mut [u8],
    plen: usize,
) -> PersistOutcome {
    match name_fence_permits_create(s, sys) {
        PersistOutcome::Persisted => {}
        other => return other,
    }
    if s.name_fence_probe != NAME_FENCE_PRESENT {
        // Auto posture: the name goes out unfenced, and saying so is the
        // whole of what this posture offers over strict.
        s.name_unfenced = s.name_unfenced.saturating_add(1);
        return PersistOutcome::Persisted;
    }
    let rc = (sys.provider_call)(
        -1,
        FS_FSYNC_NAME,
        path.as_mut_ptr(),
        plen,
        core::ptr::null_mut(),
        0,
    );
    if later(rc) {
        return PersistOutcome::Transient;
    }
    if rc == 0 {
        return PersistOutcome::Persisted;
    }
    // The provider advertised the capability and then failed the call:
    // a real fault in the store, not a posture the operator chose.
    if !s.name_fence_fail_logged {
        s.name_fence_fail_logged = true;
        dev_log(sys, 1, b"[raft] name fence FAIL".as_ptr(), 22);
    }
    PersistOutcome::Failed
}

/// Bring BOTH slot files into existence, at full size, with both names
/// fenced — before any non-neutral generation is adopted.
///
/// ## Why this is not the same as creating each slot when it is first
/// written
///
/// Two files make the RECORDS independent: a persist rewrites one
/// file's data and a torn sector there reaches that slot alone. It does
/// not make the NAMES independent. On FAT32 a directory entry is 32
/// bytes inside a 512-byte directory sector, and two entries in one
/// directory routinely share a sector — so adding the second name is a
/// mutation of a sector the first name already lives in.
///
/// Creating lazily puts that mutation in the worst possible place. Slot
/// A is created and adopted at the first persist; slot B's name is
/// minted at the SECOND persist — by which time generation 1 is
/// adopted, durable, and the only thing recovery has. A node
/// interrupted there can lose both names together and come back with no
/// metadata at all, having previously reported a vote as durable.
///
/// Doing it here moves the whole namespace mutation to a point where
/// there is provably nothing to lose: no generation has been adopted,
/// so an interruption costs a node that had not yet voted. From the
/// first adopted generation onward the directory is never touched
/// again — each persist seeks to 0 and overwrites `META_SLOT_SIZE`
/// bytes in a file that already has that size and that cluster chain.
///
/// The neutral record written into a fresh slot is all zeroes: the
/// magic check in `classify_meta_slot` rejects it, so a slot in this
/// state is "nothing yet" to recovery rather than a competing record.
/// An existing slot is READ first and left alone if it is already full
/// size — an upgrading node must not have its recovered state zeroed.
///
/// A step machine over `mz_*`: `Transient` while a request is undecided
/// (it is re-asked unchanged next step), `Persisted` once both slots are
/// settled.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn materialize_meta_slots(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    if s.meta_slots_materialized {
        return PersistOutcome::Persisted;
    }
    while (s.mz_slot as usize) < META_SLOTS {
        let slot = s.mz_slot;
        let idx = slot as usize;
        let (mut path, plen) =
            build_meta_slot_path(s.partition_id, s.meta_root_path != 0, &s.meta_dir, slot);
        match s.mz_phase {
            MZ_START => {
                // Same refusal as the persist path, for the same reason:
                // under the strict posture a name that cannot be fenced is
                // never minted, and the refusal comes before any FS work.
                if !s.meta_name_published[idx] {
                    match name_fence_permits_create(s, sys) {
                        PersistOutcome::Persisted => {}
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                s.mz_phase = if s.meta_files[idx] < 0 {
                    MZ_OPEN
                } else {
                    MZ_SEEK
                };
            }
            MZ_OPEN => {
                let opened = (sys.provider_call)(
                    -1,
                    FS_OPEN_CREATE,
                    path.as_mut_ptr(),
                    plen,
                    core::ptr::null_mut(),
                    0,
                );
                if later(opened) {
                    return PersistOutcome::Transient; // provider initialising
                }
                if opened < 0 {
                    if s.meta_root_path == 0 && !s.meta_mkdir_attempted {
                        // One-shot dir-mode self-heal: create the `raft/`
                        // parent chain (and the per-partition subdirectory)
                        // via FS_MKDIR, then retry the open.
                        s.meta_mkdir_attempted = true;
                        s.mz_phase = MZ_MKDIR_ROOT;
                        continue;
                    }
                    return mark_meta_failure(s, sys, slot);
                }
                s.meta_files[idx] = opened;
                s.mz_phase = MZ_SEEK;
            }
            MZ_MKDIR_ROOT => {
                let mut root = [0u8; STORE_DIR_MAX];
                let rlen = s.meta_dir.put(&mut root).unwrap_or(0);
                let rc = (sys.provider_call)(
                    -1,
                    FS_MKDIR,
                    root.as_mut_ptr(),
                    rlen,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc == 0 {
                    // Minted here: fenced before a slot inside it is
                    // relied on (`MZ_NAME`).
                    s.meta_dirs_unfenced |= META_DIR_ROOT;
                }
                s.mz_phase = if s.partition_id != 0 {
                    MZ_MKDIR_PART
                } else {
                    dev_log(sys, 3, b"[raft] mkdir raft".as_ptr(), 17);
                    MZ_OPEN
                };
            }
            MZ_MKDIR_PART => {
                // "raft/p<NNNN>" — the parent of the per-partition meta file.
                let (mut dir, dlen) = build_meta_path(s.partition_id, &s.meta_dir);
                // Strip the trailing "/meta" (5 bytes) to get the directory.
                let rc = (sys.provider_call)(
                    -1,
                    FS_MKDIR,
                    dir.as_mut_ptr(),
                    dlen - 5,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc == 0 {
                    s.meta_dirs_unfenced |= META_DIR_PART;
                }
                dev_log(sys, 3, b"[raft] mkdir raft".as_ptr(), 17);
                s.mz_phase = MZ_OPEN;
            }
            MZ_SEEK => {
                // Size it, but only if it is not already sized. A short read
                // is the test: a file this node created a moment ago reads
                // 0, one written by a previous boot reads META_SLOT_SIZE and
                // keeps whatever record it holds.
                let mut zero = seek::encode(0);
                let rc = (sys.provider_call)(
                    s.meta_files[idx],
                    FS_SEEK,
                    zero.as_mut_ptr(),
                    seek::ARG_LEN,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_got = 0;
                s.mz_phase = MZ_PROBE;
            }
            MZ_PROBE => {
                let mut got = s.mz_got as usize;
                let io = fs_step::read_into(
                    sys.provider_call,
                    s.meta_files[idx],
                    s.mj_check.as_mut_ptr(),
                    META_SLOT_SIZE,
                    &mut got,
                );
                s.mz_got = got as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mz_phase = MZ_NAME,
                    Io::End | Io::Fail(_) => s.mz_phase = MZ_REWIND,
                }
            }
            MZ_REWIND => {
                let mut zero = seek::encode(0);
                let rc = (sys.provider_call)(
                    s.meta_files[idx],
                    FS_SEEK,
                    zero.as_mut_ptr(),
                    seek::ARG_LEN,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_moved = 0;
                s.mz_phase = MZ_WRITE;
            }
            MZ_WRITE => {
                let neutral = [0u8; META_SLOT_SIZE];
                let mut moved = s.mz_moved as usize;
                let io = fs_step::write_from(
                    sys.provider_call,
                    FS_WRITE,
                    s.meta_files[idx],
                    neutral.as_ptr(),
                    META_SLOT_SIZE,
                    &mut moved,
                );
                s.mz_moved = moved as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mz_phase = MZ_FSYNC,
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
            }
            MZ_FSYNC => {
                let rc = (sys.provider_call)(
                    s.meta_files[idx],
                    FS_FSYNC,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_phase = MZ_NAME;
            }
            MZ_NAME => {
                // Fence the name now — the point of the exercise is that the
                // directory is settled before anything depends on it. The
                // directories this boot minted come first, outermost first:
                // a slot's entry survives a power cut only if they do.
                if s.meta_dirs_unfenced & META_DIR_ROOT != 0 {
                    let mut root = [0u8; STORE_DIR_MAX];
                    let rlen = s.meta_dir.put(&mut root).unwrap_or(0);
                    match publish_meta_name(s, sys, &mut root, rlen) {
                        PersistOutcome::Persisted => s.meta_dirs_unfenced &= !META_DIR_ROOT,
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                if s.meta_dirs_unfenced & META_DIR_PART != 0 {
                    let (mut dir, dlen) = build_meta_path(s.partition_id, &s.meta_dir);
                    match publish_meta_name(s, sys, &mut dir, dlen - 5) {
                        PersistOutcome::Persisted => s.meta_dirs_unfenced &= !META_DIR_PART,
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                if !s.meta_name_published[idx] {
                    match publish_meta_name(s, sys, &mut path, plen) {
                        PersistOutcome::Persisted => {}
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                    s.meta_name_published[idx] = true;
                }
                s.mz_slot += 1;
                s.mz_phase = MZ_START;
            }
            _ => s.mz_phase = MZ_START,
        }
    }
    s.mz_slot = 0;
    s.mz_phase = MZ_START;
    s.meta_slots_materialized = true;
    PersistOutcome::Persisted
}

/// Persist the Raft metadata record with an EXPLICIT `(term, voted_for)`
/// pair — the write-then-adopt primitive. Voting-relevant callers
/// persist the prospective record first and mutate in-memory state only
/// on `Persisted`; there is no rollback logic anywhere because nothing
/// is adopted before the record is durable.
///
/// The persisted `last_log_index` slot carries the DURABLE watermark
/// (`local_durable_index`), not the volatile appended index, so a
/// recovered node never claims durability it didn't have on disk.
///
/// One persist is in flight at a time, as a step machine over `mj_*`:
/// the record is encoded when it starts, every request is re-asked
/// unchanged until decided (nothing writes the slot between an fsync's
/// ask and its decision), and the generation is adopted only once the
/// fsync is durable and the read-back matches. `Transient` while it —
/// or another record's persist — is still in flight; the record is never
/// adopted before then. `drive_meta` resumes it every step.
///
/// In the `persist_meta: 0` posture this is a no-op returning
/// `Persisted`: nothing is supposed to persist, and the posture's own
/// safety mitigations (hold-off, term floor) live at the grant sites.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn persist_meta_record(
    s: &mut Raft,
    sys: &SyscallTable,
    term: Term,
    voted_for: i8,
) -> PersistOutcome {
    persist_record(s, sys, term, voted_for, false)
}

/// The record a persist of `(term, voted_for)` would write now.
fn meta_record_now(s: &Raft, term: Term, voted_for: i8) -> MetaRecord {
    MetaRecord {
        generation: s.meta_generation.wrapping_add(1),
        term,
        voted_for,
        durable_index: s.local_durable_index,
        // Paired with the durable index by the WAL's own ack — NOT
        // `last_log_term`, which describes the volatile tip.
        durable_term: s.local_durable_term,
        current_voters: s.current_voters.0,
        joint_voters: s.joint_voters.0,
        joint_active: s.joint_active,
    }
}

/// Whether record `have` (durable, or in flight) makes `want` true: the
/// same term, vote and configuration — and, with `hint`, the same
/// durable-index hint. The hint is throttled and replay re-derives the
/// real index, so a vote or a candidacy does not wait for it to catch up
/// (it moves with every WAL ack, and chasing it would never land).
fn covers(have: &MetaRecord, want: &MetaRecord, hint: bool) -> bool {
    have.term == want.term
        && have.voted_for == want.voted_for
        && have.current_voters == want.current_voters
        && have.joint_voters == want.joint_voters
        && have.joint_active == want.joint_active
        && (!hint
            || (have.durable_index == want.durable_index && have.durable_term == want.durable_term))
}

/// The persist primitive: `hint` asks for the durable-index hint to be
/// current too (`save_metadata`).
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn persist_record(
    s: &mut Raft,
    sys: &SyscallTable,
    term: Term,
    voted_for: i8,
    hint: bool,
) -> PersistOutcome {
    if s.persist_meta == 0 {
        return PersistOutcome::Persisted;
    }
    // A refused slot writes nothing: the next generation would land in
    // the other slot and overwrite the record that refused the boot.
    if s.meta_refused != META_REFUSED_NONE {
        return PersistOutcome::Transient;
    }
    s.meta_fs_step = true;
    let want = meta_record_now(s, term, voted_for);
    if s.mj_phase != MJ_IDLE {
        if !covers(&s.mj_rec, &want, hint) {
            // Another record's persist owns the slot. Drive it; this one
            // is asked again once it lands.
            let _ = continue_persist(s, sys);
            return PersistOutcome::Transient;
        }
        return continue_persist(s, sys);
    }
    // What is already durable makes this true (a grant or a candidacy
    // whose persist `drive_meta` finished, a repeated save): there is
    // nothing to write, and writing it again would only delay what waits
    // on it.
    if let Some(last) = s.meta_last {
        if covers(&last, &want, hint) {
            return PersistOutcome::Persisted;
        }
    }
    // Both names and both file sizes are settled before the first
    // adopted generation, so from here on the directory is never
    // touched again — see `materialize_meta_slots`. The files it opened
    // are cached, so each persist is just seek+write+fsync with no cold
    // dir-scan re-open.
    match materialize_meta_slots(s, sys) {
        PersistOutcome::Persisted => {}
        other => return other,
    }
    // Target the INACTIVE slot. The active slot — the one recovery
    // would choose today — is never touched, so a failure anywhere
    // between here and the fsync leaves it whole and readable. The
    // record is taken now, after materialisation, so it carries what is
    // current when it is written.
    let slot = 1 - (s.meta_slot & 1);
    let rec = meta_record_now(s, term, voted_for);
    let mut buf = [0u8; META_SLOT_SIZE];
    encode_meta_slot(&mut buf, &rec);
    s.mj_rec = rec;
    s.mj_buf = buf;
    s.mj_slot = slot;
    s.mj_gen = rec.generation;
    s.mj_durable = rec.durable_index;
    s.mj_moved = 0;
    s.mj_got = 0;
    s.mj_phase = MJ_SEEK;
    continue_persist(s, sys)
}

/// Resume the persist in flight. `Persisted` once its record is durable,
/// read back whole and adopted.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn continue_persist(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    let slot = s.mj_slot;
    let idx = (slot & 1) as usize;
    let file = s.meta_files[idx];
    if file < 0 {
        return mark_meta_failure(s, sys, slot);
    }
    loop {
        match s.mj_phase {
            MJ_SEEK | MJ_REWIND => {
                // Seek to start (overwrite, then read back).
                let mut zero = seek::encode(0);
                let rc = (sys.provider_call)(
                    file,
                    FS_SEEK,
                    zero.as_mut_ptr(),
                    seek::ARG_LEN,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mj_phase = if s.mj_phase == MJ_SEEK {
                    MJ_WRITE
                } else {
                    MJ_CHECK
                };
            }
            MJ_WRITE => {
                let mut moved = s.mj_moved as usize;
                let io = fs_step::write_from(
                    sys.provider_call,
                    FS_WRITE,
                    file,
                    s.mj_buf.as_ptr(),
                    META_SLOT_SIZE,
                    &mut moved,
                );
                s.mj_moved = moved as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mj_phase = MJ_FSYNC,
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
            }
            MJ_FSYNC => {
                let rc = (sys.provider_call)(
                    file,
                    FS_FSYNC,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                );
                if later(rc) {
                    // Taken, not decided: the byte-identical fsync is asked
                    // again next step, and nothing writes the slot meanwhile.
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mj_got = 0;
                s.mj_phase = MJ_REWIND;
            }
            MJ_CHECK => {
                // Read the slot back and compare it byte for byte before
                // adopting the new generation. The read goes through the
                // same descriptor and may well be served from the
                // provider's cache, so it proves the bytes reached the
                // provider whole — a short or partial write is caught here —
                // while the FSYNC above is what carries them to media.
                let mut got = s.mj_got as usize;
                let io = fs_step::read_into(
                    sys.provider_call,
                    file,
                    s.mj_check.as_mut_ptr(),
                    META_SLOT_SIZE,
                    &mut got,
                );
                s.mj_got = got as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => {}
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
                if s.mj_check != s.mj_buf {
                    return mark_meta_failure(s, sys, slot);
                }
                // The name was fenced at materialisation, before anything
                // was adopted. Kept as a guard rather than deleted: if a
                // future change ever reaches this point with an unpublished
                // name, the record must not be adopted under a directory
                // entry that may not survive.
                if !s.meta_name_published[idx] {
                    return mark_meta_failure(s, sys, slot);
                }
                // Adopt: from here recovery chooses this slot.
                s.meta_slot = slot;
                s.meta_generation = s.mj_gen;
                s.meta_persisted_durable = s.mj_durable;
                s.meta_last = Some(s.mj_rec);
                s.mj_phase = MJ_IDLE;
                return PersistOutcome::Persisted;
            }
            _ => {
                s.mj_phase = MJ_IDLE;
                return PersistOutcome::Transient;
            }
        }
    }
}

/// Persist the CURRENT in-memory `(term, voted_for)` — for call sites
/// where the record content is already adopted (durable-hint advance,
/// voter-set changes, snapshot fast-forward, higher-term adoption's
/// liveness exception). Failures are counted inside; callers that must
/// gate externally visible effects use `persist_meta_record` directly.
/// A save that cannot start because another record is in flight is
/// remembered (`meta_dirty`) and made once that one lands.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn save_metadata(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    let term = s.current_term;
    let voted = s.voted_for;
    let want = meta_record_now(s, term, voted);
    let busy_other = s.mj_phase != MJ_IDLE && !covers(&s.mj_rec, &want, true);
    let out = persist_record(s, sys, term, voted, true);
    if out == PersistOutcome::Transient && busy_other {
        s.meta_dirty = true;
    }
    out
}

/// Resume metadata I/O every step: the persist in flight, then whatever
/// was waiting on it — a vote grant (answered only once its record is
/// durable), a candidacy (begun only once its self-vote is durable), and
/// a save asked for meanwhile.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn drive_meta(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.persist_meta == 0 {
        return;
    }
    if s.mj_phase != MJ_IDLE {
        let _ = continue_persist(s, sys);
    }
    if s.vote_wait {
        settle_vote_wait(s, sys);
    }
    if s.cand_wait_term != 0 {
        settle_cand_wait(s, sys, now);
    }
    if s.meta_dirty && s.mj_phase == MJ_IDLE && !s.vote_wait && s.cand_wait_term == 0 {
        s.meta_dirty = false;
        let _ = save_metadata(s, sys);
    }
}

/// Answer a vote grant that was waiting on its durable record.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn settle_vote_wait(s: &mut Raft, sys: &SyscallTable) {
    let cand = s.vote_wait_cand;
    let term = s.vote_wait_term;
    if s.current_term != term {
        // The term moved on while the record was being made durable: the
        // grant is void. The candidate learns our term from the denial.
        s.vote_wait = false;
        send_vote_response(s, sys, cand, false);
        return;
    }
    match persist_meta_record(s, sys, term, cand as i8) {
        PersistOutcome::Transient => {}
        PersistOutcome::Persisted => {
            s.vote_wait = false;
            s.voted_for = cand as i8;
            send_vote_response(s, sys, cand, true);
        }
        PersistOutcome::Failed => {
            s.vote_wait = false;
            send_vote_response(s, sys, cand, false);
        }
    }
}

/// Begin a candidacy whose self-vote was waiting on its durable record.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn settle_cand_wait(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let prospective = s.cand_wait_term;
    // Anything that moved the term (a higher term heard, a vote granted)
    // or made this node a leader voids the candidacy.
    if s.current_term.wrapping_add(1) != prospective || s.role == ROLE_LEADER {
        s.cand_wait_term = 0;
        return;
    }
    let self_vote = s.self_id as i8;
    match persist_meta_record(s, sys, prospective, self_vote) {
        PersistOutcome::Transient => {}
        PersistOutcome::Persisted => {
            s.cand_wait_term = 0;
            s.current_term = prospective;
            s.voted_for = self_vote;
            begin_candidacy(s, sys, now, false);
        }
        PersistOutcome::Failed => {
            s.cand_wait_term = 0;
            s.election_deadline_ms = now + s.election_timeout_ms as u64;
        }
    }
}

/// Send a (real) vote response to `candidate`, carrying our term.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn send_vote_response(s: &mut Raft, sys: &SyscallTable, candidate: u8, granted: bool) {
    let mut resp = [0u8; 10];
    wire::encode_vote_response(&mut resp, s.current_term, granted, s.self_id);
    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, candidate, wire::MSG_REQUEST_VOTE_RESP, &resp[..10]);
    }
}

// ── State transitions ───────────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn become_follower(s: &mut Raft, sys: &SyscallTable, term: Term) {
    become_follower_mem(s, term);
    // Liveness exception to write-then-adopt: refusing to observe a
    // higher term would wedge the cluster, so the adoption stands even
    // if the persist fails (counted inside). Safety holds because the
    // `(term, voted_for)` record is atomic and both voting sites gate
    // on their own persist — an unpersisted term can never pair with a
    // persisted vote at that term.
    save_metadata(s, sys);
}

/// In-memory follower transition: term adoption, vote clear, candidacy
/// and batch state reset — with NO metadata write. Callers that need
/// the record persisted do it themselves (`become_follower` for the
/// adopt-then-count liveness path; `handle_vote_request` folds the
/// adoption into its single grant-gated persist).
fn become_follower_mem(s: &mut Raft, term: Term) {
    s.current_term = term;
    s.role = ROLE_FOLLOWER;
    s.voted_for = REPLICA_NONE;
    s.votes_granted.clear();
    s.votes_rejected.clear();
    s.pre_vote_active = false;
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
    // `flush_deferred` means "holding a batch the WAL refused", and the only
    // code that clears it sits past `flush_proposal_batch`'s `count == 0`
    // early return. Left set over a discarded batch it suspends intake
    // permanently, so it must be cleared with the batch it describes.
    s.flush_deferred = false;
    // Drop any pending correlation ids — proposals from a prior term are
    // discarded, so the proposer will time out and retry.
    for i in 0..MAX_BATCH_PROPOSALS {
        s.correlation_ids[i] = 0;
        s.correlation_origin[i] = ORIGIN_LOCAL;
    }
}

/// Same-term step-down (a candidate observing the term's elected
/// leader). The vote belongs to the TERM and is kept; the persisted
/// `(term, vote)` record is therefore UNCHANGED and no metadata write
/// happens. Clearing the vote here and restoring it in a second write
/// would leave a window whose crash erases a granted vote from disk,
/// and the restarted node could then vote twice in one term.
fn step_down_same_term(s: &mut Raft) {
    let voted = s.voted_for;
    let term = s.current_term;
    become_follower_mem(s, term);
    s.voted_for = voted;
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn become_leader(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // Unreachable while `start_election` holds — candidacy cannot begin
    // during replay — and checked anyway, because this is the step that
    // makes an understated log authoritative for the whole cluster. A
    // future path to office that forgets the hold fails closed here
    // instead of taking office on a tip this node has not recovered.
    if replay_hold(s) {
        return;
    }
    s.role = ROLE_LEADER;
    s.leader_id = s.self_id as i8;
    if s.led_terms[0] != s.current_term {
        s.led_terms.copy_within(0..LED_TERMS - 1, 1);
        s.led_terms[0] = s.current_term;
    }
    s.votes_granted.clear();
    s.votes_rejected.clear();
    s.pre_vote_active = false;
    s.last_heartbeat_ms = now;
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
    // See `become_follower`: the discarded batch takes its deferral flag with
    // it, or leadership starts with intake permanently suspended.
    s.flush_deferred = false;
    for i in 0..MAX_BATCH_PROPOSALS {
        s.correlation_ids[i] = 0;
        s.correlation_origin[i] = ORIGIN_LOCAL;
    }

    log_p(
        sys,
        3,
        b"[raft] leader p=",
        s.partition_id,
        (b" t=", s.current_term.min(u32::MAX as u64) as u32),
        (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
    );

    // Owe the log a current-term no-op (Raft §5.4.2): committing it is
    // the only safe way prior-term entries become committed.
    //
    // Arm the commit fence NOW, index unknown (0), so nothing commits by
    // counting between taking office and the no-op landing; `append_noop`
    // resolves it to the real index. Only with `out_log` wired: a graph
    // with no WAL edge can never land the no-op, so arming there would
    // block commit forever.
    s.noop_pending = true;
    s.term_first_index = 0;
    s.config_fence = 0;
    if s.out_log >= 0 {
        s.commit_fence_out = Some((s.current_term, 0));
    }

    // Taking office in a joint configuration: the `C_new` that ends it
    // was owed by the leader that began it, and only in that leader's
    // memory. Owe it again. If that `C_new` is already in this log, the
    // second applies as nothing (`apply_config_change` skips a C_new
    // that matches the configuration it leaves).
    if s.joint_active {
        s.pending_new_voters = s.joint_voters;
        s.pending_new_voters_set = true;
    }

    // Send immediate heartbeat to assert leadership
    send_heartbeat(s, sys);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn start_election(s: &mut Raft, sys: &SyscallTable, now: u64, pre_vote: bool) {
    // No candidacy on a tip this node has already agreed to discard:
    // the vote request would advertise a log the WAL is in the middle
    // of shortening, and winning on it is how a stale suffix becomes
    // the cluster's. Applies to pre-votes too — a pre-vote won on that
    // tip converts straight into the real election.
    if s.truncate_pending {
        s.election_deadline_ms = now + s.election_timeout_ms as u64;
        return;
    }
    // No candidacy on a tip we have not yet recovered. See
    // `replay_hold`: the vote request would advertise the persisted
    // hint, which is at or below our real tip, and an election won on
    // an understated log is how this node's own committed tail gets
    // overwritten by the leader it just elected.
    //
    // Gated here rather than only at the timeout site so it also covers
    // the pre-vote→real conversion, the single-node fast path below,
    // and a TimeoutNow-driven start. The deadline re-arms; the WAL
    // answers in milliseconds and the next timeout proceeds normally.
    if replay_hold(s) {
        s.election_deadline_ms = now + s.election_timeout_ms as u64;
        return;
    }
    if !pre_vote {
        // Volatile posture: no REAL elections inside the boot hold-off.
        // Gated here — not just at the timeout site — so the
        // pre-vote→real conversion and the single-node fast path are
        // covered too. The deadline re-arms; the node retries after
        // the window.
        if s.persist_meta == 0 && now < s.holdoff_until_ms {
            s.election_deadline_ms = s.holdoff_until_ms + s.election_timeout_ms as u64;
            return;
        }
        // Write-then-adopt: persist the prospective `(term+1, self)`
        // self-vote FIRST; only on success bump the in-memory term and
        // take candidacy. On failure nothing changed — no term
        // inflation leaks through response terms to depose healthy
        // leaders — and the re-armed deadline retries later.
        //
        // The persist is non-blocking: while its fsync is undecided the
        // candidacy waits (`cand_wait_term`) and `drive_meta` begins it
        // the step the self-vote is durable — never before.
        let prospective = s.current_term + 1;
        let self_vote = s.self_id as i8;
        match persist_meta_record(s, sys, prospective, self_vote) {
            PersistOutcome::Persisted => {
                s.cand_wait_term = 0;
                s.current_term = prospective;
                s.voted_for = self_vote;
            }
            PersistOutcome::Transient => {
                s.cand_wait_term = prospective;
                s.election_deadline_ms = now + s.election_timeout_ms as u64;
                return;
            }
            PersistOutcome::Failed => {
                s.cand_wait_term = 0;
                s.election_deadline_ms = now + s.election_timeout_ms as u64;
                return;
            }
        }
    }
    begin_candidacy(s, sys, now, pre_vote);
}

/// Take candidacy at the current term (its self-vote already durable for
/// a real election): reset the tally, re-arm the jittered deadline, and
/// ask the peers.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
unsafe fn begin_candidacy(s: &mut Raft, sys: &SyscallTable, now: u64, pre_vote: bool) {
    s.pre_vote_active = pre_vote;

    s.role = ROLE_CANDIDATE;
    s.votes_granted = NodeSet::empty();
    s.votes_rejected = NodeSet::empty();
    s.votes_granted.insert(s.self_id); // vote for self
    s.elections_started += 1;

    // Randomize election timeout with jitter
    let mut seed =
        (now as u32) ^ ((s.self_id as u32) << 16) ^ ((s.partition_id as u32) << 8) ^ 0xCAFE;
    let half_timeout = (s.election_timeout_ms as u32 / 2).max(1);
    let jitter = (xorshift32(&mut seed) & (half_timeout.next_power_of_two() - 1)) as u64;
    s.election_deadline_ms = now + s.election_timeout_ms as u64 + jitter;

    // Check for single-node cluster: already have quorum
    if set_majority(
        s.votes_granted,
        s.current_voters,
        s.joint_voters,
        s.joint_active,
        s.sites,
    ) {
        if pre_vote {
            start_election(s, sys, now, false);
        } else {
            become_leader(s, sys, now);
        }
        return;
    }

    // Send vote requests to all peers via routed broadcast
    let msg_type = if pre_vote {
        wire::MSG_PRE_VOTE
    } else {
        wire::MSG_REQUEST_VOTE
    };
    let mut req = [0u8; 25];
    let req_term = if pre_vote {
        s.current_term + 1
    } else {
        s.current_term
    };
    wire::encode_vote_request(
        &mut req,
        req_term,
        s.self_id,
        s.last_log_index,
        s.last_log_term,
    );

    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, wire::TARGET_BROADCAST, msg_type, &req[..25]);
    }

    log_p(
        sys,
        3,
        b"[raft] elect p=",
        s.partition_id,
        (
            b" since_ae=",
            now.wrapping_sub(s.last_ae_ms).min(u32::MAX as u64) as u32,
        ),
        (b" t=", req_term.min(u32::MAX as u64) as u32),
    );
    log_p(
        sys,
        3,
        b"[raft] elect rx p=",
        s.partition_id,
        (b" rpc=", s.rpc_total),
        (b" stale=", s.ae_stale),
    );
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn reset_election_deadline(s: &mut Raft, now: u64) {
    // Fold self_id AND partition_id into the seed. Two independent
    // correlations have to be broken:
    //
    //   - co-timed followers (heartbeat-synchronised deadlines) across
    //     NODES, or a leader loss degenerates into repeated split votes;
    //   - co-hosted groups within ONE engine, which share `self_id` and
    //     step on the same tick, so without the partition term every
    //     group this node hosts would draw the same jitter and campaign
    //     together — the election storm the multi-tenant engine exists
    //     to avoid.
    //
    // Both ids are spread over the whole word by an odd multiplier, and
    // the generator is run TWICE before the mask is applied. One round
    // is not enough: the jitter keeps only the low bits, and a single
    // xorshift round carries `self_id`'s bit 16 no further down than
    // bits 12, 17, 21 and 29. Two followers whose deadlines were reset
    // by the same heartbeat would then draw identical jitter and split
    // every vote. The second round is what puts each id in the kept
    // bits.
    let mut seed = (now as u32)
        ^ (s.self_id as u32).wrapping_mul(0x9E37_79B9)
        ^ (s.partition_id as u32).wrapping_mul(0x85EB_CA6B)
        ^ 0xBEEF;
    let half_timeout2 = (s.election_timeout_ms as u32 / 2).max(1);
    xorshift32(&mut seed);
    let jitter = (xorshift32(&mut seed) & (half_timeout2.next_power_of_two() - 1)) as u64;
    s.election_deadline_ms = now + s.election_timeout_ms as u64 + jitter;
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

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn emit_metrics(s: &mut Raft, sys: &SyscallTable, now: u64) {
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
    let kg = wire::METRIC_KIND_GAUGE;
    let kc = wire::METRIC_KIND_COUNTER;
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
    let samples: [(u16, u8, i64); 30] = [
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
        (
            wire::metric_ids::RAFT_REPLAY_LOST_ENTRIES,
            kg,
            s.replay_lost_entries as i64,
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
    ];
    wire_channels::emit_metrics(sys, s.out_metrics, mod_id, pid, &samples);

    // commit_latency_ms histogram buckets, kind=histogram. Cumulative per
    // the wire contract (wire::hist): bucket i carries the count of samples
    // <= bound[i], so emit the running prefix sum.
    let base = wire::hist::HIST_BASE;
    let mut cum: i64 = 0;
    for i in 0..s.commit_latency_buckets.len() {
        cum += i64::from(s.commit_latency_buckets[i]);
        if !wire_channels::writable(sys, s.out_metrics) {
            break;
        }
        let mut buf = [0u8; wire::METRIC_SAMPLE_LEN];
        wire::encode_metric_sample(
            &mut buf,
            mod_id,
            pid,
            base + i as u16,
            wire::METRIC_KIND_HISTOGRAM,
            cum,
        );
        wire_channels::channel_write_msg(sys, s.out_metrics, wire::MSG_METRIC_SAMPLE, &buf);
    }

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
