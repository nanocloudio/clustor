//! wal — write-ahead log component.
//!
//! Accepts log entries from consensus, frames each as
//! `[len:u32][crc32c:u32][payload]` to a segment file, and emits flushed
//! acks downstream. Replay recomputes the per-entry CRC32C and stops at the
//! first torn/corrupt frame so a partial tail is never replayed as valid.
//!
//! Durability evidence flows two ways: externally on the `flushed`
//! port (raft's own durable-index leg) and in-module to the
//! [`ledger`](super::ledger) component via a monotone latest-wins
//! latch drained by the dispatch table each step. Segment-rotation
//! snapshot triggers reach the [`snapshot`](super::snapshot)
//! component the same way (and externally on `compaction_signal` for
//! downstream coordinators).
//!
//! The `volatile` variant selects the in-memory retention path at
//! compile time (`VOLATILE`): entries are retained in the memory ring
//! for gap refetch and acknowledged immediately — the ack IS the
//! durability point, and the composite structurally cannot emit a
//! quorum durability proof (the ledger component is compiled out).
//! The `disk` variant never falls back to memory: with no FS provider
//! it holds entry intake until a segment opens.

#[path = "wal_append.rs"]
mod append;
#[path = "wal_compact.rs"]
mod compact;
#[path = "wal_index.rs"]
mod entry_index;
#[path = "wal_metrics.rs"]
mod metrics;
#[path = "wal_replay.rs"]
mod replay;
#[path = "wal_serve.rs"]
mod serve;
#[path = "wal_truncate.rs"]
mod truncate;

use append::*;
pub use compact::*;
pub use entry_index::*;
pub use metrics::*;
use replay::*;
pub use serve::*;
use truncate::*;

use super::abi::SyscallTable;
use super::collections::Crc32c;
use super::log_fmt::{log_field, log_field_i32};
use super::types::{Index, Term};
use super::wal_frame;
use super::wal_walk::{self, Entry as WalkEntry, Header as WalkHeader, REPLAY_GAP_TOLERANCE};
use fluxor_rt::StepReturn;

use super::{fs_step, sealed};
#[path = "wal_reserve.rs"]
pub mod wal_reserve;
#[path = "wal_seal.rs"]
pub mod wal_seal;
use super::fs_seam::{Fs, SysFs, WriteOp};
use super::store_dir::{StoreDir, STORE_DIR_MAX};
use super::store_names::{self, Record, NAME_MAX};
use super::{
    dev_input_flow_budget, dev_log, dev_micros, dev_millis, dev_report_step_effect, step_effect,
    wire, wire_channels,
};
use fs_step::{later, Io};

use fluxor_abi::answer;

/// Frame header size, as `u32` for the cursor/offset arithmetic in
/// this file. The canonical constant (and the full frame contract
/// shared with `clustor_cli`'s `wal-scan`) is `common/wal_frame.rs`.
const FRAME_HDR: u32 = wal_frame::FRAME_HDR as u32;

/// Compile-time variant selector: the `volatile` variant retains
/// entries in memory by design (never as a fallback).
pub const VOLATILE: bool = cfg!(feature = "volatile");

/// Record the durable high-water for the ledger component. Monotone
/// latest-wins; the dispatch table drains the latch after this
/// component's step.
fn note_ledger_ack(s: &mut Wal, term: Term, index: Index) {
    if index >= s.ledger_ack.1 {
        s.ledger_ack = (term, index);
        s.ledger_dirty = true;
    }
}

/// Record a segment-rotation snapshot trigger for the snapshot
/// component. Latest-wins.
fn note_trigger(s: &mut Wal, term: Term, index: Index) {
    s.snap_trigger = (term, index);
    s.snap_trigger_dirty = true;
}

// Holds a complete maximum-sized four-entry durability group (4 * (8-byte
// frame header + 2064-byte WAL payload) ≈ 8.3 KiB) plus a replay terminator,
// rounded up to a power of two. Sizing this to `group_max_pending=4` is what
// turns the group into one provider write instead of merely grouping its
// fsync.
const WRITE_BUF_SIZE: usize = 16 * 1024;
const METRICS_INTERVAL_MS: u64 = 1000;

/// Max fence-pipelining depth. Bounds the outstanding-fence ring; the effective
/// depth is `min(fence_depth config, FENCE_RING_MAX, nvme ASYNC_BULK_SLOTS)`.
const FENCE_RING_MAX: usize = 8;

/// The MSG_WAL_REPLAY_COMPLETE handshake to raft is re-emitted on this
/// wall-clock cadence (not one-shot): across a cross-domain SPSC bridge
/// the consumer's port may not be live at the instant the WAL first
/// emits, and a lone message written before the first consumer pump can
/// be missed — permanently wedging proposal intake (raft stays
/// `awaiting_replay`). raft ignores duplicates once it has resumed, so
/// re-emitting is idempotent. Bounded by REPLAY_REEMIT_MAX_ATTEMPTS.
const REPLAY_REEMIT_MS: u64 = 20;
const REPLAY_REEMIT_MAX_ATTEMPTS: u32 = 256;

/// Retention window of the volatile variant, in slots: how far back a
/// refetch can reach in memory. Power of two, so both ring masks below
/// reduce an index to a slot with a single `&`.
///
/// This is the one number that sets a volatile replica's memory cost.
/// It sizes `memory_entries`, whose slots carry full bodies at
/// `MemoryEntry` = 2064 B apiece — 516 KiB at 256 slots, which is most
/// of `Wal`. It also sizes `entry_ring` on a volatile build, for the
/// reason given there.
///
/// A power of two, chosen by the build: `volatile_64`, `volatile` (256)
/// or `volatile_1024`.
const VOLATILE_RETENTION_SLOTS: usize = if cfg!(feature = "retain-64") {
    64
} else if cfg!(feature = "retain-1024") {
    1024
} else {
    256
};

/// Length of `memory_entries`: the retention window on a volatile
/// build, one slot on a disk build.
///
/// The array is written on exactly one path — the `no_fs` branch of
/// `append_entry` — and `no_fs` is set only by the volatile variant
/// (`arm`, `ensure_segment_open`); a disk build never sets it, because
/// a hard open error there fail-closes rather than degrading to memory.
/// A disk build therefore never populates a slot, and the two paths
/// that read them see only zeroes: the `no_fs`-gated serve, which it
/// never enters, and `publish_truncation`'s sweep, which finds every
/// `index` still 0 and clears nothing. At 2064 B a slot, carrying the
/// full window on that build would cost a disk replica 514 KiB of
/// module state no code path can reach. See `memory_slot` for the
/// accessor that keeps the two sizings honest.
const MEMORY_RING_SIZE: usize = if VOLATILE {
    VOLATILE_RETENTION_SLOTS
} else {
    1
};
const MEMORY_RING_MASK: u64 = (MEMORY_RING_SIZE as u64) - 1;

/// Per-body cap, taken from the graph-wide entry-body cap rather than
/// restated here. `wal_frame::MAX_ENTRY_BODY` is what raft's proposal
/// buffer and the `entry_reply` port's `max_record` are both sized
/// against; a local literal would pin this ring to one number while
/// those move, silently truncating every retained body.
const MEMORY_ENTRY_BODY_CAP: usize = wal_frame::MAX_ENTRY_BODY;

/// Slots in the index->offset map (`entry_ring`). Separate from the
/// body ring: locations are 32 B, so a disk build affords far more of
/// them than it could afford bodies.
///
/// On restart, apply restarts at index 0 and refetches every entry;
/// any index below `entry_ring_min_index` misses the map. 8192 slots
/// cost ~256 KiB and cover realistic recovery windows between
/// snapshots.
///
/// On a DISK build the bound is NOT a hard recovery ceiling: a request
/// below the ring floor falls back to a bounded forward scan of the
/// on-disk segments (`step_entry_scan`), which locates the record by
/// walking frames from the oldest durable segment. Only indices whose
/// segment was compacted away are truly unservable
/// (`[wal] entry req unservable`) — for those, snapshot install is the
/// only way back.
///
/// A VOLATILE build has no segments to scan (`step_entry_scan` is
/// gated off there) and cannot serve any index whose BODY has aged out,
/// so a location slot outliving its body could never resolve to a
/// servable reply. The map is therefore sized to the body ring on that
/// build: 248 KiB less module state, and the two floors coincide, which
/// makes `entry_ring_min_index` the single honest retention edge rather
/// than one that under-reports what is actually servable.
const ENTRY_LOC_RING_SIZE: usize = if VOLATILE {
    VOLATILE_RETENTION_SLOTS
} else {
    8192
};
const ENTRY_LOC_RING_MASK: u64 = (ENTRY_LOC_RING_SIZE as u64) - 1;

/// Term boundaries kept: the first index of each of this many recent
/// terms. A term changes only at an election, so the table answers the
/// term of any index since the oldest boundary it holds, however far
/// that index has fallen behind the location ring — which is what an
/// install clamped to a lagging commit index needs.
const TERM_BOUNDARIES: usize = 32;

/// The first index the log holds at `term`.
#[derive(Clone, Copy)]
#[repr(C)]
struct TermBoundary {
    index: u64,
    term: u64,
}

/// Segment starts kept: the first index of each of this many recent
/// segment files. A walk for an index below the location ring opens
/// the segment that holds it instead of the oldest one, so locating
/// an old entry — a lagging refetch, or a truncation whose keep point
/// has left the ring — costs one segment, not the whole retained log.
const SEGMENT_STARTS: usize = 64;

/// The first index written to segment `seq`.
#[derive(Clone, Copy)]
#[repr(C)]
struct SegmentStart {
    first_index: u64,
    seq: u32,
}

/// Footprint budget for `Wal`, enforced at compile time.
///
/// `Wal` is by far the largest component in the durability composite,
/// so it is what decides whether a constrained target fits. The kernel
/// allocates module state from `MODULE_STATE_BYTES`, not from BSS, so
/// nothing in the linker output flags a regression here — an extra ring
/// or a widened `MemoryEntry` costs half a megabyte of RAM per replica,
/// silently. The volatile bound grows with the window it is built for.
/// These bounds sit a little above the actual sizes (disk
/// 285_664 B, volatile 558_032 B) so ordinary field additions pass,
/// while re-inflating a ring — the only change big enough to matter —
/// fails the build.
const WAL_FOOTPRINT_BUDGET: usize = if VOLATILE {
    72 * 1024 + VOLATILE_RETENTION_SLOTS * 2112
} else {
    320 * 1024
};
const _: () = assert!(
    core::mem::size_of::<Wal>() <= WAL_FOOTPRINT_BUDGET,
    "Wal exceeds its footprint budget — see WAL_FOOTPRINT_BUDGET",
);

/// Per-step record budget for the below-floor segment scan. Each
/// record costs one `FS_SEEK` + two small `FS_READ`s (frame header +
/// term/index prefix), so 16 records ≈ 48 provider calls — bounded,
/// auditable step work in the same spirit as `MAX_ENTRY_PUMP_RECORDS`.
/// The scan cursor persists across steps (and across served requests,
/// so sequential recovery refetches resume in O(1) instead of
/// rescanning from the segment start).
const SCAN_RECORDS_PER_STEP: usize = 16;

/// WCET/fairness backstop for the transaction-budgeted input pump. The byte
/// grant is the pacing authority; this cap only bounds the number of provider
/// calls when records are very small. Eight records still removes the
/// one-record-per-tick ceiling while keeping a worst-case step auditable.
const MAX_ENTRY_PUMP_RECORDS: usize = 8;

/// Pump cap when every record pays a SYNCHRONOUS fsync (`fsync_mode ==
/// 0` on a provider without the async fence tier). Eight × the ~250 µs
/// device fsync floor is ~2 ms — exactly the step-guard kill threshold —
/// so per-entry-sync mode halves the batch to keep headroom.
const MAX_SYNC_FSYNC_RECORDS: usize = 4;

#[derive(Clone, Copy)]
#[repr(C)]
struct EntryLoc {
    /// Log index. 0 means slot is empty.
    index: u64,
    term: u64,
    /// WAL segment file this entry lives in.
    seg_seq: u32,
    /// Byte offset of the entry payload (after the 4-byte length prefix)
    /// within the segment file.
    payload_offset: u32,
    /// Length in bytes of the entry payload (the [term:u64][index:u64][body...]
    /// blob that was written to the file).
    payload_len: u32,
}

impl EntryLoc {
    const fn zero() -> Self {
        Self {
            index: 0,
            term: 0,
            seg_seq: 0,
            payload_offset: 0,
            payload_len: 0,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct MemoryEntry {
    index: u64,
    body_len: u16,
    body: [u8; MEMORY_ENTRY_BODY_CAP],
}

impl MemoryEntry {
    const fn zero() -> Self {
        Self {
            index: 0,
            body_len: 0,
            body: [0; MEMORY_ENTRY_BODY_CAP],
        }
    }
}

use super::abi::contracts::storage::fs::{caps, stat, Stat};

/// The size a `STAT` answer reports, saturated to the segment cursor's
/// width; 0 for a record that does not decode.
fn stat_size(rec: &[u8]) -> u32 {
    Stat::decode(rec).map_or(0, |st| u32::try_from(st.size).unwrap_or(u32::MAX))
}

/// `name_fence` postures. `AUTO` publishes names through
/// `FS_FSYNC_NAME` when the provider advertises `caps::FSYNC_NAME` and
/// meters every unfenced publication when it does not. `STRICT` refuses
/// to publish a name the provider cannot fence, so a segment is never
/// admitted on a backend that cannot prove the name reaches media.
const NAME_FENCE_AUTO: u8 = 0;
const NAME_FENCE_STRICT: u8 = 1;

/// `name_fence_probe` / `WAL_NAME_FENCE` dispositions.
const NAME_FENCE_UNPROBED: u8 = 0;
const NAME_FENCE_PRESENT: u8 = 1;
const NAME_FENCE_ABSENT: u8 = 2;

/// `WAL_SEGMENT_MODE` values — see the metric's own documentation.
const SEGMENT_MODE_DYNAMIC: i64 = 0;
const SEGMENT_MODE_FIXED: i64 = 1;
const SEGMENT_MODE_FALLBACK: i64 = 2;

/// How a resumable fs sequence stands after one step's asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Finished, and what it was asked to make true is true.
    Done,
    /// Still in flight: its request is kept and resumed on a later step.
    Later,
    /// A real failure (already counted and logged where it was seen).
    Fail,
}

// Segment-admission phases (`open_phase`): the sequence that turns a
// segment path into an admitted, name-fenced descriptor.
const OPEN_IDLE: u8 = 0;
const OPEN_CREATE: u8 = 1;
const OPEN_MKDIR: u8 = 2;
const OPEN_PREALLOC: u8 = 3;
const OPEN_TERM: u8 = 4;
const OPEN_REWIND: u8 = 5;
const OPEN_FSYNC: u8 = 6;
const OPEN_NAME: u8 = 7;
const OPEN_STAT: u8 = 8;

// In-segment truncation phases (`tc_phase`).
const TC_SEEK: u8 = 0;
const TC_WRITE: u8 = 1;
const TC_FSYNC: u8 = 2;

// Cross-segment truncation: preparing the keep segment (`retire_prep`).
const PREP_OPEN: u8 = 0;
const PREP_STAT: u8 = 1;
const PREP_SEEK: u8 = 2;
const PREP_WRITE: u8 = 3;
const PREP_FSYNC: u8 = 4;
const PREP_NAME: u8 = 5;
const PREP_DONE: u8 = 6;

// Segment invalidation phases (`rm_phase`).
const RM_START: u8 = 0;
const RM_UNLINK: u8 = 1;
const RM_UNAME: u8 = 2;
const RM_PROBE: u8 = 3;
const RM_CREATE: u8 = 4;
const RM_SEEK: u8 = 5;
const RM_WRITE: u8 = 6;
const RM_FSYNC: u8 = 7;
const RM_CNAME: u8 = 8;

// Compaction unlink phases (`cp_phase`).
const CP_UNLINK: u8 = 0;
const CP_NAME: u8 = 1;

// Floor-sidecar persist phases (`sc_phase`).
const SC_IDLE: u8 = 0;
const SC_OPEN: u8 = 1;
const SC_WRITE: u8 = 2;
const SC_FSYNC: u8 = 3;
const SC_NAME: u8 = 4;

// Read-back serve phases (`sv_phase`).
const SV_OPEN: u8 = 0;
const SV_SEEK: u8 = 1;
const SV_READ: u8 = 2;
const SV_REPLY: u8 = 3;

/// Longest path this file builds: the `wal_dir` directory, its `/`, and
/// the longest store name. Derived, so a builder never truncates a name.
const WAL_PATH_MAX: usize = STORE_DIR_MAX + 1 + NAME_MAX;

/// Re-send cadence of `MSG_WAL_NO_SPACE` while the WAL is out of space.
const NO_SPACE_RESEND_MS: u64 = 1000;

// Module phases
const PHASE_REPLAY: u8 = 0;
const PHASE_NORMAL: u8 = 1;

/// Frames replayed per step once a segment is open. Each frame costs
/// two FS_READs plus a CRC over ≤2 KiB, so four keeps the step inside
/// the guard while still draining a multi-hundred-thousand-frame
/// segment in reasonable wall-clock.
const REPLAY_FRAMES_PER_STEP: usize = 4;

/// Room for a read-back request, a trim, a truncation or a retention floor.
const SMALL_FRAME: usize = 32;
const _: () = assert!(wire::WAL_ENTRY_REQUEST_LEN <= SMALL_FRAME);
const _: () = assert!(wire::WAL_TRUNCATE_AFTER_LEN <= SMALL_FRAME);

/// Physical segment deletions per step. FS_UNLINK is synchronous
/// (fat32 tombstones the dirent in-call), so a deep post-snapshot trim
/// is paced across steps by `continue_compaction` instead of unlinking
/// the whole droppable range inside one step.
const COMPACT_UNLINKS_PER_STEP: usize = 4;

/// Compile-time ceiling of the per-kpg retention-floor table; the
/// `floor_slots` param (default `FLOOR_SLOTS_DEFAULT`) picks how many are
/// used. A downstream consumer emits one `MSG_COMPACTION_FLOOR` per
/// active kpg it cares about, however it arrives at that floor. On
/// overflow the engine fails closed (see `retention_floor_overflow`) —
/// evicting a slot would silently widen the compaction window past a
/// live floor, and fail-open would do the same for the unrecorded one.
const RETENTION_FLOOR_SLOTS: usize = 64;

/// Default of the `floor_slots` param.
pub const FLOOR_SLOTS_DEFAULT: u16 = 32;

/// Default of the `floor_republish_ms` param: the period within which
/// every floor publisher re-sends its current floor.
pub const FLOOR_REPUBLISH_MS_DEFAULT: u16 = 5_000;

/// `MSG_COMPACTION_FLOOR` value that releases a kpg's floor.
pub const FLOOR_RELEASE: u64 = u64::MAX;

/// Empty-slot sentinel for the retention-floor table. `0xFFFF` is
/// wire-reserved as "never a real kpg id" so this value can mark vacant
/// slots without colliding with `kpg_id = 0`.
const FLOOR_SLOT_EMPTY: u16 = u16::MAX;

#[derive(Clone, Copy)]
#[repr(C)]
struct RetentionFloorSlot {
    kpg_id: u16,
    floor_revision: u64,
}

impl RetentionFloorSlot {
    const fn empty() -> Self {
        Self {
            kpg_id: FLOOR_SLOT_EMPTY,
            floor_revision: 0,
        }
    }
}

#[repr(C)]
pub struct Wal {
    // Channels (composite indices per `mod.rs::module_new`)
    pub in_entries: i32, // in[0]: WalEntry from consensus
    /// Quorum configuration lifted off the entry stream for the dispatch
    /// table to hand to `ledger` (components never call each other —
    /// see the module header). The step that lifts one reads no entry
    /// after it, so the dispatch table delivers it before any ack of a
    /// later entry is tallied.
    pub quorum_out: Option<wire::QuorumConfig>,
    /// The index a durable truncation kept, for the ledger. Taken before
    /// `ledger_ack`, which holds only fsyncs that survived it.
    pub ledger_cut: Option<u64>,
    /// Per-slot inboxes. The module reads each shared channel once and
    /// routes by the partitioned envelope's id; this slot drains only
    /// its own. Without this a slot's destructive read would consume —
    /// and discard — frames addressed to its siblings.
    pub inbox_entries: super::inbox::Inbox,
    pub inbox_entry_req: super::inbox::Inbox,
    pub in_entry_request: i32, // in[1]: MSG_WAL_ENTRY_REQUEST (replicator NACK path)
    /// in[2]: consensus's log control — trims, truncations and its own
    /// retention floor.
    pub in_compact_before: i32,
    pub inbox_control: super::inbox::Inbox,
    /// in[7]: `MSG_COMPACTION_FLOOR` from the application — the lowest
    /// index it can still ask this log for (a Kafka retention window).
    pub in_retention_floor: i32,
    pub inbox_retention: super::inbox::Inbox,
    /// Application retention floors, per kpg. A floor bounds segment
    /// RETIREMENT, not the snapshot: a snapshot is state and is always
    /// safe to take, while the entries below it are content a consumer
    /// may still read from disk. Linear scans — small enough that the
    /// scan fits in one tick.
    retention_floors: [RetentionFloorSlot; RETENTION_FLOOR_SLOTS],
    /// Set when a floor arrived for a kpg the table could not hold.
    /// Compaction fails closed (retires nothing) while set: the picture
    /// of what is still needed is incomplete. It clears itself once a
    /// whole `floor_republish_ms` passes with no floor going unrecorded:
    /// every publisher re-sends within that period, so every live floor
    /// is then in the table (`settle_floor_overflow`).
    retention_floor_overflow: bool,
    /// When a floor last went unrecorded (overflow), dev_millis.
    floor_unrecorded_ms: u64,
    /// `floor_slots` param: table slots in use, `1..=RETENTION_FLOOR_SLOTS`.
    pub floor_slots: u16,
    /// `floor_republish_ms` param.
    pub floor_republish_ms: u16,
    /// Consensus's own floor: the slowest voter's match index, carried
    /// as `MSG_COMPACTION_FLOOR` on `compact_before`. Retiring below it
    /// would strand a follower that still needs those entries. Latest
    /// wins; `None` until the first one arrives, and again once this node
    /// stops leading (`FLOOR_RELEASE`).
    match_floor: Option<u64>,
    /// The snapshot component's transfer floor (seam, set each step): a
    /// peer being caught up by a portable copy replays the log from the
    /// copy's position, which must outlive the transfer.
    pub xfer_floor: Option<u64>,
    /// Compactions whose trim point a floor pulled down. Rising means
    /// retention (or a lagging voter) is what bounds disk, not the
    /// snapshot cadence.
    compact_floored: u32,
    pub out_flushed: i32, // out[0]: FsyncAck (external consumers; ledger is fed in-module)
    pub out_replay_complete: i32, // out[1]: MSG_WAL_REPLAY_COMPLETE to consensus
    pub out_entry_reply: i32, // out[2]: MSG_WAL_ENTRY_REPLY back to requester
    /// Cold-read request/reply: a SECOND, independent entry read-back
    /// path for consumers that address the log by content rather than by
    /// replication position — today, a Kafka Fetch whose offset has aged
    /// out of the in-memory ring but whose record is still in the WAL.
    ///
    /// Its own channel pair rather than sharing `entry_request`: that one
    /// is the crash-recovery refetch path, its `request_id` space is
    /// fully allocated (bit 31 splits `replicator` from `apply`), and a
    /// client-driven read has no business sharing a queue with log
    /// rebuild.
    pub in_cold_read: i32,
    pub out_cold_reply: i32,
    /// Per-slot inbox for `in_cold_read`, filled by the module's intake
    /// demux from the partitioned envelope.
    pub inbox_cold_read: super::inbox::Inbox,
    /// Cold reads served and refused, for the operator view: refusals
    /// rising means consumers are falling further behind than the log
    /// can still locate.
    pub cold_served: u32,
    pub cold_notfound: u32,
    pub out_compaction: i32, // out[3]: SnapshotTrigger for downstream coordinators
    pub out_metrics: i32,    // out[4]: MetricsPayload to operations.telemetry

    // WAL state
    pub partition_id: u16,
    pub self_id: u8,
    current_term: Term,
    current_index: Index,
    segment_seq: u32,
    cursor: u32, // bytes written in current logical segment
    /// Furthest byte ever written in the CURRENT segment. After a
    /// truncation rewinds `cursor` below this, stale frames live in
    /// `[cursor, seg_high_water)`; until fresh appends overwrite past it,
    /// every append writes a trailing zero-length terminator so replay
    /// stops at the live tail instead of reading the stale suffix. Reset
    /// to 0 on segment rotation. See `MSG_WAL_TRUNCATE_AFTER`.
    seg_high_water: u32,
    pub segment_limit: u32, // from params (default 64 MiB)
    /// Segment rotations this boot — on `[wal] hb` with the limit and the
    /// cursor, so a segment that never rotates is read, not inferred.
    pub rotations: u32,
    /// Oldest segment_seq still on disk after compaction. Requests for
    /// entries in segments < `oldest_segment_seq` return NOT_FOUND, which
    /// triggers the snapshot-install fallback on the leader.
    oldest_segment_seq: u32,
    pub dek_epoch: u32,
    pub encoding: u8, // 0=binary

    /// Ring buffer of recent entry locations for random-access lookup
    /// (replicator NACK retry, apply gap refetch, crash recovery).
    /// `ENTRY_LOC_RING_SIZE` covers the last 8192 indices on a disk
    /// build and the retention window on a volatile one; older indices
    /// fall through to a NOT_FOUND reply and snapshot fallback.
    entry_ring: [EntryLoc; ENTRY_LOC_RING_SIZE],
    /// Proposal bodies retained by the volatile variant's declared
    /// in-memory mode. Bodies are 2 KiB each, so this is the ring that
    /// sets `Wal`'s footprint: only the last `VOLATILE_RETENTION_SLOTS`
    /// indices are refetchable, and older ones answer NOT_FOUND (which
    /// escalates to snapshot install). A disk build never sets `no_fs`
    /// and so never populates a slot, which is why `MEMORY_RING_SIZE`
    /// is one slot there.
    memory_entries: [MemoryEntry; MEMORY_RING_SIZE],
    entry_ring_max_index: u64,
    entry_ring_min_index: u64,
    /// The first index of each recent term, ascending, newest last
    /// (see `TERM_BOUNDARIES`). Seeded by replay, extended on append,
    /// trimmed with a suffix discard, restarted by a snapshot install.
    term_bounds: [TermBoundary; TERM_BOUNDARIES],
    term_bounds_len: u8,
    /// The first index of each recent segment, ascending by both seq
    /// and index, newest last (see `SEGMENT_STARTS`). Seeded by replay,
    /// extended by the first append into a rotated segment, trimmed
    /// with a suffix discard.
    seg_starts: [SegmentStart; SEGMENT_STARTS],
    seg_starts_len: u8,
    /// The last index an entry request asked for (telemetry).
    last_req_index: u64,
    /// Smallest refetch headroom seen this metrics interval (`u64::MAX`
    /// when no refetch came), and the last whole interval's.
    refetch_low: u64,
    refetch_low_last: u64,

    // File I/O
    file: i32, // file descriptor for current segment, -1 = not open
    /// One-shot guard for the `[wal] open fail` hard-error log.
    no_fs_logged: bool,
    /// In-memory retention marker. Set ONLY by the `volatile` build
    /// variant (where it is the declared, honest mode). A disk build
    /// never sets it: a hard open error fail-closes (stash +
    /// `write_errors`, retry next step) so raft backpressures instead
    /// of the WAL acking entries it can't persist — a disk graph must
    /// never silently certify durability it doesn't have. While
    /// `file < 0` the WAL treats the FS as "coming up" (answer::RETRY-patient)
    /// or broken (hard error), and waits either way.
    no_fs: bool,
    /// One-shot guard for the dir-mode `wal/` parent self-heal: nothing
    /// creates `wal/` outside the test harness, and the provider maps
    /// every open failure to one answer, so a missing parent is
    /// indistinguishable from a dead disk until mkdir+retry has been
    /// tried once.
    mkdir_attempted: bool,
    dbg_last_open_rc: i32,
    dbg_steps: u64,
    input_budget_bytes: u32,
    pump_records: u8,
    path_buf: [u8; WAL_PATH_MAX],
    path_len: u8,

    // Write buffer
    write_buf: [u8; WRITE_BUF_SIZE],
    write_pos: u16,
    /// The staged bytes end in a zero-length replay terminator after a
    /// truncate. Such a batch is flushed immediately and the file is rewound to
    /// logical `cursor` before fsync/ack.
    staged_terminator: bool,
    /// The graph is stopping (`begin_drain`): no new entry is taken, the
    /// staged batch is flushed without waiting out the group window, and
    /// `drained` says when nothing written is left undecided.
    draining: bool,

    // CRC
    crc: Crc32c,

    // Metrics
    entries_written: u32,
    bytes_written: u64,
    /// Durable-write failures (short/failed FS_WRITE, FS_FSYNC error, or
    /// segment open failure). Each one means the entry was NOT acked durable.
    write_errors: u32,
    /// Sticky fail-closed latch. A later high-water ack must never cover a
    /// missing WAL record.
    continuity_fault: bool,
    continuity_errors: u32,
    /// A record consumed from `in_entries` that could not be staged this step
    /// (write buffer undrainable, segment unopenable). `msg_buf` still holds
    /// it; length in bytes, 0 = none. Re-driven at the top of the next
    /// `process_entries` BEFORE any new channel read, so a transient staging
    /// failure can never punch a hole in the index sequence.
    stashed_len: u16,
    /// Times a record was stashed rather than dropped. Non-zero is healthy
    /// backpressure (the WAL is the bottleneck), not a fault signal.
    stashed_holds: u32,
    /// The (expected, got) index pair at the FIRST continuity break. Exposed
    /// as metrics because the pair is the whole diagnosis: a `got` far above
    /// `expected` means records were lost upstream; `got` below means a
    /// replay/rewind delivered an old index.
    fault_expected: u64,
    fault_got: u64,
    /// Replay-time CRC32C mismatches (torn / corrupt entries). A mismatch
    /// stops replay of that segment at the bad frame so we never replay
    /// garbage past a torn tail.
    checksum_failures: u32,
    /// Count of `MSG_WAL_TRUNCATE_AFTER` requests applied (Raft conflict
    /// repair discarded a divergent suffix). Diagnostic / regression signal.
    truncations: u32,
    /// Count of truncation requests refused because the new tail could
    /// not be made durable. Nothing was published for these: the
    /// high-water is unchanged and the requester keeps its old tip.
    truncate_failures: u32,
    /// A truncation ack the output channel could not take yet. The ack
    /// is what releases the requester's held tip, so it is parked and
    /// retried rather than dropped.
    trunc_ack_pending: bool,
    trunc_ack_index: Index,
    trunc_ack_req: u32,
    trunc_ack_durable: bool,
    /// A truncation is mid-retirement: the discarded segment range is
    /// being made inert `COMPACT_UNLINKS_PER_STEP` at a time, and the
    /// write state it will publish is parked in the other `retire_*`
    /// fields. While this is set nothing opens a segment, stages a
    /// record, or reads another control frame — the WAL's descriptor
    /// and segment sequence are not valid to write through yet.
    retire_active: bool,
    /// Next segment sequence to retire, and the last of the range
    /// (inclusive). `retire_from > retire_through` means the range is
    /// inert and the truncation may publish.
    retire_from: u32,
    retire_through: u32,
    /// At least one segment of the range is already inert, so the
    /// request is no longer a clean repeat of an untouched log.
    retire_partial: bool,
    /// Write state the truncation publishes once the range is inert:
    /// descriptor, sequence, cursor, and physical extent.
    retire_file: i32,
    retire_seq: u32,
    retire_cursor: u32,
    retire_high_water: u32,
    /// The whole log is discarded: the published sequence is a FRESH
    /// file and the compaction floor follows it.
    retire_fresh: bool,
    /// The request this retirement answers.
    retire_keep_index: Index,
    retire_keep_term: Term,
    retire_req: u32,
    /// The retirement is the log's own cut after a faulty replay
    /// (`begin_log_cut`), not a request: nobody is waiting for an ack.
    retire_own: bool,
    /// Replay stopped at a frame it could not trust, `cut_at` in segment
    /// `cut_seg` (0 = none). What lies from there on is not the log, but
    /// the next replay would stop there too and never reach anything
    /// written behind it, so it is cut off before the first append.
    cut_seg: u32,
    cut_at: u32,
    last_metrics_ms: u64,
    /// `clustor.wal.fsync_latency_ms` cumulative bucket counts. One slot per
    /// `wire::hist::FSYNC_LATENCY_US` bound plus a trailing `+Inf` overflow
    /// bucket. Measured in µs at each `FS_FSYNC` call site; emitted as
    /// `METRIC_KIND_HISTOGRAM` samples.
    /// Read by mod.rs's kernel-ring emit as well as the MSG_METRIC_SAMPLE
    /// export below — one array, two wires.
    pub fsync_buckets: [u32; wire::hist::FSYNC_LATENCY_US.len() + 1],

    // Replay state
    phase: u8,        // PHASE_REPLAY or PHASE_NORMAL
    replay_seg: u32,  // current segment being replayed
    replay_file: i32, // file for replay segment, -1 = none
    /// Where in the segment the frame being read starts.
    pub replay_frame: u32,
    replay_file_size: u32, // total bytes in replay segment
    replay_pos: u32,       // current read position
    /// Consecutive `FS_OPEN` failures while scanning for the next
    /// existing segment. Replay walks from `replay_seg = 1` and
    /// tolerates gaps up to `REPLAY_GAP_TOLERANCE`, which lets it
    /// survive both fresh deployments (no segments at all) and
    /// restarts after compaction has deleted leading segments.
    replay_misses: u8,
    /// Lowest segment_seq we successfully opened during this replay
    /// pass; becomes `oldest_segment_seq` on transition to
    /// `PHASE_NORMAL`. Zero until the first successful open.
    replay_first_found: u32,
    /// Highest segment_seq we successfully opened; +1 becomes the
    /// new `segment_seq` for fresh appends after replay. Zero until
    /// the first successful open.
    replay_last_found: u32,
    /// The persisted-floor sidecar (`persist_segment_floor`) was
    /// consulted at replay start (one-shot). Without it, replay probes
    /// from seq 1 and a long-lived log whose leading segments were
    /// compacted past `REPLAY_GAP_TOLERANCE` would be orphaned wholesale.
    replay_floor_checked: bool,
    /// Latched when replay hits a mid-log fault (CRC mismatch, torn
    /// frame, short read, or an index gap across segments). From then
    /// on later segments are walked for their seq numbers only — no
    /// entry is acked or recorded — so a durable high-water can never
    /// be asserted across a hole (the pre-fault prefix is the log).
    replay_tainted: bool,
    /// Non-empty segments walked past after the taint latched. Nonzero
    /// means entries this replica once held (and may have acked) sit
    /// beyond the hole: raft must treat its log as lost, not merely
    /// torn at the tail (`wire::REPLAY_FLAG_SKIPPED`).
    replay_skipped: u16,

    // Group-fsync batching (active iff fsync_mode == 1).
    pub fsync_mode: u8,
    pub group_window_ms: u16,
    pub group_max_pending: u16,
    pub root_path: u8,
    /// The `wal_dir` param: where segments, the floor sidecar and the seal
    /// state live in the directory layout (`root_path = 0`). Shared with the
    /// snapshot component, so one directory holds the whole group.
    pub dir: StoreDir,
    /// 1 = skip boot replay and start fresh (segment_seq=1), orphaning any
    /// pre-existing segments. For throughput/latency benches (L1/L2) where a
    /// clean slate is wanted and stale segments from prior runs would
    /// otherwise be re-acked into the fresh consensus index space. Leave 0
    /// (default) for crash-recovery (L4) where replay reconstructs state.
    pub skip_replay: u8,
    /// FS `caps::UNLINK` probe cache for compaction's segment deletion:
    /// 0 = unprobed, 1 = supported, 2 = unsupported. See
    /// `fs_unlink_supported`.
    fs_unlink_probe: u8,
    /// FS `caps::FSYNC_NAME` probe cache: `NAME_FENCE_UNPROBED`,
    /// `NAME_FENCE_PRESENT`, `NAME_FENCE_ABSENT`. Shares the one-shot
    /// CAPS read with `fs_unlink_probe`.
    name_fence_probe: u8,
    /// `NAME_FENCE_AUTO` or `NAME_FENCE_STRICT` (config param 15).
    pub name_fence: u8,
    /// Counter behind `WAL_NAME_UNFENCED`: segment names minted or
    /// retired on a provider with no `caps::FSYNC_NAME`.
    name_unfenced: u32,
    /// One-shot guard for the `write_errors` step in
    /// `ensure_segment_open`'s name-fence refusal path. The open is
    /// re-attempted every step while the descriptor is refused, so the
    /// counter records the TRANSITION into refusal — a per-step
    /// increment would bury the per-entry durable-write failures it
    /// exists to surface.
    name_fence_refused: bool,
    /// One-shot guards for the two name-fence diagnostics. Both
    /// conditions recur on every publication attempt and both are
    /// already exported as gauges (`WAL_NAME_FENCE`,
    /// `WAL_NAME_UNFENCED`), so the log records the transition only.
    name_fence_absent_logged: bool,
    name_fence_fail_logged: bool,
    pub fixed_segment: u8,
    fixed_segment_active: bool,
    /// Set once `PREALLOCATE` has answered `UNKNOWN_OP` for this provider:
    /// fixed segments were requested, the backend has no such opcode,
    /// and every segment is a normal dynamically grown file. Reported
    /// as `SEGMENT_MODE_FALLBACK` so protected operation and
    /// compatibility operation are distinguishable from outside.
    preallocate_unsupported: bool,
    /// The answer of the most recent `PREALLOCATE` refusal that was NOT
    /// `UNKNOWN_OP` (allocation or device failure), or 0. Reported as
    /// `WAL_PREALLOCATE_ERRNO`.
    preallocate_errno: i32,
    /// Counter behind `WAL_PREALLOCATE_FAILURES`.
    preallocate_failures: u32,
    pub preallocate_settle_ms: u16,
    preallocate_ready_at_ms: u64,
    batch_start_ms: u64,
    pending_count: u16,
    pending_max_index: Index,
    pending_max_term: Term,
    has_batch: bool,
    /// Group-fsync batch has been fsynced to disk but its FsyncAck has NOT
    /// yet been delivered (the `out_flushed` channel was full). The batch is
    /// kept intact so a later step retries the ack WITHOUT re-fsyncing —
    /// otherwise a quiescent writer whose final ack was dropped would never
    /// inform the ledger component and commit would stall (P1: failed WAL I/O
    /// acknowledgements).
    batch_fsynced: bool,

    /// Async durable-write path (enabled iff the FS provider advertises
    /// `caps::FSYNC_ASYNC`, probed once via `ensure_fs_caps` before the
    /// first durable write). When set, `flush_batch` submits the batch with
    /// `FS_WRITE_ASYNC` and fences with `FS_FSYNC_SUBMIT`/`FS_FSYNC_POLL` —
    /// pipelining durability instead of spin-polling every write.
    fs_async: bool,
    /// A durability fence has been opened for the current batch and is
    /// awaiting completion. While set, staging is held (see
    /// `process_entries`) so the pending ack's coverage cannot drift.
    fence_pending: bool,
    /// The outstanding fence ticket (from `FS_FSYNC_SUBMIT`).
    fence_ticket: u64,
    /// Latched on the first fence failure (submit or poll). A failed fence
    /// is a durability gap, which is FATAL for log integrity: fail-stop —
    /// withhold acks (commit never advances past a non-durable entry), stop
    /// issuing writes, log once. No silent downgrade to the sync path
    /// (which, on a failing device, would fail identically). Recovery is a
    /// node restart, which re-inits the device.
    fence_failed: bool,

    /// Fence-pipelining depth (config param 13, default 1). When >1 the WAL
    /// keeps up to `fence_depth` async fences outstanding at once instead of
    /// waiting for each to complete, decoupling write throughput from fence
    /// (device) latency. Each in-flight fence snapshots its own covered
    /// (ticket, high-water index/term) so later staging can't corrupt an
    /// already-submitted fence's ack coverage. FIFO reap → in-order acks.
    pub fence_depth: u16,
    /// Ring of outstanding fences: (ticket, max_index, max_term). FIFO.
    fence_ring: [(u64, Index, Term); FENCE_RING_MAX],
    fence_ring_head: u8,
    fence_ring_count: u8,

    /// True while the WAL still owes consensus the MSG_WAL_REPLAY_COMPLETE
    /// handshake. Set at module_new; cleared when the port is unwired or after
    /// the bounded re-emit window (see REPLAY_REEMIT_MS). The signal carries
    /// `(current_term, current_index)` — the exact on-disk high-water
    /// reconstructed by replay (or 0/0 for a fresh `skip_replay` start) — so a
    /// recovering raft resumes there rather than at its throttled metadata
    /// hint.
    replay_complete_pending: bool,
    /// Emit attempts so far (bounds the re-emit loop; see
    /// REPLAY_REEMIT_MAX_ATTEMPTS).
    replay_emit_attempts: u32,
    /// Wall-clock ms of the last replay-complete emit (re-emit throttle).
    last_replay_emit_ms: u64,
    /// Diagnostic: high-water emitted in the replay-complete signal (0 until).
    replay_hw_sent: u64,
    /// Diagnostic: count of entries re-emitted during boot replay.
    replayed_count: u32,
    /// Diagnostic: FS_STAT size of the first segment opened during replay.
    replay_first_size: u32,
    /// Diagnostic: entry requests served (hit) vs not-found.
    entryreq_served: u32,
    entryreq_notfound: u32,
    /// Serves refused because the segment would not open (telemetry).
    entryreq_open_fail: u32,
    /// The read file an entry serve holds open on a SEALED segment, and
    /// that segment. A catch-up asks for a segment's entries one by one,
    /// and on a FAT32 root every open is a directory scan that can answer
    /// `answer::RETRY`, so opening per entry caps a catch-up at the scan rate
    /// and refuses some serves outright. The live segment is never held
    /// (its size grows under the writer); a retired segment drops its file
    /// before the unlink.
    serve_file: i32,
    serve_seg: u32,
    /// Diagnostic: entry requests served via the below-floor segment scan.
    entryreq_scan_served: u32,

    // ── Below-floor segment-scan fallback ─────────────────────
    // A request for an index that has aged out of `entry_ring` is served
    // by walking the on-disk segment frames forward from the oldest
    // durable segment (mirroring `step_replay`'s framing walk), bounded
    // to `SCAN_RECORDS_PER_STEP` records per step. One request at a
    // time; concurrent below-floor requests for a different index get
    // no reply and lean on the requester's re-issue throttle (apply's
    // ENTRY_REFETCH_RETRY_MS / the replicator's NACK retry).
    /// A scan target is pending (`scan_target` valid).
    scan_active: bool,
    /// Target located (`scan_loc` valid); the reply is pending delivery.
    scan_found: bool,
    /// Request id to echo in the scan-served reply.
    scan_request_id: u32,
    /// Index being scanned for (0 = none).
    scan_target: u64,
    /// Segment currently being walked.
    scan_seg: u32,
    /// Read-only file on `scan_seg` (-1 = none). Kept open across steps
    /// and across served requests as a warm cursor. Never `s.file`.
    scan_file: i32,
    scan_pos: u32,
    scan_file_size: u32,
    /// Consecutive missing-segment opens (gap tolerance, as replay).
    scan_misses: u8,
    /// Index/term of the last record the cursor walked past — the warm-
    /// cursor key (a new target > `scan_last_index` resumes here) and
    /// the `prev_term` source for sequential serves.
    scan_last_index: u64,
    scan_last_term: u64,
    /// Term of the record at `scan_target - 1`, captured while walking.
    scan_prev_term: u64,
    /// The scan is locating a truncation's keep point (see
    /// `begin_truncate_locate`): its hit resumes the truncation and is
    /// never delivered as an entry reply, and its miss refuses the
    /// truncation.
    scan_for_truncate: bool,
    /// A truncation is parked on the scan: the keep point left the
    /// location ring and is being located on disk. The control channel
    /// is not drained past it, so later requests keep their order.
    trunc_locating: bool,
    trunc_locate_keep: u64,
    trunc_locate_req: u32,
    /// Location of the found target (valid while `scan_found`).
    scan_loc: EntryLoc,
    /// Indices below this were compacted away (`MSG_WAL_COMPACT_BEFORE`)
    /// — legitimately unservable; requests fail loudly instead of
    /// scanning. Distinct from `entry_ring_min_index`, which also rises
    /// as the ring wraps (still servable from disk).
    compact_floor: u64,
    /// One-shot latch for the loud unservable-(compacted)-index log.
    entryreq_unservable_logged: bool,
    /// Highest segment seq compaction still owes physical deletion for
    /// (0 = none pending). Unlinks are paced `COMPACT_UNLINKS_PER_STEP`
    /// per step by `continue_compaction` so a deep trim can't blow the
    /// step budget on synchronous FS_UNLINK calls.
    compact_pending_to: u32,
    /// Floor value (new `oldest_segment_seq`) already persisted to the
    /// sidecar file; deletion never runs ahead of a durable floor, so a
    /// crash mid-compaction can't strand replay behind the gap tolerance.
    floor_persisted: u32,
    /// Segment replay starts from, persisted beside the floor: the one
    /// holding the latest durable snapshot's index. Segments between the
    /// floor and it are retained content — a Kafka window a consumer may
    /// still read from disk — but raft rebuilds its log only from the
    /// snapshot on, so boot replay skips them and the cold-read scan
    /// serves them on demand. Without this, boot cost would scale with
    /// the retention window rather than with the log above the snapshot.
    replay_start_persisted: u32,
    /// First index replay recorded, so the ring's floor can be raised to
    /// it when replay started above the segment floor: indexes below it
    /// are on disk but not in the ring, and the scan must serve them.
    replay_first_index: u64,
    /// The newest snapshot this replica holds: entries up to here may be
    /// missing from the log (`wal_walk::is_gap`).
    pub(super) snap_index: u64,
    /// Replay crossed such a hole, so the log starts after it.
    replay_hole: bool,
    /// The snapshot's last entry, where the log starts after a hole (0: it
    /// has none), and its term (0: not known, after a restart). What is
    /// stored from before the hole may end in entries no leader ever
    /// agreed to, so nothing at or below this is the log's.
    base_index: u64,
    base_term: u64,

    // ── In-module delivery latches (composite seams) ─────────
    /// Highest durable (term, index) this step, for the ledger
    /// component. Monotone latest-wins — the ledger's per-replica
    /// progress only ever advances, so collapsing multiple acks per
    /// step to the max is semantics-preserving.
    /// One-shot latch for the informative below-ring-floor diagnostic
    /// (`entry req below floor: seg scan` — see `begin_entry_scan`).
    pub entryreq_floor_logged: bool,
    /// Durable high-water frozen at replay completion, and its term.
    /// Distinct from `current_index`, which advances on STAGED writes.
    pub replay_recovered_index: Index,
    pub replay_recovered_term: Term,
    /// One-shot: the recovered high-water is acked to the ledger once.
    pub replay_ledger_seeded: bool,
    pub ledger_ack: (Term, Index),
    pub ledger_dirty: bool,
    /// Latest segment-rotation snapshot trigger, for the snapshot
    /// component. Latest-wins for the same reason.
    pub snap_trigger: (Term, Index),
    pub snap_trigger_dirty: bool,

    /// Sealed frames, the nonce-domain allocator and key
    /// epochs. Inert when the `aead` parameter is 0.
    pub seal: wal_seal::WalSeal,

    // ── Disk-full recovery (`wal_reserve`) ──────────────────────────
    /// A segment preallocation or a batch write answered `NO_SPACE`.
    /// Cleared when a write lands, or a fixed segment is admitted.
    pub no_space: bool,
    /// Held by the durability composite: no segment is opened and no
    /// batch written until the reserve is back. Set when it releases the
    /// reserve, so the space freed goes to the snapshot, not the log.
    pub space_hold: bool,
    /// The disk reserve.
    pub reserve: wal_reserve::Reserve,
    /// Last `MSG_WAL_NO_SPACE` value consensus took (0xFF = none yet),
    /// and when it was sent (re-sent each second while full).
    no_space_sent: u8,
    no_space_sent_ms: u64,
    /// The next trim or truncation, waiting until the pipeline is quiet;
    /// the control frames behind it wait too. `parked_len` 0 = none. A
    /// truncation also waits out a full disk: space failures leave the
    /// pipeline unquiesced or the segment closed, and it needs both. A
    /// trim does not: it is what frees the space.
    parked: [u8; wire::WAL_TRUNCATE_AFTER_LEN],
    parked_len: u8,
    parked_type: u8,
    /// The group's configuration, followed from the config entries this
    /// log takes, and whether it moved since the dispatch table last
    /// handed it to the snapshot component.
    pub cfg: wire::CfgTrack,
    pub cfg_dirty: bool,
    /// One whole sealed frame read back for serving or scanning, and the
    /// reply composed over it. In state rather than on the stack, so the
    /// sealed read paths add no page-sized frame of their own.
    seal_frame: [u8; SEALED_FRAME_MAX],

    // ── Non-blocking fs: requests in flight ───────────────────
    //
    // No fs call waits on the device, so every multi-call sequence keeps
    // its request here and resumes it on a later step (see `fs_step`).
    /// An `FS_FSYNC` on `file` was asked and has not been decided. Until it
    /// is, nothing writes through `file`: a re-ask is byte-identical to the
    /// first ask, so its decision covers only the bytes written before it,
    /// and a write in between would be acknowledged by a fence that never
    /// covered it. Staging holds meanwhile.
    sync_pending: bool,
    /// When the pending fsync was first asked (µs), for the histogram.
    sync_start_us: u64,
    /// Bytes at the front of the staged batch the provider has already
    /// accepted. A short write advances this, and the rest is resumed
    /// after it on a later step.
    flush_moved: u16,
    /// A rotation is under way: the old segment's fsync awaits its
    /// decision. Staging holds until the next segment is the live one.
    rotating: bool,
    /// Segment admission (`OPEN_*` phases): the descriptor being admitted
    /// is held here, never in `file`, until the name fence admits it.
    open_phase: u8,
    open_file: i32,
    open_moved: u8,
    /// The last `FS_OPEN_CREATE` answer, for the `[wal] open rc=` line.
    open_rc: i32,
    /// This boot minted the `wal/` directory (`FS_MKDIR` answered 0) and
    /// its name is not fenced yet: nothing inside it is admitted, adopted
    /// or acknowledged until it is (`fence_wal_dir`).
    dir_unfenced: bool,
    /// An in-segment truncation is being persisted (`TC_*` phases): its
    /// keep point, rewound cursor, term and request.
    tc_active: bool,
    tc_phase: u8,
    tc_moved: u8,
    tc_cursor: u32,
    tc_keep: u64,
    tc_term: Term,
    tc_req: u32,
    /// Cross-segment truncation: how far the keep segment's terminator
    /// has got (`PREP_*`), and bytes of it written.
    retire_prep: u8,
    retire_moved: u8,
    /// Segment invalidation in flight (`RM_*`): its segment, phase, the
    /// terminator descriptor, and whether the unlink was taken.
    rm_seq: u32,
    rm_phase: u8,
    rm_file: i32,
    rm_moved: u8,
    rm_unlinked: bool,
    rm_taken: bool,
    /// Compaction's unlink of `oldest_segment_seq` in flight (`CP_*`).
    cp_phase: u8,
    cp_taken: bool,
    /// Floor-sidecar persist in flight (`SC_*`), the values it writes, and
    /// the values wanted next.
    sc_phase: u8,
    sc_file: i32,
    sc_moved: u8,
    sc_floor: u32,
    sc_start: u32,
    floor_wanted: u32,
    start_wanted: u32,
    /// Replay's read of the floor sidecar: descriptor, bytes, buffer.
    floor_rd_file: i32,
    floor_rd_got: u8,
    floor_rd_buf: [u8; 8],
    /// Replay's open segment has been sized (`FS_STAT` answered).
    replay_sized: bool,
    /// Bytes of the current replay frame read so far, and its header.
    replay_got: u32,
    replay_hdr: [u8; 8],
    /// The scan's open segment has been sized.
    scan_sized: bool,
    /// Bytes of the current scan record's prefix read so far, and the
    /// prefix (`[len][crc][term][index]`).
    scan_got: u32,
    scan_hdr: [u8; 24],
    /// Delivery of a scan-located record: seeked, and bytes read.
    dlv_seeked: bool,
    dlv_got: u32,
    /// One read-back serve in flight (`SV_*`): the request it answers,
    /// where the frame is, the descriptor read through (`sv_own` = a
    /// per-serve descriptor closed when the serve ends), and bytes read.
    sv_active: bool,
    sv_phase: u8,
    sv_sealed: bool,
    sv_own: bool,
    sv_file: i32,
    sv_request_id: u32,
    sv_index: u64,
    sv_chan: i32,
    sv_loc: EntryLoc,
    sv_got: u32,
    /// The serve answers a cold read (counted when it answers).
    sv_cold: bool,
    /// The serve's frame, apart from `seal_frame` (the scan's): both may
    /// be part-read across steps at once.
    serve_buf: [u8; SEALED_FRAME_MAX],

    // Scratch buffer for reading messages
    /// The record being replayed or staged. One that could not be staged
    /// waits here across steps (`stashed_len`), so requests and control
    /// frames are read into their own buffer (`SMALL_FRAME`), never this.
    msg_buf: [u8; 4096],
}

/// Largest stored sealed frame: the largest entry plus the v1 overhead.
const SEALED_FRAME_MAX: usize = wal_frame::MAX_ENTRY_LEN + sealed::WAL_OVERHEAD;

/// Write a frame to a consensus-facing channel in the 5-byte
/// partitioned envelope, stamped with this WAL's partition.
///
/// One durability instance hosts K groups, so the consumer cannot infer
/// the partition from the wiring and has to be told — which is what the
/// partitioned envelope is for. A non-partitioned graph uses the same
/// 5-byte form with `partition_id = 0`, so there is one code path.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
#[inline]
unsafe fn write_part(s: &Wal, sys: &SyscallTable, chan: i32, msg_type: u8, payload: &[u8]) -> i32 {
    wire_channels::channel_write_partitioned(sys, chan, s.partition_id, msg_type, payload)
}

pub unsafe fn init(s: &mut Wal) {
    s.quorum_out = None;
    s.ledger_cut = None;
    s.inbox_entries = super::inbox::Inbox::new();
    s.inbox_entry_req = super::inbox::Inbox::new();
    s.inbox_cold_read = super::inbox::Inbox::new();
    s.inbox_retention = super::inbox::Inbox::new();
    s.inbox_control = super::inbox::Inbox::new();
    s.in_retention_floor = -1;
    s.retention_floors = [RetentionFloorSlot::empty(); RETENTION_FLOOR_SLOTS];
    s.retention_floor_overflow = false;
    s.floor_unrecorded_ms = 0;
    s.floor_slots = FLOOR_SLOTS_DEFAULT;
    s.floor_republish_ms = FLOOR_REPUBLISH_MS_DEFAULT;
    s.match_floor = None;
    s.xfer_floor = None;
    s.compact_floored = 0;
    s.in_entries = -1;
    s.in_entry_request = -1;
    s.in_compact_before = -1;
    s.out_flushed = -1;
    s.out_compaction = -1;
    s.out_metrics = -1;
    s.out_entry_reply = -1;
    s.in_cold_read = -1;
    s.out_cold_reply = -1;
    s.cold_served = 0;
    s.cold_notfound = 0;
    s.out_replay_complete = -1;
    s.partition_id = 0;
    s.self_id = 0;
    s.current_term = 0;
    s.current_index = 0;
    s.cursor = 0;
    s.seg_high_water = 0;
    s.segment_limit = 67_108_864;
    s.rotations = 0;
    s.dek_epoch = 0;
    s.encoding = 0;
    s.entry_ring_max_index = 0;
    s.entry_ring_min_index = 0;
    s.term_bounds = [TermBoundary { index: 0, term: 0 }; TERM_BOUNDARIES];
    s.term_bounds_len = 0;
    s.seg_starts = [SegmentStart {
        first_index: 0,
        seq: 0,
    }; SEGMENT_STARTS];
    s.seg_starts_len = 0;
    s.last_req_index = 0;
    s.refetch_low = u64::MAX;
    s.refetch_low_last = u64::MAX;
    s.truncate_failures = 0;
    s.trunc_ack_pending = false;
    s.trunc_ack_index = 0;
    s.trunc_ack_req = 0;
    s.trunc_ack_durable = false;
    s.retire_active = false;
    s.retire_from = 0;
    s.retire_through = 0;
    s.retire_partial = false;
    s.retire_file = -1;
    s.retire_seq = 0;
    s.retire_cursor = 0;
    s.retire_high_water = 0;
    s.retire_fresh = false;
    s.retire_keep_index = 0;
    s.retire_keep_term = 0;
    s.retire_req = 0;
    s.retire_own = false;
    s.cut_seg = 0;
    s.cut_at = 0;
    s.replay_complete_pending = true;
    s.replay_emit_attempts = 0;
    s.last_replay_emit_ms = 0;
    s.fsync_mode = 0;
    s.group_window_ms = 2;
    s.group_max_pending = 64;
    s.root_path = 0;
    s.dir = StoreDir::named(b"wal");
    s.skip_replay = 0;
    s.fixed_segment = 0;
    s.preallocate_unsupported = false;
    s.preallocate_errno = 0;
    s.preallocate_failures = 0;
    // One CAPS read fills `fs_unlink_probe`, `name_fence_probe` and
    // `fs_async` together, so the two dispositions must start unprobed
    // in step (`ensure_fs_caps` gates on `fs_unlink_probe`).
    s.fs_unlink_probe = 0;
    s.name_fence_probe = NAME_FENCE_UNPROBED;
    s.name_fence = NAME_FENCE_AUTO;
    s.name_unfenced = 0;
    s.name_fence_refused = false;
    s.name_fence_absent_logged = false;
    s.name_fence_fail_logged = false;
    s.preallocate_settle_ms = 0;
    s.fence_depth = 1;
    s.fence_failed = false;
    s.fence_pending = false;
    s.fence_ticket = 0;
    s.fs_async = false;
    s.fence_ring = [(0u64, 0, 0); FENCE_RING_MAX];
    s.fence_ring_head = 0;
    s.fence_ring_count = 0;
    s.replay_hw_sent = 0;
    s.replayed_count = 0;
    s.replay_first_size = 0;
    s.entryreq_served = 0;
    s.entryreq_notfound = 0;
    s.entryreq_open_fail = 0;
    s.serve_file = -1;
    s.serve_seg = 0;
    s.entryreq_scan_served = 0;
    s.scan_active = false;
    s.scan_found = false;
    s.scan_request_id = 0;
    s.scan_target = 0;
    s.scan_seg = 0;
    s.scan_file = -1;
    s.scan_pos = 0;
    s.scan_file_size = 0;
    s.scan_misses = 0;
    s.scan_last_index = 0;
    s.scan_last_term = 0;
    s.scan_prev_term = 0;
    s.scan_loc = EntryLoc::zero();
    s.scan_for_truncate = false;
    s.trunc_locating = false;
    s.trunc_locate_keep = 0;
    s.trunc_locate_req = 0;
    s.compact_floor = 0;
    s.entryreq_unservable_logged = false;
    s.continuity_fault = false;
    s.continuity_errors = 0;
    s.stashed_len = 0;
    s.stashed_holds = 0;
    s.fault_expected = 0;
    s.fault_got = 0;
    s.segment_seq = 1;
    s.oldest_segment_seq = 1;
    s.crc = Crc32c::new();
    s.file = -1;
    s.no_fs_logged = false;
    s.no_fs = false;
    s.mkdir_attempted = false;
    s.dbg_last_open_rc = 1; // sentinel != any real file/answer so first rc logs
    s.dbg_steps = 0;
    s.input_budget_bytes = 0;
    s.pump_records = 0;
    s.path_len = 0;
    s.write_pos = 0;
    s.staged_terminator = false;
    s.draining = false;
    s.batch_start_ms = 0;
    s.pending_count = 0;
    s.pending_max_index = 0;
    s.pending_max_term = 0;
    s.has_batch = false;
    s.batch_fsynced = false;
    s.entries_written = 0;
    s.bytes_written = 0;
    s.write_errors = 0;
    s.checksum_failures = 0;
    s.truncations = 0;
    s.last_metrics_ms = 0;
    s.fsync_buckets = [0u32; wire::hist::FSYNC_LATENCY_US.len() + 1];
    s.phase = PHASE_REPLAY;
    s.replay_seg = 1;
    s.replay_file = -1;
    s.replay_file_size = 0;
    s.replay_pos = 0;
    s.replay_frame = 0;
    s.replay_misses = 0;
    s.replay_first_found = 0;
    s.replay_last_found = 0;
    s.replay_floor_checked = false;
    s.replay_tainted = false;
    s.replay_skipped = 0;
    s.compact_pending_to = 0;
    s.floor_persisted = 0;
    s.replay_start_persisted = 0;
    s.replay_first_index = 0;
    s.snap_index = 0;
    s.replay_hole = false;
    s.base_index = 0;
    s.base_term = 0;
    s.entry_ring = [EntryLoc::zero(); ENTRY_LOC_RING_SIZE];
    s.memory_entries = [MemoryEntry::zero(); MEMORY_RING_SIZE];
    s.entryreq_floor_logged = false;
    s.replay_recovered_index = 0;
    s.replay_recovered_term = 0;
    s.replay_ledger_seeded = false;
    s.ledger_ack = (0, 0);
    s.ledger_dirty = false;
    s.snap_trigger = (0, 0);
    s.snap_trigger_dirty = false;
    wal_seal::init(&mut s.seal);
    s.no_space = false;
    s.space_hold = false;
    wal_reserve::init(&mut s.reserve);
    s.no_space_sent = 0xFF;
    s.no_space_sent_ms = 0;
    s.parked = [0; wire::WAL_TRUNCATE_AFTER_LEN];
    s.parked_len = 0;
    s.parked_type = 0;
    s.cfg = wire::NO_CFG_TRACK;
    s.cfg_dirty = false;
    s.seal_frame = [0; SEALED_FRAME_MAX];
    s.sync_pending = false;
    s.sync_start_us = 0;
    s.flush_moved = 0;
    s.rotating = false;
    s.open_phase = OPEN_IDLE;
    s.open_file = -1;
    s.open_moved = 0;
    s.open_rc = 1;
    s.dir_unfenced = false;
    s.tc_active = false;
    s.tc_phase = TC_SEEK;
    s.tc_moved = 0;
    s.tc_cursor = 0;
    s.tc_keep = 0;
    s.tc_term = 0;
    s.tc_req = 0;
    s.retire_prep = PREP_DONE;
    s.retire_moved = 0;
    s.rm_seq = 0;
    s.rm_phase = RM_START;
    s.rm_file = -1;
    s.rm_moved = 0;
    s.rm_unlinked = false;
    s.rm_taken = false;
    s.cp_phase = CP_UNLINK;
    s.cp_taken = false;
    s.sc_phase = SC_IDLE;
    s.sc_file = -1;
    s.sc_moved = 0;
    s.sc_floor = 0;
    s.sc_start = 0;
    s.floor_wanted = 0;
    s.start_wanted = 0;
    s.floor_rd_file = -1;
    s.floor_rd_got = 0;
    s.floor_rd_buf = [0; 8];
    s.replay_sized = false;
    s.replay_got = 0;
    s.replay_hdr = [0; 8];
    s.scan_sized = false;
    s.scan_got = 0;
    s.scan_hdr = [0; 24];
    s.dlv_seeked = false;
    s.dlv_got = 0;
    s.sv_active = false;
    s.sv_phase = SV_OPEN;
    s.sv_sealed = false;
    s.sv_own = false;
    s.sv_file = -1;
    s.sv_request_id = 0;
    s.sv_index = 0;
    s.sv_chan = -1;
    s.sv_loc = EntryLoc::zero();
    s.sv_got = 0;
    s.sv_cold = false;
    s.serve_buf = [0; SEALED_FRAME_MAX];
}

/// Apply post-param bootstrap decisions. Called by the composite once
/// params have landed.
pub fn arm(s: &mut Wal) {
    // Fresh-start mode (benches): bypass replay entirely so stale
    // segments from prior runs aren't re-acked into the fresh index
    // space. New appends start at seq 1; clean_root on the FS side
    // truncates the orphaned root-dir entries on the first create.
    if s.skip_replay != 0 || VOLATILE {
        s.phase = PHASE_NORMAL;
        s.segment_seq = 1;
        s.oldest_segment_seq = 1;
    }
    if VOLATILE {
        // In-memory retention is the variant's declared mode, not a
        // fallback: mark the path up front. The disk build's
        // `[wal] open fail` signal is unreachable here by
        // construction (`ensure_segment_open` returns early).
        s.no_fs = true;
    }
}

/// Step the WAL. Return codes follow the kernel step ABI (0=Continue,
/// 2=Burst); the composite propagates Burst. Per-step bounds: replay
/// is one FS open OR one frame; normal mode is the byte-granted input
/// pump (≤8 records), ≤4 control frames — at most one of which
/// truncates, since a truncation leaving an ack or a segment range
/// outstanding ends the drain — ≤8 gap-refetch serves, plus at most
/// one cold segment open (which in dir mode may add a one-shot
/// `FS_MKDIR` and a single retried open before it concludes
/// anything). Physical segment removal, whether from compaction or
/// from a truncation's retirement, is paced at
/// `COMPACT_UNLINKS_PER_STEP` files per step; a step that removed any
/// returns Burst, since each removal is a synchronous unlink plus a
/// directory fence.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
#[inline(always)]
pub unsafe fn step(s: &mut Wal, sys: &SyscallTable) -> StepReturn {
    s.dbg_steps = s.dbg_steps.wrapping_add(1);

    // A sealed WAL reads nothing and writes nothing until its allocator
    // state and current master are in hand — and nothing ever again once
    // it has failed closed.
    if wal_seal::enabled(s) {
        if let Some(rc) = wal_seal::boot_step(s, sys) {
            emit_metrics(s, sys);
            return rc;
        }
    }

    if s.phase == PHASE_REPLAY {
        // Replay existing WAL segments before accepting new entries.
        return step_replay(s, sys);
    }

    // A truncation mid-retirement owns the write state: its descriptor
    // and segment sequence are parked in the `retire_*` fields and
    // `s.file` is withheld, so opening a segment here would create a fresh
    // file at a sequence the retirement is about to remove and append to
    // it at a cursor that belongs to another file. Drive the retirement
    // and nothing else until the discarded range is inert.
    if s.retire_active {
        let worked = continue_retirement(s, sys);
        flush_truncate_ack(s, sys);
        emit_metrics(s, sys);
        return if worked {
            StepReturn::Burst
        } else {
            StepReturn::Continue
        };
    }

    // FS-readiness gate. While the segment isn't open, (re)try the open
    // every step and HOLD: don't drain new entries, so raft
    // backpressures and nothing is acked that can't be persisted. This
    // covers both answer::RETRY (provider still initialising — fat32 reading
    // the BPB on a pi5 cold boot) and hard failures (broken path/disk;
    // `[wal] open fail` + write_errors say so). A disk build never
    // falls through to in-memory operation — that is the `volatile`
    // variant's declared mode (`no_fs`, set at arm), never a fallback.
    if s.file < 0 && !s.no_fs {
        ensure_segment_open(s, sys);
        if s.file < 0 && !s.no_fs {
            // Out of space with no segment open: compaction is what frees
            // the disk, so it keeps running (`drain_compact_before`).
            if s.no_space || s.space_hold {
                drain_compact_before(s, sys);
                emit_no_space(s, sys);
            }
            emit_metrics(s, sys);
            return StepReturn::Continue;
        }
        if s.fixed_segment_active {
            // Physical segment reservation is bounded boot/rotation work,
            // but intentionally much larger than a steady-state step.
            // Burst classifies that one-time elapsed interval correctly;
            // no entry has been consumed yet.
            return StepReturn::Burst;
        }
    }

    // replay_complete is the admission handoff to Raft and therefore the
    // source of /readyz. Keep it closed until post-allocation device work
    // has quiesced; otherwise the first client burst observes the SSD's
    // transient background phase as a 400+ ms queue.
    if s.fixed_segment_active && dev_millis(sys) < s.preallocate_ready_at_ms {
        emit_metrics(s, sys);
        return StepReturn::Continue;
    }

    // Hand consensus the exact on-disk high-water reconstructed by
    // replay, only after the write side is ready. Until this lands a
    // recovering/fresh fixed graph holds proposal intake.
    maybe_emit_replay_complete(s, sys);
    emit_no_space(s, sys);

    // Time-based group flush: a quiescent writer drains its tail
    // batch within group_window_ms even when no new entries arrive.
    // An outstanding async fence is polled every step regardless of the
    // window so a completed batch acks promptly (and staging can resume).
    if s.fs_async && s.fence_depth > 1 {
        // Pipelined mode: reap completed fences (and submit the staged
        // batch) every step, independent of has_batch, so acks flow while
        // more batches are still in flight.
        flush_batch(s, sys);
    } else if s.has_batch {
        let now = dev_millis(sys);
        // A flush already under way — a write part-accepted, a fence or an
        // fsync awaiting its decision — is resumed every step, not when
        // the group window next comes round.
        if flush_in_flight(s)
            || s.draining
            || now.wrapping_sub(s.batch_start_ms) >= s.group_window_ms as u64
        {
            flush_batch(s, sys);
        }
    }
    // Rotate a full segment once it is quiescent, independent of an
    // append. The append path checks the limit only right after it
    // appended, while the batch it just staged is still outstanding, and
    // on a device whose flushes are asynchronous that is always the case:
    // the check never fires, the segment grows without bound, and the
    // snapshot a rotation triggers never lands. Quiescent means nothing
    // in flight: no staged batch, no fence awaited, no fence ticket
    // outstanding against this segment (a ticket is valid only on the
    // descriptor that produced it, and only until that descriptor
    // closes). A rotation already under way is resumed.
    if s.rotating || (s.file >= 0 && s.cursor >= s.segment_limit && quiescent(s)) {
        rotate_segment(s, sys);
    }

    // Normal operation
    // 1. Apply control signals (post-snapshot compaction trim AND Raft
    //    conflict-repair truncation) BEFORE appending. A truncate must
    //    land before any same-step append, else the fresh entry would be
    //    written above the divergent tail and then rewound away.
    let mut retired = drain_compact_before(s, sys);
    if wal_seal::maybe_retire(s, sys) {
        retired = true;
    }

    // 2. Persist complete records up to the live transaction budget. A
    // classed input derives its grant from the graph and current pacer
    // period; an unclassed legacy graph retains one-record-per-step
    // behaviour. Atomic records may overshoot the byte grant by at most
    // one validated max_record.
    let grant = dev_input_flow_budget(sys, 0) as u64;
    s.input_budget_bytes = grant.min(u32::MAX as u64) as u32;
    let mut consumed = 0u64;
    let mut records = 0usize;
    let pump_cap = if s.fsync_mode == 0 && !s.fs_async {
        MAX_SYNC_FSYNC_RECORDS
    } else {
        MAX_ENTRY_PUMP_RECORDS
    };
    while !s.draining && records < pump_cap && (grant == 0 || consumed < grant) {
        let before_entries = s.entries_written;
        let before_bytes = s.bytes_written;
        process_entries(s, sys);
        if s.entries_written == before_entries {
            break;
        }
        records += 1;
        consumed =
            consumed.saturating_add(s.bytes_written.wrapping_sub(before_bytes).saturating_add(8));
        if grant == 0 {
            break;
        }
    }
    s.pump_records = records as u8;
    if records > 0 {
        let effect = if !s.inbox_entries.is_empty() {
            step_effect::RUNNABLE_BACKLOG
        } else {
            step_effect::WORK_DONE
        };
        dev_report_step_effect(sys, effect);
    }

    // 3. Service random-access read-back requests (replicator NACK retry),
    //    then advance the bounded below-floor segment scan (if pending).
    drain_entry_requests(s, sys);
    // Cold reads AFTER replication read-back: a lagging consumer must
    // never delay the path a rebuilding replica depends on.
    drain_cold_reads(s, sys);
    step_entry_scan(s, sys);

    // 4. Emit metrics periodically
    emit_metrics(s, sys);

    // Physical segment removal is synchronous provider work (unlink +
    // directory fence per file), well above a steady-state step even at
    // the paced budget. Burst classifies that interval correctly.
    if retired {
        StepReturn::Burst
    } else {
        StepReturn::Continue
    }
}

/// The WAL's current `(term, index)` high-water — the same value a
/// rotation trigger would carry. The dispatch table hands it to the
/// snapshot component so a demand-triggered snapshot (install request
/// with no snapshot taken yet) captures at the same point a rotation
/// capture would.
/// Boot replay is over: the WAL is in service.
/// Stop taking entries because the graph is stopping. What is already
/// staged or in flight is finished and acknowledged; what is still in the
/// entries channel is left there, unwritten and unacknowledged, so the
/// acknowledged high-water is exactly what a restart replays.
pub fn begin_drain(s: &mut Wal) {
    s.draining = true;
}

/// Nothing this log has written is undecided: no staged batch, write,
/// fence or fsync outstanding, no rotation, truncation or retirement part
/// done, no truncation ack owed and no floor-sidecar persist under way.
/// The tail is then complete frames that replay reads as a clean end. A
/// log with nothing to finish (still replaying, or volatile) is drained
/// at once: it has acknowledged nothing it has not already made durable.
pub fn drained(s: &Wal) -> bool {
    if s.no_fs || s.phase == PHASE_REPLAY {
        return true;
    }
    quiescent(s) && !s.rotating && !s.retire_active && !s.trunc_ack_pending && s.sc_phase == SC_IDLE
}

pub fn in_service(s: &Wal) -> bool {
    s.phase != PHASE_REPLAY
}

pub fn high_water(s: &Wal) -> (Term, Index) {
    (s.current_term, s.current_index)
}

/// Whether this WAL writes sealed frames.
pub fn sealed(s: &Wal) -> bool {
    wal_seal::enabled(s)
}

/// The key epoch new sealed records use; 0 until the sealed WAL is
/// ready, and always 0 unsealed.
pub fn key_epoch(s: &Wal) -> u32 {
    if wal_seal::enabled(s) && s.seal.phase == wal_seal::PHASE_READY {
        s.seal.epoch
    } else {
        0
    }
}

/// Ask for a new key epoch, taken at the next segment boundary.
pub fn request_key_rotation(s: &mut Wal) {
    wal_seal::request_rotation(s);
}

/// Seam delivery from the snapshot component: a peer snapshot was
/// accepted at `(term, index)`. The subsumed prefix will never arrive
/// on `entries`, so fast-forward the append contract — otherwise the
/// first post-install append (`index + 1`) collides with the
/// continuity gate's `current_index + 1` and latches a fault whose
/// reject would roll raft's freshly installed tip straight back.
///
/// Entries at or below `index` are no longer locally servable
/// (compaction semantics — raft's post-install `compact_before`
/// carries the same floor); the ledger learns the installed
/// high-water as durable, matching the durable artefact the install
/// path just wrote (or, with no FS, the in-memory image the install
/// IS on this graph).
///
/// The jump leaves a hole on disk. A later boot reads across it, because
/// the snapshot accounts for it, and takes the log to start after it
/// (`note_replayed`).
pub fn on_snapshot_installed(s: &mut Wal, term: Term, index: Index, m: wire::Membership) {
    if index <= s.current_index {
        return;
    }
    set_membership(s, index, m);
    s.current_term = term;
    s.current_index = index;
    start_after(s, term, index);
    // The snapshot's last entry is the only term boundary the log knows.
    s.term_bounds[0] = TermBoundary { index, term };
    s.term_bounds_len = 1;
    note_ledger_ack(s, term, index);
}

/// Readings in [`samples`].
pub const METRICS: usize = 36;
