//! snapshot — per-partition snapshot manifest persistence and
//! transfer.
//!
//! Triggers arrive from the [`wal`](super::wal) component (delivered
//! in-module at segment rotation) and from the external `trigger`
//! port (admin ops, downstream coordinators). The DEK epoch is owned
//! by the [`keys`](super::keys) component and handed in each step.
//! Everything else — durable formats, chunked install transfer, the
//! app snapshot round-trip — is documented on the struct below.
//!
//! Snapshot files:
//!   `<wal_dir>/p<NNNN>_<NNNNNNNN>.snap` (`wal_dir` defaults to `wal`), or
//!   `<pp><NNNNNN>.SNA` at the FS root (`root_path == 1`).

#[path = "snap_boot.rs"]
mod boot;
#[path = "snap_pointer.rs"]
mod pointer;
#[path = "snap_transfer.rs"]
mod transfer;
#[path = "snap_writer.rs"]
mod writer;

pub use boot::*;
use pointer::*;
use transfer::*;
use writer::*;

use super::abi::SyscallTable;
use super::collections::Crc32c;
use super::log_fmt::log_field;
use super::types::{Index, Term};
use super::{dev_log, dev_millis, wire, wire_channels};
use crate::abi::contracts::key_vault as kv;

use super::fs_seam::{Fs, SysFs, WriteOp};
pub use super::snap_format::*;
use super::store_dir::{StoreDir, STORE_DIR_MAX};
use super::store_names::{self, Record, NAME_MAX};
use super::vault_seam::SysVault;
use super::{fs_step, sealed};
use fs_step::{later, Io};

use fluxor_abi::answer;
use fluxor_abi::contracts::storage::fs::caps;

/// `name_fence` postures — see `durability/mod.rs` param 15.
const NAME_FENCE_STRICT: u8 = 1;

/// `name_fence_probe` / `SNAP_NAME_FENCE` dispositions.
const NAME_FENCE_UNPROBED: u8 = 0;
const NAME_FENCE_PRESENT: u8 = 1;
const NAME_FENCE_ABSENT: u8 = 2;

/// How a resumable fs sequence stands after one step's asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Done,
    Later,
    Fail,
}

// Snapshot-writer phases (`w_phase`).
const W_IDLE: u8 = 0;
const W_OPEN: u8 = 1;
const W_HDR: u8 = 2;
const W_STREAM: u8 = 3;
const W_FIN_SEAL: u8 = 4;
const W_FIN_FLUSH: u8 = 5;
const W_FIN_HDR: u8 = 6;
const W_FIN_CRC: u8 = 7;
const W_FIN_TRAILER: u8 = 8;
const W_FIN_FSYNC: u8 = 9;
const W_FIN_NAME: u8 = 10;
const W_PTR: u8 = 11;
const W_DONE: u8 = 12;

// Whose finish the writer is running (`w_owner`).
const OWNER_NONE: u8 = 0;
const OWNER_CAPTURE: u8 = 1;
const OWNER_INSTALL: u8 = 2;

// Pointer-persist phases (`p_phase`).
const P_IDLE: u8 = 0;
const P_START: u8 = 1;
const P_MAT_OPEN: u8 = 2;
const P_MAT_PROBE: u8 = 3;
const P_MAT_NEUTRAL: u8 = 4;
const P_MAT_FSYNC: u8 = 5;
const P_MAT_NAME: u8 = 6;
const P_WRITE_OPEN: u8 = 7;
const P_WRITE: u8 = 8;
const P_FSYNC: u8 = 9;
const P_CHECK: u8 = 10;

// Previous-snapshot retirement phases (`ul_phase`).
const UL_IDLE: u8 = 0;
const UL_CAPS: u8 = 1;
const UL_UNLINK: u8 = 2;
const UL_NAME: u8 = 3;

// Boot-load phases (`bl_phase`).
const BL_OPEN: u8 = 0;
const BL_HDR: u8 = 1;
const BL_BODY: u8 = 2;
const BL_TRAILER: u8 = 3;
const BL_SEALED: u8 = 4;
const BL_ADOPT: u8 = 5;

// ── Boot-restore phases ───────────────────────────────────────────────
/// Read the pointer sidecar naming the durable local snapshot.
const BOOT_PTR: u8 = 0;
/// Load + CRC-validate the snapshot file the pointer names.
const BOOT_LOAD: u8 = 1;
/// Replay the app body to the state machine (RESET + chunks).
const BOOT_EMIT: u8 = 2;
/// Tell consensus the snapshot base exists (`MSG_SNAPSHOT_INSTALLED`):
/// the wal tail starts ABOVE the snapshot index, and without the base
/// marker raft sees a log with no floor and never elects.
const BOOT_SIGNAL: u8 = 3;
/// Restore finished (or nothing to restore) — wal replay may proceed.
const BOOT_DONE: u8 = 4;

/// Longest path this file builds: the `wal_dir` directory, its `/`, and
/// the longest store name. Derived, so a builder never truncates a name.
const SNAP_PATH_MAX: usize = STORE_DIR_MAX + 1 + NAME_MAX;

/// Read granularity for the finalise-time CRC pass and the boot-time
/// integrity check. A stack buffer, not module state — snapshot bodies
/// are streamed, never held.
const SNAP_VERIFY_CHUNK: usize = 1024;
/// Pointer candidates BOOT_LOAD may try: both slots.
const SNAP_PTR_CANDIDATES: usize = SNAP_PTR_SLOTS;

/// Largest chunk we emit on the wire. Bounded so a single envelope
/// fits inside MAX_PAYLOAD (64 KiB - 1) with room for the
/// `MSG_INSTALL_SNAPSHOT` 33-byte header.
const MAX_CHUNK_BODY: usize = 4 * 1024;

/// How many steps we'll wait for an app snapshot body before giving up
/// on the capture. At the rig's 1 ms tick this is ~2 s — long enough
/// for a worker busy draining a commit batch, short enough that a
/// wedged app only costs one rotation's snapshot.
const APP_CAPTURE_TIMEOUT_TICKS: u32 = 2000;

const METRICS_INTERVAL_MS: u64 = 1000;

/// Plaintext one sealed chunk carries: the transfer chunk size, so a
/// sealed body reads back in exactly the pieces an unsealed one does.
const SEAL_CHUNK_PLAIN: usize = MAX_CHUNK_BODY;
/// One whole sealed chunk: header, plaintext capacity, tag.
const SEAL_BUF: usize = sealed::SNAP_HDR_LEN + SEAL_CHUNK_PLAIN + sealed::TAG_LEN;

/// Compile-time bound on `Snapshot`, held once per hosted group.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (22_536 B): fields fit, another table does not.
const SNAPSHOT_FOOTPRINT_BUDGET: usize = 24 * 1024;
const _: () = assert!(
    core::mem::size_of::<Snapshot>() <= SNAPSHOT_FOOTPRINT_BUDGET,
    "Snapshot exceeds SNAPSHOT_FOOTPRINT_BUDGET",
);

#[repr(C)]
pub struct Snapshot {
    /// Per-slot inboxes for the consensus-facing inputs. Filled by the
    /// durability module's intake demux; one instance serves K groups,
    /// so each of these edges names its group.
    pub inbox_import: super::inbox::Inbox,
    pub inbox_install_req: super::inbox::Inbox,
    pub in_import: i32, // in[4]: import chunks from replicator (InstallSnapshot RPC)
    pub in_trigger: i32, // in[5]: external SnapshotTrigger (wal rotation arrives in-module)
    pub in_install_request: i32, // in[6]: MSG_SNAPSHOT_INSTALL_REQUEST from replicator
    pub out_export: i32, // out[6]: export chunks to replicator (peer transfer)
    pub out_manifest: i32, // out[7]: manifest auth to peer_router (deferred)
    pub out_metrics: i32, // shares the wal's out[4] metrics port (see mod.rs)
    pub out_installed: i32, // out[8]: MSG_SNAPSHOT_INSTALLED to consensus

    // Most recent snapshot we persisted: the index, that entry's term, and the
    // configuration as of its index. Used to answer on-demand install
    // requests from `replicator`.
    last_snapshot_term: u64,
    last_snapshot_index: u64,
    /// Body bytes of the last local snapshot made durable (0 until one
    /// is). The WAL's disk reserve is sized from it.
    last_snapshot_bytes: u32,
    last_snapshot_membership: wire::Membership,

    /// Seam ← wal (latest-wins, delivered by the dispatch table when it
    /// moves): the configuration as the log has it, so a snapshot taken
    /// at any index records the configuration as of that index.
    pub cfg: wire::CfgTrack,

    /// Seam latch → wal (monotone latest-wins, drained by the dispatch
    /// table): `(last_included_term, last_included_index, configuration)`
    /// of an accepted peer install, so the wal fast-forwards its append
    /// contract past the prefix the snapshot subsumes and takes the
    /// snapshot's configuration as its own.
    pub wal_fast_forward: (u64, u64, wire::Membership),
    pub wal_fast_forward_dirty: bool,
    /// Seam latch → wal: the configuration a snapshot restored at boot
    /// records, as of its index — the log below it may be gone.
    pub wal_membership: Option<(u64, wire::Membership)>,

    /// Seam ← wal (latest-wins): the wal's `(term, index)` high-water,
    /// delivered by the dispatch table each step via
    /// [`on_wal_high_water`]. The capture point for a demand-triggered
    /// snapshot.
    wal_high_water: (Term, Index),

    /// Boot-restore state machine (`BOOT_*`). At boot the persisted
    /// local snapshot (pointer sidecar → snapshot file) is loaded and
    /// its app body replayed to the state machine BEFORE the wal
    /// component replays its (possibly compacted) tail — otherwise the
    /// app rebuilds only the tail and everything below the snapshot is
    /// silently missing. `mod.rs` holds `wal::step` until this reports
    /// done.
    boot_phase: u8,
    /// Snapshot index named by the pointer slot currently being tried
    /// (BOOT_PTR → BOOT_LOAD).
    boot_ptr_index: u64,
    /// Candidate snapshot indices collected at BOOT_PTR, ordered by
    /// pointer generation (newest first). BOOT_LOAD
    /// walks them in order: a pointer is only believed once the snapshot
    /// artefact it names is present and passes its own CRC, so a pointer that
    /// survived a crash its snapshot did not never becomes the recovery root.
    boot_ptr_candidates: [u64; SNAP_PTR_CANDIDATES],
    /// Number of populated entries in `boot_ptr_candidates`.
    boot_ptr_count: u8,
    /// Next candidate BOOT_LOAD will try.
    boot_ptr_next: u8,
    /// Pointer slot (0/1) holding the highest valid generation. The next
    /// publish targets the other slot.
    /// Both pointer slot files exist at full size with their names
    /// fenced, so every later publish is a pure in-place data
    /// overwrite. See `materialize_snap_ptr_slots`.
    snap_ptr_slots_materialized: bool,
    snap_ptr_slot: u8,
    /// Generation of the record in `snap_ptr_slot`.
    snap_ptr_generation: u64,

    /// This build may run where nothing serves `fs` (the volatile
    /// variants): boot then has no snapshot to look for. A disk build
    /// leaves it false and holds, because its store was there a step ago.
    pub fs_optional: bool,
    pub partition_id: u16,
    /// Param `root_path`: 1 = 8.3 snapshot names at the FS root (bare-metal
    /// FAT32); 0 = `<wal_dir>/p<NNNN>_<NNNNNNNN>.snap` (linux layout).
    pub root_path: u8,
    /// The `wal_dir` param, shared with the wal component: snapshots and
    /// pointer slots live beside the segments.
    pub dir: StoreDir,
    /// FS `caps::UNLINK` probe cache for previous-snapshot retirement:
    /// 0 = unprobed, 1 = supported, 2 = unsupported. See
    /// `fs_unlink_supported`.
    fs_unlink_probe: u8,
    /// FS `caps::FSYNC_NAME` probe cache: `NAME_FENCE_UNPROBED`,
    /// `NAME_FENCE_PRESENT`, `NAME_FENCE_ABSENT`.
    name_fence_probe: u8,
    /// Param `name_fence` (0 = auto, 1 = strict), fanned in from the
    /// composite so segments, snapshots and pointer slots share one
    /// posture.
    pub name_fence: u8,
    /// Counter behind `SNAP_NAME_UNFENCED`.
    name_unfenced: u32,

    // State
    pub dek_epoch: u32,
    snapshots_taken: u32,
    chunks_imported: u32,
    /// Snapshot triggers we declined: a capture already in flight, an
    /// app body that failed to land. The trigger itself is dropped and
    /// the leader's next rotation re-fires it.
    triggers_deferred: u32,
    /// Total snapshot body bytes durably written to disk (across installs).
    snap_bytes_written: u64,
    /// Count of durable-install failures (OPEN_CREATE failed, short write, or
    /// fsync error). Non-zero means a received snapshot was NOT installed —
    /// the install signal is withheld so consensus never trusts a torn body.
    install_failures: u32,

    // Metrics
    last_metrics_ms: u64,
    /// Monotonic ms when the current install's first chunk arrived;
    /// used to time `clustor.snapshot.transfer_seconds`.
    install_start_ms: u64,
    /// `clustor.snapshot.transfer_seconds` cumulative bucket counts: wall
    /// time from first install chunk to `done`, ms-classified against
    /// `wire::hist::SNAPSHOT_MS`.
    transfer_buckets: [u32; wire::hist::SNAPSHOT_MS.len() + 1],
    /// Kernel-ring twin (`SNAPSHOT_RING_US`, 16 buckets, µs — see wire::hist).
    pub ring_transfer_buckets: [u64; wire::hist::SNAPSHOT_RING_US.len() + 1],

    // In-flight install state (single-stream, fail-open if interleaved):
    in_progress_term: u64,
    in_progress_last_idx: u64,
    in_progress_last_term: u64,
    /// The configuration the install being received carries.
    in_progress_membership: wire::Membership,
    in_progress_active: bool,
    /// Next expected offset for the in-progress install. A chunk
    /// arriving with a different offset signals reordering or loss;
    /// we discard the install attempt and wait for the leader to
    /// re-send from offset 0.
    in_progress_offset: u64,
    /// Body length of the snapshot most recently written or read. The
    /// BODY ITSELF is never held in module state — it streams to and
    /// from the snapshot file, so its size is bounded by the
    /// filesystem. This is only the length the app-restore stream and
    /// the "is there a body to replay" checks need.
    body_len: u32,

    // ── Streaming snapshot writer ──────────────────────────────────
    //
    // Bodies stream straight to file rather than accumulating in module
    // state. A resident staging buffer would cap an installed snapshot at
    // its own size, and that cap becomes a cap on how far behind a replica
    // can fall and still be caught up by install.
    //
    // The one wrinkle is the CRC: it covers `header || body`, but
    // `body_len` is a header field not known until the last chunk
    // arrives. Rather than change the on-disk format or make every
    // producer declare its length up front, the finaliser seeks back,
    // writes the true header, then reads the body back once to compute
    // the CRC. That read is sequential over a file written moments
    // earlier, and snapshots are infrequent; it buys ONE code path
    // shared by the install and local-capture producers, with no format
    // change and no wire change.
    /// True when the in-flight install has a real FS provider behind
    /// it. An in-memory graph installs the (term, index) with no
    /// artefact; anything else must reach disk before the install is
    /// signalled.
    install_had_fs: bool,
    /// `fs` refused this module, said once. A refusal is permanent — the
    /// build's grant set does not carry `fs` — but it arrives as just
    /// another negative file, so every caller here treats it as a failure to
    /// retry. Retrying is harmless; being silent about it is not.
    fs_refused_logged: bool,
    /// Open write file of a snapshot being streamed, or -1.
    wfile: i32,
    /// Bytes of body written so far through `snap_append`.
    wbody: u32,
    /// Identity of the snapshot being streamed, for the final header,
    /// and the configuration as of its index.
    wterm: Term,
    windex: Index,
    wlast_term: Term,
    wmembership: wire::Membership,

    // ── App state-machine snapshot round-trip ─────────────────────
    /// Port to the application state machine (request + restore) and
    /// the port its encoded body comes back on. Both -1 when the graph
    /// has no app snapshot provider, in which case snapshots stay
    /// manifest-only and this whole path is inert.
    pub out_app_ctl: i32,
    pub in_app_body: i32,
    /// A capture has been requested and we're waiting for the body.
    /// Triggers arriving meanwhile are dropped (the next rotation
    /// re-fires), so this never queues.
    app_capture_pending: bool,
    /// Ticks since the request went out — bounds the wait so a wedged
    /// or silent app can't block snapshotting forever.
    app_capture_ticks: u32,
    app_bodies_received: u32,
    app_captures_timed_out: u32,
    /// The capture path, counted at each link so a snapshot that never
    /// lands can be placed: triggers that reached `on_trigger`, capture
    /// requests written to the app, requests the control channel refused
    /// (not writable). Reported on `[snap] hb`.
    triggers_seen: u32,
    app_captures_requested: u32,
    app_captures_unwritable: u32,
    last_hb_ms: u64,
    /// A lagging follower's install waiting on the composite: the asking
    /// leader's commit index and term. The install is shipped at that
    /// index, with the term the WAL holds there. 0 = none pending. Latest
    /// wins; one per step is served.
    install_wanted: u64,
    install_leader_term: u64,
    /// Installs the composite could not resolve: the commit index had
    /// left the WAL's location ring. Counted on `[snap] hb`; the
    /// replicator re-raises the request.
    installs_unresolved: u32,
    /// Body staged for the next install emit. Owned by state (not a
    /// borrow of msg_buf) so `finalize_snapshot` can take `&mut s`.
    /// True when the in-flight capture has a real FS provider behind it.
    capture_had_fs: bool,
    app_body_len: u32,

    // ── Chunk-sealed snapshot bodies ─────────────────────────────
    //
    // With `seal_suite` non-zero a snapshot body is stored as v1 `FXSC`
    // chunks under a key derived from the group's master
    // for the epoch in force, with a fresh 128-bit generation per
    // snapshot. The file header, CRC trailer and every read-back stream
    // keep their unsealed shape: the header's `body_len` counts stored
    // bytes, and the stream above sees the same bytes in the same
    // `MAX_CHUNK_BODY` pieces. Peers receive logical chunks over the
    // transport and seal them under their own key.
    /// v1 suite id, 0 = unsealed. Fanned in from the wal.
    pub seal_suite: u16,
    pub seal_cluster: [u8; sealed::CLUSTER_LEN],
    /// This replica's id: the "source replica" of the chunks it seals.
    pub self_id: u8,
    /// Lowest key epoch among the sealed snapshot files that may still
    /// be on disk (0 = none): its master must outlive them.
    sealed_epoch: u32,
    /// The stream being written: its key, epoch, generation, next chunk
    /// index, plaintext staged toward the next chunk, and stored bytes.
    wkey: i32,
    wepoch: u32,
    wgen: [u8; sealed::GENERATION_LEN],
    wchunk: u64,
    wfill: u32,
    wstored: u32,
    /// Epoch of the file `snap_finish` last made durable.
    done_epoch: u32,
    /// A sealed snapshot failed authentication: boot does not proceed.
    seal_fault: bool,
    pub seal_failures: u32,
    /// Scratch for one sealed chunk (in state: bodies stream).
    seal_buf: [u8; SEAL_BUF],

    // ── Portable transfer to a peer (leader) ─────────────────────
    //
    // A lagging peer's install is the app's PORTABLE copy of its state,
    // asked for on demand (`MSG_APP_SNAPSHOT_EXPORT_REQUEST`) and relayed
    // chunk for frame as it streams back — never this node's stored
    // body, which for a disk-backed store certifies only this node's own
    // files. One transfer at a time; another peer's request is answered
    // when its hold re-raises it.
    xfer_phase: u8,
    xfer_target: u8,
    xfer_id: u32,
    xfer_leader_term: u64,
    xfer_ticks: u32,
    xfer_expect_off: u64,
    /// The log position the copy in flight is labelled with: the wal keeps
    /// what follows it (the peer replays from there) while the transfer
    /// runs and for `XFER_HOLD_MS` after.
    xfer_floor_index: u64,
    xfer_floor_until_ms: u64,
    /// The peer a copy last went to, and until when its requests are not
    /// answered again: it is installing that copy, and its hold re-raises
    /// the request long before the install lands. Answering would start a
    /// new stream, whose first frame aborts the install under way.
    xfer_sent_target: u8,
    xfer_sent_until_ms: u64,
    xfers_started: u32,
    xfers_completed: u32,
    xfers_abandoned: u32,
    /// A composed `MSG_INSTALL_SNAPSHOT_TO` the export port had no room
    /// for (`xfer_held_len` bytes): written before anything more is read.
    xfer_held_len: u16,
    xfer_frame: [u8; 1 + wire::INSTALL_SNAPSHOT_HDR + wire::XFER_CHUNK_BODY],

    // ── Resumable hand-off to the app (follower install, boot) ───
    //
    // The body is handed over from the file a step at a time, resuming
    // where the channel stopped taking it, so its size is bounded by the
    // filesystem and not by one channel's room. A peer install is told to
    // raft only once the app acknowledges it (`app_install_ack`) — before
    // that, raft must not move past state the app does not hold.
    pub in_app_ack: i32,
    rs_phase: u8,
    rs_install: bool,
    rs_reset_sent: bool,
    rs_last_done: bool,
    rs_held_sealed: bool,
    /// A peer install with no file to stage through (no FS provider: an
    /// in-memory graph): each chunk goes to the app as it arrives, held in
    /// `rs_buf` while the control channel is full, and no further chunk
    /// is taken from the leader meanwhile.
    rs_relay: bool,
    rs_term: Term,
    rs_index: Index,
    rs_total: u64,
    rs_off: u64,
    rs_file: i32,
    rs_ticks: u32,
    rs_held: u16,
    rs_reader: ChunkReader,
    rs_buf: [u8; wire::APP_SNAPSHOT_HDR + MAX_CHUNK_BODY],
    /// The peer install the restore will signal when it lands.
    pi_term: Term,
    pi_index: Index,
    pi_last_term: Term,
    pi_membership: wire::Membership,
    pi_durable: bool,
    pi_signal_owed: bool,
    installs_awaiting_app: u32,

    // ── Non-blocking fs: requests in flight ───────────────────
    //
    // No fs call waits on the device, so the writer, the pointer persist,
    // the retirement, the export, the restore and the boot load are step
    // machines that keep their request here and resume it.
    /// The writer's phase (`W_*`), whose finish it runs (`OWNER_*`),
    /// whether a finish was asked for, whether the stream failed, and the
    /// finish's outcome.
    w_phase: u8,
    w_owner: u8,
    /// Which producer's stream is open (`OWNER_*`): a capture and an
    /// install never write through each other's stream.
    w_for: u8,
    w_finish: bool,
    w_failed: bool,
    w_durable: bool,
    w_ptr_ok: bool,
    /// Bytes of the current write moved, and whether this phase's seek
    /// has answered.
    w_moved: u32,
    w_seeked: bool,
    /// The header (placeholder, then true) and trailer being written.
    w_hdr: [u8; SNAP_HDR_LEN],
    w_trailer: [u8; SNAP_TRAILER_LEN],
    /// The finish's read-back CRC: stored body length, bytes read, bytes
    /// of the current chunk read, and the chunk.
    w_crc: Crc32c,
    w_body_len: u32,
    w_read: u32,
    w_vgot: u32,
    w_vbuf: [u8; SNAP_VERIFY_CHUNK],
    /// Body bytes `msg_buf[ap_from..ap_to]` queued but not yet written
    /// (or staged for sealing), and a whole sealed chunk
    /// `seal_buf[wq_moved..wq_len]` not yet written.
    ap_from: u32,
    ap_to: u32,
    wq_len: u32,
    wq_moved: u32,
    /// The capture a finish completes: its `(term, index)`, the snapshot
    /// it supersedes, and its body length.
    fin_term: Term,
    fin_index: Index,
    fin_prev: Index,
    fin_blen: u32,
    /// Pointer persist (`P_*`): the snapshot it names, the slot being
    /// materialised and the one written, the record and its read-back.
    p_phase: u8,
    p_index: Index,
    p_mslot: u8,
    p_slot: u8,
    p_file: i32,
    p_seeked: bool,
    p_moved: u8,
    p_got: u8,
    p_gen: u64,
    p_buf: [u8; SNAP_PTR_SIZE],
    p_check: [u8; SNAP_PTR_SIZE],
    /// Previous-snapshot retirement (`UL_*`): its index, whether its
    /// unlink was taken, and the next one asked for meanwhile.
    ul_phase: u8,
    ul_index: Index,
    ul_taken: bool,
    ul_queued: Index,
    /// The restore's descriptor is positioned, and bytes of its current
    /// chunk read.
    rs_seeked: bool,
    rs_got: u32,
    /// Boot pointer collection: next slot, its descriptor, bytes, buffer, and
    /// what each slot held.
    bp_slot: u8,
    bp_file: i32,
    bp_got: u8,
    bp_buf: [u8; SNAP_PTR_SIZE],
    bp_slots: [PtrSlot; SNAP_PTR_SLOTS],
    /// `PTR_REFUSED_*`: boot refused this replica's snapshot pointer.
    pub ptr_refused: u8,
    /// Boot load of the candidate snapshot (`BL_*`).
    bl_phase: u8,
    bl_file: i32,
    bl_got: u32,
    bl_seeked: bool,
    bl_hdr: [u8; SNAP_HDR_LEN],
    bl_trailer: [u8; SNAP_TRAILER_LEN],
    bl_crc: Crc32c,
    bl_body_len: u32,
    bl_read: u32,
    bl_consumed: u32,
    bl_logical: u32,
    bl_reader: ChunkReader,

    // Scratch
    path_buf: [u8; SNAP_PATH_MAX],
    msg_buf: [u8; 8192],
}

const XFER_IDLE: u8 = 0;
const XFER_ASKED: u8 = 1;
const XFER_RELAYING: u8 = 2;
/// Steps a transfer may go without the app producing or the link taking
/// a frame before it is abandoned (the peer re-raises its request).
const XFER_STALL_TICKS: u32 = 30_000;
/// How long after a transfer's last frame the wal still keeps the log the
/// peer replays from the copy's position.
const XFER_HOLD_MS: u64 = 120_000;
/// How long a peer that was sent a copy has to install it before its
/// request is answered with another.
const XFER_INSTALL_MS: u64 = 60_000;

const RS_IDLE: u8 = 0;
const RS_SENDING: u8 = 1;
const RS_AWAIT_ACK: u8 = 2;
const RS_DONE: u8 = 3;
const RS_FAILED: u8 = 4;
/// Steps a peer install waits for the app's acknowledgement.
const RS_ACK_TICKS: u32 = 120_000;

pub unsafe fn init(s: &mut Snapshot) {
    s.inbox_import = super::inbox::Inbox::new();
    s.inbox_install_req = super::inbox::Inbox::new();
    s.in_import = -1;
    s.in_trigger = -1;
    s.in_install_request = -1;
    s.out_export = -1;
    s.out_manifest = -1;
    s.out_metrics = -1;
    s.out_installed = -1;
    s.in_app_body = -1;
    s.out_app_ctl = -1;
    s.last_snapshot_term = 0;
    s.last_snapshot_index = 0;
    s.last_snapshot_bytes = 0;
    s.wal_fast_forward = (0, 0, wire::Membership::default());
    s.wal_membership = None;
    s.last_snapshot_membership = wire::Membership::default();
    s.cfg = wire::NO_CFG_TRACK;
    s.in_progress_membership = wire::Membership::default();
    s.wmembership = wire::Membership::default();
    s.wal_fast_forward_dirty = false;
    s.wal_high_water = (0, 0);
    s.boot_phase = BOOT_PTR;
    s.boot_ptr_index = 0;
    s.boot_ptr_candidates = [0; SNAP_PTR_CANDIDATES];
    s.boot_ptr_count = 0;
    s.boot_ptr_next = 0;
    s.snap_ptr_slots_materialized = false;
    s.snap_ptr_slot = 0;
    s.snap_ptr_generation = 0;
    s.fs_optional = false;
    s.partition_id = 0;
    s.root_path = 0;
    s.dir = StoreDir::named(b"wal");
    s.fs_unlink_probe = 0;
    s.name_fence_probe = NAME_FENCE_UNPROBED;
    s.name_fence = 0;
    s.name_unfenced = 0;
    s.dek_epoch = 0;
    s.snapshots_taken = 0;
    s.chunks_imported = 0;
    s.triggers_deferred = 0;
    s.snap_bytes_written = 0;
    s.install_failures = 0;
    s.last_metrics_ms = 0;
    s.install_start_ms = 0;
    s.transfer_buckets = [0u32; wire::hist::SNAPSHOT_MS.len() + 1];
    s.ring_transfer_buckets = [0u64; wire::hist::SNAPSHOT_RING_US.len() + 1];
    s.in_progress_term = 0;
    s.in_progress_last_idx = 0;
    s.in_progress_last_term = 0;
    s.in_progress_active = false;
    s.in_progress_offset = 0;
    s.body_len = 0;
    s.install_had_fs = false;
    s.capture_had_fs = false;
    s.fs_refused_logged = false;
    s.wfile = -1;
    s.wbody = 0;
    s.wterm = 0;
    s.windex = 0;
    s.wlast_term = 0;
    s.app_capture_pending = false;
    s.app_capture_ticks = 0;
    s.app_bodies_received = 0;
    s.app_captures_timed_out = 0;
    s.triggers_seen = 0;
    s.app_captures_requested = 0;
    s.app_captures_unwritable = 0;
    s.last_hb_ms = 0;
    s.install_wanted = 0;
    s.install_leader_term = 0;
    s.installs_unresolved = 0;
    s.app_body_len = 0;
    s.seal_suite = 0;
    s.seal_cluster = [0; sealed::CLUSTER_LEN];
    s.self_id = 0;
    s.sealed_epoch = 0;
    s.wkey = -1;
    s.wepoch = 0;
    s.wgen = [0; sealed::GENERATION_LEN];
    s.wchunk = 0;
    s.wfill = 0;
    s.wstored = 0;
    s.done_epoch = 0;
    s.seal_fault = false;
    s.seal_failures = 0;
    s.seal_buf = [0; SEAL_BUF];
    s.xfer_phase = XFER_IDLE;
    s.xfer_target = 0;
    s.xfer_id = 0;
    s.xfer_leader_term = 0;
    s.xfer_ticks = 0;
    s.xfer_expect_off = 0;
    s.xfer_floor_index = 0;
    s.xfer_floor_until_ms = 0;
    s.xfer_sent_target = 0;
    s.xfer_sent_until_ms = 0;
    s.xfers_started = 0;
    s.xfers_completed = 0;
    s.xfers_abandoned = 0;
    s.xfer_held_len = 0;
    s.in_app_ack = -1;
    s.rs_phase = RS_IDLE;
    s.rs_install = false;
    s.rs_relay = false;
    s.rs_file = -1;
    s.rs_held = 0;
    s.rs_reader = ChunkReader::new(0, 0, wire::Membership::default());
    s.pi_signal_owed = false;
    s.installs_awaiting_app = 0;
    s.w_phase = W_IDLE;
    s.w_owner = OWNER_NONE;
    s.w_for = OWNER_NONE;
    s.w_finish = false;
    s.w_failed = false;
    s.w_durable = false;
    s.w_ptr_ok = false;
    s.w_moved = 0;
    s.w_seeked = false;
    s.w_hdr = [0; SNAP_HDR_LEN];
    s.w_trailer = [0; SNAP_TRAILER_LEN];
    s.w_crc = Crc32c::new();
    s.w_body_len = 0;
    s.w_read = 0;
    s.w_vgot = 0;
    s.w_vbuf = [0; SNAP_VERIFY_CHUNK];
    s.ap_from = 0;
    s.ap_to = 0;
    s.wq_len = 0;
    s.wq_moved = 0;
    s.fin_term = 0;
    s.fin_index = 0;
    s.fin_prev = 0;
    s.fin_blen = 0;
    s.p_phase = P_IDLE;
    s.p_index = 0;
    s.p_mslot = 0;
    s.p_slot = 0;
    s.p_file = -1;
    s.p_seeked = false;
    s.p_moved = 0;
    s.p_got = 0;
    s.p_gen = 0;
    s.p_buf = [0; SNAP_PTR_SIZE];
    s.p_check = [0; SNAP_PTR_SIZE];
    s.ul_phase = UL_IDLE;
    s.ul_index = 0;
    s.ul_taken = false;
    s.ul_queued = 0;
    s.rs_seeked = false;
    s.rs_got = 0;
    s.bp_slot = 0;
    s.bp_file = -1;
    s.bp_got = 0;
    s.bp_buf = [0; SNAP_PTR_SIZE];
    s.bp_slots = [PtrSlot::Absent; SNAP_PTR_SLOTS];
    s.ptr_refused = PTR_REFUSED_NONE;
    s.bl_phase = BL_OPEN;
    s.bl_file = -1;
    s.bl_got = 0;
    s.bl_seeked = false;
    s.bl_hdr = [0; SNAP_HDR_LEN];
    s.bl_trailer = [0; SNAP_TRAILER_LEN];
    s.bl_crc = Crc32c::new();
    s.bl_body_len = 0;
    s.bl_read = 0;
    s.bl_consumed = 0;
    s.bl_logical = 0;
    s.bl_reader = ChunkReader::new(0, 0, wire::Membership::default());
}

/// The wal position a transfer in flight (or just finished) still needs
/// kept: the peer replays the log from the copy's position.
/// `(index, body bytes)` of the last local snapshot made durable, or
/// zeroes before the first.
pub fn last_local(s: &Snapshot) -> (u64, u32) {
    (s.last_snapshot_index, s.last_snapshot_bytes)
}

pub fn xfer_floor(s: &Snapshot, now_ms: u64) -> Option<u64> {
    if s.xfer_floor_index == 0 {
        return None;
    }
    if s.xfer_phase != XFER_IDLE || now_ms < s.xfer_floor_until_ms {
        Some(s.xfer_floor_index)
    } else {
        None
    }
}

/// Lowest key epoch a sealed snapshot on disk may still name (0 when
/// none): the wal keeps that epoch's master alive.
pub fn sealed_epoch(s: &Snapshot) -> u32 {
    s.sealed_epoch
}

#[inline]
fn sealing(s: &Snapshot) -> bool {
    s.seal_suite != 0
}

fn seal_identity(s: &Snapshot) -> sealed::Identity {
    sealed::Identity {
        cluster: s.seal_cluster,
        partition: u64::from(s.partition_id),
        replica: u64::from(s.self_id),
    }
}

/// The chunk key for a snapshot of `generation` under `epoch`. The
/// master is the wal's (same label, same owner): opened, never
/// destroyed here.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn snap_key(
    s: &Snapshot,
    sys: &SyscallTable,
    epoch: u32,
    generation: &[u8; sealed::GENERATION_LEN],
) -> i32 {
    let Some(vsuite) = sealed::vault_suite(s.seal_suite) else {
        return -22;
    };
    let mut label = [0u8; sealed::MASTER_LABEL_CAP];
    let n = sealed::master_label(s.partition_id, s.self_id, epoch, &mut label);
    let master = sealed::open_master(&SysVault(sys), &label[..n], false);
    if master < 0 {
        return master;
    }
    let ctx = sealed::snap_context(&seal_identity(s), generation, epoch);
    sealed::derive(
        &SysVault(sys),
        master,
        vsuite,
        kv::usage::SEAL | kv::usage::OPEN,
        sealed::SNAP_LABEL,
        &ctx,
    )
}

/// Seal the staged plaintext as the stream's next chunk and queue it for
/// writing.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
unsafe fn seal_chunk_out(s: &mut Snapshot, sys: &SyscallTable, flags: u8) -> bool {
    let c = s.wfill as usize;
    let binding = sealed::SnapBinding {
        generation: s.wgen,
        last_term: s.wterm,
        last_index: s.windex,
        membership: s.wmembership.sets(),
        epoch: s.wepoch,
    };
    let aad = sealed::snap_aad(&seal_identity(s), &binding, s.wchunk, flags, c as u32);
    let nonce = sealed::snap_nonce(s.wchunk);
    sealed::snap_write_header(
        &mut s.seal_buf,
        s.wepoch,
        &s.wgen,
        s.wchunk,
        flags,
        c as u32,
    );
    let rc = sealed::aead(
        &SysVault(sys),
        s.wkey,
        true,
        &nonce,
        &aad,
        &mut s.seal_buf[sealed::SNAP_HDR_LEN..],
        c,
    );
    if rc != sealed::Aead::Ok {
        s.seal_failures = s.seal_failures.saturating_add(1);
        return false;
    }
    let total = sealed::SNAP_OVERHEAD + c;
    // Queued, not written here: the chunk is sealed exactly once, and its
    // ciphertext is written from `seal_buf` as the provider takes it
    // (`drain_append`), resuming after any short write. Nothing is staged
    // into `seal_buf` until it is all written.
    s.wq_len = total as u32;
    s.wq_moved = 0;
    s.wchunk += 1;
    s.wfill = 0;
    s.wstored = s.wstored.saturating_add(total as u32);
    true
}

/// A reader over a sealed body: the binding its first chunk fixes and
/// the key it derived.
#[derive(Clone, Copy)]
struct ChunkReader {
    key: i32,
    binding: sealed::SnapBinding,
    next: u64,
    done: bool,
}

/// Why a sealed body could not be read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkErr {
    /// Short read or malformed header: the file is not whole.
    Io,
    /// A chunk that does not authenticate, or out of place.
    Auth,
    /// Its epoch's master is not in the vault.
    Key,
}

impl ChunkReader {
    fn new(term: Term, index: Index, membership: wire::Membership) -> Self {
        Self {
            key: -1,
            binding: sealed::SnapBinding {
                generation: [0; sealed::GENERATION_LEN],
                last_term: term,
                last_index: index,
                membership: membership.sets(),
                epoch: 0,
            },
            next: 0,
            done: false,
        }
    }
}

/// Read and open the next chunk from `file` into `seal_buf`, resumably:
/// `*got` is how much of the chunk has been read, and `Ok(None)` means
/// the rest moves on a later step (call again with the same `got`).
/// `Ok(Some(c))` is the plaintext length (at `seal_buf[40..]`).
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
unsafe fn read_chunk(
    s: &mut Snapshot,
    sys: &SyscallTable,
    file: i32,
    r: &mut ChunkReader,
    got: &mut u32,
) -> Result<Option<usize>, ChunkErr> {
    let hl = sealed::SNAP_HDR_LEN;
    let mut n = *got as usize;
    if n < hl {
        let io = fs_step::read_into(&SysFs(sys), file, &mut s.seal_buf[..hl], &mut n);
        *got = n as u32;
        match io {
            Io::Later => return Ok(None),
            Io::Done => {}
            Io::End | Io::Fail(_) => {
                *got = 0;
                return Err(ChunkErr::Io);
            }
        }
    }
    let Some(h) = sealed::snap_parse_header(&s.seal_buf[..hl], SEAL_CHUNK_PLAIN) else {
        *got = 0;
        return Err(ChunkErr::Io);
    };
    let c = h.ct_len as usize;
    let total = hl + c + sealed::TAG_LEN;
    let io = fs_step::read_into(&SysFs(sys), file, &mut s.seal_buf[..total], &mut n);
    *got = n as u32;
    match io {
        Io::Later => return Ok(None),
        Io::Done => {}
        Io::End | Io::Fail(_) => {
            *got = 0;
            return Err(ChunkErr::Io);
        }
    }
    *got = 0;
    if r.next == 0 {
        r.binding.generation = h.generation;
        r.binding.epoch = h.epoch;
        r.key = snap_key(s, sys, h.epoch, &h.generation);
        if r.key < 0 {
            return Err(ChunkErr::Key);
        }
    }
    if h.chunk_index != r.next || h.generation != r.binding.generation || h.epoch != r.binding.epoch
    {
        return Err(ChunkErr::Auth);
    }
    let aad = sealed::snap_aad(
        &seal_identity(s),
        &r.binding,
        h.chunk_index,
        h.flags,
        c as u32,
    );
    let nonce = sealed::snap_nonce(h.chunk_index);
    match sealed::aead(
        &SysVault(sys),
        r.key,
        false,
        &nonce,
        &aad,
        &mut s.seal_buf[hl..],
        c,
    ) {
        sealed::Aead::Ok => {}
        sealed::Aead::AuthFailed => return Err(ChunkErr::Auth),
        sealed::Aead::Refused(_) => return Err(ChunkErr::Key),
    }
    r.next += 1;
    r.done = h.flags & sealed::SNAP_FLAG_FINAL != 0;
    Ok(Some(c))
}

/// Deliver the wal component's current `(term, index)` high-water.
/// Message-shaped seam (§8 rule 2): the same payload a rotation
/// trigger carries, in the same direction, so `snapshot` keeps its
/// port-only `step` signature and stays liftable into a standalone
/// module without edits inside the component.
pub fn on_wal_high_water(s: &mut Snapshot, term: Term, index: Index) {
    s.wal_high_water = (term, index);
}

/// Handle one snapshot trigger at `(term, index)` — the single
/// admission point for triggers regardless of origin (the wal
/// component's segment rotation, or the external `trigger` port).
/// Returns whether the step performed a synchronous disk op.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn on_trigger(s: &mut Snapshot, sys: &SyscallTable, term: Term, index: Index) -> bool {
    s.triggers_seen = s.triggers_seen.saturating_add(1);
    // A body being handed to the app (an install, a boot restore) owns the
    // control channel and the sealing buffer until it lands; the next
    // rotation re-fires this trigger.
    if s.rs_phase != RS_IDLE || s.pi_signal_owed {
        s.triggers_deferred = s.triggers_deferred.saturating_add(1);
        return false;
    }
    // The single write stream is another snapshot's (an install landing,
    // or a finish still being decided): the next rotation re-fires this
    // trigger rather than finishing — or interleaving with — that stream.
    if s.w_phase != W_IDLE && !(s.app_capture_pending && s.w_for == OWNER_CAPTURE) {
        s.triggers_deferred = s.triggers_deferred.saturating_add(1);
        return false;
    }
    // No retention gate here. A snapshot is the STATE at `index` and
    // is always safe to take; what a retention floor protects is the
    // ENTRIES below it, and those are retired by the wal's segment
    // compaction, which is where the floor is applied
    // (`wal::compact_before`). Gating the snapshot instead held raft's
    // compaction point back to the application's retention window —
    // days of log to replay at boot for a broker with a Kafka
    // retention policy.
    // With an app state machine wired, the snapshot is only
    // meaningful once we hold its state. Ask for a capture and stop
    // here; the body's own (term, index) — which may have advanced
    // past this trigger — drives finalisation in the app-body path.
    // BOTH capture ports must be wired: with `out_app_ctl` alone the
    // request can never be answered and `app_capture_pending` never
    // clears (the timeout lives on the reply drain), deferring every
    // future snapshot forever.
    if s.out_app_ctl >= 0 && s.in_app_body < 0 {
        dev_log(sys, 2, b"[snap] app body port unwired".as_ptr(), 28);
    }
    if s.out_app_ctl >= 0 && s.in_app_body >= 0 {
        if s.app_capture_pending {
            // One capture in flight at a time; the next rotation
            // re-fires this trigger.
            s.triggers_deferred = s.triggers_deferred.saturating_add(1);
            return false;
        }
        if request_app_capture(s, sys, term, index) {
            s.app_capture_pending = true;
            s.app_capture_ticks = 0;
        }
        return false;
    }
    // No app provider on this graph — manifest-only snapshot.
    s.app_body_len = 0;
    finalize_local_snapshot(s, sys, term, index);
    true
}

/// Per-step bound: ≤4 frames per input family (retention floors,
/// external triggers, install requests, import chunks) + at most one
/// app-body chunk + at most one demand-triggered capture. Returns
/// whether this step performed a synchronous disk op whose cold
/// first-touch can exceed the step deadline (the module returns Burst
/// for it — see the composite dispatch).
///
/// The wal's current high-water is delivered beforehand by
/// [`on_wal_high_water`]; it is the capture point for a
/// demand-triggered snapshot, exactly what a rotation trigger would
/// carry.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    let (hw_term, hw_index) = s.wal_high_water;
    let mut cold_fs = false;
    // `[snap] hb` — the capture path's links as counts, on the same
    // cadence as `[wal] hb`, so a snapshot that never lands is placed
    // from a capture rather than reasoned about: triggers reaching this
    // component, requests written to the app, requests its channel
    // refused, bodies back, timeouts, deferred triggers, snapshots
    // taken, and the last durable index.
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_hb_ms) >= 5000 {
        s.last_hb_ms = now;
        // Sequential fields, not a table of literals: an array of byte
        // slices is never relocated in a PIC module.
        let mut hb = [0u8; 192];
        let mut p = 0usize;
        p = log_field(&mut hb, p, b"[snap] hb trig=", s.triggers_seen);
        p = log_field(&mut hb, p, b" req=", s.app_captures_requested);
        p = log_field(&mut hb, p, b" unwr=", s.app_captures_unwritable);
        p = log_field(&mut hb, p, b" pend=", s.app_capture_pending as u32);
        p = log_field(&mut hb, p, b" bodies=", s.app_bodies_received);
        p = log_field(&mut hb, p, b" tmo=", s.app_captures_timed_out);
        p = log_field(&mut hb, p, b" def=", s.triggers_deferred);
        p = log_field(&mut hb, p, b" taken=", s.snapshots_taken);
        p = log_field(&mut hb, p, b" last=", s.last_snapshot_index as u32);
        p = log_field(&mut hb, p, b" hw=", hw_index as u32);
        p = log_field(&mut hb, p, b" unres=", s.installs_unresolved);
        dev_log(sys, 3, hb.as_ptr(), p);
    }

    // 0. Non-blocking fs: resume the writer (and hand a finished stream
    //    to its owner) and the previous-snapshot retirement.
    //    While the writer holds queued bytes in `msg_buf`, or runs a
    //    finish, or a boot load is mid-verify, the inputs wait: nothing is
    //    read into `msg_buf` and no second stream starts.
    drive_writer(s, sys);
    complete_writer(s, sys);
    unlink_step(s, sys);
    if writer_holds_input(s) || s.boot_phase == BOOT_LOAD || s.boot_phase == BOOT_EMIT {
        emit_metrics(s, sys);
        return cold_fs;
    }

    // 1. External snapshot triggers.
    if s.in_trigger >= 0 {
        for _ in 0..4 {
            let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_trigger, &mut s.msg_buf)
            else {
                break;
            };
            let trig = if msg_type == wire::MSG_SNAPSHOT_TRIGGER {
                wire::decode_term_index(&s.msg_buf[..plen as usize])
            } else {
                None
            };
            if let Some((term, index)) = trig {
                if on_trigger(s, sys, term, index) {
                    cold_fs = true;
                }
            }
        }
    }

    // 2b. On-demand install requests from replicator. When a
    //     follower's next_index falls below our WAL retention floor,
    //     the replicator hits a NOT_FOUND WAL reply and asks us to
    //     re-broadcast the most recent snapshot.
    //
    //     A request arriving BEFORE any snapshot exists triggers a
    //     capture on demand at the wal high-water. Without this, a
    //     graph whose snapshot cadence has not fired yet (rotation
    //     triggers at segment_bytes of appends; a volatile wal in
    //     particular never rotates) leaves every install request
    //     unread and the lagging follower livelocks on NOT_FOUND
    //     refetches forever.
    if s.in_install_request >= 0 {
        let mut demand_trigger = false;
        let mut admin_trigger = false;
        for _ in 0..4 {
            let Some((msg_type, plen)) = s.inbox_install_req.next(sys, &mut s.msg_buf) else {
                break;
            };
            // An operator's `/admin/snapshot`, applied by raft and sent on
            // the same port: a capture at the WAL high-water, as a
            // rotation's is.
            if msg_type == wire::MSG_SNAPSHOT_TRIGGER {
                admin_trigger = true;
                continue;
            }
            if msg_type != wire::MSG_SNAPSHOT_INSTALL_REQUEST {
                continue;
            }
            let Some((target, commit)) =
                wire::decode_snapshot_install_request(&s.msg_buf[..plen as usize])
            else {
                continue;
            };
            // With an app state machine the install is its portable copy,
            // asked for now; never this node's stored body (a disk store's
            // is a marker only this node can adopt) nor a bare manifest
            // (which a peer would adopt with no state behind it).
            if s.out_app_ctl >= 0 && s.in_app_body >= 0 {
                let leader_term =
                    wire::decode_snapshot_install_request_term(&s.msg_buf[..plen as usize]);
                xfer_ask(s, sys, target, commit, leader_term);
                continue;
            }
            if s.last_snapshot_index == 0 {
                demand_trigger = true;
            } else {
                // Answered once the composite has the term of the entry
                // there ([`resolve_install`]).
                s.install_wanted = commit;
                s.install_leader_term =
                    wire::decode_snapshot_install_request_term(&s.msg_buf[..plen as usize]);
            }
        }
        // At most one demand capture per step, and none while an app
        // capture is already in flight (each lagging follower re-raises
        // its request once per hold; funnelling them all into
        // on_trigger would spam triggers_deferred without adding work).
        if demand_trigger && !s.app_capture_pending && hw_index > 0 {
            // Debug, not info: a blocked retention floor or a refused
            // app capture leaves this branch re-entered on every
            // re-raised request.
            dev_log(sys, 4, b"[snap] demand trigger".as_ptr(), 21);
            if on_trigger(s, sys, hw_term, hw_index) {
                cold_fs = true;
            }
            // Manifest-only graphs finalise synchronously: the NEXT
            // request (re-raised when the follower's hold expires) is
            // served from `last_snapshot_index`. App-state graphs
            // finalise via the app-body path above.
        } else if admin_trigger && hw_index > 0 {
            dev_log(sys, 2, b"[snap] admin trigger".as_ptr(), 20);
            if on_trigger(s, sys, hw_term, hw_index) {
                cold_fs = true;
            }
        }
    }

    // 2c. App state-machine snapshot bodies. The body's
    //     own (term, index) is authoritative — the app may have
    //     applied past the trigger that prompted the capture.
    //     The same port carries a portable export's chunks, relayed to
    //     the peer that asked; a frame the export port has not taken
    //     holds everything behind it.
    if s.in_app_body >= 0 && s.xfer_held_len > 0 {
        xfer_flush(s, sys);
    }
    if s.in_app_body >= 0 && s.xfer_phase != XFER_IDLE {
        s.xfer_ticks = s.xfer_ticks.saturating_add(1);
        if s.xfer_ticks > XFER_STALL_TICKS {
            xfer_abandon(s, sys);
        }
    }
    if s.in_app_body >= 0
        && (s.app_capture_pending || s.xfer_phase != XFER_IDLE)
        && s.xfer_held_len == 0
    {
        if wire_channels::readable(sys, s.in_app_body) {
            let (msg_type, plen) =
                wire_channels::channel_read_msg(sys, s.in_app_body, &mut s.msg_buf);
            let pl = plen as usize;
            if msg_type == wire::MSG_APP_SNAPSHOT_EXPORT_CHUNK {
                xfer_relay(s, sys, pl);
            }
            let chunk = if s.app_capture_pending
                && msg_type == wire::MSG_APP_SNAPSHOT_CHUNK
                && pl >= wire::APP_SNAPSHOT_HDR
            {
                wire::decode_term_index(&s.msg_buf[..pl])
            } else {
                None
            };
            if let Some((term, index)) = chunk {
                let offset = u64::from_le_bytes([
                    s.msg_buf[16],
                    s.msg_buf[17],
                    s.msg_buf[18],
                    s.msg_buf[19],
                    s.msg_buf[20],
                    s.msg_buf[21],
                    s.msg_buf[22],
                    s.msg_buf[23],
                ]) as usize;
                let done = s.msg_buf[24] != 0;
                let body_len = pl - wire::APP_SNAPSHOT_HDR;
                // Strict in-order accumulation, streamed straight to
                // the snapshot file: a captured body is bounded by the
                // filesystem, not by module state. An install in flight
                // owns the single write file, so a capture that collides
                // with one is abandoned and the next rotation re-fires.
                let expected = s.app_body_len as usize;
                let start_ok = if offset == 0 {
                    if s.in_progress_active {
                        false
                    } else {
                        let m = s.cfg.at(index);
                        let (started, had_fs) = snap_begin(s, sys, term, index, term, m);
                        s.capture_had_fs = had_fs;
                        if started {
                            s.w_for = OWNER_CAPTURE;
                        }
                        started || !had_fs
                    }
                } else {
                    // The stream must still be this capture's: an install
                    // restarted meanwhile owns the write stream now.
                    (s.w_phase != W_IDLE && s.w_for == OWNER_CAPTURE) || !s.capture_had_fs
                };
                if offset != expected || !start_ok {
                    snap_abort(s, sys);
                    s.app_body_len = 0;
                    s.app_capture_pending = false;
                    s.app_capture_ticks = 0;
                    s.triggers_deferred = s.triggers_deferred.saturating_add(1);
                } else {
                    let mut ok = true;
                    if body_len > 0 && s.capture_had_fs {
                        ok = snap_append(s, sys, wire::APP_SNAPSHOT_HDR, body_len);
                    }
                    // A stream that failed after its last append was taken
                    // has nothing to finish: never publish it as a fresh
                    // (empty) snapshot.
                    if ok && done && s.capture_had_fs && s.w_phase == W_IDLE {
                        snap_abort(s, sys);
                        ok = false;
                    }
                    if !ok {
                        s.app_body_len = 0;
                        s.app_capture_pending = false;
                        s.app_capture_ticks = 0;
                        s.triggers_deferred = s.triggers_deferred.saturating_add(1);
                    } else {
                        s.app_body_len = (offset + body_len) as u32;
                        if done {
                            s.app_bodies_received = s.app_bodies_received.saturating_add(1);
                            s.app_capture_pending = false;
                            s.app_capture_ticks = 0;
                            cold_fs = true; // finalise persists the manifest
                            finalize_local_snapshot(s, sys, term, index);
                            s.app_body_len = 0;
                        }
                    }
                }
            }
        } else if s.app_capture_pending {
            // Bound the wait: a silent app (encode failed, or the
            // state outgrew its export budget) must not wedge
            // snapshotting for good.
            s.app_capture_ticks = s.app_capture_ticks.saturating_add(1);
            if s.app_capture_ticks > APP_CAPTURE_TIMEOUT_TICKS {
                s.app_capture_pending = false;
                s.app_capture_ticks = 0;
                s.app_captures_timed_out = s.app_captures_timed_out.saturating_add(1);
                dev_log(sys, 3, b"[snap] app timeout".as_ptr(), 18);
            }
        }
    }

    // 3. Drain incoming chunks (InstallSnapshot RPC from leader).
    if s.in_import >= 0 {
        for _ in 0..4 {
            // A relayed chunk the app has not taken holds the rest: they
            // are offset-ordered and the app must see every one.
            if s.rs_relay && !relay_flush(s, sys) {
                break;
            }
            let Some((msg_type, plen)) = s.inbox_import.next(sys, &mut s.msg_buf) else {
                break;
            };
            if plen == 0 {
                continue;
            }
            let pl = plen as usize;
            if msg_type == wire::MSG_INSTALL_SNAPSHOT {
                ingest_install_chunk(s, sys, pl);
                cold_fs = true; // chunk ingest persists to disk
            }
        }
    }

    // 3b. The app's acknowledgements of installs it holds, and the
    //     hand-off of an installed body a step at a time.
    drain_app_acks(s, sys);
    if s.rs_phase != RS_IDLE && s.rs_install {
        restore_step(s, sys);
        match s.rs_phase {
            RS_DONE => {
                s.rs_phase = RS_IDLE;
                s.pi_signal_owed = true;
            }
            RS_FAILED => {
                s.rs_phase = RS_IDLE;
                s.install_failures = s.install_failures.saturating_add(1);
                dev_log(sys, 1, b"[snap] install not held by app".as_ptr(), 30);
            }
            _ => {}
        }
    }
    if s.pi_signal_owed {
        signal_peer_install(s, sys);
    }

    // 4. Periodic metrics.
    emit_metrics(s, sys);

    cold_fs
}

/// Ship the install a lagging follower is waiting on, at the leader's
/// commit index: the follower adopts what it installs as committed, and
/// the local manifest proves nothing of the kind. It marks where a
/// rotation reached, which can be past commit and later be rewritten.
///
/// The composite calls this after [`step`] with the WAL's `term_at`. An
/// index the WAL has no term for is one it does not hold: it was itself
/// given a snapshot there and has logged nothing since, so that
/// snapshot's own term answers. Otherwise the request is counted and left
/// for the replicator to raise again, by when commit will have moved.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn resolve_install<F: Fn(Index) -> Option<Term>>(
    s: &mut Snapshot,
    sys: &SyscallTable,
    term_at: F,
) {
    let commit = s.install_wanted;
    if commit == 0 {
        return;
    }
    s.install_wanted = 0;
    let own = (s.last_snapshot_index == commit).then_some(s.last_snapshot_term);
    match term_at(commit).or(own) {
        Some(last_term) => emit_install(s, sys, s.install_leader_term, last_term, commit),
        None => {
            s.installs_unresolved = s.installs_unresolved.saturating_add(1);
            if s.installs_unresolved == 1 {
                dev_log(sys, 2, b"[snap] install unresolved".as_ptr(), 25);
            }
        }
    }
}

/// Readings in [`samples`].
pub const METRICS: usize = 11;

/// What this component reports, in the order the manifest lists it. The
/// metrics channel and the telemetry ring both publish this.
#[must_use]
pub fn samples(s: &Snapshot) -> [(u16, u8, i64); METRICS] {
    let kc = wire::METRIC_KIND_COUNTER;
    let kg = wire::METRIC_KIND_GAUGE;
    [
        (
            wire::metric_ids::SNAP_NAME_FENCE,
            kg,
            i64::from(s.name_fence_probe),
        ),
        (
            wire::metric_ids::SNAP_SNAPSHOTS_TAKEN,
            kc,
            i64::from(s.snapshots_taken),
        ),
        (
            wire::metric_ids::SNAP_CHUNKS_IMPORTED,
            kc,
            i64::from(s.chunks_imported),
        ),
        (
            wire::metric_ids::SNAP_TRIGGERS_DEFERRED,
            kc,
            i64::from(s.triggers_deferred),
        ),
        (
            wire::metric_ids::SNAP_BYTES_WRITTEN,
            kc,
            s.snap_bytes_written as i64,
        ),
        (
            wire::metric_ids::SNAP_INSTALL_FAILURES,
            kc,
            i64::from(s.install_failures),
        ),
        (
            wire::metric_ids::SNAP_APP_BODIES_RECEIVED,
            kc,
            i64::from(s.app_bodies_received),
        ),
        (
            wire::metric_ids::SNAP_APP_CAPTURES_TIMED_OUT,
            kc,
            i64::from(s.app_captures_timed_out),
        ),
        (
            wire::metric_ids::SNAP_NAME_UNFENCED,
            kc,
            i64::from(s.name_unfenced),
        ),
        (
            wire::metric_ids::SNAP_PTR_REFUSED,
            kg,
            i64::from(s.ptr_refused),
        ),
        (
            wire::metric_ids::SNAP_LAST_BYTES,
            kg,
            i64::from(s.last_snapshot_bytes),
        ),
    ]
}

/// Emit snapshot counters and the transfer-time histogram as typed samples.
/// Partition-stamped. Dropped under backpressure.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn emit_metrics(s: &mut Snapshot, sys: &SyscallTable) {
    if s.out_metrics < 0 {
        return;
    }
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_metrics_ms) < METRICS_INTERVAL_MS {
        return;
    }
    s.last_metrics_ms = now;

    let mid = wire::SOURCE_ID_SNAPSHOT;
    let pid = s.partition_id;
    wire_channels::emit_metrics(sys, s.out_metrics, mid, pid, &samples(s));
    wire_channels::emit_buckets(
        sys,
        s.out_metrics,
        mid,
        pid,
        wire::hist::HIST_BASE,
        &s.transfer_buckets,
    );
}

/// Finalise a locally-taken snapshot at `(term, index)`, shipping
/// whatever body the capture streamed into the snapshot file
/// (empty = manifest-only).
///
/// Shared by the trigger path (no app provider — empty body) and the
/// app-body path, so both orders of
/// operations stay identical: persist, signal raft, retire the
/// superseded manifest, then ship to peers.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines.
unsafe fn finalize_local_snapshot(s: &mut Snapshot, sys: &SyscallTable, term: Term, index: Index) {
    // Persist the app BODY with the snapshot, not a bare manifest: the
    // boot restore replays exactly this body to the state machine
    // before the (compacted) wal tail — a body-less manifest would let
    // raft compact the log below state nothing can ever rebuild.
    // Two callers reach here. The app-capture path has already streamed
    // the body into an open file, so this only closes it out. The
    // manifest-only path (no app state machine on this graph) has no
    // stream in flight, so open one now for an empty body. Both end at
    // the same writer, so both emit byte-identical artefacts.
    if s.w_phase == W_IDLE {
        let m = s.cfg.at(index);
        let (started, had_fs) = snap_begin(s, sys, term, index, term, m);
        s.capture_had_fs = had_fs;
        if !started && had_fs {
            dev_log(sys, 3, b"[snap] open fail".as_ptr(), 16);
            return;
        }
        if started {
            s.w_for = OWNER_CAPTURE;
        }
    }
    s.fin_term = term;
    s.fin_index = index;
    s.fin_prev = s.last_snapshot_index;
    s.fin_blen = s.app_body_len;
    if !s.capture_had_fs {
        // No FS provider: nothing durable is possible, and the
        // `!had_fs` path applies.
        capture_done(s, sys, false, false);
        return;
    }
    // The finish — and the boot pointer after it — may be decided on a
    // later step; `capture_done` runs once they are.
    snap_finish(s, sys, OWNER_CAPTURE);
    complete_writer(s, sys);
}

/// A local snapshot's finish has answered: publish it (`durable` body
/// and `ptr_ok` boot pointer), or drop it. Order of operations: persist,
/// signal raft, retire the superseded manifest. Peers are sent nothing: a
/// replica that needs a snapshot is answered when its leader asks.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
unsafe fn capture_done(s: &mut Snapshot, sys: &SyscallTable, durable: bool, ptr_ok: bool) {
    let term = s.fin_term;
    let index = s.fin_index;
    let prev_index = s.fin_prev;
    let blen = s.fin_blen;
    let had_fs = s.capture_had_fs;
    if !had_fs {
        // No FS provider: nothing durable is possible.
        s.body_len = blen;
    }
    if !durable && had_fs {
        // FS present but the snapshot didn't land (NO_SPACE, a refused
        // write…). Drop it — the next rotation re-fires. Signalling an
        // install here would let raft compact WAL segments against a
        // snapshot that isn't on disk.
        return;
    }
    if had_fs && !ptr_ok {
        // Snapshot durable but the boot pointer isn't: unfindable at
        // boot. Withhold the install signal; the next rotation retries
        // the whole publish.
        dev_log(sys, 3, b"[snap] ptr fail".as_ptr(), 15);
        return;
    }
    dev_log(sys, 3, b"[snap] manifest".as_ptr(), 15);
    s.last_snapshot_term = term;
    s.last_snapshot_index = index;
    s.last_snapshot_bytes = blen;
    s.last_snapshot_membership = s.wmembership;
    // Tell raft the local snapshot is durable so it advances the WAL
    // compaction floor (the leader-local leg of
    // `drain_snapshot_installed` — without this signal a leader never
    // retires segments). Same durable-or-no-FS gate as the import
    // path; skipped when the port is unwired or briefly full (the next
    // trigger re-signals).
    if s.out_installed >= 0 && wire_channels::writable(sys, s.out_installed) {
        let mut buf = [0u8; wire::SNAPSHOT_INSTALLED_LEN];
        let state = if blen > 0 {
            wire::SNAPSHOT_HAS_STATE
        } else {
            0
        };
        wire::encode_snapshot_installed(&mut buf, term, index, term, s.wmembership, state);
        write_installed(s, sys, wire::MSG_SNAPSHOT_INSTALLED, &buf);
    }
    // Tell the app the snapshot at `index` is now DURABLE, on the same
    // control channel that carries REQUEST/RESET. An app worker gates its
    // GC floor on this: local export completion is NOT proof of durability,
    // and advancing the floor onto a not-yet-durable snapshot lets a crash
    // force WAL replay to read compacted-away state. Gated on `had_fs` —
    // which here implies `durable` (the `!durable && had_fs` early-return
    // fired otherwise; `!had_fs` is an in-memory graph with nothing durable
    // to acknowledge). Skipped when the port is unwired or briefly full;
    // the next rotation re-signals, and the worker's floor simply lags.
    if had_fs && s.out_app_ctl >= 0 && wire_channels::writable(sys, s.out_app_ctl) {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&term.to_le_bytes());
        buf[8..].copy_from_slice(&index.to_le_bytes());
        wire_channels::channel_write_msg(sys, s.out_app_ctl, wire::MSG_APP_SNAPSHOT_DURABLE, &buf);
    }
    // Exactly-one-snapshot steady state: retire the previous manifest
    // only after the new one is durable.
    if durable {
        unlink_prev_snapshot(s, sys, prev_index, index);
    }
    s.snapshots_taken += 1;
}
