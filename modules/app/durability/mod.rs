//! Durability — write-ahead log, quorum durability ledger, snapshots
//! and key epochs.
//!
//! One graph module composed of four components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`wal`]      — segment-file WAL: CRC32C framing, replay,
//!     group/async-fenced fsync, truncation, compaction, gap-refetch
//!     serving; with `aead` set, sealed frames, the nonce-domain
//!     allocator and key epochs (`wal_seal`).
//!   - [`ledger`]   — per-replica durable indices → quorum durability
//!     proofs (compiled out of the `volatile` variant).
//!   - [`snapshot`] — manifest persistence, chunked install transfer,
//!     retention floors, app snapshot round-trip.
//!   - [`keys`]     — DEK epoch timer (sealed: a request for a new key
//!     epoch, which the wal takes at a segment boundary).
//!
//! ## Variants
//!
//! `disk` (default) is the durable composition. `volatile` selects
//! the WAL's in-memory retention path at compile time and **compiles
//! the ledger component out** — its `ack` input and `quorum_durable`
//! output are absent from the manifest, so a volatile composition is
//! structurally incapable of emitting a durability proof. Fail-closed
//! by construction, not by configuration.
//!
//! ## Dispatch table
//!
//! Ahead of them, once a step and for every hosted group together,
//! [`app_ports`] takes what the application sent (≤4 body frames, at
//! most one a capture's; ≤16 acknowledgements) and passes the capture
//! and export turns. The groups then run in an order that rotates by one
//! each step, since the output ports they share fill in that order.
//!
//! Components step in a fixed order; intra-step delivery order is
//! owned HERE and nowhere else:
//!
//!   1. `keys`     — rotation check; the epoch is handed to wal and
//!      snapshot (idempotent latest-wins). Bound (`keys::step`): one
//!      rotation check, ≤1 cert-refresh emit.
//!   2. `wal`      — replay or the write path. Durable high-water and
//!      rotation triggers land in monotone latches. Bound
//!      (`wal::step`): replay is one FS open OR one frame; normal
//!      mode ≤8 input records + ≤4 control frames (at most one of
//!      them a truncation) + ≤8 gap-refetch serves + at most one cold
//!      segment open. Physical segment removal, from compaction or a
//!      truncation's retirement alike, is paced at
//!      `COMPACT_UNLINKS_PER_STEP` per step; a step that removed any
//!      returns Burst, each removal being an unlink plus a directory
//!      fence.
//!   3. latch drain — the ledger receives the local durable advance;
//!      the snapshot component receives the rotation trigger. O(1)
//!      composition-layer code.
//!   4. `ledger`   — cross-node ack drain + quorum recompute (disk
//!      variant only). Bound (`ledger::step`): ≤32 acks + ≤1 quorum
//!      recompute and proof emit.
//!      4b. high-water seam — the wal's current `(term, index)` is
//!      delivered to `snapshot::on_wal_high_water`: the capture point
//!      for a demand-triggered snapshot. O(1).
//!   5. `snapshot` — triggers, install transfer.
//!      Bound (`snapshot::step`): ≤4 frames per input family + ≤1
//!      demand-triggered capture (a synchronous
//!      finalise, reported as a cold-FS step → Burst).
//!      5b. install fast-forward — an accepted peer install latches
//!      `(term, index)` for `wal::on_snapshot_installed`, so the wal
//!      advances its append contract past the prefix the snapshot
//!      subsumes before the next entry arrives. O(1).
//!
//! The wal's Burst classifications and the snapshot component's
//! cold-FS steps propagate as the module's step return.
//!
//! The dispatch table brackets every component step with `dev_micros`
//! reads and publishes a per-component step-time histogram each
//! second under the component's source id (`step_accounting`,
//! §8 rule 8).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/collections.rs"]
pub mod collections;
#[path = "../../common/frame_inbox.rs"]
pub mod inbox;
#[path = "../../common/log_fmt.rs"]
pub mod log_fmt;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
#[path = "../../common/wal_walk.rs"]
pub mod wal_walk;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/step_accounting.rs"]
pub mod step_accounting;
// Shared by `wal` and `snapshot`: mounted once here so both see the
// same `Io` and sealed-record types.
// The fs contract's syscall seam: the only place an fs opcode meets a
// raw pointer (`module-disciplines.md` §3).
#[path = "../../common/fs_seam.rs"]
pub mod fs_seam;
#[path = "../../common/fs_step.rs"]
pub mod fs_step;
// The key_vault contract's syscall seam, under `sealed`.
#[path = "../../common/sealed_record.rs"]
pub mod sealed;
#[path = "../../common/vault_seam.rs"]
pub mod vault_seam;
// The `wal_dir` param: one validated directory for segments and
// snapshots, read by both `wal` and `snapshot`.
#[path = "../../common/snap_format.rs"]
pub mod snap_format;
#[path = "../../common/store_dir.rs"]
pub mod store_dir;
#[path = "../../common/store_marker.rs"]
pub mod store_marker;
#[path = "../../common/store_names.rs"]
pub mod store_names;
#[path = "../../common/wake.rs"]
pub mod wake;

pub mod app_ports;
mod keys;
#[cfg(not(feature = "volatile"))]
mod ledger;
mod snapshot;
mod wal;

/// `wal_dir`'s default: `wal/` in the working directory.
const WAL_DIR_DEFAULT: &[u8] = b"wal";

fluxor_rt::define_params! {
    ModuleState;

    1, encoding, u8, 0
        => |s, d, len| { s.slots[0].wal.encoding = p_u8(d, len, 0, 0); };

    2, segment_bytes, u32, 67_108_864
        => |s, d, len| { s.slots[0].wal.segment_limit = p_u32(d, len, 0, 67_108_864); };

    // Sealed records: seal WAL frames and snapshot chunks with
    // this v1 suite id: 0 = unsealed, 1 = ChaCha20-Poly1305, 2 = AES-256-GCM.
    // Any other value fails the WAL closed rather than writing cleartext.
    3, aead, u8, 0
        => |s, d, len| { s.slots[0].wal.seal.suite = u16::from(p_u8(d, len, 0, 0)); };

    // Cluster identity bound into every sealed record's key and AAD: up
    // to 16 bytes, zero-padded.
    17, cluster, str, 0
        => |s, d, len| {
            let dst = &mut s.slots[0].wal.seal.cluster;
            let n = if len > dst.len() { dst.len() } else { len };
            for b in dst.iter_mut() { *b = 0; }
            for (i, b) in dst.iter_mut().enumerate().take(n) { *b = *d.add(i); }
        };

    // Partition slot for multi-Raft graphs. Stamped into segment and
    // snapshot filenames and into outgoing durability proofs.
    4, partition_id, u16, 0
        => |s, d, len| { s.slots[0].partition_id = p_u16(d, len, 0, 0); };

    // Replica id this node's durability belongs to. Stamped into
    // FsyncAcks/proofs; must match consensus.self_id on this node.
    5, self_id, u8, 0
        => |s, d, len| { s.slots[0].self_id = p_u8(d, len, 0, 0); };

    // 0 = per-entry write + fsync + ack (default, strict). 1 = group fsync.
    6, fsync_mode, u8, 0
        => |s, d, len| { s.slots[0].wal.fsync_mode = p_u8(d, len, 0, 0); };

    7, group_window_ms, u16, 2
        => |s, d, len| { s.slots[0].wal.group_window_ms = p_u16(d, len, 0, 2); };

    8, group_max_pending, u16, 64
        => |s, d, len| { s.slots[0].wal.group_max_pending = p_u16(d, len, 0, 64); };

    // 1 = 8.3-conforming names at the FS root (bare-metal FAT32) for
    // BOTH segments and snapshots — one param, one layout.
    // Partition Raft Groups this instance hosts. Mirrors consensus's
    // `partitions`; slot i takes `partition_id = partition_id + i`.
    16, partitions, u16, 1
        => |s, d, len| {
            let k = p_u16(d, len, 0, 1);
            s.active_slots = k.clamp(1, K_MAX as u16) as u8;
        };

    9, root_path, u8, 0
        => |s, d, len| { s.root_path = p_u8(d, len, 0, 0); };

    // The directory segments, the floor sidecar, the seal state and
    // snapshots live in (`root_path = 0`): a path the FS provider
    // resolves — absolute (a volume lent at an absolute path), or
    // relative to the working directory. Up to 128 bytes, no `..`
    // component; its last component is created at first open, its
    // parents must exist. Empty: `wal`. A value construction refuses
    // (too long, a `..`, a NUL, `/` alone, or any value beside
    // `root_path = 1`) fails the module rather than writing elsewhere.
    18, wal_dir, str, 0
        => |s, d, len| {
            // SAFETY: the params TLV names `len` bytes at `d` (none when
            // `len` is 0, an empty value). An absent param runs no
            // handler: `module_new` holds the default.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            s.wal_dir.set(raw, WAL_DIR_DEFAULT);
        };

    // 1 = skip boot replay (start fresh), discarding the durable log.
    // A disk build refuses it unless `bench_only` is also set.
    10, skip_replay, u8, 0
        => |s, d, len| { s.slots[0].wal.skip_replay = p_u8(d, len, 0, 0); };

    // 1 = this graph is a benchmark: permits `skip_replay` on a disk
    // build. Nothing else reads it.
    19, bench_only, u8, 0
        => |s, d, len| { s.bench_only = p_u8(d, len, 0, 0); };

    // Minimum size of the disk reserve (`wal_reserve`), the file
    // released when the WAL fills the disk so a snapshot can be written
    // and compaction can free space. 0 = the 1 MiB floor; the size made
    // is never less than twice the last snapshot.
    20, disk_reserve_bytes, u32, 0
        => |s, d, len| { s.slots[0].wal.reserve.bytes = p_u32(d, len, 0, 0); };

    // Retention-floor table slots in use (1..=64): distinct kpg floors
    // a group can hold. A floor past them fails compaction closed until
    // the table settles (`floor_republish_ms`).
    21, floor_slots, u16, 32
        => |s, d, len| { s.slots[0].wal.floor_slots = p_u16(d, len, 0, 32); };

    // Period within which every floor publisher re-sends its current
    // floor. An overflowed floor table clears once a whole period passes
    // with no floor going unrecorded.
    22, floor_republish_ms, u16, 5000
        => |s, d, len| { s.slots[0].wal.floor_republish_ms = p_u16(d, len, 0, 5000); };

    // 1 = physically preallocated fixed-capacity segments.
    11, fixed_segment, u8, 0
        => |s, d, len| { s.slots[0].wal.fixed_segment = p_u8(d, len, 0, 0); };

    12, preallocate_settle_ms, u16, 0
        => |s, d, len| { s.slots[0].wal.preallocate_settle_ms = p_u16(d, len, 0, 0); };

    // Fence-pipelining depth (async FS backend only).
    13, fence_depth, u16, 1
        => |s, d, len| { s.slots[0].wal.fence_depth = p_u16(d, len, 0, 1); };

    // The group's configuration before any config entry: its first
    // `voter_count` replica ids. The WAL's configuration history starts
    // from it, so a snapshot records the configuration as of its index.
    // Must equal `consensus`'s `voter_count`: the ledger refuses a quorum
    // configuration naming another initial set, and with none adopted
    // nothing is durable. The quorum itself — voter sets, site map — is
    // consensus's alone (`MSG_QUORUM_CONFIG`).
    14, voter_count, u8, 1
        => |s, d, len| { s.slots[0].voter_count = p_u8(d, len, 0, 1); };

    // Name-publication posture for WAL segments, snapshot artefacts and
    // pointer slots. Default 1 = strict: a provider that cannot fence a
    // name is refused, so no artefact is ever created under a name whose
    // durability is unproven. 0 = auto: fence every name through
    // `fs::FSYNC_NAME` where the provider advertises `caps::FSYNC_NAME`,
    // and meter the publications it cannot fence (`wal_name_unfenced` /
    // `snap_name_unfenced`) — an observation posture, not a durability
    // one.
    15, name_fence, u8, 1
        => |s, d, len| { s.name_fence = p_u8(d, len, 0, 1); };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    23, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

/// Compile-time ceiling on the Partition Raft Groups one `durability`
/// instance hosts.
///
/// Mirrors `consensus`'s `K_MAX`, and must: hosting K groups in one
/// instance is what keeps the graph shape independent of K, and it only
/// works if BOTH sides do it. A K>1 consensus engine wired to K separate
/// durability instances multiplies edges just the same.
///
/// Frames reach the right group the same way they do in `consensus`:
/// they arrive on shared partitioned channels and `demux_partitioned`
/// routes each by `partition_id` into the owning slot's inbox, so no
/// slot can consume a frame addressed to a sibling.
///
/// Memory is the dimension that distinguishes this side, and it is what
/// bounds the ceiling — step time does not. Slots are allocated at
/// K_MAX whatever `active_slots` is, so the cost is paid
/// unconditionally, and each slot carries a full `wal::Wal` whose rings
/// dominate it: `WAL_FOOTPRINT_BUDGET` bounds ONE of them at 320 KiB on
/// a disk build and 600 KiB on a volatile one, and the module's state is
/// K times that. K=64 is therefore tens of megabytes of the 96 MiB state
/// arena on a volatile build, which is why the rings are sized per
/// variant rather than at the larger of the two. Queued frames are the
/// exception: they live in the shared `ARENA_BYTES` heap rather than in
/// `K * depth * MAX_FRAME` of fixed state.
///
/// NOT bounded by fluxor's 16-ports-per-direction cap: the engine takes
/// ONE partitioned input and demuxes on the envelope, so a graph wires
/// `partition_router.proposals_p0` alone whatever K is.
const K_MAX: usize = 64;

/// Components whose step time is measured apart: keys, wal, ledger,
/// snapshot.
const COMPONENTS: usize = 4;

/// Where each component's readings start in the manifest's `metrics` list
/// (`ring_metrics`).
mod ring_at {
    use super::{snapshot, wal};

    pub const WAL: usize = 0;
    pub const SNAPSHOT: usize = WAL + wal::METRICS;
    pub const FSYNC_LATENCY: usize = SNAPSHOT + snapshot::METRICS;
    pub const SNAPSHOT_TRANSFER: usize = FSYNC_LATENCY + 1;
    /// One per component, in `comp_step` order.
    pub const STEP: usize = SNAPSHOT_TRANSFER + 1;
    pub const MISROUTED: usize = STEP + super::COMPONENTS;
}

/// Report one hosted group on the telemetry ring, and with the first the
/// step times of the components all groups share.
///
/// # Safety
/// `sys` must be the valid table the kernel gave this module.
unsafe fn report_ring(s: &ModuleState, sys: &SyscallTable, report: &ring_metrics::Report) {
    let slot = &s.slots[report.group];
    let dim = ring_metrics::group_dim(slot.partition_id, K_MAX);
    report.run(sys, ring_at::WAL, dim, &wal::samples(&slot.wal));
    report.run(
        sys,
        ring_at::SNAPSHOT,
        dim,
        &snapshot::samples(&slot.snapshot),
    );
    report.hist16(
        sys,
        ring_at::FSYNC_LATENCY,
        dim,
        &slot.wal.fsync_buckets.map(u64::from),
    );
    report.hist16(
        sys,
        ring_at::SNAPSHOT_TRANSFER,
        dim,
        &slot.snapshot.transfer_buckets.map(u64::from),
    );
    if report.group == 0 {
        for (i, hist) in s.comp_step.iter().enumerate() {
            report.hist8(sys, ring_at::STEP + i, hist.counts());
        }
        let misrouted = s.frames_misrouted.saturating_add(s.app.misrouted);
        let misrouted = ring_metrics::counter("frames_misrouted", i64::from(misrouted));
        report.run(sys, ring_at::MISROUTED, ring_metrics::NODE, &[misrouted]);
    }
}

/// One Partition Raft Group's durability state.
///
/// Everything here is per-group: its own WAL segments and index ring,
/// its own durability tally, its own snapshot artefacts and keys. The
/// only state outside a slot is deployment-wide config and the shared
/// plumbing.
#[repr(C)]
struct DurSlot {
    /// Replica id of this node WITHIN this group — per-group by design,
    /// as in `consensus::PrgSlot`.
    partition_id: u16,
    self_id: u8,
    voter_count: u8,

    wal: wal::Wal,
    #[cfg(not(feature = "volatile"))]
    ledger: ledger::Ledger,
    snapshot: snapshot::Snapshot,
    keys: keys::Keys,
    /// The keys component's timer epoch last seen. Sealed, a change asks
    /// the wal for a real key epoch instead of relabelling one.
    timer_epoch: u32,
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    /// Deployment-wide storage config, identical for every hosted group
    /// (they differ by partition id inside the path, not by root), so it
    /// stays shared rather than duplicated per slot.
    root_path: u8,
    name_fence: u8,
    /// The `bench_only` param: permits `skip_replay` on a disk build.
    bench_only: u8,
    /// The `wal_dir` param, fanned into every slot's `wal` and `snapshot`.
    wal_dir: store_dir::StoreDir,
    /// The store marker check every slot waits on (disk builds; the
    /// volatile variant has no store). See `store_marker.rs`.
    store_gate: store_marker::Gate,
    store_gated: bool,
    /// The gate's verdict, or the answer holding it, has been logged.
    store_logged: bool,

    /// The hosted groups.
    slots: [DurSlot; K_MAX],
    /// in: `MSG_SLOT_ACTIVATE` — bring up a group at runtime.
    in_slot_activate: i32,
    /// Groups brought up at runtime.
    slot_activations: u32,
    /// Activations refused for want of a free slot (`K_MAX` is a
    /// compile-time bound, so this is a capacity error).
    slot_activations_refused: u32,
    /// How many of `slots` this instance hosts, from the `partitions`
    /// param. Clamped to `1..=K_MAX`.
    active_slots: u8,
    /// The telemetry-ring round: one hosted group per step, its partition
    /// id the `fluxor.slot` dimension.
    ring: ring_metrics::RingClock,
    /// Frames whose envelope named a partition no slot hosts.
    frames_misrouted: u32,
    /// The application's snapshot ports, and whose turn each is.
    app: app_ports::AppPorts,
    /// in: `MSG_SNAPSHOT_TRIGGER` from outside the instance.
    in_trigger: i32,
    /// The slot the next step's dispatch starts at: the ports the groups
    /// share fill in that order.
    first_slot: u8,
    /// The graph is stopping: `module_drain` asked every hosted log to
    /// finish what it has in flight, and the step answers `Done` once
    /// they all have.
    draining: bool,
    /// Demux scratch — separate from any component's buffer. A frame is
    /// peeked into it and left on its channel until its slot takes it.
    demux_buf: [u8; DEMUX_BUF],

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [keys, wal, ledger, snapshot]. The volatile
    /// variant leaves the ledger entry idle.
    comp_step: [step_accounting::CompStepHist; COMPONENTS],
}

/// Per-module heap arena, shared by every hosted group.
///
/// Backs the per-slot frame inboxes: the intake demux copies each
/// routed frame here rather than into `K * depth * MAX_FRAME` of fixed
/// module state. A queued frame lives only until the owning component's
/// next drain, so occupancy tracks frames actually in flight.
///
/// Without this export the kernel gives the module no heap,
/// `heap_alloc` returns null, and EVERY inbox push fails closed — which
/// is the safe direction but leaves the engine unable to deliver
/// anything at all.
const ARENA_BYTES: u32 = 256 * 1024;

#[cfg(not(feature = "volatile"))]
fluxor_rt::module_facts! {
    state: ModuleState,
    arena: ARENA_BYTES,
    records: [
        out 0 FLUSHED_MAX_RECORD = FLUSHED_RECORD,
        out 2 ENTRY_REPLY_MAX_RECORD = ENTRY_REPLY_RECORD,
        out 4 QUORUM_DURABLE_MAX_RECORD = wire::ENVELOPE_HDR + wire::DURABILITY_PROOF_LEN,
        out 8 APP_SNAPSHOT_CTL_MAX_RECORD = wire::PARTITIONED_HDR + wire::APP_SNAPSHOT_FRAME_MAX,
    ],
}
// The volatile builds have no `quorum_durable` port.
#[cfg(feature = "volatile")]
fluxor_rt::module_facts! {
    state: ModuleState,
    arena: ARENA_BYTES,
    records: [
        out 0 FLUSHED_MAX_RECORD = FLUSHED_RECORD,
        out 2 ENTRY_REPLY_MAX_RECORD = ENTRY_REPLY_RECORD,
        out 8 APP_SNAPSHOT_CTL_MAX_RECORD = wire::PARTITIONED_HDR + wire::APP_SNAPSHOT_FRAME_MAX,
    ],
}

/// The largest frame on `flushed`: an fsync ack, `[term][index][self]`.
const FLUSHED_RECORD: usize = wire::PARTITIONED_HDR + 17;
/// The largest on `entry_reply`: one entry read back.
const ENTRY_REPLY_RECORD: usize =
    wire::PARTITIONED_HDR + wire::WAL_ENTRY_REPLY_HDR + wal_frame::MAX_ENTRY_BODY;

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }
        let s = &mut *(state as *mut ModuleState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        s.slots[0].partition_id = 0;
        s.slots[0].self_id = 0;
        s.slots[0].voter_count = 1;
        s.active_slots = 1;
        s.ring = ring_metrics::RingClock::new();
        s.frames_misrouted = 0;
        s.app = app_ports::AppPorts::unwired();
        s.first_slot = 0;
        s.draining = false;
        s.root_path = 0;
        s.name_fence = 0;
        s.bench_only = 0;
        s.wal_dir = store_dir::StoreDir::named(WAL_DIR_DEFAULT);
        s.store_gated = false;
        s.store_logged = false;
        // EVERY slot, not just the hosted ones: `init` runs before the
        // params that say how many groups this instance hosts, and an
        // uninitialised slot is all-zeroes — which reads as channel
        // handle 0 (a real handle) rather than -1 (unwired). Cheap, and
        // it removes the ordering hazard entirely.
        for i in 0..K_MAX {
            wal::init(&mut s.slots[i].wal);
            #[cfg(not(feature = "volatile"))]
            ledger::init(&mut s.slots[i].ledger);
            snapshot::init(&mut s.slots[i].snapshot);
            s.slots[i].snapshot.fs_optional = wal::VOLATILE;
            keys::init(&mut s.slots[i].keys, sys);
            s.slots[i].timer_epoch = s.slots[i].keys.dek_epoch;
        }

        // Port handles. Indices follow the manifest declaration order;
        // the volatile variant omits the ledger ports and leaves their
        // indices as holes, so every index below is stable across
        // variants.
        s.slots[0].wal.in_entries = in_chan; // in[0] entries
        s.slots[0].wal.in_entry_request = dev_channel_port(sys, 0, 1);
        s.slots[0].wal.in_compact_before = dev_channel_port(sys, 0, 2);
        #[cfg(not(feature = "volatile"))]
        {
            s.slots[0].ledger.in_ack = dev_channel_port(sys, 0, 3);
        }
        s.slots[0].snapshot.in_import = dev_channel_port(sys, 0, 4);
        s.in_trigger = dev_channel_port(sys, 0, 5);
        s.slots[0].snapshot.in_install_request = dev_channel_port(sys, 0, 6);
        s.slots[0].wal.in_retention_floor = dev_channel_port(sys, 0, 7);
        s.app.in_body = dev_channel_port(sys, 0, 8);
        s.slots[0].snapshot.in_app_body = s.app.in_body;
        // Input 9: runtime group activation.
        s.in_slot_activate = dev_channel_port(sys, 0, 9);
        s.slot_activations = 0;
        s.slot_activations_refused = 0;
        s.slots[0].wal.out_flushed = out_chan; // out[0] flushed
        s.slots[0].wal.out_replay_complete = dev_channel_port(sys, 1, 1);
        s.slots[0].wal.out_entry_reply = dev_channel_port(sys, 1, 2);
        // Input 10: cold reads, answered on output 10.
        s.slots[0].wal.in_cold_read = dev_channel_port(sys, 0, 10);
        // Input 11: the app's install acknowledgements.
        s.app.in_ack = dev_channel_port(sys, 0, 11);
        s.slots[0].snapshot.in_app_ack = s.app.in_ack;
        s.slots[0].wal.out_cold_reply = dev_channel_port(sys, 1, 10);
        s.slots[0].wal.out_compaction = dev_channel_port(sys, 1, 3);
        #[cfg(not(feature = "volatile"))]
        {
            s.slots[0].ledger.out_quorum = dev_channel_port(sys, 1, 4);
        }
        s.slots[0].snapshot.out_export = dev_channel_port(sys, 1, 5);
        s.slots[0].snapshot.out_manifest = dev_channel_port(sys, 1, 6);
        s.slots[0].snapshot.out_installed = dev_channel_port(sys, 1, 7);
        s.slots[0].snapshot.out_app_ctl = dev_channel_port(sys, 1, 8);
        s.slots[0].keys.out_cert = dev_channel_port(sys, 1, 9);
        // The snapshot component shares the module's metrics port.

        s.comp_step = [step_accounting::CompStepHist::new(); COMPONENTS];
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        // `wal_dir` is validated here, once: a value that would place the
        // log somewhere other than what it names refuses the module.
        if s.wal_dir.refused() || (s.wal_dir.explicit() && s.root_path != 0) {
            let m = b"[wal] wal_dir refused (1..=128 bytes, no `..`, not with root_path=1)";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        if !types::skip_replay_permitted(wal::VOLATILE, s.slots[0].wal.skip_replay, s.bench_only) {
            let m = b"[wal] skip_replay refused on a disk build without bench_only=1";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        // The store marker: before any slot reads or writes the store.
        if !wal::VOLATILE {
            let mut p = [0u8; store_marker::MARKER_PATH_MAX];
            let root = s.root_path != 0;
            let n = store_names::encode(
                0,
                store_names::Record::WalStoreMarker,
                root,
                &s.wal_dir,
                &mut p,
            );
            let dir_len = if root { 0 } else { s.wal_dir.get().len() };
            s.store_gate = store_marker::Gate::new(&p[..n], dir_len);
            s.store_gated = true;
        }
        // Root names hold two hex digits of partition id; refuse a hosted
        // range that would reach past it rather than collide.
        let last_partition = s.slots[0].partition_id as u32 + s.active_slots as u32 - 1;
        if s.root_path != 0 && last_partition >= types::ROOT_LAYOUT_PARTITIONS as u32 {
            let m = b"[wal] root_path=1 names partitions 0..255 only; partition range refused";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        // Slots 1..K-1 mirror slot 0's channel handles — every hosted
        // group shares this instance's ports. They differ only in
        // identity: `partition_id = base + i`, which is what puts each
        // group's WAL under its own `<wal_dir>/pNNNN_*` names and its snapshots under
        // their own names.
        let base_partition = s.slots[0].partition_id;
        let (self_id, voter_count) = (s.slots[0].self_id, s.slots[0].voter_count);
        for i in 1..s.active_slots as usize {
            clone_slot_from_zero(s, i, base_partition + i as u16, self_id, voter_count);
        }

        // Fan shared params into components, per slot.
        for i in 0..s.active_slots as usize {
            fan_slot_identity(s, i);
        }

        {
            let mut dbg = *b"[dur] slots=X";
            dbg[12] = b'0' + s.active_slots.min(9);
            dev_log(sys, 3, dbg.as_ptr(), 13);
        }
        dev_log(sys, 3, b"[wal] init".as_ptr(), 10);
        #[cfg(not(feature = "volatile"))]
        dev_log(sys, 3, b"[dur] init".as_ptr(), 10);
        dev_log(sys, 3, b"[snap] init".as_ptr(), 11);
        dev_log(sys, 3, b"[keys] init".as_ptr(), 11);
        0
    }
}

/// Largest partitioned frame the module reads: a chunk of a state
/// machine's capture. Entries and install frames are shorter.
const DEMUX_BUF: usize = wire::APP_SNAPSHOT_FRAME_MAX;
const _: () = assert!(DEMUX_BUF >= wal_frame::MAX_ENTRY_BODY + 64);
// An install frame at its longest fits, header included.
const _: () = assert!(
    DEMUX_BUF >= wire::PARTITIONED_HDR + wire::INSTALL_SNAPSHOT_HDR + wire::XFER_CHUNK_BODY
);

impl app_ports::Hosted for DurSlot {
    fn partition_id(&self) -> u16 {
        self.partition_id
    }
    fn snapshot(&mut self) -> &mut snapshot::Snapshot {
        &mut self.snapshot
    }
}

/// Bring up a new hosted group at runtime — the durability half of a
/// migration's PROVISIONING work.
///
/// Idempotent, and refused when full for the same reasons as the
/// consensus side: a second slot for one group would split its WAL, and
/// `K_MAX` is a compile-time array bound with no runtime growth path.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn drain_slot_activate(s: &mut ModuleState, sys: &SyscallTable) {
    if s.in_slot_activate < 0 {
        return;
    }
    // Local scratch: this module has no shared message buffer, and the
    // frame is four bytes.
    let mut buf = [0u8; wire::SLOT_ACTIVATE_LEN];
    for _ in 0..4 {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_slot_activate, &mut buf)
        else {
            break;
        };
        if msg_type != wire::MSG_SLOT_ACTIVATE || (plen as usize) < wire::SLOT_ACTIVATE_LEN {
            continue;
        }
        let partition_id = u16::from_le_bytes([buf[0], buf[1]]);
        let self_id = buf[2];
        // `0` means "inherit this engine's membership": the control
        // plane does not yet own per-group membership, so it cannot
        // state one, and a literal 0 leaves the group unable to form a
        // quorum.
        let voter_count = if buf[3] == 0 {
            s.slots[0].voter_count
        } else {
            buf[3]
        };
        if slot_for(s, partition_id).is_some() {
            continue;
        }
        let idx = s.active_slots as usize;
        if idx == 0 || idx >= K_MAX {
            s.slot_activations_refused = s.slot_activations_refused.wrapping_add(1);
            continue;
        }
        if !types::layout_names_partition(s.root_path, partition_id) {
            s.slot_activations_refused = s.slot_activations_refused.wrapping_add(1);
            let m = b"[dur] slot refused: root_path=1 names partitions 0..255 only";
            dev_log(sys, 1, m.as_ptr(), m.len());
            continue;
        }
        clone_slot_from_zero(s, idx, partition_id, self_id, voter_count);
        fan_slot_identity(s, idx);
        // Publish LAST: the per-slot dispatch runs `0..active_slots`,
        // so bumping only after the slot is wired means no step can
        // reach a half-built group.
        s.active_slots = s.active_slots.saturating_add(1);
        s.slot_activations = s.slot_activations.wrapping_add(1);
        dev_log(sys, 3, b"[dur] slot+".as_ptr(), 11);
    }
}

/// Index of the slot hosting `partition_id`, if any.
fn slot_for(s: &ModuleState, partition_id: u16) -> Option<usize> {
    let mut i = 0;
    while i < s.active_slots as usize {
        if s.slots[i].partition_id == partition_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Route one shared partitioned channel's frames into the owning slots'
/// inboxes.
///
/// Peek, place, discard: a frame leaves the channel only once its slot's
/// inbox has taken it. When the owner is full (or its arena is), the
/// frame stays at the channel head, so the channel backpressures its
/// producer in delivery order and no frame is held off-channel. A frame
/// no slot hosts is taken and counted: nothing will ever make room for it.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn demux_partitioned(
    s: &mut ModuleState,
    sys: &SyscallTable,
    chan: i32,
    budget: usize,
    which: fn(&mut DurSlot) -> &mut inbox::Inbox,
) {
    if chan < 0 {
        return;
    }
    for _ in 0..budget {
        if !wire_channels::readable(sys, chan) {
            break;
        }
        let (partition_id, msg_type, plen) =
            match wire_channels::peek_partitioned(sys, chan, &mut s.demux_buf) {
                wire_channels::Read::Frame((pid, mt), n) => (pid, mt, n),
                wire_channels::Read::Oversize(_) => continue,
                wire_channels::Read::Empty => break,
            };
        let Some(slot) = slot_for(s, partition_id) else {
            wire_channels::discard_partitioned(sys, chan, plen);
            s.frames_misrouted = s.frames_misrouted.wrapping_add(1);
            continue;
        };
        let placed = {
            let (buf, slots) = (&s.demux_buf, &mut s.slots);
            let inbox = which(&mut slots[slot]);
            inbox.has_room() && inbox.push(sys, msg_type, &buf[..plen as usize])
        };
        if !placed {
            break;
        }
        wire_channels::discard_partitioned(sys, chan, plen);
    }
}

/// Fill every slot's inbox from the shared partitioned channels.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn intake_demux(s: &mut ModuleState, sys: &SyscallTable) {
    let en = s.slots[0].wal.in_entries;
    demux_partitioned(s, sys, en, 16, |sl| &mut sl.wal.inbox_entries);
    let er = s.slots[0].wal.in_entry_request;
    demux_partitioned(s, sys, er, 8, |sl| &mut sl.wal.inbox_entry_req);
    #[cfg(not(feature = "volatile"))]
    {
        let ak = s.slots[0].ledger.in_ack;
        demux_partitioned(s, sys, ak, 32, |sl| &mut sl.ledger.inbox_ack);
    }
    let im = s.slots[0].snapshot.in_import;
    demux_partitioned(s, sys, im, 8, |sl| &mut sl.snapshot.inbox_import);
    let ir = s.slots[0].snapshot.in_install_request;
    demux_partitioned(s, sys, ir, 4, |sl| &mut sl.snapshot.inbox_install_req);
    let tr = s.in_trigger;
    demux_partitioned(s, sys, tr, 4, |sl| &mut sl.snapshot.inbox_install_req);
    let cb = s.slots[0].wal.in_compact_before;
    demux_partitioned(s, sys, cb, 8, |sl| &mut sl.wal.inbox_control);
    let rf = s.slots[0].wal.in_retention_floor;
    demux_partitioned(s, sys, rf, 8, |sl| &mut sl.wal.inbox_retention);
    // Cold reads name the partition whose WAL holds the index: raft
    // indexes are per-log, so a request served by whichever slot
    // drained first would answer from the wrong log.
    let cr = s.slots[0].wal.in_cold_read;
    demux_partitioned(s, sys, cr, 4, |sl| &mut sl.wal.inbox_cold_read);
}

/// Give slot `idx` slot 0's plumbing and the identity of one group.
///
/// The durability mirror of `consensus`'s helper of the same shape, and
/// for the same reason: every hosted group shares this instance's
/// ports, differing only in identity, and each takes its own
/// `partition_id` so its WAL and snapshots land in per-partition paths.
///
/// Used both at construction and by runtime activation, so a slot
/// brought up during a migration's PROVISIONING gets exactly the
/// handles a constructed one does.
fn clone_slot_from_zero(
    s: &mut ModuleState,
    idx: usize,
    partition_id: u16,
    self_id: u8,
    voter_count: u8,
) {
    if idx == 0 || idx >= K_MAX {
        return;
    }
    let (head, tail) = s.slots.split_at_mut(idx);
    let (src, dst) = (&head[0], &mut tail[0]);
    dst.wal.in_entries = src.wal.in_entries;
    dst.wal.in_entry_request = src.wal.in_entry_request;
    dst.wal.in_compact_before = src.wal.in_compact_before;
    dst.wal.out_flushed = src.wal.out_flushed;
    dst.wal.out_replay_complete = src.wal.out_replay_complete;
    dst.wal.out_entry_reply = src.wal.out_entry_reply;
    dst.wal.in_cold_read = src.wal.in_cold_read;
    dst.wal.out_cold_reply = src.wal.out_cold_reply;
    dst.wal.out_compaction = src.wal.out_compaction;
    dst.snapshot.in_import = src.snapshot.in_import;
    dst.snapshot.in_install_request = src.snapshot.in_install_request;
    dst.snapshot.in_app_ack = src.snapshot.in_app_ack;
    dst.wal.in_retention_floor = src.wal.in_retention_floor;
    dst.snapshot.in_app_body = src.snapshot.in_app_body;
    dst.snapshot.out_export = src.snapshot.out_export;
    dst.snapshot.out_manifest = src.snapshot.out_manifest;
    dst.snapshot.out_installed = src.snapshot.out_installed;
    dst.snapshot.out_app_ctl = src.snapshot.out_app_ctl;
    dst.keys.out_cert = src.keys.out_cert;
    #[cfg(not(feature = "volatile"))]
    {
        dst.ledger.in_ack = src.ledger.in_ack;
        dst.ledger.out_quorum = src.ledger.out_quorum;
    }
    // Tuning params too: every hosted group must write with the
    // same durability posture. Missing these is not cosmetic —
    // a slot left on the default `fsync_mode` would give its
    // group a different durability guarantee from its siblings
    // while reporting the same one.
    dst.wal.encoding = src.wal.encoding;
    dst.wal.segment_limit = src.wal.segment_limit;
    dst.wal.fsync_mode = src.wal.fsync_mode;
    dst.wal.group_window_ms = src.wal.group_window_ms;
    dst.wal.group_max_pending = src.wal.group_max_pending;
    dst.wal.skip_replay = src.wal.skip_replay;
    dst.wal.fixed_segment = src.wal.fixed_segment;
    dst.wal.preallocate_settle_ms = src.wal.preallocate_settle_ms;
    dst.wal.fence_depth = src.wal.fence_depth;
    dst.wal.reserve.bytes = src.wal.reserve.bytes;
    dst.wal.floor_slots = src.wal.floor_slots;
    dst.wal.floor_republish_ms = src.wal.floor_republish_ms;
    dst.wal.seal.suite = src.wal.seal.suite;
    dst.wal.seal.cluster = src.wal.seal.cluster;

    dst.self_id = self_id;
    dst.voter_count = voter_count;
    dst.partition_id = partition_id;
}

/// One step of disk-full recovery for a slot: the WAL's reserve state
/// machine (`wal_reserve::space_step`), plus the snapshot re-trigger it
/// asks for.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn space_step(slot: &mut DurSlot, sys: &SyscallTable, now: u64) {
    let (snap_index, snap_bytes) = snapshot::last_local(&slot.snapshot);
    if wal::wal_reserve::space_step(&mut slot.wal, sys, now, snap_index, snap_bytes) {
        let (hw_term, hw_index) = wal::high_water(&slot.wal);
        snapshot::on_trigger(&mut slot.snapshot, sys, hw_term, hw_index);
    }
}

/// Fan a slot's identity and shared params into its components.
fn fan_slot_identity(s: &mut ModuleState, i: usize) {
    s.slots[i].wal.partition_id = s.slots[i].partition_id;
    s.slots[i].wal.self_id = s.slots[i].self_id;
    s.slots[i].wal.root_path = s.root_path;
    s.slots[i].wal.dir = s.wal_dir;
    s.slots[i].wal.name_fence = s.name_fence;
    s.slots[i].snapshot.partition_id = s.slots[i].partition_id;
    s.slots[i].snapshot.root_path = s.root_path;
    s.slots[i].snapshot.dir = s.wal_dir;
    s.slots[i].snapshot.name_fence = s.name_fence;
    // Clamped as raft clamps its own, so equal params name equal sets.
    s.slots[i].voter_count = s.slots[i].voter_count.clamp(1, types::MAX_NODES as u8);
    #[cfg(not(feature = "volatile"))]
    {
        s.slots[i].ledger.self_id = s.slots[i].self_id;
        s.slots[i].ledger.partition_id = s.slots[i].partition_id;
        s.slots[i].ledger.initial_voters = s.slots[i].voter_count;
    }
    wal::arm(&mut s.slots[i].wal);
    // The group's configuration before any config entry: its first
    // `voter_count` replicas.
    wal::set_membership(
        &mut s.slots[i].wal,
        0,
        wire::Membership::initial(s.slots[i].voter_count),
    );
    // After `arm`: the volatile variant has no durable records to seal.
    s.slots[i].snapshot.seal_suite = if wal::sealed(&s.slots[i].wal) {
        s.slots[i].wal.seal.suite
    } else {
        0
    };
    s.slots[i].snapshot.seal_cluster = s.slots[i].wal.seal.cluster;
    s.slots[i].snapshot.self_id = s.slots[i].self_id;
}

/// A mark over everything a step moves when it gets something done, in
/// every hosted group, and whose turns the app's ports are.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut h = app_ports::mark(&s.app);
    let mut mix = |v: u64| h = (h ^ v).wrapping_mul(0x0100_0000_01B3);
    for slot in &s.slots[..s.active_slots as usize] {
        mix(wal::wal_wake::mark(&slot.wal));
        mix(snapshot::mark(&slot.snapshot));
    }
    h
}

/// Arm the next step: at once after a step that moved `progress_mark` from
/// `before`, so a pass that hit its bound, or handed one component's work
/// to another, is carried on; otherwise at the earliest of every group's
/// timers (the WAL's, the snapshot component's, key rotation), the app
/// ports' export block, and the telemetry round.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn arm(s: &ModuleState, sys: &SyscallTable, now: u64, before: u64) {
    let mut w = wake::Wake::new(now);
    w.again_if(progress_mark(s) != before);
    for slot in &s.slots[..s.active_slots as usize] {
        for due in [
            wal::wal_wake::next_due(&slot.wal, now),
            snapshot::next_due(&slot.snapshot, now),
            Some(keys::next_due(&slot.keys)),
        ]
        .into_iter()
        .flatten()
        {
            w.at(due);
        }
    }
    if let Some(at) = app_ports::next_due(&s.app) {
        w.ahead(at);
    }
    if let Some(at) = s.ring.due_at(sys) {
        w.at(at);
    }
    w.arm(sys);
}

/// Every hosted log has nothing it wrote left undecided (`wal::drained`).
fn all_drained(s: &ModuleState) -> bool {
    s.slots[..s.active_slots as usize]
        .iter()
        .all(|slot| wal::drained(&slot.wal))
}

/// The graph is stopping. Each hosted log stops taking entries and
/// finishes what it has in flight: the staged batch written and fsynced
/// and its entries acknowledged, any truncation, rotation or floor-sidecar
/// persist completed. Entries still in the channel stay unacknowledged, so
/// a restart replays a clean tail whose high-water is the last
/// acknowledged index. Answers 1 when nothing is in flight, else 0, and the
/// step answers `Done` once it is. Snapshot work is not waited for: a
/// stream cut short leaves the published pointer on the previous root.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_drain"]
pub extern "C" fn module_drain(state: *mut u8) -> i32 {
    if state.is_null() {
        return abi::answer::INVALID;
    }
    // SAFETY: as `module_step`.
    let s = unsafe { &mut *(state as *mut ModuleState) };
    s.draining = true;
    for slot in s.slots[..s.active_slots as usize].iter_mut() {
        wal::begin_drain(&mut slot.wal);
    }
    i32::from(all_drained(s))
}

/// One step of the store marker check, logging each verdict once and the
/// answer holding it once.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn store_gate_step(s: &mut ModuleState, sys: &SyscallTable) -> store_marker::Verdict {
    use store_marker::{Refusal, Verdict};
    let was = s.store_gate.verdict();
    let v = if was == Verdict::Pending {
        s.store_gate.step(&fs_seam::SysFs(sys))
    } else {
        was
    };
    if v == was && (v != Verdict::Pending || s.store_gate.held == 0 || s.store_logged) {
        return v;
    }
    s.store_logged = v == Verdict::Pending;
    match v {
        Verdict::Ready if s.store_gate.created => {
            dev_log(sys, 3, b"[store] marker written".as_ptr(), 22);
        }
        Verdict::Ready => {}
        Verdict::Refused(Refusal::Foreign(id)) => {
            let mut m = *b"[store] REFUSED: another build wrote this store, format id=00000";
            let mut v = id;
            for d in (0..5).rev() {
                m[59 + d] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            dev_log(sys, 1, m.as_ptr(), m.len());
        }
        Verdict::Refused(Refusal::Damaged) => {
            let m = b"[store] REFUSED: the store marker is damaged; remove it to recreate it";
            dev_log(sys, 1, m.as_ptr(), m.len());
        }
        Verdict::Pending => {
            let mut m = [0u8; 48];
            let tag = b"[store] marker check held rc=";
            let n = log_fmt::log_field_i32(&mut m, 0, tag, s.store_gate.held);
            dev_log(sys, 2, m.as_ptr(), n);
        }
    }
    v
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;
        let now = dev_millis(sys);
        let before = progress_mark(s);

        // Dispatch table — see the module header for the ordering
        // contract.
        // INTAKE DEMUX. Read each shared partitioned channel once and
        // route every frame to the slot its envelope names. Without
        // this, one slot's destructive read consumes — and discards —
        // frames addressed to its siblings, which is exactly how a
        // second group ends up with an empty WAL while its raft happily
        // elects a leader.
        intake_demux(s, sys);

        // Runtime group activation. Ordered BEFORE the per-slot
        // dispatch so a group activated this step is durable from its
        // very first step — a consensus slot that starts replicating
        // before its durability slot exists has nowhere to persist.
        drain_slot_activate(s, sys);

        // The store marker decides before any slot touches the store: a
        // store another build wrote is refused, never read as empty.
        if s.store_gated {
            match store_gate_step(s, sys) {
                store_marker::Verdict::Ready => {}
                store_marker::Verdict::Pending => return StepReturn::Burst,
                store_marker::Verdict::Refused(_) => return StepReturn::Continue,
            }
        }

        // Per-slot dispatch. Each hosted group runs the SAME component
        // sequence in the SAME order it ran as a standalone instance;
        // the loop interleaves groups without reordering any group's
        // own steps. `wal_rc` / `cold_fs` accumulate across groups —
        // one group's cold FS touch is a Burst for the whole engine,
        // which is the honest answer: the step really did that work.
        let mut wal_rc = StepReturn::Continue;
        let mut cold_fs = false;
        // What the application sent, and whose turn its ports are.
        {
            let (slots, active) = (&mut s.slots, s.active_slots as usize);
            if app_ports::step(&mut s.app, sys, now, &mut slots[..active], &mut s.demux_buf) {
                cold_fs = true;
            }
        }
        let k = s.active_slots as usize;
        let first = s.first_slot as usize % k;
        s.first_slot = ((first + 1) % k) as u8;
        for n in 0..k {
            let i = (first + n) % k;
            let t0 = dev_micros(sys);
            let epoch = keys::step(&mut s.slots[i].keys, sys, now);
            s.comp_step[0].record(dev_micros(sys).wrapping_sub(t0));
            s.slots[i].wal.dek_epoch = epoch;
            if wal::sealed(&s.slots[i].wal) {
                // Sealed, an epoch is a key: the timer asks the wal for a
                // new one (created and durably recorded at the next
                // segment boundary), and snapshots seal under whichever
                // epoch the wal has actually established.
                if epoch != s.slots[i].timer_epoch {
                    s.slots[i].timer_epoch = epoch;
                    wal::request_key_rotation(&mut s.slots[i].wal);
                }
                s.slots[i].snapshot.dek_epoch = wal::key_epoch(&s.slots[i].wal);
                s.slots[i].wal.seal.snapshot_epoch = snapshot::sealed_epoch(&s.slots[i].snapshot);
            } else {
                s.slots[i].snapshot.dek_epoch = epoch;
            }

            // Boot restore FIRST: the persisted local snapshot's app body
            // must reach the state machine before the wal replays its
            // (possibly compacted) tail on top of it. Holding `wal::step`
            // holds the whole replay → raft-resume handoff, so nothing is
            // applied out of order and proposal intake stays closed. A
            // running restore is Burst — its cold FS_OPEN is the same
            // tens-of-ms first touch the wal replay path is forgiven for.
            let t0 = dev_micros(sys);
            let restored = snapshot::boot_restore(&mut s.slots[i].snapshot, sys);
            // A restored snapshot's configuration is the base the wal
            // replays on top of (the log below it may be gone).
            if let Some((index, m)) = s.slots[i].snapshot.wal_membership.take() {
                wal::set_membership(&mut s.slots[i].wal, index, m);
            }
            let slot_wal_rc = if restored {
                wal::step(&mut s.slots[i].wal, sys)
            } else {
                StepReturn::Burst
            };
            s.comp_step[1].record(dev_micros(sys).wrapping_sub(t0));

            // Drain the wal's seam latches (monotone latest-wins).
            #[cfg(not(feature = "volatile"))]
            {
                let t0 = dev_micros(sys);
                // Quorum configuration first, so a quorum recomputed this
                // step is tallied against the configuration that arrived
                // with (or before) the acks driving it. Its learners count
                // toward no quorum, here as in commit.
                if let Some(c) = s.slots[i].wal.quorum_out.take() {
                    if !ledger::on_quorum_config(&mut s.slots[i].ledger, &c) {
                        let m =
                            b"[dur] quorum config refused: initial voters differ from voter_count";
                        dev_log(sys, 1, m.as_ptr(), m.len());
                    }
                }
                if let Some(keep) = s.slots[i].wal.ledger_cut.take() {
                    ledger::on_truncate(&mut s.slots[i].ledger, keep);
                }
                let local_advanced = if s.slots[i].wal.ledger_dirty {
                    s.slots[i].wal.ledger_dirty = false;
                    let (term, index) = s.slots[i].wal.ledger_ack;
                    ledger::on_ack(&mut s.slots[i].ledger, term, index, s.slots[i].self_id)
                } else {
                    false
                };
                ledger::step(&mut s.slots[i].ledger, sys, local_advanced);
                s.comp_step[2].record(dev_micros(sys).wrapping_sub(t0));
            }
            // The volatile variant has no ledger: its quorum configuration
            // is consumed and dropped.
            #[cfg(feature = "volatile")]
            {
                let _ = s.slots[i].wal.quorum_out.take();
                let _ = s.slots[i].wal.ledger_cut.take();
            }

            // The configuration as the log has it, for the snapshot a
            // trigger or a capture takes.
            if s.slots[i].wal.cfg_dirty {
                s.slots[i].wal.cfg_dirty = false;
                s.slots[i].snapshot.cfg = s.slots[i].wal.cfg;
            }
            if s.slots[i].wal.snap_trigger_dirty {
                s.slots[i].wal.snap_trigger_dirty = false;
                let (term, index) = s.slots[i].wal.snap_trigger;
                if snapshot::on_trigger(&mut s.slots[i].snapshot, sys, term, index) {
                    cold_fs = true;
                }
            }
            let t0 = dev_micros(sys);
            // 4b. Deliver the wal high-water: the capture point for a
            //     demand-triggered snapshot (an install request arriving
            //     before any snapshot exists — see snapshot::step 2b).
            let (hw_term, hw_index) = wal::high_water(&s.slots[i].wal);
            snapshot::on_wal_high_water(&mut s.slots[i].snapshot, hw_term, hw_index);
            if snapshot::step(&mut s.slots[i].snapshot, sys) {
                cold_fs = true;
            }
            // Seam → wal: a peer's portable transfer replays the log from
            // its copy's position; nothing after it is retired meanwhile.
            s.slots[i].wal.xfer_floor = snapshot::xfer_floor(&s.slots[i].snapshot, now);
            // 4c. A lagging follower's install whose manifest ran ahead of
            //     the leader's commit ships at the commit index, with the
            //     term the wal holds there: the follower adopts what it
            //     installs as committed.
            {
                let slot = &mut s.slots[i];
                let (snap, wal) = (&mut slot.snapshot, &slot.wal);
                snapshot::resolve_install(snap, sys, |index| wal::term_at(wal, index));
            }
            // Return seam: an accepted peer install fast-forwards the wal's
            // append contract past the subsumed prefix (next step's appends
            // at `last_idx + 1` must be contiguous, not a continuity fault).
            if s.slots[i].snapshot.wal_fast_forward_dirty {
                s.slots[i].snapshot.wal_fast_forward_dirty = false;
                let (ff_term, ff_index, ff_membership) = s.slots[i].snapshot.wal_fast_forward;
                wal::on_snapshot_installed(&mut s.slots[i].wal, ff_term, ff_index, ff_membership);
            }
            // 4d. Disk-full recovery: reserve, release, snapshot, compact,
            //     re-reserve, resume.
            if !wal::VOLATILE {
                space_step(&mut s.slots[i], sys, now);
            }
            s.comp_step[3].record(dev_micros(sys).wrapping_sub(t0));

            if slot_wal_rc == StepReturn::Burst {
                wal_rc = StepReturn::Burst;
            }
        }

        if let Some(report) = s.ring.due(sys, now, s.active_slots as usize) {
            report_ring(s, sys, &report);
            wal::next_refetch_interval(&mut s.slots[report.group].wal);
        }

        // A step that did synchronous disk work (WAL replay's FS_OPEN, a
        // snapshot persist, chunk ingest, boot restore) answers Burst: a cold
        // first-touch open or write on NVMe runs tens to >100 ms and would trip
        // the step guard, and Burst discards the step's elapsed instead of
        // checking it. Work per step is bounded, so this is headroom, not
        // unbounded I/O.
        if s.draining && all_drained(s) {
            dev_log(sys, 3, b"[durability] drained".as_ptr(), 20);
            return StepReturn::Done;
        }
        if wal_rc == StepReturn::Burst || cold_fs {
            StepReturn::Burst
        } else {
            arm(s, sys, now, before);
            wal_rc
        }
    }
}
