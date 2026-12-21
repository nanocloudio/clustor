//! Consensus — Raft leader election, log replication, quorum commit
//! and ordered apply.
//!
//! One graph module composed of four components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`raft`]       — the Raft state machine: elections (with
//!     pre-vote), proposal intake, follower log matching + §5.3
//!     conflict repair, admin/config apply, two-slot CRC metadata
//!     persistence (`RAFT<pppp>.M<slot>` / `raft/meta<slot>`).
//!   - [`replicator`] — AppendEntries pipelining to followers, ack
//!     processing, WAL read-back catch-up, snapshot chunk transfer.
//!   - [`commit`]     — quorum match/durability fusion → the commit
//!     horizon.
//!   - [`apply`]      — ordered, deduplicated delivery of committed
//!     entries plus the linearizable-read queue.
//!
//! ## Dispatch table
//!
//! Components step in a fixed order; intra-step delivery order is
//! owned HERE and nowhere else (per-component step bounds are
//! documented in each subtree):
//!
//!   1. cp demux     — the `cp_state` fan-in carries both admission
//!      signals: MSG_CACHE_STATE → `commit::on_cache_state`,
//!      MSG_FALLBACK_SIGNAL → `raft::on_fallback`. ≤8/step.
//!   2. `raft`       — consumes apply's probe-request queue (E7) and
//!      committed-admin ring (E9) filled LAST step (preserving the
//!      channel edges' next-step timing), plus the commit-horizon
//!      latch (E4) raised last step.
//!      2b. leader hint — E11: raft's role delivered to the replicator,
//!      which may only ship AppendEntries while this node leads.
//!   3. voter latch  — E10 delivered to commit + replicator in the
//!      same step raft applies a config change.
//!   4. `replicator` — drains raft's AE outbox ring (E1) at its
//!      declared ≤4/step bound, gated on `net_out`.
//!   5. reply demux  — the `entry_reply` fan-in serves both WAL
//!      read-back consumers, split on request-id bit 31: set →
//!      `apply::on_entry_reply` (gap refetch), clear →
//!      `replicator::on_wal_reply` (catch-up AE synthesis). ≤16/step.
//!   6. match drain  — E2 coalesced per-replica max → `commit::on_match`.
//!      6b. relaxed self-match — in `durability_mode: relaxed` there is
//!      no durability-proof source to advance commit's self slot, so
//!      raft's log tip is delivered to `commit::on_match` for it
//!      (same read-then-deliver shape as the E11 leader hint). O(1).
//!   7. `commit`     — quorum recompute; raises the horizon latches.
//!   8. latch drain  — E4 → raft's `commit_in` (consumed NEXT step,
//!      one-tick feedback); E3/E6 horizons + the E6 RESET are
//!      handed to apply.
//!   9. `apply`      — consumes the RESET first, then raft's body
//!      ring (E5, ≤16/step), then the horizons, then the read path
//!      (probe replies E8 from raft's queue).
//!
//!
//! After the groups have stepped, every 50 ms, the engine reports the lag
//! of the groups it leads on `lag_signal` (`emit_lag_signal`).
//!
//! Step effects are reported per component at their emitting sites;
//! the module step itself always returns 0.
//!
//! The dispatch table brackets every `component::step` call with
//! `dev_micros` reads and publishes a per-component step-time
//! histogram each second under the component's source id
//! (`step_accounting`, §8 rule 8).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/collections.rs"]
pub mod collections;
#[path = "../../common/lag_shape.rs"]
pub mod lag_shape;
#[path = "../../common/log_fmt.rs"]
pub mod log_fmt;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/step_accounting.rs"]
pub mod step_accounting;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;
// The fs contract's syscall seam: the only place an fs opcode meets a
// raw pointer (`module-disciplines.md` §3). Public at the root like the
// other shared files, so the contract methods raft's meta store does not
// call are part of the surface, not dead code.
#[path = "../../common/fs_seam.rs"]
pub mod fs_seam;

mod apply;
mod commit;
#[path = "../../common/frame_inbox.rs"]
pub mod inbox;
mod raft;
mod replicator;
mod seam;
mod slot_route;
// The non-blocking fs call helpers, the `meta_dir` param's validated
// directory (shared with durability's `wal_dir`), the store names under
// it and the store marker that guards it.
#[path = "../../common/fs_step.rs"]
pub mod fs_step;
#[path = "../../common/meta_slot.rs"]
pub mod meta_slot;
#[path = "../../common/store_dir.rs"]
pub mod store_dir;
#[path = "../../common/store_marker.rs"]
pub mod store_marker;
#[path = "../../common/store_names.rs"]
pub mod store_names;
#[path = "../../common/wake.rs"]
pub mod wake;

use slot_route::{Activation, Disposition, OnFull};
use wake::Wake;

use types::MAX_NODES;

fluxor_rt::define_params! {
    ModuleState;

    // Replica id of this node. Shared: raft (election identity),
    // commit (self-match for quorum), replicator (peer-slot exclusion).
    1, self_id, u8, 0
        => |s, d, len| { s.slots[0].self_id = p_u8(d, len, 0, 0); };

    // Shared: raft (initial voter set + majorities) and commit
    // (quorum median fallback).
    2, voter_count, u8, 1
        => |s, d, len| { s.slots[0].voter_count = p_u8(d, len, 0, 1); };

    3, election_timeout_ms, u16, 1000
        => |s, d, len| { s.slots[0].raft.election_timeout_ms = p_u16(d, len, 0, 1000); };

    4, heartbeat_interval_ms, u16, 150
        => |s, d, len| { s.slots[0].raft.heartbeat_interval_ms = p_u16(d, len, 0, 150); };

    // Group commit: pack up to N client proposals into ONE raft log entry =
    // ONE WAL fsync. Default 1 — one proposal per log index, which every
    // consumer handles. Raising it REQUIRES the committed-entry consumer to
    // split the entry body back into its N self-delimiting proposals — a
    // capability of the consumer, which the substrate cannot detect, so
    // the default stays at the value every consumer handles. Any config
    // whose responses route by unique wal_index must leave it at 1.
    // Maximum log lag, in entries, at which a learner may be promoted
    // to voter by ADMIN_OP_ADD_VOTER. Tight by default: the gate is
    // checked when the op arrives and the promotion applies a few
    // entries later, so a loose bound admits a voter that is still
    // materially behind.
    // Partition Raft Groups this engine hosts. Slot i takes
    // `partition_id = partition_id_param + i`. Clamped to 1..=K_MAX; a
    // graph asking for more gets the ceiling rather than a silent
    // misroute.
    // Relay UNTAGGED (fire-and-forget: MQTT QoS 0, Kafka acks=0) client
    // proposals from a follower to the leader. Default off: off, one
    // landing on a non-leader waits out the stall limit, unless the node
    // wins office first, and is dropped. Response-owed (tagged) proposals do not depend on this:
    // a follower always forwards them to the leader of its term and
    // answers each one — the assignment, or `MSG_PROPOSAL_REFUSED`.
    // Applies to every slot: with K>1 each group elects its own leader,
    // so a node is a follower for some groups and the leader for others
    // simultaneously.
    20, forward_proposals, u8, 0
        => |s, d, len| {
            // Slot 0 only: `clone_slot_from_zero` mirrors it into slots
            // 1..K after params are parsed, so writing every slot here
            // would be undone anyway.
            s.slots[0].raft.forward_proposals = p_u8(d, len, 0, 0) != 0;
        };

    19, partitions, u16, 1
        => |s, d, len| {
            let k = p_u16(d, len, 0, 1);
            s.active_slots = k.clamp(1, K_MAX as u16) as u8;
        };

    18, catchup_lag_max, u16, 64
        => |s, d, len| { s.slots[0].raft.catchup_lag_max = p_u16(d, len, 0, 64) as u64; };

    // Partition slot for multi-Raft graphs. Default 0 means "single
    // partition"; per-partition instances set this to their slot id and it
    // drives the persistent metadata path and names the
    // group in every component's readings. Shared across all four components.
    7, partition_id, u16, 0
        => |s, d, len| { s.slots[0].partition_id = p_u16(d, len, 0, 0); };

    // 1 = persist metadata to a root-level 8.3 file via FS_OPEN_CREATE
    // (bare-metal FAT32 has no mkdir). See raft's `meta_root_path` field.
    8, root_path, u8, 0
        => |s, d, len| { s.slots[0].raft.meta_root_path = p_u8(d, len, 0, 0); };

    // The directory the election-metadata slots live in (`root_path = 0`):
    // a path the FS provider resolves — absolute (a volume lent at an
    // absolute path), or relative to the working directory. Up to 128
    // bytes, no `..` component; its last component (and a partition's
    // `p<NNNN>` beneath it) is created at first persist, its parents must
    // exist. Empty: `raft`. Keep it on the same storage as durability's
    // `wal_dir`: a log that outlives the term and vote it was written
    // under lets a restarted replica vote twice in one term. A value
    // construction refuses (too long, a `..`, a NUL, `/` alone, or any
    // value beside `root_path = 1`) fails the module.
    23, meta_dir, str, 0
        => |s, d, len| {
            // SAFETY: the params TLV names `len` bytes at `d` (none when
            // `len` is 0, an empty value). An absent param runs no
            // handler: `raft::init` holds the default.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            s.slots[0].raft.meta_dir.set(raw, b"raft");
        };

    9, peer_count, u8, 0
        => |s, d, len| { s.slots[0].repl.peer_count = p_u8(d, len, 0, 0); };

    10, pipeline_depth, u8, 8
        => |s, d, len| { s.slots[0].repl.pipeline_depth = p_u8(d, len, 0, 8); };

    11, durability_mode, u8, 1, enum { strict=0, group_fsync=1, relaxed=2 }
        => |s, d, len| { s.slots[0].commit.durability_mode = p_u8(d, len, 0, 1); };

    // 0 = no metadata persistence: the declared volatile posture. No
    // load or saves; instead a boot vote hold-off (one election
    // timeout) plus a heard-term floor mitigate the restarted-node
    // double-vote hazard. Requires `durability_mode: relaxed` (any
    // other mode refuses the module) and pairs with the durability
    // module's `volatile` variant. Default 1 persists via
    // the FS contract (`root_path` selects the layout, `meta_dir` the
    // directory).
    12, persist_meta, u8, 1, enum { none=0, fs=1 }
        => |s, d, len| { s.slots[0].raft.persist_meta = p_u8(d, len, 0, 1); };

    // Name-publication posture for the election-metadata slots, mirroring
    // the durability module's param of the same name. Default 1 = strict:
    // a provider that cannot fence a name persists nothing, so vote grants
    // and election starts stay withheld rather than resting on a slot the
    // next boot may not find. 0 = auto: fence each slot's directory entry
    // through `fs::FSYNC_NAME` where the provider advertises
    // `caps::FSYNC_NAME`, and report the disposition in `raft_name_fence`
    // where it does not — an observation posture, not a durability one.
    13, name_fence, u8, 1
        => |s, d, len| { s.slots[0].raft.name_fence = p_u8(d, len, 0, 1); };

    // The multi-site group (docs/architecture/multi_site.md): each
    // replica id's site, four bits per id (id 0 lowest), and the fewest
    // distinct sites a quorum spans — for commit, elections (pre-vote and
    // vote) and ReadIndex alike. `durability` must take the same pair. A
    // voter set spanning fewer than `min_sites` sites could never commit,
    // so it is refused at construction, at a runtime activation and as a
    // voter change; one that cannot survive the
    // loss of one site whole boots and logs `[raft] sites: one site's
    // loss stops this group` (a deliberate RPO-zero posture across two
    // sites). Defaults: one site, a plain majority.
    21, site_map, u32, 0
        => |s, d, len| { s.site_map = p_u32(d, len, 0, 0); };
    22, min_sites, u8, 1
        => |s, d, len| { s.min_sites = p_u8(d, len, 0, 1); };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    24, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

/// Compile-time ceiling on the Partition Raft Groups one `consensus`
/// instance hosts.
///
/// Hosting K groups inside one instance is what keeps the graph's shape
/// independent of K. An instance per partition would scale the edge
/// count with the partition count and reach the fluxor port budget at
/// four, which is also where `partition_router` caps the partitions one
/// router fronts (`MAX_LOCAL_PARTITIONS`) — the two ceilings are set to
/// the same number because they bound the same deployment.
///
/// How many of the `K_MAX` slots are live comes from the `partitions`
/// param, clamped to `1..=K_MAX` and held in `active_slots`; slot `i`
/// owns `partition_id_param + i`. Two mechanisms make more than one
/// slot safe, and both are per-group rather than per-channel:
///
/// - Inbound frames arrive on shared partitioned channels and are
///   demultiplexed by `partition_id` into the owning slot's inbox
///   (`demux_partitioned`), so no slot can consume a frame addressed to
///   a sibling.
/// - Step time is shared by the deficit round-robin in `slot_order`,
///   which serves slot 0 first as a reserved share and rotates the
///   remainder, so neither a control-plane group nor a busy data group
///   can starve the others.
///
/// Two measured constraints set the ceiling:
///
/// - **Step time**: whole-engine step cost rises 1.66us per
///   additional slot, so K=64 extrapolates to ~133us against a 500us
///   half-tick budget. The >=500us tail is FLAT in K — it is WAL fsync,
///   not slot work — so the thing most likely to overrun the tick does
///   not scale with K at all.
/// - **Arena**: each slot costs ~342 KiB of module state (measured
///   31,415,168 -> 32,785,536 bytes going from K=4 to K=8). K=64 puts
///   the graph at ~52 MiB of the 96 MiB state arena.
///
/// Slot state is allocated at K_MAX regardless of `active_slots`, so
/// this is paid unconditionally, which is what makes the arena the
/// binding figure rather than step time.
///
/// NOT bounded by fluxor's 16-ports-per-direction cap: the engine takes
/// ONE partitioned input and demuxes on the envelope, so a graph wires
/// `partition_router.proposals_p0` alone whatever K is.
const K_MAX: usize = 64;

/// One Partition Raft Group's complete state.
///
/// Everything here is per-group and MUST NOT be shared between slots:
/// each group has its own term, log, commit horizon and leader. The
/// only state outside this struct is the engine's shared plumbing —
/// channel handles, demux scratch, telemetry — which carries no
/// group-specific meaning.
#[repr(C)]
struct PrgSlot {
    /// Replica id of this node WITHIN this group. Per-group by design:
    /// the same physical node may hold different replica ids in
    /// different groups.
    self_id: u8,
    voter_count: u8,
    partition_id: u16,

    /// How long untagged proposals have waited on this group
    /// (`drop_stalled_untagged`), and how long it has held the tagged
    /// proposal channel (`demux_partitioned`).
    holds: [slot_route::HoldClock; 2],

    raft: raft::Raft,
    repl: replicator::Repl,
    commit: commit::Commit,
    apply: apply::Apply,
}

/// Where each component's readings start in the manifest's `metrics` list
/// (`ring_metrics`).
mod ring_at {
    use super::{apply, commit, raft, replicator};

    pub const RAFT: usize = 0;
    pub const REPL: usize = RAFT + raft::METRICS;
    pub const FOLLOWER_LAG: usize = REPL + replicator::METRICS;
    pub const COMMIT: usize = FOLLOWER_LAG + 1;
    pub const DURABLE_INDEX: usize = COMMIT + commit::METRICS;
    pub const APPLY: usize = DURABLE_INDEX + 1;
    pub const COMMIT_LATENCY: usize = APPLY + apply::METRICS;
    pub const APPLY_BATCH: usize = COMMIT_LATENCY + 1;
    /// One per component, in `comp_step` order.
    pub const STEP: usize = APPLY_BATCH + 1;
}

/// Report one hosted group on the telemetry ring, and with the first the
/// step times of the components all groups share.
///
/// # Safety
/// `sys` must be the valid table the kernel gave this module.
unsafe fn report_ring(s: &ModuleState, sys: &SyscallTable, report: &ring_metrics::Report) {
    let slot = &s.slots[report.group];
    let pid = slot.partition_id;
    let dim = ring_metrics::group_dim(pid, K_MAX);
    report.run(sys, ring_at::RAFT, dim, &raft::metrics::samples(&slot.raft));
    report.run(sys, ring_at::REPL, dim, &replicator::samples(&slot.repl));
    for replica in 0..types::MAX_NODES {
        if let Some(lag) = replicator::follower_lag(&slot.repl, replica) {
            report.run(
                sys,
                ring_at::FOLLOWER_LAG,
                ring_metrics::replica_dim(pid, K_MAX, replica, types::MAX_NODES),
                &[ring_metrics::gauge("repl_follower_lag", lag as i64)],
            );
        }
    }
    report.run(sys, ring_at::COMMIT, dim, &commit::samples(&slot.commit));
    if let Some(durable) = commit::durable_sample(&slot.commit) {
        report.run(sys, ring_at::DURABLE_INDEX, dim, &[durable]);
    }
    report.run(sys, ring_at::APPLY, dim, &apply::samples(&slot.apply));
    report.hist16(
        sys,
        ring_at::COMMIT_LATENCY,
        dim,
        &slot.raft.commit_latency_buckets.map(u64::from),
    );
    report.hist16(
        sys,
        ring_at::APPLY_BATCH,
        dim,
        &slot.apply.apply_batch_buckets.map(u64::from),
    );
    if report.group == 0 {
        for (i, hist) in s.comp_step.iter().enumerate() {
            report.hist8(sys, ring_at::STEP + i, hist.counts());
        }
    }
}

/// Send one hosted group's `MSG_PARTITION_STATE`. A group is said again every
/// period, so a full channel costs one period and needs no retry.
///
/// # Safety
/// `sys` must be the valid table the kernel gave this module.
unsafe fn emit_partition_state(slot: &PrgSlot, sys: &SyscallTable, chan: i32) {
    let state = wire::state::PartitionState {
        caught_up: apply::caught_up(&slot.apply),
        applied_index: apply::applied_index(&slot.apply),
        durable_index: commit::durable_index(&slot.commit),
        lag: core::array::from_fn(|replica| replicator::follower_lag(&slot.repl, replica)),
        ..raft::metrics::partition_state(&slot.raft)
    };
    let mut buf = [0u8; wire::state::PARTITION_STATE_LEN];
    wire::state::encode_partition_state(&mut buf, &state);
    wire_channels::channel_write_msg(sys, chan, wire::MSG_PARTITION_STATE, &buf);
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,

    /// out[8] `lag_signal`: one frame for the whole engine.
    out_lag: i32,
    last_lag_ms: u64,
    /// The last signal named some lag, so the next period owes another.
    lag_shown: bool,

    /// out[3] `partition_state`: what `operations` answers from.
    out_partition_state: i32,
    state_clock: ring_metrics::RingClock,

    /// The store marker check every slot's metadata load waits on (when
    /// metadata persists). See `store_marker.rs`.
    store_gate: store_marker::Gate,
    store_gated: bool,
    /// The answer holding the gate has been logged.
    store_logged: bool,

    // Fan-in inputs demuxed by the dispatch table (two consumers each;
    // fluxor caps ports at 16 per direction, and these seams were
    // designed to demux by frame type / request-id namespace anyway).
    in_cp_state: i32,    // MSG_CACHE_STATE → commit, MSG_FALLBACK_SIGNAL → raft
    in_entry_reply: i32, // MSG_WAL_ENTRY_REPLY: id bit 31 set → apply, clear → replicator

    /// The multi-site map (`site_map`, `min_sites`), fanned into every
    /// slot's raft and commit.
    site_map: u32,
    min_sites: u8,

    /// The hosted groups. Shared plumbing lives outside; per-group state
    /// lives strictly inside a slot.
    slots: [PrgSlot; K_MAX],
    /// How many of `slots` this instance actually hosts, from the
    /// `partitions` param. Clamped to `1..=K_MAX`.
    active_slots: u8,
    /// The telemetry-ring round: one hosted group per step, its partition
    /// id the `fluxor.slot` dimension.
    ring: ring_metrics::RingClock,

    /// Frames whose envelope named a partition no slot hosts. Consumed
    /// and counted rather than left on the channel, where they would
    /// block every frame behind them.
    frames_misrouted: u32,
    /// The graph is stopping (`module_drain`): the step answers `Done`
    /// once every hosted group's metadata is settled.
    draining: bool,
    /// RPC frames dropped because their group's inbox was full. Raft's
    /// RPCs are all safe to lose — a heartbeat, a vote or an
    /// AppendEntries is retransmitted by the protocol itself — whereas
    /// holding one at the head of the SHARED channel stalls every other
    /// group's heartbeats behind it. At K=64 one group's backlog is
    /// enough to take every group on the node past its election timeout
    /// at once, and the resulting vote storm refills the inbox.
    rpc_dropped_full: u32,
    /// Frames taken off the shared rpc channel since the last accounting
    /// line, and when that line last went out. `[raft] eng rpc=N
    /// dropped=N misrouted=N …` once a second, so a link that goes quiet
    /// shows up at the engine's door, not only as a follower timeout.
    rpc_demuxed: u32,
    /// Proposal frames (partitioned, tagged, forwarded) routed to a slot
    /// inbox since the last `[raft] eng` line, and the times the
    /// proposal demux stopped at the channel head because the owning
    /// slot's inbox was full (`held=`): a steady `held` with a low
    /// `prop` is one group holding every other group's writes behind
    /// it.
    prop_demuxed: u32,
    prop_held: u32,
    /// How long untagged proposals have waited on the port that names no
    /// partition, whose frames any hosted group may take.
    direct_hold: slot_route::HoldClock,
    last_engine_log_ms: u64,

    /// Groups brought up at runtime by `MSG_SLOT_ACTIVATE`.
    slot_activations: u32,
    /// Activations refused for want of a free slot. Non-zero means
    /// placement believes this node hosts more groups than `K_MAX`
    /// allows — a capacity error, not a transient one.
    slot_activations_refused: u32,

    /// Deficit round-robin cursor over slots 1..active. Slot 0 is the
    /// reserved share and is never rotated out of first place.
    rr_offset: u8,

    /// Shared durability-proof input, drained once per step by the
    /// engine and routed to the slot the proof names.
    durable_chan: i32,

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [raft, replicator, commit, apply].
    comp_step: [step_accounting::CompStepHist; 4],

    /// Demux scratch: one inbound frame at a time.
    msg_buf: [u8; 4096],
}

/// Per-module heap arena, shared by every hosted group.
///
/// Backs `apply`'s pending entry bodies. Sizing it here rather than
/// inlining a body in each pending slot is what decouples the memory
/// cost from `slot_count * entry_cap * K_MAX`: the arena holds the
/// entries actually in flight, which is a small fraction of the worst
/// case, and one number covers all K groups instead of multiplying by
/// them.
///
/// 256 KiB holds 128 full 2 KiB entries at once — twice the per-group
/// slot table — while the previous inline layout cost 128 KiB per group
/// unconditionally. Exhaustion is not data loss: `store_pending` fails
/// closed, counts it, and the entry is re-requested from the WAL once
/// applied entries free space.
const ARENA_BYTES: u32 = 256 * 1024;

// `committed_entries` carries one `MSG_COMMITTED_ENTRY` per entry: the
// envelope, the partition/term/index head and an entry body. `applied`
// carries the acks and refusals, each well inside 64 bytes.
fluxor_rt::module_facts! {
    state: ModuleState,
    arena: ARENA_BYTES,
    records: [
        out 2 LOG_APPEND_MAX_RECORD =
            wire::PARTITIONED_HDR + wal_frame::ENTRY_PROLOGUE + wal_frame::MAX_ENTRY_BODY,
        out 3 PARTITION_STATE_MAX_RECORD =
            wire::ENVELOPE_HDR + wire::state::PARTITION_STATE_LEN,
        out 6 ADMIN_APPLIED_MAX_RECORD = wire::ENVELOPE_HDR + 5,
        out 12 COMMITTED_ENTRIES_MAX_RECORD =
            wire::ENVELOPE_HDR + wire::COMMITTED_ENTRY_HDR + wal_frame::MAX_ENTRY_BODY,
        out 13 APPLIED_MAX_RECORD = wire::ENVELOPE_HDR + wire::CLIENT_REJECT_INTERNAL_LEN,
        out 15 DURABLE_HORIZON_MAX_RECORD = wire::ENVELOPE_HDR + wire::DURABILITY_PROOF_LEN,
    ],
}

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
        s.active_slots = 1;
        s.ring = ring_metrics::RingClock::new();
        s.state_clock = ring_metrics::RingClock::new();
        s.state_clock.interval_ms = wire::state::PARTITION_STATE_PERIOD_MS;
        s.slot_activations = 0;
        s.slot_activations_refused = 0;
        s.rr_offset = 0;
        s.frames_misrouted = 0;
        s.draining = false;
        s.rpc_dropped_full = 0;
        s.rpc_demuxed = 0;
        s.prop_demuxed = 0;
        s.prop_held = 0;
        s.direct_hold = slot_route::HoldClock::default();
        s.last_engine_log_ms = 0;
        s.slots[0].self_id = 0;
        s.slots[0].voter_count = 1;
        s.slots[0].partition_id = 0;
        s.in_cp_state = -1;
        s.in_entry_reply = -1;
        for b in s.msg_buf.iter_mut() {
            *b = 0;
        }

        // EVERY slot, not just the hosted ones: `init` runs before the
        // params that say how many groups this instance hosts, and an
        // uninitialised slot is all-zeroes — which reads as channel
        // handle 0 (a real handle) rather than -1 (unwired).
        for i in 0..K_MAX {
            raft::init(&mut s.slots[i].raft);
            replicator::init(&mut s.slots[i].repl);
            commit::init(&mut s.slots[i].commit);
            apply::init(&mut s.slots[i].apply);
        }

        // Port handles. Indices follow the manifest declaration order
        // (fluxor caps ports at 16 per direction).
        s.slots[0].raft.in_rpc = in_chan; // in[0] rpc
        s.slots[0].raft.in_proposals = dev_channel_port(sys, 0, 1);
        s.slots[0].raft.in_admin = dev_channel_port(sys, 0, 2);
        s.slots[0].raft.in_proposals_tagged = dev_channel_port(sys, 0, 3);
        s.slots[0].raft.in_proposals_partitioned = dev_channel_port(sys, 0, 4);
        s.slots[0].raft.in_proposals_partitioned_tagged = dev_channel_port(sys, 0, 5);
        s.slots[0].raft.in_snapshot_installed = dev_channel_port(sys, 0, 6);
        s.slots[0].raft.in_wal_flushed = dev_channel_port(sys, 0, 7);
        s.slots[0].raft.in_wal_replay_complete = dev_channel_port(sys, 0, 8);
        s.slots[0].repl.in_ack = dev_channel_port(sys, 0, 9);
        s.slots[0].repl.in_snapshot_rx = dev_channel_port(sys, 0, 10);
        // The ENGINE owns this channel, not slot 0. K slots share one
        // handle and `commit::drain_durability` filtered by
        // `partition_id != self` with a `continue` — which CONSUMES the
        // frame. Whichever slot stepped first therefore ate every other
        // partition's durability proofs, so their `durable_index` stayed
        // 0, the commit gate `min(quorum_match, durable_index)` pinned at
        // 0, and their entries appended and replicated but NEVER
        // committed. Symptom: `[commit] hb commit=0 m=40 d=0` on the
        // partitions that lost the race, and exactly one partition
        // serving traffic at K>1.
        s.durable_chan = dev_channel_port(sys, 0, 11);
        s.in_cp_state = dev_channel_port(sys, 0, 12); // demuxed: commit + raft
        s.slots[0].apply.in_read_permits = dev_channel_port(sys, 0, 13);
        s.slots[0].apply.in_reads = dev_channel_port(sys, 0, 14);
        s.in_entry_reply = dev_channel_port(sys, 0, 15); // demuxed: apply + replicator
        s.slots[0].raft.out_rpc = out_chan; // out[0] rpc_out
        s.slots[0].repl.out_net = dev_channel_port(sys, 1, 1);
        s.slots[0].raft.out_log = dev_channel_port(sys, 1, 2);
        s.out_partition_state = dev_channel_port(sys, 1, 3);
        s.slots[0].raft.out_proposal_assigned = dev_channel_port(sys, 1, 4);
        s.slots[0].raft.out_leader_state = dev_channel_port(sys, 1, 5);
        s.slots[0].raft.out_membership_state = s.slots[0].raft.out_leader_state;
        s.slots[0].raft.out_admin_applied = dev_channel_port(sys, 1, 6);
        s.slots[0].raft.out_wal_compact = dev_channel_port(sys, 1, 7);
        // Same port: the retention floor is multiplexed onto
        // `log_maintenance` by message type (MSG_COMPACTION_FLOOR), which
        // freed the slot `durable_horizon` now occupies.
        s.slots[0].commit.out_retention_floor = dev_channel_port(sys, 1, 7);
        s.out_lag = dev_channel_port(sys, 1, 8);
        s.last_lag_ms = 0;
        s.lag_shown = false;
        s.slots[0].repl.out_snapshot_import = dev_channel_port(sys, 1, 9);
        s.slots[0].repl.out_snapshot_request = dev_channel_port(sys, 1, 10);
        s.slots[0].repl.out_cross_durability_ack = dev_channel_port(sys, 1, 11);
        s.slots[0].apply.out_committed_entries = dev_channel_port(sys, 1, 12);
        s.slots[0].raft.feeds_app = s.slots[0].apply.out_committed_entries >= 0;
        s.slots[0].apply.out_applied = dev_channel_port(sys, 1, 13);
        s.slots[0].apply.out_entry_request = dev_channel_port(sys, 1, 14);
        s.slots[0].raft.out_durable_horizon = dev_channel_port(sys, 1, 15);
        // The replicator's WAL read-back requests share apply's
        // `entry_request` handle — one fan-in port at durability; the
        // bit-31 request-id namespace keeps their ids disjoint.
        s.slots[0].repl.out_wal_request = s.slots[0].apply.out_entry_request;

        s.comp_step = [step_accounting::CompStepHist::new(); 4];

        s.site_map = 0;
        s.min_sites = 1;
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        // `meta_dir` is validated here, once: a value that would place the
        // election metadata somewhere other than what it names refuses the
        // module.
        {
            let d = &s.slots[0].raft.meta_dir;
            if d.refused() || (d.explicit() && s.slots[0].raft.meta_root_path != 0) {
                let m = b"[raft] meta_dir refused (1..=128 bytes, no `..`, not with root_path=1)";
                dev_log(sys, 1, m.as_ptr(), m.len());
                return -22;
            }
        }
        if !types::meta_posture_ok(
            s.slots[0].raft.persist_meta,
            s.slots[0].commit.durability_mode,
        ) {
            let m = b"[raft] persist_meta=0 refused: requires durability_mode=relaxed";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        // The store marker, when metadata persists: before any slot reads
        // `meta_dir`.
        s.store_gated = false;
        s.store_logged = false;
        if s.slots[0].raft.persist_meta != 0 {
            let r = &s.slots[0].raft;
            let root = r.meta_root_path != 0;
            let mut p = [0u8; store_marker::MARKER_PATH_MAX];
            let n = store_names::encode(
                0,
                store_names::Record::MetaStoreMarker,
                root,
                &r.meta_dir,
                &mut p,
            );
            let dir_len = if root { 0 } else { r.meta_dir.get().len() };
            s.store_gate = store_marker::Gate::new(&p[..n], dir_len);
            s.store_gated = true;
        }
        // A declared multi-site group: refused if no quorum can ever form
        // across its voters' sites, reported if one site's loss stops it.
        let sites = types::SiteMap::new(s.site_map, s.min_sites);
        if !sites.is_flat() {
            let mut voters = types::NodeSet::empty();
            for id in 0..s.slots[0].voter_count.min(MAX_NODES as u8) {
                voters.insert(id);
            }
            match sites.check(voters) {
                Ok(()) => {}
                Err(types::SiteFault::TooFewSites { .. }) => {
                    let m = b"[raft] sites: the voters span fewer sites than min_sites";
                    dev_log(sys, 1, m.as_ptr(), m.len());
                    return -22;
                }
                Err(types::SiteFault::LossOf { .. }) => {
                    let m = b"[raft] sites: one site's loss stops this group";
                    dev_log(sys, 2, m.as_ptr(), m.len());
                }
            }
        }
        // Slot 1..K-1 mirror slot 0's channel handles — every hosted
        // group shares this instance's ports, which is the entire point:
        // the graph's edge count stops scaling with the group count.
        // They differ only in identity, and each takes
        // `partition_id = base + i` so its WAL (`wal/pNNNN/`) and raft
        // metadata land in their own per-partition paths.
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
            let mut dbg = *b"[raft] slots=X";
            dbg[13] = b'0' + s.active_slots.min(9);
            dev_log(sys, 3, dbg.as_ptr(), 14);
        }
        // Post-param boot logic (each component emits its own init log).
        for i in 0..s.active_slots as usize {
            s.slots[i].raft.store_gate = if s.store_gated {
                raft::STORE_PENDING
            } else {
                raft::STORE_READY
            };
            raft::arm(&mut s.slots[i].raft, sys);
            s.slots[i].raft.snapshot_port_wired = s.slots[i].repl.out_snapshot_request >= 0;
            // A peer that missed three heartbeats is not asked an install.
            s.slots[i].repl.peer_silent_ms =
                u64::from(s.slots[i].raft.heartbeat_interval_ms.max(1)) * 3;
            replicator::arm(&mut s.slots[i].repl, sys);
            commit::arm(&mut s.slots[i].commit, sys);
            apply::arm(&mut s.slots[i].apply, sys);
        }
        0
    }
}

/// Slot index for the `pass`-th step of a deficit round-robin that
/// always serves slot 0 first, then rotates the rest by `offset`.
///
/// Slot 0's reserved share is what keeps a control-plane group from being
/// starved by data-plane load; the rotation over the remainder is what keeps
/// any one data group from starving its siblings.
fn slot_order(offset: u8, active: usize, pass: usize) -> usize {
    if pass == 0 || active <= 1 {
        return 0;
    }
    // `active - 1` slots rotate among passes 1..active.
    let n = active - 1;
    1 + ((pass - 1 + offset as usize) % n)
}

/// Index of the slot hosting `partition_id`, if any.
/// Give slot `idx` slot 0's plumbing and the identity of one group.
///
/// Every hosted group shares this instance's ports — that is the whole
/// point of the multi-group engine: the graph's edge count stops
/// scaling with the group count. Slots differ only in identity, and
/// each takes its own `partition_id` so its WAL (`wal/pNNNN/`) and raft
/// metadata land in per-partition paths.
///
/// Used both at construction and by runtime activation, so the set of
/// handles a hosted slot receives has exactly ONE definition. A slot
/// activated at runtime that silently missed a handle the constructor
/// copies would be a group that looks live and cannot replicate.
///
/// `idx` must be non-zero: slot 0 is the template.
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
    dst.raft.in_rpc = src.raft.in_rpc;
    dst.raft.in_proposals = src.raft.in_proposals;
    dst.raft.in_admin = src.raft.in_admin;
    dst.raft.in_proposals_tagged = src.raft.in_proposals_tagged;
    dst.raft.in_proposals_partitioned = src.raft.in_proposals_partitioned;
    dst.raft.in_proposals_partitioned_tagged = src.raft.in_proposals_partitioned_tagged;
    dst.raft.in_snapshot_installed = src.raft.in_snapshot_installed;
    dst.raft.in_wal_flushed = src.raft.in_wal_flushed;
    dst.raft.in_wal_replay_complete = src.raft.in_wal_replay_complete;
    dst.repl.in_ack = src.repl.in_ack;
    dst.repl.in_snapshot_rx = src.repl.in_snapshot_rx;
    dst.commit.in_durable = src.commit.in_durable;
    dst.apply.in_read_permits = src.apply.in_read_permits;
    dst.apply.in_reads = src.apply.in_reads;

    dst.raft.out_rpc = src.raft.out_rpc;
    dst.repl.out_net = src.repl.out_net;
    dst.raft.out_log = src.raft.out_log;
    dst.raft.out_proposal_assigned = src.raft.out_proposal_assigned;
    // Leader hints stay on slot 0 ONLY.
    //
    // `MSG_LEADER_HINT` carries `[leader_id][term]` and no partition, so
    // K groups sharing this channel make the value ambiguous: a
    // freshly-activated group announcing "leader unknown" during its
    // first election overwrites the hint for the group its consumers
    // actually care about. Measured: activating a second group flipped
    // `control_plane`'s view to 0xFF, and its "only the leader accepts
    // migration commands" gate then refused every command — which is
    // what made runtime slot activation look like it broke the engine.
    //
    // Both consumers (the gateway's NOT_LEADER answer and the
    // controller-ownership gate) ask about CLUSTER control-plane
    // leadership, which is group 0's. Per-shard leadership is a
    // different question that would need the hint partition-tagged and
    // per-group consumers; nothing asks it today, so restricting
    // emission makes the existing single-value semantics correct by
    // construction instead of ambiguous.
    dst.raft.out_leader_state = -1;
    // `MSG_MEMBERSHIP_STATE` names its partition, so every group sends one.
    dst.raft.out_membership_state = src.raft.out_membership_state;
    dst.raft.out_admin_applied = src.raft.out_admin_applied;
    dst.raft.out_wal_compact = src.raft.out_wal_compact;
    dst.repl.out_snapshot_import = src.repl.out_snapshot_import;
    dst.repl.out_snapshot_request = src.repl.out_snapshot_request;
    dst.repl.out_cross_durability_ack = src.repl.out_cross_durability_ack;
    dst.commit.out_retention_floor = src.commit.out_retention_floor;
    dst.raft.out_durable_horizon = src.raft.out_durable_horizon;
    // BEHAVIOUR, not a channel — but it belongs here for the same reason:
    // this clone runs AFTER `parse_tlv`, so anything a param sets on
    // slots 1..K is overwritten from slot 0 immediately afterwards.
    // Without this line `forward_proposals` was live on slot 0 only, and
    // at K>1 every partition whose leader sat elsewhere silently dropped
    // its client proposals — measured as 11/60 delivered at K=4 against
    // 60/60 at K=1.
    dst.raft.forward_proposals = src.raft.forward_proposals;
    dst.apply.out_committed_entries = src.apply.out_committed_entries;
    dst.raft.feeds_app = src.raft.feeds_app;
    dst.apply.out_applied = src.apply.out_applied;
    dst.apply.out_entry_request = src.apply.out_entry_request;
    dst.repl.out_wal_request = src.apply.out_entry_request;

    dst.raft.election_timeout_ms = src.raft.election_timeout_ms;
    dst.raft.heartbeat_interval_ms = src.raft.heartbeat_interval_ms;
    dst.raft.catchup_lag_max = src.raft.catchup_lag_max;
    dst.raft.persist_meta = src.raft.persist_meta;
    dst.raft.meta_root_path = src.raft.meta_root_path;
    dst.raft.meta_dir = src.raft.meta_dir;
    dst.raft.name_fence = src.raft.name_fence;
    dst.repl.peer_count = src.repl.peer_count;
    dst.repl.pipeline_depth = src.repl.pipeline_depth;
    dst.commit.durability_mode = src.commit.durability_mode;

    dst.self_id = self_id;
    dst.voter_count = voter_count;
    dst.partition_id = partition_id;
}

/// Fan a slot's identity into its components.
fn fan_slot_identity(s: &mut ModuleState, i: usize) {
    let sl = &mut s.slots[i];
    sl.raft.self_id = sl.self_id;
    sl.repl.self_id = sl.self_id;
    sl.commit.self_id = sl.self_id;
    sl.raft.voter_count = sl.voter_count;
    let sites = types::SiteMap::new(s.site_map, s.min_sites);
    let sl = &mut s.slots[i];
    sl.raft.durability_mode = sl.commit.durability_mode;
    sl.raft.sites = sites;
    sl.commit.sites = sites;
    sl.raft.partition_id = sl.partition_id;
    sl.repl.partition_id = sl.partition_id;
    sl.commit.partition_id = sl.partition_id;
    sl.apply.partition_id = sl.partition_id;
}

/// Bring up a new hosted group at runtime.
///
/// Idempotent: activating a partition this engine already hosts is a
/// no-op, so a re-delivered or replayed activation cannot clone a
/// second slot for the same group and split its state across two.
///
/// Refused when full. `K_MAX` is a compile-time array bound, so there
/// is no growth path at runtime; saying so through a counter is better
/// than quietly hosting fewer groups than placement believes.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn activate_slot(
    s: &mut ModuleState,
    sys: &SyscallTable,
    partition_id: u16,
    self_id: u8,
    voter_count: u8,
) {
    // Duplicate detection asks only the slots this engine runs: an
    // unhosted slot reads `partition_id == 0`, which is not a hosted
    // partition 0.
    let active = s.active_slots as usize;
    let idx = match slot_route::activation_for(&s.slots, active, partition_id, |sl| sl.partition_id)
    {
        Activation::AlreadyHosted(_) => return,
        Activation::Full => {
            s.slot_activations_refused = s.slot_activations_refused.wrapping_add(1);
            return;
        }
        Activation::Activate(idx) => idx,
    };
    // `voter_count == 0` means "inherit this engine's existing
    // membership": the control plane does not yet own per-group
    // membership, so it cannot state one. Taking the 0 literally gives
    // the new group NO computable quorum — it can never commit, so it
    // campaigns forever, and its election traffic starves the groups
    // that were working. That is a whole-engine outage caused by
    // provisioning one group, so the inheritance is not a convenience.
    let voter_count = if voter_count == 0 {
        s.slots[0].voter_count
    } else {
        voter_count
    };
    // A group whose voters span too few sites to form a quorum would
    // campaign forever for the same reason: refused, as at construction.
    let mut voters = types::NodeSet::empty();
    for id in 0..voter_count.min(MAX_NODES as u8) {
        voters.insert(id);
    }
    if !types::SiteMap::new(s.site_map, s.min_sites).can_commit(voters) {
        s.slot_activations_refused = s.slot_activations_refused.wrapping_add(1);
        let m = b"[raft] sites: activation spans fewer sites than min_sites";
        dev_log(sys, 2, m.as_ptr(), m.len());
        return;
    }

    // Components for every slot were initialised at construction — an
    // all-zero slot would read channel handle 0 as a real handle — so
    // activation is purely giving this one its plumbing and identity.
    clone_slot_from_zero(s, idx, partition_id, self_id, voter_count);
    fan_slot_identity(s, idx);
    let sl = &mut s.slots[idx];
    raft::arm(&mut sl.raft, sys);
    sl.raft.snapshot_port_wired = sl.repl.out_snapshot_request >= 0;
    replicator::arm(&mut sl.repl, sys);
    commit::arm(&mut sl.commit, sys);
    apply::arm(&mut sl.apply, sys);
    // Publish the slot LAST. The per-slot dispatch loop runs
    // `0..active_slots`, so bumping the count only after the slot is
    // fully wired means a step can never reach a half-built group.
    s.active_slots = s.active_slots.saturating_add(1);
    s.slot_activations = s.slot_activations.wrapping_add(1);
    let mut dbg = *b"[raft] slot+X";
    dbg[12] = b'0' + (partition_id as u8).min(9);
    dev_log(sys, 3, dbg.as_ptr(), 13);
}

/// The hosted slot for `partition_id`, or `None` when this engine does
/// not host it. Bounded by `active_slots` (see `slot_route`): the slots
/// past it are allocated but never stepped, and read as partition 0.
fn slot_for(s: &ModuleState, partition_id: u16) -> Option<usize> {
    slot_route::slot_for(&s.slots, s.active_slots as usize, partition_id, |sl| {
        sl.partition_id
    })
}

/// Forwarded proposals ride the rpc channel but are proposals, not RPCs.
fn is_forward_type(msg_type: u8) -> bool {
    msg_type == wire::MSG_PROPOSAL_FORWARD || msg_type == wire::MSG_PROPOSAL_FORWARD_TAGGED
}

/// The inbox a frame belongs in: forwards on the rpc channel (channel
/// index 0) go to the group's forward inbox, everything else to the
/// channel's own.
fn inbox_for(
    sl: &mut PrgSlot,
    chan_idx: usize,
    msg_type: u8,
    which: fn(&mut PrgSlot) -> &mut inbox::Inbox,
) -> &mut inbox::Inbox {
    if chan_idx == 0 && is_forward_type(msg_type) {
        &mut sl.raft.inbox_fwd
    } else {
        which(sl)
    }
}

/// A shared partitioned channel and where its frames go.
#[derive(Clone, Copy)]
struct Intake {
    chan: i32,
    /// Names the channel (0 rpc, 1 proposals, 2 tagged proposals, …) for its
    /// counters, its hold clock and the forward inbox.
    idx: usize,
    on_full: OnFull,
    inbox: fn(&mut PrgSlot) -> &mut inbox::Inbox,
}

/// Route one shared partitioned channel's frames into the owning slots'
/// inboxes.
///
/// Peek, place, discard: a frame leaves the channel only once it is
/// placed, dropped or found to have no owner. A frame whose owner is full
/// on a `Hold` channel stays at the channel head, so the producer feels
/// backpressure in delivery order and no frame is held off-channel.
///
/// Every group on the channel waits behind that frame, so a group may hold
/// one only so long (`slot_route::HoldClock`): past it a tagged proposal is
/// refused, an untagged one is dropped and counted, and the channel moves
/// on. The stall is logged, naming the group.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn demux_partitioned(
    s: &mut ModuleState,
    sys: &SyscallTable,
    from: Intake,
    budget: usize,
    now: u64,
) {
    let Intake {
        chan,
        idx: chan_idx,
        on_full,
        inbox: which,
    } = from;
    if chan < 0 {
        return;
    }
    for _ in 0..budget {
        if !wire_channels::readable(sys, chan) {
            break;
        }
        let (partition_id, msg_type, plen) =
            match wire_channels::peek_partitioned(sys, chan, &mut s.msg_buf) {
                wire_channels::Read::Frame((pid, mt), n) => (pid, mt, n),
                wire_channels::Read::Oversize(_) => continue,
                wire_channels::Read::Empty => break,
            };
        let len = plen as usize;
        // A forwarded proposal is a client's WRITE, not a protocol RPC:
        // nothing retransmits it, so it is held like a proposal even on
        // a channel whose other traffic is dropped.
        let is_forward = is_forward_type(msg_type);
        let owner = slot_for(s, partition_id);
        let mut fate = slot_route::dispose(
            owner,
            |slot| inbox_for(&mut s.slots[slot], chan_idx, msg_type, which).has_room(),
            on_full,
            is_forward,
        );
        if let Disposition::Place(slot) = fate {
            let placed = {
                let (buf, slots) = (&s.msg_buf, &mut s.slots);
                inbox_for(&mut slots[slot], chan_idx, msg_type, which).push(
                    sys,
                    msg_type,
                    &buf[..len],
                )
            };
            if placed {
                wire_channels::discard_partitioned(sys, chan, plen);
                count_demuxed(s, chan_idx);
                // An untagged proposal in the inbox still waits on the
                // group, so its clock is not this one's to reset.
                if chan_idx == 2 {
                    s.slots[slot].holds[TAGGED_HOLD].placed();
                }
                continue;
            }
            // Room, but the arena is exhausted: treat it as full.
            fate = slot_route::dispose(owner, |_| false, on_full, is_forward);
        }
        match fate {
            Disposition::Misrouted => {
                // No slot hosts this partition. Taken and counted, not
                // left: no step will ever make room for a frame nobody
                // owns, so leaving it would block the channel head for
                // good.
                wire_channels::discard_partitioned(sys, chan, plen);
                count_demuxed(s, chan_idx);
                s.frames_misrouted = s.frames_misrouted.wrapping_add(1);
            }
            Disposition::DropFull => {
                wire_channels::discard_partitioned(sys, chan, plen);
                count_demuxed(s, chan_idx);
                s.rpc_dropped_full = s.rpc_dropped_full.wrapping_add(1);
                // Said once, then every 256th: a steady rate here means
                // a group cannot keep up with its RPC intake, which is a
                // step-budget problem, not a wire problem.
                if s.rpc_dropped_full & 0xFF == 1 {
                    let mut line = [0u8; 64];
                    let mut pos = log_fmt::log_field(
                        &mut line,
                        0,
                        b"[raft] rpc dropped n=",
                        s.rpc_dropped_full,
                    );
                    pos = log_fmt::log_field(&mut line, pos, b" p=", u32::from(partition_id));
                    pos = log_fmt::log_field(&mut line, pos, b" mt=", u32::from(msg_type));
                    dev_log(sys, 2, line.as_ptr(), pos);
                }
            }
            Disposition::Hold(slot) | Disposition::Place(slot) => {
                // The owner (or its arena) is backed up: the frame stays
                // at the channel head and the channel waits for it.
                let Some(at) = proposal_hold(chan_idx, msg_type) else {
                    break;
                };
                s.prop_held = s.prop_held.wrapping_add(1);
                let (buf, sl) = (&s.msg_buf, &mut s.slots[slot]);
                if !stalled(sys, &mut sl.holds[at], now, &sl.raft, at == TAGGED_HOLD) {
                    break;
                }
                if at == UNTAGGED_HOLD {
                    raft::count_stalled_drop(&mut sl.raft);
                } else if !raft::refuse_stalled(&mut sl.raft, sys, msg_type, &buf[..len]) {
                    break;
                }
                wire_channels::discard_partitioned(sys, chan, plen);
                count_demuxed(s, chan_idx);
            }
        }
    }
}

/// `PrgSlot::holds` of untagged proposals.
const UNTAGGED_HOLD: usize = 0;
/// `PrgSlot::holds` of the tagged proposal channel.
const TAGGED_HOLD: usize = 1;

/// Which of its slot's `holds` a frame at a channel head runs, for the
/// proposals that may wait there only so long. A tagged proposal a follower
/// relayed runs none: its origin holds it to a deadline and answers it.
fn proposal_hold(chan_idx: usize, msg_type: u8) -> Option<usize> {
    match (chan_idx, msg_type) {
        (1, _) | (0, wire::MSG_PROPOSAL_FORWARD) => Some(UNTAGGED_HOLD),
        (2, _) => Some(TAGGED_HOLD),
        _ => None,
    }
}

/// Proposals wait on `group`, and have since `clock` was last reset. True
/// once that is a stall and not backpressure; the first time, it is logged.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn stalled(
    sys: &SyscallTable,
    clock: &mut slot_route::HoldClock,
    now: u64,
    group: &raft::Raft,
    tagged: bool,
) -> bool {
    let limit = slot_route::STALL_TIMEOUTS * raft::election_timeout_ms(group);
    if !clock.held(now, limit) {
        return false;
    }
    if clock.first_report() {
        let mut line = [0u8; 64];
        let tag = b"[raft] proposals stalled p=";
        let mut pos = log_fmt::log_field(&mut line, 0, tag, u32::from(group.partition_id));
        pos = log_fmt::log_field(&mut line, pos, b" tagged=", u32::from(tagged));
        dev_log(sys, 2, line.as_ptr(), pos);
    }
    true
}

/// Drop and count the untagged proposals held by a group that has stopped
/// taking any.
///
/// They have no answer, so nobody learns of a wait, and those of other
/// groups queue behind them on the shared channel. The clock starts when
/// one waits and is reset when the group takes proposals, so a group that is
/// only busy, or between leaders, loses none; once it has run out, what
/// arrives is dropped at once, until the group takes proposals again. Runs
/// after every group has stepped, so what still waits was not wanted.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn drop_stalled_untagged(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    let direct_waits = wire_channels::readable(sys, s.slots[0].raft.in_proposals);
    let direct = direct_waits || s.direct_hold.running();
    let mut any_takes = false;
    for sl in &mut s.slots[..s.active_slots as usize] {
        let clock = &mut sl.holds[UNTAGGED_HOLD];
        if !direct && !clock.running() && !raft::holds_untagged(&sl.raft) {
            continue;
        }
        if raft::takes_untagged(&mut sl.raft, sys) {
            clock.placed();
            any_takes = true;
        } else if raft::holds_untagged(&sl.raft) && stalled(sys, clock, now, &sl.raft, false) {
            raft::drop_held_untagged(&mut sl.raft, sys);
        }
    }
    // The port that names no partition: only a frame no group takes waits.
    let first = &mut s.slots[0].raft;
    if any_takes {
        s.direct_hold.placed();
    } else if direct_waits && stalled(sys, &mut s.direct_hold, now, first, false) {
        raft::drop_direct_untagged(first, sys);
    }
}

/// Count a frame taken off a demuxed channel for the `[raft] eng` line.
fn count_demuxed(s: &mut ModuleState, chan_idx: usize) {
    if chan_idx == 0 {
        s.rpc_demuxed = s.rpc_demuxed.wrapping_add(1);
    } else if chan_idx == 1 || chan_idx == 2 {
        s.prop_demuxed = s.prop_demuxed.wrapping_add(1);
    }
}

/// Route durability proofs to the slots that own them.
///
/// Not a `demux_partitioned`: the proof rides a BARE envelope and names
/// its partition in the payload, so there is nothing for an
/// envelope-based demux to switch on. Applying it is a two-field update,
/// so no per-slot inbox is needed either — the engine decodes and
/// applies directly.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn route_durability_proofs(s: &mut ModuleState, sys: &SyscallTable) {
    if s.durable_chan < 0 {
        return;
    }
    let budget = 32 * s.active_slots.max(1) as usize;
    for _ in 0..budget {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.durable_chan, &mut s.msg_buf)
        else {
            break;
        };
        if msg_type != wire::MSG_DURABILITY_PROOF || (plen as usize) < wire::DURABILITY_PROOF_LEN {
            continue;
        }
        let Some((partition_id, term, index, _replica)) =
            wire::decode_durability_proof(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        // A proof for a partition this engine does not host is counted,
        // not re-queued — the same policy `demux_partitioned` uses.
        let Some(slot) = slot_for(s, partition_id) else {
            s.frames_misrouted = s.frames_misrouted.wrapping_add(1);
            continue;
        };
        commit::apply_durability_proof(&mut s.slots[slot].commit, term, index);
        if index & 31 == 0 {
            let mut line = [0u8; 72];
            let mut pos = log_fmt::log_field(
                &mut line,
                0,
                b"[commit] durable p=",
                u32::from(partition_id),
            );
            pos = log_fmt::log_field(&mut line, pos, b" idx=", index.min(u32::MAX as u64) as u32);
            pos = log_fmt::log_field(
                &mut line,
                pos,
                b" ms=",
                (dev_millis(sys) & 0xFFFF_FFFF) as u32,
            );
            dev_log(sys, 3, line.as_ptr(), pos);
        }
    }
}

/// Fill every slot's inbox from the shared partitioned channels.
///
/// Gate-before-place. What happens on a full inbox is per channel
/// (`OnFull`): a log-bearing stream is held so its producer feels
/// backpressure, an RPC stream is dropped and counted because the
/// protocol retransmits and a held RPC would stall every other group's
/// heartbeats behind it.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn intake_demux(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    // Intake budgets scale with the number of hosted groups.
    //
    // These were per-ENGINE constants sized when an engine hosted one
    // group. They are shared fan-ins: every group's RPCs arrive on ONE
    // rpc channel, so a fixed budget of 8 frames per step is 8 frames
    // for ALL K groups, not 8 each. At K=16 that starves elections
    // outright — measured: 32 campaigns, 64 RequestVotes, ZERO leaders,
    // because the votes could not be drained fast enough to be counted
    // before the next timeout.
    //
    // Scaling by `active_slots` restores the per-group share the
    // original constants intended. The ceiling keeps one very busy
    // channel from monopolising a step: this is intake, and the work
    // each frame causes is bounded separately by the per-slot component
    // budgets below.
    let k = s.active_slots.max(1) as usize;
    let per = |base: usize| (base * k).min(base * 16);

    let rpc = s.slots[0].raft.in_rpc;
    let from = Intake {
        chan: rpc,
        idx: 0,
        on_full: OnFull::Drop,
        inbox: |sl| &mut sl.raft.inbox_rpc,
    };
    demux_partitioned(s, sys, from, per(8), now);
    let pp = s.slots[0].raft.in_proposals_partitioned;
    let from = Intake {
        chan: pp,
        idx: 1,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_prop_p,
    };
    demux_partitioned(s, sys, from, per(16), now);
    let ppt = s.slots[0].raft.in_proposals_partitioned_tagged;
    let from = Intake {
        chan: ppt,
        idx: 2,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_prop_pt,
    };
    demux_partitioned(s, sys, from, per(16), now);
    let fl = s.slots[0].raft.in_wal_flushed;
    let from = Intake {
        chan: fl,
        idx: 3,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_flushed,
    };
    demux_partitioned(s, sys, from, per(16), now);
    let rp = s.slots[0].raft.in_wal_replay_complete;
    let from = Intake {
        chan: rp,
        idx: 4,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_replay,
    };
    demux_partitioned(s, sys, from, per(4), now);
    let sn = s.slots[0].raft.in_snapshot_installed;
    let from = Intake {
        chan: sn,
        idx: 5,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_snap,
    };
    demux_partitioned(s, sys, from, per(4), now);
    let ack = s.slots[0].repl.in_ack;
    let from = Intake {
        chan: ack,
        idx: 6,
        on_full: OnFull::Drop,
        inbox: |sl| &mut sl.repl.inbox_ack,
    };
    demux_partitioned(s, sys, from, per(8), now);
    // Held, not dropped: a gap in an install's stream costs all of it.
    let srx = s.slots[0].repl.in_snapshot_rx;
    let from = Intake {
        chan: srx,
        idx: 8,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.repl.inbox_snap_rx,
    };
    demux_partitioned(s, sys, from, per(4), now);
    let adm = s.slots[0].raft.in_admin;
    let from = Intake {
        chan: adm,
        idx: 7,
        on_full: OnFull::Hold,
        inbox: |sl| &mut sl.raft.inbox_admin,
    };
    demux_partitioned(s, sys, from, per(4), now);

    route_durability_proofs(s, sys);
}

/// Every hosted group's metadata persist is settled (`raft::meta_settled`).
fn meta_settled(s: &ModuleState) -> bool {
    s.slots[..s.active_slots as usize]
        .iter()
        .all(|slot| raft::meta_settled(&slot.raft))
}

/// Tell admission how far behind the groups this node leads are: the worst
/// over them of each lag, since one admission pool feeds them all. Nothing
/// is written while there is none, and a frame the edge has no room for is
/// dropped: the next one, a period later, says the same. Answers whether
/// there was any lag to tell.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn emit_lag_signal(s: &ModuleState, sys: &SyscallTable, now: u64) -> bool {
    if s.out_lag < 0 {
        return false;
    }
    let (mut replication, mut durability) = (0u64, 0u64);
    for slot in &s.slots[..s.active_slots as usize] {
        let (lead, _, committed) = raft::leader_hint(&slot.raft);
        if !lead {
            continue;
        }
        replication = replication.max(replicator::shaping_lag(&slot.repl, now));
        if let Some(durable) = commit::durable_index(&slot.commit) {
            durability = durability.max(lag_shape::durability_lag(
                raft::log_tip(&slot.raft),
                durable,
                committed,
            ));
        }
    }
    if replication == 0 && durability == 0 {
        return false;
    }
    let mut buf = [0u8; wire::LAG_SIGNAL_LEN];
    wire::encode_lag_signal(
        &mut buf,
        replication.min(u64::from(u32::MAX)) as u32,
        durability.min(u64::from(u32::MAX)) as u32,
    );
    wire_channels::channel_write_msg(sys, s.out_lag, wire::MSG_LAG_SIGNAL, &buf);
    true
}

/// A mark over everything a step moves when it gets something done, in
/// every hosted group: raft's own (`raft::wake::mark`), the applied and
/// committed indexes, the replicator's inboxes and apply's queues to raft.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut h = 0u64;
    let mut mix = |v: u64| h = (h ^ v).wrapping_mul(0x0100_0000_01B3);
    for sl in &s.slots[..s.active_slots as usize] {
        mix(raft::wake::mark(&sl.raft));
        mix(apply::applied_index(&sl.apply));
        mix(commit::committed_index(&sl.commit));
        mix(u64::from(sl.repl.inbox_ack.cursor()) << 16 | u64::from(sl.repl.inbox_snap_rx.cursor()));
        mix(sl.apply.admin_out.used() as u64 | u64::from(sl.apply.probe_out_count) << 32);
    }
    h
}

/// Arm the next step: at once after a step that moved `progress_mark` from
/// `before`, so what one component handed another is taken, or while a
/// group holds work its next step takes; otherwise at the earliest of every
/// group's timers (elections, heartbeats, quorum checks, forwarded and
/// probed requests, replication retries, read timeouts, the commit line),
/// the proposal stall clocks, the lag signal, the partition state round and
/// the telemetry round.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn arm(s: &ModuleState, sys: &SyscallTable, now: u64, before: u64) {
    let mut w = Wake::new(now);
    w.again_if(progress_mark(s) != before);
    for sl in &s.slots[..s.active_slots as usize] {
        let applied = apply::applied_index(&sl.apply);
        w.again_if(raft::wake::wants_step(&sl.raft, applied) || replicator::wants_step(&sl.repl));
        for due in [
            raft::wake::next_due(&sl.raft, now),
            replicator::next_due(&sl.repl, now),
            apply::next_due(&sl.apply, now),
            Some(commit::heartbeat_at(&sl.commit)),
        ]
        .into_iter()
        .flatten()
        {
            w.at(due);
        }
        let limit = slot_route::STALL_TIMEOUTS * raft::election_timeout_ms(&sl.raft);
        for hold in &sl.holds {
            if let Some(at) = hold.due_at(limit) {
                w.ahead(at);
            }
        }
    }
    let limit = slot_route::STALL_TIMEOUTS * raft::election_timeout_ms(&s.slots[0].raft);
    if let Some(at) = s.direct_hold.due_at(limit) {
        w.ahead(at);
    }
    if s.lag_shown {
        w.after(s.last_lag_ms, lag_shape::LAG_SIGNAL_PERIOD_MS);
    }
    if s.out_partition_state >= 0 {
        w.at(s.state_clock.next_at());
    }
    if let Some(at) = s.ring.due_at(sys) {
        w.at(at);
    }
    w.arm(sys);
}

/// The graph is stopping. Raft keeps running, so a vote or candidacy whose
/// record is being made durable completes (or is refused) rather than being
/// cut mid-write; the step answers `Done` once no group has a metadata
/// persist under way or owed. Answers 1 when none has, else 0.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_drain"]
pub extern "C" fn module_drain(state: *mut u8) -> i32 {
    if state.is_null() {
        return abi::answer::INVALID;
    }
    // SAFETY: as `module_step`.
    let s = unsafe { &mut *(state as *mut ModuleState) };
    s.draining = true;
    i32::from(meta_settled(s))
}

/// One step of the store marker check, as the `raft::STORE_*` verdict
/// every slot's metadata load reads. The slots log a refusal themselves
/// (`meta refused`); the engine logs the marker it wrote and an answer
/// that holds it.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
unsafe fn store_gate_step(s: &mut ModuleState, sys: &SyscallTable) -> u8 {
    use store_marker::{Refusal, Verdict};
    if !s.store_gated {
        return raft::STORE_READY;
    }
    let v = match s.store_gate.verdict() {
        Verdict::Pending => {
            let v = s.store_gate.step(&fs_seam::SysFs(sys));
            if v == Verdict::Ready && s.store_gate.created {
                dev_log(sys, 3, b"[store] meta marker written".as_ptr(), 27);
            }
            if v == Verdict::Pending && s.store_gate.held != 0 && !s.store_logged {
                s.store_logged = true;
                let mut m = [0u8; 48];
                let tag = b"[store] meta marker check held rc=";
                let n = log_fmt::log_field_i32(&mut m, 0, tag, s.store_gate.held);
                dev_log(sys, 2, m.as_ptr(), n);
            }
            v
        }
        v => v,
    };
    match v {
        Verdict::Pending => raft::STORE_PENDING,
        Verdict::Ready => raft::STORE_READY,
        Verdict::Refused(Refusal::Foreign(_)) => raft::STORE_FOREIGN,
        Verdict::Refused(Refusal::Damaged) => raft::STORE_DAMAGED,
    }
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
        s.slots[0].raft.meta_fs_step = false;

        // 0-. INTAKE DEMUX. Read each shared partitioned channel once
        //     and route every frame to the slot its envelope names, so
        //     K groups can share a channel without one consuming
        //     another's frames. Runs before every component step so a
        //     frame that arrived this tick is drainable this tick.
        intake_demux(s, sys, now);
        if now.wrapping_sub(s.last_engine_log_ms) >= 1000 {
            s.last_engine_log_ms = now;
            let mut line = [0u8; 160];
            let mut pos = log_fmt::log_field(&mut line, 0, b"[raft] eng rpc=", s.rpc_demuxed);
            pos = log_fmt::log_field(&mut line, pos, b" dropped=", s.rpc_dropped_full);
            pos = log_fmt::log_field(&mut line, pos, b" misrouted=", s.frames_misrouted);
            pos = log_fmt::log_field(&mut line, pos, b" prop=", s.prop_demuxed);
            pos = log_fmt::log_field(&mut line, pos, b" held=", s.prop_held);
            // Relayed proposals this node dropped, ever, over every group.
            let fwd = s.slots[..s.active_slots as usize]
                .iter()
                .fold(0u32, |n, slot| n.saturating_add(slot.raft.forwards_dropped));
            pos = log_fmt::log_field(&mut line, pos, b" fwd_dropped=", fwd);
            // Untagged proposals dropped because their group had stalled.
            let untagged = s.slots[..s.active_slots as usize]
                .iter()
                .fold(0u32, |n, slot| {
                    n.saturating_add(slot.raft.proposals_dropped_stalled)
                });
            pos = log_fmt::log_field(&mut line, pos, b" untagged_dropped=", untagged);
            dev_log(sys, 3, line.as_ptr(), pos);
            s.rpc_demuxed = 0;
            s.prop_demuxed = 0;
            s.prop_held = 0;
        }

        // 0. cp_state fan-in demux: admission's cache-state and
        //    strict-fallback frames share one input (inputs merge B).
        //    MSG_CACHE_STATE feeds commit's CP gate; MSG_FALLBACK_SIGNAL
        //    feeds raft's proposal-intake gate — both delivered before
        //    their consumers step. ≤8/step.
        for _ in 0..8 {
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_cp_state, &mut s.msg_buf)
            else {
                break;
            };
            // BROADCAST, not demux. The control plane's cache state
            // and strict-fallback signal are cluster-wide admission
            // facts, not per-partition ones: a stale CP proof or a
            // fail-closed override applies to every group this engine
            // hosts. Routing one to a single slot would leave the
            // others admitting work the control plane has disowned.
            //
            // These two loops span all of `K_MAX`, not `active_slots`, on
            // purpose: they read no slot identity, and a slot activated
            // later must already hold the current admission state, since
            // `clone_slot_from_zero` copies plumbing, not these gates.
            match msg_type {
                wire::MSG_CACHE_STATE => {
                    let mut i = 0;
                    while i < K_MAX {
                        commit::on_cache_state(&mut s.slots[i].commit, &s.msg_buf, plen);
                        i += 1;
                    }
                }
                wire::MSG_FALLBACK_SIGNAL => {
                    let mut i = 0;
                    while i < K_MAX {
                        raft::on_fallback(&mut s.slots[i].raft, &s.msg_buf, plen);
                        i += 1;
                    }
                }
                // Runtime group activation — the WORK of a migration's
                // PROVISIONING phase. NOT a broadcast: unlike the two
                // above, this names one group.
                wire::MSG_SLOT_ACTIVATE if (plen as usize) >= wire::SLOT_ACTIVATE_LEN => {
                    let partition_id = u16::from_le_bytes([s.msg_buf[0], s.msg_buf[1]]);
                    let self_id = s.msg_buf[2];
                    let voter_count = s.msg_buf[3];
                    activate_slot(s, sys, partition_id, self_id, voter_count);
                }
                _ => {}
            }
        }

        // Per-slot dispatch. Each hosted group runs the SAME component
        // sequence in the SAME order it ran as a standalone instance —
        // the loop interleaves groups, it does not reorder any group's
        // own steps, so every one-tick feedback timing the components
        // are written against is preserved.
        //
        // DEFICIT ROUND-ROBIN (E3). Slot 0 always runs: it is the
        // reserved share, and in a deployment that hosts the control
        // plane as group 0 that is what stops data-plane load from
        // starving control. The remaining slots rotate, so a slot that
        // missed its turn last step is served first this step and no
        // group can be starved by a busier sibling.
        //
        // The rotation offset advances once per step regardless of how
        // much work each slot found, which is the "deficit" part: a
        // quiet slot does not spend its turn, and a saturated one does
        // not keep it.
        let active = s.active_slots as usize;
        s.rr_offset = if active > 1 {
            (s.rr_offset + 1) % (active as u8)
        } else {
            0
        };
        // Time exactly ONE slot per engine step, rotating.
        //
        // The per-component histograms took two `dev_micros` readings
        // around each of the four components, for EVERY slot, every
        // step. Each reading is a provider call into `clock_gettime`, so
        // at K=64 that is ~512 clock syscalls per step — half a million
        // a second. Profiling the K=64 cluster put 27% of its CPU in
        // `syscall_provider_call` and 11% in `clock_gettime`: the step
        // instrumentation was the dominant cost of running many groups,
        // which is a measurement changing what it measures.
        //
        // Sampling one slot per step keeps the histograms
        // representative — every slot is covered over K steps, and they
        // are a DISTRIBUTION, not a per-slot ledger — while making the
        // clock cost independent of K.
        let timed_slot = if active > 0 {
            slot_order(s.rr_offset, active, s.rr_offset as usize % active)
        } else {
            0
        };
        let store = store_gate_step(s, sys);
        for pass in 0..active {
            let i = slot_order(s.rr_offset, active, pass);
            let timed = i == timed_slot;
            s.slots[i].raft.store_gate = store;
            // 1. raft. Consumes apply's E7 probe queue and E9 admin ring
            //    (filled during LAST step's apply dispatch → next-step
            //    timing preserved) and the E4 commit-horizon latch raised
            //    last step.
            let t0 = if timed { dev_micros(sys) } else { 0 };
            s.slots[i].raft.apply_index_hint = apply::applied_index(&s.slots[i].apply);
            raft::step(
                &mut s.slots[i].raft,
                sys,
                now,
                &mut s.slots[i].apply.admin_out,
                &mut s.slots[i].apply.probe_out,
                &mut s.slots[i].apply.probe_out_count,
            );
            if timed {
                s.comp_step[0].record(dev_micros(sys).wrapping_sub(t0));
            }

            // 1a. An applied ADMIN_OP_SNAPSHOT → durability, on the
            //     replicator's `snapshot_request` port, multiplexed by
            //     message type beside its install requests.
            if let Some((term, commit)) = raft::take_snapshot_owed(&mut s.slots[i].raft) {
                let port = s.slots[i].repl.out_snapshot_request;
                let mut trig = [0u8; 16];
                wire::encode_term_index(&mut trig, term, commit);
                let sent = port >= 0
                    && wire_channels::writable(sys, port)
                    && wire_channels::channel_write_partitioned(
                        sys,
                        port,
                        s.slots[i].raft.partition_id,
                        wire::MSG_SNAPSHOT_TRIGGER,
                        &trig,
                    ) > 0;
                if !sent {
                    raft::restore_snapshot_owed(&mut s.slots[i].raft);
                }
            }

            // 1b. E11 leader-state hint → replicator. AppendEntries is a
            //     leader-only RPC; the replicator's catch-up fan-out must
            //     stop the moment raft leaves ROLE_LEADER.
            {
                let (lead, term, commit) = raft::leader_hint(&s.slots[i].raft);
                let tip = raft::log_tip(&s.slots[i].raft);
                let epoch = raft::cluster_epoch(&s.slots[i].raft);
                replicator::on_leader_state(&mut s.slots[i].repl, lead, term, commit, tip, epoch);
                commit::set_leading(&mut s.slots[i].commit, lead);
            }

            // 2. E10 voter-set latch → commit + replicator, in the step
            //    raft published the configuration (the first step, for the
            //    one seeded at `arm`). Durability takes the same
            //    configuration from raft as `MSG_QUORUM_CONFIG` on the
            //    WAL-entry channel.
            if let Some((current, joint, joint_active, learners)) = s.slots[i].raft.voter_out.take()
            {
                // Learners reach only the replicator: it must keep shipping
                // AppendEntries to them, while every quorum tally derives
                // from the voter sets alone and must never see them.
                commit::on_voter_set(&mut s.slots[i].commit, current, joint, joint_active != 0);
                replicator::on_voter_set(
                    &mut s.slots[i].repl,
                    sys,
                    current,
                    joint,
                    joint_active != 0,
                    learners,
                );
            }

            // 2b. E12 term-fence latch → commit (§5.4.2 gate), raised when a
            //     fresh leader lands its no-op entry. Same-step delivery so
            //     the gate is armed before any match tallies of the new term.
            if let Some((fence_term, fence_index)) = s.slots[i].raft.commit_fence_out.take() {
                commit::on_term_fence(&mut s.slots[i].commit, fence_term, fence_index);
            }

            // 2c. E13 term hint ← replicator: a higher term observed in an
            //     AppendEntriesResponse means this leader is deposed; hand
            //     it to raft so it steps down instead of black-holing
            //     proposals behind a partition it cannot see.
            if let Some(resp_term) = s.slots[i].repl.term_hint_out.take() {
                raft::on_peer_term(&mut s.slots[i].raft, sys, resp_term);
            }

            // 3. replicator — drains raft's E1 AE outbox.
            let t0 = if timed { dev_micros(sys) } else { 0 };
            replicator::step(&mut s.slots[i].repl, &mut s.slots[i].raft.outbox_ae, sys);
            let answered = replicator::take_answered(&mut s.slots[i].repl);
            raft::on_answered(&mut s.slots[i].raft, answered);
            if timed {
                s.comp_step[1].record(dev_micros(sys).wrapping_sub(t0));
            }
        }

        // 3b. entry_reply fan-in demux (inputs merge A): one WAL
        //     read-back reply input serves both consumers, split on
        //     the request-id namespace — bit 31 set is apply's gap
        //     refetch, clear is the replicator's catch-up read-back.
        //     ≤16/step (≤8 per consumer).
        //     The edge now carries the partitioned envelope (one
        //     durability instance serves K groups), so the frame is
        //     routed to its slot first and the request-id split happens
        //     within that slot.
        for _ in 0..16 {
            if !wire_channels::readable(sys, s.in_entry_reply) {
                break;
            }
            let (partition_id, msg_type, plen) =
                wire_channels::channel_read_partitioned(sys, s.in_entry_reply, &mut s.msg_buf);
            if plen == 0 && msg_type == 0 {
                break;
            }
            if msg_type != wire::MSG_WAL_ENTRY_REPLY || (plen as usize) < 4 {
                continue;
            }
            let Some(slot) = slot_for(s, partition_id) else {
                s.frames_misrouted = s.frames_misrouted.wrapping_add(1);
                continue;
            };
            let request_id =
                u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
            if request_id & 0x8000_0000 != 0 {
                apply::on_entry_reply(&mut s.slots[slot].apply, sys, &s.msg_buf, plen);
            } else {
                replicator::on_wal_reply(&mut s.slots[slot].repl, sys, &s.msg_buf, plen);
            }
        }

        // Per-slot dispatch, part two: steps 4-8, after the engine-level
        // entry_reply routing above. Same rotation as part one, so a
        // group's two halves stay adjacent in the step.
        for pass in 0..active {
            let i = slot_order(s.rr_offset, active, pass);
            // Same sampling as the first loop: one slot per step.
            let timed = i == timed_slot;
            // 4. E2 coalesced match array → commit.
            let mut matches = [0 as types::Index; MAX_NODES];
            if replicator::take_matches(&mut s.slots[i].repl, &mut matches) {
                for (r, &index) in matches.iter().enumerate() {
                    if index > 0 {
                        commit::on_match(&mut s.slots[i].commit, r as u8, index);
                        // Same array to raft, which needs per-replica
                        // progress for the learner-promotion gate. Commit
                        // tallies it; raft only reads it.
                        raft::on_match(&mut s.slots[i].raft, r as u8, index);
                    }
                }
            }
            // 4a. Learner progress → raft only. The promotion gate needs
            //     it; commit must never see it (a learner counts toward
            //     nothing).
            if replicator::take_learner_matches(&mut s.slots[i].repl, &mut matches) {
                for (r, &index) in matches.iter().enumerate() {
                    if index > 0 {
                        raft::on_match(&mut s.slots[i].raft, r as u8, index);
                    }
                }
            }

            // 4b. Relaxed-mode self-match seed. In strict/group_fsync the
            //     self slot advances on durability proofs; in relaxed mode
            //     there is no barrier to wait for — "self has the entry" is
            //     exactly "self appended the entry" — and a volatile
            //     composition has no proof source at all (quorum_durable is
            //     structurally absent), so without this seed the self slot
            //     pins at 0: single-node graphs never commit and 3-node
            //     medians degrade to min(followers).
            if s.slots[i].commit.durability_mode == types::DUR_RELAXED {
                commit::on_match(
                    &mut s.slots[i].commit,
                    s.slots[i].self_id,
                    raft::log_tip(&s.slots[i].raft),
                );
            }

            // 5. commit — quorum recompute; raises the E3/E4 horizon latches.
            let t0 = if timed { dev_micros(sys) } else { 0 };
            commit::step(&mut s.slots[i].commit, sys);
            if timed {
                s.comp_step[2].record(dev_micros(sys).wrapping_sub(t0));
            }

            // 6. Latch drains. E4 → raft's commit_in (raft consumes it NEXT
            //    step because it dispatches first — the one-tick
            //    feedback and inflight-gate timing). E3/E6 horizons + the
            //    E6 RESET are handed to apply's step, which orders them
            //    internally (reset and cut first, bodies before horizons).
            if let Some((term, index)) = s.slots[i].commit.raft_commit_out.take() {
                s.slots[i].raft.commit_in.raise(term, index);
            }
            let raft_horizon = s.slots[i].raft.apply_horizon_out.take();
            let commit_horizon = s.slots[i].commit.horizon_out.take();
            let reset = s.slots[i].raft.apply_reset_out.take();
            let cut = s.slots[i].raft.apply_cut_out.take();

            // 7. apply — reset first, then raft's E5 body ring, then the
            //    horizons, then the read path (E8 probe replies).
            let t0 = if timed { dev_micros(sys) } else { 0 };
            apply::step(
                &mut s.slots[i].apply,
                sys,
                now,
                apply::Horizons {
                    reset,
                    cut,
                    raft_horizon,
                    commit_horizon,
                },
                &mut s.slots[i].raft.outbox_bodies,
                &mut s.slots[i].raft.probe_reply_out,
                &mut s.slots[i].raft.probe_reply_count,
            );
            if timed {
                s.comp_step[3].record(dev_micros(sys).wrapping_sub(t0));
            }

            // A step that persisted raft metadata (vote/term change) did a
            // synchronous FS write+fsync. Classify it as Burst so the
            // scheduler forgives the one-shot overrun instead of letting it
            // delay the heartbeat that keeps this leader elected.
        }

        drop_stalled_untagged(s, sys, now);

        if now.wrapping_sub(s.last_lag_ms) >= lag_shape::LAG_SIGNAL_PERIOD_MS {
            s.last_lag_ms = now;
            s.lag_shown = emit_lag_signal(s, sys, now);
        }

        if s.out_partition_state >= 0 {
            if let Some(at) = s.state_clock.take(now, s.active_slots as usize) {
                emit_partition_state(&s.slots[at], sys, s.out_partition_state);
            }
        }

        if let Some(report) = s.ring.due(sys, now, s.active_slots as usize) {
            report_ring(s, sys, &report);
        }

        if s.draining && meta_settled(s) {
            dev_log(sys, 3, b"[consensus] drained".as_ptr(), 19);
            return StepReturn::Done;
        }
        if s.slots[0].raft.meta_fs_step {
            StepReturn::Burst
        } else {
            arm(s, sys, now, before);
            StepReturn::Continue
        }
    }
}
