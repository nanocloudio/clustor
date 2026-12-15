//! commit — computes the quorum commit index from match indices and
//! durability proofs.
//!
//! Receives coalesced match-index updates from the replicator via
//! [`on_match`] (E2), durability proofs from durability's ledger, CP
//! cache state from admission, and voter-set updates from raft via
//! [`on_voter_set`] (E10). When the commit index advances it raises two
//! monotone horizon latches — one for apply, one for raft — which the
//! dispatch table drains every step (E3/E4): always deliverable, so no
//! per-consumer retry state is needed.
//!
//! Per-step bound (Discipline §5): ≤32 durability proofs, ≤8 CP-state
//! frames, one quorum recompute.

use super::abi::SyscallTable;
use super::seam::HorizonLatch;
use super::types::*;
use super::{dev_millis, dev_report_step_effect, step_effect, wire, wire_channels};

const METRICS_INTERVAL_MS: u64 = 1000;

#[repr(C)]
pub struct Commit {
    // Channels
    pub in_durable: i32, // in: DurabilityProof from durability's ledger
    /// Set when the ENGINE routed a proof into this slot. K slots share
    /// one `in_durable` handle, so a slot cannot drain it itself — see
    /// `apply_durability_proof`.
    pub durable_dirty: bool,
    pub out_metrics: i32,         // out: MSG_METRIC_SAMPLE (shared module port)
    pub out_retention_floor: i32, // out: MSG_COMPACTION_FLOOR to durability's retention_floor

    // ── Seams ───────────────────────────────────────────────
    /// E3: commit horizon → apply.
    pub horizon_out: HorizonLatch,
    /// E4: commit horizon → raft. Dedicated so apply-side
    /// backpressure can never stall raft's commit feedback.
    pub raft_commit_out: HorizonLatch,
    /// Set by [`on_match`] / [`on_voter_set`]; consumed at the top of
    /// [`step`] as the "anything changed" trigger.
    pub match_changed: bool,

    // Configuration
    pub durability_mode: u8, // DUR_STRICT / DUR_GROUP_FSYNC / DUR_RELAXED
    pub self_id: ReplicaId,
    pub partition_id: u16,
    /// The voters' sites and the fewest a quorum spans (`site_map`,
    /// `min_sites`): flat unless the graph declares a multi-site group.
    pub sites: SiteMap,

    // Metrics
    commit_advances: u32,
    last_metrics_ms: u64,

    /// Current and joint voter NodeSet bitmasks, from raft's voter-set
    /// updates: raft publishes its configuration at `arm`, so the first
    /// step already has one. With none, nothing commits — as with
    /// durability's ledger, which tallies under the same configuration.
    current_voters: NodeSet,
    joint_voters: NodeSet,
    joint_active: bool,

    // Per-replica match index tracking
    match_indices: [Index; MAX_NODES],

    /// Last min-match retention floor emitted (see `emit_retention_floor`).
    last_floor_emitted: Index,
    /// This node leads, so `match_indices` describes its followers.
    leading: bool,

    // Durability state
    durable_index: Index,
    /// Peer match-index advances observed. Reported in the heartbeat
    /// beside `commit` and `durable`: those three together say WHICH
    /// half of a commit stall is at fault — replication (no match
    /// advances) or durability (matches advancing but `durable_index`
    /// pinned). Neither the commit index nor the log alone separates
    /// those two cases.
    dbg_matches: u32,

    // Commit state
    committed_index: Index,
    committed_term: Term,

    /// §5.4.2 current-term fence from raft (E12): (leader term, first
    /// index of that term — the election no-op). While set, the quorum
    /// tally may not advance the commit index below the fence: prior-term
    /// entries commit only transitively, once the fence entry itself has
    /// quorum. Index 0 = no fence (follower, or before this node's first
    /// election).
    term_fence_index: Index,
    /// Term the fence belongs to. Fences are monotone in term; a lower
    /// one is a stale delivery and is ignored.
    term_fence_term: Term,

    // CP state
    cp_cache_state: u8,
    strict_fallback: bool,

    // Scratch
    msg_buf: [u8; 32],
}

/// Initialise every field to its pre-param default. Channel handles
/// and params are assigned by `mod.rs` afterwards; `arm` runs the
/// post-param boot logic.
pub fn init(s: &mut Commit) {
    s.in_durable = -1;
    s.durable_dirty = false;
    s.out_metrics = -1;
    s.out_retention_floor = -1;
    s.horizon_out = HorizonLatch::new();
    s.raft_commit_out = HorizonLatch::new();
    s.match_changed = false;
    s.durability_mode = DUR_GROUP_FSYNC;
    s.self_id = 0;
    s.partition_id = 0;
    s.sites = SiteMap::flat();
    s.commit_advances = 0;
    s.last_metrics_ms = 0;
    s.current_voters = NodeSet::empty();
    s.joint_voters = NodeSet::empty();
    s.joint_active = false;
    s.match_indices = [0; MAX_NODES];
    s.last_floor_emitted = Index::MAX;
    s.leading = false;
    s.durable_index = 0;
    s.dbg_matches = 0;
    s.committed_index = 0;
    s.committed_term = 0;
    s.term_fence_index = 0;
    s.term_fence_term = 0;
    s.cp_cache_state = 0;
    s.strict_fallback = false;
    s.msg_buf = [0u8; 32];
}

/// Post-param boot logic: the init log. Called by `mod.rs` after
/// channel handles and params are in place.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub unsafe fn arm(_s: &mut Commit, sys: &SyscallTable) {
    super::dev_log(sys, 3, b"[commit] init".as_ptr(), 13);
}

/// Deliver one coalesced match-index update from the replicator (E2;
/// per-replica monotone max + changed flag).
pub fn on_match(s: &mut Commit, replica: u8, index: Index) {
    if (replica as usize) < MAX_NODES && index > s.match_indices[replica as usize] {
        s.match_indices[replica as usize] = index;
        s.match_changed = true;
        s.dbg_matches = s.dbg_matches.saturating_add(1);
    }
}

/// Deliver the (term, first-index-of-term) fence from a freshly-elected
/// leader (seam E12), and reset the per-replica match tallies with it.
/// Match indices are monotone only within a leadership: across a term
/// change a stale one can name a log position conflict repair has since
/// rewritten. Peers re-report under the new term within a round-trip —
/// the fence entry's own AE forces it.
/// Arrives twice per leadership: `index == 0` when raft takes office
/// (the fence is ARMED but its index is not yet known — no commit may
/// advance by counting until it is, or the window between election and
/// the no-op landing would commit prior-term entries under either a
/// zero fence or this node's previous reign's), then again with the
/// real index once the no-op is in the WAL.
pub fn on_term_fence(s: &mut Commit, term: Term, index: Index) {
    if term < s.term_fence_term {
        return;
    }
    if term > s.term_fence_term {
        // New leadership. Match indices are monotone only WITHIN a
        // leadership: across a term change a stale one can name a log
        // position conflict repair has since rewritten. Peers re-report
        // within a round-trip; this node's own slot is local truth, so
        // re-seed it from `durable_index` rather than zeroing it
        // (`drain_durability` only refreshes the slot on a proof
        // STRICTLY above `durable_index`, which a quiescent leader may
        // not see for some time). The durable index falls back to what is
        // committed for the same reason: the ledger proves the rest again
        // from this leadership's acks. Only on a term CHANGE — the armed and
        // resolved fences of one term must not reset it twice and drop
        // peer tallies already gathered under it.
        s.match_indices = [0; MAX_NODES];
        s.durable_index = s.durable_index.min(s.committed_index);
        if (s.self_id as usize) < MAX_NODES {
            s.match_indices[s.self_id as usize] = s.durable_index;
        }
        s.term_fence_term = term;
    }
    // `Index::MAX` blocks every counting-based advance while armed.
    s.term_fence_index = if index == 0 { Index::MAX } else { index };
    s.match_changed = true;
}

/// Whether this node leads, from raft, each step.
pub fn set_leading(s: &mut Commit, leading: bool) {
    s.leading = leading;
}

/// Deliver a voter-set update from raft (seam E10). Anything that changes the active quorum forces
/// a commit-advance recheck.
pub fn on_voter_set(s: &mut Commit, current: u8, joint: u8, joint_active: bool) {
    s.current_voters = NodeSet(current);
    s.joint_voters = NodeSet(joint);
    s.joint_active = joint_active;
    s.match_changed = true;
}

/// The highest index proven durable, or `None` in `relaxed`, where the
/// commit does not wait for a proof and durability lag means nothing.
pub fn durable_index(s: &Commit) -> Option<Index> {
    (s.durability_mode != DUR_RELAXED).then_some(s.durable_index)
}

/// One commit step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Commit` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub unsafe fn step(s: &mut Commit, sys: &SyscallTable) {
    let mut changed = false;

    // 1. Match-index updates (and voter-set changes) were delivered by
    //    the dispatch table via on_match / on_voter_set before this
    //    step; the coalesced flag is the change trigger.
    if s.match_changed {
        s.match_changed = false;
        changed = true;
    }

    // 2. Drain durability proofs
    changed |= drain_durability(s, sys);

    // 3. CP cache state is delivered by the dispatch table's cp_state
    //    demux via `on_cache_state` before this step runs.

    // 4. Recompute commit index if anything changed
    if changed {
        advance_commit(s);
        dev_report_step_effect(sys, step_effect::WORK_DONE);
    } else {
        // Re-raise the commit horizon even on quiet steps — the latches
        // are drained by the dispatch table the same step, so delivery
        // can never be lost (no drop-under-backpressure retry needed).
        emit_committed(s);
    }

    // 5. Periodic metrics
    emit_metrics(s, sys);

    // 6. Retention floor for snapshot/compaction gating.
    emit_retention_floor(s, sys);
}

/// Publish min(match_indices over the active voter set) as a
/// MSG_COMPACTION_FLOOR so the snapshot side defers snapshot triggers —
/// and therefore WAL compaction — past what the slowest LIVE voter has
/// replicated. Without this floor a leader-local snapshot can compact
/// entries a lagging follower still needs, and with manifest-only
/// snapshots (no state body) that follower can never catch up: it
/// NACK-refetches a compacted index forever and its permanent lag signal
/// makes the flow controller strangle proposal credits. A DEAD follower
/// therefore pins the floor — the safe default until state-body snapshots
/// make install-based catch-up lossless; operators drop dead voters via
/// membership change.
///
/// Only a leader hears how far its followers have got. A node that stops
/// leading releases its floor (`u64::MAX`): the last one it knew would
/// otherwise keep its log from that point for good.
///
/// Emitted only on change, and the change latch moves only once the
/// write has actually landed. Latching it on an attempt would be a
/// silent loss with no repair: this function returns early while
/// `floor == last_floor_emitted`, so a floor recorded as emitted but
/// never written is never re-offered, and the WAL retains those segments
/// until some LATER floor value happens to come along. The direction is
/// safe either way — the gate degrades toward NOT compacting — but an
/// idle cluster has no later value, and "safe" there means retaining
/// forever. Wire shape (10 bytes, declared by
/// `wire::MSG_COMPACTION_FLOOR`):
/// `[kpg_id:u16 LE][floor_revision:u64 LE]`.
unsafe fn emit_retention_floor(s: &mut Commit, sys: &SyscallTable) {
    if s.out_retention_floor < 0 {
        return;
    }
    let mut floor = Index::MAX;
    let mut any = false;
    for id in 0..MAX_NODES as u8 {
        if s.current_voters.contains(id) || (s.joint_active && s.joint_voters.contains(id)) {
            any = true;
            if s.match_indices[id as usize] < floor {
                floor = s.match_indices[id as usize];
            }
        }
    }
    if !s.leading {
        floor = Index::MAX;
    } else if !any {
        return;
    }
    if floor == s.last_floor_emitted {
        return;
    }
    let mut buf = [0u8; 10];
    buf[0..2].copy_from_slice(&s.partition_id.to_le_bytes());
    buf[2..10].copy_from_slice(&floor.to_le_bytes());
    // No poll pre-check: it reports >=1 byte free, not room for this
    // frame. The all-or-nothing write's return value is the only answer,
    // and the latch moves only on a confirmed one.
    let n = wire_channels::channel_write_partitioned(
        sys,
        s.out_retention_floor,
        s.partition_id,
        wire::MSG_COMPACTION_FLOOR,
        &buf,
    );
    if n > 0 {
        s.last_floor_emitted = floor;
    }
}

/// Readings in [`samples`].
pub const METRICS: usize = 2;

/// What this component reports, in the order the manifest lists it. The
/// metrics channel and the telemetry ring both publish this.
/// [`durable_sample`] follows it there.
#[must_use]
pub fn samples(s: &Commit) -> [(u16, u8, i64); METRICS] {
    let kc = wire::METRIC_KIND_COUNTER;
    let kg = wire::METRIC_KIND_GAUGE;
    [
        (wire::metric_ids::COMMIT_INDEX, kg, s.committed_index as i64),
        (
            wire::metric_ids::COMMIT_ADVANCES,
            kc,
            i64::from(s.commit_advances),
        ),
    ]
}

/// The quorum-durable index, where this build knows one.
#[must_use]
pub fn durable_sample(s: &Commit) -> Option<(u16, u8, i64)> {
    durable_index(s).map(|durable| {
        (
            wire::metric_ids::COMMIT_DURABLE_INDEX,
            wire::METRIC_KIND_GAUGE,
            durable as i64,
        )
    })
}

/// Emit commit-index gauge + commit-advance counter as typed samples.
/// Dropped under backpressure — telemetry never stalls the consensus path.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn emit_metrics(s: &mut Commit, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_metrics_ms) < METRICS_INTERVAL_MS {
        return;
    }
    s.last_metrics_ms = now;

    // Recurring commit heartbeat: the only commit-progress signal that
    // is visible to log-line matchers (the gauges below are binary
    // /metrics only). Rig scenarios key on this line advancing; an
    // append-side heartbeat cannot detect a commit wedge.
    let mut line = [0u8; 72];
    let mut pos = 0usize;
    pos = super::log_fmt::log_field(
        &mut line,
        pos,
        b"[commit] hb commit=",
        s.committed_index.min(u32::MAX as u64) as u32,
    );
    pos = super::log_fmt::log_field(&mut line, pos, b" m=", s.dbg_matches);
    pos = super::log_fmt::log_field(
        &mut line,
        pos,
        b" d=",
        s.durable_index.min(u32::MAX as u64) as u32,
    );
    super::dev_log(sys, 3, line.as_ptr(), pos);

    if s.out_metrics < 0 {
        return;
    }

    let mid = wire::SOURCE_ID_COMMIT;
    let pid = s.partition_id;
    wire_channels::emit_metrics(sys, s.out_metrics, mid, pid, &samples(s));
    if let Some(durable) = durable_sample(s) {
        wire_channels::emit_metrics(sys, s.out_metrics, mid, pid, &[durable]);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Commit` (or shared
/// `&Commit` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub fn apply_durability_proof(s: &mut Commit, term: u64, index: u64) {
    if index <= s.durable_index {
        return;
    }
    s.durable_index = index;
    s.committed_term = term;
    s.durable_dirty = true;
    // Self-match: the local durable index counts as this node's match
    // index for quorum computation. Essential for single-node clusters
    // and for the leader's own vote in multi-node quorum.
    if (s.self_id as usize) < MAX_NODES && index > s.match_indices[s.self_id as usize] {
        s.match_indices[s.self_id as usize] = index;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Commit` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn drain_durability(s: &mut Commit, sys: &SyscallTable) -> bool {
    // Proofs routed by the engine land through `apply_durability_proof`;
    // take that signal first so the recompute below still fires.
    let mut changed = core::mem::take(&mut s.durable_dirty);
    if s.in_durable < 0 {
        return changed;
    }
    // Cap 32 per step (matches the durability ledger's ack-drain bound).
    for _ in 0..32 {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_durable, &mut s.msg_buf)
        else {
            break;
        };
        if msg_type != wire::MSG_DURABILITY_PROOF || (plen as usize) < wire::DURABILITY_PROOF_LEN {
            continue;
        }

        // The proof carries its own `partition_id`, so this is where a
        // hosted group filters: with one durability instance tallying K
        // groups, a proof for another group must not advance this
        // tracker's durable index. Filtering on the payload field rather
        // than an envelope keeps the channel readable by `quantum`'s
        // `flow` module, which shares it.
        let Some((partition_id, term, index, _replica)) =
            wire::decode_durability_proof(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        if partition_id != s.partition_id {
            continue;
        }
        if index > s.durable_index {
            s.durable_index = index;
            s.committed_term = term;
            changed = true;

            // Self-match: the local durable index counts as this node's
            // match index for quorum computation. Essential for single-node
            // clusters and for the leader's own vote in multi-node quorum.
            if (s.self_id as usize) < MAX_NODES && index > s.match_indices[s.self_id as usize] {
                s.match_indices[s.self_id as usize] = index;
            }
        }
    }
    changed
}

/// Deliver one MSG_CACHE_STATE frame from the shared `cp_state`
/// fan-in (dispatch-table demux, capped 8/step there — the ledger-
/// precedent bound).
pub fn on_cache_state(s: &mut Commit, msg: &[u8], plen: u16) {
    if let Some(state) = wire::decode_cache_state(&msg[..(plen as usize).min(msg.len())]) {
        s.cp_cache_state = state;
        s.strict_fallback = s.cp_cache_state >= CP_STALE;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Commit` per the module ABI in
/// `fluxor_abi`.
unsafe fn advance_commit(s: &mut Commit) {
    // Compute quorum match index. During joint mode the effective commit
    // index is the minimum of the two medians, so an entry must be
    // replicated to a majority of BOTH sets before it counts as committed.
    // Under a multi-site map a quorum is also `min_sites` sites wide
    // (`quorum_index_sited`; the plain median under a flat one). No voter
    // set yet: nothing has a quorum.
    let quorum_match = if s.current_voters.count() == 0 {
        0
    } else {
        let current_median = quorum_index_sited(&s.match_indices, s.current_voters, s.sites);
        if s.joint_active && s.joint_voters.count() > 0 {
            let joint_median = quorum_index_sited(&s.match_indices, s.joint_voters, s.sites);
            current_median.min(joint_median)
        } else {
            current_median
        }
    };

    // Apply durability mode
    let effective_mode = if s.strict_fallback {
        DUR_STRICT
    } else {
        s.durability_mode
    };

    let new_commit = match effective_mode {
        DUR_STRICT | DUR_GROUP_FSYNC => {
            // Commit only up to what's durably synced
            if quorum_match < s.durable_index {
                quorum_match
            } else {
                s.durable_index
            }
        }
        DUR_RELAXED => quorum_match,
        _ => quorum_match,
    };

    // §5.4.2 current-term gate: while the quorum sits below the current
    // term's first entry, the commit index may not advance by counting.
    // A prior-term entry with quorum can still be legally overwritten by
    // a higher-term leader (Raft Fig. 8); it commits transitively, when
    // the fence entry itself commits.
    if s.term_fence_index > 0 && new_commit > s.committed_index && new_commit < s.term_fence_index {
        emit_committed(s);
        return;
    }

    if new_commit > s.committed_index {
        // Count committed ENTRIES, not advance events: a single advance can
        // jump the commit index by many entries (group fsync), and throughput
        // benchmarks read this as entries committed.
        let advanced = (new_commit - s.committed_index).min(u32::MAX as Index) as u32;
        s.committed_index = new_commit;
        s.commit_advances = s.commit_advances.saturating_add(advanced);
    }
    // Delivery rides the horizon latches (E3/E4), drained by the dispatch
    // table every step — always deliverable, duplicates harmless.
    emit_committed(s);
}

/// Raise the current commit horizon on both latches (E3 apply-side,
/// E4 raft-side). The latches are monotone latest-wins and the
/// dispatch table drains them the same step, so delivery can never
/// fail and no per-consumer retry state is needed. The horizon is the absolute
/// committed high-water, so duplicate raises are harmless.
unsafe fn emit_committed(s: &mut Commit) {
    // raft-side horizon — delivered independently of apply, so commit
    // advances even while apply is busy with a group-commit burst.
    s.raft_commit_out.raise(s.committed_term, s.committed_index);
    // apply-side horizon.
    s.horizon_out.raise(s.committed_term, s.committed_index);
}
