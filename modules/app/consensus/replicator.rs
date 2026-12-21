//! replicator — pipelines AppendEntries to followers, collects acks,
//! and emits match-index + durability updates.
//!
//! Receives batched entries from raft's AE seam ring, frames them as
//! peer RPCs via `net_out` to `peer_router`, and processes
//! `MSG_APPEND_ENTRIES_RESP` envelopes from peers to drive per-peer
//! replication state. Two outputs ride on each successful response:
//!   - the coalesced per-replica match array (to the commit component)
//!     — the follower's `last_log_index`, used for the standard Raft
//!     match-quorum.
//!   - `cross_durability_ack` (to durability's `ack`) — a
//!     synthesized `MSG_FSYNC_ACK` carrying the follower's
//!     `local_wal_durable_index` so the leader's durability ledger
//!     can compute quorum-fsync durability across every voter.
//!
//! Per-step bound (Discipline §5): ≤4 AE fan-outs, ≤8 acks, ≤8 WAL
//! read-back replies, one catch-up sweep over MAX_NODES, ≤4 snapshot
//! chunk forwards.

use super::abi::SyscallTable;
use super::inbox;
use super::seam::SeamRing;
use super::types::*;
use super::{dev_log, dev_millis, lag_shape, ring_metrics, wire, wire_channels};

/// Drain the E2 match seam: copy the coalesced per-replica match
/// indices into `out` and clear the dirty flag. Returns `false` (and
/// leaves `out` untouched) when nothing is pending. The dispatch
/// table's accessor — the composition layer never reads the fields.
pub fn take_matches(s: &mut Repl, out: &mut [Index; MAX_NODES]) -> bool {
    if !s.match_dirty {
        return false;
    }
    s.match_dirty = false;
    *out = s.match_out;
    true
}

/// Drain the learner-progress seam: the per-replica match indices of
/// peers that receive the log but do not vote. Same contract as
/// [`take_matches`], but this array is for raft's promotion gate ONLY —
/// it must never reach `commit::on_match`, where a learner would count
/// toward quorum.
pub fn take_learner_matches(s: &mut Repl, out: &mut [Index; MAX_NODES]) -> bool {
    if !s.learner_match_dirty {
        return false;
    }
    s.learner_match_dirty = false;
    *out = s.learner_match_out;
    true
}

/// Outstanding WAL read-back request slot. Bounded so a slow WAL
/// cannot accumulate unbounded in-flight requests.
const MAX_PENDING_WAL_REQS: usize = 16;

/// Catch-up AppendEntries a peer may have unacknowledged at once. At
/// one, catch-up throughput was one entry per round trip: a follower
/// that lost a single AppendEntries under load (an inbox drop) was fed
/// one entry per round trip while the leader appended hundreds per
/// second, never caught up, and the group stopped committing (a
/// 20000/s QoS 0 run logged `[raft] ae gap` 2930 times against 61
/// `[repl] ae tx`). Eight keeps a lagging peer's stream pipelined while
/// bounding what a NACK re-ships.
const CATCHUP_WINDOW: u8 = 8;

/// How long, in ms, a peer may owe an answer for what it was sent before
/// the leader goes back to the last position the peer reported and sends
/// again from there. Past a healthy round trip, a follower's fsync
/// included; a lost entry that anything follows is found sooner, by the
/// peer's NACK.
const UNANSWERED_MS: u32 = 400;

/// How long, in ms, a peer's answers must have stood still before its NACK
/// means the next entry was lost. A heartbeat names the leader's tip and
/// travels on another channel than the entries, so one that overtakes them
/// is denied by a peer that lacks nothing; under load that is most of them,
/// so the wait spans a round trip with the follower's fsync in it.
const DENIED_MS: u32 = 100;

/// How long, in ms, a catch-up ship may go unacknowledged before its
/// `inflight` slot is given back: comfortably past a healthy ack round
/// trip.
const INFLIGHT_DECAY_MS: u32 = 500;

/// How often, in ms, a leader with peers asks the WAL for its tip + 1
/// (see `Repl::tip_probe_at`).
const TIP_PROBE_MS: u32 = 500;

/// The replicator's clock: `dev_millis` as wrapping `u32` ms, never 0, which
/// marks a clock that is not running.
fn stamp(now: u64) -> u32 {
    (now as u32).max(1)
}

/// Whether the clock read `now` has reached `at`.
fn ms_due(now: u64, at: u32) -> bool {
    (now as u32).wrapping_sub(at) as i32 >= 0
}

/// Milliseconds since `at` at `now`.
fn ms_since(now: u64, at: u32) -> u32 {
    (now as u32).wrapping_sub(at)
}

/// `at` (a [`stamp`]) on the module's `u64` millisecond clock read `now`:
/// `now` once it has passed.
fn ms_abs(now: u64, at: u32) -> u64 {
    let ahead = at.wrapping_sub(now as u32) as i32;
    if ahead <= 0 {
        now
    } else {
        now + ahead as u64
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PeerState {
    /// When `inflight` last stood unanswered from (a [`stamp`]; 0 while
    /// none is, or until the next step starts it). Transit is lossy (a
    /// momentarily-full consumer channel drops the frame and no ack ever
    /// comes), so `inflight` must decay after [`INFLIGHT_DECAY_MS`] or the
    /// catch-up gate deadlocks.
    inflight_at: u32,
    /// The next entry to send: it moves when an entry is sent, not when
    /// the peer answers, so an entry on its way is not read back and sent
    /// again. An answer that denies it (`rewind`) moves it back.
    next_index: Index,
    /// The next entry by the peer's own last answer, `next_index`'s floor.
    answered_next: Index,
    /// Every live entry from here to `Repl::live_tip` was written to this
    /// peer, in order, since it last denied one; 0 before any was.
    stream_from: Index,
    /// Since when `next_index` has been ahead of `answered_next` with no
    /// answer that moved it (a [`stamp`]; 0 while it is not).
    unanswered_at: u32,
    match_index: Index,
    /// Catch-up AppendEntries shipped and not yet answered, capped at
    /// `CATCHUP_WINDOW`.
    inflight: u8,
    active: bool,
    /// Joint-consensus catch-up flag. When a new voter joins via
    /// `CONFIG_CHANGE_OP_JOINT`, the leader marks it as non-voting so its
    /// match_index doesn't count toward quorum until it has replicated up to
    /// a stable point. Promoted to voting once `match_index >=
    /// leader.last_log_index - VOTING_LAG`.
    voting: bool,
    /// Last (term, index) we know lives at `next_index - 1` on this
    /// peer. Used as the `prev_log_*` of the next AE. Updated either
    /// via WAL read-back or by recording the per-batch tip.
    prev_log_index: Index,
    prev_log_term: Term,
    /// When an outstanding snapshot install request's hold ends (a
    /// [`stamp`]; 0 with none outstanding). Non-zero holds this peer's WAL
    /// read-backs: the WAL has already said it no
    /// longer serves the peer's `next_index`, so re-asking every step
    /// only turns each NOT_FOUND into another install request and
    /// another manifest on the wire. A successful ack clears it; the
    /// countdown re-arms the request for a peer whose link is down or
    /// whose install was lost.
    snapshot_hold_until: u32,
    /// When this peer last answered an AppendEntries (ack, nack or
    /// busy), in `dev_millis`; 0 before it has. An install is asked for
    /// only for a peer heard within `Repl::peer_silent_ms`.
    heard_ms: u64,
}

impl PeerState {
    /// The pre-leadership peer slot: every field zero.
    ///
    /// `next_index` MUST start at 0, not 1. It doubles as the "have I ever
    /// replicated to this peer" flag that `drive_catchup` reads
    /// (`next > 0 && next <= tip`): a node that has never led has no idea
    /// where any peer's log ends, so it must not ship AppendEntries. Real
    /// values arrive from `process_acks` / `on_voter_set` once this node is
    /// actually the leader.
    const fn zero() -> Self {
        Self {
            next_index: 0,
            answered_next: 0,
            stream_from: 0,
            unanswered_at: 0,
            match_index: 0,
            inflight: 0,
            inflight_at: 0,
            active: false,
            voting: false,
            prev_log_index: 0,
            prev_log_term: 0,
            snapshot_hold_until: 0,
            heard_ms: 0,
        }
    }
}

/// Take the peers that answered this term's leader since the last call.
pub fn take_answered(s: &mut Repl) -> NodeSet {
    core::mem::replace(&mut s.answered_out, NodeSet::empty())
}

/// How far behind a non-voting peer is allowed to be before it
/// auto-promotes to voting. Aggressive (small) values let the joint
/// transition complete quickly; large values bias toward "the new
/// voter must really be caught up". The Raft paper recommends a
/// single round's worth of log delta as a reasonable default.
const VOTING_LAG_THRESHOLD: u64 = 64;

/// Pending WAL read-back: maps a request_id we issued to the peer
/// that prompted it so the reply can be turned into a targeted AE.
#[derive(Clone, Copy)]
#[repr(C)]
struct PendingWalReq {
    request_id: u32,
    /// Peer that needs the entry. 0xFF means slot is unused.
    peer: u8,
    /// Index requested (= peer.next_index - 1 at issue time).
    wal_index: u64,
    /// When this request went out (a [`stamp`]; 0 until the step's TTL
    /// sweep starts it). The WAL round-trip can span several steps
    /// (module scheduling is not same-step), so an in-flight slot must keep
    /// its `request_id` stable until the reply arrives or the TTL expires —
    /// see `issue_wal_request`.
    born_at: u32,
}

impl PendingWalReq {
    const fn zero() -> Self {
        Self {
            request_id: 0,
            peer: 0xFF,
            wal_index: 0,
            born_at: 0,
        }
    }
}

/// Milliseconds before an unanswered WAL request slot is freed for reissue.
/// Covers a lost round-trip (request or reply dropped on a full
/// channel) without letting the per-step catch-up renudge invalidate a
/// reply that is merely still in transit. Matches the inflight-decay
/// horizon ([`INFLIGHT_DECAY_MS`]).
const PENDING_WAL_REQ_TTL_MS: u32 = 500;

/// Milliseconds a snapshot install request stays outstanding for a peer
/// before the next NOT_FOUND may raise another. One manifest per hold
/// per lagging peer is the ceiling on install traffic; a peer that
/// installs acks well inside it, and one that cannot be reached costs
/// one routed frame per hold instead of one per step.
const SNAPSHOT_REQUEST_HOLD_MS: u32 = 500;

/// Compile-time bound on `Repl`, held once per hosted group.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (9_792 B): fields fit, another table does not.
const REPL_FOOTPRINT_BUDGET: usize = 11 * 1024;
const _: () = assert!(
    core::mem::size_of::<Repl>() <= REPL_FOOTPRINT_BUDGET,
    "Repl exceeds REPL_FOOTPRINT_BUDGET",
);

#[repr(C)]
pub struct Repl {
    // Channels
    /// Per-slot inbox for peer AppendEntries/vote responses. The
    /// engine reads the shared `peer_rx` channel once and routes by the
    /// partitioned envelope's id.
    pub inbox_ack: inbox::Inbox,
    /// Install frames for this group's peers, from durability.
    pub inbox_snap_rx: inbox::Inbox,
    pub in_ack: i32,              // in: responses from peers via peer_router
    pub in_snapshot_rx: i32,      // in: export chunks from the snapshot side
    pub out_net: i32,             // out: RPC frames to peer_router
    pub out_snapshot_import: i32, // out: import chunks to the snapshot side
    pub out_wal_request: i32,     // out: MSG_WAL_ENTRY_REQUEST to wal
    /// out: `MSG_SNAPSHOT_INSTALL_REQUEST`, and the composite's
    /// `MSG_SNAPSHOT_TRIGGER` for an applied `/admin/snapshot`, to the
    /// snapshot side.
    pub out_snapshot_request: i32,
    pub out_cross_durability_ack: i32, // out: synthesized MSG_FSYNC_ACK to durability's ack

    // ── Seams ───────────────────────────────────────────────
    /// E2: coalesced per-replica max of follower match indices —
    /// many acks per step collapse to one array. The dispatch table
    /// drains it via [`take_matches`] and delivers to
    /// `commit::on_match`.
    match_out: [Index; MAX_NODES],
    match_dirty: bool,
    /// Learner progress: the match indices E2 withholds from commit
    /// because the peer does not vote. Drained by
    /// [`take_learner_matches`] into raft's promotion gate, which has no
    /// other view of how far a learner has caught up.
    learner_match_out: [Index; MAX_NODES],
    learner_match_dirty: bool,

    /// E11 seam (the leader-state hint raft already publishes on
    /// `leader_state`, delivered in-module): AppendEntries is a
    /// leader-only RPC. Delivered by the dispatch table right after
    /// raft steps, so it is current for this step's fan-out.
    is_leader: bool,

    // Config
    pub self_id: ReplicaId,
    pub peer_count: u8,
    pub pipeline_depth: u8,
    pub partition_id: u16,
    structural_lag_bytes: u32,

    // Per-peer state
    peers: [PeerState; MAX_NODES],

    /// Last `local_wal_durable_index` we forwarded to
    /// durability's `ack` for each peer. Used to
    /// suppress redundant fsync-ack forwards: AE responses arrive on
    /// every heartbeat round whether or not the follower's durable
    /// index actually advanced, and the ledger already discards
    /// regressions, but we'd rather not burn the channel write either.
    last_forwarded_durable: [Index; MAX_NODES],

    /// Last batch we broadcast — both the (term, index) pair and the
    /// preceding (term, index). Used to populate per-peer prev_log_*
    /// for catch-up AEs without forcing an immediate WAL read-back.
    last_emitted_index: Index,
    /// The last entry raft appended that went to the peers as it was
    /// appended, in this leadership (`PeerState::stream_from`); 0 before one.
    live_tip: Index,
    last_emitted_term: Term,
    last_emitted_prev_index: Index,
    last_emitted_prev_term: Term,

    /// Raft's current term, from the E11 leadership hint. Stamps
    /// catch-up AEs; also the reference for the E13 deposed-leader
    /// term hint below.
    current_term: Term,
    /// raft's cluster epoch: what this group's peer frames carry, and the
    /// only one whose frames it takes.
    cluster_epoch: u32,
    /// Peer frames dropped for another epoch.
    epoch_refused: u32,
    /// Raft's commit index, from the E11 hint — the only legal
    /// `leader_commit` for catch-up AEs.
    commit_hint: Index,
    /// Raft's log tip, from the same hint: what a follower's lag is
    /// measured against.
    log_tip: Index,
    /// E13 seam: highest response term seen above `current_term`.
    /// Drained by the dispatch table into `raft::on_peer_term` so a
    /// deposed leader steps down.
    pub term_hint_out: Option<Term>,
    /// Peers that answered an AppendEntries of the current term since the
    /// dispatch table last took this (`raft::on_answered`).
    answered_out: NodeSet,
    /// Most recent peer that requested a snapshot install — the
    /// forward target for snapshot chunks (broadcast only when unknown).
    snapshot_target: Option<u8>,

    /// Current voter set bitmask from raft. A peer id present here is a
    /// current voter; peers not in the set are either non-existent or
    /// non-voting catch-up.
    current_voters: u8,
    /// Joint voter set bitmask. When `joint_active`, peers in
    /// `joint_voters & !current_voters` are the *new* voters that
    /// need to be promoted from non-voting after catching up.
    joint_voters: u8,
    joint_active: bool,

    // Pending WAL read-back requests issued for catch-up.
    pending: [PendingWalReq; MAX_PENDING_WAL_REQS],
    next_request_id: u32,

    // Metrics
    rpcs_sent: u32,
    acks_received: u32,
    nacks_received: u32,
    /// Tip probing: the raft entries stream is best-effort (its emit
    /// drops silently when the ring is momentarily full and there
    /// is no re-emit), so `last_emitted_index` can freeze behind the
    /// WAL. A periodic read-back for tip+1 against the local WAL
    /// advances the tip from the durable source instead.
    tip_probe_at: u32,
    /// Consecutive leader steps that bailed out because `last_emitted_index`
    /// is still 0 — i.e. the WAL has never answered a tip probe, so this
    /// leader is replicating nothing. Reset the moment a tip resolves.
    tip_unresolved: u32,
    /// Since when the tip has been unresolved (a [`stamp`]; 0 while it is
    /// resolved), and whether the alarm for it has been raised.
    tip_unresolved_at: u32,
    tip_alarmed: bool,
    /// Snapshot-install escalations that could not be emitted because
    /// `snapshot_request` is unwired. Non-zero means some follower is beyond
    /// this WAL's read-back retention and CANNOT be recovered by this graph.
    snapshot_escalations_dropped: u32,
    /// How long a peer may go unheard and still be asked an install for:
    /// three heartbeat intervals (set at arm). A live follower answers
    /// every heartbeat. One that has gone silent is down or unreachable,
    /// and an install begun now is lost: peer_router has no link to carry
    /// it, and with an app state machine durability does not begin
    /// another for that peer until the first could have landed
    /// (`XFER_INSTALL_MS`), so the rejoin would wait that long. The hold
    /// still arms, so the request is raised from the first NOT_FOUND after
    /// the peer answers again.
    pub peer_silent_ms: u64,
    /// Failure responses due to follower WAL backpressure (busy), counted
    /// separately from divergence NACKs so the in-flight gauge stays exact
    /// and a backpressure storm doesn't masquerade as log divergence.
    backpressure_responses: u32,
    pub catchup_sent: u32,

    /// A routed install frame (`MSG_INSTALL_SNAPSHOT_TO`) the peer link had
    /// no room for: sent before anything else is forwarded, so a transfer
    /// is never cut by a dropped frame (the follower's offset gate would
    /// discard the rest and the stream would start over).
    fwd_held: bool,
    fwd_target: u8,
    fwd_len: u16,
    fwd_buf: [u8; FWD_FRAME_MAX],
    /// An install frame from the leader durability's import had no room
    /// for: written before more is taken.
    import_held: bool,
    import_type: u8,
    import_len: u16,
    import_buf: [u8; FWD_FRAME_MAX],

    // Scratch
    msg_buf: [u8; 4096],
}

/// One install frame of a portable transfer, header and body.
const FWD_FRAME_MAX: usize = wire::INSTALL_SNAPSHOT_HDR + wire::XFER_CHUNK_BODY;

/// Initialise every field to its pre-param default. Channel handles
/// and params are assigned by `mod.rs` afterwards; `arm` runs the
/// post-param boot logic.
pub fn init(s: &mut Repl) {
    s.inbox_ack = inbox::Inbox::new();
    s.inbox_snap_rx = inbox::Inbox::new();
    s.in_ack = -1;
    s.in_snapshot_rx = -1;
    s.out_net = -1;
    s.out_snapshot_import = -1;
    s.out_wal_request = -1;
    s.out_snapshot_request = -1;
    s.out_cross_durability_ack = -1;
    s.match_out = [0; MAX_NODES];
    s.match_dirty = false;
    s.learner_match_out = [0; MAX_NODES];
    s.learner_match_dirty = false;
    s.is_leader = false;
    s.self_id = 0;
    s.peer_count = 0;
    s.pipeline_depth = 8;
    s.partition_id = 0;
    s.structural_lag_bytes = 256 * 1024 * 1024;
    s.peers = [PeerState::zero(); MAX_NODES];
    s.last_forwarded_durable = [0; MAX_NODES];
    s.last_emitted_index = 0;
    s.live_tip = 0;
    s.last_emitted_term = 0;
    s.current_term = 0;
    s.cluster_epoch = 0;
    s.epoch_refused = 0;
    s.commit_hint = 0;
    s.log_tip = 0;
    s.term_hint_out = None;
    s.answered_out = NodeSet::empty();
    s.snapshot_target = None;
    s.fwd_held = false;
    s.import_held = false;
    s.last_emitted_prev_index = 0;
    s.last_emitted_prev_term = 0;
    s.current_voters = 0;
    s.joint_voters = 0;
    s.joint_active = false;
    s.pending = [PendingWalReq::zero(); MAX_PENDING_WAL_REQS];
    s.next_request_id = 1;
    s.rpcs_sent = 0;
    s.acks_received = 0;
    s.nacks_received = 0;
    s.tip_probe_at = 0;
    s.tip_unresolved = 0;
    s.tip_unresolved_at = 0;
    s.tip_alarmed = false;
    s.snapshot_escalations_dropped = 0;
    s.peer_silent_ms = 450;
    s.backpressure_responses = 0;
    s.catchup_sent = 0;
    for b in s.msg_buf.iter_mut() {
        *b = 0;
    }
}

/// Post-param boot logic: peer activation + init logs. Called by
/// `mod.rs` after channel handles and params are in place.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub unsafe fn arm(s: &mut Repl, sys: &SyscallTable) {
    // Activate peer slots. Initial set: 0..peer_count exclusive
    // of self. Every initial peer is voting; non-voting state is
    // entered only when a joint-consensus add brings a new peer
    // online (see `on_voter_set`).
    for i in 0..s.peer_count as usize {
        if i < MAX_NODES && i != s.self_id as usize {
            s.peers[i].active = true;
            s.peers[i].voting = true;
        }
    }

    // Log channel handles for debugging
    if s.out_net >= 0 {
        dev_log(sys, 3, b"[repl] net ok".as_ptr(), 13);
    } else {
        dev_log(sys, 3, b"[repl] net -1".as_ptr(), 13);
    }
    dev_log(sys, 3, b"[repl] init".as_ptr(), 11);
}

/// Deliver raft's current leadership state (E11). Message-shaped
/// per Discipline §2: the dispatch table calls this after `raft::step`
/// and before `replicator::step`, so the replicator acts on the
/// leadership state raft holds THIS step. `term` stamps catch-up AEs — a
/// stale term is rejected by followers already at the new term, which
/// livelocks NACK/read-back on an idle cluster. `commit` is the ONLY value
/// `leader_commit` may carry: shipping the log tip lets followers apply
/// uncommitted entries the next leader may legally truncate. `tip` is
/// raft's last log index, for the lag measures.
/// `epoch` is the cluster epoch peer frames carry and must carry.
pub fn on_leader_state(
    s: &mut Repl,
    is_leader: bool,
    term: Term,
    commit: Index,
    tip: Index,
    epoch: u32,
) {
    s.cluster_epoch = epoch;
    if is_leader && !(s.is_leader && s.current_term == term) {
        forget_progress(s);
    }
    s.is_leader = is_leader;
    s.current_term = term;
    s.commit_hint = commit;
    s.log_tip = tip;
}

/// Taking office: drop what was learned of the peers' logs under an
/// earlier leadership. Another leader may since have replaced entries a
/// peer had matched, so an old match index is not evidence in the new
/// term, and the commit tally, which cleared its own copy, would be
/// handed it again. `next_index` 0 waits for the peer's first answer to
/// say where its log ends.
fn forget_progress(s: &mut Repl) {
    for p in s.peers.iter_mut() {
        p.match_index = 0;
        p.next_index = 0;
        p.answered_next = 0;
        p.stream_from = 0;
        p.unanswered_at = 0;
        p.inflight = 0;
        p.inflight_at = 0;
        p.snapshot_hold_until = 0;
    }
    s.live_tip = 0;
    s.match_out = [0; MAX_NODES];
    s.match_dirty = false;
    s.learner_match_out = [0; MAX_NODES];
    s.learner_match_dirty = false;
    s.last_forwarded_durable = [0; MAX_NODES];
}

/// The peer holds everything through `index`. Live entries follow it
/// unbroken from `stream_from`, so when that run starts no later than the
/// next entry, all of it is on its way and none needs a read-back.
fn note_answer(p: &mut PeerState, live_tip: Index, index: Index) {
    let next = index.saturating_add(1);
    if next > p.answered_next {
        p.answered_next = next;
        p.unanswered_at = 0;
    }
    p.next_index = p.next_index.max(next);
    if p.stream_from != 0 && p.stream_from <= next {
        p.next_index = p.next_index.max(live_tip.saturating_add(1));
    }
}

/// Send again from `next`: the peer lacks it, so it refused, or will,
/// every later entry already sent.
fn rewind(p: &mut PeerState, live_tip: Index, next: Index) {
    p.next_index = next;
    p.answered_next = next;
    p.stream_from = live_tip.saturating_add(1);
    p.unanswered_at = 0;
}

/// The peer denied an append, its log ending before `next`. True when the
/// entries from there are to be sent again: they never were, or the peer
/// gave up ground, or it has stood still for `DENIED_MS` since.
fn note_denied(p: &mut PeerState, live_tip: Index, next: Index, now: u64) -> bool {
    if next > p.answered_next {
        p.unanswered_at = 0;
        p.answered_next = next;
    }
    let on_its_way = p.next_index > next && next == p.answered_next;
    let stood = p.unanswered_at != 0 && ms_since(now, p.unanswered_at) >= DENIED_MS;
    if on_its_way && !stood {
        return false;
    }
    rewind(p, live_tip, next);
    true
}

/// Live entry `index` was offered to the peer; `sent` when it was written.
fn note_live(p: &mut PeerState, live_tip: Index, index: Index, sent: bool) {
    if !sent {
        p.stream_from = index.saturating_add(1);
        return;
    }
    if p.stream_from == 0 || (index != live_tip && index != live_tip.saturating_add(1)) {
        p.stream_from = index;
    }
    if p.next_index == index {
        p.next_index = index.saturating_add(1);
    }
}

/// The worst lag among the followers intake should wait for, in entries
/// (`lag_shape::follower_lag`); 0 on a node that does not lead.
pub fn shaping_lag(s: &Repl, now: u64) -> u64 {
    if !s.is_leader {
        return 0;
    }
    let mut worst = 0;
    for p in s.peers.iter().filter(|p| p.active) {
        let live = p.heard_ms != 0 && now.saturating_sub(p.heard_ms) <= s.peer_silent_ms;
        worst = worst.max(lag_shape::follower_lag(
            s.log_tip,
            p.match_index,
            p.voting,
            live,
        ));
    }
    worst
}

/// One replicator step. `ae` is raft's AppendEntries outbox ring (E1),
/// drained here at the declared ≤4/step bound. Voter-set updates are
/// delivered by the dispatch table via [`on_voter_set`] BEFORE this
/// step runs, so peer activation state is current before the AE
/// responses below are processed.
///
/// # Safety
///
/// Caller must hold exclusive component borrows and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub unsafe fn step(s: &mut Repl, ae: &mut SeamRing<8192>, sys: &SyscallTable) {
    // 1. Process inbound entries from raft → fan out to peers
    replicate_entries(s, sys, ae);

    // 2. Process ack responses from peers
    let now = dev_millis(sys);
    process_acks(s, sys, now);

    // 3. WAL read-back replies are delivered by the dispatch table's
    //    entry_reply demux via `on_wal_reply` (bit-31-clear request-id
    //    half) and turned into targeted AEs there.

    // 3b. Periodic catch-up driver: nudge every lagging follower toward
    //     the leader's tip each tick, independent of ack timing. The
    //     periodic AE fan-out only ever sends the TIP, so a follower that
    //     fell behind (failover, transient drop) relies entirely on
    //     targeted read-backs; driving them here (not just on ack events)
    //     keeps catch-up converging even when a follower's acks stall
    //     under load. Deduped by the pending table, so this can't pile up.
    drive_catchup(s, sys, now);

    // 4. Forward snapshot chunks
    forward_snapshots(s, sys);
}

/// Sampled replication timeline line (indexes divisible by 32), so an
/// entry's send, ack and commit can be read off the log side by side.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn log_idx(sys: &SyscallTable, tag: &[u8], partition: u16, idx: u64, extra: u32) {
    let mut line = [0u8; 72];
    let mut pos = super::log_fmt::log_field(&mut line, 0, tag, u32::from(partition));
    pos = super::log_fmt::log_field(&mut line, pos, b" idx=", idx.min(u32::MAX as u64) as u32);
    pos = super::log_fmt::log_field(&mut line, pos, b" x=", extra);
    pos = super::log_fmt::log_field(
        &mut line,
        pos,
        b" ms=",
        (super::dev_millis(sys) & 0xFFFF_FFFF) as u32,
    );
    super::dev_log(sys, 3, line.as_ptr(), pos);
}

unsafe fn replicate_entries(s: &mut Repl, sys: &SyscallTable, ae: &mut SeamRing<8192>) {
    // Process up to 4 entries per step
    for _ in 0..4 {
        if ae.is_empty() {
            break;
        }

        // Check output readiness (gate kept before each pop so a frame
        // is never consumed from the ring while `net_out` is full).
        if !wire_channels::writable(sys, s.out_net) {
            break;
        }

        let (msg_type, plen) = match ae.pop(&mut s.msg_buf) {
            Some(v) => v,
            None => break,
        };
        if msg_type != wire::MSG_APPEND_ENTRIES || (plen as usize) < wire::AE_HDR_LEN {
            continue;
        }

        let mut live = 0;
        // Snapshot the AE header so we can record the per-peer
        // prev_log_* tip for catch-up retries.
        if let Some((_term, _leader, prev_idx, prev_term, _lc, ent_term, ent_idx)) =
            wire::decode_append_entries(&s.msg_buf[..plen as usize])
        {
            // Heartbeat-style AE has ent_idx == 0 — don't bump our tip.
            if ent_idx != 0 {
                live = ent_idx;
                s.last_emitted_prev_index = prev_idx;
                s.last_emitted_prev_term = prev_term;
                s.last_emitted_index = ent_idx;
                s.last_emitted_term = ent_term;
                if ent_idx & 31 == 0 {
                    log_idx(sys, b"[repl] ae tx p=", s.partition_id, ent_idx, 0);
                }
            }
        }

        // Fan out to each active peer with a routed envelope so
        // peer_router can demux to the correct connection.
        let payload = &s.msg_buf[..plen as usize];
        for i in 0..MAX_NODES {
            if !s.peers[i].active {
                continue;
            }
            if i == s.self_id as usize {
                continue;
            }
            let w = wire_channels::channel_write_rpc(
                sys,
                s.out_net,
                i as u8,
                s.partition_id,
                wire::MSG_APPEND_ENTRIES,
                payload,
                s.cluster_epoch,
            );
            if w > 0 {
                s.rpcs_sent += 1;
            } else {
                dev_log(sys, 3, b"[repl] send fail".as_ptr(), 16);
            }
            if live != 0 {
                note_live(&mut s.peers[i], s.live_tip, live, w > 0);
            }
        }
        if live != 0 {
            s.live_tip = live;
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` (or shared
/// `&Repl` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn process_acks(s: &mut Repl, sys: &SyscallTable, now: u64) {
    if s.in_ack < 0 {
        return;
    }

    // An install frame still owed to durability goes first; nothing more
    // is taken until it lands (on a follower only install frames arrive
    // here, so nothing else waits behind it).
    if s.import_held {
        let n = wire_channels::channel_write_partitioned(
            sys,
            s.out_snapshot_import,
            s.partition_id,
            s.import_type,
            &s.import_buf[..s.import_len as usize],
        );
        if n <= 0 {
            return;
        }
        s.import_held = false;
    }
    // Acks arrive pre-routed in this slot's inbox: the engine reads the
    // shared `peer_rx` channel once and matches the 5-byte partitioned
    // envelope's partition_id, so nothing here belongs to another group.
    for _ in 0..8 {
        let Some((msg_type, plen)) = s.inbox_ack.next(sys, &mut s.msg_buf) else {
            break;
        };
        if plen == 0 && msg_type == 0 {
            break;
        }
        // Another epoch's replica is no member of this group
        // (`raft::admit_epoch`): nothing it reports counts, and nothing it
        // streams is installed.
        let Some((plen, epoch)) = wire::split_rpc_epoch(&s.msg_buf[..plen as usize]) else {
            continue;
        };
        if epoch != s.cluster_epoch {
            s.epoch_refused = s.epoch_refused.wrapping_add(1);
            continue;
        }
        let plen = plen as u16;
        if plen < 17 {
            continue;
        }

        match msg_type {
            wire::MSG_APPEND_ENTRIES_RESP => {
                // Debug level: fires per AppendEntries response — hot path.
                dev_log(sys, 4, b"[repl] ack".as_ptr(), 10);
                let (term, index, replica, success, durable_index, busy) =
                    match wire::decode_append_entries_resp(&s.msg_buf[..plen as usize]) {
                        Some(v) => v,
                        None => continue,
                    };
                if success && index & 31 == 0 {
                    log_idx(
                        sys,
                        b"[repl] ack rx p=",
                        s.partition_id,
                        index,
                        u32::from(replica),
                    );
                }

                if (replica as usize) < MAX_NODES {
                    s.peers[replica as usize].heard_ms = dev_millis(sys);
                }

                // E13: a response term above ours means we are deposed
                // (Raft §5.1). Latch the highest such term for raft — the
                // dispatch table drains it at the top of the NEXT step,
                // before raft steps — and stop treating this response as
                // replication feedback.
                if term > s.current_term && s.current_term > 0 {
                    match s.term_hint_out {
                        Some(t) if t >= term => {}
                        _ => s.term_hint_out = Some(term),
                    }
                    continue;
                }

                // An answer from an earlier term is about the log this
                // node led with then.
                if term < s.current_term {
                    continue;
                }
                // Ack, nack and busy alike: the peer is there, and takes
                // this node for its leader.
                if (replica as usize) < MAX_NODES {
                    s.answered_out.insert(replica);
                }

                // Forward the follower's `local_wal_durable_index` to
                // the leader's durability `ack` as a synthesized
                // MSG_FSYNC_ACK keyed by the follower's replica id.
                // Only strictly-advancing values are forwarded, to keep
                // the channel quiet on steady-state heartbeats — the
                // ledger drops regressions too, but there is no reason to
                // burn the write.
                if (replica as usize) < MAX_NODES
                    && durable_index > s.last_forwarded_durable[replica as usize]
                    && s.out_cross_durability_ack >= 0
                    && wire_channels::writable(sys, s.out_cross_durability_ack)
                {
                    let mut ack = [0u8; 17];
                    wire::encode_fsync_ack(&mut ack, term, durable_index, replica);
                    let w = wire_channels::channel_write_partitioned(
                        sys,
                        s.out_cross_durability_ack,
                        s.partition_id,
                        wire::MSG_FSYNC_ACK,
                        &ack[..17],
                    );
                    // Only mark forwarded on a CONFIRMED write: the
                    // strictly-advancing filter above suppresses any
                    // re-send, so recording a failed write here would
                    // permanently drop this follower's fsync evidence
                    // and stall quorum-fsync commit on a quiescent tail.
                    if w > 0 {
                        s.last_forwarded_durable[replica as usize] = durable_index;
                    }
                }

                if (replica as usize) < MAX_NODES && s.peers[replica as usize].active {
                    if success {
                        // Snapshot before mutating; only forward when
                        // we make actual progress so the commit quorum
                        // index doesn't see redundant entries
                        // for the same match_index.
                        let prev_match = s.peers[replica as usize].match_index;
                        let was_voting = s.peers[replica as usize].voting;
                        let peer = &mut s.peers[replica as usize];
                        if peer.inflight > 0 {
                            peer.inflight -= 1;
                        }
                        peer.inflight_at = 0;
                        // A successful ack places the peer: whatever
                        // install was outstanding is either done or
                        // no longer the shortest path forward.
                        peer.snapshot_hold_until = 0;
                        if index > peer.match_index {
                            peer.match_index = index;
                        }
                        note_answer(peer, s.live_tip, index);
                        // Forward match update to commit ONLY when this peer
                        // is currently a voter. New voters joining via joint
                        // consensus catch up in non-voting state first;
                        // their match_index doesn't enter the quorum median
                        // until they're promoted. E2 seam: coalesced
                        // per-replica max + dirty flag.
                        if was_voting && index > prev_match {
                            let r = replica as usize;
                            if index > s.match_out[r] {
                                s.match_out[r] = index;
                            }
                            s.match_dirty = true;
                        } else if !was_voting && index > prev_match {
                            // A learner's progress never reaches commit,
                            // but raft's ADD_VOTER gate must see it: the
                            // gate judges "caught up" from this alone.
                            let r = replica as usize;
                            if index > s.learner_match_out[r] {
                                s.learner_match_out[r] = index;
                            }
                            s.learner_match_dirty = true;
                        }
                        // Auto-promote: a non-voting peer that's caught
                        // up to within `VOTING_LAG_THRESHOLD` of the
                        // leader's tip becomes a full voter.
                        maybe_promote(s, sys, replica);
                        // Proactive catch-up: if this peer is still behind the
                        // leader's tip, pipeline the next missing entries NOW
                        // via WAL read-backs instead of waiting for the
                        // periodic tip-broadcast to NACK. Converges a lagging
                        // follower in O(gap / window) round trips.
                        nudge_catchup(s, sys, replica);
                        // Count the ack ONLY on success — failures are counted
                        // below — so the in-flight gauge retires each RPC once.
                        s.acks_received = s.acks_received.saturating_add(1);
                    } else if busy {
                        // Follower WAL backpressure, NOT log divergence: the
                        // entry was rejected only because the follower's WAL
                        // channel was momentarily full. Release the in-flight
                        // slot and send the SAME entry again: the one after
                        // the peer's tip, when `next_index` had moved past it.
                        let peer = &mut s.peers[replica as usize];
                        if peer.inflight > 0 {
                            peer.inflight -= 1;
                        }
                        peer.inflight_at = 0;
                        if peer.next_index > index.saturating_add(1) {
                            rewind(peer, s.live_tip, index.saturating_add(1));
                        }
                        s.backpressure_responses = s.backpressure_responses.saturating_add(1);
                    } else {
                        // NACK: follower's log doesn't agree with our
                        // prev_log_* at this index (a gap because it's behind,
                        // or a conflict it just truncated). The reply carries
                        // the follower's CURRENT last_log_index — which, after
                        // it handled this AE, is authoritative for "what I
                        // have". Set next_index = that + 1 directly rather than
                        // decrementing by one: the decrement dance can roll
                        // next_index BACK below real progress when a stale
                        // tip-broadcast NACK arrives after a catch-up entry
                        // already advanced the follower (the periodic send
                        // fans the tip to every peer regardless of next_index).
                        let peer = &mut s.peers[replica as usize];
                        if peer.inflight > 0 {
                            peer.inflight -= 1;
                        }
                        peer.inflight_at = 0;
                        s.nacks_received = s.nacks_received.saturating_add(1);
                        let new_next = index.saturating_add(1).max(1);
                        // Read back the entry the follower is MISSING — the one
                        // at next_index (the first it doesn't have), NOT
                        // next_index-1 (an entry it already holds, which would
                        // replay idempotently and never advance it).
                        if note_denied(peer, s.live_tip, new_next, now) {
                            issue_wal_request(s, sys, replica, new_next);
                        }
                    }
                }
            }
            wire::MSG_HEARTBEAT_RESP | wire::MSG_REQUEST_VOTE_RESP | wire::MSG_PRE_VOTE_RESP => {
                // Vote/heartbeat responses reach raft on its own `rpc`
                // input via the peer surface; nothing to do here.
            }
            wire::MSG_INSTALL_SNAPSHOT | wire::MSG_SNAPSHOT_CHUNK => {
                // Inbound snapshot chunk from leader. Forward to the
                // snapshot side via out_snapshot_import so it can accumulate
                // / install.
                if s.out_snapshot_import >= 0 {
                    // Partitioned: one durability instance imports for K
                    // groups, so the chunk names its group. A frame with
                    // no room is held, not dropped: a gap in the stream
                    // costs the whole transfer.
                    let n = wire_channels::channel_write_partitioned(
                        sys,
                        s.out_snapshot_import,
                        s.partition_id,
                        msg_type,
                        &s.msg_buf[..plen as usize],
                    );
                    if n <= 0 && (plen as usize) <= FWD_FRAME_MAX {
                        s.import_buf[..plen as usize].copy_from_slice(&s.msg_buf[..plen as usize]);
                        s.import_len = plen;
                        s.import_type = msg_type;
                        s.import_held = true;
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Nudge every active follower that is behind the leader's tip toward it via
/// a targeted WAL read-back. Idempotent per tick: `issue_wal_request` dedups
/// by `(peer, index)` and the table caps in-flight requests, so calling this
/// every step just keeps the catch-up pipeline primed without flooding.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines per
/// `fluxor_abi`.
unsafe fn drive_catchup(s: &mut Repl, sys: &SyscallTable, now: u64) {
    // TTL sweep: free request slots whose round-trip evidently died
    // (request or reply dropped on a full channel) so the renudge below
    // can reissue them. In-transit replies keep their slot — and its
    // request_id — untouched. Runs before every early return so slots
    // age even while no peer is active.
    for slot in s.pending.iter_mut() {
        if slot.peer != 0xFF {
            if slot.born_at == 0 {
                slot.born_at = stamp(now);
            } else if ms_since(now, slot.born_at) >= PENDING_WAL_REQ_TTL_MS {
                *slot = PendingWalReq::zero();
            }
        }
    }

    // Inflight decay (see PeerState::inflight_at). Must run before every
    // early return below, or a slot left at inflight >= 1 across an
    // unresolved tip or a leadership change never ages out and blocks that
    // peer's catch-up.
    for i in 0..MAX_NODES {
        if s.peers[i].inflight > 0 {
            if s.peers[i].inflight_at == 0 {
                s.peers[i].inflight_at = stamp(now);
            } else if ms_since(now, s.peers[i].inflight_at) >= INFLIGHT_DECAY_MS {
                s.peers[i].inflight = 0;
                s.peers[i].inflight_at = 0;
            }
        }
        if s.peers[i].snapshot_hold_until != 0 && ms_due(now, s.peers[i].snapshot_hold_until) {
            s.peers[i].snapshot_hold_until = 0;
        }
    }

    // AppendEntries is leader-only. A follower (or a demoted ex-leader,
    // whose `next_index` values survive the transition) must not ship
    // catch-up AEs: they carry the CURRENT term, and a leader receiving an
    // AE at its own term steps down. The tip probe is gated with it —
    // `last_emitted_index` only feeds the catch-up path.
    if !s.is_leader {
        return;
    }

    // A genuine single-voter graph has no catch-up work. Avoid probing WAL
    // tip+1 forever: those random reads move the shared descriptor and burn
    // the same hot core as durable appends.
    if !s.peers.iter().any(|peer| peer.active) {
        return;
    }

    // Tip probe (see `tip_probe_at`): every TIP_PROBE_MS ask the WAL for
    // tip+1. PROBE_PEER replies advance the tip; the true tip is answered
    // "not here yet" and costs one small round-trip.
    if s.tip_probe_at == 0 || ms_due(now, s.tip_probe_at) {
        s.tip_probe_at = stamp(now.saturating_add(u64::from(TIP_PROBE_MS)));
        let probe_idx = s.last_emitted_index.saturating_add(1);
        issue_wal_request(s, sys, PROBE_PEER, probe_idx);
    }
    let tip = s.last_emitted_index;
    if tip == 0 {
        // A leader that cannot learn its own tip replicates NOTHING, and
        // every other signal (role, term, heartbeats, peer connections)
        // looks healthy. Count the stall so "no catch-up work" and "the WAL
        // never answered my probe" are distinguishable, and say so once it
        // is clearly not a cold start.
        s.tip_unresolved = s.tip_unresolved.saturating_add(1);
        if s.tip_unresolved_at == 0 {
            s.tip_unresolved_at = stamp(now);
        }
        if !s.tip_alarmed && ms_since(now, s.tip_unresolved_at) >= TIP_UNRESOLVED_ALARM_MS {
            s.tip_alarmed = true;
            dev_log(
                sys,
                1,
                b"[repl] tip unresolved - not replicating".as_ptr(),
                38,
            );
        }
        return;
    }
    s.tip_unresolved = 0;
    s.tip_unresolved_at = 0;
    s.tip_alarmed = false;
    for i in 0..MAX_NODES {
        if i == s.self_id as usize {
            continue;
        }
        if !s.peers[i].active {
            continue;
        }
        let peer = &mut s.peers[i];
        if peer.next_index > peer.answered_next {
            if peer.unanswered_at == 0 {
                peer.unanswered_at = stamp(now);
            } else if ms_since(now, peer.unanswered_at) >= UNANSWERED_MS && peer.answered_next != 0
            {
                let from = peer.answered_next;
                rewind(peer, s.live_tip, from);
            }
        } else {
            peer.unanswered_at = 0;
        }
        nudge_catchup(s, sys, i as u8);
    }
}

/// Ask the WAL for the entries `peer` is missing, from its `next_index`
/// up to the tip, as many as the catch-up window has room for. Each
/// reply ships one AppendEntries; the window bounds how many are
/// unanswered. Idempotent per step — `issue_wal_request` dedups by
/// `(peer, index)` and refuses past the window — so calling this every
/// step keeps the pipeline primed without flooding.
///
/// # Safety
///
/// As `issue_wal_request`.
unsafe fn nudge_catchup(s: &mut Repl, sys: &SyscallTable, peer: u8) {
    let Some(state) = s.peers.get(peer as usize) else {
        return;
    };
    if !state.active {
        return;
    }
    let next = state.next_index;
    let tip = s.last_emitted_index;
    // `next == 0` is a peer this node has never replicated to (see
    // `PeerState::zero`); it must not be probed at index 0.
    if next == 0 || next > tip {
        return;
    }
    // What was shipped and not answered already fills part of the window.
    let room = u64::from(CATCHUP_WINDOW.saturating_sub(state.inflight));
    let last = tip.min((next + room).saturating_sub(1));
    let mut idx = next;
    while idx <= last {
        issue_wal_request(s, sys, peer, idx);
        idx += 1;
    }
}

/// Pseudo peer id for tip probes (never a real replica slot).
const PROBE_PEER: u8 = 0xFE;

/// Milliseconds the tip may stay unresolved on a leader before we log.
/// Probes go out every [`TIP_PROBE_MS`], so this is several probe intervals
/// — well past any cold start, and only reached when the WAL genuinely
/// never replies.
const TIP_UNRESOLVED_ALARM_MS: u32 = 2000;

unsafe fn issue_wal_request(s: &mut Repl, sys: &SyscallTable, peer: u8, wal_index: u64) {
    if s.out_wal_request < 0 || wal_index == 0 {
        return;
    }
    // Catch-up gating: with a window of catch-up AEs unacknowledged,
    // don't reissue for this peer — the per-step renudge would
    // otherwise re-read and re-ship the same entries every tick until
    // the acks round-trip. Probes are exempt (they don't ship).
    if peer != PROBE_PEER && (peer as usize) < MAX_NODES {
        let state = &s.peers[peer as usize];
        if state.inflight >= CATCHUP_WINDOW || state.snapshot_hold_until != 0 {
            return;
        }
    }

    // A request for this (peer, index) is already in flight: leave it
    // alone. Reassigning a fresh `request_id` here would invalidate the
    // reply currently in transit — the WAL round-trip spans steps, and
    // this function is renudged every step, so recycling live slots
    // livelocks catch-up (every reply arrives with a stale id and is
    // dropped). A lost round-trip is recovered by the slot TTL sweep in
    // `drive_catchup`.
    for slot in s.pending.iter() {
        if slot.peer == peer && slot.wal_index == wal_index {
            return;
        }
    }
    let mut slot_idx: Option<usize> = None;
    for (i, slot) in s.pending.iter().enumerate() {
        if slot.peer == 0xFF {
            slot_idx = Some(i);
            break;
        }
    }
    let slot_idx = match slot_idx {
        Some(i) => i,
        None => return, // table full — wait for in-flight to drain
    };

    let request_id = s.next_request_id;
    // Stay in the bit-31-CLEAR half of the shared entry_request id
    // namespace: bit 31 marks apply's refetch ids (see
    // apply::ENTRY_REQUEST_ID_BIT), and the mod.rs reply demux routes
    // on it. An unmasked wrap into that half would misroute every
    // WAL reply until the counter wraps again.
    s.next_request_id = (s.next_request_id.wrapping_add(1) & 0x7FFF_FFFF).max(1);
    s.pending[slot_idx] = PendingWalReq {
        request_id,
        peer,
        wal_index,
        born_at: 0,
    };

    if !wire_channels::writable(sys, s.out_wal_request) {
        // Channel full — free the slot so we retry next tick.
        s.pending[slot_idx] = PendingWalReq::zero();
        return;
    }
    let mut req = [0u8; wire::WAL_ENTRY_REQUEST_LEN];
    wire::encode_wal_entry_request(&mut req, request_id, wal_index);
    wire_channels::channel_write_partitioned(
        sys,
        s.out_wal_request,
        s.partition_id,
        wire::MSG_WAL_ENTRY_REQUEST,
        &req,
    );
}

/// Deliver a voter-set update from raft (seam E10). Activates new peers in
/// non-voting state and drops removed peers cleanly.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub unsafe fn on_voter_set(
    s: &mut Repl,
    sys: &SyscallTable,
    current: u8,
    joint: u8,
    joint_active: bool,
    learners: u8,
) {
    s.current_voters = current;
    s.joint_voters = joint;
    s.joint_active = joint_active;
    // Activate any peer in either voter set OR the learner set;
    // deactivate peers dropped from all three. Learners are activated
    // here and NOWHERE else that matters: this module ships them the
    // log, and no quorum tally in the graph reads `learners`, so a
    // learner can never contribute to a commit, a durability proof or
    // an election.
    let union = current | joint | learners;
    for id in 0..MAX_NODES as u8 {
        if id == s.self_id {
            continue;
        }
        let i = id as usize;
        let in_union = (union & (1u8 << id)) != 0;
        if in_union && !s.peers[i].active {
            // New peer: activate, start at last_log_index + 1
            // for the leader's known log tip, non-voting until
            // caught up.
            s.peers[i] = PeerState {
                next_index: s.last_emitted_index.max(1),
                answered_next: s.last_emitted_index.max(1),
                stream_from: 0,
                unanswered_at: 0,
                match_index: 0,
                inflight: 0,
                inflight_at: 0,
                active: true,
                voting: false,
                prev_log_index: 0,
                prev_log_term: 0,
                snapshot_hold_until: 0,
                heard_ms: 0,
            };
            dev_log(sys, 3, b"[repl] new peer".as_ptr(), 15);
        } else if !in_union && s.peers[i].active {
            // Removed peer: drop active flag so no further AEs
            // are sent to it. Match-index history is left in
            // place in case a re-add happens.
            s.peers[i].active = false;
            s.peers[i].voting = false;
            dev_log(sys, 3, b"[repl] drop peer".as_ptr(), 16);
        }
        // An already-active non-voting peer keeps its flag here:
        // promotion is `maybe_promote`'s call, once match_index is close
        // enough to the tip AND the peer is in `current_voters`.
    }
}

/// Promote a non-voting peer to voting once its match_index is
/// within `VOTING_LAG_THRESHOLD` of the leader's last-emitted tip.
/// Called from the AE-success branch in `process_acks`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn maybe_promote(s: &mut Repl, sys: &SyscallTable, peer: u8) {
    let i = peer as usize;
    if i >= MAX_NODES {
        return;
    }
    if !s.peers[i].active || s.peers[i].voting {
        return;
    }
    if s.last_emitted_index == 0 {
        return;
    }
    let lag = s.last_emitted_index.saturating_sub(s.peers[i].match_index);
    if lag <= VOTING_LAG_THRESHOLD {
        // A voter of either configuration counts. In `C_old,new` every
        // decision needs a majority of BOTH sets, and the new set's
        // members are exactly what makes up its majority: holding a new
        // voter's match back until `C_new` committed would leave
        // `C_new` itself waiting on that majority — which, when an old
        // voter has failed (the replacement this transition exists
        // for), only the new voter can complete. The leader's
        // ADD_VOTER gate already refused a learner that was not caught
        // up. A learner (in neither set) never counts.
        let bit = 1u8 << peer;
        let in_joint = s.joint_active && (s.joint_voters & bit) != 0;
        if (s.current_voters & bit) != 0 || in_joint {
            s.peers[i].voting = true;
            // Its match so far was withheld while it did not count;
            // hand it to commit now, or a quiet log would never report
            // it again.
            let m = s.peers[i].match_index;
            if m > s.match_out[i] {
                s.match_out[i] = m;
            }
            s.match_dirty = true;
            dev_log(sys, 3, b"[repl] promoted".as_ptr(), 15);
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` (or shared
/// `&Repl` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn request_snapshot_install(s: &mut Repl, sys: &SyscallTable, target: u8) {
    // Remember who needs the install so the chunk forward below can be
    // routed to that peer instead of broadcast to the whole cluster.
    s.snapshot_target = Some(target);
    if s.out_snapshot_request < 0 {
        // Snapshot install is the ONLY recovery for a follower that has
        // fallen past what our WAL can still serve. With the port unwired
        // that follower is unrecoverable in this graph and we would spin on
        // NOT_FOUND forever, so count it and say so once.
        s.snapshot_escalations_dropped = s.snapshot_escalations_dropped.saturating_add(1);
        if s.snapshot_escalations_dropped == 1 {
            dev_log(sys, 1, b"[repl] snapshot_request unwired".as_ptr(), 31);
        }
        return;
    }
    if !wire_channels::writable(sys, s.out_snapshot_request) {
        return;
    }
    // The commit index rides along: the follower adopts whatever index
    // it installs as committed, so durability ships a manifest no higher
    // than this.
    let mut buf = [0u8; wire::SNAPSHOT_INSTALL_REQUEST_LEN];
    wire::encode_snapshot_install_request(&mut buf, target, s.commit_hint, s.current_term);
    wire_channels::channel_write_partitioned(
        sys,
        s.out_snapshot_request,
        s.partition_id,
        wire::MSG_SNAPSHOT_INSTALL_REQUEST,
        &buf,
    );
}

/// Deliver one MSG_WAL_ENTRY_REPLY from the shared `entry_reply`
/// fan-in (dispatch-table demux, bit-31-CLEAR request-id half — was
/// the dedicated `wal_reply` input, drained ≤8/step) and turn it into
/// a targeted catch-up AE.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub unsafe fn on_wal_reply(s: &mut Repl, sys: &SyscallTable, msg: &[u8], plen: u16) {
    // Stage the frame in this component's scratch (the demux buffer is
    // shared), mirroring the truncating channel-read contract.
    let pl = (plen as usize).min(s.msg_buf.len()).min(msg.len());
    s.msg_buf[..pl].copy_from_slice(&msg[..pl]);
    let (request_id, term, index, prev_term, body_off) =
        match wire::decode_wal_entry_reply(&s.msg_buf[..pl]) {
            Some(v) => v,
            None => return,
        };

    // Match against pending slots; if not found, drop silently —
    // we may have already retried with a fresher request_id.
    let mut slot_idx: Option<usize> = None;
    for (i, slot) in s.pending.iter().enumerate() {
        if slot.request_id == request_id && slot.peer != 0xFF {
            slot_idx = Some(i);
            break;
        }
    }
    let slot_idx = match slot_idx {
        Some(i) => i,
        None => return,
    };
    let peer = s.pending[slot_idx].peer;
    s.pending[slot_idx] = PendingWalReq::zero();
    if peer == PROBE_PEER {
        // Tip probe answered. NOT_FOUND echoes the requested index
        // with term=0, so it must never advance the tip. Only a FOUND
        // reply (term != 0) does — including a body-less election
        // no-op, which is a real log entry at the tip.
        if term != 0 && index > s.last_emitted_index {
            s.last_emitted_index = index;
        }
        return;
    }
    if peer as usize >= MAX_NODES || !s.peers[peer as usize].active {
        return;
    }

    // Not in the log yet (term 0, index 0): the WAL has still to take the
    // entry in. Nothing is lost, and the next nudge asks again.
    if term == 0 && index == 0 {
        return;
    }

    // term == 0 (header-only NOT_FOUND reply) means the WAL doesn't have the
    // index. At or below this node's tip the entry has been retired and
    // snapshot install is the only recovery path: one request per hold,
    // since the read-backs already in flight for this peer answer
    // NOT_FOUND too and must not each raise their own. Beyond the tip
    // there is nothing to install — a nack carries the follower's own
    // last index, which can exceed ours when its log is longer — and the
    // next append at the tip repairs it. An empty BODY with a real term
    // is a leader-election no-op entry and ships like any other.
    if term == 0 {
        if index <= s.last_emitted_index && s.peers[peer as usize].snapshot_hold_until == 0 {
            let now = dev_millis(sys);
            s.peers[peer as usize].snapshot_hold_until =
                stamp(now.saturating_add(u64::from(SNAPSHOT_REQUEST_HOLD_MS)));
            let heard = s.peers[peer as usize].heard_ms;
            if heard != 0 && now.saturating_sub(heard) < s.peer_silent_ms {
                request_snapshot_install(s, sys, peer);
            }
        }
        return;
    }

    // Build a catch-up AE: send entry `index` with prev_log = (index-1,
    // prev_term). prev_term comes from the WAL reply (the true term of
    // index-1), so the follower's log-match succeeds instead of seeing a
    // spurious term conflict and truncating. `term` (of `index`) is the
    // entry's own term, used as the AE's entry_term.
    let prev_idx = index.saturating_sub(1);
    let body = &s.msg_buf[body_off..pl];

    // The AE's `term` is the LEADER's current term from the E11 hint, so a
    // higher-term follower accepts the leader's authority. NOT the read-back
    // entry's term and NOT `last_emitted_term` — both go stale after a
    // failover onto an idle log, and a stale term is rejected by followers
    // already at the new term. `entry_term` stays the entry's own.
    let ae_term = if s.current_term >= term {
        s.current_term
    } else {
        term
    };
    let mut ae_buf = [0u8; 4096];
    let total = wire::encode_append_entries(
        &mut ae_buf,
        &wire::AppendEntriesHdr {
            term: ae_term,
            leader_id: s.self_id,
            prev_log_index: prev_idx,
            prev_log_term: prev_term,
            // raft's ACTUAL commit index (E11 hint). The log
            // tip would let a follower apply entries replicated to only
            // leader+itself, which the next leader may legally truncate.
            leader_commit: s.commit_hint,
            entry_term: term,
            entry_index: index,
        },
        body,
    );
    if total == 0 {
        return;
    }

    if !wire_channels::writable(sys, s.out_net) {
        return;
    }
    let w = wire_channels::channel_write_rpc(
        sys,
        s.out_net,
        peer,
        s.partition_id,
        wire::MSG_APPEND_ENTRIES,
        &ae_buf[..total],
        s.cluster_epoch,
    );
    if w > 0 {
        s.catchup_sent = s.catchup_sent.saturating_add(1);
        s.rpcs_sent = s.rpcs_sent.saturating_add(1);
        s.peers[peer as usize].inflight = s.peers[peer as usize].inflight.saturating_add(1);
        s.peers[peer as usize].inflight_at = 0;
        let peer_state = &mut s.peers[peer as usize];
        if peer_state.next_index == index {
            peer_state.next_index = index.saturating_add(1);
        }
        peer_state.prev_log_index = prev_idx;
        peer_state.prev_log_term = prev_term;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Repl` (or shared
/// `&Repl` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn forward_snapshots(s: &mut Repl, sys: &SyscallTable) {
    if s.in_snapshot_rx < 0 {
        return;
    }

    // A routed frame the link refused goes first; nothing more is taken
    // from durability until it lands.
    if s.fwd_held {
        let n = wire_channels::channel_write_rpc(
            sys,
            s.out_net,
            s.fwd_target,
            s.partition_id,
            wire::MSG_INSTALL_SNAPSHOT,
            &s.fwd_buf[..s.fwd_len as usize],
            s.cluster_epoch,
        );
        if n <= 0 {
            return;
        }
        s.fwd_held = false;
    }
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_snap_rx.next(sys, &mut s.msg_buf) else {
            break;
        };
        if plen == 0 {
            continue;
        }
        if msg_type == wire::MSG_INSTALL_SNAPSHOT_TO {
            // A portable transfer to one peer: routed to it alone, and
            // only while this replica leads (a deposed leader's
            // stream answers no one's request).
            let pl = plen as usize;
            if pl < 1 + wire::INSTALL_SNAPSHOT_HDR || pl - 1 > FWD_FRAME_MAX || !s.is_leader {
                continue;
            }
            let target = s.msg_buf[0];
            let n = wire_channels::channel_write_rpc(
                sys,
                s.out_net,
                target,
                s.partition_id,
                wire::MSG_INSTALL_SNAPSHOT,
                &s.msg_buf[1..pl],
                s.cluster_epoch,
            );
            if n <= 0 {
                s.fwd_buf[..pl - 1].copy_from_slice(&s.msg_buf[1..pl]);
                s.fwd_len = (pl - 1) as u16;
                s.fwd_target = target;
                s.fwd_held = true;
                return;
            }
            continue;
        }

        let pass_through = matches!(
            msg_type,
            wire::MSG_SNAPSHOT_CHUNK | wire::MSG_INSTALL_SNAPSHOT
        );
        if !pass_through {
            continue;
        }

        // Forward routed to the peer that requested the install;
        // broadcast only when no request is outstanding (a proactive
        // leader-side push).
        let target = match s.snapshot_target {
            Some(t) => t,
            None => wire::TARGET_BROADCAST,
        };
        // The final chunk ends this install: clear the target so the
        // next stream is routed by its OWN request rather than at this
        // peer, and so a later broadcast push is not captured by it.
        let last_chunk = msg_type == wire::MSG_INSTALL_SNAPSHOT
            && wire::decode_install_snapshot(&s.msg_buf[..plen as usize])
                .is_some_and(|(_, _, _, _, done, _, _)| done);
        if wire_channels::writable(sys, s.out_net) {
            let w = wire_channels::channel_write_rpc(
                sys,
                s.out_net,
                target,
                s.partition_id,
                msg_type,
                &s.msg_buf[..plen as usize],
                s.cluster_epoch,
            );
            if w > 0 && last_chunk {
                s.snapshot_target = None;
            }
        }
    }
}

/// Readings in [`samples`].
pub const METRICS: usize = 9;

/// What this component reports, in the order the manifest lists it.
/// [`follower_lag`] follows it there.
#[must_use]
pub fn samples(s: &Repl) -> [ring_metrics::Sample; METRICS] {
    // saturation gauge: AppendEntries dispatched but not yet
    // acked/nacked — the in-flight replication depth. A response from an
    // active peer at our term increments exactly one of
    // acks/nacks/backpressure, so subtracting all three retires it once.
    // Responses dropped before that (inactive peer, higher term) leave the
    // gauge biased high; it is a saturation signal, not a ledger.
    let inflight = s
        .rpcs_sent
        .saturating_sub(s.acks_received)
        .saturating_sub(s.nacks_received)
        .saturating_sub(s.backpressure_responses);
    [
        ring_metrics::counter("repl_rpcs_sent", i64::from(s.rpcs_sent)),
        ring_metrics::counter("repl_acks_received", i64::from(s.acks_received)),
        ring_metrics::counter("repl_nacks_received", i64::from(s.nacks_received)),
        ring_metrics::counter("repl_catchup_sent", i64::from(s.catchup_sent)),
        // AppendEntries RPCs in flight (sent, not yet acked).
        ring_metrics::gauge("repl_inflight_depth", i64::from(inflight)),
        // Failure responses caused by follower WAL backpressure (busy), as
        // distinct from log-divergence NACKs. Retire an in-flight RPC without
        // rolling next_index back.
        ring_metrics::counter("repl_backpressure", i64::from(s.backpressure_responses)),
        // Consecutive leader steps that replicated nothing because the WAL has
        // not answered a tip probe (`last_emitted_index == 0`). 0 in steady
        // state INCLUDING an idle leader with nothing to ship; sustained
        // non-zero on a leader means it is silently not replicating at all.
        ring_metrics::gauge("repl_tip_unresolved", i64::from(s.tip_unresolved)),
        // Snapshot-install escalations dropped because the `snapshot_request`
        // port is unwired. Non-zero = a follower has fallen past this WAL's
        // read-back retention and this graph cannot recover it.
        ring_metrics::counter(
            "repl_snapshot_dropped",
            i64::from(s.snapshot_escalations_dropped),
        ),
        // `raft_epoch_refused` for the frames the replicator reads,
        // AppendEntries answers and snapshot installs.
        ring_metrics::counter("repl_epoch_refused", i64::from(s.epoch_refused)),
    ]
}

/// The earliest time a replicator step has timed work: an unacknowledged
/// ship given back, a WAL request slot freed, a snapshot hold ended, a
/// peer that went unanswered sent again, or the next tip probe. `None`
/// while nothing waits on the clock.
#[must_use]
pub fn next_due(s: &Repl, now: u64) -> Option<u64> {
    let mut at = u64::MAX;
    let mut after = |from: u32, ms: u32| {
        if from != 0 {
            at = at.min(ms_abs(now, from.wrapping_add(ms)));
        }
    };
    for slot in s.pending.iter().filter(|p| p.peer != 0xFF) {
        after(slot.born_at, PENDING_WAL_REQ_TTL_MS);
    }
    let leading = s.is_leader && s.peers.iter().any(|p| p.active);
    for peer in &s.peers {
        if peer.inflight > 0 {
            after(peer.inflight_at, INFLIGHT_DECAY_MS);
        }
        after(peer.snapshot_hold_until, 0);
        if leading && peer.active && peer.answered_next != 0 {
            after(peer.unanswered_at, UNANSWERED_MS);
        }
    }
    if leading {
        after(s.tip_probe_at, 0);
        if !s.tip_alarmed {
            after(s.tip_unresolved_at, TIP_UNRESOLVED_ALARM_MS);
        }
    }
    (at != u64::MAX).then_some(at)
}

/// Whether the replicator holds work a step would take now: frames queued
/// in its inboxes behind no refused write, a higher term to hand to raft,
/// or a clock started lazily that the next step starts.
#[must_use]
pub fn wants_step(s: &Repl) -> bool {
    let lazy = s.pending.iter().any(|p| p.peer != 0xFF && p.born_at == 0)
        || s.peers.iter().any(|p| p.inflight > 0 && p.inflight_at == 0);
    s.term_hint_out.is_some()
        || lazy
        || (!s.import_held && !s.inbox_ack.is_empty())
        || (!s.fwd_held && !s.inbox_snap_rx.is_empty())
}

/// How many entries each replica is behind, as the group's leader sees it;
/// `None` for a replica this node does not lead.
#[must_use]
pub fn follower_lag(s: &Repl, replica: usize) -> Option<u64> {
    let peer = s.peers.get(replica).filter(|p| s.is_leader && p.active)?;
    Some(s.log_tip.saturating_sub(peer.match_index))
}
