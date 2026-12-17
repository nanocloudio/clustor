//! The group's configuration: committed config entries, the cluster epoch, the
//! quorum published to the ledger, and the changes a leader proposes.

use super::*;

/// Whether replica `id`'s log is close enough to the leader's tip to take
/// a voter's or a leader's part (`catchup_lag_max`).
///
/// One this leadership has had no match from is not, however short the log
/// is: it may not be running. Made a voter, it would cost the leader its
/// quorum, and with an empty log it belongs to no cluster epoch and answers
/// no candidate of a later one, so no leader could follow.
pub(super) fn caught_up(s: &Raft, id: u8) -> bool {
    let matched = s.peer_match[id as usize];
    matched > 0 && s.last_log_index.saturating_sub(matched) <= s.catchup_lag_max
}

/// Offer `MSG_MEMBERSHIP_STATE` when it differs from the last one written.
/// Nothing is said of a configuration not yet loaded. A change in
/// `caught_up` alone waits out [`CAUGHT_UP_EVERY_MS`], since a learner at
/// the edge of the gate can cross it on every append.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn emit_membership_state(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.out_membership_state < 0
        || s.meta_load_pending
        || s.awaiting_replay
        || s.meta_refused != META_REFUSED_NONE
    {
        return;
    }
    let mut ready = NodeSet::empty();
    if s.role == ROLE_LEADER {
        for id in 0..MAX_NODES as u8 {
            if s.learners.contains(id) && caught_up(s, id) {
                ready.insert(id);
            }
        }
    }
    let mut buf = [0u8; wire::MEMBERSHIP_STATE_LEN];
    wire::encode_membership_state(
        &mut buf,
        &wire::MembershipState {
            partition_id: s.partition_id,
            leader: u8::try_from(s.leader_id).ok(),
            term: s.current_term,
            membership: membership(s),
            caught_up: ready.0,
            durability_mode: s.durability_mode,
        },
    );
    if buf == s.last_membership_state {
        return;
    }
    let at = wire::MEMBERSHIP_STATE_CAUGHT_UP;
    let only_caught_up = buf[..at] == s.last_membership_state[..at]
        && buf[at + 1..] == s.last_membership_state[at + 1..];
    if only_caught_up && now.wrapping_sub(s.last_membership_ms) < CAUGHT_UP_EVERY_MS {
        return;
    }
    // Refused at a full channel: the latch stands, so the next step offers
    // the state as it is by then.
    if wire_channels::channel_write_msg(
        sys,
        s.out_membership_state,
        wire::MSG_MEMBERSHIP_STATE,
        &buf,
    ) > 0
    {
        s.last_membership_state = buf;
        s.last_membership_ms = now;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn apply_config_change(s: &mut Raft, sys: &SyscallTable, plen: usize) {
    let Some((term, index)) = wire::decode_term_index(&s.msg_buf[..plen]) else {
        return;
    };
    let body = &s.msg_buf[16..plen];
    let Some((op_code, _, _)) = wire::decode_config_change(body) else {
        return;
    };
    let before = membership(s);
    let mut m = before;
    // Entries at or below the one this configuration came from are passed
    // over, so replaying the log never takes the group back through
    // configurations it has left, and a survivor of a forced
    // reconfiguration never takes up the old group's again.
    if !m.apply_config(index, term, body) {
        return;
    }
    take_membership(s, m);
    match op_code {
        wire::CONFIG_CHANGE_OP_JOINT => {
            // Joint-consensus completeness: the leader queues the C_new
            // proposal so the next `step_leader` tick emits it
            // automatically. Followers ignore this slot — they only
            // see the C_new entry once the leader replicates it.
            if s.role == ROLE_LEADER && m.joint != before.joint {
                s.pending_new_voters = s.joint_voters;
                s.pending_new_voters_set = true;
            }
        }
        wire::CONFIG_CHANGE_OP_NEW | wire::CONFIG_CHANGE_OP_FORCE => {
            // Pending was satisfied by the entry we just applied.
            s.pending_new_voters = NodeSet::empty();
            s.pending_new_voters_set = false;
            if op_code == wire::CONFIG_CHANGE_OP_FORCE {
                let (epoch, voters) = (m.epoch, u32::from(m.current));
                log_p(
                    sys,
                    2,
                    b"[raft] forced reconfiguration p=",
                    s.partition_id,
                    (b" epoch=", epoch),
                    (b" voters=", voters),
                );
            }
            if !s.current_voters.contains(s.self_id) {
                // Our own id is not in the new set: step down to a
                // follower AND enter learner mode so we don't start
                // elections. Votes are still granted: the others may yet
                // need this one (see `handle_vote_request`).
                if s.role == ROLE_LEADER {
                    s.role = ROLE_FOLLOWER;
                    s.leader_id = -1;
                }
                s.learner_mode = true;
                dev_log(sys, 3, b"[raft] removed self".as_ptr(), 19);
            } else if s.learner_mode {
                // Re-added after a previous removal: clear learner
                // mode so the node re-enters normal election
                // participation on the next tick.
                s.learner_mode = false;
                dev_log(sys, 3, b"[raft] re-added".as_ptr(), 15);
            }
        }
        _ => {
            dev_log(sys, 3, b"[raft] learners".as_ptr(), 15);
        }
    }
    // Publish the new configuration: commit and the replicator take it
    // through the voter-set latch, durability's ledger as the quorum
    // configuration ahead of the next WAL entry.
    save_metadata(s, sys);
    publish_configuration(s, sys);
    dev_log(sys, 3, b"[raft] config applied".as_ptr(), 21);
}

/// This replica's configuration, and the config entry it came from.
pub fn membership(s: &Raft) -> wire::Membership {
    wire::Membership {
        current: s.current_voters.0,
        joint: if s.joint_active { s.joint_voters.0 } else { 0 },
        learners: s.learners.0,
        frozen: s.frozen,
        epoch: s.config_epoch,
        config_index: s.config_index,
        config_term: s.config_term,
    }
}

/// Hold `m` as the configuration. The fencing epoch never falls below the
/// configuration's.
pub(super) fn take_membership(s: &mut Raft, m: wire::Membership) {
    s.current_voters = NodeSet(m.current);
    s.joint_voters = NodeSet(m.joint);
    s.joint_active = m.joint_active();
    s.learners = NodeSet(m.learners);
    s.frozen = m.frozen;
    s.voter_count = s.current_voters.count();
    s.config_epoch = m.epoch;
    s.config_index = m.config_index;
    s.config_term = m.config_term;
    s.cluster_epoch = s.cluster_epoch.max(m.epoch);
}

/// Judge a peer frame of `len` payload bytes in `msg_buf` by the cluster
/// epoch it ends with: how long it is without it, or `None` to drop it.
///
/// A replica with an empty log takes part in no group yet. It joins the
/// epoch of the first leader to append to it, and takes that leader's
/// entries only once the epoch is on disk: a log beside an older epoch
/// would be taken, after a restart, for an old member's.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn admit_epoch(
    s: &mut Raft,
    sys: &SyscallTable,
    msg_type: u8,
    len: u16,
) -> Option<u16> {
    let (at, epoch) = wire::split_rpc_epoch(&s.msg_buf[..len as usize])?;
    let empty = !s.awaiting_replay && s.last_log_index == 0 && s.commit_index == 0;
    if epoch > s.cluster_epoch && msg_type == wire::MSG_APPEND_ENTRIES && empty {
        s.cluster_epoch = epoch;
        log_p(
            sys,
            2,
            b"[raft] joins epoch p=",
            s.partition_id,
            (b" epoch=", epoch),
            (b"", 0),
        );
    }
    if epoch != s.cluster_epoch {
        s.epoch_refused = s.epoch_refused.wrapping_add(1);
        if s.epoch_refused & 0x3F == 1 {
            log_p(
                sys,
                2,
                b"[raft] other epoch p=",
                s.partition_id,
                (b" own=", s.cluster_epoch),
                (b" frame=", epoch),
            );
        }
        return None;
    }
    let saved = s.meta_last.map_or(0, |r| r.cluster_epoch);
    if s.persist_meta != 0 && saved != epoch && msg_type == wire::MSG_APPEND_ENTRIES {
        save_metadata(s, sys);
        return None;
    }
    Some(at as u16)
}

/// The cluster epoch this group's peer frames carry.
pub fn cluster_epoch(s: &Raft) -> u32 {
    s.cluster_epoch
}

/// Take on `m` as this replica's configuration (a snapshot's, installed
/// past config entries it never applied), as applying them would have
/// left it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
pub(super) unsafe fn adopt_membership(s: &mut Raft, sys: &SyscallTable, m: wire::Membership) {
    if m.current == 0 {
        // No voter at all names no configuration: keep this replica's.
        return;
    }
    if m.config_index < s.config_index {
        // An older one than this replica's own: the snapshot was taken
        // before the config entry it has already applied.
        return;
    }
    take_membership(s, m);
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
pub(super) unsafe fn publish_configuration(s: &mut Raft, sys: &SyscallTable) {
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
pub(super) unsafe fn deliver_quorum_config(s: &mut Raft, sys: &SyscallTable) -> bool {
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
            leader_term: if is_leader(s) { s.current_term } else { 0 },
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
/// Append a `CONFIG_CHANGE_OP_NEW` entry into the proposal batch,
/// completing the joint-consensus transition that
/// `apply_config_change` started. Called exclusively from
/// `step_leader` and only when `pending_new_voters_set` is true.
pub(super) unsafe fn emit_pending_c_new(s: &mut Raft, sys: &SyscallTable, now: u64) {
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
pub(super) unsafe fn queue_config_entry(
    s: &mut Raft,
    sys: &SyscallTable,
    now: u64,
    op: u8,
    ids: &[u8],
) -> bool {
    if answers_owed(s) {
        // Retried next step: the pending configuration stays set.
        return false;
    }
    let mut body = [0u8; wire::CONFIG_CHANGE_HDR + MAX_NODES + wire::CONFIG_FORCE_EPOCH_LEN];
    let body_len = if op == wire::CONFIG_CHANGE_OP_FORCE {
        wire::encode_config_force(&mut body, s.config_epoch, ids)
    } else {
        wire::encode_config_change(&mut body, op, ids)
    };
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
    s.config_fence = queued_at(s);
    true
}

/// The index of the substrate entry just batched, which has the entry to
/// itself (`append_to_batch`): flushed already, or waiting for the WAL to
/// take it.
pub(super) fn queued_at(s: &Raft) -> Index {
    if s.proposal_batch_count == 0 {
        s.last_log_index
    } else {
        s.last_log_index + 1
    }
}

/// Whether this leader's view of the configuration is the log's: every
/// config entry it queued, and every one an earlier leader left in the
/// log, has applied and been taken in by raft. A config entry takes
/// effect here only when it applies, so a change judged before that
/// would be judged against a configuration about to change underneath
/// it — two transitions open at once. The term's no-op committing
/// settles every earlier term's entries; apply reaching our last config
/// entry, with apply's admin seam drained, settles ours. An admin op not
/// yet appended may be a freeze, which is a config entry too.
pub(super) fn config_settled(s: &Raft) -> bool {
    let through = s.term_first_index.max(s.config_fence);
    s.term_first_index != 0
        && s.commit_index >= s.term_first_index
        && s.apply_index_hint >= through
        && s.admin_seam_empty
        && s.staged_admin.len == 0
}

/// Append the `CONFIG_CHANGE_OP_FORCE` entry: the configuration
/// `clustor force-group` left this replica. Called from `step_leader` only.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn emit_config_force(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let mut ids = [0u8; MAX_NODES];
    let mut n = 0usize;
    for id in 0..MAX_NODES as u8 {
        if s.current_voters.contains(id) {
            ids[n] = id;
            n += 1;
        }
    }
    if queue_config_entry(s, sys, now, wire::CONFIG_CHANGE_OP_FORCE, &ids[..n]) {
        dev_log(sys, 3, b"[raft] force queued".as_ptr(), 19);
    }
}

/// Append the `CONFIG_CHANGE_OP_JOINT` entry that opens a membership
/// change. Called from `step_leader` only.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn emit_pending_joint(s: &mut Raft, sys: &SyscallTable, now: u64) {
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
pub(super) unsafe fn emit_pending_learners(s: &mut Raft, sys: &SyscallTable, now: u64) {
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
