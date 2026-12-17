//! Admin operations: taken, forwarded to the leader, applied at commit and
//! answered; and the leadership transfer one can start.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// The leader of this term hands over to this replica: campaign at once,
/// with no pre-vote. The others still hear the leader and would refuse
/// one, and the leader itself asked for this election. Requests of any
/// other term are stale.
pub(super) unsafe fn handle_timeout_now(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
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
    if caller_term != s.current_term || s.role == ROLE_LEADER || s.learner_mode {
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
    start_election(s, sys, now, false);
}

/// Apply committed admin/config entries from apply's seam ring (E9).
/// ≤4 per step.
///
/// # Safety
///
/// Caller must hold exclusive borrows and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub(super) unsafe fn drain_admin_committed(
    s: &mut Raft,
    sys: &SyscallTable,
    admin_in: &mut SeamRing<4096>,
) {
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
                let Some((term, index)) = wire::decode_term_index(&s.msg_buf[..pl]) else {
                    continue;
                };
                if pl < 16 + 5 {
                    continue;
                }
                s.msg_buf.copy_within(16..pl, 0);
                let pl = pl - 16;
                let (asked, command_id) = wire::split_admin_entry_id(u32::from_le_bytes([
                    s.msg_buf[0],
                    s.msg_buf[1],
                    s.msg_buf[2],
                    s.msg_buf[3],
                ]));
                let op_code = s.msg_buf[4];
                let status = match op_code {
                    wire::ADMIN_OP_FREEZE | wire::ADMIN_OP_THAW => {
                        let mut m = membership(s);
                        if m.apply_freeze(index, term, op_code == wire::ADMIN_OP_FREEZE) {
                            take_membership(s, m);
                            save_metadata(s, sys);
                        }
                        wire::ADMIN_STATUS_OK
                    }
                    _ => apply_admin_op(s, op_code, &s.msg_buf as *const _ as *const u8, pl),
                };
                // Every replica applies it; the one that was asked answers.
                if asked == s.self_id {
                    emit_admin_applied(s, sys, command_id, status);
                }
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
pub(super) unsafe fn drain_admin(s: &mut Raft, sys: &SyscallTable, _now: u64) {
    append_staged_admin(s, sys);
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
        if admin_op_replicates(op_code) {
            if let Some(refused) = stage_admin(s, s.self_id, command_id, plen as usize) {
                emit_admin_applied(s, sys, command_id, refused);
            }
            append_staged_admin(s, sys);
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

/// Admin ops that are entries of the partition's log: every replica applies
/// them, at one place in it.
pub(super) fn admin_op_replicates(op_code: u8) -> bool {
    matches!(
        op_code,
        wire::ADMIN_OP_FREEZE | wire::ADMIN_OP_THAW | wire::ADMIN_OP_DURABILITY_MODE
    )
}

/// Take in the replicated op in `msg_buf[..plen]`
/// (`[command_id][op_code][op_body]`), which `origin` was asked, for
/// `append_staged_admin`. The status it is refused with, if it is.
///
/// A `FREEZE` or `THAW` is refused while another change to the
/// configuration is in the log uncommitted, as membership changes are: the
/// WAL remembers the configurations of only so many uncommitted entries
/// (`wire::CfgTrack`). In strict fallback only `THAW` is let in, the one
/// that recovers from it.
fn stage_admin(s: &mut Raft, origin: u8, command_id: u32, plen: usize) -> Option<u8> {
    let op = &s.msg_buf[4..plen];
    let op_code = op[0];
    if s.strict_fallback && op_code != wire::ADMIN_OP_THAW {
        return Some(wire::ADMIN_STATUS_FALLBACK);
    }
    let fences = op_code != wire::ADMIN_OP_DURABILITY_MODE;
    if s.staged_admin.len != 0
        || op.len() > ADMIN_OP_LEN
        || (fences && (s.config_fence > s.commit_index || membership(s).forced()))
        || (op_code == wire::ADMIN_OP_DURABILITY_MODE
            && !matches!(
                op.get(1),
                Some(&(DUR_STRICT | DUR_GROUP_FSYNC | DUR_RELAXED))
            ))
    {
        return Some(wire::ADMIN_STATUS_REJECTED);
    }
    s.staged_admin.op[..op.len()].copy_from_slice(op);
    s.staged_admin.len = op.len() as u8;
    s.staged_admin.origin = origin;
    s.staged_admin.command_id = command_id;
    None
}

/// Append the staged admin op, as soon as the gates a leader's other
/// entries wait behind (`step_leader`) are open; frozen or not, for `THAW`
/// is such an op. One whose leader stepped down first is answered
/// `NOT_LEADER`: it is in no log.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn append_staged_admin(s: &mut Raft, sys: &SyscallTable) {
    let StagedAdmin {
        len,
        origin,
        command_id,
        op,
    } = s.staged_admin;
    if len == 0 {
        return;
    }
    if s.role != ROLE_LEADER {
        if origin == s.self_id {
            if !flush_admin_applied(s, sys) {
                return;
            }
            emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_NOT_LEADER);
        } else {
            answer_admin_forward(s, sys, origin, command_id, wire::ADMIN_STATUS_NOT_LEADER);
        }
        s.staged_admin = StagedAdmin::empty();
        return;
    }
    if s.noop_pending
        || s.awaiting_replay
        || s.truncate_pending
        || s.wal_no_space
        || s.pending_transfer_to != NO_TRANSFER
        || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
    {
        return;
    }
    let mut body = [0u8; wire::ADMIN_ENTRY_HDR + ADMIN_OP_LEN];
    body[..wire::RECORD_TAG_LEN].copy_from_slice(&wire::RecordKind::Admin.tag());
    body[wire::RECORD_TAG_LEN..wire::ADMIN_ENTRY_HDR]
        .copy_from_slice(&wire::admin_entry_id(origin, command_id).to_le_bytes());
    body[wire::ADMIN_ENTRY_HDR..].copy_from_slice(&op);
    if !append_entry(s, sys, &body[..wire::ADMIN_ENTRY_HDR + len as usize]) {
        return;
    }
    if op[0] != wire::ADMIN_OP_DURABILITY_MODE {
        s.config_fence = queued_at(s);
    }
    s.staged_admin = StagedAdmin::empty();
    if origin != s.self_id {
        answer_admin_forward(s, sys, origin, command_id, wire::ADMIN_STATUS_OK);
    }
}

/// Answer the replica that forwarded `command_id`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn answer_admin_forward(
    s: &mut Raft,
    sys: &SyscallTable,
    origin: u8,
    command_id: u32,
    status: u8,
) {
    let mut resp = [0u8; 5];
    resp[..4].copy_from_slice(&command_id.to_le_bytes());
    resp[4] = status;
    let _ = rpc_send(s, sys, origin, wire::MSG_ADMIN_FORWARD_RESP, &resp);
}

/// Admin ops only the leader can run — the ones a follower forwards.
pub(super) fn admin_op_is_leaders(op_code: u8) -> bool {
    admin_op_replicates(op_code)
        || matches!(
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
pub(super) unsafe fn forward_admin(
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
    if op_len > ADMIN_OP_LEN {
        return false;
    }
    let mut buf = [0u8; wire::ADMIN_FORWARD_HDR + ADMIN_OP_LEN];
    buf[0] = s.self_id;
    buf[1..5].copy_from_slice(&command_id.to_le_bytes());
    buf[5..13].copy_from_slice(&s.current_term.to_le_bytes());
    buf[13..13 + op_len].copy_from_slice(&s.msg_buf[4..plen]);
    if !rpc_send(s, sys, leader, wire::MSG_ADMIN_FORWARD, &buf[..13 + op_len]) {
        return false;
    }
    s.admin_fwd[i] = ForwardedAdmin {
        command_id,
        replicated: admin_op_replicates(s.msg_buf[4]),
        deadline_ms: now + ADMIN_FWD_DEADLINE_MS,
        status: 0,
        answered: false,
    };
    true
}

/// Announce forwarded admin answers (and expired asks, as NOT_LEADER) on
/// `admin_applied`, one at a time like every admin status. A replicated op
/// is announced here only when it was refused: one in the log is answered
/// as it applies, and one whose answer was lost may be.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn service_admin_forwards(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..ADMIN_FWD_SLOTS {
        let a = s.admin_fwd[i];
        if a.command_id == 0 {
            continue;
        }
        if !a.answered && now < a.deadline_ms {
            continue;
        }
        if a.replicated && (!a.answered || a.status == wire::ADMIN_STATUS_OK) {
            s.admin_fwd[i] = ForwardedAdmin::empty();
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
pub(super) unsafe fn handle_admin_forward(s: &mut Raft, sys: &SyscallTable, plen: u16) {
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
        if admin_op_replicates(op_code) {
            match stage_admin(s, origin, u32::from_le_bytes(cid), n) {
                Some(refused) => refused,
                // Answered once it is in the log.
                None => return,
            }
        } else {
            apply_admin_op(s, op_code, &s.msg_buf as *const _ as *const u8, n)
        }
    };
    answer_admin_forward(s, sys, origin, u32::from_le_bytes(cid), status);
}

/// The leader's answer to an admin op this node forwarded.
pub(super) fn handle_admin_forward_resp(s: &mut Raft, plen: u16) {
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
pub(super) unsafe fn apply_admin_op(
    s: &mut Raft,
    op_code: u8,
    buf_ptr: *const u8,
    plen: usize,
) -> u8 {
    // Safety: drain_admin owns the buffer for this iteration; this view
    // is read-only.
    let buf = core::slice::from_raw_parts(buf_ptr, plen);
    match op_code {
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
            // Nor one too far behind to catch up while writes are held.
            if !caught_up(s, target) {
                return wire::ADMIN_STATUS_REJECTED;
            }
            s.pending_transfer_to = target;
            s.transfer_sent = false;
            s.transfer_deadline_ms = 0;
            wire::ADMIN_STATUS_OK
        }
        wire::ADMIN_OP_DURABILITY_MODE => {
            if plen < 6 {
                return wire::ADMIN_STATUS_REJECTED;
            }
            if !matches!(buf[5], DUR_STRICT | DUR_GROUP_FSYNC | DUR_RELAXED) {
                return wire::ADMIN_STATUS_REJECTED;
            }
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
                //    catch-up rather than at the start of it, and it must
                //    have one: a replica that has never answered is not
                //    caught up with a short log.
                if !s.learners.contains(target) {
                    return wire::ADMIN_STATUS_REJECTED;
                }
                if !caught_up(s, target) {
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
pub(super) unsafe fn emit_admin_applied(
    s: &mut Raft,
    sys: &SyscallTable,
    command_id: u32,
    status: u8,
) {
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
pub(super) unsafe fn flush_admin_applied(s: &mut Raft, sys: &SyscallTable) -> bool {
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

/// Hand leadership to `pending_transfer_to` (Raft dissertation §3.10).
///
/// The leader stops taking in writes, waits until the target holds its
/// whole log, and tells it to campaign. It goes on leading until the
/// target's higher term deposes it, so a transfer that fails costs the
/// group no leader: after one election timeout it is given up and intake
/// resumes. Stepping down here instead would leave two replicas racing
/// for the term.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drive_transfer(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let target = s.pending_transfer_to;
    if target == NO_TRANSFER {
        return;
    }
    if s.role != ROLE_LEADER {
        s.pending_transfer_to = NO_TRANSFER;
        return;
    }
    if s.transfer_deadline_ms == 0 {
        s.transfer_deadline_ms = now + s.election_timeout_ms as u64;
    }
    if now >= s.transfer_deadline_ms {
        s.pending_transfer_to = NO_TRANSFER;
        dev_log(sys, 2, b"[raft] transfer given up".as_ptr(), 24);
        return;
    }
    // An entry the WAL has not taken is still to be appended, and the target
    // would then be behind it.
    if s.transfer_sent
        || s.out_rpc < 0
        || s.noop_pending
        || holding(s)
        || s.peer_match[target as usize] < s.last_log_index
        || !wire_channels::writable(sys, s.out_rpc)
    {
        return;
    }
    let term = s.current_term.to_le_bytes();
    if rpc_send(s, sys, target, wire::MSG_TIMEOUT_NOW, &term) {
        s.transfer_sent = true;
        dev_log(sys, 3, b"[raft] timeout_now tx".as_ptr(), 21);
    }
}
