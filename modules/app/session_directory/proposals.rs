//! Commands proposed to the log, the checks waiting on it, and the clock an
//! entry is stamped with.

use super::*;

/// Allocate a correlation id unique across proposers: replica_id in
/// the top byte, a monotonic counter below. Correlation 0 is reserved
/// by the facade; the counter starts at 1.
pub(super) fn next_correlation(s: &mut ModuleState) -> u64 {
    s.corr_counter = s.corr_counter.wrapping_add(1);
    last_correlation(s)
}

/// The correlation `next_correlation` handed out last.
pub(super) fn last_correlation(s: &ModuleState) -> u64 {
    ((s.replica_id as u64) << 56) | (s.corr_counter & 0x00FF_FFFF_FFFF_FFFF)
}

/// Propose a session-registry command. Registers (correlation →
/// request_id) in the pending table so the committed-entry pass can
/// route the reply. Returns false when the pending table or the
/// proposal channel is full.
pub(super) unsafe fn propose(s: &mut ModuleState, request_id: u64, body: &[u8]) -> bool {
    propose_ns(s, request_id, body, FACE_NONE, NS_SR)
}

/// `propose` for a command that answers a contract verb: the committed
/// reply goes back on `ctrl_out` as that verb's frame.
pub(super) unsafe fn propose_on(
    s: &mut ModuleState,
    request_id: u64,
    body: &[u8],
    face: u8,
) -> bool {
    propose_ns(s, request_id, body, face, NS_SR)
}

/// `propose` into namespace `ns`: the body is prefixed with that
/// namespace's tag and the committed reply goes out as its message id.
pub(super) unsafe fn propose_ns(
    s: &mut ModuleState,
    request_id: u64,
    body: &[u8],
    face: u8,
    ns: u8,
) -> bool {
    let sys = &*s.syscalls;
    if body.len() > CMD_MAX {
        return false;
    }
    let Some(slot) = (0..MAX_PENDING).find(|&i| !s.pending_used[i]) else {
        return false;
    };
    if !wire_channels::writable(sys, s.out_proposals) {
        return false;
    }
    let corr = next_correlation(s);
    let mut tagged = [0u8; RECORD_TAG_LEN + CMD_MAX];
    let kind = match ns {
        NS_TR => RecordKind::Transport,
        NS_VB => RecordKind::Vip,
        NS_FO => RecordKind::Failover,
        NS_RG => RecordKind::Region,
        NS_OP => RecordKind::Operation,
        NS_AT => RecordKind::Attachment,
        NS_RS => RecordKind::Reservation,
        _ => RecordKind::Session,
    };
    tagged[..RECORD_TAG_LEN].copy_from_slice(&kind.tag());
    tagged[RECORD_TAG_LEN..RECORD_TAG_LEN + body.len()].copy_from_slice(body);
    let mut prop = [0u8; TAGGED_PROPOSAL_HDR + RECORD_TAG_LEN + CMD_MAX];
    let n = match replica_facade::build_tagged_proposal(
        &mut prop,
        corr,
        &tagged[..RECORD_TAG_LEN + body.len()],
    ) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let wrote = wire_channels::channel_write_msg(
        sys,
        s.out_proposals,
        wire::MSG_CLIENT_PROPOSAL,
        &prop[..n],
    );
    if wrote <= 0 {
        return false;
    }
    s.pending_corr[slot] = corr;
    s.pending_req[slot] = request_id;
    s.pending_idx[slot] = 0;
    s.pending_born_ms[slot] = dev_millis(sys);
    s.pending_used[slot] = true;
    s.pending_face[slot] = face;
    s.pending_ns[slot] = ns;
    s.proposals_out = s.proposals_out.saturating_add(1);
    true
}

/// The request message a namespace's requests arrive as.
pub(super) fn request_msg(ns: u8) -> u8 {
    match ns {
        NS_TR => wire::MSG_TR_REQUEST,
        NS_VB => wire::MSG_VB_REQUEST,
        NS_FO => wire::MSG_FO_REQUEST,
        NS_RG => wire::MSG_RG_REQUEST,
        NS_OP => wire::MSG_OP_REQUEST,
        NS_AT => wire::MSG_AT_REQUEST,
        NS_RS => wire::MSG_RS_REQUEST,
        _ => wire::MSG_SR_REQUEST,
    }
}

/// Tell the requester of pending slot `i` that its proposal was refused
/// `NOT_LEADER`, naming the leader the refusing node believes in. Best
/// effort: with `replies` full the requester's timeout retry still works.
pub(super) unsafe fn answer_not_leader(s: &mut ModuleState, i: usize, leader: u8) {
    let sys = &*s.syscalls;
    if !wire_channels::writable(sys, s.out_replies) {
        return;
    }
    let mut out = [0u8; wire::DIR_NOT_LEADER_LEN];
    out[..8].copy_from_slice(&s.pending_req[i].to_le_bytes());
    out[8] = request_msg(s.pending_ns[i]);
    out[9] = leader;
    let _ = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_DIR_NOT_LEADER, &out);
}

/// Propose an internal entry (timing, a check's barrier) outside the
/// pending table: the committed entry itself is the effect, or its
/// caller tracks the returned correlation. `None` when the proposal ring
/// has no space (retry next step).
pub(super) unsafe fn propose_raw(s: &mut ModuleState, body: &[u8]) -> Option<u64> {
    let sys = &*s.syscalls;
    if !wire_channels::writable(sys, s.out_proposals) {
        return None;
    }
    let corr = next_correlation(s);
    let mut prop = [0u8; TAGGED_PROPOSAL_HDR + wire::TIMING_ENTRY_LEN];
    let n = replica_facade::build_tagged_proposal(&mut prop, corr, body).ok()?;
    let wrote = wire_channels::channel_write_msg(
        sys,
        s.out_proposals,
        wire::MSG_CLIENT_PROPOSAL,
        &prop[..n],
    );
    if wrote <= 0 {
        return None;
    }
    s.proposals_out = s.proposals_out.saturating_add(1);
    Some(corr)
}

/// Hold the check in `msg_buf[..plen]` behind a barrier: propose the
/// barrier and keep the check until this replica's applied state has
/// reached it. False when no check slot is free or the proposal ring
/// refuses the barrier.
pub(super) unsafe fn take_check(s: &mut ModuleState, msg_type: u8, plen: usize) -> bool {
    if !s.checks.has_room() {
        return false;
    }
    let Some(corr) = propose_raw(s, &RecordKind::TokenCheck.tag()) else {
        return false;
    };
    let sys = &*s.syscalls;
    let n = plen.min(CHECK_REQ_MAX);
    s.checks.hold(
        corr,
        s.partition_id,
        dev_millis(sys),
        msg_type,
        &s.msg_buf[..n],
    )
}

/// Answer every held check whose barrier this replica's applied state
/// (`applied`, the committed cursor) has reached. Never over a partial
/// install; a check stays held while `replies` has no room.
pub(super) unsafe fn answer_checks_through(s: &mut ModuleState, applied: u64) {
    if s.hold_applies || s.install_active {
        return;
    }
    let sys = &*s.syscalls;
    let mut req = [0u8; CHECK_REQ_MAX];
    while wire_channels::writable(sys, s.out_replies) {
        let Some((msg, n)) = s.checks.take_ready(applied, &mut req) else {
            return;
        };
        answer_token_check(s, msg, &req[..n]);
    }
}

/// True when this node is the current PRG leader per MSG_MEMBERSHIP_STATE.
pub(super) fn is_leader(s: &ModuleState) -> bool {
    s.leader_id != 0xFF && s.leader_id == s.replica_id
}

/// Duration-admission freshness barrier. ADMISSION-TIME ONLY: the check
/// compares the local wall clock against replicated logical time before
/// PROPOSING a duration command; it is never re-evaluated during apply.
/// Returns true when the command may be proposed now (time fresh, or this
/// node is not the leader so the proposal cannot commit anyway); on a stale
/// clock it proposes a TimeAdvance barrier entry first and reports whether
/// the command may follow it in the same submission order.
pub(super) unsafe fn ensure_time_fresh(s: &mut ModuleState) -> bool {
    let sys = &*s.syscalls;
    if !is_leader(s) {
        return true;
    }
    let logical = s.registry.timing.logical_now_ms();
    let unix = dev_unix_millis(sys);
    if unix == 0 {
        // No trusted wall clock: refuse duration admission (fail
        // closed — a 0 source is never a valid epoch instant).
        return false;
    }
    if unix.saturating_sub(logical) <= s.logical_staleness_ms as u64 {
        return true;
    }
    let mono = dev_millis(sys);
    if s.clock_guard.sample(mono, unix) != ClockHealth::Healthy {
        return false;
    }
    let Some(t) = s.clock_guard.propose_time(logical, unix) else {
        return false;
    };
    let mut body = [0u8; wire::TIMING_ENTRY_LEN];
    let n = wire::encode_time_entry(&mut body, wire::TIMING_OP_ADVANCE, t);
    if n == 0 || propose_raw(s, &body[..n]).is_none() {
        return false;
    }
    // The barrier is in the log ahead of the command; whether it made
    // time FULLY fresh depends on the step clamp — admit only when it
    // did, otherwise the requester retries while catch-up continues.
    unix.saturating_sub(t) <= s.logical_staleness_ms as u64
}

/// Apply one committed timing entry to the embedded state machine.
pub(super) unsafe fn apply_timing_entry(s: &mut ModuleState, body: &[u8]) {
    let sys = &*s.syscalls;
    let Some((op, time_ms)) = wire::decode_time_entry(body) else {
        // Unknown timing entry versions fail closed.
        dev_log(sys, 2, b"[sess_dir] bad time entry".as_ptr(), 25);
        return;
    };
    let r = if op == wire::TIMING_OP_ADVANCE {
        s.time_advance_applied = s.time_advance_applied.saturating_add(1);
        s.registry.apply_time_advance(time_ms)
    } else {
        s.time_drain_applied = s.time_drain_applied.saturating_add(1);
        s.registry.apply_time_drain(time_ms)
    };
    if r.fired > 0 {
        dev_log(sys, 3, b"[sess_dir] deadline fired".as_ptr(), 25);
    }
}

/// Proposal assignments — drained FIRST: raft emits the
/// assignment (`[correlation:8][partition:2][wal_index:8]`)
/// at flush time, strictly before the entry can commit, so
/// processing assignments ahead of committed entries
/// preserves that order within a step. The wal_index is the
/// attribution the committed-entry pass matches on.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_assignments(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_proposal_assigned >= 0 {
        for _ in 0..8 {
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_proposal_assigned, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            if msg_type == wire::MSG_PROPOSAL_REFUSED {
                // Never appended (or, OUTCOME_UNKNOWN, unknowable):
                // free the slot now rather than at its TTL. A
                // NOT_LEADER refusal of a request taken on `requests`
                // is answered `MSG_DIR_NOT_LEADER` with the leader the
                // refusing node names, so the requester redirects
                // instead of waiting out its timeout; any other
                // refusal leaves the reply-timeout retry as the
                // signal, as for an expired slot.
                if let Some((corr, status, leader)) =
                    wire::decode_proposal_refused(&s.msg_buf[..plen as usize])
                {
                    for i in 0..MAX_PENDING {
                        if s.pending_used[i] && s.pending_corr[i] == corr {
                            s.pending_used[i] = false;
                            s.proposals_expired = s.proposals_expired.saturating_add(1);
                            dev_log(sys, 2, b"[sess_dir] proposal refused".as_ptr(), 27);
                            if status == wire::CLIENT_REJECT_NOT_LEADER
                                && s.pending_face[i] == FACE_NONE
                            {
                                answer_not_leader(s, i, leader);
                            }
                            break;
                        }
                    }
                }
                continue;
            }
            if msg_type != wire::MSG_PROPOSAL_ASSIGNED || (plen as usize) < 18 {
                continue;
            }
            let corr = u64::from_le_bytes([
                s.msg_buf[0],
                s.msg_buf[1],
                s.msg_buf[2],
                s.msg_buf[3],
                s.msg_buf[4],
                s.msg_buf[5],
                s.msg_buf[6],
                s.msg_buf[7],
            ]);
            let partition = u16::from_le_bytes([s.msg_buf[8], s.msg_buf[9]]);
            let wal_index = u64::from_le_bytes([
                s.msg_buf[10],
                s.msg_buf[11],
                s.msg_buf[12],
                s.msg_buf[13],
                s.msg_buf[14],
                s.msg_buf[15],
                s.msg_buf[16],
                s.msg_buf[17],
            ]);
            if partition == s.partition_id {
                s.seed_pacer.assigned(corr, wal_index);
            }
            for i in 0..MAX_PENDING {
                if s.pending_used[i] && s.pending_corr[i] == corr {
                    s.pending_idx[i] = wal_index;
                    s.pending_part[i] = partition;
                    if partition != s.partition_id {
                        s.misrouted = s.misrouted.saturating_add(1);
                        dev_log(sys, 2, b"[sess_dir] misrouted".as_ptr(), 20);
                    }
                    break;
                }
            }
            // A barrier in another group's log orders nothing in
            // this one: its check is dropped unanswered.
            if s.checks.assign(corr, partition, wal_index) == Assigned::Foreign {
                s.misrouted = s.misrouted.saturating_add(1);
                s.checks_expired = s.checks_expired.saturating_add(1);
            }
        }
    }
    worked
}

/// Pending-slot TTL reclaim. Nothing else frees a slot
/// whose MSG_PROPOSAL_ASSIGNED (or committed entry) is
/// lost, and MAX_PENDING such leaks wedge the request path
/// until restart. The requester sees the same signal as any
/// other lost proposal: a reply timeout → retry.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn expire_pending(s: &mut ModuleState, sys: &SyscallTable) {
    {
        let now = dev_millis(sys);
        for i in 0..MAX_PENDING {
            if s.pending_used[i] && now.wrapping_sub(s.pending_born_ms[i]) > PENDING_TTL_MS {
                s.pending_used[i] = false;
                s.proposals_expired = s.proposals_expired.saturating_add(1);
                dev_log(sys, 2, b"[sess_dir] pending expired".as_ptr(), 26);
            }
        }
        let dropped = s.checks.expire(now);
        s.checks_expired = s.checks_expired.saturating_add(dropped);
    }
}

/// Token checks (Fluxor's `auth_req`), on their own port and
/// their own slot table, so registry commands and checks never
/// wait on each other. Each is held behind a barrier entry and
/// answered once applied state reaches it; a check no slot or
/// proposal could take stays in the channel. Then every held
/// check whose barrier the entries above applied is answered.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_checks(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_checks >= 0 {
        for _ in 0..MAX_CHECKS {
            if !s.checks.has_room()
                || !wire_channels::writable(sys, s.out_proposals)
                || !wire_channels::writable(sys, s.out_replies)
            {
                break;
            }
            let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_checks, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            let plen = (plen as usize).min(s.msg_buf.len());
            if msg_type == MSG_ARM_AUTH_CHECK && plen > CHECK_REQ_MAX {
                // Refused whatever the state: no barrier needed.
                refuse_oversized_arm_check(s, plen);
                continue;
            }
            if msg_type != MSG_FLOW_TOKEN_CHECK && msg_type != MSG_ARM_AUTH_CHECK {
                continue;
            }
            // Both gates were open above, so only a ring that filled
            // between the check and the write loses the frame — and
            // an unanswered check is a refusal.
            if !take_check(s, msg_type, plen) {
                s.checks_expired = s.checks_expired.saturating_add(1);
            }
        }
    }
    answer_checks_through(s, s.subscriber.cursor(s.partition_id));
    worked
}

/// Requests — propose each as a tagged raft entry. When the
/// pending table is full the frame stays in the channel for
/// the next step; a full proposal ring drops the consumed
/// request (see the note at the propose() call below).
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_requests(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_requests >= 0 {
        for _ in 0..4 {
            let has_free = s.pending_used.iter().any(|u| !u);
            if !has_free {
                break;
            }
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_requests, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            let (ns, cmd_max) = match msg_type {
                wire::MSG_SR_REQUEST => (NS_SR, SR_MAX_CMD),
                wire::MSG_TR_REQUEST => (NS_TR, TR_MAX_CMD),
                wire::MSG_VB_REQUEST => (NS_VB, VB_MAX_CMD),
                wire::MSG_FO_REQUEST => (NS_FO, FO_MAX_CMD),
                wire::MSG_RG_REQUEST => (NS_RG, RG_MAX_CMD),
                wire::MSG_OP_REQUEST => (NS_OP, OP_MAX_CMD),
                wire::MSG_AT_REQUEST => (NS_AT, AT_MAX_CMD),
                wire::MSG_RS_REQUEST => (NS_RS, RS_MAX_CMD),
                _ => continue,
            };
            let plen = plen as usize;
            if plen <= 8 || plen > 8 + cmd_max {
                continue;
            }
            s.requests_in = s.requests_in.saturating_add(1);
            if let Err(why) = scope_admits(s.scope, msg_type, &s.msg_buf[8..plen]) {
                s.scope_refusals = s.scope_refusals.saturating_add(1);
                let mut out = [0u8; 10];
                out[..8].copy_from_slice(&s.msg_buf[..8]);
                out[8] = msg_type;
                out[9] = why;
                let _ = wire_channels::channel_write_msg(
                    sys,
                    s.out_replies,
                    wire::MSG_DIR_OUT_OF_SCOPE,
                    &out,
                );
                continue;
            }
            let request_id = u64::from_le_bytes([
                s.msg_buf[0],
                s.msg_buf[1],
                s.msg_buf[2],
                s.msg_buf[3],
                s.msg_buf[4],
                s.msg_buf[5],
                s.msg_buf[6],
                s.msg_buf[7],
            ]);
            let mut body = [0u8; CMD_MAX];
            let blen = plen - 8;
            body[..blen].copy_from_slice(&s.msg_buf[8..plen]);
            // A horizon is counted from committed time, so a command
            // carrying one is admitted only behind the time-freshness
            // barrier (as a duration is): stale time would end the
            // horizon early in wall terms. Not admitted now, it is
            // dropped and the requester's retry finds time fresh.
            if ns == NS_RS && carries_horizon(&body[..blen]) && !ensure_time_fresh(s) {
                continue;
            }
            // A request that cannot be proposed right now is
            // DROPPED here (we already consumed the frame) — the
            // requester retries on reply timeout. Dropping beats
            // wedging the ring.
            let _ = propose_ns(s, request_id, &body[..blen], FACE_NONE, ns);
        }
    }
    worked
}

/// The contract's verbs from anchors. HELLO is answered here;
/// everything else is a replicated command answered after
/// commit, on the frame its face names.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_anchor_verbs(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_ctrl >= 0 {
        for _ in 0..8 {
            let has_free = s.pending_used.iter().any(|u| !u);
            if !has_free {
                break;
            }
            let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_ctrl, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            let plen = plen as usize;
            if msg_type == sc::CMD_SC_HELLO {
                let mut ack = [0u8; 16];
                let n = hello_ack(s.replica_id, &mut ack);
                dev_log(sys, 3, b"[directory] hello".as_ptr(), 17);
                if s.out_ctrl >= 0 {
                    let _ = wire_channels::channel_write_msg(
                        sys,
                        s.out_ctrl,
                        sc::MSG_SC_HELLO_ACK,
                        &ack[..n],
                    );
                }
                continue;
            }
            let mut payload = [0u8; 64];
            let take = plen.min(64);
            payload[..take].copy_from_slice(&s.msg_buf[..take]);
            let mut body = [0u8; SR_MAX_CMD];
            let Some((blen, face)) = request_to_command(msg_type, &payload[..take], &mut body)
            else {
                continue;
            };
            s.requests_in = s.requests_in.saturating_add(1);
            let _ = propose_on(s, 0, &body[..blen], face);
        }
    }
    worked
}

/// VIP capability seed, leader-proposed once per group from
/// the kernel CSPRNG and replicated like any command, so every
/// replica mints and verifies the same emission tokens. Not a
/// restart concern: the seed lives in the log and the
/// snapshot. Proposed as soon as this node leads: a barrier in
/// its term first, and the SEED once that barrier has applied
/// with the registry still unseeded, so no SEED an earlier
/// leader left in the log can commit behind it. A proposal
/// raft never places is retried from a fresh barrier after
/// VB_SEED_RETRY_MS; a new term starts over. A second
/// committed SEED would be refused CONFLICT.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn seed_vip_capability(s: &mut ModuleState, sys: &SyscallTable) {
    if !s.hold_applies {
        let now = dev_millis(sys);
        let applied = s.subscriber.cursor(s.partition_id);
        let step = s
            .seed_pacer
            .next(is_leader(s), s.leader_term, s.vip.seeded(), applied, now);
        match step {
            SeedStep::Wait => {}
            SeedStep::Barrier => {
                if let Some(corr) = propose_raw(s, &RecordKind::TokenCheck.tag()) {
                    s.seed_pacer.barrier_proposed(corr, now);
                }
            }
            SeedStep::Seed => {
                let mut seed = [0u8; VB_SEED];
                if dev_csprng_fill(sys, seed.as_mut_ptr(), VB_SEED) == 0 && seed != [0u8; VB_SEED] {
                    let mut op_id = [0u8; 16];
                    op_id[..8].copy_from_slice(&now.to_le_bytes());
                    op_id[8] = s.replica_id;
                    op_id[9..].copy_from_slice(&s.leader_term.to_le_bytes()[..7]);
                    let mut cmd = [0u8; VB_MAX_CMD];
                    let n = build_seed(&mut cmd, &op_id, &seed);
                    if n > 0 && propose_ns(s, 0, &cmd[..n], FACE_NONE, NS_VB) {
                        s.seed_pacer.seed_proposed(last_correlation(s), now);
                        let m = b"[sess_dir] vip seed proposed";
                        dev_log(sys, 3, m.as_ptr(), m.len());
                    }
                }
            }
        }
    }
}
