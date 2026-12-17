//! Committed entries applied to their registry, and each one's reply sent to
//! whoever proposed it.

use super::*;

/// Handle one committed entry. raft strips the tagged-proposal header
/// before the WAL, so `command` is the raw body: registry traffic is
/// `[RecordKind::Session tag][SR_OP_* command]`; anything else (admin ops,
/// other consumers) is ignored. Every registry entry is applied on every
/// replica; the reply is relayed only by the replica whose pending
/// proposal was assigned exactly this wal index.
pub(super) unsafe fn apply_committed(s: &mut ModuleState, index: u64, command: &[u8]) {
    // Substrate timing entries (TimeAdvance / TimeDrain) apply to the
    // registry's embedded TimingState on every replica — the ONLY path on
    // which a deadline can fire.
    if RecordKind::Timing.begins(command) {
        apply_timing_entry(s, command);
        return;
    }
    // A check's barrier changes no state on any replica; its commit is
    // the whole of its effect (`answer_checks_through`).
    if command.len() <= RECORD_TAG_LEN {
        return;
    }
    if RecordKind::Transport.begins(command) {
        apply_committed_transport(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Vip.begins(command) {
        apply_committed_vip(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Failover.begins(command) {
        apply_committed_failover(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Region.begins(command) {
        apply_committed_region(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Operation.begins(command) {
        apply_committed_operation(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Attachment.begins(command) {
        apply_committed_attachment(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if RecordKind::Reservation.begins(command) {
        apply_committed_reservation(s, index, &command[RECORD_TAG_LEN..]);
        return;
    }
    if !RecordKind::Session.begins(command) {
        return;
    }
    let body = &command[RECORD_TAG_LEN..];
    let reply = s.registry.apply(body);
    if reply.status == SR_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    mon_reply(s, &reply);

    // Route the reply if this replica proposed the entry at `index`.
    let Some(slot) = take_pending(s, index, NS_SR) else {
        return;
    };
    let request_id = s.pending_req[slot];
    let face = s.pending_face[slot];
    s.pending_face[slot] = FACE_NONE;

    smoke_advance(s, &reply);

    if face != FACE_NONE {
        let sys = &*s.syscalls;
        log_face(s, face, &reply);
        let mut out = [0u8; 64];
        if s.out_ctrl >= 0 {
            if let Some((msg, n)) = reply_to_frame(face, &reply, &mut out) {
                let wrote = wire_channels::channel_write_msg(sys, s.out_ctrl, msg, &out[..n]);
                if wrote > 0 {
                    s.replies_out = s.replies_out.saturating_add(1);
                }
            }
        }
        // A binding the anchor now holds is granted its first block of
        // egress-counter values under the epoch it holds it at.
        if reply.status == SR_ST_OK && (face == FACE_ATTACH || face == FACE_EPOCH_BUMP) {
            let mut body = [0u8; SR_MAX_CMD];
            let n = grant_command(&reply.session_id, reply.epoch, &mut body);
            let _ = propose_on(s, 0, &body[..n], FACE_GRANT);
        }
        return;
    }

    if s.out_replies >= 0 && request_id != 0 {
        let sys = &*s.syscalls;
        let mut out = [0u8; 8 + SR_REPLY_LEN];
        out[..8].copy_from_slice(&request_id.to_le_bytes());
        let _ = reply.encode(&mut out[8..]);
        let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_SR_REPLY, &out);
        if wrote > 0 {
            s.replies_out = s.replies_out.saturating_add(1);
        }
    }
}

/// The pending slot whose assigned wal index is `index` in namespace
/// `ns`, released. A proposal of another namespace at that index is this
/// replica's too, but it is answered on its own path.
pub(super) fn take_pending(s: &mut ModuleState, index: u64, ns: u8) -> Option<usize> {
    let slot = (0..MAX_PENDING).find(|&i| {
        s.pending_used[i]
            && s.pending_idx[i] != 0
            && s.pending_idx[i] == index
            && s.pending_ns[i] == ns
    })?;
    s.pending_used[slot] = false;
    Some(slot)
}

/// A committed transport entry: apply to the transport registry on every
/// replica; relay the reply as `MSG_TR_REPLY` when it was ours, with the
/// token trailer (the promoted emitter's `FlowToken` after a committed
/// MOVE_FENCED, minted under the group's capability seed).
pub(super) unsafe fn apply_committed_transport(s: &mut ModuleState, index: u64, body: &[u8]) {
    let sys = &*s.syscalls;
    // A fenced move needs the session namespace's confirmed fence on the
    // emitter it replaces (session id = flow id): read from replicated
    // state at this log position, so every replica decides alike.
    let registry = &s.registry;
    let fenced =
        |flow: &[u8; 16], old: &[u8; 8], gen: u32| registry.fence_confirmed_on(flow, old, gen);
    let reply: TransportReply = s.transport.apply_fenced(body, &fenced);
    if reply.status == TR_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
        if reply.op == TR_OP_MOVE || reply.op == TR_OP_MOVE_FENCED {
            dev_log(sys, 3, b"[sess_dir] flow moved".as_ptr(), 21);
        }
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let Some(slot) = take_pending(s, index, NS_TR) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if s.out_replies >= 0 && request_id != 0 {
        let token = s.transport.reply_token(&reply, &s.vip.seed, digest);
        let mut out = [0u8; 8 + TR_WIRE_REPLY_LEN];
        out[..8].copy_from_slice(&request_id.to_le_bytes());
        let _ = reply.encode(&mut out[8..8 + TR_REPLY_LEN]);
        let _ = encode_token_trailer(token.as_ref(), &mut out[8 + TR_REPLY_LEN..]);
        let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_TR_REPLY, &out);
        if wrote > 0 {
            s.replies_out = s.replies_out.saturating_add(1);
        }
    }
}

/// A committed `"VB"` entry: apply to the VIP registry on every replica
/// (a committed ACTIVATE is the address moving — `vip_moved` on the
/// monitor channel, keyed by service id and vip epoch); relay the reply
/// as `MSG_VB_REPLY` when it was ours.
pub(super) unsafe fn apply_committed_vip(s: &mut ModuleState, index: u64, body: &[u8]) {
    let sys = &*s.syscalls;
    let reply: VipReply = s.vip.apply(body, digest);
    // The group's capability seed is one SEED: the global tier adopts it
    // (under its derived seed) on the same committed entry, every replica.
    if reply.status == VB_ST_OK && reply.op == VB_OP_SEED {
        s.region.adopt_seed(body, digest);
        let m = b"[sess_dir] vip seeded";
        dev_log(sys, 3, m.as_ptr(), m.len());
    } else if reply.status == VB_ST_CONFLICT && reply.op == VB_OP_SEED {
        let m = b"[sess_dir] vip seed refused";
        dev_log(sys, 2, m.as_ptr(), m.len());
    }
    if reply.status == VB_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
        if reply.op == VB_OP_ACTIVATE {
            mon_vip_moved(s, &reply);
        }
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let Some(slot) = take_pending(s, index, NS_VB) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if s.out_replies >= 0 && request_id != 0 {
        let mut out = [0u8; 8 + VB_REPLY_LEN];
        out[..8].copy_from_slice(&request_id.to_le_bytes());
        let _ = reply.encode(&mut out[8..]);
        let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_VB_REPLY, &out);
        if wrote > 0 {
            s.replies_out = s.replies_out.saturating_add(1);
        }
    }
}

/// A committed `"FO"` entry: apply to the failover-operation store on
/// every replica; relay the reply as `MSG_FO_REPLY` when it was ours. A
/// committed REPLAY of ours starts the replay pump (`pump_fo_replay`):
/// it is a read through the log, so every record a coordinator could have
/// been answered with is in the state it streams.
pub(super) unsafe fn apply_committed_failover(s: &mut ModuleState, index: u64, body: &[u8]) {
    let reply: FailoverReply = s.failover.apply(body, digest);
    if reply.status == FO_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let Some(slot) = take_pending(s, index, NS_FO) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if request_id == 0 || s.out_replies < 0 {
        return;
    }
    if reply.op == FO_OP_REPLAY && reply.status == FO_ST_OK {
        // One stream at a time, run to its end: a replay committed while
        // one streams waits its turn rather than cutting it off.
        if s.fo_replay_active {
            s.fo_replay_queued = request_id;
        } else {
            start_fo_replay(s, request_id);
        }
        return;
    }
    send_fo_reply(s, request_id, &reply);
}

pub(super) fn start_fo_replay(s: &mut ModuleState, request_id: u64) {
    s.fo_replay_active = true;
    s.fo_replay_req = request_id;
    s.fo_replay_after = 0;
    s.fo_replay_sent = 0;
}

pub(super) unsafe fn send_fo_reply(
    s: &mut ModuleState,
    request_id: u64,
    reply: &FailoverReply,
) -> bool {
    let sys = &*s.syscalls;
    let mut out = [0u8; 8 + FO_REPLY_LEN];
    out[..8].copy_from_slice(&request_id.to_le_bytes());
    let _ = reply.encode(&mut out[8..]);
    let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_FO_REPLY, &out);
    if wrote > 0 {
        s.replies_out = s.replies_out.saturating_add(1);
        true
    } else {
        false
    }
}

/// Stream the replay a committed REPLAY started: each live record as a
/// `REPLAY` reply in creation order, then the end-of-replay reply (op
/// REPLAY, status OK, the count sent). Paced by `replies` being writable;
/// the cursor is a creation sequence, so a record created during the
/// replay is streamed too and one finished during it is not.
pub(super) unsafe fn pump_fo_replay(s: &mut ModuleState) {
    let sys = &*s.syscalls;
    let mut budget = 8;
    while s.fo_replay_active && budget > 0 {
        budget -= 1;
        if !wire_channels::writable(sys, s.out_replies) {
            return;
        }
        let next = s
            .failover
            .replay_next(s.fo_replay_after)
            .map(|(seq, rec)| (seq, *rec));
        let req = s.fo_replay_req;
        match next {
            Some((seq, record)) => {
                let reply = FailoverReply {
                    op: FO_OP_REPLAY,
                    status: FO_ST_REPLAY,
                    present: true,
                    live: s.failover.live,
                    record,
                };
                if !send_fo_reply(s, req, &reply) {
                    return;
                }
                s.fo_replay_after = seq;
                s.fo_replay_sent = s.fo_replay_sent.saturating_add(1);
            }
            None => {
                let mut end = FailoverReply::zero();
                end.op = FO_OP_REPLAY;
                end.status = FO_ST_OK;
                end.live = s.fo_replay_sent;
                if !send_fo_reply(s, req, &end) {
                    return;
                }
                s.fo_replay_active = false;
                if s.fo_replay_queued != 0 {
                    let next = s.fo_replay_queued;
                    s.fo_replay_queued = 0;
                    start_fo_replay(s, next);
                }
            }
        }
    }
}

/// A committed `"RG"` entry: apply to the global tier on every replica;
/// relay the reply as `MSG_RG_REPLY` when it was ours.
pub(super) unsafe fn apply_committed_region(s: &mut ModuleState, index: u64, body: &[u8]) {
    let sys = &*s.syscalls;
    let reply: RgReply = s.region.apply(body, digest);
    if s.smoke == SMOKE_SITE
        && reply.vip.status == VB_ST_OK
        && body.len() == RG_INVALIDATE_LEN
        && body[0] == RG_OP_INVALIDATE
        && body[17..33] == SITE_SMOKE_REGION
    {
        let mut line = [0u8; 64];
        let head = b"[sess_dir] site smoke applied readiness=";
        line[..head.len()].copy_from_slice(head);
        let n = fmt_u32_raw(
            line.as_mut_ptr().add(head.len()),
            reply.invalidated_readiness as u32,
        );
        dev_log(sys, 3, line.as_ptr(), head.len() + n);
    }
    if reply.vip.status == VB_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let Some(slot) = take_pending(s, index, NS_RG) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if s.out_replies >= 0 && request_id != 0 {
        let mut out = [0u8; 8 + RG_REPLY_LEN];
        out[..8].copy_from_slice(&request_id.to_le_bytes());
        let _ = reply.encode(&mut out[8..]);
        let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_RG_REPLY, &out);
        if wrote > 0 {
            s.replies_out = s.replies_out.saturating_add(1);
        }
    }
}

/// A committed `"OP"` entry: apply to the operation store on every
/// replica; relay the reply as `MSG_OP_REPLY` when it was ours. A
/// committed REPLAY of ours starts the replay pump (`pump_op_replay`)
/// for the kind it named, exactly as `fo/`'s does.
pub(super) unsafe fn apply_committed_operation(s: &mut ModuleState, index: u64, body: &[u8]) {
    let reply: OperationReply = s.ops.apply(body, digest);
    if reply.status == OP_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let Some(slot) = take_pending(s, index, NS_OP) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if request_id == 0 || s.out_replies < 0 {
        return;
    }
    if reply.op == OP_OP_REPLAY && reply.status == OP_ST_OK {
        if s.op_replay_active {
            s.op_replay_queued = request_id;
            s.op_replay_queued_kind = reply.kind;
        } else {
            start_op_replay(s, request_id, reply.kind);
        }
        return;
    }
    send_op_reply(s, request_id, &reply);
}

pub(super) fn start_op_replay(s: &mut ModuleState, request_id: u64, kind: u8) {
    s.op_replay_active = true;
    s.op_replay_kind = kind;
    s.op_replay_req = request_id;
    s.op_replay_after = 0;
    s.op_replay_sent = 0;
}

pub(super) unsafe fn send_op_reply(
    s: &mut ModuleState,
    request_id: u64,
    reply: &OperationReply,
) -> bool {
    let sys = &*s.syscalls;
    let mut out = [0u8; 8 + OP_REPLY_LEN];
    out[..8].copy_from_slice(&request_id.to_le_bytes());
    let _ = reply.encode(&mut out[8..]);
    let wrote = wire_channels::channel_write_msg(sys, s.out_replies, wire::MSG_OP_REPLY, &out);
    if wrote > 0 {
        s.replies_out = s.replies_out.saturating_add(1);
        true
    } else {
        false
    }
}

/// Stream the replay a committed operation REPLAY started: each live
/// record of the kind as a `REPLAY` reply in creation order, then the
/// end-of-replay reply (op REPLAY, status OK, the kind, the count sent).
pub(super) unsafe fn pump_op_replay(s: &mut ModuleState) {
    let sys = &*s.syscalls;
    let mut budget = 8;
    while s.op_replay_active && budget > 0 {
        budget -= 1;
        if !wire_channels::writable(sys, s.out_replies) {
            return;
        }
        let next = s
            .ops
            .replay_next(s.op_replay_after, s.op_replay_kind)
            .map(|(seq, rec)| (seq, *rec));
        let req = s.op_replay_req;
        match next {
            Some((seq, record)) => {
                let reply = OperationReply {
                    op: OP_OP_REPLAY,
                    status: OP_ST_REPLAY,
                    present: true,
                    kind: record[operation_registry::OP_AT_KIND],
                    live: s.ops.live,
                    record,
                };
                if !send_op_reply(s, req, &reply) {
                    return;
                }
                s.op_replay_after = seq;
                s.op_replay_sent = s.op_replay_sent.saturating_add(1);
            }
            None => {
                let mut end = OperationReply::zero();
                end.op = OP_OP_REPLAY;
                end.status = OP_ST_OK;
                end.kind = s.op_replay_kind;
                end.live = s.op_replay_sent;
                if !send_op_reply(s, req, &end) {
                    return;
                }
                s.op_replay_active = false;
                if s.op_replay_queued != 0 {
                    let (next, kind) = (s.op_replay_queued, s.op_replay_queued_kind);
                    s.op_replay_queued = 0;
                    start_op_replay(s, next, kind);
                }
            }
        }
    }
}

/// A committed `"AT"` entry: apply to the attachment boundaries on every
/// replica; relay the reply as `MSG_AT_REPLY` when it was ours.
pub(super) unsafe fn apply_committed_attachment(s: &mut ModuleState, index: u64, body: &[u8]) {
    let reply: AttachmentReply = s.attachments.apply(body);
    if reply.status == AT_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let mut out = [0u8; 8 + AT_REPLY_LEN];
    let _ = reply.encode(&mut out[8..]);
    relay_reply(s, index, NS_AT, wire::MSG_AT_REPLY, &mut out);
}

/// A committed `"RS"` entry: apply to the reservations at the committed
/// logical time of this log position (the timing state's, replicated, so
/// every replica decides a horizon alike); relay the reply as
/// `MSG_RS_REPLY` when it was ours.
pub(super) unsafe fn apply_committed_reservation(s: &mut ModuleState, index: u64, body: &[u8]) {
    let now = s.registry.timing.logical_now_ms();
    let reply: ReservationReply = s.reservations.apply(body, now);
    if reply.status == RS_ST_OK {
        s.applied_ok = s.applied_ok.saturating_add(1);
    } else {
        s.applied_rejected = s.applied_rejected.saturating_add(1);
    }
    let mut out = [0u8; 8 + RS_REPLY_LEN];
    let _ = reply.encode(&mut out[8..]);
    relay_reply(s, index, NS_RS, wire::MSG_RS_REPLY, &mut out);
}

/// Send `out` (`[request_id:8]` then the encoded reply) as `msg` when the
/// entry at `index` was this replica's proposal in namespace `ns`.
pub(super) unsafe fn relay_reply(s: &mut ModuleState, index: u64, ns: u8, msg: u8, out: &mut [u8]) {
    let Some(slot) = take_pending(s, index, ns) else {
        return;
    };
    let request_id = s.pending_req[slot];
    if s.out_replies < 0 || request_id == 0 {
        return;
    }
    out[..8].copy_from_slice(&request_id.to_le_bytes());
    let sys = &*s.syscalls;
    if wire_channels::channel_write_msg(sys, s.out_replies, msg, out) > 0 {
        s.replies_out = s.replies_out.saturating_add(1);
    }
}

/// `MON_EV_VIP_MOVED` for a committed VIP ACTIVATE: the service id in
/// the session-id field, the vip epoch (low 32 bits) as the epoch.
pub(super) unsafe fn mon_vip_moved(s: &mut ModuleState, reply: &VipReply) {
    let sys = &*s.syscalls;
    if s.self_idx == 0xFF {
        let idx = dev_self_index(sys);
        if idx >= 0 {
            s.self_idx = idx as u8;
        }
    }
    let mut service_id = [0u8; 16];
    service_id.copy_from_slice(&reply.key[..16]);
    let mon_ptr = s.mon_buf.as_mut_ptr();
    let session = MonSession {
        self_idx: s.self_idx,
        session_id: service_id.as_ptr(),
        epoch: reply.vip_epoch as u32,
    };
    let ev = MonSessionEvent {
        event: MON_EV_VIP_MOVED,
        anchor_id: core::ptr::null(),
        worker_id: core::ptr::null(),
        reason: b"vip_activate",
        status: b"ok",
    };
    let _ = dev_mon_session(sys, &session, &ev, mon_ptr, 192);
}

/// Smoke sequence: BIND → RESERVE(4096) → RESERVE(4096). The second
/// grant landing at start=4096 in the log is the end-to-end proof
/// that grants are quorum-committed, monotone, and never re-handed
/// out. Requests are self-originated (request_id 0 → no reply frame).
pub(super) unsafe fn smoke_advance(s: &mut ModuleState, reply: &SessionReply) {
    if s.smoke_phase == SMOKE_OFF || s.smoke_phase == SMOKE_DONE {
        return;
    }
    let sys = &*s.syscalls;
    let mut cmd = [0u8; SR_MAX_CMD];
    match (s.smoke_phase, reply.op, reply.status) {
        (SMOKE_BIND_SENT, SR_OP_BIND, SR_ST_OK) => {
            let n = build_reserve(&mut cmd, &SMOKE_SID, 1, 0, 4096);
            if n > 0 && propose(s, 0, &cmd[..n]) {
                s.smoke_phase = SMOKE_RESERVE1_SENT;
            }
        }
        (SMOKE_RESERVE1_SENT, SR_OP_RESERVE, SR_ST_OK) => {
            let n = build_reserve(&mut cmd, &SMOKE_SID, 1, 0, 4096);
            if n > 0 && propose(s, 0, &cmd[..n]) {
                s.smoke_phase = SMOKE_RESERVE2_SENT;
            }
        }
        (SMOKE_RESERVE2_SENT, SR_OP_RESERVE, SR_ST_OK) => {
            if s.smoke >= 2 {
                // Timing smoke: arm a TTL'd key. The proposal happens
                // from the step loop (SMOKE_KEY_ARM) so the freshness
                // barrier can retry until duration admission passes.
                s.smoke_phase = SMOKE_KEY_ARM;
            } else {
                s.smoke_phase = SMOKE_DONE;
                dev_log(sys, 3, b"[sess_dir] smoke complete".as_ptr(), 25);
            }
        }
        (SMOKE_KEY_SENT, SR_OP_KEY_PUT, SR_ST_OK) => {
            s.smoke_phase = SMOKE_DONE;
            dev_log(sys, 3, b"[sess_dir] smoke complete".as_ptr(), 25);
        }
        (_, _, st) if st != SR_ST_OK => {
            // A refused smoke step is a real failure signal; stop.
            s.smoke_phase = SMOKE_DONE;
            dev_log(sys, 1, b"[sess_dir] smoke refused".as_ptr(), 24);
        }
        _ => {}
    }
}

/// Committed entries — apply in strict order, reply on match.
/// Held while an export streams (the image is one index's
/// state) and from a begun or failed install until one
/// succeeds (never apply onto a partial image).
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn apply_entries(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    let hold = s.export_active || s.hold_applies;
    for _ in 0..16 {
        if hold {
            break;
        }
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_entries, &mut s.msg_buf)
        else {
            break;
        };
        worked = true;
        if msg_type != wire::MSG_COMMITTED_ENTRY {
            continue;
        }
        let plen = plen as usize;
        match wire::decode_committed_entry_hdr(&s.msg_buf[..plen]) {
            Some((partition, _, _)) if partition != s.partition_id => {
                s.foreign_entries = s.foreign_entries.saturating_add(1);
                continue;
            }
            _ => {}
        }
        match s.subscriber.ingest_committed_entry(&s.msg_buf[..plen]) {
            Ok(entry) => {
                // Copy the command out of msg_buf so apply can
                // borrow module state freely.
                let mut cmd = [0u8; 2 + CMD_MAX];
                let n = entry.command.len().min(cmd.len());
                cmd[..n].copy_from_slice(&entry.command[..n]);
                let index = entry.index;
                apply_committed(s, index, &cmd[..n]);
            }
            Err(CommitOrderError::GapInPerEntryStream { observed, .. })
                if s.forwarded_stream != 0 =>
            {
                // A forwarder handed us the next of OUR entries; the
                // indices it skipped were other consumers'. Follow it.
                let term = wire::decode_committed_entry_hdr(&s.msg_buf[..plen])
                    .map_or(0, |(_, term, _)| term);
                let _ = s.subscriber.reset_to(s.partition_id, observed - 1, term);
                if let Ok(entry) = s.subscriber.ingest_committed_entry(&s.msg_buf[..plen]) {
                    let mut cmd = [0u8; 2 + CMD_MAX];
                    let n = entry.command.len().min(cmd.len());
                    cmd[..n].copy_from_slice(&entry.command[..n]);
                    let index = entry.index;
                    apply_committed(s, index, &cmd[..n]);
                }
            }
            Err(CommitOrderError::GapInPerEntryStream { .. }) => {
                s.stream_gaps = s.stream_gaps.saturating_add(1);
                dev_log(sys, 2, b"[sess_dir] gap".as_ptr(), 14);
                // Recovery is a snapshot install (below).
            }
            Err(_) => {
                dev_log(sys, 2, b"[sess_dir] bad entry".as_ptr(), 20);
            }
        }
    }
    worked
}
