//! Linearizable reads: the ReadIndex probes a leader confirms its term with,
//! and the reads a follower relays to it.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_read_index_probe(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let pl = plen as usize;
    let (probe_id, term) = match wire::decode_read_index_probe(&s.msg_buf[..pl]) {
        Some(v) => v,
        None => return,
    };
    // A follower acknowledges the probe iff the caller's term is at
    // least our own term. If it's higher, we step down — same rule as
    // for AE. A stale probe (term < ours) is dropped silently.
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    if term < s.current_term {
        return;
    }
    if s.out_rpc < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_rpc) {
        return;
    }
    let mut resp = [0u8; 17];
    wire::encode_read_index_probe_resp(&mut resp, probe_id, s.current_term, s.self_id);
    let target = if s.leader_id >= 0 {
        s.leader_id as u8
    } else {
        wire::TARGET_BROADCAST
    };
    rpc_send(s, sys, target, wire::MSG_READ_INDEX_PROBE_RESP, &resp);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_read_index_probe_resp(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    if s.role != ROLE_LEADER {
        return;
    }
    let pl = plen as usize;
    let (probe_id, term, replica) = match wire::decode_read_index_probe_resp(&s.msg_buf[..pl]) {
        Some(v) => v,
        None => return,
    };
    if term > s.current_term {
        become_follower(s, sys, term);
        return;
    }
    if (replica as usize) >= MAX_NODES {
        return;
    }
    // Same ballot rule as elections: only active voters confirm a
    // ReadIndex fence (and both sets must confirm while joint).
    let in_ballot =
        s.current_voters.contains(replica) || (s.joint_active && s.joint_voters.contains(replica));
    if !in_ballot {
        return;
    }
    for i in 0..MAX_INFLIGHT_PROBES {
        let probe_id_slot = s.probes[i].probe_id;
        if probe_id_slot == 0 || probe_id_slot != probe_id {
            continue;
        }
        if !s.probes[i].started || s.probes[i].term != s.current_term {
            continue;
        }
        s.probes[i].votes.insert(replica);
        if set_majority(
            s.probes[i].votes,
            s.current_voters,
            s.joint_voters,
            s.joint_active,
            s.sites,
        ) {
            let commit = s.probes[i].snapshot_commit;
            finish_probe(s, sys, i, commit, true);
        }
        return;
    }
}

/// Leader side of follower ReadIndex: a follower forwarded a
/// linearizable read. Served by the same leadership-confirm round as a
/// local read; the answer travels back to `origin` instead of to this
/// node's apply queue. Refused at once when this node does not lead
/// the follower's term — the follower refuses its read retryably.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn handle_read_index_req(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let pl = plen as usize;
    let Some((read_id, term, origin)) = wire::decode_read_index_req(&s.msg_buf[..pl]) else {
        return;
    };
    if read_id == 0 || (origin as usize) >= MAX_NODES || origin == s.self_id {
        return;
    }
    // Raft §5.1 holds for this RPC as for every other.
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    if s.role != ROLE_LEADER || term != s.current_term {
        log_static(sys, b"[raft] read fwd refused: not leader of term");
        send_read_index_resp(s, sys, origin, read_id, s.current_term, 0, false);
        return;
    }
    open_probe(s, sys, origin, read_id, now);
}

/// Follower side of follower ReadIndex: the leader's answer to a read
/// this node forwarded. Armed only while this node is still a follower
/// of the same leader in the same term it asked in; anything else —
/// a refusal, an answer from a deposed leader, a term that moved
/// underneath the read — refuses the read retryably. Never stale: the
/// index is the leader's quorum-confirmed commit index, and apply holds
/// the read until this node has applied through it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn handle_read_index_resp(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let pl = plen as usize;
    let Some((read_id, term, read_index, granted)) = wire::decode_read_index_resp(&s.msg_buf[..pl])
    else {
        return;
    };
    if read_id == 0 {
        return;
    }
    if term > s.current_term {
        become_follower(s, sys, term);
    }
    let Some(i) = s.fwd_reads.iter().position(|f| f.read_id == read_id) else {
        return;
    };
    let f = s.fwd_reads[i];
    s.fwd_reads[i] = ForwardedRead::empty();
    let honoured = granted
        && term == f.term
        && s.current_term == f.term
        && s.role == ROLE_FOLLOWER
        && s.leader_id == f.leader as i8;
    if !honoured {
        log_static(sys, b"[raft] read fwd refused");
    }
    emit_read_probe_reply(
        s,
        sys,
        f.correlation_id,
        if honoured { read_index } else { 0 },
        honoured,
    );
}

/// Drain strict-ReadIndex probe requests from apply's probe queue
/// (seam E7), ≤4 per step.
///
/// # Safety
///
/// Caller must hold exclusive borrows and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub(super) unsafe fn drain_read_probes(
    s: &mut Raft,
    sys: &SyscallTable,
    probes_in: &mut [u64; PROBE_QUEUE_SLOTS],
    probes_count: &mut u8,
    now: u64,
) {
    flush_reply_backlog(s);
    for _ in 0..4 {
        if *probes_count == 0 {
            break;
        }
        // Admission: every read taken here is owed exactly one reply, so
        // take one only while a reply slot is free for it. What stays on
        // the queue is picked up once apply drains replies.
        if probe_replies_owed(s) >= PROBE_REPLIES_OWED_MAX {
            break;
        }
        let correlation_id = probes_in[0];
        let n = *probes_count as usize;
        for i in 1..n {
            probes_in[i - 1] = probes_in[i];
        }
        *probes_count -= 1;
        if correlation_id == 0 {
            continue;
        }
        start_probe(s, sys, correlation_id, now);
    }
}

/// A linearizable read from this node's apply queue. The leader runs
/// the confirm round itself; a follower that knows its leader forwards
/// the read there (follower ReadIndex); a node with no leader refuses
/// at once so apply rejects the read retryably.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn start_probe(s: &mut Raft, sys: &SyscallTable, correlation_id: u64, now: u64) {
    if s.repairing {
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
    } else if s.role == ROLE_LEADER {
        open_probe(s, sys, ORIGIN_LOCAL, correlation_id, now);
    } else if s.role == ROLE_FOLLOWER && s.leader_id >= 0 && s.leader_id as u8 != s.self_id {
        forward_read(s, sys, correlation_id, now);
    } else {
        dev_log(sys, 3, b"[raft] probe nolead".as_ptr(), 19);
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
    }
}

/// Take a probe slot for a read owed to `origin` (`ORIGIN_LOCAL` or a
/// forwarding follower) and start its round when this leader may.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn open_probe(
    s: &mut Raft,
    sys: &SyscallTable,
    origin: u8,
    correlation_id: u64,
    now: u64,
) {
    let Some(slot_idx) = s.probes.iter().position(|p| p.probe_id == 0) else {
        // Probe table full — refuse, caller retries.
        dev_log(sys, 3, b"[raft] probe full".as_ptr(), 17);
        if origin == ORIGIN_LOCAL {
            emit_read_probe_reply(s, sys, correlation_id, 0, false);
        } else {
            send_read_index_resp(s, sys, origin, correlation_id, s.current_term, 0, false);
        }
        return;
    };
    let probe_id = s.next_probe_id;
    s.next_probe_id = s.next_probe_id.wrapping_add(1).max(1);
    s.probes[slot_idx] = ProbeSlot {
        probe_id,
        correlation_id,
        snapshot_commit: 0,
        term: s.current_term,
        votes: NodeSet::empty(),
        deadline_ms: now + PROBE_TIMEOUT_MS,
        broadcast_sent: false,
        origin,
        started: false,
    };
    advance_probe(s, sys, slot_idx);
}

/// Whether this leader's commit index may serve as a read index: its
/// current-term no-op has committed. Until then the commit index can
/// trail entries the previous leader acknowledged, so a round started
/// now could answer below a completed write. A graph with no WAL edge
/// never lands the no-op and keeps the old behaviour.
pub(super) fn read_index_ready(s: &Raft) -> bool {
    s.out_log < 0 || (s.term_first_index != 0 && s.commit_index >= s.term_first_index)
}

/// Start probe slot `i`'s round once the leader may answer reads, then
/// push its broadcast. Safe to call every step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn advance_probe(s: &mut Raft, sys: &SyscallTable, i: usize) {
    if !s.probes[i].started {
        if !read_index_ready(s) {
            return;
        }
        let mut votes = NodeSet::empty();
        votes.insert(s.self_id);
        s.probes[i].votes = votes;
        s.probes[i].snapshot_commit = s.commit_index;
        s.probes[i].started = true;
        // Single-voter group: self is the majority.
        if set_majority(
            votes,
            s.current_voters,
            s.joint_voters,
            s.joint_active,
            s.sites,
        ) {
            let commit = s.commit_index;
            finish_probe(s, sys, i, commit, true);
            return;
        }
    }
    // On backpressure the slot stays `broadcast_sent = false` and
    // `expire_probes` retries every step until it lands or the
    // deadline rejects it — never a zombie.
    if !s.probes[i].broadcast_sent {
        broadcast_probe(s, sys, i);
    }
}

/// Answer probe slot `i` to its origin and free the slot.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn finish_probe(
    s: &mut Raft,
    sys: &SyscallTable,
    i: usize,
    read_index: u64,
    granted: bool,
) {
    let slot = s.probes[i];
    s.probes[i] = ProbeSlot::empty();
    if slot.origin == ORIGIN_LOCAL {
        emit_read_probe_reply(s, sys, slot.correlation_id, read_index, granted);
    } else {
        send_read_index_resp(
            s,
            sys,
            slot.origin,
            slot.correlation_id,
            slot.term,
            read_index,
            granted,
        );
    }
}

/// Send the leader's answer to a forwarded read. A write the channel
/// refuses is not retried: the follower's own deadline refuses the
/// read, which is retryable and never stale.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn send_read_index_resp(
    s: &mut Raft,
    sys: &SyscallTable,
    target: u8,
    read_id: u64,
    term: u64,
    read_index: u64,
    granted: bool,
) {
    let mut buf = [0u8; wire::READ_INDEX_RESP_LEN];
    let index = if granted { read_index } else { 0 };
    wire::encode_read_index_resp(&mut buf, read_id, term, index, granted);
    let _ = rpc_send(s, sys, target, wire::MSG_READ_INDEX_RESP, &buf);
}

/// Forward a read to the leader this follower knows for its current
/// term (follower ReadIndex).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn forward_read(s: &mut Raft, sys: &SyscallTable, correlation_id: u64, now: u64) {
    let Some(i) = s.fwd_reads.iter().position(|f| f.read_id == 0) else {
        log_static(sys, b"[raft] read fwd full");
        emit_read_probe_reply(s, sys, correlation_id, 0, false);
        return;
    };
    let read_id = s.next_probe_id;
    s.next_probe_id = s.next_probe_id.wrapping_add(1).max(1);
    s.fwd_reads[i] = ForwardedRead {
        read_id,
        correlation_id,
        term: s.current_term,
        leader: s.leader_id as u8,
        deadline_ms: now + PROBE_TIMEOUT_MS,
        sent: false,
    };
    send_forwarded_read(s, sys, i);
}

/// Offer forwarded read `i` to its leader; marks it sent on success.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn send_forwarded_read(s: &mut Raft, sys: &SyscallTable, i: usize) {
    let f = s.fwd_reads[i];
    let mut buf = [0u8; wire::READ_INDEX_REQ_LEN];
    wire::encode_read_index_req(&mut buf, f.read_id, f.term, s.self_id);
    if rpc_send(s, sys, f.leader, wire::MSG_READ_INDEX_REQ, &buf) {
        s.fwd_reads[i].sent = true;
    }
}

/// Attempt the routed peer broadcast for probe slot `i`; marks the slot
/// sent on success. Safe to call repeatedly.
pub(super) unsafe fn broadcast_probe(s: &mut Raft, sys: &SyscallTable, i: usize) -> bool {
    if s.out_rpc < 0 {
        return false;
    }
    if !wire_channels::writable(sys, s.out_rpc) {
        return false;
    }
    let mut buf = [0u8; 16];
    wire::encode_read_index_probe(&mut buf, s.probes[i].probe_id, s.probes[i].term);
    if rpc_send(
        s,
        sys,
        wire::TARGET_BROADCAST,
        wire::MSG_READ_INDEX_PROBE,
        &buf,
    ) {
        s.probes[i].broadcast_sent = true;
        true
    } else {
        false
    }
}

/// Refuse every read whose round can no longer be answered — past its
/// deadline, or (leader side) from a term this node no longer leads, or
/// (follower side) asked of a leader this node no longer follows in
/// that term — and push the rest along.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn expire_probes(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..MAX_INFLIGHT_PROBES {
        let slot = s.probes[i];
        if slot.probe_id == 0 {
            continue;
        }
        if now >= slot.deadline_ms || s.role != ROLE_LEADER || slot.term != s.current_term {
            finish_probe(s, sys, i, 0, false);
            continue;
        }
        advance_probe(s, sys, i);
    }
    for i in 0..MAX_INFLIGHT_PROBES {
        let f = s.fwd_reads[i];
        if f.read_id == 0 {
            continue;
        }
        if now >= f.deadline_ms
            || s.role != ROLE_FOLLOWER
            || s.current_term != f.term
            || s.leader_id != f.leader as i8
        {
            s.fwd_reads[i] = ForwardedRead::empty();
            log_static(sys, b"[raft] read fwd expired");
            emit_read_probe_reply(s, sys, f.correlation_id, 0, false);
            continue;
        }
        if !f.sent {
            send_forwarded_read(s, sys, i);
        }
    }
}

/// Replies raft owes apply: reads it holds in a local probe slot or a
/// forwarded-read slot, plus replies queued or backlogged for apply.
/// A probe slot a follower's forwarded read holds is owed to that
/// follower over the wire, not to apply, and is not counted.
pub(super) fn probe_replies_owed(s: &Raft) -> usize {
    let local = s
        .probes
        .iter()
        .filter(|p| p.probe_id != 0 && p.origin == ORIGIN_LOCAL)
        .count();
    let forwarded = s.fwd_reads.iter().filter(|f| f.read_id != 0).count();
    local + forwarded + s.reply_backlog_len as usize + s.probe_reply_count as usize
}

/// Move backlogged replies into the E8 queue, oldest first, while it has
/// room.
pub(super) fn flush_reply_backlog(s: &mut Raft) {
    let n = s.reply_backlog_len as usize;
    let mut moved = 0usize;
    while moved < n && (s.probe_reply_count as usize) < PROBE_QUEUE_SLOTS {
        s.probe_reply_out[s.probe_reply_count as usize] = s.reply_backlog[moved];
        s.probe_reply_count += 1;
        moved += 1;
    }
    if moved == 0 {
        return;
    }
    s.reply_backlog.copy_within(moved..n, 0);
    s.reply_backlog_len = (n - moved) as u8;
}

/// Queue a probe reply for apply (seam E8). Lossless: a reply that finds
/// the queue full (or replies already waiting ahead of it) waits in
/// `reply_backlog`, which the E7 admission keeps from overflowing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
pub(super) unsafe fn emit_read_probe_reply(
    s: &mut Raft,
    sys: &SyscallTable,
    correlation_id: u64,
    confirmed_commit: u64,
    confirmed: bool,
) {
    let reply = (correlation_id, confirmed_commit, confirmed as u8);
    if s.reply_backlog_len == 0 && (s.probe_reply_count as usize) < PROBE_QUEUE_SLOTS {
        s.probe_reply_out[s.probe_reply_count as usize] = reply;
        s.probe_reply_count += 1;
        return;
    }
    let n = s.reply_backlog_len as usize;
    if n < PROBE_REPLIES_OWED_MAX {
        s.reply_backlog[n] = reply;
        s.reply_backlog_len += 1;
    } else {
        // Unreachable while the E7 admission holds; logged rather than
        // assumed, so a broken invariant is visible.
        log_static(sys, b"[raft] probe reply overflow");
    }
}
