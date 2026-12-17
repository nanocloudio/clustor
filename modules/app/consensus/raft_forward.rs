//! Writes a follower relays to the leader, and the outcomes owed for them.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Drain forwarded proposals from their own inbox. Leader-only work —
/// the handlers refuse on a follower — bounded by one inbox depth per
/// step, matching what a follower relays per step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn process_forwards(s: &mut Raft, sys: &SyscallTable) {
    for _ in 0..inbox::INBOX_DEPTH {
        let Some((msg_type, plen)) = s.inbox_fwd.next(sys, &mut s.msg_buf) else {
            break;
        };
        if plen == 0 && msg_type == 0 {
            break;
        }
        s.rpc_total = s.rpc_total.wrapping_add(1);
        let Some(plen) = admit_epoch(s, sys, msg_type, plen) else {
            continue;
        };
        match msg_type {
            wire::MSG_PROPOSAL_FORWARD => handle_proposal_forward(s, sys, plen),
            wire::MSG_PROPOSAL_FORWARD_TAGGED => handle_proposal_forward_tagged(s, sys, plen),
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
/// Relay a follower's queued fire-and-forget client proposals (the
/// untagged channels, `in_proposals` and `in_proposals_partitioned`) to
/// the leader. Nothing here owes a response; response-owed writes go
/// through [`forward_tagged_proposals`], which answers every one.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
pub(super) unsafe fn forward_proposals_to_leader(s: &mut Raft, sys: &SyscallTable) {
    // Only the RPC output is required. The untagged input is optional
    // — a graph that routes every proposal through `partition_router`
    // never wires it — and gating the whole relay on it silently
    // forwarded NOTHING once the last untagged edge left the graphs.
    if s.out_rpc < 0 {
        return;
    }
    // A frozen or strict-fallback node must not launder writes past its
    // own gate by relaying them to a leader that would accept them.
    if s.frozen || s.strict_fallback {
        return;
    }
    // With no leader to send to they wait, as long as the engine lets
    // them (`drop_stalled_untagged`).
    let Some(target) = forward_target(s) else {
        return;
    };
    // One inbox depth per step ACROSS the two sources: the leader
    // drains that many per step per group, so a burst relayed faster
    // than that only fills its inbox and stalls the shared channel
    // behind it. What this does not relay this step stays queued
    // upstream, which is where the client's backpressure belongs.
    let mut budget = inbox::INBOX_DEPTH;

    // Direct, untagged proposals (`in_proposals`).
    while budget > 0 && s.in_proposals >= 0 {
        budget -= 1;
        if !wire_channels::writable(sys, s.out_rpc) {
            return;
        }
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
        else {
            break;
        };
        let plen = plen as usize;
        let body_off = match msg_type {
            wire::MSG_CLIENT_PROPOSAL => 0,
            wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
            _ => continue,
        };
        if plen <= body_off || refuse_engine_record(s, body_off, plen - body_off) {
            continue;
        }
        if rpc_send_on(
            sys,
            s.out_rpc,
            (s.partition_id, s.cluster_epoch),
            &mut s.rpc_refused,
            target,
            wire::MSG_PROPOSAL_FORWARD,
            &s.msg_buf[body_off..plen],
        ) {
            s.untagged_relayed = true;
        } else {
            s.forwards_dropped = s.forwards_dropped.saturating_add(1);
        }
    }

    // Proposals that arrived through `partition_router`
    // (`in_proposals_partitioned`), already demuxed to this slot. This is
    // the channel a partitioned node graph actually uses — it wires
    // `session_processor.proposals -> partition_router ->
    // consensus.proposals_partitioned` — so a relay that skipped it would
    // forward nothing at all in the configuration relaying exists for.
    if s.in_proposals_partitioned >= 0 {
        while budget > 0 {
            budget -= 1;
            if !wire_channels::writable(sys, s.out_rpc) {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_p.next(sys, &mut s.msg_buf) else {
                break;
            };
            if msg_type != wire::MSG_CLIENT_PROPOSAL
                || plen == 0
                || refuse_engine_record(s, 0, plen as usize)
            {
                continue;
            }
            if rpc_send_on(
                sys,
                s.out_rpc,
                (s.partition_id, s.cluster_epoch),
                &mut s.rpc_refused,
                target,
                wire::MSG_PROPOSAL_FORWARD,
                &s.msg_buf[..plen as usize],
            ) {
                s.untagged_relayed = true;
            } else {
                s.forwards_dropped = s.forwards_dropped.saturating_add(1);
            }
        }
    }
}

/// This follower's leader for the current term, if it knows one other
/// than itself.
pub(super) fn forward_target(s: &Raft) -> Option<u8> {
    if s.role == ROLE_FOLLOWER && s.leader_id >= 0 && s.leader_id as u8 != s.self_id {
        Some(s.leader_id as u8)
    } else {
        None
    }
}

/// The leader this node believes in, as a `MSG_PROPOSAL_REFUSED` hint.
pub(super) fn refusal_leader(s: &Raft) -> u8 {
    if s.leader_id < 0 {
        0xFF
    } else {
        s.leader_id as u8
    }
}

/// Window slot of a forward id.
pub(super) fn fwd_slot(fwd_id: u64) -> usize {
    (fwd_id as u32 as usize) % FWD_WINDOW
}

/// Forward response-owed proposals from a follower (or a candidate) to
/// the leader of its term, one window slot each. With no leader they
/// wait on their channel through an election and are refused
/// `NOT_LEADER` past `NO_LEADER_HOLD_MS` (or two election timeouts, if
/// longer); a frozen or
/// strict-fallback node refuses them `FALLBACK` rather than laundering
/// them past its own gate. A full window stops intake — backpressure,
/// never a refusal.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn forward_tagged_proposals(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.in_proposals_tagged < 0 && s.in_proposals_partitioned_tagged < 0 {
        return;
    }
    let target = forward_target(s);
    let refuse = if s.meta_refused != META_REFUSED_NONE {
        Some(wire::CLIENT_REJECT_NOT_LEADER)
    } else if s.frozen || s.strict_fallback {
        Some(wire::CLIENT_REJECT_FALLBACK)
    } else if s.wal_no_space && is_leader(s) {
        Some(wire::CLIENT_REJECT_NO_SPACE)
    } else if target.is_none() {
        if s.no_leader_since_ms == 0 {
            s.no_leader_since_ms = now.max(1);
        }
        let hold = NO_LEADER_HOLD_MS.max(2 * s.election_timeout_ms as u64);
        if now.saturating_sub(s.no_leader_since_ms) < hold {
            return;
        }
        Some(wire::CLIENT_REJECT_NOT_LEADER)
    } else {
        s.no_leader_since_ms = 0;
        None
    };
    if s.fwd_incarnation == 0 {
        let mut r = [0u8; 4];
        let ok = fluxor_rt::dev_csprng_fill(sys, r.as_mut_ptr(), r.len()) == 0;
        let drawn = if ok {
            u32::from_le_bytes(r)
        } else {
            // No CSPRNG: the clock and our id still separate this boot's
            // ids from the last one's in practice.
            (dev_micros(sys) as u32) ^ ((s.self_id as u32) << 24)
        };
        s.fwd_incarnation = drawn.max(1);
    }
    let mut budget = inbox::INBOX_DEPTH;
    while budget > 0 {
        budget -= 1;
        let seq = s.fwd_next_seq;
        let slot = (seq as usize) % FWD_WINDOW;
        if s.fwd_writes[slot].fwd_id != 0 {
            break;
        }
        if refuse.is_none() && !wire_channels::writable(sys, s.out_rpc) {
            break;
        }
        // Tagged first, then partitioned + tagged.
        let pulled = if s.in_proposals_tagged >= 0 {
            wire_channels::next_msg(sys, s.in_proposals_tagged, &mut s.msg_buf)
        } else {
            None
        };
        let pulled = match pulled {
            Some(v) => Some(v),
            None if s.in_proposals_partitioned_tagged >= 0 => {
                s.inbox_prop_pt.next(sys, &mut s.msg_buf)
            }
            None => None,
        };
        let Some((msg_type, plen)) = pulled else {
            break;
        };
        let plen = plen as usize;
        let key_off = match msg_type {
            wire::MSG_CLIENT_PROPOSAL => 0,
            wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
            _ => continue,
        };
        if plen < key_off + wire::TAGGED_PROPOSAL_HDR {
            continue;
        }
        let Some((correlation_id, rel_off)) =
            wire::decode_tagged_proposal(&s.msg_buf[key_off..plen])
        else {
            continue;
        };
        let body_off = key_off + rel_off;
        if plen <= body_off || correlation_id == 0 {
            continue;
        }
        s.fwd_next_seq = seq.wrapping_add(1).max(1);
        let fwd_id = ((s.fwd_incarnation as u64) << 32) | seq as u64;
        let mut f = ForwardedWrite {
            fwd_id,
            correlation_id,
            term: s.current_term,
            leader: target.unwrap_or(0),
            state: FW_OWED_REFUSE,
            status: wire::CLIENT_REJECT_NOT_LEADER,
            index: 0,
            entry_term: 0,
            deadline_ms: now + FWD_DEADLINE_MS,
            next_query_ms: now + FWD_QUERY_MS,
        };
        let body_len = plen - body_off;
        match (refuse, target) {
            // First, for it is final: the others say to try again.
            _ if refuse_engine_record(s, body_off, body_len) => {
                f.status = wire::CLIENT_REJECT_RESERVED;
            }
            (Some(status), _) => f.status = status,
            (None, _) if body_len > ENTRY_BODY_CAP => f.status = wire::CLIENT_REJECT_TOO_LARGE,
            (None, Some(leader)) => {
                let mut buf = [0u8; ENTRY_BODY_CAP + wire::FORWARD_TAGGED_HDR];
                wire::encode_forward_tagged_hdr(&mut buf, s.self_id, fwd_id, s.current_term);
                buf[wire::FORWARD_TAGGED_HDR..wire::FORWARD_TAGGED_HDR + body_len]
                    .copy_from_slice(&s.msg_buf[body_off..plen]);
                let total = wire::FORWARD_TAGGED_HDR + body_len;
                if rpc_send(
                    s,
                    sys,
                    leader,
                    wire::MSG_PROPOSAL_FORWARD_TAGGED,
                    &buf[..total],
                ) {
                    f.state = FW_WAIT;
                } else {
                    // Never left this node: not appended, retry is safe.
                    f.status = wire::CLIENT_REJECT_THROTTLED;
                }
            }
            (None, None) => {}
        }
        s.fwd_writes[slot] = f;
        if f.state != FW_WAIT {
            deliver_forward_outcome(s, sys, slot);
        }
    }
}

/// Refuse the tagged proposal in `frame`, left at the head of the shared
/// channel by a group that has stopped taking any. It was never appended
/// or forwarded, so it is safe to retry: `NOT_LEADER` with no leader known,
/// else `THROTTLED`; but `RESERVED`, as anywhere, for an entry only raft may
/// write. False when the refusal has no room, and the frame then stays. One that names no proposer to answer is dropped, as it is
/// wherever a tagged proposal is read.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn refuse_stalled(s: &mut Raft, sys: &SyscallTable, msg_type: u8, frame: &[u8]) -> bool {
    let key_off = if msg_type == wire::MSG_CLIENT_PROPOSAL_KEYED {
        wire::KEYED_PROPOSAL_HDR
    } else {
        0
    };
    let tagged = frame.get(key_off..).unwrap_or(&[]);
    let cid = wire::decode_tagged_proposal(tagged).map_or(0, |(cid, _)| cid);
    let reserved = tagged
        .get(wire::TAGGED_PROPOSAL_HDR..)
        .is_some_and(wire::is_engine_record);
    if cid != 0 && s.out_proposal_assigned >= 0 {
        let status = if reserved {
            wire::CLIENT_REJECT_RESERVED
        } else if s.leader_id < 0 {
            wire::CLIENT_REJECT_NOT_LEADER
        } else {
            wire::CLIENT_REJECT_THROTTLED
        };
        let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
        wire::encode_proposal_refused(&mut buf, cid, status, refusal_leader(s));
        let n = wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_REFUSED,
            &buf,
        );
        if n <= 0 {
            return false;
        }
    }
    let counted = if reserved {
        &mut s.proposals_reserved
    } else {
        &mut s.proposals_stalled
    };
    *counted = counted.saturating_add(1);
    true
}

/// Whether this replica takes untagged proposals: it appends them, relays
/// them, or (frozen, or in strict fallback) drops them by its own rule; or
/// it has taken a proposal since this was last asked. False is a group an
/// untagged proposal waits on.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub unsafe fn takes_untagged(s: &mut Raft, sys: &SyscallTable) -> bool {
    let relayed = core::mem::take(&mut s.untagged_relayed);
    let received = core::mem::replace(&mut s.untagged_seen, s.proposals_received);
    if relayed || received != s.proposals_received {
        return true;
    }
    if is_leader(s) {
        return s.frozen || s.strict_fallback || (intake_open(s) && !s.wal_no_space);
    }
    s.forward_proposals
        && !s.frozen
        && !s.strict_fallback
        && forward_target(s).is_some()
        && wire_channels::writable(sys, s.out_rpc)
}

/// Whether untagged proposals routed to this replica are waiting in it.
pub fn holds_untagged(s: &Raft) -> bool {
    !s.inbox_prop_p.is_empty()
}

/// Count one untagged proposal dropped because the group had stopped
/// taking any.
pub fn count_stalled_drop(s: &mut Raft) {
    s.proposals_dropped_stalled = s.proposals_dropped_stalled.saturating_add(1);
}

/// Drop and count the untagged proposals waiting in this replica.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub unsafe fn drop_held_untagged(s: &mut Raft, sys: &SyscallTable) {
    while !s.inbox_prop_p.is_empty() {
        s.inbox_prop_p.next(sys, &mut s.msg_buf);
        count_stalled_drop(s);
    }
}

/// Drop and count what waits on the untagged port no partition is named
/// on, up to an inbox's depth.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub unsafe fn drop_direct_untagged(s: &mut Raft, sys: &SyscallTable) {
    for _ in 0..inbox::INBOX_DEPTH {
        if wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf).is_none() {
            break;
        }
        count_stalled_drop(s);
    }
}

/// Drive every forwarded write toward its outcome: ask the leader it was
/// sent to about one still unanswered, refuse one whose deadline passed
/// as `OUTCOME_UNKNOWN`, and hand owed outcomes to the proposer.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn service_forwarded_writes(s: &mut Raft, sys: &SyscallTable, now: u64) {
    for i in 0..FWD_WINDOW {
        let f = s.fwd_writes[i];
        if f.fwd_id == 0 {
            continue;
        }
        if f.state == FW_WAIT {
            if now >= f.deadline_ms {
                s.fwd_writes[i].state = FW_OWED_REFUSE;
                s.fwd_writes[i].status = wire::CLIENT_REJECT_OUTCOME_UNKNOWN;
                s.fwd_writes_unknown = s.fwd_writes_unknown.saturating_add(1);
                log_static(sys, b"[raft] fwd write unknown");
            } else {
                if now >= f.next_query_ms {
                    let mut q = [0u8; wire::FORWARD_TAGGED_HDR];
                    wire::encode_forward_tagged_hdr(&mut q, s.self_id, f.fwd_id, f.term);
                    if rpc_send(s, sys, f.leader, wire::MSG_PROPOSAL_FORWARD_TAGGED, &q) {
                        s.fwd_writes[i].next_query_ms = now + FWD_QUERY_MS;
                    }
                }
                continue;
            }
        }
        deliver_forward_outcome(s, sys, i);
    }
}

/// Hand forwarded write `i`'s owed outcome to the proposer and free the
/// slot — or keep it owed when `proposal_assigned` has no room this step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn deliver_forward_outcome(s: &mut Raft, sys: &SyscallTable, i: usize) {
    let f = s.fwd_writes[i];
    let delivered = if s.out_proposal_assigned < 0 {
        true
    } else if f.state == FW_OWED_ASSIGN {
        let mut buf = [0u8; wire::PROPOSAL_ASSIGNED_LEN];
        wire::encode_proposal_assigned(
            &mut buf,
            f.correlation_id,
            s.partition_id,
            f.index,
            f.entry_term,
        );
        wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_ASSIGNED,
            &buf,
        ) > 0
    } else if f.state == FW_OWED_REFUSE {
        let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
        wire::encode_proposal_refused(&mut buf, f.correlation_id, f.status, refusal_leader(s));
        wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_REFUSED,
            &buf,
        ) > 0
    } else {
        false
    };
    if delivered {
        if f.state == FW_OWED_REFUSE {
            s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
        }
        s.fwd_writes[i] = ForwardedWrite::empty();
    }
}

/// Whether this node's forward record speaks for `term`: it leads it, or
/// led it since it booted.
pub(super) fn led_term(s: &Raft, term: Term) -> bool {
    term != 0 && ((is_leader(s) && term == s.current_term) || s.led_terms.contains(&term))
}

/// Record the answer given to `origin`'s forward `fwd_id`.
pub(super) fn record_forward(
    s: &mut Raft,
    origin: u8,
    fwd_id: u64,
    term: Term,
    index: Index,
    status: u8,
) {
    if (origin as usize) < MAX_NODES {
        s.fwd_seen[origin as usize][fwd_slot(fwd_id)] = FwdSeen {
            fwd_id,
            term,
            index,
            status,
        };
    }
}

/// Answer `origin`'s forward `fwd_id`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn answer_forward(
    s: &mut Raft,
    sys: &SyscallTable,
    origin: u8,
    fwd_id: u64,
    index: Index,
    term: Term,
    status: u8,
) {
    let mut buf = [0u8; wire::FORWARD_ANSWER_LEN];
    wire::encode_forward_answer(&mut buf, fwd_id, s.partition_id, index, term, status);
    // Best effort: a lost answer is recovered by the origin's query.
    let _ = rpc_send(s, sys, origin, wire::MSG_PROPOSAL_ASSIGNED_REMOTE, &buf);
}

/// A follower's forwarded write, or its status query (empty body). A
/// forward is appended only by the leader of the term it names, at most
/// once; every forward and query gets an answer from the record
/// (appended at `(index, term)`, refused, or — for a term this node does
/// not speak for — unknown), and a query about a forward this node
/// never saw tombstones it, so a late copy can never append.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
pub(super) unsafe fn handle_proposal_forward_tagged(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let plen = plen as usize;
    let Some((origin, fwd_id, term)) = wire::decode_forward_tagged_hdr(&s.msg_buf[..plen]) else {
        return;
    };
    // Our own id would make the answer loop back here; a forward can only
    // come from another replica.
    if fwd_id == 0 || origin as usize >= MAX_NODES || origin == s.self_id {
        return;
    }
    let body_len = plen - wire::FORWARD_TAGGED_HDR;
    let seen = s.fwd_seen[origin as usize][fwd_slot(fwd_id)];
    if seen.fwd_id == fwd_id {
        answer_forward(s, sys, origin, fwd_id, seen.index, seen.term, seen.status);
        return;
    }
    // Held for the WAL to take: answered once it has.
    if holding(s) && s.held_cid == fwd_id && s.held_origin == origin {
        return;
    }
    if body_len == 0 {
        // A query. The slot holding a later forward of the same boot means
        // ours was answered and its record overwritten: say nothing new.
        let superseded = seen.fwd_id >> 32 == fwd_id >> 32 && seen.fwd_id > fwd_id;
        if superseded || !led_term(s, term) {
            answer_forward(s, sys, origin, fwd_id, 0, term, wire::FWD_STATUS_UNKNOWN);
            return;
        }
        record_forward(s, origin, fwd_id, term, 0, wire::CLIENT_REJECT_NOT_LEADER);
        s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
        answer_forward(
            s,
            sys,
            origin,
            fwd_id,
            0,
            term,
            wire::CLIENT_REJECT_NOT_LEADER,
        );
        return;
    }
    let status = if !is_leader(s) || term != s.current_term {
        wire::CLIENT_REJECT_NOT_LEADER
    } else if s.frozen || s.strict_fallback {
        wire::CLIENT_REJECT_FALLBACK
    } else if s.wal_no_space {
        wire::CLIENT_REJECT_NO_SPACE
    } else if s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT {
        wire::CLIENT_REJECT_THROTTLED
    } else {
        match append_proposal(s, sys, wire::FORWARD_TAGGED_HDR, body_len, fwd_id, origin) {
            // `write_held` answers it, once the WAL has it.
            Ok(()) => return,
            Err(status) => status,
        }
    };
    record_forward(s, origin, fwd_id, term, 0, status);
    s.fwd_writes_refused = s.fwd_writes_refused.saturating_add(1);
    answer_forward(s, sys, origin, fwd_id, 0, term, status);
}

/// The leader's answer to one of our forwards (or a query about one):
/// an appended write is re-emitted to the proposer as the assignment it
/// would have had on the leader; a refusal is passed on as
/// `MSG_PROPOSAL_REFUSED`; "unknown" keeps it waiting.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
pub(super) unsafe fn handle_proposal_assigned_remote(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let Some((fwd_id, _partition, index, term, status)) =
        wire::decode_forward_answer(&s.msg_buf[..plen as usize])
    else {
        return;
    };
    let i = fwd_slot(fwd_id);
    let f = s.fwd_writes[i];
    if fwd_id == 0 || f.fwd_id != fwd_id || f.state != FW_WAIT {
        return;
    }
    match status {
        wire::FWD_STATUS_UNKNOWN => return,
        wire::FWD_STATUS_ACCEPTED => {
            s.fwd_writes[i].state = FW_OWED_ASSIGN;
            s.fwd_writes[i].index = index;
            s.fwd_writes[i].entry_term = term;
        }
        refused => {
            s.fwd_writes[i].state = FW_OWED_REFUSE;
            s.fwd_writes[i].status = refused;
        }
    }
    deliver_forward_outcome(s, sys, i);
}

/// Accept a proposal relayed by a follower.
///
/// Ignored unless this node is the leader: a stale forward arriving after
/// leadership moved must not be appended by a follower, and dropping it
/// is correct — the sender re-forwards to whoever it now believes leads.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
pub(super) unsafe fn handle_proposal_forward(s: &mut Raft, sys: &SyscallTable, plen: u16) {
    let plen = plen as usize;
    if plen == 0 {
        return;
    }
    // Same gates the local drain honours (a relayed proposal is an
    // ordinary client write once it lands), plus leadership: one relayed
    // to a node that has since stepped down has nowhere to go.
    let taken = is_leader(s)
        && !s.frozen
        && !s.strict_fallback
        && s.last_log_index.saturating_sub(s.commit_index) < MAX_UNCOMMITTED_INFLIGHT
        && append_proposal(s, sys, 0, plen, 0, ORIGIN_LOCAL).is_ok();
    if !taken {
        s.forwards_dropped = s.forwards_dropped.saturating_add(1);
    }
}
