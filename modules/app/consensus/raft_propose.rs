//! A leader's intake: proposals batched into log entries, and the one answer
//! each tagged proposal is owed.

use super::*;

/// The proposal drain on a frozen or strict-fallback leader. Nothing
/// owed an answer goes unanswered:
///
/// - Tagged writes are refused `FALLBACK` through the forward ledger,
///   exactly as a follower in the same state refuses them
///   (`forward_tagged_proposals`).
/// - Replicated admin envelopes that recover the node are appended
///   (subject to the durability backpressure gates); the rest are
///   refused `ADMIN_STATUS_FALLBACK` on `admin_applied`.
/// - Untagged writes have no answer channel; they are dropped and
///   counted, admin-driven (`proposals_dropped_frozen`) apart from
///   CP-driven (`proposals_dropped_strict`).
///
/// Partitioned frames come from this slot's demuxed inboxes, never the
/// shared channel, which carries sibling slots' frames too.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn drain_proposals_gated(s: &mut Raft, sys: &SyscallTable, now: u64) {
    forward_tagged_proposals(s, sys, now);
    for partitioned in [false, true] {
        for _ in 0..16 {
            // A refusal is announced on `admin_applied` one at a time;
            // with one still unannounced, leave the rest queued.
            if !flush_admin_applied(s, sys) {
                return;
            }
            let pulled = if partitioned {
                if s.in_proposals_partitioned < 0 {
                    None
                } else {
                    s.inbox_prop_p.next(sys, &mut s.msg_buf)
                }
            } else if s.in_proposals < 0 {
                None
            } else {
                wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
            };
            let Some((msg_type, plen)) = pulled else {
                break;
            };
            let pl = plen as usize;
            // Admin envelopes arrive untagged on the direct channel only.
            if !partitioned
                && msg_type == wire::MSG_CLIENT_PROPOSAL
                && pl >= 8 + 5
                && wire::has_admin_magic(&s.msg_buf[..pl])
            {
                let command_id =
                    u32::from_le_bytes([s.msg_buf[8], s.msg_buf[9], s.msg_buf[10], s.msg_buf[11]]);
                let op_code = s.msg_buf[12];
                if !admin_envelope_exempt(op_code, s.strict_fallback) {
                    emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_FALLBACK);
                    continue;
                }
                if refuse_second_freeze(s, sys, pl) {
                    continue;
                }
                let fences = wire::decode_freeze(&s.msg_buf[..pl]).is_some();
                if !s.flush_deferred
                    && s.last_log_index.saturating_sub(s.commit_index) < MAX_UNCOMMITTED_INFLIGHT
                    && append_to_batch(s, sys, 0, pl, 0, ORIGIN_LOCAL, now)
                {
                    if fences {
                        s.config_fence = queued_at(s);
                    }
                    continue;
                }
            }
            if s.frozen {
                s.proposals_dropped_frozen = s.proposals_dropped_frozen.saturating_add(1);
            } else {
                s.proposals_dropped_strict = s.proposals_dropped_strict.saturating_add(1);
            }
        }
    }
}

/// Refuse the `FREEZE` or `THAW` in `msg_buf[..len]` while another change
/// to the configuration is in the log uncommitted, as membership changes
/// are refused: the WAL remembers the configurations of only so many
/// uncommitted entries (`wire::CfgTrack`). True when it was refused; the
/// operator sends it again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn refuse_second_freeze(s: &mut Raft, sys: &SyscallTable, len: usize) -> bool {
    let open = s.config_fence > s.commit_index || membership(s).forced();
    if !open || wire::decode_freeze(&s.msg_buf[..len]).is_none() {
        return false;
    }
    let id = u32::from_le_bytes([s.msg_buf[8], s.msg_buf[9], s.msg_buf[10], s.msg_buf[11]]);
    emit_admin_applied(s, sys, id, wire::ADMIN_STATUS_REJECTED);
    true
}

pub(super) unsafe fn drain_proposals(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.frozen || s.strict_fallback {
        drain_proposals_gated(s, sys, now);
        return;
    }
    // Out of disk: tagged writes are answered NO_SPACE; untagged ones,
    // which cannot be answered, stay on their channels (backpressure).
    if s.wal_no_space {
        forward_tagged_proposals(s, sys, now);
        return;
    }

    // Legacy / untagged proposals (in[1]). The whole payload is the body;
    // the correlation slot stays zero so flush_proposal_batch emits no
    // MSG_PROPOSAL_ASSIGNED for these.
    //
    // MSG_CLIENT_PROPOSAL_KEYED is accepted here too, and its 4-byte
    // shard prefix is discarded. A keyed proposal is normally consumed
    // by `partition_router`, which strips the prefix and rewrites the
    // type — but plenty of graphs wire a proposer straight to
    // `consensus` (no router, one partition), and some wire the untagged
    // path through a router while the tagged path goes direct.
    // Tolerating the prefix here lets a proposer emit keyed proposals
    // unconditionally, without a config flag that has to agree with the
    // graph's shape and silently drops proposals when it doesn't.
    //
    // This is not consensus routing on the shard: the value is read past
    // and never used. Placement remains `partition_router`'s alone. The
    // strip happens before batching, so the body reaching the WAL is
    // byte-identical either way — the same discipline as the tagged
    // correlation prefix below.
    if s.in_proposals >= 0 {
        for _ in 0..16 {
            // Stop pulling proposals the moment either durability-backpressure
            // gate closes: a deferred WAL flush, or the
            // uncommitted-inflight window reaching its cap. Checking inside the
            // loop (not just once per step) bounds the per-step append burst —
            // without it a single drain pass can append dozens of entries past
            // the cap before the next check, overrunning the observer fanout /
            // apply buffer and re-triggering the cliff.
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            // A refused `FREEZE` is announced on `admin_applied`, one
            // refusal at a time.
            if !flush_admin_applied(s, sys) {
                break;
            }
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf)
            else {
                break;
            };
            let plen = plen as usize;
            let body_off = match msg_type {
                wire::MSG_CLIENT_PROPOSAL => 0,
                wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
                _ => continue,
            };
            if plen <= body_off {
                continue;
            }

            if refuse_second_freeze(s, sys, plen) {
                continue;
            }
            let fences = wire::decode_freeze(&s.msg_buf[body_off..plen]).is_some();
            if !append_to_batch(s, sys, body_off, plen - body_off, 0, ORIGIN_LOCAL, now) {
                break;
            }
            if fences {
                s.config_fence = queued_at(s);
            }
        }
    }

    // Tagged proposals (in[4]). Strip the 8-byte correlation_id prefix and
    // store it in the parallel array so the batch flush can emit one
    // MSG_PROPOSAL_ASSIGNED per tagged proposal.
    if s.in_proposals_tagged >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) =
                wire_channels::next_msg(sys, s.in_proposals_tagged, &mut s.msg_buf)
            else {
                break;
            };
            // As on the untagged path, a keyed proposal's shard prefix
            // is discarded here so a proposer need not know whether its
            // output reaches a router.
            let plen = plen as usize;
            let key_off = match msg_type {
                wire::MSG_CLIENT_PROPOSAL => 0,
                wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
                _ => continue,
            };
            if plen < key_off + wire::TAGGED_PROPOSAL_HDR {
                continue;
            }

            let (correlation_id, rel_off) =
                match wire::decode_tagged_proposal(&s.msg_buf[key_off..plen]) {
                    Some(v) => v,
                    None => continue,
                };
            let body_off = key_off + rel_off;
            // correlation_id == 0 is reserved as "untagged"; if a producer
            // sends zero we still batch the body so the proposal isn't
            // lost, but no MSG_PROPOSAL_ASSIGNED will be emitted — same as
            // the legacy path.
            let body_len = plen - body_off;
            if !append_to_batch(
                s,
                sys,
                body_off,
                body_len,
                correlation_id,
                ORIGIN_LOCAL,
                now,
            ) {
                // Taken off the channel but not batched: answered, so a
                // tagged proposal consensus has read is never unanswered.
                refuse_taken(s, sys, correlation_id, body_len);
                break;
            }
        }
    }

    // Partitioned proposals (in[5]). 5-byte partitioned envelope from
    // the partition-routing path; payload is the bare proposal body. The
    // partition_id is asserted to match this instance's configured
    // slot — a mismatch means the graph wired the wrong output to
    // this raft.
    if s.in_proposals_partitioned >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_p.next(sys, &mut s.msg_buf) else {
                break;
            };
            if msg_type != wire::MSG_CLIENT_PROPOSAL || plen == 0 {
                continue;
            }
            if !append_to_batch(s, sys, 0, plen as usize, 0, ORIGIN_LOCAL, now) {
                break;
            }
        }
    }

    // Partitioned + tagged proposals (in[6]). 5-byte partitioned
    // envelope; payload is `[correlation_id:u64 LE][body]`. Same
    // misroute-rejection semantics as in[5].
    if s.in_proposals_partitioned_tagged >= 0 {
        for _ in 0..16 {
            if s.flush_deferred
                || s.last_log_index.saturating_sub(s.commit_index) >= MAX_UNCOMMITTED_INFLIGHT
            {
                return;
            }
            let Some((msg_type, plen)) = s.inbox_prop_pt.next(sys, &mut s.msg_buf) else {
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

            let (correlation_id, rel_off) =
                match wire::decode_tagged_proposal(&s.msg_buf[key_off..plen]) {
                    Some(v) => v,
                    None => continue,
                };
            let body_off = key_off + rel_off;
            let body_len = plen - body_off;
            if !append_to_batch(
                s,
                sys,
                body_off,
                body_len,
                correlation_id,
                ORIGIN_LOCAL,
                now,
            ) {
                // Taken off the channel but not batched: answered, so a
                // tagged proposal consensus has read is never unanswered.
                refuse_taken(s, sys, correlation_id, body_len);
                break;
            }
        }
    }
}

/// Copy `&s.msg_buf[off..off+len]` into the proposal batch and record the
/// correlation_id in the parallel array. Flushes immediately once the
/// batch reaches `proposal_batch_max`, so the operator-configured cap
/// holds inside a single drain pass: two proposals drained back-to-back
/// past the cap would otherwise share a WAL index and collide in the
/// per-proposal `correlation_id → wal_index` mapping apply hands to the
/// codec. The time-based flush stays with `step_leader`'s `should_flush`.
///
/// An entry of the substrate's own (`wire::is_substrate_entry`) is
/// recognised by how it starts, so it goes into the log by itself: the
/// batch before it is flushed, and so is it.
///
/// Returns false only when the batch buffer is byte-full or the hard
/// `MAX_BATCH_PROPOSALS` slot cap is reached — callers stop draining and
/// let the next tick try again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn append_to_batch(
    s: &mut Raft,
    sys: &SyscallTable,
    off: usize,
    len: usize,
    correlation_id: u64,
    origin: u8,
    now: u64,
) -> bool {
    if len == 0 {
        return true;
    }
    let alone = wire::is_substrate_entry(&s.msg_buf[off..off + len]);
    if alone && s.proposal_batch_count > 0 {
        if !s.flush_deferred {
            flush_proposal_batch(s, sys);
        }
        if s.proposal_batch_count > 0 {
            return false;
        }
    }
    let mut space = PROPOSAL_BATCH_CAP - s.proposal_batch_len as usize;
    if len > space && len <= PROPOSAL_BATCH_CAP && s.proposal_batch_count > 0 && !s.flush_deferred {
        // The batch has no room left for this body: flush it, so the body
        // starts the next entry rather than being dropped after its frame
        // was read (`proposal_batch_max` > 1 batches by count, not bytes).
        flush_proposal_batch(s, sys);
        space = PROPOSAL_BATCH_CAP - s.proposal_batch_len as usize;
    }
    if len > space || answers_owed(s) {
        return false;
    }
    let count = s.proposal_batch_count as usize;
    if count >= MAX_BATCH_PROPOSALS {
        return false;
    }

    let start = s.proposal_batch_len as usize;
    s.proposal_batch[start..start + len].copy_from_slice(&s.msg_buf[off..off + len]);
    s.proposal_batch_len += len as u16;
    s.correlation_ids[count] = correlation_id;
    // Must be recorded HERE, not by the caller after the call: the
    // count-based flush at the end of this function can emit the
    // assignment before control ever returns (`proposal_batch_max`
    // defaults to 1, so every proposal flushes inline).
    s.correlation_origin[count] = origin;
    s.proposal_batch_count += 1;
    s.proposals_received += 1;
    // Acceptance signal — single choke point for all four proposal
    // ingress paths (untagged/tagged/partitioned/partitioned+tagged)
    // in `drain_proposals`. Fires once the proposal is genuinely
    // batched, not merely received off the channel. Debug level: this
    // is a per-proposal hot-path syscall (and a per-message UDP frame
    // on the bare-metal rig) — at info it throttles the very intake
    // path it instruments once rates pass a few hundred per second.
    dev_log(sys, 4, b"[raft] prop".as_ptr(), 11);

    if s.proposal_batch_count == 1 {
        s.proposal_batch_start_ms = now;
    }

    // Honour the count-based flush cap inside the drain pass.
    // `proposal_batch_max == 1` (the default; see the param table) makes
    // every proposal its own log index. Higher caps still batch up to
    // that limit, then flush so the next append starts a fresh entry.
    if alone || s.proposal_batch_count >= s.proposal_batch_max {
        flush_proposal_batch(s, sys);
    }
    true
}

/// Append the freshly-elected leader's current-term no-op entry
/// (§5.4.2): a 16-byte term/index prologue with an empty body. Follows
/// `flush_proposal_batch`'s fail-closed WAL ordering — the log advance
/// happens only after the WAL accepts the entry — and ships the same
/// AE/observer fanout, so followers receive it like any other entry. On
/// success, latches the (term, first-index-of-term) fence for commit.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn append_noop(s: &mut Raft, sys: &SyscallTable) {
    let prev_log_index = s.last_log_index;
    let prev_log_term = if prev_log_index == 0 {
        0
    } else {
        s.last_log_term
    };
    let new_index = s.last_log_index + 1;

    let mut wal_buf = [0u8; 16];
    wire::encode_term_index(&mut wal_buf, s.current_term, new_index);
    let written = if deliver_quorum_config(s, sys) {
        wire_channels::channel_write_partitioned(
            sys,
            s.out_log,
            s.partition_id,
            wire::MSG_WAL_ENTRY,
            &wal_buf,
        )
    } else {
        0
    };
    if written <= 0 {
        return; // WAL busy — `noop_pending` stays set, retry next tick
    }

    s.last_log_index = new_index;
    s.last_log_term = s.current_term;
    record_tail_term(s, new_index, s.current_term);

    // Observer fanout (E5) — drop-on-full, as flush_proposal_batch.
    let _ = s.outbox_bodies.push(wire::MSG_WAL_ENTRY, &wal_buf);

    // Replicator fanout (E1): empty-body AE at the new tip.
    {
        let mut ae_buf = [0u8; wire::AE_HDR_LEN];
        let total = wire::encode_append_entries(
            &mut ae_buf,
            &wire::AppendEntriesHdr {
                term: s.current_term,
                leader_id: s.self_id,
                prev_log_index,
                prev_log_term,
                leader_commit: s.commit_index,
                entry_term: s.current_term,
                entry_index: new_index,
            },
            &[],
        );
        if total > 0 {
            let _ = s.outbox_ae.push(wire::MSG_APPEND_ENTRIES, &ae_buf[..total]);
        }
    }

    s.entries_appended += 1;
    s.commit_fence_out = Some((s.current_term, new_index));
    s.term_first_index = new_index;
    s.noop_pending = false;
    dev_log(sys, 3, b"[raft] noop".as_ptr(), 11);
}

/// Flush the coalesced proposal batch as one WAL entry, then fan it out
/// to the replicator (E1) and apply's observer ring (E5).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub(super) unsafe fn flush_proposal_batch(s: &mut Raft, sys: &SyscallTable) {
    if s.proposal_batch_count == 0 {
        return;
    }

    // ── Durability backpressure: fail closed ────────────────────────
    // `last_log_index` must never advance past what the WAL accepts, so the
    // frame for the NEXT index is written FIRST and the index advance is
    // gated on that write. `channel_write_msg` is a single atomic frame
    // write (`wire_channels::write_framed`), so `<= 0` means the channel is
    // full and NOTHING was written — hold the batch and retry next tick.
    // `step_leader` suspends intake while `flush_deferred` is set, so the
    // proposals that would have filled this batch stay queued upstream
    // (proposer backpressure) rather than being dropped.
    let prev_log_index = s.last_log_index;
    let prev_log_term = if prev_log_index == 0 {
        0
    } else {
        s.last_log_term
    };
    let new_index = s.last_log_index + 1;
    let batch_len = s.proposal_batch_len as usize;

    let mut wal_buf = [0u8; PROPOSAL_BATCH_CAP + 16];
    wire::encode_term_index(&mut wal_buf, s.current_term, new_index);
    wal_buf[16..16 + batch_len].copy_from_slice(&s.proposal_batch[..batch_len]);

    let written = if deliver_quorum_config(s, sys) {
        wire_channels::channel_write_partitioned(
            sys,
            s.out_log,
            s.partition_id,
            wire::MSG_WAL_ENTRY,
            &wal_buf[..16 + batch_len],
        )
    } else {
        0
    };
    if written <= 0 {
        if !s.flush_deferred {
            s.flush_deferred = true;
            s.flushes_deferred = s.flushes_deferred.saturating_add(1);
            dev_log(sys, 3, b"[raft] wal full".as_ptr(), 15);
        }
        return;
    }
    s.flush_deferred = false;

    // The WAL write landed — commit the log advance.
    s.last_log_index = new_index;
    s.last_log_term = s.current_term;
    record_tail_term(s, new_index, s.current_term);

    // Stamp the append time for this index so commit-advance can fold its
    // age into clustor.raft.commit_latency_ms.
    let ts_slot = (s.last_log_index as usize) % COMMIT_TS_RING;
    s.commit_ts_index[ts_slot] = s.last_log_index;
    s.commit_ts_us[ts_slot] = dev_micros(sys);

    // Fan out the same entry to observers (E5 seam).
    // Same 16-byte header + body; the apply component buffers them keyed
    // by index and emits per-entry committed messages once the commit
    // horizon advances.
    {
        // Fanout: drop silently if observer ring is full — the consumer
        // is non-load-bearing for consensus, so a stuck observer must
        // never block the WAL hot path. Observer consumers MUST cope with
        // gaps and recover via the per-entry sequence numbers.
        let _ = s
            .outbox_bodies
            .push(wire::MSG_WAL_ENTRY, &wal_buf[..16 + batch_len]);
    }

    // Send to replicator (E1 seam) using the extended envelope with
    // prev_log_{index,term} so followers can verify log matching. The "prev"
    // for this entry is the index we held BEFORE this flush —
    // `last_log_index - 1` and the term we knew for that index. The leader
    // has just bumped `last_log_*`, so we recover them by subtracting the
    // increment.
    {
        let mut ae_buf = [0u8; PROPOSAL_BATCH_CAP + wire::AE_HDR_LEN];
        let total = wire::encode_append_entries(
            &mut ae_buf,
            &wire::AppendEntriesHdr {
                term: s.current_term,
                leader_id: s.self_id,
                prev_log_index,
                prev_log_term,
                leader_commit: s.commit_index,
                entry_term: s.current_term,
                entry_index: new_index,
            },
            &s.proposal_batch[..batch_len],
        );

        // Fire and forget: a full ring drops the frame whole — the
        // heartbeat / catch-up read-back paths re-cover a dropped AE.
        if total > 0 {
            let _ = s.outbox_ae.push(wire::MSG_APPEND_ENTRIES, &ae_buf[..total]);
        }
    }

    s.entries_appended += 1;
    // Metadata is deliberately NOT persisted here. Raft's durable state is
    // `currentTerm`/`votedFor` (persisted at the election/vote sites) plus
    // the log itself, which is the WAL; `last_log_index`/`last_log_term` are
    // derived from the log and reconstructed on recovery. A per-append
    // persist would also cost a synchronous FS round-trip inside the append
    // hot path, well past raft's step guard.
    // All proposals in this batch share the same wal_index. Emit one
    // MSG_PROPOSAL_ASSIGNED per tagged proposal so the proposer can bind
    // its correlation_id to the durable log index.
    emit_proposal_assignments(s, sys);

    // Reset batch
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn emit_proposal_assignments(s: &mut Raft, sys: &SyscallTable) {
    let count = s.proposal_batch_count as usize;
    if count == 0 {
        return;
    }
    // The batch's ids become owed answers, sent now as far as the ports
    // take them and the rest on later steps: a full `proposal_assigned`
    // delays an assignment, it never loses one.
    s.owed_kind = OWED_ASSIGNED;
    s.owed_from = 0;
    s.owed_count = count as u16;
    s.owed_index = s.last_log_index;
    s.owed_term = s.current_term;
    // A relayed proposal's answer is recorded now, not when it is sent:
    // its origin's status query must find it even while a local answer
    // ahead of it waits for room.
    for i in 0..count {
        let origin = s.correlation_origin[i];
        let cid = s.correlation_ids[i];
        if cid != 0 && origin != ORIGIN_LOCAL && origin != s.self_id {
            record_forward(
                s,
                origin,
                cid,
                s.owed_term,
                s.owed_index,
                wire::FWD_STATUS_ACCEPTED,
            );
        }
    }
    drain_owed_answers(s, sys);
}

/// A role change discarded the batch's first `count` proposals before
/// they were appended: each tagged one is owed `NOT_LEADER`. A relayed one
/// is left to its origin, which asks the leader of the term it forwarded
/// to and is told (refused, or `OUTCOME_UNKNOWN` past its deadline).
pub(super) fn owe_discarded_batch(s: &mut Raft, count: usize) {
    if s.owed_count != 0 {
        // Already owed: intake held, so the batch is empty and the arrays
        // are the owed answers'. Leave them.
        return;
    }
    for i in 0..MAX_BATCH_PROPOSALS {
        let origin = s.correlation_origin[i];
        if i >= count || (origin != ORIGIN_LOCAL && origin != s.self_id) {
            s.correlation_ids[i] = 0;
            s.correlation_origin[i] = ORIGIN_LOCAL;
        }
    }
    if s.correlation_ids[..count].iter().any(|&c| c != 0) {
        s.owed_kind = OWED_REFUSED;
        s.owed_from = 0;
        s.owed_count = count as u16;
    }
}

/// Answer a tagged proposal read off its channel that `append_to_batch`
/// could not take: `TOO_LARGE` past the batch's capacity, else
/// `THROTTLED` (the flush it forced was deferred, or left answers owed).
/// Never appended either way. Counted when even the answer finds no room.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn refuse_taken(s: &mut Raft, sys: &SyscallTable, cid: u64, len: usize) {
    if cid == 0 || s.out_proposal_assigned < 0 {
        return;
    }
    let status = if len > PROPOSAL_BATCH_CAP {
        wire::CLIENT_REJECT_TOO_LARGE
    } else {
        wire::CLIENT_REJECT_THROTTLED
    };
    let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
    let leader = if s.leader_id < 0 {
        0xFF
    } else {
        s.leader_id as u8
    };
    wire::encode_proposal_refused(&mut buf, cid, status, leader);
    if !wire_channels::writable(sys, s.out_proposal_assigned)
        || wire_channels::channel_write_msg(
            sys,
            s.out_proposal_assigned,
            wire::MSG_PROPOSAL_REFUSED,
            &buf,
        ) <= 0
    {
        s.proposals_unanswered = s.proposals_unanswered.saturating_add(1);
    }
}

/// Whether answers are owed (`drain_owed_answers`): proposal intake holds
/// until they are sent, since they occupy the batch's id arrays.
pub(super) fn answers_owed(s: &Raft) -> bool {
    s.owed_count != 0
}

/// Send the owed answers, in order, as far as the ports take them.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn drain_owed_answers(s: &mut Raft, sys: &SyscallTable) {
    let pid = s.partition_id;
    while s.owed_from < s.owed_count {
        let i = s.owed_from as usize;
        let cid = s.correlation_ids[i];
        let origin = s.correlation_origin[i];
        if cid != 0 {
            if origin != ORIGIN_LOCAL && origin != s.self_id {
                // Relayed proposal: the waiting inflight slot lives on the
                // ORIGIN's ring, so the assignment goes back over the peer
                // path (recorded when it was owed; best effort, a lost
                // answer is recovered by the origin's query). Only an
                // assignment is ever owed to a relay (`owe_discarded_batch`).
                answer_forward(
                    s,
                    sys,
                    origin,
                    cid,
                    s.owed_index,
                    s.owed_term,
                    wire::FWD_STATUS_ACCEPTED,
                );
            } else if s.out_proposal_assigned >= 0 {
                if !wire_channels::writable(sys, s.out_proposal_assigned) {
                    return;
                }
                if s.owed_kind == OWED_REFUSED {
                    let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
                    let leader = if s.leader_id < 0 {
                        0xFF
                    } else {
                        s.leader_id as u8
                    };
                    wire::encode_proposal_refused(
                        &mut buf,
                        cid,
                        wire::CLIENT_REJECT_NOT_LEADER,
                        leader,
                    );
                    if wire_channels::channel_write_msg(
                        sys,
                        s.out_proposal_assigned,
                        wire::MSG_PROPOSAL_REFUSED,
                        &buf,
                    ) <= 0
                    {
                        return;
                    }
                    s.batch_refusals_sent = s.batch_refusals_sent.saturating_add(1);
                } else {
                    let mut buf = [0u8; wire::PROPOSAL_ASSIGNED_LEN];
                    wire::encode_proposal_assigned(&mut buf, cid, pid, s.owed_index, s.owed_term);
                    if wire_channels::channel_write_msg(
                        sys,
                        s.out_proposal_assigned,
                        wire::MSG_PROPOSAL_ASSIGNED,
                        &buf,
                    ) <= 0
                    {
                        return;
                    }
                }
            }
        }
        s.correlation_ids[i] = 0;
        s.correlation_origin[i] = ORIGIN_LOCAL;
        s.owed_from += 1;
    }
    s.owed_kind = OWED_NONE;
    s.owed_from = 0;
    s.owed_count = 0;
}
