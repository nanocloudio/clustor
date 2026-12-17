//! A leader's intake: each proposal a log entry of its own, and the one answer
//! each tagged proposal is owed.

use super::*;

/// The proposal drain on a frozen or strict-fallback leader. Tagged writes
/// are refused `FALLBACK` through the forward ledger, exactly as a follower
/// in the same state refuses them (`forward_tagged_proposals`). Untagged
/// ones have no answer channel: they are dropped and counted, those a freeze
/// cost (`proposals_dropped_frozen`) apart from those the control plane's
/// state did (`proposals_dropped_strict`).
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
            if pulled.is_none() {
                break;
            }
            if s.frozen {
                s.proposals_dropped_frozen = s.proposals_dropped_frozen.saturating_add(1);
            } else {
                s.proposals_dropped_strict = s.proposals_dropped_strict.saturating_add(1);
            }
        }
    }
}

/// Whether a leader takes proposals into its log now. While it does not
/// they stay queued in their input channels and the upstream proposer
/// (throttle / injector) feels the wait: a plateau at commit throughput,
/// not a cliff. It takes none while:
///
/// - an entry is held because the WAL has not taken it (`holding`): the next
///   one has no index until it does;
/// - a leadership transfer is under way: the target must hold the whole
///   log, and an entry it lacks would lose it the election;
/// - an answer is owed to a tagged proposer (`answer_owed`): there is room
///   for one;
/// - boot-time recovery is unresolved (`awaiting_replay`): until the WAL
///   hands over its exact on-disk high-water an append would land at a stale
///   persisted hint and collide with the replayed index space;
/// - a truncation is unacknowledged (`truncate_pending`): the tip is still
///   the one before it, and the WAL is about to shorten the segment under a
///   new entry;
/// - the log is `MAX_UNCOMMITTED_INFLIGHT` ahead of the quorum-durable
///   `commit_index`: further, and raft outruns what commits, overflowing the
///   observer fanout and apply's buffer.
pub(super) fn intake_open(s: &Raft) -> bool {
    !holding(s)
        && s.pending_transfer_to == NO_TRANSFER
        && !answer_owed(s)
        && !s.awaiting_replay
        && !s.truncate_pending
        && s.last_log_index.saturating_sub(s.commit_index) < MAX_UNCOMMITTED_INFLIGHT
}

/// Append what waits on the four proposal ports, as far as intake stays
/// open: it is asked before each read, so a step never appends past
/// `MAX_UNCOMMITTED_INFLIGHT`, nor takes a proposal it cannot hold.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` that leads, and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn drain_proposals(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.frozen || s.strict_fallback {
        drain_proposals_gated(s, sys, now);
        return;
    }
    // Out of disk: tagged writes are answered NO_SPACE; untagged ones,
    // which cannot be answered, stay on their channels until the engine
    // calls it a stall and drops them (`drop_stalled_untagged`).
    if s.wal_no_space {
        forward_tagged_proposals(s, sys, now);
        return;
    }
    // `proposals`, `proposals_tagged`, then this slot's share of
    // `proposals_partitioned` and `proposals_partitioned_tagged`.
    for port in 0..4u8 {
        let (chan, tagged) = match port {
            0 => (s.in_proposals, false),
            1 => (s.in_proposals_tagged, true),
            2 => (s.in_proposals_partitioned, false),
            _ => (s.in_proposals_partitioned_tagged, true),
        };
        if chan < 0 {
            continue;
        }
        for _ in 0..16 {
            if !intake_open(s) {
                return;
            }
            let pulled = match port {
                0 | 1 => wire_channels::next_msg(sys, chan, &mut s.msg_buf),
                2 => s.inbox_prop_p.next(sys, &mut s.msg_buf),
                _ => s.inbox_prop_pt.next(sys, &mut s.msg_buf),
            };
            let Some((msg_type, plen)) = pulled else {
                break;
            };
            take_proposal(s, sys, msg_type, plen as usize, tagged);
        }
    }
}

/// Append the proposal in `msg_buf[..plen]`, or refuse it. A `tagged` one
/// leads with its correlation id, which the answer names; 0 there, or an
/// untagged proposal, is answered nothing.
///
/// `MSG_CLIENT_PROPOSAL_KEYED` is taken too, and its 4-byte shard prefix
/// discarded. A keyed proposal is normally consumed by `partition_router`,
/// which strips the prefix and rewrites the type, but plenty of graphs wire
/// a proposer straight to `consensus` (no router, one partition), and some
/// wire the untagged path through a router while the tagged path goes
/// direct. Tolerating the prefix lets a proposer emit keyed proposals
/// unconditionally, without a config flag that has to agree with the
/// graph's shape and silently drops proposals when it doesn't. It is not
/// consensus routing on the shard: the value is read past and never used,
/// and the body reaching the WAL is byte-identical either way.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` whose intake is open, and
/// supply a valid `&SyscallTable` per the module ABI.
unsafe fn take_proposal(s: &mut Raft, sys: &SyscallTable, msg_type: u8, plen: usize, tagged: bool) {
    let mut off = match msg_type {
        wire::MSG_CLIENT_PROPOSAL => 0,
        wire::MSG_CLIENT_PROPOSAL_KEYED => wire::KEYED_PROPOSAL_HDR,
        _ => return,
    };
    let mut cid = 0;
    if tagged {
        let Some(frame) = s.msg_buf.get(off..plen) else {
            return;
        };
        let Some((id, hdr)) = wire::decode_tagged_proposal(frame) else {
            return;
        };
        cid = id;
        off += hdr;
    }
    if plen <= off {
        return;
    }
    if let Err(status) = append_proposal(s, sys, off, plen - off, cid, ORIGIN_LOCAL) {
        owe_answer(s, OWED_REFUSED, cid, ORIGIN_LOCAL);
        s.owed_status = status;
        drain_owed_answer(s, sys);
    }
}

/// Append the proposal body `s.msg_buf[off..off+len]` as a log entry of its
/// own. A reader tells what an entry is by how it begins, so one proposal is
/// one entry: two joined would hide the second, or make an entry of
/// clustor's out of the pair.
///
/// `Err` is the `CLIENT_REJECT_*` to refuse it with, and then nothing was
/// appended: `RESERVED` for an entry only this component may write
/// (`append_entry`), where a proposer's would change the configuration
/// unasked; `TOO_LARGE` past an entry's capacity; `THROTTLED` while an entry
/// is held or an answer owed.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` that leads, and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines per
/// the module ABI in `fluxor_abi`.
pub(super) unsafe fn append_proposal(
    s: &mut Raft,
    sys: &SyscallTable,
    off: usize,
    len: usize,
    cid: u64,
    origin: u8,
) -> Result<(), u8> {
    if refuse_engine_record(s, off, len) {
        return Err(wire::CLIENT_REJECT_RESERVED);
    }
    if len > ENTRY_BODY_CAP {
        return Err(wire::CLIENT_REJECT_TOO_LARGE);
    }
    if holding(s) || answer_owed(s) {
        return Err(wire::CLIENT_REJECT_THROTTLED);
    }
    s.held[..len].copy_from_slice(&s.msg_buf[off..off + len]);
    s.held_len = len as u16;
    s.held_cid = cid;
    s.held_origin = origin;
    s.proposals_received += 1;
    // Acceptance signal: the single choke point for every proposal
    // ingress path. Debug level: this is a per-proposal hot-path syscall
    // (and a per-message UDP frame on the bare-metal rig); at info it
    // throttles the very intake path it instruments once rates pass a few
    // hundred per second.
    dev_log(sys, 4, b"[raft] prop".as_ptr(), 11);
    write_held(s, sys);
    Ok(())
}

/// Whether the proposal body `s.msg_buf[off..off+len]` is an entry only
/// this component may write; counted when it is. No proposer is to send one
/// on, or have one appended.
pub(super) fn refuse_engine_record(s: &mut Raft, off: usize, len: usize) -> bool {
    let reserved = s
        .msg_buf
        .get(off..off + len)
        .is_some_and(wire::is_engine_record);
    if reserved {
        s.proposals_reserved = s.proposals_reserved.saturating_add(1);
    }
    reserved
}

/// Append one of this component's own entries (an admin op, a configuration
/// change). False when nothing can be appended now, and then nothing was.
/// True once it has its index, which is `queued_at` until the next append.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` that leads, and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn append_entry(s: &mut Raft, sys: &SyscallTable, body: &[u8]) -> bool {
    if holding(s) || answer_owed(s) || body.is_empty() || body.len() > ENTRY_BODY_CAP {
        return false;
    }
    s.held[..body.len()].copy_from_slice(body);
    s.held_len = body.len() as u16;
    s.held_cid = 0;
    s.held_origin = ORIGIN_LOCAL;
    write_held(s, sys);
    true
}

/// Whether an entry is held for the WAL to take. While one is, nothing else
/// is appended.
pub(super) fn holding(s: &Raft) -> bool {
    s.held_len != 0
}

/// Append the freshly-elected leader's current-term no-op entry
/// (§5.4.2): a 16-byte term/index prologue with an empty body. Follows
/// `write_held`'s fail-closed WAL ordering — the log advance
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

    // Observer fanout (E5) — drop-on-full, as `write_held`.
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

/// Write the held entry to the WAL at the next index, then fan it out to
/// the replicator (E1) and apply's observer ring (E5). Refused, it stays
/// held and is written on a later step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI in `fluxor_abi`.
pub(super) unsafe fn write_held(s: &mut Raft, sys: &SyscallTable) {
    if !holding(s) {
        return;
    }

    // ── Durability backpressure: fail closed ────────────────────────
    // `last_log_index` must never advance past what the WAL accepts, so the
    // frame for the NEXT index is written FIRST and the index advance is
    // gated on that write. `channel_write_msg` is a single atomic frame
    // write (`wire_channels::write_framed`), so `<= 0` means the channel is
    // full and NOTHING was written — the entry stays held for the next
    // tick. Intake is closed meanwhile, so the proposals behind it stay
    // queued upstream (proposer backpressure) rather than being dropped.
    let prev_log_index = s.last_log_index;
    let prev_log_term = if prev_log_index == 0 {
        0
    } else {
        s.last_log_term
    };
    let new_index = s.last_log_index + 1;
    let len = s.held_len as usize;

    let mut wal_buf = [0u8; ENTRY_BODY_CAP + 16];
    wire::encode_term_index(&mut wal_buf, s.current_term, new_index);
    wal_buf[16..16 + len].copy_from_slice(&s.held[..len]);

    let configured = deliver_quorum_config(s, sys);
    let written = if configured {
        wire_channels::channel_write_partitioned(
            sys,
            s.out_log,
            s.partition_id,
            wire::MSG_WAL_ENTRY,
            &wal_buf[..16 + len],
        )
    } else {
        0
    };
    if written <= 0 {
        if !s.held_waits {
            s.held_waits = true;
            s.flushes_deferred = s.flushes_deferred.saturating_add(1);
            // Neither is a full disk: that is `[raft] disk full`.
            if configured {
                dev_log(sys, 3, b"[raft] append waits".as_ptr(), 19);
            } else {
                dev_log(sys, 3, b"[raft] append waits cfg".as_ptr(), 23);
            }
        }
        return;
    }
    s.held_waits = false;
    s.held_len = 0;

    // The WAL write landed — commit the log advance.
    s.last_log_index = new_index;
    s.last_log_term = s.current_term;
    record_tail_term(s, new_index, s.current_term);

    // Stamp the append time for this index so commit-advance can fold its
    // age into `commit_latency_us`.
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
            .push(wire::MSG_WAL_ENTRY, &wal_buf[..16 + len]);
    }

    // Send to replicator (E1 seam) using the extended envelope with
    // prev_log_{index,term} so followers can verify log matching. The "prev"
    // for this entry is the index we held BEFORE this write —
    // `last_log_index - 1` and the term we knew for that index. The leader
    // has just bumped `last_log_*`, so we recover them by subtracting the
    // increment.
    {
        let mut ae_buf = [0u8; ENTRY_BODY_CAP + wire::AE_HDR_LEN];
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
            &s.held[..len],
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
    if s.held_cid != 0 {
        // A relayed proposal's answer is recorded now, not when it is sent:
        // its origin's status query must find it either way.
        if relayed(s, s.held_origin) {
            record_forward(
                s,
                s.held_origin,
                s.held_cid,
                s.current_term,
                new_index,
                wire::FWD_STATUS_ACCEPTED,
            );
        }
        owe_answer(s, OWED_ASSIGNED, s.held_cid, s.held_origin);
        s.owed_index = new_index;
        s.owed_term = s.current_term;
        drain_owed_answer(s, sys);
    }
}

/// Whether `origin` is another node, whose proposer ring holds the
/// correlation id.
fn relayed(s: &Raft, origin: u8) -> bool {
    origin != ORIGIN_LOCAL && origin != s.self_id
}

/// Owe the proposer of `cid` its answer; nothing for a `cid` of 0, which
/// names none.
fn owe_answer(s: &mut Raft, kind: u8, cid: u64, origin: u8) {
    if cid != 0 {
        s.owed_kind = kind;
        s.owed_cid = cid;
        s.owed_origin = origin;
    }
}

/// A role change discards the entry the WAL had not taken: a tagged
/// proposal's is owed `NOT_LEADER`. A relayed one is left to its origin,
/// which asks the leader of the term it forwarded to and is told (refused,
/// or `OUTCOME_UNKNOWN` past its deadline).
pub(super) fn discard_held(s: &mut Raft) {
    if !holding(s) {
        return;
    }
    s.held_len = 0;
    s.held_waits = false;
    if !relayed(s, s.held_origin) && s.held_cid != 0 {
        owe_answer(s, OWED_REFUSED, s.held_cid, ORIGIN_LOCAL);
        s.owed_status = wire::CLIENT_REJECT_NOT_LEADER;
        s.held_refusals = s.held_refusals.saturating_add(1);
    }
}

/// Whether an answer is owed (`drain_owed_answer`): proposal intake holds
/// until it is sent.
pub(super) fn answer_owed(s: &Raft) -> bool {
    s.owed_kind != OWED_NONE
}

/// Send the owed answer, if `proposal_assigned` takes it: a full port
/// delays an answer, it never loses one.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn drain_owed_answer(s: &mut Raft, sys: &SyscallTable) {
    if !answer_owed(s) {
        return;
    }
    let cid = s.owed_cid;
    if relayed(s, s.owed_origin) {
        // Relayed proposal: the waiting inflight slot lives on the ORIGIN's
        // ring, so the assignment goes back over the peer path (recorded
        // when it was owed; best effort, a lost answer is recovered by the
        // origin's query). Only an assignment is ever owed to a relay
        // (`discard_held`).
        answer_forward(
            s,
            sys,
            s.owed_origin,
            cid,
            s.owed_index,
            s.owed_term,
            wire::FWD_STATUS_ACCEPTED,
        );
    } else if s.out_proposal_assigned >= 0 {
        let sent = if s.owed_kind == OWED_REFUSED {
            let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
            wire::encode_proposal_refused(&mut buf, cid, s.owed_status, refusal_leader(s));
            wire_channels::channel_write_msg(
                sys,
                s.out_proposal_assigned,
                wire::MSG_PROPOSAL_REFUSED,
                &buf,
            )
        } else {
            let mut buf = [0u8; wire::PROPOSAL_ASSIGNED_LEN];
            wire::encode_proposal_assigned(
                &mut buf,
                cid,
                s.partition_id,
                s.owed_index,
                s.owed_term,
            );
            wire_channels::channel_write_msg(
                sys,
                s.out_proposal_assigned,
                wire::MSG_PROPOSAL_ASSIGNED,
                &buf,
            )
        };
        if sent <= 0 {
            return;
        }
    }
    s.owed_kind = OWED_NONE;
}
