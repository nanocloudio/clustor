//! The log as raft sees it: the WAL's acknowledgements, replay, truncation and
//! compaction, the terms of the recent tail, and an AppendEntries checked
//! against them.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drain_snapshot_installed(s: &mut Raft, sys: &SyscallTable) {
    if s.in_snapshot_installed < 0 {
        return;
    }
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_snap.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type != wire::MSG_SNAPSHOT_INSTALLED {
            continue;
        }
        let (_, last_idx, last_term, membership, basis) =
            match wire::decode_snapshot_installed(&s.msg_buf[..plen as usize]) {
                Some(t) => t,
                None => continue,
            };
        // At or past this snapshot point already → this is a LOCAL
        // snapshot of our own log (the leader/steady-state path: wal's
        // rotation trigger → snapshot component → installed_local), not a
        // peer install. No state fast-forward is owed — the log already
        // covers the snapshot — but the WAL compaction floor is: without
        // this leg a leader never retires segments (the follower-install
        // path below is unreachable for own-log snapshots, so `[wal]
        // compacted` never fired on a leader). Clamp the floor to
        // `commit_index`: the trigger carries the rotation-time APPEND
        // high-water, and an uncommitted suffix can still be truncated by
        // conflict repair (§5.3) — compaction must never outrun commit.
        // `compact_before` is idempotent/monotonic, so duplicate or
        // out-of-order installs are harmless here.
        if last_idx <= s.last_log_index {
            // A leader's snapshot over a log with another entry at its
            // index: that log is not the group's. Drop what was never
            // agreed. The leader then finds this replica behind its own
            // log again, and the next install lands past the end.
            if basis & wire::SNAPSHOT_FROM_LEADER != 0
                && last_idx > s.commit_index
                && ring_term_at(s, last_idx).is_some_and(|t| t != last_term)
            {
                dev_log(sys, 2, b"[raft] snap conflict".as_ptr(), 20);
                if !s.truncate_pending {
                    let (keep, now) = (s.commit_index, dev_millis(sys));
                    truncate_log_after(s, sys, keep, now);
                }
                continue;
            }
            // A snapshot that carries application state is captured at an
            // applied index, so everything at or below `last_idx` is
            // committed and the state machine already holds it. When that
            // sits above `commit_index`, commit is at least there and apply
            // starts above it. The case is a boot restore: `load_metadata`
            // seeds `last_log_index` from the persisted durable watermark,
            // above the snapshot the state was rebuilt from, while
            // `commit_index` is still 0; left there, apply asks for the log
            // below the snapshot, which the floor retired, and the replay
            // wedges. A manifest alone must not base anything: its index
            // is where a rotation reached, which can run ahead of commit,
            // and only the floor clamp below applies to it.
            //
            // A leader's snapshot ahead of apply bases apply too, though
            // the log reaches past it: the entries it was sent in place of
            // can overtake it. The state machine, or the WAL where the
            // entries had not reached it yet, is at the snapshot already,
            // and neither can be asked for what came before. The same
            // entries carried the configuration, so that comes from the
            // snapshot as well.
            let installed =
                basis & wire::SNAPSHOT_FROM_LEADER != 0 && last_idx > s.apply_index_hint;
            if installed || (basis & wire::SNAPSHOT_HAS_STATE != 0 && last_idx > s.commit_index) {
                dev_log(sys, 3, b"[raft] snap base".as_ptr(), 16);
                advance_follower_commit(s, sys, last_idx);
                if installed {
                    adopt_membership(s, sys, membership);
                    save_metadata(s, sys);
                }
                emit_apply_reset(s, sys, last_term, last_idx);
            }
            if s.feeds_app && basis & wire::SNAPSHOT_HAS_STATE == 0 {
                s.trims_refused = s.trims_refused.saturating_add(1);
                if s.trims_refused == 1 {
                    let m = b"[raft] log kept: snapshot has no app state";
                    dev_log(sys, 2, m.as_ptr(), m.len());
                }
                continue;
            }
            let floor = if last_idx < s.commit_index {
                last_idx
            } else {
                s.commit_index
            };
            if floor > 0 {
                dev_log(sys, 3, b"[raft] snap local".as_ptr(), 17);
                emit_wal_compact_before(s, sys, floor);
            }
            continue;
        }
        // Past this log's end only a committed index may be adopted: one
        // the snapshot's state was captured at, or one a leader sent. Its
        // term does not matter, since what is committed stays so. This
        // replica's own manifest is neither. Read back at boot, it can name
        // entries the log has since lost or rewritten.
        if basis == 0 {
            continue;
        }
        dev_log(sys, 3, b"[raft] snap install".as_ptr(), 19);
        s.last_log_index = last_idx;
        s.last_log_term = last_term;
        // The snapshot subsumes every entry up to `last_idx`; the local
        // WAL never held them and can never ack them. Without this
        // fast-forward the unacked-window gate (MAX_WAL_UNACKED)
        // compares a post-install log tip against a durable index of 0
        // and answers `busy` to every catch-up append forever — a
        // rebuilt follower would install the image and then never
        // resume the replication stream.
        if last_idx > s.local_durable_index {
            s.local_durable_index = last_idx;
            s.local_durable_term = last_term;
        }
        if last_idx > s.commit_index {
            // Mirror the follower-commit path so apply learns about the
            // fast-forward. advance_follower_commit must observe the OLD
            // commit_index (its monotone guard returns early otherwise)
            // — it performs the `commit_index = last_idx` update itself.
            advance_follower_commit(s, sys, last_idx);
        }
        // The snapshot subsumes the config entries up to `last_idx` too,
        // which this replica will never apply: its configuration is the
        // snapshot's.
        adopt_membership(s, sys, membership);
        save_metadata(s, sys);
        // Emit the apply-pipeline reset and the WAL compact-before
        // signal. Both are post-snapshot housekeeping; ignore
        // unwired ports.
        emit_apply_reset(s, sys, last_term, last_idx);
        emit_wal_compact_before(s, sys, last_idx);
    }
}

/// E6 RESET seam (was MSG_APPLY_PIPELINE_RESET on `commit_advanced`):
/// latch the snapshot-install reset for apply, which consumes it at
/// the top of its step. Always deliverable.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` per the module ABI.
pub(super) unsafe fn emit_apply_reset(s: &mut Raft, _sys: &SyscallTable, term: u64, index: u64) {
    s.apply_reset_out = Some((term, index));
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn emit_wal_compact_before(s: &mut Raft, sys: &SyscallTable, before_index: u64) {
    if s.out_wal_compact < 0 {
        return;
    }
    if s.compact_before_pending == 0 {
        s.compact_before_pending = before_index;
    } else {
        // Kept apart, so that a floor apply is about to reach is not moved
        // out of its reach by each snapshot taken meanwhile.
        s.compact_before_next = s.compact_before_next.max(before_index);
    }
    flush_wal_compact_before(s, sys);
}

/// Send the outstanding compact-before signal once apply is past it.
/// Apply reads what it lacks back from the WAL, all of it after a boot,
/// and an entry retired before it gets there stops it for good. Called
/// every step, so a refused signal is also offered again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn flush_wal_compact_before(s: &mut Raft, sys: &SyscallTable) {
    if s.compact_before_pending == 0
        || s.compact_before_pending > s.apply_index_hint
        || s.out_wal_compact < 0
    {
        return;
    }
    let buf = s.compact_before_pending.to_le_bytes();
    let n = wire_channels::channel_write_partitioned(
        sys,
        s.out_wal_compact,
        s.partition_id,
        wire::MSG_WAL_COMPACT_BEFORE,
        &buf,
    );
    if n > 0 {
        s.compact_before_pending = core::mem::take(&mut s.compact_before_next);
    }
}

/// Ask the WAL to discard every entry strictly after `truncate_keep`
/// (Raft §5.3). Rides the shared `wal.compact_before` control channel.
///
/// This is a REQUEST, not an effect: the tip is rewound only when the
/// correlated `MSG_WAL_TRUNCATE_ACK` reports the new tail durable. A
/// channel that cannot take the frame, or takes only part of it, leaves
/// `truncate_emit_pending` set so the next step re-sends — the request
/// is never silently dropped, because dropping it while the tip stayed
/// rewound is exactly how a node accepts a replacement suffix the WAL
/// never made room for.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and a `&SyscallTable` whose
/// function pointers reach live kernel routines per the module ABI.
pub(super) unsafe fn emit_wal_truncate_after(s: &mut Raft, sys: &SyscallTable) {
    if !s.truncate_pending || s.out_wal_compact < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_wal_compact) {
        s.truncate_emit_pending = true;
        return;
    }
    let mut buf = [0u8; wire::WAL_TRUNCATE_AFTER_LEN];
    wire::encode_wal_truncate_after(&mut buf, s.truncate_keep, s.truncate_req_id);
    let n = wire_channels::channel_write_partitioned(
        sys,
        s.out_wal_compact,
        s.partition_id,
        wire::MSG_WAL_TRUNCATE_AFTER,
        &buf,
    );
    s.truncate_emit_pending = n <= 0;
    if n > 0 {
        s.truncate_delivered = true;
    }
}

/// Give up on a truncation the control channel never accepted. Only
/// callable while the request is undelivered, which is what makes it
/// safe: the WAL never received this request id, so it cannot be
/// retiring anything for it, and both sides still hold the same suffix.
/// The log keeps that suffix, so the only thing this node can honestly
/// do with the leader's replacement entries is refuse them — which the
/// ordinary log-match NACK does once the hold is gone. Counted as a
/// refusal (`raft_truncate_nacks`): the new tail was never persisted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn abandon_truncate(s: &mut Raft, sys: &SyscallTable) {
    s.truncate_pending = false;
    s.truncate_emit_pending = false;
    s.truncate_nacks = s.truncate_nacks.saturating_add(1);
    dev_log(sys, 2, b"[raft] truncate abandon".as_ptr(), 23);
}

/// Apply a correlated truncation ack. Only an ack naming the pending
/// request's id AND keep index releases the rewind; a stale or
/// mismatched ack is ignored, so a repeated or reordered answer can
/// never authorise a truncation that was not the one still in flight.
///
/// A `durable = false` answer means the WAL published nothing: the old
/// suffix is still on disk and still ours, so the request stays pending
/// and is re-sent.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn apply_truncate_ack(
    s: &mut Raft,
    sys: &SyscallTable,
    keep_through: Index,
    req_id: u32,
    durable: bool,
) {
    if !s.truncate_pending || req_id != s.truncate_req_id || keep_through != s.truncate_keep {
        return;
    }
    if !durable {
        s.truncate_nacks = s.truncate_nacks.saturating_add(1);
        s.truncate_emit_pending = true;
        dev_log(sys, 2, b"[raft] truncate nack".as_ptr(), 20);
        return;
    }
    s.truncate_pending = false;
    s.truncate_emit_pending = false;
    // Ordering: every fsync ack for an entry this truncation discards
    // was written to `wal.flushed` ahead of the truncate ack and is
    // consumed by the same FIFO drain, so none can land after the clamp
    // below and undo it. The manifest's `wal_flushed` port records why
    // the two must never be split onto separate edges.
    //
    // The durable watermark counts entries the WAL fsynced, committed or
    // not, so it can sit above the entries this truncation discarded.
    // Left there it would be stamped into every AppendEntriesResponse (the
    // leader credits durability for entries that are gone) and written
    // into the metadata record (the next boot stands for election on a log
    // it does not hold), so it comes down with the tip. The paired term is
    // the one held AT the new tail; unknown reads as 0 rather than
    // inheriting the discarded suffix's term.
    if s.local_durable_index > keep_through {
        s.local_durable_index = keep_through;
        s.local_durable_term = ring_term_at(s, keep_through).unwrap_or(0);
        // The throttled durable-hint persist fires only once the watermark
        // runs a stride ahead of what is on disk; without this the record
        // keeps naming a discarded entry until the log grows back past it.
        if s.meta_persisted_durable > keep_through {
            s.meta_persisted_durable = keep_through;
        }
    }
    if s.last_log_index <= keep_through {
        return;
    }
    // Evict the now-stale ring slots in (keep_through, last_log_index].
    let mut i = keep_through + 1;
    let bound = keep_through + TAIL_TERM_RING as u64 + 1;
    while i <= s.last_log_index && i <= bound {
        let slot = (i & TAIL_TERM_MASK) as usize;
        if s.tail_terms[slot].index == i {
            s.tail_terms[slot].index = 0;
        }
        i += 1;
    }
    // The bodies on their way to apply go with the entries. Those it still
    // needs it reads back from the WAL.
    s.outbox_bodies.reset();
    s.apply_cut_out = Some(
        s.apply_cut_out
            .map_or(keep_through, |c| c.min(keep_through)),
    );
    s.last_log_index = keep_through;
    s.last_log_term = ring_term_at(s, keep_through).unwrap_or(s.last_log_term);
    s.log_truncations = s.log_truncations.saturating_add(1);
    dev_log(sys, 3, b"[raft] log truncate".as_ptr(), 19);
}

/// Record the term we hold at `index` in the tail ring (called whenever
/// `last_log_index` advances).
#[inline]
pub(super) fn record_tail_term(s: &mut Raft, index: Index, term: Term) {
    if index == 0 {
        return;
    }
    let slot = (index & TAIL_TERM_MASK) as usize;
    s.tail_terms[slot] = TailTerm { index, term };
}

/// Term stored at `index` in the tail ring, if still resident. `None` means
/// the index is not in the ring window (too old / never seen).
#[inline]
pub(super) fn ring_term_at(s: &Raft, index: Index) -> Option<Term> {
    if index == 0 {
        return Some(0);
    }
    let slot = (index & TAIL_TERM_MASK) as usize;
    let t = s.tail_terms[slot];
    if t.index == index {
        Some(t.term)
    } else {
        None
    }
}

/// Verdict of a log-matching check (Raft §5.3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LogMatch {
    /// Our entry at the index has the leader's term.
    Same,
    /// Our entry at the index has a different term: a divergent suffix
    /// starts at or before it.
    Conflict,
    /// We hold the index but the tail ring has no term for it. Not a
    /// conflict — nothing is known either way — so nothing may be
    /// truncated on it.
    Unverified,
}

/// Compare the entry we hold at `index` with the leader's `term`.
/// Index 0 (before the log) and committed indices match by definition —
/// committed entries are immutable and identical across the cluster, so a
/// disagreement there is impossible in correct Raft.
#[inline]
pub(super) fn log_term_match(s: &Raft, index: Index, term: Term) -> LogMatch {
    if index == 0 || index <= s.commit_index {
        return LogMatch::Same;
    }
    match ring_term_at(s, index) {
        Some(t) if t == term => LogMatch::Same,
        Some(_) => LogMatch::Conflict,
        None => LogMatch::Unverified,
    }
}

/// Discard the divergent suffix: keep entries through `keep_through`, drop the
/// rest from both our log pointers and the WAL. Refuses to touch committed
/// state (a defensive no-op — callers never request it).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and a `&SyscallTable`
/// whose function pointers reach live kernel routines per the module ABI.
pub(super) unsafe fn truncate_log_after(
    s: &mut Raft,
    sys: &SyscallTable,
    keep_through: Index,
    now: u64,
) {
    if s.last_log_index <= keep_through {
        return;
    }
    // SAFETY INVARIANT: committed entries are immutable. Never truncate at or
    // below commit_index. The log-match checks only ever flag conflicts in the
    // uncommitted tail, so this clamp should be unreachable — it exists so a
    // future caller bug degrades to "do nothing" rather than data loss.
    if keep_through < s.commit_index {
        return;
    }
    // If the WAL truncate request or the ack path is unwired (single-node
    // graphs, or a config that hasn't added the edges), we MUST NOT roll our
    // in-memory log back: doing so without the WAL also discarding the suffix
    // would let the WAL replay both the stale and the re-sent entry, and
    // without the ack edge there is no way to learn that it did. Degrade to
    // the conservative behaviour — leave the log as-is; the caller still
    // NACKs and the leader retries (the pre-conflict-repair path). Truncation
    // is opt-in via wiring.
    if s.out_wal_compact < 0 || s.in_wal_flushed < 0 {
        return;
    }
    s.truncate_keep = keep_through;
    s.truncate_req_seq = s.truncate_req_seq.wrapping_add(1);
    s.truncate_req_id = s.truncate_req_seq;
    s.truncate_pending = true;
    s.truncate_emit_pending = false;
    s.truncate_delivered = false;
    // Bound the wait for the channel to accept the request. The hold
    // itself is not bounded: once the WAL has the request, only its
    // correlated ack releases the tip.
    s.truncate_deadline_ms = now + TRUNCATE_HOLD_TIMEOUTS * s.election_timeout_ms as u64;
    emit_wal_truncate_after(s, sys);
}

/// Consume the quorum-commit horizon latch from the commit component
/// (seam E3). commit dispatches after raft, so this consumes the
/// previous step's raise — one tick of feedback spacing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub(super) unsafe fn drain_commit_in(s: &mut Raft, sys: &SyscallTable) {
    if !s.commit_in.dirty {
        return;
    }
    s.commit_in.dirty = false;
    let term = s.commit_in.term;
    let index = s.commit_in.index;
    if index > s.commit_index {
        let prev = s.commit_index;
        s.commit_index = index;
        // Fold the append→commit age of EVERY entry in this newly-committed
        // range, not just the batch high-water — a group fsync commits many
        // entries at once, so recording only `index` biases the latency
        // histogram. Bounded to the ring depth: only the most recent
        // COMMIT_TS_RING stamps survive, so entries below that window have
        // no live timestamp and are skipped.
        let ring_lo = index.saturating_sub(COMMIT_TS_RING as Index - 1);
        let lo = if prev + 1 > ring_lo {
            prev + 1
        } else {
            ring_lo
        };
        let now = dev_micros(sys);
        let mut e = lo;
        while e <= index {
            let ts_slot = (e as usize) % COMMIT_TS_RING;
            if s.commit_ts_index[ts_slot] == e {
                let lat = now.wrapping_sub(s.commit_ts_us[ts_slot]);
                let b = wire::hist::bucket(&wire::hist::COMMIT_LATENCY_US, lat);
                s.commit_latency_buckets[b] = s.commit_latency_buckets[b].saturating_add(1);
                s.commit_ts_index[ts_slot] = 0;
                // One in 32, so the append-to-commit age is readable off
                // the log under load without decoding the histogram.
                if e & 31 == 0 {
                    log_p(
                        sys,
                        3,
                        b"[raft] commit age p=",
                        s.partition_id,
                        (b" idx=", e.min(u32::MAX as u64) as u32),
                        (b" us=", lat.min(u32::MAX as u64) as u32),
                    );
                }
            }
            e += 1;
        }
        if term > s.current_term {
            // Shouldn't happen on the leader path — but a higher term
            // must be adopted through the persistence path (term + vote
            // clear + metadata save), never as a bare in-memory bump: an
            // unpersisted term bump lets this node re-vote in the old
            // term after a restart.
            become_follower(s, sys, term);
        }
        // Leader path. Redundant with `durability.quorum_durable`, which
        // agrees here by construction — emitted anyway so the signal is
        // uniform across roles rather than a follower-only special case.
        emit_durable_horizon(s, sys);
    }
}

/// Roll our log tip back to what the WAL actually holds after a continuity
/// rejection (`MSG_WAL_REJECT`, payload = the index the WAL wants next).
///
/// This repairs the divergence rather than papering over it. The discarded
/// tail is uncommitted BY CONSTRUCTION: the WAL never acked those indices, so
/// they were never quorum-durable and no `commit_index` can cover them. A
/// follower re-derives them from the leader's next AppendEntries; a leader
/// re-proposes them. The `keep_through < commit_index` clamp below is the
/// safety net — if it ever fires, the invariant is already broken upstream and
/// refusing to truncate is the conservative choice.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared `&Raft` where the
/// signature uses one) and supply a valid `&SyscallTable` whose function
/// pointers reach live kernel routines per the module ABI.
pub(super) unsafe fn resync_to_wal(s: &mut Raft, sys: &SyscallTable, expected_index: Index) {
    let keep_through = expected_index.saturating_sub(1);
    if keep_through >= s.last_log_index {
        // Nothing to roll back — the reject raced a truncation that already
        // brought us to (or below) the WAL's tip.
        s.flush_deferred = false;
        return;
    }
    // DELIBERATELY NOT a log rollback. Apply has already consumed the
    // entries above the WAL's tip, so rewinding re-delivers them, and
    // evicting the tail-ring slots makes `log_term_match` disown entries
    // the leader still holds (AE-conflict storms on healthy nodes).
    //
    // The divergence is prevented at its source — the boot-handshake gate in
    // `handle_append_entries` and the `MAX_WAL_UNACKED` bound — so nothing
    // legitimate reaches here. If it does, the node stalls LOUDLY: counted
    // and logged. Clearing the stale deferral keeps intake from wedging
    // behind a flag whose batch is gone.
    s.flush_deferred = false;
    s.wal_resyncs = s.wal_resyncs.saturating_add(1);
    dev_log(sys, 1, b"[raft] wal divergence".as_ptr(), 21);
}

pub(super) unsafe fn drain_wal_flushed(s: &mut Raft, sys: &SyscallTable) {
    if s.in_wal_flushed < 0 {
        return;
    }
    let mut durable_advanced = false;
    for _ in 0..8 {
        let Some((msg_type, plen)) = s.inbox_flushed.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type == wire::MSG_WAL_NO_SPACE {
            if (plen as usize) >= wire::WAL_NO_SPACE_LEN {
                let full = s.msg_buf[0] != 0;
                if full != s.wal_no_space {
                    s.wal_no_space = full;
                    if full {
                        dev_log(sys, 1, b"[raft] disk full".as_ptr(), 16);
                    } else {
                        dev_log(sys, 2, b"[raft] disk space back".as_ptr(), 22);
                    }
                }
            }
            continue;
        }
        if msg_type == wire::MSG_WAL_REJECT {
            // The WAL refused our append as discontinuous: our log claims
            // entries it never persisted. A successful `channel_write_msg`
            // only proved the frame reached its input channel, never that it
            // was accepted, so this is the ONLY authoritative signal that our
            // tip is a fiction. Resync down to what the WAL actually holds and
            // replay from there.
            if let Some(expected) = wire::decode_wal_reject(&s.msg_buf[..plen as usize]) {
                resync_to_wal(s, sys, expected);
            }
            continue;
        }
        if msg_type == wire::MSG_WAL_TRUNCATE_ACK {
            if let Some((keep, req_id, durable)) =
                wire::decode_wal_truncate_ack(&s.msg_buf[..plen as usize])
            {
                apply_truncate_ack(s, sys, keep, req_id, durable);
            }
            continue;
        }
        if msg_type != wire::MSG_FSYNC_ACK || (plen as usize) < 17 {
            continue;
        }
        // The ack's term is the term of the entry AT `index`. It is the
        // only source that pairs the two, and the metadata record needs
        // exactly that pair.
        let Some((ack_term, index, _replica)) = wire::decode_fsync_ack(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        // The WAL names the term of the entry it fsynced, so the ack is
        // also how the tail ring learns the terms of a replayed log (see
        // `TAIL_TERM_RING`). Own appends recorded the same pair already.
        if ack_term != 0 {
            record_tail_term(s, index, ack_term);
        }
        if index > s.local_durable_index {
            s.local_durable_index = index;
            s.local_durable_term = ack_term;
            durable_advanced = true;
        }
    }
    // Tell the leader the moment the durable index moves past what it
    // has heard. The leader learns follower durability only from
    // AppendEntries responses, and this node answers an AppendEntries
    // BEFORE its WAL fsyncs — so with nothing else in flight the advance
    // rode the next heartbeat, and a commit gated on quorum durability
    // waited up to an interval for it (measured at K=64: 5 ms to ack,
    // 120 ms to commit). The report is a success response at
    // `min(durable, matched)`: the durable index alone can name a
    // suffix the leader is about to overwrite (a restarted node's WAL
    // holds its old tail), and a success at such an index is quorum
    // evidence for an entry the leader never sent us.
    if durable_advanced && s.role == ROLE_FOLLOWER && s.leader_id >= 0 {
        let at = s.local_durable_index.min(verified_index(s));
        if at > 0 {
            send_append_response_at(s, sys, true, false, at);
        }
    }
    // Persist the advanced durable watermark (term/vote/durable index) on the
    // fsync-ack path — but throttled, so we don't add a metadata fsync per
    // entry (which would double the WAL's fsync load and skew throughput).
    // term/vote changes persist eagerly at their own call sites; this only
    // catches durable-index growth. META_PERSIST_STRIDE bounds how much
    // durable progress a crash can lose from the metadata hint. Replay
    // finds the index the log really reaches, and the hint is what tells
    // it that the log once reached further (`replay_lost`), so it is kept
    // in either layout.
    if s.persist_meta != 0
        && s.meta_backoff_steps == 0
        && s.local_durable_index >= s.meta_persisted_durable.wrapping_add(META_PERSIST_STRIDE)
    {
        save_metadata(s, sys);
    }
}

/// Consume the WAL's one-shot replay-complete signal. The WAL's reconstructed
/// on-disk high-water is the AUTHORITATIVE recovery point — the persisted
/// metadata `last_log_index` is only a throttled hint that can either lag the
/// true high-water (META_PERSIST_STRIDE rounds down) or, if a crash lost
/// un-replayable tail entries, over-count it. So on a genuine recovery boot
/// (`awaiting_replay`) `last_log_index` resumes exactly at the high-water, and
/// the proposal-intake hold is released so post-recovery traffic continues the
/// recovered index space instead of colliding with it. Nothing in the log is
/// taken as committed until a leader says so.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drain_wal_replay_complete(s: &mut Raft, sys: &SyscallTable) {
    if s.in_wal_replay_complete < 0 {
        return;
    }
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_replay.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type != wire::MSG_WAL_REPLAY_COMPLETE || (plen as usize) < wire::REPLAY_COMPLETE_LEN
        {
            continue;
        }
        // Slice to the declared payload — see `handle_vote_request`.
        let Some((hw_term, high_water)) = wire::decode_term_index(&s.msg_buf[..plen as usize])
        else {
            continue;
        };
        let skipped = s.msg_buf[16] & wire::REPLAY_FLAG_SKIPPED != 0;
        let mut first = [0u8; 8];
        first.copy_from_slice(&s.msg_buf[17..wire::REPLAY_COMPLETE_LEN]);
        let first_held = u64::from_le_bytes(first);
        // Only a genuine recovery boot acts on the high-water. A
        // non-recovery graph (fresh WAL emitting hw=0) must not rewind a
        // log raft is legitimately growing — so we gate on `awaiting_replay`,
        // which `load_metadata` set iff we loaded a persisted durable index.
        if s.awaiting_replay {
            // Judged against the pre-crash durable mark, before the
            // resume below overwrites it with the high-water.
            let hint = s.meta_persisted_durable;
            if replay_lost(skipped, high_water, hint, s.durability_mode) {
                enter_repairing(s, sys, high_water, hint);
            }
            s.last_log_index = high_water;
            s.last_log_term = hw_term;
            record_tail_term(s, high_water, hw_term);
            s.local_durable_index = high_water;
            s.local_durable_term = hw_term;
            s.meta_persisted_durable = high_water;
            // On disk before this replica can lead and append the entry
            // that records it: a campaign saves the metadata first.
            if s.config_index == wire::CONFIG_AT_LOG_END {
                s.config_index = high_water;
            }
            s.replay_hw_received = high_water;
            // Being on disk does not make an entry committed: the tail may
            // be a former leader's that nobody else took. Apply moves when
            // a leader names a commit index, and then reads the bodies
            // back from the WAL. Only where it starts is known now, since
            // what the log no longer holds is in a snapshot.
            let base = first_held.saturating_sub(1);
            if base > s.commit_index {
                advance_follower_commit(s, sys, base);
                emit_apply_reset(s, sys, hw_term, base);
            }
            s.awaiting_replay = false;
            dev_log(sys, 3, b"[raft] replay resume".as_ptr(), 20);
        }
    }
}

/// True while this node does not yet know where its own log ends.
///
/// Between boot and the WAL's `replay_complete`, `last_log_index` /
/// `last_log_term` hold the PERSISTED HINT, which is a lower bound and
/// nothing more: the hint is written on a throttle and records the
/// durable watermark, so the WAL can hold committed entries well above
/// it. Every ballot in Raft is decided by comparing logs, and a
/// comparison made against an understated tip is not conservative — it
/// is wrong in the unsafe direction:
///
/// - GRANTING on it elects a candidate whose log is genuinely shorter
///   than ours, and the entries between the hint and our real tip —
///   committed entries — are then overwritten. That is a Leader
///   Completeness violation, the one Raft property with no recovery.
/// - CAMPAIGNING on it advertises a tip below our own, so we can win an
///   election we should have lost, with the same outcome.
///
/// Term observation and heartbeat handling stay open, because neither
/// depends on the tip: a higher term must be adopted whenever it is
/// heard, and `handle_append_entries` already answers `busy` so the
/// leader simply retries. What closes is every path whose correctness
/// rests on the log comparison.
///
/// The hold is only as long as the WAL takes to hand over its
/// high-water — milliseconds — and is armed only where the recovery
/// edge is wired (see `s.awaiting_replay`).
///
/// The repairing posture holds the same paths for a longer time: there
/// the tip is known, but entries below the pre-crash durable mark that
/// this node may have acknowledged are gone, so a ballot comparing logs
/// from here can elect a leader missing a committed entry.
pub(super) fn replay_hold(s: &Raft) -> bool {
    s.awaiting_replay || s.repairing
}

/// Enter the repairing posture after a recovery that lost entries.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn enter_repairing(
    s: &mut Raft,
    sys: &SyscallTable,
    high_water: Index,
    hint: Index,
) {
    s.repairing = true;
    s.repair_target = high_water.max(hint);
    s.repair_leader_seen = false;
    s.replay_lost_entries = hint.saturating_sub(high_water);
    log_p(
        sys,
        1,
        b"[raft] repairing p=",
        s.partition_id,
        (b" lost=", s.replay_lost_entries.min(u32::MAX as u64) as u32),
        (b" target=", s.repair_target.min(u32::MAX as u64) as u32),
    );
}

/// Leave the repairing posture once the current leader has verified this
/// node's log up to `repair_target` and the WAL has fsynced it: from then
/// on the log holds every entry this node acknowledged before the crash,
/// as the leader's copy, so its ballots compare the log it promised.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn check_repaired(s: &mut Raft, sys: &SyscallTable) {
    if !s.repairing || !s.repair_leader_seen || s.role != ROLE_FOLLOWER || s.leader_id < 0 {
        return;
    }
    if s.local_durable_index.min(verified_index(s)) < s.repair_target {
        return;
    }
    s.repairing = false;
    log_p(
        sys,
        2,
        b"[raft] repaired p=",
        s.partition_id,
        (b" at=", s.repair_target.min(u32::MAX as u64) as u32),
        (b"", 0),
    );
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_append_entries(s: &mut Raft, sys: &SyscallTable, plen: u16, now: u64) {
    let pl = plen as usize;
    if pl < wire::AE_HDR_LEN {
        return;
    }
    let (term, leader, prev_log_index, prev_log_term, leader_commit, entry_term, entry_index) =
        match wire::decode_append_entries(&s.msg_buf[..pl]) {
            Some(t) => t,
            None => {
                dev_log(sys, 3, b"[raft] ae decode-fail".as_ptr(), 21);
                return;
            }
        };

    if term < s.current_term {
        // Reject: stale term. Send response with our term and current
        // last-log so the leader can decide what to do.
        s.ae_stale = s.ae_stale.wrapping_add(1);
        if s.ae_stale & 0x1F == 1 {
            log_p(
                sys,
                2,
                b"[raft] ae stale p=",
                s.partition_id,
                (b" t=", s.current_term.min(u32::MAX as u64) as u32),
                (b" ae_t=", term.min(u32::MAX as u64) as u32),
            );
        }
        send_append_response(s, sys, false, false);
        return;
    }

    // Volatile posture: remember the highest term seen from a leader —
    // real vote grants require a term strictly above this floor.
    if s.persist_meta == 0 && term > s.vote_floor_term {
        s.vote_floor_term = term;
    }

    if term > s.current_term {
        become_follower(s, sys, term);
    } else if s.role != ROLE_FOLLOWER {
        // Keep `voted_for`: the vote belongs to the TERM, not the role,
        // and the persisted record is unchanged — so no metadata write.
        step_down_same_term(s);
    }
    s.leader_id = leader as i8;
    s.last_ae_ms = now;
    reset_election_deadline(s, now);
    // A repairing node owes the first leader it hears everything that
    // leader had committed: entries this node acknowledged before the
    // crash may lie past its durable mark when replay skipped segments.
    if s.repairing && !s.repair_leader_seen {
        s.repair_leader_seen = true;
        s.repair_target = s.repair_target.max(leader_commit);
    }

    // Boot handshake gate — the follower half of the rule `step_leader`
    // already enforces (`!s.awaiting_replay`). Until the WAL hands us its
    // on-disk high-water we do not know where our log actually ends, so
    // appending now and rewinding to `replay_hw` a moment later leaves raft
    // and the WAL permanently disagreeing, and the resulting continuity
    // fault is unrepairable once commit passes it.
    //
    // `busy` (not a log mismatch): the leader retries this same entry once we
    // are ready, rather than rolling next_index back into needless repair.
    if s.awaiting_replay {
        send_append_response(s, sys, false, true);
        return;
    }

    // Pending-truncation gate. Until the WAL reports the discarded
    // suffix gone from stable storage, this node still holds it: a
    // replacement entry appended now would sit above a suffix the WAL
    // can still replay, and an ack of it would be quorum evidence for a
    // log the disk does not have. `busy` (not a log mismatch): the
    // leader retries the same entry once the truncation lands, rather
    // than rolling next_index back into needless repair.
    if s.truncate_pending {
        s.truncate_holds = s.truncate_holds.saturating_add(1);
        send_append_response(s, sys, false, true);
        return;
    }

    // ── Log matching + conflict repair (Raft §5.3) ──────────────
    // (1) Gap: we don't hold an entry as far as prev_log_index. NACK; the
    //     response carries our last_log_index so the leader (replicator)
    //     backs next_index up to it instead of decrementing one at a time.
    if prev_log_index > s.last_log_index {
        log_p(
            sys,
            3,
            b"[raft] ae gap p=",
            s.partition_id,
            (b" prev=", prev_log_index.min(u32::MAX as u64) as u32),
            (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
        );
        send_append_response(s, sys, false, false);
        return;
    }
    // (2) Term conflict at prev_log_index: our entry there disagrees with the
    //     leader's. Discard everything from prev_log_index onward (uncommitted
    //     by construction — see `log_term_match`) and NACK so the leader
    //     backs up and resends from an agreed point.
    // (3) Unverified: we hold prev_log_index but not its term. NACK with
    //     our tip and keep the log: the leader's next append past our
    //     tip carries a `prev` at the tip, which the ring always holds.
    match log_term_match(s, prev_log_index, prev_log_term) {
        LogMatch::Same => {}
        LogMatch::Conflict => {
            truncate_log_after(s, sys, prev_log_index.saturating_sub(1), now);
            log_p(
                sys,
                3,
                b"[raft] ae conflict p=",
                s.partition_id,
                (b" prev=", prev_log_index.min(u32::MAX as u64) as u32),
                (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
            );
            send_append_response(s, sys, false, false);
            return;
        }
        LogMatch::Unverified => {
            note_unverified(s, sys, prev_log_index);
            send_append_response(s, sys, false, false);
            return;
        }
    }

    // prev_log_* agrees. Accept the carried entry, if any.
    if entry_index > 0 {
        // If we already hold an entry at this index, it is either identical
        // (idempotent retransmit — do NOT re-append, that would duplicate it
        // in the WAL) or divergent (truncate + NACK so the leader resends it
        // on a later AE, after the WAL has applied the truncate — the resend
        // and the truncate must not race within one WAL step).
        if entry_index <= s.last_log_index {
            match log_term_match(s, entry_index, entry_term) {
                LogMatch::Same => {
                    accept_through(s, sys, entry_index, leader_commit);
                    return;
                }
                LogMatch::Unverified => {
                    note_unverified(s, sys, entry_index);
                    send_append_response(s, sys, false, false);
                    return;
                }
                LogMatch::Conflict => {}
            }
            truncate_log_after(s, sys, entry_index.saturating_sub(1), now);
            log_p(
                sys,
                3,
                b"[raft] ae conflict p=",
                s.partition_id,
                (b" at=", entry_index.min(u32::MAX as u64) as u32),
                (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
            );
            send_append_response(s, sys, false, false);
            return;
        }

        // Durability bound, the other half of the fail-closed contract.
        // `channel_write_msg` succeeding below proves only that the
        // frame entered the WAL's input channel — never that the WAL ACCEPTED
        // it. Unbounded, our log runs arbitrarily far ahead of what is
        // persisted, and once commit passes that point the divergence covers
        // acknowledged entries and no rollback can repair it.
        //
        // Hold intake once we are too far ahead of our own durable index and
        // answer `busy`: the leader retries this same entry rather than
        // rolling next_index back into needless log repair.
        if s.last_log_index.saturating_sub(s.local_durable_index) >= MAX_WAL_UNACKED {
            s.wal_unacked_holds = s.wal_unacked_holds.saturating_add(1);
            send_append_response(s, sys, false, true);
            return;
        }

        // Clean append. The checks above validate `prev_log_*` only — nothing
        // there constrains `entry_index`, so contiguity is enforced here. A
        // leader whose per-peer `prev_log_index` bookkeeping disagrees with
        // the entry it ships (the replicator derives it from two sources: WAL
        // read-back and the per-batch tip) can present prev_log_index == our
        // tip together with an entry_index that skips; writing that punches a
        // hole in both our log and the WAL, unrepairable once commit passes
        // it.
        //
        // NACK instead. The response carries our real `last_log_index`, which
        // is what the leader needs to reset `next_index` and resend from the
        // right place — ordinary Raft log repair, no hole.
        if entry_index != s.last_log_index.saturating_add(1) {
            s.ae_noncontiguous = s.ae_noncontiguous.saturating_add(1);
            dev_log(sys, 3, b"[raft] ae noncontiguous".as_ptr(), 23);
            send_append_response(s, sys, false, false);
            return;
        }

        let entry_payload_start = wire::AE_HDR_LEN;
        let entry_len = pl.saturating_sub(entry_payload_start);

        // An entry body over the shared frame cap can never be stored
        // faithfully — truncating it here would ACK success while our
        // applied state silently diverges from the leader's. NACK with
        // `busy=false` instead: structurally invalid, not backpressure.
        if entry_len > wal_frame::MAX_ENTRY_BODY {
            s.ae_noncontiguous = s.ae_noncontiguous.saturating_add(1);
            dev_log(sys, 3, b"[raft] ae oversize entry".as_ptr(), 24);
            send_append_response(s, sys, false, false);
            return;
        }

        let mut wal_buf = [0u8; wal_frame::MAX_ENTRY_LEN];
        wire::encode_term_index(&mut wal_buf, entry_term, entry_index);
        let copy_len = entry_len;
        if copy_len > 0 {
            wal_buf[16..16 + copy_len]
                .copy_from_slice(&s.msg_buf[entry_payload_start..entry_payload_start + copy_len]);
        }

        // Fail closed on the follower too: attempt the WAL write first and
        // only advance `last_log_index` if the whole entry landed.
        // `channel_write_msg` is a single atomic frame write, so a `<= 0`
        // return means the channel was full and NOTHING was written — do NOT
        // advance (else our log would claim an entry the WAL never persisted
        // and diverge). Respond with failure so the leader retries this AE
        // once our WAL drains; normal Raft log-repair, driven by local
        // durability backpressure instead of a log mismatch.
        let written = if deliver_quorum_config(s, sys) {
            wire_channels::channel_write_partitioned(
                sys,
                s.out_log,
                s.partition_id,
                wire::MSG_WAL_ENTRY,
                &wal_buf[..16 + copy_len],
            )
        } else {
            0
        };
        if written <= 0 {
            s.flushes_deferred = s.flushes_deferred.saturating_add(1);
            // Local WAL backpressure, NOT a log mismatch: signal `busy` so the
            // leader retries this same entry once our WAL drains instead of
            // rolling next_index back (which would trigger needless log repair).
            send_append_response(s, sys, false, true);
            return;
        }

        // E5 seam: fan the accepted body out to
        // apply's body ring. Fail-open drop-on-full preserved.
        let _ = s
            .outbox_bodies
            .push(wire::MSG_WAL_ENTRY, &wal_buf[..16 + copy_len]);

        s.last_log_index = entry_index;
        s.last_log_term = entry_term;
        record_tail_term(s, entry_index, entry_term);
        s.entries_appended += 1;
    }

    // A carried entry was just appended at the tip; a heartbeat compared
    // the log at its `prev` alone.
    accept_through(s, sys, prev_log_index.max(entry_index), leader_commit);
}

/// The highest index known to agree with the log of the current term's
/// leader: what it has compared in this term, and everything committed.
/// A term has one leader, so a comparison made in another term was made
/// against another log, or against this leader's before it changed.
pub(super) fn verified_index(s: &Raft) -> Index {
    if s.matched_term == s.current_term {
        s.matched_index.max(s.commit_index)
    } else {
        s.commit_index
    }
}

/// Answer an AppendEntries whose log check agreed through `index`.
///
/// Commit and the answer both stop at what this term's leader has
/// compared, not at the tip. The tip may still end in entries an earlier
/// leader never shared: committing those applies and acknowledges writes
/// the group does not have, and acknowledging them upward lets the
/// leader count them toward a quorum.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn accept_through(
    s: &mut Raft,
    sys: &SyscallTable,
    index: Index,
    leader_commit: Index,
) {
    s.matched_index = verified_index(s).max(index);
    s.matched_term = s.current_term;
    let verified = s.matched_index;
    advance_follower_commit(s, sys, leader_commit.min(verified));
    send_append_response_at(s, sys, true, false, verified);
}

/// Count and (sampled) log an AppendEntries the tail ring could not
/// judge.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub(super) unsafe fn note_unverified(s: &mut Raft, sys: &SyscallTable, index: Index) {
    s.ae_unverified = s.ae_unverified.saturating_add(1);
    if s.ae_unverified & 0x1F == 1 {
        log_p(
            sys,
            2,
            b"[raft] ae unverified p=",
            s.partition_id,
            (b" at=", index.min(u32::MAX as u64) as u32),
            (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
        );
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Publish this node's quorum-durable horizon so `flow` can release
/// acknowledgements here, whether or not this node is the leader.
///
/// Under DUR_STRICT / DUR_GROUP_FSYNC the commit gate is already
/// `min(quorum_match, durable_index)`, so `commit_index` cannot run ahead
/// of quorum durability and a follower inherits the leader's
/// determination through AppendEntries. Under DUR_RELAXED the self match
/// slot seeds on append and commit CAN outrun fsync, so nothing is
/// emitted and relaxed compositions keep their existing behaviour.
///
/// Best-effort: `flow` holds a monotonic max, so a dropped frame is
/// recovered by the next commit advance.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per the module ABI.
pub(super) unsafe fn emit_durable_horizon(s: &Raft, sys: &SyscallTable) {
    if s.out_durable_horizon < 0 || s.durability_mode == DUR_RELAXED {
        return;
    }
    if !wire_channels::writable(sys, s.out_durable_horizon) {
        return;
    }
    let mut buf = [0u8; wire::DURABILITY_PROOF_LEN];
    wire::encode_durability_proof(
        &mut buf,
        s.partition_id,
        s.current_term,
        s.commit_index,
        s.self_id,
    );
    wire_channels::channel_write_msg(sys, s.out_durable_horizon, wire::MSG_DURABILITY_PROOF, &buf);
}

pub(super) unsafe fn advance_follower_commit(s: &mut Raft, sys: &SyscallTable, leader_commit: u64) {
    let new_commit = leader_commit.min(s.last_log_index);
    if new_commit <= s.commit_index {
        return;
    }
    s.commit_index = new_commit;
    // E6 seam (was MSG_COMMITTED_BATCH on `commit_advanced`): raise the
    // apply-horizon latch — always deliverable, no writability gate.
    s.apply_horizon_out.raise(s.current_term, new_commit);
    emit_durable_horizon(s, sys);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn send_append_response(
    s: &mut Raft,
    sys: &SyscallTable,
    success: bool,
    busy: bool,
) {
    send_append_response_at(s, sys, success, busy, s.last_log_index);
}

/// As `send_append_response`, but reporting an explicit index — used by
/// the idempotent-retransmit ACK, whose verification covers only the
/// retransmitted entry, not the whole tip.
///
/// # Safety
///
/// As `send_append_response`.
pub(super) unsafe fn send_append_response_at(
    s: &mut Raft,
    sys: &SyscallTable,
    success: bool,
    busy: bool,
    ack_index: Index,
) {
    let mut resp = [0u8; wire::AE_RESP_LEN];
    wire::encode_append_entries_resp(
        &mut resp,
        s.current_term,
        ack_index,
        s.self_id,
        success,
        // The WAL fsyncs whatever the log holds, agreed or not; only the
        // agreed part is evidence for the leader.
        s.local_durable_index.min(verified_index(s)),
        busy,
    );

    // Route back to leader
    let target = if s.leader_id >= 0 {
        s.leader_id as u8
    } else {
        wire::TARGET_BROADCAST
    };
    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, target, wire::MSG_APPEND_ENTRIES_RESP, &resp);
    }
}
