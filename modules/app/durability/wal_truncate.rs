//! Conflict repair: the log cut after an index, and the segments past the cut
//! retired.

use super::*;

/// Take control frames from this slot's inbox until a trim or a
/// truncation is parked. Consensus's retention floor is applied as it is
/// met: it moves nothing on disk, and one arrives with every commit, so
/// making it wait for a quiet pipeline would flush every batch early.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn park_control(s: &mut Wal, sys: &SyscallTable) {
    let mut frame = [0u8; SMALL_FRAME];
    while s.parked_len == 0 {
        let Some((msg_type, plen)) = s.inbox_control.next(sys, &mut frame) else {
            return;
        };
        let plen = plen as usize;
        if msg_type == wire::MSG_COMPACTION_FLOOR && plen >= 10 {
            // `[kpg_id:u16][floor:u64]`. The kpg is the partition, which
            // is this slot's by routing; the floor is what matters.
            let mut floor = [0u8; 8];
            floor.copy_from_slice(&frame[2..10]);
            let floor = u64::from_le_bytes(floor);
            s.match_floor = (floor != FLOOR_RELEASE).then_some(floor);
        } else if (8..=s.parked.len()).contains(&plen) {
            s.parked[..plen].copy_from_slice(&frame[..plen]);
            s.parked_type = msg_type;
            s.parked_len = plen as u8;
        }
    }
}

/// Discard every entry strictly after `keep_through_index` (Raft §5.3
/// conflict repair). Trims the in-memory offset map and, for the live
/// segment, rewinds the write cursor to the end of `keep_through_index`'s
/// frame and writes a zero-length terminator so replay stops at the new
/// tail rather than reading the now-stale suffix. Committed entries are
/// immutable, so raft only ever calls this for an uncommitted tail — the
/// WAL does not (and cannot) re-derive commit_index, it trusts the caller.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines per
/// `fluxor_abi`.
pub(super) unsafe fn truncate_after(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_through_index: u64,
    req_id: u32,
) -> bool {
    // Already at or below the keep point. Either there was never
    // anything to discard, or this repeats a truncation that already
    // completed and whose ack was lost. Both are success — re-ack, or
    // the requester holds its old tip forever.
    if s.current_index <= keep_through_index {
        send_truncate_ack(s, sys, keep_through_index, req_id, true);
        return false;
    }

    // Locate the keep point. `keep == 0` discards the whole log (no frame
    // to rewind to). Otherwise the location ring answers while it still
    // covers the keep entry; an entry below the ring is still in a
    // durable segment, and the paced segment walk locates it across
    // steps with the truncation parked on it. A miss anywhere else — a
    // gap inside the ring, an index below the compaction floor, or the
    // in-memory posture, whose ring is its whole retention — means the
    // log does not hold the entry the requester keeps: refuse rather
    // than guess a rewind point, since a wrong one leaves the suffix on
    // disk for replay to resurrect.
    if keep_through_index == 0 {
        return truncate_at(s, sys, 0, 0, 0, keep_through_index, req_id);
    }
    // Nothing of the log is kept but the snapshot before it: rewind to
    // where its first entry starts.
    if keep_through_index == s.base_index {
        if let Some(first) = lookup_entry_loc(s, keep_through_index + 1) {
            return truncate_at(
                s,
                sys,
                first.seg_seq,
                first
                    .payload_offset
                    .saturating_sub(wal_seal::payload_lead(s)),
                s.base_term,
                keep_through_index,
                req_id,
            );
        }
    }
    match lookup_entry_loc(s, keep_through_index) {
        Some(loc) => truncate_at(
            s,
            sys,
            loc.seg_seq,
            loc.payload_offset + loc.payload_len + wal_seal::payload_trail(s),
            loc.term,
            keep_through_index,
            req_id,
        ),
        None => {
            if keep_through_index < s.entry_ring_min_index
                && keep_through_index >= s.compact_floor
                && !s.no_fs
                && !VOLATILE
            {
                begin_truncate_locate(s, sys, keep_through_index, req_id);
            } else {
                refuse_truncate_unlocatable(s, sys, keep_through_index, req_id);
            }
            false
        }
    }
}

/// Park a truncation on the segment walk: the keep point has left the
/// location ring, so its frame is located on disk the way a below-floor
/// entry request is. The walk preempts any entry request on it (the
/// requester re-asks), and the control channel is not drained past the
/// truncation until the walk answers. Raft holds its tip meanwhile; the
/// hold is bounded only by the correlated ack, so a long walk delays
/// repair without abandoning it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn begin_truncate_locate(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_through_index: u64,
    req_id: u32,
) {
    s.scan_found = false;
    s.scan_active = false;
    s.scan_target = 0;
    begin_entry_scan(s, sys, req_id, keep_through_index);
    s.scan_for_truncate = true;
    s.trunc_locating = true;
    s.trunc_locate_keep = keep_through_index;
    s.trunc_locate_req = req_id;
    dev_log(sys, 3, b"[wal] truncate locate".as_ptr(), 21);
}

/// Resume a parked truncation with the keep frame the walk located.
/// The walk's descriptor is dropped first: the keep segment is
/// reopened for writing by the truncation itself. Returns whether any
/// segment was retired here.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn resume_truncate(s: &mut Wal, sys: &SyscallTable) -> bool {
    let loc = s.scan_loc;
    let keep_through_index = s.trunc_locate_keep;
    let req_id = s.trunc_locate_req;
    s.scan_found = false;
    s.scan_target = 0;
    s.scan_for_truncate = false;
    s.trunc_locating = false;
    reset_scan_cursor(s, sys);
    if s.current_index <= keep_through_index {
        send_truncate_ack(s, sys, keep_through_index, req_id, true);
        return false;
    }
    truncate_at(
        s,
        sys,
        loc.seg_seq,
        loc.payload_offset + loc.payload_len + wal_seal::payload_trail(s),
        loc.term,
        keep_through_index,
        req_id,
    )
}

/// Refuse a truncation whose keep entry the log does not hold, and
/// latch fail-stop: the requester keeps an entry this log never had,
/// which no rewind point can reconcile.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn refuse_truncate_unlocatable(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_through_index: u64,
    req_id: u32,
) {
    s.fence_failed = true;
    s.write_errors = s.write_errors.saturating_add(1);
    dev_log(sys, 1, b"[wal] FATAL truncate unlocatable".as_ptr(), 32);
    send_truncate_ack(s, sys, keep_through_index, req_id, false);
}

/// Persist and publish a truncation whose keep frame is known: the
/// segment it ends in (`keep_seg`, 0 for a whole-log discard), the
/// cursor just past it, and its term.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn truncate_at(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_seg: u32,
    new_cursor: u32,
    new_term: Term,
    keep_through_index: u64,
    req_id: u32,
) -> bool {
    // ── Persist the new tail BEFORE publishing it ───────────────
    // The high-water, the offset rings and the scan cursor stay as the
    // requester last saw them until the new tail is on stable storage.
    // Within the current segment that is one terminator plus its fsync,
    // so a failure is a clean repeat. Across segments it also means
    // every discarded segment file is inert; that range is paced across
    // steps, and the descriptor, sequence and cursor the truncation
    // will publish are parked in the `retire_*` fields until it is, so
    // nothing observes a half-retired log as the live one.
    if keep_through_index == 0 || keep_seg != s.segment_seq {
        // The discarded suffix spans segment files beyond the current
        // one — a rewind of the current segment alone would leave the
        // suffix on disk for replay to resurrect.
        return begin_cross_segment_truncate(
            s,
            sys,
            keep_seg,
            new_cursor,
            keep_through_index,
            new_term,
            Some(req_id),
        );
    }
    // Within the current segment: a terminator at the new tail, then its
    // fsync. Both may be decided on later steps; the truncation is held in
    // `tc_*` and resumed (`continue_truncate`) until they are, and nothing
    // is staged or drained past it meanwhile.
    s.tc_active = true;
    s.tc_phase = TC_SEEK;
    s.tc_moved = 0;
    s.tc_cursor = new_cursor;
    s.tc_keep = keep_through_index;
    s.tc_term = new_term;
    s.tc_req = req_id;
    continue_truncate(s, sys);
    false
}

/// Resume an in-segment truncation: persist its terminator, then publish
/// it — or refuse it, untouched, if the terminator cannot be made
/// durable. Leaves `tc_active` set while a step is still undecided.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn continue_truncate(s: &mut Wal, sys: &SyscallTable) {
    if !s.tc_active {
        return;
    }
    match truncate_current_segment(s, sys, s.tc_cursor) {
        Step::Later => {}
        Step::Fail => {
            s.tc_active = false;
            s.truncate_failures = s.truncate_failures.saturating_add(1);
            dev_log(sys, 1, b"[wal] truncate not durable".as_ptr(), 26);
            send_truncate_ack(s, sys, s.tc_keep, s.tc_req, false);
        }
        Step::Done => {
            s.tc_active = false;
            publish_truncation(s, sys, s.tc_keep, s.tc_term);
            answer_truncation(s, sys, s.tc_keep, s.tc_req);
        }
    }
}

/// Publish a truncation whose new tail is durable: drop the discarded
/// suffix from the in-memory rings, move the high-water back to the keep
/// point and repoint the scan cursor. The caller answers the request.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn publish_truncation(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_through_index: u64,
    new_term: Term,
) {
    // Drop in-memory ring slots above the keep point so lookups and
    // entry-request serves no longer surface the discarded suffix. The
    // per-index walk is clamped to one ring revolution: past that, slots
    // repeat and a full-array sweep is both cheaper and complete.
    trim_term_boundaries(s, keep_through_index);
    trim_segment_starts(s, keep_through_index);
    if s.entry_ring_max_index > keep_through_index {
        let span = s.entry_ring_max_index - keep_through_index;
        if span >= ENTRY_LOC_RING_SIZE as u64 {
            for slot in s.entry_ring.iter_mut() {
                if slot.index > keep_through_index {
                    slot.index = 0;
                }
            }
        } else {
            let mut i = keep_through_index + 1;
            while i <= s.entry_ring_max_index {
                let loc_slot = (i & ENTRY_LOC_RING_MASK) as usize;
                if s.entry_ring[loc_slot].index == i {
                    s.entry_ring[loc_slot].index = 0;
                }
                i += 1;
            }
        }
        if span >= MEMORY_RING_SIZE as u64 {
            for m in s.memory_entries.iter_mut() {
                if m.index > keep_through_index {
                    m.index = 0;
                    m.body_len = 0;
                }
            }
        } else {
            let mut i = keep_through_index + 1;
            while i <= s.entry_ring_max_index {
                let slot = memory_slot(i);
                if s.memory_entries[slot].index == i {
                    s.memory_entries[slot].index = 0;
                    s.memory_entries[slot].body_len = 0;
                }
                i += 1;
            }
        }
    }
    s.entry_ring_max_index = keep_through_index;
    // A keep point below the ring's floor leaves the ring empty, every
    // slot swept above. The floor follows the tail, so the replacement
    // suffix is ring-served from its first entry instead of walked
    // until the log regrows past the old floor.
    if s.entry_ring_min_index > keep_through_index.saturating_add(1) {
        s.entry_ring_min_index = keep_through_index.saturating_add(1);
    }
    s.cfg.truncate(keep_through_index);
    s.cfg_dirty = true;

    s.current_index = keep_through_index;
    s.current_term = new_term;
    // The replacement suffix reuses indices and offsets the discarded one
    // held: it is sealed under a new incarnation, never the old one's.
    wal_seal::close_incarnation(s, sys);

    // Truncation rewrites the tail under the scan's ascending-order
    // assumption. Drop the warm cursor; an in-flight scan for a target
    // above the keep point is for a discarded entry (drop it without a
    // reply — the requester's next attempt resolves against the new
    // ring state), one at-or-below restarts from the oldest segment.
    s.scan_found = false;
    reset_scan_cursor(s, sys);
    if s.scan_active {
        if s.scan_target > keep_through_index {
            s.scan_active = false;
            s.scan_target = 0;
        } else {
            s.scan_seg = segment_for(s, s.scan_target);
        }
    }
}

/// Count a published truncation and tell its requester.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn answer_truncation(s: &mut Wal, sys: &SyscallTable, keep: u64, req_id: u32) {
    s.truncations = s.truncations.saturating_add(1);
    dev_log(sys, 3, b"[wal] truncate".as_ptr(), 14);
    send_truncate_ack(s, sys, keep, req_id, true);
}

/// Tell the requester of the retirement under way, if it has one, that it
/// was refused. The log's own cut stays owed and is tried again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn refuse_retirement(s: &mut Wal, sys: &SyscallTable) {
    if !s.retire_own {
        send_truncate_ack(s, sys, s.retire_keep_index, s.retire_req, false);
    }
}

/// Cut the log where replay stopped trusting it: terminate that segment
/// there and make every later one inert, so the next replay runs on into
/// what is appended from here. Left until the first append because a node
/// that must not append (a lone voter that lost entries) keeps the
/// evidence, and nothing needs the cut before then.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn begin_log_cut(s: &mut Wal, sys: &SyscallTable) {
    let (seg, at, index, term) = (s.cut_seg, s.cut_at, s.current_index, s.current_term);
    begin_cross_segment_truncate(s, sys, seg, at, index, term, None);
}

/// Persist the new tail inside the CURRENT segment: seek to the keep
/// point, write a zero-length frame terminator (4 bytes of 0, which
/// replay treats as end-of-segment), and fsync. `Done` once the
/// truncation is on stable storage; `Later` while a step awaits its
/// decision (the phase is kept in `tc_phase` and resumed); `Fail` when it
/// cannot be made durable. The cursor moves only on `Done`, so a failed
/// attempt is a clean repeat.
///
/// The in-memory retention posture (`no_fs`) has no on-disk suffix that
/// replay could resurrect: there is nothing to persist and nothing to
/// fail. A missing descriptor in any other posture is the opposite — a
/// disk segment whose suffix is untouched — so it refuses.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn truncate_current_segment(
    s: &mut Wal,
    sys: &SyscallTable,
    new_cursor: u32,
) -> Step {
    if s.no_fs {
        if s.cursor > s.seg_high_water {
            s.seg_high_water = s.cursor;
        }
        s.cursor = new_cursor;
        return Step::Done;
    }
    if s.file < 0 {
        // A disk segment with no descriptor: the open failed, is still
        // settling, or the descriptor is parked by a retirement. The
        // suffix is untouched on media either way.
        s.write_errors = s.write_errors.saturating_add(1);
        return Step::Fail;
    }
    if s.tc_phase == TC_SEEK {
        let rc = SysFs(sys).seek(s.file, u64::from(new_cursor));
        if later(rc) {
            return Step::Later;
        }
        if rc < 0 {
            s.write_errors = s.write_errors.saturating_add(1);
            return Step::Fail;
        }
        s.tc_moved = 0;
        s.tc_phase = TC_WRITE;
    }
    if s.tc_phase == TC_WRITE {
        let zero = [0u8; 4];
        let mut moved = s.tc_moved as usize;
        let io = fs_step::write_from(&SysFs(sys), WriteOp::Sync, s.file, &zero[..4], &mut moved);
        s.tc_moved = moved as u8;
        match io {
            Io::Later => return Step::Later,
            Io::Fail(_) | Io::End => {
                s.write_errors = s.write_errors.saturating_add(1);
                return Step::Fail;
            }
            Io::Done => s.tc_phase = TC_FSYNC,
        }
    }
    match sync_file(s, sys) {
        Step::Later => return Step::Later,
        Step::Fail => {
            s.write_errors = s.write_errors.saturating_add(1);
            return Step::Fail;
        }
        Step::Done => {}
    }
    // The next append seeks to the cursor itself and overwrites the
    // terminator just written.
    if s.cursor > s.seg_high_water {
        s.seg_high_water = s.cursor;
    }
    s.cursor = new_cursor;
    Step::Done
}

/// Answer a truncation request. The ack is the ONLY thing that lets the
/// requester rewind its tip, so a channel that cannot take it right now
/// parks the answer for `flush_truncate_ack` rather than dropping it.
/// There is one park slot, so a caller that leaves an answer parked must
/// not process another truncation until it is delivered.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn send_truncate_ack(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_through_index: u64,
    req_id: u32,
    durable: bool,
) {
    s.trunc_ack_pending = true;
    s.trunc_ack_index = keep_through_index;
    s.trunc_ack_req = req_id;
    s.trunc_ack_durable = durable;
    if durable {
        s.ledger_cut = Some(
            s.ledger_cut
                .map_or(keep_through_index, |k| k.min(keep_through_index)),
        );
        s.ledger_ack.1 = s.ledger_ack.1.min(keep_through_index);
    }
    flush_truncate_ack(s, sys);
}

/// Deliver a parked truncation ack if the output channel can take it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn flush_truncate_ack(s: &mut Wal, sys: &SyscallTable) {
    if !s.trunc_ack_pending {
        return;
    }
    if s.out_flushed < 0 {
        // No path back to the requester: it never entered the pending
        // state on this graph (truncation is opt-in via wiring), so
        // there is nobody to answer.
        s.trunc_ack_pending = false;
        return;
    }
    if !wire_channels::writable(sys, s.out_flushed) {
        return;
    }
    let mut buf = [0u8; wire::WAL_TRUNCATE_ACK_LEN];
    wire::encode_wal_truncate_ack(
        &mut buf,
        s.trunc_ack_index,
        s.trunc_ack_req,
        s.trunc_ack_durable,
    );
    if write_part(s, sys, s.out_flushed, wire::MSG_WAL_TRUNCATE_ACK, &buf) > 0 {
        s.trunc_ack_pending = false;
    }
}

/// Begin a cross-segment truncation: the keep point lives in an older
/// segment (`keep_seg`), or the whole log is discarded (`keep_seg ==
/// 0`). The terminator lands in the keep segment itself, and every
/// segment file above it must be made replay-inert, else a crash after
/// this conflict repair resurrects the discarded suffix at replay.
///
/// The keep segment's terminator (`retire_prep`) and the retirement of
/// the range are both paced by `continue_retirement`, so this returns
/// with the write state parked rather than published: `s.file` stays
/// withheld and `s.segment_seq`/`s.cursor` keep addressing the
/// pre-truncation segment, which nothing may write through while
/// `retire_active` holds. Returns whether any segment was retired here.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn begin_cross_segment_truncate(
    s: &mut Wal,
    sys: &SyscallTable,
    keep_seg: u32,
    new_cursor: u32,
    keep_through_index: u64,
    new_term: Term,
    req_id: Option<u32>,
) -> bool {
    // The live segment is quiescent (every batch fenced, no ticket
    // outstanding), so nothing its close would drop is owed durability.
    if s.file >= 0 {
        SysFs(sys).close(s.file);
        s.file = -1;
    }
    let old_seq = s.segment_seq;

    if keep_seg == 0 {
        // Whole-log discard: every segment is retired and appends
        // continue in a FRESH file at the next seq — never a stale file
        // reused in place.
        s.retire_file = -1;
        s.retire_seq = old_seq.saturating_add(1);
        s.retire_cursor = 0;
        s.retire_high_water = 0;
        s.retire_fresh = true;
        s.retire_from = s.oldest_segment_seq;
        s.retire_through = old_seq;
        s.retire_prep = PREP_DONE;
    } else {
        // Re-open the keep segment for writing, learn its physical
        // extent (the stale-suffix high-water), and persist the
        // terminator at the new tail before anything is deleted.
        s.retire_file = -1;
        s.retire_seq = keep_seg;
        s.retire_cursor = new_cursor;
        s.retire_high_water = new_cursor;
        s.retire_fresh = false;
        s.retire_from = keep_seg.saturating_add(1);
        s.retire_through = old_seq;
        s.retire_prep = PREP_OPEN;
        s.retire_moved = 0;
    }

    s.retire_active = true;
    s.retire_partial = false;
    s.retire_keep_index = keep_through_index;
    s.retire_keep_term = new_term;
    s.retire_req = req_id.unwrap_or(0);
    s.retire_own = req_id.is_none();
    continue_retirement(s, sys)
}

/// The keep segment could not take its terminator: the discarded suffix
/// would replay as valid after a crash. Fail-stop (see `fence_failed`)
/// and refuse the truncation; nothing of the range was retired.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn refuse_retire_prep(s: &mut Wal, sys: &SyscallTable, what: &[u8]) {
    if s.retire_file >= 0 {
        SysFs(sys).close(s.retire_file);
        s.retire_file = -1;
    }
    s.retire_active = false;
    s.retire_prep = PREP_DONE;
    s.fence_failed = true;
    s.write_errors = s.write_errors.saturating_add(1);
    dev_log(sys, 1, what.as_ptr(), what.len());
    s.truncate_failures = s.truncate_failures.saturating_add(1);
    dev_log(sys, 1, b"[wal] truncate not durable".as_ptr(), 26);
    refuse_retirement(s, sys);
}

/// Persist the terminator at a cross-segment truncation's keep point:
/// reopen the keep segment, learn its extent, write the terminator,
/// fsync it, fence its name. Each phase's request is re-asked unchanged
/// until decided. `Done` once the keep segment's new tail is durable.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn continue_retire_prep(s: &mut Wal, sys: &SyscallTable) -> Step {
    loop {
        match s.retire_prep {
            PREP_OPEN => {
                let mut path = [0u8; WAL_PATH_MAX];
                let plen = encode_segment_path(
                    s.partition_id,
                    s.retire_seq,
                    s.root_path != 0,
                    &s.dir,
                    &mut path,
                );
                let file = SysFs(sys).open_create(&path[..plen]);
                if later(file) {
                    return Step::Later;
                }
                if file < 0 {
                    refuse_retire_prep(s, sys, b"[wal] FATAL truncate reopen");
                    return Step::Fail;
                }
                s.retire_file = file;
                s.retire_prep = PREP_STAT;
            }
            PREP_STAT => {
                let mut stat_buf = [0u8; stat::LEN];
                let rc = SysFs(sys).stat(s.retire_file, &mut stat_buf);
                if later(rc) {
                    return Step::Later;
                }
                let size = if rc < 0 { 0 } else { stat_size(&stat_buf) };
                s.retire_high_water = size.max(s.retire_cursor);
                s.retire_prep = PREP_SEEK;
            }
            PREP_SEEK => {
                let rc = SysFs(sys).seek(s.retire_file, u64::from(s.retire_cursor));
                if later(rc) {
                    return Step::Later;
                }
                if rc < 0 {
                    refuse_retire_prep(s, sys, b"[wal] FATAL truncate term write");
                    return Step::Fail;
                }
                s.retire_moved = 0;
                s.retire_prep = PREP_WRITE;
            }
            PREP_WRITE => {
                let zero = [0u8; 4];
                let mut moved = s.retire_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.retire_file,
                    &zero[..4],
                    &mut moved,
                );
                s.retire_moved = moved as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => s.retire_prep = PREP_FSYNC,
                    Io::Fail(_) | Io::End => {
                        refuse_retire_prep(s, sys, b"[wal] FATAL truncate term write");
                        return Step::Fail;
                    }
                }
            }
            PREP_FSYNC => {
                let rc = SysFs(sys).fsync(s.retire_file);
                if later(rc) {
                    return Step::Later;
                }
                if rc != 0 {
                    refuse_retire_prep(s, sys, b"[wal] FATAL truncate term write");
                    return Step::Fail;
                }
                s.retire_prep = PREP_NAME;
            }
            PREP_NAME => {
                let mut path = [0u8; WAL_PATH_MAX];
                let plen = encode_segment_path(
                    s.partition_id,
                    s.retire_seq,
                    s.root_path != 0,
                    &s.dir,
                    &mut path,
                );
                match publish_name(s, sys, &mut path, plen) {
                    Step::Later => return Step::Later,
                    Step::Fail => {
                        refuse_retire_prep(s, sys, b"[wal] FATAL truncate term write");
                        return Step::Fail;
                    }
                    // The next append seeks to the cursor itself and
                    // overwrites the terminator just written.
                    Step::Done => s.retire_prep = PREP_DONE,
                }
            }
            _ => return Step::Done,
        }
    }
}

/// Paced physical side of a truncation's segment retirement, mirroring
/// `continue_compaction`: at most `COMPACT_UNLINKS_PER_STEP` files per
/// step, each an UNLINK plus a directory fence (or the open/terminate/
/// fence fallback), each resumed across steps until its provider calls
/// are decided.
///
/// The write state parked by `begin_cross_segment_truncate` is handed
/// back — and the truncation published and acked — only once the keep
/// segment's terminator is durable and the whole range is inert: a
/// segment that survives replays the very suffix the truncation removed.
///
/// A segment that cannot be retired ends the attempt if nothing in the
/// range has gone yet: the log is untouched, so the request is refused
/// and a retry is a clean repeat. Once part of the range is inert a
/// clean repeat no longer exists — the retirement stays armed and
/// retries that segment every step, and `fence_failed` fail-stops new
/// appends because the on-disk log now has a hole above the keep point
/// that only a completed retirement or a restart resolves.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn continue_retirement(s: &mut Wal, sys: &SyscallTable) -> bool {
    if !s.retire_active {
        return false;
    }
    if s.retire_prep != PREP_DONE && continue_retire_prep(s, sys) != Step::Done {
        return false;
    }
    let mut retired = 0usize;
    while s.retire_from <= s.retire_through && retired < COMPACT_UNLINKS_PER_STEP {
        match invalidate_segment(s, sys, s.retire_from) {
            Step::Later => return retired > 0,
            Step::Fail => {
                if s.retire_partial {
                    s.fence_failed = true;
                    return retired > 0;
                }
                // Nothing retired: hand the pre-truncation state back
                // untouched and refuse.
                if s.retire_file >= 0 {
                    SysFs(sys).close(s.retire_file);
                    s.retire_file = -1;
                }
                s.retire_active = false;
                s.truncate_failures = s.truncate_failures.saturating_add(1);
                dev_log(sys, 1, b"[wal] truncate not durable".as_ptr(), 26);
                refuse_retirement(s, sys);
                return false;
            }
            Step::Done => {}
        }
        s.retire_partial = true;
        s.retire_from = s.retire_from.saturating_add(1);
        retired += 1;
    }
    if s.retire_from <= s.retire_through {
        return retired > 0; // more of the range next step
    }

    // The range is inert: adopt the parked write state and publish.
    s.file = s.retire_file;
    s.segment_seq = s.retire_seq;
    s.cursor = s.retire_cursor;
    s.seg_high_water = s.retire_high_water;
    if s.retire_fresh {
        // Every prior segment is gone: the floor must follow the fresh
        // seq, or compaction and the below-floor scan keep addressing
        // files that no longer exist.
        s.oldest_segment_seq = s.segment_seq;
        s.fixed_segment_active = false;
    }
    s.retire_file = -1;
    s.retire_active = false;
    s.retire_partial = false;
    // Either way nothing untrusted is left above the keep point.
    s.cut_seg = 0;
    publish_truncation(s, sys, s.retire_keep_index, s.retire_keep_term);
    if s.retire_own {
        dev_log(sys, 2, b"[wal] cut damaged end".as_ptr(), 21);
    } else {
        answer_truncation(s, sys, s.retire_keep_index, s.retire_req);
    }
    retired > 0
}

/// Make a discarded segment file replay-inert: unlink it where the
/// provider supports it; otherwise (or on unlink failure) overwrite its
/// first frame header with a zero-length terminator so replay stops at
/// offset 0 even though the file still exists.
///
/// Close the held serve-path read file if it is on segment `seq`, which is
/// about to be unlinked or rewritten. A serve reading through it is
/// abandoned without a reply (the requester re-asks): the descriptor
/// number may be handed out again once closed.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn drop_serve_file(s: &mut Wal, sys: &SyscallTable, seq: u32) {
    if s.sv_active && s.sv_loc.seg_seq == seq {
        end_serve(s, sys);
    }
    if s.serve_file >= 0 && s.serve_seg == seq {
        SysFs(sys).close(s.serve_file);
        s.serve_file = -1;
    }
}

/// Reset the segment-invalidation machine.
pub(super) fn rm_reset(s: &mut Wal) {
    s.rm_phase = RM_START;
    s.rm_file = -1;
    s.rm_moved = 0;
    s.rm_unlinked = false;
    s.rm_taken = false;
}

/// Close the invalidation's terminator descriptor, if open.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn rm_close(s: &mut Wal, sys: &SyscallTable) {
    if s.rm_file >= 0 {
        SysFs(sys).close(s.rm_file);
        s.rm_file = -1;
    }
}

/// The invalidation of `rm_seq` failed: count, log, reset.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn rm_fail(s: &mut Wal, sys: &SyscallTable) -> Step {
    rm_close(s, sys);
    rm_reset(s);
    s.write_errors = s.write_errors.saturating_add(1);
    dev_log(sys, 3, b"[wal] invalidate FAIL".as_ptr(), 21);
    Step::Fail
}

/// Retirement is only complete once the REMOVAL of the name is itself
/// durable: an unlink whose directory entry stays in a volatile cache
/// resurrects the segment after a power cut, and the discarded suffix
/// replays as valid. So the unlink is followed by the same name fence
/// that publishes a creation, and a segment whose removal cannot be
/// fenced falls through to the terminator path rather than being
/// reported retired.
///
/// A step machine over `rm_*`: each request is re-asked unchanged until
/// the provider decides it. An `UNLINK` that was taken (`IN_PROGRESS`)
/// and whose decision the provider then dropped answers `NOT_FOUND` when
/// re-asked — the removal it started has happened, and that is read as
/// the unlink succeeding, not as an absent segment. `Done` once segment
/// `seq` is inert by a durable name operation.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn invalidate_segment(s: &mut Wal, sys: &SyscallTable, seq: u32) -> Step {
    if s.rm_seq != seq || s.rm_phase == RM_START {
        rm_close(s, sys);
        rm_reset(s);
        s.rm_seq = seq;
        drop_serve_file(s, sys, seq);
        if !ensure_fs_caps(s, sys) {
            return Step::Later;
        }
        s.rm_phase = if fs_unlink_supported(s, sys) {
            RM_UNLINK
        } else {
            RM_PROBE
        };
    }
    let mut path = [0u8; WAL_PATH_MAX];
    let plen = encode_segment_path(s.partition_id, seq, s.root_path != 0, &s.dir, &mut path);
    loop {
        match s.rm_phase {
            RM_UNLINK => {
                let rc = SysFs(sys).unlink(&path[..plen]);
                if rc == answer::IN_PROGRESS {
                    s.rm_taken = true;
                }
                if later(rc) {
                    return Step::Later;
                }
                s.rm_phase = if rc == 0 || (rc == answer::NOT_FOUND && s.rm_taken) {
                    RM_UNAME
                } else {
                    RM_PROBE
                };
            }
            RM_UNAME => match publish_name(s, sys, &mut path, plen) {
                Step::Later => return Step::Later,
                Step::Done => {
                    rm_reset(s);
                    return Step::Done;
                }
                Step::Fail => {
                    // Gone from the live namespace, but the removal is
                    // not fenced: the name can come back. Mint it again
                    // below so what comes back is inert.
                    s.rm_unlinked = true;
                    s.rm_phase = RM_PROBE;
                }
            },
            RM_PROBE => {
                // A name that is not there is already inert — unless this
                // machine is what removed it. Probe with the read-only
                // opener, which answers NOT_FOUND rather than minting the
                // file, so that a refusal from the write tier below can be
                // read as what it is: a failing FS, not an absent segment.
                // Retirement answers a durability question, and a dying
                // provider must not be able to report every segment
                // retired.
                let probe = SysFs(sys).open(&path[..plen]);
                if later(probe) {
                    return Step::Later;
                }
                if probe >= 0 {
                    SysFs(sys).close(probe);
                } else if probe == answer::NOT_FOUND && !s.rm_unlinked {
                    rm_reset(s);
                    return Step::Done;
                }
                s.rm_phase = RM_CREATE;
            }
            RM_CREATE => {
                let file = SysFs(sys).open_create(&path[..plen]);
                if later(file) {
                    return Step::Later;
                }
                if file < 0 {
                    return rm_fail(s, sys);
                }
                s.rm_file = file;
                s.rm_phase = RM_SEEK;
            }
            RM_SEEK => {
                let rc = SysFs(sys).seek(s.rm_file, 0);
                if later(rc) {
                    return Step::Later;
                }
                if rc < 0 {
                    return rm_fail(s, sys);
                }
                s.rm_moved = 0;
                s.rm_phase = RM_WRITE;
            }
            RM_WRITE => {
                let zero = [0u8; 4];
                let mut moved = s.rm_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.rm_file,
                    &zero[..4],
                    &mut moved,
                );
                s.rm_moved = moved as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => s.rm_phase = RM_FSYNC,
                    Io::Fail(_) | Io::End => return rm_fail(s, sys),
                }
            }
            RM_FSYNC => {
                // The terminator's durability is fenced BEFORE the close:
                // CLOSE never waits and reports no write-back failure.
                let rc = SysFs(sys).fsync(s.rm_file);
                if later(rc) {
                    return Step::Later;
                }
                if rc != 0 {
                    return rm_fail(s, sys);
                }
                rm_close(s, sys);
                s.rm_phase = RM_CNAME;
            }
            RM_CNAME => {
                // The open-create may have minted this name (unlink
                // succeeded, its fence did not; or the file was already
                // gone). Publishing it costs one directory fence and makes
                // the inert file itself durable.
                match publish_name(s, sys, &mut path, plen) {
                    Step::Later => return Step::Later,
                    Step::Done => {
                        rm_reset(s);
                        return Step::Done;
                    }
                    Step::Fail => {
                        rm_reset(s);
                        s.write_errors = s.write_errors.saturating_add(1);
                        return Step::Fail;
                    }
                }
            }
            _ => {
                rm_reset(s);
                return Step::Later;
            }
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn compact_before(s: &mut Wal, sys: &SyscallTable, before_index: u64) {
    if before_index == 0 {
        return;
    }
    // Everything up to the snapshot's index is committed: its config
    // entries are the base now.
    if before_index <= s.current_index {
        s.cfg.fold_through(before_index);
    }
    // `before_index` is the snapshot's index. Whatever the floors keep
    // below it, replay after a restart can start at the segment that
    // holds it: the snapshot covers the state, and the older segments
    // are content the scan path reads on demand.
    if let Some(loc) = lookup_entry_loc(s, before_index) {
        persist_replay_start(s, sys, loc.seg_seq);
    }
    // The floors bound the trim, not the snapshot that requested it.
    // Entries at or above the lowest floor are still wanted — by a
    // consumer inside its retention window, or by a voter that has not
    // matched them — so the trim point comes down to the floor and the
    // snapshot above it stands.
    let before_index = match retention_floor_index(s) {
        Some(floor) if floor < before_index => {
            s.compact_floored = s.compact_floored.wrapping_add(1);
            floor
        }
        _ => before_index,
    };
    if before_index == 0 {
        return;
    }
    // Bump the floor index in the in-memory ring so we stop serving
    // entries below it even if the ring slots still hold them.
    if before_index > s.entry_ring_min_index {
        s.entry_ring_min_index = before_index;
    }
    // Record the compaction floor so below-floor requests for indices
    // this trim covers fail fast (loudly) instead of scanning segments
    // that are about to be (or already were) deleted.
    if before_index > s.compact_floor {
        s.compact_floor = before_index;
    }
    // An active scan for a now-compacted target is unservable.
    if s.scan_active && s.scan_target < before_index {
        fail_entry_scan(s, sys);
    }
    // Drop segments whose max-index is strictly below the requested
    // floor. The current write segment is exempt — we never delete it
    // while we're still appending to it.
    //
    // A segment is safe to drop ONLY if EVERY entry it holds is below
    // the floor. The boundary segment — where the floor falls
    // mid-segment — also holds the first entries of the live tail, so
    // dropping it for its reclaimable half destroys acked, committed,
    // unsnapshotted state. Find the lowest segment holding any
    // at-or-above-floor entry; only segments strictly below BOTH that
    // and the live one may be dropped.
    let mut max_below: u32 = 0;
    let mut min_keep_seq: u32 = u32::MAX;
    for slot in s.entry_ring.iter() {
        if slot.index == 0 {
            continue;
        }
        if slot.index < before_index {
            if slot.seg_seq > max_below {
                max_below = slot.seg_seq;
            }
        } else if slot.seg_seq < min_keep_seq {
            min_keep_seq = slot.seg_seq;
        }
    }
    let mut max_safe_seq_to_drop = max_below.min(s.segment_seq.saturating_sub(1));
    if min_keep_seq != u32::MAX && max_safe_seq_to_drop >= min_keep_seq {
        max_safe_seq_to_drop = min_keep_seq.saturating_sub(1);
    }
    // The segment an owed cut lands in stays until the cut has been made.
    if s.cut_seg != 0 {
        max_safe_seq_to_drop = max_safe_seq_to_drop.min(s.cut_seg - 1);
    }
    if max_safe_seq_to_drop == 0 {
        return;
    }
    // Segments are about to be deleted: the scan cursor (and any
    // located-but-undelivered reply) may reference one of them. Drop
    // the cursor and re-point it at the post-trim oldest segment; an
    // in-flight scan for a surviving target restarts from there.
    s.scan_found = false;
    reset_scan_cursor(s, sys);
    // Record the deletion target; `continue_compaction` (called every
    // step) persists the floor first and then unlinks a few segments per
    // step, so a deep trim never blows the step budget on synchronous
    // FS_UNLINK calls.
    if max_safe_seq_to_drop > s.compact_pending_to {
        s.compact_pending_to = max_safe_seq_to_drop;
    }
    continue_compaction(s, sys);
}
