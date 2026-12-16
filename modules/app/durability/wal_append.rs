//! The write path: entries staged, flushed and fsynced, segments opened,
//! rotated and closed, and a full disk reported.

use super::*;

/// Tell raft which index this WAL will accept next, so it can resync its tip
/// instead of diverging silently. Best-effort: a full output channel just
/// means the next `recover_continuity` pass re-sends it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid `&SyscallTable`
/// per the module ABI.
pub(super) unsafe fn emit_wal_reject(s: &mut Wal, sys: &SyscallTable, expected: u64) {
    if s.out_flushed < 0 {
        return;
    }
    if !wire_channels::writable(sys, s.out_flushed) {
        return;
    }
    let mut buf = [0u8; 8];
    wire::encode_wal_reject(&mut buf, expected);
    write_part(s, sys, s.out_flushed, wire::MSG_WAL_REJECT, &buf);
}

pub(super) unsafe fn process_entries(s: &mut Wal, sys: &SyscallTable) {
    // Continuity is fail-closed but RECOVERABLE. On a hole the WAL must NOT
    // stop draining: raft reads a full input channel as transient WAL-busy and
    // latches `flush_deferred`, which suspends intake with no error anywhere.
    // Instead it emits `MSG_WAL_REJECT` (the index it wants next) and keeps
    // discarding until raft replays from `expected`. Discarded records are
    // uncommitted by construction — never acked, so no quorum counted them
    // durable. `current_index` never advances across the hole, so no
    // high-water is ever acked across one.

    // An async durability fence is outstanding for the current batch. Do NOT
    // stage new records: they would advance `pending_max_index` past what the
    // fence covers, so the pending FsyncAck would falsely claim them durable.
    // The record waits in the input channel (backpressure) until the fence
    // resolves and the batch resets; `flush_batch` keeps polling it each step.
    //
    // Pipelined mode (`fence_depth > 1`) lifts this: each in-flight fence
    // snapshots its own covered high-water into `fence_ring`, so staging past
    // an outstanding fence is safe. Backpressure only when the ring is full.
    if s.fence_failed {
        return;
    } // latched fail-stop: hold intake, no acks
      // A sequence that owns the live descriptor is resumed before anything
      // is staged: a rotation awaiting its fsync (the next record belongs in
      // the NEXT segment), a truncation persisting its terminator (the
      // cursor is about to move), or a staged replay terminator not yet
      // written (a record staged behind it would sit after the terminator).
    if s.rotating || s.tc_active || s.staged_terminator {
        return;
    }
    // A full segment takes nothing more: its pipeline drains, and it is
    // closed only once no fence ticket is outstanding against it (a
    // ticket dies with its descriptor). Holding intake for that one drain
    // is what keeps a segment bounded under sustained pipelined load —
    // staging past the limit would keep a fence in flight forever, and
    // the segment would never be quiescent enough to rotate.
    if s.file >= 0 && s.cursor >= s.segment_limit && !rotate_before_append(s, sys) {
        return;
    }
    if s.fs_async && s.fence_depth > 1 {
        let depth = (s.fence_depth as usize).min(FENCE_RING_MAX);
        if (s.fence_ring_count as usize) >= depth {
            return;
        }
    } else if s.fence_pending || s.sync_pending {
        // The batch's fence (async) or fsync (sync) is undecided: a record
        // staged now would raise `pending_max_index` past what it covers.
        return;
    }

    // Check input readiness. The frames live in THIS slot's inbox, not
    // on the channel — the module's intake demux drains the channel
    // into per-slot inboxes before any slot steps, so gating on the
    // channel here would see it already empty and never pop the inbox.
    if s.stashed_len == 0 && s.inbox_entries.is_empty() {
        return;
    }

    // Output back-pressure: only block when out_flushed is wired AND
    // currently not writable. An unwired output (`out_flushed < 0`,
    // e.g. a partitioned graph that hasn't built the per-partition
    // commit pipeline yet) shouldn't gate disk durability — the WAL's
    // job is to write entries, the FsyncAck is a downstream
    // optimisation. Skipping the ack is fine; skipping the write
    // would silently drop committed log entries.
    if s.out_flushed >= 0 && !wire_channels::writable(sys, s.out_flushed) {
        return;
    }

    // Read entry — unless `msg_buf` still holds one we consumed but could not
    // stage last step (see the stash points below). Re-driving it here is what
    // makes the consume-then-fail paths lossless.
    let plen: u16 = if s.stashed_len > 0 {
        let n = s.stashed_len;
        s.stashed_len = 0;
        n
    } else {
        // Pre-routed by the module's intake demux into THIS slot's
        // inbox, so nothing here belongs to another group.
        let Some((msg_type, plen)) = s.inbox_entries.next(sys, &mut s.msg_buf) else {
            return;
        };
        // The entry stream is multiplexed: raft also publishes its quorum
        // configuration here, so the ledger tallies each entry's acks
        // under the configuration ahead of it in the stream. Lift it to
        // the latch and yield the step — the next step reads the
        // following entry.
        if msg_type == wire::MSG_QUORUM_CONFIG {
            if let Some(c) = wire::decode_quorum_config(&s.msg_buf[..plen as usize]) {
                s.quorum_out = Some(c);
            }
            return;
        }
        if msg_type != wire::MSG_WAL_ENTRY {
            return;
        }
        plen
    };

    let payload_len = plen as usize;
    // Slice to the declared payload: `msg_buf` outlives each message,
    // so a short frame must not read the last one's tail.
    let Some((term, index)) = wire::decode_term_index(&s.msg_buf[..payload_len]) else {
        return;
    };

    let expected = s.current_index.saturating_add(1);
    if index != expected {
        // Commit only the valid contiguous prefix already staged, then latch
        // closed. This record is deliberately not reflected in cursor/index,
        // so `current_index` never crosses the hole and no high-water is ever
        // acked across it.
        if s.has_batch {
            flush_batch(s, sys);
        }
        if !s.continuity_fault {
            // Count the BREAK, not every record discarded behind it — the
            // counter stays "how many times continuity was lost".
            s.continuity_errors = s.continuity_errors.saturating_add(1);
            s.continuity_fault = true;
            s.fault_expected = expected;
            s.fault_got = index;
            dev_log(sys, 1, b"[wal] continuity FAIL".as_ptr(), 21);
        }
        // Re-assert on every discard: a reject dropped by a momentarily full
        // output channel must not strand raft waiting for a resync hint.
        emit_wal_reject(s, sys, expected);
        return;
    }
    if s.continuity_fault {
        // Raft resynced to our tip and replayed from the right index.
        s.continuity_fault = false;
        dev_log(sys, 3, b"[wal] continuity resync".as_ptr(), 23);
    }
    if s.cut_seg != 0 {
        s.stashed_len = plen;
        begin_log_cut(s, sys);
        return;
    }

    // Frame: [entry_len: u32 LE] [crc32c: u32 LE] [entry_data]. The CRC32C
    // covers the payload bytes so replay can tell a torn payload from a
    // valid entry. The payload offset (after the 8-byte header) is tracked
    // so MSG_WAL_ENTRY_REQUEST can read it back. In group mode the FS_FSYNC
    // is deferred to flush_batch — acking before that fsync would claim
    // durability that doesn't yet hold on disk.

    // A fixed segment's physical capacity is exactly `segment_limit + 4`
    // (records + live-tail terminator), so rotate BEFORE a frame that would
    // cross the limit: an overshooting append short-writes and the flush
    // retries the same overshooting batch forever. EOF-sized segments keep
    // the grow-then-rotate path below.
    let frame_len = wal_seal::frame_len(s, payload_len);
    if s.fixed_segment_active
        && s.cursor > 0
        && s.cursor.saturating_add(frame_len as u32).saturating_add(4) > s.segment_limit
        && !rotate_before_append(s, sys)
    {
        // The segment cannot be closed this step — a batch or a fence is
        // still in flight, or the rotation's fsync is undecided. The record
        // is already out of the channel; stash and re-drive next step.
        s.stashed_len = plen;
        s.stashed_holds = s.stashed_holds.saturating_add(1);
        return;
    }

    // A new key epoch starts at a segment boundary: close the current
    // segment first, so no segment holds frames of two epochs by
    // rotation (a truncation back into an older segment still can).
    if wal_seal::boundary_wanted(s) && s.cursor > 0 && !rotate_before_append(s, sys) {
        s.stashed_len = plen;
        s.stashed_holds = s.stashed_holds.saturating_add(1);
        return;
    }

    let entry_payload_offset = s.cursor.saturating_add(wal_seal::payload_lead(s));
    ensure_segment_open(s, sys);
    if s.file < 0 {
        if s.no_fs {
            // Explicit ephemeral mode: retain the recent proposal body for
            // the same random-access gap-refetch contract as the disk path,
            // then acknowledge immediately (there is no durability barrier).
            let body_len = payload_len.saturating_sub(16).min(MEMORY_ENTRY_BODY_CAP);
            let slot = memory_slot(index);
            s.memory_entries[slot].index = index;
            s.memory_entries[slot].body_len = body_len as u16;
            if body_len > 0 {
                s.memory_entries[slot].body[..body_len]
                    .copy_from_slice(&s.msg_buf[16..16 + body_len]);
            }
            s.current_term = term;
            s.current_index = index;
            s.cursor = s.cursor.saturating_add(FRAME_HDR + payload_len as u32);
            s.entries_written = s.entries_written.saturating_add(1);
            s.bytes_written = s.bytes_written.saturating_add(payload_len as u64);
            record_entry_loc(s, index, term, 0, 0, payload_len as u32);
            note_config(s, index, 0, payload_len);
            note_ledger_ack(s, term, index);
            if s.out_flushed >= 0 {
                let mut ack_buf = [0u8; 17];
                wire::encode_fsync_ack(&mut ack_buf, term, index, s.self_id);
                write_part(s, sys, s.out_flushed, wire::MSG_FSYNC_ACK, &ack_buf);
                // Ephemeral mode has no fsync barrier — the ack above
                // IS the durability point (there is no disk state to
                // wait on). Same external signal as the disk path in
                // `flush_batch`.
                dev_log(sys, 3, b"[wal] entry ok".as_ptr(), 14);
            }
            return;
        }
        // No segment is open yet: between two of them for the usual step or
        // so, or for as long as opening fails, which the open counts and
        // logs. Nothing is acknowledged meanwhile. STASH it — this record is already out of the channel, and dropping
        // it would leave a hole that surfaces later as a continuity fault on
        // the NEXT record (which is then unrepairable once commit passes it).
        s.stashed_len = plen;
        s.stashed_holds = s.stashed_holds.saturating_add(1);
        return;
    }
    // Stage a complete record contiguously so group mode coalesces
    // several records into ONE provider write as well as one fsync,
    // rather than issuing separate header and body writes per entry.
    if frame_len > WRITE_BUF_SIZE {
        // Unstageable at any time (record larger than the whole write buffer).
        // Not a transient condition, so do NOT stash — that would spin. This
        // is a hard mis-sizing; fail closed and let the continuity fault
        // report it rather than silently losing the entry.
        s.write_errors = s.write_errors.saturating_add(1);
        return;
    }
    if s.write_pos as usize + frame_len > WRITE_BUF_SIZE {
        flush_batch(s, sys);
        if s.has_batch {
            // The buffer could not be drained this step (fsync in flight, ack
            // channel full, segment rolling). This record is already out of
            // the channel — stash and re-drive it next step. Dropping it
            // would leave `current_index` un-advanced, so the next record
            // arrives as `current_index + 2` and latches a continuity fault.
            s.stashed_len = plen as u16;
            s.stashed_holds = s.stashed_holds.saturating_add(1);
            return;
        }
    }
    let pos = s.write_pos as usize;
    if wal_seal::enabled(s) {
        // Sealed once, here: the staged bytes are what every write and
        // retry of this record sends, so a retry after an unknown outcome
        // repeats the identical ciphertext under the identical nonce.
        let ready = wal_seal::ensure_writable(s, sys);
        if ready != Step::Done || !wal_seal::seal_into(s, sys, pos, payload_len) {
            s.stashed_len = plen;
            s.stashed_holds = s.stashed_holds.saturating_add(1);
            // An allocator-state write still undecided is a hold, not an
            // error: the record is re-driven once it is adopted.
            if ready != Step::Later {
                s.write_errors = s.write_errors.saturating_add(1);
            }
            return;
        }
    } else {
        let crc = {
            let mut c = Crc32c::new();
            c.update(&s.msg_buf[..payload_len]);
            c.finalize()
        };
        s.write_buf[pos..pos + 4].copy_from_slice(&(payload_len as u32).to_le_bytes());
        s.write_buf[pos + 4..pos + 8].copy_from_slice(&crc.to_le_bytes());
        s.write_buf[pos + 8..pos + 8 + payload_len].copy_from_slice(&s.msg_buf[..payload_len]);
    }
    s.write_pos = (pos + frame_len) as u16;

    s.current_term = term;
    s.current_index = index;
    s.cursor += frame_len as u32;
    s.entries_written += 1;
    s.bytes_written += payload_len as u64;
    record_entry_loc(
        s,
        index,
        term,
        s.segment_seq,
        entry_payload_offset,
        payload_len as u32,
    );
    note_config(s, index, 0, payload_len);

    if !s.has_batch {
        s.batch_start_ms = dev_millis(sys);
        s.has_batch = true;
    }
    s.batch_fsynced = false;
    if index >= s.pending_max_index {
        s.pending_max_index = index;
        s.pending_max_term = term;
    }
    s.pending_count = s.pending_count.saturating_add(1);

    // Per-append staging signal, mode-exclusive: `fsync_mode == 0`
    // (per-entry) always flushes this same append immediately below,
    // so "staged" and "durable" coincide — log `entry ok`. Group
    // mode (`fsync_mode == 1`) may hold this entry in the pending
    // batch for a while, so "staged" is a distinct, weaker claim —
    // log `entry queued`; durability gets its own signal
    // (`[wal] group fsync`) from `flush_batch` once the batch
    // actually lands.
    if s.fsync_mode == 0 {
        dev_log(sys, 3, b"[wal] entry ok".as_ptr(), 14);
    } else {
        dev_log(sys, 3, b"[wal] entry queued".as_ptr(), 18);
    }

    // A truncate leaves stale bytes beyond the logical tail. Append a replay
    // terminator to this staged write and flush it immediately; flush_batch
    // restores the file to `cursor` before the durability barrier.
    if s.cursor < s.seg_high_water {
        if s.write_pos as usize + 4 <= WRITE_BUF_SIZE {
            let p = s.write_pos as usize;
            s.write_buf[p..p + 4].fill(0);
            s.write_pos += 4;
            s.staged_terminator = true;
        }
    } else {
        s.seg_high_water = s.cursor;
    }

    if s.fsync_mode == 0 || s.pending_count >= s.group_max_pending || s.staged_terminator {
        flush_batch(s, sys);
    }

    // Segment rotation must flush any pending batch first so the ack
    // is ordered relative to the close. A segment that is not quiescent
    // yet is rotated by the step once it is (see `step`).
    if s.cursor >= s.segment_limit {
        let _ = rotate_before_append(s, sys);
    }
}

/// Nothing is in flight against the live segment: no staged batch, no
/// part-written batch, no fence or fsync undecided, no fence ticket
/// outstanding, no truncation persisting. Only then may it be closed —
/// a fence ticket dies with its descriptor.
pub(super) fn quiescent(s: &Wal) -> bool {
    !s.has_batch
        && s.write_pos == 0
        && !s.fence_pending
        && s.fence_ring_count == 0
        && !s.sync_pending
        && !s.tc_active
}

/// A flush is part-way through: bytes part-accepted, a terminator staged
/// for a write not yet complete, or a fence or fsync undecided. The step
/// resumes it every step rather than at the next group window.
pub(super) fn flush_in_flight(s: &Wal) -> bool {
    s.fence_pending || s.sync_pending || s.flush_moved > 0 || s.staged_terminator
}

/// Drain what is in flight and close the live segment so the next
/// append lands in a fresh one. True once the rotation is complete;
/// false while the batch, a fence, or the rotation's own fsync is still
/// undecided (the caller holds its record and the step resumes this).
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn rotate_before_append(s: &mut Wal, sys: &SyscallTable) -> bool {
    if s.rotating {
        return rotate_segment(s, sys);
    }
    if !quiescent(s) {
        flush_batch(s, sys);
        if !quiescent(s) {
            return false;
        }
    }
    rotate_segment(s, sys)
}

/// Close the current segment and advance to the next seq. The caller
/// must have drained any staged batch first (acks are ordered relative
/// to the close).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
///
/// Resumable: the old segment's fsync may be decided on a later step,
/// and until it is `rotating` holds staging (the next record belongs to
/// the next segment) and the step resumes this. Returns whether the
/// rotation is complete. Every acknowledged batch was already fenced, so
/// the fsync here only settles whatever reached the descriptor since;
/// its failure is counted, and the close goes ahead as it always has.
pub(super) unsafe fn rotate_segment(s: &mut Wal, sys: &SyscallTable) -> bool {
    s.rotating = true;
    if s.file >= 0 {
        match sync_file(s, sys) {
            Step::Later => return false,
            Step::Fail => {
                s.write_errors = s.write_errors.saturating_add(1);
                dev_log(sys, 3, b"[wal] rotate fsync FAIL".as_ptr(), 23);
            }
            Step::Done => {}
        }
    }
    s.rotating = false;
    s.rotations = s.rotations.saturating_add(1);
    close_segment(s, sys);
    wal_seal::close_incarnation(s, sys);

    note_trigger(s, s.current_term, s.current_index);
    if s.out_compaction >= 0 {
        let mut trig = [0u8; 16];
        wire::encode_term_index(&mut trig, s.current_term, s.current_index);
        wire_channels::channel_write_msg(
            sys,
            s.out_compaction,
            wire::MSG_SNAPSHOT_TRIGGER,
            &trig[..16],
        );
    }
    s.segment_seq += 1;
    s.cursor = 0;
    s.seg_high_water = 0;
    s.crc.reset();
    true
}

/// Fence-pipelined flush (config `fence_depth > 1`, async FS only).
///
/// Two phases per call:
///   1. Reap completed fences from the head of `fence_ring` (FIFO). Each
///      fence carries the (term, index) high-water it covers; on `durable`
///      we emit that MSG_FSYNC_ACK. A fenced-write failure is FATAL (withhold
///      the ack; commit never advances past a non-durable entry). If the ack
///      channel is full we stop and retry next step (the fence stays queued).
///   2. If a batch is staged and the ring has room (< effective depth), write
///      it (FS_WRITE_ASYNC) and open a new fence (FS_FSYNC_SUBMIT), snapshotting
///      the current cumulative high-water into the ring slot so subsequent
///      staging can't corrupt this fence's coverage.
///
/// Durability invariant preserved: an entry is acked only after its write is
/// on stable media, and acks are strictly in raft-log order (FIFO reap of a
/// monotonic, cumulative fence sequence). The write/seek/terminator logic
/// mirrors the single-fence `flush_batch` body exactly.
///
/// # Safety
/// As `flush_batch`: exclusive `&mut Wal` + a live `&SyscallTable`.
pub(super) unsafe fn flush_batch_pipelined(s: &mut Wal, sys: &SyscallTable) {
    // ── 1. Reap completed fences (oldest first → in-order acks). ──
    while s.fence_ring_count > 0 {
        let (ticket, max_index, max_term) = s.fence_ring[s.fence_ring_head as usize];
        let rc = SysFs(sys).fsync_poll(s.file, ticket);
        if rc == 1 || later(rc) {
            break; // oldest fence still in flight; nothing newer can be acked
        }
        if rc != 0 {
            // A fenced write FAILED — durability gap. Latch fail-stop (see
            // `fence_failed`); the flush entry point holds all further work.
            s.fence_failed = true;
            s.write_errors = s.write_errors.saturating_add(1);
            dev_log(
                sys,
                1,
                b"[wal] FATAL async durable-write failed".as_ptr(),
                38,
            );
            return;
        }
        // Durable — deliver to the ledger component, then emit this
        // fence's FsyncAck (retry next step if channel full).
        note_ledger_ack(s, max_term, max_index);
        if s.out_flushed >= 0 {
            if !wire_channels::writable(sys, s.out_flushed) {
                return; // ack channel full — keep the fence queued, retry later
            }
            let mut ack_buf = [0u8; 17];
            wire::encode_fsync_ack(&mut ack_buf, max_term, max_index, s.self_id);
            write_part(s, sys, s.out_flushed, wire::MSG_FSYNC_ACK, &ack_buf[..17]);
        }
        s.fence_ring_head = ((s.fence_ring_head as usize + 1) % FENCE_RING_MAX) as u8;
        s.fence_ring_count -= 1;
    }

    // ── 2. Submit a new fence for the staged batch if the ring has room. ──
    if !s.has_batch {
        return;
    }
    let depth = (s.fence_depth as usize).min(FENCE_RING_MAX);
    if (s.fence_ring_count as usize) >= depth {
        return; // fence ring full → backpressure; batch stays staged
    }

    // Fixed-segment replay terminator (mirrors the single-fence body).
    if s.fixed_segment_active && !s.staged_terminator {
        if s.write_pos as usize + 4 > WRITE_BUF_SIZE {
            s.write_errors = s.write_errors.saturating_add(1);
            dev_log(sys, 3, b"[wal] terminator overflow".as_ptr(), 25);
            return;
        }
        let p = s.write_pos as usize;
        s.write_buf[p..p + 4].fill(0);
        s.write_pos += 4;
        s.staged_terminator = true;
    }

    if s.write_pos > 0 && write_staged(s, sys, WriteOp::Async) != Step::Done {
        return;
    }

    // Open the durability fence covering everything written so far.
    let mut tb = [0u8; 8];
    let rc = SysFs(sys).fsync_submit(s.file, &mut tb);
    if later(rc) {
        // No fence slot free (or nothing could be opened without waiting):
        // no fence exists. The batch's bytes are already written
        // (write_pos == 0); retry the fence next step. The next fence is
        // cumulative, so it still covers these records and no ack is lost.
        return;
    }
    if rc != 0 {
        s.fence_failed = true;
        s.write_errors = s.write_errors.saturating_add(1);
        dev_log(sys, 1, b"[wal] FATAL fence submit failed".as_ptr(), 31);
        return;
    }
    let ticket = u64::from_le_bytes(tb);
    let tail = (s.fence_ring_head as usize + s.fence_ring_count as usize) % FENCE_RING_MAX;
    s.fence_ring[tail] = (ticket, s.pending_max_index, s.pending_max_term);
    s.fence_ring_count += 1;
    // Batch consumed — clear so process_entries stages the next one.
    s.has_batch = false;
    s.pending_count = 0;
    s.batch_fsynced = false;
}

/// Fsync the segment and emit one MSG_FSYNC_ACK for the batch high-water
/// (term, index). No-op on an empty batch.
///
/// The batch is only cleared once its ack is actually delivered (or there is
/// no `out_flushed` consumer). If the channel is full, the fsync still
/// happened — we mark `batch_fsynced` and keep the high-water so a later step
/// retries the ack without paying a second fsync. Dropping it here would stall
/// commit for a writer that then goes quiescent (the next ack can't subsume a
/// skipped one if there is no next ack). P1: failed WAL I/O acknowledgements.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn flush_batch(s: &mut Wal, sys: &SyscallTable) {
    // Probe the FS provider's async durable-write capability once, before the
    // first write is issued, so `fs_async` reflects the backend. Until the
    // provider can answer (it is still mounting) nothing is written: a batch
    // started on one tier must finish on it.
    if !ensure_fs_caps(s, sys) {
        return;
    }

    // A fence failure is a durability gap — latched fail-stop. No further
    // writes, fences, or acks; only a restart recovers (see `fence_failed`).
    if s.fence_failed {
        return;
    }

    // Fence-pipelined async path (config `fence_depth > 1`): keeps multiple
    // fences outstanding so throughput is device-bandwidth-bound rather than
    // 1/fence-latency. Runs every step (reaps even with no staged batch).
    if s.fs_async && s.fence_depth > 1 {
        flush_batch_pipelined(s, sys);
        return;
    }

    if !s.has_batch {
        return;
    }

    if !s.batch_fsynced {
        // ── Async fence poll ──────────────────────────────────────────
        // If a non-blocking durability fence is outstanding, poll it. This
        // is the seam that lets the fsync leave the scheduler step: the
        // write was submitted earlier; here we only observe completion.
        if s.fence_pending {
            let rc = SysFs(sys).fsync_poll(s.file, s.fence_ticket);
            if rc == 1 || later(rc) {
                // Still pending — the batch is not yet durable this step.
                return;
            }
            if rc == 0 {
                // Durable: every fenced write is on non-volatile media.
                s.fence_pending = false;
                s.batch_fsynced = true;
                // fall through to emit the FsyncAck
            } else {
                // A fenced write FAILED — durability gap. Latch fail-stop
                // (see `fence_failed`): withhold the ack and keep the fence
                // outstanding so we do not re-write and mask it.
                s.fence_failed = true;
                s.write_errors = s.write_errors.saturating_add(1);
                dev_log(
                    sys,
                    1,
                    b"[wal] FATAL async durable-write failed".as_ptr(),
                    38,
                );
                return;
            }
        }

        if !s.batch_fsynced {
            // A fixed-capacity segment has no useful EOF: its directory size was
            // persisted once at creation. Make the current live tail explicit in
            // the same provider write as the records. Replay stops on this zero
            // length even though STAT reports the full segment capacity.
            if s.fixed_segment_active && !s.staged_terminator {
                if s.write_pos as usize + 4 > WRITE_BUF_SIZE {
                    s.write_errors = s.write_errors.saturating_add(1);
                    dev_log(sys, 3, b"[wal] terminator overflow".as_ptr(), 25);
                    return;
                }
                let p = s.write_pos as usize;
                s.write_buf[p..p + 4].fill(0);
                s.write_pos += 4;
                s.staged_terminator = true;
            }
            // Async mode submits via FS_WRITE_ASYNC (pipelined, copied into
            // device DMA slots so `write_buf` is free on return); durability
            // is proven later by the FSYNC_SUBMIT/POLL fence. While an fsync
            // is undecided nothing is staged, so `write_pos` is 0 and this
            // is skipped: no byte reaches the descriptor between a fence's
            // ask and its decision.
            if s.write_pos > 0 {
                let write_op = if s.fs_async {
                    WriteOp::Async
                } else {
                    WriteOp::Sync
                };
                if write_staged(s, sys, write_op) != Step::Done {
                    return;
                }
            }

            // ── Durability fence ──────────────────────────────────────
            if s.fs_async {
                // Open a non-blocking fence and hand off; the ack is emitted
                // on a later step once the poll (above) reports durable.
                let mut tb = [0u8; 8];
                let rc = SysFs(sys).fsync_submit(s.file, &mut tb);
                if rc == 0 {
                    s.fence_ticket = u64::from_le_bytes(tb);
                    s.fence_pending = true;
                    return;
                }
                if later(rc) {
                    // No fence slot free (or none could be opened without
                    // waiting) — no fence exists. Retry the fence next step
                    // (the write above already succeeded; write_pos is 0 so
                    // we re-enter here).
                    return;
                }
                // A genuine error opening the fence — latch fail-stop and
                // withhold the ack (see `fence_failed`).
                s.fence_failed = true;
                s.write_errors = s.write_errors.saturating_add(1);
                dev_log(sys, 1, b"[wal] FATAL fence submit failed".as_ptr(), 31);
                return;
            }

            match sync_file(s, sys) {
                // Taken, not decided: re-asked, byte-identical, next step.
                // Staging holds meanwhile (`sync_pending`).
                Step::Later => return,
                Step::Fail => {
                    // Deferred group fsync failed — the batch is NOT durable.
                    // Withhold the FsyncAck (commit must not advance past it)
                    // and keep the batch so a later flush asks a fresh fsync
                    // instead of losing durability.
                    s.write_errors = s.write_errors.saturating_add(1);
                    dev_log(sys, 3, b"[wal] group fsync FAIL".as_ptr(), 22);
                    return;
                }
                Step::Done => {}
            }
            s.batch_fsynced = true;
        }
    }

    note_ledger_ack(s, s.pending_max_term, s.pending_max_index);
    if s.out_flushed >= 0 {
        if !wire_channels::writable(sys, s.out_flushed) {
            // Channel full: the batch is durable but unacked. Keep it and retry
            // the ack on a later step (next entry or the time-based flush).
            dev_log(sys, 3, b"[wal] group ack deferred".as_ptr(), 24);
            return;
        }
        let mut ack_buf = [0u8; 17];
        wire::encode_fsync_ack(
            &mut ack_buf,
            s.pending_max_term,
            s.pending_max_index,
            s.self_id,
        );
        write_part(s, sys, s.out_flushed, wire::MSG_FSYNC_ACK, &ack_buf[..17]);
        // Group mode only. Per-entry mode flushes a singleton batch per
        // append, so its durability signal is already `[wal] entry ok` at
        // stage time; the test suite keys on that dichotomy.
        if s.fsync_mode != 0 {
            dev_log(sys, 3, b"[wal] group fsync".as_ptr(), 17);
        }
    }

    s.has_batch = false;
    s.batch_fsynced = false;
    s.fence_pending = false;
    s.pending_count = 0;
    s.pending_max_index = 0;
    s.pending_max_term = 0;
    s.batch_start_ms = 0;
}

/// The disk answered `NO_SPACE`. Logged and counted on the transition
/// only: the failing write or open is retried every step.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn note_no_space(s: &mut Wal, sys: &SyscallTable) {
    if !s.no_space {
        s.no_space = true;
        s.write_errors = s.write_errors.saturating_add(1);
        dev_log(sys, 1, b"[wal] disk full".as_ptr(), 15);
    }
}

/// A write landed, or a fixed segment was admitted: space is back.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn note_space_back(s: &mut Wal, sys: &SyscallTable) {
    if s.no_space {
        s.no_space = false;
        dev_log(sys, 2, b"[wal] disk space back".as_ptr(), 21);
    }
}

/// Tell consensus whether the WAL is out of space (`MSG_WAL_NO_SPACE`)
/// on every change, and again each second while it is, since a lone
/// frame can be lost across the bridge. Held appends count as full.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn emit_no_space(s: &mut Wal, sys: &SyscallTable) {
    if s.out_flushed < 0 {
        return;
    }
    let full = u8::from(s.no_space || s.space_hold);
    let now = dev_millis(sys);
    let due = full != s.no_space_sent
        || (full == 1 && now.wrapping_sub(s.no_space_sent_ms) >= NO_SPACE_RESEND_MS);
    if !due || !wire_channels::writable(sys, s.out_flushed) {
        return;
    }
    if write_part(s, sys, s.out_flushed, wire::MSG_WAL_NO_SPACE, &[full]) > 0 {
        s.no_space_sent = full;
        s.no_space_sent_ms = now;
    }
}

/// Open or create the current WAL segment file. Replay (read-only)
/// still uses `FS_OPEN` so it can detect "no more segments" via
/// NO_DEVICE; the write side needs the create tier.
///
/// A persistent `file < 0` means the FS is initialising, the admission is
/// still in flight (an open, preallocation, terminator fsync or name
/// fence awaiting its decision), the path is broken (hard error, after
/// the one-shot `wal/` self-heal), or the descriptor was refused after
/// opening because a guarantee the graph asked for could not be had
/// (fixed capacity, or a fenced name). The caller's readiness gate holds
/// entry intake in every case.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn ensure_segment_open(s: &mut Wal, sys: &SyscallTable) {
    if s.file >= 0 {
        return;
    }
    if VOLATILE {
        // The volatile variant selects in-memory retention by
        // design, never as a fallback, so no failure signal.
        s.no_fs = true;
        return;
    }
    if s.open_phase == OPEN_IDLE {
        if s.space_hold {
            return;
        }
        build_segment_path(s, s.segment_seq);
        s.open_phase = OPEN_CREATE;
    }
    let outcome = open_segment_attempt(s, sys);
    // A fixed segment's admission proved its capacity is on disk.
    if matches!(outcome, OpenOutcome::Admitted) && s.fixed_segment_active {
        note_space_back(s, sys);
    }
    // DIAG: surface the create rc (answer::RETRY=-11 = fat32 not ready, retry;
    // a hard negative = no/failed FS provider; >=0 = disk-backed).
    let shown = if s.file >= 0 { s.file } else { s.open_rc };
    if shown != s.dbg_last_open_rc {
        s.dbg_last_open_rc = shown;
        let mut m = [0u8; 32];
        let n = log_field_i32(&mut m, 0, b"[wal] open rc=", shown);
        dev_log(sys, 3, m.as_ptr(), n);
    }
    // Hard failure in a DISK build: fail closed, loudly. `file` stays -1,
    // appends stash with `write_errors` and are never acked, raft
    // backpressures, and the open retries every step — the graph holds
    // rather than certifying durability it doesn't have. (In-memory
    // operation is the `volatile` variant's declared mode, never a
    // fallback.)
    // Count the TRANSITION into hard failure, not every retry: the
    // open is re-attempted each step while the path stays broken, and
    // a per-step increment would bury the per-entry durable-write
    // failures this counter exists to surface. A descriptor refused
    // AFTER opening was already counted at its refusal site.
    if matches!(outcome, OpenOutcome::OpenFailed) && !s.no_fs_logged {
        s.no_fs_logged = true;
        s.write_errors = s.write_errors.saturating_add(1);
        dev_log(sys, 1, b"[wal] open fail".as_ptr(), 15);
    }
}

/// How one segment-open attempt ended. The distinction the caller needs
/// is whether the PATH failed (a missing parent is worth one self-heal)
/// or the descriptor was refused after opening, where the path is fine
/// and the guarantee is not.
pub(super) enum OpenOutcome {
    /// `s.file` holds an admitted descriptor.
    Admitted,
    /// The provider is still initialising, or a step of the admission
    /// awaits its decision; it resumes where it stopped next step.
    Settling,
    /// The open itself failed.
    OpenFailed,
    /// Opened, then refused: preallocation or the name fence. Already
    /// counted and logged at the refusal site.
    Refused,
}

/// Drop a descriptor whose admission was refused, and start the next
/// attempt from the open.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn refuse_open(s: &mut Wal, sys: &SyscallTable) -> OpenOutcome {
    if s.open_file >= 0 {
        SysFs(sys).close(s.open_file);
        s.open_file = -1;
    }
    s.open_phase = OPEN_IDLE;
    s.fixed_segment_active = false;
    OpenOutcome::Refused
}

/// Drive the admission of `path_buf` as the live segment through its
/// phases: create, reserve fixed capacity where that is configured (with
/// a durable empty-log terminator), fence the name, learn the stale
/// extent. Each phase's request is re-asked, unchanged, until the
/// provider decides it; the descriptor is held in `open_file` and reaches
/// `s.file` only when admitted.
///
/// The name fence is the single admission point: the bytes of a fresh
/// segment are reachable by no durable name until its parent-directory
/// entry is published, so a descriptor that cannot be fenced under the
/// strict posture is never handed back, however it was opened.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn open_segment_attempt(s: &mut Wal, sys: &SyscallTable) -> OpenOutcome {
    loop {
        match s.open_phase {
            OPEN_CREATE => {
                let file = SysFs(sys).open_create(&s.path_buf[..s.path_len as usize]);
                s.open_rc = file;
                if later(file) {
                    return OpenOutcome::Settling;
                }
                if file < 0 {
                    // The provider maps every open failure to one answer, so
                    // a missing `wal/` parent (nothing creates it outside
                    // the test harness) is indistinguishable from a dead
                    // disk — self-heal the parent once and retry. The retry
                    // re-enters the SAME admission, so the preallocation
                    // tier and the name fence gate a self-healed descriptor
                    // exactly as they gate a first-try one.
                    if s.root_path == 0 && !s.mkdir_attempted {
                        s.mkdir_attempted = true;
                        s.open_phase = OPEN_MKDIR;
                        continue;
                    }
                    s.open_phase = OPEN_IDLE;
                    return OpenOutcome::OpenFailed;
                }
                s.open_file = file;
                s.open_moved = 0;
                s.open_phase = if s.fixed_segment != 0 {
                    OPEN_PREALLOC
                } else {
                    OPEN_NAME
                };
            }
            OPEN_MKDIR => {
                let mut dir = [0u8; STORE_DIR_MAX];
                let dlen = s.dir.put(&mut dir).unwrap_or(0);
                let rc = SysFs(sys).mkdir(&dir[..dlen]);
                if later(rc) {
                    return OpenOutcome::Settling;
                }
                // The retried open, not the mkdir's answer, decides. A
                // directory this call minted is a name like any other: it is
                // fenced before a segment inside it is admitted (`OPEN_NAME`).
                if rc == 0 {
                    s.dir_unfenced = true;
                }
                dev_log(sys, 3, b"[wal] mkdir wal".as_ptr(), 15);
                s.open_phase = OPEN_CREATE;
            }
            OPEN_PREALLOC => {
                // Reserve four bytes beyond the configured record limit for
                // the live tail terminator. PREALLOCATE persists physical
                // capacity + fixed file size and leaves the descriptor at
                // offset zero.
                let capacity = s.segment_limit.saturating_add(4);
                let prc = SysFs(sys).preallocate(s.open_file, capacity);
                if later(prc) {
                    // Provider still initialising, or the reservation is
                    // taken and undecided: the same request is asked again
                    // next step. Admitting the segment now would fix the
                    // mode before the backend could answer.
                    return OpenOutcome::Settling;
                }
                if prc == 0 {
                    // Establish a durable empty-log terminator before
                    // admission. A crash after preallocation but before the
                    // first client append must replay zero entries, never
                    // stale preallocated data.
                    s.open_moved = 0;
                    s.open_phase = OPEN_TERM;
                } else if prc == answer::UNKNOWN_OP {
                    // The backend has no such opcode. Fixed segments are a
                    // protection this provider cannot offer, so the
                    // descriptor remains a normal EOF-sized append file, a
                    // fallback mode reported as SEGMENT_MODE_FALLBACK
                    // so it is never mistaken for protected operation.
                    // UNKNOWN_OP alone selects this: the open above already
                    // bound a provider, so any other error is that provider
                    // or its device failing, and downgrading the durability
                    // mode on a fault would answer a broken store by
                    // quietly asking less of it.
                    if !s.preallocate_unsupported {
                        s.preallocate_unsupported = true;
                        dev_log(sys, 3, b"[wal] prealloc unsupported".as_ptr(), 26);
                    }
                    s.open_phase = OPEN_NAME;
                } else {
                    // NO_SPACE, IO_FAILED, NO_DEVICE, or any other refusal from a
                    // provider that DOES implement the opcode — the open
                    // above proves one is bound. A full disk or a failing
                    // device is a failure of this segment, not a licence to
                    // write it in a different mode: refuse admission and
                    // surface the answer.
                    s.preallocate_errno = prc;
                    s.preallocate_failures = s.preallocate_failures.saturating_add(1);
                    if prc == answer::NO_SPACE {
                        // Retried every step until space is back: counted
                        // and logged once, as the transition.
                        note_no_space(s, sys);
                    } else {
                        s.write_errors = s.write_errors.saturating_add(1);
                        dev_log(sys, 1, b"[wal] prealloc FAIL".as_ptr(), 19);
                    }
                    return refuse_open(s, sys);
                }
            }
            OPEN_TERM => {
                let zero = [0u8; 4];
                let mut moved = s.open_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.open_file,
                    &zero[..4],
                    &mut moved,
                );
                s.open_moved = moved as u8;
                match io {
                    Io::Later => return OpenOutcome::Settling,
                    Io::Done => s.open_phase = OPEN_REWIND,
                    Io::Fail(_) | Io::End => {
                        s.write_errors = s.write_errors.saturating_add(1);
                        dev_log(sys, 3, b"[wal] prealloc init FAIL".as_ptr(), 24);
                        return refuse_open(s, sys);
                    }
                }
            }
            OPEN_REWIND => {
                let sr = SysFs(sys).seek(s.open_file, 0);
                if later(sr) {
                    return OpenOutcome::Settling;
                }
                if sr < 0 {
                    s.write_errors = s.write_errors.saturating_add(1);
                    dev_log(sys, 3, b"[wal] prealloc init FAIL".as_ptr(), 24);
                    return refuse_open(s, sys);
                }
                s.open_phase = OPEN_FSYNC;
            }
            OPEN_FSYNC => {
                let fr = SysFs(sys).fsync(s.open_file);
                if later(fr) {
                    return OpenOutcome::Settling;
                }
                if fr != 0 {
                    s.write_errors = s.write_errors.saturating_add(1);
                    dev_log(sys, 3, b"[wal] prealloc init FAIL".as_ptr(), 24);
                    return refuse_open(s, sys);
                }
                s.fixed_segment_active = true;
                s.preallocate_ready_at_ms =
                    dev_millis(sys).saturating_add(s.preallocate_settle_ms as u64);
                s.open_phase = OPEN_NAME;
            }
            OPEN_NAME => {
                // The parent first: a segment's entry is reachable after a
                // power cut only if the `wal/` directory holding it is.
                match fence_wal_dir(s, sys) {
                    Step::Done => {}
                    Step::Later => return OpenOutcome::Settling,
                    Step::Fail => {
                        if !s.name_fence_refused {
                            s.name_fence_refused = true;
                            s.write_errors = s.write_errors.saturating_add(1);
                        }
                        return refuse_open(s, sys);
                    }
                }
                let mut path = [0u8; WAL_PATH_MAX];
                let plen = s.path_len as usize;
                path[..plen].copy_from_slice(&s.path_buf[..plen]);
                match publish_name(s, sys, &mut path, plen) {
                    Step::Later => return OpenOutcome::Settling,
                    Step::Fail => {
                        // The open is retried every step while the fence
                        // refuses, so count the transition into refusal, not
                        // each attempt.
                        if !s.name_fence_refused {
                            s.name_fence_refused = true;
                            s.write_errors = s.write_errors.saturating_add(1);
                        }
                        return refuse_open(s, sys);
                    }
                    Step::Done => {
                        s.open_phase = if s.fixed_segment_active {
                            OPEN_IDLE
                        } else {
                            OPEN_STAT
                        };
                        if s.open_phase == OPEN_IDLE {
                            s.file = s.open_file;
                            s.open_file = -1;
                            return OpenOutcome::Admitted;
                        }
                    }
                }
            }
            OPEN_STAT => {
                // A pre-existing file at this seq (skip_replay orphan, reuse
                // on a provider without UNLINK) may hold stale frames beyond
                // our write cursor. Learn its size so that region is treated
                // like a post-truncate suffix — every append stages a
                // trailing terminator until fresh writes overwrite past it,
                // else replay reads our fresh frames and continues straight
                // into the stale ones.
                let mut stat_buf = [0u8; stat::LEN];
                let rc = SysFs(sys).stat(s.open_file, &mut stat_buf);
                if later(rc) {
                    return OpenOutcome::Settling;
                }
                if rc >= 0 {
                    let size = stat_size(&stat_buf);
                    if size > s.seg_high_water {
                        s.seg_high_water = size;
                    }
                }
                s.file = s.open_file;
                s.open_file = -1;
                s.open_phase = OPEN_IDLE;
                return OpenOutcome::Admitted;
            }
            _ => {
                s.open_phase = OPEN_IDLE;
                return OpenOutcome::Settling;
            }
        }
    }
}

/// Which segment mode this WAL actually achieved, as reported by
/// `wal_segment_mode`. Protected fixed-capacity operation and the
/// append-file fallback are distinct values, so an operator can tell
/// a node that has the protection from one that merely asked for it.
pub(super) fn segment_mode(s: &Wal) -> i64 {
    if s.fixed_segment == 0 {
        SEGMENT_MODE_DYNAMIC
    } else if s.preallocate_unsupported {
        SEGMENT_MODE_FALLBACK
    } else {
        SEGMENT_MODE_FIXED
    }
}

/// Write the staged batch (`write_buf[..write_pos]`) at its place in the
/// live segment, resuming after the prefix the provider already accepted
/// (`flush_moved`). `Done` once every staged byte is the provider's; the
/// batch's bytes are then volatile until a fence covers them.
///
/// `cursor` tracks the logical end of the staged records, while the
/// optional four-byte replay terminator is deliberately outside that
/// logical range. Every write seeks explicitly first — no reader shares
/// this descriptor, and nothing assumes its offset between steps — so a
/// resumed write lands exactly after what already moved.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn write_staged(s: &mut Wal, sys: &SyscallTable, op: WriteOp) -> Step {
    if s.space_hold {
        return Step::Later;
    }
    let staged_len = s.write_pos as usize;
    let terminator_len = if s.staged_terminator { 4usize } else { 0usize };
    let logical_len = staged_len.saturating_sub(terminator_len);
    let batch_start = s.cursor.saturating_sub(logical_len as u32);
    let mut moved = (s.flush_moved as usize).min(staged_len);
    if moved < staged_len {
        let seek_rc = SysFs(sys).seek(s.file, u64::from(batch_start.wrapping_add(moved as u32)));
        if later(seek_rc) {
            return Step::Later;
        }
        if seek_rc < 0 {
            s.write_errors = s.write_errors.saturating_add(1);
            dev_log(sys, 3, b"[wal] group seek FAIL".as_ptr(), 21);
            return Step::Fail;
        }
        let io = fs_step::write_from(
            &SysFs(sys),
            op,
            s.file,
            &s.write_buf[..staged_len],
            &mut moved,
        );
        s.flush_moved = moved as u16;
        match io {
            // BACKPRESSURE (async ring full, cache full), NOT an error. The
            // accepted prefix belongs to the provider; the rest is resumed
            // after it on a later step. No error count, no durability
            // impact — nothing was acked.
            Io::Later => return Step::Later,
            Io::Fail(rc) if rc == answer::NO_SPACE => {
                // Out of disk: what moved stays moved and the flush is
                // retried until space is back. Counted and logged once.
                note_no_space(s, sys);
                return Step::Fail;
            }
            Io::Fail(_) | Io::End => {
                // A genuine write error: count and surface it. What moved
                // stays moved; a later flush resumes after it.
                s.write_errors = s.write_errors.saturating_add(1);
                if !s.write_failing {
                    s.write_failing = true;
                    dev_log(sys, 1, b"[wal] FATAL group write failed".as_ptr(), 30);
                }
                return Step::Fail;
            }
            Io::Done => {}
        }
    }
    note_space_back(s, sys);
    s.write_failing = false;
    s.write_pos = 0;
    s.flush_moved = 0;
    s.staged_terminator = false;
    Step::Done
}

/// Fsync the live segment and fold the time from first ask to decision
/// into the `fsync_latency_us` histogram. Every fsync of the
/// live descriptor routes through here, so the histogram covers strict
/// per-entry, group-deferred, truncation and rotation fsyncs alike.
///
/// The fsync is non-blocking: `Later` keeps `sync_pending` set, and the
/// caller re-asks the byte-identical request on a later step. Until it is
/// decided nothing writes through `file` (see `sync_pending`). `Done` only
/// on the provider's 0 — the descriptor's bytes and size are durable. A
/// failure is not folded into the histogram (it isn't a durability
/// measurement), and callers withhold whatever the fsync gated.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn sync_file(s: &mut Wal, sys: &SyscallTable) -> Step {
    if s.file < 0 {
        s.sync_pending = false;
        return Step::Fail;
    }
    if !s.sync_pending {
        s.sync_start_us = dev_micros(sys);
    }
    let rc = SysFs(sys).fsync(s.file);
    if later(rc) {
        s.sync_pending = true;
        return Step::Later;
    }
    s.sync_pending = false;
    if rc != 0 {
        return Step::Fail;
    }
    let elapsed = dev_micros(sys).wrapping_sub(s.sync_start_us);
    let b = wire::hist::bucket(&wire::hist::FSYNC_LATENCY_US, elapsed);
    s.fsync_buckets[b] = s.fsync_buckets[b].saturating_add(1);
    Step::Done
}

/// Close the current segment and prepare for rotation.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn close_segment(s: &mut Wal, sys: &SyscallTable) {
    if s.file >= 0 {
        // CLOSE never waits and reports no write-back: everything this
        // descriptor carried that durability rests on was fenced first.
        SysFs(sys).close(s.file);
        s.file = -1;
    }
    s.sync_pending = false;
    s.fixed_segment_active = false;
    s.preallocate_ready_at_ms = 0;
}
