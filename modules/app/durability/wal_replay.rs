//! Boot: every segment read back in order, the sidecar that says where to
//! start, and what is settled before the first append.
//!
//! On startup, scans for existing WAL segment files and re-emits their
//! entries through the flushed output so the downstream pipeline
//! (ledger → commit) reconstructs committed state.
//!
//! Bounded per tick: one segment open, or up to
//! `REPLAY_FRAMES_PER_STEP` frames from an already-open segment.

use super::*;

/// Emit the one-shot MSG_WAL_REPLAY_COMPLETE to consensus, carrying the
/// reconstructed on-disk high-water `(current_term, current_index)`. Called
/// only in PHASE_NORMAL. If the port is unwired (non-recovery graph) the
/// pending flag is cleared without emitting; if the channel is momentarily
/// full we keep the flag set and retry next step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn maybe_emit_replay_complete(s: &mut Wal, sys: &SyscallTable) {
    if !s.replay_complete_pending {
        return;
    }
    // Re-seed the ledger with the locally recovered durable high-water.
    // The ledger only advances through `on_ack`, which fires on the fsync
    // of a NEW write; replay produces no such ack, so without this seed a
    // recovered node's ledger sits at 0 and raft's uncommitted-inflight
    // gate holds proposal intake closed forever. Asserting this replica's
    // own durable index is exactly what a DurabilityAck means, so quorum
    // semantics are unchanged; `note_ledger_ack` is monotone, so a
    // duplicate seed is harmless.
    if !s.replay_ledger_seeded && s.replay_recovered_index > 0 {
        s.replay_ledger_seeded = true;
        note_ledger_ack(s, s.replay_recovered_term, s.replay_recovered_index);
    }
    if s.out_replay_complete < 0 {
        // No consumer wired — nothing to hand off.
        s.replay_complete_pending = false;
        return;
    }
    // Re-emit on a bounded wall-clock cadence rather than one-shot: a lone
    // handshake message can be lost across the cross-domain bridge if the
    // consumer port is not yet live, permanently wedging raft's intake.
    let now = dev_millis(sys);
    if s.replay_emit_attempts > 0 && now.wrapping_sub(s.last_replay_emit_ms) < REPLAY_REEMIT_MS {
        return;
    }
    if !wire_channels::writable(sys, s.out_replay_complete) {
        return;
    }
    let mut buf = [0u8; wire::REPLAY_COMPLETE_LEN];
    wire::encode_term_index(&mut buf, s.current_term, s.current_index);
    if s.replay_skipped > 0 {
        buf[16] |= wire::REPLAY_FLAG_SKIPPED;
    }
    buf[17..25].copy_from_slice(&first_held(s).to_le_bytes());
    let w = write_part(
        s,
        sys,
        s.out_replay_complete,
        wire::MSG_WAL_REPLAY_COMPLETE,
        &buf,
    );
    s.replay_emit_attempts = s.replay_emit_attempts.saturating_add(1);
    if w > 0 {
        s.last_replay_emit_ms = now;
        s.replay_hw_sent = s.current_index;
        if s.replay_emit_attempts == 1 {
            dev_log(sys, 3, b"[wal] replay hw sent".as_ptr(), 20);
        }
    }
    // Stop re-emitting after a bounded window. By this point either raft has
    // resumed (duplicates are harmless — it ignores them) or the edge is
    // broken in a way re-emitting cannot fix; keeping the flag set forever
    // would spin the throttle needlessly.
    if s.replay_emit_attempts >= REPLAY_REEMIT_MAX_ATTEMPTS {
        s.replay_complete_pending = false;
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn step_replay(s: &mut Wal, sys: &SyscallTable) -> StepReturn {
    // Try to open the current replay segment.
    //
    // Replay walks forward from `replay_seg = 1` probing for
    // segment files. `FS_OPEN` is read-only-if-exists per the
    // Linux FS provider, so a missing file returns negative. A
    // single miss does NOT end replay — we tolerate up to
    // `REPLAY_GAP_TOLERANCE` consecutive misses, which lets us
    // survive both fresh deployments (zero segments → bounded
    // scan terminates cleanly) and restarts after compaction has
    // deleted leading segments (gaps in the seq range).
    //
    // A successful open with size > 0 resets the miss counter and
    // records the seq in `replay_first_found` / `replay_last_found`
    // so the transition to PHASE_NORMAL can set `oldest_segment_seq`
    // and `segment_seq` to the right values for ongoing operation.
    // Size 0 still terminates replay (an empty segment is the
    // tombstone an in-flight rotation may leave behind).
    //
    // Every call here is non-blocking: an open, a size, or a frame that
    // has not answered yet is resumed where it stopped next step — an
    // `RETRY` is never read as a missing segment (that would skip real
    // segments and lose committed state on recovery) nor a short frame
    // as a torn one.
    if s.replay_file < 0 {
        // Consult the persisted segment floor once per replay pass. A
        // long-lived log compacts more leading segments away than
        // REPLAY_GAP_TOLERANCE covers, so probing blindly from seq 1
        // exhausts the miss budget before reaching the survivors and
        // orphans the whole durable log. Missing sidecar = fresh
        // deployment or pre-floor layout: probe from seq 1.
        if !s.replay_floor_checked {
            return read_replay_floor(s, sys);
        }
        build_segment_path(s, s.replay_seg);
        let file = SysFs(sys).open(&s.path_buf[..s.path_len as usize]);
        if later(file) {
            // FS provider still initialising (fat32 reading the BPB on a pi5
            // cold boot), or the directory not cached yet. Do NOT count this
            // as a missing segment. Wait and retry the same seq next step.
            return StepReturn::Continue;
        }
        if file < 0 {
            // Missing segment — count it and either advance or
            // declare replay done depending on the miss tally.
            s.replay_misses = s.replay_misses.saturating_add(1);
            if s.replay_misses < REPLAY_GAP_TOLERANCE {
                // Skip and try the next seq on the following tick.
                // Bounded work per tick (one open).
                s.replay_seg = s.replay_seg.saturating_add(1);
                // A first-touch FS_OPEN against a cold root-dir cluster on
                // this NVMe runs tens of ms — far past the step deadline.
                // Burst discards this step's elapsed instead of checking it,
                // and re-arms the next step with the 8× budget. Replay is
                // bounded, so this is headroom, not unbounded work.
                return StepReturn::Burst;
            }
            // Bound reached: replay is done. Finding no segments here
            // is NOT proof the filesystem is unavailable — a fresh
            // deployment has an empty (but perfectly writable) `wal/`.
            // Whether the FS is actually missing is only known on the
            // write path (`ensure_segment_open`), which self-heals
            // the parent and then fails closed with `[wal] open fail`
            // if `OPEN_CREATE` still fails. So replay just reports
            // completion either way and lets the writer make the call.
            // Freeze the durable high-water reconstructed by replay.
            // Everything up to here is ON DISK; `current_index` keeps
            // moving as new entries are STAGED, so it must never be
            // used to assert durability.
            s.replay_recovered_index = s.current_index;
            s.replay_recovered_term = s.current_term;
            dev_log(sys, 3, b"[wal] replay done".as_ptr(), 17);
            settle_after_replay(s);
            s.phase = PHASE_NORMAL;
            // Burst (forgive any cold-scan this open paid); harmlessly
            // re-steps once into PHASE_NORMAL, which returns Continue.
            return StepReturn::Burst;
        }
        s.replay_file = file;
        s.replay_sized = false;
        s.replay_got = 0;
    }

    if !s.replay_sized {
        // Check file size — an empty segment is the tombstone an
        // in-flight rotation may leave behind. Treat it the same
        // way we treat a final miss: terminate replay here.
        let mut stat_buf = [0u8; stat::LEN];
        let stat_rc = SysFs(sys).stat(s.replay_file, &mut stat_buf);
        if later(stat_rc) {
            return StepReturn::Continue; // the same descriptor is sized next step
        }
        let size = if stat_rc < 0 { 0 } else { stat_size(&stat_buf) };
        if size == 0 {
            close_replay_file(s, sys);
            // Freeze the durable high-water reconstructed by replay.
            s.replay_recovered_index = s.current_index;
            s.replay_recovered_term = s.current_term;
            dev_log(sys, 3, b"[wal] replay done".as_ptr(), 17);
            s.phase = PHASE_NORMAL;
            settle_after_replay(s);
            // Burst (forgive any cold-scan this open paid).
            return StepReturn::Burst;
        }

        // Real segment data found — reset the gap counter and
        // record the seq for the post-replay bounds.
        s.replay_misses = 0;
        if s.replay_first_found == 0 {
            s.replay_first_found = s.replay_seg;
            s.replay_first_size = size;
        }
        s.replay_last_found = s.replay_seg;

        if wal_seal::enabled(s) && !wal_seal::on_replay_segment(s, sys) {
            close_replay_file(s, sys);
            return StepReturn::Continue;
        }

        if s.replay_tainted {
            // Past a mid-log fault the prefix already replayed IS the
            // recoverable log. Later segments are walked only so
            // `segment_seq` lands past every existing file (fresh appends
            // must never land in a stale segment) — their entries are
            // never read, acked, or recorded.
            s.replay_skipped = s.replay_skipped.saturating_add(1);
            close_replay_file(s, sys);
            s.replay_seg = s.replay_seg.saturating_add(1);
            return StepReturn::Burst;
        }

        s.replay_sized = true;
        s.replay_file_size = size;
        s.replay_pos = 0;
        s.replay_got = 0;
        dev_log(sys, 3, b"[wal] replay seg".as_ptr(), 16);
        // The FS_OPEN above may have paid the cold directory-scan penalty
        // (tens of ms). Forgive it via Burst and read frames on subsequent
        // warm steps rather than falling through here.
        return StepReturn::Burst;
    }

    if wal_seal::enabled(s) {
        return wal_seal::replay_frames(s, sys, REPLAY_FRAMES_PER_STEP);
    }

    // Read framed entries: [entry_len: u32 LE] [crc32c: u32 LE] [entry_data].
    // Up to REPLAY_FRAMES_PER_STEP per step (warm reads — the cold open
    // already got its Burst); any segment transition or fault ends the step.
    // A frame the provider has only part-delivered is resumed at
    // `replay_got` next step: the descriptor's offset already sits there.
    let mut frames = 0usize;
    while frames < REPLAY_FRAMES_PER_STEP {
        // Every replayed entry is re-acked to consensus, and the ack is
        // how a restarted node learns the terms of the log it holds — a
        // missing one leaves an index it cannot judge. Wait for room
        // before consuming the frame rather than replaying past an ack
        // the channel could not take.
        if s.out_flushed >= 0 && !wire_channels::writable(sys, s.out_flushed) {
            return StepReturn::Continue;
        }
        frames += 1;
        s.replay_frame = s.replay_pos;
        let remaining = s.replay_file_size.saturating_sub(s.replay_pos);
        if s.replay_got == 0 && wal_walk::segment_ends(u64::from(remaining)) {
            // Not enough data for a frame header — segment done
            end_replay_segment(s, sys, false);
            return StepReturn::Continue;
        }

        // Read the 8-byte header (length + CRC32C)
        if s.replay_got < FRAME_HDR {
            let mut got = s.replay_got as usize;
            let io = fs_step::read_into(
                &SysFs(sys),
                s.replay_file,
                &mut s.replay_hdr[..FRAME_HDR as usize],
                &mut got,
            );
            s.replay_got = got as u32;
            match io {
                Io::Later => return StepReturn::Continue,
                Io::Done => {}
                Io::End | Io::Fail(_) => {
                    // Short read despite `remaining >= FRAME_HDR`: a device
                    // fault, not a clean end. Taint so no later segment is
                    // acked over it.
                    end_replay_segment(s, sys, true);
                    return StepReturn::Continue;
                }
            }
        }

        // The verdicts are `wal_walk`'s, shared with `clustor_cli wal-scan`.
        let (entry_len, stored_crc) =
            match wal_walk::classify_header(&s.replay_hdr, u64::from(remaining)) {
                WalkHeader::Frame { len, crc } => (len as usize, crc),
                // The live-tail terminator: a clean per-segment stop.
                WalkHeader::CleanEnd => {
                    end_replay_segment(s, sys, false);
                    return StepReturn::Continue;
                }
                // Stop at the last good entry, tainted.
                WalkHeader::Torn => {
                    end_replay_segment(s, sys, true);
                    return StepReturn::Continue;
                }
            };

        // Read entry data
        let mut got = (s.replay_got - FRAME_HDR) as usize;
        let io = fs_step::read_into(
            &SysFs(sys),
            s.replay_file,
            &mut s.msg_buf[..entry_len],
            &mut got,
        );
        s.replay_got = FRAME_HDR + got as u32;
        match io {
            Io::Later => return StepReturn::Continue,
            Io::Done => {}
            Io::End | Io::Fail(_) => {
                end_replay_segment(s, sys, true);
                return StepReturn::Continue;
            }
        }
        let entry_payload_offset = s.replay_pos + FRAME_HDR;
        s.replay_pos += FRAME_HDR + entry_len as u32;
        s.replay_got = 0;

        match wal_walk::classify_entry(
            &s.msg_buf[..entry_len],
            stored_crc,
            s.current_index,
            s.snap_index,
        ) {
            // A torn or corrupt payload: the durable prefix up to this
            // frame is the recoverable log. Stop rather than replay
            // garbage, and taint the rest of the walk.
            WalkEntry::CrcFail => {
                s.checksum_failures = s.checksum_failures.saturating_add(1);
                dev_log(sys, 3, b"[wal] replay CRC FAIL".as_ptr(), 21);
                end_replay_segment(s, sys, true);
                return StepReturn::Continue;
            }
            // The records between the last replayed entry and this one are
            // gone. Acking across that hole would assert a durable
            // high-water over missing records, which is unrepairable once
            // commit passes it. Stop; the prefix is the log.
            WalkEntry::Gap { .. } => {
                s.continuity_errors = s.continuity_errors.saturating_add(1);
                dev_log(sys, 1, b"[wal] replay gap".as_ptr(), 16);
                end_replay_segment(s, sys, true);
                return StepReturn::Continue;
            }
            // Too short for a prologue: passed over, not replayed.
            WalkEntry::Undecodable => {}
            WalkEntry::Entry { term, index } => {
                note_replayed(s, index);
                if index > s.current_index {
                    s.current_index = index;
                    s.current_term = term;
                }
                record_entry_loc(
                    s,
                    index,
                    term,
                    s.replay_seg,
                    entry_payload_offset,
                    entry_len as u32,
                );
                note_config(s, index, 0, entry_len);
                note_ledger_ack(s, term, index);

                // Re-emit as FsyncAck — entry is already durable on disk.
                // Room was checked before the frame was consumed; the ledger
                // latch above carries the high-water regardless.
                if s.out_flushed >= 0 {
                    let mut ack = [0u8; 17];
                    wire::encode_fsync_ack(&mut ack, term, index, s.self_id);
                    write_part(s, sys, s.out_flushed, wire::MSG_FSYNC_ACK, &ack[..17]);
                    dev_log(sys, 3, b"[wal] replayed".as_ptr(), 14);
                }

                s.entries_written += 1;
                s.replayed_count += 1;
            }
        }
    }

    StepReturn::Continue
}

/// Close the replay descriptor (a read-only one: nothing it carried is
/// owed durability).
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn close_replay_file(s: &mut Wal, sys: &SyscallTable) {
    if s.replay_file >= 0 {
        SysFs(sys).close(s.replay_file);
    }
    s.replay_file = -1;
    s.replay_sized = false;
    s.replay_got = 0;
}

/// End replay of the open segment and move to the next seq. `torn` marks
/// the walk tainted so no later segment is acknowledged over the hole.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn end_replay_segment(s: &mut Wal, sys: &SyscallTable, torn: bool) {
    if torn {
        s.replay_tainted = true;
        s.cut_seg = s.replay_seg;
        s.cut_at = s.replay_frame;
    }
    close_replay_file(s, sys);
    s.replay_seg += 1;
}

/// Read the persisted segment floor once per replay pass, resumably: the
/// open and the read are each re-asked until answered, and only an
/// answered absence counts as "no sidecar".
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn read_replay_floor(s: &mut Wal, sys: &SyscallTable) -> StepReturn {
    if s.floor_rd_file < 0 {
        let mut path = [0u8; WAL_PATH_MAX];
        let plen = encode_floor_path(s.partition_id, s.root_path != 0, &s.dir, &mut path);
        let file = SysFs(sys).open(&path[..plen]);
        if later(file) {
            return StepReturn::Continue; // provider initialising — retry
        }
        if file < 0 {
            s.replay_floor_checked = true;
            // The open may have paid the cold directory-scan penalty.
            return StepReturn::Burst;
        }
        s.floor_rd_file = file;
        s.floor_rd_got = 0;
    }
    // `[floor:u32][replay_start:u32]`; a 4-byte file from an earlier
    // layout carries the floor alone.
    let mut got = s.floor_rd_got as usize;
    let io = fs_step::read_into(
        &SysFs(sys),
        s.floor_rd_file,
        &mut s.floor_rd_buf[..8],
        &mut got,
    );
    s.floor_rd_got = got as u8;
    if io == Io::Later {
        return StepReturn::Continue;
    }
    SysFs(sys).close(s.floor_rd_file);
    s.floor_rd_file = -1;
    let n = if matches!(io, Io::Fail(_)) { 0 } else { got };
    let val = s.floor_rd_buf;
    let sidecar = wal_walk::decode_floor(&val[..n.min(8)]);
    if let Some(floor) = sidecar.floor {
        if floor > s.replay_seg {
            s.replay_seg = floor;
        }
        s.floor_persisted = floor;
        dev_log(sys, 3, b"[wal] replay floor".as_ptr(), 18);
    }
    if let Some(start) = sidecar.replay_start {
        if start > s.replay_seg {
            s.replay_seg = start;
            dev_log(sys, 3, b"[wal] replay from snapshot".as_ptr(), 26);
        }
        s.replay_start_persisted = start;
    }
    s.replay_floor_checked = true;
    StepReturn::Burst
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn build_segment_path(s: &mut Wal, seq: u32) {
    let n = encode_segment_path(
        s.partition_id,
        seq,
        s.root_path != 0,
        &s.dir,
        &mut s.path_buf,
    );
    s.path_len = n as u8;
}

/// Free function: write the segment path for `(partition_id, seq)`
/// into `out` and return the length written. Used by both the
/// stateful `build_segment_path` (above) and by random-access
/// readers that need a local path buffer.
///
/// Layout: `<wal_dir>/p<NNNN>_<NNNNNNNN>.seg` (`wal_dir` defaults to
/// `wal`) — single-directory, every partition's segments live alongside
/// each other under one directory. The partition prefix is always present
/// (`p0000` for single-partition deployments) so the directory
/// contains one consistent filename shape and operators see at a
/// glance which partition a segment belongs to.
///
/// The directory's last component is self-healed at first open
/// (`FS_MKDIR`, once per boot) when absent, so a fresh working directory
/// needs no manual `mkdir`. A deployment that wants the segments
/// elsewhere — a volume lent at an absolute path — names it in
/// `wal_dir`; the single-directory layout serves any partition count.
/// See `modules/app/durability/manifest.toml` for the wider deployment
/// note.
pub(super) fn encode_segment_path(
    partition_id: u16,
    seq: u32,
    root: bool,
    dir: &StoreDir,
    out: &mut [u8],
) -> usize {
    store_names::encode(partition_id, Record::Segment { seq }, root, dir, out)
}

/// Write the segment-floor sidecar path for `partition_id` into `out`
/// and return the length. Non-root: `<wal_dir>/p<NNNN>.floor`. Root (8.3
/// bare-metal FAT32): `<pp>FLOOR.WAL`.
pub(super) fn encode_floor_path(
    partition_id: u16,
    root: bool,
    dir: &StoreDir,
    out: &mut [u8],
) -> usize {
    store_names::encode(partition_id, Record::Floor, root, dir, out)
}

/// Durably persist `new_oldest` (the segment seq replay must start
/// probing from) to the floor sidecar. Returns true once it is durable.
/// Called BEFORE compaction unlinks anything: physical deletion never
/// runs ahead of a durable floor, so replay can always find the log even
/// when more than `REPLAY_GAP_TOLERANCE` leading segments are gone.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn persist_segment_floor(
    s: &mut Wal,
    sys: &SyscallTable,
    new_oldest: u32,
) -> bool {
    if s.floor_persisted >= new_oldest {
        return true;
    }
    if new_oldest > s.floor_wanted {
        s.floor_wanted = new_oldest;
    }
    sidecar_step(s, sys);
    s.floor_persisted >= new_oldest
}

/// Record that replay may start at `seg` — the segment holding the
/// latest durable snapshot's index. Monotone, and persisted by
/// `sidecar_step` (resumed every step); a refused write is retried by the
/// next snapshot's trim request.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn persist_replay_start(s: &mut Wal, sys: &SyscallTable, seg: u32) {
    if seg <= s.replay_start_persisted {
        return;
    }
    if seg > s.start_wanted {
        s.start_wanted = seg;
    }
    sidecar_step(s, sys);
}

/// Close the sidecar descriptor and return the machine to idle.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn sidecar_reset(s: &mut Wal, sys: &SyscallTable) {
    if s.sc_file >= 0 {
        SysFs(sys).close(s.sc_file);
        s.sc_file = -1;
    }
    s.sc_phase = SC_IDLE;
    s.sc_moved = 0;
}

/// Write the sidecar `[floor:u32][replay_start:u32]` durably and publish
/// its name, as a step machine over `sc_*`: the values are fixed when a
/// write starts, every request is re-asked unchanged until decided, and
/// both values are adopted only once the name fence answers. A wish that
/// moves while a write is in flight is written by the next one.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn sidecar_step(s: &mut Wal, sys: &SyscallTable) {
    if s.sc_phase == SC_IDLE {
        let floor = s.floor_wanted.max(s.floor_persisted);
        // Replay never starts below the floor: a start the trim overtakes
        // moves up with it.
        let start = s.start_wanted.max(s.replay_start_persisted).max(floor);
        if floor == s.floor_persisted && start == s.replay_start_persisted {
            return;
        }
        s.sc_floor = floor;
        s.sc_start = start;
        s.sc_moved = 0;
        s.sc_phase = SC_OPEN;
    }
    let mut path = [0u8; WAL_PATH_MAX];
    let plen = encode_floor_path(s.partition_id, s.root_path != 0, &s.dir, &mut path);
    loop {
        match s.sc_phase {
            SC_OPEN => {
                let file = SysFs(sys).open_create(&path[..plen]);
                if later(file) {
                    return;
                }
                if file < 0 {
                    sidecar_refused(s, sys);
                    return;
                }
                s.sc_file = file;
                s.sc_phase = SC_WRITE;
            }
            SC_WRITE => {
                let mut val = [0u8; 8];
                val[..4].copy_from_slice(&s.sc_floor.to_le_bytes());
                val[4..].copy_from_slice(&s.sc_start.to_le_bytes());
                let mut moved = s.sc_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.sc_file,
                    &val[..8],
                    &mut moved,
                );
                s.sc_moved = moved as u8;
                match io {
                    Io::Later => return,
                    Io::Done => s.sc_phase = SC_FSYNC,
                    Io::Fail(_) | Io::End => {
                        sidecar_refused(s, sys);
                        return;
                    }
                }
            }
            SC_FSYNC => {
                // Fenced before the close: CLOSE reports no write-back.
                let rc = SysFs(sys).fsync(s.sc_file);
                if later(rc) {
                    return;
                }
                if rc != 0 {
                    sidecar_refused(s, sys);
                    return;
                }
                SysFs(sys).close(s.sc_file);
                s.sc_file = -1;
                s.sc_phase = SC_NAME;
            }
            SC_NAME => match fence_wal_dir(s, sys) {
                Step::Done => match publish_name(s, sys, &mut path, plen) {
                    Step::Later => return,
                    Step::Fail => {
                        sidecar_refused(s, sys);
                        return;
                    }
                    Step::Done => {
                        s.floor_persisted = s.sc_floor;
                        s.replay_start_persisted = s.sc_start;
                        sidecar_reset(s, sys);
                        return;
                    }
                },
                Step::Later => return,
                Step::Fail => {
                    sidecar_refused(s, sys);
                    return;
                }
            },
            _ => {
                sidecar_reset(s, sys);
                return;
            }
        }
    }
}

/// A sidecar write was refused. The floor stays wanted (compaction
/// retries it, and deletes nothing meanwhile); the replay-start wish is
/// dropped until the next snapshot's trim asks again.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn sidecar_refused(s: &mut Wal, sys: &SyscallTable) {
    sidecar_reset(s, sys);
    s.start_wanted = s.replay_start_persisted;
}

/// Set the segment bounds once replay has walked what it needs. The
/// oldest segment on disk is the persisted floor when replay started
/// above it — the segments between are retained content the scan
/// serves — else the first segment replay found; and in the former case
/// the ring's floor rises to the first replayed index, so a request
/// below it goes to the scan rather than reading as "not in the ring,
/// so compacted".
pub(super) fn settle_after_replay(s: &mut Wal) {
    wal_seal::after_replay(s);
    if s.replay_last_found == 0 {
        s.segment_seq = 1;
        s.oldest_segment_seq = 1;
        return;
    }
    s.segment_seq = s.replay_last_found.saturating_add(1);
    if s.floor_persisted > 0 && s.floor_persisted < s.replay_first_found {
        s.oldest_segment_seq = s.floor_persisted;
        if s.replay_first_index > s.entry_ring_min_index {
            s.entry_ring_min_index = s.replay_first_index;
        }
    } else {
        s.oldest_segment_seq = s.replay_first_found;
    }
}
