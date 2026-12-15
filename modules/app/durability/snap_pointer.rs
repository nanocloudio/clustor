//! The two-slot pointer that says which snapshot a boot uses, and the old
//! snapshot unlinked once the pointer has moved.

use super::*;

/// Path of pointer slot `slot`, which names the current durable local
/// snapshot's index. Boot follows it to the snapshot file; without it the
/// index-named file is unfindable (the FS surface has no listing). The two slots are distinct files so a
/// failure in one cannot reach the other.
///   root mode: `<pp>SPTR<slot>.SNA`
///   dir mode:  `<wal_dir>/p<NNNN>_snapptr<slot>.bin`
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot`.
pub(super) unsafe fn build_snap_ptr_slot_path(s: &mut Snapshot, slot: u8) -> usize {
    store_names::encode(
        s.partition_id,
        Record::SnapPtrSlot { slot },
        s.root_path != 0,
        &s.dir,
        &mut s.path_buf,
    )
}

/// Close the pointer persist's descriptor.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn p_close(s: &mut Snapshot, sys: &SyscallTable) {
    if s.p_file >= 0 {
        SysFs(sys).close(s.p_file);
        s.p_file = -1;
    }
}

/// The pointer persist failed: close, idle, and report it.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn p_fail(s: &mut Snapshot, sys: &SyscallTable) -> Step {
    p_close(s, sys);
    s.p_phase = P_IDLE;
    Step::Fail
}

/// Persist the pointer naming the snapshot at `p_index`, as a step
/// machine over `p_*` (every request re-asked unchanged until decided).
/// `Done` once durable-or-no-fs like the other persists; the caller gates
/// the install signal on it — a snapshot whose pointer never landed is
/// unfindable at boot, and letting raft compact against it would strand
/// the state below it.
///
/// First, BOTH pointer slot files are brought into existence, at full
/// size, with both names fenced — before any non-neutral generation is
/// adopted. Two files make the RECORDS independent; they do not make the
/// NAMES independent. On FAT32 a directory entry is 32 bytes inside a
/// 512-byte directory sector, and two entries in one directory routinely
/// share one, so minting the second name mutates a sector the first name
/// already occupies. Creating each slot at its first publish puts that
/// mutation after generation 1 is adopted and is the only pointer the
/// node has — the worst possible moment. Doing it first puts it where
/// nothing has been adopted yet, and from the first adopted generation
/// onward every publish overwrites `SNAP_PTR_SIZE` bytes in a file that
/// already has its size and its cluster chain, leaving the directory
/// untouched. An existing slot is read first and left alone if it is
/// already full size: a node upgrading into this scheme must not have its
/// recovered pointer zeroed. A fresh slot gets all zeroes, which
/// `decode_snap_ptr` rejects, so it is "nothing yet" rather than a
/// competing record.
///
/// Then the INACTIVE slot is written: the record boot would follow today
/// is never the one being overwritten, so no failure between here and
/// the fsync can leave the node without a usable pointer. The slot is
/// read back and re-validated before the new generation is adopted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
#[inline(never)]
pub(super) unsafe fn persist_snap_pointer(s: &mut Snapshot, sys: &SyscallTable) -> Step {
    loop {
        match s.p_phase {
            P_START => {
                s.p_mslot = 0;
                s.p_phase = if s.snap_ptr_slots_materialized {
                    P_WRITE_OPEN
                } else {
                    P_MAT_OPEN
                };
            }
            P_MAT_OPEN => {
                if s.p_mslot as usize >= SNAP_PTR_SLOTS {
                    s.snap_ptr_slots_materialized = true;
                    s.p_phase = P_WRITE_OPEN;
                    continue;
                }
                let plen = build_snap_ptr_slot_path(s, s.p_mslot);
                let file = SysFs(sys).open_create(&s.path_buf[..plen]);
                if later(file) {
                    return Step::Later;
                }
                if file < 0 {
                    s.p_phase = P_IDLE;
                    say_if_fs_refused(s, sys, file);
                    // A device with no FS at all has no pointer to keep.
                    return if file == answer::NO_DEVICE || file == answer::UNKNOWN_OP {
                        Step::Done
                    } else {
                        Step::Fail
                    };
                }
                s.p_file = file;
                s.p_seeked = false;
                s.p_got = 0;
                s.p_phase = P_MAT_PROBE;
            }
            P_MAT_PROBE => {
                // A short read is the test for "not yet sized": a file
                // created a moment ago reads 0, one written by a previous
                // boot reads SNAP_PTR_SIZE and keeps whatever record it holds.
                if !s.p_seeked {
                    let rc = SysFs(sys).seek(s.p_file, 0);
                    if later(rc) {
                        return Step::Later;
                    }
                    if rc < 0 {
                        s.p_phase = P_MAT_NEUTRAL;
                        s.p_seeked = false;
                        s.p_moved = 0;
                        continue;
                    }
                    s.p_seeked = true;
                }
                let mut got = s.p_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    s.p_file,
                    &mut s.p_check[..SNAP_PTR_SIZE],
                    &mut got,
                );
                s.p_got = got as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => {
                        p_close(s, sys);
                        s.p_phase = P_MAT_NAME;
                    }
                    Io::End | Io::Fail(_) => {
                        s.p_seeked = false;
                        s.p_moved = 0;
                        s.p_phase = P_MAT_NEUTRAL;
                    }
                }
            }
            P_MAT_NEUTRAL => {
                if !s.p_seeked {
                    let rc = SysFs(sys).seek(s.p_file, 0);
                    if later(rc) {
                        return Step::Later;
                    }
                    if rc < 0 {
                        return p_fail(s, sys);
                    }
                    s.p_seeked = true;
                }
                let neutral = [0u8; SNAP_PTR_SIZE];
                let mut moved = s.p_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.p_file,
                    &neutral[..SNAP_PTR_SIZE],
                    &mut moved,
                );
                s.p_moved = moved as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => s.p_phase = P_MAT_FSYNC,
                    Io::End | Io::Fail(_) => return p_fail(s, sys),
                }
            }
            P_MAT_FSYNC => {
                let rc = SysFs(sys).fsync(s.p_file);
                if later(rc) {
                    return Step::Later;
                }
                if rc != 0 {
                    return p_fail(s, sys);
                }
                p_close(s, sys);
                s.p_phase = P_MAT_NAME;
            }
            P_MAT_NAME => {
                let plen = build_snap_ptr_slot_path(s, s.p_mslot);
                match publish_name(s, sys, plen) {
                    Step::Later => return Step::Later,
                    Step::Fail => return p_fail(s, sys),
                    Step::Done => {
                        s.p_mslot += 1;
                        s.p_phase = P_MAT_OPEN;
                    }
                }
            }
            P_WRITE_OPEN => {
                // Both names and both sizes are settled before anything is
                // adopted, so no publish below ever mutates the directory.
                let slot = 1 - (s.snap_ptr_slot & 1);
                let plen = build_snap_ptr_slot_path(s, slot);
                let file = SysFs(sys).open_create(&s.path_buf[..plen]);
                if later(file) {
                    return Step::Later;
                }
                if file < 0 {
                    s.p_phase = P_IDLE;
                    say_if_fs_refused(s, sys, file);
                    return if file == answer::NO_DEVICE || file == answer::UNKNOWN_OP {
                        Step::Done
                    } else {
                        Step::Fail
                    };
                }
                s.p_file = file;
                s.p_slot = slot;
                s.p_gen = s.snap_ptr_generation.wrapping_add(1);
                let mut buf = [0u8; SNAP_PTR_SIZE];
                encode_snap_ptr(&mut buf, s.p_gen, s.p_index);
                s.p_buf = buf;
                s.p_moved = 0;
                s.p_phase = P_WRITE;
            }
            P_WRITE => {
                let mut moved = s.p_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.p_file,
                    &s.p_buf[..SNAP_PTR_SIZE],
                    &mut moved,
                );
                s.p_moved = moved as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => s.p_phase = P_FSYNC,
                    Io::End | Io::Fail(_) => return p_fail(s, sys),
                }
            }
            P_FSYNC => {
                let rc = SysFs(sys).fsync(s.p_file);
                if later(rc) {
                    return Step::Later;
                }
                if rc != 0 {
                    return p_fail(s, sys);
                }
                s.p_seeked = false;
                s.p_got = 0;
                s.p_phase = P_CHECK;
            }
            P_CHECK => {
                // Read the slot back and re-validate before adopting the new
                // generation. The read is served through the descriptor that
                // just wrote, so it proves the provider holds the bytes it
                // accepted — a short or mis-encoded write is caught here; the
                // fsync above is what carries them to media.
                if !s.p_seeked {
                    let rc = SysFs(sys).seek(s.p_file, 0);
                    if later(rc) {
                        return Step::Later;
                    }
                    if rc < 0 {
                        return p_fail(s, sys);
                    }
                    s.p_seeked = true;
                }
                let mut got = s.p_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    s.p_file,
                    &mut s.p_check[..SNAP_PTR_SIZE],
                    &mut got,
                );
                s.p_got = got as u8;
                match io {
                    Io::Later => return Step::Later,
                    Io::Done => {}
                    Io::End | Io::Fail(_) => return p_fail(s, sys),
                }
                p_close(s, sys);
                if decode_snap_ptr(&s.p_check) != Some((s.p_gen, s.p_index)) {
                    s.p_phase = P_IDLE;
                    return Step::Fail;
                }
                // The name was fenced at materialisation, before anything
                // was adopted, and this publish changed neither the size nor
                // the cluster chain — so the directory entry is exactly as
                // it was and needs no second fence.
                s.snap_ptr_slot = s.p_slot;
                s.snap_ptr_generation = s.p_gen;
                s.p_phase = P_IDLE;
                return Step::Done;
            }
            _ => {
                s.p_phase = P_IDLE;
                return Step::Fail;
            }
        }
    }
}

/// Build the snapshot path: `<wal_dir>/p<NNNN>_<NNNNNNNN>.snap`.
///
/// All partitions share the one `wal_dir` directory; the partition_id is
/// stamped into the filename rather than a per-partition subdirectory,
/// mirroring `wal::encode_segment_path`. `OPEN_CREATE` creates files
/// but does not `mkdir` parents, so the flat layout is what makes the
/// artefact appear on disk given the one directory the wal component
/// creates.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot`.
pub(super) unsafe fn build_snapshot_path(s: &mut Snapshot, index: Index) -> usize {
    store_names::encode(
        s.partition_id,
        Record::Snapshot { index },
        s.root_path != 0,
        &s.dir,
        &mut s.path_buf,
    )
}

/// Lazily probe the FS provider's capability bitmap for `UNLINK` support
/// (same shape as `wal::fs_unlink_supported`). A CAPS call the provider
/// cannot answer yet stays unprobed and retries later rather than caching
/// a transient answer.
pub(super) unsafe fn fs_unlink_supported(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    ensure_fs_caps(s, sys);
    s.fs_unlink_probe == 1
}

/// One-shot FS capability probe, caching the `UNLINK` and `FSYNC_NAME`
/// dispositions together. Returns whether the bitmap is known. `RETRY`
/// (the provider is still attaching its volume) leaves both unprobed and
/// is asked again later, never latched as "absent"; any other failure is
/// latched as offering nothing optional.
pub(super) unsafe fn ensure_fs_caps(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    if s.fs_unlink_probe != 0 {
        return true;
    }
    let mut word = [0u8; 4];
    let rc = SysFs(sys).caps(&mut word);
    if later(rc) {
        return false;
    }
    let bits = if rc == 0 { u32::from_le_bytes(word) } else { 0 };
    s.fs_unlink_probe = if bits & caps::UNLINK != 0 { 1 } else { 2 };
    s.name_fence_probe = if bits & caps::FSYNC_NAME != 0 {
        NAME_FENCE_PRESENT
    } else {
        NAME_FENCE_ABSENT
    };
    true
}

/// Publish the parent-directory entry for the path currently staged in
/// `path_buf` — the fence that makes a snapshot artefact, a pointer
/// slot, or a retirement survive a power cut. Same posture rules as the
/// WAL's `publish_name`: strict refuses what the provider cannot fence,
/// auto meters it. `Later` while the fence (or the capability probe) is
/// undecided: the caller re-stages the same path and asks again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn publish_name(s: &mut Snapshot, sys: &SyscallTable, plen: usize) -> Step {
    if !ensure_fs_caps(s, sys) {
        return Step::Later;
    }
    if s.name_fence_probe != NAME_FENCE_PRESENT {
        if s.name_fence == NAME_FENCE_STRICT {
            dev_log(sys, 1, b"[snap] no name fence".as_ptr(), 20);
            return Step::Fail;
        }
        s.name_unfenced = s.name_unfenced.saturating_add(1);
        return Step::Done;
    }
    let rc = SysFs(sys).fsync_name(&s.path_buf[..plen]);
    if later(rc) {
        return Step::Later;
    }
    if rc == 0 {
        return Step::Done;
    }
    dev_log(sys, 1, b"[snap] name fence FAIL".as_ptr(), 22);
    Step::Fail
}

/// Retire the previous snapshot file after a NEWER one is durable, so the
/// disk holds exactly one snapshot artefact per partition in steady state
/// instead of accumulating one per WAL rotation. Best-effort: a missing
/// file (operator GC, skip_replay renumbering) or a provider without
/// `caps::UNLINK` leaves the old file orphaned — never an error, the new
/// snapshot's durability is already established by the caller. The unlink
/// and its name fence are resumed across steps (`unlink_step`); one
/// retirement is in flight at a time, and the latest one asked for while
/// it runs follows it.
pub(super) unsafe fn unlink_prev_snapshot(
    s: &mut Snapshot,
    sys: &SyscallTable,
    prev_index: Index,
    new_index: Index,
) {
    if prev_index == 0 || prev_index == new_index {
        return;
    }
    if s.ul_phase != UL_IDLE {
        s.ul_queued = prev_index;
        return;
    }
    s.ul_index = prev_index;
    s.ul_taken = false;
    s.ul_phase = UL_CAPS;
    unlink_step(s, sys);
}

/// Resume the previous-snapshot retirement.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn unlink_step(s: &mut Snapshot, sys: &SyscallTable) {
    loop {
        match s.ul_phase {
            UL_IDLE => {
                if s.ul_queued == 0 {
                    return;
                }
                s.ul_index = s.ul_queued;
                s.ul_queued = 0;
                s.ul_taken = false;
                s.ul_phase = UL_CAPS;
            }
            UL_CAPS => {
                if !ensure_fs_caps(s, sys) {
                    return;
                }
                s.ul_phase = if fs_unlink_supported(s, sys) {
                    UL_UNLINK
                } else {
                    UL_IDLE
                };
            }
            UL_UNLINK => {
                let plen = build_snapshot_path(s, s.ul_index);
                if plen == 0 {
                    s.ul_phase = UL_IDLE;
                    continue;
                }
                let rc = SysFs(sys).unlink(&s.path_buf[..plen]);
                if rc == answer::IN_PROGRESS {
                    s.ul_taken = true;
                }
                if later(rc) {
                    return;
                }
                // A taken unlink whose decision the provider dropped answers
                // NOT_FOUND when re-asked: the removal it started happened.
                s.ul_phase = if rc == 0 || (rc == answer::NOT_FOUND && s.ul_taken) {
                    UL_NAME
                } else {
                    UL_IDLE
                };
            }
            UL_NAME => {
                let plen = build_snapshot_path(s, s.ul_index);
                match publish_name(s, sys, plen) {
                    Step::Later => return,
                    Step::Fail => s.ul_phase = UL_IDLE,
                    Step::Done => {
                        // Retirement is complete only once the REMOVAL of
                        // the name is durable: an unlink left in a volatile
                        // directory cache resurrects the retired snapshot
                        // after a power cut.
                        dev_log(sys, 3, b"[snap] retired".as_ptr(), 14);
                        if sealing(s) && s.done_epoch != 0 {
                            s.sealed_epoch = s.done_epoch;
                        }
                        s.ul_phase = UL_IDLE;
                    }
                }
            }
            _ => s.ul_phase = UL_IDLE,
        }
    }
}
