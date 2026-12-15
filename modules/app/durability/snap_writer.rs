//! A snapshot file written across steps: header, body, trailer, fence.

use super::*;

/// Open the snapshot file for `index` positioned at the start of its
/// body, resumably: `*file` holds the descriptor once opened, `*seeked`
/// once positioned. `Io::Done` when ready to read the body; `Io::Later`
/// while the open or the seek is unanswered; `Io::Fail` when the file
/// cannot be had (the descriptor is closed).
///
/// Snapshot bodies are never resident, so every consumer — the app
/// restore, the export to a follower, the boot-time verify — reads them
/// back from the file through this.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn snap_open_body(
    s: &mut Snapshot,
    sys: &SyscallTable,
    index: Index,
    file: &mut i32,
    seeked: &mut bool,
) -> Io {
    if *file < 0 {
        let plen = build_snapshot_path(s, index);
        if plen == 0 {
            return Io::Fail(-1);
        }
        let opened = SysFs(sys).open(&s.path_buf[..plen]);
        if later(opened) {
            return Io::Later;
        }
        if opened < 0 {
            return Io::Fail(opened);
        }
        *file = opened;
        *seeked = false;
    }
    if !*seeked {
        let rc = SysFs(sys).seek(*file, SNAP_HDR_LEN as u64);
        if later(rc) {
            return Io::Later;
        }
        if rc < 0 {
            SysFs(sys).close(*file);
            *file = -1;
            return Io::Fail(rc);
        }
        *seeked = true;
    }
    Io::Done
}

/// The configuration a snapshot at `index` records: the one being
/// written, the last one published, or (taking one now) the log's.
pub(super) fn membership_of(s: &Snapshot, index: Index) -> wire::Membership {
    if index == s.windex {
        s.wmembership
    } else if index == s.last_snapshot_index {
        s.last_snapshot_membership
    } else {
        s.cfg.at(index)
    }
}

/// Build the snapshot header for `body_len` bytes of body.
pub(super) fn snap_header(
    s: &Snapshot,
    term: Term,
    last_idx: Index,
    last_term: Term,
    body_len: u32,
) -> [u8; SNAP_HDR_LEN] {
    let mut hdr = [0u8; SNAP_HDR_LEN];
    hdr[0..4].copy_from_slice(&MAGIC_SNAP.to_le_bytes());
    hdr[4..6].copy_from_slice(&s.partition_id.to_le_bytes());
    hdr[6..8].copy_from_slice(&SNAP_FORMAT_ID.to_le_bytes());
    hdr[8..16].copy_from_slice(&term.to_le_bytes());
    hdr[16..24].copy_from_slice(&last_idx.to_le_bytes());
    hdr[24..32].copy_from_slice(&last_term.to_le_bytes());
    // Sealed, the epoch is the one the stream's chunks were sealed under,
    // fixed when it began.
    let epoch = if sealing(s) { s.wepoch } else { s.dek_epoch };
    hdr[32..36].copy_from_slice(&epoch.to_le_bytes());
    hdr[36..40].copy_from_slice(&body_len.to_le_bytes());
    hdr[SNAP_MEMBERSHIP_OFF..].copy_from_slice(&s.wmembership.encode());
    hdr
}

/// Say so, once, when `fs` refuses this module.
///
/// A refused open is not a transient failure: the build's grant set does not
/// carry `fs`, so every retry is refused the same way. It reaches a caller
/// as a negative file like any other error, which is how a mis-scoped claim
/// once cost a whole afternoon — the snapshot writer demanded an install a
/// hundred times, logged `[snap] open fail` at trace level each time, and
/// never said that it was being refused rather than failing.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI in `fluxor_abi`.
pub(super) unsafe fn say_if_fs_refused(s: &mut Snapshot, sys: &SyscallTable, file: i32) {
    if file != answer::DENIED || s.fs_refused_logged {
        return;
    }
    s.fs_refused_logged = true;
    let m = b"[snap] ERROR fs refused this module (DENIED): it holds no fs grant, so no retry can open a snapshot; check the build's grant set and its [[resources]] variants";
    dev_log(sys, 1, m.as_ptr(), m.len());
}

/// Open a snapshot file and write a placeholder header, ready for
/// `snap_append`. Returns `(started, had_fs)` with the same
/// had_fs contract as the old `write_snapshot_durable`: false means no
/// FS provider at all (an in-memory graph), which is not a failure.
///
/// The open and the header write are non-blocking: an open the provider
/// has not answered yet leaves the stream started (an FS that answers
/// `RETRY` exists), and the writer resumes it (`drive_writer`) while the
/// snapshot's inputs are held. A later refusal fails the stream, which
/// the next append or the finish reports.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn snap_begin(
    s: &mut Snapshot,
    sys: &SyscallTable,
    term: Term,
    last_idx: Index,
    last_term: Term,
    membership: wire::Membership,
) -> (bool, bool) {
    snap_abort(s, sys);
    // A name carries the low digits of the index: a snapshot that would
    // be written over the one the pointer names waits for another index.
    let held = s.last_snapshot_index;
    if held != 0 && store_names::snapshot_names_collide(held, last_idx, s.root_path != 0) {
        return (false, true);
    }
    s.wmembership = membership;
    let plen = build_snapshot_path(s, last_idx);
    if plen == 0 {
        return (false, false);
    }
    let file = SysFs(sys).open_create(&s.path_buf[..plen]);
    if !later(file) && file < 0 {
        // Genuinely no FS provider (in-memory graph): nothing to durably
        // install. ANY other error (IO_FAILED, NO_SPACE, missing parent dir)
        // reports had_fs=true so the caller withholds its install signal
        // and the source retries. A refusal lands here too — it is not a
        // transient failure, so it is named rather than retried quietly.
        say_if_fs_refused(s, sys, file);
        return (
            false,
            file != answer::NO_DEVICE && file != answer::UNKNOWN_OP,
        );
    }
    if sealing(s) {
        // A fresh generation, the epoch in force, and the chunk key under
        // both. No epoch yet (the wal has not established one) or no key
        // refuses the stream: the caller withholds its install signal.
        s.wepoch = s.dek_epoch;
        s.wterm = term;
        s.windex = last_idx;
        let ok = s.wepoch != 0 && sealed::random_fill(&SysVault(sys), &mut s.wgen);
        s.wkey = if ok {
            snap_key(s, sys, s.wepoch, &s.wgen)
        } else {
            -1
        };
        if s.wkey < 0 {
            if file >= 0 {
                SysFs(sys).close(file);
            }
            s.seal_failures = s.seal_failures.saturating_add(1);
            dev_log(sys, 2, b"[snap] seal key unavailable".as_ptr(), 27);
            return (false, true);
        }
        s.wchunk = 0;
        s.wfill = 0;
        s.wstored = 0;
    }
    s.wbody = 0;
    s.wterm = term;
    s.windex = last_idx;
    s.wlast_term = last_term;
    // Placeholder header: body_len is not known until the last chunk.
    // `snap_finish` seeks back and rewrites it.
    s.w_hdr = snap_header(s, term, last_idx, last_term, 0);
    s.w_failed = false;
    s.w_finish = false;
    s.w_owner = OWNER_NONE;
    s.w_moved = 0;
    s.w_seeked = false;
    s.ap_from = 0;
    s.ap_to = 0;
    s.wq_len = 0;
    s.wq_moved = 0;
    if file >= 0 {
        s.wfile = file;
        s.w_phase = W_HDR;
    } else {
        // Not answered yet: the same open is asked again by the writer.
        s.w_phase = W_OPEN;
    }
    drive_writer(s, sys);
    if s.w_failed {
        snap_abort(s, sys);
        return (false, true);
    }
    (true, true)
}

/// Append `len` body bytes, `msg_buf[from..from + len]`, to the snapshot
/// being streamed. The bytes are queued and written as the provider takes
/// them (a short write resumes after what moved); `msg_buf` is not reused
/// until they are, because the snapshot's inputs are held meanwhile
/// (`writer_holds_input`). False once the stream has failed.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable`; `from + len` must lie within `msg_buf`.
pub(super) unsafe fn snap_append(
    s: &mut Snapshot,
    sys: &SyscallTable,
    from: usize,
    len: usize,
) -> bool {
    if s.w_failed || s.w_phase == W_IDLE || s.w_phase >= W_FIN_SEAL {
        snap_abort(s, sys);
        return false;
    }
    if len == 0 {
        return true;
    }
    if from + len > s.msg_buf.len() || s.ap_from < s.ap_to {
        snap_abort(s, sys);
        return false;
    }
    s.ap_from = from as u32;
    s.ap_to = (from + len) as u32;
    s.wbody = s.wbody.saturating_add(len as u32);
    drive_writer(s, sys);
    if s.w_failed {
        snap_abort(s, sys);
        return false;
    }
    true
}

/// The writer holds the snapshot's inputs: bytes queued from `msg_buf`
/// not yet written, a sealed chunk not yet written, an open or header not
/// yet answered, or a finish under way. Nothing reads into `msg_buf`,
/// and no other stream starts, until it does not.
pub(super) fn writer_holds_input(s: &Snapshot) -> bool {
    s.ap_from < s.ap_to
        || s.wq_moved < s.wq_len
        || s.w_phase == W_OPEN
        || s.w_phase == W_HDR
        || (s.w_finish && s.w_phase != W_IDLE)
}

/// Write the queued bytes: a sealed chunk in `seal_buf[..wq_len]`, then
/// whatever of `msg_buf[ap_from..ap_to]` is left — staged toward whole
/// sealed chunks when sealing, written straight through otherwise.
/// `Done` once nothing is queued.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn drain_append(s: &mut Snapshot, sys: &SyscallTable) -> Step {
    loop {
        if s.wq_moved < s.wq_len {
            let mut moved = s.wq_moved as usize;
            let io = fs_step::write_from(
                &SysFs(sys),
                WriteOp::Sync,
                s.wfile,
                &s.seal_buf[..s.wq_len as usize],
                &mut moved,
            );
            s.wq_moved = moved as u32;
            match io {
                Io::Later => return Step::Later,
                Io::Done => {
                    s.wq_len = 0;
                    s.wq_moved = 0;
                }
                Io::End | Io::Fail(_) => return Step::Fail,
            }
        }
        if s.ap_from >= s.ap_to {
            return Step::Done;
        }
        if sealing(s) {
            // Stage toward whole `SEAL_CHUNK_PLAIN` chunks; the remainder
            // is sealed as the final chunk by the finish.
            let room = SEAL_CHUNK_PLAIN - s.wfill as usize;
            let take = ((s.ap_to - s.ap_from) as usize).min(room);
            core::ptr::copy_nonoverlapping(
                s.msg_buf.as_ptr().add(s.ap_from as usize),
                s.seal_buf
                    .as_mut_ptr()
                    .add(sealed::SNAP_HDR_LEN + s.wfill as usize),
                take,
            );
            s.wfill += take as u32;
            s.ap_from += take as u32;
            if s.wfill as usize == SEAL_CHUNK_PLAIN && !seal_chunk_out(s, sys, 0) {
                return Step::Fail;
            }
        } else {
            let mut moved = s.ap_from as usize;
            let io = fs_step::write_from(
                &SysFs(sys),
                WriteOp::Sync,
                s.wfile,
                &s.msg_buf[..s.ap_to as usize],
                &mut moved,
            );
            s.ap_from = moved as u32;
            match io {
                Io::Later => return Step::Later,
                Io::Done => {}
                Io::End | Io::Fail(_) => return Step::Fail,
            }
        }
    }
}

/// Close and discard a snapshot being streamed. Idempotent.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn snap_abort(s: &mut Snapshot, sys: &SyscallTable) {
    if s.wfile >= 0 {
        SysFs(sys).close(s.wfile);
        s.wfile = -1;
    }
    s.wbody = 0;
    if s.wkey >= 0 {
        sealed::destroy(&SysVault(sys), s.wkey);
        s.wkey = -1;
    }
    s.wfill = 0;
    s.w_phase = W_IDLE;
    s.w_finish = false;
    s.w_owner = OWNER_NONE;
    s.w_for = OWNER_NONE;
    s.ap_from = 0;
    s.ap_to = 0;
    s.wq_len = 0;
    s.wq_moved = 0;
    s.p_phase = P_IDLE;
    if s.p_file >= 0 {
        SysFs(sys).close(s.p_file);
        s.p_file = -1;
    }
}

/// The stream failed: close it. A finish under way reports not durable
/// to its owner; a stream still accepting appends refuses the next one.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn fail_writer(s: &mut Snapshot, sys: &SyscallTable) {
    let finishing = s.w_finish;
    let owner = s.w_owner;
    snap_abort(s, sys);
    s.w_failed = true;
    if finishing {
        s.install_failures = s.install_failures.saturating_add(1);
        dev_log(sys, 3, b"[snap] durable FAIL".as_ptr(), 19);
        s.w_owner = owner;
        s.w_durable = false;
        s.w_ptr_ok = false;
        s.w_phase = W_DONE;
    }
}

/// Finalise the streamed snapshot for `owner`: rewrite the header with
/// the true body length, compute the `header || body` CRC by reading the
/// body back, append the trailer, fsync, close, publish the name, then
/// persist the boot pointer naming it. The owner's completion
/// (`complete_writer`) runs once all of that has answered — this step or a
/// later one; the snapshot's inputs are held meanwhile.
///
/// The read-back is what lets the body stream without being buffered:
/// the CRC's first input is a header field that only the last chunk
/// determines. Reading a file written moments ago is cheap next to
/// holding every snapshot body in module state.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn snap_finish(s: &mut Snapshot, sys: &SyscallTable, owner: u8) {
    s.w_owner = owner;
    s.w_finish = true;
    s.w_durable = false;
    s.w_ptr_ok = false;
    if s.w_failed || s.w_phase == W_IDLE {
        fail_writer(s, sys);
        return;
    }
    drive_writer(s, sys);
}

/// Seek the stream's descriptor once per phase (`w_seeked`).
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn w_seek(s: &mut Snapshot, sys: &SyscallTable, at: u32) -> Step {
    if s.w_seeked {
        return Step::Done;
    }
    let rc = SysFs(sys).seek(s.wfile, u64::from(at));
    if later(rc) {
        return Step::Later;
    }
    if rc < 0 {
        return Step::Fail;
    }
    s.w_seeked = true;
    Step::Done
}

/// Resume the snapshot writer through its phases (`W_*`). Each request is
/// re-asked unchanged until the provider decides it; the loop continues
/// while phases complete and stops at the first that has to wait.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn drive_writer(s: &mut Snapshot, sys: &SyscallTable) {
    loop {
        match s.w_phase {
            W_OPEN => {
                let plen = build_snapshot_path(s, s.windex);
                let file = SysFs(sys).open_create(&s.path_buf[..plen]);
                if later(file) {
                    return;
                }
                if file < 0 {
                    fail_writer(s, sys);
                    return;
                }
                s.wfile = file;
                s.w_moved = 0;
                s.w_phase = W_HDR;
            }
            W_HDR => {
                let mut moved = s.w_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.wfile,
                    &s.w_hdr[..SNAP_HDR_LEN],
                    &mut moved,
                );
                s.w_moved = moved as u32;
                match io {
                    Io::Later => return,
                    Io::Done => s.w_phase = W_STREAM,
                    Io::End | Io::Fail(_) => {
                        fail_writer(s, sys);
                        return;
                    }
                }
            }
            W_STREAM => match drain_append(s, sys) {
                Step::Later => return,
                Step::Fail => {
                    fail_writer(s, sys);
                    return;
                }
                Step::Done => {
                    if !s.w_finish {
                        return;
                    }
                    s.w_phase = W_FIN_SEAL;
                }
            },
            W_FIN_SEAL => {
                // Sealed, the body ends with the chunk carrying the final
                // flag: the staged remainder, possibly empty, so every
                // sealed body has an authenticated end.
                if sealing(s) {
                    if !seal_chunk_out(s, sys, sealed::SNAP_FLAG_FINAL) {
                        fail_writer(s, sys);
                        return;
                    }
                    if s.wkey >= 0 {
                        sealed::destroy(&SysVault(sys), s.wkey);
                        s.wkey = -1;
                    }
                }
                s.w_phase = W_FIN_FLUSH;
            }
            W_FIN_FLUSH => match drain_append(s, sys) {
                Step::Later => return,
                Step::Fail => {
                    fail_writer(s, sys);
                    return;
                }
                Step::Done => {
                    let body_len = if sealing(s) { s.wstored } else { s.wbody };
                    s.w_body_len = body_len;
                    s.w_hdr = snap_header(s, s.wterm, s.windex, s.wlast_term, body_len);
                    s.w_seeked = false;
                    s.w_moved = 0;
                    s.w_phase = W_FIN_HDR;
                }
            },
            W_FIN_HDR => {
                // 1. True header at offset 0.
                match w_seek(s, sys, 0) {
                    Step::Later => return,
                    Step::Fail => {
                        fail_writer(s, sys);
                        return;
                    }
                    Step::Done => {}
                }
                let mut moved = s.w_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.wfile,
                    &s.w_hdr[..SNAP_HDR_LEN],
                    &mut moved,
                );
                s.w_moved = moved as u32;
                match io {
                    Io::Later => return,
                    Io::Done => {
                        // 2. CRC over header || body, reading the body back
                        //    in chunks.
                        s.w_crc.reset();
                        let hdr = s.w_hdr;
                        s.w_crc.update(&hdr);
                        s.w_read = 0;
                        s.w_vgot = 0;
                        s.w_seeked = false;
                        s.w_phase = W_FIN_CRC;
                    }
                    Io::End | Io::Fail(_) => {
                        fail_writer(s, sys);
                        return;
                    }
                }
            }
            W_FIN_CRC => {
                if s.w_read < s.w_body_len {
                    match w_seek(s, sys, SNAP_HDR_LEN as u32) {
                        Step::Later => return,
                        Step::Fail => {
                            fail_writer(s, sys);
                            return;
                        }
                        Step::Done => {}
                    }
                    let want = ((s.w_body_len - s.w_read) as usize).min(SNAP_VERIFY_CHUNK);
                    let mut got = s.w_vgot as usize;
                    let io =
                        fs_step::read_into(&SysFs(sys), s.wfile, &mut s.w_vbuf[..want], &mut got);
                    s.w_vgot = got as u32;
                    match io {
                        Io::Later => return,
                        Io::Done => {
                            let v = s.w_vbuf;
                            s.w_crc.update(&v[..want]);
                            s.w_read += want as u32;
                            s.w_vgot = 0;
                        }
                        Io::End | Io::Fail(_) => {
                            fail_writer(s, sys);
                            return;
                        }
                    }
                } else {
                    // 3. Trailer at the end, then one trailing fsync makes
                    //    the whole file durable atomically.
                    s.w_trailer[0..4].copy_from_slice(&s.w_crc.finalize().to_le_bytes());
                    s.w_trailer[4..8].copy_from_slice(&END_MAGIC_SNAP.to_le_bytes());
                    s.w_seeked = false;
                    s.w_moved = 0;
                    s.w_phase = W_FIN_TRAILER;
                }
            }
            W_FIN_TRAILER => {
                match w_seek(s, sys, SNAP_HDR_LEN as u32 + s.w_body_len) {
                    Step::Later => return,
                    Step::Fail => {
                        fail_writer(s, sys);
                        return;
                    }
                    Step::Done => {}
                }
                let mut moved = s.w_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.wfile,
                    &s.w_trailer[..SNAP_TRAILER_LEN],
                    &mut moved,
                );
                s.w_moved = moved as u32;
                match io {
                    Io::Later => return,
                    Io::Done => s.w_phase = W_FIN_FSYNC,
                    Io::End | Io::Fail(_) => {
                        fail_writer(s, sys);
                        return;
                    }
                }
            }
            W_FIN_FSYNC => {
                // Durability is fenced BEFORE the close: CLOSE never waits
                // and reports no write-back failure.
                let rc = SysFs(sys).fsync(s.wfile);
                if later(rc) {
                    return;
                }
                if rc != 0 {
                    fail_writer(s, sys);
                    return;
                }
                SysFs(sys).close(s.wfile);
                s.wfile = -1;
                s.w_phase = W_FIN_NAME;
            }
            W_FIN_NAME => {
                // The artefact is self-describing (magic + CRC + END_MAGIC),
                // so it is published under its final name rather than
                // renamed into place. That name is only durable once its
                // parent-directory entry is fenced.
                let plen = build_snapshot_path(s, s.windex);
                let st = if plen > 0 {
                    publish_name(s, sys, plen)
                } else {
                    Step::Fail
                };
                match st {
                    Step::Later => return,
                    Step::Fail => {
                        fail_writer(s, sys);
                        return;
                    }
                    Step::Done => {
                        let logical = s.wbody;
                        s.body_len = logical;
                        s.snap_bytes_written = s.snap_bytes_written.saturating_add(logical as u64);
                        if sealing(s) {
                            // The previous file may survive until it is
                            // retired: keep the lower of the two epochs live
                            // until then.
                            s.done_epoch = s.wepoch;
                            if s.sealed_epoch == 0 || s.wepoch < s.sealed_epoch {
                                s.sealed_epoch = s.wepoch;
                            }
                        }
                        dev_log(sys, 3, b"[snap] durable".as_ptr(), 14);
                        s.wbody = 0;
                        s.w_durable = true;
                        s.p_index = s.windex;
                        s.p_phase = P_START;
                        s.w_phase = W_PTR;
                    }
                }
            }
            W_PTR => match persist_snap_pointer(s, sys) {
                Step::Later => return,
                Step::Fail => {
                    s.w_ptr_ok = false;
                    s.w_phase = W_DONE;
                }
                Step::Done => {
                    s.w_ptr_ok = true;
                    s.w_phase = W_DONE;
                }
            },
            _ => return,
        }
    }
}

/// Hand a finished stream's outcome to whichever owner asked for the
/// finish, once (`W_DONE`).
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn complete_writer(s: &mut Snapshot, sys: &SyscallTable) {
    if s.w_phase != W_DONE {
        return;
    }
    let owner = s.w_owner;
    let durable = s.w_durable;
    let ptr_ok = s.w_ptr_ok;
    s.w_phase = W_IDLE;
    s.w_finish = false;
    s.w_owner = OWNER_NONE;
    s.w_failed = false;
    match owner {
        OWNER_CAPTURE => capture_done(s, sys, durable, ptr_ok),
        OWNER_INSTALL => install_done(s, sys, durable && ptr_ok),
        _ => {}
    }
}
