//! Boot: the snapshot the pointer names, verified, and its image handed to the
//! state machine.

use super::*;

/// Begin handing the body of the snapshot at `index` to the app. `term`
/// labels it for the app: the last included entry's term, the term of
/// the index its cursor lands on. `seal_term` is the term a sealed body
/// was sealed under (the snapshot header's `term`), which its chunks
/// authenticate against.
pub(super) unsafe fn restore_begin(
    s: &mut Snapshot,
    term: Term,
    seal_term: Term,
    index: Index,
    total: u64,
    install: bool,
) {
    s.rs_phase = RS_SENDING;
    s.rs_install = install;
    s.rs_term = term;
    s.rs_index = index;
    s.rs_total = total;
    s.rs_off = 0;
    s.rs_reset_sent = false;
    s.rs_last_done = false;
    s.rs_held = 0;
    s.rs_ticks = 0;
    s.rs_file = -1;
    s.rs_seeked = false;
    s.rs_got = 0;
    s.rs_reader = ChunkReader::new(seal_term, index, membership_of(s, index));
}

/// Close the restore's file and key.
pub(super) unsafe fn restore_close(s: &mut Snapshot, sys: &SyscallTable) {
    if s.rs_file >= 0 {
        SysFs(sys).close(s.rs_file);
        s.rs_file = -1;
    }
    s.rs_seeked = false;
    s.rs_got = 0;
    if s.rs_reader.key >= 0 {
        sealed::destroy(&SysVault(sys), s.rs_reader.key);
        s.rs_reader.key = -1;
    }
    s.rs_held = 0;
}

/// One step of the hand-off: the RESET, then the body a chunk at a time
/// for as long as the control channel takes it, resuming where it
/// stopped. Then, for a peer install with the acknowledgement wired, the
/// wait for it. Leaves `rs_phase` at `RS_DONE` or `RS_FAILED` when over.
pub(super) unsafe fn restore_step(s: &mut Snapshot, sys: &SyscallTable) {
    if s.rs_phase == RS_AWAIT_ACK {
        s.rs_ticks = s.rs_ticks.saturating_add(1);
        if s.rs_ticks > RS_ACK_TICKS {
            s.rs_phase = RS_FAILED;
        }
        return;
    }
    if s.rs_relay {
        relay_flush(s, sys);
        return;
    }
    if s.rs_phase != RS_SENDING || s.out_app_ctl < 0 {
        return;
    }
    if !s.rs_reset_sent {
        let mut hdr = [0u8; 16];
        hdr[..8].copy_from_slice(&s.rs_term.to_le_bytes());
        hdr[8..].copy_from_slice(&s.rs_index.to_le_bytes());
        if wire_channels::channel_write_msg(sys, s.out_app_ctl, wire::MSG_APP_SNAPSHOT_RESET, &hdr)
            <= 0
        {
            return;
        }
        s.rs_reset_sent = true;
    }
    if s.rs_total > 0 && (s.rs_file < 0 || !s.rs_seeked) {
        let mut file = s.rs_file;
        let mut seeked = s.rs_seeked;
        let io = snap_open_body(s, sys, s.rs_index, &mut file, &mut seeked);
        s.rs_file = file;
        s.rs_seeked = seeked;
        match io {
            Io::Later => return, // the open or seek is asked again next step
            Io::Done => {}
            Io::End | Io::Fail(_) => {
                s.rs_phase = RS_FAILED;
                return;
            }
        }
    }
    let sealed_body = sealing(s) && s.rs_total > 0;
    for _ in 0..8 {
        if s.rs_held > 0 {
            let n = s.rs_held as usize;
            let w = if s.rs_held_sealed {
                let start = sealed::SNAP_HDR_LEN - wire::APP_SNAPSHOT_HDR;
                wire_channels::channel_write_msg(
                    sys,
                    s.out_app_ctl,
                    wire::MSG_APP_SNAPSHOT_CHUNK,
                    &s.seal_buf[start..start + n],
                )
            } else {
                wire_channels::channel_write_msg(
                    sys,
                    s.out_app_ctl,
                    wire::MSG_APP_SNAPSHOT_CHUNK,
                    &s.rs_buf[..n],
                )
            };
            if w <= 0 {
                return; // the channel is full: the same chunk next step
            }
            s.rs_held = 0;
            if s.rs_last_done {
                restore_close(s, sys);
                s.rs_phase = if s.rs_install && s.in_app_ack >= 0 {
                    RS_AWAIT_ACK
                } else {
                    RS_DONE
                };
                s.rs_ticks = 0;
                return;
            }
        }
        // Compose the next chunk. Its read is resumed (`rs_got`) until the
        // provider has delivered all of it; a chunk not cached yet is
        // waited for, never taken for a torn body.
        let c = if sealed_body {
            let mut r = s.rs_reader;
            let mut got = s.rs_got;
            let res = read_chunk(s, sys, s.rs_file, &mut r, &mut got);
            s.rs_reader = r;
            s.rs_got = got;
            match res {
                Ok(None) => return,
                Ok(Some(c)) => c,
                Err(_) => {
                    s.seal_failures = s.seal_failures.saturating_add(1);
                    restore_close(s, sys);
                    s.rs_phase = RS_FAILED;
                    return;
                }
            }
        } else {
            let c = (s.rs_total - s.rs_off).min(MAX_CHUNK_BODY as u64) as usize;
            if c > 0 {
                let dst = &mut s.rs_buf[wire::APP_SNAPSHOT_HDR..wire::APP_SNAPSHOT_HDR + c];
                let mut got = s.rs_got as usize;
                let io = fs_step::read_into(&SysFs(sys), s.rs_file, dst, &mut got);
                s.rs_got = got as u32;
                match io {
                    Io::Later => return,
                    Io::Done => s.rs_got = 0,
                    Io::End | Io::Fail(_) => {
                        restore_close(s, sys);
                        s.rs_phase = RS_FAILED;
                        return;
                    }
                }
            }
            c
        };
        if sealed_body && c == 0 {
            if s.rs_reader.done && s.rs_off != s.rs_total {
                restore_close(s, sys);
                s.rs_phase = RS_FAILED;
                return;
            }
            continue;
        }
        if s.rs_off + c as u64 > s.rs_total {
            restore_close(s, sys);
            s.rs_phase = RS_FAILED;
            return;
        }
        let done = s.rs_off + c as u64 == s.rs_total;
        let mut h = [0u8; wire::APP_SNAPSHOT_HDR];
        h[..8].copy_from_slice(&s.rs_term.to_le_bytes());
        h[8..16].copy_from_slice(&s.rs_index.to_le_bytes());
        h[16..24].copy_from_slice(&s.rs_off.to_le_bytes());
        h[24] = u8::from(done);
        if sealed_body {
            let start = sealed::SNAP_HDR_LEN - wire::APP_SNAPSHOT_HDR;
            s.seal_buf[start..sealed::SNAP_HDR_LEN].copy_from_slice(&h);
        } else {
            s.rs_buf[..wire::APP_SNAPSHOT_HDR].copy_from_slice(&h);
        }
        s.rs_held_sealed = sealed_body;
        s.rs_held = (wire::APP_SNAPSHOT_HDR + c) as u16;
        s.rs_off += c as u64;
        s.rs_last_done = done;
    }
}

/// Collect the pointer candidates at boot, resumably: each slot is
/// opened and read until answered, then classified. Returns `true` while
/// the collection has not resolved and the caller must retry on a later
/// step. Once it resolves, either the valid slots are the candidates
/// (newest generation first), or there are none, or `ptr_refused` is set:
/// a slot another build wrote, or both slots damaged.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn collect_snap_ptr_candidates(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    while (s.bp_slot as usize) < SNAP_PTR_SLOTS {
        let slot = s.bp_slot;
        if s.bp_file < 0 {
            let plen = build_snap_ptr_slot_path(s, slot);
            let file = SysFs(sys).open(&s.path_buf[..plen]);
            if later(file) {
                return true;
            }
            // Providers register before any module steps, so "no provider"
            // is as final as "no such file".
            let no_fs = file == answer::NO_DEVICE || file == answer::UNKNOWN_OP;
            if file == answer::NOT_FOUND || (no_fs && s.fs_optional) {
                s.bp_slots[slot as usize] = PtrSlot::Absent;
                s.bp_slot += 1;
                continue;
            }
            if file < 0 {
                // Neither a descriptor nor "absent": hold rather than
                // restore without a pointer that may exist.
                return true;
            }
            s.bp_file = file;
            s.bp_got = 0;
        }
        let mut got = s.bp_got as usize;
        let io = fs_step::read_into(
            &SysFs(sys),
            s.bp_file,
            &mut s.bp_buf[..SNAP_PTR_SIZE],
            &mut got,
        );
        s.bp_got = got as u8;
        if io == Io::Later {
            return true;
        }
        SysFs(sys).close(s.bp_file);
        s.bp_file = -1;
        if matches!(io, Io::Fail(_)) {
            // A failed read says nothing about the bytes: read again.
            return true;
        }
        let class = classify_snap_ptr(&s.bp_buf, got);
        s.bp_slots[slot as usize] = class;
        if let PtrSlot::Valid(generation, _) = class {
            if generation > s.snap_ptr_generation {
                s.snap_ptr_generation = generation;
                s.snap_ptr_slot = slot;
            }
        }
        s.bp_slot += 1;
    }

    let slots = s.bp_slots;
    if slots.iter().any(|p| matches!(p, PtrSlot::Unknown)) {
        refuse_ptr(s, sys, PTR_REFUSED_UNKNOWN);
        return false;
    }
    let mut found = [(0u64, 0 as Index); SNAP_PTR_SLOTS];
    let mut count = 0usize;
    for p in slots.iter() {
        if let PtrSlot::Valid(g, i) = *p {
            found[count] = (g, i);
            count += 1;
        }
    }
    if count == 0 && slots.iter().all(|p| matches!(p, PtrSlot::Damaged)) {
        refuse_ptr(s, sys, PTR_REFUSED_DAMAGED);
        return false;
    }
    // Newest generation first (at most two entries).
    if count == SNAP_PTR_SLOTS && found[1].0 > found[0].0 {
        found.swap(0, 1);
    }
    s.boot_ptr_count = 0;
    s.boot_ptr_next = 0;
    for entry in found.iter().take(count) {
        s.boot_ptr_candidates[s.boot_ptr_count as usize] = entry.1;
        s.boot_ptr_count += 1;
    }
    false
}

/// Refuse snapshot-based boot with `reason`: one log line; boot holds.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn refuse_ptr(s: &mut Snapshot, sys: &SyscallTable, reason: u8) {
    s.ptr_refused = reason;
    let mut m = *b"[snap] boot ptr refused reason=X";
    m[31] = b'0' + reason;
    dev_log(sys, 1, m.as_ptr(), m.len());
}

/// Advance to the next pointer candidate, or finish the boot restore
/// when every candidate has been refused. A pointer is believed only
/// once the snapshot it names has been opened and validated, so nothing
/// downstream — retirement, compaction, the install signal — can rely on
/// a root that is not actually on disk.
pub(super) fn next_boot_candidate(s: &mut Snapshot) {
    s.boot_ptr_next += 1;
    if s.boot_ptr_next < s.boot_ptr_count {
        s.boot_ptr_index = s.boot_ptr_candidates[s.boot_ptr_next as usize];
    } else {
        s.boot_ptr_index = 0;
        s.boot_phase = BOOT_DONE;
    }
}

/// Drive the boot restore one bounded slice per step. Returns true
/// once done (successfully, or with nothing to restore) — `mod.rs`
/// holds `wal::step` (and with it the whole replay → raft-resume
/// handoff) until then, so the app receives the snapshot body BEFORE
/// the wal tail replays on top of it.
///
/// Every arm that issues a provider call yields the step (returns
/// false) even when the restore is finished: a cold first-touch
/// `FS_OPEN` runs tens of ms here, and the caller classifies a
/// still-running restore as Burst so the step guard forgives it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn boot_restore(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    if s.seal_fault || s.ptr_refused != PTR_REFUSED_NONE {
        // A sealed snapshot failed authentication: nothing below it may
        // be rebuilt from this replica's media.
        return false;
    }
    match s.boot_phase {
        BOOT_PTR => {
            if collect_snap_ptr_candidates(s, sys) {
                return false; // provider initialising — retry next step
            }
            if s.ptr_refused != PTR_REFUSED_NONE {
                return false; // refused: boot holds
            }
            if s.boot_ptr_count == 0 {
                // No pointer: a fresh deployment or an in-memory graph.
                // Nothing to restore.
                s.boot_phase = BOOT_DONE;
                return false;
            }
            s.boot_ptr_index = s.boot_ptr_candidates[0];
            s.boot_phase = BOOT_LOAD;
            false
        }
        BOOT_LOAD => {
            boot_load_step(s, sys);
            false
        }
        BOOT_EMIT => {
            // The body is handed over resumably: one larger than the
            // control channel's room (a portable install's) lands over
            // several steps, and the app reads it once it is serving.
            if s.rs_phase == RS_IDLE {
                // A sealed body authenticates against the header's `term`.
                let h = s.bl_hdr;
                let seal_term =
                    u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
                restore_begin(
                    s,
                    s.last_snapshot_term,
                    seal_term,
                    s.last_snapshot_index,
                    u64::from(s.body_len),
                    false,
                );
            }
            restore_step(s, sys);
            match s.rs_phase {
                RS_DONE => {
                    s.rs_phase = RS_IDLE;
                    dev_log(sys, 3, b"[snap] boot restored".as_ptr(), 20);
                    s.boot_phase = BOOT_SIGNAL;
                }
                RS_FAILED => {
                    // Started over from the RESET next step.
                    s.rs_phase = RS_IDLE;
                }
                _ => {}
            }
            false
        }
        BOOT_SIGNAL => {
            // Consensus must learn the snapshot base BEFORE the wal
            // tail replays: its entries start above the snapshot index,
            // and a log with no base never elects.
            if s.out_installed < 0 {
                s.boot_phase = BOOT_DONE;
                return true;
            }
            let state = if s.out_app_ctl >= 0 && s.body_len > 0 {
                wire::SNAPSHOT_HAS_STATE
            } else {
                0
            };
            let mut buf = [0u8; wire::SNAPSHOT_INSTALLED_LEN];
            wire::encode_snapshot_installed(
                &mut buf,
                s.last_snapshot_term,
                s.last_snapshot_index,
                s.last_snapshot_term,
                s.last_snapshot_membership,
                state,
            );
            // The phase advances only on a CONFIRMED write. A poll saying
            // ">=1 byte free" is not room for this frame, and BOOT_DONE is
            // a one-way door: nothing re-sends this. A node whose base
            // term/index never reached raft comes up believing its log
            // starts at 0 while its state is at the snapshot index.
            let n = write_installed(s, sys, wire::MSG_SNAPSHOT_INSTALLED, &buf);
            if n <= 0 {
                return false; // channel full or frame too large — retry next step
            }
            s.boot_phase = BOOT_DONE;
            true
        }
        _ => true,
    }
}

/// Close the boot load's descriptor and its key.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn bl_close(s: &mut Snapshot, sys: &SyscallTable) {
    if s.bl_file >= 0 {
        SysFs(sys).close(s.bl_file);
        s.bl_file = -1;
    }
    if s.bl_reader.key >= 0 {
        sealed::destroy(&SysVault(sys), s.bl_reader.key);
        s.bl_reader.key = -1;
    }
    s.bl_phase = BL_OPEN;
}

/// The candidate failed its check: fail CLOSED on a torn/corrupt
/// snapshot — never replay a bad body, and never let a pointer to one
/// become the recovery root. Try the next candidate instead.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn bl_corrupt(s: &mut Snapshot, sys: &SyscallTable) {
    bl_close(s, sys);
    dev_log(sys, 3, b"[snap] boot corrupt".as_ptr(), 19);
    s.body_len = 0;
    next_boot_candidate(s);
}

/// Load and validate the snapshot the current pointer candidate names:
/// header, the body streamed through the CRC, the trailer, and — sealed —
/// every chunk authenticated in order. Every open, seek and read is
/// resumed across steps until answered (`bl_*`): a body the provider has
/// not cached yet is waited for, never judged torn.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn boot_load_step(s: &mut Snapshot, sys: &SyscallTable) {
    loop {
        match s.bl_phase {
            BL_OPEN => {
                let plen = build_snapshot_path(s, s.boot_ptr_index);
                let file = SysFs(sys).open(&s.path_buf[..plen]);
                if later(file) {
                    return;
                }
                if file < 0 {
                    // Pointer names a file that is gone. Fall through to the
                    // next candidate: an older pointer whose snapshot IS
                    // present is a valid recovery root, and only when every
                    // candidate fails is there nothing to restore. The wal
                    // then replays whatever it still holds; state below the
                    // vanished snapshot is LOST and the log says so rather
                    // than guessing.
                    dev_log(sys, 3, b"[snap] boot missing".as_ptr(), 19);
                    next_boot_candidate(s);
                    return;
                }
                s.bl_file = file;
                s.bl_got = 0;
                s.bl_phase = BL_HDR;
            }
            BL_HDR => {
                let mut got = s.bl_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    s.bl_file,
                    &mut s.bl_hdr[..SNAP_HDR_LEN],
                    &mut got,
                );
                s.bl_got = got as u32;
                match io {
                    Io::Later => return,
                    Io::Done => {}
                    Io::End | Io::Fail(_) => {
                        bl_corrupt(s, sys);
                        return;
                    }
                }
                let hdr = s.bl_hdr;
                let Some(fh) =
                    decode_file_header(&hdr).filter(|fh| fh.partition_id == s.partition_id)
                else {
                    bl_corrupt(s, sys);
                    return;
                };
                s.bl_body_len = fh.body_len;
                // Verify the body by streaming it, so boot is not bounded
                // by a buffer either: the body is replayed to the app from
                // the file later (BOOT_EMIT), and nothing needs it resident.
                s.bl_crc.reset();
                s.bl_crc.update(&hdr);
                s.bl_read = 0;
                s.bl_got = 0;
                s.bl_phase = BL_BODY;
            }
            BL_BODY => {
                if s.bl_read < s.bl_body_len {
                    let want = ((s.bl_body_len - s.bl_read) as usize).min(SNAP_VERIFY_CHUNK);
                    let mut got = s.bl_got as usize;
                    let io =
                        fs_step::read_into(&SysFs(sys), s.bl_file, &mut s.w_vbuf[..want], &mut got);
                    s.bl_got = got as u32;
                    match io {
                        Io::Later => return,
                        Io::Done => {
                            let v = s.w_vbuf;
                            s.bl_crc.update(&v[..want]);
                            s.bl_read += want as u32;
                            s.bl_got = 0;
                        }
                        Io::End | Io::Fail(_) => {
                            bl_corrupt(s, sys);
                            return;
                        }
                    }
                } else {
                    s.bl_got = 0;
                    s.bl_phase = BL_TRAILER;
                }
            }
            BL_TRAILER => {
                let mut got = s.bl_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    s.bl_file,
                    &mut s.bl_trailer[..SNAP_TRAILER_LEN],
                    &mut got,
                );
                s.bl_got = got as u32;
                match io {
                    Io::Later => return,
                    Io::Done => {}
                    Io::End | Io::Fail(_) => {
                        bl_corrupt(s, sys);
                        return;
                    }
                }
                let t = s.bl_trailer;
                if !trailer_closes(&t, s.bl_crc.finalize()) {
                    bl_corrupt(s, sys);
                    return;
                }
                // Sealed, a body whose CRC holds must also authenticate,
                // chunk by chunk, before anything in it — or its header's
                // term and index — reaches the state machine or consensus.
                // The CRC is judged first: a torn file is a crash's
                // leftovers, while a whole one that does not authenticate is
                // tampering or the wrong key, and fails the replica closed.
                s.bl_logical = s.bl_body_len;
                if sealing(s) {
                    let hdr = s.bl_hdr;
                    let term = u64::from_le_bytes([
                        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                    ]);
                    let index = u64::from_le_bytes([
                        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
                    ]);
                    let m =
                        wire::Membership::decode(&hdr[SNAP_MEMBERSHIP_OFF..]).unwrap_or_default();
                    s.bl_reader = ChunkReader::new(term, index, m);
                    s.bl_consumed = 0;
                    s.bl_logical = 0;
                    s.bl_got = 0;
                    s.bl_seeked = false;
                    s.bl_phase = BL_SEALED;
                } else {
                    s.bl_phase = BL_ADOPT;
                }
            }
            BL_SEALED => {
                if !s.bl_seeked {
                    let rc = SysFs(sys).seek(s.bl_file, SNAP_HDR_LEN as u64);
                    if later(rc) {
                        return;
                    }
                    if rc < 0 {
                        boot_seal_fault(s, sys, ChunkErr::Io);
                        return;
                    }
                    s.bl_seeked = true;
                }
                // Authenticate the whole sealed body: every chunk in order,
                // the last one final, nothing after it.
                if s.bl_reader.done {
                    if s.bl_consumed != s.bl_body_len {
                        boot_seal_fault(s, sys, ChunkErr::Auth);
                        return;
                    }
                    let hdr = s.bl_hdr;
                    let epoch = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
                    s.sealed_epoch = epoch;
                    s.done_epoch = epoch;
                    s.bl_phase = BL_ADOPT;
                    continue;
                }
                if s.bl_consumed >= s.bl_body_len {
                    boot_seal_fault(s, sys, ChunkErr::Auth);
                    return;
                }
                let mut r = s.bl_reader;
                let mut got = s.bl_got;
                let res = read_chunk(s, sys, s.bl_file, &mut r, &mut got);
                s.bl_reader = r;
                s.bl_got = got;
                match res {
                    Ok(None) => return,
                    Ok(Some(c)) => {
                        s.bl_consumed = s
                            .bl_consumed
                            .saturating_add((sealed::SNAP_OVERHEAD + c) as u32);
                        s.bl_logical = s.bl_logical.saturating_add(c as u32);
                    }
                    Err(e) => {
                        boot_seal_fault(s, sys, e);
                        return;
                    }
                }
            }
            BL_ADOPT => {
                bl_close(s, sys);
                let hdr = s.bl_hdr;
                s.last_snapshot_term = u64::from_le_bytes([
                    hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
                ]);
                s.last_snapshot_index = u64::from_le_bytes([
                    hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
                ]);
                s.last_snapshot_membership =
                    wire::Membership::decode(&hdr[SNAP_MEMBERSHIP_OFF..]).unwrap_or_default();
                // The log below the snapshot may be gone: the configuration
                // the wal replays on top of is the snapshot's.
                s.wal_membership = Some((s.last_snapshot_index, s.last_snapshot_membership));
                let logical = s.bl_logical;
                s.body_len = logical;
                s.boot_phase = if s.out_app_ctl >= 0 && logical > 0 {
                    BOOT_EMIT
                } else {
                    BOOT_SIGNAL
                };
                return;
            }
            _ => {
                s.bl_phase = BL_OPEN;
                return;
            }
        }
    }
}

/// A sealed snapshot whose CRC held did not authenticate (or its key is
/// gone): the replica fails closed — nothing below it may be rebuilt from
/// this replica's media.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn boot_seal_fault(s: &mut Snapshot, sys: &SyscallTable, e: ChunkErr) {
    bl_close(s, sys);
    s.seal_failures = s.seal_failures.saturating_add(1);
    if !s.seal_fault {
        s.seal_fault = true;
        if e == ChunkErr::Key {
            dev_log(sys, 1, b"[snap] seal: key epoch unavailable".as_ptr(), 34);
        } else {
            dev_log(sys, 1, b"[snap] seal tag FAIL".as_ptr(), 20);
        }
    }
}
