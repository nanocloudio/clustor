//! Entries read back for a lagging follower: from memory, from a located
//! record, or by scanning the segments below the ring.
//!
//! # Below the ring
//!
//! Serves entry requests whose index has aged out of `entry_ring` by
//! walking the on-disk segment frames forward from the oldest durable
//! segment — the same `[len][crc][payload]` walk `step_replay` does,
//! but skipping payloads (seek) instead of reading them. Work is
//! bounded per step (`SCAN_RECORDS_PER_STEP` records, or one segment
//! open) and the cursor resumes across steps. After a serve, the
//! cursor stays warm so sequential refetches (crash recovery walks
//! index 1,2,3…) continue in O(1) per entry.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drain_entry_requests(s: &mut Wal, sys: &SyscallTable) {
    // A read-back still reading its frame is resumed first, and no other
    // request is taken until it has answered: its descriptor and buffer
    // are in use, and a request popped now would have nowhere to wait.
    if s.sv_active {
        continue_serve(s, sys);
        if s.sv_active {
            return;
        }
    }
    if s.in_entry_request < 0 || s.out_entry_reply < 0 {
        return;
    }
    let mut frame = [0u8; SMALL_FRAME];
    for _ in 0..8 {
        if s.sv_active {
            break;
        }
        let Some((msg_type, plen)) = s.inbox_entry_req.next(sys, &mut frame) else {
            break;
        };
        if msg_type != wire::MSG_WAL_ENTRY_REQUEST {
            continue;
        }
        let pl = plen as usize;
        let (request_id, wal_index) = match wire::decode_wal_entry_request(&frame[..pl]) {
            Some(v) => v,
            None => continue,
        };
        serve_entry_request(s, sys, request_id, wal_index);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Serve one WAL entry read-back on `reply_chan`.
///
/// `allow_scan` gates the bounded forward segment scan for an index that
/// has aged out of the location ring. Crash recovery refetches the WHOLE
/// log through this path and a NOT_FOUND there permanently wedges the
/// rebuild, so the replication caller passes `true`. The COLD-READ
/// caller passes `false`: a Kafka consumer that cannot be served from
/// the ring is answered NOT_FOUND and falls back to
/// OFFSET_OUT_OF_RANGE, which is exactly today's behaviour — strictly
/// better than putting a client-driven scan on the same machinery the
/// log rebuild depends on.
pub(super) unsafe fn serve_entry_request_on(
    s: &mut Wal,
    sys: &SyscallTable,
    request_id: u32,
    wal_index: u64,
    reply_chan: i32,
    allow_scan: bool,
) {
    // Dispatched here, above either path's frame: the unsealed serve
    // stages page-sized buffers on the stack that the sealed one does not
    // need, and nesting one inside the other would add them up.
    let Some(loc) = locate_for_serve(s, sys, request_id, wal_index, reply_chan, allow_scan) else {
        return;
    };
    if wal_seal::enabled(s) {
        serve_sealed(s, sys, loc, request_id, wal_index, reply_chan);
    } else {
        serve_clear(s, sys, loc, request_id, wal_index, reply_chan);
    }
}

/// The location of `wal_index` for a read-back on `reply_chan`, or
/// `None` once the request has been answered (NOT_FOUND or not here yet), handed to the
/// below-floor scan, or left for a retry because the channel is full.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn locate_for_serve(
    s: &mut Wal,
    sys: &SyscallTable,
    request_id: u32,
    wal_index: u64,
    reply_chan: i32,
    allow_scan: bool,
) -> Option<EntryLoc> {
    s.last_req_index = wal_index;
    if reply_chan < 0 || !wire_channels::writable(sys, reply_chan) {
        return None;
    }
    match lookup_entry_loc(s, wal_index) {
        Some(l) => Some(l),
        None => {
            // Below-floor miss: the index aged out of the location ring
            // (see ENTRY_LOC_RING_SIZE) but its record is still in a
            // durable segment unless compaction deleted it. Serve it via
            // the bounded forward segment scan instead of NOT_FOUND —
            // crash recovery refetches the WHOLE log through this path,
            // and a NOT_FOUND there permanently wedges the rebuild
            // (there is no snapshot to fall through to).
            if allow_scan
                && wal_index > 0
                && wal_index < s.entry_ring_min_index
                && wal_index >= s.compact_floor
                && !s.no_fs
                && !VOLATILE
            {
                // No reply yet — the scan answers on a later step; the
                // requester's re-issue throttle covers a dropped attach.
                begin_entry_scan(s, sys, request_id, wal_index);
                return None;
            }
            // Not taken in yet: the entry may be waiting in the intake, which
            // a flush can hold while requests are still served. It is not
            // gone: index 0 in the reply says so, and the requester asks
            // again. A cold reader asks once and is told there is nothing
            // there.
            if allow_scan && wal_index > s.current_index {
                let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
                wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, 0, 0);
                write_part(s, sys, reply_chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
                return None;
            }
            // NOT_FOUND — reply with header only, empty body. The leader
            // takes this as a signal to fall through to snapshot install.
            s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
            // Truly unservable below-floor index: compacted away (or the
            // in-memory path, which retains nothing older than the body
            // ring). Fail loudly — snapshot install is the only way back.
            if wal_index < s.entry_ring_min_index && !s.entryreq_unservable_logged {
                s.entryreq_unservable_logged = true;
                dev_log(
                    sys,
                    2,
                    b"[wal] entry req unservable (compacted)".as_ptr(),
                    38,
                );
            }
            let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
            wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
            write_part(s, sys, reply_chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
            None
        }
    }
}

/// The unsealed read-back of an entry located at `loc`.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn serve_clear(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: EntryLoc,
    request_id: u32,
    wal_index: u64,
    reply_chan: i32,
) {
    if s.no_fs {
        let slot = memory_slot(wal_index);
        let mem = s.memory_entries[slot];
        if mem.index != wal_index {
            s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
            let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
            wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
            write_part(s, sys, reply_chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
            return;
        }
        let prev_term = if loc.index > 1 {
            lookup_entry_loc(s, loc.index - 1).map_or(0, |p| p.term)
        } else {
            0
        };
        let body_len = mem.body_len as usize;
        let total = wire::WAL_ENTRY_REPLY_HDR + body_len;
        let mut reply = [0u8; 4096];
        let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
        wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, loc.term, loc.index, prev_term);
        reply[..wire::WAL_ENTRY_REPLY_HDR].copy_from_slice(&hdr);
        reply[wire::WAL_ENTRY_REPLY_HDR..total].copy_from_slice(&mem.body[..body_len]);
        write_part(
            s,
            sys,
            reply_chan,
            wire::MSG_WAL_ENTRY_REPLY,
            &reply[..total],
        );
        s.entryreq_served = s.entryreq_served.saturating_add(1);
        return;
    }

    // Read the entry body from disk and pass the whole payload back so
    // the replicator can reconstruct an AE. A WAL payload is
    // `[term:u64][index:u64][body]` capped at `wal_frame::MAX_ENTRY_LEN`,
    // so both buffers clear it comfortably.
    let payload_len = loc.payload_len as usize;
    // The reply is `WAL_ENTRY_REPLY_HDR + (payload_len - 16)` bytes and
    // is staged in a 4096-byte buffer, so bound the payload by what the
    // REPLY can hold — the slice write has no panic path to fall back on.
    // Bound by the frame contract, not by the staging buffer. The reply
    // buffer is 4096, so a buffer-derived bound
    // would admit payloads up to 4084 — past `wal_frame::MAX_ENTRY_LEN`
    // (2064, what the write path can produce and what replay accepts)
    // and past what the `entry_reply` port's `max_record` (2079 =
    // envelope + reply header + `MAX_ENTRY_BODY`) can carry. A payload
    // in that range builds a well-formed reply that `channel_write_msg`
    // then refuses, which drops the refetch silently and stalls the
    // requester until its retry throttle re-asks. Rejecting here makes
    // it a counted NOT_FOUND that escalates to snapshot install.
    let payload_max = wal_frame::MAX_ENTRY_LEN.min(SEALED_FRAME_MAX - FRAME_HDR as usize);
    if payload_len < 16 || payload_len > payload_max {
        // Defensive: shouldn't happen given the write-path payload cap.
        s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
        let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
        wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
        write_part(s, sys, reply_chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
        return;
    }

    // If the frame is still in the staged batch (its location was recorded
    // at stage time, before any provider write), serve it straight from
    // `write_buf`: the on-disk bytes for that region are undefined — EOF-
    // short on a growing file, preallocated garbage on a fixed one.
    let staged_logical =
        (s.write_pos as usize).saturating_sub(if s.staged_terminator { 4 } else { 0 });
    if loc.seg_seq == s.segment_seq && staged_logical > 0 {
        let batch_start = s.cursor.saturating_sub(staged_logical as u32);
        let frame_start = loc.payload_offset.saturating_sub(FRAME_HDR);
        if frame_start >= batch_start {
            let off = (frame_start - batch_start) as usize + FRAME_HDR as usize;
            if off + payload_len > staged_logical {
                // Recorded as staged but outside the staged range —
                // inconsistent bookkeeping; NOT_FOUND beats serving garbage.
                s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
                let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
                wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
                write_part(s, sys, reply_chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
                return;
            }
            let rest_len = payload_len.saturating_sub(16);
            let total = wire::WAL_ENTRY_REPLY_HDR + rest_len;
            let prev_term = if loc.index > 1 {
                lookup_entry_loc(s, loc.index - 1).map_or(0, |p| p.term)
            } else {
                0
            };
            let mut reply = [0u8; 4096];
            let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
            wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, loc.term, loc.index, prev_term);
            reply[..wire::WAL_ENTRY_REPLY_HDR].copy_from_slice(&hdr);
            if rest_len > 0 {
                // copy_nonoverlapping: the slice lengths are equal by
                // construction (rest_len = payload_len - 16) but not
                // provably so to rustc — copy_from_slice would link in a
                // len-mismatch panic path, which PIC modules cannot carry.
                core::ptr::copy_nonoverlapping(
                    s.write_buf.as_ptr().add(off + 16),
                    reply.as_mut_ptr().add(wire::WAL_ENTRY_REPLY_HDR),
                    rest_len,
                );
            }
            write_part(
                s,
                sys,
                reply_chan,
                wire::MSG_WAL_ENTRY_REPLY,
                &reply[..total],
            );
            s.entryreq_served = s.entryreq_served.saturating_add(1);
            return;
        }
    }

    // Under the async write tier there is no read-your-writes until the
    // fence completes, so a submitted-but-not-durable frame reads back as
    // undefined bytes, fails the CRC check below, and escalates to a
    // snapshot install for an entry that becomes servable one fence
    // round-trip later. Don't reply at all — the requester's retry
    // throttle re-asks after the fence lands.
    if loc.seg_seq == s.segment_seq && !s.no_fs && wal_index > s.ledger_ack.1 {
        return;
    }

    // A serve reads through a file of its own, the live segment included.
    // Reading through the writer's file seeks it across its own write-back
    // sector, and a frame's trailing bytes can then be read before they
    // land. A sealed segment's file is kept for the next serve; the live
    // segment's is opened and closed per serve. The open, seek and read
    // are resumed across steps (`continue_serve`) until they answer.
    begin_serve(s, sys, loc, request_id, wal_index, reply_chan, false);
}

/// Start the one read-back serve: the frame of `loc` read through its
/// own descriptor and answered on `chan` once whole.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn begin_serve(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: EntryLoc,
    request_id: u32,
    wal_index: u64,
    chan: i32,
    sealed_frame: bool,
) {
    s.sv_active = true;
    s.sv_phase = SV_OPEN;
    s.sv_sealed = sealed_frame;
    s.sv_own = false;
    s.sv_file = -1;
    s.sv_request_id = request_id;
    s.sv_index = wal_index;
    s.sv_chan = chan;
    s.sv_loc = loc;
    s.sv_got = 0;
    s.sv_cold = false;
    continue_serve(s, sys);
}

/// End the serve: close its per-serve descriptor and free the slot.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn end_serve(s: &mut Wal, sys: &SyscallTable) {
    if s.sv_own && s.sv_file >= 0 {
        SysFs(sys).close(s.sv_file);
    }
    s.sv_file = -1;
    s.sv_own = false;
    s.sv_active = false;
    s.sv_cold = false;
}

/// The serve could not be had: answer NOT_FOUND (the requester escalates
/// to snapshot install) and free the slot.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn serve_not_found(s: &mut Wal, sys: &SyscallTable) {
    let cold = s.sv_cold;
    let (id, idx, chan) = (s.sv_request_id, s.sv_index, s.sv_chan);
    end_serve(s, sys);
    reply_not_found(s, sys, id, idx, chan);
    if cold {
        s.cold_notfound = s.cold_notfound.wrapping_add(1);
    }
}

/// Resume the read-back serve: open (or reuse) the segment's read
/// descriptor, seek to the frame, read it whole into `serve_buf` across as
/// many steps as the provider needs, then verify and answer. An `RETRY`
/// or a short read is never a NOT_FOUND: the serve waits for the bytes.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn continue_serve(s: &mut Wal, sys: &SyscallTable) {
    if !s.sv_active {
        return;
    }
    let loc = s.sv_loc;
    let (lead, flen) = if s.sv_sealed {
        (
            sealed::WAL_HDR_LEN as u32,
            sealed::wal_frame_len(loc.payload_len as usize),
        )
    } else {
        (FRAME_HDR, FRAME_HDR as usize + loc.payload_len as usize)
    };
    if flen > SEALED_FRAME_MAX {
        serve_not_found(s, sys);
        return;
    }
    if s.sv_phase == SV_OPEN {
        let sealed_seg = loc.seg_seq != s.segment_seq;
        if sealed_seg && s.serve_file >= 0 && s.serve_seg == loc.seg_seq {
            s.sv_file = s.serve_file;
            s.sv_own = false;
        } else {
            if s.serve_file >= 0 {
                SysFs(sys).close(s.serve_file);
                s.serve_file = -1;
            }
            let mut path = [0u8; WAL_PATH_MAX];
            let plen = encode_segment_path(
                s.partition_id,
                loc.seg_seq,
                s.root_path != 0,
                &s.dir,
                &mut path,
            );
            let file = SysFs(sys).open(&path[..plen]);
            if later(file) {
                return; // the open is asked again next step
            }
            if file < 0 {
                s.entryreq_open_fail = s.entryreq_open_fail.saturating_add(1);
                // The first few: which segment, and the provider's answer.
                if s.entryreq_open_fail <= 3 {
                    let mut line = [0u8; 120];
                    let mut p = 0usize;
                    p = log_field(
                        &mut line,
                        p,
                        b"[wal] serve open FAIL idx=",
                        s.sv_index as u32,
                    );
                    p = log_field(&mut line, p, b" seg=", loc.seg_seq);
                    p = log_field(&mut line, p, b" rc=-", file.unsigned_abs());
                    p = log_field(&mut line, p, b" live_seg=", s.segment_seq);
                    p = log_field(&mut line, p, b" oldest=", s.oldest_segment_seq);
                    dev_log(sys, 2, line.as_ptr(), p);
                }
                serve_not_found(s, sys);
                return;
            }
            if sealed_seg {
                s.serve_file = file;
                s.serve_seg = loc.seg_seq;
                s.sv_own = false;
            } else {
                s.sv_own = true;
            }
            s.sv_file = file;
        }
        s.sv_phase = SV_SEEK;
    }
    if s.sv_phase == SV_SEEK {
        let off = loc.payload_offset.saturating_sub(lead);
        let rc = SysFs(sys).seek(s.sv_file, u64::from(off));
        if later(rc) {
            return;
        }
        if rc < 0 {
            serve_not_found(s, sys);
            return;
        }
        s.sv_got = 0;
        s.sv_phase = SV_READ;
    }
    if s.sv_phase == SV_READ {
        let mut got = s.sv_got as usize;
        let io = fs_step::read_into(&SysFs(sys), s.sv_file, &mut s.serve_buf[..flen], &mut got);
        s.sv_got = got as u32;
        match io {
            Io::Later => return,
            Io::Done => s.sv_phase = SV_REPLY,
            Io::End | Io::Fail(_) => {
                serve_not_found(s, sys);
                return;
            }
        }
    }
    // SV_REPLY: the frame is whole. Held until the reply channel can
    // take it.
    let chan = s.sv_chan;
    if chan < 0 || !wire_channels::writable(sys, chan) {
        return;
    }
    if s.sv_own && s.sv_file >= 0 {
        SysFs(sys).close(s.sv_file);
        s.sv_file = -1;
        s.sv_own = false;
    }
    let before = s.entryreq_served;
    let cold = s.sv_cold;
    if s.sv_sealed {
        let prev_term = if loc.index > 1 {
            lookup_entry_loc(s, loc.index - 1).map_or(0, |p| p.term)
        } else {
            0
        };
        if open_for_serve(s, sys, &loc, flen, false) {
            send_sealed_reply(s, sys, &loc, s.sv_request_id, prev_term, chan, false);
            s.entryreq_served = s.entryreq_served.saturating_add(1);
        } else {
            reply_not_found(s, sys, s.sv_request_id, s.sv_index, chan);
        }
    } else {
        reply_clear_frame(s, sys, &loc, s.sv_request_id, s.sv_index, chan);
    }
    end_serve(s, sys);
    if cold {
        if s.entryreq_served != before {
            s.cold_served = s.cold_served.wrapping_add(1);
        } else {
            s.cold_notfound = s.cold_notfound.wrapping_add(1);
        }
    }
}

/// Verify an unsealed frame read whole into `serve_buf` (header, then
/// payload) and answer with it. Read-back feeds followers, so the stored
/// CRC32C is re-verified before shipping: an unchecked corrupt sector
/// propagates cluster-wide as a valid entry.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn reply_clear_frame(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: &EntryLoc,
    request_id: u32,
    wal_index: u64,
    reply_chan: i32,
) {
    let payload_len = loc.payload_len as usize;
    let hdr_len = FRAME_HDR as usize;
    let mut frame_hdr = [0u8; FRAME_HDR as usize];
    frame_hdr.copy_from_slice(&s.serve_buf[..FRAME_HDR as usize]);
    let (entry_len32, stored_crc) = wal_frame::parse_header(&frame_hdr);
    let Some(body) = s.serve_buf.get(hdr_len..hdr_len + payload_len) else {
        reply_not_found(s, sys, request_id, wal_index, reply_chan);
        return;
    };
    let actual_crc = {
        let mut c = Crc32c::new();
        c.update(body);
        c.finalize()
    };
    if entry_len32 as usize != payload_len || actual_crc != stored_crc {
        s.checksum_failures = s.checksum_failures.saturating_add(1);
        dev_log(sys, 2, b"[wal] serve CRC FAIL".as_ptr(), 20);
        // The first few, in detail: what was asked, what the frame
        // header said, and what the bytes hashed to.
        if s.checksum_failures <= 3 {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            p = log_field(&mut line, p, b"[wal] serve detail idx=", wal_index as u32);
            p = log_field(&mut line, p, b" seg=", loc.seg_seq);
            p = log_field(
                &mut line,
                p,
                b" off=",
                loc.payload_offset.saturating_sub(FRAME_HDR),
            );
            p = log_field(&mut line, p, b" want=", payload_len as u32);
            p = log_field(&mut line, p, b" hdr_len=", entry_len32);
            p = log_field(&mut line, p, b" crc_stored=", stored_crc);
            p = log_field(&mut line, p, b" crc_read=", actual_crc);
            p = log_field(&mut line, p, b" cur=", s.cursor);
            dev_log(sys, 2, line.as_ptr(), p);
        }
        reply_not_found(s, sys, request_id, wal_index, reply_chan);
        return;
    }

    // Body is [term:u64][index:u64][rest...]; strip the 16-byte header
    // when forming the reply so the wire format matches the doc-comment
    // on MSG_WAL_ENTRY_REPLY (`[request_id][term][index][body...]`).
    let rest_len = payload_len.saturating_sub(16);
    let total = wire::WAL_ENTRY_REPLY_HDR + rest_len;
    let mut reply = [0u8; 4096];
    if total > reply.len() {
        reply_not_found(s, sys, request_id, wal_index, reply_chan);
        return;
    }
    let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
    // prev_term = term of the entry at index-1, so the replicator builds the
    // catch-up AE with the correct prev_log_term (guessing it triggers a
    // spurious follower truncation at a term boundary). 0 if index<=1 or the
    // predecessor has aged out of the offset ring (then the follower
    // trust-matches if it's committed, else falls through to snapshot).
    let prev_term = if loc.index > 1 {
        lookup_entry_loc(s, loc.index - 1).map_or(0, |p| p.term)
    } else {
        0
    };
    wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, loc.term, loc.index, prev_term);
    reply[..wire::WAL_ENTRY_REPLY_HDR].copy_from_slice(&hdr);
    if rest_len > 0 {
        // copy_nonoverlapping: the lengths are equal by construction but
        // not provably so to rustc, and a PIC module carries no panic path.
        core::ptr::copy_nonoverlapping(
            s.serve_buf.as_ptr().add(hdr_len + 16),
            reply.as_mut_ptr().add(wire::WAL_ENTRY_REPLY_HDR),
            rest_len,
        );
    }
    write_part(
        s,
        sys,
        reply_chan,
        wire::MSG_WAL_ENTRY_REPLY,
        &reply[..total],
    );
    s.entryreq_served = s.entryreq_served.saturating_add(1);
}

/// Drain cold-read requests. Same wire shape as the replication
/// read-back, its own channels, and NO forward segment scan — an index
/// the location ring has forgotten is answered NOT_FOUND and the caller
/// falls back to the error it would have returned anyway.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn drain_cold_reads(s: &mut Wal, sys: &SyscallTable) {
    if s.in_cold_read < 0 || s.out_cold_reply < 0 {
        return;
    }
    if s.sv_active {
        continue_serve(s, sys);
        if s.sv_active {
            return;
        }
    }
    let mut frame = [0u8; SMALL_FRAME];
    // Bounded per step, like every other drain here: a consumer that has
    // fallen a long way behind must not be able to spend the whole tick.
    for _ in 0..4 {
        if s.sv_active {
            break;
        }
        // Pre-routed by the intake demux: only this partition's requests.
        let Some((msg_type, plen)) = s.inbox_cold_read.next(sys, &mut frame) else {
            break;
        };
        if msg_type != wire::MSG_WAL_ENTRY_REQUEST {
            continue;
        }
        let Some((request_id, wal_index)) = wire::decode_wal_entry_request(&frame[..plen as usize])
        else {
            continue;
        };
        let before = s.entryreq_served;
        serve_entry_request_on(s, sys, request_id, wal_index, s.out_cold_reply, false);
        if s.sv_active {
            // Still reading its frame: counted when it answers.
            s.sv_cold = true;
            break;
        }
        if s.entryreq_served != before {
            s.cold_served = s.cold_served.wrapping_add(1);
        } else {
            s.cold_notfound = s.cold_notfound.wrapping_add(1);
        }
    }
}

/// Replication read-back: the original entry-request path, unchanged.
pub(super) unsafe fn serve_entry_request(
    s: &mut Wal,
    sys: &SyscallTable,
    request_id: u32,
    wal_index: u64,
) {
    note_refetch(s, wal_index);
    serve_entry_request_on(s, sys, request_id, wal_index, s.out_entry_reply, true);
}

/// Header-only NOT_FOUND reply: the requester escalates to snapshot
/// install.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
#[inline(never)]
pub(super) unsafe fn reply_not_found(
    s: &mut Wal,
    sys: &SyscallTable,
    request_id: u32,
    wal_index: u64,
    chan: i32,
) {
    s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
    let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
    wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
    write_part(s, sys, chan, wire::MSG_WAL_ENTRY_REPLY, &hdr);
}

/// Copy the whole stored frame of `loc` into `serve_buf` from the staged
/// batch, when it has not reached the device yet. Returns the frame's
/// stored length, `Some(0)` when the frame is on the device (the serve
/// reads it from there), or `None` when it cannot be had.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn staged_sealed_frame(s: &mut Wal, loc: &EntryLoc) -> Option<usize> {
    let c = loc.payload_len as usize;
    let flen = sealed::wal_frame_len(c);
    if c > wal_frame::MAX_ENTRY_LEN || flen > SEALED_FRAME_MAX {
        return None;
    }
    let frame_start = loc.payload_offset.checked_sub(sealed::WAL_HDR_LEN as u32)?;
    let staged_logical =
        (s.write_pos as usize).saturating_sub(if s.staged_terminator { 4 } else { 0 });
    if loc.seg_seq == s.segment_seq && staged_logical > 0 {
        let batch_start = s.cursor.saturating_sub(staged_logical as u32);
        if frame_start >= batch_start {
            let off = (frame_start - batch_start) as usize;
            if off + flen > staged_logical {
                return None;
            }
            core::ptr::copy_nonoverlapping(
                s.write_buf.as_ptr().add(off),
                s.serve_buf.as_mut_ptr(),
                flen,
            );
            return Some(flen);
        }
    }
    Some(0)
}

/// Authenticate a stored frame in place — the serve's (`serve_buf`) or
/// the scan's (`seal_frame`, when `scan`). Only a frame whose tag
/// verifies is served: read-back feeds followers, and a replica must not
/// ship what it cannot vouch for.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn open_for_serve(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: &EntryLoc,
    flen: usize,
    scan: bool,
) -> bool {
    let who = wal_seal::who(s);
    let Some(frame) = (if scan {
        s.seal_frame.get_mut(..flen)
    } else {
        s.serve_buf.get_mut(..flen)
    }) else {
        return false;
    };
    let opened = wal_seal::open_stored(&mut s.seal, who, sys, loc.seg_seq, frame);
    let c = loc.payload_len as usize;
    match opened {
        wal_seal::Opened::Ok { ct_len } if ct_len as usize == c && c >= 16 => true,
        other => {
            wal_seal::serve_verdict(s, sys, other);
            false
        }
    }
}

/// Send the entry opened in place (`serve_buf`, or `seal_frame` when
/// `scan`) as a read-back reply. The reply is composed in place: its
/// header overwrites the frame header and the term/index prologue just
/// ahead of the entry body, so no second page-sized buffer sits on this
/// path's stack.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
#[inline(never)]
pub(super) unsafe fn send_sealed_reply(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: &EntryLoc,
    request_id: u32,
    prev_term: u64,
    chan: i32,
    scan: bool,
) {
    let body = sealed::WAL_HDR_LEN + 16;
    let start = body - wire::WAL_ENTRY_REPLY_HDR;
    let end = sealed::WAL_HDR_LEN + loc.payload_len as usize;
    let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
    wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, loc.term, loc.index, prev_term);
    let buf: &mut [u8; SEALED_FRAME_MAX] = if scan {
        &mut s.seal_frame
    } else {
        &mut s.serve_buf
    };
    buf[start..body].copy_from_slice(&hdr);
    let Some(msg) = buf.get(start..end) else {
        return;
    };
    wire_channels::channel_write_partitioned(
        sys,
        chan,
        s.partition_id,
        wire::MSG_WAL_ENTRY_REPLY,
        msg,
    );
}

/// The sealed twin of the ring-served read-back.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn serve_sealed(
    s: &mut Wal,
    sys: &SyscallTable,
    loc: EntryLoc,
    request_id: u32,
    wal_index: u64,
    reply_chan: i32,
) {
    let staged = loc.seg_seq == s.segment_seq
        && s.write_pos > 0
        && loc.payload_offset
            >= s.cursor.saturating_sub(
                (s.write_pos as u32).saturating_sub(if s.staged_terminator { 4 } else { 0 }),
            );
    // As unsealed: a written-but-unfenced frame reads back undefined
    // until its fence lands; the requester's retry throttle re-asks.
    if !staged && loc.seg_seq == s.segment_seq && wal_index > s.ledger_ack.1 {
        return;
    }
    match staged_sealed_frame(s, &loc) {
        None => reply_not_found(s, sys, request_id, wal_index, reply_chan),
        // On the device: read it through the serve's own descriptor.
        Some(0) => begin_serve(s, sys, loc, request_id, wal_index, reply_chan, true),
        Some(flen) => {
            let prev_term = if loc.index > 1 {
                lookup_entry_loc(s, loc.index - 1).map_or(0, |p| p.term)
            } else {
                0
            };
            if open_for_serve(s, sys, &loc, flen, false) {
                send_sealed_reply(s, sys, &loc, request_id, prev_term, reply_chan, false);
                s.entryreq_served = s.entryreq_served.saturating_add(1);
            } else {
                reply_not_found(s, sys, request_id, wal_index, reply_chan);
            }
        }
    }
}

/// Close the scan's segment and move the cursor to the next one.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn scan_next_segment(s: &mut Wal, sys: &SyscallTable) {
    if s.scan_file >= 0 {
        SysFs(sys).close(s.scan_file);
    }
    s.scan_file = -1;
    s.scan_sized = false;
    s.scan_got = 0;
    s.scan_seg = s.scan_seg.saturating_add(1);
}

/// The sealed twin of the scan's frame walk: a sealed frame keeps term
/// and index inside its ciphertext, so each record is read whole and
/// authenticated before its index can be believed. A record the
/// provider has part-delivered is resumed at `scan_got` next step.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn scan_sealed_records(s: &mut Wal, sys: &SyscallTable) {
    let mut records = 0usize;
    while records < SCAN_RECORDS_PER_STEP {
        let remaining = s.scan_file_size.saturating_sub(s.scan_pos) as usize;
        if s.scan_got == 0 {
            if remaining < sealed::WAL_PREFIX_LEN {
                scan_next_segment(s, sys);
                return;
            }
            let rc = SysFs(sys).seek(s.scan_file, u64::from(s.scan_pos));
            if later(rc) {
                return;
            }
            if rc < 0 {
                fail_entry_scan(s, sys);
                reset_scan_cursor(s, sys);
                return;
            }
        }
        if (s.scan_got as usize) < sealed::WAL_PREFIX_LEN {
            let mut got = s.scan_got as usize;
            let io = fs_step::read_into(
                &SysFs(sys),
                s.scan_file,
                &mut s.seal_frame[..sealed::WAL_PREFIX_LEN],
                &mut got,
            );
            s.scan_got = got as u32;
            match io {
                Io::Later => return,
                Io::Done => {}
                Io::End | Io::Fail(_) => {
                    scan_next_segment(s, sys);
                    return;
                }
            }
        }
        let frame_len = match sealed::wal_parse_prefix(
            &s.seal_frame[..sealed::WAL_PREFIX_LEN],
            wal_frame::MAX_ENTRY_LEN,
        ) {
            sealed::WalPrefix::Frame { frame_len } => frame_len as usize,
            _ => {
                scan_next_segment(s, sys);
                return;
            }
        };
        let flen = sealed::WAL_PREFIX_LEN + frame_len;
        if frame_len > remaining.saturating_sub(sealed::WAL_PREFIX_LEN) || flen > SEALED_FRAME_MAX {
            scan_next_segment(s, sys);
            return;
        }
        let mut got = s.scan_got as usize;
        let io = fs_step::read_into(
            &SysFs(sys),
            s.scan_file,
            &mut s.seal_frame[..flen],
            &mut got,
        );
        s.scan_got = got as u32;
        match io {
            Io::Later => return,
            Io::Done => {}
            Io::End | Io::Fail(_) => {
                fail_entry_scan(s, sys);
                reset_scan_cursor(s, sys);
                return;
            }
        }
        s.scan_got = 0;
        let who = wal_seal::who(s);
        let seg = s.scan_seg;
        let opened = wal_seal::open_stored(&mut s.seal, who, sys, seg, &mut s.seal_frame[..flen]);
        let ct_len = match opened {
            wal_seal::Opened::Ok { ct_len } if ct_len >= 16 => ct_len,
            wal_seal::Opened::Torn => {
                // Same stop rule as replay: the segment's live data ends.
                s.checksum_failures = s.checksum_failures.saturating_add(1);
                scan_next_segment(s, sys);
                return;
            }
            other => {
                wal_seal::serve_verdict(s, sys, other);
                fail_entry_scan(s, sys);
                reset_scan_cursor(s, sys);
                return;
            }
        };
        let Some((term, index)) =
            wire::decode_term_index(&s.seal_frame[sealed::WAL_HDR_LEN..sealed::WAL_HDR_LEN + 16])
        else {
            fail_entry_scan(s, sys);
            reset_scan_cursor(s, sys);
            return;
        };
        let payload_offset = s.scan_pos + sealed::WAL_HDR_LEN as u32;
        if index == s.scan_target {
            s.scan_loc = EntryLoc {
                index,
                term,
                seg_seq: s.scan_seg,
                payload_offset,
                payload_len: ct_len,
            };
            // Delivered by the caller once this walk's frame is gone.
            s.scan_found = true;
            s.scan_active = false;
            s.dlv_seeked = false;
            s.dlv_got = 0;
            return;
        }
        if index > s.scan_target {
            fail_entry_scan(s, sys);
            return;
        }
        if index + 1 == s.scan_target {
            s.scan_prev_term = term;
        }
        if index > 0 {
            s.scan_last_index = index;
            s.scan_last_term = term;
        }
        s.scan_pos += flen as u32;
        records += 1;
    }
}

/// Seek to and read the scan-located frame (`want` bytes from `at`) into
/// `seal_frame`, resumably. `Io::Done` once it is whole.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn read_located(s: &mut Wal, sys: &SyscallTable, at: u32, want: usize) -> Io {
    if s.scan_file < 0 || want > SEALED_FRAME_MAX {
        return Io::Fail(-1);
    }
    if !s.dlv_seeked {
        let rc = SysFs(sys).seek(s.scan_file, u64::from(at));
        if later(rc) {
            return Io::Later;
        }
        if rc < 0 {
            return Io::Fail(rc);
        }
        s.dlv_seeked = true;
        s.dlv_got = 0;
    }
    let mut got = s.dlv_got as usize;
    let io = fs_step::read_into(
        &SysFs(sys),
        s.scan_file,
        &mut s.seal_frame[..want],
        &mut got,
    );
    s.dlv_got = got as u32;
    io
}

/// The sealed twin of `deliver_scan_reply`'s read and verify.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
#[inline(never)]
pub(super) unsafe fn deliver_scan_reply_sealed(s: &mut Wal, sys: &SyscallTable) {
    if !s.scan_found {
        return;
    }
    if s.out_entry_reply < 0 {
        s.scan_found = false;
        s.scan_target = 0;
        return;
    }
    if !wire_channels::writable(sys, s.out_entry_reply) {
        return;
    }
    let loc = s.scan_loc;
    let c = loc.payload_len as usize;
    let flen = sealed::wal_frame_len(c);
    let frame_start = loc
        .payload_offset
        .saturating_sub(sealed::WAL_HDR_LEN as u32);
    let io = if c <= wal_frame::MAX_ENTRY_LEN {
        read_located(s, sys, frame_start, flen)
    } else {
        Io::Fail(-1)
    };
    if io == Io::Later {
        return; // the rest of the frame is read next step
    }
    s.dlv_seeked = false;
    s.dlv_got = 0;
    let sent = io == Io::Done && open_for_serve(s, sys, &loc, flen, true);
    if !sent {
        s.scan_target = loc.index;
        s.scan_found = false;
        s.scan_active = true;
        fail_entry_scan(s, sys);
        reset_scan_cursor(s, sys);
        return;
    }
    let chan = s.out_entry_reply;
    send_sealed_reply(
        s,
        sys,
        &loc,
        s.scan_request_id,
        s.scan_prev_term,
        chan,
        true,
    );
    s.entryreq_served = s.entryreq_served.saturating_add(1);
    s.entryreq_scan_served = s.entryreq_scan_served.saturating_add(1);
    s.scan_found = false;
    s.scan_target = 0;
    s.scan_last_index = loc.index;
    s.scan_last_term = loc.term;
    s.scan_prev_term = 0;
    s.scan_pos = frame_start + flen as u32;
}

/// Attach a below-floor request to the scan slot. One target at a
/// time: a request for a different index while a scan is active is
/// dropped without a reply — apply re-asks the same index after
/// `ENTRY_REFETCH_RETRY_MS` and the replicator's NACK path re-issues
/// likewise, so a dropped attach only costs one retry interval.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub(super) unsafe fn begin_entry_scan(
    s: &mut Wal,
    sys: &SyscallTable,
    request_id: u32,
    wal_index: u64,
) {
    // The located-but-undelivered reply matches: just refresh the id.
    if s.scan_found {
        if s.scan_loc.index == wal_index {
            s.scan_request_id = request_id;
        }
        return;
    }
    if s.scan_active {
        if s.scan_target == wal_index {
            s.scan_request_id = request_id;
        }
        return; // busy with a different target — requester retries
    }
    // Warm-cursor continuation: the durable log is walked in ascending
    // index order (appends are contiguous; truncation invalidates the
    // cursor — see `truncate_after`), so a target past the last record
    // the cursor walked resumes mid-segment instead of rescanning.
    let warm = s.scan_file >= 0 && s.scan_last_index > 0 && wal_index > s.scan_last_index;
    if !warm {
        reset_scan_cursor(s, sys);
        s.scan_seg = segment_for(s, wal_index);
    }
    s.scan_prev_term = if warm && s.scan_last_index + 1 == wal_index {
        s.scan_last_term
    } else {
        0
    };
    s.scan_target = wal_index;
    s.scan_request_id = request_id;
    s.scan_active = true;
    // Informative one-shot: below-floor requests are being served via
    // the segment scan. The loud path is `entry req unservable`.
    if !s.entryreq_floor_logged {
        s.entryreq_floor_logged = true;
        dev_log(
            sys,
            3,
            b"[wal] entry req below floor: seg scan".as_ptr(),
            37,
        );
    }
}

/// Drop any scan file and forget the warm cursor. Does NOT touch the
/// pending target/reply flags — callers decide those.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn reset_scan_cursor(s: &mut Wal, sys: &SyscallTable) {
    if s.scan_file >= 0 {
        SysFs(sys).close(s.scan_file);
        s.scan_file = -1;
    }
    s.scan_sized = false;
    s.scan_got = 0;
    s.dlv_seeked = false;
    s.dlv_got = 0;
    s.scan_pos = 0;
    s.scan_file_size = 0;
    s.scan_misses = 0;
    s.scan_last_index = 0;
    s.scan_last_term = 0;
}

/// Terminate the active scan as unservable: the walk proved the index
/// is not in any durable segment (compacted away, or a gap). Replies
/// NOT_FOUND (header-only) so the requester falls through to its
/// snapshot path, and logs the hard failure once.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn fail_entry_scan(s: &mut Wal, sys: &SyscallTable) {
    if s.scan_for_truncate {
        // The walk proved the keep point is in no durable segment: the
        // log does not hold the entry the requester keeps, and no
        // rewind point can be guessed.
        s.scan_active = false;
        s.scan_found = false;
        s.scan_target = 0;
        s.scan_for_truncate = false;
        s.trunc_locating = false;
        refuse_truncate_unlocatable(s, sys, s.trunc_locate_keep, s.trunc_locate_req);
        return;
    }
    let request_id = s.scan_request_id;
    let wal_index = s.scan_target;
    s.scan_active = false;
    s.scan_found = false;
    s.scan_target = 0;
    s.entryreq_notfound = s.entryreq_notfound.saturating_add(1);
    if !s.entryreq_unservable_logged {
        s.entryreq_unservable_logged = true;
        dev_log(
            sys,
            2,
            b"[wal] entry req unservable (compacted)".as_ptr(),
            38,
        );
    }
    if wire_channels::writable(sys, s.out_entry_reply) {
        let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
        wire::encode_wal_entry_reply_hdr(&mut hdr, request_id, 0, wal_index, 0);
        write_part(s, sys, s.out_entry_reply, wire::MSG_WAL_ENTRY_REPLY, &hdr);
    }
    // Channel full: the NOT_FOUND is dropped; the requester's retry
    // re-attaches and fails again (idempotent, still loud-once).
}

/// Advance the below-floor scan by one bounded step: either one
/// segment open (mirroring replay's one-open-per-step pacing) or up
/// to `SCAN_RECORDS_PER_STEP` frame skips. Serves the reply the
/// moment the target record is located.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
pub(super) unsafe fn step_entry_scan(s: &mut Wal, sys: &SyscallTable) {
    if s.scan_found {
        deliver_scan(s, sys);
        return;
    }
    if !s.scan_active {
        return;
    }

    // Open the segment under the cursor. One provider open per step —
    // a cold open can pay the directory-scan penalty (see step_replay).
    // An open or a size not answered yet is asked again next step; only
    // an answered miss counts against the gap tolerance.
    if s.scan_file < 0 {
        if s.scan_seg > s.segment_seq {
            // Walked past the live segment without finding the index.
            fail_entry_scan(s, sys);
            return;
        }
        let mut path = [0u8; WAL_PATH_MAX];
        let plen = encode_segment_path(
            s.partition_id,
            s.scan_seg,
            s.root_path != 0,
            &s.dir,
            &mut path,
        );
        let file = SysFs(sys).open(&path[..plen]);
        if later(file) {
            return;
        } // provider initialising, or the directory not cached — retry
        if file < 0 {
            // Missing segment: tolerate gaps exactly like replay.
            s.scan_misses = s.scan_misses.saturating_add(1);
            if s.scan_misses >= REPLAY_GAP_TOLERANCE {
                fail_entry_scan(s, sys);
                return;
            }
            s.scan_seg = s.scan_seg.saturating_add(1);
            return;
        }
        s.scan_file = file;
        s.scan_sized = false;
        s.scan_got = 0;
    }
    if !s.scan_sized {
        let mut stat_buf = [0u8; stat::LEN];
        let stat_rc = SysFs(sys).stat(s.scan_file, &mut stat_buf);
        if later(stat_rc) {
            return;
        }
        let size = if stat_rc < 0 { 0 } else { stat_size(&stat_buf) };
        if size == 0 {
            scan_next_segment(s, sys);
            return;
        }
        s.scan_misses = 0;
        s.scan_sized = true;
        s.scan_file_size = size;
        s.scan_pos = 0;
        s.scan_got = 0;
        return; // bounded: the open was this step's work
    }

    if wal_seal::enabled(s) {
        scan_sealed_records(s, sys);
        if s.scan_found {
            deliver_scan(s, sys);
        }
        return;
    }

    // Walk frames: [entry_len:u32][crc32c:u32][payload], where payload
    // begins [term:u64][index:u64]. Read the 24-byte prefix, then seek
    // past the payload — never read bodies we are only skipping. A
    // prefix the provider has part-delivered is resumed at `scan_got`.
    let mut records = 0usize;
    while records < SCAN_RECORDS_PER_STEP {
        let remaining = s.scan_file_size.saturating_sub(s.scan_pos);
        if s.scan_got == 0 {
            if remaining < FRAME_HDR {
                // Segment exhausted — move to the next one.
                scan_next_segment(s, sys);
                return;
            }
            let rc = SysFs(sys).seek(s.scan_file, u64::from(s.scan_pos));
            if later(rc) {
                return;
            }
            if rc < 0 {
                fail_entry_scan(s, sys);
                reset_scan_cursor(s, sys);
                return;
            }
        }
        if s.scan_got < FRAME_HDR {
            let mut got = s.scan_got as usize;
            let io = fs_step::read_into(
                &SysFs(sys),
                s.scan_file,
                &mut s.scan_hdr[..FRAME_HDR as usize],
                &mut got,
            );
            s.scan_got = got as u32;
            match io {
                Io::Later => return,
                Io::Done => {}
                Io::End | Io::Fail(_) => {
                    scan_next_segment(s, sys);
                    return;
                }
            }
        }
        let mut hdr = [0u8; FRAME_HDR as usize];
        hdr.copy_from_slice(&s.scan_hdr[..FRAME_HDR as usize]);
        let (entry_len, _) = wal_frame::parse_header(&hdr);
        if wal_frame::len_invalid(
            entry_len,
            u64::from(s.scan_file_size.saturating_sub(s.scan_pos + FRAME_HDR)),
        ) {
            // Terminator or torn frame — end of this segment's live data
            // (same stop rule as replay).
            scan_next_segment(s, sys);
            return;
        }
        let payload_offset = s.scan_pos + FRAME_HDR;
        if entry_len >= 16 {
            let mut got = s.scan_got as usize;
            let io = fs_step::read_into(
                &SysFs(sys),
                s.scan_file,
                &mut s.scan_hdr[..FRAME_HDR as usize + 16],
                &mut got,
            );
            s.scan_got = got as u32;
            match io {
                Io::Later => return,
                Io::Done => {}
                Io::End | Io::Fail(_) => {
                    fail_entry_scan(s, sys);
                    reset_scan_cursor(s, sys);
                    return;
                }
            }
            let mut ti = [0u8; 16];
            ti.copy_from_slice(&s.scan_hdr[FRAME_HDR as usize..FRAME_HDR as usize + 16]);
            let Some((term, index)) = wire::decode_term_index(&ti) else {
                fail_entry_scan(s, sys);
                reset_scan_cursor(s, sys);
                return;
            };
            if index == s.scan_target {
                s.scan_loc = EntryLoc {
                    index,
                    term,
                    seg_seq: s.scan_seg,
                    payload_offset,
                    payload_len: entry_len,
                };
                s.scan_got = 0;
                s.scan_found = true;
                s.scan_active = false;
                s.dlv_seeked = false;
                s.dlv_got = 0;
                deliver_scan(s, sys);
                return;
            }
            if index > s.scan_target {
                // Passed the slot without finding it: the record is not
                // in the durable log (leading segments compacted away).
                // The cursor stays warm for later, higher targets.
                s.scan_got = 0;
                fail_entry_scan(s, sys);
                return;
            }
            if index + 1 == s.scan_target {
                s.scan_prev_term = term;
            }
            if index > 0 {
                s.scan_last_index = index;
                s.scan_last_term = term;
            }
        }
        s.scan_got = 0;
        s.scan_pos = payload_offset + entry_len;
        records += 1;
    }
}

/// Deliver a scan-located record's reply by the path that matches the
/// WAL's frames, chosen above either path's frame (see
/// `serve_entry_request_on`).
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn deliver_scan(s: &mut Wal, sys: &SyscallTable) {
    if s.scan_for_truncate {
        // The hit is a keep point; the control drain resumes the
        // truncation with it (see `resume_truncate`).
        return;
    }
    if wal_seal::enabled(s) {
        deliver_scan_reply_sealed(s, sys);
    } else {
        deliver_scan_reply(s, sys);
    }
}

/// Emit the reply for a scan-located record: read the payload from the
/// scan file and send it in the same wire shape as the ring-served path.
/// Retries next step if the reply channel is full. On success the
/// cursor advances past the record so a follow-up sequential request
/// resumes without rescanning.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI in
/// `fluxor_abi`.
#[inline(never)]
pub(super) unsafe fn deliver_scan_reply(s: &mut Wal, sys: &SyscallTable) {
    if !s.scan_found {
        return;
    }
    if s.out_entry_reply < 0 {
        s.scan_found = false;
        s.scan_target = 0;
        return;
    }
    if !wire_channels::writable(sys, s.out_entry_reply) {
        return;
    } // retry next step

    let loc = s.scan_loc;
    let payload_len = loc.payload_len as usize;
    let hdr_off = loc.payload_offset.saturating_sub(FRAME_HDR);
    let want = FRAME_HDR as usize + payload_len;
    // Verify the stored CRC32C before shipping — scan-served bytes feed
    // followers just like ring-served ones. The frame (header + payload)
    // is read whole into `seal_frame`, resumed across steps until it is.
    let io = if payload_len > 0 && payload_len <= wal_frame::MAX_ENTRY_LEN {
        read_located(s, sys, hdr_off, want)
    } else {
        Io::Fail(-1)
    };
    if io == Io::Later {
        return;
    }
    s.dlv_seeked = false;
    s.dlv_got = 0;
    let mut ok = io == Io::Done;
    if ok {
        let mut frame_hdr = [0u8; FRAME_HDR as usize];
        frame_hdr.copy_from_slice(&s.seal_frame[..FRAME_HDR as usize]);
        let (entry_len32, stored_crc) = wal_frame::parse_header(&frame_hdr);
        let actual_crc = match s.seal_frame.get(FRAME_HDR as usize..want) {
            Some(body) => {
                let mut c = Crc32c::new();
                c.update(body);
                c.finalize()
            }
            None => !stored_crc,
        };
        if entry_len32 as usize != payload_len || actual_crc != stored_crc {
            s.checksum_failures = s.checksum_failures.saturating_add(1);
            dev_log(sys, 2, b"[wal] serve CRC FAIL".as_ptr(), 20);
            ok = false;
        }
    }
    if !ok {
        // The segment vanished (or shrank) under the cursor — most
        // plausibly compaction. Fail loudly like any unservable index.
        s.scan_target = loc.index;
        s.scan_found = false;
        s.scan_active = true; // fail_entry_scan clears these
        fail_entry_scan(s, sys);
        reset_scan_cursor(s, sys);
        return;
    }

    // Reply wire shape matches the ring-served path: strip the 16-byte
    // [term][index] payload prefix; prev_term was captured while the
    // scan walked the preceding record.
    let rest_len = payload_len.saturating_sub(16);
    let total = wire::WAL_ENTRY_REPLY_HDR + rest_len;
    let mut reply = [0u8; 4096];
    if total > reply.len() {
        return;
    }
    let mut hdr = [0u8; wire::WAL_ENTRY_REPLY_HDR];
    wire::encode_wal_entry_reply_hdr(
        &mut hdr,
        s.scan_request_id,
        loc.term,
        loc.index,
        s.scan_prev_term,
    );
    reply[..wire::WAL_ENTRY_REPLY_HDR].copy_from_slice(&hdr);
    if rest_len > 0 {
        core::ptr::copy_nonoverlapping(
            s.seal_frame.as_ptr().add(FRAME_HDR as usize + 16),
            reply.as_mut_ptr().add(wire::WAL_ENTRY_REPLY_HDR),
            rest_len,
        );
    }
    write_part(
        s,
        sys,
        s.out_entry_reply,
        wire::MSG_WAL_ENTRY_REPLY,
        &reply[..total],
    );
    s.entryreq_served = s.entryreq_served.saturating_add(1);
    s.entryreq_scan_served = s.entryreq_scan_served.saturating_add(1);
    s.scan_found = false;
    s.scan_target = 0;
    // Warm the cursor past the served record for sequential refetches.
    s.scan_last_index = loc.index;
    s.scan_last_term = loc.term;
    s.scan_prev_term = 0;
    s.scan_pos = loc.payload_offset + loc.payload_len + wal_seal::payload_trail(s);
}
