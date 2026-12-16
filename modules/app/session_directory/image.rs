//! The directory's snapshot image: streamed out for a capture, and an
//! installed one taken in.

use super::*;

/// Begin streaming an image answering `capture`. Not over a half-fed or
/// abandoned install (that state is not the group's), and not without an
/// export port: the request is dropped, and durability asks again.
pub(super) fn export_start(s: &mut ModuleState, capture: committed_core::Capture) -> bool {
    if s.install_active || s.hold_applies || s.out_snapshot_export < 0 {
        return false;
    }
    // Labelled with the position applied through, which is authoritative
    // (the request's is a hint): the image holds exactly that state,
    // applies being held until it is out. An installer re-applying from
    // the hint would apply the entries between twice.
    s.export_active = true;
    (s.export_portable, s.export_id) = match capture {
        committed_core::Capture::Portable { xfer_id } => (true, xfer_id),
        committed_core::Capture::Local { capture_id } => (false, capture_id),
    };
    s.export_crc = collections::Crc32c::new();
    s.export_section = SNAP_SECTION_SR;
    s.export_term = s.subscriber.last_term(s.partition_id);
    s.export_last_idx = s.subscriber.cursor(s.partition_id);
    s.export_off = 0;
    s.sr_cursor = SrExportCursor::new();
    s.tr_cursor = TrExportCursor::new();
    s.vb_cursor = VbExportCursor::new();
    s.fo_cursor = FoExportCursor::new();
    s.rg_cursor = RgExportCursor::new();
    s.op_cursor = OpExportCursor::new();
    s.at_cursor = AtExportCursor::new();
    s.rs_cursor = RsExportCursor::new();
    s.snap_staged = 0;
    true
}

/// `<what><index> crc=<crc32c, 8 hex>`: one image, exported or installed.
pub(super) unsafe fn log_image(s: &ModuleState, what: &[u8], index: u64, crc: u32) {
    let sys = &*s.syscalls;
    let mut line = [0u8; 80];
    let mut n = 0;
    for &b in what {
        line[n] = b;
        n += 1;
    }
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = index;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        line[n] = digits[d];
        n += 1;
    }
    for &b in b" crc=" {
        line[n] = b;
        n += 1;
    }
    for k in (0..8).rev() {
        line[n] = b"0123456789abcdef"[((crc >> (k * 4)) & 0xF) as usize];
        n += 1;
    }
    dev_log(sys, 3, line.as_ptr(), n);
}

pub(super) fn install_begin(s: &mut ModuleState) {
    // A replay streams committed state, which an install replaces: every
    // stream stops unended, and its requester resends once the install
    // has the group's state again.
    s.fo_replay_active = false;
    s.fo_replay_queued = 0;
    s.op_replay_active = false;
    s.op_replay_queued = 0;
    s.sr_installer = s.registry.install_begin();
    s.tr_installer = s.transport.install_begin();
    s.vb_installer = s.vip.install_begin();
    s.fo_installer = s.failover.install_begin();
    s.rg_installer = s.region.install_begin();
    s.op_installer = s.ops.install_begin();
    s.at_installer = s.attachments.install_begin();
    s.rs_installer = s.reservations.install_begin();
    s.install_section = SNAP_SECTION_SR;
    s.install_active = true;
    s.hold_applies = true;
    s.snap_in_off = 0;
    s.install_crc = collections::Crc32c::new();
}

/// Whether applied state already holds everything an image at `index` does.
/// A leader's image can arrive after the entries that follow it, and taking
/// it then would lose those, which the stream does not send twice.
pub(super) fn image_passed(s: &ModuleState, index: u64) -> bool {
    !s.hold_applies && !s.install_active && index <= s.subscriber.cursor(s.partition_id)
}

/// Abandon an install: the registries stay cleared and applies held.
pub(super) fn install_abandon(s: &mut ModuleState) {
    s.install_active = false;
    s.snap_in_off = 0;
    s.hold_applies = true;
}

/// Feed one chunk body through the sections in order. False on a
/// rejected image.
pub(super) fn install_feed(s: &mut ModuleState, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match s.install_section {
            SNAP_SECTION_SR => {
                let Ok(n) = s.registry.install_feed(&mut s.sr_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.sr_installer.done() {
                    s.install_section = SNAP_SECTION_TR;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_TR => {
                let Ok(n) = s.transport.install_feed(&mut s.tr_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.tr_installer.done() {
                    s.install_section = SNAP_SECTION_VB;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_VB => {
                let Ok(n) = s.vip.install_feed(&mut s.vb_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.vb_installer.done() {
                    s.install_section = SNAP_SECTION_FO;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_FO => {
                let Ok(n) = s.failover.install_feed(&mut s.fo_installer, bytes, digest) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.fo_installer.done() {
                    s.install_section = SNAP_SECTION_RG;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_RG => {
                let Ok(n) = s.region.install_feed(&mut s.rg_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.rg_installer.done() {
                    s.install_section = SNAP_SECTION_OP;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_OP => {
                let Ok(n) = s.ops.install_feed(&mut s.op_installer, bytes, digest) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.op_installer.done() {
                    s.install_section = SNAP_SECTION_AT;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_AT => {
                let Ok(n) = s.attachments.install_feed(&mut s.at_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.at_installer.done() {
                    s.install_section = SNAP_SECTION_RS;
                } else if n == 0 {
                    return false;
                }
            }
            SNAP_SECTION_RS => {
                let Ok(n) = s.reservations.install_feed(&mut s.rs_installer, bytes) else {
                    return false;
                };
                bytes = &bytes[n..];
                if s.rs_installer.done() {
                    s.install_section = SNAP_SECTION_DONE;
                } else if n == 0 {
                    return false;
                }
            }
            _ => return false, // bytes past the image's end
        }
    }
    true
}

/// Every section must have ended exactly where its counts said.
pub(super) fn install_finish(s: &mut ModuleState) -> bool {
    let sr = s.registry.install_finish(&mut s.sr_installer);
    let tr = s.transport.install_finish(&mut s.tr_installer);
    let vb = s.vip.install_finish(&mut s.vb_installer);
    let fo = s.failover.install_finish(&mut s.fo_installer);
    let rg = s.region.install_finish(&mut s.rg_installer);
    let op = s.ops.install_finish(&mut s.op_installer);
    let at = s.attachments.install_finish(&mut s.at_installer);
    let rs = s.reservations.install_finish(&mut s.rs_installer);
    sr && tr && vb && fo && rg && op && at && rs && s.install_section == SNAP_SECTION_DONE
}

/// Stage export units until a chunk is ready or the image ends.
pub(super) fn export_stage(s: &mut ModuleState) {
    while (s.snap_staged as usize) < SNAP_CHUNK && s.export_section != SNAP_SECTION_DONE {
        let at = s.snap_staged as usize;
        let n = match s.export_section {
            SNAP_SECTION_SR => s
                .registry
                .export_next(&mut s.sr_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_TR => s
                .transport
                .export_next(&mut s.tr_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_VB => s.vip.export_next(&mut s.vb_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_FO => s
                .failover
                .export_next(&mut s.fo_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_RG => s
                .region
                .export_next(&mut s.rg_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_OP => s.ops.export_next(&mut s.op_cursor, &mut s.snap_buf[at..]),
            SNAP_SECTION_AT => s
                .attachments
                .export_next(&mut s.at_cursor, &mut s.snap_buf[at..]),
            _ => s
                .reservations
                .export_next(&mut s.rs_cursor, &mut s.snap_buf[at..]),
        };
        if n == 0 {
            s.export_section += 1;
            continue;
        }
        s.snap_staged += n as u32;
    }
}

/// The next snapshot-control frame, `(partition, type, length)`.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
unsafe fn next_ctl(sys: &SyscallTable, chan: i32, buf: &mut [u8]) -> Option<(u16, u8, u16)> {
    if !wire_channels::readable(sys, chan) {
        return None;
    }
    match wire_channels::read_partitioned(sys, chan, buf) {
        wire_channels::Read::Frame((pid, mt), n) => Some((pid, mt, n)),
        _ => None,
    }
}

/// Snapshot control (durability's `app_snapshot_ctl`): images to
/// install (catch-up, or this node's own at boot), fed section by
/// section with nothing buffered whole, and requests to capture.
/// Not read while an export streams: whatever arrives then waits
/// for it to end.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn take_snapshot_ctl(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.in_snapshot_ctl >= 0 && !s.export_active {
        for _ in 0..4 {
            let Some((pid, msg_type, plen)) = next_ctl(sys, s.in_snapshot_ctl, &mut s.msg_buf)
            else {
                break;
            };
            worked = true;
            // Another partition's, on a port several directories share.
            if pid != s.partition_id {
                continue;
            }
            let pl = plen as usize;
            if let Some(capture) = committed_core::capture_request(msg_type, &s.msg_buf[..pl]) {
                if export_start(s, capture) {
                    break;
                }
                continue;
            }
            match msg_type {
                wire::MSG_APP_SNAPSHOT_RESET => {
                    let ahead = wire::decode_term_index(&s.msg_buf[..pl])
                        .is_none_or(|(_, index)| !image_passed(s, index));
                    if ahead {
                        install_begin(s);
                    }
                }
                wire::MSG_APP_SNAPSHOT_CHUNK => {
                    if let Some((term, last_idx, off, done, hdr)) =
                        wire::decode_app_snapshot_chunk(&s.msg_buf[..pl])
                    {
                        if image_passed(s, last_idx) {
                            // Held already; durability waits to hear so.
                            if done {
                                dev_log(sys, 3, b"[sess_dir] snapshot held".as_ptr(), 24);
                                s.ack_owed = last_idx.max(1);
                            }
                            continue;
                        }
                        // An offset-zero chunk starts an image, whatever
                        // an earlier transfer left half-fed: a sender that
                        // restarts its transfer is not then refused for it.
                        if off == 0 {
                            install_begin(s);
                        }
                        if !s.install_active || off != u64::from(s.snap_in_off) {
                            // Out-of-order chunk: abandon this install.
                            install_abandon(s);
                            continue;
                        }
                        let mut body = [0u8; MSG_BUF];
                        let body_len = pl - hdr;
                        body[..body_len].copy_from_slice(&s.msg_buf[hdr..pl]);
                        if !install_feed(s, &body[..body_len]) {
                            dev_log(sys, 1, b"[sess_dir] snapshot corrupt".as_ptr(), 27);
                            install_abandon(s);
                            continue;
                        }
                        s.install_crc.update(&body[..body_len]);
                        s.snap_in_off = s.snap_in_off.saturating_add(body_len as u32);
                        if done {
                            if install_finish(s) {
                                s.subscriber = CommittedSubscriber::new();
                                let _ = s.subscriber.reset_to(s.partition_id, last_idx, term);
                                s.hold_applies = false;
                                s.ack_owed = last_idx.max(1);
                                let crc = s.install_crc.finalize();
                                log_image(s, b"[sess_dir] snapshot installed idx=", last_idx, crc);
                            } else {
                                dev_log(sys, 1, b"[sess_dir] snapshot corrupt".as_ptr(), 27);
                            }
                            s.install_active = false;
                            s.snap_in_off = 0;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // The installed image's acknowledgement: durability tells raft a
    // peer install landed only once this names its index.
    if s.ack_owed != 0 && s.out_install_ack >= 0 && wire_channels::writable(sys, s.out_install_ack)
    {
        let ack = committed_core::encode_install_ack(s.ack_owed);
        if wire_channels::channel_write_partitioned(
            sys,
            s.out_install_ack,
            s.partition_id,
            wire::MSG_APP_SNAPSHOT_INSTALLED,
            &ack,
        ) > 0
        {
            s.ack_owed = 0;
        }
    } else if s.out_install_ack < 0 {
        s.ack_owed = 0;
    }
    worked
}

/// Snapshot export: streamed across steps, one chunk per channel
/// write, applies held meanwhile.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn export_image(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut worked = false;
    if s.export_active {
        for _ in 0..8 {
            if !wire_channels::writable(sys, s.out_snapshot_export) {
                break;
            }
            export_stage(s);
            let staged = s.snap_staged as usize;
            let done = s.export_section == SNAP_SECTION_DONE;
            if staged < SNAP_CHUNK && !done {
                // The staging cannot be short of a chunk before the end.
                s.export_active = false;
                break;
            }
            let n = SNAP_CHUNK.min(staged);
            let last = done && n == staged;
            let mut out = [0u8; wire::APP_SNAPSHOT_HDR + SNAP_CHUNK];
            let capture = if s.export_portable {
                committed_core::Capture::Portable {
                    xfer_id: s.export_id,
                }
            } else {
                committed_core::Capture::Local {
                    capture_id: s.export_id,
                }
            };
            let Some((msg, en)) = committed_core::encode_capture_chunk(
                &mut out,
                capture,
                s.export_term,
                s.export_last_idx,
                s.export_off,
                last,
                &s.snap_buf[..n],
            ) else {
                s.export_active = false;
                break;
            };
            if wire_channels::channel_write_partitioned(
                sys,
                s.out_snapshot_export,
                s.partition_id,
                msg,
                &out[..en],
            ) <= 0
            {
                // The channel took nothing; the chunk stays staged.
                break;
            }
            s.export_crc.update(&s.snap_buf[..n]);
            s.snap_buf.copy_within(n..staged, 0);
            s.snap_staged = (staged - n) as u32;
            s.export_off += n as u64;
            worked = true;
            if last {
                s.export_active = false;
                let crc = s.export_crc.finalize();
                let what: &[u8] = if s.export_portable {
                    b"[sess_dir] exported portable idx="
                } else {
                    b"[sess_dir] exported local idx="
                };
                log_image(s, what, s.export_last_idx, crc);
                break;
            }
        }
    }
    worked
}
