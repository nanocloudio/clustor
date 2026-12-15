//! Installs: a leader's image taken in chunk by chunk, a follower's asked for,
//! and the portable copy relayed from the state machine.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` (or shared
/// `&Snapshot` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn ingest_install_chunk(s: &mut Snapshot, sys: &SyscallTable, plen: usize) {
    let (term, last_idx, last_term, offset, done, membership, hdr_len) =
        match wire::decode_install_snapshot(&s.msg_buf[..plen]) {
            Some(t) => t,
            None => return,
        };
    let body_len = plen.saturating_sub(hdr_len);

    // Reset on first chunk (offset == 0) or when (term, last_idx) change
    // versus the install we were accumulating.
    let restart = offset == 0
        || !s.in_progress_active
        || s.in_progress_term != term
        || s.in_progress_last_idx != last_idx;
    if restart {
        // A new install supersedes the one still being handed to the app.
        if s.rs_install && s.rs_phase != RS_IDLE {
            restore_close(s, sys);
            s.rs_phase = RS_IDLE;
        }
        s.pi_signal_owed = false;
        s.in_progress_term = term;
        s.in_progress_last_idx = last_idx;
        s.in_progress_last_term = last_term;
        s.in_progress_membership = membership;
        s.in_progress_offset = 0;
        s.body_len = 0;
        s.install_start_ms = dev_millis(sys);
        // Open the target file now and stream every chunk into it. The
        // body is never accumulated in module state, so an installed
        // snapshot is bounded by the filesystem rather than by a 16 KiB
        // buffer — which is what bounded how far a learner could fall
        // behind and still catch up.
        //
        // No early record beyond this: the durable-install gate (body +
        // boot pointer) lives on `done`, and the file is not published
        // under its final name until `snap_finish`, so a partial stream
        // never shadows the artefact the boot restore reads.
        let (started, had_fs) = snap_begin(s, sys, term, last_idx, last_term, membership);
        s.install_had_fs = had_fs;
        if started {
            s.w_for = OWNER_INSTALL;
        }
        // No file to stage the body through: hand it to the app as it
        // comes (a sealed body needs the file's chunk reader, so it is
        // not relayed).
        s.rs_relay = false;
        if !had_fs && s.out_app_ctl >= 0 && !sealing(s) {
            restore_begin(s, last_term, term, last_idx, 0, true);
            s.rs_relay = true;
        }
        if !started && had_fs {
            // FS present but the open failed (provider still
            // initialising, NO_SPACE, …). Leave the install inactive; the
            // leader re-sends from offset 0.
            s.in_progress_active = false;
            dev_log(sys, 3, b"[snap] open fail".as_ptr(), 16);
            return;
        }
        s.in_progress_active = true;
    }

    // Offset gating: drop misordered chunks. The leader is expected to
    // re-send from offset 0 if it sees us stalled.
    if offset != s.in_progress_offset {
        dev_log(sys, 3, b"[snap] off skew".as_ptr(), 15);
        return;
    }

    // Stream the chunk straight to the file. The bytes are queued and
    // written as the provider takes them (a short write resumes after what
    // moved; the snapshot's inputs are held until it has). A refused write
    // aborts the install (snap_append closes the file); the leader re-sends
    // from offset 0 and `restart` opens a fresh file.
    if body_len > 0 && s.install_had_fs {
        if s.w_for != OWNER_INSTALL || !snap_append(s, sys, hdr_len, body_len) {
            dev_log(sys, 3, b"[snap] append fail".as_ptr(), 18);
            s.in_progress_active = false;
            return;
        }
        s.body_len += body_len as u32;
    } else {
        // No FS provider: nothing to write, but the (term, index) is
        // still a valid install for an in-memory graph, and its state
        // goes straight to the app.
        if s.rs_relay {
            if body_len > MAX_CHUNK_BODY {
                dev_log(sys, 2, b"[snap] relay chunk oversize".as_ptr(), 27);
                s.in_progress_active = false;
                return;
            }
            let body = &s.msg_buf[hdr_len..hdr_len + body_len];
            let n = wire::encode_app_snapshot_chunk(
                &mut s.rs_buf,
                s.rs_term,
                s.rs_index,
                offset,
                done,
                body,
            );
            s.rs_held = n as u16;
            s.rs_held_sealed = false;
            s.rs_last_done = done;
            relay_flush(s, sys);
        }
        s.body_len += body_len as u32;
    }
    s.in_progress_offset = offset + body_len as u64;
    s.chunks_imported += 1;

    if done {
        // Finalise: durably write the accumulated body to disk
        // (crash-atomically — see snap_finish) BEFORE telling raft the
        // snapshot is installed. The install signal is what lets a
        // follower advance its state to last_idx and compact its log, so it
        // must not be emitted until the body survives a crash. A torn/failed
        // write withholds the signal; the leader re-sends from offset 0.
        // The finish — and the boot pointer after it — may be decided on a
        // later step; `install_done` runs once they are.
        if s.install_had_fs {
            if s.w_for != OWNER_INSTALL {
                snap_abort(s, sys);
                s.w_failed = true;
            }
            snap_finish(s, sys, OWNER_INSTALL);
            complete_writer(s, sys);
        } else {
            install_done(s, sys, false);
        }
    }
}

/// The install being received has finished landing: `durable` when its
/// body and its boot pointer are both durable (an install that boot
/// can't find is as good as lost once raft compacts behind it — the same
/// gate as the local-rotation publish).
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn install_done(s: &mut Snapshot, sys: &SyscallTable, durable: bool) {
    let had_fs = s.install_had_fs;
    // `had_fs == false` means no FS provider (in-memory graph): no
    // durable artefact is possible, but the (term, index) is still a
    // valid install there. With an FS present, only signal on a
    // confirmed durable write.
    //
    // A body is handed to the app before raft hears of the install —
    // the signal is what lets raft move its log past the snapshot, and
    // past state the app never received it could never catch up. The
    // hand-off is resumable (`restore_step`), and with the app's
    // acknowledgement wired the signal waits for it.
    if durable || !had_fs {
        s.pi_term = s.in_progress_term;
        s.pi_index = s.in_progress_last_idx;
        s.pi_last_term = s.in_progress_last_term;
        s.pi_membership = s.in_progress_membership;
        s.pi_durable = durable;
        let carries_state = s.out_app_ctl >= 0 && s.body_len > 0;
        if s.out_app_ctl >= 0 && !carries_state {
            // A bare manifest where an app holds the state: adopted,
            // it would put raft past state the app never received.
            // Refused; the leader's next answer carries the state.
            s.install_failures = s.install_failures.saturating_add(1);
            dev_log(sys, 1, b"[snap] stateless install refused".as_ptr(), 32);
        } else if carries_state {
            // Labelled with the last included entry's term, the term of
            // the index the app's cursor lands on (not the leader's).
            // Without a file the body was relayed as it came.
            if had_fs {
                restore_begin(
                    s,
                    s.in_progress_last_term,
                    s.in_progress_term,
                    s.in_progress_last_idx,
                    u64::from(s.body_len),
                    true,
                );
            }
            s.installs_awaiting_app = s.installs_awaiting_app.saturating_add(1);
        } else {
            s.pi_signal_owed = true;
            signal_peer_install(s, sys);
        }
    }
    // Fold the install duration into the transfer histogram.
    let elapsed_ms = dev_millis(sys).wrapping_sub(s.install_start_ms);
    let b = wire::hist::bucket(&wire::hist::SNAPSHOT_MS, elapsed_ms);
    s.transfer_buckets[b] = s.transfer_buckets[b].saturating_add(1);
    let rb = wire::hist::bucket(
        &wire::hist::SNAPSHOT_RING_US,
        elapsed_ms.saturating_mul(1_000),
    );
    s.ring_transfer_buckets[rb] = s.ring_transfer_buckets[rb].wrapping_add(1);
    s.in_progress_active = false;
    s.body_len = 0;
    s.in_progress_offset = 0;
}

/// Ask the app for a portable copy for `target` (one transfer at a time;
/// a request for the transfer under way, or for another peer meanwhile,
/// is answered by the hold re-raising it).
pub(super) unsafe fn xfer_ask(
    s: &mut Snapshot,
    sys: &SyscallTable,
    target: u8,
    commit: Index,
    leader_term: Term,
) {
    if s.xfer_phase != XFER_IDLE {
        return;
    }
    if target == s.xfer_sent_target && dev_millis(sys) < s.xfer_sent_until_ms {
        return;
    }
    let id = s.xfer_id.wrapping_add(1) & 0x00FF_FFFF;
    let mut buf = [0u8; 20];
    buf[..8].copy_from_slice(&leader_term.to_le_bytes());
    buf[8..16].copy_from_slice(&commit.to_le_bytes());
    buf[16..20].copy_from_slice(&id.to_le_bytes());
    if wire_channels::channel_write_msg(
        sys,
        s.out_app_ctl,
        wire::MSG_APP_SNAPSHOT_EXPORT_REQUEST,
        &buf,
    ) <= 0
    {
        return;
    }
    s.xfer_id = id;
    s.xfer_phase = XFER_ASKED;
    s.xfer_target = target;
    s.xfer_leader_term = leader_term;
    s.xfer_ticks = 0;
    s.xfer_expect_off = 0;
    s.xfers_started = s.xfers_started.saturating_add(1);
    dev_log(sys, 3, b"[snap] xfer asked".as_ptr(), 17);
}

/// Relay one export chunk (in `msg_buf`, `pl` bytes) to the transfer's
/// peer as an install frame, under the leader's term.
pub(super) unsafe fn xfer_relay(s: &mut Snapshot, sys: &SyscallTable, pl: usize) {
    if s.xfer_phase == XFER_IDLE || pl < wire::APP_SNAPSHOT_HDR {
        return;
    }
    let Some((term, index)) = wire::decode_term_index(&s.msg_buf[..pl]) else {
        return;
    };
    let mut o = [0u8; 8];
    o.copy_from_slice(&s.msg_buf[16..24]);
    let offset = u64::from_le_bytes(o);
    let done = s.msg_buf[24] != 0;
    let id = u32::from_le_bytes([s.msg_buf[25], s.msg_buf[26], s.msg_buf[27], 0]);
    if id != s.xfer_id {
        return; // a superseded export's tail
    }
    let body_len = pl - wire::APP_SNAPSHOT_HDR;
    if offset != s.xfer_expect_off || body_len > wire::XFER_CHUNK_BODY {
        xfer_abandon(s, sys);
        return;
    }
    let leader_term = if s.xfer_leader_term != 0 {
        s.xfer_leader_term
    } else {
        term
    };
    let membership = membership_of(s, index);
    let mut hdr = [0u8; wire::INSTALL_SNAPSHOT_HDR];
    if wire::encode_install_snapshot(
        &mut hdr,
        leader_term,
        index,
        term,
        offset,
        done,
        membership,
        &[],
    ) == 0
    {
        xfer_abandon(s, sys);
        return;
    }
    s.xfer_frame[0] = s.xfer_target;
    s.xfer_frame[1..1 + wire::INSTALL_SNAPSHOT_HDR].copy_from_slice(&hdr);
    let at = 1 + wire::INSTALL_SNAPSHOT_HDR;
    let mut i = 0usize;
    while i < body_len {
        s.xfer_frame[at + i] = s.msg_buf[wire::APP_SNAPSHOT_HDR + i];
        i += 1;
    }
    s.xfer_held_len = (at + body_len) as u16;
    s.xfer_phase = XFER_RELAYING;
    s.xfer_floor_index = index;
    s.xfer_floor_until_ms = dev_millis(sys).saturating_add(XFER_HOLD_MS);
    s.xfer_expect_off = offset + body_len as u64;
    s.xfer_ticks = 0;
    if done {
        // The stream is whole once this frame goes; the floor holds on.
        s.xfer_phase = XFER_IDLE;
        s.xfers_completed = s.xfers_completed.saturating_add(1);
        s.xfer_sent_target = s.xfer_target;
        s.xfer_sent_until_ms = dev_millis(sys).saturating_add(XFER_INSTALL_MS);
        dev_log(sys, 3, b"[snap] xfer sent".as_ptr(), 16);
    }
    xfer_flush(s, sys);
}

/// Write the held install frame, if the export port takes it now.
pub(super) unsafe fn xfer_flush(s: &mut Snapshot, sys: &SyscallTable) {
    let n = s.xfer_held_len as usize;
    if n == 0 || s.out_export < 0 {
        s.xfer_held_len = 0;
        return;
    }
    if wire_channels::channel_write_msg(
        sys,
        s.out_export,
        wire::MSG_INSTALL_SNAPSHOT_TO,
        &s.xfer_frame[..n],
    ) > 0
    {
        s.xfer_held_len = 0;
        s.xfer_ticks = 0;
    }
}

/// Give the transfer up: its peer's hold re-raises the request and a new
/// copy is asked for. The app's export, still running, is superseded by
/// that next ask (or ends on its own idle bound).
pub(super) unsafe fn xfer_abandon(s: &mut Snapshot, sys: &SyscallTable) {
    s.xfer_phase = XFER_IDLE;
    s.xfer_sent_until_ms = 0;
    s.xfer_held_len = 0;
    s.xfers_abandoned = s.xfers_abandoned.saturating_add(1);
    dev_log(sys, 2, b"[snap] xfer abandoned".as_ptr(), 21);
}

/// Move a relayed install along: the RESET once, then the chunk held in
/// `rs_buf`. True when nothing is held. After the last chunk, the wait
/// for the app's acknowledgement (or, unwired, the install is done).
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn relay_flush(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    if !s.rs_reset_sent {
        let mut hdr = [0u8; 16];
        hdr[..8].copy_from_slice(&s.rs_term.to_le_bytes());
        hdr[8..].copy_from_slice(&s.rs_index.to_le_bytes());
        if wire_channels::channel_write_msg(sys, s.out_app_ctl, wire::MSG_APP_SNAPSHOT_RESET, &hdr)
            <= 0
        {
            return false;
        }
        s.rs_reset_sent = true;
    }
    if s.rs_held > 0 {
        let n = s.rs_held as usize;
        if wire_channels::channel_write_msg(
            sys,
            s.out_app_ctl,
            wire::MSG_APP_SNAPSHOT_CHUNK,
            &s.rs_buf[..n],
        ) <= 0
        {
            return false;
        }
        s.rs_held = 0;
        if s.rs_last_done {
            s.rs_relay = false;
            s.rs_ticks = 0;
            s.rs_phase = if s.in_app_ack >= 0 {
                RS_AWAIT_ACK
            } else {
                RS_DONE
            };
        }
    }
    true
}

/// The app's install acknowledgements: the one naming the restore's index
/// completes it.
pub(super) unsafe fn drain_app_acks(s: &mut Snapshot, sys: &SyscallTable) {
    if s.in_app_ack < 0 {
        return;
    }
    for _ in 0..4 {
        if !wire_channels::readable(sys, s.in_app_ack) {
            return;
        }
        let mut buf = [0u8; 32];
        let (msg_type, plen) = wire_channels::channel_read_msg(sys, s.in_app_ack, &mut buf);
        if msg_type != wire::MSG_APP_SNAPSHOT_INSTALLED || (plen as usize) < 10 {
            continue;
        }
        if u16::from_le_bytes([buf[0], buf[1]]) != s.partition_id {
            continue;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[2..10]);
        let index = u64::from_le_bytes(b);
        if s.rs_phase == RS_AWAIT_ACK && s.rs_install && index == s.rs_index {
            s.rs_phase = RS_DONE;
        }
    }
}

/// Tell raft a peer install landed (owed until its port takes it): the
/// state is the app's and the snapshot durable, so raft may base its log
/// on it; the wal fast-forwards past the prefix it subsumes.
pub(super) unsafe fn signal_peer_install(s: &mut Snapshot, sys: &SyscallTable) {
    if s.out_installed < 0 {
        s.pi_signal_owed = false;
        return;
    }
    let carries_state = s.out_app_ctl >= 0 && s.rs_total > 0 && s.rs_index == s.pi_index;
    let mut basis = wire::SNAPSHOT_FROM_LEADER;
    if carries_state {
        basis |= wire::SNAPSHOT_HAS_STATE;
    }
    let mut buf = [0u8; wire::SNAPSHOT_INSTALLED_LEN];
    wire::encode_snapshot_installed(
        &mut buf,
        s.pi_term,
        s.pi_index,
        s.pi_last_term,
        s.pi_membership,
        basis,
    );
    if write_installed(s, sys, wire::MSG_SNAPSHOT_INSTALLED, &buf) <= 0 {
        return;
    }
    s.pi_signal_owed = false;
    let prev_index = s.last_snapshot_index;
    s.last_snapshot_term = s.pi_last_term;
    s.last_snapshot_index = s.pi_index;
    s.last_snapshot_membership = s.pi_membership;
    // Seam latch → wal: the installed prefix will never arrive on
    // `entries`, so the wal fast-forwards its append contract to the
    // install's index (or the next append latches a continuity fault).
    s.wal_fast_forward = (s.pi_last_term, s.pi_index, s.pi_membership);
    s.wal_fast_forward_dirty = true;
    dev_log(sys, 3, b"[snap] installed".as_ptr(), 16);
    // Exactly-one-snapshot steady state: retire the superseded snapshot
    // file only when this install confirmed durable on a real FS.
    if s.pi_durable {
        unlink_prev_snapshot(s, sys, prev_index, s.pi_index);
    }
}

/// Ask the app state machine to capture its state now. `(term, index)`
/// is a hint about the position we'd like; the app answers with its
/// own applied position, which is authoritative.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines.
pub(super) unsafe fn request_app_capture(
    s: &mut Snapshot,
    sys: &SyscallTable,
    term: Term,
    index: Index,
) -> bool {
    if s.out_app_ctl < 0 {
        return false;
    }
    if !wire_channels::writable(sys, s.out_app_ctl) {
        s.app_captures_unwritable = s.app_captures_unwritable.saturating_add(1);
        return false;
    }
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&term.to_le_bytes());
    buf[8..].copy_from_slice(&index.to_le_bytes());
    wire_channels::channel_write_msg(sys, s.out_app_ctl, wire::MSG_APP_SNAPSHOT_REQUEST, &buf);
    s.app_captures_requested = s.app_captures_requested.saturating_add(1);
    true
}

/// Answer an install request with the configuration and log position at
/// `index`, which is committed: one frame, since a graph with no
/// application state machine has no body to send. `leader_term` is the
/// asking leader's, `last_term` that of the entry at `index`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn emit_install(
    s: &mut Snapshot,
    sys: &SyscallTable,
    leader_term: Term,
    last_term: Term,
    index: Index,
) {
    if s.out_export < 0 || !wire_channels::writable(sys, s.out_export) {
        return;
    }
    let mut buf = [0u8; wire::INSTALL_SNAPSHOT_HDR];
    let n = wire::encode_install_snapshot(
        &mut buf,
        leader_term,
        index,
        last_term,
        0,
        true,
        membership_of(s, index),
        &[],
    );
    if n > 0 {
        wire_channels::channel_write_msg(sys, s.out_export, wire::MSG_INSTALL_SNAPSHOT, &buf[..n]);
    }
}

/// Write to the consensus-facing install channel in the 5-byte partitioned
/// envelope, stamped with this snapshot component's partition. Mirrors
/// `wal::write_part`: one durability instance hosts K groups, so the
/// consumer cannot infer the partition from the wiring and the producer
/// states it.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
#[inline]
pub(super) unsafe fn write_installed(
    s: &Snapshot,
    sys: &SyscallTable,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    wire_channels::channel_write_partitioned(
        sys,
        s.out_installed,
        s.partition_id,
        msg_type,
        payload,
    )
}
