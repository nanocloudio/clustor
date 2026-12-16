//! A local capture: the state machine's body streamed into the snapshot
//! file, from the turn it is given to its end.

use super::*;

/// What became of one frame offered from the app's body port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// Consumed: a transfer's chunk, or one that answers nothing.
    Taken,
    /// A capture's chunk, consumed. `cold` when it ended the body and the
    /// finish ran.
    Body { cold: bool },
    /// This capture's, but the writer still holds the last chunk.
    CaptureBusy,
    /// This transfer's, but its last frame waits for room on the link.
    ExportBusy,
}

/// Whether the application's two capture ports are wired. One alone
/// captures nothing: the request or its answer has nowhere to go.
pub fn app_wired(s: &Snapshot) -> bool {
    s.out_app_ctl >= 0 && s.in_app_body >= 0
}

/// A capture is waiting for its turn and could start now. An image being
/// handed to the app, or an install landing in the write stream, holds it
/// back: the trigger stays until it can run.
pub fn wants_capture(s: &Snapshot) -> bool {
    s.capture_wanted
        && s.rs_phase == RS_IDLE
        && !s.pi_signal_owed
        && s.w_phase == W_IDLE
        && s.boot_phase != BOOT_LOAD
        && s.boot_phase != BOOT_EMIT
}

/// A capture holds its turn: asked for, streaming, or finishing.
pub fn capture_active(s: &Snapshot) -> bool {
    s.app_capture_pending || (s.w_phase != W_IDLE && s.w_for == OWNER_CAPTURE)
}

pub(super) fn capture_moved(s: &mut Snapshot, now: u64) {
    s.capture_seen_ms = now;
    s.capture_idle_steps = 0;
}

/// Ask the app state machine to capture its state now. The position is a
/// hint about the one we'd like; the app answers with its own applied
/// position, which is authoritative. False, with the capture still
/// wanted, when the control port has no room.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel routines.
pub unsafe fn start_capture(s: &mut Snapshot, sys: &SyscallTable) -> bool {
    let id = s.capture_id.wrapping_add(1) & 0x00FF_FFFF;
    let (term, index) = s.capture_hint;
    let req = wire::encode_app_capture_request(term, index, id);
    if write_app_ctl(s, sys, wire::MSG_APP_SNAPSHOT_REQUEST, &req) <= 0 {
        s.app_captures_unwritable = s.app_captures_unwritable.saturating_add(1);
        return false;
    }
    s.capture_id = id;
    s.capture_wanted = false;
    s.app_capture_pending = true;
    s.app_body_len = 0;
    capture_moved(s, dev_millis(sys));
    s.app_captures_requested = s.app_captures_requested.saturating_add(1);
    true
}

/// Give the capture up: its file, if it has one, and its turn.
unsafe fn capture_drop(s: &mut Snapshot, sys: &SyscallTable) {
    // The stream may be an install's by now, which is left alone.
    if s.w_for == OWNER_CAPTURE {
        snap_abort(s, sys);
    }
    s.app_body_len = 0;
    s.app_capture_pending = false;
}

/// Bound the wait for a body: a silent app (encode failed, or the state
/// outgrew its export budget) must not hold snapshotting, or the other
/// partitions' turns, for good.
///
/// # Safety
/// Exclusive `&mut Snapshot`; `sys` must reach live kernel routines.
pub(super) unsafe fn capture_bound(s: &mut Snapshot, sys: &SyscallTable, now: u64) {
    if !s.app_capture_pending {
        return;
    }
    s.capture_idle_steps = s.capture_idle_steps.saturating_add(1);
    if s.capture_idle_steps > APP_CAPTURE_IDLE_STEPS
        && now.saturating_sub(s.capture_seen_ms) > APP_CAPTURE_IDLE_MS
    {
        capture_drop(s, sys);
        s.app_captures_timed_out = s.app_captures_timed_out.saturating_add(1);
        dev_log(sys, 3, b"[snap] app timeout".as_ptr(), 18);
    }
}

/// Take one frame of this partition's from the app's body port. A frame
/// that answers nothing under way is consumed and counted, so the tail of
/// a stream given up on never holds the shared port.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Snapshot` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn offer_app_body(
    s: &mut Snapshot,
    sys: &SyscallTable,
    msg_type: u8,
    p: &[u8],
) -> Offer {
    let id = wire::app_snapshot_stream_id(p);
    if msg_type == wire::MSG_APP_SNAPSHOT_EXPORT_CHUNK
        && s.xfer_phase != XFER_IDLE
        && id == Some(s.xfer_id)
    {
        if s.xfer_held_len > 0 {
            return Offer::ExportBusy;
        }
        xfer_relay(s, sys, p);
        return Offer::Taken;
    }
    if msg_type == wire::MSG_APP_SNAPSHOT_CHUNK && s.app_capture_pending && id == Some(s.capture_id)
    {
        if writer_holds_input(s) {
            return Offer::CaptureBusy;
        }
        if let Some(chunk) = wire::decode_app_snapshot_chunk(p) {
            return Offer::Body {
                cold: capture_chunk(s, sys, chunk, p),
            };
        }
    }
    s.app_frames_stale = s.app_frames_stale.saturating_add(1);
    Offer::Taken
}

/// Strict in-order accumulation, streamed straight to the snapshot file:
/// a captured body is bounded by the filesystem, not by module state. The
/// body's own `(term, index)` is authoritative — the app may have applied
/// past the trigger that prompted the capture. An install in flight owns
/// the single write file, so a capture that collides with one is
/// abandoned and the next rotation re-fires. Returns whether the body
/// ended and its finish ran.
unsafe fn capture_chunk(
    s: &mut Snapshot,
    sys: &SyscallTable,
    (term, index, offset, done, hdr): (u64, u64, u64, bool, usize),
    p: &[u8],
) -> bool {
    let body = &p[hdr..];
    let start_ok = if offset == 0 {
        if s.in_progress_active || s.app_body_len != 0 {
            false
        } else {
            let m = s.cfg.at(index);
            let (started, had_fs) = snap_begin(s, sys, term, index, term, m);
            s.capture_had_fs = had_fs;
            if started {
                s.w_for = OWNER_CAPTURE;
            }
            started || !had_fs
        }
    } else {
        // The stream must still be this capture's: an install restarted
        // meanwhile owns the write stream now.
        !s.capture_had_fs || (s.w_phase != W_IDLE && s.w_for == OWNER_CAPTURE)
    };
    let mut ok = start_ok && offset == u64::from(s.app_body_len) && body.len() <= s.msg_buf.len();
    if ok && !body.is_empty() && s.capture_had_fs {
        s.msg_buf[..body.len()].copy_from_slice(body);
        ok = snap_append(s, sys, 0, body.len());
    }
    // A stream that failed after its last append was taken has nothing to
    // finish: never publish it as a fresh (empty) snapshot.
    if ok && done && s.capture_had_fs && s.w_phase == W_IDLE {
        ok = false;
    }
    if !ok {
        capture_drop(s, sys);
        s.triggers_deferred = s.triggers_deferred.saturating_add(1);
        return false;
    }
    s.app_body_len += body.len() as u32;
    capture_moved(s, dev_millis(sys));
    if done {
        s.app_bodies_received = s.app_bodies_received.saturating_add(1);
        s.app_capture_pending = false;
        finalize_local_snapshot(s, sys, term, index);
        s.app_body_len = 0;
    }
    done
}

/// Write one frame of this partition's to the app's control port.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub(super) unsafe fn write_app_ctl(
    s: &Snapshot,
    sys: &SyscallTable,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    if s.out_app_ctl < 0 {
        return 0;
    }
    wire_channels::channel_write_partitioned(sys, s.out_app_ctl, s.partition_id, msg_type, payload)
}
