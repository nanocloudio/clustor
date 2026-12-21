//! When a WAL next needs a step, read off its state after one: the
//! earliest timer it runs, and a mark that moves whenever a step got
//! something done.

use super::append::flush_in_flight;
use super::*;

/// How often, in ms, a WAL still replaying, opening its segment, retiring a
/// truncated range or scanning below its floor looks again, behind the fs
/// provider's own completion wake.
const BUSY_POLL_MS: u64 = 10;

/// The earliest time past `now` this WAL's step has timed work, or `None`
/// while nothing waits on the clock: the group-commit window, the settle
/// after a segment is preallocated, the replay hand-off's re-send, the
/// disk-full re-send, the end of a retention-floor overflow, the reserve's
/// retries, and the recurring `[wal] hb` line rig scenarios key on.
#[must_use]
pub fn next_due(s: &Wal, now: u64) -> Option<u64> {
    let mut at = u64::MAX;
    let mut ahead = |t: u64| {
        if t > now {
            at = at.min(t);
        }
    };
    ahead(s.last_heartbeat_ms.saturating_add(HEARTBEAT_INTERVAL_MS));
    let busy = s.phase == PHASE_REPLAY
        || (s.file < 0 && !s.no_fs)
        || s.retire_active
        || s.scan_active
        || s.rotating;
    if busy {
        ahead(now.saturating_add(BUSY_POLL_MS));
    }
    let pipelined = s.fs_async && s.fence_depth > 1;
    if s.has_batch && !pipelined && !flush_in_flight(s) {
        ahead(
            s.batch_start_ms
                .saturating_add(u64::from(s.group_window_ms)),
        );
    }
    if s.fixed_segment_active {
        ahead(s.preallocate_ready_at_ms);
    }
    if s.replay_complete_pending && s.replay_emit_attempts > 0 {
        ahead(s.last_replay_emit_ms.saturating_add(REPLAY_REEMIT_MS));
    }
    if s.out_flushed >= 0 && (s.no_space || s.space_hold) {
        ahead(s.no_space_sent_ms.saturating_add(NO_SPACE_RESEND_MS));
    }
    if s.retention_floor_overflow {
        ahead(
            s.floor_unrecorded_ms
                .saturating_add(u64::from(s.floor_republish_ms)),
        );
    }
    if let Some(t) = wal_reserve::next_due(s, now) {
        ahead(t);
    }
    (at != u64::MAX).then_some(at)
}

/// A mark over what a step moves when it gets something done: the phase,
/// the log's tip and write position, the batch and fences in flight, the
/// replay, retirement and scan cursors, what was served and every inbox's
/// position.
#[must_use]
pub fn mark(s: &Wal) -> u64 {
    let mut h = u64::from(s.phase) | (u64::from(s.seal.phase) << 8);
    let mut mix = |v: u64| h = (h ^ v).wrapping_mul(0x0100_0000_01B3);
    mix(s.current_index);
    mix(u64::from(s.segment_seq) << 32 | u64::from(s.cursor));
    mix(u64::from(s.entries_written));
    mix(u64::from(s.write_pos) | u64::from(s.flush_moved) << 16);
    mix(u64::from(s.pending_count) | u64::from(s.fence_ring_count) << 16);
    mix(u64::from(s.has_batch)
        | u64::from(s.fence_pending) << 1
        | u64::from(s.sync_pending) << 2
        | u64::from(s.tc_active) << 3
        | u64::from(s.rotating) << 4
        | u64::from(s.retire_active) << 5
        | u64::from(s.scan_active) << 6
        | u64::from(s.trunc_ack_pending) << 7
        | u64::from(s.replay_complete_pending) << 8
        | u64::from(s.file >= 0) << 9
        | u64::from(s.sc_phase) << 16);
    mix(u64::from(s.replay_seg) << 32 | u64::from(s.replay_pos));
    mix(u64::from(s.replay_file as u32) << 32 | u64::from(s.replay_file_size));
    mix(u64::from(s.replay_frame) << 8 | u64::from(s.replay_misses));
    mix(u64::from(s.retire_seq) << 32 | u64::from(s.retire_cursor));
    mix(u64::from(s.scan_seg) << 32 | u64::from(s.scan_pos));
    mix(u64::from(s.entryreq_served) << 32 | u64::from(s.entryreq_notfound));
    mix(u64::from(s.cold_served) << 32 | u64::from(s.cold_notfound));
    mix(s.compact_floor);
    for ib in [
        &s.inbox_entries,
        &s.inbox_entry_req,
        &s.inbox_control,
        &s.inbox_retention,
        &s.inbox_cold_read,
    ] {
        mix(u64::from(ib.cursor()));
    }
    mix(wal_reserve::mark(&s.reserve));
    h
}
