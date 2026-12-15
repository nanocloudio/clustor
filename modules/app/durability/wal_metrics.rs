//! What the WAL reports about itself.

use super::*;

/// What this component reports, in the order the manifest lists it. The
/// metrics channel and the telemetry ring both publish this.
#[must_use]
pub fn samples(s: &Wal) -> [(u16, u8, i64); METRICS] {
    let kc = wire::METRIC_KIND_COUNTER;
    let kg = wire::METRIC_KIND_GAUGE;
    [
        (
            wire::metric_ids::WAL_ENTRIES_WRITTEN,
            kc,
            i64::from(s.entries_written),
        ),
        (
            wire::metric_ids::WAL_WRITE_ERRORS,
            kc,
            i64::from(s.write_errors),
        ),
        (
            wire::metric_ids::WAL_CHECKSUM_FAILURES,
            kc,
            i64::from(s.checksum_failures),
        ),
        (
            wire::metric_ids::WAL_TRUNCATIONS,
            kc,
            i64::from(s.truncations),
        ),
        (
            wire::metric_ids::WAL_BYTES_WRITTEN,
            kc,
            s.bytes_written as i64,
        ),
        (
            wire::metric_ids::WAL_SEGMENT_SEQ,
            kg,
            i64::from(s.segment_seq),
        ),
        // saturation gauge: entries written but not yet group-fsynced.
        (
            wire::metric_ids::WAL_PENDING_DEPTH,
            kg,
            i64::from(s.pending_count),
        ),
        // Diagnostic: last FS_OPEN_CREATE rc (>=0 disk, <0 in-memory fallback).
        (
            wire::metric_ids::WAL_OPEN_RC,
            kg,
            i64::from(s.dbg_last_open_rc),
        ),
        (wire::metric_ids::WAL_STEPS, kc, s.dbg_steps as i64),
        (wire::metric_ids::WAL_REPLAY_HW, kg, s.replay_hw_sent as i64),
        (
            wire::metric_ids::WAL_REPLAYED,
            kc,
            i64::from(s.replayed_count),
        ),
        (
            wire::metric_ids::WAL_REPLAY_FSIZE,
            kg,
            i64::from(s.replay_first_size),
        ),
        (
            wire::metric_ids::WAL_ENTRYREQ_SERVED,
            kc,
            i64::from(s.entryreq_served),
        ),
        (
            wire::metric_ids::WAL_ENTRYREQ_NOTFOUND,
            kc,
            i64::from(s.entryreq_notfound),
        ),
        (
            wire::metric_ids::WAL_INPUT_BUDGET_BYTES,
            kg,
            i64::from(s.input_budget_bytes),
        ),
        (
            wire::metric_ids::WAL_PUMP_RECORDS,
            kg,
            i64::from(s.pump_records),
        ),
        (
            wire::metric_ids::WAL_CONTINUITY_ERRORS,
            kc,
            i64::from(s.continuity_errors),
        ),
        (
            wire::metric_ids::WAL_STASHED_HOLDS,
            kc,
            i64::from(s.stashed_holds),
        ),
        (
            wire::metric_ids::WAL_CURRENT_INDEX,
            kg,
            s.current_index as i64,
        ),
        (
            wire::metric_ids::WAL_FAULT_EXPECTED,
            kg,
            s.fault_expected as i64,
        ),
        (wire::metric_ids::WAL_FAULT_GOT, kg, s.fault_got as i64),
        (
            wire::metric_ids::WAL_TRUNCATE_FAILURES,
            kc,
            s.truncate_failures as i64,
        ),
        (wire::metric_ids::WAL_SEGMENT_MODE, kg, segment_mode(s)),
        (
            wire::metric_ids::WAL_PREALLOCATE_FAILURES,
            kc,
            i64::from(s.preallocate_failures),
        ),
        (
            wire::metric_ids::WAL_PREALLOCATE_ERRNO,
            kg,
            i64::from(s.preallocate_errno),
        ),
        (
            wire::metric_ids::WAL_NAME_FENCE,
            kg,
            i64::from(s.name_fence_probe),
        ),
        (
            wire::metric_ids::WAL_NAME_UNFENCED,
            kc,
            i64::from(s.name_unfenced),
        ),
        (
            wire::metric_ids::WAL_COMPACT_FLOORED,
            kc,
            i64::from(s.compact_floored),
        ),
        (wire::metric_ids::WAL_NO_SPACE, kg, i64::from(s.no_space)),
        (
            wire::metric_ids::WAL_RESERVE_PRESENT,
            kg,
            i64::from(s.reserve.present),
        ),
        (
            wire::metric_ids::WAL_RESERVE_BYTES,
            kg,
            i64::from(s.reserve.size),
        ),
        (
            wire::metric_ids::WAL_RESERVE_RELEASES,
            kc,
            i64::from(s.reserve.releases),
        ),
        (
            wire::metric_ids::WAL_FLOOR_SLOTS_USED,
            kg,
            floor_slots_used(s) as i64,
        ),
        (
            wire::metric_ids::WAL_FLOOR_OVERFLOW,
            kg,
            i64::from(s.retention_floor_overflow),
        ),
        (
            wire::metric_ids::WAL_COMPACT_FLOOR,
            kg,
            s.compact_floor as i64,
        ),
        (
            wire::metric_ids::WAL_REFETCH_HEADROOM,
            kg,
            refetch_headroom(s),
        ),
    ]
}

/// The oldest entry this log can still hand a lagging peer: the memory
/// window's edge, or on disk the first one compaction has left.
fn oldest_held(s: &Wal) -> u64 {
    let floor = if VOLATILE || s.no_fs {
        s.entry_ring_min_index
    } else {
        s.compact_floor
    };
    floor.max(1)
}

/// Count a refetch of `index` toward the interval's headroom.
pub fn note_refetch(s: &mut Wal, index: u64) {
    s.refetch_low = s
        .refetch_low
        .min((index + 1).saturating_sub(oldest_held(s)));
}

/// `WAL_REFETCH_HEADROOM`, over this interval so far and the last.
pub fn refetch_headroom(s: &Wal) -> i64 {
    i64::try_from(s.refetch_low.min(s.refetch_low_last)).unwrap_or(-1)
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn emit_metrics(s: &mut Wal, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_metrics_ms) < METRICS_INTERVAL_MS {
        return;
    }
    s.last_metrics_ms = now;
    s.refetch_low_last = s.refetch_low;
    s.refetch_low = u64::MAX;

    // `[wal] hb` — steady-state liveness on the foundation-module
    // heartbeat cadence. Survives log_net's history-skip (drain_net
    // seeds TAIL_NET=HEAD on first call), which discards init-time
    // one-shot markers. Fires regardless of out_metrics wiring.
    let mut hb = [0u8; 160];
    let mut pos = 0usize;
    pos = log_field(&mut hb, pos, b"[wal] hb mode=", s.fsync_mode as u32);
    // Durability state on the heartbeat, not only in the one-shot
    // `open rc=` line: 1 = a real segment descriptor is open
    // (disk-backed), 0 = not. Rig pass rules may only key on recurring
    // signals (`standards/rig.md`), and the UDP log monitor attaches
    // after boot, so a one-shot marker is invisible to both.
    pos = log_field(&mut hb, pos, b" fs=", (s.file >= 0) as u32);
    pos = log_field(&mut hb, pos, b" seg=", s.segment_seq);
    pos = log_field(&mut hb, pos, b" entries=", s.entries_written);
    pos = log_field(&mut hb, pos, b" batch=", s.has_batch as u32);
    pos = log_field(&mut hb, pos, b" pending=", s.pending_count as u32);
    // The rotation question, answered rather than inferred: the limit the
    // params gave, where the cursor stands, how often this boot rotated.
    pos = log_field(&mut hb, pos, b" lim=", s.segment_limit);
    pos = log_field(&mut hb, pos, b" cur=", s.cursor);
    pos = log_field(&mut hb, pos, b" rot=", s.rotations);
    dev_log(sys, 3, hb.as_ptr(), pos);

    // The below-floor entry scan (cold reads that serve apply and the
    // replicator from disk): a scan that never finds, or never replies,
    // stops every apply behind it, and downstream that reads only as
    // silence.
    let mut sc = [0u8; 224];
    let mut sp = 0usize;
    sp = log_field(&mut sc, sp, b"[wal] scan act=", s.scan_active as u32);
    sp = log_field(&mut sc, sp, b" found=", s.scan_found as u32);
    sp = log_field(&mut sc, sp, b" tgt=", s.scan_target as u32);
    sp = log_field(&mut sc, sp, b" seg=", s.scan_seg);
    sp = log_field(&mut sc, sp, b" oldest=", s.oldest_segment_seq);
    sp = log_field(&mut sc, sp, b" walked=", s.scan_last_index as u32);
    sp = log_field(&mut sc, sp, b" nf=", s.entryreq_notfound);
    sp = log_field(&mut sc, sp, b" nf_open=", s.entryreq_open_fail);
    sp = log_field(&mut sc, sp, b" ring_min=", s.entry_ring_min_index as u32);
    sp = log_field(&mut sc, sp, b" rep_first=", s.replay_first_index as u32);
    sp = log_field(&mut sc, sp, b" floor=", s.compact_floor as u32);
    // The last index asked for, the log's own position, the ring's reach,
    // and what the ring holds in that index's slot: a miss at or above
    // the floor is otherwise unexplainable from outside.
    let req = s.last_req_index;
    sp = log_field(&mut sc, sp, b" req=", req as u32);
    sp = log_field(&mut sc, sp, b" cur=", s.current_index as u32);
    sp = log_field(&mut sc, sp, b" rmax=", s.entry_ring_max_index as u32);
    let held = s.entry_ring[(req & ENTRY_LOC_RING_MASK) as usize].index;
    sp = log_field(&mut sc, sp, b" slot=", held as u32);
    dev_log(sys, 3, sc.as_ptr(), sp);

    if s.out_metrics < 0 {
        return;
    }

    let mid = wire::SOURCE_ID_WAL;
    let pid = s.partition_id;
    wire_channels::emit_metrics(sys, s.out_metrics, mid, pid, &samples(s));
    wire_channels::emit_buckets(
        sys,
        s.out_metrics,
        mid,
        pid,
        wire::hist::HIST_BASE,
        &s.fsync_buckets,
    );

    // The packed envelope, for observers that parse that shape.
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&s.entries_written.to_le_bytes());
    buf[4..12].copy_from_slice(&s.bytes_written.to_le_bytes());
    buf[12..16].copy_from_slice(&s.segment_seq.to_le_bytes());

    if wire_channels::writable(sys, s.out_metrics) {
        wire_channels::channel_write_msg(sys, s.out_metrics, wire::MSG_METRICS, &buf[..16]);
    }
}
