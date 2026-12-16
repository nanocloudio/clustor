//! What the WAL reports about itself.

use super::*;

/// What this component reports, in the order the manifest lists it.
#[must_use]
pub fn samples(s: &Wal) -> [ring_metrics::Sample; METRICS] {
    [
        ring_metrics::counter("wal_entries_written", i64::from(s.entries_written)),
        // Durable-write failures (FS_WRITE short/error, FS_FSYNC error, or
        // segment open failure). Non-zero means entries went un-acked rather
        // than being falsely reported durable.
        ring_metrics::counter("wal_write_errors", i64::from(s.write_errors)),
        // WAL replay entries rejected because the stored CRC32C did not match
        // the recomputed payload checksum (torn / corrupt entry). A torn tail
        // stops replay at that point rather than replaying garbage.
        ring_metrics::counter("wal_checksum_failures", i64::from(s.checksum_failures)),
        // WAL log-suffix truncations applied (Raft §5.3 conflict repair
        // discarded a divergent uncommitted tail).
        ring_metrics::counter("wal_truncations", i64::from(s.truncations)),
        ring_metrics::counter("wal_bytes_written", s.bytes_written as i64),
        ring_metrics::gauge("wal_segment_seq", i64::from(s.segment_seq)),
        // saturation gauge: entries written but not yet group-fsynced.
        // Entries written but not yet group-fsynced.
        ring_metrics::gauge("wal_pending_depth", i64::from(s.pending_count)),
        // Diagnostic: last FS_OPEN_CREATE rc (>=0 disk, <0 in-memory fallback).
        // Last FS_OPEN_CREATE return (>=0 = disk file, <0 = answer; in-memory
        // fallback diagnostic).
        ring_metrics::gauge("wal_open_rc", i64::from(s.dbg_last_open_rc)),
        // Module_step invocations (frozen = not being stepped).
        ring_metrics::counter("wal_steps", s.dbg_steps as i64),
        // High-water (current_index) the WAL handed raft in
        // MSG_WAL_REPLAY_COMPLETE (0 until emitted). Diagnostic.
        ring_metrics::gauge("wal_replay_hw", s.replay_hw_sent as i64),
        // Entries re-emitted during boot replay. Diagnostic — lets a scraper
        // tell replayed entries apart from fresh appends in `entries_written`.
        ring_metrics::counter("wal_replayed", i64::from(s.replayed_count)),
        // FS_STAT size (bytes) of the FIRST segment opened during replay.
        // Diagnostic — distinguishes a physically-truncated on-disk segment
        // from a read-back that stops at a cluster boundary.
        ring_metrics::gauge("wal_replay_fsize", i64::from(s.replay_first_size)),
        // Entry-request lookups that hit (served a body). Diagnostic.
        ring_metrics::counter("wal_entryreq_served", i64::from(s.entryreq_served)),
        // Entry-request lookups that returned NOT_FOUND (below ring / disk
        // read failed). Diagnostic for the apply-refetch stall.
        ring_metrics::counter("wal_entryreq_notfound", i64::from(s.entryreq_notfound)),
        // Live byte grant resolved from the classed WAL input edge.
        ring_metrics::gauge("wal_input_budget_bytes", i64::from(s.input_budget_bytes)),
        // Records persisted by the most recent non-empty input pump.
        ring_metrics::gauge("wal_pump_records", i64::from(s.pump_records)),
        // Non-contiguous append indices observed at the WAL input.
        ring_metrics::counter("wal_continuity_errors", i64::from(s.continuity_errors)),
        // Records consumed from the input channel that could not be staged
        // this step and were STASHED for re-drive rather than dropped.
        // Non-zero is healthy backpressure at the WAL; it is what keeps the
        // index sequence contiguous. (Dropping them was the cause of the
        // continuity faults this counter now prevents.)
        ring_metrics::counter("wal_stashed_holds", i64::from(s.stashed_holds)),
        // The WAL's own `current_index` — the value continuity is compared
        // against. Distinct from `entries_written` (a count, which diverges
        // from the index across replay/ephemeral paths).
        ring_metrics::gauge("wal_current_index", s.current_index as i64),
        // Index the WAL expected / actually got at the first continuity break.
        // The pair IS the diagnosis.
        ring_metrics::gauge("wal_fault_expected", s.fault_expected as i64),
        ring_metrics::gauge("wal_fault_got", s.fault_got as i64),
        // Truncation requests refused because the new tail could not be made
        // durable. Nothing was published for these: the high-water is
        // unchanged and the requester keeps its old tip.
        ring_metrics::counter("wal_truncate_failures", s.truncate_failures as i64),
        // How the current segment file is being written. `0` = dynamically
        // grown because fixed segments were not requested, `1` = protected
        // fixed-capacity operation (`PREALLOCATE` active), `2` = fallback
        // fallback — fixed segments were requested but the provider has no
        // `PREALLOCATE`, so the segment grows dynamically. `2` is the only
        // value where the configured mode and the achieved mode differ.
        ring_metrics::gauge("wal_segment_mode", segment_mode(s)),
        // Segment admissions refused because `PREALLOCATE` reported an
        // allocation or device failure rather than a missing opcode. A full
        // disk or a failing device never becomes a different segment mode; the
        // segment stays unopened and entries go un-acked.
        ring_metrics::counter(
            "wal_preallocate_failures",
            i64::from(s.preallocate_failures),
        ),
        // The answer of the most recent `PREALLOCATE` refusal (negative), or
        // `0` when preallocation has never been refused. Pairs with
        // `wal_segment_mode` to say WHY a node is not in protected
        // fixed-segment operation.
        ring_metrics::gauge("wal_preallocate_errno", i64::from(s.preallocate_errno)),
        // The provider's name-publication disposition. `0` = not probed yet,
        // `1` = `caps::FSYNC_NAME` advertised and every segment name is
        // fenced, `2` = absent.
        ring_metrics::gauge("wal_name_fence", i64::from(s.name_fence_probe)),
        // Segment names created or retired without a name fence because the
        // provider does not advertise `caps::FSYNC_NAME`. In the strict
        // posture this is always 0 — the publication is refused instead.
        ring_metrics::counter("wal_name_unfenced", i64::from(s.name_unfenced)),
        // Compactions whose trim point a retention floor (an application's
        // window, or the slowest voter's match) pulled below the snapshot
        // index. Rising means the floor, not the snapshot cadence, bounds
        // disk.
        ring_metrics::counter("wal_compact_floored", i64::from(s.compact_floored)),
        // 1 while the WAL is out of disk space (a write or a segment
        // preallocation answered `NO_SPACE`), else 0.
        ring_metrics::gauge("wal_no_space", i64::from(s.no_space)),
        // 1 while the disk reserve file is in place, else 0.
        ring_metrics::gauge("wal_reserve_present", i64::from(s.reserve.present)),
        // Size in bytes of the reserve in place (0 when absent).
        ring_metrics::gauge("wal_reserve_bytes", i64::from(s.reserve.size)),
        // Reserve releases (each one a disk-full recovery).
        ring_metrics::counter("wal_reserve_releases", i64::from(s.reserve.releases)),
        // Retention-floor table slots holding a floor.
        ring_metrics::gauge("wal_floor_slots_used", floor_slots_used(s) as i64),
        // 1 while the retention-floor table has overflowed (compaction retires
        // nothing until it settles), else 0.
        ring_metrics::gauge("wal_floor_overflow", i64::from(s.retention_floor_overflow)),
        // The compaction floor. Entries below it are gone, so a follower whose
        // next entry is below it needs an install. A follower's retention
        // headroom is its position less this.
        ring_metrics::gauge("wal_compact_floor", s.compact_floor as i64),
        // How close refetches came to the oldest entry this log holds, over
        // the last metrics interval: 1 is the oldest itself, 0 an entry
        // already gone (its reader needs an install), -1 no refetch at all.
        ring_metrics::gauge("wal_refetch_headroom", refetch_headroom(s)),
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

/// Open the next interval of refetch headroom, once the ring has been told of
/// this one.
pub fn next_refetch_interval(s: &mut Wal) {
    s.refetch_low_last = s.refetch_low;
    s.refetch_low = u64::MAX;
}

/// `wal_refetch_headroom`, over this reporting interval so far and the last.
pub fn refetch_headroom(s: &Wal) -> i64 {
    i64::try_from(s.refetch_low.min(s.refetch_low_last)).unwrap_or(-1)
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn heartbeat(s: &mut Wal, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if now.wrapping_sub(s.last_heartbeat_ms) < HEARTBEAT_INTERVAL_MS {
        return;
    }
    s.last_heartbeat_ms = now;

    // `[wal] hb` — steady-state liveness on the foundation-module
    // heartbeat cadence. Survives log_net's history-skip (drain_net
    // seeds TAIL_NET=HEAD on first call), which discards init-time
    // one-shot markers.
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
}
