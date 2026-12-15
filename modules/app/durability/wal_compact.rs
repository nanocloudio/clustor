//! Compaction: segments below what the snapshot covers and every retention
//! floor allows, unlinked; and the filesystem answers it depends on.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drain_compact_before(s: &mut Wal, sys: &SyscallTable) -> bool {
    // An ack the output channel could not take is retried before
    // anything else: the requester holds its old tip until it arrives,
    // so a dropped ack is a wedge, not a lost notification.
    flush_truncate_ack(s, sys);
    // Floors before trims: a floor declared this step bounds a trim
    // requested this step.
    drain_retention_floors(s, sys);
    // The floor sidecar's persist is resumed whatever arrives: a replay
    // start a trim asked for is persisted even if no further trim comes.
    sidecar_step(s, sys);
    if s.in_compact_before < 0 {
        return false;
    }
    // A truncation persisting its terminator owns the control channel and
    // the live descriptor: resume it, and drain nothing behind it until
    // it has answered.
    if s.tc_active {
        continue_truncate(s, sys);
        if s.tc_active {
            return false;
        }
    }
    // Control work rewinds or retires segments, so it waits for the live
    // segment to be admitted: an admission still in flight holds its own
    // descriptor that a truncation could not see.
    let space_short = s.no_space || s.space_hold;
    if s.file < 0 && !s.no_fs && !space_short {
        return continue_compaction(s, sys);
    }
    // A truncation parked on the segment walk owns the control channel:
    // nothing behind it is drained, and no compaction retires files the
    // walk may be in, until the walk answers. Its hit resumes the
    // truncation under the same in-flight gate as a fresh request.
    if s.trunc_locating {
        if !(s.scan_found && s.scan_for_truncate) {
            return false;
        }
        if !quiescent(s) {
            flush_batch(s, sys);
            if !quiescent(s) {
                return false;
            }
        }
        return resume_truncate(s, sys);
    }

    // Continue any unlink work a previous compaction left pending
    // (paced COMPACT_UNLINKS_PER_STEP per step).
    let mut retired = continue_compaction(s, sys);

    // A truncate/compaction changes the file cursor and segment topology. Do
    // not let it overtake records that are already accepted into the current
    // durability batch but still live only in `write_buf` — NOR records whose
    // async write/fence is still in flight: a fence completing after a
    // truncation would ack the discarded suffix, and the in-flight write
    // races the rewound region. Wait until the pipeline is empty.
    // Out of space the pipeline cannot quiesce (its write is what fails)
    // and the segment may be closed: trims are taken anyway, and a
    // truncation stays parked until space is back.
    park_control(s, sys);
    if s.parked_len == 0 {
        return retired;
    }
    if !space_short && (!quiescent(s) || s.rotating) {
        flush_batch(s, sys);
        if !quiescent(s) || s.rotating {
            return retired;
        }
    }

    for _ in 0..4 {
        park_control(s, sys);
        let held = space_short && s.parked_type == wire::MSG_WAL_TRUNCATE_AFTER;
        if s.parked_len == 0 || held {
            break;
        }
        let (frame, plen) = (s.parked, usize::from(s.parked_len));
        s.parked_len = 0;
        let mut head = [0u8; 8];
        head.copy_from_slice(&frame[..8]);
        let index = u64::from_le_bytes(head);
        match s.parked_type {
            wire::MSG_WAL_COMPACT_BEFORE => compact_before(s, sys, index),
            wire::MSG_WAL_TRUNCATE_AFTER => {
                let req_id = match wire::decode_wal_truncate_after(&frame[..plen]) {
                    Some((_, id)) => id,
                    None => continue,
                };
                if truncate_after(s, sys, index, req_id) {
                    retired = true;
                }
                // One truncation may leave state the next one in this
                // drain would destroy: an ack the channel could not take
                // yet (the park slot holds exactly one answer), a
                // segment range still being retired (whose write state
                // is parked, not published), or a keep point still
                // being located on disk. End the drain and let a later
                // step resume — the frames stay queued.
                if s.trunc_ack_pending || s.retire_active || s.trunc_locating || s.tc_active {
                    break;
                }
            }
            _ => continue,
        }
    }
    retired
}

/// Drain application retention floors from this slot's inbox.
///
/// Wire shape (10 bytes): `[kpg_id:u16 LE][floor_revision:u64 LE]`,
/// declared by `wire::MSG_COMPACTION_FLOOR`. Idempotent: a floor
/// re-sent unchanged updates a slot in place.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn drain_retention_floors(s: &mut Wal, sys: &SyscallTable) {
    if s.in_retention_floor < 0 {
        return;
    }
    let mut frame = [0u8; SMALL_FRAME];
    for _ in 0..4 {
        let Some((msg_type, plen)) = s.inbox_retention.next(sys, &mut frame) else {
            break;
        };
        if msg_type != wire::MSG_COMPACTION_FLOOR || (plen as usize) < 10 {
            continue;
        }
        let kpg_id = u16::from_le_bytes([frame[0], frame[1]]);
        // The wire reserves `0xFFFF` as "never a real kpg id"; it is
        // also this table's empty-slot sentinel. Drop loudly.
        if kpg_id == FLOOR_SLOT_EMPTY {
            dev_log(sys, 3, b"[wal] kpg sentinel".as_ptr(), 18);
            continue;
        }
        let floor_revision = u64::from_le_bytes([
            frame[2], frame[3], frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
        ]);
        if floor_revision == FLOOR_RELEASE {
            release_retention_floor(s, sys, kpg_id);
        } else {
            upsert_retention_floor(s, sys, kpg_id, floor_revision);
        }
    }
    settle_floor_overflow(s, sys);
}

/// The table slots in use (`floor_slots`).
pub(super) fn floor_table(s: &mut Wal) -> &mut [RetentionFloorSlot] {
    let n = (s.floor_slots as usize).clamp(1, RETENTION_FLOOR_SLOTS);
    &mut s.retention_floors[..n]
}

/// Free `kpg_id`'s slot: its publisher tore the kpg down.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub(super) unsafe fn release_retention_floor(s: &mut Wal, sys: &SyscallTable, kpg_id: u16) {
    for slot in floor_table(s) {
        if slot.kpg_id == kpg_id {
            *slot = RetentionFloorSlot::empty();
            let mut line = [0u8; 48];
            let pos = log_field(
                &mut line,
                0,
                b"[wal] floor released kpg=",
                u32::from(kpg_id),
            );
            dev_log(sys, 3, line.as_ptr(), pos);
            return;
        }
    }
}

/// Clear the overflow latch once a whole republish period has passed
/// with no floor going unrecorded: every publisher re-sends its floor
/// within the period, so every live floor is in the table again. No
/// floor ever expires, so this never widens compaction past a live one.
///
/// # Safety
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub(super) unsafe fn settle_floor_overflow(s: &mut Wal, sys: &SyscallTable) {
    if !s.retention_floor_overflow {
        return;
    }
    let now = dev_millis(sys);
    if now.wrapping_sub(s.floor_unrecorded_ms) >= u64::from(s.floor_republish_ms) {
        s.retention_floor_overflow = false;
        dev_log(sys, 2, b"[wal] floor overflow cleared".as_ptr(), 28);
    }
}

/// Table slots holding a floor.
pub(super) fn floor_slots_used(s: &Wal) -> usize {
    let n = (s.floor_slots as usize).clamp(1, RETENTION_FLOOR_SLOTS);
    s.retention_floors[..n]
        .iter()
        .filter(|slot| slot.kpg_id != FLOOR_SLOT_EMPTY)
        .count()
}

/// Insert or update the floor for `kpg_id`. Table full → latch the
/// sticky overflow flag (compaction retires nothing until restart) and
/// say so, rather than evicting a floor and retiring what it guards.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
pub(super) unsafe fn upsert_retention_floor(
    s: &mut Wal,
    sys: &SyscallTable,
    kpg_id: u16,
    floor_revision: u64,
) {
    let partition_id = s.partition_id;
    for slot in floor_table(s).iter_mut() {
        if slot.kpg_id == kpg_id {
            slot.floor_revision = floor_revision;
            return;
        }
    }
    for slot in floor_table(s).iter_mut() {
        if slot.kpg_id == FLOOR_SLOT_EMPTY {
            slot.kpg_id = kpg_id;
            slot.floor_revision = floor_revision;
            // First floor for this kpg. Low volume by construction — a
            // publisher re-sends only when its floor MOVES — and it is
            // the only external evidence that an application's retention
            // window bounds compaction here, rather than being computed
            // and dropped somewhere on the way.
            let mut line = [0u8; 64];
            let mut pos = log_field(&mut line, 0, b"[wal] floor p=", u32::from(partition_id));
            pos = log_field(&mut line, pos, b" kpg=", u32::from(kpg_id));
            pos = log_field(
                &mut line,
                pos,
                b" idx=",
                floor_revision.min(u64::from(u32::MAX)) as u32,
            );
            dev_log(sys, 3, line.as_ptr(), pos);
            return;
        }
    }
    if !s.retention_floor_overflow {
        dev_log(sys, 1, b"[wal] floor full".as_ptr(), 16);
    }
    s.retention_floor_overflow = true;
    s.floor_unrecorded_ms = dev_millis(sys);
}

/// The lowest index any floor still wants kept, or `None` when no
/// floor has been declared (nothing bounds compaction but the
/// snapshot). An overflowed table answers 0: nothing may be retired
/// when the set of floors is known to be incomplete.
pub fn retention_floor_index(s: &Wal) -> Option<u64> {
    if s.retention_floor_overflow {
        return Some(0);
    }
    let mut lowest = match (s.match_floor, s.xfer_floor) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let n = (s.floor_slots as usize).clamp(1, RETENTION_FLOOR_SLOTS);
    for slot in &s.retention_floors[..n] {
        if slot.kpg_id == FLOOR_SLOT_EMPTY {
            continue;
        }
        lowest = Some(match lowest {
            Some(cur) if cur <= slot.floor_revision => cur,
            _ => slot.floor_revision,
        });
    }
    lowest
}

/// Paced physical side of compaction. Two invariants:
///
/// 1. The floor sidecar is durably persisted BEFORE the first unlink, so
///    replay can always find the surviving log even when the trim removes
///    more leading segments than `REPLAY_GAP_TOLERANCE` covers. A failed
///    persist just defers deletion to the next step — correctness never
///    depends on physical deletion.
/// 2. At most `COMPACT_UNLINKS_PER_STEP` segments per step (fat32's
///    unlink tombstones the dirent synchronously). Without the UNLINK
///    cap, or on a per-file error, the floor still advances and the file
///    is merely orphaned.
///
/// Each removal is fenced like every other, so the REMOVAL of the name
/// is durable and not merely queued in a directory cache. A refused
/// fence orphans the file rather than failing the trim: the persisted
/// floor already keeps replay above a name that comes back.
///
/// Returns whether any segment was unlinked, so the caller can classify
/// the step's elapsed time.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn continue_compaction(s: &mut Wal, sys: &SyscallTable) -> bool {
    if s.compact_pending_to == 0 {
        return false;
    }
    if s.oldest_segment_seq > s.compact_pending_to || s.oldest_segment_seq >= s.segment_seq {
        s.compact_pending_to = 0;
        return false;
    }
    let new_oldest = s.compact_pending_to.saturating_add(1).min(s.segment_seq);
    if !persist_segment_floor(s, sys, new_oldest) {
        return false; // resumed next step; nothing deleted until the floor is durable
    }
    if !ensure_fs_caps(s, sys) {
        return false;
    }
    let mut unlinks = 0usize;
    while s.oldest_segment_seq <= s.compact_pending_to
        && s.oldest_segment_seq < s.segment_seq
        && unlinks < COMPACT_UNLINKS_PER_STEP
    {
        if fs_unlink_supported(s, sys) {
            let mut path = [0u8; WAL_PATH_MAX];
            let plen = encode_segment_path(
                s.partition_id,
                s.oldest_segment_seq,
                s.root_path != 0,
                &s.dir,
                &mut path,
            );
            if s.cp_phase == CP_UNLINK {
                if !s.cp_taken {
                    drop_serve_file(s, sys, s.oldest_segment_seq);
                }
                let rc = SysFs(sys).unlink(&path[..plen]);
                if rc == answer::IN_PROGRESS {
                    s.cp_taken = true;
                }
                if later(rc) {
                    return unlinks > 0; // the same unlink is asked again next step
                }
                // A taken unlink whose decision was dropped answers NOT_FOUND
                // when re-asked: its removal happened.
                if rc == 0 || (rc == answer::NOT_FOUND && s.cp_taken) {
                    s.cp_phase = CP_NAME;
                } else {
                    // NOT_FOUND is expected after skip_replay orphaned a prior
                    // run's numbering, or when an operator GC'd out-of-band.
                    dev_log(sys, 3, b"[wal] compact orphan".as_ptr(), 20);
                }
            }
            if s.cp_phase == CP_NAME {
                match publish_name(s, sys, &mut path, plen) {
                    Step::Later => return unlinks > 0,
                    Step::Done => dev_log(sys, 3, b"[wal] compacted".as_ptr(), 15),
                    Step::Fail => dev_log(sys, 3, b"[wal] compact name unfenced".as_ptr(), 27),
                }
            }
        } else {
            dev_log(sys, 3, b"[wal] compacted".as_ptr(), 15);
        }
        s.cp_phase = CP_UNLINK;
        s.cp_taken = false;
        unlinks += 1;
        s.oldest_segment_seq += 1;
    }
    if s.oldest_segment_seq > s.compact_pending_to || s.oldest_segment_seq >= s.segment_seq {
        s.compact_pending_to = 0;
    }
    // Restart any surviving in-flight scan at the new oldest segment.
    if s.scan_seg < s.oldest_segment_seq {
        s.scan_seg = s.oldest_segment_seq;
    }
    unlinks > 0
}

/// Lazily probe the FS provider's capability bitmap for `UNLINK` support.
/// Cached after the first answered probe (`0` = unprobed, `1` = yes,
/// `2` = no); a CAPS call the provider cannot answer yet (`RETRY` while
/// it mounts) stays unprobed and retries rather than caching a transient
/// answer as "unsupported". Callers that need to know check
/// `ensure_fs_caps` first.
pub(super) unsafe fn fs_unlink_supported(s: &mut Wal, sys: &SyscallTable) -> bool {
    ensure_fs_caps(s, sys);
    s.fs_unlink_probe == 1
}

/// One-shot FS capability probe. Reads the provider's CAPS bitmap once
/// and caches the `UNLINK` disposition (`fs_unlink_probe`), the
/// name-publication disposition (`name_fence_probe`), and whether the
/// async durable-write tier is available (`fs_async`). Returns whether the
/// bitmap is known. `RETRY` (the provider is still attaching its volume,
/// and a capability can depend on the volume) leaves everything unprobed
/// and is asked again later — it is never latched as "absent". Any other
/// failure is a provider that cannot describe itself; it is latched as
/// offering nothing optional, which is what an unprobed provider was
/// already treated as. Called at the top of `flush_batch` so `fs_async`
/// is set before the first durable write is issued.
pub(super) unsafe fn ensure_fs_caps(s: &mut Wal, sys: &SyscallTable) -> bool {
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
    s.fs_async = bits & caps::FSYNC_ASYNC != 0;
    s.name_fence_probe = if bits & caps::FSYNC_NAME != 0 {
        NAME_FENCE_PRESENT
    } else {
        NAME_FENCE_ABSENT
    };
    true
}

/// Fence the `wal_dir` directory's own name when this boot minted it
/// (`FS_MKDIR` answered 0): a directory created by `MKDIR` is no more
/// durable than a file created by `OPEN_CREATE` until `FS_FSYNC_NAME`
/// covers it, and every segment, the floor sidecar and the seal state
/// live inside it. `Done` once nothing is owed.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub(super) unsafe fn fence_wal_dir(s: &mut Wal, sys: &SyscallTable) -> Step {
    if !s.dir_unfenced {
        return Step::Done;
    }
    let mut dir = [0u8; STORE_DIR_MAX];
    let dlen = s.dir.put(&mut dir).unwrap_or(0);
    let st = publish_name(s, sys, &mut dir, dlen);
    if st == Step::Done {
        s.dir_unfenced = false;
    }
    st
}

/// Publish the parent-directory entry for `path` — the fence that makes
/// a segment file discoverable after a power cut. `FS_FSYNC` on the
/// descriptor covers the bytes only.
///
/// `Done` when the name may be treated as durable: `FS_FSYNC_NAME`
/// answered 0. `Later` when the provider has not decided yet (or cannot
/// answer CAPS yet): the caller asks again, with the same path, on a later
/// step. A provider without `caps::FSYNC_NAME` cannot prove that, so:
///
///   - `NAME_FENCE_STRICT` answers `Fail` — the caller refuses the
///     publication rather than certifying a name it cannot fence.
///   - `NAME_FENCE_AUTO` answers `Done` and counts the publication in
///     `WAL_NAME_UNFENCED`, so the weaker posture is visible rather
///     than assumed.
///
/// A provider that advertises the capability and then fails the call is
/// always a durability failure, in both postures.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn publish_name(
    s: &mut Wal,
    sys: &SyscallTable,
    path: &mut [u8],
    plen: usize,
) -> Step {
    if !ensure_fs_caps(s, sys) {
        return Step::Later;
    }
    if s.name_fence_probe != NAME_FENCE_PRESENT {
        if s.name_fence == NAME_FENCE_STRICT {
            // A backend that has no such opcode has none on any later
            // attempt either, and every refused publication retries. The
            // disposition is exported as `WAL_NAME_FENCE`, so the log
            // records the standing condition once, informationally.
            if !s.name_fence_absent_logged {
                s.name_fence_absent_logged = true;
                dev_log(sys, 2, b"[wal] no name fence".as_ptr(), 19);
            }
            return Step::Fail;
        }
        s.name_unfenced = s.name_unfenced.saturating_add(1);
        return Step::Done;
    }
    let rc = SysFs(sys).fsync_name(&path[..plen]);
    if later(rc) {
        return Step::Later;
    }
    if rc == 0 {
        return Step::Done;
    }
    // The provider advertised the capability and then refused the call:
    // a genuine durability failure, in both postures. Loud once — it
    // recurs on every publication while the device is in this state.
    if !s.name_fence_fail_logged {
        s.name_fence_fail_logged = true;
        dev_log(sys, 1, b"[wal] name fence FAIL".as_ptr(), 21);
    }
    Step::Fail
}
