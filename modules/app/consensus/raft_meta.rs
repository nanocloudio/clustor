//! Term, vote and configuration on disk: the two-slot record, its names and
//! fences, and the grants and candidacies that wait for it to be durable.

use super::*;

/// Build the per-partition metadata path. Returns `(buf, len)`.
///   partition_id == 0 → "<meta_dir>/meta"          (legacy single-partition)
///   partition_id == N → "<meta_dir>/p<NNNN>/meta"  (multi-Raft)
pub(super) fn build_meta_path(partition_id: u16, dir: &StoreDir) -> ([u8; META_PATH_MAX], usize) {
    build_meta_path_ex(partition_id, false, dir)
}

/// Build the path of metadata slot `slot` (0/1). The two slots are
/// distinct files so that a failure in one cannot reach the other.
///   root mode: `RAFT<pppp>.M<slot>` (8.3-legal: 8-char stem, 2-char ext)
///   dir mode:  `<meta_dir>/meta<slot>` / `<meta_dir>/p<NNNN>/meta<slot>`
pub(super) fn build_meta_slot_path(
    partition_id: u16,
    root: bool,
    dir: &StoreDir,
    slot: u8,
) -> ([u8; META_PATH_MAX], usize) {
    let mut buf = [0u8; META_PATH_MAX];
    let len = store_names::encode(partition_id, Record::MetaSlot { slot }, root, dir, &mut buf);
    (buf, len)
}

/// Build the metadata path. When `root` is set, emit a ROOT-level 8.3
/// name (`RAFT<pppp>.MET`, e.g. `RAFT0000.MET`) — FAT32 has no mkdir, so
/// the `raft/` parent of the default path can't be created. The 8-char
/// stem (`RAFT` + 4 hex partition digits) + 3-char extension is 8.3-legal.
pub(super) fn build_meta_path_ex(
    partition_id: u16,
    root: bool,
    dir: &StoreDir,
) -> ([u8; META_PATH_MAX], usize) {
    let mut buf = [0u8; META_PATH_MAX];
    let len = store_names::encode(partition_id, Record::Meta, root, dir, &mut buf);
    (buf, len)
}

// Boot-load phases (`ml_phase`).
pub(super) const ML_SLOTS: u8 = 0;

pub(super) const ML_FLAT: u8 = 1;

// Slot-materialisation phases (`mz_phase`), per slot.
pub(super) const MZ_START: u8 = 0;

pub(super) const MZ_OPEN: u8 = 1;

pub(super) const MZ_MKDIR_ROOT: u8 = 2;

pub(super) const MZ_MKDIR_PART: u8 = 3;

pub(super) const MZ_SEEK: u8 = 4;

pub(super) const MZ_PROBE: u8 = 5;

pub(super) const MZ_REWIND: u8 = 6;

pub(super) const MZ_WRITE: u8 = 7;

pub(super) const MZ_FSYNC: u8 = 8;

pub(super) const MZ_NAME: u8 = 9;

// Directories `materialize_meta_slots` minted whose names are not
// fenced yet (`meta_dirs_unfenced` bits).
pub(super) const META_DIR_ROOT: u8 = 1 << 0;

pub(super) const META_DIR_PART: u8 = 1 << 1;

// Persist phases (`mj_phase`).
pub(super) const MJ_IDLE: u8 = 0;

pub(super) const MJ_SEEK: u8 = 1;

pub(super) const MJ_WRITE: u8 = 2;

pub(super) const MJ_FSYNC: u8 = 3;

pub(super) const MJ_REWIND: u8 = 4;

pub(super) const MJ_CHECK: u8 = 5;

/// Load persistent Raft state from `raft/[p<id>/]meta`.
///
/// Returns `true` while the load has not resolved and the caller must
/// RETRY on a later step: at cold boot the fat32 provider isn't ready when
/// `module_new` runs, and every open and read is non-blocking — an
/// `RETRY` or a part-delivered slot is resumed where it stopped, never
/// read as "no metadata" (a recovering node would restart fresh).
/// Returns `false` once the load resolves (loaded, or the files genuinely
/// don't exist = fresh deploy).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn load_metadata(s: &mut Raft, sys: &SyscallTable) -> bool {
    s.meta_fs_step = true;
    let root = s.meta_root_path != 0;

    // Read both slots and keep the highest generation that validates.
    // A slot that is missing, short, torn, or foreign simply does not
    // compete — recovery never adopts an unverified record.
    // Generation 0 is never written, so it is a safe "nothing yet" floor.
    // A slot that has not answered yet holds the whole load: it may hold
    // the HIGHER generation, and resolving on the other one would adopt
    // an older term and vote — a node that re-votes in a term it has
    // already voted in.
    while s.ml_phase == ML_SLOTS && (s.ml_slot as usize) < META_SLOTS {
        let slot = s.ml_slot;
        if s.ml_file < 0 {
            let (path, plen) = build_meta_slot_path(s.partition_id, root, &s.meta_dir, slot);
            let file = SysFs(sys).open(&path[..plen]);
            if later(file) {
                return true;
            }
            if file == answer::NOT_FOUND {
                s.ml_slots[slot as usize] = SlotState::Absent;
                s.ml_slot += 1;
                continue;
            }
            if file < 0 {
                // Neither a descriptor nor "absent": nothing is known
                // about this slot, so the load holds rather than boot
                // fresh over a record it could not open.
                meta_load_held(s, sys, b"[raft] meta open held rc=", file);
                return true;
            }
            s.ml_file = file;
            s.ml_got = 0;
        }
        let mut got = s.ml_got as usize;
        let io = fs_step::read_into(
            &SysFs(sys),
            s.ml_file,
            &mut s.ml_buf[..META_SLOT_SIZE],
            &mut got,
        );
        s.ml_got = got as u8;
        if io == Io::Later {
            return true;
        }
        SysFs(sys).close(s.ml_file);
        s.ml_file = -1;
        if let Io::Fail(rc) = io {
            // A failed read says nothing about the bytes: reopen and read
            // this slot again on a later step.
            meta_load_held(s, sys, b"[raft] meta read held rc=", rc);
            return true;
        }
        s.ml_slots[slot as usize] = classify_meta_slot(&s.ml_buf, got);
        s.ml_slot += 1;
    }

    let rec = match decide_meta(&s.ml_slots) {
        MetaDecision::Adopt(slot, rec) => {
            s.ml_best = Some((slot, rec));
            s.meta_slot = slot;
            s.meta_generation = rec.generation;
            s.meta_last = Some(rec);
            rec
        }
        MetaDecision::Refuse(reason) => {
            refuse_meta(s, sys, reason);
            return false;
        }
        MetaDecision::Fresh => {
            s.ml_phase = ML_FLAT;
            return match legacy_flat_present(s, sys, root) {
                None => true,
                Some(true) => {
                    refuse_meta(s, sys, META_REFUSED_FLAT);
                    false
                }
                Some(false) => false,
            };
        }
    };

    {
        let term = rec.term;
        let voted = rec.voted_for;
        let log_idx = rec.durable_index;
        let log_term = rec.durable_term;
        if term > 0 {
            s.current_term = term;
            s.voted_for = voted;
            // `log_idx` is the persisted DURABLE watermark (see save_metadata),
            // paired with the term of the entry AT that index.
            // Seed both the log index and the durable index from it so a
            // recovered node resumes at the on-disk durable point and replay
            // re-acks from there rather than re-proposing into a fresh space.
            s.last_log_index = log_idx;
            s.last_log_term = log_term;
            s.local_durable_index = log_idx;
            s.local_durable_term = log_term;
            s.meta_persisted_durable = log_idx;
            s.meta_hint_loaded = log_idx;
            // The persisted `log_idx` is only a throttled durable hint
            // (META_PERSIST_STRIDE); where `wal_replay_complete` is wired,
            // the WAL's replayed high-water replaces it.
            dev_log(sys, 3, b"[raft] meta ok".as_ptr(), 14);
        }
        // Joint-consensus fields. A zero `current_voters` is NOT a valid
        // persisted set — it is a record whose voter bytes were never
        // written — and adopting it would leave every quorum test
        // (elections, ReadIndex, commit) permanently unsatisfiable. Keep the
        // `voter_count` defaults seeded in `arm` in that case.
        s.cluster_epoch = rec.cluster_epoch;
        if rec.membership.current != 0 {
            take_membership(s, rec.membership);
            s.learner_mode = !(s.current_voters.contains(s.self_id)
                || (s.joint_active && s.joint_voters.contains(s.self_id)));
            publish_configuration(s, sys);
        }
    }
    false // resolved (loaded or empty) — no retry needed
}

/// Whether a legacy flat record (`RAFT<pppp>.MET` / `<meta_dir>/meta`)
/// exists beside no slot: `Some(true)` present, `Some(false)` absent,
/// `None` not answered yet (the caller retries). Only its existence is
/// asked; this build has no decode path for it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn legacy_flat_present(
    s: &mut Raft,
    sys: &SyscallTable,
    root: bool,
) -> Option<bool> {
    let (path, plen) = build_meta_path_ex(s.partition_id, root, &s.meta_dir);
    let file = SysFs(sys).open(&path[..plen]);
    if later(file) {
        return None;
    }
    if file == answer::NOT_FOUND {
        return Some(false);
    }
    if file < 0 {
        meta_load_held(s, sys, b"[raft] meta open held rc=", file);
        return None;
    }
    SysFs(sys).close(file);
    Some(true)
}

/// Log, once per boot, that the load is holding on an inconclusive
/// answer `rc`.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn meta_load_held(s: &mut Raft, sys: &SyscallTable, msg: &[u8], rc: i32) {
    if s.ml_held_logged {
        return;
    }
    s.ml_held_logged = true;
    log_p(
        sys,
        2,
        msg,
        s.partition_id,
        (b" rc=", rc.unsigned_abs()),
        (b"", 0),
    );
}

/// Enter `meta_refused` with `reason`: one log line naming it. Nothing
/// is adopted and nothing will be written.
///
/// # Safety
///
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn refuse_meta(s: &mut Raft, sys: &SyscallTable, reason: u8) {
    s.meta_refused = reason;
    s.ml_best = None;
    log_p(
        sys,
        1,
        b"[raft] meta refused p=",
        s.partition_id,
        (b" reason=", reason as u32),
        (b"", 0),
    );
}

/// One step of a slot that refused to boot on its metadata. It takes no
/// part in the group: no votes, no campaigns, no appends, no persists.
/// It keeps draining its inboxes so it holds no shared channel its
/// sibling slots read, and answers what is owed an answer: a tagged
/// write `NOT_LEADER` (another node can take it), an admin op
/// `ADMIN_STATUS_NOT_LEADER`. Everything else is discarded and counted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn step_meta_refused(s: &mut Raft, sys: &SyscallTable, now: u64) {
    forward_tagged_proposals(s, sys, now);
    for _ in 0..inbox::INBOX_DEPTH {
        if !flush_admin_applied(s, sys) {
            break;
        }
        let Some((msg_type, plen)) = s.inbox_admin.next(sys, &mut s.msg_buf) else {
            break;
        };
        if msg_type == wire::MSG_ADMIN_COMMAND && plen as usize >= 5 {
            let command_id =
                u32::from_le_bytes([s.msg_buf[0], s.msg_buf[1], s.msg_buf[2], s.msg_buf[3]]);
            emit_admin_applied(s, sys, command_id, wire::ADMIN_STATUS_NOT_LEADER);
        }
    }
    let mut dropped = 0u32;
    for _ in 0..inbox::INBOX_DEPTH {
        let mut any = false;
        for ib in [
            &mut s.inbox_rpc,
            &mut s.inbox_fwd,
            &mut s.inbox_prop_p,
            &mut s.inbox_flushed,
            &mut s.inbox_replay,
            &mut s.inbox_snap,
        ] {
            if ib.next(sys, &mut s.msg_buf).is_some() {
                any = true;
                dropped += 1;
            }
        }
        if !any {
            break;
        }
    }
    if s.in_proposals >= 0 {
        while dropped < 64 && wire_channels::next_msg(sys, s.in_proposals, &mut s.msg_buf).is_some()
        {
            dropped += 1;
        }
    }
    s.meta_refused_drops = s.meta_refused_drops.wrapping_add(dropped);
    emit_metrics(s, sys, now);
}

/// Hard-failure accounting for a metadata persist: counter, one-shot
/// log, file invalidation (so the next attempt reopens), and the
/// error-side backoff consulted by the throttled durable-hint save.
///
/// Invalidating the file also re-arms `materialize_meta_slots`, which
/// owns the only open path: the next attempt runs it again, reopens
/// what was closed, finds the file already at full size and leaves its
/// record untouched. Leaving the flag set would strand the persist on a
/// closed descriptor for good. Any persist or materialisation in flight
/// is abandoned with it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn mark_meta_failure(
    s: &mut Raft,
    sys: &SyscallTable,
    slot: u8,
) -> PersistOutcome {
    let idx = (slot & 1) as usize;
    if s.meta_files[idx] >= 0 {
        SysFs(sys).close(s.meta_files[idx]);
        s.meta_files[idx] = -1;
    }
    s.meta_slots_materialized = false;
    s.mz_phase = MZ_START;
    s.mz_slot = 0;
    s.mj_phase = MJ_IDLE;
    s.meta_write_errors = s.meta_write_errors.saturating_add(1);
    s.meta_backoff_steps = 200;
    if !s.meta_fail_logged {
        s.meta_fail_logged = true;
        dev_log(sys, 1, b"[raft] meta write fail".as_ptr(), 22);
    }
    PersistOutcome::Failed
}

/// Fill `name_fence_probe` from the provider's capability word (once
/// per boot). `false` while the provider cannot answer yet (`RETRY`
/// while it mounts): that is never latched as "absent". A provider that
/// answers with an error is latched as lacking the capability.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn probe_name_fence(s: &mut Raft, sys: &SyscallTable) -> bool {
    if s.name_fence_probe != NAME_FENCE_UNPROBED {
        return true;
    }
    let mut caps = [0u8; 4];
    let rc = SysFs(sys).caps(&mut caps);
    if later(rc) {
        return false;
    }
    let bits = if rc == 0 { u32::from_le_bytes(caps) } else { 0 };
    s.name_fence_probe = if bits & caps::FSYNC_NAME != 0 {
        NAME_FENCE_PRESENT
    } else {
        NAME_FENCE_ABSENT
    };
    true
}

/// Whether a slot name may be minted under the current posture:
/// `Persisted` yes, `Transient` while the provider cannot say yet,
/// `Failed` no. Strict on a provider with no `caps::FSYNC_NAME` refuses
/// BEFORE the open: a persist that fails at the fence has already
/// fsynced a record carrying a generation and a vote this node never
/// adopted, which the next boot would then recover.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn name_fence_permits_create(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    if !probe_name_fence(s, sys) {
        return PersistOutcome::Transient;
    }
    if s.name_fence_probe == NAME_FENCE_PRESENT || s.name_fence != NAME_FENCE_STRICT {
        return PersistOutcome::Persisted;
    }
    if !s.name_fence_logged {
        s.name_fence_logged = true;
        dev_log(sys, 2, b"[raft] no name fence".as_ptr(), 20);
    }
    PersistOutcome::Failed
}

/// Publish the parent-directory entry naming a metadata slot.
///
/// `FS_FSYNC` on the slot's descriptor covers its 64 bytes; it does not
/// make the name durable, and a slot whose name is lost is a node that
/// boots with no term and no vote — the exact state the two-generation
/// layout exists to prevent. The fence is therefore part of creating
/// the slot, not a tidy-up after it.
///
/// `Persisted` when the name may be treated as durable; `Transient`
/// while `FS_FSYNC_NAME` is undecided (re-asked, same path, next step).
/// A provider without `caps::FSYNC_NAME` cannot prove that: the strict
/// posture refuses (the persist fails, and the caller withholds the vote
/// or election that gated on it), while the auto posture proceeds and
/// leaves the disposition visible in `RAFT_NAME_FENCE`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn publish_meta_name(
    s: &mut Raft,
    sys: &SyscallTable,
    path: &mut [u8],
    plen: usize,
) -> PersistOutcome {
    match name_fence_permits_create(s, sys) {
        PersistOutcome::Persisted => {}
        other => return other,
    }
    if s.name_fence_probe != NAME_FENCE_PRESENT {
        // Auto posture: the name goes out unfenced, and saying so is the
        // whole of what this posture offers over strict.
        s.name_unfenced = s.name_unfenced.saturating_add(1);
        return PersistOutcome::Persisted;
    }
    let rc = SysFs(sys).fsync_name(&path[..plen]);
    if later(rc) {
        return PersistOutcome::Transient;
    }
    if rc == 0 {
        return PersistOutcome::Persisted;
    }
    // The provider advertised the capability and then failed the call:
    // a real fault in the store, not a posture the operator chose.
    if !s.name_fence_fail_logged {
        s.name_fence_fail_logged = true;
        dev_log(sys, 1, b"[raft] name fence FAIL".as_ptr(), 22);
    }
    PersistOutcome::Failed
}

/// Bring BOTH slot files into existence, at full size, with both names
/// fenced — before any non-neutral generation is adopted.
///
/// ## Why this is not the same as creating each slot when it is first
/// written
///
/// Two files make the RECORDS independent: a persist rewrites one
/// file's data and a torn sector there reaches that slot alone. It does
/// not make the NAMES independent. On FAT32 a directory entry is 32
/// bytes inside a 512-byte directory sector, and two entries in one
/// directory routinely share a sector — so adding the second name is a
/// mutation of a sector the first name already lives in.
///
/// Creating lazily puts that mutation in the worst possible place. Slot
/// A is created and adopted at the first persist; slot B's name is
/// minted at the SECOND persist — by which time generation 1 is
/// adopted, durable, and the only thing recovery has. A node
/// interrupted there can lose both names together and come back with no
/// metadata at all, having previously reported a vote as durable.
///
/// Doing it here moves the whole namespace mutation to a point where
/// there is provably nothing to lose: no generation has been adopted,
/// so an interruption costs a node that had not yet voted. From the
/// first adopted generation onward the directory is never touched
/// again — each persist seeks to 0 and overwrites `META_SLOT_SIZE`
/// bytes in a file that already has that size and that cluster chain.
///
/// The neutral record written into a fresh slot is all zeroes: the
/// magic check in `classify_meta_slot` rejects it, so a slot in this
/// state is "nothing yet" to recovery rather than a competing record.
/// An existing slot is READ first and left alone if it is already full
/// size — an upgrading node must not have its recovered state zeroed.
///
/// A step machine over `mz_*`: `Transient` while a request is undecided
/// (it is re-asked unchanged next step), `Persisted` once both slots are
/// settled.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn materialize_meta_slots(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    if s.meta_slots_materialized {
        return PersistOutcome::Persisted;
    }
    while (s.mz_slot as usize) < META_SLOTS {
        let slot = s.mz_slot;
        let idx = slot as usize;
        let (mut path, plen) =
            build_meta_slot_path(s.partition_id, s.meta_root_path != 0, &s.meta_dir, slot);
        match s.mz_phase {
            MZ_START => {
                // Same refusal as the persist path, for the same reason:
                // under the strict posture a name that cannot be fenced is
                // never minted, and the refusal comes before any FS work.
                if !s.meta_name_published[idx] {
                    match name_fence_permits_create(s, sys) {
                        PersistOutcome::Persisted => {}
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                s.mz_phase = if s.meta_files[idx] < 0 {
                    MZ_OPEN
                } else {
                    MZ_SEEK
                };
            }
            MZ_OPEN => {
                let opened = SysFs(sys).open_create(&path[..plen]);
                if later(opened) {
                    return PersistOutcome::Transient; // provider initialising
                }
                if opened < 0 {
                    if s.meta_root_path == 0 && !s.meta_mkdir_attempted {
                        // One-shot dir-mode self-heal: create the `raft/`
                        // parent chain (and the per-partition subdirectory)
                        // via FS_MKDIR, then retry the open.
                        s.meta_mkdir_attempted = true;
                        s.mz_phase = MZ_MKDIR_ROOT;
                        continue;
                    }
                    return mark_meta_failure(s, sys, slot);
                }
                s.meta_files[idx] = opened;
                s.mz_phase = MZ_SEEK;
            }
            MZ_MKDIR_ROOT => {
                let mut root = [0u8; STORE_DIR_MAX];
                let rlen = s.meta_dir.put(&mut root).unwrap_or(0);
                let rc = SysFs(sys).mkdir(&root[..rlen]);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc == 0 {
                    // Minted here: fenced before a slot inside it is
                    // relied on (`MZ_NAME`).
                    s.meta_dirs_unfenced |= META_DIR_ROOT;
                }
                s.mz_phase = if s.partition_id != 0 {
                    MZ_MKDIR_PART
                } else {
                    dev_log(sys, 3, b"[raft] mkdir raft".as_ptr(), 17);
                    MZ_OPEN
                };
            }
            MZ_MKDIR_PART => {
                // "raft/p<NNNN>" — the parent of the per-partition meta file.
                let (dir, dlen) = build_meta_path(s.partition_id, &s.meta_dir);
                // Strip the trailing "/meta" (5 bytes) to get the directory.
                let rc = SysFs(sys).mkdir(&dir[..dlen - 5]);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc == 0 {
                    s.meta_dirs_unfenced |= META_DIR_PART;
                }
                dev_log(sys, 3, b"[raft] mkdir raft".as_ptr(), 17);
                s.mz_phase = MZ_OPEN;
            }
            MZ_SEEK => {
                // Size it, but only if it is not already sized. A short read
                // is the test: a file this node created a moment ago reads
                // 0, one written by a previous boot reads META_SLOT_SIZE and
                // keeps whatever record it holds.
                let rc = SysFs(sys).seek(s.meta_files[idx], 0);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_got = 0;
                s.mz_phase = MZ_PROBE;
            }
            MZ_PROBE => {
                let mut got = s.mz_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    s.meta_files[idx],
                    &mut s.mj_check[..META_SLOT_SIZE],
                    &mut got,
                );
                s.mz_got = got as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mz_phase = MZ_NAME,
                    Io::End | Io::Fail(_) => s.mz_phase = MZ_REWIND,
                }
            }
            MZ_REWIND => {
                let rc = SysFs(sys).seek(s.meta_files[idx], 0);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_moved = 0;
                s.mz_phase = MZ_WRITE;
            }
            MZ_WRITE => {
                let neutral = [0u8; META_SLOT_SIZE];
                let mut moved = s.mz_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    s.meta_files[idx],
                    &neutral[..META_SLOT_SIZE],
                    &mut moved,
                );
                s.mz_moved = moved as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mz_phase = MZ_FSYNC,
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
            }
            MZ_FSYNC => {
                let rc = SysFs(sys).fsync(s.meta_files[idx]);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mz_phase = MZ_NAME;
            }
            MZ_NAME => {
                // Fence the name now — the point of the exercise is that the
                // directory is settled before anything depends on it. The
                // directories this boot minted come first, outermost first:
                // a slot's entry survives a power cut only if they do.
                if s.meta_dirs_unfenced & META_DIR_ROOT != 0 {
                    let mut root = [0u8; STORE_DIR_MAX];
                    let rlen = s.meta_dir.put(&mut root).unwrap_or(0);
                    match publish_meta_name(s, sys, &mut root, rlen) {
                        PersistOutcome::Persisted => s.meta_dirs_unfenced &= !META_DIR_ROOT,
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                if s.meta_dirs_unfenced & META_DIR_PART != 0 {
                    let (mut dir, dlen) = build_meta_path(s.partition_id, &s.meta_dir);
                    match publish_meta_name(s, sys, &mut dir, dlen - 5) {
                        PersistOutcome::Persisted => s.meta_dirs_unfenced &= !META_DIR_PART,
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                }
                if !s.meta_name_published[idx] {
                    match publish_meta_name(s, sys, &mut path, plen) {
                        PersistOutcome::Persisted => {}
                        PersistOutcome::Transient => return PersistOutcome::Transient,
                        PersistOutcome::Failed => return mark_meta_failure(s, sys, slot),
                    }
                    s.meta_name_published[idx] = true;
                }
                s.mz_slot += 1;
                s.mz_phase = MZ_START;
            }
            _ => s.mz_phase = MZ_START,
        }
    }
    s.mz_slot = 0;
    s.mz_phase = MZ_START;
    s.meta_slots_materialized = true;
    PersistOutcome::Persisted
}

/// Persist the Raft metadata record with an EXPLICIT `(term, voted_for)`
/// pair — the write-then-adopt primitive. Voting-relevant callers
/// persist the prospective record first and mutate in-memory state only
/// on `Persisted`; there is no rollback logic anywhere because nothing
/// is adopted before the record is durable.
///
/// The persisted `last_log_index` slot carries the DURABLE watermark
/// (`local_durable_index`), not the volatile appended index, so a
/// recovered node never claims durability it didn't have on disk.
///
/// One persist is in flight at a time, as a step machine over `mj_*`:
/// the record is encoded when it starts, every request is re-asked
/// unchanged until decided (nothing writes the slot between an fsync's
/// ask and its decision), and the generation is adopted only once the
/// fsync is durable and the read-back matches. `Transient` while it —
/// or another record's persist — is still in flight; the record is never
/// adopted before then. `drive_meta` resumes it every step.
///
/// In the `persist_meta: 0` posture this is a no-op returning
/// `Persisted`: nothing is supposed to persist, and the posture's own
/// safety mitigations (hold-off, term floor) live at the grant sites.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn persist_meta_record(
    s: &mut Raft,
    sys: &SyscallTable,
    term: Term,
    voted_for: i8,
) -> PersistOutcome {
    persist_record(s, sys, term, voted_for, false)
}

/// The record a persist of `(term, voted_for)` would write now.
pub(super) fn meta_record_now(s: &Raft, term: Term, voted_for: i8) -> MetaRecord {
    MetaRecord {
        generation: s.meta_generation.wrapping_add(1),
        term,
        voted_for,
        durable_index: s.local_durable_index,
        // Paired with the durable index by the WAL's own ack — NOT
        // `last_log_term`, which describes the volatile tip.
        durable_term: s.local_durable_term,
        membership: membership(s),
        cluster_epoch: s.cluster_epoch,
    }
}

/// Whether record `have` (durable, or in flight) makes `want` true: the
/// same term, vote and configuration — and, with `hint`, the same
/// durable-index hint. The hint is throttled and replay re-derives the
/// real index, so a vote or a candidacy does not wait for it to catch up
/// (it moves with every WAL ack, and chasing it would never land).
pub(super) fn covers(have: &MetaRecord, want: &MetaRecord, hint: bool) -> bool {
    have.term == want.term
        && have.voted_for == want.voted_for
        && have.membership == want.membership
        && have.cluster_epoch == want.cluster_epoch
        && (!hint
            || (have.durable_index == want.durable_index && have.durable_term == want.durable_term))
}

/// The persist primitive: `hint` asks for the durable-index hint to be
/// current too (`save_metadata`).
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
pub(super) unsafe fn persist_record(
    s: &mut Raft,
    sys: &SyscallTable,
    term: Term,
    voted_for: i8,
    hint: bool,
) -> PersistOutcome {
    if s.persist_meta == 0 {
        return PersistOutcome::Persisted;
    }
    // A refused slot writes nothing: the next generation would land in
    // the other slot and overwrite the record that refused the boot.
    if s.meta_refused != META_REFUSED_NONE {
        return PersistOutcome::Transient;
    }
    s.meta_fs_step = true;
    let want = meta_record_now(s, term, voted_for);
    if s.mj_phase != MJ_IDLE {
        if !covers(&s.mj_rec, &want, hint) {
            // Another record's persist owns the slot. Drive it; this one
            // is asked again once it lands.
            let _ = continue_persist(s, sys);
            return PersistOutcome::Transient;
        }
        return continue_persist(s, sys);
    }
    // What is already durable makes this true (a grant or a candidacy
    // whose persist `drive_meta` finished, a repeated save): there is
    // nothing to write, and writing it again would only delay what waits
    // on it.
    if let Some(last) = s.meta_last {
        if covers(&last, &want, hint) {
            return PersistOutcome::Persisted;
        }
    }
    // Both names and both file sizes are settled before the first
    // adopted generation, so from here on the directory is never
    // touched again — see `materialize_meta_slots`. The files it opened
    // are cached, so each persist is just seek+write+fsync with no cold
    // dir-scan re-open.
    match materialize_meta_slots(s, sys) {
        PersistOutcome::Persisted => {}
        other => return other,
    }
    // Target the INACTIVE slot. The active slot — the one recovery
    // would choose today — is never touched, so a failure anywhere
    // between here and the fsync leaves it whole and readable. The
    // record is taken now, after materialisation, so it carries what is
    // current when it is written.
    let slot = 1 - (s.meta_slot & 1);
    let rec = meta_record_now(s, term, voted_for);
    let mut buf = [0u8; META_SLOT_SIZE];
    encode_meta_slot(&mut buf, &rec);
    s.mj_rec = rec;
    s.mj_buf = buf;
    s.mj_slot = slot;
    s.mj_gen = rec.generation;
    s.mj_durable = rec.durable_index;
    s.mj_moved = 0;
    s.mj_got = 0;
    s.mj_phase = MJ_SEEK;
    continue_persist(s, sys)
}

/// Resume the persist in flight. `Persisted` once its record is durable,
/// read back whole and adopted.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
pub(super) unsafe fn continue_persist(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    let slot = s.mj_slot;
    let idx = (slot & 1) as usize;
    let file = s.meta_files[idx];
    if file < 0 {
        return mark_meta_failure(s, sys, slot);
    }
    loop {
        match s.mj_phase {
            MJ_SEEK | MJ_REWIND => {
                // Seek to start (overwrite, then read back).
                let rc = SysFs(sys).seek(file, 0);
                if later(rc) {
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mj_phase = if s.mj_phase == MJ_SEEK {
                    MJ_WRITE
                } else {
                    MJ_CHECK
                };
            }
            MJ_WRITE => {
                let mut moved = s.mj_moved as usize;
                let io = fs_step::write_from(
                    &SysFs(sys),
                    WriteOp::Sync,
                    file,
                    &s.mj_buf[..META_SLOT_SIZE],
                    &mut moved,
                );
                s.mj_moved = moved as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => s.mj_phase = MJ_FSYNC,
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
            }
            MJ_FSYNC => {
                let rc = SysFs(sys).fsync(file);
                if later(rc) {
                    // Taken, not decided: the byte-identical fsync is asked
                    // again next step, and nothing writes the slot meanwhile.
                    return PersistOutcome::Transient;
                }
                if rc < 0 {
                    return mark_meta_failure(s, sys, slot);
                }
                s.mj_got = 0;
                s.mj_phase = MJ_REWIND;
            }
            MJ_CHECK => {
                // Read the slot back and compare it byte for byte before
                // adopting the new generation. The read goes through the
                // same descriptor and may well be served from the
                // provider's cache, so it proves the bytes reached the
                // provider whole — a short or partial write is caught here —
                // while the FSYNC above is what carries them to media.
                let mut got = s.mj_got as usize;
                let io = fs_step::read_into(
                    &SysFs(sys),
                    file,
                    &mut s.mj_check[..META_SLOT_SIZE],
                    &mut got,
                );
                s.mj_got = got as u8;
                match io {
                    Io::Later => return PersistOutcome::Transient,
                    Io::Done => {}
                    Io::End | Io::Fail(_) => return mark_meta_failure(s, sys, slot),
                }
                if s.mj_check != s.mj_buf {
                    return mark_meta_failure(s, sys, slot);
                }
                // The name was fenced at materialisation, before anything
                // was adopted. Kept as a guard rather than deleted: if a
                // future change ever reaches this point with an unpublished
                // name, the record must not be adopted under a directory
                // entry that may not survive.
                if !s.meta_name_published[idx] {
                    return mark_meta_failure(s, sys, slot);
                }
                // Adopt: from here recovery chooses this slot.
                s.meta_slot = slot;
                s.meta_generation = s.mj_gen;
                s.meta_persisted_durable = s.mj_durable;
                s.meta_last = Some(s.mj_rec);
                s.mj_phase = MJ_IDLE;
                return PersistOutcome::Persisted;
            }
            _ => {
                s.mj_phase = MJ_IDLE;
                return PersistOutcome::Transient;
            }
        }
    }
}

/// Persist the CURRENT in-memory `(term, voted_for)` — for call sites
/// where the record content is already adopted (durable-hint advance,
/// voter-set changes, snapshot fast-forward, higher-term adoption's
/// liveness exception). Failures are counted inside; callers that must
/// gate externally visible effects use `persist_meta_record` directly.
/// A save that cannot start because another record is in flight is
/// remembered (`meta_dirty`) and made once that one lands.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn save_metadata(s: &mut Raft, sys: &SyscallTable) -> PersistOutcome {
    let term = s.current_term;
    let voted = s.voted_for;
    let want = meta_record_now(s, term, voted);
    let busy_other = s.mj_phase != MJ_IDLE && !covers(&s.mj_rec, &want, true);
    let out = persist_record(s, sys, term, voted, true);
    if out == PersistOutcome::Transient && busy_other {
        s.meta_dirty = true;
    }
    out
}

/// Resume metadata I/O every step: the persist in flight, then whatever
/// was waiting on it — a vote grant (answered only once its record is
/// durable), a candidacy (begun only once its self-vote is durable), and
/// a save asked for meanwhile.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
/// No metadata persist is under way or owed: no persist job running, no
/// vote grant or candidacy waiting on its durable record, nothing marked
/// dirty. A stopping graph waits for this, so a restart reads the record
/// raft last acted on rather than the one before it. Always true without
/// `persist_meta`.
pub fn meta_settled(s: &Raft) -> bool {
    s.persist_meta == 0
        || (s.mj_phase == MJ_IDLE && !s.vote_wait && s.cand_wait_term == 0 && !s.meta_dirty)
}

pub(super) unsafe fn drive_meta(s: &mut Raft, sys: &SyscallTable, now: u64) {
    if s.persist_meta == 0 {
        return;
    }
    if s.mj_phase != MJ_IDLE {
        let _ = continue_persist(s, sys);
    }
    if s.vote_wait {
        settle_vote_wait(s, sys);
    }
    if s.cand_wait_term != 0 {
        settle_cand_wait(s, sys, now);
    }
    if s.meta_dirty && s.mj_phase == MJ_IDLE && !s.vote_wait && s.cand_wait_term == 0 {
        s.meta_dirty = false;
        let _ = save_metadata(s, sys);
    }
}

/// Answer a vote grant that was waiting on its durable record.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
pub(super) unsafe fn settle_vote_wait(s: &mut Raft, sys: &SyscallTable) {
    let cand = s.vote_wait_cand;
    let term = s.vote_wait_term;
    if s.current_term != term {
        // The term moved on while the record was being made durable: the
        // grant is void. The candidate learns our term from the denial.
        s.vote_wait = false;
        send_vote_response(s, sys, cand, false);
        return;
    }
    match persist_meta_record(s, sys, term, cand as i8) {
        PersistOutcome::Transient => {}
        PersistOutcome::Persisted => {
            s.vote_wait = false;
            s.voted_for = cand as i8;
            send_vote_response(s, sys, cand, true);
        }
        PersistOutcome::Failed => {
            s.vote_wait = false;
            send_vote_response(s, sys, cand, false);
        }
    }
}

/// Begin a candidacy whose self-vote was waiting on its durable record.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
pub(super) unsafe fn settle_cand_wait(s: &mut Raft, sys: &SyscallTable, now: u64) {
    let prospective = s.cand_wait_term;
    // Anything that moved the term (a higher term heard, a vote granted)
    // or made this node a leader voids the candidacy.
    if s.current_term.wrapping_add(1) != prospective || s.role == ROLE_LEADER {
        s.cand_wait_term = 0;
        return;
    }
    let self_vote = s.self_id as i8;
    match persist_meta_record(s, sys, prospective, self_vote) {
        PersistOutcome::Transient => {}
        PersistOutcome::Persisted => {
            s.cand_wait_term = 0;
            s.current_term = prospective;
            s.voted_for = self_vote;
            begin_candidacy(s, sys, now, false);
        }
        PersistOutcome::Failed => {
            s.cand_wait_term = 0;
            s.election_deadline_ms = now + s.election_timeout_ms as u64;
        }
    }
}
