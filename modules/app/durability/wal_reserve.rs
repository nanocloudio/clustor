//! wal_reserve — the disk reserve that lets a full disk recover itself.
//!
//! Compaction needs a snapshot, and a snapshot needs disk. When the WAL
//! fills the disk the snapshot that would free it cannot be written, so
//! nothing ever compacts. The reserve breaks that cycle: a preallocated
//! file of `want` bytes, made while space is plentiful, that the
//! durability composite unlinks the moment the WAL reports `NO_SPACE`.
//! The freed space takes the snapshot, compaction retires the segments
//! below it, and the reserve is made again before appends resume.
//!
//! Path: `<wal_dir>/p<NNNN>_reserve`, or `<pp>RSRV.WAL` at the FS root
//! (8.3; a four-letter stem, so it collides with no segment name).
//!
//! Every FS call here is one non-blocking request re-asked unchanged
//! until the provider decides it, like the rest of the WAL. A provider
//! without `PREALLOCATE` disables the reserve (logged once): a reserve
//! made of written zeroes would be a long synchronous write at boot, and
//! a sparse file reserves nothing.

use super::fs_step::later;
use super::{ensure_fs_caps, Wal, WAL_PATH_MAX};
use crate::abi::SyscallTable;
use crate::fs_seam::{Fs, SysFs};
use crate::store_dir::StoreDir;
use crate::store_names::{self, Record};
use fluxor_abi::answer;

/// Smallest reserve made when no snapshot has been taken yet, or when
/// twice the last snapshot is smaller.
pub const RESERVE_FLOOR_BYTES: u32 = 1 << 20;

/// Pause between failed creation attempts.
const RETRY_MS: u64 = 1000;

/// Time a released reserve waits for a snapshot before it is made again
/// anyway: with nothing new to snapshot, compaction already freed what it
/// can, and holding appends longer gains nothing.
pub const REMAKE_AFTER_MS: u64 = 10_000;

/// Snapshot re-trigger cadence while the disk is full. A single trigger
/// can be deferred (another snapshot owns the stream), and no rotation
/// comes to re-fire it while appends are held.
pub const TRIGGER_MS: u64 = 1_000;

const R_IDLE: u8 = 0;
const R_OPEN: u8 = 1;
const R_ALLOC: u8 = 2;
const R_SYNC: u8 = 3;
const R_CLOSE: u8 = 4;
const R_UNLINK: u8 = 5;
/// Remove the empty file an unsupported `PREALLOCATE` left behind.
const R_DISCARD: u8 = 6;

#[repr(C)]
pub struct Reserve {
    /// `disk_reserve_bytes` param: the reserve's minimum size; 0 = the
    /// floor. The size made is `max(bytes, floor, 2 × last snapshot)`.
    pub bytes: u32,
    /// The file is in place at `size` bytes.
    pub present: bool,
    pub size: u32,
    /// Releases so far (each one a disk-full recovery).
    pub releases: u32,
    /// The provider cannot preallocate or unlink: no reserve.
    pub disabled: bool,
    phase: u8,
    file: i32,
    want: u32,
    next_try_ms: u64,
    /// One-shot guards for the logs below.
    full_logged: bool,
    small_logged: bool,
    /// When the reserve was last released, the last local snapshot
    /// index then, and the last snapshot re-trigger.
    released_ms: u64,
    released_snap_index: u64,
    trigger_ms: u64,
}

pub fn init(r: &mut Reserve) {
    r.bytes = 0;
    r.present = false;
    r.size = 0;
    r.releases = 0;
    r.disabled = false;
    r.phase = R_IDLE;
    r.file = -1;
    r.want = 0;
    r.next_try_ms = 0;
    r.full_logged = false;
    r.small_logged = false;
    r.released_ms = 0;
    r.released_snap_index = 0;
    r.trigger_ms = 0;
}

/// One step of disk-full recovery. Returns whether a snapshot should be
/// triggered now (the caller owns the snapshot component).
///
/// While space is plentiful the reserve is made and kept at its target
/// size. When the WAL reports `NO_SPACE` the reserve is released and
/// appends are held (`space_hold`), so the space freed goes to a
/// snapshot; snapshots are re-triggered each `TRIGGER_MS` until one
/// lands, which lets consensus compact the WAL. The reserve is then made
/// again, and only once it is back are appends released. A reserve that
/// cannot be made keeps appends held: the disk would only fill again with
/// no way out. A provider that cannot keep a reserve (`disabled`) holds
/// nothing, and the snapshot re-trigger still runs.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub unsafe fn space_step(
    s: &mut Wal,
    sys: &SyscallTable,
    now: u64,
    snap_index: u64,
    snap_bytes: u32,
) -> bool {
    if !super::in_service(s) {
        return false;
    }
    let want = target(s.reserve.bytes, snap_bytes);
    note_snapshot_bytes(&mut s.reserve, sys, snap_bytes);

    if s.no_space && !s.space_hold && s.reserve.present && !busy(&s.reserve) {
        begin_release(&mut s.reserve);
        s.space_hold = true;
        s.reserve.released_ms = now;
        s.reserve.released_snap_index = snap_index;
    }

    let mut trigger = false;
    if (s.no_space || s.space_hold) && now.wrapping_sub(s.reserve.trigger_ms) >= TRIGGER_MS {
        s.reserve.trigger_ms = now;
        trigger = super::high_water(s).1 > snap_index;
    }

    if s.space_hold {
        let r = &mut s.reserve;
        if !busy(r) && !r.present {
            let snapped = snap_index > r.released_snap_index;
            let waited = now.wrapping_sub(r.released_ms) >= REMAKE_AFTER_MS;
            if snapped || waited {
                begin_create(r, now, want);
            }
        }
        if r.disabled || (r.present && !busy(r)) {
            s.space_hold = false;
        }
    } else if !s.no_space {
        begin_create(&mut s.reserve, now, want);
    }
    step(s, sys, now);
    trigger
}

/// The earliest time the reserve's step has timed work: the snapshot
/// re-trigger while the disk is full, the remake after a release, or the
/// retry after a failed attempt. `None` while nothing waits on the clock.
#[must_use]
pub fn next_due(s: &Wal, now: u64) -> Option<u64> {
    let r = &s.reserve;
    let full = s.no_space || s.space_hold;
    let trigger = full.then(|| r.trigger_ms.saturating_add(TRIGGER_MS));
    let remake = (s.space_hold && !busy(r) && !r.present)
        .then(|| r.released_ms.saturating_add(REMAKE_AFTER_MS));
    let retry = (!r.disabled && !busy(r)).then_some(r.next_try_ms);
    [trigger, remake, retry]
        .into_iter()
        .flatten()
        .filter(|&t| t > now)
        .min()
}

/// A mark over the reserve's progress, for the WAL's (`wal_wake::mark`).
#[must_use]
pub fn mark(r: &Reserve) -> u64 {
    u64::from(r.phase) | u64::from(r.present) << 8 | u64::from(r.size) << 16
}

/// The size the reserve should have, given the last snapshot's body.
pub fn target(param: u32, last_snapshot_bytes: u32) -> u32 {
    param
        .max(RESERVE_FLOOR_BYTES)
        .max(last_snapshot_bytes.saturating_mul(2))
}

/// A creation or a release is in flight.
pub fn busy(r: &Reserve) -> bool {
    r.phase != R_IDLE
}

/// Start unlinking the reserve. The caller has seen `NO_SPACE`.
pub fn begin_release(r: &mut Reserve) {
    if r.phase == R_IDLE && r.present {
        r.phase = R_UNLINK;
    }
}

/// Start making (or growing) the reserve to `want` bytes, unless one is
/// in flight, it is already that size, or the last attempt failed less
/// than `RETRY_MS` ago.
pub fn begin_create(r: &mut Reserve, now: u64, want: u32) {
    if r.disabled || r.phase != R_IDLE || (r.present && r.size >= want) || now < r.next_try_ms {
        return;
    }
    r.want = want;
    r.phase = R_OPEN;
}

/// Drive the creation or release in flight by one request.
///
/// # Safety
/// Exclusive `&mut Wal`; `sys` must reach live kernel routines.
pub unsafe fn step(s: &mut Wal, sys: &SyscallTable, now: u64) {
    if s.reserve.phase == R_IDLE {
        return;
    }
    let mut path = [0u8; WAL_PATH_MAX];
    let plen = encode_reserve_path(s.partition_id, s.root_path != 0, &s.dir, &mut path);
    loop {
        let r = &mut s.reserve;
        match r.phase {
            R_OPEN => {
                let rc = SysFs(sys).open_create(&path[..plen]);
                if later(rc) {
                    return;
                }
                if rc < 0 {
                    return give_up(r, now);
                }
                r.file = rc;
                r.phase = R_ALLOC;
            }
            R_ALLOC => {
                let rc = SysFs(sys).preallocate(r.file, r.want);
                if later(rc) {
                    return;
                }
                if rc == answer::UNKNOWN_OP {
                    r.disabled = true;
                    super::dev_log(sys, 2, b"[wal] reserve unsupported".as_ptr(), 25);
                    r.phase = R_CLOSE;
                    continue;
                }
                if rc < 0 {
                    if rc == answer::NO_SPACE && !r.full_logged {
                        r.full_logged = true;
                        super::dev_log(sys, 2, b"[wal] reserve no space".as_ptr(), 22);
                    }
                    r.next_try_ms = now + RETRY_MS;
                    r.phase = R_CLOSE;
                    continue;
                }
                r.phase = R_SYNC;
            }
            R_SYNC => {
                let rc = SysFs(sys).fsync(r.file);
                if later(rc) {
                    return;
                }
                if rc == 0 {
                    r.present = true;
                    r.size = r.want;
                    r.full_logged = false;
                    super::dev_log(sys, 3, b"[wal] reserve ready".as_ptr(), 19);
                } else {
                    r.next_try_ms = now + RETRY_MS;
                }
                r.phase = R_CLOSE;
            }
            R_CLOSE => {
                if r.file >= 0 {
                    let rc = SysFs(sys).close(r.file);
                    if later(rc) {
                        return;
                    }
                    r.file = -1;
                }
                r.phase = if r.disabled { R_DISCARD } else { R_IDLE };
                if r.phase == R_IDLE {
                    return;
                }
            }
            R_DISCARD => {
                let rc = SysFs(sys).unlink(&path[..plen]);
                if later(rc) {
                    return;
                }
                r.phase = R_IDLE;
                return;
            }
            R_UNLINK => {
                if !ensure_fs_caps(s, sys) {
                    return;
                }
                if s.fs_unlink_probe != 1 {
                    let r = &mut s.reserve;
                    r.disabled = true;
                    r.phase = R_IDLE;
                    super::dev_log(sys, 2, b"[wal] reserve unsupported".as_ptr(), 25);
                    return;
                }
                let rc = SysFs(sys).unlink(&path[..plen]);
                if later(rc) {
                    return;
                }
                let r = &mut s.reserve;
                r.phase = R_IDLE;
                if rc == 0 || rc == answer::NOT_FOUND {
                    r.present = false;
                    r.size = 0;
                    r.releases = r.releases.saturating_add(1);
                    super::dev_log(sys, 1, b"[wal] reserve released".as_ptr(), 22);
                } else {
                    // The space cannot be had back this way; holding
                    // appends for a reserve that never returns would
                    // only add a wedge to a full disk.
                    r.disabled = true;
                    super::dev_log(sys, 1, b"[wal] reserve unlink FAIL".as_ptr(), 25);
                }
                return;
            }
            _ => {
                r.phase = R_IDLE;
                return;
            }
        }
    }
}

/// Note when the last snapshot outgrows the reserve: the next disk-full
/// recovery may not have room for it.
///
/// # Safety
/// `sys` must reach live kernel routines.
pub unsafe fn note_snapshot_bytes(r: &mut Reserve, sys: &SyscallTable, last_snapshot_bytes: u32) {
    if r.present && last_snapshot_bytes > r.size && !r.small_logged {
        r.small_logged = true;
        super::dev_log(sys, 2, b"[wal] reserve below snapshot".as_ptr(), 28);
    }
}

fn give_up(r: &mut Reserve, now: u64) {
    r.next_try_ms = now + RETRY_MS;
    r.phase = R_IDLE;
}

/// Write the reserve path for `partition_id` into `out` and return its
/// length (0 when the directory does not fit).
pub fn encode_reserve_path(partition_id: u16, root: bool, dir: &StoreDir, out: &mut [u8]) -> usize {
    store_names::encode(partition_id, Record::Reserve, root, dir, out)
}
