//! Where each retained entry is, and in which term: the location ring, the
//! term boundaries and the segment starts.

use super::*;

/// Slot for `index` in the retained-body ring (`memory_entries`).
///
/// On a volatile build this is the usual power-of-two mask over
/// `VOLATILE_RETENTION_SLOTS`. On a disk build the ring is one
/// slot and the mask is 0, so every index aliases to it — sound because
/// nothing populates that slot on a disk build (`no_fs`, the only write
/// path's gate, is never set), leaving the alias to name a permanently
/// empty entry that no lookup can match.
#[inline]
pub(super) fn memory_slot(index: u64) -> usize {
    (index & MEMORY_RING_MASK) as usize
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// An entry the log has taken at `index`, its `[term][index][body]` at
/// `msg_buf[from..from + len]`: a config entry, or a
/// freeze, moves the configuration.
pub(super) fn note_config(s: &mut Wal, index: u64, from: usize, len: usize) {
    let Some(src) = s.msg_buf.get(from + 16..from + len) else {
        return;
    };
    if !wire::RecordKind::ConfigChange.begins(src) && wire::decode_freeze(src).is_none() {
        return;
    }
    const BODY_MAX: usize =
        wire::CONFIG_CHANGE_HDR + wire::MEMBERSHIP_IDS as usize + wire::CONFIG_FORCE_EPOCH_LEN;
    let mut body = [0u8; BODY_MAX];
    let n = src.len().min(body.len());
    body[..n].copy_from_slice(&src[..n]);
    let Some((term, _)) = wire::decode_term_index(&s.msg_buf[from..]) else {
        return;
    };
    s.cfg.note(index, term, &body[..n]);
    s.cfg_dirty = true;
}

/// A snapshot through `index` is in force (0: none, the group's initial
/// configuration): the configuration is `m` as of it, and the log need not
/// hold what it holds.
pub fn set_membership(s: &mut Wal, index: u64, m: wire::Membership) {
    s.cfg.set(index, m);
    s.cfg_dirty = true;
    s.snap_index = s.snap_index.max(index);
}

/// Replay is about to take `index`. Across a hole a snapshot accounts for,
/// the log starts here, as it would had the entries before been compacted.
pub(super) fn note_replayed(s: &mut Wal, index: u64) {
    if wal_walk::skips(s.current_index, index) {
        s.replay_hole = true;
        s.replay_first_index = index;
        start_after(s, 0, index.saturating_sub(1));
        s.term_bounds_len = 0;
    } else if s.replay_first_index == 0 {
        s.replay_first_index = index;
    }
}

/// The log starts after `base`: nothing stored from before is served, from
/// the ring or by the segment walk.
pub(super) fn start_after(s: &mut Wal, base_term: Term, base: Index) {
    s.base_index = base;
    s.base_term = base_term;
    let first = base.saturating_add(1);
    s.entry_ring_min_index = s.entry_ring_min_index.max(first);
    s.compact_floor = s.compact_floor.max(first);
}

/// The oldest entry the log holds, when a snapshot holds everything before
/// it; else 0. Segments below the replay start still serve the entries
/// from 1, unless a hole cuts them off or the first has been deleted.
pub(super) fn first_held(s: &Wal) -> u64 {
    let older = s.floor_persisted == 1 && s.replay_first_found > 1;
    if (s.replay_hole || !older) && s.replay_first_index <= s.snap_index.saturating_add(1) {
        s.replay_first_index
    } else {
        0
    }
}

pub(super) unsafe fn record_entry_loc(
    s: &mut Wal,
    index: u64,
    term: u64,
    seg_seq: u32,
    payload_offset: u32,
    payload_len: u32,
) {
    if index == 0 {
        return;
    }
    note_term_boundary(s, index, term);
    note_segment_start(s, seg_seq, index);
    let slot = (index & ENTRY_LOC_RING_MASK) as usize;
    s.entry_ring[slot] = EntryLoc {
        index,
        term,
        seg_seq,
        payload_offset,
        payload_len,
    };
    if index > s.entry_ring_max_index {
        s.entry_ring_max_index = index;
    }
    let floor = if s.entry_ring_max_index > ENTRY_LOC_RING_SIZE as u64 {
        s.entry_ring_max_index - ENTRY_LOC_RING_SIZE as u64 + 1
    } else {
        1
    };
    if floor > s.entry_ring_min_index {
        s.entry_ring_min_index = floor;
    }
}

/// The term of the entry at `index`, while the location ring still
/// covers it. The composite resolves a lagging follower's install
/// against this: a manifest shipped at the leader's commit index must
/// carry that entry's term, or the follower's log matching fails at the
/// very next append.
pub fn term_at(s: &Wal, index: u64) -> Option<u64> {
    if index == 0 || index > s.current_index {
        return None;
    }
    if index >= s.entry_ring_min_index && index <= s.entry_ring_max_index {
        let loc = s.entry_ring[(index & ENTRY_LOC_RING_MASK) as usize];
        if loc.index == index {
            return Some(loc.term);
        }
    }
    // Older than the ring: the term of the latest boundary at or below
    // it, if the table reaches back that far.
    let n = s.term_bounds_len as usize;
    let mut i = n;
    while i > 0 {
        i -= 1;
        let b = s.term_bounds[i];
        if b.index <= index {
            return Some(b.term);
        }
    }
    None
}

/// Record `index` as a term boundary when its term differs from the
/// log's last. Entries arrive in index order on both append and replay,
/// so the table stays ascending; a full table lets the oldest go.
pub(super) fn note_term_boundary(s: &mut Wal, index: u64, term: u64) {
    let n = s.term_bounds_len as usize;
    if n > 0 && s.term_bounds[n - 1].term == term {
        return;
    }
    if n == TERM_BOUNDARIES {
        s.term_bounds.copy_within(1.., 0);
        s.term_bounds[TERM_BOUNDARIES - 1] = TermBoundary { index, term };
        return;
    }
    s.term_bounds[n] = TermBoundary { index, term };
    s.term_bounds_len = (n + 1) as u8;
}

/// Forget boundaries above `keep_through`: a discarded suffix takes its
/// terms with it, and whatever is appended there next records its own.
pub(super) fn trim_term_boundaries(s: &mut Wal, keep_through: u64) {
    let mut n = s.term_bounds_len as usize;
    while n > 0 && s.term_bounds[n - 1].index > keep_through {
        n -= 1;
    }
    s.term_bounds_len = n as u8;
}

/// Record `index` as the first entry of segment `seq` when the segment
/// differs from the last recorded. Entries arrive in index order, and
/// segment sequences rise with them, so the table stays ascending on
/// both; a full table lets the oldest go. The in-memory posture has no
/// segment files and records nothing.
pub(super) fn note_segment_start(s: &mut Wal, seq: u32, index: u64) {
    if seq == 0 {
        return;
    }
    let n = s.seg_starts_len as usize;
    if n > 0 && s.seg_starts[n - 1].seq == seq {
        return;
    }
    if n == SEGMENT_STARTS {
        s.seg_starts.copy_within(1.., 0);
        s.seg_starts[SEGMENT_STARTS - 1] = SegmentStart {
            first_index: index,
            seq,
        };
        return;
    }
    s.seg_starts[n] = SegmentStart {
        first_index: index,
        seq,
    };
    s.seg_starts_len = (n + 1) as u8;
}

/// Forget the starts of segments a suffix discard retires: every
/// segment whose first entry is above `keep_through`.
pub(super) fn trim_segment_starts(s: &mut Wal, keep_through: u64) {
    let mut n = s.seg_starts_len as usize;
    while n > 0 && s.seg_starts[n - 1].first_index > keep_through {
        n -= 1;
    }
    s.seg_starts_len = n as u8;
}

/// The segment a forward walk for `index` starts in: the newest
/// segment that began at or below it, never below the retained floor.
/// An index older than every recorded start walks from the floor.
pub(super) fn segment_for(s: &Wal, index: u64) -> u32 {
    let mut i = s.seg_starts_len as usize;
    while i > 0 {
        i -= 1;
        let start = s.seg_starts[i];
        if start.first_index <= index {
            return start.seq.max(s.oldest_segment_seq);
        }
    }
    s.oldest_segment_seq
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Wal` (or shared
/// `&Wal` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn lookup_entry_loc(s: &Wal, index: u64) -> Option<EntryLoc> {
    if index == 0 || index > s.entry_ring_max_index {
        return None;
    }
    if index < s.entry_ring_min_index {
        return None;
    }
    let slot = (index & ENTRY_LOC_RING_MASK) as usize;
    let loc = s.entry_ring[slot];
    if loc.index != index {
        return None;
    }
    Some(loc)
}
