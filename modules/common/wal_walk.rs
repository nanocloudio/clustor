//! WAL replay's verdict on segment bytes, free of I/O. Durability's replay
//! (`modules/app/durability/wal.rs::step_replay`) and `clustor_cli
//! wal-scan` both decide through these functions, so a scan's verdict on
//! a segment image is replay's: the same durable prefix, the same stop,
//! and the same answer to whether later segments may be trusted.
//!
//! Replay reads a segment a frame at a time across steps and asks
//! [`segment_ends`], [`classify_header`] and [`classify_entry`] at each
//! frame. [`walk`] puts the same calls in a loop over an in-memory image,
//! for the CLI, the parity test and the fuzz target.
//!
//! The verdicts:
//! - Fewer than a header's bytes left at a frame boundary: the segment
//!   ends cleanly.
//! - A zero length is the live-tail terminator, and fixed segments end
//!   every rotated segment with one: a clean stop.
//! - Any other length that is over the cap or runs past the readable bytes
//!   is a torn header: a tainted stop.
//! - A payload whose CRC32C does not match is a tainted stop.
//! - An entry whose index jumps past the next one expected is a gap: the
//!   records between are gone. This is a tainted stop, unless the snapshot
//!   holds them all: a replica given one past its log's end writes on from
//!   there.
//! - An entry too short to carry its term and index prologue is passed
//!   over: it is not replayed, but it does not stop the walk.
//!
//! A tainted stop means no later segment is acknowledged over the hole
//! (`REPLAY_FLAG_SKIPPED`). A clean stop moves on to the next segment.

use super::collections::Crc32c;
use super::wal_frame::{len_invalid, parse_header, ENTRY_PROLOGUE, FRAME_HDR};

/// First four bytes of a sealed WAL frame: discriminator `0xA5`, then
/// three reserved zero bytes (`sealed_record::WAL_DISCRIMINATOR`). An
/// unsealed reader takes them as a length of 165. A frame that starts with
/// this and fails the unsealed CRC is reported as sealed, because it cannot
/// be judged without the vault.
pub const SEALED_PREFIX: [u8; 4] = [0xA5, 0, 0, 0];

/// Consecutive missing segment numbers replay tolerates before it
/// declares the log done. Replay finds segments by probing names (the FS
/// contract has no listing), and compaction deletes leading segments, so
/// one miss is not the end; sixteen cover ordinary post-compaction
/// layouts without making an empty store slow to open.
pub const REPLAY_GAP_TOLERANCE: u8 = 16;

/// The segment-floor sidecar (`store_names::Record::Floor`):
/// `[floor:u32 LE][replay_start:u32 LE]`, either half absent on a short
/// file. `floor` is the oldest segment compaction kept; `replay_start` is
/// the segment a durable snapshot lets replay begin at.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Floor {
    pub floor: Option<u32>,
    pub replay_start: Option<u32>,
}

/// Decode the floor sidecar's bytes (`n` of them read).
pub fn decode_floor(bytes: &[u8]) -> Floor {
    let at = |o: usize| {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    Floor {
        floor: at(0),
        replay_start: at(4),
    }
}

/// The first segment number replay probes: 1, raised to the floor and to
/// the snapshot's replay start when the sidecar names them.
pub fn first_segment(f: Floor) -> u32 {
    1u32.max(f.floor.unwrap_or(0))
        .max(f.replay_start.unwrap_or(0))
}

/// What the frame header at a position says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Header {
    /// A frame of `len` payload bytes, CRC32C `crc`, that fits.
    Frame { len: u32, crc: u32 },
    /// The zero-length terminator: the segment's live data ends here.
    CleanEnd,
    /// An impossible length: the walk stops here, tainted.
    Torn,
}

/// What a frame's payload says, given the highest index replayed before it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    /// A valid entry.
    Entry { term: u64, index: u64 },
    /// The payload does not match its stored CRC.
    CrcFail,
    /// The index skips entries no snapshot holds (see [`is_gap`]).
    Gap { term: u64, index: u64 },
    /// CRC-valid, but too short for the term/index prologue.
    Undecodable,
}

/// Why a walk stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stop {
    /// End of data, a partial header, or the zero-length terminator.
    Clean,
    /// A nonzero length over the cap or past the readable bytes.
    TornHeader,
    /// A payload CRC mismatch.
    CrcFail,
    /// An index past the next one expected.
    Gap,
    /// A sealed frame, which cannot be verified offline.
    Sealed,
}

impl Stop {
    /// Whether later segments are untrusted after this stop.
    pub const fn tainted(self) -> bool {
        !matches!(self, Stop::Clean)
    }

    /// The operator-facing reason.
    pub const fn reason(self) -> &'static [u8] {
        match self {
            Stop::Clean => b"clean",
            Stop::TornHeader => b"torn header",
            Stop::CrcFail => b"corrupt payload",
            Stop::Gap => b"index gap",
            Stop::Sealed => b"sealed frame, not verifiable offline",
        }
    }
}

/// True when `remaining` bytes, from a frame boundary to the end of the
/// readable data, cannot hold a header: the segment ends cleanly.
#[inline]
pub const fn segment_ends(remaining: u64) -> bool {
    remaining < FRAME_HDR as u64
}

/// Judge the header at a frame boundary with `remaining` readable bytes
/// from that boundary (header included).
#[inline]
pub fn classify_header(hdr: &[u8; FRAME_HDR], remaining: u64) -> Header {
    let (len, crc) = parse_header(hdr);
    if !len_invalid(len, remaining.saturating_sub(FRAME_HDR as u64)) {
        Header::Frame { len, crc }
    } else if len == 0 {
        Header::CleanEnd
    } else {
        Header::Torn
    }
}

/// Judge a frame's payload against its stored CRC, `prev_index`, the
/// highest index replayed so far (0 before the first entry), and
/// `covered`, the index of the snapshot the log is read beside (0 for
/// none).
#[inline]
pub fn classify_entry(payload: &[u8], stored_crc: u32, prev_index: u64, covered: u64) -> Entry {
    let mut c = Crc32c::new();
    c.update(payload);
    if c.finalize() != stored_crc {
        return Entry::CrcFail;
    }
    if payload.len() < ENTRY_PROLOGUE {
        return Entry::Undecodable;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&payload[0..8]);
    let term = u64::from_le_bytes(t);
    t.copy_from_slice(&payload[8..16]);
    let index = u64::from_le_bytes(t);
    if is_gap(prev_index, index, covered) {
        Entry::Gap { term, index }
    } else {
        Entry::Entry { term, index }
    }
}

/// True when `index`, following the highest index replayed so far
/// (`prev_index`, 0 before the first entry), skips entries that are in no
/// snapshot. A replica given a snapshot past its log's end goes on
/// writing from there, so the entries up to `covered` may be missing from
/// the log without anything being lost. Sealed replay, which judges its
/// frames' integrity by tag rather than CRC, applies the same rule.
#[inline]
pub const fn is_gap(prev_index: u64, index: u64, covered: u64) -> bool {
    skips(prev_index, index) && index > covered.saturating_add(1)
}

/// True when entries are missing between `prev_index` and `index`, held by
/// a snapshot or not. Past such a hole the log is read as one that starts
/// at `index`.
#[inline]
pub const fn skips(prev_index: u64, index: u64) -> bool {
    prev_index != 0 && index > prev_index.saturating_add(1)
}

/// The highest index after replaying `index` over `prev_index`. Replay
/// keeps the larger, so an entry at or below it (a rewritten suffix after
/// a truncation) does not move it back.
#[inline]
pub const fn advance(prev_index: u64, index: u64) -> u64 {
    if index > prev_index {
        index
    } else {
        prev_index
    }
}

/// A finished walk over one segment image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Walk {
    pub stop: Stop,
    /// Offset of the frame that stopped the walk, or of the end of the
    /// last whole frame when the data ran out.
    pub at: usize,
    /// Frames accepted, undecodable ones included: the bytes before `at`.
    pub frames: u64,
    /// The highest index replayed (`prev_index` when none was).
    pub high_index: u64,
}

/// Walk a whole segment image as replay walks it, starting after
/// `prev_index`, beside a snapshot through `covered`.
/// `visit(offset, entry, payload)` is called for each frame accepted, with
/// `None` for an undecodable one.
pub fn walk(
    seg: &[u8],
    prev_index: u64,
    covered: u64,
    mut visit: impl FnMut(usize, Option<(u64, u64)>, &[u8]),
) -> Walk {
    let mut at = 0usize;
    let mut frames = 0u64;
    let mut high = prev_index;
    let stop = loop {
        let remaining = (seg.len() - at) as u64;
        if segment_ends(remaining) {
            break Stop::Clean;
        }
        let mut hdr = [0u8; FRAME_HDR];
        hdr.copy_from_slice(&seg[at..at + FRAME_HDR]);
        let (len, crc) = match classify_header(&hdr, remaining) {
            Header::Frame { len, crc } => (len as usize, crc),
            Header::CleanEnd => break Stop::Clean,
            Header::Torn => break Stop::TornHeader,
        };
        let payload = &seg[at + FRAME_HDR..at + FRAME_HDR + len];
        match classify_entry(payload, crc, high, covered) {
            Entry::Entry { term, index } => {
                visit(at, Some((term, index)), payload);
                high = advance(high, index);
            }
            Entry::Undecodable => visit(at, None, payload),
            Entry::Gap { .. } => break Stop::Gap,
            Entry::CrcFail if hdr[..4] == SEALED_PREFIX => break Stop::Sealed,
            Entry::CrcFail => break Stop::CrcFail,
        }
        at += FRAME_HDR + len;
        frames += 1;
    };
    Walk {
        stop,
        at,
        frames,
        high_index: high,
    }
}
