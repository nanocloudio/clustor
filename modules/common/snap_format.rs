//! The snapshot store's records, free of I/O (WP-D3): the pointer slot
//! (`SPTR`) encoding and its four-way classification, and the durable
//! snapshot file's header and trailer. `durability` (`snapshot.rs`) writes
//! and boots through these and `clustor_cli snapshot inspect | verify`
//! reports through them, so the CLI's verdict on a store is the one a
//! booting replica would reach.

use super::collections::Crc32c;
use super::types::{Index, Term};
use super::wire;

/// Number of snapshot-pointer slots. Each slot is a SEPARATE FILE, so
/// the two records never share a read-modify-write unit: a publish
/// rewrites one file's data cluster and a torn sector there damages
/// that slot alone. Two records inside one file would share the unit
/// and tear together.
///
/// That covers the records, not the namespace. On FAT32 both directory
/// entries may sit in one directory sector, so creating the second slot
/// mutates a sector the first entry already occupies.
/// `materialize_snap_ptr_slots` therefore creates and sizes BOTH files
/// and fences BOTH names before any non-neutral generation is adopted,
/// so that mutation happens while there is nothing to lose. Afterwards
/// a publish rewrites the same 32 bytes in place, leaving the size and
/// cluster chain unchanged and the directory sector untouched.
pub const SNAP_PTR_SLOTS: usize = 2;

/// What one pointer slot holds, decided from its bytes alone, checked
/// magic → CRC → format id and pad (as raft's metadata slots).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PtrSlot {
    Absent,
    Valid(u64, Index),
    /// Intact, but another build's format id or non-zero pad/reserved.
    Unknown,
    /// Short, wrong magic, or failing its CRC.
    Damaged,
}

/// Why boot refused to restore from this replica's snapshot pointer
/// (`ptr_refused`); 0 = it did not. Boot then holds, as for a seal fault:
/// booting from the WAL alone would silently drop the snapshot's prefix.
pub const PTR_REFUSED_NONE: u8 = 0;
/// A pointer slot holds an intact record another build wrote.
pub const PTR_REFUSED_UNKNOWN: u8 = 1;
/// Both pointer slots are damaged (one is written at a time).
pub const PTR_REFUSED_DAMAGED: u8 = 2;

/// Pointer slot magic and format id.
pub const MAGIC_SNAP_PTR: u32 = 0x5254_5053; // "SPTR" little-endian as bytes
pub const SNAP_PTR_FORMAT_ID: u16 = 1;

/// Pointer slot size.
///
/// Layout (32 bytes):
///   `[magic:u32][format:u16][pad:u16][generation:u64][index:u64]
///    [reserved:4][crc32c:u32]`
///
/// The CRC covers bytes `0..28`. `pad` and `reserved` are written zero
/// and covered by the CRC, so a decoder finding them non-zero under a
/// known `format` id refuses the record (`PtrSlot::Unknown`).
pub const SNAP_PTR_SIZE: usize = 32;
pub const SNAP_PTR_CRC_OFF: usize = 28;

pub const MAGIC_SNAP: u32 = 0x534E_4150; // "SNAP" little-endian as bytes

/// Durable snapshot file layout (crash-atomic without an FS rename, which the
/// FS contract does not expose):
///   `[MAGIC_SNAP:u32][partition:u16][format:u16][term:u64][last_idx:u64]`
///   `[last_term:u64][dek_epoch:u32][body_len:u32]`
///   `[membership:24]` (`wire::Membership`) = `SNAP_HDR_LEN` bytes,
///   then `body[body_len]`, then `[body_crc32c:u32][END_MAGIC:u32]`.
/// Written sequentially in one pass with a SINGLE trailing fsync, so a torn
/// or interrupted write never leaves a readable trailer — `load_snapshot`
/// rejects any file whose `END_MAGIC` or CRC doesn't check out and the node
/// falls back to its log. Snapshot filenames are index-keyed and indices are
/// monotonic, so a fresh install never overwrites a shorter valid file.
pub const SNAP_HDR_LEN: usize = SNAP_MEMBERSHIP_OFF + wire::MEMBERSHIP_LEN;
pub const SNAP_MEMBERSHIP_OFF: usize = 40;
/// The snapshot file's format id.
pub const SNAP_FORMAT_ID: u16 = 1;
pub const SNAP_TRAILER_LEN: usize = 8;
pub const END_MAGIC_SNAP: u32 = 0x534E_4445; // "ENDS"

/// Encode a pointer slot record and seal it with its CRC.
pub fn encode_snap_ptr(buf: &mut [u8; SNAP_PTR_SIZE], generation: u64, index: Index) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    buf[0..4].copy_from_slice(&MAGIC_SNAP_PTR.to_le_bytes());
    buf[4..6].copy_from_slice(&SNAP_PTR_FORMAT_ID.to_le_bytes());
    buf[8..16].copy_from_slice(&generation.to_le_bytes());
    buf[16..24].copy_from_slice(&index.to_le_bytes());
    let mut c = Crc32c::new();
    c.update(&buf[..SNAP_PTR_CRC_OFF]);
    buf[SNAP_PTR_CRC_OFF..SNAP_PTR_SIZE].copy_from_slice(&c.finalize().to_le_bytes());
}

/// Classify a pointer slot's `len` bytes (see [`PtrSlot`]).
pub fn classify_snap_ptr(buf: &[u8], len: usize) -> PtrSlot {
    if len < SNAP_PTR_SIZE || buf.len() < SNAP_PTR_SIZE {
        return PtrSlot::Damaged;
    }
    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != MAGIC_SNAP_PTR {
        return PtrSlot::Damaged;
    }
    let mut c = Crc32c::new();
    c.update(&buf[..SNAP_PTR_CRC_OFF]);
    let want = u32::from_le_bytes([
        buf[SNAP_PTR_CRC_OFF],
        buf[SNAP_PTR_CRC_OFF + 1],
        buf[SNAP_PTR_CRC_OFF + 2],
        buf[SNAP_PTR_CRC_OFF + 3],
    ]);
    if c.finalize() != want {
        return PtrSlot::Damaged;
    }
    let pad_zero = buf[6..8]
        .iter()
        .chain(&buf[24..SNAP_PTR_CRC_OFF])
        .all(|&b| b == 0);
    if u16::from_le_bytes([buf[4], buf[5]]) != SNAP_PTR_FORMAT_ID || !pad_zero {
        return PtrSlot::Unknown;
    }
    PtrSlot::Valid(
        u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
    )
}

/// A pointer slot's `(generation, index)`, if it is one this build reads.
pub fn decode_snap_ptr(buf: &[u8]) -> Option<(u64, Index)> {
    match classify_snap_ptr(buf, buf.len()) {
        PtrSlot::Valid(g, i) => Some((g, i)),
        _ => None,
    }
}

/// A snapshot file's header, decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileHeader {
    pub partition_id: u16,
    pub term: Term,
    pub last_index: Index,
    pub last_term: Term,
    /// The key epoch the body's chunks were sealed under; 0 unsealed.
    pub dek_epoch: u32,
    pub body_len: u32,
    pub membership: wire::Membership,
}

/// Decode a snapshot file's header, or `None` when its magic, format id or
/// membership is not this build's. Boot also checks the partition against
/// its own.
pub fn decode_file_header(h: &[u8; SNAP_HDR_LEN]) -> Option<FileHeader> {
    let membership = wire::Membership::decode(&h[SNAP_MEMBERSHIP_OFF..])?;
    if u32::from_le_bytes([h[0], h[1], h[2], h[3]]) != MAGIC_SNAP
        || u16::from_le_bytes([h[6], h[7]]) != SNAP_FORMAT_ID
    {
        return None;
    }
    let u64_at = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[o..o + 8]);
        u64::from_le_bytes(b)
    };
    Some(FileHeader {
        partition_id: u16::from_le_bytes([h[4], h[5]]),
        term: u64_at(8),
        last_index: u64_at(16),
        last_term: u64_at(24),
        dek_epoch: u32::from_le_bytes([h[32], h[33], h[34], h[35]]),
        body_len: u32::from_le_bytes([h[36], h[37], h[38], h[39]]),
        membership,
    })
}

/// Whether a snapshot file's trailer closes it: `END_MAGIC_SNAP` present
/// and the stored CRC32C equal to `crc`, the CRC of the header and body.
pub fn trailer_closes(t: &[u8; SNAP_TRAILER_LEN], crc: u32) -> bool {
    u32::from_le_bytes([t[4], t[5], t[6], t[7]]) == END_MAGIC_SNAP
        && u32::from_le_bytes([t[0], t[1], t[2], t[3]]) == crc
}
