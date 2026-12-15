//! Raft's metadata slot record, free of I/O (WP-D2): the slot
//! encoding, the four-way classification of a slot's bytes (A5) and the
//! boot decision over both slots. `consensus` (`raft.rs`) persists and
//! loads through these functions and `clustor_cli meta dump` reports
//! through them, so the CLI's verdict on a store is the one a booting
//! node would reach.

use super::collections::Crc32c;
use super::types::{Index, Term};
use super::wire;

/// Number of metadata slots. Each slot is a SEPARATE FILE so that the
/// two records never share a read-modify-write unit: a persist rewrites
/// one file's data cluster, and a torn or lost sector there damages
/// that slot alone. Two records packed into one file share that unit
/// and fail together — one failure unit wearing two names, not
/// redundancy.
///
/// The records are only half of it: the namespace that finds them has
/// its own failure unit. On FAT32 a directory entry is 32 bytes inside
/// a 512-byte directory sector, and two entries in one directory
/// routinely share one — so minting the second name mutates a sector
/// the first name already occupies.
///
/// `materialize_meta_slots` therefore creates BOTH files, sizes both,
/// and fences both names before any non-neutral generation is adopted.
/// That is what makes the pair independent from the first adopted
/// generation onward: every later persist seeks to 0 and overwrites
/// fixed-size data in a file that already has its size and its cluster
/// chain, so no publication ever touches the directory again. Doing it
/// lazily instead would put the second name's creation AFTER the first
/// generation was adopted and durable, which is precisely when there is
/// something to lose.
pub const META_SLOTS: usize = 2;

/// Slot record magic and format id.
pub const META_MAGIC: u32 = 0x4D54_4652;
pub const META_FORMAT_ID: u16 = 1;

/// Slot record size.
///
/// Layout (80 bytes):
///   `[magic:u32][format:u16][pad:u16][generation:u64][term:u64]
///    [voted_for:i8][pad:3][durable_index:u64][durable_term:u64]
///    [membership:24][cluster_epoch:u32][reserved:4][crc32c:u32]`
///
/// The CRC covers bytes `0..76`. The pads (`6..8`, `25..28`) and the
/// reserved bytes (`72..76`) are zero in every record this build writes; a
/// record that carries anything there was written by another build.
pub const META_SLOT_SIZE: usize = 80;
pub const META_CRC_OFF: usize = 76;
const MEMBERSHIP_OFF: usize = 44;
const EPOCH_OFF: usize = MEMBERSHIP_OFF + wire::MEMBERSHIP_LEN;

/// What one metadata slot holds, decided from its bytes alone. The checks
/// run magic → CRC → format id and pad, so an intact record from another
/// build (`Unknown`) is told apart from a torn or foreign file
/// (`Damaged`).
#[derive(Clone, Copy)]
pub enum SlotState {
    /// `FS_OPEN` answered NOT_FOUND.
    Absent,
    /// Magic, CRC, format id and pad all check out.
    Valid(MetaRecord),
    /// Magic and CRC check out, but the format id is not this build's or
    /// the pad is not zero: an intact record another build wrote.
    Unknown,
    /// Present but short, with the wrong magic, or failing its CRC.
    Damaged,
}

/// How the boot load resolves from the two slots.
pub enum MetaDecision {
    /// Adopt this slot's record: the highest valid generation.
    Adopt(u8, MetaRecord),
    /// Nothing to adopt and nothing refused: fresh, unless a legacy flat
    /// record is present (the caller checks).
    Fresh,
    /// Refuse to boot (`META_REFUSED_*`).
    Refuse(u8),
}

/// Why raft refused to boot on its metadata (`meta_refused`); 0 = it did
/// not. Recovery is replace-node: no local action can recover the term
/// and vote the record held.
pub const META_REFUSED_NONE: u8 = 0;
/// Slot 0 holds an intact record of another format (slot 1: `+1`).
pub const META_REFUSED_UNKNOWN_SLOT0: u8 = 1;
pub const META_REFUSED_UNKNOWN_SLOT1: u8 = 2;
/// Both slots are damaged. The two-slot scheme writes one at a time, so
/// this is media damage, not a crash.
pub const META_REFUSED_DAMAGED: u8 = 3;
/// No slot, but a legacy flat record (`RAFT<pppp>.MET` / `<dir>/meta`):
/// a store this build has no decode path for.
pub const META_REFUSED_FLAT: u8 = 4;

/// Metadata record contents, independent of the on-disk encoding.
#[derive(Clone, Copy)]
pub struct MetaRecord {
    pub generation: u64,
    pub term: Term,
    pub voted_for: i8,
    pub durable_index: Index,
    pub durable_term: Term,
    /// The configuration, and the config entry it came from: replay passes
    /// over every config entry up to that one.
    pub membership: wire::Membership,
    /// The cluster epoch this replica speaks in: the configuration's, or a
    /// later one it joined empty and has not replayed up to yet.
    pub cluster_epoch: u32,
}

/// The record a forced reconfiguration leaves (`clustor force-group`) on
/// the replica `self_id`, whose log ends at `last`, `(index, term)`: it
/// alone votes, in a new cluster epoch, at a term above every one it knows
/// of. The configuration is dated to the log's last entry, so replay takes
/// none of the config entries before it; its term of 0 says no entry
/// records it yet (`wire::Membership::forced`).
///
/// `last` is `None` where the log cannot be read offline, as a sealed one
/// cannot. The date is then left for replay to fill in
/// (`wire::CONFIG_AT_LOG_END`), and the durable mark stays, so a log that
/// falls short of it is still found out.
pub fn forced_record(rec: &MetaRecord, self_id: u8, last: Option<(Index, Term)>) -> MetaRecord {
    let epoch = rec.cluster_epoch.max(rec.membership.epoch).wrapping_add(1);
    let (durable_index, durable_term) = last.unwrap_or((rec.durable_index, rec.durable_term));
    MetaRecord {
        generation: rec.generation.wrapping_add(1),
        term: rec.term.max(durable_term).wrapping_add(1),
        voted_for: -1,
        durable_index,
        durable_term,
        membership: wire::Membership {
            current: 1 << self_id,
            joint: 0,
            learners: 0,
            frozen: rec.membership.frozen,
            epoch,
            config_index: last.map_or(wire::CONFIG_AT_LOG_END, |(index, _)| index),
            config_term: 0,
        },
        cluster_epoch: epoch,
    }
}

/// Encode a slot record into `buf` and seal it with its CRC.
pub fn encode_meta_slot(buf: &mut [u8; META_SLOT_SIZE], rec: &MetaRecord) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    buf[0..4].copy_from_slice(&META_MAGIC.to_le_bytes());
    buf[4..6].copy_from_slice(&META_FORMAT_ID.to_le_bytes());
    buf[8..16].copy_from_slice(&rec.generation.to_le_bytes());
    buf[16..24].copy_from_slice(&rec.term.to_le_bytes());
    buf[24] = rec.voted_for as u8;
    buf[28..36].copy_from_slice(&rec.durable_index.to_le_bytes());
    buf[36..44].copy_from_slice(&rec.durable_term.to_le_bytes());
    buf[MEMBERSHIP_OFF..EPOCH_OFF].copy_from_slice(&rec.membership.encode());
    buf[EPOCH_OFF..EPOCH_OFF + 4].copy_from_slice(&rec.cluster_epoch.to_le_bytes());
    let mut crc = Crc32c::new();
    crc.update(&buf[..META_CRC_OFF]);
    let sum = crc.finalize();
    buf[META_CRC_OFF..META_SLOT_SIZE].copy_from_slice(&sum.to_le_bytes());
}

/// Classify a slot's `len` bytes (see [`SlotState`]).
pub fn classify_meta_slot(buf: &[u8], len: usize) -> SlotState {
    if len < META_SLOT_SIZE || buf.len() < META_SLOT_SIZE {
        return SlotState::Damaged;
    }
    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != META_MAGIC {
        return SlotState::Damaged;
    }
    let mut crc = Crc32c::new();
    crc.update(&buf[..META_CRC_OFF]);
    let want = u32::from_le_bytes([
        buf[META_CRC_OFF],
        buf[META_CRC_OFF + 1],
        buf[META_CRC_OFF + 2],
        buf[META_CRC_OFF + 3],
    ]);
    if crc.finalize() != want {
        return SlotState::Damaged;
    }
    let pad_zero = buf[6..8]
        .iter()
        .chain(&buf[25..28])
        .chain(&buf[EPOCH_OFF + 4..META_CRC_OFF])
        .all(|&b| b == 0);
    let membership = wire::Membership::decode(&buf[MEMBERSHIP_OFF..EPOCH_OFF]);
    let (true, Some(membership)) = (
        pad_zero && u16::from_le_bytes([buf[4], buf[5]]) == META_FORMAT_ID,
        membership,
    ) else {
        return SlotState::Unknown;
    };
    SlotState::Valid(MetaRecord {
        generation: u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        term: u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
        voted_for: buf[24] as i8,
        durable_index: u64::from_le_bytes([
            buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
        ]),
        durable_term: u64::from_le_bytes([
            buf[36], buf[37], buf[38], buf[39], buf[40], buf[41], buf[42], buf[43],
        ]),
        membership,
        cluster_epoch: u32::from_le_bytes([
            buf[EPOCH_OFF],
            buf[EPOCH_OFF + 1],
            buf[EPOCH_OFF + 2],
            buf[EPOCH_OFF + 3],
        ]),
    })
}

/// Decide the boot load from both slots:
/// - any `Unknown` refuses: the store was written by another build;
/// - otherwise the highest valid generation is adopted;
/// - two `Damaged` slots refuse: one slot is written at a time, so both
///   bad is media damage, not a crash;
/// - anything else (both absent, or one torn and one absent — a torn
///   FIRST write, before which no vote was announced) is fresh.
pub fn decide_meta(slots: &[SlotState; META_SLOTS]) -> MetaDecision {
    if matches!(slots[0], SlotState::Unknown) {
        return MetaDecision::Refuse(META_REFUSED_UNKNOWN_SLOT0);
    }
    if matches!(slots[1], SlotState::Unknown) {
        return MetaDecision::Refuse(META_REFUSED_UNKNOWN_SLOT1);
    }
    let mut best: Option<(u8, MetaRecord)> = None;
    for (i, st) in slots.iter().enumerate() {
        if let SlotState::Valid(rec) = st {
            let newer = match best {
                Some((_, b)) => rec.generation > b.generation,
                None => true,
            };
            if newer {
                best = Some((i as u8, *rec));
            }
        }
    }
    if let Some((slot, rec)) = best {
        return MetaDecision::Adopt(slot, rec);
    }
    if slots.iter().all(|st| matches!(st, SlotState::Damaged)) {
        return MetaDecision::Refuse(META_REFUSED_DAMAGED);
    }
    MetaDecision::Fresh
}
