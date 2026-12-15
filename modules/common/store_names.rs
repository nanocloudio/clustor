//! Every on-disk name clustor's stores use, in one place (WP-F3a).
//!
//! `durability` keeps a partition's WAL segments, segment floor, disk-full
//! reserve, seal-allocator slots, snapshot files and snapshot pointer under
//! `wal_dir`. `consensus` keeps its raft meta under `meta_dir`. With
//! `root_path = 1` (bare-metal FAT32: no mkdir, 8.3 names only) all of them
//! sit at the FS root instead. [`encode`] writes the name of one [`Record`]
//! for both layouts.
//!
//! | Record | Directory layout | Root layout (8.3) |
//! |---|---|---|
//! | `Segment { seq }` | `<dir>/p<pppp>_<ssssssss>.seg` | `<pp><ssssss>.SEG` |
//! | `Floor` | `<dir>/p<pppp>.floor` | `<pp>FLOOR.WAL` |
//! | `Reserve` | `<dir>/p<pppp>_reserve` | `<pp>RSRV.WAL` |
//! | `Seal { slot }` | `<dir>/p<pppp>_seal<k>` | `<pp>SEAL<k>.WAL` |
//! | `Snapshot { index }` | `<dir>/p<pppp>_<iiiiiiii>.snap` | `<pp><iiiiii>.SNA` |
//! | `SnapPtrSlot { slot }` | `<dir>/p<pppp>_snapptr<k>.bin` | `<pp>SPTR<k>.SNA` |
//! | `Meta` | `<dir>/meta`, or `<dir>/p<pppp>/meta` past partition 0 | `RAFT<PPPP>.MET` |
//! | `MetaSlot { slot }` | `<dir>/meta<k>`, or `<dir>/p<pppp>/meta<k>` | `RAFT<PPPP>.M<k>` |
//! | `WalStoreMarker` | `<dir>/wal.store` | `WAL.STO` |
//! | `MetaStoreMarker` | `<dir>/meta.store` | `META.STO` |
//!
//! The two store markers (`store_marker.rs`) belong to the directory, not
//! a partition, and ignore `partition_id`. They have different names, so
//! `wal_dir` and `meta_dir` may name the same directory.
//!
//! Lowercase hex throughout, except raft's root names, which are
//! uppercase. Root names other than raft's carry the partition as two hex
//! digits (`types::ROOT_LAYOUT_PARTITIONS`; `durability` refuses the rest under
//! `root_path`). Segment and snapshot numbers are the low 32 bits in the
//! directory layout and the low 24 (6 digits) at the root, so two
//! snapshots can share a name: [`snapshot_names_collide`].
//!
//! These names are format: a build that read them differently would find
//! no store and start fresh on a full one. A change here moves the surface
//! digest and is a maintenance-window event.

use super::store_dir::StoreDir;

/// One on-disk record of a partition's store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Record {
    /// A WAL segment.
    Segment { seq: u32 },
    /// The segment floor: the oldest segment replay probes from.
    Floor,
    /// The disk-full recovery reserve.
    Reserve,
    /// Seal-allocator state slot 0 or 1.
    Seal { slot: u8 },
    /// A local snapshot file, named by its last included index.
    Snapshot { index: u64 },
    /// Snapshot pointer slot 0 or 1.
    SnapPtrSlot { slot: u8 },
    /// The flat raft meta record.
    Meta,
    /// Raft meta slot 0 or 1.
    MetaSlot { slot: u8 },
    /// `durability`'s store marker for its whole directory.
    WalStoreMarker,
    /// `consensus`'s store marker for its whole directory.
    MetaStoreMarker,
}

/// The longest name [`encode`] writes after the directory prefix:
/// `p<pppp>_<iiiiiiii>.snap`, 19 bytes.
pub const NAME_MAX: usize = 19;

/// The bits of a segment's or snapshot's number a name carries.
pub const fn number_mask(root: bool) -> u64 {
    if root {
        0xFF_FFFF
    } else {
        0xFFFF_FFFF
    }
}

/// Whether the snapshots at two different indexes have one file name.
/// Writing the second would destroy the first while the pointer still
/// names it.
pub const fn snapshot_names_collide(a: u64, b: u64, root: bool) -> bool {
    a != b && (a & number_mask(root)) == (b & number_mask(root))
}

/// A bounded writer: once a byte does not fit, every later write is
/// dropped and [`Out::len`] reports 0, so a short buffer yields an empty
/// path (which the FS provider refuses) and never a truncated name.
struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
    overflow: bool,
}

impl Out<'_> {
    fn byte(&mut self, b: u8) {
        if self.at < self.buf.len() {
            self.buf[self.at] = b;
            self.at += 1;
        } else {
            self.overflow = true;
        }
    }

    fn bytes(&mut self, bs: &[u8]) {
        for &b in bs {
            self.byte(b);
        }
    }

    /// The low `digits` nibbles of `v`, most significant first.
    fn hex(&mut self, v: u64, digits: u32, upper: bool) {
        for d in (0..digits).rev() {
            let n = ((v >> (d * 4)) & 0xF) as u8;
            self.byte(match n {
                0..=9 => b'0' + n,
                _ if upper => b'A' + n - 10,
                _ => b'a' + n - 10,
            });
        }
    }

    fn len(&self) -> usize {
        if self.overflow {
            0
        } else {
            self.at
        }
    }
}

/// Write the path of `record` for `partition_id` into `out` and return
/// its length, or 0 when `out` cannot hold it. `root` selects the 8.3
/// root layout, which ignores `dir`.
pub fn encode(
    partition_id: u16,
    record: Record,
    root: bool,
    dir: &StoreDir,
    out: &mut [u8],
) -> usize {
    let mut o = Out {
        buf: out,
        at: 0,
        overflow: false,
    };
    let pid = u64::from(partition_id);
    if root {
        match record {
            Record::WalStoreMarker => o.bytes(b"WAL.STO"),
            Record::MetaStoreMarker => o.bytes(b"META.STO"),
            Record::Meta | Record::MetaSlot { .. } => {
                o.bytes(b"RAFT");
                o.hex(pid, 4, true);
                match record {
                    Record::MetaSlot { slot } => {
                        o.bytes(b".M");
                        o.byte(b'0' + (slot & 1));
                    }
                    _ => o.bytes(b".MET"),
                }
            }
            _ => {
                o.hex(pid, 2, false);
                match record {
                    Record::Segment { seq } => {
                        o.hex(u64::from(seq), 6, false);
                        o.bytes(b".SEG");
                    }
                    Record::Floor => o.bytes(b"FLOOR.WAL"),
                    Record::Reserve => o.bytes(b"RSRV.WAL"),
                    Record::Seal { slot } => {
                        o.bytes(b"SEAL");
                        o.byte(b'0' + (slot & 1));
                        o.bytes(b".WAL");
                    }
                    Record::Snapshot { index } => {
                        o.hex(index, 6, false);
                        o.bytes(b".SNA");
                    }
                    Record::SnapPtrSlot { slot } => {
                        o.bytes(b"SPTR");
                        o.byte(b'0' + (slot & 1));
                        o.bytes(b".SNA");
                    }
                    Record::Meta
                    | Record::MetaSlot { .. }
                    | Record::WalStoreMarker
                    | Record::MetaStoreMarker => {}
                }
            }
        }
        return o.len();
    }
    match dir.put_prefix(o.buf) {
        Some(n) => o.at = n,
        None => return 0,
    }
    match record {
        Record::WalStoreMarker => o.bytes(b"wal.store"),
        Record::MetaStoreMarker => o.bytes(b"meta.store"),
        Record::Meta | Record::MetaSlot { .. } => {
            if partition_id != 0 {
                o.byte(b'p');
                o.hex(pid, 4, false);
                o.byte(b'/');
            }
            o.bytes(b"meta");
            if let Record::MetaSlot { slot } = record {
                o.byte(b'0' + (slot & 1));
            }
        }
        _ => {
            o.byte(b'p');
            o.hex(pid, 4, false);
            match record {
                Record::Segment { seq } => {
                    o.byte(b'_');
                    o.hex(u64::from(seq), 8, false);
                    o.bytes(b".seg");
                }
                Record::Floor => o.bytes(b".floor"),
                Record::Reserve => o.bytes(b"_reserve"),
                Record::Seal { slot } => {
                    o.bytes(b"_seal");
                    o.byte(b'0' + (slot & 1));
                }
                Record::Snapshot { index } => {
                    o.byte(b'_');
                    o.hex(index, 8, false);
                    o.bytes(b".snap");
                }
                Record::SnapPtrSlot { slot } => {
                    o.bytes(b"_snapptr");
                    o.byte(b'0' + (slot & 1));
                    o.bytes(b".bin");
                }
                Record::Meta
                | Record::MetaSlot { .. }
                | Record::WalStoreMarker
                | Record::MetaStoreMarker => {}
            }
        }
    }
    o.len()
}
