//! Message-id bands and log-entry tags (WP-B4): who may use which id on a
//! channel shared with clustor, and which prefixes mark which entry bodies.
//!
//! **Message ids are channel-local.** A message type byte means something
//! only on the channel it travels, so two projects may use the same id on
//! their own channels without harm, and the siblings do: lattice and quantum
//! both fill 0xC0–0xE9 on their internal channels. A collision needs a
//! shared channel, one a clustor module reads or writes and a consumer
//! also uses. The app's snapshot-control input is the live example:
//! durability sends `0x57`/`0x58`/`0x59`/`0x5D` on it and lattice's split
//! driver sends `0x5A` there too.
//!
//! The rule for those channels:
//!
//! - Clustor never defines a message id inside a consumer band
//!   ([`BANDS`]) or equal to a registered grant ([`GRANTS`]), on any
//!   channel. `tests/registry.rs` reads every clustor `MSG_*` and checks.
//! - A consumer id that travels on a clustor channel takes a value from
//!   its own band. The id it already uses there, lattice's `0x5A`, is
//!   registered as a grant instead of renumbered.
//! - Ids on a consumer's own channels are its own affair.
//!
//! **Entry tags are not channel-local.** Every module reading a log sees
//! every entry in it, and an entry's kind is sniffed from its first bytes
//! (the body format has no kind field, and keeps none). A tag that is a
//! prefix of another is a misread waiting for both to share a log.
//! [`ENTRY_TAGS`] lists every registered tag, and a compile-time check
//! below refuses any prefix pair that [`TOLERATED_OVERLAPS`] does not name
//! with its reason.

use crate::wire;

/// A party that may hold message ids or entry tags.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    Clustor,
    Lattice,
    Quantum,
    Loam,
    Chronicle,
    /// Held back for a consumer that has none yet.
    Unassigned,
}

/// An inclusive range of message ids reserved to one consumer on every
/// channel it shares with clustor.
#[derive(Clone, Copy, Debug)]
pub struct Band {
    pub owner: Owner,
    pub first: u8,
    pub last: u8,
}

/// The consumer bands: 0xA1–0xC1, which clustor leaves free, split by
/// owner.
pub const BANDS: &[Band] = &[
    Band {
        owner: Owner::Lattice,
        first: 0xA1,
        last: 0xA8,
    },
    Band {
        owner: Owner::Quantum,
        first: 0xA9,
        last: 0xB0,
    },
    Band {
        owner: Owner::Loam,
        first: 0xB1,
        last: 0xB8,
    },
    Band {
        owner: Owner::Chronicle,
        first: 0xB9,
        last: 0xBC,
    },
    Band {
        owner: Owner::Unassigned,
        first: 0xBD,
        last: 0xC1,
    },
];

/// A single consumer id registered outside the bands, on the channel it
/// already travels.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    pub owner: Owner,
    pub id: u8,
    /// The clustor port the id shares.
    pub channel: &'static str,
    pub name: &'static str,
}

pub const GRANTS: &[Grant] = &[Grant {
    owner: Owner::Lattice,
    id: 0x5A,
    channel: "durability.app_snapshot_ctl",
    name: "MSG_APP_SNAPSHOT_SPAN_REQUEST",
}];

/// The consumer a band or grant reserves `id` to, if any.
pub const fn reserved_to(id: u8) -> Option<Owner> {
    let mut i = 0;
    while i < BANDS.len() {
        if id >= BANDS[i].first && id <= BANDS[i].last {
            return Some(BANDS[i].owner);
        }
        i += 1;
    }
    let mut i = 0;
    while i < GRANTS.len() {
        if GRANTS[i].id == id {
            return Some(GRANTS[i].owner);
        }
        i += 1;
    }
    None
}

/// A registered log-entry tag: the bytes an entry body starts with.
#[derive(Clone, Copy, Debug)]
pub struct EntryTag {
    pub owner: Owner,
    pub bytes: &'static [u8],
    pub name: &'static str,
}

/// Every registered entry tag. Clustor's are its own constants; a
/// consumer's are mirrored here from its source, named as it names them.
pub const ENTRY_TAGS: &[EntryTag] = &[
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::ADMIN_MAGIC,
        name: "ADMIN_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::CONFIG_CHANGE_MAGIC,
        name: "CONFIG_CHANGE_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::TIMING_MAGIC,
        name: "TIMING_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::TENANT_CMD_MAGIC,
        name: "TENANT_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::SHARD_MAP_CMD_MAGIC,
        name: "SHARD_MAP_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::MIG_CMD_MAGIC,
        name: "MIG_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::EPOCH_CMD_MAGIC,
        name: "EPOCH_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::CK_CMD_MAGIC,
        name: "CK_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::SR_CMD_MAGIC,
        name: "SR_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::TR_CMD_MAGIC,
        name: "TR_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::VB_CMD_MAGIC,
        name: "VB_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::FO_CMD_MAGIC,
        name: "FO_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::RG_CMD_MAGIC,
        name: "RG_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::OP_CMD_MAGIC,
        name: "OP_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::AT_CMD_MAGIC,
        name: "AT_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::RS_CMD_MAGIC,
        name: "RS_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Clustor,
        bytes: &wire::IDEMPOTENCY_CMD_MAGIC,
        name: "IDEMPOTENCY_CMD_MAGIC",
    },
    EntryTag {
        owner: Owner::Lattice,
        bytes: &[0x4C],
        name: "LATTICE_ENTRY_TAG",
    },
    EntryTag {
        owner: Owner::Lattice,
        bytes: &[0x52],
        name: "LATTICE_RECORD_TAG",
    },
    EntryTag {
        owner: Owner::Quantum,
        bytes: b"QASW",
        name: "QA_SWAP_RECORD_MAGIC",
    },
];

/// A prefix pair that is known and tolerated, with the condition that
/// keeps it safe.
#[derive(Clone, Copy, Debug)]
pub struct TagOverlap {
    pub short: &'static [u8],
    pub long: &'static [u8],
    pub why: &'static str,
}

/// lattice's record tag is one byte, `'R'`, which begins three clustor
/// records. A lattice apply bridge reading a log that also carries them
/// would take each for a lattice record of type `'E'`, `'G'` or `'S'`.
/// None of clustor's producers of those records (control_plane's
/// `migration_record`, session_directory's proposals) writes into a
/// lattice graph's log today; wiring one in needs lattice's tag changed
/// first.
pub const TOLERATED_OVERLAPS: &[TagOverlap] = &[
    TagOverlap {
        short: &[0x52],
        long: &wire::EPOCH_CMD_MAGIC,
        why: "no lattice graph wires control_plane.migration_record into its log",
    },
    TagOverlap {
        short: &[0x52],
        long: &wire::RG_CMD_MAGIC,
        why: "no lattice graph proposes session_directory records into its log",
    },
    TagOverlap {
        short: &[0x52],
        long: &wire::RS_CMD_MAGIC,
        why: "no lattice graph proposes session_directory records into its log",
    },
];

/// True when `a` is a prefix of `b` (or equal to it).
pub const fn is_prefix(a: &[u8], b: &[u8]) -> bool {
    if a.len() > b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && is_prefix(a, b)
}

const fn tolerated(short: &[u8], long: &[u8]) -> bool {
    let mut i = 0;
    while i < TOLERATED_OVERLAPS.len() {
        let o = &TOLERATED_OVERLAPS[i];
        if same(o.short, short) && same(o.long, long) {
            return true;
        }
        i += 1;
    }
    false
}

/// The first pair of [`ENTRY_TAGS`] where one begins the other and
/// [`TOLERATED_OVERLAPS`] does not name the pair, as indexes.
pub const fn first_untolerated_overlap() -> Option<(usize, usize)> {
    let mut i = 0;
    while i < ENTRY_TAGS.len() {
        let mut j = 0;
        while j < ENTRY_TAGS.len() {
            if i != j
                && is_prefix(ENTRY_TAGS[i].bytes, ENTRY_TAGS[j].bytes)
                && !tolerated(ENTRY_TAGS[i].bytes, ENTRY_TAGS[j].bytes)
            {
                return Some((i, j));
            }
            j += 1;
        }
        i += 1;
    }
    None
}

/// True when no band is empty or overlaps another band or a grant.
const fn bands_disjoint() -> bool {
    let mut i = 0;
    while i < BANDS.len() {
        if BANDS[i].first > BANDS[i].last {
            return false;
        }
        let mut j = i + 1;
        while j < BANDS.len() {
            if BANDS[i].first <= BANDS[j].last && BANDS[j].first <= BANDS[i].last {
                return false;
            }
            j += 1;
        }
        let mut g = 0;
        while g < GRANTS.len() {
            if GRANTS[g].id >= BANDS[i].first && GRANTS[g].id <= BANDS[i].last {
                return false;
            }
            g += 1;
        }
        i += 1;
    }
    true
}

// A tag that begins another, unless named above, fails the build of every
// module that mounts this file, and of clustor-common.
const _: () = assert!(
    first_untolerated_overlap().is_none(),
    "an entry tag begins another: name the pair in TOLERATED_OVERLAPS or change a tag"
);
const _: () = assert!(bands_disjoint(), "message-id bands overlap or hold a grant");
