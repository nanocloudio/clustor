//! Clustor's surface digest: the identity of everything another build or
//! a sibling project hardcodes against clustor (`abi-versioning.md` §8).
//!
//! The surface is the wire vocabulary and layouts (`wire.rs`), the WAL
//! frame (`wal_frame.rs`), the consumer facade (`replica_facade.rs`), the
//! raft meta and snapshot pointer records, the sealed record layouts
//! (`sealed_record.rs`) and the store naming. `tests/surface_digest.rs`
//! names each item, writes one labelled line per item to `surface.lock`
//! beside this file, and holds [`CLUSTOR_SURFACE_DIGEST`] to the SHA-256 of
//! that stream. Two builds or projects agree on the surface iff their
//! digests are equal; there is no version label and no compatibility shim.
//!
//! A sibling pins this digest in a drift test against its `clustor-common`
//! mount. When it moves, the sibling's test fails, and `surface.lock`'s
//! diff names exactly which constant or codec changed.
//!
//! Generated: regenerate with
//! `CLUSTOR_SURFACE_REGEN=1 cargo test --test surface_digest`, never by hand.

/// SHA-256 of `surface.lock`.
pub const CLUSTOR_SURFACE_DIGEST: [u8; 32] = [
    0xcf, 0xa0, 0xbc, 0xf3, 0x43, 0x73, 0xda, 0xe0, 0x18, 0xf0, 0xdc, 0x8d, 0x08, 0xc9, 0x02, 0x20,
    0xf1, 0x51, 0x4f, 0x6d, 0x26, 0x62, 0x8d, 0x41, 0x75, 0x51, 0x85, 0xd5, 0x89, 0xaa, 0x36, 0xa9,
];
