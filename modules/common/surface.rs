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
    0xa5, 0x9a, 0x88, 0xee, 0xbd, 0xd4, 0xde, 0x1d, 0xd4, 0xdb, 0x60, 0x39, 0xb0, 0x0e, 0x5f, 0xff,
    0x0d, 0xe0, 0x0c, 0x39, 0x4b, 0x99, 0xaa, 0x55, 0x5c, 0x74, 0xfe, 0x68, 0xfe, 0x73, 0x20, 0x57,
];
