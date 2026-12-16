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
    0x8d, 0x61, 0xf3, 0x20, 0xbd, 0x7d, 0xaa, 0x78, 0xbc, 0x6b, 0xbd, 0x17, 0x59, 0x6e, 0x1f, 0xdf,
    0x13, 0xf4, 0x96, 0xf3, 0x11, 0xa5, 0x51, 0x5f, 0x5a, 0x33, 0x0a, 0x4d, 0x51, 0xbe, 0x57, 0x6e,
];
