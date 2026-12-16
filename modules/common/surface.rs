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
    0xf6, 0x03, 0x0a, 0x5f, 0x1a, 0x9c, 0x3d, 0x76, 0x26, 0x9d, 0x96, 0x46, 0xa5, 0xa7, 0xc9, 0xdc,
    0xdc, 0xd9, 0x30, 0x61, 0x10, 0xfa, 0xb1, 0x7a, 0xa5, 0x54, 0xd1, 0x26, 0x58, 0x4d, 0x4f, 0xf8,
];
