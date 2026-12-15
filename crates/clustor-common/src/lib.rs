//! Clustor common — host-consumable façade over `modules/common/*.rs`.
//!
//! Each pure common file is mounted as its own `pub mod` so
//! cross-file `crate::FOO::*` references resolve the same way they
//! do in PIC builds, where each app module mounts the same files
//! with its own `#[path]` declarations (`mod wire;`, `mod types;`,
//! and so on). The `common/` directory is symlinked at the crate
//! root so cargo bundles the files at package time.
//!
//! The crate exposes only the pure no_std surface:
//! constants, codecs, and state machines, with no `unsafe` and no
//! syscalls. PIC-only channel I/O over fluxor's `SyscallTable`
//! lives at `modules/common/wire_channels.rs` and is consumed
//! exclusively through PIC `#[path]` mounts.

#![no_std]

// `#[rustfmt::skip]` on each `mod` declaration preserves the
// hand-aligned const tables in the bundled files. The same files
// are `#[path]`-mounted by clustor's PIC modules and were authored
// with vertical alignment for readability across every use site;
// rustfmt's default settings collapse the alignment. Skipping is
// safe because the bundled files contain only tables, wire codecs,
// and state machines — nothing that benefits from rustfmt's other
// rules.

#[rustfmt::skip]
#[path = "../common/types.rs"]
pub mod types;

#[rustfmt::skip]
#[path = "../common/collections.rs"]
pub mod collections;

#[rustfmt::skip]
#[path = "../common/wire.rs"]
pub mod wire;

// Names for the numbers `/metrics` carries.
pub mod metric_names;

#[rustfmt::skip]
#[path = "../common/replica_facade.rs"]
pub mod replica_facade;

// The committed-stream apply core consumers build their state machines on.
#[rustfmt::skip]
#[path = "../common/committed_core.rs"]
pub mod committed_core;

// Exactly-once delivery: the proposer's outbox and the state machine's
// dedup table.
#[rustfmt::skip]
#[path = "../common/dedup_core.rs"]
pub mod dedup_core;
#[rustfmt::skip]
#[path = "../common/proposer_core.rs"]
pub mod proposer_core;

// Message-id bands and log-entry tags shared with consumers.
#[rustfmt::skip]
#[path = "../common/registry.rs"]
pub mod registry;

// Every on-disk store name, and the directory param they sit under.
#[rustfmt::skip]
#[path = "../common/store_dir.rs"]
pub mod store_dir;
#[rustfmt::skip]
#[path = "../common/store_names.rs"]
pub mod store_names;

#[rustfmt::skip]
#[path = "../common/http_admin.rs"]
pub mod http_admin;

#[rustfmt::skip]
#[path = "../common/slot_index.rs"]
pub mod slot_index;
#[rustfmt::skip]
#[path = "../common/timing.rs"]
pub mod timing;

#[rustfmt::skip]
#[path = "../common/session_registry.rs"]
pub mod session_registry;
#[rustfmt::skip]
#[path = "../common/transport_registry.rs"]
pub mod transport_registry;
#[rustfmt::skip]
#[path = "../common/vip_registry.rs"]
pub mod vip_registry;
#[rustfmt::skip]
#[path = "../common/failover_registry.rs"]
pub mod failover_registry;
#[rustfmt::skip]
#[path = "../common/region_registry.rs"]
pub mod region_registry;
#[rustfmt::skip]
#[path = "../common/operation_registry.rs"]
pub mod operation_registry;
#[rustfmt::skip]
#[path = "../common/attachment_registry.rs"]
pub mod attachment_registry;
#[rustfmt::skip]
#[path = "../common/reservation_registry.rs"]
pub mod reservation_registry;

#[rustfmt::skip]
#[path = "../common/wal_frame.rs"]
pub mod wal_frame;

// The pinned surface digest (`tests/surface_digest.rs` generates it):
// what a sibling's drift test pins.
#[rustfmt::skip]
#[path = "../common/surface.rs"]
pub mod surface;

#[rustfmt::skip]
#[path = "../common/wal_walk.rs"]
pub mod wal_walk;

// The on-disk record owners consensus and durability boot through, and
// `clustor_cli` reports through (raft meta slots, snapshot pointer slots
// and files): mounted here for the host tests and fuzz targets.
#[rustfmt::skip]
#[path = "../common/meta_slot.rs"]
pub mod meta_slot;
#[rustfmt::skip]
#[path = "../common/snap_format.rs"]
pub mod snap_format;
