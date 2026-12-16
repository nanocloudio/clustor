//! HTTP admin path / op-code mapping, shared between the operations
//! module's http component and host-side tests.
//!
//! Pulled in from both sides via `#[path = "../common/http_admin.rs"]`,
//! so the wire constant for each `/admin/<op>` path is defined in
//! exactly one place and host tests can exercise the mapping in
//! isolation.
//!
//! ## Why the op-code constants are duplicated here
//!
//! The op-code byte values (`ADMIN_OP_*`) are also defined in
//! `modules/common/wire.rs` alongside the rest of the wire ABI.
//! Repeating them in this file keeps host tests of the path mapping
//! self-contained — they assert against the five admin codes
//! directly without pulling in the whole wire module — and the
//! `op_code_values_match_wire_abi` assertion in
//! `tests/http_admin.rs` catches drift in either direction.

// Mirror of `modules/common/wire.rs`'s `ADMIN_OP_*` constants. If
// either side changes, the `op_code_values_match_wire_ABI` test in
// the http_admin host test crate fails.
pub const ADMIN_OP_FREEZE: u8 = 0x01;
pub const ADMIN_OP_THAW: u8 = 0x02;
pub const ADMIN_OP_TRANSFER_LEADER: u8 = 0x03;
pub const ADMIN_OP_DURABILITY_MODE: u8 = 0x04;
pub const ADMIN_OP_SNAPSHOT: u8 = 0x05;
/// Membership: each body is `[replica_id:u8]`. See `wire::ADMIN_OP_*`.
pub const ADMIN_OP_ADD_VOTER: u8 = 0x06;
pub const ADMIN_OP_REMOVE_VOTER: u8 = 0x07;
pub const ADMIN_OP_ADD_LEARNER: u8 = 0x0C;
pub const ADMIN_OP_REMOVE_LEARNER: u8 = 0x0D;
/// `POST /propose` client-write bridge — see `wire::ADMIN_OP_PROPOSE`.
pub const ADMIN_OP_PROPOSE: u8 = 0x08;
/// Shard migration control — see `wire::ADMIN_OP_MIGRATE_*`.
pub const ADMIN_OP_MIGRATE_BEGIN: u8 = 0x0E;
pub const ADMIN_OP_MIGRATE_PHASE_DONE: u8 = 0x0F;
pub const ADMIN_OP_MIGRATE_ABORT: u8 = 0x10;
/// Placement topology — see `wire::ADMIN_OP_PLACEMENT_TOPOLOGY`.
pub const ADMIN_OP_PLACEMENT_TOPOLOGY: u8 = 0x11;
/// Tenant quota — see `wire::ADMIN_OP_TENANT_QUOTA`.
pub const ADMIN_OP_TENANT_QUOTA: u8 = 0x12;

/// Shard-map override — see `wire::ADMIN_OP_SHARD_MAP`.
pub const ADMIN_OP_SHARD_MAP: u8 = 0x13;

/// Max body length the admin envelope can carry. The HTTP adapter
/// stages the envelope in a 1 KiB buffer behind its 5-byte header
/// (`conn_id:u16 LE`, `partition:u16 LE`, `op_code`), so bodies up to
/// 1019 bytes fit. Beyond that, `admin_body_fits` is false and the HTTP
/// caller gets a 413.
pub const ADMIN_BODY_MAX: usize = 1019;

/// No partition named: `wire::ADMIN_PARTITION_UNNAMED`.
pub const PARTITION_UNNAMED: u16 = 0xFFFF;

/// A path-tail and what follows its first `?`.
pub fn split_query(tail: &[u8]) -> (&[u8], Option<&[u8]>) {
    match tail.iter().position(|&c| c == b'?') {
        Some(at) => (&tail[..at], Some(&tail[at + 1..])),
        None => (tail, None),
    }
}

/// The partition an `/admin/<op>` query names, [`PARTITION_UNNAMED`] when
/// there is no query. `None` for anything but one `partition=<id>`, so a
/// command with a misspelt partition is refused rather than taken to name
/// none. The two highest ids are not partitions (`wire::ADMIN_PARTITION_*`).
pub fn partition_of(query: Option<&[u8]>) -> Option<u16> {
    match query {
        None => Some(PARTITION_UNNAMED),
        Some(query) => id_of(query, b"partition="),
    }
}

/// The partition id a query of just `name` and an id gives.
pub fn id_of(query: &[u8], name: &[u8]) -> Option<u16> {
    let digits = query.strip_prefix(name)?;
    if digits.is_empty() || digits.len() > 5 {
        return None;
    }
    let mut id = 0u32;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        id = id * 10 + u32::from(c - b'0');
    }
    (id < 0xFFFE).then_some(id as u16)
}

/// Map a path-tail (everything after `/admin/`) to the admin op byte
/// expected by the admin component. Returns `None` for unknown op names so
/// the adapter can reply 400.
pub fn admin_op_code(name: &[u8]) -> Option<u8> {
    if name == b"freeze" {
        Some(ADMIN_OP_FREEZE)
    } else if name == b"thaw" {
        Some(ADMIN_OP_THAW)
    } else if name == b"transfer-leader" {
        Some(ADMIN_OP_TRANSFER_LEADER)
    } else if name == b"durability-mode" {
        Some(ADMIN_OP_DURABILITY_MODE)
    } else if name == b"snapshot" {
        Some(ADMIN_OP_SNAPSHOT)
    } else if name == b"add-learner" {
        Some(ADMIN_OP_ADD_LEARNER)
    } else if name == b"remove-learner" {
        Some(ADMIN_OP_REMOVE_LEARNER)
    } else if name == b"add-voter" {
        Some(ADMIN_OP_ADD_VOTER)
    } else if name == b"remove-voter" {
        Some(ADMIN_OP_REMOVE_VOTER)
    } else if name == b"migrate-begin" {
        Some(ADMIN_OP_MIGRATE_BEGIN)
    } else if name == b"migrate-phase-done" {
        Some(ADMIN_OP_MIGRATE_PHASE_DONE)
    } else if name == b"migrate-abort" {
        Some(ADMIN_OP_MIGRATE_ABORT)
    } else if name == b"placement-topology" {
        Some(ADMIN_OP_PLACEMENT_TOPOLOGY)
    } else if name == b"tenant-quota" {
        Some(ADMIN_OP_TENANT_QUOTA)
    } else if name == b"shard-map" {
        Some(ADMIN_OP_SHARD_MAP)
    } else {
        None
    }
}

/// Whether a body of `body_len` bytes fits inside the admin envelope's
/// fixed-size buffer. The http component's enqueue path checks this
/// before doing any work and short-circuits with `false` (→ HTTP 413,
/// as every size refusal) when it doesn't fit.
#[inline]
pub const fn admin_body_fits(body_len: usize) -> bool {
    body_len <= ADMIN_BODY_MAX
}
