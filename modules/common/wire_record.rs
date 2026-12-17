//! What begins a log entry of clustor's own, and the bodies of the records
//! that have no file of their own.
//!
//! A partition's log carries the engine's entries, those of clustor's
//! modules and the application's, and a reader tells them apart by how a
//! body begins. Every entry of clustor's begins `[0xFF][kind]`, but for the
//! empty one a leader opens its term with. Nothing else may begin `0xFF`: a
//! client's body that does is refused where it enters, and `consensus`
//! refuses its own kinds ([`is_engine_record`]) from every proposer.
//!
//! An application never begins a command with `0xFF`, and skips a committed
//! entry that does, and an empty one.

use super::*;

/// The first byte of every clustor entry, and of no other. It begins no
/// UTF-8 text.
pub const RECORD_LEAD: u8 = 0xFF;

/// Bytes before a clustor record's own fields: [`RECORD_LEAD`] and the
/// [`RecordKind`].
pub const RECORD_TAG_LEN: usize = 2;

/// What a clustor entry is: its second byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RecordKind {
    /// A replicated admin op:
    /// `[tag][command_id:u32 LE][op_code:u8][op_body...]`, applied on every
    /// replica as it commits. `consensus` writes it.
    Admin = 0x01,
    /// A configuration change ([`encode_config_change`]). `consensus`
    /// writes it.
    ConfigChange = 0x02,
    /// A step of logical time ([`encode_time_entry`]), by the leader's
    /// `session_directory`.
    Timing = 0x03,
    /// A tenant's quota: `[tag][tenant_id:u32 LE][max_rate:u32 LE]`.
    TenantQuota = 0x04,
    /// One shard's placement ([`encode_shard_map_record`]).
    ShardMap = 0x05,
    /// A phase of a migration: `[tag][MIGRATION_RECORD_LEN bytes]`. It
    /// travels through the log because a phase is durable once COMMITTED,
    /// not once accepted for write, and only the commit coming back tells
    /// the controller which.
    Migration = 0x06,
    /// The routing epoch: `[tag][epoch:u32 LE]`, then optionally the PRG
    /// count and the node serving each ([`EPOCH_RECORD_LEN_TOPO`],
    /// [`EPOCH_RECORD_LEN_PERM`]). A node that restarts reads its epoch
    /// back from here, so it never stamps a forward its peers take for
    /// superseded. Applied as a maximum, so replay and late copies
    /// converge.
    RoutingEpoch = 0x07,
    /// `session_directory`'s token-check barrier: the tag alone, changing
    /// no state. Its commit orders the check after every command committed
    /// before the check arrived, so a replica that has applied it answers
    /// from the group's state as it then stood.
    TokenCheck = 0x08,
    /// A session command (`session_registry.rs`).
    Session = 0x09,
    /// A transport command (`transport_registry.rs`).
    Transport = 0x0A,
    /// A VIP command (`vip_registry.rs`).
    Vip = 0x0B,
    /// A failover operation (`failover_registry.rs`).
    Failover = 0x0C,
    /// A global-tier command (`region_registry.rs`).
    Region = 0x0D,
    /// An operation-store command (`operation_registry.rs`).
    Operation = 0x0E,
    /// An attachment command (`attachment_registry.rs`).
    Attachment = 0x0F,
    /// A reservation command (`reservation_registry.rs`).
    Reservation = 0x10,
}

impl RecordKind {
    /// The two bytes an entry of this kind begins with.
    #[inline]
    pub const fn tag(self) -> [u8; RECORD_TAG_LEN] {
        [RECORD_LEAD, self as u8]
    }

    /// Whether `body` is an entry of this kind.
    #[inline]
    pub fn begins(self, body: &[u8]) -> bool {
        body.len() >= RECORD_TAG_LEN && body[0] == RECORD_LEAD && body[1] == self as u8
    }
}

/// Whether `body` begins as clustor's entries do: what a client may not
/// propose, and what an application skips. `body` is the proposal alone,
/// past any correlation id or shard id.
#[inline]
pub fn is_reserved(body: &[u8]) -> bool {
    !body.is_empty() && body[0] == RECORD_LEAD
}

/// Whether `body` is an entry only `consensus` itself may append: one from
/// anywhere else would change the group's configuration unasked.
#[inline]
pub fn is_engine_record(body: &[u8]) -> bool {
    RecordKind::Admin.begins(body) || RecordKind::ConfigChange.begins(body)
}

/// An admin entry's bytes before its op code: the tag and the command id.
pub const ADMIN_ENTRY_HDR: usize = RECORD_TAG_LEN + 4;

/// An admin entry's `command_id` carries the replica that was asked in its
/// top byte, so only that replica answers when the entry applies. An id
/// `operations` gives out stays below this.
pub const ADMIN_COMMAND_IDS: u32 = 1 << 24;

/// The id in the log of `command_id`, asked of `replica`.
#[inline]
pub const fn admin_entry_id(replica: u8, command_id: u32) -> u32 {
    (replica as u32) << 24 | command_id & (ADMIN_COMMAND_IDS - 1)
}

/// The replica that was asked, and its own `command_id`.
#[inline]
pub const fn split_admin_entry_id(id: u32) -> (u8, u32) {
    ((id >> 24) as u8, id & (ADMIN_COMMAND_IDS - 1))
}

/// Advance logical time to `time_ms`.
pub const TIMING_OP_ADVANCE: u8 = 0x01;
/// Fire what is due through `time_ms`, which must equal the applied logical
/// time, or the drain does nothing on any replica.
pub const TIMING_OP_DRAIN: u8 = 0x02;

/// Total encoded size of a timing entry: `[tag][op:u8][time_ms:u64 LE]`.
pub const TIMING_ENTRY_LEN: usize = RECORD_TAG_LEN + 1 + 8;

/// Encode a timing entry body. Returns bytes written or 0 on
/// buffer-too-small / bad op.
#[inline]
pub fn encode_time_entry(buf: &mut [u8], op: u8, time_ms: u64) -> usize {
    if buf.len() < TIMING_ENTRY_LEN || (op != TIMING_OP_ADVANCE && op != TIMING_OP_DRAIN) {
        return 0;
    }
    Writer::new(buf)
        .bytes(&RecordKind::Timing.tag())
        .u8(op)
        .u64(time_ms);
    TIMING_ENTRY_LEN
}

/// Decode a timing entry body. Returns `(op, time_ms)` or `None` when the
/// tag, op or length is wrong (unknown timing entries fail closed at the
/// consumer).
#[inline]
pub fn decode_time_entry(buf: &[u8]) -> Option<(u8, u64)> {
    if !RecordKind::Timing.begins(buf) {
        return None;
    }
    let mut r = Reader::new(buf, TIMING_ENTRY_LEN)?;
    r.skip(RECORD_TAG_LEN);
    let op = r.u8();
    if op != TIMING_OP_ADVANCE && op != TIMING_OP_DRAIN {
        return None;
    }
    Some((op, r.u64()))
}

/// Body length of a [`RecordKind::TenantQuota`] record.
pub const TENANT_RECORD_LEN: usize = RECORD_TAG_LEN + 4 + 4;

/// True when `buf` is a committed tenant-quota record.
#[inline]
pub fn is_tenant_record(buf: &[u8]) -> bool {
    buf.len() >= TENANT_RECORD_LEN && RecordKind::TenantQuota.begins(buf)
}

/// True when `buf` is a committed migration record body.
#[inline]
pub fn is_migration_record(buf: &[u8]) -> bool {
    buf.len() >= RECORD_TAG_LEN + MIGRATION_RECORD_LEN && RecordKind::Migration.begins(buf)
}

/// Body length of a [`RecordKind::RoutingEpoch`] record that moves the
/// epoch alone.
pub const EPOCH_RECORD_LEN: usize = RECORD_TAG_LEN + 4;

/// Body length of a routing-epoch record that also carries the PRG
/// topology: `[tag][epoch:u32][prg_count:u16]`.
///
/// The topology rides the epoch record rather than getting a record of
/// its own, because a topology change IS an epoch change: every shard
/// changes owner when the divisor changes, which is precisely what an
/// epoch means. Two records could commit in either order and leave a
/// window where the epoch says "new placement" while the divisor is
/// still the old one, and every node would resolve owners wrongly for
/// exactly that window. One record makes them inseparable.
///
/// The tail is OPTIONAL, matching `MSG_PLACEMENT_UPDATE`: a record of
/// [`EPOCH_RECORD_LEN`] bytes, from a controller that only advanced the
/// epoch, leaves the topology alone.
pub const EPOCH_RECORD_LEN_TOPO: usize = EPOCH_RECORD_LEN + 2;

/// Width of the `node_for_prg` permutation on the wire: `types::MAX_NODES`,
/// restated because this file is mounted where `types` is not.
pub const PERM_NODES: usize = 7;

/// Body length of a routing-epoch record that also carries which node
/// serves each PRG: `[tag][epoch:u32][prg_count:u16][node_for_prg:u8 x
/// MAX_NODES]`. A permutation of `0..prg_count` (identity when absent),
/// so a whole PRG changes hands with one record and the fence unit, the
/// PRG, is already the right one. It rides the same record as the count
/// for the same reason the count rides the epoch: a change to who serves
/// what IS an epoch change.
pub const EPOCH_RECORD_LEN_PERM: usize = EPOCH_RECORD_LEN_TOPO + PERM_NODES;

/// True when `buf` is a committed routing-epoch record.
#[inline]
pub fn is_epoch_record(buf: &[u8]) -> bool {
    buf.len() >= EPOCH_RECORD_LEN && RecordKind::RoutingEpoch.begins(buf)
}
