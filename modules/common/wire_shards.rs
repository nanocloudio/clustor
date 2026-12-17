//! Placement: which partition group holds each virtual shard, and the records
//! that move one between groups.
//!
//! # Shard map
//!
//! Which Partition Raft Group owns a virtual shard. The control plane
//! owns this mapping; `partition_router` consumes it.
//!
//! The map is a MODULO BASELINE plus SPARSE OVERRIDES, not a dense table. A
//! dense `VIRTUAL_SHARDS`-entry array is 512 KiB, which no module can hold
//! and no channel should carry; and at steady state the baseline is what
//! every shard uses anyway. An override exists only for a shard the control
//! plane has deliberately placed somewhere other than its baseline — which is
//! exactly what a migration produces, a bounded batch at a time (: a
//! migration moves a named shard list, not the whole space).
//!
//! The override table is what makes a MIGRATION cheap. A RESIZE is cheap
//! because of the baseline: `baseline_prg` is a jump consistent hash, so
//! growing the PRG count from N to N+1 moves exactly the 1/(N+1) of shards
//! that land on the new PRG and nothing else, and shrinking moves only the
//! departing PRG's shards. No dense map is needed for either.
//!
//! # Migration
//!
//! One executable, durable state machine covers every elastic operation:
//! shard move, PRG activation, node add, node drain, replica move.
//!
//!   PLANNED -> PROVISIONING -> COPYING -> CATCHING_UP -> FENCED
//!           -> ACTIVE -> RETIRING -> DONE
//!                     \
//!                      -> ABORTED   (only before FENCED)
//!
//! The phase is written to the durable record BEFORE the work of that
//! phase begins (MIG-DURABLE), so a controller crash resumes by reading
//! the phase and re-running it — which every phase must tolerate
//! (MIG-IDEMPOTENT). FENCED is the point of no return (MIG-ONEWAY):
//! before it, abort restores the old map at the old epoch; after it, the
//! target has begun accepting and only roll-forward is safe.

use super::*;

/// Op-body length of [`ADMIN_OP_SHARD_MAP`]: shard + prg.
pub const SHARD_MAP_BODY_LEN: usize = 6;

/// Body length of a shard-map record (tag + shard_id + prg).
pub const SHARD_MAP_RECORD_LEN: usize = RECORD_TAG_LEN + 4 + 2;

/// True when `buf` is a committed shard-map record.
#[inline]
pub fn is_shard_map_record(buf: &[u8]) -> bool {
    buf.len() >= SHARD_MAP_RECORD_LEN && RecordKind::ShardMap.begins(buf)
}

/// Encode a committed shard-map record.
pub fn encode_shard_map_record(buf: &mut [u8], shard: u32, prg: u16) -> usize {
    if buf.len() < SHARD_MAP_RECORD_LEN {
        return 0;
    }
    buf[..2].copy_from_slice(&RecordKind::ShardMap.tag());
    buf[2..6].copy_from_slice(&shard.to_le_bytes());
    buf[6..8].copy_from_slice(&prg.to_le_bytes());
    SHARD_MAP_RECORD_LEN
}

/// Decode a committed shard-map record into `(shard, prg)`.
pub fn decode_shard_map_record(buf: &[u8]) -> Option<(u32, u16)> {
    if !is_shard_map_record(buf) {
        return None;
    }
    Some((
        u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
        u16::from_le_bytes([buf[6], buf[7]]),
    ))
}

/// Header length of a [`MSG_SHARD_MAP_UPDATE`] payload.
/// Largest override set a consumer is required to hold, and therefore
/// the largest batch one migration may move.
///
/// The wire contract states it because the PRODUCER must not emit a map
/// bigger than every consumer can apply: a consumer that dropped the
/// tail would resolve those shards to their baseline owner while other
/// nodes used the override, which is split ownership. Quantum's
/// `edge_routing_core::MAX_SHARD_OVERRIDES` is sized to match.
pub const SHARD_MAP_MAX_ENTRIES: usize = 256;

pub const SHARD_MAP_HDR: usize = 10;

/// Bytes per shard-map entry.
pub const SHARD_MAP_ENTRY: usize = 6;

/// `prg` value that clears an override rather than setting one.
/// `0xFFFF` is already wire-reserved as "never a real partition id".
pub const SHARD_OVERRIDE_CLEAR: u16 = 0xFFFF;

pub const MIG_PLANNED: u8 = 0;

pub const MIG_PROVISIONING: u8 = 1;

pub const MIG_COPYING: u8 = 2;

pub const MIG_CATCHING_UP: u8 = 3;

pub const MIG_FENCED: u8 = 4;

pub const MIG_ACTIVE: u8 = 5;

pub const MIG_RETIRING: u8 = 6;

pub const MIG_DONE: u8 = 7;

pub const MIG_ABORTED: u8 = 8;

/// True when `phase` is past the point of no return. Abort is refused
/// from here on: the target has begun accepting at the new epoch, so
/// restoring the old placement would give two groups the same shards.
#[inline]
pub fn mig_is_committed(phase: u8) -> bool {
    matches!(phase, MIG_FENCED | MIG_ACTIVE | MIG_RETIRING | MIG_DONE)
}

/// True when `phase` is terminal — no further transition is legal.
#[inline]
pub fn mig_is_terminal(phase: u8) -> bool {
    matches!(phase, MIG_DONE | MIG_ABORTED)
}

/// The phase that follows `phase` on the success path, or `None` at a
/// terminal phase.
#[inline]
pub fn mig_next(phase: u8) -> Option<u8> {
    match phase {
        MIG_PLANNED => Some(MIG_PROVISIONING),
        MIG_PROVISIONING => Some(MIG_COPYING),
        MIG_COPYING => Some(MIG_CATCHING_UP),
        MIG_CATCHING_UP => Some(MIG_FENCED),
        MIG_FENCED => Some(MIG_ACTIVE),
        MIG_ACTIVE => Some(MIG_RETIRING),
        MIG_RETIRING => Some(MIG_DONE),
        _ => None,
    }
}

/// Whether `from -> to` is a legal transition.
///
/// Advancing one step on the success path is legal; so is aborting, but
/// only from a phase that has not yet fenced. Everything else — a skip,
/// a rewind, a move out of a terminal phase — is refused, so a
/// controller bug cannot walk a migration into a state its invariants
/// were never checked against.
#[inline]
pub fn mig_transition_ok(from: u8, to: u8) -> bool {
    if mig_is_terminal(from) {
        return false;
    }
    if to == MIG_ABORTED {
        return !mig_is_committed(from);
    }
    mig_next(from) == Some(to)
}

/// Migration record payload:
///   `[migration_id:u64 LE][phase:u8][source_prg:u16 LE][target_prg:u16 LE]`
///   `[epoch:u64 LE][shard_count:u16 LE][deadline_ms:u64 LE]`
pub const MIGRATION_RECORD_LEN: usize = 35;

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per wire field; the record is a flat struct"
)]
#[inline]
pub fn encode_migration_record(
    buf: &mut [u8; MIGRATION_RECORD_LEN],
    migration_id: u64,
    phase: u8,
    source_prg: u16,
    target_prg: u16,
    epoch: u64,
    shard_count: u16,
    deadline_ms: u64,
    base_shard: u32,
) {
    Writer::new(buf)
        .u64(migration_id)
        .u8(phase)
        .u16(source_prg)
        .u16(target_prg)
        .u64(epoch)
        .u16(shard_count)
        .u64(deadline_ms)
        .u32(base_shard);
}

/// Returns `(migration_id, phase, source_prg, target_prg, epoch,
/// shard_count, deadline_ms, base_shard)`.
#[inline]
#[expect(
    clippy::type_complexity,
    reason = "one element per wire field; a struct here would be a second \
              definition of the record layout, which is how this header \
              acquired six drifting copies"
)]
pub fn decode_migration_record(buf: &[u8]) -> Option<(u64, u8, u16, u16, u64, u16, u64, u32)> {
    let mut r = Reader::new(buf, MIGRATION_RECORD_LEN)?;
    let migration_id = r.u64();
    let phase = r.u8();
    let source_prg = r.u16();
    let target_prg = r.u16();
    let epoch = r.u64();
    let shard_count = r.u16();
    let deadline_ms = r.u64();
    let base_shard = r.u32();
    Some((
        migration_id,
        phase,
        source_prg,
        target_prg,
        epoch,
        shard_count,
        deadline_ms,
        base_shard,
    ))
}

/// Encode a shard-map update header. Returns bytes written.
#[inline]
pub fn encode_shard_map_header(buf: &mut [u8], epoch: u64, count: u16) -> usize {
    if buf.len() < SHARD_MAP_HDR {
        return 0;
    }
    Writer::new(buf).u64(epoch).u16(count);
    SHARD_MAP_HDR
}

/// Decode a shard-map update header into `(epoch, count)`.
#[inline]
pub fn decode_shard_map_header(buf: &[u8]) -> Option<(u64, u16)> {
    let mut r = Reader::new(buf, SHARD_MAP_HDR)?;
    Some((r.u64(), r.u16()))
}

/// Write one `(shard, prg)` entry at `buf`. Returns bytes written.
#[inline]
pub fn encode_shard_map_entry(buf: &mut [u8], shard: u32, prg: u16) -> usize {
    if buf.len() < SHARD_MAP_ENTRY {
        return 0;
    }
    Writer::new(buf).u32(shard).u16(prg);
    SHARD_MAP_ENTRY
}

/// Read the `i`-th `(shard, prg)` entry of a shard-map payload.
#[inline]
pub fn decode_shard_map_entry(buf: &[u8], i: usize) -> Option<(u32, u16)> {
    let off = SHARD_MAP_HDR + i * SHARD_MAP_ENTRY;
    let mut r = Reader::new(buf.get(off..)?, SHARD_MAP_ENTRY)?;
    Some((r.u32(), r.u16()))
}

/// Size of the virtual-shard space. Fixed for the life of a cluster:
/// changing it rehashes every key and is a full-cluster migration, not an
/// operation. Sized so that a cluster of thousands of partitions still
/// gets tens of shards per partition, keeping the smallest possible load
/// movement small.
pub const VIRTUAL_SHARDS: u32 = 1 << 18;

/// Reduce a routing-key hash to a virtual-shard id.
///
/// Callers hash their own routing key with [`fnv1a_64`] — an MQTT
/// `(tenant, client_id)` or `(tenant, normalized_topic)`, a Kafka
/// `(tenant, topic, partition)` — and pass the result here. Both sides
/// of a forward therefore agree on the shard without either publishing
/// a private hash variant.
#[inline]
pub fn shard_for_key(key_hash: u64) -> u32 {
    (key_hash % VIRTUAL_SHARDS as u64) as u32
}

/// The PRG a shard belongs to when no override names another: jump
/// consistent hash (Lamping & Veach, 2014) over `prg_count` PRGs.
///
/// Chosen over `shard % prg_count` for what happens when the count
/// changes. Under modulo a resize re-homes most of the shard space;
/// under jump hash growing N -> N+1 moves exactly the 1/(N+1) of shards
/// that land on the NEW PRG and leaves every other shard where it was,
/// and shrinking moves only the departing PRG's shards. That is the
/// property a dense shard map was going to be built to provide, and it
/// costs six lines and no table.
///
/// One implementation for the whole cluster: the edge core in quantum
/// mirrors this function byte for byte and the two are pinned to the
/// same vectors by test. A node running a different baseline would
/// resolve a different owner for every shard, so a cluster is rebuilt
/// together when this changes (the ABI-epoch discipline).
///
/// `prg_count == 0` is treated as 1 — the wire's "unchanged" sentinel
/// must never divide.
#[inline]
pub fn baseline_prg(shard: u32, prg_count: u16) -> u16 {
    let buckets = i64::from(prg_count.max(1));
    let mut key = u64::from(shard);
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < buckets {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        // (b + 1) * (2^31 / (high 31 bits of key + 1)), in the paper's
        // double arithmetic — reproduced exactly so every implementation
        // agrees on every shard.
        let denom = ((key >> 33) + 1) as f64;
        j = ((b + 1) as f64 * (2_147_483_648.0_f64 / denom)) as i64;
    }
    b as u16
}
