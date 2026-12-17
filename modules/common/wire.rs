//! Wire format helpers for inter-module channel messages.
//!
//! Every message uses a 3-byte envelope:
//!   [msg_type: u8] [len: u16 LE] [payload: len bytes]
//!
//! ## Stability
//!
//! External consumers (Quantum, Lattice, Chronicle, Loam) MUST go
//! through `modules/common/replica_facade.rs` instead of importing
//! these constants directly.

#[path = "wire_config.rs"]
mod config;
#[path = "wire_cursor.rs"]
mod cursor;
#[path = "wire_hist.rs"]
pub mod hist;
#[path = "wire_shards.rs"]
mod shards;
#[path = "wire_state.rs"]
pub mod state;

pub use config::*;
pub use cursor::*;
pub use shards::*;

// ── Message type constants ──────────────────────────────────────────────────

// Raft RPC
pub const MSG_APPEND_ENTRIES: u8 = 0x01;
pub const MSG_APPEND_ENTRIES_RESP: u8 = 0x02;
pub const MSG_REQUEST_VOTE: u8 = 0x03;
pub const MSG_REQUEST_VOTE_RESP: u8 = 0x04;
/// A proposal a FOLLOWER received on its client-proposal channel and
/// relayed to the leader, so a client connected to a non-leader is not
/// silently stalled. Payload is the raw proposal body — no correlation
/// tag, so this carries fire-and-forget writes only (MQTT QoS 0,
/// Kafka acks=0). Response-owed proposals still need the origin tag
/// plumbed back and are NOT forwarded.
pub const MSG_PROPOSAL_FORWARD: u8 = 0x0F;

/// A RESPONSE-OWED proposal a follower forwards to the leader of its
/// current term (every tagged proposal: gateway writes, the directory's,
/// QoS 1+, `acks>=1`). Payload is
/// `[origin:u8][fwd_id:u64 LE][term:u64 LE][body]`: `origin` is the
/// forwarding replica, `fwd_id` its handle on this forward (the waiting
/// correlation stays on the origin), `term` the term whose leader is
/// asked — a node that does not lead that term refuses it, so a forward
/// can be appended by that one leader or by none. An EMPTY body is a
/// status query for `fwd_id`: the leader of `term`, deposed or not,
/// answers from its record of that term's forwards.
pub const MSG_PROPOSAL_FORWARD_TAGGED: u8 = 0x1D;
/// The answer to `MSG_PROPOSAL_FORWARD_TAGGED` (forward or query),
/// addressed to the origin: `[fwd_id:u64 LE][partition_id:u16 LE]
/// [wal_index:u64 LE][term:u64 LE][status:u8]` (`FORWARD_ANSWER_LEN`).
/// `status` is `FWD_STATUS_ACCEPTED` (appended at `(wal_index, term)`;
/// the origin re-emits it to its proposer as `MSG_PROPOSAL_ASSIGNED`),
/// `FWD_STATUS_UNKNOWN` (the answering node cannot say — it did not lead
/// that term since it booted), or a `CLIENT_REJECT_*` refusal: never
/// appended, and never will be.
pub const MSG_PROPOSAL_ASSIGNED_REMOTE: u8 = 0x1E;
/// `[origin:u8][fwd_id:u64 LE][term:u64 LE]` prefix on a forwarded tagged
/// proposal.
pub const FORWARD_TAGGED_HDR: usize = 17;
/// `MSG_PROPOSAL_ASSIGNED_REMOTE` payload size.
pub const FORWARD_ANSWER_LEN: usize = 27;
/// Forward answer: appended at the answer's `(wal_index, term)`.
pub const FWD_STATUS_ACCEPTED: u8 = 0x00;
/// Forward answer: this node cannot say whether it appended the forward.
pub const FWD_STATUS_UNKNOWN: u8 = 0xFF;

/// Encode a forwarded tagged proposal's header.
#[inline]
pub fn encode_forward_tagged_hdr(dst: &mut [u8], origin: u8, fwd_id: u64, term: u64) {
    Writer::new(dst).u8(origin).u64(fwd_id).u64(term);
}

/// Decode a forwarded tagged proposal's header —
/// `(origin, fwd_id, term)`; the body follows at `FORWARD_TAGGED_HDR`.
#[inline]
pub fn decode_forward_tagged_hdr(buf: &[u8]) -> Option<(u8, u64, u64)> {
    let mut r = Reader::new(buf, FORWARD_TAGGED_HDR)?;
    Some((r.u8(), r.u64(), r.u64()))
}

/// Encode a forward answer (`MSG_PROPOSAL_ASSIGNED_REMOTE`).
#[inline]
pub fn encode_forward_answer(
    dst: &mut [u8],
    fwd_id: u64,
    partition_id: u16,
    wal_index: u64,
    term: u64,
    status: u8,
) {
    Writer::new(dst)
        .u64(fwd_id)
        .u16(partition_id)
        .u64(wal_index)
        .u64(term)
        .u8(status);
}

/// Decode a forward answer — `(fwd_id, partition_id, wal_index, term,
/// status)`.
#[inline]
pub fn decode_forward_answer(buf: &[u8]) -> Option<(u64, u16, u64, u64, u8)> {
    let mut r = Reader::new(buf, FORWARD_ANSWER_LEN)?;
    Some((r.u64(), r.u16(), r.u64(), r.u64(), r.u8()))
}
pub const MSG_PRE_VOTE: u8 = 0x05;
pub const MSG_PRE_VOTE_RESP: u8 = 0x06; // reuse slot: high bit unused
pub const MSG_HEARTBEAT: u8 = 0x07;
pub const MSG_HEARTBEAT_RESP: u8 = 0x08;
/// Periodic leader-state hint emitted by `consensus.leader_state` so
/// downstream modules (notably `gateway`) can short-circuit
/// proposals with an explicit `CLIENT_REJECT_NOT_LEADER` when the local
/// node is not the leader. Payload: `[leader_id:u8 (0xFF = unknown)][term:u64 LE]`.
pub const MSG_LEADER_HINT: u8 = 0x09;
/// Leader-transfer "TimeoutNow" RPC. Sent by a stepping-down leader to
/// the target it wants to promote. Receiver immediately bumps term and
/// starts an election. Payload: `[caller_term:u64 LE]` (8 bytes) so the
/// receiver can drop stale messages.
pub const MSG_TIMEOUT_NOW: u8 = 0x0A;
/// Strict ReadIndex peer-network probe (Raft paper §6.4). Sent by the
/// leader to every peer when it needs to confirm that it still holds
/// the leadership at the point the read was issued. Payload (16 bytes):
/// `[probe_id:u64 LE][term:u64 LE]`.
pub const MSG_READ_INDEX_PROBE: u8 = 0x0B;
/// Peer's reply to `MSG_READ_INDEX_PROBE`. The leader counts these to
/// majority before answering the read. Payload (17 bytes):
/// `[probe_id:u64 LE][term:u64 LE][replica:u8]`.
pub const MSG_READ_INDEX_PROBE_RESP: u8 = 0x0C;
/// Follower ReadIndex: a follower holding a linearizable read asks the
/// leader of its term for a read index. The leader runs its ordinary
/// leadership-confirm round (`MSG_READ_INDEX_PROBE`) and answers with
/// the commit index it held when the request arrived. Payload
/// (`READ_INDEX_REQ_LEN` bytes): `[read_id:u64 LE][term:u64 LE][origin:u8]`
/// — `read_id` is the follower's own handle, `term` the term in which
/// the follower knows the addressee as leader, `origin` the follower's
/// replica id (where the answer goes).
pub const MSG_READ_INDEX_REQ: u8 = 0x1F;
/// The leader's answer to `MSG_READ_INDEX_REQ`, addressed to its
/// origin. Payload (`READ_INDEX_RESP_LEN` bytes):
/// `[read_id:u64 LE][term:u64 LE][read_index:u64 LE][granted:u8]`.
/// `granted == 0` is a refusal (not leader, term moved, round timed
/// out, table full) and carries no index; the follower refuses the
/// read retryably. A grant is honoured only while the follower is
/// still in `term` under the same leader.
pub const MSG_READ_INDEX_RESP: u8 = 0x26;
/// An admin op only the leader can run (leadership transfer, membership,
/// and the replicated `FREEZE`, `THAW` and `DURABILITY_MODE`) that a
/// follower's `admin_proposals` received, forwarded to the leader of its
/// term: `[origin:u8][command_id:u32 LE][term:u64 LE][op_code:u8][op_body]`.
/// The leader runs it exactly as a local one and answers
/// `MSG_ADMIN_FORWARD_RESP`; a node that does not lead `term` answers
/// `ADMIN_STATUS_NOT_LEADER` and runs nothing.
pub const MSG_ADMIN_FORWARD: u8 = 0x28;
/// The answer to `MSG_ADMIN_FORWARD`, to the origin:
/// `[command_id:u32 LE][status:u8]` — the `ADMIN_STATUS_*` the op
/// returned on the leader, which the origin reports on `admin_applied`. For
/// a replicated op `ADMIN_STATUS_OK` says it is in the leader's log, and the
/// origin reports the status it has when it applies there.
pub const MSG_ADMIN_FORWARD_RESP: u8 = 0x34;
/// `MSG_ADMIN_FORWARD` header before the op code.
pub const ADMIN_FORWARD_HDR: usize = 13;
pub const READ_INDEX_REQ_LEN: usize = 17;
pub const READ_INDEX_RESP_LEN: usize = 25;

#[inline]
pub fn encode_read_index_req(
    buf: &mut [u8; READ_INDEX_REQ_LEN],
    read_id: u64,
    term: u64,
    origin: u8,
) {
    Writer::new(buf).u64(read_id).u64(term).u8(origin);
}

#[inline]
pub fn decode_read_index_req(buf: &[u8]) -> Option<(u64, u64, u8)> {
    let mut r = Reader::new(buf, READ_INDEX_REQ_LEN)?;
    Some((r.u64(), r.u64(), r.u8()))
}

#[inline]
pub fn encode_read_index_resp(
    buf: &mut [u8; READ_INDEX_RESP_LEN],
    read_id: u64,
    term: u64,
    read_index: u64,
    granted: bool,
) {
    Writer::new(buf)
        .u64(read_id)
        .u64(term)
        .u64(read_index)
        .bool(granted);
}

#[inline]
pub fn decode_read_index_resp(buf: &[u8]) -> Option<(u64, u64, u64, bool)> {
    let mut r = Reader::new(buf, READ_INDEX_RESP_LEN)?;
    Some((r.u64(), r.u64(), r.u64(), r.bool()))
}
/// Internal consensus seam, apply → raft: "I have a read with this
/// correlation id, please confirm a read-index for me." Payload (8 bytes):
/// `[correlation_id:u64 LE]`.
pub const MSG_READ_PROBE_REQ: u8 = 0x0D;
/// Internal consensus seam, raft → apply: reply to `MSG_READ_PROBE_REQ`.
/// Payload (17 bytes):
/// `[correlation_id:u64 LE][confirmed_commit:u64 LE][confirmed:u8]`.
/// `confirmed == 0` means "not leader" or "probe timed out" — the
/// apply pipeline must reject the read with `CLIENT_REJECT_FALLBACK`.
pub const MSG_READ_PROBE_REPLY: u8 = 0x0E;

#[inline]
pub fn encode_read_index_probe(buf: &mut [u8; 16], probe_id: u64, term: u64) {
    Writer::new(buf).u64(probe_id).u64(term);
}

#[inline]
pub fn decode_read_index_probe(buf: &[u8]) -> Option<(u64, u64)> {
    let mut r = Reader::new(buf, 16)?;
    let probe = r.u64();
    let term = r.u64();
    Some((probe, term))
}

#[inline]
pub fn encode_read_index_probe_resp(buf: &mut [u8; 17], probe_id: u64, term: u64, replica: u8) {
    Writer::new(buf).u64(probe_id).u64(term).u8(replica);
}

#[inline]
pub fn decode_read_index_probe_resp(buf: &[u8]) -> Option<(u64, u64, u8)> {
    let mut r = Reader::new(buf, 17)?;
    Some((r.u64(), r.u64(), r.u8()))
}

#[inline]
pub fn encode_read_probe_reply(
    buf: &mut [u8; 17],
    correlation_id: u64,
    confirmed_commit: u64,
    confirmed: bool,
) {
    Writer::new(buf)
        .u64(correlation_id)
        .u64(confirmed_commit)
        .u8(confirmed as u8);
}

#[inline]
pub fn decode_read_probe_reply(buf: &[u8]) -> Option<(u64, u64, bool)> {
    let mut r = Reader::new(buf, 17)?;
    let correlation_id = r.u64();
    let confirmed_commit = r.u64();
    let confirmed = r.bool();
    Some((correlation_id, confirmed_commit, confirmed))
}

// Client
pub const MSG_CLIENT_PROPOSAL: u8 = 0x10;
pub const MSG_CLIENT_RESPONSE: u8 = 0x11;
/// An admin command. On the wire a client sends
/// `[partition:u16 LE][op_code:u8][op_body...]`; the gateway, and a module
/// writing `operations.admin_requests`, put the `[conn_id:u16 LE]` the
/// answer comes back on before it ([`ADMIN_COMMAND_HDR`]).
///
/// `partition` is the hosted partition the op acts on, or
/// [`ADMIN_PARTITION_UNNAMED`]. The ops that belong to no partition
/// (migration, placement, tenant quota, shard map) are sent unnamed.
/// `consensus.admin_proposals` takes a different payload under this type:
/// `[command_id:u32 LE][op_code:u8][op_body...]`, the partition in its
/// envelope.
pub const MSG_ADMIN_COMMAND: u8 = 0x12;
/// `[conn_id:u16 LE]`, partition, op code: the least a command is.
pub const ADMIN_COMMAND_HDR: usize = 5;
/// No partition named. It stands for the only partition of a node that
/// hosts one; a node that hosts several refuses the command.
pub const ADMIN_PARTITION_UNNAMED: u16 = 0xFFFF;
/// Every partition the node hosts, each sent its own command. Only for a
/// command nobody waits on ([`ADMIN_CONN_NONE`]): it has no single outcome.
pub const ADMIN_PARTITION_ALL: u16 = 0xFFFE;
/// The conn id of a command whose answer nobody waits for.
pub const ADMIN_CONN_NONE: u16 = 0xFFFF;
pub const MSG_ADMIN_RESPONSE: u8 = 0x13;
/// Structured client rejection on the wire (after gateway stamps
/// `conn_id`). Wire payload (12 bytes):
/// `[conn_id:u16 LE][status:u8][reserved:u8][retry_after_ms:u16 LE][entry_credits:i16 LE][byte_credits:i32 LE]`
/// Surfaced when a request is denied before it can be replicated —
/// throttle rejection, NotLeader, stale-epoch, read-unsupported, etc.
pub const MSG_CLIENT_REJECT: u8 = 0x15;
/// Linearizable read request from a client. Payload
/// `[conn_id:u16 LE][read_id:u64 LE][body]` on the client wire; on
/// `consensus.read` the gateway (or a module of the graph) sends
/// `[correlation_id:u64 LE][body]`, answered on `consensus.applied`.
pub const MSG_CLIENT_READ_REQUEST: u8 = 0x16;
/// Internal rejection envelope used between the gateway's throttle
/// reject path and its response egress, and on `consensus.applied` for a
/// linearizable read consensus refuses. Carries the correlation_id
/// assigned by gateway so the codec can map it back to a conn_id.
/// Payload (18 bytes):
/// `[correlation_id:u64 LE][status:u8][reserved:u8][retry_after_ms:u16 LE][entry_credits:i16 LE][byte_credits:i32 LE]`
pub const MSG_CLIENT_REJECT_INTERNAL: u8 = 0x17;
/// Linearizable read response from `consensus.applied` to
/// `gateway.responses`. Emitted when a queued read has reached its ReadIndex
/// linearization point (apply_index ≥ submission-time commit horizon) AND
/// the CP cache is still Fresh/Cached. The body is empty — downstream
/// consumers MUST query their state machine via the per-entry
/// `committed_entries` stream once they observe the matching index. Payload:
/// `[correlation_id:u64 LE]` (8 bytes).
pub const MSG_CLIENT_READ_RESPONSE: u8 = 0x18;
/// Admin-command apply confirmation from `consensus.admin_applied` to
/// the admin component's `applied` input. Carries the per-admin command_id that
/// the admin component stamped onto the request, plus the status the engine
/// decided. Payload (5 bytes):
/// `[command_id:u32 LE][status:u8]`.
pub const MSG_ADMIN_APPLIED: u8 = 0x19;

/// `MSG_ADMIN_RESPONSE` payload status codes (first byte). The admin
/// component chooses one per command; see `operations/admin.rs` for which
/// op takes which route and therefore which status it can return.
pub const ADMIN_STATUS_OK: u8 = 0x00;
pub const ADMIN_STATUS_DUPLICATE: u8 = 0x01;
pub const ADMIN_STATUS_UNSUPPORTED: u8 = 0x80;
pub const ADMIN_STATUS_REJECTED: u8 = 0x81;
pub const ADMIN_STATUS_NOT_LEADER: u8 = 0x82;
/// The leader is in strict fallback and the op is `FREEZE` or
/// `DURABILITY_MODE`. Refused before it reached the log; retry once the node
/// recovers.
pub const ADMIN_STATUS_FALLBACK: u8 = 0x83;
/// The command named no partition, and the node hosts several or does not
/// know yet which it hosts. Nothing was done.
pub const ADMIN_STATUS_PARTITION_UNNAMED: u8 = 0x84;
/// The command named a partition this node does not host, or one for an op
/// that belongs to none. Nothing was done.
pub const ADMIN_STATUS_PARTITION_UNKNOWN: u8 = 0x85;

/// Admin op codes (first body byte of an admin command). FREEZE, THAW and
/// DURABILITY_MODE replicate through the partition's log, which
/// `consensus` writes them to; TRANSFER_LEADER and SNAPSHOT act where they
/// land, and a membership change becomes the `CONFIG_CHANGE` entry that
/// carries the joint-consensus transition. The migration, placement,
/// tenant-quota and shard-map ops go to the control-plane controller.
pub const ADMIN_OP_FREEZE: u8 = 0x01;
pub const ADMIN_OP_THAW: u8 = 0x02;
pub const ADMIN_OP_TRANSFER_LEADER: u8 = 0x03;
pub const ADMIN_OP_DURABILITY_MODE: u8 = 0x04;
pub const ADMIN_OP_SNAPSHOT: u8 = 0x05;
pub const ADMIN_OP_ADD_VOTER: u8 = 0x06;
pub const ADMIN_OP_REMOVE_VOTER: u8 = 0x07;
/// Add a replica as a non-voting learner: it receives the log and
/// counts toward no quorum. The catch-up step that must precede
/// [`ADMIN_OP_ADD_VOTER`]. Op body: `[replica_id:u8]`.
pub const ADMIN_OP_ADD_LEARNER: u8 = 0x0C;
/// Drop a replica from the learner set. Op body: `[replica_id:u8]`.
pub const ADMIN_OP_REMOVE_LEARNER: u8 = 0x0D;
/// `POST /propose` client-write bridge. Carried on the admin command
/// channel for wiring reuse, but the admin component emits it as a RAW
/// (un-marked) `MSG_CLIENT_PROPOSAL` — the op_body is opaque application data,
/// NOT an admin op, so it is never applied at commit time. Lets an off-DUT
/// generator drive real client writes over HTTP without a dedicated ingress.
pub const ADMIN_OP_PROPOSE: u8 = 0x08;

/// Start a shard migration. Op body: `[migration_id:u64 LE]
/// [source_prg:u16 LE][target_prg:u16 LE][shard_count:u16 LE]`.
pub const ADMIN_OP_MIGRATE_BEGIN: u8 = 0x0E;
/// Report that the CURRENT migration phase's work has finished, so the
/// state machine may advance. Op body: `[phase:u8]` — naming the phase
/// being completed is what makes a late or re-sent signal harmless
/// (MIG-IDEMPOTENT).
pub const ADMIN_OP_MIGRATE_PHASE_DONE: u8 = 0x0F;
/// Abort the active migration. Refused once fenced (MIG-ONEWAY).
/// Empty op body.
pub const ADMIN_OP_MIGRATE_ABORT: u8 = 0x10;

/// Set the cluster's PRG topology: `[prg_count:u16]`.
///
/// The divisor that maps a virtual shard to its owning PRG. Changing it
/// re-owns every shard at once, so it advances the placement epoch and
/// is recorded durably with it.
///
/// DANGER, and the reason this is an explicit operator action rather
/// than something inferred: publishing a `prg_count` higher than the
/// number of PRGs that actually exist makes every node release the
/// state for shards mapping to groups that were never activated. Those
/// shards are then owned by nobody and their sessions, retained values
/// and offline queues are dropped. Raising the topology is gated on
/// having activated the groups first — never the reverse.
pub const ADMIN_OP_PLACEMENT_TOPOLOGY: u8 = 0x11;

/// Op-body length of [`ADMIN_OP_PLACEMENT_TOPOLOGY`].
pub const PLACEMENT_TOPOLOGY_BODY_LEN: usize = 2;

/// Set a tenant's publish-rate quota: `[tenant_id:u32][max_rate:u32]`.
///
/// The quota `governance` enforces was a synthetic constant re-emitted
/// on every refresh tick — not settable, and reset to the same default
/// on every restart, so an operator could neither raise a tenant's rate
/// nor keep a lowered one across a reboot. Recorded through Raft so it
/// is cluster-wide and survives.
pub const ADMIN_OP_TENANT_QUOTA: u8 = 0x12;

/// Op-body length of [`ADMIN_OP_TENANT_QUOTA`].
pub const TENANT_QUOTA_BODY_LEN: usize = 8;

/// Magic prefixing a committed tenant-quota record.
pub const TENANT_CMD_MAGIC: [u8; 2] = *b"TQ";

/// Body length of a tenant-quota record (magic + tenant_id + rate).
pub const TENANT_RECORD_LEN: usize = 2 + 4 + 4;

/// True when `buf` is a committed tenant-quota record.
#[inline]
pub fn is_tenant_record(buf: &[u8]) -> bool {
    buf.len() >= TENANT_RECORD_LEN && buf[..2] == TENANT_CMD_MAGIC
}

/// Pin one shard to a PRG, overriding the modulo baseline — the `ShardMap`
/// record class. Body: `[shard_id:u32 LE][prg:u16 LE]`, with `prg ==
/// SHARD_OVERRIDE_CLEAR` removing the override.
///
/// The override is recorded through Raft for the same reason the tenant
/// quota is: it is applied on the COMMIT, so a leader that loses its
/// term before the record commits cannot route on a map no other node
/// has, and a restart cannot lose a placement an operator set.
pub const ADMIN_OP_SHARD_MAP: u8 = 0x13;

/// Magic prefixing a committed shard-map record.
pub const SHARD_MAP_CMD_MAGIC: [u8; 2] = *b"SM";

/// Migration command carried from the admin surface to the controller
/// that owns the state machine. Body:
/// `[op_code:u8][op_body...]` — the admin op codes above, forwarded
/// verbatim so the controller and the admin surface share one
/// vocabulary rather than translating between two.
pub const MSG_MIGRATION_COMMAND: u8 = 0x83;

/// Op-body length of [`ADMIN_OP_MIGRATE_BEGIN`].
/// `[migration_id:u64][source_prg:u16][target_prg:u16][shard_count:u16][base_shard:u32]`
///
/// The batch is named, not implied. A PRG owns every shard congruent to
/// it mod `prg_count`, which at the designed shard-space size is 2^18
/// of them, so "the source's shards" is not a set any bounded override
/// table can carry. A
/// migration moves a NAMED batch, and `base_shard` is what lets the
/// cutover emit exactly the overrides it promised.
pub const MIGRATE_BEGIN_BODY_LEN: usize = 8 + 2 + 2 + 2 + 4;

/// Magic prefix of an admin entry replicated through the Raft log. When a
/// committed entry's body starts with these eight bytes, the substrate
/// interprets the remainder as `[command_id:u32 LE][op_code:u8][op_body...]`
/// and applies the op at commit time on every replica. Plain proposal bodies
/// (no magic) remain opaque and are passed through unchanged.
///
/// Sizing: entry TYPE is inferred from the head of a body that is
/// otherwise opaque application data, so the magic must be wide enough
/// that no real payload collides into it. Application bodies routinely
/// lead with dense counters — a correlation id whose low byte cycles
/// through all 256 values is an ordinary way to start a record — so any
/// short tag is forged within a few hundred entries, and a forged
/// config change can apply a C_new that removes the node from its own
/// voter set. Eight bytes put accidental collision at ~2^-64 and cost
/// application entries nothing: only clustor's own admin/config
/// entries carry a magic.
pub const ADMIN_MAGIC: [u8; 8] = [0xAD, 0x4D, 0x4E, 0x21, 0x9E, 0x1F, 0x5C, 0xA7];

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

/// True when `buf` begins with [`ADMIN_MAGIC`].
#[inline]
pub fn has_admin_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[..8] == ADMIN_MAGIC
}

/// `consensus` → `consensus` admin commit signal. Emitted when a
/// committed entry's body begins with `ADMIN_MAGIC` so consensus
/// can apply the op locally. Payload: same body bytes that landed in
/// the WAL minus the 8-byte magic, behind the entry's term and index:
/// `[term:u64][index:u64][command_id:u32 LE][op_code:u8][op_body...]`.
pub const MSG_ADMIN_COMMITTED: u8 = 0x1A;
/// `consensus` → `consensus` config-change commit. Emitted when a committed
/// entry's body begins with `CONFIG_CHANGE_MAGIC`. Payload is
/// `[term:u64][index:u64]` of the entry, then its body verbatim — the magic
/// STAYS, so the consumer validates with `decode_config_change`.
pub const MSG_CONFIG_COMMITTED: u8 = 0x1B;

/// Client proposal carrying a proposer-chosen virtual-shard id.
/// Payload is `[shard_id:u32 LE]` followed by the payload the router
/// forwards after stripping it — see "Keyed proposal envelope" below.
/// Accepted only by `partition_router`; `consensus` never sees this
/// type, because the router rewrites it to [`MSG_CLIENT_PROPOSAL`].
pub const MSG_CLIENT_PROPOSAL_KEYED: u8 = 0x1C;

/// Body-prefix byte for a Raft-replicated configuration change (joint
/// consensus). Followed by:
/// `[op_code:u8 (1 = C_old,new, 2 = C_new)][voter_count:u8]
///  [voter_id_0:u8]...[voter_id_{n-1}:u8]` for the "new" voter set.
/// For `C_old,new` entries the old set is recoverable from the
/// follower's persisted `current_voters`. Joint consensus is not yet
/// fully implemented; the magic is reserved so the log format
/// stays stable while the engine work lands.
/// Magic prefix of a Raft config-change entry body. See [`ADMIN_MAGIC`]
/// for the sizing rationale.
pub const CONFIG_CHANGE_MAGIC: [u8; 8] = [0xCC, 0x46, 0x47, 0x21, 0x9E, 0x1F, 0x5C, 0xA7];

/// Magic prefix of a deterministic-timing substrate entry. Followed by
/// `[op:u8 (1 = TimeAdvance, 2 = TimeDrain)][time_ms:u64 LE]`. TimeAdvance
/// carries the proposed logical time; TimeDrain carries `through_time_ms`,
/// which must equal the applied logical time or the drain is a deterministic
/// no-op. These are internal entries: only the leader's time producer may
/// propose them, and the gateway rejects client bodies carrying this prefix.
/// See [`ADMIN_MAGIC`] for the 8-byte sizing rationale.
pub const TIMING_MAGIC: [u8; 8] = [0x54, 0x4D, 0x45, 0x21, 0x9E, 0x1F, 0x5C, 0xA7];

/// True when `buf` begins with [`TIMING_MAGIC`].
#[inline]
pub fn has_timing_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[..8] == TIMING_MAGIC
}

pub const TIMING_OP_ADVANCE: u8 = 0x01;
pub const TIMING_OP_DRAIN: u8 = 0x02;

/// Total encoded size of a timing entry body.
pub const TIMING_ENTRY_LEN: usize = 8 + 1 + 8;

/// Encode a timing entry body (`TimeAdvance` / `TimeDrain`).
/// Returns bytes written or 0 on buffer-too-small / bad op.
#[inline]
pub fn encode_time_entry(buf: &mut [u8], op: u8, time_ms: u64) -> usize {
    if buf.len() < TIMING_ENTRY_LEN || (op != TIMING_OP_ADVANCE && op != TIMING_OP_DRAIN) {
        return 0;
    }
    Writer::new(buf).bytes(&TIMING_MAGIC).u8(op).u64(time_ms);
    TIMING_ENTRY_LEN
}

/// Decode a timing entry body. Returns `(op, time_ms)` or `None` when
/// the prefix, op or length is wrong (unknown timing entries fail
/// closed at the consumer).
#[inline]
pub fn decode_time_entry(buf: &[u8]) -> Option<(u8, u64)> {
    if !has_timing_magic(buf) || buf.len() < TIMING_ENTRY_LEN {
        return None;
    }
    let mut r = Reader::new(buf, TIMING_ENTRY_LEN)?;
    r.skip(TIMING_MAGIC.len());
    let op = r.u8();
    if op != TIMING_OP_ADVANCE && op != TIMING_OP_DRAIN {
        return None;
    }
    Some((op, r.u64()))
}

/// `consensus` → `durability` quorum configuration, on raft's WAL-entry
/// channel. The durability ledger keeps no configuration of its own: it
/// tallies fsync acks under exactly the voter sets and site map that
/// consensus commits under, as this message states them.
///
/// Raft owes one at boot, after loading persisted metadata, on every
/// configuration change (a committed config entry or a snapshot's), and
/// on taking office, and writes no further WAL entry until the one owed is on the channel. The
/// configuration therefore sits in FIFO order with the entries whose acks
/// it governs.
///
/// Payload ([`QUORUM_CONFIG_LEN`] bytes):
///   `[current:u8][joint:u8][joint_active:u8][learners:u8][initial:u8]`
///   `[site_map:u32 LE][min_sites:u8][leader_term:u64 LE]`
///
/// The sets are [`super::types::NodeSet`] bitmasks; `current` is never
/// empty. `learners` receive the log but count toward no quorum.
/// `initial` is the group's configuration before any config entry, its
/// first `initial` replica ids. `site_map` packs `SITE_BITS` per replica
/// id; `min_sites` is the fewest distinct sites a quorum spans.
/// `leader_term` is the term this node leads, 0 when it leads none: the
/// ledger drops what it knew of the other replicas' fsyncs when it rises,
/// since the entries they covered may since have been replaced.
pub const MSG_QUORUM_CONFIG: u8 = 0x76;

/// One group's leader and configuration, on `consensus.leader_state`
/// beside [`MSG_LEADER_HINT`]: state, not an event. Each record is
/// complete and replaces the last one for its `partition_id`, so a
/// consumer keeps the newest and derives its quorum from the sets rather
/// than from parameters of its own. Every hosted group sends one at boot,
/// when its leader or term changes, when a configuration commits, and
/// when a learner catches up or falls behind.
///
/// Payload ([`MEMBERSHIP_STATE_LEN`] bytes):
///   `[partition_id:u16 LE][leader:u8 (0xFF = unknown)][term:u64 LE]`
///   `[membership: Membership][caught_up:u8][durability_mode:u8]`
///
/// `(membership.epoch, membership.config_index)` is the configuration's
/// version: it only rises, and the configuration is committed.
/// `caught_up` is the learners the leader would promote now, by its own
/// `catchup_lag_max` gate; 0 from any other replica, which cannot judge.
/// `durability_mode` is the `DUR_*` this replica commits under.
pub const MSG_MEMBERSHIP_STATE: u8 = 0x77;

/// `MSG_CLIENT_REJECT` status codes (status byte, after the conn_id /
/// correlation_id prefix depending on envelope variant).
pub const CLIENT_REJECT_THROTTLED: u8 = 0x01;
pub const CLIENT_REJECT_NOT_LEADER: u8 = 0x02;
pub const CLIENT_REJECT_STALE_EPOCH: u8 = 0x03;
pub const CLIENT_REJECT_FALLBACK: u8 = 0x04;
pub const CLIENT_REJECT_READ_UNSUPPORTED: u8 = 0x05;
/// The record's payload exceeds the largest proposal the log can
/// carry. Rejected at the gateway surface, before any bytes are
/// consumed downstream — truncating and proposing a prefix would
/// commit a corrupted entry while acking the client's full write.
pub const CLIENT_REJECT_TOO_LARGE: u8 = 0x06;
/// A write forwarded from a follower whose leader went silent before
/// saying whether it appended it: it may yet commit, or never. Only
/// the forwarding path answers this, and only when no node that led
/// the forward's term could say before its deadline — every other
/// refusal means "not appended" and is safe to retry.
pub const CLIENT_REJECT_OUTCOME_UNKNOWN: u8 = 0x07;
/// The leader's WAL is out of disk space: the write was not appended.
/// Retry after backoff; the leader frees space by snapshot and
/// compaction on its own (see `MSG_WAL_NO_SPACE`).
pub const CLIENT_REJECT_NO_SPACE: u8 = 0x08;

/// Inner reject body, independent of envelope variant: 10 bytes
/// `[status:u8][reserved:u8=0][retry_after_ms:u16 LE][entry_credits:i16 LE][byte_credits:i32 LE]`.
pub const CLIENT_REJECT_BODY_LEN: usize = 10;
/// `MSG_CLIENT_REJECT_INTERNAL` (throttle → codec) total payload size:
/// 8-byte correlation_id + 10-byte body.
pub const CLIENT_REJECT_INTERNAL_LEN: usize = 8 + CLIENT_REJECT_BODY_LEN;
/// `MSG_CLIENT_REJECT` wire payload size (codec → surface → peer):
/// 2-byte conn_id + 10-byte body.
pub const CLIENT_REJECT_WIRE_LEN: usize = 2 + CLIENT_REJECT_BODY_LEN;

/// Encode the 10-byte reject body. Used by both envelope variants.
/// `reserved` is repurposed as `leader_id` when
/// `status == CLIENT_REJECT_NOT_LEADER`. Pass `0` for every other status.
#[inline]
pub fn encode_client_reject_body(
    buf: &mut [u8; CLIENT_REJECT_BODY_LEN],
    status: u8,
    reserved: u8,
    retry_after_ms: u16,
    entry_credits: i16,
    byte_credits: i32,
) {
    Writer::new(buf)
        .u8(status)
        .u8(reserved)
        .u16(retry_after_ms)
        .i16(entry_credits)
        .i32(byte_credits);
}

/// Encode an internal reject envelope `[correlation_id:u64][body 10b]`.
#[inline]
pub fn encode_client_reject_internal(
    buf: &mut [u8; CLIENT_REJECT_INTERNAL_LEN],
    correlation_id: u64,
    status: u8,
    retry_after_ms: u16,
    entry_credits: i16,
    byte_credits: i32,
) {
    let mut body = [0u8; CLIENT_REJECT_BODY_LEN];
    encode_client_reject_body(
        &mut body,
        status,
        0,
        retry_after_ms,
        entry_credits,
        byte_credits,
    );
    Writer::new(buf).u64(correlation_id).bytes(&body);
}

/// Decode an internal reject envelope. Returns
/// `(correlation_id, status, retry_after_ms, entry_credits, byte_credits)`.
#[inline]
pub fn decode_client_reject_internal(buf: &[u8]) -> Option<(u64, u8, u16, i16, i32)> {
    let mut r = Reader::new(buf, CLIENT_REJECT_INTERNAL_LEN)?;
    let correlation_id = r.u64();
    let status = r.u8();
    r.skip(1); // reserved
    let retry = r.u16();
    let entry = r.i16();
    let byte = r.i32();
    Some((correlation_id, status, retry, entry, byte))
}

/// Encode a wire reject envelope `[conn_id:u16 LE][body 10b]`.
///
/// `reserved` carries `leader_id` when `status == CLIENT_REJECT_NOT_LEADER`,
/// otherwise pass 0.
#[inline]
pub fn encode_client_reject_wire(
    buf: &mut [u8; CLIENT_REJECT_WIRE_LEN],
    conn_id: ConnId,
    status: u8,
    reserved: u8,
    retry_after_ms: u16,
    entry_credits: i16,
    byte_credits: i32,
) {
    buf[..2].copy_from_slice(&conn_id.to_le_bytes());
    let mut body = [0u8; CLIENT_REJECT_BODY_LEN];
    encode_client_reject_body(
        &mut body,
        status,
        reserved,
        retry_after_ms,
        entry_credits,
        byte_credits,
    );
    buf[2..2 + CLIENT_REJECT_BODY_LEN].copy_from_slice(&body);
}

/// Emitted by consensus on its `proposal_assigned` output port for every
/// tagged proposal once the leader has assigned it a log index. Lets the
/// proposer (e.g. quantum/session_processor) bind a per-message correlation
/// id to the durable wal_index without relying on FIFO heuristics.
/// Payload:
/// `[correlation_id:u64 LE][partition_id:u16 LE][wal_index:u64 LE]` (18 bytes).
pub const MSG_PROPOSAL_ASSIGNED: u8 = 0x14;

// Persistence
pub const MSG_WAL_ENTRY: u8 = 0x20;
pub const MSG_FSYNC_ACK: u8 = 0x21;
pub const MSG_DURABILITY_PROOF: u8 = 0x22;
/// WAL entry random-access request from `replicator` (or any other
/// consumer that needs to read back a specific log index). Payload
/// (12 bytes): `[request_id:u32 LE][wal_index:u64 LE]`. The WAL
/// replies on `entry_reply` with `MSG_WAL_ENTRY_REPLY`. A zero-body
/// reply means the index is unknown / below the retention floor —
/// callers should fall back to a snapshot install.
pub const MSG_WAL_ENTRY_REQUEST: u8 = 0x29;
/// WAL entry random-access reply. Payload (20+ bytes):
/// `[request_id:u32 LE][term:u64 LE][index:u64 LE][body...]`. When
/// `body.is_empty()` the entry was not found at this WAL.
pub const MSG_WAL_ENTRY_REPLY: u8 = 0x2A;
/// Apply-pipeline reset notification emitted by `consensus` after a
/// snapshot install fast-forwards `commit_index`. Payload (16 bytes):
/// `[term:u64 LE][index:u64 LE]`. The pipeline must drop any pending
/// observer entries whose index <= reset index and bump its own
/// `apply_index` to the reset point.
pub const MSG_APPLY_PIPELINE_RESET: u8 = 0x2B;
/// WAL compaction request emitted by `consensus` after a snapshot
/// install or post-snapshot trim. Payload (8 bytes):
/// `[before_index:u64 LE]`. WAL deletes segments whose max-index <
/// `before_index` and trims its in-memory offset map.
pub const MSG_WAL_COMPACT_BEFORE: u8 = 0x2C;
/// WAL → consensus boot-time replay-complete signal. Emitted exactly once
/// after the WAL finishes its replay scan (PHASE_REPLAY → NORMAL), carrying
/// the EXACT on-disk high-water it reconstructed. Payload
/// (`REPLAY_COMPLETE_LEN` = 25 bytes): `[term:u64 LE][high_water_index:u64
/// LE][flags:u8][first_index:u64 LE]` (the first 16 via
/// `encode_term_index`). `first_index` is the oldest entry the log still
/// holds when a snapshot holds everything before it, else 0: apply can
/// start no lower. `flags` bit 0
/// (`REPLAY_FLAG_SKIPPED`) says replay stopped at a mid-log fault with
/// non-empty segments beyond it — entries past the high-water were lost,
/// not merely torn off the tail; raft then enters its repairing posture. On a crash-recovery boot raft loads only a
/// THROTTLED durable hint from its metadata slots (`META_PERSIST_STRIDE`),
/// which lags the WAL's true replayed high-water; resuming at the stale hint
/// makes new post-recovery appends collide with the replayed index space.
/// raft HOLDS proposal intake until this signal arrives, then resumes
/// `last_log_index` at `high_water_index`; what is committed, only a leader says. This needs
/// its OWN dedicated edge — it CANNOT ride the shared `wal.flushed` fan-out
/// (which also feeds durability; a one-shot signal there is consumed by the
/// wrong consumer and the boot deadlocks).
pub const MSG_WAL_REPLAY_COMPLETE: u8 = 0x2D;
/// `MSG_WAL_REPLAY_COMPLETE` payload length.
pub const REPLAY_COMPLETE_LEN: usize = 25;
/// `MSG_WAL_REPLAY_COMPLETE` flags bit: replay skipped non-empty segments
/// past a mid-log fault.
pub const REPLAY_FLAG_SKIPPED: u8 = 0x01;
/// consensus → WAL log-suffix truncation (Raft §5.3 conflict repair).
/// Emitted by a follower when an AppendEntries reveals a divergent suffix:
/// every entry strictly AFTER `keep_through_index` must be discarded before
/// the leader's entries can be appended. Payload (12 bytes):
/// `[keep_through_index:u64 LE][request_id:u32 LE]`. The WAL seeks the live
/// segment to the end of `keep_through_index`, writes a zero-length
/// terminator frame so replay stops there, fsyncs, retires every discarded
/// segment above the keep point, and only THEN publishes its own high-water
/// and answers `MSG_WAL_TRUNCATE_ACK`.
///
/// The request is a REQUEST, not a fact: raft keeps its old tip and refuses
/// conflicting AppendEntries until the correlated ack arrives. A repeat of
/// the same `(keep_through_index, request_id)` is idempotent.
///
/// SAFETY: raft never emits this for `keep_through_index < commit_index` —
/// committed entries are immutable, so truncation can only ever touch the
/// uncommitted tail. Shares the `wal.compact_before` control channel.
pub const MSG_WAL_TRUNCATE_AFTER: u8 = 0x2E;
/// Length of the `MSG_WAL_TRUNCATE_AFTER` payload.
pub const WAL_TRUNCATE_AFTER_LEN: usize = 12;

/// WAL → consensus truncation outcome, correlated by `request_id`.
/// Payload (13 bytes): `[keep_through_index:u64 LE][request_id:u32 LE]
/// [durable:u8]`.
///
/// `durable = 1` means every part of the truncation reached stable storage:
/// the retained prefix, the terminator frame, the required fsync, and any
/// segment retirement. Only then may raft rewind its tip and accept
/// replacement entries. `durable = 0` means nothing was published — the WAL's
/// own high-water is unchanged and a retry is a clean repeat.
///
/// Rides the `wal.flushed` channel alongside `MSG_FSYNC_ACK`.
pub const MSG_WAL_TRUNCATE_ACK: u8 = 0x25;
/// Length of the `MSG_WAL_TRUNCATE_ACK` payload.
pub const WAL_TRUNCATE_ACK_LEN: usize = 13;

/// Encode the `MSG_WAL_TRUNCATE_AFTER` payload.
#[inline]
pub fn encode_wal_truncate_after(
    buf: &mut [u8; WAL_TRUNCATE_AFTER_LEN],
    keep_through_index: u64,
    request_id: u32,
) {
    Writer::new(buf).u64(keep_through_index).u32(request_id);
}

/// Decode the `MSG_WAL_TRUNCATE_AFTER` payload.
#[inline]
pub fn decode_wal_truncate_after(buf: &[u8]) -> Option<(u64, u32)> {
    let mut r = Reader::new(buf, WAL_TRUNCATE_AFTER_LEN)?;
    Some((r.u64(), r.u32()))
}

/// Encode the `MSG_WAL_TRUNCATE_ACK` payload.
#[inline]
pub fn encode_wal_truncate_ack(
    buf: &mut [u8; WAL_TRUNCATE_ACK_LEN],
    keep_through_index: u64,
    request_id: u32,
    durable: bool,
) {
    Writer::new(buf)
        .u64(keep_through_index)
        .u32(request_id)
        .u8(durable as u8);
}

/// Decode the `MSG_WAL_TRUNCATE_ACK` payload.
#[inline]
pub fn decode_wal_truncate_ack(buf: &[u8]) -> Option<(u64, u32, bool)> {
    let mut r = Reader::new(buf, WAL_TRUNCATE_ACK_LEN)?;
    Some((r.u64(), r.u32(), r.bool()))
}

/// `durability` → `consensus` continuity rejection. Emitted when the WAL is
/// handed an entry whose index is not `wal_current_index + 1`, i.e. raft's log
/// has diverged from what the WAL actually holds. Payload (8 bytes):
/// `[expected_index:u64 LE]` — the index the WAL will accept next.
///
/// A successful `channel_write_msg` is NOT an acknowledgement that the WAL
/// took the entry — it only means the frame entered the WAL's input channel.
/// The continuity check runs inside the WAL after that call returns, so this
/// message is raft's only signal that an entry it counted was never
/// persisted. Raft must resync its tip down to `expected_index - 1` and
/// replay from there; without it the WAL's sticky fail-closed latch wedges
/// the node silently.
pub const MSG_WAL_REJECT: u8 = 0x2F;

/// WAL → consensus, on the `flushed` edge: whether the WAL is out of disk
/// space. Payload `[full:u8]` (`WAL_NO_SPACE_LEN`), 1 = full, 0 = space
/// again. Sent on every change and re-sent each second while full, since
/// one frame can be lost across the bridge. A full leader refuses tagged
/// writes `CLIENT_REJECT_NO_SPACE` and takes no untagged ones: they wait
/// out the stall limit and are dropped.
pub const MSG_WAL_NO_SPACE: u8 = 0x35;
/// `MSG_WAL_NO_SPACE` payload length.
pub const WAL_NO_SPACE_LEN: usize = 1;

/// Encode / decode the 8-byte `MSG_WAL_REJECT` payload.
#[inline]
pub fn encode_wal_reject(buf: &mut [u8; 8], expected_index: u64) {
    Writer::new(buf).u64(expected_index);
}

#[inline]
pub fn decode_wal_reject(buf: &[u8]) -> Option<u64> {
    Some(Reader::new(buf, 8)?.u64())
}

/// `MSG_WAL_ENTRY_REQUEST` payload size (12 bytes).
pub const WAL_ENTRY_REQUEST_LEN: usize = 12;
/// Fixed header size of `MSG_WAL_ENTRY_REPLY` (28 bytes); body follows.
/// `[request_id:u32][term:u64][index:u64][prev_term:u64]`. `prev_term` is the
/// term of the entry at `index-1` (0 if `index<=1` or not resident) so the
/// replicator can build a catch-up AppendEntries with the CORRECT
/// `prev_log_term` — guessing it (e.g. reusing `term`) causes a follower to
/// see a spurious term conflict at a term boundary and wrongly truncate.
pub const WAL_ENTRY_REPLY_HDR: usize = 28;

#[inline]
pub fn encode_wal_entry_request(
    buf: &mut [u8; WAL_ENTRY_REQUEST_LEN],
    request_id: u32,
    wal_index: u64,
) {
    Writer::new(buf).u32(request_id).u64(wal_index);
}

#[inline]
pub fn decode_wal_entry_request(buf: &[u8]) -> Option<(u32, u64)> {
    let mut r = Reader::new(buf, WAL_ENTRY_REQUEST_LEN)?;
    let request_id = r.u32();
    let wal_index = r.u64();
    Some((request_id, wal_index))
}

#[inline]
pub fn encode_wal_entry_reply_hdr(
    buf: &mut [u8; WAL_ENTRY_REPLY_HDR],
    request_id: u32,
    term: u64,
    index: u64,
    prev_term: u64,
) {
    Writer::new(buf)
        .u32(request_id)
        .u64(term)
        .u64(index)
        .u64(prev_term);
}

#[inline]
pub fn decode_wal_entry_reply(buf: &[u8]) -> Option<(u32, u64, u64, u64, usize)> {
    let mut r = Reader::new(buf, WAL_ENTRY_REPLY_HDR)?;
    let request_id = r.u32();
    let term = r.u64();
    let index = r.u64();
    let prev_term = r.u64();
    Some((request_id, term, index, prev_term, WAL_ENTRY_REPLY_HDR))
}
/// Per-entry committed envelope emitted on `consensus.committed_entries`.
/// Payload: the [`COMMITTED_ENTRY_HDR`]-byte prefix
/// `[partition_id:u16 LE][term:u64 LE][index:u64 LE]`, then the body
/// (use [`decode_committed_entry_hdr`]). Same body bytes the
/// proposer originally submitted via `MSG_CLIENT_PROPOSAL` (or, for
/// tagged proposals, after the 8-byte correlation_id is stripped). The
/// stream is in strict commit-index order within each partition, and
/// holds only entries at or below the partition's commit index.
/// Consumers MUST treat the body as opaque.
pub const MSG_COMMITTED_ENTRY: u8 = 0x24;

// Control plane
pub const MSG_CP_PROOF: u8 = 0x30;
pub const MSG_CACHE_STATE: u8 = 0x31;
pub const MSG_FALLBACK_SIGNAL: u8 = 0x32;
pub const MSG_READ_PERMIT: u8 = 0x33;

// Flow control
pub const MSG_THROTTLE_CREDITS: u8 = 0x40;
pub const MSG_THROTTLE_ENVELOPE: u8 = 0x41;
/// How far behind a leader's followers and its own disk are, in entries:
/// `[replication:u32][durability:u32]`. Repeated while either is non-zero;
/// silence means neither is.
pub const MSG_LAG_SIGNAL: u8 = 0x42;
/// Additive wall-clock refill: `[entry_grant:i32][byte_grant:i32]
/// [entry_capacity:i32][byte_capacity:i32]`.
pub const MSG_THROTTLE_REFILL: u8 = 0x43;

// Snapshot
pub const MSG_SNAPSHOT_CHUNK: u8 = 0x50;
pub const MSG_SNAPSHOT_MANIFEST: u8 = 0x51;
/// `[term:u64][index:u64]`. On durability's trigger port: capture at
/// that point. On consensus' `snapshot_request` port (beside
/// `MSG_SNAPSHOT_INSTALL_REQUEST`): an applied `ADMIN_OP_SNAPSHOT`,
/// carrying raft's `(term, commit)`; durability captures at its WAL
/// high-water, as a rotation does.
pub const MSG_SNAPSHOT_TRIGGER: u8 = 0x52;
/// InstallSnapshot RPC (leader → follower). Payload header (33 bytes):
/// `[term:u64][last_included_index:u64][last_included_term:u64][offset:u64][done:u8][data...]`
/// `done == 1` marks the final chunk. Until then the follower accumulates
/// `data` at `offset` into a per-source buffer.
pub const MSG_INSTALL_SNAPSHOT: u8 = 0x53;
/// Follower → leader response. Payload (9 bytes): `[term:u64][success:u8]`.
pub const MSG_INSTALL_SNAPSHOT_RESP: u8 = 0x54;
/// Internal signal `durability` → `consensus` when an install
/// finishes locally. Payload (24 bytes):
/// `[term:u64][last_included_index:u64][last_included_term:u64]`.
pub const MSG_SNAPSHOT_INSTALLED: u8 = 0x55;
/// `replicator` → `durability` on-demand catch-up trigger. The replicator
/// emits this when a follower's `next_index` falls below the leader's WAL
/// retention floor (a NOT_FOUND `MSG_WAL_ENTRY_REPLY` is the canonical
/// signal). Payload (17 bytes):
/// `[target_replica_id:u8][commit_index:u64][leader_term:u64]` — the
/// replica to install, the leader's commit index, and its current term,
/// which is the install frame's `term`. `durability`
/// answers with `MSG_INSTALL_SNAPSHOT` at that commit index: a follower
/// adopts the installed index as committed, and a manifest's own index is
/// only where a rotation reached. A snapshot carrying state is at an
/// applied index and ships there.
pub const MSG_SNAPSHOT_INSTALL_REQUEST: u8 = 0x56;
/// Length of the `MSG_SNAPSHOT_INSTALL_REQUEST` payload.
pub const SNAPSHOT_INSTALL_REQUEST_LEN: usize = 17;

/// Encode the `MSG_SNAPSHOT_INSTALL_REQUEST` payload.
#[inline]
pub fn encode_snapshot_install_request(
    buf: &mut [u8; SNAPSHOT_INSTALL_REQUEST_LEN],
    target: u8,
    commit_index: u64,
    leader_term: u64,
) {
    Writer::new(buf)
        .u8(target)
        .u64(commit_index)
        .u64(leader_term);
}

/// `(target, commit_index, leader_term)`, or `None` on a short frame.
#[inline]
pub fn decode_snapshot_install_request(buf: &[u8]) -> Option<(u8, u64, u64)> {
    let mut r = Reader::new(buf, SNAPSHOT_INSTALL_REQUEST_LEN)?;
    Some((r.u8(), r.u64(), r.u64()))
}

/// durability → replicator: one install frame for ONE peer — `[target:u8]`
/// then a `MSG_INSTALL_SNAPSHOT` payload. The replicator sends it to that
/// peer alone as `MSG_INSTALL_SNAPSHOT`: the route travels with the frame,
/// so a transfer to one peer is never broadcast to all, nor misrouted by
/// another request raised meanwhile.
pub const MSG_INSTALL_SNAPSHOT_TO: u8 = 0x5F;

/// The most body one install frame of a portable transfer carries: a
/// frame must arrive whole through every hop's carry bound
/// (`MAX_ENTRY_BODY` + 64), header included.
pub const XFER_CHUNK_BODY: usize = 2048;

/// TLS peer identity from the foundation `tls` module to
/// `peer_router` and `operations`' RBAC. Fired once per accepted or
/// established TLS session. A consumer keys the connection's
/// authorisation from this record and refuses to honour any in-band
/// plaintext handshake that disagrees.
///
/// The record is fluxor's — `modules/foundation/tls/mod.rs` owns the
/// format and this is a mirror of it, not a second definition.
///
/// It names no clustor replica, and must not: fluxor has no notion of
/// a replica, so any replica id the transport wrote would be a
/// constant standing in for a value it cannot know. The replica id is
/// derived where it IS known — from the peer's own handshake,
/// cross-checked against the fingerprint below.
///
/// Payload (variable):
///   `[session_id:u32 LE]
///    [verification_result:u8]
///    [credential_kind:u8]
///    [profile_id:u16 LE]
///    [not_before:u64 LE][not_after:u64 LE]
///    [verification_flags:u32 LE]
///    [key_fp_alg:u8][key_fp_len:u8]
///    [principal_len:u16 LE]
///    [key_fingerprint:key_fp_len][principal:principal_len]`
///
/// `verification_result != PEER_RESULT_OK` clears any previously
/// bound identity for the connection: the peer offered no usable
/// credential, or one that failed a check the profile required.
pub const MSG_PEER_IDENTITY: u8 = 0xC8;

/// `[digest:32]` — the sender's `surface::CLUSTOR_SURFACE_DIGEST`, sent by
/// `peer_router` on a peer link once it binds a replica, after the 3-byte
/// identity frame, as a partitioned record (partition 0). A link carries
/// no raft record until the peer's digest has arrived and equals ours
/// (`peer_router/surface_gate.rs`).
pub const MSG_PEER_SURFACE: u8 = 0xC9;
pub const PEER_SURFACE_LEN: usize = 32;

/// `MSG_PEER_IDENTITY` fixed payload size; fingerprint and principal
/// follow.
pub const PEER_IDENTITY_HDR: usize = 4 + 1 + 1 + 2 + 8 + 8 + 4 + 1 + 1 + 2;

/// Every check the profile demanded passed.
pub const PEER_RESULT_OK: u8 = 0;

/// The peer's certificate chain was validated to a configured anchor.
pub const PEER_CHECK_CHAIN: u32 = 0x0000_0001;
/// The SAN was parsed and matched the profile's name rule.
pub const PEER_CHECK_SAN: u32 = 0x0000_0008;
/// The peer proved possession of the key its credential names.
pub const PEER_CHECK_KEY_POSSESSION: u32 = 0x0000_0010;
/// The peer's key matched one of the profile's configured pins.
pub const PEER_CHECK_PINNED: u32 = 0x0000_0020;
/// The checks that authenticate a key: a CA profile validates its chain,
/// the pinned profile matches it against a pin. Either, with key
/// possession, makes the fingerprint an identity.
pub const PEER_CHECK_AUTHENTICATED: u32 = PEER_CHECK_CHAIN | PEER_CHECK_PINNED;

/// A decoded `MSG_PEER_IDENTITY`, with offsets rather than slices so
/// a caller can copy out of its own scratch buffer without holding a
/// borrow across the copy.
pub struct PeerIdentity {
    pub session_id: u32,
    pub result: u8,
    /// End of the credential's validity, Unix seconds (0: none stated).
    pub not_after: u64,
    pub flags: u32,
    /// Offset and length of the key fingerprint within the payload.
    pub fingerprint_at: usize,
    pub fingerprint_len: usize,
    /// Offset and length of the principal name. Empty unless the
    /// chain and the SAN were both verified — fluxor drops the name
    /// rather than report one it did not establish.
    pub principal_at: usize,
    pub principal_len: usize,
}

impl PeerIdentity {
    /// Whether this record establishes an identity worth binding: the
    /// profile's checks passed, the peer proved it holds the key, and the
    /// key was authenticated — its chain reached an anchor, or it matched
    /// a configured pin. A fingerprint without those is a value copied
    /// off a certificate anyone could present.
    #[inline]
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.result == PEER_RESULT_OK
            && (self.flags & PEER_CHECK_KEY_POSSESSION) != 0
            && (self.flags & PEER_CHECK_AUTHENTICATED) != 0
    }

    /// Whether the principal name may be used to authorize. A name is
    /// an authority's statement: it requires everything `is_established`
    /// does, a validated chain, and a verified SAN. A pin authenticates
    /// a key, not a name.
    #[inline]
    #[must_use]
    pub fn has_principal(&self) -> bool {
        self.is_established()
            && (self.flags & PEER_CHECK_CHAIN) != 0
            && (self.flags & PEER_CHECK_SAN) != 0
            && self.principal_len > 0
    }

    /// The app-facing connection id this session's frames carry: the
    /// low 16 bits of the transport session id (see [`ConnId`]).
    #[inline]
    #[must_use]
    pub fn conn_id(&self) -> ConnId {
        (self.session_id & 0xFFFF) as ConnId
    }

    /// The session generation the transport numbered this session with
    /// (the high half of the session id; 0: none). It matches the one the
    /// session's `MSG_ACCEPTED` / `MSG_CONNECTED` carried.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u16 {
        (self.session_id >> 16) as u16
    }
}

#[inline]
#[must_use]
pub fn decode_peer_identity(buf: &[u8]) -> Option<PeerIdentity> {
    let mut r = Reader::new(buf, PEER_IDENTITY_HDR)?;
    let session_id = r.u32();
    let result = r.u8();
    // `credential_kind:u8`, `profile_id:u16`, `not_before:u64`.
    r.skip(1 + 2 + 8);
    let not_after = r.u64();
    let flags = r.u32();
    r.skip(1); // key_fp_alg
    let fingerprint_len = r.u8() as usize;
    let principal_len = r.u16() as usize;
    let fingerprint_at = PEER_IDENTITY_HDR;
    let principal_at = fingerprint_at + fingerprint_len;
    if buf.len() < principal_at + principal_len {
        return None;
    }
    Some(PeerIdentity {
        session_id,
        result,
        not_after,
        flags,
        fingerprint_at,
        fingerprint_len,
        principal_at,
        principal_len,
    })
}

/// The widest fingerprint [`encode_peer_identity`] carries (SHA-256).
pub const PEER_IDENTITY_FP_MAX: usize = 32;

/// `MSG_PEER_IDENTITY` result for a session that established no
/// identity (the transport's `NO_CREDENTIAL`).
pub const PEER_RESULT_NO_CREDENTIAL: u8 = 1;

/// Encode a `MSG_PEER_IDENTITY` payload re-keyed to `session_id`: an
/// established key `fp` (SHA-256 fingerprint of an mTLS certificate's
/// key) with `checks`, the `PEER_CHECK_*` bits the transport reported
/// ran for it, or — with `fp` `None` — no identity, which clears any
/// binding the id held. The checks are carried, not asserted: the
/// record says what the handshake established, and a consumer judges it
/// by `is_established`. No principal is carried. `out` holds at least
/// `PEER_IDENTITY_HDR + PEER_IDENTITY_FP_MAX`; returns the payload length.
pub fn encode_peer_identity(
    out: &mut [u8],
    session_id: u32,
    fp: Option<&[u8]>,
    checks: u32,
    not_after: u64,
) -> usize {
    let fp = fp.map_or(&[][..], |f| &f[..f.len().min(PEER_IDENTITY_FP_MAX)]);
    // `(result, credential_kind, flags, key_fp_alg)`
    let (result, kind, flags, alg) = if fp.is_empty() {
        (PEER_RESULT_NO_CREDENTIAL, 0, 0, 0)
    } else {
        (PEER_RESULT_OK, 1, checks, 1)
    };
    Writer::new(out)
        .u32(session_id)
        .u8(result)
        .u8(kind)
        .u16(0) // profile_id
        .u64(0) // not_before
        .u64(not_after)
        .u32(flags)
        .u8(alg)
        .u8(fp.len() as u8)
        .u16(0) // principal_len
        .bytes(fp);
    PEER_IDENTITY_HDR + fp.len()
}

/// State-machine snapshot chunk sent from a downstream consumer to
/// `durability` (export path) or from `durability` to the
/// downstream consumer (install path). Payload (28+ bytes):
/// `[term:u64 LE][last_included_index:u64 LE][offset:u64 LE]
///  [done:u8][stream_id:u24 LE][body...]`. The body is opaque — only
/// the producing consumer knows how to interpret it. On the export path
/// `stream_id` echoes the request's `capture_id`; on the install path it
/// is 0.
///
/// Every frame between `durability` and a consumer (`MSG_APP_SNAPSHOT_*`,
/// both directions) travels in the 5-byte partitioned envelope, whatever
/// the number of partitions, and the envelope alone names the partition.
pub const MSG_APP_SNAPSHOT_CHUNK: u8 = 0x57;
/// Snapshot-export trigger from `durability` to a downstream
/// consumer. Payload (20 bytes):
/// `[term:u64 LE][last_included_index:u64 LE][capture_id:u32 LE]`, the id
/// 24 bits wide. The consumer
/// responds by emitting one or more `MSG_APP_SNAPSHOT_CHUNK` messages
/// back on its `snapshot_export` port, each carrying the id, the last with
/// `done = 1`. A chunk under any other id is a capture given up on.
pub const MSG_APP_SNAPSHOT_REQUEST: u8 = 0x58;
/// "Discard current state, replay from incoming chunks" signal from
/// `durability` to a downstream consumer after `MSG_APP_SNAPSHOT_CHUNK`
/// install begins for a snapshot ahead of the consumer's current
/// `apply_index`. Payload (16 bytes):
/// `[term:u64 LE][last_included_index:u64 LE]`.
pub const MSG_APP_SNAPSHOT_RESET: u8 = 0x59;

/// "The exported snapshot is now DURABLE" signal from `durability` to a
/// downstream consumer, emitted only after the snapshot body has been
/// written crash-atomically (`write_snapshot_durable`) AND its boot
/// pointer persisted — i.e. exactly when raft is told the local snapshot
/// is durable and the WAL compaction floor advances. Payload (16 bytes):
/// `[term:u64 LE][last_included_index:u64 LE]`.
///
/// This is the acknowledgement an app worker needs before it may advance
/// any garbage-collection floor past `last_included_index`: a consumer
/// that trusts its own export COMPLETION instead can advance the GC floor
/// onto state a crash-before-durable would force WAL replay to read as
/// compacted-away. The signal is leader-local (the durable snapshot is a
/// per-node fact); a follower learns durability through install, not this.
pub const MSG_APP_SNAPSHOT_DURABLE: u8 = 0x5B;

/// app → durability: an install of a PORTABLE body completed and the state
/// is resident (lattice-defined; mirrored, not renumbered). Payload:
/// `[applied_index:u64 LE]`. A follower's durability
/// tells raft a peer install landed only once this names its index.
pub const MSG_APP_SNAPSHOT_INSTALLED: u8 = 0x5C;

/// durability → app: export a PORTABLE copy of the state for a peer's
/// install. Payload `[term:u64 LE][index:u64 LE][xfer_id:u32 LE]`; the app
/// answers on its snapshot body port with `MSG_APP_SNAPSHOT_EXPORT_CHUNK`s.
/// The local capture (`MSG_APP_SNAPSHOT_REQUEST`) may answer with a body
/// only its own store can adopt; this one carries the state.
pub const MSG_APP_SNAPSHOT_EXPORT_REQUEST: u8 = 0x5D;

/// app → durability: one chunk of a portable export — the
/// `APP_SNAPSHOT_HDR` header (`[term][index][offset][done][stream_id]`, the
/// id being the request's `xfer_id`, low 24 bits) then at most
/// `XFER_CHUNK_BODY` bytes. `(term, index)` labels the copy: the position
/// the app had applied when it began, committed by construction.
pub const MSG_APP_SNAPSHOT_EXPORT_CHUNK: u8 = 0x5E;

/// `MSG_APP_SNAPSHOT_CHUNK` fixed header size (28 bytes); body follows.
pub const APP_SNAPSHOT_HDR: usize = 28;
/// The most body one chunk of a local capture or of an image carries. A
/// consumer is sent images in pieces this long, whatever length it
/// exported them in.
pub const APP_SNAPSHOT_CHUNK_BODY: usize = 4096;
/// The longest payload on the app snapshot ports: what a consumer's
/// receive buffer holds.
pub const APP_SNAPSHOT_FRAME_MAX: usize = APP_SNAPSHOT_HDR + APP_SNAPSHOT_CHUNK_BODY;

#[inline]
pub fn encode_app_snapshot_chunk(
    buf: &mut [u8],
    term: u64,
    last_included_index: u64,
    offset: u64,
    done: bool,
    stream_id: u32,
    body: &[u8],
) -> usize {
    let total = APP_SNAPSHOT_HDR + body.len();
    if buf.len() < total {
        return 0;
    }
    Writer::new(buf)
        .u64(term)
        .u64(last_included_index)
        .u64(offset)
        .u8(done as u8)
        .bytes(&stream_id.to_le_bytes()[..3]);
    if !body.is_empty() {
        buf[APP_SNAPSHOT_HDR..total].copy_from_slice(body);
    }
    total
}

#[inline]
pub fn decode_app_snapshot_chunk(buf: &[u8]) -> Option<(u64, u64, u64, bool, usize)> {
    let mut r = Reader::new(buf, APP_SNAPSHOT_HDR)?;
    let term = r.u64();
    let idx = r.u64();
    let offset = r.u64();
    let done = r.bool();
    Some((term, idx, offset, done, APP_SNAPSHOT_HDR))
}

/// The capture or transfer an export-path chunk answers: the id its
/// request carried, 24 bits.
#[inline]
pub fn app_snapshot_stream_id(buf: &[u8]) -> Option<u32> {
    let b = buf.get(25..APP_SNAPSHOT_HDR)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], 0]))
}

/// `MSG_APP_SNAPSHOT_REQUEST` and `MSG_APP_SNAPSHOT_EXPORT_REQUEST`
/// payload: `[term:u64 LE][index:u64 LE][stream_id:u32 LE]`.
pub const APP_CAPTURE_REQUEST_LEN: usize = 20;

#[inline]
pub fn encode_app_capture_request(
    term: u64,
    index: u64,
    stream_id: u32,
) -> [u8; APP_CAPTURE_REQUEST_LEN] {
    let mut b = [0u8; APP_CAPTURE_REQUEST_LEN];
    b[..8].copy_from_slice(&term.to_le_bytes());
    b[8..16].copy_from_slice(&index.to_le_bytes());
    b[16..].copy_from_slice(&stream_id.to_le_bytes());
    b
}

/// `[term:u64][last_included_index:u64][last_included_term:u64]
/// [offset:u64][done:u8][membership:24]`, then the data: the snapshot's
/// configuration travels with every chunk, so the install that ends the
/// stream knows it.
pub const INSTALL_SNAPSHOT_HDR: usize = 33 + MEMBERSHIP_LEN;

#[inline]
#[expect(clippy::too_many_arguments, reason = "one wire header's fields")]
pub fn encode_install_snapshot(
    buf: &mut [u8],
    term: u64,
    last_included_index: u64,
    last_included_term: u64,
    offset: u64,
    done: bool,
    membership: Membership,
    data: &[u8],
) -> usize {
    let total = INSTALL_SNAPSHOT_HDR + data.len();
    if buf.len() < total {
        return 0;
    }
    Writer::new(buf)
        .u64(term)
        .u64(last_included_index)
        .u64(last_included_term)
        .u64(offset)
        .u8(if done { 1 } else { 0 })
        .bytes(&membership.encode());
    if !data.is_empty() {
        buf[INSTALL_SNAPSHOT_HDR..total].copy_from_slice(data);
    }
    total
}

/// An install chunk's header: `(term, last_idx, last_term, offset, done,
/// membership)` and where the data begins.
pub type InstallSnapshotHdr = (u64, u64, u64, u64, bool, Membership, usize);

#[inline]
pub fn decode_install_snapshot(buf: &[u8]) -> Option<InstallSnapshotHdr> {
    let mut r = Reader::new(buf, INSTALL_SNAPSHOT_HDR)?;
    let term = r.u64();
    let last_idx = r.u64();
    let last_term = r.u64();
    let offset = r.u64();
    let done = r.bool();
    let membership = Membership::decode(&buf[33..INSTALL_SNAPSHOT_HDR])?;
    Some((
        term,
        last_idx,
        last_term,
        offset,
        done,
        membership,
        INSTALL_SNAPSHOT_HDR,
    ))
}

/// `MSG_SNAPSHOT_INSTALLED` payload: `[term:u64][last_included_index:u64]
/// [last_included_term:u64][membership:24][basis:u8]`. The membership is
/// the configuration as of the snapshot's index, which a replica
/// installing it past config entries it never applied adopts. The last
/// byte (`SNAPSHOT_*` bits) says why the index is known to be committed.
/// With neither bit set it is not: a replica's own manifest marks the log
/// position a rotation reached, which may run ahead of commit, so it can
/// only raise the compaction floor as far as commit already stands.
pub const SNAPSHOT_INSTALLED_LEN: usize = 24 + MEMBERSHIP_LEN + 1;
/// The snapshot carries application state, now held. State is captured at
/// an applied index.
pub const SNAPSHOT_HAS_STATE: u8 = 1 << 0;
/// A leader sent it, at its commit index.
pub const SNAPSHOT_FROM_LEADER: u8 = 1 << 1;

#[inline]
pub fn encode_snapshot_installed(
    buf: &mut [u8; SNAPSHOT_INSTALLED_LEN],
    term: u64,
    last_included_index: u64,
    last_included_term: u64,
    membership: Membership,
    basis: u8,
) {
    Writer::new(buf)
        .u64(term)
        .u64(last_included_index)
        .u64(last_included_term)
        .bytes(&membership.encode())
        .u8(basis);
}

/// `(term, last_included_index, last_included_term, membership, basis)`,
/// or `None` on a short frame.
#[inline]
pub fn decode_snapshot_installed(buf: &[u8]) -> Option<(u64, u64, u64, Membership, u8)> {
    let mut r = Reader::new(buf, SNAPSHOT_INSTALLED_LEN)?;
    let term = r.u64();
    let last_idx = r.u64();
    let last_term = r.u64();
    let membership = Membership::decode(&buf[24..24 + MEMBERSHIP_LEN])?;
    let basis = buf[24 + MEMBERSHIP_LEN];
    Some((term, last_idx, last_term, membership, basis))
}

// Key management
pub const MSG_DEK_EPOCH: u8 = 0x60;
pub const MSG_CERT_REFRESH: u8 = 0x61;

// Operations
/// `[ready:u8]`, on `operations.readyz`.
pub const MSG_READYZ: u8 = 0x71;
/// The `/why` body ([`WHY_LEN`] bytes), on `operations.why`.
pub const MSG_WHY: u8 = 0x72;
/// One hosted partition's [`state::PartitionState`], on
/// `consensus.partition_state`.
pub const MSG_PARTITION_STATE: u8 = 0x78;
/// Why a partition's logical time is not advancing on this node, from
/// `session_directory.timing_state` once a second:
/// `[partition_id:u16 LE][reason:u8 (TIMING_PAUSE_*)]`
/// ([`state::encode_timing_state`]).
pub const MSG_TIMING_STATE: u8 = 0x7A;
/// One admission decision, on `operations.audit_events`:
/// `[authorized:u8][role:u8][conn_id:u16 LE]`.
pub const MSG_ADMIN_AUDIT: u8 = 0x7B;

/// App-facing client connection id on the cleartext lane: the
/// peer_router connection-table slot index, carried as `u16 LE` on the
/// wire in every `MSG_CLIENT_FRAME`, `MSG_CONN_CLOSED`,
/// `MSG_CONN_CLOSE_REQUEST`, `MSG_CLIENT_REJECT` and
/// `MSG_CLIENT_READ_REQUEST` payload. The protocol stacks in front of
/// the router conform to this width byte for byte.
pub type ConnId = u16;

/// Multiplexed client record on the cleartext path. Payload is
/// `[conn_id:u16 LE][raw client bytes]`. peer_router wraps every
/// cleartext write in this length-delimited envelope so records from
/// different conn_ids never coalesce on the byte-FIFO channel (a raw
/// write per record loses the per-record boundary and the next conn_id
/// bytes are misread as stream data, silently dropping that connection).
/// Consumers demarcate with `channel_read_msg`. The id is fixed here
/// and a protocol stack in front of this router conforms to it;
/// changing it silently breaks every one of them, so it does not move.
pub const MSG_CLIENT_FRAME: u8 = 0xEA;

/// Transport-level connection-closed notice on the cleartext lane.
/// Payload `[conn_id:u16 LE]`. peer_router emits it when a CLIENT socket
/// closes so a downstream consumer can release per-connection state
/// deterministically rather than leaking it until a timeout. The id is
/// fixed here; a consumer that does not care ignores the msg_type (the
/// gateway does).
pub const MSG_CONN_CLOSED: u8 = 0xEB;
/// The client at the far end of a connection, on the `cleartext` chain
/// ahead of its first [`MSG_CLIENT_FRAME`]: `[conn_id:u16 LE][family:u8]
/// [addr:16][port:u16 LE]` — the transport's `MSG_PEER`, relabelled with
/// the router's client id. Emitted only under `peer_router`'s
/// `forward_peer: 1`, for a consumer that names a connection by its
/// client (Quantum's MQTT anchor, matching a connection the transport
/// moved to it); never for a link the router dialled or a peer replica
/// identified on.
pub const MSG_CLIENT_PEER: u8 = 0xED;
/// A client connection's mirrored output horizon, on the `cleartext`
/// chain in order with its frames: `[conn_id:u16 LE][bytes_through:u64
/// LE]` — the transport's `MSG_CURSOR_HORIZON` (how many of the bytes written to
/// the connection its standby holds), relabelled with the router's client
/// id. Emitted only under `peer_router`'s `forward_peer: 1`; never for a
/// replica link.
pub const MSG_CLIENT_HORIZON: u8 = 0xEE;
/// A client connection's deliveries are consumed, on the `client_resp`
/// lane in order with its responses: `[conn_id:u16 LE][consumer_cursor:
/// u64 LE][in_bytes:u64 LE]` — relayed unchanged to the transport as its
/// `CMD_CURSOR_DELIVERED`, under the transport's conn id. `in_bytes` is how many
/// of the connection's clear bytes, from its start, the consumer has
/// consumed (it may fall inside a record), so nothing still in flight is
/// acknowledged with them; the cursor is the consumer's own position
/// there, opaque to the transport, which mirrors both and hands them to
/// the consumer that resumes the stream after a takeover
/// ([`MSG_CLIENT_RESUMED`]). Any other length is
/// dropped. Honoured only under `peer_router`'s `forward_peer: 1`; never
/// for a replica link.
pub const MSG_CLIENT_DELIVERED: u8 = 0xEF;
/// A client connection resumed here by a transport-continuity takeover,
/// on the `cleartext` chain after its [`MSG_CLIENT_PEER`] and ahead of
/// its first [`MSG_CLIENT_FRAME`] or [`MSG_CLIENT_HORIZON`]:
/// `[conn_id:u16 LE][consumer_cursor:u64 LE][in_bytes:u64 LE][out_bytes:
/// u64 LE]` — the transport's `MSG_CURSOR_RESUMED`, relabelled with the router's
/// client id. `consumer_cursor` and `in_bytes` are the last ones the
/// predecessor's [`MSG_CLIENT_DELIVERED`] carried (both 0 if none), and
/// redelivery starts at exactly byte `in_bytes`, which this consumer's
/// own `MSG_CLIENT_DELIVERED`s count on from;
/// `out_bytes` is in `MSG_CLIENT_HORIZON`'s `bytes_through` numbering. Emitted only under
/// `peer_router`'s `forward_peer: 1`; never for a replica link.
pub const MSG_CLIENT_RESUMED: u8 = 0xF0;

/// Ask `peer_router` to CLOSE a client connection. Payload
/// `[conn_id:u16 LE]`, on the same `client_resp` lane the codecs write
/// frames to.
///
/// The inverse direction of [`MSG_CONN_CLOSED`], which is a NOTICE that a
/// socket went away. This is a command, and it exists because MQTT 3.1.1
/// has no server-initiated DISCONNECT: when placement moves a session's
/// shard, a v5 client is told `0x9D` Server moved and reconnects, but a
/// 3.1.1 client can only be informed by closing its socket. Without this
/// it stays connected to a node that no longer owns it, receives
/// nothing, and never reaches the CONNECT redirect.
pub const MSG_CONN_CLOSE_REQUEST: u8 = 0xEC;

/// Why raft holds a partition not ready ([`state::PartitionState::hold`]).
pub const RAFT_HOLD_NONE: u8 = 0;
/// Raft refused to boot on its metadata: a slot written by another
/// build, or both slots damaged. Recovery is replace-node.
pub const RAFT_HOLD_META: u8 = 1;
/// Raft is repairing: replay lost entries this replica may have
/// acknowledged, so it neither votes nor campaigns until the current
/// leader has verified its log up to the pre-crash mark.
pub const RAFT_HOLD_REPAIRING: u8 = 2;

/// `/why` body format version: `[version][timing_pause_reason]
/// [raft_hold_reason]`.
pub const WHY_VERSION: u8 = 2;
/// `/why` body length.
pub const WHY_LEN: usize = 3;

/// Why logical time is paused ([`MSG_TIMING_STATE`]).
pub const TIMING_PAUSE_NONE: u8 = 0;
pub const TIMING_PAUSE_NOT_LEADER: u8 = 1;
pub const TIMING_PAUSE_CLOCK_ALARM: u8 = 2;
pub const TIMING_PAUSE_DRAIN_BACKLOG: u8 = 3;
pub const TIMING_PAUSE_IDLE: u8 = 4;

// Session directory (fluxor / — the replicated session-registry
// consumer in `modules/app/session_directory/`).
//
// `MSG_SR_REQUEST`: anchor/orchestrator → session_directory. Payload:
// `[request_id:u64 LE][session_registry command body]` where the body
// is one of the `SR_OP_*` layouts in `modules/common/session_registry.rs`
// (opcode byte first). The directory replays the body verbatim as a
// tagged raft proposal; the reply is sent ONLY after the command is
// quorum-committed and applied — the "durable before ack" invariant
// lives on this boundary.
//
// `MSG_SR_REPLY`: session_directory → requester. Payload:
// `[request_id:u64 LE][SessionReply (SR_REPLY_LEN bytes)]`.
pub const MSG_SR_REQUEST: u8 = 0x90;
pub const MSG_SR_REPLY: u8 = 0x91;

// The directory's other namespaces ride the same `requests` / `replies`
// ports, told apart by message id; the module prefixes the replicated
// body with the namespace magic (`"SR"`, `"TR"`, `"VB"`, `"FO"`, `"RG"`,
// `"OP"`, `"AT"`, `"RS"`).
//
// `MSG_TR_REQUEST`: `[request_id:u64 LE][transport_registry command body]`
// (`TR_OP_*` layouts in `modules/common/transport_registry.rs`);
// `MSG_TR_REPLY`: `[request_id:u64 LE][TransportReply (TR_REPLY_LEN
// bytes)][token trailer (TR_TOKEN_TRAILER_LEN bytes)]` — the session
// reply's 38-byte shape, then `[token_present:1][reserved:3][FlowToken]`,
// carrying the promoted emitter's per-flow emission token after a
// committed MOVE_FENCED (zero otherwise). The first 38 bytes are the
// whole TransportReply, so a reader of the reply alone needs no more.
pub const MSG_TR_REQUEST: u8 = 0x92;
pub const MSG_TR_REPLY: u8 = 0x93;
// `MSG_VB_REQUEST`: `[request_id:u64 LE][vip_registry command body]`
// (`VB_OP_*` layouts in `modules/common/vip_registry.rs`);
// `MSG_VB_REPLY`: `[request_id:u64 LE][VipReply (VB_REPLY_LEN bytes)]`,
// carrying the minted emission token on a committed ACTIVATE and the
// re-derived one on a TOKEN_REISSUE.
pub const MSG_VB_REQUEST: u8 = 0x94;
pub const MSG_VB_REPLY: u8 = 0x95;
// `MSG_FO_REQUEST`: `[request_id:u64 LE][failover_registry command body]`
// (`FO_OP_*` layouts in `modules/common/failover_registry.rs`: a
// compare-and-swap of one 264-byte `WHFO` FailoverOperation record, or a
// REPLAY); `MSG_FO_REPLY`: `[request_id:u64 LE][FailoverReply
// (FO_REPLY_LEN bytes)]` — the stored record after the swap, and after a
// committed REPLAY one reply per live record (status REPLAY) in creation
// order, then an end-of-replay reply (op REPLAY, status OK, the count).
pub const MSG_FO_REQUEST: u8 = 0x96;
pub const MSG_FO_REPLY: u8 = 0x97;
// `MSG_RG_REQUEST`: `[request_id:u64 LE][region_registry command body]`
// (every `VB_OP_*` command in its `vip/` layout, plus `RG_OP_INVALIDATE`,
// in `modules/common/region_registry.rs`); `MSG_RG_REPLY`:
// `[request_id:u64 LE][RgReply (RG_REPLY_LEN bytes)]` — the `VipReply`,
// then the binding's DR generation and an invalidation readiness.
pub const MSG_RG_REQUEST: u8 = 0x98;
pub const MSG_RG_REPLY: u8 = 0x99;
// `MSG_OP_REQUEST`: `[request_id:u64 LE][operation_registry command
// body]` (`OP_OP_*` layouts in `modules/common/operation_registry.rs`: a
// compare-and-swap of one 256-byte `CLOP` operation record, or a REPLAY
// of one kind); `MSG_OP_REPLY`: `[request_id:u64 LE][OperationReply
// (OP_REPLY_LEN bytes)]` — `fo/`'s replies and replay, for the takeover,
// evacuation and DR operation kinds.
pub const MSG_OP_REQUEST: u8 = 0x9A;
pub const MSG_OP_REPLY: u8 = 0x9B;
// `MSG_AT_REQUEST`: `[request_id:u64 LE][attachment_registry command
// body]` (`AT_OP_*` layouts in `modules/common/attachment_registry.rs`:
// COMMIT an attachment generation, REVOKE a service's boundary, READ);
// `MSG_AT_REPLY`: `[request_id:u64 LE][AttachmentReply (AT_REPLY_LEN
// bytes)]`, ending in the attachment's `AttachmentBoundary`.
pub const MSG_AT_REQUEST: u8 = 0x9C;
pub const MSG_AT_REPLY: u8 = 0x9D;
// `MSG_RS_REQUEST`: `[request_id:u64 LE][reservation_registry command
// body]` (`RS_OP_*` layouts in `modules/common/reservation_registry.rs`:
// egress block RESERVE / RELEASE / RETIRE_BOOT / MOVE, address
// ADDR_RESERVE / ADDR_RELEASE); `MSG_RS_REPLY`: `[request_id:u64 LE]
// [ReservationReply (RS_REPLY_LEN bytes)]`.
pub const MSG_RS_REQUEST: u8 = 0x9E;
pub const MSG_RS_REPLY: u8 = 0x9F;
// `MSG_DIR_OUT_OF_SCOPE`: `[request_id:u64 LE][request msg id:u8]
// [reason:u8]` — a directory deployed for one tier (`scope`: a regional
// cell or the multi-site global tier, docs/architecture/multi_site.md)
// refuses a request in a namespace the other tier owns, before proposing
// it, so a session's state never replicates across sites. Reason 1: the
// namespace is the other tier's; 2: an operation record of a kind the
// other tier owns. A `directory_front` answers its own refusals in the
// same shape (reason 3: a malformed command). (`directory_scope.rs` holds
// the tier rule and its reasons.)
pub const MSG_DIR_OUT_OF_SCOPE: u8 = 0xA0;
// `MSG_DIR_NOT_LEADER`: `[request_id:u64 LE][request msg id:u8]
// [leader:u8]` — consensus refused the request's proposal `NOT_LEADER`, so
// it was never appended and will never be answered here. `leader` is the
// replica id the refusing node believes leads, `0xFF` for none known; the
// requester sends the same request (same request id, same bytes) to that
// replica's directory, or retries here once a leader is elected. Sent only
// for a request taken on `requests`; an anchor verb's refusal stays a
// reply timeout.
pub const MSG_DIR_NOT_LEADER: u8 = 0x8F;
/// `MSG_DIR_NOT_LEADER` payload size.
pub const DIR_NOT_LEADER_LEN: usize = 10;

// Routing
pub const MSG_PLACEMENT_UPDATE: u8 = 0x80;

/// Shard-map update. Payload:
///   `[epoch:u64 LE][count:u16 LE]` then `count` × `[shard:u32 LE][prg:u16 LE]`.
///
/// An entry maps one virtual shard to the group that owns it,
/// overriding the modulo baseline. `prg == SHARD_OVERRIDE_CLEAR`
/// removes the override and returns the shard to its baseline.
pub const MSG_SHARD_MAP_UPDATE: u8 = 0x81;

/// Activate a hosted Raft group at runtime — the WORK of a migration's
/// PROVISIONING phase. Body: `[partition_id:u16
/// LE][self_id:u8][voter_count:u8]`.
///
/// Carried on the `cp_state` seam rather than a port of its own: the
/// consensus engine is at fluxor's 16-port-per-direction ceiling, and
/// that input already demuxes control-plane frames by type. A slot
/// activation IS control-plane state reaching consensus, so it belongs
/// there on meaning as well as on necessity.
pub const MSG_SLOT_ACTIVATE: u8 = 0x84;

/// Body length of [`MSG_SLOT_ACTIVATE`].
pub const SLOT_ACTIVATE_LEN: usize = 4;

/// Magic prefix of a migration record replicated through the Raft log,
/// inside the opaque proposal body (the same idiom as
/// `session_directory`'s `SR`). A committed entry starting with these
/// two bytes is the controller's own phase record coming back durable.
///
/// The record MUST travel this way rather than straight to a sink:
/// MIG-DURABLE is satisfied by the entry being COMMITTED, not by it
/// being accepted for write, and only the commit round-trip can tell
/// the controller which of those happened.
pub const MIG_CMD_MAGIC: [u8; 2] = *b"MG";

/// True when `buf` is a committed migration record body.
#[inline]
pub fn is_migration_record(buf: &[u8]) -> bool {
    buf.len() >= 2 + MIGRATION_RECORD_LEN && buf[..2] == MIG_CMD_MAGIC
}

/// Magic prefix of a ROUTING EPOCH record replicated through the Raft
/// log, inside the opaque proposal body (same idiom as `MG` and
/// `session_directory`'s `SR`).
///
/// The epoch is otherwise per-node and in memory: it starts at 1 and
/// advances on local fence transitions. While every node is up they
/// track together, because the transitions come from replicated
/// migration records — but a node that RESTARTS resets to 1 while its
/// peers are at N. It then routes on a stale epoch, and the forwards it
/// stamps carry an epoch its peers treat as superseded. Recording the
/// epoch makes it survive the restart.
///
/// Body: `[epoch:u32 LE]`. Applied as a MAXIMUM, so replay,
/// re-delivery and out-of-order arrival all converge, and an epoch can
/// only move forward.
pub const EPOCH_CMD_MAGIC: [u8; 2] = *b"RE";

/// Body length of a routing-epoch record (magic + epoch).
pub const EPOCH_RECORD_LEN: usize = 2 + 4;

/// `session_directory`'s token-check log barrier: an entry of this prefix
/// alone, changing no state. Its commit orders the check after every
/// command committed before the check arrived (raft appends it behind
/// them all), so a replica whose applied state has reached it answers as
/// the group's committed state then stood, never from a lagging view.
pub const CK_CMD_MAGIC: [u8; 2] = *b"CK";

/// Two-byte prefix on every replicated `session_directory` registry
/// command, so registry entries are unambiguous in the shared raft log
/// (admin ops, client KV commands and consumers share the same entry
/// stream: an opcode byte alone is not a namespace). One per namespace:
/// sessions.
pub const SR_CMD_MAGIC: [u8; 2] = *b"SR";
/// The transport namespace's prefix (`transport_registry.rs`).
pub const TR_CMD_MAGIC: [u8; 2] = *b"TR";
/// The VIP namespace's prefix (`vip_registry.rs`).
pub const VB_CMD_MAGIC: [u8; 2] = *b"VB";
/// The failover-operation namespace's prefix (`failover_registry.rs`).
pub const FO_CMD_MAGIC: [u8; 2] = *b"FO";
/// The global tier's prefix (`region_registry.rs`).
pub const RG_CMD_MAGIC: [u8; 2] = *b"RG";
/// The operation store's prefix (`operation_registry.rs`).
pub const OP_CMD_MAGIC: [u8; 2] = *b"OP";
/// The attachment boundaries' prefix (`attachment_registry.rs`).
pub const AT_CMD_MAGIC: [u8; 2] = *b"AT";
/// The reservations' prefix (`reservation_registry.rs`).
pub const RS_CMD_MAGIC: [u8; 2] = *b"RS";

/// Prefix of a keyed proposal body: `[IDK1][proposer_id:u64][seq:u64]`
/// then the command. Written by `proposer_core.rs`, judged by
/// `dedup_core.rs` in the state machine that applies it.
pub const IDEMPOTENCY_CMD_MAGIC: [u8; 4] = *b"IDK1";

/// Body length of a routing-epoch record that also carries the PRG
/// topology: `[RE][epoch:u32][prg_count:u16]`.
///
/// The topology rides the epoch record rather than getting a record of
/// its own, because a topology change IS an epoch change — every shard
/// changes owner when the divisor changes, which is precisely what an
/// epoch means. Two records could commit in either order and leave a
/// window where the epoch says "new placement" while the divisor is
/// still the old one, and every node would resolve owners wrongly for
/// exactly that window. One record makes them inseparable.
///
/// The tail is OPTIONAL, matching `MSG_PLACEMENT_UPDATE`: a 6-byte
/// record from a controller that only advanced the epoch leaves the
/// topology alone.
pub const EPOCH_RECORD_LEN_TOPO: usize = 2 + 4 + 2;

/// Body length of a routing-epoch record that also carries which node
/// serves each PRG: `[RE][epoch:u32][prg_count:u16][node_for_prg:u8 x
/// MAX_NODES]`. A permutation of `0..prg_count` (identity when absent),
/// so a whole PRG changes hands with one record and the fence unit —
/// the PRG — is already the right one. It rides the same record as the
/// count for the same reason the count rides the epoch: a change to who
/// serves what IS an epoch change.
pub const EPOCH_RECORD_LEN_PERM: usize = EPOCH_RECORD_LEN_TOPO + PERM_NODES;

/// Width of the `node_for_prg` permutation on the wire: `types::MAX_NODES`,
/// restated because this file is mounted where `types` is not.
pub const PERM_NODES: usize = 7;

/// True when `buf` is a committed routing-epoch record.
#[inline]
pub fn is_epoch_record(buf: &[u8]) -> bool {
    buf.len() >= EPOCH_RECORD_LEN && buf[..2] == EPOCH_CMD_MAGIC
}

/// Envelope carrying a migration record.
pub const MSG_MIGRATION_RECORD: u8 = 0x82;

/// `control_plane` → any downstream session-bearing consumer: a kpg's
/// placement has changed, and a session bound to that kpg should
/// advance its `session_epoch` atomically so stale frames in flight
/// get fenced.
///
/// Payload (7 bytes): `[kpg_id:u16 LE][new_epoch:u32 LE][reason:u8]`.
///
/// This declaration is the contract. A consumer that mirrors the
/// constant mirrors THIS one; the substrate does not track who has and
/// does not change the shape to suit any of them. 0xD5 is the kpg-keyed
/// form specifically — a global-epoch transition is a different message
/// with a different shape and must not be given this id.
///
/// `reason` field values:
///   0 = bootstrap (initial placement-router epoch on launch)
///   1 = admin     (operator-driven placement change, reserved)
///   2 = rebalance (substrate-driven, reserved)
pub const MSG_PLACEMENT_EPOCH_EVENT: u8 = 0xD5;

/// Downstream consumer → `durability`: the aggregated per-kpg retention
/// floor. `durability` must not advance compaction past
/// `floor_revision` for that `kpg_id` — otherwise a watcher whose
/// `start_revision` is below the new floor cannot be satisfied by
/// replay-after-rebind.
///
/// Payload (10 bytes): `[kpg_id:u16 LE][floor_revision:u64 LE]`.
///
/// The substrate accepts ONE floor per kpg and takes it as final. How a
/// consumer arrives at that number — how many watchers or readers it
/// polled, whether it aggregates several of its own per-source floors
/// first — is the consumer's business and deliberately invisible here:
/// this port would mean the same thing with a different consumer on the
/// other end of it.
///
/// The protocol a publisher owes:
/// - re-send each kpg's current floor at least every `floor_republish_ms`
///   (a durability param, default 5000), moved or not;
/// - send `floor_revision = u64::MAX` (`wal::FLOOR_RELEASE`) when the kpg
///   is torn down, which frees its slot.
///
/// A floor that finds the table full (`floor_slots`) fails compaction
/// closed until a whole republish period passes with no floor going
/// unrecorded. No floor ever expires: expiring a slow consumer's floor
/// would retire entries it still reads.
///
/// `consensus` sends the same message on `compact_before`, with its own
/// partition as the kpg: the slowest voter's match index while it leads,
/// `u64::MAX` when it stops. The partition envelope is on every frame.
pub const MSG_COMPACTION_FLOOR: u8 = 0xE1;

/// Envelope header size (1 byte type + 2 bytes length).
pub const ENVELOPE_HDR: usize = 3;

/// Maximum payload size in a single envelope (64 KiB - 1).
pub const MAX_PAYLOAD: usize = 0xFFFF;

// ── Encoding helpers ────────────────────────────────────────────────────────

/// Encode an envelope header into `buf[0..3]`. Returns 3 on success, -1 if
/// buf is too small.
#[inline]
pub fn encode_header(buf: &mut [u8], msg_type: u8, payload_len: u16) -> i32 {
    if buf.len() < ENVELOPE_HDR {
        return -1;
    }
    Writer::new(buf).u8(msg_type).u16(payload_len);
    ENVELOPE_HDR as i32
}

/// Decode an envelope header from `buf[0..3]` — `(msg_type, payload_len)`,
/// or `None` if the buffer is shorter than the envelope.
#[inline]
pub fn decode_header(buf: &[u8]) -> Option<(u8, u16)> {
    let mut r = Reader::new(buf, ENVELOPE_HDR)?;
    Some((r.u8(), r.u16()))
}

// Channel I/O over `SyscallTable` (`channel_{write,read}_msg`,
// partitioned and routed variants) lives in `wire_channels.rs`,
// the PIC-only companion to this file.

// ── Partitioned envelope helpers (multi-Raft channels) ──────────────────────
//
// Channels between partition-aware modules carry a 2-byte `partition_id`
// prefix in front of the standard 3-byte envelope. §"Wire envelope".
// Partitioned and non-partitioned channels coexist via distinct ports, never
// via in-band flag bytes.
//
// Wire: [partition_id: u16 LE] [msg_type: u8] [len: u16 LE] [payload]

/// Partitioned envelope header size (5 bytes).
pub const PARTITIONED_HDR: usize = 5;

/// Encode a partitioned envelope header into `buf[0..5]`. Returns 5 on
/// success, -1 if `buf` is too small.
#[inline]
pub fn encode_partitioned_header(
    buf: &mut [u8],
    partition_id: u16,
    msg_type: u8,
    payload_len: u16,
) -> i32 {
    if buf.len() < PARTITIONED_HDR {
        return -1;
    }
    Writer::new(buf)
        .u16(partition_id)
        .u8(msg_type)
        .u16(payload_len);
    PARTITIONED_HDR as i32
}

/// Decode a partitioned envelope header from `buf[0..5]` —
/// `(partition_id, msg_type, payload_len)`, or `None` if the buffer is
/// shorter than the partitioned envelope.
#[inline]
pub fn decode_partitioned_header(buf: &[u8]) -> Option<(u16, u8, u16)> {
    let mut r = Reader::new(buf, PARTITIONED_HDR)?;
    Some((r.u16(), r.u8(), r.u16()))
}

// ── Routed message helpers (for peer_tx channel) ────────────────────────────
//
// Messages on the peer_tx channel between consensus/replicator and
// peer_router carry a 1-byte target_replica prefix BEFORE the standard
// envelope so peer_router can route to the correct peer connection.
//
// Wire: [target_replica: u8] [msg_type: u8] [len: u16 LE] [payload]

/// Routed envelope header: 4 bytes (target + standard 3-byte envelope).
pub const ROUTED_HDR: usize = 4;

/// Broadcast target: send to all peers.
pub const TARGET_BROADCAST: u8 = 0xFF;

// ── Routed + partitioned envelope (peer_tx_partitioned channel) ─────────────
//
// Like the routed envelope above, but with a 2-byte `partition_id` between
// `target_replica` and the standard 3-byte envelope. Used on the channel
// between per-partition consensus instances and peer_router.
//
// `target_replica` semantics become "replica id within the named partition";
// a single physical node may hold replica 0 of partition A and replica 3
// of partition B. peer_router's replica → connection table is keyed by
// `(partition_id, target_replica)` when reading from this channel.
//
// Wire: [target_replica: u8] [partition_id: u16 LE] [msg_type: u8]
//       [len: u16 LE] [payload]

/// Routed partitioned envelope header: 6 bytes.
pub const ROUTED_PARTITIONED_HDR: usize = 6;

// ── Payload serialization for common Raft structures ────────────────────────

/// Encode a term + index pair (16 bytes).
#[inline]
pub fn encode_term_index(buf: &mut [u8], term: u64, index: u64) {
    Writer::new(buf).u64(term).u64(index);
}

/// Prefix on a `MSG_COMMITTED_ENTRY` body:
/// `[partition_id:u16 LE][term:u64 LE][index:u64 LE]`, then the entry.
///
/// The partition id is REQUIRED, not decorative. One engine hosts K raft
/// groups whose logs each number from 1, and every slot writes this one
/// stream — so without it a consumer tracking a single `apply_index`
/// sees partition 1's index 1 arrive after partition 0's and discards it
/// as a duplicate, or worse treats a forward jump as a gap and wipes its
/// apply-derived state. At K=4 that shows up as only ~1/4 of topics
/// ever delivering, deterministically. The ack path keys on
/// `(partition_id, wal_index)` for exactly this reason.
pub const COMMITTED_ENTRY_HDR: usize = 18;

/// Write the `MSG_COMMITTED_ENTRY` prefix. Body goes at
/// `COMMITTED_ENTRY_HDR`.
pub fn encode_committed_entry_hdr(buf: &mut [u8], partition_id: u16, term: u64, index: u64) {
    Writer::new(buf).u16(partition_id).u64(term).u64(index);
}

/// Read it back: `(partition_id, term, index)`, or `None` if short.
pub fn decode_committed_entry_hdr(buf: &[u8]) -> Option<(u16, u64, u64)> {
    let mut r = Reader::new(buf, COMMITTED_ENTRY_HDR)?;
    Some((r.u16(), r.u64(), r.u64()))
}

/// Decode a term + index pair (16 bytes), or `None` on a short frame.
///
/// A truncated peer frame must never index past the buffer: `no_std`
/// modules cannot unwind, so a panic kills the module. It must also
/// never decode to inert zeros, which `(term 0, index 0)` — a legal
/// pre-election value — makes indistinguishable from a real record.
/// `None` is the only answer that is both safe and honest.
#[inline]
pub fn decode_term_index(buf: &[u8]) -> Option<(u64, u64)> {
    let mut r = Reader::new(buf, 16)?;
    Some((r.u64(), r.u64()))
}

// ── Cluster epoch ──────────────────────────────────────────────────────────
//
// Every frame one replica of a group sends another, on `rpc` and `peer_tx`,
// ends with the sender's cluster epoch. A forced reconfiguration
// (`clustor force-group`) opens a new one, and a frame of another epoch is
// dropped whole: a member of the old group that comes back can neither
// vote in the new one, nor be counted by it, nor have its log repaired
// into it.

/// The epoch at the end of a peer frame's payload.
pub const RPC_EPOCH_LEN: usize = 4;

/// Split a peer frame's payload into what it carries and its sender's
/// cluster epoch, or `None` when it is too short to hold one.
pub fn split_rpc_epoch(payload: &[u8]) -> Option<(usize, u32)> {
    let at = payload.len().checked_sub(RPC_EPOCH_LEN)?;
    let e = payload.get(at..)?;
    Some((at, u32::from_le_bytes([e[0], e[1], e[2], e[3]])))
}

// ── Extended AppendEntries envelope ────────────────────────────────────────
//
// `[term:u64][leader_id:u8][prev_log_index:u64][prev_log_term:u64]
//  [leader_commit:u64][entry_term:u64][entry_index:u64][body...]`
//
// Total fixed header: 49 bytes. An empty-entry "log matching probe" uses
// the same envelope with entry_term = entry_index = 0 (no entry body).
pub const AE_HDR_LEN: usize = 49;

/// The fixed AppendEntries header fields, in wire order.
#[derive(Clone, Copy)]
pub struct AppendEntriesHdr {
    pub term: u64,
    pub leader_id: u8,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub leader_commit: u64,
    pub entry_term: u64,
    pub entry_index: u64,
}

#[inline]
pub fn encode_append_entries(buf: &mut [u8], h: &AppendEntriesHdr, body: &[u8]) -> usize {
    let total = AE_HDR_LEN + body.len();
    if buf.len() < total {
        return 0;
    }
    Writer::new(buf)
        .u64(h.term)
        .u8(h.leader_id)
        .u64(h.prev_log_index)
        .u64(h.prev_log_term)
        .u64(h.leader_commit)
        .u64(h.entry_term)
        .u64(h.entry_index);
    if !body.is_empty() {
        buf[AE_HDR_LEN..total].copy_from_slice(body);
    }
    total
}

#[inline]
pub fn decode_append_entries(buf: &[u8]) -> Option<(u64, u8, u64, u64, u64, u64, u64)> {
    let mut r = Reader::new(buf, AE_HDR_LEN)?;
    let term = r.u64();
    let leader_id = r.u8();
    let prev_idx = r.u64();
    let prev_term = r.u64();
    let leader_commit = r.u64();
    let entry_term = r.u64();
    let entry_index = r.u64();
    Some((
        term,
        leader_id,
        prev_idx,
        prev_term,
        leader_commit,
        entry_term,
        entry_index,
    ))
}

pub fn encode_term_index_replica(buf: &mut [u8], term: u64, index: u64, replica: u8) {
    Writer::new(buf).u64(term).u64(index).u8(replica);
}

/// Decode term + index + replica_id (17 bytes), or `None` on a short frame.
#[inline]
pub fn decode_term_index_replica(buf: &[u8]) -> Option<(u64, u64, u8)> {
    let mut r = Reader::new(buf, 17)?;
    Some((r.u64(), r.u64(), r.u8()))
}

/// Encode a RequestVote / PreVote payload (25 bytes):
///   term(8) + candidate_id(1) + last_log_index(8) + last_log_term(8)
#[inline]
pub fn encode_vote_request(
    buf: &mut [u8],
    term: u64,
    candidate: u8,
    last_index: u64,
    last_term: u64,
) {
    Writer::new(buf)
        .u64(term)
        .u8(candidate)
        .u64(last_index)
        .u64(last_term);
}

/// Decode a RequestVote / PreVote payload (25 bytes), or `None` on a
/// short frame. A truncated vote request must not decode to term 0 /
/// candidate 0 — that is a well-formed message the election path would
/// otherwise act on.
#[inline]
pub fn decode_vote_request(buf: &[u8]) -> Option<(u64, u8, u64, u64)> {
    let mut r = Reader::new(buf, 25)?;
    Some((r.u64(), r.u8(), r.u64(), r.u64()))
}

/// Encode a VoteResponse payload (10 bytes):
///   term(8) + granted(1) + voter_id(1)
#[inline]
pub fn encode_vote_response(buf: &mut [u8], term: u64, granted: bool, voter: u8) {
    Writer::new(buf).u64(term).bool(granted).u8(voter);
}

/// Decode a VoteResponse payload (10 bytes), or `None` on a short frame.
#[inline]
pub fn decode_vote_response(buf: &[u8]) -> Option<(u64, bool, u8)> {
    let mut r = Reader::new(buf, 10)?;
    Some((r.u64(), r.bool(), r.u8()))
}

/// Encode an FsyncAck payload (17 bytes):
///   term(8) + index(8) + replica_id(1)
///
/// Emitted by `wal` directly on `wal.flushed` (one `wal` per partition). The
/// `replica` byte must be the WAL's `self_id` so `durability` keys
/// per-replica progress correctly. For cross-partition fan-in to
/// `ack_tracker` see `encode_durability_proof` below.
///
/// On the leader, `durability` also receives FsyncAck frames
/// synthesized by `replicator` from follower AppendEntriesResponse
/// envelopes (see `AE_RESP_LEN`), so the per-replica progress array
/// covers every voter quorum-fsync semantic.
#[inline]
pub fn encode_fsync_ack(buf: &mut [u8], term: u64, index: u64, replica: u8) {
    encode_term_index_replica(buf, term, index, replica);
}

/// Decode an FsyncAck payload (17 bytes), or `None` on a short frame.
#[inline]
pub fn decode_fsync_ack(buf: &[u8]) -> Option<(u64, u64, u8)> {
    decode_term_index_replica(buf)
}

/// AppendEntriesResponse payload size (26 bytes):
///   `[term:u64][last_log_index:u64][replica_byte:u8][durable_index:u64][busy:u8]`
/// where `replica_byte = self_id | (success << 7)`.
///
/// `durable_index` is the follower's `local_wal_durable_index` at the
/// moment the response is sent. The leader's
/// `replicator` decodes this field and forwards a synthesized
/// `MSG_FSYNC_ACK` to `durability.ack` so the leader can
/// compute quorum durability across replicas.
///
/// `busy` marks a failure (`success == 0`) that means the
/// follower's WAL channel was full (local durability backpressure), NOT a log
/// mismatch. The leader retries the same entry instead of rolling `next_index`
/// back — see `replicator`.
pub const AE_RESP_LEN: usize = 26;

#[inline]
pub fn encode_append_entries_resp(
    buf: &mut [u8; AE_RESP_LEN],
    term: u64,
    last_log_index: u64,
    self_id: u8,
    success: bool,
    durable_index: u64,
    busy: bool,
) {
    Writer::new(buf)
        .u64(term)
        .u64(last_log_index)
        .u8(self_id | (u8::from(success) << 7))
        .u64(durable_index)
        .bool(busy);
}

/// Decode an AppendEntriesResponse payload, or `None` on a short frame.
/// Returns `(term, last_log_index, replica, success, durable_index, busy)`.
#[inline]
pub fn decode_append_entries_resp(buf: &[u8]) -> Option<(u64, u64, u8, bool, u64, bool)> {
    let mut r = Reader::new(buf, AE_RESP_LEN)?;
    let (term, last_index, replica_byte) = (r.u64(), r.u64(), r.u8());
    let (durable_index, busy) = (r.u64(), r.bool());
    let success = (replica_byte & 0x80) != 0;
    let replica = replica_byte & 0x7F;
    Some((term, last_index, replica, success, durable_index, busy))
}

/// DurabilityProof payload size (19 bytes):
///   partition_id(2) + term(8) + index(8) + replica_id(1)
pub const DURABILITY_PROOF_LEN: usize = 19;

/// Encode a DurabilityProof payload. The `partition_id` prefix lets
/// downstream consumers (especially `ack_tracker`, which fans in
/// proofs from every per-partition `durability`) disambiguate
/// the same `wal_index` across partitions. Per-partition consumers
/// like `consensus` ignore the prefix — it always matches their
/// own configured slot.
#[inline]
pub fn encode_durability_proof(
    buf: &mut [u8],
    partition_id: u16,
    term: u64,
    index: u64,
    replica: u8,
) {
    Writer::new(buf)
        .u16(partition_id)
        .u64(term)
        .u64(index)
        .u8(replica);
}

/// Decode a DurabilityProof payload (19 bytes) —
/// `(partition_id, term, index, replica)`, or `None` on a short frame.
///
/// This proof is what `commit` trusts to advance the durable index, so
/// a truncated one decoding to index 0 would be a silent no-op where a
/// dropped frame is the honest outcome.
#[inline]
pub fn decode_durability_proof(buf: &[u8]) -> Option<(u16, u64, u64, u8)> {
    let mut r = Reader::new(buf, DURABILITY_PROOF_LEN)?;
    Some((r.u16(), r.u64(), r.u64(), r.u8()))
}

/// Encode a CacheState payload (1 byte): the CP_* constant.
#[inline]
pub fn encode_cache_state(buf: &mut [u8], state: u8) {
    buf[0] = state;
}

/// Decode a CacheState payload (1 byte), or `None` on an empty frame.
#[inline]
pub fn decode_cache_state(buf: &[u8]) -> Option<u8> {
    Some(Reader::new(buf, 1)?.u8())
}

/// Encode ThrottleCredits payload (8 bytes): entry_credits(4) + byte_credits(4).
#[inline]
pub fn encode_credits(buf: &mut [u8], entry: i32, byte: i32) {
    Writer::new(buf).i32(entry).i32(byte);
}

/// Decode ThrottleCredits payload (8 bytes), or `None` on a short frame.
#[inline]
pub fn decode_credits(buf: &[u8]) -> Option<(i32, i32)> {
    let mut r = Reader::new(buf, 8)?;
    Some((r.i32(), r.i32()))
}

/// Encode a LagSignal payload: the worst replication lag and the
/// durability lag, in entries.
#[inline]
pub fn encode_lag_signal(buf: &mut [u8; LAG_SIGNAL_LEN], replication: u32, durability: u32) {
    Writer::new(buf).u32(replication).u32(durability);
}

/// Decode a LagSignal payload as `(replication, durability)`, or `None` on
/// a short frame.
#[inline]
pub fn decode_lag_signal(buf: &[u8]) -> Option<(u32, u32)> {
    let mut r = Reader::new(buf, LAG_SIGNAL_LEN)?;
    Some((r.u32(), r.u32()))
}

pub const LAG_SIGNAL_LEN: usize = 8;
pub const THROTTLE_REFILL_LEN: usize = 16;

#[inline]
pub fn encode_throttle_refill(
    buf: &mut [u8; THROTTLE_REFILL_LEN],
    entry_grant: i32,
    byte_grant: i32,
    entry_capacity: i32,
    byte_capacity: i32,
) {
    Writer::new(buf)
        .i32(entry_grant)
        .i32(byte_grant)
        .i32(entry_capacity)
        .i32(byte_capacity);
}

#[inline]
pub fn decode_throttle_refill(buf: &[u8]) -> Option<(i32, i32, i32, i32)> {
    if buf.len() < THROTTLE_REFILL_LEN {
        return None;
    }
    let mut r = Reader::new(buf, THROTTLE_REFILL_LEN)?;
    Some((r.i32(), r.i32(), r.i32(), r.i32()))
}

// ── FNV-1a 64-bit hash ──────────────────────────────────────────────────────
//
// Used by `partition_router` for routing-key → partition_id mapping.
// Stock FNV-1a with the standard 64-bit offset basis and prime, chosen
// because it is unambiguous: a protocol stack that hashes a routing key
// at its own boundary (an MQTT topic string, say) gets the same
// partition without either side publishing a private variant.

const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64-bit hash of a byte slice.
#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = FNV1A_64_OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

// ── Tagged proposal envelope ─────────────────────────────────────────────────
//
// Two MSG_CLIENT_PROPOSAL payload shapes coexist on the leader's intake:
//
// 1. Untagged — sent on consensus.proposals (in[1]):
//        payload = body
//    No correlation back to the proposer; ack-on-durability has to be
//    inferred (e.g. by FIFO heuristics in ack_tracker).
//
// 2. Tagged — sent on consensus.proposals_tagged (in[4]):
//        payload = [correlation_id: u64 LE][body]
//    correlation_id MUST be non-zero. The leader stores the id alongside
//    the proposal in its batch and, once the batch is flushed and gets a
//    log index, emits MSG_PROPOSAL_ASSIGNED back on out[4]
//    (proposal_assigned) so the proposer can bind id → wal_index.
//
// The proposal body that lands in the WAL is identical in both cases —
// the correlation_id is stripped before batching.

/// Header size of a tagged proposal envelope (correlation_id prefix only).
pub const TAGGED_PROPOSAL_HDR: usize = 8;

/// Build a tagged proposal payload into `dst`. Returns total bytes written
/// (`8 + body.len()`), or -1 if `dst` is too small.
#[inline]
pub fn encode_tagged_proposal(dst: &mut [u8], correlation_id: u64, body: &[u8]) -> i32 {
    let total = TAGGED_PROPOSAL_HDR + body.len();
    if dst.len() < total {
        return -1;
    }
    Writer::new(dst).u64(correlation_id).bytes(body);
    total as i32
}

/// Decode a tagged proposal payload. Returns `(correlation_id, body_offset)`
/// where `body_offset == TAGGED_PROPOSAL_HDR`. Caller slices `buf[body_offset..]`
/// to obtain the body. Returns `None` if `buf` is shorter than the header.
#[inline]
pub fn decode_tagged_proposal(buf: &[u8]) -> Option<(u64, usize)> {
    let correlation_id = Reader::new(buf, TAGGED_PROPOSAL_HDR)?.u64();
    Some((correlation_id, TAGGED_PROPOSAL_HDR))
}

// ── Keyed proposal envelope ──────────────────────────────────────────────────
//
// A third MSG_CLIENT_PROPOSAL shape, used when the *proposer* — not the
// substrate — decides which partition a proposal belongs to.
//
// 3. Keyed — sent as MSG_CLIENT_PROPOSAL_KEYED on either proposal port:
//        proposals        (untagged): [shard_id: u32 LE][body]
//        proposals_tagged (tagged):   [shard_id: u32 LE][correlation_id: u64 LE][body]
//
// `partition_router` maps `shard_id` to a partition, strips the 4-byte
// prefix, and forwards the remaining payload as a plain
// MSG_CLIENT_PROPOSAL — so `consensus` sees exactly the two shapes it
// already handles and needs no change.
//
// Why the shard id rides a *stripped prefix* rather than the body: the
// facade's opaque-command invariant (replica_facade.rs "Clustor never
// inspects the body bytes") is load-bearing. Routing is the substrate's
// concern, the schema is the consumer's, and the correlation_id prefix
// already established that a proposer-supplied, router-stripped prefix
// is how the two meet. Anything the *apply* path must re-derive after a
// replay (a routing epoch, a dedupe key) belongs in the consumer's own
// body schema, where Clustor still never looks.
//
// The shard id is a virtual-shard index, already reduced modulo
// [`VIRTUAL_SHARDS`] by the proposer (see [`shard_for_key`]). It is not
// a partition id: the shard space is fixed for the life of a cluster
// while the partition count changes, which is the whole point — growing
// the partition count moves shards between partitions instead of
// rehashing every key.

/// Header size of a keyed proposal envelope (shard_id prefix only).
pub const KEYED_PROPOSAL_HDR: usize = 4;

/// The shard every CONTROL-PLANE record is keyed to.
///
/// `shard_to_partition` is `shard % num_partitions` (modulo any
/// override), and `0 % n == 0` for every `n`, so a record keyed here
/// always lands on partition 0, the distinguished CP-Raft group.
///
/// Without a key a record goes out UNTAGGED on `consensus.proposals`,
/// whose channel handle is cloned to every slot. At K>1 each hosted
/// group's `drain_proposals` reads that same handle, so whichever slot
/// stepped first would take the record — a control-plane entry landing
/// on an ARBITRARY partition, varying run to run. Keying them makes
/// group 0 the answer by construction.
pub const CP_RECORD_SHARD: u32 = 0;

/// Build a keyed proposal payload into `dst`. `rest` is the payload the
/// router will forward once it strips the prefix — a bare body for the
/// untagged port, or `[correlation_id: u64 LE][body]` for the tagged
/// one. Returns total bytes written (`4 + rest.len()`), or -1 if `dst`
/// is too small.
#[inline]
pub fn encode_keyed_proposal(dst: &mut [u8], shard_id: u32, rest: &[u8]) -> i32 {
    let total = KEYED_PROPOSAL_HDR + rest.len();
    if dst.len() < total {
        return -1;
    }
    Writer::new(dst).u32(shard_id).bytes(rest);
    total as i32
}

/// Decode a keyed proposal payload. Returns `(shard_id, rest_offset)`
/// where `rest_offset == KEYED_PROPOSAL_HDR`. Returns `None` if `buf` is
/// shorter than the header.
#[inline]
pub fn decode_keyed_proposal(buf: &[u8]) -> Option<(u32, usize)> {
    let shard_id = Reader::new(buf, KEYED_PROPOSAL_HDR)?.u32();
    Some((shard_id, KEYED_PROPOSAL_HDR))
}

/// A tagged proposal consensus refused, on the same port as
/// `MSG_PROPOSAL_ASSIGNED`: `[correlation_id:u64 LE][status:u8]
/// [leader_id:u8]` (`PROPOSAL_REFUSED_LEN`). `status` is a
/// `CLIENT_REJECT_*` code — `NOT_LEADER` (no leader known, or the node
/// asked no longer led the term), `THROTTLED` (leader backpressure),
/// `FALLBACK` (frozen / strict fallback), `TOO_LARGE`: never appended;
/// `OUTCOME_UNKNOWN`: see that code. `leader_id` is the leader this node
/// believes in, `0xFF` for none.
pub const MSG_PROPOSAL_REFUSED: u8 = 0x27;
/// `MSG_PROPOSAL_REFUSED` payload size.
pub const PROPOSAL_REFUSED_LEN: usize = 10;

/// Encode a `MSG_PROPOSAL_REFUSED` payload.
#[inline]
pub fn encode_proposal_refused(dst: &mut [u8], correlation_id: u64, status: u8, leader_id: u8) {
    Writer::new(dst)
        .u64(correlation_id)
        .u8(status)
        .u8(leader_id);
}

/// Decode a `MSG_PROPOSAL_REFUSED` payload — `(correlation_id, status,
/// leader_id)`.
#[inline]
pub fn decode_proposal_refused(buf: &[u8]) -> Option<(u64, u8, u8)> {
    let mut r = Reader::new(buf, PROPOSAL_REFUSED_LEN)?;
    Some((r.u64(), r.u8(), r.u8()))
}

/// MSG_PROPOSAL_ASSIGNED payload size (26 bytes): `[correlation_id:u64]
/// [partition_id:u16][wal_index:u64][term:u64]`, all LE. The term is the
/// one the entry was appended in: an index names an entry only together
/// with its term, since a leader change can put another entry at the
/// same index.
pub const PROPOSAL_ASSIGNED_LEN: usize = 26;

/// Encode a MSG_PROPOSAL_ASSIGNED payload. `partition_id` is the slot
/// that assigned the index — proposers that route the same logical
/// session across multiple partitions (e.g. quantum's session_processor
/// dispatching QoS 1 PUBLISHes through partition_router) need this to
/// register `(partition_id, wal_index)` with their ack tracker.
#[inline]
pub fn encode_proposal_assigned(
    dst: &mut [u8],
    correlation_id: u64,
    partition_id: u16,
    wal_index: u64,
    term: u64,
) {
    Writer::new(dst)
        .u64(correlation_id)
        .u16(partition_id)
        .u64(wal_index)
        .u64(term);
}

/// Decode a MSG_PROPOSAL_ASSIGNED payload —
/// `(correlation_id, partition_id, wal_index, term)`, or `None` on a short
/// frame.
#[inline]
pub fn decode_proposal_assigned(buf: &[u8]) -> Option<(u64, u16, u64, u64)> {
    let mut r = Reader::new(buf, PROPOSAL_ASSIGNED_LEN)?;
    Some((r.u64(), r.u16(), r.u64(), r.u64()))
}
