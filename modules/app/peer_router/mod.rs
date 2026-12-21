//! Peer Router — Multi-peer connection routing for Raft clusters.
//!
//! Sits on the cleartext side of the foundation tls module. Routes
//! inbound connections to either the gateway (clients) or
//! per-partition consensus instances (peers) based on an
//! identity handshake plus a partition_id stamped into the on-wire
//! envelope. Outbound messages from consensus arrive as
//! 6-byte routed-partitioned frames (`[target:u8][partition_id:u16 LE]
//! [msg_type:u8][len:u16 LE]`) and are forwarded to the named peer with
//! the 5-byte partitioned envelope `[partition_id:u16 LE][msg_type:u8]
//! [len:u16 LE]` on the wire.
//!
//! Graph position:
//!   ip ↔ tls (foundation) ↔ peer_router ↔ { gateway,
//!                                           consensus_pN }
//!
//! Ports:
//!   net_in      (in[0]):  cleartext from tls (net_proto events)
//!   peer_tx     (in[1]):  routed-partitioned outbound from
//!                         consensus.rpc_out (votes, AE, heartbeats)
//!   repl_tx     (in[2]):  routed-partitioned outbound from
//!                         consensus.net_out (AE bodies, snapshot
//!                         chunks)
//!   client_resp (in[3]):  slot-tagged (`wire::ConnId`, u16 LE)
//!                         responses from the gateway
//!   net_out     (out[0]): cleartext to tls (net_proto commands)
//!   cleartext   (out[1]): non-Raft client data → gateway
//!   peer_rx     (out[2]): MSG_APPEND_ENTRIES_RESP frames →
//!                         consensus_pN.ack (each instance's
//!                         replicator component filters by its own
//!                         partition_id; fluxor inserts a tee when
//!                         more than one consumer is wired in)
//!   raft_rpc    (out[3]): MSG_APPEND_ENTRIES / MSG_REQUEST_VOTE /
//!                         MSG_PRE_VOTE / MSG_HEARTBEAT (and their
//!                         _RESP siblings other than AE_RESP) →
//!                         consensus_pN.rpc (each filters by
//!                         partition_id)

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/types.rs"]
pub mod types;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/log_fmt.rs"]
pub mod log_fmt;
#[path = "../../common/peer_policy.rs"]
pub mod peer_policy;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/surface.rs"]
pub mod surface;
#[path = "../../common/wake.rs"]
pub mod wake;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;
use wake::Wake;

#[path = "identity.rs"]
mod identity;
#[path = "links.rs"]
mod links;
#[path = "outbound.rs"]
mod outbound;

use identity::*;
use links::*;
use outbound::*;

mod close_owed;
mod inbound_gate;
mod surface_gate;

const _: () = assert!(surface_gate::DIGEST_LEN == wire::PEER_SURFACE_LEN);
const _: () = assert!(surface::CLUSTOR_SURFACE_DIGEST.len() == wire::PEER_SURFACE_LEN);

// The walk's header is the wire's partitioned envelope.
const _: () = assert!(inbound_gate::HDR == wire::PARTITIONED_HDR);

use types::*;

// Connection slot table. Sized to hold every concurrent peer link plus
// all simultaneous client connections — quantum fronts this router with
// an MQTT/AMQP/Kafka broker where many clients connect at once, so a
// raft-cluster-sized table (≈ a handful of peers) starves clients: once
// the table fills, alloc_conn drops NMSG_ACCEPT for the overflow conns
// and those clients never get a CONNACK.
//
// This is the FIRST ceiling every client connection meets: it fronts
// the transport's own connection table, so it must stay at or above
// every broker-side table behind it (quantum's `protocol` MAX_CONNS /
// KCONNS / ACONNS) — a smaller value here silently caps the broker at
// this many concurrent clients regardless of what those tables allow.
// 16384 covers a 7-node cluster's peer links plus a 10k-client broker's
// client population. A slot is 46 B — a `Conn` holds identity and
// handshake state, never a payload buffer, so per-connection BYTES
// live in the protocol modules — but 16384 of them is still 736 KiB,
// and that makes this table the module's dominant fixed cost. It is
// paid whether or not a single client ever connects, so the number is
// a deployment-envelope decision, not a free ceiling to round up.
// The slot index is the app-facing `wire::ConnId` (u16 LE), so the
// table can never exceed 65536 entries.
const MAX_CONNS: usize = 16384;
/// Identity reports held for connections not yet open: handshakes that
/// complete within one step, beyond which a report waits its turn.
const AWAITING_IDENTITIES: usize = 16;
/// Revokes queued for `client_identity` when it has no room.
const REVOKES_MAX: usize = 64;
/// Transport conn ids are `u16 LE` on the wire: the reverse index
/// from conn id to slot covers the whole id space.
const CONN_ID_SPACE: usize = 65536;
// Must hold the largest frame on ANY lane through this module:
// peer side, a full entry body (2 KiB) plus AE/envelope headers;
// client side, the largest single client response (Kafka Fetch builds
// up to ~7.7 KiB against the 8 KiB channel ceiling). Undersizing this
// silently drops frames at every hop (channel_read_msg discards
// oversized payloads; encoders return 0) — followers wedge on the
// replication path, clients time out on the response path. 8192
// matches CHANNEL_BUFFER_SIZE: nothing larger can transit a channel.
const BUF_SIZE: usize = 8192;
// Route-lane frame budget: the largest frame any peer lane carries — an
// AppendEntries with a full entry body (2 KiB) plus AE/envelope
// headers, and snapshot chunks. `route_outbound_chan`'s copy, the
// inbound NMSG_DATA copy, the gateway-facing MSG_CLIENT_FRAME tagging
// AND `send_to_conn`'s staging buffer are all sized by THIS const: a
// smaller cap anywhere on the path silently drops or truncates exactly
// the frames that matter. The gateway's `surface::msg_buf`
// (`2 + ROUTE_FRAME_MAX`) is the matching receive bound.
const ROUTE_FRAME_MAX: usize = 4096;
/// A gateway-facing client frame: the `wire::ConnId` slot tag (u16 LE)
/// ahead of up to `ROUTE_FRAME_MAX` bytes of client data.
const CLIENT_FRAME_MAX: usize = 2 + ROUTE_FRAME_MAX;
/// Retained inbound peer bytes awaiting a full destination: up to one
/// chunk plus the partial record carried over from the chunk before.
const INB_STASH_MAX: usize = 2 * ROUTE_FRAME_MAX;
/// Routed peer frames one step will move off `peer_tx` / `repl_tx`. Sized
/// for the multi-slot engine: 64 hosted groups can each emit a frame in
/// one step, and each of those fans out to every peer.
const ROUTE_FRAMES_PER_STEP: usize = 128;
// send_to_conn staging: CMD_SEND `[conn_id:u16 LE]` + 5-byte
// partitioned envelope + route-budget data.
const SEND_STAGE_MAX: usize = 2 + wire::PARTITIONED_HDR + ROUTE_FRAME_MAX;
const HEARTBEAT_INTERVAL_MS: u64 = 1000;
const RECONNECT_MS: u64 = 2000;

/// Longest peer authority kept, `host[:port]`. A 63-byte label with a port
/// fits; a longer one is left unconfigured rather than truncated into a
/// different host.
const PEER_AUTHORITY_MAX: usize = 64;
/// The port a peer authority takes when it names none: the port a node of
/// this cluster listens on, because they are alike.
const PEER_DEFAULT_PORT: u16 = 9090;
/// A `connected` peer silent this long is deemed a dead/half-open link and
/// torn down for reconnection. Held WELL above the Raft heartbeat/election
/// cadence so a healthy peer is never dropped — and deliberately generous
/// (15 s) so a node that's merely slow to service its net input under load /
/// a scheduling stall is NOT mistaken for a dead link. A too-eager timeout
/// causes counterproductive reconnect churn precisely when a starved node can
/// least afford the CPU. Genuine link death is mostly caught immediately by
/// the transport's `NMSG_CLOSED`; this timeout only backstops the SILENT
/// half-open case the transport never reports, where a 15–30 s recovery is
/// perfectly acceptable.
const PEER_LIVENESS_MS: u64 = 15_000;

// Net protocol (same as ip/tls)
fluxor_rt::define_params! {
    ModuleState;

    1, self_id, u8, 0
        => |s, d, len| { s.self_id = p_u8(d, len, 0, 0); };

    2, peer_count, u8, 0
        => |s, d, len| { s.peer_count = p_u8(d, len, 0, 0); };

    3, listen_port, u16, 9090
        => |s, d, len| { s.listen_port = p_u16(d, len, 0, 9090); };

    // Tags 4-13 are retired: a peer was a port beside a host, written twice.
    // A peer is now one authority.

    // Each peer as `host[:port]` — a DNS name the network provider resolves,
    // or a literal. Port 9090 when the authority names none, matching
    // `listen_port`, because a cluster of like nodes listens where it dials.
    14, peer0, str, 0
        => |s, d, len| { configure_peer(s, 0, d, len); };
    15, peer1, str, 0
        => |s, d, len| { configure_peer(s, 1, d, len); };
    16, peer2, str, 0
        => |s, d, len| { configure_peer(s, 2, d, len); };
    17, peer3, str, 0
        => |s, d, len| { configure_peer(s, 3, d, len); };
    18, peer4, str, 0
        => |s, d, len| { configure_peer(s, 4, d, len); };

    // Each peer's key, pinned: the SHA-256 fingerprint of its public key
    // (64 hex characters), as `MSG_PEER_IDENTITY` reports it. A peer
    // claiming replica N binds only from a connection whose TLS identity
    // is established and whose key is N's pin; a claim under any other
    // key is refused and the connection closed.
    19, peer0_key, str, 0
        => |s, d, len| { configure_pin(s, 0, d, len); };
    20, peer1_key, str, 0
        => |s, d, len| { configure_pin(s, 1, d, len); };
    21, peer2_key, str, 0
        => |s, d, len| { configure_pin(s, 2, d, len); };
    22, peer3_key, str, 0
        => |s, d, len| { configure_pin(s, 3, d, len); };
    23, peer4_key, str, 0
        => |s, d, len| { configure_pin(s, 4, d, len); };

    // Whether a replica claim needs an identity at all. `pinned`: only a
    // pinned, established TLS identity binds a replica — an unverified
    // connection, or a claim of an id with no pin, never does (fail
    // closed). `open`: a claim binds without one, as a cleartext graph
    // needs; a configured pin is still enforced when an identity arrives.
    // `principal`: only a verified chain whose principal names the
    // claimed replica (`principal_prefix` + id, optionally `.role`) binds
    // it — the authority that certified the key decides, not a pin.
    24, require_identity, u8, 0, enum { open=0, pinned=1, principal=2 }
        => |s, d, len| { s.require_identity = p_u8(d, len, 0, 0); };

    // Partitions a peer frame may name (0: any). A frame naming another
    // is dropped and counted: a bound peer speaks for the groups this
    // graph hosts, not for whichever id a frame carries.
    25, partitions, u16, 0
        => |s, d, len| { s.partitions = p_u16(d, len, 0, 0); };

    // The longest a peer link lives, in seconds, when the credential's
    // end cannot be judged (no trusted time): the link is closed and
    // redialled, and the new handshake checks the credential again.
    // 0: no bound.
    26, max_link_s, u32, 86400
        => |s, d, len| { s.max_link_s = p_u32(d, len, 0, 86_400); };

    // Under `require_identity: principal`: replica ids below `voters` are
    // the group's voters; one at or above it is a learner slot, and when
    // its principal binds this router asks `operations` (learner_admin →
    // admin_requests) to add it as a learner. The authority certified that
    // principal through a join only the slot's own credential could make,
    // so binding is the admission. 0: no slot is admitted here.
    28, voters, u8, 0
        => |s, d, len| { s.voters = p_u8(d, len, 0, 0); };

    // 1: relay each client connection's peer (`MSG_PEER` from the
    // transport) on `cleartext` as `MSG_CLIENT_PEER` under the client id,
    // ahead of its first frame — for a consumer that names a connection
    // by its client — its mirrored output horizon
    // (`MSG_CURSOR_HORIZON`) as `MSG_CLIENT_HORIZON`, and a takeover's
    // resume point (`MSG_CURSOR_RESUMED`) as `MSG_CLIENT_RESUMED`; and
    // relay `MSG_CLIENT_DELIVERED` from `client_resp` to the transport as
    // `CMD_CURSOR_DELIVERED`. The listener asks for the `stream_cursor`
    // sideband (`net_proto::flag::CURSORS`) to carry them. 0 (default):
    // nothing but frames and closes.
    29, forward_peer, u8, 0
        => |s, d, len| { s.forward_peer = p_u8(d, len, 0, 0); };

    // The principal prefix `require_identity: principal` completes with a
    // replica's id. One that does not fit is not taken (names nothing).
    27, principal_prefix, str, 0
        => |s, d, len| {
            if len <= peer_policy::PRINCIPAL_MAX && !d.is_null() {
                core::ptr::copy_nonoverlapping(d, s.principal_prefix.as_mut_ptr(), len);
                s.principal_prefix_len = len as u8;
            }
        };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    30, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

/// Adopt peer `idx`'s pinned key fingerprint, 64 hex characters. One that
/// does not parse pins nothing — which, with `require_identity: pinned`,
/// leaves that replica unbindable rather than bindable by any key.
unsafe fn configure_pin(s: &mut ModuleState, idx: usize, d: *const u8, len: usize) {
    if idx >= MAX_NODES || d.is_null() {
        return;
    }
    if let Some(fp) = peer_policy::parse_pin(core::slice::from_raw_parts(d, len)) {
        s.pins[idx] = fp;
        s.pinned |= 1 << idx;
    }
}

/// Adopt a peer's authority, `host[:port]`. A peer that does not fit the
/// buffer or does not parse is left unconfigured rather than dialled at a
/// truncated name, which would be a different host.
unsafe fn configure_peer(s: &mut ModuleState, idx: usize, d: *const u8, len: usize) {
    if idx >= MAX_NODES || d.is_null() || len == 0 || len > PEER_AUTHORITY_MAX {
        return;
    }
    let text = core::slice::from_raw_parts(d, len);
    let Some((_, port)) = net_proto::Target::parse(text) else {
        return;
    };
    let peer = &mut s.peer_addrs[idx];
    peer.authority[..len].copy_from_slice(text);
    peer.authority_len = len as u8;
    peer.port = port.unwrap_or(PEER_DEFAULT_PORT);
    peer.configured = true;
}

// net_proto stream contract — Fluxor's contract
// (`fluxor_abi::contracts::net::net_proto`) is authoritative: every event/command payload leads with
// `conn_id: u16 LE`. Local aliases keep the short names used below.
use abi::contracts::net::{net_proto, stream_cursor};
const NMSG_ACCEPT: u8 = net_proto::MSG_ACCEPTED;
const NMSG_DATA: u8 = net_proto::MSG_DATA;
const NMSG_CLOSED: u8 = net_proto::MSG_CLOSED;
const NMSG_PEER: u8 = net_proto::MSG_PEER;
const NMSG_HORIZON: u8 = stream_cursor::MSG_CURSOR_HORIZON;
const NMSG_RESUMED: u8 = stream_cursor::MSG_CURSOR_RESUMED;
const NMSG_CONNOK: u8 = net_proto::MSG_CONNECTED;

const NCMD_BIND: u8 = net_proto::CMD_BIND;
const NCMD_SEND: u8 = net_proto::CMD_SEND;
const NCMD_CLOSE: u8 = net_proto::CMD_CLOSE;
const NCMD_DELIVERED: u8 = stream_cursor::CMD_CURSOR_DELIVERED;
const NCMD_CONNECT_TO: u8 = net_proto::CMD_CONNECT_TO;
const NSOCK_STREAM: u8 = net_proto::SOCK_TYPE_STREAM;

// Identity handshake: first message on any peer connection.
// [magic: u16 LE = 0xC1A0] [replica_id: u8]
const ID_MAGIC: u16 = 0xC1A0;
const ID_MSG_LEN: usize = 3;

/// Longest key fingerprint `MSG_PEER_IDENTITY` can carry (SHA-256).
const PEER_FP_MAX: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
struct Conn {
    // The u64s lead so `repr(C)` packs the rest without padding: the
    // table is MAX_CONNS of these.
    /// End of the peer credential's validity, Unix seconds (0: none
    /// stated), and when the connection bound a replica (monotonic ms).
    not_after: u64,
    bound_ms: u64,
    /// Since when a claim has been held in `frag` (see `claim_held`).
    claim_at: u64,
    /// The `wire::PEER_CHECK_*` bits `MSG_PEER_IDENTITY` reported ran on
    /// this connection, valid only while `tls_verified`; the re-keyed
    /// record on `client_identity` carries the same.
    checks: u32,
    /// Transport connection id (NetProto u16 LE on the wire), and the
    /// session generation its completion carried (0: none).
    conn_id: u16,
    generation: u16,
    replica_id: i8, // -1 = unknown (client or pre-identify), 0..6 = peer
    active: bool,
    outbound: bool,   // we initiated
    identified: bool, // identity handshake complete
    /// True once `MSG_PEER_IDENTITY` from the TLS layer reported an
    /// established peer credential on this connection: the peer proved
    /// possession of the key, and the key was authenticated by a chain
    /// to a configured anchor or by a configured pin. It does NOT say
    /// which replica the peer is: the
    /// transport has no notion of a replica id, so
    /// `MSG_PEER_IDENTITY` carries none. What it buys is `peer_fp`:
    /// a plaintext claim of a replica id is refused when another
    /// connection already holds that id under a different key.
    tls_verified: bool,
    /// The TLS layer has reported this connection's identity — verified
    /// or not. A connection takes one report for its life
    /// ([`peer_policy::identity_reported`]).
    identity_seen: bool,
    /// A replica claim held in `frag` for this connection's identity
    /// report ([`peer_policy::Claim::Wait`]).
    claim_held: bool,
    /// This slot's identity has been delivered on `client_identity`, so
    /// its closing owes a revoke.
    identity_forwarded: bool,
    /// The peer's key fingerprint from `MSG_PEER_IDENTITY`, valid only
    /// while `tls_verified`.
    peer_fp: [u8; PEER_FP_MAX],
    peer_fp_len: u8,
    /// The verified principal from `MSG_PEER_IDENTITY` (empty: none),
    /// valid only while `tls_verified`.
    principal: [u8; peer_policy::PRINCIPAL_MAX],
    principal_len: u8,
    /// Pre-identify fragment: bytes of a connection's opening data
    /// that arrived in a chunk shorter than the 3-byte handshake
    /// magic. Buffered here (never dropped) until enough bytes exist
    /// to classify the conn as peer or client.
    frag_len: u8,
    frag: [u8; ID_MSG_LEN],
    /// Our identity frame is still owed on this conn (outbound after
    /// CONNOK; inbound reply after the peer identified). The transport
    /// write is atomic and returns 0 on backpressure — a dropped
    /// identity with no retry leaves the peer's side of the handshake
    /// incomplete FOREVER (the peer keeps `connected = false`, redials
    /// on its cadence, and the fresh conn's identity dedup then kills
    /// the previous one — a 2 s dial/close loop that carries no raft
    /// traffic). `flush_pending_identity` retries every step until the
    /// write commits.
    identity_pending: bool,
}

impl Conn {
    const fn empty() -> Self {
        Self {
            conn_id: 0,
            generation: 0,
            replica_id: -1,
            active: false,
            outbound: false,
            identified: false,
            tls_verified: false,
            identity_seen: false,
            claim_held: false,
            claim_at: 0,
            checks: 0,
            identity_forwarded: false,
            peer_fp: [0; PEER_FP_MAX],
            peer_fp_len: 0,
            principal: [0; peer_policy::PRINCIPAL_MAX],
            principal_len: 0,
            not_after: 0,
            bound_ms: 0,
            frag_len: 0,
            frag: [0; ID_MSG_LEN],
            identity_pending: false,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PeerAddr {
    /// The peer as configured, `host[:port]`, dialled verbatim.
    authority: [u8; PEER_AUTHORITY_MAX],
    authority_len: u8,
    /// The authority's port, or [`PEER_DEFAULT_PORT`] when it names none.
    port: u16,
    configured: bool,
    connected: bool,
    last_attempt_ms: u64,
    /// Wall-clock (ms) of the last identified frame received from this peer.
    /// A healthy Raft link always carries traffic within a heartbeat interval
    /// (leader → AE/heartbeat, follower → response), so a `connected` peer that
    /// goes silent past `PEER_LIVENESS_MS` is a dead/half-open link the
    /// transport never reported closed — `reconnect_stale_peers` tears it down
    /// so the existing redial path re-establishes it. Set on identity and on
    /// every received peer frame; meaningless while `!connected`.
    last_rx_ms: u64,
}

/// Compile-time bound on `ModuleState`, nearly all of it the `MAX_CONNS` table.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (3_609_144 B): fields fit, another table does not.
const STATE_FOOTPRINT_BUDGET: usize = 4 * 1024 * 1024;
const _: () = assert!(
    core::mem::size_of::<ModuleState>() <= STATE_FOOTPRINT_BUDGET,
    "ModuleState exceeds STATE_FOOTPRINT_BUDGET",
);

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,

    // Channels
    net_in: i32,       // in[0]: cleartext net_proto events from tls/ip
    peer_tx: i32,      // in[1]: routed-partitioned outbound from consensus
    repl_tx: i32,      // in[2]: routed-partitioned outbound from replicator
    client_resp: i32,  // in[3]: slot-tagged responses from the gateway
    tls_identity: i32, // in[4]: MSG_PEER_IDENTITY from foundation tls
    dial_in: i32,      // in[5]: events for dialled conns, when they have their own transport
    /// Pinned key fingerprints by replica id, which ids have one, and the
    /// binding policy (params 19-26).
    pins: [[u8; PEER_FP_MAX]; MAX_NODES],
    pinned: u8,
    require_identity: u8,
    /// `require_identity: principal`: the principal prefix a replica's id
    /// completes (`spiffe://<domain>/tenant/<t>/device/replica-`).
    principal_prefix: [u8; peer_policy::PRINCIPAL_MAX],
    principal_prefix_len: u8,
    /// `voters`: replica ids below it are the group's voters; a replica at
    /// or above it is a learner slot, admitted to the group when its
    /// principal binds (0: none admitted here).
    voters: u8,
    /// `forward_peer`: relay client peers as `MSG_CLIENT_PEER`.
    forward_peer: u8,
    /// Per learner slot: when its ADD_LEARNER is next asked (while its
    /// principal stays bound), and whether this binding's first ask is
    /// still to be logged. Asked again and again — at bind the group may
    /// have no leader to commit it (a follower answers NOT_LEADER and does
    /// nothing), and the leader answers an admitted learner without a log
    /// entry, so a repeat costs nothing.
    learner_ask_at: [u64; 8],
    learners_fresh: u8,
    partitions: u16,
    max_link_s: u32,
    /// Replica claims refused for want of a pinned identity, connections
    /// closed on a contradicting identity report, peer frames dropped for
    /// naming a partition out of scope, and links closed at their
    /// credential's end.
    claims_refused: u32,
    identity_conflicts: u32,
    /// Identity reports dropped from a full [`peer_policy::Awaiting`].
    identities_dropped: u32,
    /// Connections closed because their identity could not be delivered
    /// on `client_identity`, or did not come in time for their data.
    identity_forwards_failed: u32,
    /// Slots whose closing owes a revoke on `client_identity`, oldest
    /// first. A full queue drops the revoke: the slot's next connection
    /// delivers its own identity before any of its frames, so a missed
    /// revoke costs the admission stage a table entry, never a grant.
    revokes: [u16; REVOKES_MAX],
    revokes_len: u8,
    /// The slot and transport connection of the retained client frame,
    /// and since when it has waited for that connection's identity.
    client_stash_slot: u16,
    client_stash_conn: u16,
    client_stash_at: u64,
    /// Identity reports for connections the TLS layer has not opened yet.
    awaiting: peer_policy::Awaiting<AWAITING_IDENTITIES>,
    partitions_refused: u32,
    links_expired: u32,
    net_out: i32,         // out[0]: net_proto commands to tls/ip
    dial_out: i32,        // out[4]: commands for dialled conns (see `dial_in`)
    client_identity: i32, // out[5]: identities re-keyed to `wire::ConnId`
    /// out[6]: local membership commands for `operations.admin_requests`
    /// (MSG_ADMIN_COMMAND) — `ADD_LEARNER` for a learner slot a principal
    /// bound. -1 when unwired.
    learner_admin: i32,
    cleartext: i32, // out[1]: non-Raft client data → gateway
    peer_rx: i32,   // out[2]: AppendEntries acks → replicator_pN
    raft_rpc: i32,  // out[3]: votes/AE/heartbeats → consensus_pN

    // Config
    self_id: ReplicaId,
    peer_count: u8,
    listen_port: u16,
    ring: ring_metrics::RingClock,
    bytes_in: u64,
    bytes_out: u64,

    // Connection table
    conns: [Conn; MAX_CONNS],
    /// Reverse index keyed by transport conn id: `slot + 1` of the
    /// active `Conn` holding that id, 0 = none. Maintained by
    /// `register_conn` / `clear_slot`, so every per-frame lookup is
    /// O(1) instead of a walk of the whole table.
    slot_by_conn: [u16; CONN_ID_SPACE],
    /// Reverse index keyed by replica id: `slot + 1` of the `Conn`
    /// whose `replica_id` is that peer, 0 = none. Exact — the identity
    /// dedup keeps one slot per replica — and maintained by
    /// `bind_replica` / `unbind_replica` / `clear_slot`, so outbound
    /// unicast and broadcast never scan the client population.
    slot_by_replica: [u16; MAX_NODES],
    /// Free-slot cursor for `alloc_conn`: the scan starts here and
    /// wraps, so allocation is O(1) amortised rather than a walk from
    /// slot 0 past every live connection.
    next_alloc: u16,
    /// One past the highest slot that may be active; the bound the
    /// per-step and per-second sweeps walk instead of `MAX_CONNS`.
    conn_high: u16,
    /// Number of active slots whose identity frame is still owed
    /// (`identity_pending`). `flush_pending_identity` skips its sweep
    /// while this is zero, which is almost every step.
    identity_owed: u16,

    // Peer addresses (indexed by replica_id)
    peer_addrs: [PeerAddr; MAX_NODES],

    // State
    bound: bool,
    /// Set once we've warned about a `MSG_ACCEPTED` that is not the
    /// contract's exact record. Its listener port cannot be trusted, so
    /// the frame is dropped: claiming it on a shared provider would
    /// pull another anchor's connection in here as a bogus client
    /// proposal. Warn once, not per-accept.
    short_accept_warned: bool,

    /// Retained inbound peer chunk whose destination channel could not
    /// accept it (length 0 = empty). `process_net_events` stops
    /// draining while this is occupied so the destination's continuous
    /// framed byte stream never loses or reorders a chunk mid-stream.
    inb_stash_len: u16,
    /// Replica whose retained bytes these are; they resume through the
    /// same per-record walk as fresh bytes, so a chunk that holds
    /// records for two destinations is never split by guessing.
    inb_stash_rid: i8,
    /// Retained client frame the `cleartext` consumer refused (length
    /// 0 = empty): the message type and the slot-tagged payload, resent
    /// ahead of any further inbound event. The codec behind `cleartext`
    /// parses each connection as a continuous byte stream, so a refused
    /// chunk treated as a drop silences that connection for good — its
    /// later packets parse against a hole. Measured as every
    /// connection past the first few dozen never being acknowledged
    /// again once a burst of publishes filled the edge.
    client_stash_len: u16,
    client_stash_type: u8,
    /// Client frames retained because `cleartext` refused them.
    client_refused: u32,
    /// Partial trailing record per peer, carried into the next chunk.
    /// TCP delivers a byte stream, not our records: one `recv` can end
    /// mid-record and the next begins mid-record. Before this existed a
    /// whole chunk was routed by the type of its FIRST record and the
    /// rest went with it — at K=64 two thirds of every link's frames
    /// landed on the wrong input, where the consumer dropped them as
    /// not its type. Measured: 300 frames/s sent, 90/s arriving.
    peer_tail_len: [u16; MAX_NODES],
    /// Retained client-response command payload awaiting net_out
    /// space (length 0 = empty). Also the staging buffer for every
    /// response frame, so the hot path never re-zeroes an 8 KiB stack
    /// buffer per iteration.
    resp_stash_len: u16,
    /// The retained payload's command: `CMD_SEND`, or `CMD_CURSOR_DELIVERED`
    /// for a relayed `MSG_CLIENT_DELIVERED`.
    resp_stash_cmd: u8,
    /// Frames dropped on this module's routing paths (oversize inbound
    /// chunk, oversize route frame, oversize response). Exported each
    /// metrics interval so the loss is never silent.
    frames_dropped: u32,
    /// Retained outbound PEER frame awaiting `net_out` space (length 0 =
    /// empty), with the conn slot its fan-out resumes from. Without the
    /// stash a refused `net_out` write loses the frame in silence, and
    /// for a BROADCAST it loses only the copies after the first: one
    /// peer keeps hearing a leader's heartbeats while another goes
    /// deaf, times out, and campaigns. At K=64 that is every group a
    /// node leads going silent to exactly one follower at once.
    out_stash_len: u16,
    out_stash_next: u16,
    out_stash_target: u8,
    out_stash_msg_type: u8,
    out_stash_partition: u16,
    /// Outbound peer writes `net_out` refused. Exported each metrics
    /// interval: a rising count means the net edge is undersized for
    /// the peer traffic (size it in the graph), not that anything was
    /// lost — the frame is retained and retried.
    tx_refused: u32,
    /// Set while a frame is retained, so the stall is logged once per
    /// episode rather than once per step.
    tx_stalled: bool,
    /// `CMD_CLOSE`s the transport is owed for connections it reported
    /// closed (`close_owed`): its answer releases the connection id, which
    /// a transport otherwise holds through a grace sweep.
    closes: close_owed::CloseOwed,
    /// Peer frames received / sent per replica id since the last
    /// accounting line, and inbound chunks retained because their
    /// destination was full. Printed once a second: the only way to see
    /// a link go quiet from the router's side.
    rx_by_replica: [u32; MAX_NODES],
    tx_by_replica: [u32; MAX_NODES],
    inb_stalls: u32,
    /// Per-input refusal tracking for the inbound walk: a destination
    /// that accepts nothing for `inbound_gate::SHED_AFTER_MS` has its
    /// records shed so it cannot hold every other event behind it.
    inb_gate: inbound_gate::Gate,
    /// Each replica link's surface verdict and owed `MSG_PEER_SURFACE`
    /// record (`surface_gate`): raft records cross a link only once the
    /// peer's surface digest has arrived and equals ours.
    surface: surface_gate::SurfaceGate<MAX_NODES>,
    /// Net events taken off `net_in` since the last accounting line.
    net_events: u32,
    last_account_ms: u64,
    inb_stash: [u8; INB_STASH_MAX],
    client_stash: [u8; CLIENT_FRAME_MAX],
    peer_tail: [[u8; ROUTE_FRAME_MAX]; MAX_NODES],
    out_stash: [u8; ROUTE_FRAME_MAX],
    resp_stash: [u8; BUF_SIZE],

    buf: [u8; BUF_SIZE],
}

// `client_resp` is read an envelope at a time whatever its size
// (`wire_channels::channel_read_msg` drains one that does not fit), so
// it takes any record a channel carries.
fluxor_rt::module_facts! {
    state: ModuleState,
    records: [in 3 CLIENT_RESP_ACCEPTS_RECORD = abi::CHANNEL_BUFFER_SIZE],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }

        let s = &mut *(state as *mut ModuleState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;

        s.net_in = in_chan;
        s.net_out = out_chan;
        s.peer_tx = dev_channel_port(sys, 0, 1);
        s.repl_tx = dev_channel_port(sys, 0, 2);
        s.client_resp = dev_channel_port(sys, 0, 3);
        s.tls_identity = dev_channel_port(sys, 0, 4);
        s.cleartext = dev_channel_port(sys, 1, 1);
        s.peer_rx = dev_channel_port(sys, 1, 2);
        s.raft_rpc = dev_channel_port(sys, 1, 3);
        s.dial_in = dev_channel_port(sys, 0, 5);
        s.dial_out = dev_channel_port(sys, 1, 4);
        s.closes = close_owed::CloseOwed::new();
        s.client_identity = dev_channel_port(sys, 1, 5);
        s.learner_admin = dev_channel_port(sys, 1, 6);

        // Defaults + TLV param parsing
        s.pins = [[0; PEER_FP_MAX]; MAX_NODES];
        s.pinned = 0;
        s.claims_refused = 0;
        s.identity_conflicts = 0;
        s.identities_dropped = 0;
        s.identity_forwards_failed = 0;
        s.revokes_len = 0;
        s.awaiting = peer_policy::Awaiting::new();
        s.partitions_refused = 0;
        s.links_expired = 0;
        s.ring = ring_metrics::RingClock::new();
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        // Peer addresses are not yet configurable via TLV — they'll be
        // added as a blob param. For now, multi-node requires manual
        // configuration or a discovery mechanism.

        for i in 0..MAX_CONNS {
            s.conns[i] = Conn::empty();
        }
        s.slot_by_conn = [0; CONN_ID_SPACE];
        s.slot_by_replica = [0; MAX_NODES];
        s.next_alloc = 0;
        s.conn_high = 0;
        s.identity_owed = 0;
        s.inb_stash_len = 0;
        s.inb_stash_rid = -1;
        s.client_stash_len = 0;
        s.client_stash_type = 0;
        s.client_refused = 0;
        s.peer_tail_len = [0; MAX_NODES];
        s.resp_stash_len = 0;
        s.resp_stash_cmd = NCMD_SEND;
        s.out_stash_len = 0;
        s.out_stash_next = 0;
        s.out_stash_target = 0;
        s.out_stash_msg_type = 0;
        s.out_stash_partition = 0;
        s.tx_refused = 0;
        s.tx_stalled = false;
        s.short_accept_warned = false;
        s.rx_by_replica = [0; MAX_NODES];
        s.tx_by_replica = [0; MAX_NODES];
        s.inb_stalls = 0;
        s.inb_gate = inbound_gate::Gate::new();
        s.surface = surface_gate::SurfaceGate::new();
        s.net_events = 0;
        s.last_account_ms = 0;
        s.frames_dropped = 0;

        dev_log(sys, 3, b"[pr] init".as_ptr(), 9);
        0
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI (`fluxor_abi`),
    // the kernel passes a valid, exclusively-borrowed `state` of
    // at least `MODULE_STATE_BYTES` bytes, and a `syscalls`
    // table whose function pointers reach live kernel routines.
    // The dereferences and syscall invocations below rely on
    // those guarantees.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;
        let now = dev_millis(sys);
        if !s.bound {
            try_bind(s, sys);
        }
        // Tear down any silently-dead peer link BEFORE redialing, so the
        // reconnect happens in the same step the staleness is detected.
        reconnect_stale_peers(s, sys, now);
        // Retry identity frames that hit transport backpressure — a
        // half-done handshake never completes on its own.
        flush_pending_identity(s, sys);
        flush_owed_surface(s, sys);
        connect_peers(s, sys, now);
        // Drain TLS identity bindings BEFORE processing inbound net events
        // so a per-connection identity is in place by the time any in-band
        // handshake arrives.
        if s.client_identity >= 0 {
            // Revokes first: a slot reused this step must not have its new
            // identity overtaken by its old one's revoke.
            flush_revokes(s, sys);
        }
        drain_tls_identity(s, sys, now);
        send_owed_learners(s, sys);
        process_net_events(s, sys, now);
        // Second flush, after inbound processing: an identity owed by
        // a handshake that completed THIS step would otherwise stay
        // pending until the next one, and routing below skips a conn
        // whose identity is still owed — so the frames it drops would
        // be dropped for a whole step longer than necessary.
        flush_pending_identity(s, sys);
        flush_owed_surface(s, sys);
        route_outbound_chan(s, sys, s.peer_tx);
        route_outbound_chan(s, sys, s.repl_tx);
        route_client_responses(s, sys);
        if let Some(report) = s.ring.due(sys, now, 1) {
            report.run(sys, 0, ring_metrics::NODE, &samples(s));
        }
        account(s, sys, now);

        arm(s, sys, now);
        StepReturn::Continue
    }
}

/// Arm the earliest of this module's clocks: the next dial to a peer it
/// dials and has no link to, a link's liveness window, a learner re-ask, a
/// retained inbound chunk's shedding, a client frame's identity wait, the
/// accounting tick while a link is up (its claim and credential checks)
/// or telemetry is collected, and the metrics round. Refused writes step
/// this module when their port drains, so none is armed for them.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn arm(s: &ModuleState, sys: &SyscallTable, now: u64) {
    let mut w = Wake::new(now);
    for i in 0..MAX_NODES {
        let p = &s.peer_addrs[i];
        if !p.configured || i == s.self_id as usize {
            continue;
        }
        if p.connected {
            w.after(p.last_rx_ms, PEER_LIVENESS_MS + 1);
        } else if (i as u8) > s.self_id && links::dial_chan(s) >= 0 {
            w.after(p.last_attempt_ms, RECONNECT_MS);
        }
    }
    if s.learner_admin >= 0 && s.require_identity == REQUIRE_PRINCIPAL && s.voters != 0 {
        for id in s.voters..8u8 {
            if links::slot_of_replica(s, id) != MAX_CONNS {
                w.ahead(s.learner_ask_at[id as usize]);
            }
        }
    }
    if s.inb_stash_len > 0 {
        if let Some(at) = s.inb_gate.shed_at() {
            w.at(at);
        }
    }
    if s.client_stash_len > 0 {
        w.ahead(s.client_stash_at.saturating_add(peer_policy::AWAIT_MS + 1));
    }
    let linked = s.conns[..s.conn_high as usize].iter().any(|c| c.active);
    if linked || dev_telemetry_enabled(sys) {
        w.after(s.last_account_ms, HEARTBEAT_INTERVAL_MS);
    }
    if let Some(at) = s.ring.due_at(sys) {
        w.at(at);
    }
    w.arm(sys);
}

/// One accounting line per second while a link is up or telemetry is
/// collected — this is a diagnostic of the LINK, and it must not depend
/// on a metrics port being wired: `[pr] hb rx=a/b/c tx=a/b/c ev=N stall=N refused=N ...
/// closes=sent_late/dropped/owed`, per-replica frame counts since the last
/// line, net events taken off `net_in`, inbound chunks retained for a full
/// destination, outbound writes refused, and the transport closes answered
/// late, dropped unsent, and still owed (`close_owed`).
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn account(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    if now.wrapping_sub(s.last_account_ms) < HEARTBEAT_INTERVAL_MS {
        return;
    }
    s.last_account_ms = now;
    close_expired_links(s, sys, now);
    refuse_stale_claims(s, sys, now);
    let mut line = [0u8; 160];
    let mut pos = 0usize;
    pos = log_fmt::log_field(&mut line, pos, b"[pr] hb rx=", s.rx_by_replica[0]);
    for r in 1..3 {
        pos = log_fmt::log_field(&mut line, pos, b"/", s.rx_by_replica[r]);
    }
    pos = log_fmt::log_field(&mut line, pos, b" tx=", s.tx_by_replica[0]);
    for r in 1..3 {
        pos = log_fmt::log_field(&mut line, pos, b"/", s.tx_by_replica[r]);
    }
    pos = log_fmt::log_field(&mut line, pos, b" ev=", s.net_events);
    pos = log_fmt::log_field(&mut line, pos, b" stall=", s.inb_stalls);
    pos = log_fmt::log_field(&mut line, pos, b" refused=", s.tx_refused);
    pos = log_fmt::log_field(&mut line, pos, b" cref=", s.client_refused);
    pos = log_fmt::log_field(&mut line, pos, b" shed=", s.inb_gate.shed[DEST_RPC]);
    pos = log_fmt::log_field(&mut line, pos, b"/", s.inb_gate.shed[DEST_REPL]);
    pos = log_fmt::log_field(&mut line, pos, b" closes=", s.closes.deferred);
    pos = log_fmt::log_field(&mut line, pos, b"/", s.closes.dropped);
    pos = log_fmt::log_field(&mut line, pos, b"/", s.closes.len() as u32);
    dev_log(sys, 3, line.as_ptr(), pos);
    let mut line = [0u8; 160];
    let mut pos = log_fmt::log_field(&mut line, 0, b"[pr] id claims_refused=", s.claims_refused);
    pos = log_fmt::log_field(&mut line, pos, b" conflicts=", s.identity_conflicts);
    pos = log_fmt::log_field(&mut line, pos, b" dropped=", s.identities_dropped);
    pos = log_fmt::log_field(&mut line, pos, b" fwd_failed=", s.identity_forwards_failed);
    pos = log_fmt::log_field(&mut line, pos, b" parts_refused=", s.partitions_refused);
    pos = log_fmt::log_field(&mut line, pos, b" expired=", s.links_expired);
    pos = log_fmt::log_field(
        &mut line,
        pos,
        b" surface_refused=",
        s.surface.refused_links,
    );
    pos = log_fmt::log_field(&mut line, pos, b" held=", s.surface.held_in);
    pos = log_fmt::log_field(&mut line, pos, b"/", s.surface.held_out);
    dev_log(sys, 3, line.as_ptr(), pos);
    s.rx_by_replica = [0; MAX_NODES];
    s.tx_by_replica = [0; MAX_NODES];
    s.net_events = 0;
}

/// Readings in [`samples`].
const METRICS: usize = 7;

/// What this module reports, in the order the manifest lists it.
#[must_use]
fn samples(s: &ModuleState) -> [ring_metrics::Sample; METRICS] {
    let mut open: i64 = 0;
    for c in s.conns[..s.conn_high as usize].iter() {
        if c.active {
            open += 1;
        }
    }
    [
        // Open peer connections.
        ring_metrics::gauge("connections_open", open),
        // Total data bytes received from the network.
        ring_metrics::counter("bytes_in", s.bytes_in as i64),
        // Total data bytes sent to the network.
        ring_metrics::counter("bytes_out", s.bytes_out as i64),
        // Frames the router dropped (oversize chunk / route frame /
        // undeliverable response).
        ring_metrics::counter("frames_dropped", s.frames_dropped as i64),
        // Outbound peer writes `net_out` refused and retried. A rising count
        // means the peer net edge is undersized for the traffic; nothing was
        // lost.
        ring_metrics::counter("tx_refused", s.tx_refused as i64),
        // Client chunks the `cleartext` consumer refused and the router
        // retained (see `peer_router::client_stash`). A refusal used as a drop
        // corrupts that connection's protocol stream for good — the codec
        // parses a continuous byte stream — so the chunk is held and inbound
        // draining pauses until it lands. Steady state 0; a climbing value
        // means the codec's input edge is too small for the connection count.
        ring_metrics::counter("client_refused", s.client_refused as i64),
        // Peer links refused because the peer's surface digest differs from
        // ours (or its record was malformed). Such a link carries no raft
        // record for its life.
        ring_metrics::counter("surface_refused", i64::from(s.surface.refused_links)),
    ]
}

// ── Inbound event processing ────────────────────────────────

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
unsafe fn process_net_events(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    if s.net_in < 0 {
        return;
    }
    // Closes owed from earlier steps go first; they hold nothing else up.
    flush_closes(s, sys, now);

    // A retained chunk goes out FIRST, and no further inbound events
    // are drained until it does: consumers parse a continuous framed
    // stream, so reordering or skipping a chunk desyncs them for good.
    if !flush_inbound_stash(s, sys) {
        return;
    }
    if !flush_client_stash(s, sys, now) {
        return;
    }

    // The listener's transport, then the dials' when they have their own.
    // Every stash holds one frame, so an event that has to be held stops
    // the drain of BOTH channels (`break 'drain`): the next one could be
    // held too, and would overwrite it.
    'drain: for chan in [s.net_in, s.dial_in] {
        if chan < 0 {
            continue;
        }
        for _ in 0..8 {
            if !wire_channels::readable(sys, chan) {
                break;
            }

            // Read one net_proto TLV frame: [msg_type:1] [len:2 LE] [payload]
            let (event, payload_len) = net_read_frame(sys, chan, s.buf.as_mut_ptr(), BUF_SIZE);
            s.net_events = s.net_events.wrapping_add(1);
            if event == 0 {
                break;
            }

            // payload starts at buf[3]; every frame leads with the
            // connection id as u16 LE (NetProto contract).
            let conn_id = if payload_len >= 2 {
                u16::from_le_bytes([s.buf[NET_FRAME_HDR], s.buf[NET_FRAME_HDR + 1]])
            } else {
                0
            };

            match event {
                NMSG_ACCEPT => {
                    // We share `net_in` (linux_net / ip `net_out`) with the
                    // other anchors on this node — wave's `http` module binds
                    // the diagnostic port on the same provider. The provider
                    // tees every MSG_ACCEPTED to all anchors and stamps the
                    // accepting listener's port so each anchor claims only
                    // the conns its own CMD_BIND accepted (see fluxor
                    // `ip::net_send_accepted` / `linux_net` providers). Without
                    // this filter peer_router would alloc a slot for a
                    // diagnostic HTTP connection and forward its raw HTTP
                    // bytes to the gateway as a bogus client proposal.
                    let payload = &s.buf[NET_FRAME_HDR..NET_FRAME_HDR + payload_len];
                    let Some((local_port, generation)) = net_proto::accepted_parts(payload)
                        .map(|a| (a.local_port, a.opening.generation))
                    else {
                        // Not a record the contract defines. Claiming it would
                        // take whatever the provider accepted, on any listener,
                        // as a client of this router. Warn once and drop it.
                        if !s.short_accept_warned {
                            s.short_accept_warned = true;
                            let m = b"[pr] malformed MSG_ACCEPTED; dropped";
                            dev_log(sys, 2, m.as_ptr(), m.len());
                        }
                        continue;
                    };
                    if local_port == s.listen_port {
                        reap_conn_id(s, sys, conn_id);
                        if let Some(slot) = alloc_conn(s) {
                            register_conn(s, slot, conn_id, generation, false);
                            adopt_awaiting_identity(s, sys, slot, now);
                        }
                    }
                }
                NMSG_PEER => {
                    // `[conn_id][family][addr:16][port]`: the client of a
                    // connection this router claimed, under its client id.
                    if s.forward_peer == 0 || payload_len < net_proto::PEER_LEN {
                        continue;
                    }
                    // A connection this router dialled, or one a peer
                    // replica identified on, is a replica link, not a
                    // client: its peer is no client's.
                    let slot = find_conn(s, conn_id);
                    if slot >= MAX_CONNS
                        || s.cleartext < 0
                        || s.conns[slot].outbound
                        || s.conns[slot].replica_id >= 0
                    {
                        continue;
                    }
                    let mut rec = [0u8; net_proto::PEER_LEN];
                    rec.copy_from_slice(&s.buf[NET_FRAME_HDR..NET_FRAME_HDR + net_proto::PEER_LEN]);
                    rec[..2].copy_from_slice(&(slot as u16).to_le_bytes());
                    if !deliver_client_frame(s, sys, wire::MSG_CLIENT_PEER, &rec, now) {
                        break 'drain;
                    }
                }
                NMSG_HORIZON => {
                    // `[conn_id][bytes_through:u64]`: how much of a client
                    // connection's output the transport's standby holds,
                    // under its client id, in order with its frames.
                    if s.forward_peer == 0 || payload_len != stream_cursor::HORIZON_LEN {
                        continue;
                    }
                    let slot = find_conn(s, conn_id);
                    if slot >= MAX_CONNS
                        || s.cleartext < 0
                        || s.conns[slot].outbound
                        || s.conns[slot].replica_id >= 0
                    {
                        continue;
                    }
                    let mut rec = [0u8; stream_cursor::HORIZON_LEN];
                    rec.copy_from_slice(
                        &s.buf[NET_FRAME_HDR..NET_FRAME_HDR + stream_cursor::HORIZON_LEN],
                    );
                    rec[..2].copy_from_slice(&(slot as u16).to_le_bytes());
                    if !deliver_client_frame(s, sys, wire::MSG_CLIENT_HORIZON, &rec, now) {
                        break 'drain;
                    }
                }
                NMSG_RESUMED => {
                    // `[conn_id][consumer_cursor:u64][in_bytes:u64]
                    // [out_bytes:u64]`: where
                    // a client connection's predecessor stood when a
                    // takeover resumed it here, under its client id, ahead
                    // of its frames.
                    if s.forward_peer == 0 || payload_len != stream_cursor::RESUMED_LEN {
                        continue;
                    }
                    let slot = find_conn(s, conn_id);
                    if slot >= MAX_CONNS
                        || s.cleartext < 0
                        || s.conns[slot].outbound
                        || s.conns[slot].replica_id >= 0
                    {
                        continue;
                    }
                    let mut rec = [0u8; stream_cursor::RESUMED_LEN];
                    rec.copy_from_slice(
                        &s.buf[NET_FRAME_HDR..NET_FRAME_HDR + stream_cursor::RESUMED_LEN],
                    );
                    rec[..2].copy_from_slice(&(slot as u16).to_le_bytes());
                    if !deliver_client_frame(s, sys, wire::MSG_CLIENT_RESUMED, &rec, now) {
                        break 'drain;
                    }
                }
                NMSG_CONNOK => {
                    // Outbound connection established — send identity. Claimed by
                    // requester tag, so a fanned `net_out` hands this module only
                    // the connections it dialled.
                    // `[conn_id u16][tag u16][generation u16]`, read through
                    // the contract's accessors rather than at fixed offsets.
                    let payload = &s.buf[NET_FRAME_HDR..NET_FRAME_HDR + payload_len];
                    let Some(c) = net_proto::connected_parts(payload) else {
                        continue;
                    };
                    let tag = c.requester_tag;
                    let generation = c.opening.generation;
                    let mine =
                        tag == dev_requester_tag(sys) || tag == net_proto::REQUESTER_TAG_NONE;
                    dev_log(sys, 2, b"[pr] dial-ok".as_ptr(), 11);
                    if mine {
                        reap_conn_id(s, sys, conn_id);
                        if let Some(slot) = alloc_conn(s) {
                            register_conn(s, slot, conn_id, generation, true);
                            if adopt_awaiting_identity(s, sys, slot, now) {
                                send_identity(s, sys, slot);
                            }
                        }
                    }
                }
                NMSG_DATA => {
                    // payload: [conn_id: u16 LE] [data...]
                    if payload_len < 3 {
                        continue;
                    }
                    let data_start = NET_FRAME_HDR + 2; // after header + conn_id
                    let data_len = payload_len - 2;
                    s.bytes_in = s.bytes_in.wrapping_add(data_len as u64); // ingress

                    // Inbound copy sized for the largest peer frame (batched
                    // AppendEntries ≈ 2 KiB + headers). A chunk over the
                    // route budget is a contract violation; truncating it
                    // poisons the destination's framed byte stream just as
                    // surely as losing it — drop the whole chunk and count.
                    if data_len > ROUTE_FRAME_MAX {
                        s.frames_dropped = s.frames_dropped.wrapping_add(1);
                        dev_log(sys, 2, b"[pr] oversize chunk".as_ptr(), 19);
                        continue;
                    }
                    let mut local = [0u8; ROUTE_FRAME_MAX];
                    let cl = data_len;
                    local[..cl].copy_from_slice(&s.buf[data_start..data_start + cl]);

                    let slot = find_conn(s, conn_id);
                    if slot >= MAX_CONNS {
                        continue;
                    }

                    if !s.conns[slot].identified {
                        // Try to parse identity message. `true` = a
                        // coalesced tail was stashed for a backpressured
                        // destination: stop draining so the stream stays
                        // continuous (same rule as the stash below).
                        if handle_identity(s, sys, slot, &local[..cl], now) {
                            break 'drain;
                        }
                    } else {
                        // Peer traffic: a byte stream of 5-byte partitioned
                        // envelopes `[partition_id:u16 LE][msg_type:u8]
                        // [len:u16 LE]`, walked RECORD BY RECORD and routed
                        // per record — APPEND_ENTRIES_RESP and snapshot
                        // traffic to `peer_rx`, the other raft RPCs to
                        // `raft_rpc`, anything else dropped as untrusted.
                        let rid = s.conns[slot].replica_id;
                        if rid >= 0 && (rid as usize) < MAX_NODES {
                            // Liveness: this peer's link is carrying traffic.
                            s.peer_addrs[rid as usize].last_rx_ms = now;
                            if ingest_peer_bytes(s, sys, rid as u8, &local[..cl]) {
                                // A destination refused mid-chunk: the rest is
                                // retained at a record boundary, and no further
                                // event is drained until it goes — order on
                                // this link is what the consumers parse by.
                                break 'drain;
                            }
                        } else {
                            // Client traffic → gateway. Frame each record as
                            // a MSG_CLIENT_FRAME envelope so records from
                            // different conns don't coalesce on the byte
                            // FIFO (see wire::MSG_CLIENT_FRAME). The u16 LE
                            // tag is the `wire::ConnId`: the SLOT INDEX of
                            // this table, which route_client_responses maps
                            // back to the transport conn id.
                            //
                            // Sized to pass the full inbound copy
                            // (`ROUTE_FRAME_MAX`); the gateway's
                            // `surface::msg_buf` is `2 + ROUTE_FRAME_MAX` and
                            // channel_read_msg silently discards anything
                            // larger, so the two bounds move together.
                            if s.cleartext >= 0 && cl <= ROUTE_FRAME_MAX {
                                let mut tagged = [0u8; CLIENT_FRAME_MAX];
                                tagged[..2].copy_from_slice(&(slot as u16).to_le_bytes());
                                tagged[2..2 + cl].copy_from_slice(&local[..cl]);
                                // A refusal retains the chunk and stops the
                                // drain: the next event may be more bytes
                                // for this connection.
                                if !deliver_client_frame(
                                    s,
                                    sys,
                                    wire::MSG_CLIENT_FRAME,
                                    &tagged[..2 + cl],
                                    now,
                                ) {
                                    break 'drain;
                                }
                            }
                        }
                    }
                }
                NMSG_CLOSED => {
                    dev_log(sys, 2, b"[pr] net-closed".as_ptr(), 15);
                    {
                        // Attribute peer-link closes: an anonymous
                        // net-closed is undiagnosable when a reconnect
                        // misbehaves (this arm also fires for every HTTP
                        // client close on shared-transport graphs).
                        let slot0 = find_conn(s, conn_id);
                        if slot0 < MAX_CONNS && s.conns[slot0].replica_id >= 0 {
                            let mut m = *b"[pr] peer closed p=?";
                            m[19] = b'0' + (s.conns[slot0].replica_id as u8 % 10);
                            dev_log(sys, 3, m.as_ptr(), m.len());
                        }
                    }
                    if payload_len >= 2 {
                        let slot = find_conn(s, conn_id);
                        if slot < MAX_CONNS {
                            let rid = s.conns[slot].replica_id;
                            // Client socket closed: tell the app layer so it can
                            // release per-connection state (protocol_router sniff,
                            // codec reassembly, session consumers/group members).
                            // Peers (rid >= 0) are handled by the Raft liveness
                            // machinery below, not this notice. The gateway-facing
                            // u16 LE tag is the SLOT INDEX (`wire::ConnId`),
                            // matching the MSG_CLIENT_FRAME tagging above.
                            // The notice is retained like data: a drop
                            // here leaves the codec holding a connection
                            // the transport has already recycled.
                            let closed_held = rid < 0
                                && s.cleartext >= 0
                                && !deliver_client_frame(
                                    s,
                                    sys,
                                    wire::MSG_CONN_CLOSED,
                                    &(slot as u16).to_le_bytes(),
                                    now,
                                );
                            // The transport keeps a closed connection's
                            // id (and a FIN'd socket) until its consumer
                            // answers with CMD_CLOSE: a client's or a
                            // peer link's alike, so dropped clients never
                            // run the node out of connections and a peer's
                            // redial is not held behind the sweep.
                            let close_chan = out_for(s, slot);
                            answer_close(s, sys, close_chan, conn_id, now);
                            clear_slot(s, slot);
                            // Only mark the peer disconnected if NO other
                            // identified link to it survives. `handle_identity`'s
                            // dedup routinely closes a superseded DUPLICATE link
                            // the instant the live one identifies; clearing
                            // `connected` unconditionally on that close made
                            // `connect_peers` redial into a fresh duplicate, which
                            // dedup then closed too — a self-sustaining churn loop
                            // that floods the shared linux_net net_out tee /
                            // net_in merge and starves the client anchors (redis
                            // unreachable on busy/dialing nodes). Keeping
                            // `connected` while a live link remains breaks the loop.
                            if rid >= 0 && (rid as usize) < MAX_NODES && !still_linked(s, rid as u8)
                            {
                                s.peer_addrs[rid as usize].connected = false;
                            }
                            if closed_held {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Feed `bytes` from replica `rid` into the per-record walk, prefixed
/// by whatever partial record the previous chunk left. Returns true
/// when a destination refused and the remainder was retained — the
/// caller must stop draining events until `flush_inbound_stash` clears
/// it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
unsafe fn ingest_peer_bytes(
    s: &mut ModuleState,
    sys: &SyscallTable,
    rid: u8,
    bytes: &[u8],
) -> bool {
    let r = rid as usize;
    let tail = s.peer_tail_len[r] as usize;
    let mut assembled = [0u8; INB_STASH_MAX];
    if tail + bytes.len() > INB_STASH_MAX {
        // Cannot happen with a bounded chunk and a bounded tail, but a
        // partial record longer than any legal record is a desynced
        // stream: drop the carry-over and count, rather than parse
        // garbage as lengths.
        s.frames_dropped = s.frames_dropped.wrapping_add(1);
        s.peer_tail_len[r] = 0;
        return false;
    }
    assembled[..tail].copy_from_slice(&s.peer_tail[r][..tail]);
    assembled[tail..tail + bytes.len()].copy_from_slice(bytes);
    s.peer_tail_len[r] = 0;
    let total = tail + bytes.len();
    match route_peer_records(s, sys, rid, &assembled[..total]) {
        Ok(()) => false,
        Err(off) => {
            let rest = total - off;
            s.inb_stash[..rest].copy_from_slice(&assembled[off..total]);
            s.inb_stash_len = rest as u16;
            s.inb_stash_rid = rid as i8;
            s.inb_stalls = s.inb_stalls.wrapping_add(1);
            true
        }
    }
}

/// Walk complete records in `bytes`, delivering each to the input its
/// type belongs on. A trailing partial record is saved as the peer's
/// tail. `Err(offset)` names the record whose destination refused; every
/// record before it went out, nothing at or after it did. A destination
/// that has accepted nothing for `inbound_gate::SHED_AFTER_MS` does not
/// hold the walk: its records are shed whole and counted (see
/// `inbound_gate`), so one wedged input cannot stall every event behind
/// it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
unsafe fn route_peer_records(
    s: &mut ModuleState,
    sys: &SyscallTable,
    rid: u8,
    bytes: &[u8],
) -> Result<(), usize> {
    let r = rid as usize;
    let mut sink = PeerSink {
        sys,
        partitions: s.partitions,
        raft_rpc: s.raft_rpc,
        peer_rx: s.peer_rx,
        rid,
        surface: &mut s.surface,
        decided: None,
    };
    let episodes = s.inb_gate.episodes;
    let (end, w) = inbound_gate::walk(
        bytes,
        ROUTE_FRAME_MAX,
        dev_millis(sys),
        &mut s.inb_gate,
        &mut sink,
    );
    let decided = sink.decided;
    s.surface.held_in = s.surface.held_in.wrapping_add(w.held);
    match decided {
        Some(surface_gate::PeerSurface::Equal) => {
            let mut m = *b"[pr] peer surface ok p=?";
            m[23] = b'0' + (rid % 10);
            dev_log(sys, 3, m.as_ptr(), m.len());
        }
        Some(_) => {
            let mut m = *b"[pr] peer surface differs; link refused p=?";
            m[42] = b'0' + (rid % 10);
            dev_log(sys, 1, m.as_ptr(), m.len());
        }
        None => {}
    }
    s.rx_by_replica[r] = s.rx_by_replica[r].wrapping_add(w.delivered);
    s.partitions_refused = s.partitions_refused.wrapping_add(w.partitions_refused);
    // A shed record is a dropped frame: counted where every other
    // routing loss is, so the metric export sees it too.
    s.frames_dropped = s
        .frames_dropped
        .wrapping_add(w.untrusted)
        .wrapping_add(w.shed);
    for (d, before) in episodes.iter().enumerate() {
        if s.inb_gate.episodes[d] != *before {
            let m: &[u8] = if d == DEST_RPC {
                b"[pr] raft_rpc wedged; shedding its records"
            } else {
                b"[pr] peer_rx wedged; shedding its records"
            };
            dev_log(sys, 2, m.as_ptr(), m.len());
        }
    }
    match end {
        inbound_gate::End::Held(off) => Err(off),
        inbound_gate::End::Desync => {
            // A length no legal record has: the stream is desynced (or
            // hostile). Nothing after this point can be trusted; drop
            // it, count it, and let the liveness reaper or the peer's
            // next dial start a clean stream.
            s.frames_dropped = s.frames_dropped.wrapping_add(1);
            dev_log(sys, 2, b"[pr] record desync".as_ptr(), 18);
            Ok(())
        }
        inbound_gate::End::Tail(off) => {
            let rest = bytes.len() - off;
            if rest > 0 {
                s.peer_tail[r][..rest].copy_from_slice(&bytes[off..]);
                s.peer_tail_len[r] = rest as u16;
            }
            Ok(())
        }
    }
}

/// `inbound_gate` index of each consensus input.
const DEST_RPC: usize = 0;
const DEST_REPL: usize = 1;

/// The inbound walk's view of this router: the graph's partition scope,
/// the two consensus inputs, and the sending replica's surface check.
struct PeerSink<'a> {
    sys: &'a SyscallTable,
    partitions: u16,
    raft_rpc: i32,
    peer_rx: i32,
    /// The replica these bytes came from.
    rid: u8,
    surface: &'a mut surface_gate::SurfaceGate<MAX_NODES>,
    /// The verdict a `MSG_PEER_SURFACE` record in this walk decided.
    decided: Option<surface_gate::PeerSurface>,
}

impl PeerSink<'_> {
    fn chan(&self, dest: usize) -> i32 {
        if dest == DEST_RPC {
            self.raft_rpc
        } else {
            self.peer_rx
        }
    }
}

impl inbound_gate::Sink for PeerSink<'_> {
    fn intercept(&mut self, msg_type: u8, payload: &[u8]) -> inbound_gate::Intercept {
        match self.surface.inbound(
            self.rid,
            msg_type == wire::MSG_PEER_SURFACE,
            payload,
            &surface::CLUSTOR_SURFACE_DIGEST,
        ) {
            surface_gate::Inbound::Surface(v) => {
                if v.is_some() {
                    self.decided = v;
                }
                inbound_gate::Intercept::Consumed
            }
            surface_gate::Inbound::Route => inbound_gate::Intercept::Route,
            surface_gate::Inbound::Held => inbound_gate::Intercept::Held,
        }
    }

    fn admitted(&mut self, partition: u16) -> bool {
        // Out of this graph's groups: not this peer's to speak for.
        peer_policy::partition_admitted(self.partitions, partition)
    }

    fn dest(&mut self, msg_type: u8) -> Option<usize> {
        // An unknown type is an untrusted shape from a peer: the walk
        // skips the record, not the stream.
        match peer_dest(self.peer_rx, self.raft_rpc, msg_type) {
            ch if ch < 0 => None,
            ch if ch == self.raft_rpc => Some(DEST_RPC),
            _ => Some(DEST_REPL),
        }
    }

    fn write(&mut self, dest: usize, record: &[u8]) -> bool {
        let ch = self.chan(dest);
        // SAFETY: `sys` is the router's live syscall table and `record`
        // a valid slice for the length passed.
        unsafe {
            wire_channels::writable(self.sys, ch)
                && wire_channels::write_record(self.sys, ch, record) == record.len() as i32
        }
    }

    fn full(&mut self, dest: usize) -> bool {
        // SAFETY: as `write`.
        unsafe { !wire_channels::writable(self.sys, self.chan(dest)) }
    }
}

/// Resend the retained client frame. `true` when nothing is held any
/// more.
///
/// # Safety
///
/// As `deliver_client_frame`.
unsafe fn flush_client_stash(s: &mut ModuleState, sys: &SyscallTable, now: u64) -> bool {
    let cl = s.client_stash_len as usize;
    if cl == 0 {
        return true;
    }
    let slot = s.client_stash_slot as usize;
    if s.client_stash_type == wire::MSG_CLIENT_FRAME && slot < MAX_CONNS {
        let c = &s.conns[slot];
        if !c.active || c.conn_id != s.client_stash_conn {
            // Its connection is gone; so is the frame.
            s.client_stash_len = 0;
            return true;
        }
        if identity_due(s, slot) {
            if now.wrapping_sub(s.client_stash_at) <= peer_policy::AWAIT_MS {
                return false;
            }
            s.identity_forwards_failed = s.identity_forwards_failed.wrapping_add(1);
            dev_log(sys, 2, b"[pr] identity late".as_ptr(), 18);
            s.client_stash_len = 0;
            let conn_id = c.conn_id;
            close_conn(s, sys, conn_id);
            clear_slot(s, slot);
            return true;
        }
    }
    let mut frame = [0u8; CLIENT_FRAME_MAX];
    frame[..cl].copy_from_slice(&s.client_stash[..cl]);
    if wire_channels::channel_write_msg(sys, s.cleartext, s.client_stash_type, &frame[..cl]) > 0 {
        s.client_stash_len = 0;
        return true;
    }
    false
}

/// Try to deliver the retained inbound peer chunk. Returns true when
/// the stash is empty afterwards. `process_net_events` refuses to
/// drain further net events while a chunk is retained, so the
/// destination channel's framed byte stream keeps both order and
/// integrity under backpressure.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
unsafe fn flush_inbound_stash(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let cl = s.inb_stash_len as usize;
    if cl == 0 {
        return true;
    }
    let rid = s.inb_stash_rid;
    if rid < 0 || (rid as usize) >= MAX_NODES {
        s.inb_stash_len = 0;
        return true;
    }
    let mut bytes = [0u8; INB_STASH_MAX];
    bytes[..cl].copy_from_slice(&s.inb_stash[..cl]);
    match route_peer_records(s, sys, rid as u8, &bytes[..cl]) {
        Ok(()) => {
            s.inb_stash_len = 0;
            true
        }
        Err(off) => {
            let rest = cl - off;
            s.inb_stash.copy_within(off..cl, 0);
            s.inb_stash_len = rest as u16;
            false
        }
    }
}

/// Destination channel for one peer frame type: replication responses
/// and snapshot streams → `peer_rx`; Raft control RPCs → `raft_rpc`.
/// -1 = untrusted shape from a peer, dropped by the caller. Single
/// source for both the steady-state data path and the
/// coalesced-identity tail path.
fn peer_dest(peer_rx: i32, raft_rpc: i32, peer_msg_type: u8) -> i32 {
    match peer_msg_type {
        wire::MSG_APPEND_ENTRIES_RESP
        | wire::MSG_INSTALL_SNAPSHOT_RESP
        | wire::MSG_INSTALL_SNAPSHOT
        | wire::MSG_SNAPSHOT_CHUNK => peer_rx,
        wire::MSG_APPEND_ENTRIES
        | wire::MSG_REQUEST_VOTE
        | wire::MSG_REQUEST_VOTE_RESP
        | wire::MSG_PRE_VOTE
        | wire::MSG_PRE_VOTE_RESP
        | wire::MSG_HEARTBEAT
        | wire::MSG_HEARTBEAT_RESP
        // ReadIndex leadership-confirm round: follower receives the leader's
        // PROBE, leader receives the follower's RESP — consensus handles
        // both on its rpc input. Omitting these silently killed multi-node
        // linearizable reads (every probe timed out → LIN-BOUND reject).
        // Unexercised until some consumer wires the read fence, which is
        // exactly why the omission survived so long.
        | wire::MSG_READ_INDEX_PROBE
        | wire::MSG_READ_INDEX_PROBE_RESP
        // Follower ReadIndex: the follower's request to the leader and
        // the leader's answer back. Same rule as the probe pair — left
        // off this list, every follower linearizable read would time
        // out instead of being served.
        | wire::MSG_READ_INDEX_REQ
        | wire::MSG_READ_INDEX_RESP
        | wire::MSG_TIMEOUT_NOW
        // A follower relaying a client proposal to the leader
        // (consensus param 20). Rides the raft RPC path like every
        // other peer-to-peer consensus frame; omitting it here would
        // drop the forward silently, the same failure mode the
        // READ_INDEX note above records.
        | wire::MSG_PROPOSAL_FORWARD
        // Response-owed relay and the leader's answer back to the
        // origin's proposer ring.
        | wire::MSG_PROPOSAL_FORWARD_TAGGED
        | wire::MSG_PROPOSAL_ASSIGNED_REMOTE
        // A follower's leader-only admin op, forwarded to the leader,
        // and its answer.
        | wire::MSG_ADMIN_FORWARD
        | wire::MSG_ADMIN_FORWARD_RESP => raft_rpc,
        _ => -1,
    }
}
