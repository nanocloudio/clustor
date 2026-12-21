//! session_directory — the session-directory / reservation-authority role
//! fluxor's session protocol defines, as a Clustor replicated consumer.
//!
//! The deterministic state machine lives in
//! `modules/common/session_registry.rs` (host-tested by
//! `tests/session_registry.rs`); this module is the wiring:
//!
//! - **Requests** (`MSG_SR_REQUEST`, payload
//!   `[request_id:u64][SR_OP_* command body]`) arrive from anchors /
//!   orchestrators on `requests`. Each is wrapped in a tagged raft
//!   proposal (`replica_facade::build_tagged_proposal`) and written to
//!   `consensus.proposals_tagged` as `MSG_CLIENT_PROPOSAL`.
//! - **Committed entries** arrive back on `committed_entries` in
//!   strict order; every entry is applied to the registry. If the
//!   entry's correlation matches one of OUR pending requests, the
//!   reply (`MSG_SR_REPLY`) goes out on `replies`.
//!
//!   Replying only from the committed-entry stream is the load-bearing
//!   invariant: a reservation grant, an epoch bump, a fence record, or
//!   an auth-relevant write is acknowledged ONLY after it is
//!   quorum-committed. "Quorum-durable before emit" and "RPO-zero
//!   before acted upon" are the same boundary, and it lives on exactly
//!   this edge. There is no fast-path ack.
//!
//! - **Namespaces**: the same ports and log carry the
//!   `transport/<flow_id>` namespace (`MSG_TR_REQUEST` / `MSG_TR_REPLY`,
//!   `modules/common/transport_registry.rs`) and the
//!   `vip/<service_address>` namespace (`MSG_VB_REQUEST` /
//!   `MSG_VB_REPLY`, `modules/common/vip_registry.rs`) and
//!   the `fo/<operation_id>` failover-operation store (`MSG_FO_REQUEST` /
//!   `MSG_FO_REPLY`, `modules/common/failover_registry.rs`:
//!   a coordinator's compare-and-swap record, replayed to it on
//!   reconnection), the `rg/<service>` global tier (`MSG_RG_REQUEST` /
//!   `MSG_RG_REPLY`, `modules/common/region_registry.rs`:
//!   region owner sets, DR generations, regional invalidation) and the
//!   `op/<operation_id>` operation store (`MSG_OP_REQUEST` /
//!   `MSG_OP_REPLY`, `modules/common/operation_registry.rs`:
//!   takeover, evacuation and DR operation records), the
//!   `att/<attachment_id>` boundaries (`MSG_AT_REQUEST` / `MSG_AT_REPLY`,
//!   `modules/common/attachment_registry.rs`: attachment
//!   generations and service revocation boundaries) and the `rs/`
//!   reservations (`MSG_RS_REQUEST` / `MSG_RS_REPLY`,
//!   `modules/common/reservation_registry.rs`: egress blocks
//!   per gateway incarnation and address ranges, horizons in committed
//!   time) beside the session registry; each is its own
//!   deterministic state machine, proposed, committed, acknowledged and
//!   snapshotted on exactly the same path.
//! - **Profiles**: the arenas are static per
//!   `[[variant]]` (`rp2350` 64 sessions, `pi5` 4096, `server` 65536)
//!   and the `profile` parameter names the capacity a deployment admits
//!   and reports; a profile larger than the variant's arena refuses to
//!   start rather than claim it.
//! - **Snapshots**: every registry streams versioned records (a header,
//!   one record per live slot, the timing section) rather than a
//!   whole-arena image; export/install ride the standard
//!   `MSG_APP_SNAPSHOT_*` chunk envelopes on durability's app snapshot
//!   ports (`snapshot_ctl` in; `snapshot_export` and `install_ack` out;
//!   a portable copy for a peer when asked), chunked at `SNAP_CHUNK` bytes,
//!   with one record's worth of staging rather than a buffer that scales
//!   with the profile. An export spans steps and holds committed applies
//!   until it completes, so the image is the state at one index; a
//!   rejected install leaves the registries empty and holds applies until
//!   an install succeeds (fail closed, never apply onto a partial image).
//! - **Telemetry**: `MON_SESSION` lines (fluxor
//!   `monitor-protocol.md`) on every continuity-relevant transition —
//!   `attached` / `relocated`, `reservation_granted`, `epoch_bump`,
//!   `fence_initiated` / `fence_confirmed`, `vip_moved` (a fenced session
//!   ACTIVATE, and a committed VIP ACTIVATE), `detached`,
//!   `unsafe_recovery_epoch_void`, `rejected` — so a failover is legible
//!   on the same channel as the rest of the platform.
//!
//! **Fence honesty.** This module records fence state and the
//! registry refuses an anchor takeover (ACTIVATE) until a fence is
//! CONFIRMED against the anchor being replaced and the takeover presents
//! that confirmation's generation, which enforces the ordering. It cannot
//! make a fence enforceable — that is the out-of-band fence agent's job, a
//! member placed outside the failure domain whose cut is power or the
//! fabric port. FENCE_CONFIRM must be proposed only from the agent's own
//! `MSG_ADDR_FENCED`, carrying the custody generation it reports.
//!
//! - **Token checks** (`MSG_TOKEN_CHECK`, `MSG_ARM_AUTH_CHECK`) arrive on
//!   `checks` and are linearizable: each is held behind a barrier entry
//!   (`RecordKind::TokenCheck`, no body, no state) and answered on `replies` once
//!   this replica's applied state has reached it, so a verdict reflects
//!   every command committed before the check arrived.
//! - **Deterministic timing**: this module hosts the leader-fenced time
//!   producer for its state machine. When (and only when) this node is
//!   the PRG leader per
//!   `MSG_MEMBERSHIP_STATE`, its clock guard is healthy, and the timing
//!   index has work (live deadlines / due backlog / a pending
//!   duration admission), it proposes `TimeAdvance` / `TimeDrain`
//!   entries through the ordinary tagged-proposal path. An idle PRG
//!   proposes no time entries (idle coalescing). Committed
//!   timing entries come back on `committed_entries` like every other
//!   entry and are applied to the registry's embedded `TimingState` —
//!   deadlines fire ONLY during committed apply, never from a local
//!   timer.
//!
//! # Parameters (TLV v2)
//!
//! | Tag | Name       | Type | Default | Description                              |
//! |-----|------------|------|---------|------------------------------------------|
//! | 1   | replica_id | u8   | 0       | Stamped into correlation ids (uniqueness across proposers). Must equal the node's raft id — the leader fence compares it against MSG_MEMBERSHIP_STATE. |
//! | 2   | smoke      | u8   | 0       | 1 = propose a BIND + two RESERVEs at boot; the committed grants prove the quorum path end-to-end (e2e assertion hook). 2 = additionally propose a KEY_PUT with a 1500 ms TTL after the grants — its committed expiry proves the deterministic-timing path end-to-end. |
//! | 3   | time_advance_period_ms | u32 | 1000 | Target committed-time cadence while deadlines are pending. |
//! | 4   | logical_max_step_ms    | u32 | 60000 | Max forward movement of logical time per proposed entry (forward-jump clamp). |
//! | 5   | clock_slew_tolerance_ms | u32 | 2000 | Wall-vs-monotonic disagreement tolerated before the backward-jump alarm. Default sized for the pi5's ~1 s-granular UNIX_MILLIS (apparent slews ≥1100 ms on healthy rigs); a tighter value false-alarms and pauses deterministic time production. |
//! | 6   | logical_staleness_ms   | u32 | 5000 | Duration-admission freshness bound: a TTL command observed while logical time lags wall time by more than this triggers a time-freshness barrier (admission-time only). |
//! | 7   | partition_id           | u32 | 0    | The raft group whose log this directory is. An engine hosting several groups writes them all to one committed stream; only this group's entries apply here. |
//! | 8   | forwarded_stream       | u8  | 0    | 1 = `committed_entries` is a forwarder's selection of the group's log (this directory's entries only, in order), so an index jump is an omission, not a loss. 0 = the whole log, where a gap is a fault recovered by snapshot install. |
//! | 9   | profile                | u8  | 0    | Capacity profile admitted and reported: 0 = rp2350 (64 sessions / 64 flows / 16 VIP bindings), 1 = pi5 (4096 / 4096 / 1024), 2 = server (65536 / 65536 / 16384). Must fit the variant's arena or init fails (-3). |

#![cfg_attr(not(feature = "host-test"), no_std)]

#[path = "clock.rs"]
mod clock;
#[path = "committed.rs"]
mod committed;
#[path = "image.rs"]
mod image;
#[path = "proposals.rs"]
mod proposals;
#[path = "smoke.rs"]
mod smoke;
#[path = "telemetry.rs"]
mod telemetry;

use clock::*;
use committed::*;
use image::*;
use proposals::*;
use smoke::*;
use telemetry::*;

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::net::session_ctrl;
#[path = "../../common/attachment_registry.rs"]
pub mod attachment_registry;
#[path = "../../common/check_barrier.rs"]
pub mod check_barrier;
use check_barrier::{Assigned, CheckBarrier, MAX_CHECKS};
#[path = "../../common/collections.rs"]
pub mod collections;
#[path = "../../common/committed_core.rs"]
pub mod committed_core;
#[path = "../../common/directory_scope.rs"]
pub mod directory_scope;
#[path = "../../common/session_directory_face.rs"]
pub mod face;
#[path = "../../common/failover_registry.rs"]
pub mod failover_registry;
#[path = "../../common/operation_registry.rs"]
pub mod operation_registry;
#[path = "../../common/region_registry.rs"]
pub mod region_registry;
#[path = "../../common/replica_facade.rs"]
pub mod replica_facade;
#[path = "../../common/reservation_registry.rs"]
pub mod reservation_registry;
#[path = "../../common/session_registry.rs"]
pub mod session_registry;
/// The SDK's SHA-256: the digest the VIP registry derives emission-token
/// capabilities with (and the custody-context digest for bound keys).
use fluxor_sdk::crypto::sha256;
#[path = "../../common/slot_index.rs"]
pub mod slot_index;
#[path = "../../common/transport_registry.rs"]
pub mod transport_registry;
#[path = "../../common/vip_registry.rs"]
pub mod vip_registry;
use face::{
    grant_command, hello_ack, reply_to_frame, request_to_command, FACE_ATTACH, FACE_DETACH,
    FACE_EPOCH_BUMP, FACE_GRANT, FACE_NONE,
};
use session_ctrl as sc;
#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/timing.rs"]
pub mod timing;
#[path = "../../common/wake.rs"]
pub mod wake;
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;
use wake::Wake;

use attachment_registry::{
    AtExportCursor, AtInstaller, AttachmentRegistry, AttachmentReply, AT_MAX_CMD, AT_PROFILE_PI5,
    AT_PROFILE_RP2350, AT_PROFILE_SERVER, AT_REPLY_LEN, AT_SERVICES_PI5, AT_SERVICES_RP2350,
    AT_SERVICES_SERVER, AT_SNAP_MAX_UNIT, AT_ST_OK,
};
use failover_registry::{
    FailoverRegistry, FailoverReply, FoExportCursor, FoInstaller, FO_MAX_CMD, FO_OP_REPLAY,
    FO_PROFILE_PI5, FO_PROFILE_RP2350, FO_PROFILE_SERVER, FO_REPLY_LEN, FO_SNAP_MAX_UNIT, FO_ST_OK,
    FO_ST_REPLAY,
};
use operation_registry::{
    OpExportCursor, OpInstaller, OperationRegistry, OperationReply, OP_MAX_CMD, OP_OP_REPLAY,
    OP_PROFILE_PI5, OP_PROFILE_RP2350, OP_PROFILE_SERVER, OP_REPLY_LEN, OP_SNAP_MAX_UNIT, OP_ST_OK,
    OP_ST_REPLAY,
};
use region_registry::{
    RegionRegistry, RgExportCursor, RgInstaller, RgReply, RG_INVALIDATE_LEN, RG_MAX_CMD,
    RG_OP_INVALIDATE, RG_PROFILE_PI5, RG_PROFILE_RP2350, RG_PROFILE_SERVER, RG_REPLY_LEN,
    RG_SNAP_MAX_UNIT,
};
use replica_facade::{CommitOrderError, CommittedSubscriber, TAGGED_PROPOSAL_HDR};
// The facade's command limit is the WAL's entry body limit by definition.
const _: () = assert!(replica_facade::MAX_COMMAND_BYTES == wal_frame::MAX_ENTRY_BODY);
use reservation_registry::{
    carries_horizon, ReservationRegistry, ReservationReply, RsExportCursor, RsInstaller,
    RS_ADDRS_PI5, RS_ADDRS_RP2350, RS_ADDRS_SERVER, RS_BLOCKS_PI5, RS_BLOCKS_RP2350,
    RS_BLOCKS_SERVER, RS_MAX_CMD, RS_REPLY_LEN, RS_SNAP_MAX_UNIT, RS_ST_OK,
};
use session_registry::*;
use timing::{ClockGuard, ClockHealth};
use transport_registry::{
    encode_token_trailer, TrExportCursor, TrInstaller, TransportRegistry, TransportReply,
    TR_MAX_CMD, TR_OP_MOVE, TR_OP_MOVE_FENCED, TR_PROFILE_PI5, TR_PROFILE_RP2350,
    TR_PROFILE_SERVER, TR_REPLY_LEN, TR_SNAP_MAX_UNIT, TR_ST_OK, TR_TOKEN_VERDICT_LEN,
    TR_WIRE_REPLY_LEN,
};
use vip_registry::{
    build_seed, SeedPacer, SeedStep, VbExportCursor, VbInstaller, VipRegistry, VipReply,
    VB_MAX_CMD, VB_OP_ACTIVATE, VB_OP_SEED, VB_PROFILE_PI5, VB_PROFILE_RP2350, VB_PROFILE_SERVER,
    VB_REPLY_LEN, VB_SEED, VB_SNAP_MAX_UNIT, VB_ST_CONFLICT, VB_ST_OK, VB_ST_UNAUTHORIZED,
};

// ── Profile (variant-selected arenas) ───────────────────────────────
//
// The arena is a compile-time size; the `profile` parameter admits at
// most that. Variants: `rp2350` (default), `pi5`, `server`.

#[cfg(feature = "profile-server")]
mod profile {
    use super::*;
    pub const SESSIONS: usize = SR_PROFILE_SERVER;
    pub const DEADLINES: usize = SR_DEADLINES_SERVER;
    pub const FLOWS: usize = TR_PROFILE_SERVER;
    pub const BINDINGS: usize = VB_PROFILE_SERVER;
    pub const OWNERS: usize = vip_registry::VB_OWNERS_SERVER;
    pub const OPERATIONS: usize = FO_PROFILE_SERVER;
    pub const SERVICES: usize = RG_PROFILE_SERVER;
    pub const REGIONS: usize = region_registry::RG_OWNERS_SERVER;
    pub const RECORDS: usize = OP_PROFILE_SERVER;
    pub const ATTACHMENTS: usize = AT_PROFILE_SERVER;
    pub const PRODUCERS: usize = AT_SERVICES_SERVER;
    pub const BLOCKS: usize = RS_BLOCKS_SERVER;
    pub const ADDRS: usize = RS_ADDRS_SERVER;
}
#[cfg(all(feature = "profile-pi5", not(feature = "profile-server")))]
mod profile {
    use super::*;
    pub const SESSIONS: usize = SR_PROFILE_PI5;
    pub const DEADLINES: usize = SR_DEADLINES_PI5;
    pub const FLOWS: usize = TR_PROFILE_PI5;
    pub const BINDINGS: usize = VB_PROFILE_PI5;
    pub const OWNERS: usize = vip_registry::VB_OWNERS_PI5;
    pub const OPERATIONS: usize = FO_PROFILE_PI5;
    pub const SERVICES: usize = RG_PROFILE_PI5;
    pub const REGIONS: usize = region_registry::RG_OWNERS_PI5;
    pub const RECORDS: usize = OP_PROFILE_PI5;
    pub const ATTACHMENTS: usize = AT_PROFILE_PI5;
    pub const PRODUCERS: usize = AT_SERVICES_PI5;
    pub const BLOCKS: usize = RS_BLOCKS_PI5;
    pub const ADDRS: usize = RS_ADDRS_PI5;
}
#[cfg(not(any(feature = "profile-pi5", feature = "profile-server")))]
mod profile {
    use super::*;
    pub const SESSIONS: usize = SR_PROFILE_RP2350;
    pub const DEADLINES: usize = SR_DEADLINES_RP2350;
    pub const FLOWS: usize = TR_PROFILE_RP2350;
    pub const BINDINGS: usize = VB_PROFILE_RP2350;
    pub const OWNERS: usize = vip_registry::VB_OWNERS_RP2350;
    pub const OPERATIONS: usize = FO_PROFILE_RP2350;
    pub const SERVICES: usize = RG_PROFILE_RP2350;
    pub const REGIONS: usize = region_registry::RG_OWNERS_RP2350;
    pub const RECORDS: usize = OP_PROFILE_RP2350;
    pub const ATTACHMENTS: usize = AT_PROFILE_RP2350;
    pub const PRODUCERS: usize = AT_SERVICES_RP2350;
    pub const BLOCKS: usize = RS_BLOCKS_RP2350;
    pub const ADDRS: usize = RS_ADDRS_RP2350;
}

type Registry = SessionRegistry<{ profile::SESSIONS }, { profile::DEADLINES }>;
type Transport = TransportRegistry<{ profile::FLOWS }>;
type Vip = VipRegistry<{ profile::BINDINGS }, { profile::OWNERS }>;
type Failover = FailoverRegistry<{ profile::OPERATIONS }>;
type Region = RegionRegistry<{ profile::SERVICES }, { profile::REGIONS }>;
type Operations = OperationRegistry<{ profile::RECORDS }>;
type Attachments = AttachmentRegistry<{ profile::ATTACHMENTS }, { profile::PRODUCERS }>;
type Reservations = ReservationRegistry<{ profile::BLOCKS }, { profile::ADDRS }>;

/// `profile` parameter values.
const PROFILE_RP2350: u8 = 0;
const PROFILE_PI5: u8 = 1;
const PROFILE_SERVER: u8 = 2;

/// What a profile value admits in each arena. Owner widths are not
/// admitted counts: they are the variant's record shape, fixed at build.
#[derive(Clone, Copy)]
struct Admits {
    sessions: usize,
    flows: usize,
    bindings: usize,
    operations: usize,
    services: usize,
    records: usize,
    attachments: usize,
    producers: usize,
    blocks: usize,
    addrs: usize,
}

fn profile_admits(profile: u8) -> Option<Admits> {
    match profile {
        PROFILE_RP2350 => Some(Admits {
            sessions: SR_PROFILE_RP2350,
            flows: TR_PROFILE_RP2350,
            bindings: VB_PROFILE_RP2350,
            operations: FO_PROFILE_RP2350,
            services: RG_PROFILE_RP2350,
            records: OP_PROFILE_RP2350,
            attachments: AT_PROFILE_RP2350,
            producers: AT_SERVICES_RP2350,
            blocks: RS_BLOCKS_RP2350,
            addrs: RS_ADDRS_RP2350,
        }),
        PROFILE_PI5 => Some(Admits {
            sessions: SR_PROFILE_PI5,
            flows: TR_PROFILE_PI5,
            bindings: VB_PROFILE_PI5,
            operations: FO_PROFILE_PI5,
            services: RG_PROFILE_PI5,
            records: OP_PROFILE_PI5,
            attachments: AT_PROFILE_PI5,
            producers: AT_SERVICES_PI5,
            blocks: RS_BLOCKS_PI5,
            addrs: RS_ADDRS_PI5,
        }),
        PROFILE_SERVER => Some(Admits {
            sessions: SR_PROFILE_SERVER,
            flows: TR_PROFILE_SERVER,
            bindings: VB_PROFILE_SERVER,
            operations: FO_PROFILE_SERVER,
            services: RG_PROFILE_SERVER,
            records: OP_PROFILE_SERVER,
            attachments: AT_PROFILE_SERVER,
            producers: AT_SERVICES_SERVER,
            blocks: RS_BLOCKS_SERVER,
            addrs: RS_ADDRS_SERVER,
        }),
        _ => None,
    }
}

/// The digest every namespace derives with.
fn digest(m: &[u8]) -> [u8; 32] {
    sha256::sha256(m)
}

/// Fluxor's continuity provider asks whether a per-flow emission token is
/// the flow's current one (`[token:48]`, TRANSPORT_CONTINUITY's
/// `MSG_TOKEN_CHECK`); answered `[token:48][verdict:u8][floor:u64 LE]`
/// (`TcTokenVerdict`), the floor from the flow's session record.
const MSG_FLOW_TOKEN_CHECK: u8 = 0xC2;
const MSG_FLOW_TOKEN_VERDICT: u8 = 0xC3;
/// Fluxor's `ip` asks before arming an address under `arm_authority`
/// (`identity::MSG_ARM_AUTH_CHECK`): `[addr:16][generation:u32 LE]
/// [boot_incarnation:16][auth_len:u16 LE][auth]`, the auth a VIP emission
/// token; answered `[addr:16][generation:u32 LE][sha256(auth):32]
/// [verdict:u8]`.
const MSG_ARM_AUTH_CHECK: u8 = abi::registry::msg::identity::MSG_ARM_AUTH_CHECK;
const MSG_ARM_AUTH_VERDICT: u8 = abi::registry::msg::identity::ARM_AUTH_VERDICT;
/// The largest auth an arm check carries (Fluxor's `ARM_AUTH_MAX`).
const ARM_AUTH_MAX: usize = 160;
/// The largest check either provider sends: an arm check carrying
/// `ARM_AUTH_MAX` bytes of auth.
const CHECK_REQ_MAX: usize = 16 + 4 + 16 + 2 + ARM_AUTH_MAX;

/// An arm check whose auth is longer than any Fluxor sends is refused, not
/// dropped: the verdict names the digest of the whole auth, so the
/// provider matches it to its request rather than waiting out its timeout.
unsafe fn refuse_oversized_arm_check(s: &mut ModuleState, plen: usize) {
    let sys = &*s.syscalls;
    s.token_checks = s.token_checks.saturating_add(1);
    s.token_refusals = s.token_refusals.saturating_add(1);
    if plen < 38 {
        return;
    }
    let mut out = [0u8; ARM_VERDICT_LEN];
    out[..20].copy_from_slice(&s.msg_buf[..20]);
    out[20..52].copy_from_slice(&digest(&s.msg_buf[38..plen]));
    out[52] = 0x80 | VB_ST_UNAUTHORIZED;
    let _ = wire_channels::channel_write_msg(sys, s.out_replies, MSG_ARM_AUTH_VERDICT, &out);
}

/// Answer a token check from this replica's applied registries — called
/// once they have reached the check's barrier: the verdict is 0 for a
/// token that verifies, else the registry's refusal code (`0x80 |` it);
/// an unseeded group or a malformed check refuses.
unsafe fn answer_token_check(s: &mut ModuleState, msg_type: u8, req: &[u8]) {
    let sys = &*s.syscalls;
    s.token_checks = s.token_checks.saturating_add(1);
    if msg_type == MSG_FLOW_TOKEN_CHECK {
        let mut out = [0u8; TR_TOKEN_VERDICT_LEN];
        // Session id = flow id, as for the fence a MOVE_FENCED names.
        let registry = &s.registry;
        let floor = |flow: &[u8; 16], anchor: &[u8; 8]| registry.egress_floor(flow, anchor);
        let Some(v) = s
            .transport
            .answer_token_check(req, &s.vip.seed, digest, &floor, &mut out)
        else {
            return;
        };
        if v != 0 {
            s.token_refusals = s.token_refusals.saturating_add(1);
        }
        let _ = wire_channels::channel_write_msg(sys, s.out_replies, MSG_FLOW_TOKEN_VERDICT, &out);
    } else {
        let mut out = [0u8; ARM_VERDICT_LEN];
        let Some(v) = s.vip.answer_arm_check(req, digest, &mut out) else {
            return;
        };
        if v != 0 {
            s.token_refusals = s.token_refusals.saturating_add(1);
        }
        let _ = wire_channels::channel_write_msg(sys, s.out_replies, MSG_ARM_AUTH_VERDICT, &out);
    }
}

use wire::{RecordKind, RECORD_TAG_LEN};

/// Which namespace a pending proposal answers on.
const NS_SR: u8 = 0;
const NS_TR: u8 = 1;
const NS_VB: u8 = 2;
const NS_FO: u8 = 3;
const NS_RG: u8 = 4;
const NS_OP: u8 = 5;
const NS_AT: u8 = 6;
const NS_RS: u8 = 7;

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// Largest command body any namespace replicates (derived from the
/// registries' own bounds).
const CMD_MAX: usize = max_usize(
    max_usize(
        max_usize(max_usize(SR_MAX_CMD, TR_MAX_CMD), VB_MAX_CMD),
        FO_MAX_CMD,
    ),
    max_usize(
        max_usize(RG_MAX_CMD, OP_MAX_CMD),
        max_usize(AT_MAX_CMD, RS_MAX_CMD),
    ),
);
/// Largest streamed-snapshot unit any registry exports (derived).
const SNAP_UNIT_MAX: usize = max_usize(
    max_usize(
        max_usize(
            max_usize(SR_SNAP_MAX_UNIT, TR_SNAP_MAX_UNIT),
            VB_SNAP_MAX_UNIT,
        ),
        FO_SNAP_MAX_UNIT,
    ),
    max_usize(
        max_usize(RG_SNAP_MAX_UNIT, OP_SNAP_MAX_UNIT),
        max_usize(AT_SNAP_MAX_UNIT, RS_SNAP_MAX_UNIT),
    ),
);
/// Largest reply any namespace encodes (derived; the transport reply
/// with its token trailer).
const REPLY_MAX: usize = max_usize(
    max_usize(
        max_usize(max_usize(SR_REPLY_LEN, TR_WIRE_REPLY_LEN), VB_REPLY_LEN),
        FO_REPLY_LEN,
    ),
    max_usize(
        max_usize(RG_REPLY_LEN, OP_REPLY_LEN),
        max_usize(AT_REPLY_LEN, RS_REPLY_LEN),
    ),
);
/// An arm-auth verdict: the first 20 bytes of the check it answers, the
/// 32-byte digest of the arm it judged, and the verdict byte.
const ARM_VERDICT_LEN: usize = 16 + 4 + 32 + 1;
const _: () = assert!(
    CMD_MAX + 2 <= MSG_BUF && TR_WIRE_REPLY_LEN > TR_REPLY_LEN,
    "every namespace's command fits the entry body"
);

/// Pending request table: correlation → request_id. Small — the
/// directory is a control-plane service; a full table backpressures
/// new requests rather than dropping replies.
const MAX_PENDING: usize = 16;

/// Reclaim TTL for pending-proposal slots. A slot whose
/// `MSG_PROPOSAL_ASSIGNED` (or committed entry) is lost would
/// otherwise leak forever — and after `MAX_PENDING` leaks the module
/// stops consuming requests until restart. An order of magnitude
/// above the raft propose→commit window (the per-second cadences used
/// elsewhere in this module), so a live proposal is never reclaimed.
/// There is no substrate timeout reply shape (`SR_ST_*` has none), so
/// the requester's reply-timeout retry is the client-visible signal —
/// the same policy as the consumed-but-unproposable drop in step 2.
const PENDING_TTL_MS: u64 = 10_000;

/// Snapshot chunk body size. The streamed image is a header plus one
/// record per live slot per namespace (~300 bytes a session, ~230 a flow,
/// ~1.2 KiB a VIP binding), so an idle rig exports in one chunk and a
/// full rp2350 arena in a few dozen; a profile-sized export spans steps.
/// A record may be larger than a chunk: the staging holds a chunk plus
/// the largest record.
const SNAP_CHUNK: usize = 1024;

/// Snapshot section order within one image: the session registry, the
/// transport registry, the VIP registry, the failover-operation store, the
/// global tier, the operation store, the attachment boundaries, then the
/// reservations. The session registry's header leads the image, so its
/// `SNAPSHOT_VERSION` marks the whole image, and an image of any other
/// shape is refused.
const SNAP_SECTION_SR: u8 = 0;
const SNAP_SECTION_TR: u8 = 1;
const SNAP_SECTION_VB: u8 = 2;
const SNAP_SECTION_FO: u8 = 3;
const SNAP_SECTION_RG: u8 = 4;
const SNAP_SECTION_OP: u8 = 5;
const SNAP_SECTION_AT: u8 = 6;
const SNAP_SECTION_RS: u8 = 7;
const SNAP_SECTION_DONE: u8 = 8;

/// Scratch buffer: the longest frame read, a chunk of an image as
/// durability sends it. Committed entries, at most the shared WAL
/// entry-body cap (modules/common/wal_frame.rs) under their header, are
/// shorter.
const MSG_BUF: usize = wire::APP_SNAPSHOT_FRAME_MAX;
const _: () = assert!(MSG_BUF >= replica_facade::COMMITTED_ENTRY_HDR + wal_frame::MAX_ENTRY_LEN);

const SMOKE_IDLE: u8 = 0;
const SMOKE_BIND_SENT: u8 = 1;
const SMOKE_RESERVE1_SENT: u8 = 2;
const SMOKE_RESERVE2_SENT: u8 = 3;
const SMOKE_KEY_ARM: u8 = 4;
/// How soon the timing smoke asks again for duration admission.
const SMOKE_KEY_RETRY_MS: u64 = 50;
const SMOKE_KEY_SENT: u8 = 5;
const SMOKE_DONE: u8 = 6;
const SMOKE_OFF: u8 = 0xFF;
/// `smoke: 3`, the site-loss smoke: the leader commits a regional
/// INVALIDATE of `SITE_SMOKE_REGION` one readiness higher every
/// `SITE_SMOKE_PERIOD_MS`, and every replica logs each one it applies
/// (`[sess_dir] site smoke applied readiness=N`) — a commit heartbeat a
/// site-loss test counts across the loss.
const SMOKE_SITE: u8 = 3;
const SITE_SMOKE_PERIOD_MS: u64 = 300;
const SITE_SMOKE_REGION: [u8; 16] = *b"SITE-LOSS-SMOKE1";

use directory_scope::{scope_admits, SCOPE_ALL};

/// TTL for the smoke KEY_PUT (smoke = 2): long enough to commit the
/// put before expiry, short enough for an e2e to observe the fire.
const SMOKE_KEY_TTL_MS: u32 = 1500;

/// Smoke-session identity (only used with `smoke = 1`).
const SMOKE_SID: [u8; SR_SESSION_ID] = *b"SMOKE-SESSION-01";
const SMOKE_ANCHOR: [u8; SR_PEER_ID] = *b"SMOKE-A0";
const SMOKE_WORKER: [u8; SR_PEER_ID] = *b"SMOKE-W0";

/// Compile-time bound on the module's state, one per profile, nearly all
/// of it the registries' tables. The kernel allocates module state from its
/// declared size and no linker output shows it, so growth is caught here. A
/// little above the actual sizes (135_264, 7_475_864 and 147_137_880 B):
/// fields fit, another table does not.
const STATE_FOOTPRINT_BUDGET: usize = if cfg!(feature = "profile-server") {
    144 * 1024 * 1024
} else if cfg!(feature = "profile-pi5") {
    8 * 1024 * 1024
} else {
    144 * 1024
};
const _: () = assert!(
    core::mem::size_of::<ModuleState>() <= STATE_FOOTPRINT_BUDGET,
    "ModuleState exceeds STATE_FOOTPRINT_BUDGET",
);

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,

    in_entries: i32,           // in[0]: MSG_COMMITTED_ENTRY from consensus
    in_requests: i32,          // in[1]: MSG_SR_REQUEST from anchors/orchestrators
    in_snapshot_ctl: i32,      // in[2]: durability's app_snapshot_ctl stream
    in_proposal_assigned: i32, // in[4]: MSG_PROPOSAL_ASSIGNED from consensus
    in_leader_state: i32,      // in[5]: MSG_MEMBERSHIP_STATE from consensus
    in_ctrl: i32,              // in[6]: SessionCtrlV1 commands from anchors
    in_checks: i32,            // in[7]: token checks from continuity / address providers
    out_proposals: i32,        // out[0]: MSG_CLIENT_PROPOSAL to consensus.proposals_tagged
    out_replies: i32,          // out[1]: every namespace's replies, verdicts, out-of-scope answers
    out_timing_state: i32,     // out[2]: MSG_TIMING_STATE to operations
    out_snapshot_export: i32,  // out[3]: capture / portable export chunks to durability
    out_install_ack: i32,      // out[5]: MSG_APP_SNAPSHOT_INSTALLED to durability
    out_ctrl: i32,             // out[4]: SessionCtrlV1 replies and grants to anchors

    // Params
    replica_id: u8,
    smoke: u8,
    smoke_phase: u8,
    /// `scope`: which tier this directory serves (`SCOPE_*`); a request
    /// in a namespace the other tier owns is refused before proposal.
    scope: u8,
    /// The raft group this directory's log is: the committed stream
    /// carries every group's entries, each numbered from 1, and only
    /// this group's are applied here. A proposal the engine assigns to
    /// another group can never be answered and is counted, not waited
    /// for.
    partition_id: u16,
    /// The committed stream reaching this module is a forwarder's
    /// selection of the group's log — this directory's own entries, in
    /// order — rather than the whole log. An index jump is then the
    /// forwarder's omission of other consumers' entries, not a loss,
    /// and the cursor follows it; a lost entry of this directory's own
    /// shows as an unanswered proposal, reclaimed by the pending TTL.
    forwarded_stream: u8,
    _pad4: u8,

    /// The replicated state machines: sessions, flows, VIP bindings,
    /// failover operations, region owner sets, operation records,
    /// attachment boundaries and reservations.
    registry: Registry,
    transport: Transport,
    vip: Vip,
    failover: Failover,
    region: Region,
    ops: Operations,
    attachments: Attachments,
    reservations: Reservations,
    /// Capacity profile parameter (tag 9).
    profile: u8,

    /// Strict-commit-order subscriber.
    subscriber: CommittedSubscriber,

    /// Correlation allocator: `(replica_id << 56) | counter`.
    corr_counter: u64,

    /// Pending proposals awaiting commit: correlation (allocated at
    /// propose), requester id, and the wal_index raft assigned (0
    /// until the MSG_PROPOSAL_ASSIGNED arrives). The committed entry
    /// whose index equals `pending_idx[i]` is proposal i — raft
    /// strips the tag header before the WAL, so index is the only
    /// sound attribution (content matching would misattribute
    /// byte-identical commands from concurrent proposers, which for
    /// RESERVE means handing two anchors the same counter block).
    pending_corr: [u64; MAX_PENDING],
    pending_req: [u64; MAX_PENDING],
    pending_idx: [u64; MAX_PENDING],
    /// dev_millis stamp at propose time, for the TTL reclaim.
    pending_born_ms: [u64; MAX_PENDING],
    pending_used: [bool; MAX_PENDING],
    /// The contract verb a pending proposal answers (`FACE_*`), or
    /// `FACE_NONE` for one taken on the registry's own request port.
    pending_face: [u8; MAX_PENDING],
    /// The raft group the engine assigned each pending proposal to.
    pending_part: [u16; MAX_PENDING],
    /// The namespace (`NS_*`) a pending proposal answers on.
    pending_ns: [u8; MAX_PENDING],

    /// Token checks awaiting their barrier (`RecordKind::TokenCheck`): a table of
    /// their own, so checks and registry commands never wait on each
    /// other's slots.
    checks: CheckBarrier<CHECK_REQ_MAX>,

    // Counters (metrics)
    requests_in: u32,
    /// Fluxor providers' token checks answered (flow and address), and
    /// how many refused.
    token_checks: u32,
    token_refusals: u32,
    /// Requests refused for this directory's tier (`MSG_DIR_OUT_OF_SCOPE`).
    scope_refusals: u32,
    /// The site-loss smoke (`smoke: 3`): when the leader last proposed.
    site_smoke_ms: u64,
    proposals_out: u32,
    /// Pending slots reclaimed by the TTL (lost assignment/commit).
    proposals_expired: u32,
    /// Token checks dropped unanswered: their barrier was lost, or raft
    /// assigned it to another group.
    checks_expired: u32,
    replies_out: u32,
    applied_ok: u32,
    applied_rejected: u32,
    stream_gaps: u32,
    /// Committed entries of other raft groups seen on the shared stream
    /// and left alone.
    foreign_entries: u32,
    /// Proposals the engine assigned to a group other than this
    /// directory's: never applied here, never answered.
    misrouted: u32,

    // ── Deterministic timing ────────────────────────────────────────
    /// Current PRG leader per MSG_MEMBERSHIP_STATE (0xFF = unknown).
    leader_id: u8,
    /// Node-local pause reason (wire::TIMING_PAUSE_*), metrics/why.
    pause_reason: u8,
    _pad3: [u8; 2],
    // Params (tags 3–6).
    time_advance_period_ms: u32,
    logical_max_step_ms: u32,
    clock_slew_tolerance_ms: u32,
    logical_staleness_ms: u32,
    /// Leader-side wall-clock discipline. Never consulted in apply.
    clock_guard: ClockGuard,
    /// Monotonic throttle stamps for time proposals.
    last_advance_propose_ms: u64,
    last_drain_propose_ms: u64,
    /// Last sampled wall clock (leader only; lag metric).
    last_unix_ms: u64,
    /// Committed timing entries applied (metrics).
    time_advance_applied: u32,
    time_drain_applied: u32,

    /// Cached scheduler index for MON_SESSION emission.
    self_idx: u8,
    _pad1: [u8; 7],
    last_timing_state_ms: u64,
    ring: ring_metrics::RingClock,

    /// Snapshot install: bytes received so far (the next chunk's offset),
    /// the section being fed, and whether an install is in progress.
    snap_in_off: u32,
    install_section: u8,
    install_active: bool,
    /// Committed applies are held: an install began (or failed) and the
    /// registries are not the state at the subscriber's cursor until one
    /// succeeds.
    hold_applies: bool,
    _pad2: u8,
    sr_installer: SrInstaller,
    tr_installer: TrInstaller,
    vb_installer: VbInstaller,
    fo_installer: FoInstaller,
    rg_installer: RgInstaller,
    op_installer: OpInstaller,
    at_installer: AtInstaller,
    rs_installer: RsInstaller,

    /// Snapshot export: active while an image is being streamed across
    /// steps (committed applies hold so the image is one index's state).
    export_active: bool,
    export_section: u8,
    /// The export answers `MSG_APP_SNAPSHOT_EXPORT_REQUEST` (a portable
    /// copy for a peer) rather than a local capture.
    export_portable: bool,
    _pad5: u8,
    /// The id its request carried, on every chunk of the answer.
    export_id: u32,
    /// CRC32C over the image's bytes, logged when it ends; the installer
    /// logs its own, so a transfer can be checked end to end.
    export_crc: collections::Crc32c,
    install_crc: collections::Crc32c,
    /// An installed image's index, owed to durability as
    /// `MSG_APP_SNAPSHOT_INSTALLED` until `install_ack` takes it; 0 none.
    ack_owed: u64,
    export_term: u64,
    export_last_idx: u64,
    export_off: u64,
    sr_cursor: SrExportCursor,
    tr_cursor: TrExportCursor,
    vb_cursor: VbExportCursor,
    fo_cursor: FoExportCursor,
    rg_cursor: RgExportCursor,
    op_cursor: OpExportCursor,
    at_cursor: AtExportCursor,
    rs_cursor: RsExportCursor,
    /// Failover replay: after a committed REPLAY of ours, every live
    /// record goes to `fo_replay_req` in creation order, one per
    /// writable step slot, then the end-of-replay reply.
    fo_replay_active: bool,
    _pad7: [u8; 3],
    fo_replay_sent: u32,
    fo_replay_req: u64,
    fo_replay_after: u64,
    /// A replay committed while one streams waits here, then starts when
    /// the stream ends (0: none). A later one takes the place; its
    /// predecessor's requester, unanswered, resends.
    fo_replay_queued: u64,
    /// Operation replay: as the failover replay, for the live records of
    /// `op_replay_kind` (0: every kind).
    op_replay_active: bool,
    op_replay_kind: u8,
    _pad8: [u8; 2],
    op_replay_sent: u32,
    op_replay_req: u64,
    op_replay_after: u64,
    /// As `fo_replay_queued`, with the kind it asks for.
    op_replay_queued: u64,
    op_replay_queued_kind: u8,
    _pad9: [u8; 7],
    /// Paces the group's one SEED: barrier, then SEED, per leader term
    /// (`vip_registry::SeedPacer`).
    seed_pacer: SeedPacer,
    /// The term of the current leader per MSG_MEMBERSHIP_STATE.
    leader_term: u64,
    /// Staged export bytes not yet framed (`snap_buf[..snap_staged]`).
    snap_staged: u32,
    _pad6: u32,

    msg_buf: [u8; MSG_BUF],
    mon_buf: [u8; 192],
    /// Export staging: one chunk plus the largest unit that can straddle
    /// its end. Install needs no staging (the installers carry a partial
    /// unit themselves). Independent of the profile.
    snap_buf: [u8; SNAP_CHUNK + SNAP_UNIT_MAX],
}

mod params_def {
    use super::p_u16;
    use super::p_u32;
    use super::p_u8;
    use super::ring_metrics;
    use super::ModuleState;

    fluxor_rt::define_params! {
        ModuleState;

        1, replica_id, u8, 0
            => |s, d, len| { s.replica_id = p_u8(d, len, 0, 0); };

        2, smoke, u8, 0
            => |s, d, len| { s.smoke = p_u8(d, len, 0, 0); };

        3, time_advance_period_ms, u32, 1000
            => |s, d, len| { s.time_advance_period_ms = p_u32(d, len, 0, 1000); };

        4, logical_max_step_ms, u32, 60000
            => |s, d, len| { s.logical_max_step_ms = p_u32(d, len, 0, 60000); };

        // Must clear the pi5's coarse UNIX_MILLIS: the wall clock
        // there advances in ~1 s steps, so a healthy rig shows
        // apparent slews ≥1100 ms. A tolerance under that raises
        // spurious backward-jump alarms, which pause deterministic
        // time production. 2000 clears 1.1 s with margin while still
        // catching real clock breakage.
        5, clock_slew_tolerance_ms, u32, 2000
            => |s, d, len| { s.clock_slew_tolerance_ms = p_u32(d, len, 0, 2000); };

        6, logical_staleness_ms, u32, 5000
            => |s, d, len| { s.logical_staleness_ms = p_u32(d, len, 0, 5000); };
        7, partition_id, u32, 0
            => |s, d, len| { s.partition_id = p_u32(d, len, 0, 0) as u16; };
        8, forwarded_stream, u8, 0
            => |s, d, len| { s.forwarded_stream = p_u8(d, len, 0, 0); };
        9, profile, u8, 0
            => |s, d, len| { s.profile = p_u8(d, len, 0, 0); };
        // Which tier this directory serves (docs/architecture/multi_site.md):
        // 0 both (one region, no global tier — the default), 1 a regional
        // cell (sessions, flows, VIPs, failover records, attachments,
        // reservations, takeover and evacuation records; never `rg/`), 2
        // the multi-site global tier (`rg/` and REGION / EVACUATION
        // operation records only). A request for the other tier is
        // answered `MSG_DIR_OUT_OF_SCOPE`, never proposed.
        10, scope, u8, 0, enum { all=0, cell=1, global=2 }
            => |s, d, len| { s.scope = p_u8(d, len, 0, 0); };
        // How often, in milliseconds, this module reports its metrics on the
        // kernel telemetry ring. Costs nothing while nothing reads the ring.
        11, metrics_interval_ms, u16, 5000
            => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
    }
}

// ── Metrics ─────────────────────────────────────────────────────────

/// Readings in [`samples`].
const METRICS: usize = 7;

// ── Module interface ────────────────────────────────────────────────

// Every record `replies` carries is one envelope around a namespace reply
// (its 8-byte request-id prefix ahead of the reply), a flow-token verdict or
// an arm-auth verdict.
fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        out 1 REPLIES_MAX_RECORD = wire::ENVELOPE_HDR
            + max_usize(max_usize(8 + REPLY_MAX, TR_TOKEN_VERDICT_LEN), ARM_VERDICT_LEN),
        out 2 TIMING_STATE_MAX_RECORD = wire::ENVELOPE_HDR + wire::state::TIMING_STATE_LEN,
    ],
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
    // SAFETY: per the module ABI, the kernel passes a valid,
    // exclusively-borrowed `state` of at least `MODULE_STATE_BYTES`
    // bytes and a live syscall table.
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
        s.in_entries = in_chan;
        s.in_requests = dev_channel_port(sys, 0, 1);
        s.in_snapshot_ctl = dev_channel_port(sys, 0, 2);
        s.in_proposal_assigned = dev_channel_port(sys, 0, 4);
        s.in_leader_state = dev_channel_port(sys, 0, 5);
        s.in_ctrl = dev_channel_port(sys, 0, 6);
        s.in_checks = dev_channel_port(sys, 0, 7);
        s.out_proposals = out_chan;
        s.out_replies = dev_channel_port(sys, 1, 1);
        s.out_timing_state = dev_channel_port(sys, 1, 2);
        s.out_snapshot_export = dev_channel_port(sys, 1, 3);
        s.out_ctrl = dev_channel_port(sys, 1, 4);
        s.out_install_ack = dev_channel_port(sys, 1, 5);

        s.replica_id = 0;
        s.smoke = 0;
        s.smoke_phase = SMOKE_IDLE;
        s.scope = SCOPE_ALL;
        s.scope_refusals = 0;
        s.site_smoke_ms = 0;
        s.profile = PROFILE_RP2350;
        s.subscriber = CommittedSubscriber::new();
        s.corr_counter = 0;
        s.pending_corr = [0; MAX_PENDING];
        s.pending_req = [0; MAX_PENDING];
        s.pending_idx = [0; MAX_PENDING];
        s.pending_born_ms = [0; MAX_PENDING];
        s.pending_used = [false; MAX_PENDING];
        s.pending_face = [FACE_NONE; MAX_PENDING];
        s.pending_part = [0; MAX_PENDING];
        s.pending_ns = [NS_SR; MAX_PENDING];
        s.checks = CheckBarrier::new();
        s.checks_expired = 0;
        s.requests_in = 0;
        s.token_checks = 0;
        s.token_refusals = 0;
        s.proposals_out = 0;
        s.proposals_expired = 0;
        s.replies_out = 0;
        s.applied_ok = 0;
        s.applied_rejected = 0;
        s.stream_gaps = 0;
        s.foreign_entries = 0;
        s.misrouted = 0;
        s.leader_id = 0xFF;
        s.pause_reason = wire::TIMING_PAUSE_NOT_LEADER;
        s._pad3 = [0; 2];
        s.last_advance_propose_ms = 0;
        s.last_drain_propose_ms = 0;
        s.last_unix_ms = 0;
        s.time_advance_applied = 0;
        s.time_drain_applied = 0;
        s.self_idx = 0xFF;
        s._pad1 = [0; 7];
        s.last_timing_state_ms = 0;
        s.ring = ring_metrics::RingClock::new();
        s.snap_in_off = 0;
        s.install_section = SNAP_SECTION_SR;
        s.install_active = false;
        s.hold_applies = false;
        s._pad2 = 0;
        s.sr_installer = SrInstaller::new();
        s.tr_installer = TrInstaller::new();
        s.vb_installer = VbInstaller::new();
        s.fo_installer = FoInstaller::new();
        s.rg_installer = RgInstaller::new();
        s.op_installer = OpInstaller::new();
        s.at_installer = AtInstaller::new();
        s.rs_installer = RsInstaller::new();
        s.export_active = false;
        s.export_section = SNAP_SECTION_SR;
        s.export_portable = false;
        s._pad5 = 0;
        s.export_id = 0;
        s.export_crc = collections::Crc32c::new();
        s.install_crc = collections::Crc32c::new();
        s.ack_owed = 0;
        s.export_term = 0;
        s.export_last_idx = 0;
        s.export_off = 0;
        s.sr_cursor = SrExportCursor::new();
        s.tr_cursor = TrExportCursor::new();
        s.vb_cursor = VbExportCursor::new();
        s.fo_cursor = FoExportCursor::new();
        s.rg_cursor = RgExportCursor::new();
        s.op_cursor = OpExportCursor::new();
        s.at_cursor = AtExportCursor::new();
        s.rs_cursor = RsExportCursor::new();
        s.fo_replay_active = false;
        s._pad7 = [0; 3];
        s.fo_replay_sent = 0;
        s.fo_replay_req = 0;
        s.fo_replay_after = 0;
        s.fo_replay_queued = 0;
        s.op_replay_active = false;
        s.op_replay_kind = 0;
        s._pad8 = [0; 2];
        s.op_replay_sent = 0;
        s.op_replay_req = 0;
        s.op_replay_after = 0;
        s.op_replay_queued = 0;
        s.op_replay_queued_kind = 0;
        s._pad9 = [0; 7];
        s.seed_pacer = SeedPacer::new();
        s.leader_term = 0;
        s.snap_staged = 0;
        s._pad6 = 0;

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.smoke == 0 || s.smoke == SMOKE_SITE {
            s.smoke_phase = SMOKE_OFF;
        }
        // The profile must fit this variant's arenas: a build admitting
        // less than the named profile cannot claim it.
        let Some(admits) = profile_admits(s.profile) else {
            dev_log(sys, 1, b"[sess_dir] unknown profile".as_ptr(), 26);
            return -3;
        };
        if admits.sessions > profile::SESSIONS
            || admits.flows > profile::FLOWS
            || admits.bindings > profile::BINDINGS
            || admits.operations > profile::OPERATIONS
            || admits.services > profile::SERVICES
            || admits.records > profile::RECORDS
            || admits.attachments > profile::ATTACHMENTS
            || admits.producers > profile::PRODUCERS
            || admits.blocks > profile::BLOCKS
            || admits.addrs > profile::ADDRS
        {
            dev_log(sys, 1, b"[sess_dir] profile exceeds arena".as_ptr(), 32);
            return -3;
        }
        if s.scope > directory_scope::SCOPE_GLOBAL {
            let m = b"[sess_dir] unknown scope";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        // In place: a profile-sized registry does not fit on the stack.
        s.registry.reset(admits.sessions as u32);
        s.transport.reset(admits.flows as u32);
        // Unseeded: the leader proposes the group's capability seed from
        // the kernel CSPRNG once (step 5.7); until it commits, ACTIVATE
        // answers NOT_READY on every replica.
        s.vip.reset(admits.bindings as u32);
        s.failover.reset(admits.operations as u32);
        // The global tier is seeded by the same SEED, under its derived
        // seed (`apply_committed_vip`).
        s.region.reset(admits.services as u32);
        s.ops.reset(admits.records as u32);
        s.attachments
            .reset(admits.attachments as u32, admits.producers as u32);
        s.reservations
            .reset(admits.blocks as u32, admits.addrs as u32);
        s.clock_guard = ClockGuard::new(
            s.logical_max_step_ms as u64,
            s.clock_slew_tolerance_ms as u64,
        );

        dev_log(sys, 3, b"[sess_dir] init".as_ptr(), 15);
        0
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: per the module ABI, `state` is valid and exclusively
    // borrowed; the syscall table is live.
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;
        take_assignments(s, sys);
        expire_pending(s, sys);
        apply_entries(s, sys);
        take_checks(s, sys);
        take_requests(s, sys);
        take_anchor_verbs(s, sys);
        start_smoke(s, sys);
        take_snapshot_ctl(s, sys);
        export_image(s, sys);
        take_leader(s, sys);
        produce_time(s, sys);
        smoke_site_loss(s, sys);
        seed_vip_capability(s, sys);
        // 5.8) Failover replay: stream the live records a committed
        //      REPLAY asked for, as `replies` has room.
        pump_fo_replay(s);
        pump_op_replay(s);

        report(s, sys);
        arm(s, sys);
        StepReturn::Continue
    }
}

/// Arm this module's next step: a replay or image export still streaming
/// while its port has room (a full port steps this module when it drains);
/// a pending proposal's or a check's expiry; the leader's time production,
/// site-loss smoke and VIP seed retry; the timing-state line while its port
/// is wired; and the metrics round.
///
/// A clock whose proposal was refused this step is retried a period on, so
/// a refusal that is not a full port cannot step the module on every pass.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
unsafe fn arm(s: &ModuleState, sys: &SyscallTable) {
    let now = dev_millis(sys);
    let mut w = Wake::new(now);
    let replaying = s.fo_replay_active || s.op_replay_active;
    w.again_if(replaying && wire_channels::writable(sys, s.out_replies));
    w.again_if(s.export_active && wire_channels::writable(sys, s.out_snapshot_export));
    for i in 0..MAX_PENDING {
        if s.pending_used[i] {
            w.after(s.pending_born_ms[i], PENDING_TTL_MS + 1);
        }
    }
    if let Some(at) = s.checks.next_expiry_at() {
        w.at(at);
    }
    if is_leader(s) {
        let logical = s.registry.timing.logical_now_ms();
        let paced = if s.registry.timing.has_due() {
            Some((s.last_drain_propose_ms, 50))
        } else if s.registry.timing.live > 0 || s.reservations.horizon_pending(logical) {
            Some((
                s.last_advance_propose_ms,
                u64::from(s.time_advance_period_ms),
            ))
        } else {
            None
        };
        if let Some((last, period)) = paced {
            retry_after(&mut w, last, period);
        }
        if s.smoke == SMOKE_SITE && !s.hold_applies {
            retry_after(&mut w, s.site_smoke_ms, SITE_SMOKE_PERIOD_MS);
        }
        // The timing smoke's key waits for duration admission, which can
        // refuse with nothing proposed (a clock guard still sampling, a
        // full ring): it asks again on a short period until admitted.
        if s.smoke_phase == SMOKE_KEY_ARM {
            w.at(now.saturating_add(SMOKE_KEY_RETRY_MS));
        }
        if !s.hold_applies && !s.vip.seeded() {
            if let Some(at) = s.seed_pacer.retry_at() {
                w.ahead(at);
            }
        }
    }
    if s.out_timing_state >= 0 {
        w.after(s.last_timing_state_ms, 1000);
    }
    if let Some(at) = s.ring.due_at(sys) {
        w.at(at);
    }
    w.arm(sys);
}

/// Arm a clock that acts `period` ms after `last`: at that time while it is
/// ahead, else a period from now (its proposal this step was refused).
fn retry_after(w: &mut Wake, last: u64, period: u64) {
    let at = last.saturating_add(period);
    if at > w.now() {
        w.at(at);
    } else {
        w.after(w.now(), period);
    }
}
