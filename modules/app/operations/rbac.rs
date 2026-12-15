//! rbac — role-based access control component.
//!
//! Evaluates admin commands against a role manifest. Authorized
//! commands are delivered to the [`admin`](super::admin) component;
//! denied commands answer `MSG_ADMIN_RESPONSE(ADMIN_STATUS_REJECTED)`
//! on the module's `denied` port. The decision is externally
//! observable on both sides: `denied` carries the refusals, and the
//! optional `authorized` port tees the commands that passed. Every
//! evaluation emits a 3-byte
//! audit envelope on `audit_events` and is counted by the
//! [`telemetry`](super::telemetry) component.
//!
//! ## Identity binding
//!
//! When the optional `identity` port is wired — from `peer_router`'s
//! `client_identity`, which re-keys each connection's TLS identity to
//! the `wire::ConnId` its commands carry — a `MSG_PEER_IDENTITY`
//! envelope records `conn_id → role` in a small table, and admin
//! commands on that `conn_id` are judged by that role.
//!
//! A role comes from the peer's **key**: the `operator_keyN` /
//! `observer_keyN` params pin key fingerprints (SHA-256 of the subject
//! public key, 64 hex characters). A verified name is consulted after
//! the pins, as a prefix match (`admin_svid_prefix` /
//! `observer_svid_prefix`). A verified peer matching nothing is an
//! observer when any policy is configured, and `default_role` when none
//! is.
//!
//! With identity wired, **a wire command from a connection with no
//! binding is denied**: its identity established nothing, its binding
//! was revoked, or the table had no room for it. A binding dies with its
//! connection — `peer_router` revokes a closing slot, and a slot's next
//! connection reports its own identity before any of its commands — so
//! a grant is never inherited across slot reuse. A full table evicts its
//! oldest binding, whose connection is then denied: overflow fails
//! closed. Without identity wired, every wire command is judged as
//! `default_role`.
//!
//! ## Origins
//!
//! Commands arrive from two origins with disjoint `conn_id`
//! namespaces:
//!
//! - **Wire** (`admin_req` port, ids minted by `peer_router`) —
//!   evaluated against the identity-binding table.
//! - **HTTP** (delivered by the [`http`](super::http) component, ids
//!   minted by the HTTP listener) — the binding table is never
//!   consulted; HTTP callers carry no peer identity and always
//!   evaluate as `default_role`.
//!
//! `default_role` is observer unless a graph sets it: an observer is
//! refused every admin command, so HTTP admin, and wire admin with
//! identity unwired, fail closed. A graph that wants either sets
//! `default_role: 1` (operator) explicitly, a visible opt-in, and the
//! composite logs `[rbac] WARN default_role=operator` at boot whenever
//! that leaves admin unauthenticated.
//!
//! Per-step budget: 8 identity envelopes + 4 wire commands, plus at
//! most 4 HTTP-origin evaluations delivered by `http` (bounded by its
//! own request loop). All work is table scans over 32 slots.

use super::abi::SyscallTable;
use super::{wire, wire_channels};

// Role bits. 0x02 is unassigned: no identity resolves to it.
pub const ROLE_OPERATOR: u8 = 0x01;
pub const ROLE_OBSERVER: u8 = 0x04;
pub const ROLE_BREAKGLASS: u8 = 0x08;

/// Max length of an `admin_svid_prefix` or `observer_svid_prefix`
/// param. Truncation past this length is accepted silently — the
/// prefix-match logic operates on at most this many bytes from the
/// incoming SVID.
pub const SVID_PREFIX_MAX: usize = 64;

/// Number of connection identity slots. A connection holds one from its
/// identity until its revoke; a full table evicts the oldest, failing
/// that connection closed.
const IDENTITY_SLOTS: usize = 32;

/// Key fingerprints pinned per role.
pub const ROLE_KEYS_MAX: usize = 4;

/// A pinned key fingerprint: SHA-256 of the subject public key.
pub const KEY_FP_LEN: usize = 32;

#[derive(Clone, Copy)]
#[repr(C)]
struct IdentityBinding {
    conn_id: u16,
    role: u8,
    tls_verified: bool,
    /// Binding order, for evicting the oldest from a full table.
    seq: u32,
    /// 0 means "no SVID stored"; otherwise length within `svid` below.
    svid_len: u8,
    svid: [u8; SVID_PREFIX_MAX],
}

impl IdentityBinding {
    const fn empty() -> Self {
        Self {
            conn_id: 0,
            role: 0,
            tls_verified: false,
            seq: 0,
            svid_len: 0,
            svid: [0u8; SVID_PREFIX_MAX],
        }
    }
    fn is_empty(&self) -> bool {
        self.role == 0
    }
}

/// Command origin. HTTP-origin conn_ids live in the HTTP listener's
/// namespace and must never be resolved against wire identity
/// bindings.
#[derive(Clone, Copy, PartialEq)]
pub enum Origin {
    Wire,
    #[cfg(feature = "http")]
    Http,
}

#[repr(C)]
pub struct Rbac {
    pub in_requests: i32, // in: raw admin commands (wire origin)
    pub in_identity: i32, // in: MSG_PEER_IDENTITY from peer_router / tls
    pub out_denied: i32,  // out: denied → admin responses consumer
    pub out_audit: i32,   // out: audit events (external consumers)
    /// Optional tee of authorized commands (external consumers). Fed
    /// after the in-module delivery to `admin`, best-effort — see
    /// [`evaluate`].
    pub out_authorized: i32,

    /// Role applied when no identity binding exists for the conn_id.
    /// Defaults to `ROLE_OPERATOR` to preserve "allow all" behaviour
    /// for graphs that haven't wired identity yet.
    pub default_role: u8,

    /// SVID-prefix → role mapping (loaded from params).
    pub admin_prefix: [u8; SVID_PREFIX_MAX],
    pub admin_prefix_len: u8,
    pub observer_prefix: [u8; SVID_PREFIX_MAX],
    pub observer_prefix_len: u8,

    /// Key fingerprints granted operator and observer, `*_keys_n` of
    /// each in use.
    pub operator_keys: [[u8; KEY_FP_LEN]; ROLE_KEYS_MAX],
    pub operator_keys_n: u8,
    pub observer_keys: [[u8; KEY_FP_LEN]; ROLE_KEYS_MAX],
    pub observer_keys_n: u8,

    /// Per-connection identity bindings. Linear scan — 32 slots is
    /// fine for the deployments we target.
    bindings: [IdentityBinding; IDENTITY_SLOTS],
    next_seq: u32,
    /// Bindings evicted from a full table.
    pub bindings_evicted: u32,

    pub authorized_count: u32,
    pub denied_count: u32,
    msg_buf: [u8; 1024],
}

/// Whether `default_role` grants operator to a caller no identity
/// vouches for: every HTTP-origin command, and wire commands when no
/// `identity` input is wired. Such a graph has an unauthenticated
/// operator surface; the composite warns at boot.
pub fn unauthenticated_operator(r: &Rbac, http_wired: bool) -> bool {
    let operator = r.default_role & (ROLE_OPERATOR | ROLE_BREAKGLASS) != 0;
    let wire_unvouched = r.in_requests >= 0 && r.in_identity < 0;
    operator && (http_wired || wire_unvouched)
}

pub unsafe fn init(r: &mut Rbac) {
    r.in_requests = -1;
    r.in_identity = -1;
    r.out_denied = -1;
    r.out_audit = -1;
    r.out_authorized = -1;
    r.default_role = ROLE_OBSERVER;
    r.admin_prefix = [0u8; SVID_PREFIX_MAX];
    r.admin_prefix_len = 0;
    r.observer_prefix = [0u8; SVID_PREFIX_MAX];
    r.observer_prefix_len = 0;
    r.operator_keys = [[0; KEY_FP_LEN]; ROLE_KEYS_MAX];
    r.operator_keys_n = 0;
    r.observer_keys = [[0; KEY_FP_LEN]; ROLE_KEYS_MAX];
    r.observer_keys_n = 0;
    for b in r.bindings.iter_mut() {
        *b = IdentityBinding::empty();
    }
    r.next_seq = 0;
    r.bindings_evicted = 0;
    r.authorized_count = 0;
    r.denied_count = 0;
}

/// One pull off the wire admin-command port.
pub enum Pulled {
    Empty,
    Skipped,
    Command(usize),
}

/// Drain identity bindings. The dispatch table calls this BEFORE the
/// wire-command loop so the role table is up-to-date for any commands
/// arriving in the same tick. Per-step bound: 8 identity envelopes.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Rbac` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(r: &mut Rbac, sys: &SyscallTable) {
    drain_identity(r, sys);
}

/// Read ONE wire-origin admin command into `out`. The dispatch table
/// drives the ≤4/step loop and routes each command through
/// [`evaluate`] → `admin::on_command`. `Skipped` marks a consumed
/// non-command frame so the loop bound counts it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Rbac` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn next_wire_command(r: &mut Rbac, sys: &SyscallTable, out: &mut [u8; 1024]) -> Pulled {
    if r.in_requests < 0 {
        return Pulled::Empty;
    }
    if !wire_channels::readable(sys, r.in_requests) {
        return Pulled::Empty;
    }
    let (msg_type, plen) = wire_channels::channel_read_msg(sys, r.in_requests, &mut r.msg_buf);
    if msg_type != wire::MSG_ADMIN_COMMAND || plen == 0 {
        return Pulled::Skipped;
    }
    let pl = plen as usize;
    out[..pl].copy_from_slice(&r.msg_buf[..pl]);
    Pulled::Command(pl)
}

/// Evaluate one admin command envelope `[conn_id:u16 LE][op_code:u8][body]`.
/// Returns whether the command is authorized; the dispatch table
/// delivers authorized envelopes to `admin::on_command` and pings
/// `telemetry::on_legacy_envelope` — this component only judges.
/// Denials answer on the `denied` port here.
///
/// When the optional `authorized` port is wired, the authorized
/// envelope is also teed there verbatim — best-effort, dropped on
/// backpressure, and never gating the delivery the dispatch table
/// performs.
///
/// This is the single admission point for admin commands regardless
/// of origin — the dispatch table routes `POST /admin/<op>` envelopes
/// from the `http` component through it too.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Rbac` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn evaluate(r: &mut Rbac, sys: &SyscallTable, origin: Origin, payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let conn_id = u16::from_le_bytes([payload[0], payload[1]]);
    let role = match origin {
        Origin::Wire => lookup_role(r, conn_id),
        // HTTP conn_ids live in the listener's namespace; never
        // resolve them against wire identity bindings.
        #[cfg(feature = "http")]
        Origin::Http => r.default_role,
    };
    let authorized = (role & (ROLE_OPERATOR | ROLE_BREAKGLASS)) != 0;

    if authorized {
        r.authorized_count += 1;
        // Tee the authorized envelope to any external observer.
        // Best-effort: an unwired or full port costs one poll and
        // never gates the dispatch table's delivery to `admin`.
        if r.out_authorized >= 0 && wire_channels::writable(sys, r.out_authorized) {
            wire_channels::channel_write_msg(
                sys,
                r.out_authorized,
                wire::MSG_ADMIN_COMMAND,
                payload,
            );
        }
    } else {
        if origin == Origin::Wire && r.out_denied >= 0 && wire_channels::writable(sys, r.out_denied)
        {
            let cid = conn_id.to_le_bytes();
            let resp = [cid[0], cid[1], wire::ADMIN_STATUS_REJECTED];
            wire_channels::channel_write_msg(sys, r.out_denied, wire::MSG_ADMIN_RESPONSE, &resp);
        }
        r.denied_count += 1;
    }

    // Audit envelope: `[authorized:u8][role:u8][conn_id:u16 LE]`.
    // External consumers see it on `audit_events`; the telemetry
    // component counts it like any other `MSG_METRICS` envelope.
    if r.out_audit >= 0 && wire_channels::writable(sys, r.out_audit) {
        let cid = conn_id.to_le_bytes();
        let audit = [authorized as u8, role, cid[0], cid[1]];
        wire_channels::channel_write_msg(sys, r.out_audit, wire::MSG_METRICS, &audit);
    }

    authorized
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Rbac` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn drain_identity(r: &mut Rbac, sys: &SyscallTable) {
    if r.in_identity < 0 {
        return;
    }
    for _ in 0..8 {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, r.in_identity, &mut r.msg_buf)
        else {
            break;
        };
        if msg_type != wire::MSG_PEER_IDENTITY {
            continue;
        }
        let pl = plen as usize;
        let Some(id) = wire::decode_peer_identity(&r.msg_buf[..pl]) else {
            continue;
        };
        let conn_id = id.conn_id();
        // A record that establishes nothing is a revoke: the slot
        // closed, or its peer offered no usable credential, or one
        // that failed a check its profile required. The binding dies
        // here, and the conn_id's commands are denied until an
        // identity binds it again.
        if !id.is_established() {
            clear_binding(r, conn_id);
            continue;
        }
        // A name is consulted only when it was verified: `has_principal`
        // is false unless the chain reached an anchor AND the SAN
        // matched the profile's rule. Without both, the bytes in the
        // certificate are a claim rather than an identity.
        let fp_len = id.fingerprint_len.min(KEY_FP_LEN);
        let mut fp = [0u8; KEY_FP_LEN];
        fp[..fp_len].copy_from_slice(&r.msg_buf[id.fingerprint_at..id.fingerprint_at + fp_len]);
        let name_len = if id.has_principal() {
            id.principal_len.min(SVID_PREFIX_MAX)
        } else {
            0
        };
        // Copy the name out of the shared scratch buffer first so the
        // subsequent `&mut r` borrow doesn't clash with the slice.
        let mut name_local = [0u8; SVID_PREFIX_MAX];
        if name_len > 0 {
            name_local[..name_len]
                .copy_from_slice(&r.msg_buf[id.principal_at..id.principal_at + name_len]);
        }
        let role = role_for(r, &fp[..fp_len], &name_local[..name_len]);
        record_identity(r, conn_id, role, &name_local[..name_len]);
    }
}

fn record_identity(r: &mut Rbac, conn_id: u16, role: u8, svid: &[u8]) {
    // An identity envelope describes the connection currently holding
    // `conn_id`, so it rebinds unconditionally; a redelivered one
    // rewrites identical state.
    let slot_idx = match find_binding(r, conn_id) {
        Some(i) => i,
        None => match r.bindings.iter().position(|b| b.is_empty()) {
            Some(i) => i,
            None => {
                // Full: the oldest binding goes, and its connection is
                // denied from here on rather than this one going unbound.
                r.bindings_evicted = r.bindings_evicted.wrapping_add(1);
                let mut oldest = 0;
                for (i, b) in r.bindings.iter().enumerate() {
                    if b.seq.wrapping_sub(r.bindings[oldest].seq) > u32::MAX / 2 {
                        oldest = i;
                    }
                }
                oldest
            }
        },
    };
    let take = svid.len().min(SVID_PREFIX_MAX);
    let seq = r.next_seq;
    r.next_seq = r.next_seq.wrapping_add(1);
    let b = &mut r.bindings[slot_idx];
    b.conn_id = conn_id;
    b.role = role;
    b.tls_verified = true;
    b.seq = seq;
    b.svid_len = take as u8;
    b.svid[..take].copy_from_slice(&svid[..take]);
}

fn clear_binding(r: &mut Rbac, conn_id: u16) {
    if let Some(i) = find_binding(r, conn_id) {
        r.bindings[i] = IdentityBinding::empty();
    }
}

fn find_binding(r: &Rbac, conn_id: u16) -> Option<usize> {
    for (i, b) in r.bindings.iter().enumerate() {
        if !b.is_empty() && b.conn_id == conn_id {
            return Some(i);
        }
    }
    None
}

fn lookup_role(r: &Rbac, conn_id: u16) -> u8 {
    match find_binding(r, conn_id) {
        Some(i) => r.bindings[i].role,
        // With identity wired, no binding is no identity: denied.
        None if r.in_identity >= 0 => 0,
        None => r.default_role,
    }
}

/// The role a verified peer holds: by its key's pin first, then by its
/// verified name ([`role_for_svid`]). Once any key is pinned, a key
/// that is none of them and a name that matches no prefix is an
/// observer, whatever `default_role` says.
fn role_for(r: &Rbac, fp: &[u8], svid: &[u8]) -> u8 {
    let pinned = |keys: &[[u8; KEY_FP_LEN]; ROLE_KEYS_MAX], n: u8| {
        keys[..n as usize].iter().any(|k| k.as_slice() == fp)
    };
    if pinned(&r.operator_keys, r.operator_keys_n) {
        return ROLE_OPERATOR | ROLE_BREAKGLASS;
    }
    if pinned(&r.observer_keys, r.observer_keys_n) {
        return ROLE_OBSERVER;
    }
    if r.operator_keys_n == 0 && r.observer_keys_n == 0 {
        return role_for_svid(r, svid);
    }
    if prefix_match(svid, &r.admin_prefix, r.admin_prefix_len as usize) {
        ROLE_OPERATOR | ROLE_BREAKGLASS
    } else {
        ROLE_OBSERVER
    }
}

/// Pin `hex` (64 hex characters) as a key granted `role`'s keys; one
/// that does not parse, or past [`ROLE_KEYS_MAX`], pins nothing.
pub fn pin_role_key(keys: &mut [[u8; KEY_FP_LEN]; ROLE_KEYS_MAX], n: &mut u8, hex: &[u8]) {
    if (*n as usize) < ROLE_KEYS_MAX {
        if let Some(fp) = super::peer_policy::parse_pin(hex) {
            keys[*n as usize] = fp;
            *n += 1;
        }
    }
}

fn role_for_svid(r: &Rbac, svid: &[u8]) -> u8 {
    // Empty prefix = no policy → fall through to default_role for
    // verified peers, observer for plaintext peers (defensible default
    // for the day someone wires identity without setting a policy).
    let admin = prefix_match(svid, &r.admin_prefix, r.admin_prefix_len as usize);
    let observer = prefix_match(svid, &r.observer_prefix, r.observer_prefix_len as usize);
    if admin {
        ROLE_OPERATOR | ROLE_BREAKGLASS
    } else if observer {
        ROLE_OBSERVER
    } else if r.admin_prefix_len == 0 && r.observer_prefix_len == 0 {
        // No policy configured. Honour module-wide default_role.
        r.default_role
    } else {
        // Policy is set but the SVID matches no role — deny.
        ROLE_OBSERVER
    }
}

fn prefix_match(svid: &[u8], prefix: &[u8], prefix_len: usize) -> bool {
    if prefix_len == 0 {
        return false;
    }
    if svid.len() < prefix_len {
        return false;
    }
    svid[..prefix_len] == prefix[..prefix_len]
}
