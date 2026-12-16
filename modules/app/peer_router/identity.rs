//! Who is at the other end: TLS identity reports, replica claims judged
//! against them, and the identity exchange between replicas.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn drain_tls_identity(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    if s.tls_identity < 0 {
        return;
    }
    for _ in 0..8 {
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, s.tls_identity, &mut s.buf)
        else {
            break;
        };
        if msg_type != wire::MSG_PEER_IDENTITY {
            continue;
        }
        let pl = plen as usize;
        let Some(id) = wire::decode_peer_identity(&s.buf[..pl]) else {
            continue;
        };
        let fp_len = id.fingerprint_len.min(PEER_FP_MAX);
        let mut report = peer_policy::Report {
            conn_id: id.conn_id(),
            generation: id.generation(),
            verified: id.is_established() && fp_len > 0,
            checks: id.flags,
            fp: [0u8; PEER_FP_MAX],
            fp_len: fp_len as u8,
            not_after: id.not_after,
            at_ms: now,
            principal: [0u8; peer_policy::PRINCIPAL_MAX],
            principal_len: 0,
        };
        report.fp[..fp_len].copy_from_slice(&s.buf[id.fingerprint_at..id.fingerprint_at + fp_len]);
        if id.principal_len <= peer_policy::PRINCIPAL_MAX {
            let at = id.principal_at;
            report.principal[..id.principal_len].copy_from_slice(&s.buf[at..at + id.principal_len]);
            report.principal_len = id.principal_len as u8;
        }
        let i = find_conn(s, report.conn_id);
        if i < MAX_CONNS && peer_policy::report_belongs(s.conns[i].generation, report.generation) {
            apply_identity(s, sys, i, &report, now);
        } else if s.awaiting.hold(report) {
            // Not open yet — or the open connection is another session of
            // the id, and this report the next one's.
            s.identities_dropped = s.identities_dropped.wrapping_add(1);
        }
    }
}

/// Ask `operations` to add every owed learner slot to each partition the
/// node hosts (`ADD_LEARNER`; nobody waits for the answers). A command the channel cannot
/// take stays owed for the next step; one sent is not sent again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn send_owed_learners(s: &mut ModuleState, sys: &SyscallTable) {
    if s.learner_admin < 0 || s.require_identity != REQUIRE_PRINCIPAL || s.voters == 0 {
        return;
    }
    let now = dev_millis(sys);
    for id in s.voters..8u8 {
        // Only while the slot's principal is bound to a live link.
        if slot_of_replica(s, id) == MAX_CONNS {
            continue;
        }
        if now < s.learner_ask_at[id as usize] {
            continue;
        }
        let mut cmd = [0u8; wire::ADMIN_COMMAND_HDR + 1];
        cmd[..2].copy_from_slice(&wire::ADMIN_CONN_NONE.to_le_bytes());
        cmd[2..4].copy_from_slice(&wire::ADMIN_PARTITION_ALL.to_le_bytes());
        cmd[4] = wire::ADMIN_OP_ADD_LEARNER;
        cmd[5] = id;
        if wire_channels::channel_write_msg(sys, s.learner_admin, wire::MSG_ADMIN_COMMAND, &cmd) > 0
        {
            s.learner_ask_at[id as usize] = now.saturating_add(LEARNER_REASK_MS);
            if s.learners_fresh & (1 << id) != 0 {
                s.learners_fresh &= !(1 << id);
                let mut m = *b"[pr] add learner p=? asked";
                m[19] = b'0' + id;
                dev_log(sys, 2, m.as_ptr(), m.len());
            }
        } else {
            return;
        }
    }
}

/// Between asks of a bound learner slot's admission.
pub(super) const LEARNER_REASK_MS: u64 = 5000;

/// Apply the identity report waiting for the connection just opened in
/// `slot`, if any. Whether the connection is still open.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn adopt_awaiting_identity(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    now: u64,
) -> bool {
    if let Some(report) = s.awaiting.take(s.conns[slot].conn_id, now) {
        if peer_policy::report_belongs(s.conns[slot].generation, report.generation) {
            apply_identity(s, sys, slot, &report, now);
        } else {
            // A closed session's report, outliving it: not this one's.
            s.identities_dropped = s.identities_dropped.wrapping_add(1);
        }
    }
    s.conns[slot].active
}

/// Apply one identity report to the open connection in `slot`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn apply_identity(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    report: &peer_policy::Report,
    now: u64,
) {
    let c = &s.conns[slot];
    let held = c.identity_seen.then(|| {
        if c.tls_verified {
            peer_policy::Identity::Verified(&c.peer_fp[..c.peer_fp_len as usize])
        } else {
            peer_policy::Identity::None
        }
    });
    match peer_policy::identity_reported(held, report.identity()) {
        peer_policy::Reported::Same => return,
        peer_policy::Reported::Contradicts => {
            s.identity_conflicts = s.identity_conflicts.wrapping_add(1);
            dev_log(sys, 2, b"[pr] identity conflict".as_ptr(), 22);
            close_conn(s, sys, report.conn_id);
            clear_slot(s, slot);
            return;
        }
        peer_policy::Reported::Adopt => {}
    }
    s.conns[slot].identity_seen = true;
    adopt_report(s, sys, slot, report);
    if s.conns[slot].active && !forward_identity(s, sys, slot) {
        // The admission stage would judge this connection by whatever
        // its slot last held: it does not run.
        s.identity_forwards_failed = s.identity_forwards_failed.wrapping_add(1);
        dev_log(sys, 2, b"[pr] identity undelivered".as_ptr(), 25);
        close_conn(s, sys, report.conn_id);
        clear_slot(s, slot);
        return;
    }
    // A claim held for this report is judged now that it is here.
    let c = &mut s.conns[slot];
    if c.active && c.claim_held {
        c.claim_held = false;
        c.frag_len = 0;
        let hdr = [c.frag[0], c.frag[1], c.frag[2]];
        handle_identity(s, sys, slot, &hdr, now);
    }
}

/// Adopt a verified or unverified `report` on the connection in `slot`.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn adopt_report(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    report: &peer_policy::Report,
) {
    if !report.verified {
        // The peer offered no usable credential, or one that failed a
        // check the profile required. Strip whatever the in-band
        // handshake may have bound: a connection that cannot be
        // authenticated must not route as a Raft peer.
        unbind_replica(s, slot);
        let c = &mut s.conns[slot];
        c.identified = false;
        c.tls_verified = false;
        c.checks = 0;
        c.peer_fp_len = 0;
        c.principal_len = 0;
        dev_log(sys, 2, b"[pr] tls unverified".as_ptr(), 19);
        return;
    }
    let c = &mut s.conns[slot];
    c.tls_verified = true;
    c.checks = report.checks;
    c.peer_fp = report.fp;
    c.peer_fp_len = report.fp_len;
    c.principal = report.principal;
    c.principal_len = report.principal_len;
    c.not_after = report.not_after;
    dev_log(sys, 3, b"[pr] tls keyed".as_ptr(), 14);
    // A replica bound before its identity arrived (an open graph) keeps
    // its binding only if the identity admits the claim.
    let rid = s.conns[slot].replica_id;
    if s.conns[slot].identified && rid >= 0 && !claim_admitted(s, slot, rid as u8) {
        s.claims_refused = s.claims_refused.wrapping_add(1);
        dev_log(sys, 2, b"[pr] claim refused".as_ptr(), 18);
        close_conn(s, sys, report.conn_id);
        clear_slot(s, slot);
    }
}

/// Deliver the identity of the connection in `slot` on `client_identity`,
/// keyed by the slot. Supersedes any revoke still queued for the slot.
/// Whether it was delivered (or nothing is wired to take it).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn forward_identity(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
) -> bool {
    if s.client_identity < 0 {
        return true;
    }
    let n = s.revokes_len as usize;
    let mut kept = 0;
    for i in 0..n {
        if s.revokes[i] as usize != slot {
            s.revokes[kept] = s.revokes[i];
            kept += 1;
        }
    }
    s.revokes_len = kept as u8;
    let c = &s.conns[slot];
    let fp = c.tls_verified.then(|| &c.peer_fp[..c.peer_fp_len as usize]);
    let mut payload = [0u8; wire::PEER_IDENTITY_HDR + wire::PEER_IDENTITY_FP_MAX];
    let len = wire::encode_peer_identity(&mut payload, slot as u32, fp, c.checks, c.not_after);
    if !wire_channels::writable(sys, s.client_identity)
        || wire_channels::channel_write_msg(
            sys,
            s.client_identity,
            wire::MSG_PEER_IDENTITY,
            &payload[..len],
        ) == 0
    {
        return false;
    }
    s.conns[slot].identity_forwarded = true;
    true
}

/// Deliver the revokes owed by closed slots, oldest first, while
/// `client_identity` has room.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn flush_revokes(s: &mut ModuleState, sys: &SyscallTable) {
    let n = s.revokes_len as usize;
    let mut sent = 0;
    while sent < n && wire_channels::writable(sys, s.client_identity) {
        let mut payload = [0u8; wire::PEER_IDENTITY_HDR];
        let len = wire::encode_peer_identity(&mut payload, u32::from(s.revokes[sent]), None, 0, 0);
        if wire_channels::channel_write_msg(
            sys,
            s.client_identity,
            wire::MSG_PEER_IDENTITY,
            &payload[..len],
        ) == 0
        {
            break;
        }
        sent += 1;
    }
    s.revokes.copy_within(sent..n, 0);
    s.revokes_len = (n - sent) as u8;
}

/// Whether the connection in `slot` has an identity still to come that
/// the admission stage will judge its frames by.
pub(super) fn identity_due(s: &ModuleState, slot: usize) -> bool {
    s.tls_identity >= 0 && s.client_identity >= 0 && !s.conns[slot].identity_seen
}

/// Whether some OTHER active connection already holds `replica_id`
/// under a key fingerprint different from `fp`.
///
/// This is what replaced the transport naming the replica. Two peers
/// cannot both be replica 3 while presenting different keys, so the
/// second claim is refused rather than allowed to displace the first
/// — which is how a peer that authenticated as *somebody* is stopped
/// from routing as *anybody*.
pub(super) fn replica_held_by_other_key(
    s: &ModuleState,
    slot: usize,
    replica_id: u8,
    fp: &[u8],
) -> bool {
    let i = slot_of_replica(s, replica_id);
    if i >= MAX_CONNS || i == slot {
        return false;
    }
    let c = &s.conns[i];
    if !c.active || !c.tls_verified || c.peer_fp_len == 0 {
        return false;
    }
    let held = &c.peer_fp[..c.peer_fp_len as usize];
    held != fp
}

/// The identity the connection in `slot` holds, as the policy reads it.
pub(super) fn held_identity(c: &Conn) -> peer_policy::Identity<'_> {
    if c.tls_verified {
        peer_policy::Identity::Verified(&c.peer_fp[..c.peer_fp_len as usize])
    } else {
        peer_policy::Identity::None
    }
}

/// The pin configured for replica `peer_id`, if any.
pub(super) fn pin_of(s: &ModuleState, peer_id: u8) -> Option<&[u8; PEER_FP_MAX]> {
    let i = peer_id as usize;
    (i < MAX_NODES && s.pinned & (1 << i) != 0).then(|| &s.pins[i])
}

/// `require_identity: principal` — a replica binds from a verified chain
/// whose principal names it (`principal_prefix` + id), not from a pinned
/// key: the cluster's authority, not the graph, says which key is whose.
pub(super) const REQUIRE_PRINCIPAL: u8 = 2;

/// Does the connection in `slot` hold a verified principal naming `peer_id`?
pub(super) fn principal_admitted(s: &ModuleState, slot: usize, peer_id: u8) -> bool {
    let c = &s.conns[slot];
    c.tls_verified
        && peer_policy::principal_names(
            &s.principal_prefix[..s.principal_prefix_len as usize],
            peer_id,
            &c.principal[..c.principal_len as usize],
        )
}

/// May the connection in `slot` bind replica `peer_id`
/// ([`peer_policy::claim_admitted`])?
pub(super) fn claim_admitted(s: &ModuleState, slot: usize, peer_id: u8) -> bool {
    if s.require_identity == REQUIRE_PRINCIPAL {
        return principal_admitted(s, slot, peer_id);
    }
    peer_policy::claim_admitted(
        s.require_identity != 0,
        pin_of(s, peer_id),
        held_identity(&s.conns[slot]),
    )
}

/// Judge the claim of replica `peer_id` on the connection in `slot`
/// ([`peer_policy::judge_claim`]). A report is due when the TLS layer
/// reports identities to this router and none has arrived yet.
pub(super) fn judge_claim(s: &ModuleState, slot: usize, peer_id: u8) -> peer_policy::Claim {
    let c = &s.conns[slot];
    let reported = (s.tls_identity < 0 || c.identity_seen).then(|| held_identity(c));
    if s.require_identity == REQUIRE_PRINCIPAL {
        // Judged on the report, which a claim may outrun: it waits.
        return match reported {
            None => peer_policy::Claim::Wait,
            Some(_) if principal_admitted(s, slot, peer_id) => peer_policy::Claim::Bind,
            Some(_) => peer_policy::Claim::Refuse,
        };
    }
    peer_policy::judge_claim(s.require_identity != 0, pin_of(s, peer_id), reported)
}

/// Refuse the claim of replica `peer_id` and close its connection.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn refuse_claim(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    peer_id: u8,
) {
    s.claims_refused = s.claims_refused.wrapping_add(1);
    let mut m = *b"[pr] claim refused p=?";
    m[21] = b'0' + (peer_id % 10);
    dev_log(sys, 2, m.as_ptr(), m.len());
    close_conn(s, sys, s.conns[slot].conn_id);
    clear_slot(s, slot);
}

/// Refuse every held claim whose identity report has not come within
/// [`peer_policy::AWAIT_MS`].
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn refuse_stale_claims(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    for slot in 0..s.conn_high as usize {
        let c = &s.conns[slot];
        if c.active && c.claim_held && now.wrapping_sub(c.claim_at) > peer_policy::AWAIT_MS {
            let peer_id = c.frag[2];
            refuse_claim(s, sys, slot, peer_id);
        }
    }
}

/// Close every peer link whose credential has ended: at its `not_after`
/// on trusted time (allowing for the time's uncertainty), or — when time
/// cannot be trusted — once the link has lived `max_link_s`. The peer
/// redials, and the new handshake checks its credential again.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn close_expired_links(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    use abi::kernel_abi::trusted_time as tt;
    let t = dev_trusted_unix(sys);
    let trusted = t[tt::OFF_SOURCE_CLASS] != tt::source::UNAVAILABLE
        && t[tt::OFF_FLAGS] & tt::flags::TRUSTED != 0;
    let mut secs = [0u8; 8];
    secs.copy_from_slice(&t[tt::OFF_UNIX_SECONDS..tt::OFF_UNIX_SECONDS + 8]);
    let mut unc = [0u8; 4];
    unc.copy_from_slice(&t[tt::OFF_UNCERTAINTY_MS..tt::OFF_UNCERTAINTY_MS + 4]);
    let time = if trusted {
        peer_policy::Now::Trusted {
            secs: u64::from_le_bytes(secs),
            uncertainty_ms: u32::from_le_bytes(unc),
        }
    } else {
        peer_policy::Now::Untrusted
    };
    for slot in 0..MAX_CONNS {
        let c = &s.conns[slot];
        if !c.active || !c.identified || c.replica_id < 0 {
            continue;
        }
        let not_after = if c.tls_verified { c.not_after } else { 0 };
        let ended = peer_policy::link_ended(
            time,
            not_after,
            now.wrapping_sub(c.bound_ms),
            u64::from(s.max_link_s) * 1000,
        );
        if ended {
            s.links_expired = s.links_expired.wrapping_add(1);
            dev_log(sys, 2, b"[pr] link expired".as_ptr(), 17);
            let conn_id = c.conn_id;
            close_conn(s, sys, conn_id);
            clear_slot(s, slot);
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn send_identity(s: &mut ModuleState, sys: &SyscallTable, slot: usize) {
    // Mark the identity owed, then try to flush it immediately. The
    // pending flag is what makes the handshake robust: a write that
    // hits transport backpressure is retried every step by
    // `flush_pending_identity` instead of being silently dropped.
    if !s.conns[slot].identity_pending {
        s.conns[slot].identity_pending = true;
        s.identity_owed = s.identity_owed.saturating_add(1);
    }
    try_send_identity(s, sys, slot);
}

/// One identity write attempt for `slot`. Clears `identity_pending`
/// only when the transport committed the whole frame.
pub(super) unsafe fn try_send_identity(s: &mut ModuleState, sys: &SyscallTable, slot: usize) {
    let out = out_for(s, slot);
    if out < 0 {
        return;
    }

    // CMD_SEND payload: [conn_id:u16 LE] [magic:2 LE] [self_id:1]
    let mut payload = [0u8; 2 + ID_MSG_LEN];
    payload[..2].copy_from_slice(&s.conns[slot].conn_id.to_le_bytes());
    let magic = ID_MAGIC.to_le_bytes();
    payload[2] = magic[0];
    payload[3] = magic[1];
    payload[4] = s.self_id;

    let written = net_write_frame(
        sys,
        out,
        NCMD_SEND,
        payload.as_ptr(),
        2 + ID_MSG_LEN,
        s.buf.as_mut_ptr(),
        BUF_SIZE,
    );
    if written > 0 && s.conns[slot].identity_pending {
        s.conns[slot].identity_pending = false;
        s.identity_owed = s.identity_owed.saturating_sub(1);
    }
}

/// Send our `MSG_PEER_SURFACE` record on every bound link that is owed
/// one. It follows the identity frame, so a link whose identity is still
/// owed waits; a write the transport refuses stays owed for the next step.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn flush_owed_surface(s: &mut ModuleState, sys: &SyscallTable) {
    if !s.surface.owes_any() {
        return;
    }
    for rid in 0..MAX_NODES as u8 {
        if !s.surface.owes(rid) {
            continue;
        }
        let slot = slot_of_replica(s, rid);
        if slot >= MAX_CONNS || !s.conns[slot].active || s.conns[slot].identity_pending {
            continue;
        }
        if send_to_conn(
            s,
            sys,
            slot,
            0,
            wire::MSG_PEER_SURFACE,
            &surface::CLUSTOR_SURFACE_DIGEST,
        ) {
            s.surface.sent(rid);
        }
    }
}

/// Retry every owed identity frame. Runs once per step so a handshake
/// frame dropped under transport backpressure completes on a later
/// step instead of never; the sweep is skipped outright while
/// `identity_owed` is zero, which is almost every step.
pub(super) unsafe fn flush_pending_identity(s: &mut ModuleState, sys: &SyscallTable) {
    if s.identity_owed == 0 {
        return;
    }
    for slot in 0..s.conn_high as usize {
        if s.conns[slot].active && s.conns[slot].identity_pending {
            try_send_identity(s, sys, slot);
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_identity(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    data: &[u8],
    now: u64,
) -> bool {
    if data.is_empty() {
        return false;
    }
    if s.conns[slot].claim_held {
        // A held claim's dialler waits for our reply before it sends
        // anything more; data now is not a peer's.
        let peer_id = s.conns[slot].frag[2];
        refuse_claim(s, sys, slot, peer_id);
        return false;
    }

    // Classification needs the full 3-byte handshake message. The
    // frame is already consumed, so a first chunk shorter than that is
    // BUFFERED per-conn (never dropped) and classified once the rest
    // arrives; otherwise the conn stays unclassified forever.
    let fl = s.conns[slot].frag_len as usize;
    if fl + data.len() < ID_MSG_LEN {
        s.conns[slot].frag[fl..fl + data.len()].copy_from_slice(data);
        s.conns[slot].frag_len = (fl + data.len()) as u8;
        return false;
    }
    let mut hdr = [0u8; ID_MSG_LEN];
    hdr[..fl].copy_from_slice(&s.conns[slot].frag[..fl]);
    hdr[fl..].copy_from_slice(&data[..ID_MSG_LEN - fl]);
    let total_len = fl + data.len();
    s.conns[slot].frag_len = 0;

    // Classification: the identity message is `[magic:2][replica_id:1]`
    // and a peer sends it as its own frame. On an INBOUND conn only a
    // magic match at EXACTLY that length is a peer handshake — anything
    // longer is client traffic whose first bytes merely collide with
    // the magic (0xA0 0xC1 is a perfectly ordinary start for a binary
    // client record). An OUTBOUND conn is a peer link BY CONSTRUCTION
    // (this module only ever dials configured peer addresses), so a
    // longer first chunk carrying the magic is the peer's identity
    // COALESCED with its first raft frames: TCP segments freely merge
    // the reply with the heartbeat behind it. Accept the identity and
    // route the tail as normal peer data. Classifying such a conn as
    // a client instead strands the handshake — the dialer never sees
    // `connected`, redials forever, and the pair carries no raft
    // traffic at all.
    //
    // The claimed id must be a CONFIGURED peer and not our own. Our
    // own id would bind a slot the liveness reaper skips by
    // construction (`reconnect_stale_peers` passes over `self_id`),
    // leaving an unreapable slot that broadcast routing keeps
    // feeding; an unconfigured id cannot be a peer of this graph at
    // all. Both also narrow the coalesced-length relaxation below to
    // frames that really can be a peer handshake.
    let magic = u16::from_le_bytes([hdr[0], hdr[1]]);
    let claimed = hdr[2];
    let is_peer_identity = magic == ID_MAGIC
        && (claimed as usize) < MAX_NODES
        && claimed != s.self_id
        && s.peer_addrs[claimed as usize].configured
        && (total_len == ID_MSG_LEN || (s.conns[slot].outbound && total_len > ID_MSG_LEN));
    if !is_peer_identity {
        // Not a peer — treat as client (no identity exchange)
        s.conns[slot].identified = true;
        s.conns[slot].replica_id = -1; // client

        // Forward everything that arrived — buffered fragment plus this
        // chunk (it's application data, not identity). Prepend the SLOT
        // INDEX (the `wire::ConnId`, u16 LE) for response routing.
        // Frame as MSG_CLIENT_FRAME so concurrent first-data records
        // from different conns stay demarcated on the byte FIFO (see
        // wire::MSG_CLIENT_FRAME).
        //
        // Same `ROUTE_FRAME_MAX` bound as the steady-state path above:
        // the gateway's `surface::msg_buf` is `2 + ROUTE_FRAME_MAX` and
        // channel_read_msg silently discards a larger payload, so a
        // reassembled record past the budget is dropped and COUNTED
        // here rather than vanishing downstream.
        if s.cleartext >= 0 {
            if total_len > ROUTE_FRAME_MAX {
                s.frames_dropped = s.frames_dropped.wrapping_add(1);
                dev_log(sys, 2, b"[pr] oversize first".as_ptr(), 19);
                return false;
            }
            let mut tagged = [0u8; CLIENT_FRAME_MAX];
            tagged[..2].copy_from_slice(&(slot as u16).to_le_bytes());
            tagged[2..2 + fl].copy_from_slice(&hdr[..fl]);
            tagged[2 + fl..2 + total_len].copy_from_slice(data);
            // Refused → retained; `true` tells the caller to stop
            // draining until it lands, as for a stashed peer tail.
            return !deliver_client_frame(
                s,
                sys,
                wire::MSG_CLIENT_FRAME,
                &tagged[..2 + total_len],
                now,
            );
        }
        return false;
    }

    let peer_id = hdr[2];

    // Pinned identity: the claim binds only from a connection whose TLS
    // identity is established and whose key is the claimed replica's pin.
    match judge_claim(s, slot, peer_id) {
        peer_policy::Claim::Bind => {}
        peer_policy::Claim::Wait if total_len == ID_MSG_LEN => {
            // The report comes on its own channel and can trail the
            // claim; `apply_identity` judges the claim when it lands.
            let c = &mut s.conns[slot];
            c.frag = hdr;
            c.frag_len = ID_MSG_LEN as u8;
            c.claim_held = true;
            c.claim_at = now;
            return false;
        }
        // A claim with frames behind it cannot be held whole.
        peer_policy::Claim::Wait | peer_policy::Claim::Refuse => {
            refuse_claim(s, sys, slot, peer_id);
            return false;
        }
    }

    // The in-band claim names the replica; the TLS layer says which key
    // made it. The transport cannot name a replica
    // itself — it has no idea what one is — so the check is that the
    // claim is consistent across keys rather than that it matches a
    // transport-supplied id.
    if s.conns[slot].tls_verified {
        let fp_len = s.conns[slot].peer_fp_len as usize;
        let mut fp = [0u8; PEER_FP_MAX];
        fp[..fp_len].copy_from_slice(&s.conns[slot].peer_fp[..fp_len]);
        if replica_held_by_other_key(s, slot, peer_id, &fp[..fp_len]) {
            dev_log(&*s.syscalls, 2, b"[pr] replica key clash".as_ptr(), 22);
            unbind_replica(s, slot);
            s.conns[slot].identified = false;
            return false;
        }
    }
    // Dedupe below evicts the previous holder of this replica id;
    // binding happens after that so the index names this slot.
    s.conns[slot].identified = true;
    s.peer_addrs[peer_id as usize].connected = true;
    {
        let mut m = *b"[pr] conn up p=?";
        m[15] = b'0' + (peer_id % 10);
        dev_log(sys, 2, m.as_ptr(), m.len());
    }
    if s.require_identity == REQUIRE_PRINCIPAL
        && s.voters != 0
        && peer_id >= s.voters
        && (peer_id as usize) < 8
    {
        // A fresh binding is asked for now (and logged once).
        s.learner_ask_at[peer_id as usize] = 0;
        s.learners_fresh |= 1 << peer_id;
    }
    // Fresh link — start the liveness window now so a just-established peer
    // isn't immediately judged stale before its first data frame.
    s.peer_addrs[peer_id as usize].last_rx_ms = now;

    // Dedupe: this (newest) conn is the live one for the peer. Only
    // one direction is ever in play — `connect_peers` dials strictly
    // upward (`peer_id <= self_id` is skipped), so every slot bound
    // to a given peer here shares one `outbound` value and a pair
    // holds exactly one link. Duplicates therefore mean the OLD conn
    // lingered half-open past a reconnect, and `find_conn_by_replica`
    // (outbound routing) would keep posting AEs into the dead one.
    // Closing every other conn bound to this replica forces routing
    // onto the live conn; TCP is full-duplex, so one conn carries
    // both directions. This is what lets a reconnected follower
    // receive AEs rather than merely complete the handshake.
    //
    // The closing side keeps `connected`: the slot is emptied before
    // the transport's NMSG_CLOSED notice lands, so that arm's
    // `find_conn` misses and never clears the flag — nobody redials
    // into fresh churn.
    let other = slot_of_replica(s, peer_id);
    if other < MAX_CONNS && other != slot && s.conns[other].active {
        close_conn(s, sys, s.conns[other].conn_id);
        clear_slot(s, other);
        let mut m = *b"[pr] dedup close p=?";
        m[19] = b'0' + (peer_id % 10);
        dev_log(sys, 3, m.as_ptr(), m.len());
    }
    bind_replica(s, slot, peer_id);
    s.conns[slot].bound_ms = now;

    // If we're the inbound side, reply with our identity
    if !s.conns[slot].outbound {
        send_identity(s, sys, slot);
    }

    dev_log(&*s.syscalls, 3, b"[pr] peer ok".as_ptr(), 12);

    // Coalesced tail after the identity prefix (outbound conns only —
    // inbound identity is exact-length by classification): the peer's
    // first raft frames, merged into the same TCP segment as its
    // identity reply. They enter the same per-record walk as steady-
    // state peer bytes; a partial record waits for its next chunk, and
    // a backpressured destination retains the rest (`true` tells the
    // caller to stop draining).
    s.peer_tail_len[peer_id as usize] = 0;
    let consumed = ID_MSG_LEN - fl;
    if s.conns[slot].outbound && data.len() > consumed {
        return ingest_peer_bytes(s, sys, peer_id, &data[consumed..]);
    }
    false
}
