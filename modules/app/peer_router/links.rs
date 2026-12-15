//! Connections: bind, dial, close, and the tables that find one by transport
//! id or replica.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn try_bind(s: &mut ModuleState, sys: &SyscallTable) {
    if s.net_out < 0 {
        return;
    }

    // Relaying a client's cursors (`forward_peer`) asks the transport for
    // the `stream_cursor` sideband on every connection the listener takes.
    let flags = if s.forward_peer != 0 {
        net_proto::flag::CURSORS
    } else {
        0
    };
    let pb = net_proto::bind(s.listen_port, flags);
    net_write_frame(
        sys,
        s.net_out,
        NCMD_BIND,
        pb.as_ptr(),
        pb.len(),
        s.buf.as_mut_ptr(),
        BUF_SIZE,
    );
    s.bound = true;
}

/// The transport that carries the connection in `slot`: the dial
/// transport for a connection this router dialled, when one is wired.
pub(super) fn out_for(s: &ModuleState, slot: usize) -> i32 {
    if s.conns[slot].outbound && s.dial_out >= 0 {
        s.dial_out
    } else {
        s.net_out
    }
}

/// The transport new dials go out on.
pub(super) fn dial_chan(s: &ModuleState) -> i32 {
    if s.dial_out >= 0 {
        s.dial_out
    } else {
        s.net_out
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn connect_peers(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    let out = dial_chan(s);
    if out < 0 {
        return;
    }

    for i in 0..MAX_NODES {
        if !s.peer_addrs[i].configured || s.peer_addrs[i].connected {
            continue;
        }
        // DIAL-DIRECTION RULE: only the lower self_id dials; the higher
        // accepts. If both nodes dial each other, the pair holds TWO
        // TCP links, and the identity dedup ("keep one, close the rest
        // with this replica_id") runs independently on each node — each
        // side can keep the OPPOSITE link, so every frame lands on a
        // link the receiver already closed and the pair loses all
        // cross-traffic (no heartbeats → split-brain). One dialer =
        // one link = no dedup race.
        if (i as u8) <= s.self_id {
            continue;
        }
        if now.wrapping_sub(s.peer_addrs[i].last_attempt_ms) < RECONNECT_MS {
            continue;
        }
        s.peer_addrs[i].last_attempt_ms = now;

        if !wire_channels::writable(sys, out) {
            return;
        }

        // The peer is dialled by the authority it was configured with: a
        // name goes to the network provider as a name, for it to resolve.
        let peer = &s.peer_addrs[i];
        let text = &peer.authority[..peer.authority_len as usize];
        let Some((target, _)) = net_proto::Target::parse(text) else {
            continue;
        };
        let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
        let n = net_proto::write_connect_to(
            &mut payload,
            &net_proto::ConnectTo {
                sock_type: NSOCK_STREAM,
                flags: 0,
                port: peer.port,
                target,
                requester_tag: dev_requester_tag(sys),
            },
        );
        if n == 0 {
            continue;
        }
        net_write_frame(
            sys,
            out,
            NCMD_CONNECT_TO,
            payload.as_ptr(),
            n,
            s.buf.as_mut_ptr(),
            BUF_SIZE,
        );
        dev_log(&*s.syscalls, 3, b"[pr] connecting".as_ptr(), 15);
    }
}

/// Ask the transport to close a connection (best-effort) so its file is freed.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines per
/// `fluxor_abi`.
pub(super) unsafe fn close_conn(s: &mut ModuleState, sys: &SyscallTable, conn_id: u16) {
    let slot = find_conn(s, conn_id);
    let out = if slot < MAX_CONNS {
        out_for(s, slot)
    } else {
        s.net_out
    };
    if out < 0 {
        return;
    }
    if !wire_channels::writable(sys, out) {
        return;
    }
    let payload = net_proto::close(conn_id, false);
    net_write_frame(
        sys,
        out,
        NCMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        s.buf.as_mut_ptr(),
        BUF_SIZE,
    );
}

/// Write one `CMD_CLOSE` for `conn_id` on `chan`, whole, or nothing.
pub(super) unsafe fn write_close(
    sys: &SyscallTable,
    scratch: &mut [u8],
    chan: i32,
    conn_id: u16,
) -> bool {
    if !wire_channels::writable(sys, chan) {
        return false;
    }
    let payload = net_proto::close(conn_id, false);
    net_write_frame(
        sys,
        chan,
        NCMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    ) != 0
}

/// Answer the transport's close of `conn_id` (on the transport `chan`)
/// with `CMD_CLOSE`, at once or kept for a later step (`close_owed`).
pub(super) unsafe fn answer_close(
    s: &mut ModuleState,
    sys: &SyscallTable,
    chan: i32,
    conn_id: u16,
    now: u64,
) {
    let ModuleState { closes, buf, .. } = s;
    closes.close(conn_id, chan, now, &mut |ch, id| {
        write_close(sys, &mut buf[..], ch, id)
    });
}

/// Send the closes kept for want of room.
pub(super) unsafe fn flush_closes(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    if s.closes.is_empty() {
        return;
    }
    let ModuleState { closes, buf, .. } = s;
    closes.flush(now, &mut |ch, id| write_close(sys, &mut buf[..], ch, id));
}

/// Tear down peer links that are `connected` but have received no traffic for
/// `PEER_LIVENESS_MS` — a half-open / silently-dead connection the transport
/// never reported closed (no `NMSG_CLOSED`). Closing the conn slot(s) and
/// clearing `connected` lets `connect_peers` redial on the next pass, so a
/// node recovers from a transient link drop without an external restart.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines per
/// `fluxor_abi`.
pub(super) unsafe fn reconnect_stale_peers(s: &mut ModuleState, sys: &SyscallTable, now: u64) {
    for i in 0..MAX_NODES {
        if i == s.self_id as usize {
            continue;
        }
        if !s.peer_addrs[i].configured || !s.peer_addrs[i].connected {
            continue;
        }
        if now.wrapping_sub(s.peer_addrs[i].last_rx_ms) <= PEER_LIVENESS_MS {
            continue;
        }

        // Silent past the liveness window → dead link. Close every conn slot
        // bound to this peer (inbound and/or outbound) and free it so a fresh
        // dial + identity handshake re-establishes the binding cleanly.
        let slot = slot_of_replica(s, i as u8);
        if slot < MAX_CONNS && s.conns[slot].active {
            close_conn(s, sys, s.conns[slot].conn_id);
            clear_slot(s, slot);
        }
        s.peer_addrs[i].connected = false;
        // Redial promptly: clear the backoff so connect_peers dials this pass
        // rather than waiting out a stale RECONNECT_MS window from the last dial.
        s.peer_addrs[i].last_attempt_ms = now.wrapping_sub(RECONNECT_MS);
        {
            let age_s = (now.wrapping_sub(s.peer_addrs[i].last_rx_ms) / 1000) as u32;
            let mut m = *b"[pr] stale p=? age=????s";
            m[13] = b'0' + (i as u8 % 10);
            let mut x = age_s % 10000;
            for k in (0..4).rev() {
                m[19 + k] = b'0' + (x % 10) as u8;
                x /= 10;
            }
            dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
        }
    }
}

/// Find a free slot, scanning from the `next_alloc` cursor and
/// wrapping. The cursor moves past each hand-out, so the scan is O(1)
/// amortised: it only walks the slots the previous allocations left
/// behind. The caller registers the slot with `register_conn`.
pub(super) fn alloc_conn(s: &mut ModuleState) -> Option<usize> {
    let start = s.next_alloc as usize;
    for k in 0..MAX_CONNS {
        let i = (start + k) % MAX_CONNS;
        if !s.conns[i].active {
            s.next_alloc = ((i + 1) % MAX_CONNS) as u16;
            return Some(i);
        }
    }
    None
}

/// Make `slot` the live `Conn` for transport `conn_id` and index it.
/// The caller has already reaped any stale slot holding that id.
pub(super) fn register_conn(
    s: &mut ModuleState,
    slot: usize,
    conn_id: u16,
    generation: u16,
    outbound: bool,
) {
    s.conns[slot] = Conn {
        conn_id,
        generation,
        active: true,
        outbound,
        ..Conn::empty()
    };
    s.slot_by_conn[conn_id as usize] = (slot + 1) as u16;
    if slot + 1 > s.conn_high as usize {
        s.conn_high = (slot + 1) as u16;
    }
}

/// Empty `slot` and drop every index entry that names it: the conn-id
/// reverse index, the replica index and the owed-identity count.
/// `conn_high` shrinks when the top slot goes, so the sweeps stay
/// bounded by the live population.
pub(super) fn clear_slot(s: &mut ModuleState, slot: usize) {
    let c = s.conns[slot];
    if c.active && s.slot_by_conn[c.conn_id as usize] == (slot + 1) as u16 {
        s.slot_by_conn[c.conn_id as usize] = 0;
    }
    unbind_replica(s, slot);
    if c.active && c.identity_pending {
        s.identity_owed = s.identity_owed.saturating_sub(1);
    }
    if c.active && c.identity_forwarded && (s.revokes_len as usize) < REVOKES_MAX {
        s.revokes[s.revokes_len as usize] = slot as u16;
        s.revokes_len += 1;
    }
    s.conns[slot] = Conn::empty();
    while s.conn_high > 0 && !s.conns[s.conn_high as usize - 1].active {
        s.conn_high -= 1;
    }
}

/// Name `slot` as the link to `replica_id`. The identity dedup has
/// evicted any previous holder, so the index stays one slot per peer.
pub(super) fn bind_replica(s: &mut ModuleState, slot: usize, replica_id: u8) {
    s.conns[slot].replica_id = replica_id as i8;
    if (replica_id as usize) < MAX_NODES {
        s.slot_by_replica[replica_id as usize] = (slot + 1) as u16;
        // A fresh link: its peer's surface is unknown; the dialler
        // sends ours first, the acceptor answers.
        s.surface.bound(replica_id, s.conns[slot].outbound);
    }
}

/// Forget which replica `slot` links to, in the slot and in the index.
pub(super) fn unbind_replica(s: &mut ModuleState, slot: usize) {
    let rid = s.conns[slot].replica_id;
    if rid >= 0
        && (rid as usize) < MAX_NODES
        && s.slot_by_replica[rid as usize] == (slot + 1) as u16
    {
        s.slot_by_replica[rid as usize] = 0;
        s.surface.unbound(rid as u8);
    }
    s.conns[slot].replica_id = -1;
}

/// Slot whose `replica_id` is `replica_id`, or `MAX_CONNS`. No liveness
/// filter beyond the index itself; callers apply their own.
pub(super) fn slot_of_replica(s: &ModuleState, replica_id: u8) -> usize {
    if (replica_id as usize) >= MAX_NODES {
        return MAX_CONNS;
    }
    let v = s.slot_by_replica[replica_id as usize];
    if v == 0 {
        MAX_CONNS
    } else {
        (v - 1) as usize
    }
}

/// Whether an active, identified link to `replica_id` remains.
pub(super) fn still_linked(s: &ModuleState, replica_id: u8) -> bool {
    let slot = slot_of_replica(s, replica_id);
    slot < MAX_CONNS && s.conns[slot].active && s.conns[slot].identified
}

/// Reap any slot still holding `conn_id` before registering a NEW
/// transport conn under that id. Transport conn ids are recycled
/// (lowest free slot), and a slot can go stale without an
/// `NMSG_CLOSED` ever landing (event pressure during a proposal
/// burst, a peer killed mid-stream). A stale slot with a recycled id
/// is poison: the identity dedup "close the other conns to this
/// peer" then calls `close_conn` with the ghost's id — which the
/// transport resolves to the FRESH connection and kills it, every
/// redial, indefinitely (the identity refresh keeps the ghost from
/// ever aging past the staleness reaper). The transport never has
/// two live conns under one id, so a collision at registration
/// PROVES the old slot is dead: clear it slot-only — no
/// `close_conn`, the id now belongs to the new conn — and drop the
/// peer's `connected` claim if the ghost was its last identified
/// link, so `connect_peers` may redial for real.
pub(super) unsafe fn reap_conn_id(s: &mut ModuleState, sys: &SyscallTable, conn_id: u16) {
    let i = find_conn(s, conn_id);
    if i >= MAX_CONNS {
        return;
    }
    let rid = s.conns[i].replica_id;
    clear_slot(s, i);
    // A reaped CLIENT slot must be announced exactly as a normal
    // close is: the gateway keys correlation state, codec
    // reassembly and session membership by the SLOT INDEX we
    // stamp on MSG_CLIENT_FRAME, and `alloc_conn` hands a freed
    // index back to a later conn. Skipping the notice would let a
    // new client inherit the previous occupant's in-flight state
    // and receive its responses.
    if rid < 0 && s.cleartext >= 0 {
        wire_channels::channel_write_msg(
            sys,
            s.cleartext,
            wire::MSG_CONN_CLOSED,
            &(i as u16).to_le_bytes(),
        );
    }
    if rid >= 0 && (rid as usize) < MAX_NODES && !still_linked(s, rid as u8) {
        s.peer_addrs[rid as usize].connected = false;
    }
}

/// Slot holding transport `conn_id`, or `MAX_CONNS`: one read of the
/// reverse index, on every inbound event.
pub(super) fn find_conn(s: &ModuleState, conn_id: u16) -> usize {
    let v = s.slot_by_conn[conn_id as usize];
    if v == 0 {
        MAX_CONNS
    } else {
        (v - 1) as usize
    }
}

pub(super) fn find_conn_by_replica(s: &ModuleState, replica_id: u8) -> usize {
    let i = slot_of_replica(s, replica_id);
    if i >= MAX_CONNS {
        return MAX_CONNS;
    }
    // `identity_pending` gates outbound routing: raft frames must
    // never overtake our identity frame on a fresh conn, or the
    // peer's classifier sees non-identity first bytes and the
    // handshake never completes.
    if s.conns[i].active && s.conns[i].identified && !s.conns[i].identity_pending {
        i
    } else {
        MAX_CONNS
    }
}
