//! Frames out: records routed to their replica, responses to their client, and
//! the ones a full transport made wait.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn route_outbound_chan(s: &mut ModuleState, sys: &SyscallTable, chan: i32) {
    if chan < 0 || s.net_out < 0 {
        return;
    }
    // A retained frame goes first: it is older than anything still on
    // the channel, and its remaining copies are owed before any newer
    // frame's.
    if !flush_out_stash(s, sys) {
        return;
    }

    // Per-step route budget. Eight frames per step was sized for one
    // Raft group per engine; K groups share this channel, and a burst
    // that lands in one step — every hosted group's heartbeat, or a
    // vote round — must leave in the same step or the channel behind it
    // fills and the writer starts refusing. `net_out` writability is
    // the real bound; this only caps the work one step can do.
    for _ in 0..ROUTE_FRAMES_PER_STEP {
        if !wire_channels::readable(sys, chan) {
            break;
        }

        // The frame's connection is unknown until it is read, so both
        // transports must have room.
        if !wire_channels::writable(sys, s.net_out)
            || (s.dial_out >= 0 && !wire_channels::writable(sys, s.dial_out))
        {
            break;
        }

        let (target, partition_id, msg_type, plen) =
            wire_channels::channel_read_routed_partitioned(sys, chan, &mut s.buf);
        if plen == 0 && msg_type == 0 {
            break;
        }

        // Copy to stack to release borrow on s.buf. Sized for the
        // largest legal peer frame: an AppendEntries carrying a full
        // proposal batch (2 KiB) plus headers. A frame OVER the budget
        // is dropped whole and counted — truncating it would poison
        // the peer's framed stream.
        let pl = plen as usize;
        if pl > ROUTE_FRAME_MAX {
            s.frames_dropped = s.frames_dropped.wrapping_add(1);
            dev_log(sys, 2, b"[pr] oversize route".as_ptr(), 19);
            continue;
        }
        let mut local = [0u8; ROUTE_FRAME_MAX];
        local[..pl].copy_from_slice(&s.buf[..pl]);

        if let Err(next) =
            deliver_peer_frame(s, sys, target, 0, partition_id, msg_type, &local[..pl])
        {
            // `net_out` refused a copy. The frame is already off the
            // channel, so retain it with the replica to resume from and
            // stop routing until it goes: dropping it would lose a
            // heartbeat or a vote for exactly one peer, and a snapshot
            // chunk is never re-sent at all.
            s.out_stash[..pl].copy_from_slice(&local[..pl]);
            s.out_stash_len = pl as u16;
            s.out_stash_next = next as u16;
            s.out_stash_target = target;
            s.out_stash_msg_type = msg_type;
            s.out_stash_partition = partition_id;
            s.tx_refused = s.tx_refused.wrapping_add(1);
            if !s.tx_stalled {
                s.tx_stalled = true;
                dev_log(sys, 2, b"[pr] tx stall".as_ptr(), 13);
            }
            break;
        }
    }
}

/// Hand one routed frame to every conn it addresses, resuming a
/// broadcast at replica id `from`. `Err(rid)` names the first peer
/// whose copy `net_out` refused, so the caller can retain the frame and
/// resume there; copies before it went out and are not re-sent.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn deliver_peer_frame(
    s: &mut ModuleState,
    sys: &SyscallTable,
    target: u8,
    from: usize,
    partition_id: u16,
    msg_type: u8,
    data: &[u8],
) -> Result<(), usize> {
    if target == wire::TARGET_BROADCAST {
        for rid in from..MAX_NODES {
            let slot = slot_of_replica(s, rid as u8);
            if slot >= MAX_CONNS || !s.conns[slot].active || !s.conns[slot].identified {
                continue;
            }
            if !s.surface.admits(rid as u8) {
                s.surface.held_out = s.surface.held_out.wrapping_add(1);
                continue;
            }
            if !send_to_conn(s, sys, slot, partition_id, msg_type, data) {
                return Err(rid);
            }
        }
        return Ok(());
    }
    let slot = find_conn_by_replica(s, target);
    if slot < MAX_CONNS && !s.surface.admits(target) {
        // A link whose peer's surface is unverified or differs carries
        // no raft record. Not retained: the frame could wait for ever.
        s.surface.held_out = s.surface.held_out.wrapping_add(1);
        Ok(())
    } else if slot < MAX_CONNS {
        if send_to_conn(s, sys, slot, partition_id, msg_type, data) {
            Ok(())
        } else {
            Err(slot)
        }
    } else {
        // There is no live link to carry it. Raft re-covers its own
        // RPCs on the next heartbeat, but a snapshot chunk is
        // offset-ordered and never re-sent, so a silent loss here
        // strands an install. Count and say so once per occurrence
        // rather than dropping invisibly.
        s.frames_dropped = s.frames_dropped.wrapping_add(1);
        dev_log(sys, 2, b"[pr] no route to peer".as_ptr(), 21);
        Ok(())
    }
}

/// Retry the retained outbound peer frame. Returns true when nothing
/// is retained afterwards.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn flush_out_stash(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let len = s.out_stash_len as usize;
    if len == 0 {
        return true;
    }
    let mut local = [0u8; ROUTE_FRAME_MAX];
    local[..len].copy_from_slice(&s.out_stash[..len]);
    let (target, from, pid, mt) = (
        s.out_stash_target,
        s.out_stash_next as usize,
        s.out_stash_partition,
        s.out_stash_msg_type,
    );
    match deliver_peer_frame(s, sys, target, from, pid, mt, &local[..len]) {
        Ok(()) => {
            s.out_stash_len = 0;
            s.tx_stalled = false;
            true
        }
        Err(next) => {
            s.out_stash_next = next as u16;
            s.tx_refused = s.tx_refused.wrapping_add(1);
            false
        }
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Send data to a peer connection with the 5-byte partitioned wire
/// envelope: `[partition_id:u16 LE][msg_type:u8][len:u16 LE][data]`.
/// Wrapped in a CMD_SEND frame as:
/// CMD_SEND [conn_id:u16 LE] [partition_id:u16] [msg_type:u8] [len:u16 LE] [data]
/// Returns whether the frame was accepted by `net_out`. An oversize
/// frame is dropped, counted, and reported as accepted — it can never
/// go out, so retaining it would stall the link for ever.
pub(super) unsafe fn send_to_conn(
    s: &mut ModuleState,
    sys: &SyscallTable,
    slot: usize,
    partition_id: u16,
    msg_type: u8,
    data: &[u8],
) -> bool {
    let out = out_for(s, slot);
    if out < 0 {
        return true;
    }

    // CMD_SEND payload: [conn_id:u16 LE] [envelope: 5 bytes + data:N]
    // Staged at SEND_STAGE_MAX so the full route budget fits: callers
    // carry up to ROUTE_FRAME_MAX of batched-AE / snapshot-chunk data
    // and the route loop has already consumed the frame. The guard
    // below is residual only — count it, never lose it in silence.
    let envelope_len = wire::PARTITIONED_HDR + data.len();
    let payload_len = 2 + envelope_len;
    let mut payload = [0u8; SEND_STAGE_MAX];
    if payload_len > SEND_STAGE_MAX {
        s.frames_dropped = s.frames_dropped.wrapping_add(1);
        dev_log(sys, 2, b"[pr] oversize send".as_ptr(), 18);
        return true;
    }

    payload[..2].copy_from_slice(&s.conns[slot].conn_id.to_le_bytes());
    let pid = partition_id.to_le_bytes();
    payload[2] = pid[0];
    payload[3] = pid[1];
    payload[4] = msg_type;
    let lb = (data.len() as u16).to_le_bytes();
    payload[5] = lb[0];
    payload[6] = lb[1];
    if !data.is_empty() {
        payload[7..7 + data.len()].copy_from_slice(data);
    }
    let n = net_write_frame(
        sys,
        out,
        NCMD_SEND,
        payload.as_ptr(),
        payload_len,
        s.buf.as_mut_ptr(),
        BUF_SIZE,
    );
    if n == 0 {
        return false;
    }
    s.bytes_out = s.bytes_out.wrapping_add(data.len() as u64); // egress
    let rid = s.conns[slot].replica_id;
    if rid >= 0 && (rid as usize) < MAX_NODES {
        s.tx_by_replica[rid as usize] = s.tx_by_replica[rid as usize].wrapping_add(1);
    }
    true
}

/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` (or shared
/// `&ModuleState` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
/// Read slot-tagged responses from the gateway and send back to
/// the originating TCP connection.
/// Format: [slot: u16 LE] [msg_type: u8] [len: u16 LE] [payload]
/// The tag is the `wire::ConnId`: the connection-table SLOT INDEX this
/// router stamped on the inbound MSG_CLIENT_FRAME. It is used only to
/// look the slot up; the outgoing NCMD_SEND carries the slot's
/// transport u16 LE conn id.
pub(super) unsafe fn route_client_responses(s: &mut ModuleState, sys: &SyscallTable) {
    if s.client_resp < 0 || s.net_out < 0 {
        return;
    }

    // An ack retained from a previous step goes first; while it can't
    // be flushed nothing new is consumed, so a response read off the
    // gateway channel is never dropped.
    if !flush_resp_stash(s, sys) {
        return;
    }

    // 32/tick: durability acks resolve in bursts (one group fsync
    // covers many publishes), so a tighter quota — not the pipeline —
    // becomes the cap on client response throughput.
    for _ in 0..32 {
        // Egress gate BEFORE consume: net_out must look writable before
        // an ack is taken off the channel. poll(OUT) only promises
        // ">=1 byte free", so the atomic net_write_frame can still
        // refuse — the retained stash below catches that residue.
        if !wire_channels::writable(sys, s.net_out) {
            break;
        }

        if !wire_channels::readable(sys, s.client_resp) {
            break;
        }

        // Envelope-framed read so back-to-back writes from the
        // codecs / response_mux don't coalesce on the byte FIFO.
        // Almost every frame routes the same way (NCMD_SEND of
        // `[conn_id][data]` to the connected client); the one that does
        // not is the close command below.
        let (msg_type, plen) = wire_channels::channel_read_msg(sys, s.client_resp, &mut s.buf);
        let len = plen as usize;
        // A close request is `[conn_id:u16 LE]` alone — two bytes, so
        // it is checked BEFORE the 3-byte minimum every data frame has.
        if msg_type == wire::MSG_CONN_CLOSE_REQUEST && len >= 2 {
            let slot = u16::from_le_bytes([s.buf[0], s.buf[1]]) as usize;
            // Clients are closed this way; a replica's link is not.
            if slot < MAX_CONNS && s.conns[slot].active && s.conns[slot].replica_id < 0 {
                let cid = s.conns[slot].conn_id;
                // Same teardown a peer-initiated close takes, so the
                // downstream MSG_CONN_CLOSED notice still fires and no
                // per-connection state is left behind.
                close_conn(s, sys, cid);
            }
            continue;
        }
        // `[conn_id][consumer_cursor:u64][in_bytes:u64]`: the client's
        // deliveries through `in_bytes` are consumed. Relayed in order
        // with its responses through the same stash, so the transport
        // never counts a delivery consumed ahead of the response written
        // for it.
        if msg_type == wire::MSG_CLIENT_DELIVERED {
            let n = stream_cursor::DELIVERED_LEN;
            if len != n {
                continue;
            }
            let slot = u16::from_le_bytes([s.buf[0], s.buf[1]]) as usize;
            if s.forward_peer == 0
                || slot >= MAX_CONNS
                || !s.conns[slot].active
                || s.conns[slot].outbound
                || s.conns[slot].replica_id >= 0
            {
                continue;
            }
            let conn_id = s.conns[slot].conn_id;
            s.resp_stash[..2].copy_from_slice(&conn_id.to_le_bytes());
            s.resp_stash[2..n].copy_from_slice(&s.buf[2..n]);
            s.resp_stash_len = n as u16;
            s.resp_stash_cmd = NCMD_DELIVERED;
            if !flush_resp_stash(s, sys) {
                break;
            }
            continue;
        }
        if len < 3 {
            continue;
        }

        // The gateway's u16 LE tag is the slot index we stamped on
        // ingress; resolve it to the live connection's transport conn
        // id. A stale/out-of-range tag (conn closed since the request)
        // drops the response — there is nowhere valid to send it.
        let slot = u16::from_le_bytes([s.buf[0], s.buf[1]]) as usize;
        if slot >= MAX_CONNS || !s.conns[slot].active {
            continue;
        }
        // A replica's link carries partitioned peer records only: a
        // client response written onto it is read by the peer as a
        // record header, desyncing the stream. Such a tag is no wire
        // client's (another namespace's conn_id, or a stale one).
        if s.conns[slot].replica_id >= 0 {
            s.frames_dropped = s.frames_dropped.wrapping_add(1);
            dev_log(sys, 2, b"[pr] client resp to a peer link".as_ptr(), 31);
            continue;
        }
        let conn_id = s.conns[slot].conn_id;

        // CMD_SEND payload: [conn_id:u16 LE] [data]
        //
        // Staged in the persistent resp_stash — sized to BUF_SIZE, the
        // largest response a channel can carry: any smaller cap
        // silently drops the big client responses (a Kafka Fetch, an
        // MQTT delivery) while small acks still pass. State-owned
        // rather than a stack array so the hot path never re-zeroes
        // 8 KiB per iteration (256 KiB at this loop's 32-frame bound).
        let data_len = len - 2; // strip the u16 LE slot tag
        let payload_len = 2 + data_len; // 2 (conn_id u16 LE) + data
        if NET_FRAME_HDR + payload_len > BUF_SIZE {
            // Cannot ever transit net_write_frame's scratch — a
            // producer bug, counted rather than wedging the stash.
            s.frames_dropped = s.frames_dropped.wrapping_add(1);
            continue;
        }
        s.resp_stash[..2].copy_from_slice(&conn_id.to_le_bytes());
        s.resp_stash[2..payload_len].copy_from_slice(&s.buf[2..len]);
        s.resp_stash_len = payload_len as u16;
        s.resp_stash_cmd = NCMD_SEND;
        if !flush_resp_stash(s, sys) {
            // net_out refused the atomic write after all; the ack is
            // retained for next step instead of vanishing.
            break;
        }
    }
}

/// Try to send the retained client-response command payload. Returns
/// true when the stash is empty afterwards (nothing retained, or the
/// send just succeeded).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a
/// `&SyscallTable` whose function pointers reach live kernel routines
/// per `fluxor_abi`.
pub(super) unsafe fn flush_resp_stash(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let len = s.resp_stash_len as usize;
    if len == 0 {
        return true;
    }
    let n = net_write_frame(
        sys,
        s.net_out,
        s.resp_stash_cmd,
        s.resp_stash.as_ptr(),
        len,
        s.buf.as_mut_ptr(),
        BUF_SIZE,
    );
    if n > 0 {
        s.resp_stash_len = 0;
        true
    } else {
        false
    }
}

/// Write one client frame to `cleartext`, retaining it when the
/// consumer refuses. `false` means the frame is held: the caller must
/// stop draining inbound events so nothing overtakes it. Only one
/// frame is ever held, because the drain stops on the first refusal.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn deliver_client_frame(
    s: &mut ModuleState,
    sys: &SyscallTable,
    msg_type: u8,
    frame: &[u8],
    now: u64,
) -> bool {
    if s.cleartext < 0 || frame.len() > s.client_stash.len() || frame.len() < 2 {
        return true;
    }
    // A client's frames reach the admission stage after its identity,
    // or it would judge them by no identity — or by the slot's last one.
    let slot = u16::from_le_bytes([frame[0], frame[1]]) as usize;
    let waits = msg_type == wire::MSG_CLIENT_FRAME && slot < MAX_CONNS && identity_due(s, slot);
    if !waits && wire_channels::channel_write_msg(sys, s.cleartext, msg_type, frame) > 0 {
        return true;
    }
    if !waits {
        s.client_refused = s.client_refused.wrapping_add(1);
    }
    s.client_stash[..frame.len()].copy_from_slice(frame);
    s.client_stash_len = frame.len() as u16;
    s.client_stash_type = msg_type;
    s.client_stash_slot = slot as u16;
    s.client_stash_conn = if slot < MAX_CONNS {
        s.conns[slot].conn_id
    } else {
        0
    };
    s.client_stash_at = now;
    false
}
