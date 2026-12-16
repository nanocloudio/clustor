//! surface — client envelope adapter.
//!
//! Routes inbound Clustor wire envelopes from peer_router to the raft RPC
//! port, the [`codec`](super::codec) component (client traffic) or the admin
//! port, based on `msg_type`. Returns responses with per-message
//! `[conn_id:u16 LE]` routing tags, each toward the namespace its
//! conn_id belongs to: peer_router's on `responses`, a `client_requests`
//! producer's on `client_responses`. This component does NOT parse
//! HTTP — the operations module owns the HTTP diagnostic surface.

use super::abi::SyscallTable;
use super::{codec, ring_metrics, wire, wire_channels};

/// One pull off the `requests` port: nothing readable (or the
/// consume-gate closed), a frame routed internally (raft RPC / admin
/// — burns a loop slot), or a client frame handed to the dispatch
/// table for the codec.
pub enum Inbound {
    Empty,
    Handled,
    Client {
        msg_type: u8,
        len: usize,
    },
    /// peer_router reported a client connection closed
    /// (`MSG_CONN_CLOSED`, `[conn_id:u16 LE]` payload). The dispatch
    /// table purges that conn's correlation state in the codec —
    /// conn_ids are reused, so a stale entry would route a later
    /// client's response to the wrong connection.
    ConnClosed {
        conn_id: u16,
    },
    /// The record's payload exceeds the proposal cap. Truncating and
    /// forwarding a prefix would commit a corrupted entry while acking
    /// the full write, so the dispatch table sends a
    /// `CLIENT_REJECT_TOO_LARGE` instead (the consume-gate guarantees
    /// the response egress can carry it).
    Oversize {
        conn_id: u16,
    },
}

/// Largest record this surface writes on `responses` and
/// `client_responses`, envelope included: the module's `max_record` on
/// both ports.
pub const RESPONSE_RECORD_MAX: usize = 256;

#[repr(C)]
pub struct Surface {
    pub in_requests: i32,   // in: cleartext MSG_CLIENT_FRAME from peer_router
    pub in_admin_resp: i32, // in: AdminResponse from operations
    pub out_raft_rpc: i32,  // out: Raft RPC to consensus
    pub out_admin_req: i32, // out: admin requests to operations
    pub out_responses: i32, // out: responses back to peer_router
    /// out: responses to `client_requests` producers. Unwired, they
    /// share `responses` — a graph with one namespace only.
    pub out_client_responses: i32,
    /// The `client_requests` producers read no replies (param
    /// `client_replies` = 0): theirs are discarded and counted, so a
    /// graph of fire-and-forget producers needs no reader beside its
    /// wire clients.
    pub client_replies_unread: bool,

    requests_routed: u32,
    responses_sent: u32,
    /// One-slot retry stash: a fully-built response frame whose atomic
    /// `channel_write` refused AFTER the backing correlation entry was
    /// already retired (poll(OUT) only promises ">=1 byte free").
    /// Retained and flushed ahead of any new send so acks are never
    /// silently lost under saturation. Length 0 = empty.
    retry_len: u16,
    /// The port the retained frame is owed to.
    retry_port: i32,
    retry_frame: [u8; RESPONSE_RECORD_MAX],
    /// Responses dropped because the retry slot was still occupied
    /// when another send arrived (bounded stash, counted loss).
    responses_dropped: u32,
    /// Replies to `client_requests` producers that read none, discarded.
    client_replies_discarded: u32,
    /// Must hold peer_router's largest MSG_CLIENT_FRAME payload:
    /// the u16 LE conn_id + a full 4 KiB client record.
    /// `channel_read_msg` silently discards any payload larger than
    /// this buffer, so undersizing it drops big client records with
    /// no error at exactly the hop after peer_router accepted them.
    msg_buf: [u8; 4098],
}

pub unsafe fn init(su: &mut Surface) {
    su.in_requests = -1;
    su.in_admin_resp = -1;
    su.out_raft_rpc = -1;
    su.out_admin_req = -1;
    su.out_responses = -1;
    su.out_client_responses = -1;
    su.client_replies_unread = false;
    su.requests_routed = 0;
    su.responses_sent = 0;
    su.retry_len = 0;
    su.retry_port = -1;
    su.responses_dropped = 0;
    su.client_replies_discarded = 0;
}

pub fn work_count(su: &Surface) -> u32 {
    su.requests_routed.wrapping_add(su.responses_sent)
}

/// Pull ONE inbound request off the `requests` port and route it by
/// message type. Raft RPC and admin frames are routed here on the
/// surface's own ports ([`Inbound::Handled`]); client traffic is
/// copied into `out` as the `[conn_id:u16 LE][body]` record and returned
/// as [`Inbound::Client`] for the dispatch table to hand to the
/// codec. The dispatch table drives the ≤8/step loop, so every
/// consumed frame — routed, handed off, or malformed — counts
/// against the one bound.
///
/// peer_router wraps each cleartext record in a MSG_CLIENT_FRAME
/// envelope; channel_read_msg strips it, leaving the record payload
/// `[conn_id:u16 LE][msg_type][len: u16 LE][payload]` at msg_buf[0..]. The
/// framing keeps records for distinct conn_ids from coalescing on
/// the byte FIFO (see wire::MSG_CLIENT_FRAME).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn next_request(su: &mut Surface, sys: &SyscallTable, out: &mut [u8; 2048]) -> Inbound {
    if su.in_requests < 0 {
        return Inbound::Empty;
    }
    // Consume-gate: a frame is read only while the response
    // egress can still carry a terminal reply. Every consumed
    // client proposal must end in an admit or a reject — if
    // `responses` is full, a throttled reject would vanish
    // after the frame was already consumed. Leaving the frame
    // on the channel instead backpressures peer_router (and
    // ultimately the client) losslessly.
    if su.out_responses >= 0 {
        // A retained response frame counts against the gate too: until
        // it flushes, consuming another request could strand a second
        // terminal reply behind the one-slot stash.
        if !flush_retry(su, sys) {
            return Inbound::Empty;
        }
        if !wire_channels::writable(sys, su.out_responses) {
            return Inbound::Empty;
        }
    }
    if !wire_channels::readable(sys, su.in_requests) {
        return Inbound::Empty;
    }

    let (frame_type, plen) = wire_channels::channel_read_msg(sys, su.in_requests, &mut su.msg_buf);
    // peer_router's close notice is a `[conn_id:u16 LE]` payload, so
    // it must be matched BEFORE the `plen < 5` client-frame gate
    // below — that gate would discard it and per-conn correlation
    // state would never be purged.
    if frame_type == wire::MSG_CONN_CLOSED {
        if plen >= 2 {
            return Inbound::ConnClosed {
                conn_id: u16::from_le_bytes([su.msg_buf[0], su.msg_buf[1]]),
            };
        }
        return Inbound::Handled;
    }
    if plen < 5 {
        return Inbound::Handled; // need at least conn_id + 3-byte envelope header
    }
    let len = plen as usize;

    // Extract the u16 LE conn_id prefix
    let conn_id = u16::from_le_bytes([su.msg_buf[0], su.msg_buf[1]]);
    // Parse wire envelope from offset 2
    let msg_type = su.msg_buf[2];
    let payload_len = u16::from_le_bytes([su.msg_buf[3], su.msg_buf[4]]) as usize;
    let payload_start = 5usize; // 2 (conn_id) + 3 (envelope)
    let payload_end = (payload_start + payload_len).min(len);

    match msg_type {
        wire::MSG_APPEND_ENTRIES
        | wire::MSG_APPEND_ENTRIES_RESP
        | wire::MSG_REQUEST_VOTE
        | wire::MSG_REQUEST_VOTE_RESP
        | wire::MSG_PRE_VOTE
        | wire::MSG_PRE_VOTE_RESP
        | wire::MSG_HEARTBEAT
        | wire::MSG_HEARTBEAT_RESP => {
            if su.out_raft_rpc >= 0 && wire_channels::writable(sys, su.out_raft_rpc) {
                // consensus.rpc expects 5-byte partitioned
                // envelopes. Client-injected Raft RPCs are
                // admin-side and don't carry a partition tag,
                // so we stamp partition_id=0; in multi-
                // partition deployments those frames will be
                // dropped by every raft instance with id != 0.
                let payload = &su.msg_buf[payload_start..payload_end];
                wire_channels::channel_write_partitioned(
                    sys,
                    su.out_raft_rpc,
                    0,
                    msg_type,
                    payload,
                );
                su.requests_routed += 1;
            }
            Inbound::Handled
        }
        wire::MSG_ADMIN_COMMAND => {
            if su.out_admin_req >= 0 && wire_channels::writable(sys, su.out_admin_req) {
                // Prepend per-message conn_id so the admin consumer can
                // correlate responses back to this connection.
                let mut framed = [0u8; 2048];
                if payload_end - payload_start > framed.len() - 2 {
                    su.requests_routed += 1;
                    return Inbound::Oversize { conn_id };
                }
                framed[..2].copy_from_slice(&conn_id.to_le_bytes());
                let pl = payload_end - payload_start;
                framed[2..2 + pl].copy_from_slice(&su.msg_buf[payload_start..payload_start + pl]);
                wire_channels::channel_write_msg(
                    sys,
                    su.out_admin_req,
                    msg_type,
                    &framed[..2 + pl],
                );
                su.requests_routed += 1;
            }
            Inbound::Handled
        }
        _ => {
            // Client traffic — MSG_CLIENT_PROPOSAL and
            // MSG_CLIENT_READ_REQUEST route to the codec;
            // unknown types are treated as proposals (the body
            // is opaque to the substrate).
            //
            // Substrate-entry forgery guard: bodies carrying a substrate
            // magic (admin, config-change, timing) are internal entries
            // proposed by their owning modules only; a client must not be
            // able to inject a TimeAdvance or config change through the
            // opaque-proposal path.
            let body = &su.msg_buf[payload_start..payload_end];
            if wire::has_admin_magic(body)
                || wire::has_config_change_magic(body)
                || wire::has_timing_magic(body)
            {
                su.requests_routed += 1;
                return Inbound::Handled; // dropped; requester times out
            }
            let routed_type = match msg_type {
                wire::MSG_CLIENT_PROPOSAL | wire::MSG_CLIENT_READ_REQUEST => msg_type,
                _ => wire::MSG_CLIENT_PROPOSAL,
            };
            if payload_end - payload_start > out.len() - 2 {
                su.requests_routed += 1;
                return Inbound::Oversize { conn_id };
            }
            out[..2].copy_from_slice(&conn_id.to_le_bytes());
            let pl = payload_end - payload_start;
            out[2..2 + pl].copy_from_slice(&su.msg_buf[payload_start..payload_start + pl]);
            su.requests_routed += 1;
            Inbound::Client {
                msg_type: routed_type,
                len: 2 + pl,
            }
        }
    }
}

/// The surface's own post-routing work, after the dispatch table's
/// request loop: forward admin responses → peer_router (client
/// responses return through [`send_response`] calls routed by the
/// dispatch table), then drain the diagnostic inputs. Per-step
/// bound: ≤4 admin responses, ≤4 frames from each diagnostic input.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn finish_step(su: &mut Surface, sys: &SyscallTable) {
    let _ = flush_retry(su, sys);
    forward_admin_responses(su, sys);
}

/// Whether every reply can reach the namespace that asked. Wire clients
/// (`requests`) and a `client_requests` producer number their
/// connections independently, so with both wired the producer's replies
/// need their own port, or none at all when the producers read no
/// replies: on a shared `responses` a reply would reach the other
/// namespace's connection of the same number.
pub fn replies_separable(su: &Surface, client_requests: i32) -> bool {
    su.in_requests < 0
        || client_requests < 0
        || su.out_client_responses >= 0
        || su.client_replies_unread
}

/// Readings in [`samples`].
pub const METRICS: usize = 2;

/// This component's counted losses (a count nobody can read is not
/// counted loss), in the order the manifest lists them. The metrics
/// channel and the telemetry ring both publish this.
#[must_use]
pub fn samples(s: &Surface) -> [ring_metrics::Sample; METRICS] {
    [
        // Responses dropped because the retry slot still held one.
        ring_metrics::counter("surface_responses_dropped", i64::from(responses_dropped(s))),
        // Replies to `client_requests` producers that read none, discarded.
        ring_metrics::counter(
            "surface_client_replies_discarded",
            i64::from(client_replies_discarded(s)),
        ),
    ]
}

/// Responses dropped because the retry slot was still occupied.
pub fn responses_dropped(su: &Surface) -> u32 {
    su.responses_dropped
}

/// Replies discarded because their producers read none.
pub fn client_replies_discarded(su: &Surface) -> u32 {
    su.client_replies_discarded
}

/// The port a response to a connection of `origin` leaves on.
fn egress(su: &Surface, origin: codec::Origin) -> i32 {
    match origin {
        codec::Origin::Client if su.out_client_responses >= 0 => su.out_client_responses,
        _ => su.out_responses,
    }
}

/// Send one codec-resolved [`codec::Outbound`] toward its namespace.
/// Returns whether the frame was written, so the dispatch table can
/// report the outcome back to the codec's counters.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn send_outbound(su: &mut Surface, sys: &SyscallTable, out: &codec::Outbound) -> bool {
    if out.len == 0 {
        return false;
    }
    if su.client_replies_unread && matches!(out.origin, codec::Origin::Client) {
        su.client_replies_discarded = su.client_replies_discarded.wrapping_add(1);
        return false;
    }
    let port = egress(su, out.origin);
    send_response(su, sys, port, out.msg_type, &out.buf[..out.len as usize])
}

/// Emit one response to peer_router. `payload` carries the
/// `[conn_id:u16 LE]` prefix set by the producer. `responses` is a
/// NetProto edge, so the write is one envelope whose payload is the
/// routing tag followed by the client's wire frame:
/// `[msg_type:u8][len:u16 LE] [conn_id:u16 LE] [msg_type:u8][len:u16 LE][payload-without-conn-id]`.
/// peer_router strips the envelope and the tag and sends the rest.
/// Returns whether the frame was written OR
/// retained in the retry stash (either way the response will reach the
/// wire); false means it was not accepted and, if a prior frame still
/// occupies the stash, was dropped and counted.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn send_response(
    su: &mut Surface,
    sys: &SyscallTable,
    port: i32,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    if port < 0 || payload.len() < 2 {
        return false;
    }
    // A previously retained frame goes first (ordering). If it still
    // can't flush, this response has nowhere to wait — one bounded
    // slot, never an unbounded queue — so it is dropped AND counted.
    if !flush_retry(su, sys) {
        su.responses_dropped += 1;
        return false;
    }
    let inner_len = payload.len() - 2;
    let body_len = 2 + wire::ENVELOPE_HDR + inner_len;
    let total = wire::ENVELOPE_HDR + body_len;
    let mut frame = [0u8; RESPONSE_RECORD_MAX];
    if total > RESPONSE_RECORD_MAX {
        return false;
    }
    let h = wire::ENVELOPE_HDR;
    frame[0] = msg_type;
    frame[1..3].copy_from_slice(&(body_len as u16).to_le_bytes());
    frame[h..h + 2].copy_from_slice(&payload[..2]);
    frame[h + 2] = msg_type;
    frame[h + 3..h + 5].copy_from_slice(&(inner_len as u16).to_le_bytes());
    if inner_len > 0 {
        frame[h + 5..h + 5 + inner_len].copy_from_slice(&payload[2..2 + inner_len]);
    }
    let wrote = if wire_channels::writable(sys, port) {
        wire_channels::write_record(sys, port, &frame[..total])
    } else {
        0
    };
    if wrote == total as i32 {
        su.responses_sent += 1;
        return true;
    }
    // The atomic write landed NOTHING and the correlation entry
    // backing this response is already retired — the ack cannot be
    // rebuilt, so retain the built frame for retry next step. Reporting
    // success on an unchecked write here hangs the client forever.
    su.retry_frame[..total].copy_from_slice(&frame[..total]);
    su.retry_len = total as u16;
    su.retry_port = port;
    true
}

/// Flush the one-slot retry stash. Returns true when it is empty
/// afterwards (nothing retained, or the resend just succeeded).
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn flush_retry(su: &mut Surface, sys: &SyscallTable) -> bool {
    let total = su.retry_len as usize;
    if total == 0 {
        return true;
    }
    let port = su.retry_port;
    if port < 0 {
        su.retry_len = 0;
        return true;
    }
    if !wire_channels::writable(sys, port) {
        return false;
    }
    let wrote = wire_channels::write_record(sys, port, &su.retry_frame[..total]);
    if wrote == total as i32 {
        su.retry_len = 0;
        su.responses_sent += 1;
        true
    } else {
        false
    }
}

/// True when the response egress can take a new frame right now: the
/// retry stash is clear AND every wired response port reports
/// writable. The dispatch
/// table gates the applied-response drain on this, because pulling an
/// applied response retires its correlation entry — it must only be
/// consumed when its ack can actually leave.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Surface` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn ready_to_send(su: &mut Surface, sys: &SyscallTable) -> bool {
    if !flush_retry(su, sys) {
        return false;
    }
    // The response's namespace is known only once it is pulled, so
    // every wired egress must have room. An unwired port gates nothing.
    (su.out_responses < 0 || wire_channels::writable(sys, su.out_responses))
        && (su.out_client_responses < 0 || wire_channels::writable(sys, su.out_client_responses))
}

/// Forward admin responses from the `admin_responses` port. Each
/// payload starts with `[conn_id:u16 LE]` (set by the admin producer).
unsafe fn forward_admin_responses(su: &mut Surface, sys: &SyscallTable) {
    if su.in_admin_resp < 0 || su.out_responses < 0 {
        return;
    }
    for _ in 0..4 {
        if !wire_channels::readable(sys, su.in_admin_resp) {
            break;
        }

        if !wire_channels::writable(sys, su.out_responses) {
            break;
        }

        let (msg_type, plen) =
            wire_channels::channel_read_msg(sys, su.in_admin_resp, &mut su.msg_buf);
        if plen == 0 {
            break;
        }
        // Payload must carry at least the u16 conn_id. Anything
        // shorter is a wiring mistake — drop it rather than misroute.
        if (plen as usize) < 2 {
            continue;
        }
        let pl = plen as usize;
        let mut local = [0u8; 256];
        if pl > 256 {
            continue;
        }
        local[..pl].copy_from_slice(&su.msg_buf[..pl]);
        send_response(su, sys, su.out_responses, msg_type, &local[..pl]);
    }
}
