//! `frame-decode`: print each envelope of a captured byte
//! stream — its message type by name, its partition or target where the
//! envelope carries one, its length, and its payload in hex.
//!
//! The names are `wire.rs`'s own constants (`MSG_*`), listed below by
//! reference, so a value can never disagree with the wire; a host test
//! (`tests/cli_store.rs`) checks that every `MSG_*` in `wire.rs` is listed.
//! Message ids are unique across clustor's registry bands
//! (`registry.rs`), so one byte names one message.

use super::wire;
use super::{append, append_u64, State, EXIT_CLEAN, EXIT_TAINTED};

/// The envelopes clustor's channels carry (`wire.rs` §"Wire envelope"). Any
/// other value is the widest, routed and partitioned.
pub const ENV_STANDARD: u8 = 0;
pub const ENV_PARTITIONED: u8 = 1;
pub const ENV_ROUTED: u8 = 2;

/// Every message type, by `wire.rs` constant, in `MSG_NAMES`' order.
pub const MSG_IDS: [u8; 114] = [
    wire::MSG_APPEND_ENTRIES,
    wire::MSG_APPEND_ENTRIES_RESP,
    wire::MSG_REQUEST_VOTE,
    wire::MSG_REQUEST_VOTE_RESP,
    wire::MSG_PROPOSAL_FORWARD,
    wire::MSG_PROPOSAL_FORWARD_TAGGED,
    wire::MSG_PROPOSAL_ASSIGNED_REMOTE,
    wire::MSG_PRE_VOTE,
    wire::MSG_PRE_VOTE_RESP,
    wire::MSG_HEARTBEAT,
    wire::MSG_HEARTBEAT_RESP,
    wire::MSG_LEADER_HINT,
    wire::MSG_TIMEOUT_NOW,
    wire::MSG_READ_INDEX_PROBE,
    wire::MSG_READ_INDEX_PROBE_RESP,
    wire::MSG_READ_INDEX_REQ,
    wire::MSG_READ_INDEX_RESP,
    wire::MSG_ADMIN_FORWARD,
    wire::MSG_ADMIN_FORWARD_RESP,
    wire::MSG_READ_PROBE_REQ,
    wire::MSG_READ_PROBE_REPLY,
    wire::MSG_CLIENT_PROPOSAL,
    wire::MSG_CLIENT_RESPONSE,
    wire::MSG_ADMIN_COMMAND,
    wire::MSG_ADMIN_RESPONSE,
    wire::MSG_CLIENT_REJECT,
    wire::MSG_CLIENT_READ_REQUEST,
    wire::MSG_CLIENT_REJECT_INTERNAL,
    wire::MSG_CLIENT_READ_RESPONSE,
    wire::MSG_ADMIN_APPLIED,
    wire::MSG_MIGRATION_COMMAND,
    wire::MSG_ADMIN_COMMITTED,
    wire::MSG_CONFIG_COMMITTED,
    wire::MSG_CLIENT_PROPOSAL_KEYED,
    wire::MSG_QUORUM_CONFIG,
    wire::MSG_MEMBERSHIP_STATE,
    wire::MSG_PROPOSAL_ASSIGNED,
    wire::MSG_WAL_ENTRY,
    wire::MSG_FSYNC_ACK,
    wire::MSG_DURABILITY_PROOF,
    wire::MSG_WAL_ENTRY_REQUEST,
    wire::MSG_WAL_ENTRY_REPLY,
    wire::MSG_APPLY_PIPELINE_RESET,
    wire::MSG_WAL_COMPACT_BEFORE,
    wire::MSG_WAL_REPLAY_COMPLETE,
    wire::MSG_WAL_TRUNCATE_AFTER,
    wire::MSG_WAL_TRUNCATE_ACK,
    wire::MSG_WAL_REJECT,
    wire::MSG_WAL_NO_SPACE,
    wire::MSG_COMMITTED_ENTRY,
    wire::MSG_CP_PROOF,
    wire::MSG_CACHE_STATE,
    wire::MSG_FALLBACK_SIGNAL,
    wire::MSG_READ_PERMIT,
    wire::MSG_THROTTLE_CREDITS,
    wire::MSG_THROTTLE_ENVELOPE,
    wire::MSG_LAG_SIGNAL,
    wire::MSG_THROTTLE_REFILL,
    wire::MSG_SNAPSHOT_CHUNK,
    wire::MSG_SNAPSHOT_MANIFEST,
    wire::MSG_SNAPSHOT_TRIGGER,
    wire::MSG_INSTALL_SNAPSHOT,
    wire::MSG_INSTALL_SNAPSHOT_RESP,
    wire::MSG_SNAPSHOT_INSTALLED,
    wire::MSG_SNAPSHOT_INSTALL_REQUEST,
    wire::MSG_INSTALL_SNAPSHOT_TO,
    wire::MSG_PEER_IDENTITY,
    wire::MSG_PEER_SURFACE,
    wire::MSG_APP_SNAPSHOT_CHUNK,
    wire::MSG_APP_SNAPSHOT_REQUEST,
    wire::MSG_APP_SNAPSHOT_RESET,
    wire::MSG_APP_SNAPSHOT_DURABLE,
    wire::MSG_APP_SNAPSHOT_INSTALLED,
    wire::MSG_APP_SNAPSHOT_EXPORT_REQUEST,
    wire::MSG_APP_SNAPSHOT_EXPORT_CHUNK,
    wire::MSG_DEK_EPOCH,
    wire::MSG_CERT_REFRESH,
    wire::MSG_READYZ,
    wire::MSG_WHY,
    wire::MSG_PARTITION_STATE,
    wire::MSG_TIMING_STATE,
    wire::MSG_ADMIN_AUDIT,
    wire::MSG_CLIENT_FRAME,
    wire::MSG_CONN_CLOSED,
    wire::MSG_CLIENT_PEER,
    wire::MSG_CLIENT_HORIZON,
    wire::MSG_CLIENT_DELIVERED,
    wire::MSG_CLIENT_RESUMED,
    wire::MSG_CONN_CLOSE_REQUEST,
    wire::MSG_SR_REQUEST,
    wire::MSG_SR_REPLY,
    wire::MSG_TR_REQUEST,
    wire::MSG_TR_REPLY,
    wire::MSG_VB_REQUEST,
    wire::MSG_VB_REPLY,
    wire::MSG_FO_REQUEST,
    wire::MSG_FO_REPLY,
    wire::MSG_RG_REQUEST,
    wire::MSG_RG_REPLY,
    wire::MSG_OP_REQUEST,
    wire::MSG_OP_REPLY,
    wire::MSG_AT_REQUEST,
    wire::MSG_AT_REPLY,
    wire::MSG_RS_REQUEST,
    wire::MSG_RS_REPLY,
    wire::MSG_DIR_OUT_OF_SCOPE,
    wire::MSG_DIR_NOT_LEADER,
    wire::MSG_PLACEMENT_UPDATE,
    wire::MSG_SHARD_MAP_UPDATE,
    wire::MSG_SLOT_ACTIVATE,
    wire::MSG_MIGRATION_RECORD,
    wire::MSG_PLACEMENT_EPOCH_EVENT,
    wire::MSG_COMPACTION_FLOOR,
    wire::MSG_PROPOSAL_REFUSED,
];
fluxor_rt::name_table!(pub MSG_NAMES = [
    b"APPEND_ENTRIES",
    b"APPEND_ENTRIES_RESP",
    b"REQUEST_VOTE",
    b"REQUEST_VOTE_RESP",
    b"PROPOSAL_FORWARD",
    b"PROPOSAL_FORWARD_TAGGED",
    b"PROPOSAL_ASSIGNED_REMOTE",
    b"PRE_VOTE",
    b"PRE_VOTE_RESP",
    b"HEARTBEAT",
    b"HEARTBEAT_RESP",
    b"LEADER_HINT",
    b"TIMEOUT_NOW",
    b"READ_INDEX_PROBE",
    b"READ_INDEX_PROBE_RESP",
    b"READ_INDEX_REQ",
    b"READ_INDEX_RESP",
    b"ADMIN_FORWARD",
    b"ADMIN_FORWARD_RESP",
    b"READ_PROBE_REQ",
    b"READ_PROBE_REPLY",
    b"CLIENT_PROPOSAL",
    b"CLIENT_RESPONSE",
    b"ADMIN_COMMAND",
    b"ADMIN_RESPONSE",
    b"CLIENT_REJECT",
    b"CLIENT_READ_REQUEST",
    b"CLIENT_REJECT_INTERNAL",
    b"CLIENT_READ_RESPONSE",
    b"ADMIN_APPLIED",
    b"MIGRATION_COMMAND",
    b"ADMIN_COMMITTED",
    b"CONFIG_COMMITTED",
    b"CLIENT_PROPOSAL_KEYED",
    b"QUORUM_CONFIG",
    b"MEMBERSHIP_STATE",
    b"PROPOSAL_ASSIGNED",
    b"WAL_ENTRY",
    b"FSYNC_ACK",
    b"DURABILITY_PROOF",
    b"WAL_ENTRY_REQUEST",
    b"WAL_ENTRY_REPLY",
    b"APPLY_PIPELINE_RESET",
    b"WAL_COMPACT_BEFORE",
    b"WAL_REPLAY_COMPLETE",
    b"WAL_TRUNCATE_AFTER",
    b"WAL_TRUNCATE_ACK",
    b"WAL_REJECT",
    b"WAL_NO_SPACE",
    b"COMMITTED_ENTRY",
    b"CP_PROOF",
    b"CACHE_STATE",
    b"FALLBACK_SIGNAL",
    b"READ_PERMIT",
    b"THROTTLE_CREDITS",
    b"THROTTLE_ENVELOPE",
    b"LAG_SIGNAL",
    b"THROTTLE_REFILL",
    b"SNAPSHOT_CHUNK",
    b"SNAPSHOT_MANIFEST",
    b"SNAPSHOT_TRIGGER",
    b"INSTALL_SNAPSHOT",
    b"INSTALL_SNAPSHOT_RESP",
    b"SNAPSHOT_INSTALLED",
    b"SNAPSHOT_INSTALL_REQUEST",
    b"INSTALL_SNAPSHOT_TO",
    b"PEER_IDENTITY",
    b"PEER_SURFACE",
    b"APP_SNAPSHOT_CHUNK",
    b"APP_SNAPSHOT_REQUEST",
    b"APP_SNAPSHOT_RESET",
    b"APP_SNAPSHOT_DURABLE",
    b"APP_SNAPSHOT_INSTALLED",
    b"APP_SNAPSHOT_EXPORT_REQUEST",
    b"APP_SNAPSHOT_EXPORT_CHUNK",
    b"DEK_EPOCH",
    b"CERT_REFRESH",
    b"READYZ",
    b"WHY",
    b"PARTITION_STATE",
    b"TIMING_STATE",
    b"ADMIN_AUDIT",
    b"CLIENT_FRAME",
    b"CONN_CLOSED",
    b"CLIENT_PEER",
    b"CLIENT_HORIZON",
    b"CLIENT_DELIVERED",
    b"CLIENT_RESUMED",
    b"CONN_CLOSE_REQUEST",
    b"SR_REQUEST",
    b"SR_REPLY",
    b"TR_REQUEST",
    b"TR_REPLY",
    b"VB_REQUEST",
    b"VB_REPLY",
    b"FO_REQUEST",
    b"FO_REPLY",
    b"RG_REQUEST",
    b"RG_REPLY",
    b"OP_REQUEST",
    b"OP_REPLY",
    b"AT_REQUEST",
    b"AT_REPLY",
    b"RS_REQUEST",
    b"RS_REPLY",
    b"DIR_OUT_OF_SCOPE",
    b"DIR_NOT_LEADER",
    b"PLACEMENT_UPDATE",
    b"SHARD_MAP_UPDATE",
    b"SLOT_ACTIVATE",
    b"MIGRATION_RECORD",
    b"PLACEMENT_EPOCH_EVENT",
    b"COMPACTION_FLOOR",
    b"PROPOSAL_REFUSED",
]);

/// The name of message type `t`, if `wire.rs` defines it.
pub fn name_of(t: u8) -> Option<&'static [u8]> {
    MSG_IDS
        .iter()
        .position(|v| *v == t)
        .map(|i| MSG_NAMES.get(i))
}

/// Payload bytes printed per frame before the rest is elided.
const SHOW_MAX: usize = 64;

/// Decode `bytes` as back-to-back envelopes of kind `env`.
pub fn decode(s: &mut State, len: usize, env: u8) -> (usize, i32) {
    let (pre, hdr) = match env {
        ENV_STANDARD => (0usize, 3usize),
        ENV_PARTITIONED => (2, 5),
        ENV_ROUTED => (1, 4),
        _ => (3, 6),
    };
    let mut at = 0usize;
    let mut p = 0usize;
    let mut frames = 0u64;
    let reserve = 160;
    while at < len {
        if p + reserve > s.out.len() {
            p = append(&mut s.out, p, b"... output truncated\n");
            return (p, EXIT_CLEAN);
        }
        if len - at < hdr {
            p = append(&mut s.out, p, b"error: ");
            p = append_u64(&mut s.out, p, (len - at) as u64);
            p = append(
                &mut s.out,
                p,
                b" trailing byte(s), shorter than an envelope header\n",
            );
            return (p, EXIT_TAINTED);
        }
        let b = &s.bin[at..at + hdr];
        let (target, partition) = match env {
            ENV_STANDARD => (None, None),
            ENV_PARTITIONED => (None, Some(u16::from_le_bytes([b[0], b[1]]))),
            ENV_ROUTED => (Some(b[0]), None),
            _ => (Some(b[0]), Some(u16::from_le_bytes([b[1], b[2]]))),
        };
        let t = b[pre];
        let plen = usize::from(u16::from_le_bytes([b[pre + 1], b[pre + 2]]));
        let mut line = [0u8; 160];
        let mut q = append(&mut line, 0, b"frame ");
        q = append_u64(&mut line, q, frames);
        q = append(&mut line, q, b" @");
        q = append_u64(&mut line, q, at as u64);
        q = append(&mut line, q, b": ");
        q = match name_of(t) {
            Some(n) => append(&mut line, q, n),
            None => append(&mut line, q, b"unknown"),
        };
        q = append(&mut line, q, b" (0x");
        q = append(
            &mut line,
            q,
            &[HEX[(t >> 4) as usize], HEX[(t & 15) as usize]],
        );
        q = append(&mut line, q, b")");
        if let Some(tg) = target {
            q = append(&mut line, q, b" target=");
            q = if tg == wire::TARGET_BROADCAST {
                append(&mut line, q, b"broadcast")
            } else {
                append_u64(&mut line, q, u64::from(tg))
            };
        }
        if let Some(pid) = partition {
            q = append(&mut line, q, b" partition=");
            q = append_u64(&mut line, q, u64::from(pid));
        }
        q = append(&mut line, q, b" len=");
        q = append_u64(&mut line, q, plen as u64);
        p = append(&mut s.out, p, &line[..q]);
        if len - at - hdr < plen {
            p = append(&mut s.out, p, b"\nerror: the payload runs past the input\n");
            return (p, EXIT_TAINTED);
        }
        let body = at + hdr;
        let show = plen.min(SHOW_MAX);
        if show > 0 {
            p = append(&mut s.out, p, b" payload=");
            for i in 0..show {
                let v = s.bin[body + i];
                p = append(
                    &mut s.out,
                    p,
                    &[HEX[(v >> 4) as usize], HEX[(v & 15) as usize]],
                );
            }
            if plen > show {
                p = append(&mut s.out, p, b"...");
            }
        }
        p = append(&mut s.out, p, b"\n");
        at = body + plen;
        frames += 1;
    }
    p = append(&mut s.out, p, b"ok: ");
    p = append_u64(&mut s.out, p, frames);
    p = append(&mut s.out, p, b" frame(s)\n");
    (p, EXIT_CLEAN)
}

const HEX: &[u8; 16] = b"0123456789abcdef";
