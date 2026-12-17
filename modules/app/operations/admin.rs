//! admin — idempotency-keyed admin workflows.
//!
//! Authorized admin commands arrive from the [`rbac`](super::rbac) component
//! (or pre-authorized on the module's `admin_requests` port) as
//! `[conn_id:u16 LE][partition:u16 LE][op_code:u8][op_body...]`. Each command
//! is compared byte-for-byte against its immediate predecessor for
//! idempotency.
//!
//! A command for `consensus` acts on one partition, which it names. One that
//! names none goes to the node's only partition; a node that hosts several,
//! or has not heard from any, refuses it, so a command meant for the node is
//! never run on just one of its partitions ([`resolve`]). It is sent as
//! `[command_id:u32][op_code:u8][op_body...]` to `consensus.admin_proposals`,
//! under the partition's envelope. What consensus does with it is the op's
//! property: FREEZE, THAW and DURABILITY_MODE become an entry of the
//! partition's log, so every replica applies the same change at the same
//! place in it; a membership op becomes the `CONFIG_CHANGE` entry that
//! carries the joint-consensus transition; TRANSFER_LEADER and SNAPSHOT act
//! at once. It reports the outcome as `MSG_ADMIN_APPLIED`, which leaves as
//! `MSG_ADMIN_RESPONSE([conn_id:u16 LE][status])` on the module's `responses`
//! port.
//!
//! The migration, placement, tenant-quota and shard-map ops belong to no
//! partition: they go as `MSG_MIGRATION_COMMAND` on `out_migration` to the
//! controller, whose own durable phase record is the source of truth, so
//! replicating the command as well would be a second ordering of the same
//! decision. A graph with no controller wired refuses these rather than
//! accepting a command nothing will run.
//!
//! An op outside the supported set is answered `ADMIN_STATUS_UNSUPPORTED`
//! without being sent anywhere.
//!
//! Idempotency is in-memory and deliberately narrow: it collapses only a
//! *rapid retransmit* — a command identical to the one immediately preceding
//! it within a short in-flight window (`idemp_ttl_ms`). Two genuinely
//! distinct operations (and any alternating sequence such as
//! FREEZE/THAW/FREEZE) each get their own Raft entry. Cross-command and
//! cross-restart idempotency is not this component's job: the canonical
//! "this command has been applied" record lives in the WAL via Raft
//! replication, and the supported op set is double-apply-safe by
//! construction (FREEZE→FREEZE, etc.), so a lost in-memory predecessor at
//! worst re-applies an idempotent op.

use super::abi::SyscallTable;
use super::partitions::{self, Partitions};
use super::{dev_log, dev_micros, dev_report_step_effect, step_effect};
use super::{wire, wire_channels};

const CMD_RING: usize = 16;

/// Size of every envelope staging buffer in this component (matches
/// the 1 KiB channel-message scratch).
pub const ENV_BUF: usize = 1024;
/// Longest command (`[op_code][op_body...]`): what an envelope holds beside
/// its conn id and partition, and beside the command id it leaves with.
pub const CMD_MAX: usize = ENV_BUF - 4;
/// `MSG_ADMIN_RESPONSE`'s payload: `[conn_id:u16 LE][status:u8]`.
pub const ANSWER_LEN: usize = 3;

/// Where a command came from, and so where its answer goes.
/// A client envelope through rbac: answered on `responses`.
pub const ORIGIN_CLIENT: u8 = 0;
/// The `admin_requests` port: answered on `admin_answers` when wired.
pub const ORIGIN_LOCAL: u8 = 1;
/// The module's own HTTP surface: answered in memory, to the waiting
/// exchange (`take_http_answer`).
pub const ORIGIN_HTTP: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdEntry {
    command_id: u32,
    conn_id: u16,
    origin: u8,
}

/// Answers owed and not yet written (the port had no room), oldest
/// first: an operator's command never loses its outcome to a full
/// channel.
const OWED_ANSWERS: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
struct OwedAnswer {
    conn_id: u16,
    status: u8,
    origin: u8,
}

/// HTTP-origin answers held for the composite to hand to the waiting
/// exchanges.
const HTTP_ANSWERS: usize = 16;

#[repr(C)]
pub struct Admin {
    pub in_applied: i32,    // in: MSG_ADMIN_APPLIED from consensus
    pub in_requests: i32,   // in: pre-authorized AdminCommand (direct inject)
    pub out_raft: i32,      // out: commands to consensus.admin_proposals
    pub out_responses: i32, // out: MSG_ADMIN_RESPONSE
    pub out_proposal: i32,  // out: ADMIN_OP_PROPOSE bodies as MSG_CLIENT_PROPOSAL
    /// out: `MSG_MIGRATION_COMMAND` to the controller that owns the
    /// migration state machine. Optional — a graph without a
    /// controller leaves it unwired and migration ops are refused.
    pub out_migration: i32,
    /// out: answers to `admin_requests` commands (`admin_answers`).
    pub out_answers: i32,
    owed: [OwedAnswer; OWED_ANSWERS],
    owed_len: u8,
    http_answers: [(u16, u8); HTTP_ANSWERS],
    http_answers_len: u8,

    // Idempotency collapses only a *rapid retransmit* — a command
    // identical to the one immediately preceding it within the in-flight
    // window. The predecessor's bytes are retained and compared in
    // full: hash-only equality would answer DUPLICATE to a distinct
    // colliding command and silently never execute it.
    // `last_cmd_len == 0` means "no prior command". A distinct or
    // alternating op is always a fresh command. See the component header.
    idemp_ttl_ms: u64,
    last_cmd_len: u16,
    last_partition: u16,
    last_cmd: [u8; CMD_MAX],
    last_cmd_ms: u64,
    pub commands_processed: u32,

    /// 0 until the first command (`next_id`).
    next_command_id: u32,
    cmd_ring: [CmdEntry; CMD_RING],
    cmd_head: u16,

    msg_buf: [u8; 1024],
}

pub unsafe fn init(a: &mut Admin) {
    a.in_applied = -1;
    a.in_requests = -1;
    a.out_raft = -1;
    a.out_responses = -1;
    a.out_proposal = -1;
    a.out_migration = -1;
    a.out_answers = -1;
    a.owed_len = 0;
    a.http_answers = [(0, 0); HTTP_ANSWERS];
    a.http_answers_len = 0;
    // In-flight retransmit window: a duplicate is only collapsed if
    // it lands within this gap of an identical predecessor. Long
    // enough to swallow a client TCP retransmit, short enough that a
    // genuine later op (operator re-issuing the same command) is its
    // own entry.
    a.idemp_ttl_ms = 2_000; // 2 s
    a.last_cmd_len = 0;
    a.last_partition = 0;
    a.last_cmd = [0u8; CMD_MAX];
    a.last_cmd_ms = 0;
    a.commands_processed = 0;
    a.next_command_id = 0;
    a.cmd_head = 0;
    for slot in a.cmd_ring.iter_mut() {
        *slot = CmdEntry {
            command_id: 0,
            conn_id: 0,
            origin: ORIGIN_CLIENT,
        };
    }
}

/// Per-step bound: 8 apply acknowledgements + 4 direct-inject
/// commands, plus at most 4 rbac-delivered commands (bounded by
/// rbac's own request loop). Heaviest single item is a byte compare
/// over ≤`CMD_MAX` bytes.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(a: &mut Admin, sys: &SyscallTable, now: u64, hosted: &Partitions) {
    flush_owed(a, sys);
    drain_applied(a, sys);
    drain_requests(a, sys, now, hosted);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn drain_applied(a: &mut Admin, sys: &SyscallTable) {
    if a.in_applied < 0 {
        return;
    }
    for _ in 0..8 {
        if a.owed_len as usize >= OWED_ANSWERS {
            break;
        }
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, a.in_applied, &mut a.msg_buf)
        else {
            break;
        };
        if msg_type != wire::MSG_ADMIN_APPLIED || (plen as usize) < 5 {
            continue;
        }
        let command_id =
            u32::from_le_bytes([a.msg_buf[0], a.msg_buf[1], a.msg_buf[2], a.msg_buf[3]]);
        let status = a.msg_buf[4];
        if let Some((conn_id, origin)) = take_cmd(a, command_id) {
            emit_admin_response(a, sys, conn_id, status, origin);
        }
    }
}

/// Drain pre-authorized commands off the `admin_requests` port.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn drain_requests(a: &mut Admin, sys: &SyscallTable, now: u64, hosted: &Partitions) {
    if a.in_requests < 0 {
        return;
    }
    for _ in 0..4 {
        // Every command is owed an answer: take one only while there is
        // room to keep it if the port is full.
        if a.owed_len as usize >= OWED_ANSWERS {
            break;
        }
        let Some((msg_type, plen)) = wire_channels::next_msg(sys, a.in_requests, &mut a.msg_buf)
        else {
            break;
        };
        if msg_type != wire::MSG_ADMIN_COMMAND || plen == 0 {
            continue;
        }
        let pl = plen as usize;
        let mut local = [0u8; ENV_BUF];
        local[..pl].copy_from_slice(&a.msg_buf[..pl]);
        on_command(a, sys, now, hosted, &local[..pl], ORIGIN_LOCAL);
    }
}

/// Where a command goes.
enum Route {
    /// `consensus`, under this partition.
    Partition(u16),
    /// Each partition the node hosts, with nobody waiting.
    Every,
    /// The controller on `out_migration`.
    Controller,
    /// Client data for `out_proposal`.
    Proposal,
    /// Answered with this status.
    Refused(u8),
}

/// Where `op_code` goes when its command names `partition`, on the node
/// whose partitions `hosted` lists.
fn resolve(hosted: &Partitions, partition: u16, op_code: u8, conn_id: u16) -> Route {
    let unnamed = partition == wire::ADMIN_PARTITION_UNNAMED;
    match op_code {
        wire::ADMIN_OP_MIGRATE_BEGIN
        | wire::ADMIN_OP_MIGRATE_PHASE_DONE
        | wire::ADMIN_OP_MIGRATE_ABORT
        | wire::ADMIN_OP_PLACEMENT_TOPOLOGY
        | wire::ADMIN_OP_TENANT_QUOTA
        | wire::ADMIN_OP_SHARD_MAP => {
            return if unnamed {
                Route::Controller
            } else {
                Route::Refused(wire::ADMIN_STATUS_PARTITION_UNKNOWN)
            };
        }
        wire::ADMIN_OP_FREEZE
        | wire::ADMIN_OP_THAW
        | wire::ADMIN_OP_TRANSFER_LEADER
        | wire::ADMIN_OP_DURABILITY_MODE
        | wire::ADMIN_OP_SNAPSHOT
        | wire::ADMIN_OP_ADD_LEARNER
        | wire::ADMIN_OP_REMOVE_LEARNER
        | wire::ADMIN_OP_ADD_VOTER
        | wire::ADMIN_OP_REMOVE_VOTER
        | wire::ADMIN_OP_PROPOSE => {}
        _ => return Route::Refused(wire::ADMIN_STATUS_UNSUPPORTED),
    }
    // `raft_proposal` names no partition, so data can go that way only to a
    // node's only one.
    let proposes = op_code == wire::ADMIN_OP_PROPOSE;
    if partition == wire::ADMIN_PARTITION_ALL && conn_id == wire::ADMIN_CONN_NONE && !proposes {
        return Route::Every;
    }
    if unnamed {
        return match partitions::only(hosted) {
            Some(_) if proposes => Route::Proposal,
            Some(only) => Route::Partition(only),
            None => Route::Refused(wire::ADMIN_STATUS_PARTITION_UNNAMED),
        };
    }
    if proposes || !partitions::may_host(hosted, partition) {
        return Route::Refused(wire::ADMIN_STATUS_PARTITION_UNKNOWN);
    }
    Route::Partition(partition)
}

/// Process one authorized admin command envelope
/// `[conn_id:u16 LE][partition:u16 LE][op_code:u8][op_body...]`. This is the
/// single admission point regardless of how the command arrived (rbac
/// delivery, or the `admin_requests` port: `local`, answered on
/// `admin_answers` when that is wired). `hosted` is what the node's
/// partitions have reported.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn on_command(
    a: &mut Admin,
    sys: &SyscallTable,
    now: u64,
    hosted: &Partitions,
    payload: &[u8],
    origin: u8,
) {
    if payload.len() < 2 {
        return;
    }
    let conn_id = u16::from_le_bytes([payload[0], payload[1]]);
    if payload.len() < wire::ADMIN_COMMAND_HDR || payload.len() > ENV_BUF {
        emit_admin_response(a, sys, conn_id, wire::ADMIN_STATUS_REJECTED, origin);
        return;
    }
    let named = u16::from_le_bytes([payload[2], payload[3]]);
    let cmd = &payload[4..];
    let op_code = cmd[0];
    // Receipt signal — paired with `[http] admin op=N
    // conn_id=M`, the external proof the POST→admin path landed.
    let mut log = [0u8; 64];
    let n = format_recv_log(&mut log, op_code, conn_id);
    dev_log(sys, 3, log.as_ptr(), n);

    // Why the membership ops are safe to take:
    //
    // 1. UNION QUORUM. During joint consensus an entry counts only once
    //    a majority of BOTH configurations has it — enforced in
    //    `consensus::commit` over match indices AND in
    //    `durability::ledger` over fsync acks, so neither the commit
    //    horizon nor the durability proof can run ahead of the new
    //    configuration. (`tests/union_quorum.rs`)
    //
    // 2. LEARNERS. `ADMIN_OP_ADD_LEARNER` attaches a replica that
    //    receives the log and counts toward nothing, so it can catch up
    //    without being able to stall or skew a quorum.
    //    (`tests/learner_semantics.rs`)
    //
    // 3. PROMOTION GATE. `ADMIN_OP_ADD_VOTER` is refused unless the
    //    target is already a learner whose match index is within
    //    `catchup_lag_max` of the leader's tip. A voter counts from the
    //    moment the change applies, so promoting a cold replica could
    //    make the new majority unmeetable and stall commit — and lose
    //    entries it never held if the leader then failed.
    //
    // 4. ONE CHANGE AT A TIME, enforced in `raft::apply_admin_op`: union
    //    quorum is defined for one pair of configurations, so a second
    //    transition opened mid-flight is rejected rather than queued.
    //
    // Both ops queue a `CONFIG_CHANGE_OP_JOINT` entry; applying it opens
    // joint consensus and auto-queues the matching C_new, so the whole
    // transition travels through the log and every replica replays the
    // same sequence.
    //
    // Catch-up relies on the leader still holding the log the learner
    // needs. Once the log has been compacted past a learner's position
    // the gap is closed by snapshot install instead, which streams to
    // and from the snapshot file and so is bounded by the filesystem
    // rather than by module state.
    let partition = match resolve(hosted, named, op_code, conn_id) {
        Route::Refused(status) => {
            emit_admin_response(a, sys, conn_id, status, origin);
            return;
        }
        Route::Proposal => {
            // Opaque application data, not an admin op: no idempotency
            // collapse (distinct client writes may repeat a body), no
            // admin apply and, once it is on its way, no admin response.
            if wire::is_reserved(&cmd[1..]) {
                emit_admin_response(a, sys, conn_id, wire::ADMIN_STATUS_REJECTED, origin);
                return;
            }
            if a.out_proposal >= 0
                && cmd.len() > 1
                && wire_channels::writable(sys, a.out_proposal)
                && wire_channels::channel_write_msg(
                    sys,
                    a.out_proposal,
                    wire::MSG_CLIENT_PROPOSAL,
                    &cmd[1..],
                ) > 0
            {
                dev_report_step_effect(sys, step_effect::WORK_DONE);
            }
            return;
        }
        Route::Every => {
            // One refused by a full channel is asked again by its sender,
            // which waits for no answer and so repeats itself.
            let mut from = 0u32;
            while let Some((_, state)) = partitions::next(hosted, from) {
                from = u32::from(state.partition_id) + 1;
                let id = next_id(a, sys);
                let _ = send_to_consensus(a, sys, state.partition_id, id, cmd);
            }
            a.commands_processed += 1;
            return;
        }
        Route::Partition(p) => p,
        Route::Controller => wire::ADMIN_PARTITION_UNNAMED,
    };

    // Idempotency check — collapse only a rapid retransmit: a command
    // identical (full byte compare, never hash equality) to its immediate
    // predecessor, on the same partition, within the in-flight window.
    // Alternating or otherwise-distinct ops each get their own entry.
    if a.last_cmd_len as usize == cmd.len()
        && a.last_partition == partition
        && a.last_cmd[..cmd.len()] == *cmd
        && now.wrapping_sub(a.last_cmd_ms) < a.idemp_ttl_ms
    {
        emit_admin_response(a, sys, conn_id, wire::ADMIN_STATUS_DUPLICATE, origin);
        return;
    }
    a.last_cmd_len = cmd.len() as u16;
    a.last_partition = partition;
    a.last_cmd[..cmd.len()].copy_from_slice(cmd);
    a.last_cmd_ms = now;
    a.commands_processed += 1;

    if partition == wire::ADMIN_PARTITION_UNNAMED {
        // The controller decides migrations one at a time. With none wired,
        // or no room to tell it, the operator hears so rather than
        // believing a migration started.
        let sent = a.out_migration >= 0
            && wire_channels::channel_write_msg(
                sys,
                a.out_migration,
                wire::MSG_MIGRATION_COMMAND,
                cmd,
            ) > 0;
        let status = if sent {
            wire::ADMIN_STATUS_OK
        } else {
            wire::ADMIN_STATUS_UNSUPPORTED
        };
        emit_admin_response(a, sys, conn_id, status, origin);
        return;
    }

    // The id brings the eventual `MSG_ADMIN_APPLIED` back to who asked.
    let command_id = next_id(a, sys);
    if send_to_consensus(a, sys, partition, command_id, cmd) {
        put_cmd(a, command_id, conn_id, origin);
    } else {
        // Never sent: answer now rather than leave the command waiting on
        // an outcome that cannot come.
        a.last_cmd_len = 0;
        emit_admin_response(a, sys, conn_id, wire::ADMIN_STATUS_REJECTED, origin);
    }
}

/// The next command id: never 0, and below `wire::ADMIN_COMMAND_IDS`. A boot
/// starts anywhere in them, for an admin entry of an earlier one may yet
/// apply and answer under its id.
///
/// # Safety
///
/// `sys` must be a valid `&SyscallTable` per the module ABI.
unsafe fn next_id(a: &mut Admin, sys: &SyscallTable) -> u32 {
    if a.next_command_id == 0 {
        let mut r = [0u8; 4];
        let drawn = if fluxor_rt::dev_csprng_fill(sys, r.as_mut_ptr(), r.len()) == 0 {
            u32::from_le_bytes(r)
        } else {
            dev_micros(sys) as u32
        };
        a.next_command_id = (drawn % wire::ADMIN_COMMAND_IDS).max(1);
    }
    let id = a.next_command_id;
    a.next_command_id = ((id + 1) % wire::ADMIN_COMMAND_IDS).max(1);
    id
}

/// Send `cmd` (`[op_code][op_body...]`) to `partition`'s group as
/// `[command_id:u32 LE][op_code][op_body...]`; whether it went. The frame is
/// written whole or not at all.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn send_to_consensus(
    a: &mut Admin,
    sys: &SyscallTable,
    partition: u16,
    command_id: u32,
    cmd: &[u8],
) -> bool {
    let mut env = [0u8; ENV_BUF];
    let total = 4 + cmd.len();
    if total > ENV_BUF {
        return false;
    }
    env[..4].copy_from_slice(&command_id.to_le_bytes());
    env[4..total].copy_from_slice(cmd);
    wire_channels::channel_write_partitioned(
        sys,
        a.out_raft,
        partition,
        wire::MSG_ADMIN_COMMAND,
        &env[..total],
    ) > 0
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn emit_admin_response(
    a: &mut Admin,
    sys: &SyscallTable,
    conn_id: u16,
    status: u8,
    origin: u8,
) {
    if origin == ORIGIN_LOCAL && conn_id == wire::ADMIN_CONN_NONE {
        return;
    }
    let n = a.owed_len as usize;
    if n < OWED_ANSWERS {
        a.owed[n] = OwedAnswer {
            conn_id,
            status,
            origin,
        };
        a.owed_len += 1;
    }
    flush_owed(a, sys);
}

/// Write owed answers, oldest first, until a port has no room.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Admin` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn flush_owed(a: &mut Admin, sys: &SyscallTable) {
    let mut sent = 0usize;
    let n = a.owed_len as usize;
    while sent < n {
        let r = a.owed[sent];
        if r.origin == ORIGIN_HTTP {
            let k = a.http_answers_len as usize;
            if k >= HTTP_ANSWERS {
                break;
            }
            a.http_answers[k] = (r.conn_id, r.status);
            a.http_answers_len += 1;
            sent += 1;
            continue;
        }
        let port = if r.origin == ORIGIN_LOCAL && a.out_answers >= 0 {
            a.out_answers
        } else {
            a.out_responses
        };
        if port >= 0 {
            let cid = r.conn_id.to_le_bytes();
            let resp: [u8; ANSWER_LEN] = [cid[0], cid[1], r.status];
            if wire_channels::channel_write_msg(sys, port, wire::MSG_ADMIN_RESPONSE, &resp) <= 0 {
                break;
            }
        }
        sent += 1;
    }
    if sent > 0 {
        a.owed.copy_within(sent..n, 0);
        a.owed_len = (n - sent) as u8;
    }
}

fn put_cmd(a: &mut Admin, command_id: u32, conn_id: u16, origin: u8) {
    let slot = (a.cmd_head as usize) % CMD_RING;
    a.cmd_ring[slot] = CmdEntry {
        command_id,
        conn_id,
        origin,
    };
    a.cmd_head = a.cmd_head.wrapping_add(1);
}

/// The HTTP-origin answer given to `conn_id` as its command arrived, if it
/// was: a refusal, which needs no outcome routed back.
#[cfg(feature = "http")]
pub fn take_http_answer_to(a: &mut Admin, conn_id: u16) -> Option<u8> {
    let n = a.http_answers_len as usize;
    let at = a.http_answers[..n].iter().position(|r| r.0 == conn_id)?;
    let status = a.http_answers[at].1;
    a.http_answers.copy_within(at + 1..n, at);
    a.http_answers_len -= 1;
    Some(status)
}

/// The oldest HTTP-origin answer, `(conn_id, ADMIN_STATUS_*)`.
#[cfg(feature = "http")]
pub fn take_http_answer(a: &mut Admin) -> Option<(u16, u8)> {
    let n = a.http_answers_len as usize;
    if n == 0 {
        return None;
    }
    let first = a.http_answers[0];
    a.http_answers.copy_within(1..n, 0);
    a.http_answers_len -= 1;
    Some(first)
}

/// Whether a command's outcome can reach its asker: consensus's
/// `admin_applied` is wired back here. Without it a replicated op's
/// status never arrives.
#[cfg(feature = "http")]
pub fn outcomes_observable(a: &Admin) -> bool {
    a.in_applied >= 0
}

fn take_cmd(a: &mut Admin, command_id: u32) -> Option<(u16, u8)> {
    for slot in a.cmd_ring.iter_mut() {
        if slot.command_id == command_id {
            let c = (slot.conn_id, slot.origin);
            slot.command_id = 0;
            return Some(c);
        }
    }
    None
}

fn format_recv_log(dst: &mut [u8], op_code: u8, conn_id: u16) -> usize {
    let mut pos = 0usize;
    let head = b"[admin] op=";
    let n = head.len().min(dst.len() - pos);
    dst[pos..pos + n].copy_from_slice(&head[..n]);
    pos += n;
    pos += push_usize(&mut dst[pos..], op_code as usize);
    let mid = b" conn_id=";
    let n = mid.len().min(dst.len() - pos);
    dst[pos..pos + n].copy_from_slice(&mid[..n]);
    pos += n;
    pos += push_usize(&mut dst[pos..], conn_id as usize);
    pos
}

fn push_usize(dst: &mut [u8], mut n: usize) -> usize {
    if n == 0 && !dst.is_empty() {
        dst[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + ((n % 10) as u8);
        n /= 10;
    }
    let take = (tmp.len() - i).min(dst.len());
    dst[..take].copy_from_slice(&tmp[i..i + take]);
    take
}
