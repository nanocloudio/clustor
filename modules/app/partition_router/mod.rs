//! Partition Router — fan-out point at the head of the partitioned graph.
//!
//! Receives proposals from the protocol stack (e.g. quantum's
//! `session_processor`) on two input ports — one untagged, one tagged
//! (payload prefixed with `[correlation_id:u64 LE]`) — and re-emits
//! each on the partitioned envelope to the per-partition `consensus`
//! instance.
//!
//! ## Routing: keyed, with a body-hashed fallback
//!
//! **Keyed (`MSG_CLIENT_PROPOSAL_KEYED`, preferred).** The proposer
//! hashes its own routing key — an MQTT `(tenant, client_id)` or
//! `(tenant, normalized_topic)`, a Kafka `(tenant, topic, partition)` —
//! reduces it with `wire::shard_for_key`, and sends
//! `[shard_id:u32 LE][rest]`. The router maps shard → partition, strips
//! the prefix, and forwards `rest` as a plain `MSG_CLIENT_PROPOSAL`.
//! Routing is therefore **stable per key**: every publish to one topic
//! lands on one partition regardless of payload.
//!
//! **Body-hashed (`MSG_CLIENT_PROPOSAL`).** FNV-1a-64 over the body
//! (never over the correlation_id prefix), for proposers that carry no
//! routing key of their own. Counted separately
//! (`proposals_body_hashed`) so a deployment can see how much of its
//! traffic takes it.
//!
//! Body hashing is **not** stable per key: two publishes to the same
//! topic with different payloads hash differently and select different
//! partitions. That is why keyed routing exists, and why a
//! multi-partition deployment must use it. With `num_partitions == 1`
//! every shard maps to the same partition, so the distinction is moot
//! and either shape places correctly.
//!
//! Per-partition outputs come in pairs: `proposals_out_p<i>` for
//! untagged proposals (raft side: `proposals_partitioned`) and
//! `proposals_tagged_out_p<i>` for tagged proposals (raft side:
//! `proposals_partitioned_tagged`). With four partitions per router
//! instance that's eight output ports. Larger fan-out needs a `consensus`
//! instance hosting more groups, or a tree of partition_routers.
//!
//! ## No proposal is lost here
//!
//! One that its output has no room for stays at the head of its input, and
//! those behind it wait ([`forward`]). The wait has no limit here because it
//! has one where it arises: `consensus` empties its proposal channels past a
//! partition that has stopped taking any, refusing what is tagged and
//! dropping what is not, so an output is full only for as long as that
//! takes. A tagged one whose partition has no
//! output at all is answered on `refused` (`NOT_LEADER`, no leader known),
//! which goes where `consensus.proposal_assigned` does. An untagged one has
//! no answer channel: it is dropped, counted and logged.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use wire_channels::Read;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

/// Proposal scratch: the largest entry body behind both prefixes a proposal
/// can carry here.
const PROPOSAL_BUF: usize =
    wire::KEYED_PROPOSAL_HDR + wire::TAGGED_PROPOSAL_HDR + wal_frame::MAX_ENTRY_BODY;

/// The largest record forwarded: the envelope and all the scratch can hold.
/// The outputs declare it, so a ring that could never take one is refused
/// when the graph is built, not waited on for good.
const FORWARDED_RECORD: usize = wire::PARTITIONED_HDR + PROPOSAL_BUF;

/// Proposals taken from one port in a step.
const PROPOSALS_PER_STEP: usize = 16;

/// `MSG_PROPOSAL_REFUSED`'s leader id when none is known.
const NO_LEADER: u8 = 0xFF;

/// Per-partition OUTPUT PORTS this router declares. With one untagged +
/// one tagged port per partition that is 2N output channels against
/// fluxor's port budget, so N = 4. It bounds the ports, not the
/// partition count: `pick_chan` falls back to port 0 for a partition
/// without its own port, and the frame carries the partition id in its
/// envelope, which the multi-slot engine demuxes to the owning group.
const MAX_LOCAL_PARTITIONS: usize = 4;

/// Partitions this router routes to: the engine's `K_MAX`. Distinct
/// from the PORT count above — a clamp to the port count would give a
/// graph asking for 64 partitions four groups and leave sixty idle,
/// with nothing in the graph saying so.
const MAX_ROUTED_PARTITIONS: usize = 64;

fluxor_rt::define_params! {
    ModuleState;

    1, num_partitions, u16, 1
        => |s, d, len| { s.num_partitions = p_u16(d, len, 0, 1); };
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,

    // ── Channels ───────────────────────────────────────────────
    in_proposals: i32,        // in[0]: untagged MSG_CLIENT_PROPOSAL
    in_proposals_tagged: i32, // in[1]: tagged MSG_CLIENT_PROPOSAL (payload starts with correlation_id)
    out_untagged: [i32; MAX_LOCAL_PARTITIONS], // out[0..N]:  partitioned untagged
    out_tagged: [i32; MAX_LOCAL_PARTITIONS], // out[N..2N]: partitioned tagged
    out_refused: i32,         // out[2N]: MSG_PROPOSAL_REFUSED, to the tagged proposer

    // ── Params ─────────────────────────────────────────────────
    num_partitions: u16,

    // ── Metrics ────────────────────────────────────────────────
    proposals_routed_untagged: u32,
    proposals_routed_tagged: u32,
    proposals_dropped: u32,
    /// Proposals routed by proposer-supplied shard id (the keyed path).
    proposals_routed_keyed: u32,
    /// Proposals routed by hashing the body. Non-zero on a
    /// multi-partition graph means some proposer supplies no routing
    /// key, and its traffic is not stably placed.
    proposals_body_hashed: u32,

    // ── Scratch ────────────────────────────────────────────────
    msg_buf: [u8; PROPOSAL_BUF],
}

fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        out 0 PROPOSALS_P0_MAX_RECORD = FORWARDED_RECORD,
        out 1 PROPOSALS_P1_MAX_RECORD = FORWARDED_RECORD,
        out 2 PROPOSALS_P2_MAX_RECORD = FORWARDED_RECORD,
        out 3 PROPOSALS_P3_MAX_RECORD = FORWARDED_RECORD,
        out 4 PROPOSALS_TAGGED_P0_MAX_RECORD = FORWARDED_RECORD,
        out 5 PROPOSALS_TAGGED_P1_MAX_RECORD = FORWARDED_RECORD,
        out 6 PROPOSALS_TAGGED_P2_MAX_RECORD = FORWARDED_RECORD,
        out 7 PROPOSALS_TAGGED_P3_MAX_RECORD = FORWARDED_RECORD,
        out 8 REFUSED_MAX_RECORD = wire::ENVELOPE_HDR + wire::PROPOSAL_REFUSED_LEN,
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

        s.in_proposals = in_chan;
        s.in_proposals_tagged = dev_channel_port(sys, 0, 1);

        // Untagged outputs occupy out[0..N], tagged outputs out[N..2N].
        // Any output port that the graph leaves unwired stays -1; the
        // router falls back to out[0] of the same family, and refuses
        // when that is unwired too.
        s.out_untagged[0] = out_chan;
        for i in 1..MAX_LOCAL_PARTITIONS {
            s.out_untagged[i] = dev_channel_port(sys, 1, i as u8);
        }
        for i in 0..MAX_LOCAL_PARTITIONS {
            let port_idx = (MAX_LOCAL_PARTITIONS + i) as u8;
            s.out_tagged[i] = dev_channel_port(sys, 1, port_idx);
        }
        s.out_refused = dev_channel_port(sys, 1, 2 * MAX_LOCAL_PARTITIONS as u8);

        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        if s.num_partitions == 0 {
            s.num_partitions = 1;
        }
        if (s.num_partitions as usize) > MAX_ROUTED_PARTITIONS {
            dev_log(
                sys,
                1,
                b"[prtn] num_partitions above K_MAX; clamped".as_ptr(),
                40,
            );
            s.num_partitions = MAX_ROUTED_PARTITIONS as u16;
        }

        dev_log(sys, 3, b"[prtn] init".as_ptr(), 11);
        0
    }
}

/// Baseline placement: a virtual shard's partition when the control
/// plane has not said otherwise.
///
/// The shard space (`wire::VIRTUAL_SHARDS`) is fixed for the life of a
/// cluster; the partition count is not. A modulo keeps routing *stable
/// per key* — the property the body hash never had.
#[inline]
fn baseline_partition(shard_id: u32, num_partitions: u16) -> u16 {
    // `.max(1)` keeps rustc from emitting a rem_by_zero panic landing
    // pad — module_new clamps to >=1 already, but the optimizer can't
    // see across module boundaries.
    (shard_id % num_partitions.max(1) as u32) as u16
}

/// Where a shard's LOG lives: `shard % num_partitions`, always.
///
/// There is deliberately no override here. The control-plane shard map
/// (`prg_id = shard_map[shard_id]`) names the PRG that SERVES a shard,
/// and PRG and raft partition are separate namespaces: `prg_count`
/// follows the node count while `num_partitions` is a graph parameter.
/// Applying an ownership decision as a partition would send a shard's
/// writes to a group holding none of its history. Ownership is answered
/// on the routing stream by `edge_routing_core`'s `EdgeMap`; this router
/// answers only where the LOG lives, which is the question its position
/// in the graph lets it answer.
#[inline]
fn shard_to_partition(s: &ModuleState, shard_id: u32) -> u16 {
    baseline_partition(shard_id, s.num_partitions)
}

/// Pick the output port for a partition, falling back to out[0] of
/// the same family if the per-partition port isn't wired. Returns -1
/// if no port is available.
#[inline]
fn pick_chan(table: &[i32; MAX_LOCAL_PARTITIONS], partition_id: u16) -> i32 {
    let idx = (partition_id as usize).min(MAX_LOCAL_PARTITIONS - 1);
    let primary = table[idx];
    if primary >= 0 {
        primary
    } else {
        table[0]
    }
}

/// Where the proposal in `msg_buf[..len]` goes and how it was placed.
struct Placed {
    partition_id: u16,
    /// Offset of what is forwarded: the payload past a keyed prefix.
    off: usize,
    keyed: bool,
}

/// Place one intake frame, or `None` for a frame that is no proposal.
///
/// Keyed: `[shard_id:u32 LE][rest]`. Unkeyed: `[rest]`. `rest` is the body,
/// behind `[correlation_id:u64 LE]` on the tagged port. The correlation id
/// is never hashed, so placement does not depend on how ids are allocated.
fn place(s: &ModuleState, msg_type: u8, len: usize, tagged: bool) -> Option<Placed> {
    let prefix = if tagged { wire::TAGGED_PROPOSAL_HDR } else { 1 };
    let payload = &s.msg_buf[..len];
    match msg_type {
        wire::MSG_CLIENT_PROPOSAL_KEYED => {
            let (shard_id, off) = wire::decode_keyed_proposal(payload)?;
            (len >= off + prefix).then(|| Placed {
                partition_id: shard_to_partition(s, shard_id),
                off,
                keyed: true,
            })
        }
        wire::MSG_CLIENT_PROPOSAL => {
            let body = if tagged { prefix } else { 0 };
            (len >= prefix).then(|| {
                let shard = wire::shard_for_key(wire::fnv1a_64(&payload[body..]));
                Placed {
                    partition_id: shard_to_partition(s, shard),
                    off: 0,
                    keyed: false,
                }
            })
        }
        _ => None,
    }
}

/// Answer a tagged proposal no output can take. `false` when the refusal
/// port has no room now, so the proposal must wait for its answer.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn refuse(s: &ModuleState, sys: &SyscallTable, off: usize, len: usize) -> bool {
    let Some((correlation_id, _)) = wire::decode_tagged_proposal(&s.msg_buf[off..len]) else {
        return true;
    };
    if correlation_id == 0 || s.out_refused < 0 {
        return true;
    }
    let mut buf = [0u8; wire::PROPOSAL_REFUSED_LEN];
    wire::encode_proposal_refused(
        &mut buf,
        correlation_id,
        wire::CLIENT_REJECT_NOT_LEADER,
        NO_LEADER,
    );
    wire_channels::channel_write_msg(sys, s.out_refused, wire::MSG_PROPOSAL_REFUSED, &buf) > 0
}

/// Forward up to [`PROPOSALS_PER_STEP`] proposals of one intake port. Whether
/// any was taken off it.
///
/// A proposal leaves its input only once an output holds it, or it has been
/// refused: peek, place, discard. An output with no room for the one at the
/// head therefore holds back those behind it, whichever partition they are
/// for. That is deliberate. The proposals of one key must stay in order, a
/// router that read past the head would need a queue per partition, and the
/// proposer feels the wait as a full channel, as it does with one partition.
/// The tagged and untagged ports do not wait for each other.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and supply a valid
/// `&SyscallTable` per the module ABI.
unsafe fn forward(s: &mut ModuleState, sys: &SyscallTable, tagged: bool) -> bool {
    let input = if tagged {
        s.in_proposals_tagged
    } else {
        s.in_proposals
    };
    let mut worked = false;
    for _ in 0..PROPOSALS_PER_STEP {
        let (msg_type, plen) = match wire_channels::peek_msg(sys, input, &mut s.msg_buf) {
            Read::Frame(msg_type, plen) => (msg_type, plen),
            Read::Empty => break,
            Read::Oversize(_) => {
                worked = true;
                drop_one(s, sys);
                continue;
            }
        };
        let len = plen as usize;
        if let Some(p) = place(s, msg_type, len, tagged) {
            let chan = pick_chan(
                if tagged {
                    &s.out_tagged
                } else {
                    &s.out_untagged
                },
                p.partition_id,
            );
            let wrote = if chan < 0 {
                abi::answer::INVALID
            } else {
                wire_channels::channel_write_partitioned(
                    sys,
                    chan,
                    p.partition_id,
                    wire::MSG_CLIENT_PROPOSAL,
                    &s.msg_buf[p.off..len],
                )
            };
            if wrote > 0 {
                let routed = if tagged {
                    &mut s.proposals_routed_tagged
                } else {
                    &mut s.proposals_routed_untagged
                };
                *routed = routed.wrapping_add(1);
                let placed = if p.keyed {
                    &mut s.proposals_routed_keyed
                } else {
                    &mut s.proposals_body_hashed
                };
                *placed = placed.wrapping_add(1);
            } else if wrote == 0 || wrote == abi::answer::RETRY {
                // No room for this record yet.
                break;
            } else {
                // Unwired, or the far end is gone: it never will be taken.
                if tagged && !refuse(s, sys, p.off, len) {
                    break;
                }
                drop_one(s, sys);
            }
        } else {
            drop_one(s, sys);
        }
        wire_channels::discard_msg(sys, input, plen);
        worked = true;
    }
    worked
}

/// Count a frame that reached no partition, and say so the first time.
///
/// # Safety
///
/// Caller must supply a valid `&SyscallTable` per the module ABI.
unsafe fn drop_one(s: &mut ModuleState, sys: &SyscallTable) {
    if s.proposals_dropped == 0 {
        dev_log(sys, 2, b"[prtn] proposal dropped".as_ptr(), 23);
    }
    s.proposals_dropped = s.proposals_dropped.saturating_add(1);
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
        let untagged = forward(s, sys, false);
        let tagged = forward(s, sys, true);
        // Any proposal taken: the step's effect for the pacer.
        if untagged || tagged {
            dev_report_step_effect(sys, step_effect::WORK_DONE);
        }
        StepReturn::Continue
    }
}
