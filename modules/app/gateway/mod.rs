//! Gateway — client envelope routing, framing/correlation and
//! admission.
//!
//! One graph module composed of three components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`surface`]  — demux of peer_router client frames to raft RPC /
//!     client / admin routes; response framing back to peer_router.
//!   - [`codec`]    — request framer and conn_id correlation hub;
//!     stamps correlation ids (dense from 1, bit 63 clear — the
//!     operations module's HTTP bridge owns the bit-63-set half).
//!   - [`throttle`] — credit-based admission; admitted proposals leave
//!     on `proposals_tagged`, rejections return through the codec and
//!     tee on `rejected`.
//!
//! ## Dispatch table
//!
//! Components step in a fixed order; intra-step delivery order is
//! owned HERE and nowhere else. Components never call each other:
//! each returns message-shaped records (verdicts, outbound frames)
//! and the routing between them — codec → throttle admission,
//! throttle-reject → codec → surface, applied → surface — happens in
//! `module_step`'s loops (standards fluxor-modules.md §8):
//!
//!   1. `codec`    — placement/leader/assignment drains; then the
//!      applied-response loop (≤8) resolves conn_ids and sends
//!      through the surface.
//!   2. `throttle` — credit drains; the external-proposals loop
//!      (≤16) admits or walks each reject back through
//!      codec → surface; admission telemetry.
//!   3. `surface`  — inbound frame loop (≤8): raft/admin frames
//!      route on the surface's own ports, client frames flow
//!      codec → throttle same-step, so every consumed frame has a
//!      terminal route (admit, reject, or structured drop) — the
//!      composite never holds a consumed-but-unrouted proposal.
//!      Then admin responses + diagnostic drains.
//!   4. `codec` `client_requests` loop (≤8) — pre-demuxed client
//!      traffic from producers that own their own connection
//!      namespace, entering the correlation hub on the same terms as
//!      step 3's wire frames. Each correlation entry keeps its
//!      namespace, and a reply leaves toward it: wire clients on
//!      `responses`, producers on `client_responses` (on `responses`
//!      when unwired — a graph with no wire clients). A graph wiring
//!      both inputs without `client_responses` refuses to start.
//!
//! The dispatch table brackets each section with `dev_micros` reads
//! and publishes a per-component step-time histogram each second
//! under the component's source id (`step_accounting`, §8 rule 8);
//! a section's routing chains bill the section's driving component.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/step_accounting.rs"]
pub mod step_accounting;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

mod codec;
mod surface;
mod throttle;

fluxor_rt::define_params! {
    ModuleState;

    1, self_id, u8, 0
        => |s, d, len| { s.codec.self_id = p_u8(d, len, 0, 0); };

    // Expected client placement epoch. When non-zero, requests whose
    // implicit epoch (currently == `placement_epoch`) is older than
    // this value will be rejected with `CLIENT_REJECT_STALE_EPOCH`.
    // Default 0 keeps the existing accept-everything behaviour for
    // configs that don't yet plumb placement.
    2, min_epoch, u32, 0
        => |s, d, len| { s.codec.min_epoch = p_u32(d, len, 0, 0); };

    // Whether the `client_requests` producers read their replies (1).
    // 0 declares they read none (a store's clock and sweeps, which see
    // their effect in the committed log): their replies are discarded
    // and counted, and `client_responses` may stay unwired beside wire
    // clients.
    3, client_replies, u8, 1
        => |s, d, len| { s.surface.client_replies_unread = p_u8(d, len, 0, 1) == 0; };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    4, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

/// Compile-time bound on `ModuleState`, mostly its frame buffers.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (14_824 B): fields fit, another table does not.
const STATE_FOOTPRINT_BUDGET: usize = 16 * 1024;
const _: () = assert!(
    core::mem::size_of::<ModuleState>() <= STATE_FOOTPRINT_BUDGET,
    "ModuleState exceeds STATE_FOOTPRINT_BUDGET",
);

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    surface: surface::Surface,
    codec: codec::Codec,
    throttle: throttle::Throttle,

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [surface, codec, throttle]. Each dispatch
    /// section is charged to its driving component; a routing chain
    /// crossing components mid-section bills the section owner.
    comp_step: [step_accounting::CompStepHist; 3],
    comp_step_last_ms: u64,
    ring: ring_metrics::RingClock,
}

// `applied` is read an envelope at a time whatever its size
// (`wire_channels::channel_read_msg` drains one that does not fit), so
// it takes any record a channel carries; the two response ports carry
// what `surface::send_response` builds.
fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        in 2 APPLIED_ACCEPTS_RECORD = abi::CHANNEL_BUFFER_SIZE,
        out 1 RESPONSES_MAX_RECORD = surface::RESPONSE_RECORD_MAX,
        out 7 CLIENT_RESPONSES_MAX_RECORD = surface::RESPONSE_RECORD_MAX,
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

        surface::init(&mut s.surface);
        codec::init(&mut s.codec);
        throttle::init(&mut s.throttle);

        // Port handles. Indices follow the manifest declaration order.
        s.surface.in_requests = in_chan; // in[0] requests
        s.surface.in_admin_resp = dev_channel_port(sys, 0, 1);
        s.codec.in_applied = dev_channel_port(sys, 0, 2);
        s.codec.in_placement = dev_channel_port(sys, 0, 3);
        s.codec.in_proposal_assigned = dev_channel_port(sys, 0, 4);
        s.codec.in_leader_state = dev_channel_port(sys, 0, 5);
        s.throttle.in_credits = dev_channel_port(sys, 0, 6);
        s.throttle.in_proposals = dev_channel_port(sys, 0, 7);
        s.codec.in_client_requests = dev_channel_port(sys, 0, 8);
        s.surface.out_raft_rpc = out_chan; // out[0] raft_rpc
        s.surface.out_responses = dev_channel_port(sys, 1, 1);
        s.surface.out_admin_req = dev_channel_port(sys, 1, 2);
        s.throttle.out_admitted = dev_channel_port(sys, 1, 3);
        s.throttle.out_rejected = dev_channel_port(sys, 1, 4);
        s.codec.out_reads = dev_channel_port(sys, 1, 5);
        s.throttle.out_metrics = dev_channel_port(sys, 1, 6);
        s.surface.out_client_responses = dev_channel_port(sys, 1, 7);

        s.comp_step = [step_accounting::CompStepHist::new(); 3];
        s.comp_step_last_ms = 0;
        s.ring = ring_metrics::RingClock::new();

        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }

        if !surface::replies_separable(&s.surface, s.codec.in_client_requests) {
            let m = b"[gate] requests and client_requests wired: client_responses must be too, or client_replies 0";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -3;
        }

        dev_log(sys, 3, b"[surface] init".as_ptr(), 14);
        dev_log(sys, 3, b"[codec] init".as_ptr(), 12);
        dev_log(sys, 3, b"[gate] init".as_ptr(), 11);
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
        let work_before = surface::work_count(&s.surface)
            .wrapping_add(codec::work_count(&s.codec))
            .wrapping_add(throttle::work_count(&s.throttle));

        // Dispatch table — see the module header for the ordering
        // contract. All cross-component routing lives in these loops.
        // Frame buffers size against the shared WAL entry-body cap —
        // the one value every proposal-carrying buffer in the graph
        // must agree on (modules/common/wal_frame.rs).
        let mut frame = [0u8; wal_frame::MAX_ENTRY_BODY];

        // 1. codec drains, then the applied-response loop.
        let mut t0 = dev_micros(sys);
        codec::step(&mut s.codec, sys);
        // Answers the codec resolved off the assignment port: consensus
        // refusals, and assignments whose entry had already applied.
        for _ in 0..8 {
            if !codec::has_owed(&s.codec) || !surface::ready_to_send(&mut s.surface, sys) {
                break;
            }
            if let Some(out) = codec::next_owed(&mut s.codec) {
                if surface::send_outbound(&mut s.surface, sys, &out) {
                    codec::note_response_sent(&mut s.codec);
                }
            }
        }
        for _ in 0..8 {
            // Consume-gate: pulling an applied response retires its
            // correlation entry inside next_applied, so only pull one
            // while the surface can actually carry the ack out
            // (retry stash clear + egress writable).
            if !surface::ready_to_send(&mut s.surface, sys) {
                break;
            }
            match codec::next_applied(&mut s.codec, sys) {
                None => break,
                Some(out) => {
                    if surface::send_outbound(&mut s.surface, sys, &out) {
                        codec::note_response_sent(&mut s.codec);
                    }
                }
            }
        }

        let t1 = dev_micros(sys);
        s.comp_step[1].record(t1.wrapping_sub(t0));
        t0 = t1;

        // 2. throttle: credits, external proposals, metrics.
        throttle::drain_credits(&mut s.throttle, sys);
        for _ in 0..16 {
            match throttle::next_external(&mut s.throttle, sys, &mut frame) {
                None => break,
                Some(0) => {}
                Some(len) => {
                    if let Some(env) = throttle::on_proposal(&mut s.throttle, sys, &frame[..len]) {
                        reject_chain(s, sys, &env);
                    }
                }
            }
        }
        throttle::step_metrics(&mut s.throttle, sys);
        let t1 = dev_micros(sys);
        s.comp_step[2].record(t1.wrapping_sub(t0));
        t0 = t1;

        // 3. surface inbound loop, then its own post-routing work.
        for _ in 0..8 {
            match surface::next_request(&mut s.surface, sys, &mut frame) {
                surface::Inbound::Empty => break,
                surface::Inbound::Handled => {}
                surface::Inbound::Client { msg_type, len } => {
                    route_client(s, sys, codec::Origin::Wire, msg_type, len, &frame);
                }
                surface::Inbound::Oversize { conn_id } => {
                    let out = codec::reject_too_large(conn_id);
                    if surface::send_outbound(&mut s.surface, sys, &out) {
                        codec::note_response_sent(&mut s.codec);
                    }
                }
                surface::Inbound::ConnClosed { conn_id } => {
                    // Client conn closed: purge its correlation state
                    // so the reused conn_id can't route a later
                    // client's response to the dead (or wrong) socket.
                    codec::purge_conn(&mut s.codec, conn_id);
                }
            }
        }
        surface::finish_step(&mut s.surface, sys);
        let t1 = dev_micros(sys);
        s.comp_step[0].record(t1.wrapping_sub(t0));
        t0 = t1;

        // 4. pre-demuxed client_requests loop (codec-driven).
        for _ in 0..8 {
            match codec::next_client_request(&mut s.codec, sys, &mut frame) {
                codec::Pulled::Empty => break,
                codec::Pulled::Skipped => {}
                codec::Pulled::Frame(msg_type, len) => {
                    route_client(s, sys, codec::Origin::Client, msg_type, len, &frame);
                }
            }
        }

        s.comp_step[1].record(dev_micros(sys).wrapping_sub(t0));

        // Per-component step accounting (§8 rule 8): publish each
        // component's step-time histogram every second under its own
        // source id.
        let now = dev_millis(sys);
        if now.wrapping_sub(s.comp_step_last_ms) >= 1000 {
            s.comp_step_last_ms = now;
            const COMP_IDS: [u8; 3] = [
                wire::SOURCE_ID_SURFACE,
                wire::SOURCE_ID_CODEC,
                wire::SOURCE_ID_THROTTLE,
            ];
            for (h, &id) in s.comp_step.iter().zip(COMP_IDS.iter()) {
                h.emit(sys, s.throttle.out_metrics, id, 0);
            }
            wire_channels::emit_metrics(
                sys,
                s.throttle.out_metrics,
                wire::SOURCE_ID_SURFACE,
                0,
                &surface::samples(&s.surface),
            );
        }

        if let Some(report) = s.ring.due(sys, now, 1) {
            let node = ring_metrics::NODE;
            report.run(sys, 0, node, &throttle::samples(&s.throttle));
            report.run(sys, throttle::METRICS, node, &surface::samples(&s.surface));
            for (i, hist) in s.comp_step.iter().enumerate() {
                report.hist8(sys, throttle::METRICS + surface::METRICS + i, hist.counts());
            }
        }

        let work_after = surface::work_count(&s.surface)
            .wrapping_add(codec::work_count(&s.codec))
            .wrapping_add(throttle::work_count(&s.throttle));
        if work_after != work_before {
            dev_report_step_effect(sys, step_effect::WORK_DONE);
        }
        StepReturn::Continue
    }
}

/// Route one client record `[conn_id:u16 LE][body]`, its conn_id in
/// `origin`'s namespace, through the codec → throttle → codec → surface
/// chain. Cross-component order lives here, in the composition layer,
/// not in any component.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a valid
/// `&SyscallTable` per the module ABI.
unsafe fn route_client(
    s: &mut ModuleState,
    sys: &SyscallTable,
    origin: codec::Origin,
    msg_type: u8,
    len: usize,
    frame: &[u8; wal_frame::MAX_ENTRY_BODY],
) {
    let mut proposal = [0u8; wal_frame::MAX_ENTRY_BODY];
    match codec::on_request(
        &mut s.codec,
        sys,
        origin,
        msg_type,
        &frame[..len],
        &mut proposal,
    ) {
        codec::Route::Done => {}
        codec::Route::Respond(out) => {
            if surface::send_outbound(&mut s.surface, sys, &out) {
                codec::note_response_sent(&mut s.codec);
            }
        }
        codec::Route::Propose(plen) => {
            if let Some(env) = throttle::on_proposal(&mut s.throttle, sys, &proposal[..plen]) {
                reject_chain(s, sys, &env);
            }
        }
    }
}

/// Walk one throttle rejection back out: codec resolves the
/// correlation id to a conn_id and frames the wire reject; the
/// surface sends it.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a valid
/// `&SyscallTable` per the module ABI.
unsafe fn reject_chain(s: &mut ModuleState, sys: &SyscallTable, env: &[u8]) {
    if let Some(out) = codec::on_reject_internal(&mut s.codec, env) {
        if surface::send_outbound(&mut s.surface, sys, &out) {
            codec::note_response_sent(&mut s.codec);
        }
    }
}
