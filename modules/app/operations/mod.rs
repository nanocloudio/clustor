//! Operations — admin admission, workflows, readiness and the HTTP
//! diagnostic surface.
//!
//! One graph module composed of four components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`rbac`]      — role-based admission for admin commands.
//!   - [`admin`]     — idempotency-keyed admin workflows → raft.
//!   - [`health`]    — what each hosted partition reports, and readiness.
//!   - [`http`]      — diagnostic + write-bridge request handling
//!     (`http` feature). HTTP mechanics live outside
//!     the module: wave's `http` server parses the
//!     wire and is the requester of an exchange
//!     (SDK `contracts/exchange.rs`) whose provider is
//!     this component — request records on
//!     `request_in`, answers on `response_out`.
//!
//! Every admin command — wire or HTTP — is admitted through the rbac
//! component; there is no path around it. The `headless` variant
//! carries no HTTP surface at all: the `http` component is compiled
//! out and its ports are absent from the manifest.
//!
//! ## Dispatch table
//!
//! Components step in a fixed order; intra-step delivery order is
//! owned HERE and nowhere else. Components never call each other:
//! each returns message-shaped records (requests, verdicts, staged
//! responses) and the routing between them — request → http,
//! admin envelope → rbac → admin — happens in `module_step`'s loops
//! (standards fluxor-modules.md §8):
//!
//!   1. `health` — take in partition and timing state.
//!   2. `rbac`   — identity bindings, then the wire admin-command
//!      loop (≤4): each authorized envelope delivers into `admin`
//!      same-step, here.
//!   3. `admin`  — apply acknowledgements, direct-inject commands.
//!   4. `http`   — proposal feedback loops (assignments, ≤8
//!      rejections, ≤16 applies, one expiry — each pull gated on
//!      `http::ready_to_answer`, which first places any record the
//!      `response_out` port had no room for).
//!   5. `http` `request_in` loop (≤8) — exchange request records,
//!      each pull likewise gated; answers egress on `response_out`.
//!
//! Per-component step bounds are documented on each component's
//! `step`; the sum stays well inside the runtime step guard.
//!
//! The dispatch table brackets each section with `dev_micros` reads and
//! reports a step-time histogram per component on the telemetry ring
//! (`step_accounting`, §8 rule 8); a section's routing chains bill the
//! section's driving component.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/http_admin.rs"]
pub mod http_admin;
#[path = "../../common/peer_policy.rs"]
pub mod peer_policy;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/step_accounting.rs"]
pub mod step_accounting;
#[cfg(feature = "http")]
#[path = "../../common/surface.rs"]
pub mod surface;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/wake.rs"]
pub mod wake;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;
use wake::Wake;

mod admin;
mod health;
mod partitions;
mod rbac;

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
mod status;

fluxor_rt::define_params! {
    ModuleState;

    1, admin_svid_prefix, blob, 0
        => |s, d, len| {
            let take = (len as usize).min(rbac::SVID_PREFIX_MAX);
            for i in 0..take { s.rbac.admin_prefix[i] = *d.add(i); }
            s.rbac.admin_prefix_len = take as u8;
        };

    2, observer_svid_prefix, blob, 0
        => |s, d, len| {
            let take = (len as usize).min(rbac::SVID_PREFIX_MAX);
            for i in 0..take { s.rbac.observer_prefix[i] = *d.add(i); }
            s.rbac.observer_prefix_len = take as u8;
        };

    // The role of a caller no identity vouches for (every HTTP-origin
    // command; wire commands with `identity` unwired). Observer by
    // default: a graph that wants unauthenticated admin sets operator
    // (1) explicitly, and the module warns at boot when it does.
    3, default_role, u8, rbac::ROLE_OBSERVER
        => |s, d, len| { s.rbac.default_role = p_u8(d, len, 0, rbac::ROLE_OBSERVER); };

    // How often, in milliseconds, the `readyz` and `why` outputs are said.
    4, emit_interval_ms, u16, 1000
        => |s, d, len| { s.health.emit_interval_ms = u64::from(p_u16(d, len, 0, health::EMIT_INTERVAL_MS_DEFAULT)); };

    // Key fingerprints granted a role on the wire admin path: SHA-256 of
    // the subject public key, 64 hex characters, as the `identity` input
    // reports it. A key pinned here outranks any name rule.
    5, operator_key0, str, 0
        => |s, d, len| { pin_operator(s, d, len); };
    6, operator_key1, str, 0
        => |s, d, len| { pin_operator(s, d, len); };
    7, operator_key2, str, 0
        => |s, d, len| { pin_operator(s, d, len); };
    8, operator_key3, str, 0
        => |s, d, len| { pin_operator(s, d, len); };
    9, observer_key0, str, 0
        => |s, d, len| { pin_observer(s, d, len); };
    10, observer_key1, str, 0
        => |s, d, len| { pin_observer(s, d, len); };
    11, observer_key2, str, 0
        => |s, d, len| { pin_observer(s, d, len); };
    12, observer_key3, str, 0
        => |s, d, len| { pin_observer(s, d, len); };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    13, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

unsafe fn pin_operator(s: &mut ModuleState, d: *const u8, len: usize) {
    if !d.is_null() {
        let hex = core::slice::from_raw_parts(d, len);
        rbac::pin_role_key(&mut s.rbac.operator_keys, &mut s.rbac.operator_keys_n, hex);
    }
}

unsafe fn pin_observer(s: &mut ModuleState, d: *const u8, len: usize) {
    if !d.is_null() {
        let hex = core::slice::from_raw_parts(d, len);
        rbac::pin_role_key(&mut s.rbac.observer_keys, &mut s.rbac.observer_keys_n, hex);
    }
}

/// Compile-time bound on `ModuleState`, mostly its frame and export buffers.
/// The kernel allocates module state from its declared size and no linker
/// output shows it, so growth is caught here. A little above the actual
/// size (94_656, and 44_680 without HTTP B): fields fit, another table does not.
const STATE_FOOTPRINT_BUDGET: usize = if cfg!(feature = "http") {
    96 * 1024
} else {
    48 * 1024
};
const _: () = assert!(
    core::mem::size_of::<ModuleState>() <= STATE_FOOTPRINT_BUDGET,
    "ModuleState exceeds STATE_FOOTPRINT_BUDGET",
);

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,

    rbac: rbac::Rbac,
    admin: admin::Admin,
    health: health::Health,
    #[cfg(feature = "http")]
    http: http::Http,

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [health, rbac, admin, http]. The headless
    /// variant leaves the http entry idle. Each dispatch section is
    /// charged to its driving component; routing chains bill the
    /// section owner.
    comp_step: [step_accounting::CompStepHist; 4],
    ring: ring_metrics::RingClock,
}

#[cfg(feature = "http")]
fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        out 0 RESPONSES_MAX_RECORD = wire::ENVELOPE_HDR + admin::ANSWER_LEN,
        out 3 RAFT_COMMANDS_MAX_RECORD = wire::PARTITIONED_HDR + admin::ENV_BUF,
        out 4 RAFT_PROPOSAL_MAX_RECORD = wire::ENVELOPE_HDR + admin::CMD_MAX - 1,
        out 7 PROPOSAL_MAX_RECORD = wire::ENVELOPE_HDR + http::CORR_ID_LEN + http::MAX_EXT_BODY,
        out 8 AUTHORIZED_MAX_RECORD = wire::ENVELOPE_HDR + admin::ENV_BUF,
        out 9 RESPONSE_OUT_MAX_RECORD = abi::contracts::exchange::RECORD_MAX,
        out 11 ADMIN_ANSWERS_MAX_RECORD = wire::ENVELOPE_HDR + admin::ANSWER_LEN,
    ],
}
// The headless build has no `proposal` or `response_out` port.
#[cfg(not(feature = "http"))]
fluxor_rt::module_facts! {
    state: ModuleState,
    records: [
        out 0 RESPONSES_MAX_RECORD = wire::ENVELOPE_HDR + admin::ANSWER_LEN,
        out 3 RAFT_COMMANDS_MAX_RECORD = wire::PARTITIONED_HDR + admin::ENV_BUF,
        out 4 RAFT_PROPOSAL_MAX_RECORD = wire::ENVELOPE_HDR + admin::CMD_MAX - 1,
        out 8 AUTHORIZED_MAX_RECORD = wire::ENVELOPE_HDR + admin::ENV_BUF,
        out 11 ADMIN_ANSWERS_MAX_RECORD = wire::ENVELOPE_HDR + admin::ANSWER_LEN,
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

        rbac::init(&mut s.rbac);
        admin::init(&mut s.admin);
        health::init(&mut s.health);
        #[cfg(feature = "http")]
        http::init(&mut s.http);

        // Port handles. Indices follow the manifest declaration order;
        // the headless variant omits the HTTP ports and leaves their
        // indices as holes, so every index below is stable across
        // variants.
        s.rbac.in_requests = in_chan; // in[0] admin_req
        s.rbac.in_identity = dev_channel_port(sys, 0, 1);
        s.admin.in_applied = dev_channel_port(sys, 0, 2);
        s.admin.in_requests = dev_channel_port(sys, 0, 3);
        s.health.in_state = dev_channel_port(sys, 0, 4);
        s.admin.out_responses = out_chan; // out[0] responses
        s.rbac.out_denied = dev_channel_port(sys, 1, 1);
        s.rbac.out_audit = dev_channel_port(sys, 1, 2);
        s.admin.out_raft = dev_channel_port(sys, 1, 3);
        s.admin.out_proposal = dev_channel_port(sys, 1, 4);
        s.health.out_readyz = dev_channel_port(sys, 1, 5);
        s.health.out_why = dev_channel_port(sys, 1, 6);
        s.rbac.out_authorized = dev_channel_port(sys, 1, 8);
        s.admin.out_migration = dev_channel_port(sys, 1, 10);
        s.admin.out_answers = dev_channel_port(sys, 1, 11);
        #[cfg(feature = "http")]
        {
            s.http.in_proposal_assigned = dev_channel_port(sys, 0, 5);
            s.http.in_applied = dev_channel_port(sys, 0, 6);
            s.http.in_proposal_rejected = dev_channel_port(sys, 0, 7);
            s.http.in_request = dev_channel_port(sys, 0, 8);
            s.http.out_proposal = dev_channel_port(sys, 1, 7);
            s.http.out_response = dev_channel_port(sys, 1, 9);
        }

        s.comp_step = [step_accounting::CompStepHist::new(); 4];
        s.ring = ring_metrics::RingClock::new();

        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }

        dev_log(sys, 3, b"[rbac] init".as_ptr(), 11);
        #[cfg(feature = "http")]
        let http_wired = s.http.in_request >= 0;
        #[cfg(not(feature = "http"))]
        let http_wired = false;
        if rbac::unauthenticated_operator(&s.rbac, http_wired) {
            let m = b"[rbac] WARN default_role=operator: admin is unauthenticated";
            dev_log(sys, 2, m.as_ptr(), m.len());
        }
        dev_log(sys, 3, b"[admin] init".as_ptr(), 12);
        dev_log(sys, 3, b"[health] init".as_ptr(), 13);
        #[cfg(feature = "http")]
        dev_log(sys, 3, b"[http] init".as_ptr(), 11);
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
        let now = dev_millis(sys);

        // Dispatch table — see the module header for the ordering
        // contract. All cross-component routing lives in these loops.
        let mut t0 = dev_micros(sys);
        health::step(&mut s.health, sys, now);

        let t1 = dev_micros(sys);
        s.comp_step[0].record(t1.wrapping_sub(t0));
        t0 = t1;

        // rbac: identity bindings, then the wire admin-command loop.
        rbac::step(&mut s.rbac, sys);
        let mut env = [0u8; 1024];
        for _ in 0..4 {
            match rbac::next_wire_command(&mut s.rbac, sys, &mut env) {
                rbac::Pulled::Empty => break,
                rbac::Pulled::Skipped => {}
                rbac::Pulled::Command(len) => {
                    route_admin(s, sys, now, rbac::Origin::Wire, len, &env);
                }
            }
        }

        let t1 = dev_micros(sys);
        s.comp_step[1].record(t1.wrapping_sub(t0));
        t0 = t1;

        admin::step(&mut s.admin, sys, now, &s.health.partitions);
        s.comp_step[2].record(dev_micros(sys).wrapping_sub(t0));

        #[cfg(feature = "http")]
        {
            // http: own drains, then the answer-producing feedback
            // loops — each pull gated on `ready_to_answer`, so
            // feedback is consumed only with nothing already owed.
            let t0 = dev_micros(sys);
            http::step(&mut s.http, sys);
            for _ in 0..8 {
                if !http::ready_to_answer(&mut s.http, sys) {
                    break;
                }
                match http::next_rejection(&mut s.http, sys) {
                    http::Feedback::Empty => break,
                    http::Feedback::Handled => {}
                }
            }
            for _ in 0..16 {
                if !http::ready_to_answer(&mut s.http, sys) {
                    break;
                }
                match http::next_applied(&mut s.http, sys) {
                    http::Feedback::Empty => break,
                    http::Feedback::Handled => {}
                }
            }
            while http::ready_to_answer(&mut s.http, sys) {
                let Some((seq, status)) = admin::take_http_answer(&mut s.admin) else {
                    break;
                };
                http::on_admin_answer(&mut s.http, sys, seq, status);
            }
            if http::ready_to_answer(&mut s.http, sys) {
                http::expire_step(&mut s.http, sys, now);
            }
            // Exchange request records off `request_in`. Gated like the
            // feedback loops — a request is never consumed while an
            // answer is still owed, so the server feels the
            // backpressure instead of an answer being lost.
            //
            // Deferred answers need no connection-boundary purge: the
            // exchange id the server chose names one request, so a late
            // answer cannot match a recycled connection, and the 10 s
            // proposal timeout frees the slots.
            let mut ext = http::ExtReq::new();
            for _ in 0..8 {
                if !http::ready_to_answer(&mut s.http, sys) {
                    break;
                }
                match http::next_external_request(&mut s.http, sys, &mut ext) {
                    http::ExtPulled::Empty => break,
                    http::ExtPulled::Skipped => {}
                    http::ExtPulled::Request => route_http_request(
                        s,
                        sys,
                        now,
                        ext.id,
                        ext.method,
                        ext.path_len as usize,
                        ext.body_len as usize,
                        &ext.path,
                        &ext.body,
                    ),
                }
            }

            s.comp_step[3].record(dev_micros(sys).wrapping_sub(t0));
        }

        if let Some(report) = s.ring.due(sys, now, 1) {
            // The http readings come last, so the headless variant's
            // positions are the same without them.
            for (i, hist) in s.comp_step.iter().enumerate() {
                report.hist8(sys, i, hist.counts());
            }
            #[cfg(feature = "http")]
            report.run(
                sys,
                s.comp_step.len(),
                ring_metrics::NODE,
                &http::samples(&s.http),
            );
        }

        // A record `out_response` can never carry: holding it would wait
        // for a drain that cannot help.
        #[cfg(feature = "http")]
        if http::refused(&s.http) != 0 {
            return StepReturn::error(http::refused(&s.http));
        }
        #[cfg(feature = "http")]
        if http::take_worked(&mut s.http) {
            return StepReturn::Burst;
        }

        // The health line's clock, the http surface's next expiry while it
        // can answer (a held answer steps this module when its port
        // drains), and the metrics round.
        let mut w = Wake::new(now);
        if let Some(at) = health::next_emit_at(&s.health) {
            w.at(at);
        }
        #[cfg(feature = "http")]
        if http::ready_to_answer(&mut s.http, sys) {
            if let Some(at) = http::next_expiry_at(&s.http) {
                w.at(at);
            }
        }
        if let Some(at) = s.ring.due_at(sys) {
            w.at(at);
        }
        w.arm(sys);
        StepReturn::Continue
    }
}

/// Where the admin component answers a command from `origin`.
fn admin_origin(origin: rbac::Origin) -> u8 {
    match origin {
        rbac::Origin::Wire => admin::ORIGIN_CLIENT,
        #[cfg(feature = "http")]
        rbac::Origin::Http => admin::ORIGIN_HTTP,
    }
}

/// Route one admin envelope through the single admission point:
/// rbac judges and authorized envelopes deliver to `admin` —
/// cross-component order owned here, in the composition layer.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a valid
/// `&SyscallTable` per the module ABI.
unsafe fn route_admin(
    s: &mut ModuleState,
    sys: &SyscallTable,
    now: u64,
    origin: rbac::Origin,
    len: usize,
    env: &[u8],
) -> bool {
    let authorized = rbac::evaluate(&mut s.rbac, sys, origin, &env[..len]);
    if authorized {
        admin::on_command(
            &mut s.admin,
            sys,
            now,
            &s.health.partitions,
            &env[..len],
            admin_origin(origin),
        );
    }
    authorized
}

/// Route one parsed HTTP request through `http::on_request`, then
/// walk its outcome: replies egress inside the call, and admin
/// envelopes run through [`route_admin`] before `http::finish_admin`
/// completes the reply.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut ModuleState` and a valid
/// `&SyscallTable` per the module ABI.
#[cfg(feature = "http")]
#[allow(
    clippy::too_many_arguments,
    reason = "flat request parts avoid a borrowed struct"
)]
unsafe fn route_http_request(
    s: &mut ModuleState,
    sys: &SyscallTable,
    now: u64,
    id: abi::contracts::exchange::ExchangeId,
    method: u8,
    path_len: usize,
    body_len: usize,
    path: &[u8],
    body: &[u8],
) {
    let health = health::verdict(&s.health, now);
    match http::on_request(
        &mut s.http,
        sys,
        id,
        method,
        &path[..path_len],
        &body[..body_len],
        health,
    ) {
        http::ReqOut::Done => {}
        http::ReqOut::Status { from } => {
            let p = &s.health.partitions;
            http::finish_status(&mut s.http, sys, id, |out| {
                status::render(p, now, from, out)
            });
        }
        http::ReqOut::Admin { op_code, len } => {
            let mut env = [0u8; 1024];
            let src = http::admin_env(&s.http, len);
            env[..src.len()].copy_from_slice(src);
            let authorized = route_admin(s, sys, now, rbac::Origin::Http, len as usize, &env);
            let admission = http::AdminAdmission {
                op_code,
                authorized,
                observable: admin::outcomes_observable(&s.admin),
                answered: admin::take_http_answer_to(
                    &mut s.admin,
                    u16::from_le_bytes([env[0], env[1]]),
                ),
            };
            http::finish_admin(&mut s.http, sys, id, admission, now);
        }
    }
}
