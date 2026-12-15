//! Operations — admin admission, workflows, telemetry aggregation and
//! the HTTP diagnostic surface.
//!
//! One graph module composed of four components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`rbac`]      — role-based admission for admin commands.
//!   - [`admin`]     — idempotency-keyed admin workflows → raft.
//!   - [`telemetry`] — metrics fan-in, readiness, /metrics export.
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
//!   1. `telemetry` — drain ingest, recompute readiness, emit tick.
//!      (Heaviest single step on the emit tick: one global + up to 32
//!      per-module histogram scrapes, export ≤ 7400 B.)
//!   2. on an emit tick: refresh the http caches from telemetry's
//!      snapshot values.
//!   3. `rbac`  — identity bindings, then the wire admin-command
//!      loop (≤4): each authorized envelope delivers into `admin`
//!      same-step, here.
//!   4. `admin` — apply acknowledgements, direct-inject commands.
//!   5. `http`  — proposal feedback loops (assignments, ≤8
//!      rejections, ≤16 applies, one expiry — each pull gated on
//!      `http::ready_to_answer`, which first places any record the
//!      `response_out` port had no room for), self-telemetry into
//!      `telemetry`.
//!   6. `http` `request_in` loop (≤8) — exchange request records,
//!      each pull likewise gated; answers egress on `response_out`.
//!
//! Per-component step bounds are documented on each component's
//! `step`; the sum stays well inside the runtime step guard.
//!
//! The dispatch table brackets each section with `dev_micros` reads
//! and hands a per-component step-time histogram to the in-module
//! telemetry component each second under the component's source id
//! (`step_accounting`, §8 rule 8); a section's routing chains bill
//! the section's driving component.
//!
//! ## The kernel's step times
//!
//! With `kernel_steps` set (the default) the telemetry component also
//! scrapes the kernel scheduler's step-time histograms, global and per
//! module, which takes the `monitor` grant. The grant is declared for that
//! value of the parameter alone. A workload may hold no such grant, so a
//! graph meant to run as one sets `kernel_steps: 0` and then claims none.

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
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

mod admin;
mod partitions;
mod rbac;
mod telemetry;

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

    4, emit_interval_ms, u16, 1000
        => |s, d, len| { s.telemetry.emit_interval_ms = p_u16(d, len, 0, 1000) as u64; };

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
    // Scrape the kernel scheduler's step-time histograms into `/metrics`
    // (1), under the `monitor` grant. 0 claims no grant, which is what lets
    // a workload run the graph; the global histogram's records are then
    // empty and there are no per-module ones.
    14, kernel_steps, u8, 1
        => |s, d, len| { s.telemetry.kernel_steps = p_u8(d, len, 0, 1) != 0; };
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
    telemetry: telemetry::Telemetry,
    #[cfg(feature = "http")]
    http: http::Http,

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [telemetry, rbac, admin, http]. The headless
    /// variant leaves the http entry idle. Each dispatch section is
    /// charged to its driving component; routing chains bill the
    /// section owner. Delivered message-shaped to the in-module
    /// telemetry component on a 1 s tick.
    comp_step: [step_accounting::CompStepHist; 4],
    comp_step_last_ms: u64,
    ring: ring_metrics::RingClock,
}

fluxor_rt::module_facts! { state: ModuleState }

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
        telemetry::init(&mut s.telemetry, sys);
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
        s.telemetry.in_ingest = dev_channel_port(sys, 0, 4);
        s.admin.out_responses = out_chan; // out[0] responses
        s.rbac.out_denied = dev_channel_port(sys, 1, 1);
        s.rbac.out_audit = dev_channel_port(sys, 1, 2);
        s.admin.out_raft = dev_channel_port(sys, 1, 3);
        s.admin.out_proposal = dev_channel_port(sys, 1, 4);
        s.telemetry.out_readyz = dev_channel_port(sys, 1, 5);
        s.telemetry.out_why = dev_channel_port(sys, 1, 6);
        s.telemetry.out_export = dev_channel_port(sys, 1, 7);
        s.rbac.out_authorized = dev_channel_port(sys, 1, 9);
        // Index 11: `migration_cmd`, declared last in the manifest so
        // no existing output index shifted.
        s.admin.out_migration = dev_channel_port(sys, 1, 11);
        // Index 12: `admin_answers`, appended after it.
        s.admin.out_answers = dev_channel_port(sys, 1, 12);
        #[cfg(feature = "http")]
        {
            s.http.in_proposal_assigned = dev_channel_port(sys, 0, 5);
            s.http.in_applied = dev_channel_port(sys, 0, 6);
            s.http.in_proposal_rejected = dev_channel_port(sys, 0, 7);
            s.http.in_request = dev_channel_port(sys, 0, 8);
            s.http.out_proposal = dev_channel_port(sys, 1, 8);
            s.http.out_response = dev_channel_port(sys, 1, 10);
        }

        s.comp_step = [step_accounting::CompStepHist::new(); 4];
        s.comp_step_last_ms = 0;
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
        dev_log(sys, 3, b"[tele] init".as_ptr(), 11);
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
        telemetry::step(&mut s.telemetry, sys, now);

        #[cfg(feature = "http")]
        if telemetry::emitted(&s.telemetry) {
            let (ready, export) = telemetry::snapshot(&s.telemetry);
            let why = telemetry::why_body(&s.telemetry);
            http::cache_export(&mut s.http, ready, &why, export);
        }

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

        admin::step(&mut s.admin, sys, now);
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
            if let Some(samples) = http::take_metrics(&mut s.http, now) {
                for &(metric_id, kind, value) in samples.iter() {
                    telemetry::on_typed_sample(
                        &mut s.telemetry,
                        wire::SOURCE_ID_HTTP,
                        0,
                        metric_id,
                        kind,
                        value,
                        now,
                    );
                }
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

        // Per-component step accounting (§8 rule 8): hand each
        // component's cumulative step-time buckets straight to the
        // in-module telemetry component every second.
        if now.wrapping_sub(s.comp_step_last_ms) >= 1000 {
            s.comp_step_last_ms = now;
            const COMP_IDS: [u8; 4] = [
                wire::SOURCE_ID_TELEMETRY,
                wire::SOURCE_ID_RBAC,
                wire::SOURCE_ID_ADMIN,
                wire::SOURCE_ID_HTTP,
            ];
            let present: usize = if cfg!(feature = "http") { 4 } else { 3 };
            for (c, &comp_id) in COMP_IDS.iter().enumerate().take(present) {
                let cum = s.comp_step[c].cumulative();
                for (i, &v) in cum.iter().enumerate() {
                    telemetry::on_typed_sample(
                        &mut s.telemetry,
                        comp_id,
                        0,
                        wire::hist::COMP_STEP_BASE + i as u16,
                        wire::METRIC_KIND_HISTOGRAM,
                        v,
                        now,
                    );
                }
            }
        }

        if let Some(report) = s.ring.due(sys, now, 1) {
            let node = ring_metrics::NODE;
            report.run(sys, 0, node, &telemetry::samples(&s.telemetry));
            // The http readings come last, so the headless variant's
            // positions are the same without them.
            for (i, hist) in s.comp_step.iter().enumerate() {
                report.hist8(sys, telemetry::METRICS + i, hist.counts());
            }
            #[cfg(feature = "http")]
            report.run(
                sys,
                telemetry::METRICS + s.comp_step.len(),
                node,
                &http::samples(&s.http),
            );
        }

        #[cfg(feature = "http")]
        if http::take_worked(&mut s.http) {
            return StepReturn::Burst;
        }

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
/// rbac judges, authorized envelopes deliver to `admin`, and the
/// telemetry envelope counter ticks — cross-component order owned
/// here, in the composition layer.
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
        admin::on_command(&mut s.admin, sys, now, &env[..len], admin_origin(origin));
    }
    telemetry::on_legacy_envelope(&mut s.telemetry);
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
    match http::on_request(
        &mut s.http,
        sys,
        id,
        method,
        &path[..path_len],
        &body[..body_len],
    ) {
        http::ReqOut::Done => {}
        http::ReqOut::Status => {
            let p = &s.telemetry.partitions;
            http::finish_status(&mut s.http, sys, id, |out| status::render(p, now, out));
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
            };
            http::finish_admin(&mut s.http, sys, id, admission, now);
        }
    }
}
