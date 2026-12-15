//! Admission — CP proof freshness, read gating and flow control.
//!
//! One graph module composed of three components (standards
//! `fluxor-modules.md` §8):
//!
//!   - [`proof_cache`] — CP proof Fresh/Cached/Stale/Expired ladder;
//!     publishes transitions and the strict-fallback signal.
//!   - [`read_gate`]   — standing linearizable-read permits while the
//!     cache is Fresh/Cached.
//!   - [`flow`]        — the credit controller: moves the entry and byte
//!     pools by the lag a leader reports, and publishes them.
//!
//! ## Dispatch table
//!
//! Components step in a fixed order; intra-step delivery order is
//! owned HERE and nowhere else:
//!
//!   1. `proof_cache` — drain proofs, evaluate the ladder; a
//!      transition delivers the new state into `read_gate` same-step.
//!      Bound (`proof_cache::step`): ≤8 frames per proof port
//!      latest-wins, one ladder evaluation, ≤1 transition emit.
//!   2. `read_gate`   — standing permit from the freshest state.
//!      Bound (`read_gate::step`): ≤1 permit emit.
//!   3. `flow`        — lag drain, controller sample, credit emit. Bound
//!      (`flow::step`): ≤8 lag frames; one sample + ≤1 credit emit on
//!      the sample tick; the gauges on the metrics tick.
//!
//! The dispatch table brackets every component step with `dev_micros`
//! reads and publishes a per-component step-time histogram each
//! second under the component's source id (`step_accounting`,
//! §8 rule 8).
//!
//! `proof` and `input` are the same contract on two attach points, as
//! are `cache_state` and `fresh_state` — deployments differ in which
//! name they wire, and both are part of the published surface.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../common/lag_shape.rs"]
pub mod lag_shape;
#[path = "../../common/ring_metrics.rs"]
pub mod ring_metrics;
#[path = "../../common/step_accounting.rs"]
pub mod step_accounting;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/wire.rs"]
pub mod wire;
#[path = "../../common/wire_channels.rs"]
pub mod wire_channels;

mod flow;
mod proof_cache;
mod read_gate;

fluxor_rt::define_params! {
    ModuleState;

    1, entry_credit_max, u16, 4096
        => |s, d, len| { s.flow.entry_credit_max = p_u16(d, len, 0, 4096) as i32; };

    2, byte_credit_max_kib, u16, 64
        => |s, d, len| {
            s.flow.byte_credit_max = i32::from(p_u16(d, len, 0, 64)) * 1024;
        };

    3, sample_period_ms, u16, 100
        => |s, d, len| { s.flow.sample_period_ms = p_u16(d, len, 0, 100).max(1); };

    // Optional wall-clock admission rate. Zero preserves the legacy absolute
    // pool publication contract; non-zero derives each published grant from
    // actual elapsed milliseconds, so adaptive scheduler cadence cannot alter
    // the configured requests/second.
    4, entry_rate_per_sec, u16, 0
        => |s, d, len| { s.flow.entry_rate_per_sec = p_u16(d, len, 0, 0) as u32; };

    5, fresh_threshold_s, u16, 60
        => |s, d, len| { s.proof_cache.fresh_threshold_ms = p_u16(d, len, 0, 60) as u64 * 1000; };

    6, grace_period_s, u16, 120
        => |s, d, len| { s.proof_cache.grace_period_ms = p_u16(d, len, 0, 120) as u64 * 1000; };

    // The lag, in entries, intake is steered to: below it the pools grow
    // back to their caps, above it they shrink towards their floors.
    7, lag_target, u16, 1024
        => |s, d, len| { s.flow.lag_target = u32::from(p_u16(d, len, 0, 1024)).max(1); };
    // How often, in milliseconds, this module reports its metrics on the
    // kernel telemetry ring. Costs nothing while nothing reads the ring.
    8, metrics_interval_ms, u16, 5000
        => |s, d, len| { s.ring.interval_ms = p_u16(d, len, 0, ring_metrics::INTERVAL_MS_DEFAULT); };
}

#[repr(C)]
struct ModuleState {
    syscalls: *const SyscallTable,
    proof_cache: proof_cache::ProofCache,
    read_gate: read_gate::ReadGate,
    flow: flow::Flow,

    /// Per-component step-time histograms (§8 rule 8), owned by the
    /// dispatch table: [proof_cache, read_gate, flow].
    comp_step: [step_accounting::CompStepHist; 3],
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

        proof_cache::init(&mut s.proof_cache, sys);
        read_gate::init(&mut s.read_gate);
        flow::init(&mut s.flow);

        // Port handles. Indices follow the manifest declaration order.
        s.proof_cache.in_proof = in_chan; // in[0] proof
        s.proof_cache.in_input = dev_channel_port(sys, 0, 1);
        s.flow.in_lag = dev_channel_port(sys, 0, 2);
        s.proof_cache.out_cache_state = out_chan; // out[0] cache_state
        s.proof_cache.out_fresh_state = dev_channel_port(sys, 1, 1);
        s.proof_cache.out_fallback = dev_channel_port(sys, 1, 2);
        s.read_gate.out_permits = dev_channel_port(sys, 1, 3);
        s.flow.out_credits = dev_channel_port(sys, 1, 4);
        s.flow.out_metrics = dev_channel_port(sys, 1, 5);

        s.comp_step = [step_accounting::CompStepHist::new(); 3];
        s.comp_step_last_ms = 0;
        s.ring = ring_metrics::RingClock::new();

        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
            flow::arm_pools(&mut s.flow);
        }

        dev_log(sys, 3, b"[proof] init".as_ptr(), 12);
        dev_log(sys, 3, b"[rgate] init".as_ptr(), 12);
        dev_log(sys, 3, b"[flow] init".as_ptr(), 11);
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
        // The read gate's standing permit is a level, re-sent every step,
        // so it is not counted as work.
        let work_before =
            proof_cache::work_count(&s.proof_cache).wrapping_add(flow::work_count(&s.flow));

        // Dispatch table — see the module header for the ordering
        // contract.
        // Cross-component routing owned here: a proof-cache state
        // transition is delivered to the read gate same-step, before
        // the gate evaluates its standing permit.
        let mut t0 = dev_micros(sys);
        if let Some(state) = proof_cache::step(&mut s.proof_cache, sys, now) {
            read_gate::on_cache_state(&mut s.read_gate, state);
        }
        let t1 = dev_micros(sys);
        s.comp_step[0].record(t1.wrapping_sub(t0));
        t0 = t1;
        read_gate::step(&mut s.read_gate, sys);
        let t1 = dev_micros(sys);
        s.comp_step[1].record(t1.wrapping_sub(t0));
        t0 = t1;
        flow::step(&mut s.flow, sys, now);
        s.comp_step[2].record(dev_micros(sys).wrapping_sub(t0));

        // Per-component step accounting (§8 rule 8): publish each
        // component's step-time histogram every second under its own
        // source id.
        if now.wrapping_sub(s.comp_step_last_ms) >= 1000 {
            s.comp_step_last_ms = now;
            const COMP_IDS: [u8; 3] = [
                wire::SOURCE_ID_PROOF_CACHE,
                wire::SOURCE_ID_READ_GATE,
                wire::SOURCE_ID_FLOW,
            ];
            for (h, &id) in s.comp_step.iter().zip(COMP_IDS.iter()) {
                h.emit(sys, s.flow.out_metrics, id, 0);
            }
        }
        if let Some(report) = s.ring.due(sys, now, 1) {
            report.run(sys, 0, ring_metrics::NODE, &flow::samples(&mut s.flow, now));
            for (i, hist) in s.comp_step.iter().enumerate() {
                report.hist8(sys, flow::METRICS + i, hist.counts());
            }
        }
        let work_after =
            proof_cache::work_count(&s.proof_cache).wrapping_add(flow::work_count(&s.flow));
        if work_after != work_before {
            dev_report_step_effect(sys, step_effect::WORK_DONE);
        }
        StepReturn::Continue
    }
}
