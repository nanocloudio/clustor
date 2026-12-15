//! flow — credit controller for admission control.
//!
//! Takes the lag a leader reports on `lag`, moves a credit pool by it
//! ([`lag_shape::Shaper`]), and publishes the pool on `credits` for the
//! gateway's throttle. With `entry_rate_per_sec` set the pool scales that
//! rate instead of being the grant itself.

use super::abi::SyscallTable;
use super::lag_shape::{LagWindow, Shaper};
use super::{wire, wire_channels};

const METRICS_INTERVAL_MS: u64 = 1000;

/// The byte pool's floor: room for any one proposal, so a pool cut by lag
/// slows large bodies and never refuses them outright.
const BYTE_FLOOR: i32 = 4096;

#[repr(C)]
pub struct Flow {
    pub in_lag: i32,      // in: MSG_LAG_SIGNAL from consensus
    pub out_credits: i32, // out: ThrottleCredits / ThrottleRefill
    pub out_metrics: i32, // out: MetricsPayload

    shaper: Shaper,
    lag: LagWindow,

    // The credits last published.
    entry_credits: i32,
    byte_credits: i32,
    pub entry_credit_max: i32,
    pub byte_credit_max: i32,
    pub entry_rate_per_sec: u32,
    entry_rate_remainder: u64,
    /// The lag, in entries, the pool is steered to.
    pub lag_target: u32,

    // Timing
    pub sample_period_ms: u16,
    last_sample_ms: u64,
    last_metrics_ms: u64,

    /// Lag frames consumed (step effect; the periodic credit refill is
    /// not work).
    work: u32,

    msg_buf: [u8; 32],
}

/// Work done so far, for the step-effect report.
pub fn work_count(f: &Flow) -> u32 {
    f.work
}

pub unsafe fn init(f: &mut Flow) {
    f.in_lag = -1;
    f.out_credits = -1;
    f.out_metrics = -1;
    f.work = 0;
    f.lag = LagWindow::new();
    f.entry_credit_max = 4096;
    f.byte_credit_max = 64 * 1024;
    f.entry_rate_per_sec = 0;
    f.entry_rate_remainder = 0;
    f.lag_target = 1024;
    f.sample_period_ms = 100;
    f.last_sample_ms = 0;
    f.last_metrics_ms = 0;
    f.msg_buf = [0; 32];
    arm_pools(f);
}

/// Re-arm the credit pools after params land: pools start at their
/// configured caps.
pub fn arm_pools(f: &mut Flow) {
    f.shaper = Shaper::new(f.entry_credit_max);
    f.entry_credits = f.entry_credit_max;
    f.byte_credits = f.byte_credit_max;
}

/// Per-step bound: ≤8 lag frames drained; one controller sample + one
/// credit emit on the sample tick; the gauges on the metrics tick.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Flow` and supply a valid
/// `&SyscallTable` per the module ABI.
pub unsafe fn step(f: &mut Flow, sys: &SyscallTable, now: u64) {
    if f.in_lag >= 0 {
        for _ in 0..8 {
            let Some((msg_type, plen)) = wire_channels::next_msg(sys, f.in_lag, &mut f.msg_buf)
            else {
                break;
            };
            f.work = f.work.wrapping_add(1);
            if msg_type != wire::MSG_LAG_SIGNAL {
                continue;
            }
            if let Some((replication, durability)) =
                wire::decode_lag_signal(&f.msg_buf[..plen as usize])
            {
                f.lag.observe(now, replication.max(durability));
            }
        }
    }

    if now.wrapping_sub(f.last_sample_ms) >= u64::from(f.sample_period_ms) {
        let elapsed_ms = now.wrapping_sub(f.last_sample_ms).max(1);
        f.last_sample_ms = now;
        let pool = f.shaper.sample(f.lag.worst(now), f.lag_target);
        if f.entry_rate_per_sec > 0 {
            publish_refill(f, sys, elapsed_ms);
        } else {
            publish_pool(f, sys, pool);
        }
    }

    emit_metrics(f, sys, now);
}

/// Publish the pool as an absolute grant.
unsafe fn publish_pool(f: &mut Flow, sys: &SyscallTable, pool: i32) {
    f.entry_credits = pool;
    f.byte_credits = (f.shaper.scale(f.byte_credit_max.max(0) as u64) as i32)
        .max(BYTE_FLOOR.min(f.byte_credit_max));
    if f.out_credits < 0 || !wire_channels::writable(sys, f.out_credits) {
        return;
    }
    let mut buf = [0u8; 8];
    wire::encode_credits(&mut buf, f.entry_credits, f.byte_credits);
    wire_channels::channel_write_msg(sys, f.out_credits, wire::MSG_THROTTLE_CREDITS, &buf);
}

/// Publish this interval's share of the configured rate, scaled by the
/// pool. Sub-credit thousandths carry across intervals, so the long-run
/// rate is exact for short and irregular samples. The rate governs this
/// profile: bytes are granted in full.
unsafe fn publish_refill(f: &mut Flow, sys: &SyscallTable, elapsed_ms: u64) {
    let numer = f
        .shaper
        .scale(u64::from(f.entry_rate_per_sec).saturating_mul(elapsed_ms))
        .saturating_add(f.entry_rate_remainder);
    f.entry_credits = (numer / 1000).min(f.entry_credit_max.max(0) as u64) as i32;
    f.entry_rate_remainder = numer % 1000;
    f.byte_credits = f.byte_credit_max;
    if f.out_credits < 0 || !wire_channels::writable(sys, f.out_credits) {
        return;
    }
    let mut buf = [0u8; wire::THROTTLE_REFILL_LEN];
    wire::encode_throttle_refill(
        &mut buf,
        f.entry_credits,
        f.byte_credits,
        f.entry_credit_max,
        f.byte_credit_max,
    );
    wire_channels::channel_write_msg(sys, f.out_credits, wire::MSG_THROTTLE_REFILL, &buf);
}

/// Readings in [`samples`].
pub const METRICS: usize = 3;

/// What this component reports, in the order the manifest lists it. The
/// metrics channel and the telemetry ring both publish this.
#[must_use]
pub fn samples(f: &mut Flow, now: u64) -> [(u16, u8, i64); METRICS] {
    let kg = wire::METRIC_KIND_GAUGE;
    [
        (
            wire::metric_ids::FLOW_ENTRY_CREDITS,
            kg,
            i64::from(f.entry_credits),
        ),
        (
            wire::metric_ids::FLOW_BYTE_CREDITS,
            kg,
            i64::from(f.byte_credits),
        ),
        (wire::metric_ids::FLOW_LAG, kg, i64::from(f.lag.worst(now))),
    ]
}

/// Emit the entry/byte credit-pool depths as typed gauges. Node-level
/// component, so partition_id is 0. Dropped under backpressure.
unsafe fn emit_metrics(f: &mut Flow, sys: &SyscallTable, now: u64) {
    if f.out_metrics < 0 {
        return;
    }
    if now.wrapping_sub(f.last_metrics_ms) < METRICS_INTERVAL_MS {
        return;
    }
    f.last_metrics_ms = now;
    wire_channels::emit_metrics(
        sys,
        f.out_metrics,
        wire::SOURCE_ID_FLOW,
        0,
        &samples(f, now),
    );
}
