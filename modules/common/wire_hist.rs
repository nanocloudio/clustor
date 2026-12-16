//! Fixed-bucket histogram ladders.
//!
//! Inclusive upper bounds in microseconds, so classifying a sample is
//! integer-only. A histogram has one bucket more than bounds, the last for
//! what exceeds them all. The telemetry ring carries two shapes, 8 buckets
//! and 16, so a ladder has 7 bounds or 15.

/// `fsync_latency_us`, of the WAL and of `nvme_bench`.
pub const FSYNC_LATENCY_US: [u64; 15] = [
    250, 500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000, 60_000,
    80_000, 100_000,
];
/// `commit_latency_us`.
pub const COMMIT_LATENCY_US: [u64; 15] = [
    500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000, 60_000, 80_000,
    100_000, 200_000,
];
/// `apply_batch_us`.
pub const APPLY_BATCH_US: [u64; 15] = [
    250, 500, 1_000, 2_000, 4_000, 6_000, 8_000, 10_000, 15_000, 20_000, 30_000, 40_000, 60_000,
    80_000, 100_000,
];
/// `snapshot_transfer_us`: a quarter second to over an hour.
pub const SNAPSHOT_TRANSFER_US: [u64; 15] = [
    250_000,
    500_000,
    1_000_000,
    2_000_000,
    4_000_000,
    8_000_000,
    16_000_000,
    32_000_000,
    64_000_000,
    128_000_000,
    256_000_000,
    512_000_000,
    1_024_000_000,
    2_048_000_000,
    4_096_000_000,
];

/// `step_<component>_us`, with the kernel's per-module step bucket edges
/// (`<2, <4, <8, <16, <32, <64, <256 µs, +Inf`), so component and module
/// step times compare directly.
pub const COMP_STEP_US: [u64; 7] = [1, 3, 7, 15, 31, 63, 255];

/// The bucket `v` belongs in: the first bound it is at or under, or
/// `bounds.len()` above them all.
#[inline]
#[must_use]
pub fn bucket(bounds: &[u64], v: u64) -> usize {
    bounds
        .iter()
        .position(|&bound| v <= bound)
        .unwrap_or(bounds.len())
}
