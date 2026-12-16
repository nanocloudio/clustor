//! Per-component step-time accounting for composite modules
//! (standards `fluxor-modules.md` §8 rule 8).
//!
//! The kernel's step histogram sees a composite as one scheduler entity.
//! The composite's dispatch table restores the component: it brackets each
//! `component::step` with `dev_micros` reads and records the elapsed time
//! here, and the module reports the counts on the telemetry ring
//! (`ring_metrics::Report::hist8`). The bucket edges are the kernel's, so
//! component and module distributions compare directly.

use super::wire;

/// Bucket count: one per `COMP_STEP_US` bound + the `+Inf` bucket.
pub const COMP_STEP_BUCKETS: usize = wire::hist::COMP_STEP_US.len() + 1;

/// One component's step-time histogram. Owned by the composition
/// layer (the dispatch table), never by the component it measures.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompStepHist {
    buckets: [u32; COMP_STEP_BUCKETS],
}

impl Default for CompStepHist {
    fn default() -> Self {
        Self::new()
    }
}

impl CompStepHist {
    pub const fn new() -> Self {
        Self {
            buckets: [0; COMP_STEP_BUCKETS],
        }
    }

    /// Classify one component step's elapsed time.
    #[inline]
    pub fn record(&mut self, elapsed_us: u64) {
        let b = wire::hist::bucket(&wire::hist::COMP_STEP_US, elapsed_us);
        self.buckets[b] = self.buckets[b].saturating_add(1);
    }

    /// One count per bucket, as the telemetry ring carries them.
    pub fn counts(&self) -> &[u32; COMP_STEP_BUCKETS] {
        &self.buckets
    }
}
