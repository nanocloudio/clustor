//! Metrics on the kernel telemetry ring (`standards/observability.md` §7).
//!
//! A component lists its readings in a `samples()` function, each by kind
//! and name ([`instruments!`]).
//!
//! An instrument's ring id is its position in the manifest's
//! `[observability] metrics` list. A module's list is its components'
//! `samples()` laid end to end, so a component's readings go out as one
//! run from its first position and no id is written down.
//! `tests/ring_manifest.rs` reads both and holds them to the same names,
//! order, kinds and dimensions.
//!
//! Emission is lossy by design: the ring drops what it has no room for and
//! counts it, and every value is cumulative or a level, so the next round
//! says it again.

use super::abi::contracts::telemetry::{DIM_NONE, DIM_OTHER, METRIC_COUNTER, METRIC_UPDOWN};
use super::abi::SyscallTable;

/// One reading: the ring's kind for it, and its value.
pub type Sample = (u8, i64);

/// A running total. It only rises, so a reader takes differences.
#[must_use]
pub const fn counter(_name: &str, value: i64) -> Sample {
    (METRIC_COUNTER, value)
}

/// A level.
#[must_use]
pub const fn gauge(_name: &str, value: i64) -> Sample {
    (METRIC_UPDOWN, value)
}

/// How often a module reports on the ring when its graph does not say.
pub const INTERVAL_MS_DEFAULT: u16 = 5000;

/// When a module next reports, and which of its groups is next.
///
/// A module hosting several Raft groups reports one of them per step: a
/// round over 64 groups in one step would overrun the ring, and the step.
#[repr(C)]
pub struct RingClock {
    last_ms: u64,
    /// `metrics_interval_ms`.
    pub interval_ms: u16,
    /// The group a round under way reports next.
    next: u16,
    running: bool,
}

impl Default for RingClock {
    fn default() -> Self {
        Self::new()
    }
}

impl RingClock {
    pub const fn new() -> Self {
        Self {
            last_ms: 0,
            interval_ms: INTERVAL_MS_DEFAULT,
            next: 0,
            running: false,
        }
    }

    /// The group to report in this step, if any. `None` costs one load
    /// while nothing reads the ring.
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn due(&mut self, sys: &SyscallTable, now: u64, groups: usize) -> Option<Report> {
        if !super::dev_telemetry_enabled(sys) {
            self.running = false;
            return None;
        }
        let group = self.take(now, groups)?;
        let me = super::dev_self_index(sys);
        (me >= 0).then(|| Report {
            group,
            me: me as u16,
            t_micros: super::dev_micros(sys),
        })
    }

    /// When this clock next has a group to report, on the module's
    /// millisecond clock: at once while a round is under way, else when the
    /// next round starts.
    #[must_use]
    pub const fn next_at(&self) -> u64 {
        if self.running {
            0
        } else {
            self.last_ms.saturating_add(self.interval_ms as u64)
        }
    }

    /// [`next_at`](Self::next_at) while telemetry is collected; `None`
    /// while nothing reads the ring, so no step is spent on it.
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn due_at(&self, sys: &SyscallTable) -> Option<u64> {
        super::dev_telemetry_enabled(sys).then(|| self.next_at())
    }

    /// [`due`](Self::due) without the kernel: the round's arithmetic.
    pub fn take(&mut self, now: u64, groups: usize) -> Option<usize> {
        if !self.running {
            if now.wrapping_sub(self.last_ms) < u64::from(self.interval_ms) {
                return None;
            }
            self.last_ms = now;
            self.next = 0;
            self.running = true;
        }
        let group = self.next as usize;
        self.next = self.next.saturating_add(1);
        self.running = (self.next as usize) < groups;
        (group < groups).then_some(group)
    }
}

/// One group's turn to report.
pub struct Report {
    /// Which of the module's groups: 0 where it has only one.
    pub group: usize,
    me: u16,
    t_micros: u64,
}

impl Report {
    /// Publish `samples` as the instruments from position `first` on.
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn run(&self, sys: &SyscallTable, first: usize, dim: u16, samples: &[Sample]) {
        for (i, &(kind, value)) in samples.iter().enumerate() {
            super::dev_telemetry_metric_dim(
                sys,
                -1,
                self.me,
                self.t_micros,
                super::DimSample {
                    kind,
                    id: (first + i) as u16,
                    dim,
                    value: value as u64,
                },
            );
        }
    }

    /// Publish a 16-bucket histogram. One that holds nothing is skipped: a
    /// replica that never led has no commit latencies to report.
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn hist16(&self, sys: &SyscallTable, id: usize, dim: u16, buckets: &[u64; 16]) {
        if buckets.iter().any(|&b| b != 0) {
            super::dev_telemetry_histogram16(
                sys,
                -1,
                self.me,
                self.t_micros,
                id as u16,
                dim,
                buckets,
            );
        }
    }

    /// Publish a component's step-time histogram
    /// (`step_accounting::CompStepHist`).
    ///
    /// # Safety
    /// `sys` must be the valid table the kernel gave this module.
    pub unsafe fn hist8(&self, sys: &SyscallTable, id: usize, buckets: &[u32; 8]) {
        if buckets.iter().any(|&b| b != 0) {
            super::dev_telemetry_histogram(
                sys,
                -1,
                self.me,
                self.t_micros,
                id as u16,
                &buckets.map(u64::from),
            );
        }
    }
}

/// The dimension of a group named by partition id, over `max` of them.
#[must_use]
pub const fn group_dim(partition_id: u16, max: usize) -> u16 {
    if (partition_id as usize) < max {
        partition_id
    } else {
        DIM_OTHER
    }
}

/// The dimension of one replica as a group's leader sees it.
#[must_use]
pub const fn replica_dim(partition_id: u16, groups: usize, replica: usize, replicas: usize) -> u16 {
    if (partition_id as usize) < groups && replica < replicas {
        (partition_id as usize * replicas + replica) as u16
    } else {
        DIM_OTHER
    }
}

/// The dimension of an instrument the module has one of.
pub const NODE: u16 = DIM_NONE;
