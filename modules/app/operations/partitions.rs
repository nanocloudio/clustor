//! partitions — the readings `/readyz`, `/why` and `/status` are answered
//! from, one row per partition this node hosts.
//!
//! They are kept apart from the metric table, which holds whatever the
//! graph reports and evicts when it fills: a node may not forget that a
//! partition is not ready because another one reported a histogram. A row
//! is never evicted. A partition past [`PARTITION_ROWS`] has none, and the
//! node then answers not ready, for it cannot vouch for all it hosts.

use super::wire;
use super::wire::metric_ids as m;

/// Partitions one node answers for: a consensus instance hosts at most
/// `K_MAX`, the same number.
pub const PARTITION_ROWS: usize = 64;

/// A reading goes stale after this long without a fresh report.
/// Producers report every 250 ms to 1 s; three seconds forgives a couple
/// of missed ticks, while a producer that died, whose last reading would
/// otherwise hold `/readyz` at 200 forever, drops the node to 503.
pub const STALE_MS: u64 = 3_000;

const FOLLOWERS: usize = super::types::MAX_NODES;

/// The readings a row keeps, each `(source, metric)`.
const WATCHED: [(u8, u16); 14] = [
    (wire::SOURCE_ID_RAFT, m::RAFT_READY),
    (wire::SOURCE_ID_RAFT, m::RAFT_ROLE),
    (wire::SOURCE_ID_RAFT, m::RAFT_CURRENT_TERM),
    (wire::SOURCE_ID_RAFT, m::RAFT_LEADER_ID),
    (wire::SOURCE_ID_RAFT, m::RAFT_LAST_LOG_INDEX),
    (wire::SOURCE_ID_RAFT, m::RAFT_COMMIT_INDEX),
    (wire::SOURCE_ID_RAFT, m::RAFT_VOTER_SET),
    (wire::SOURCE_ID_RAFT, m::RAFT_LEARNER_SET),
    (wire::SOURCE_ID_RAFT, m::RAFT_JOINT_SET),
    (wire::SOURCE_ID_RAFT, m::RAFT_HOLD_REASON),
    (wire::SOURCE_ID_APPLY, m::APPLY_CAUGHT_UP),
    (wire::SOURCE_ID_APPLY, m::APPLY_INDEX),
    (wire::SOURCE_ID_COMMIT, m::COMMIT_DURABLE_INDEX),
    (wire::SOURCE_ID_TIMING, m::TIMING_PAUSE_REASON),
];
/// A row's columns: the watched readings, then each follower's lag.
const COLUMNS: usize = WATCHED.len() + FOLLOWERS;

/// The column a reading belongs in, or `None` for one no row keeps.
fn column(source: u8, metric: u16) -> Option<usize> {
    if source == wire::SOURCE_ID_REPLICATOR {
        let follower = metric.checked_sub(m::REPL_FOLLOWER_LAG)? as usize;
        return (follower < FOLLOWERS).then_some(WATCHED.len() + follower);
    }
    WATCHED.iter().position(|w| *w == (source, metric))
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Row {
    /// When each column was last reported.
    at_ms: [u64; COLUMNS],
    value: [i64; COLUMNS],
    /// Columns reported since boot, a bit each. 0 = the row is free.
    seen: u32,
    partition_id: u16,
}

const _: () = assert!(COLUMNS <= u32::BITS as usize);

impl Row {
    const EMPTY: Self = Self {
        at_ms: [0; COLUMNS],
        value: [0; COLUMNS],
        seen: 0,
        partition_id: 0,
    };

    /// The latest value of a watched reading, if it has been reported.
    pub fn get(&self, source: u8, metric: u16) -> Option<i64> {
        let c = column(source, metric)?;
        (self.seen >> c & 1 == 1).then(|| self.value[c])
    }

    #[cfg(feature = "http")]
    pub fn partition_id(&self) -> u16 {
        self.partition_id
    }

    /// How long ago this partition's raft last reported.
    #[cfg(feature = "http")]
    pub fn age_ms(&self, now: u64) -> Option<i64> {
        self.get(wire::SOURCE_ID_RAFT, m::RAFT_ROLE)?;
        let c = column(wire::SOURCE_ID_RAFT, m::RAFT_ROLE)?;
        Some(now.saturating_sub(self.at_ms[c]) as i64)
    }

    /// A yes-or-no reading: `None` unreported, no when it is 0 or stale.
    fn holds(&self, source: u8, metric: u16, now: u64) -> Option<bool> {
        let value = self.get(source, metric)?;
        let c = column(source, metric)?;
        Some(value != 0 && now.wrapping_sub(self.at_ms[c]) <= STALE_MS)
    }

    /// Whether this partition is ready: its raft reports `RAFT_READY`, and
    /// its apply, where the graph reports one, `APPLY_CAUGHT_UP`.
    pub fn ready(&self, now: u64) -> bool {
        self.holds(wire::SOURCE_ID_RAFT, m::RAFT_READY, now) == Some(true)
            && self.holds(wire::SOURCE_ID_APPLY, m::APPLY_CAUGHT_UP, now) != Some(false)
    }

    /// Whether raft or apply has reported here, so that the node answers
    /// for it. A row may hold only a timing reading.
    fn hosted(&self) -> bool {
        self.get(wire::SOURCE_ID_RAFT, m::RAFT_READY).is_some()
            || self
                .get(wire::SOURCE_ID_APPLY, m::APPLY_CAUGHT_UP)
                .is_some()
    }
}

#[repr(C)]
pub struct Partitions {
    rows: [Row; PARTITION_ROWS],
    /// A partition that reported and has no row.
    left_out: Option<u16>,
}

pub fn init(p: &mut Partitions) {
    for row in p.rows.iter_mut() {
        *row = Row::EMPTY;
    }
    p.left_out = None;
}

/// Keep a sample, if it is a reading a row holds.
pub fn record(
    p: &mut Partitions,
    source: u8,
    partition_id: u16,
    metric: u16,
    value: i64,
    now: u64,
) {
    let Some(c) = column(source, metric) else {
        return;
    };
    let at = p
        .rows
        .iter()
        .position(|r| r.seen != 0 && r.partition_id == partition_id)
        .or_else(|| p.rows.iter().position(|r| r.seen == 0));
    let Some(row) = at.and_then(|at| p.rows.get_mut(at)) else {
        p.left_out = Some(partition_id);
        return;
    };
    row.partition_id = partition_id;
    row.seen |= 1 << c;
    row.value[c] = value;
    row.at_ms[c] = now;
}

/// Whether the node is ready: at least one partition has reported, and
/// every one that has is [`ready`](Row::ready).
pub fn ready(p: &Partitions, now: u64) -> bool {
    let mut any = false;
    for row in p.rows.iter().filter(|r| r.hosted()) {
        if !row.ready(now) {
            return false;
        }
        any = true;
    }
    any && p.left_out.is_none()
}

/// The highest value any partition reports of a reading, 0 when none does.
pub fn highest(p: &Partitions, source: u8, metric: u16) -> i64 {
    p.rows
        .iter()
        .filter_map(|r| r.get(source, metric))
        .fold(0, i64::max)
}

/// The row of the lowest partition id at or above `from` whose raft has
/// reported.
#[cfg(feature = "http")]
pub fn next(p: &Partitions, from: u32) -> Option<&Row> {
    p.rows
        .iter()
        .filter(|r| {
            r.get(wire::SOURCE_ID_RAFT, m::RAFT_ROLE).is_some() && u32::from(r.partition_id) >= from
        })
        .min_by_key(|r| r.partition_id)
}

/// A partition that reported and has no row, if any did.
#[cfg(feature = "http")]
pub fn left_out(p: &Partitions) -> Option<u16> {
    p.left_out
}
