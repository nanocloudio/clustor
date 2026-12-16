//! partitions — the newest state of each partition this node hosts, which
//! `/readyz`, `/why` and `/status` are answered from, and which an admin
//! command is checked against (`admin::on_command`).
//!
//! A row is never evicted. A partition past [`PARTITION_ROWS`] has none, and
//! the node then answers not ready, for it cannot vouch for all it hosts.

use super::wire::{self, state::PartitionState};

/// Partitions one node answers for: a consensus instance hosts at most
/// `K_MAX`, the same number.
pub const PARTITION_ROWS: usize = 64;

/// A state goes stale after this long without a fresh one. A partition
/// reports every `wire::state::PARTITION_STATE_PERIOD_MS`, so this forgives a run of
/// missed ones, while a consensus that stopped, whose last word would
/// otherwise hold `/readyz` at 200 forever, drops the node to 503.
pub const STALE_MS: u64 = 3_000;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Row {
    /// The partition's last word and when it came; `None` in a row that only
    /// the timing producer has written.
    state: Option<PartitionState>,
    at_ms: u64,
    partition_id: u16,
    timing_pause: u8,
    used: bool,
}

impl Row {
    const EMPTY: Self = Self {
        state: None,
        at_ms: 0,
        partition_id: 0,
        timing_pause: wire::TIMING_PAUSE_NONE,
        used: false,
    };

    /// How long ago this partition last reported.
    pub fn age_ms(&self, now: u64) -> u64 {
        now.saturating_sub(self.at_ms)
    }

    /// Whether this partition is ready: raft can carry it, apply has reached
    /// the commit, and it said so recently.
    pub fn ready(&self, now: u64) -> bool {
        self.state
            .is_some_and(|s| s.raft_ready && s.caught_up && self.age_ms(now) <= STALE_MS)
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

/// The row for a partition, taking a free one for a partition not seen yet.
fn row_for(p: &mut Partitions, partition_id: u16) -> Option<&mut Row> {
    let at = p
        .rows
        .iter()
        .position(|r| r.used && r.partition_id == partition_id)
        .or_else(|| p.rows.iter().position(|r| !r.used));
    let Some(at) = at else {
        p.left_out = Some(partition_id);
        return None;
    };
    let row = &mut p.rows[at];
    row.used = true;
    row.partition_id = partition_id;
    Some(row)
}

/// Keep a partition's state in place of its last one.
pub fn on_state(p: &mut Partitions, state: &PartitionState, now: u64) {
    if let Some(row) = row_for(p, state.partition_id) {
        row.state = Some(*state);
        row.at_ms = now;
    }
}

/// Keep why a partition's logical time is paused.
pub fn on_timing(p: &mut Partitions, partition_id: u16, reason: u8) {
    if let Some(row) = row_for(p, partition_id) {
        row.timing_pause = reason;
    }
}

/// Whether the node is ready: at least one partition has reported, and
/// every one that has is [`ready`](Row::ready).
pub fn ready(p: &Partitions, now: u64) -> bool {
    let mut hosted = p.rows.iter().filter(|r| r.state.is_some()).peekable();
    p.left_out.is_none() && hosted.peek().is_some() && hosted.all(|r| r.ready(now))
}

/// The highest `TIMING_PAUSE_*` any partition gives.
pub fn timing_pause(p: &Partitions) -> u8 {
    p.rows.iter().map(|r| r.timing_pause).fold(0, u8::max)
}

/// The highest `RAFT_HOLD_*` any partition gives.
pub fn raft_hold(p: &Partitions) -> u8 {
    p.rows
        .iter()
        .filter_map(|r| r.state)
        .map(|s| s.hold)
        .fold(0, u8::max)
}

/// The node's partition, if it hosts exactly one.
pub fn only(p: &Partitions) -> Option<u16> {
    let (_, first) = next(p, 0)?;
    let alone = p.left_out.is_none() && next(p, u32::from(first.partition_id) + 1).is_none();
    alone.then_some(first.partition_id)
}

/// Whether this node may host `partition_id`: it does, or it cannot be ruled
/// out, no partition having reported yet or one having no row.
pub fn may_host(p: &Partitions, partition_id: u16) -> bool {
    let mut hosted = p.rows.iter().filter(|r| r.state.is_some()).peekable();
    p.left_out.is_some()
        || hosted.peek().is_none()
        || hosted.any(|r| r.partition_id == partition_id)
}

/// The state, and its row, of the lowest partition id at or above `from`.
pub fn next(p: &Partitions, from: u32) -> Option<(&Row, &PartitionState)> {
    p.rows
        .iter()
        .filter(|r| u32::from(r.partition_id) >= from)
        .filter_map(|r| r.state.as_ref().map(|s| (r, s)))
        .min_by_key(|(r, _)| r.partition_id)
}

/// A partition that reported and has no row, if any did.
#[cfg(feature = "http")]
pub fn left_out(p: &Partitions) -> Option<u16> {
    p.left_out
}
