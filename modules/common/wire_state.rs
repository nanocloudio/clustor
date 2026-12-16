//! What a node knows of the partitions it hosts: the records `operations`
//! answers `/readyz`, `/why` and `/status` from.

use super::*;

/// One partition's consensus state, from `consensus.partition_state`.
///
/// State, not an event: each record is complete and replaces the last one
/// for its `partition_id`. Every hosted partition sends one each
/// [`PARTITION_STATE_PERIOD_MS`]; one the channel had no room for is said
/// again the next time round. A reader takes a partition it has not heard of
/// for a few periods as not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionState {
    pub partition_id: u16,
    /// Boot replay is done, metadata is loaded, nothing is being repaired or
    /// truncated, and this replica leads or knows who does.
    pub raft_ready: bool,
    /// Apply has reached the commit index.
    pub caught_up: bool,
    /// Why raft holds the partition not ready (`RAFT_HOLD_*`).
    pub hold: u8,
    /// 0 follower, 1 candidate, 2 leader.
    pub role: u8,
    pub leader: Option<u8>,
    pub term: u64,
    pub last_index: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    /// The quorum-durable index; `None` in a mode that does not track it.
    pub durable_index: Option<u64>,
    /// Replica ids as bitmasks. `joint` is 0 outside a configuration change.
    pub voters: u8,
    pub learners: u8,
    pub joint: u8,
    /// How far each replica is behind, as the leader sees it; `None` for a
    /// replica it does not replicate to, and from any other role.
    pub lag: [Option<u64>; MEMBERSHIP_IDS as usize],
}

/// [`PartitionState`], as:
/// `[partition_id:u16 LE][flags:u8][hold:u8][role:u8][leader:u8 (0xFF =
/// unknown)][voters:u8][learners:u8][joint:u8][term:u64 LE][last:u64 LE]
/// [commit:u64 LE][applied:u64 LE][durable:u64 LE][lag: u64 LE per replica]`.
/// `flags`: bit 0 raft ready, bit 1 caught up. `u64::MAX` stands for an
/// absent `durable` or `lag`.
pub const PARTITION_STATE_LEN: usize = 9 + 5 * 8 + MEMBERSHIP_IDS as usize * 8;

/// How often each hosted partition reports.
pub const PARTITION_STATE_PERIOD_MS: u16 = 250;

const FLAG_RAFT_READY: u8 = 1;
const FLAG_CAUGHT_UP: u8 = 2;
const ABSENT: u64 = u64::MAX;

#[inline]
pub fn encode_partition_state(buf: &mut [u8; PARTITION_STATE_LEN], s: &PartitionState) {
    let mut flags = 0;
    if s.raft_ready {
        flags |= FLAG_RAFT_READY;
    }
    if s.caught_up {
        flags |= FLAG_CAUGHT_UP;
    }
    let mut w = Writer::new(buf);
    w.u16(s.partition_id)
        .u8(flags)
        .u8(s.hold)
        .u8(s.role)
        .u8(s.leader.unwrap_or(0xFF))
        .u8(s.voters)
        .u8(s.learners)
        .u8(s.joint)
        .u64(s.term)
        .u64(s.last_index)
        .u64(s.commit_index)
        .u64(s.applied_index)
        .u64(s.durable_index.unwrap_or(ABSENT));
    for lag in s.lag {
        w.u64(lag.unwrap_or(ABSENT));
    }
}

#[inline]
pub fn decode_partition_state(buf: &[u8]) -> Option<PartitionState> {
    let mut r = Reader::new(buf, PARTITION_STATE_LEN)?;
    let known = |v: u64| (v != ABSENT).then_some(v);
    let partition_id = r.u16();
    let flags = r.u8();
    Some(PartitionState {
        partition_id,
        raft_ready: flags & FLAG_RAFT_READY != 0,
        caught_up: flags & FLAG_CAUGHT_UP != 0,
        hold: r.u8(),
        role: r.u8(),
        leader: match r.u8() {
            0xFF => None,
            id => Some(id),
        },
        voters: r.u8(),
        learners: r.u8(),
        joint: r.u8(),
        term: r.u64(),
        last_index: r.u64(),
        commit_index: r.u64(),
        applied_index: r.u64(),
        durable_index: known(r.u64()),
        lag: core::array::from_fn(|_| known(r.u64())),
    })
}

/// `MSG_TIMING_STATE`'s payload.
pub const TIMING_STATE_LEN: usize = 3;

#[inline]
pub fn encode_timing_state(buf: &mut [u8; TIMING_STATE_LEN], partition_id: u16, reason: u8) {
    Writer::new(buf).u16(partition_id).u8(reason);
}

#[inline]
pub fn decode_timing_state(buf: &[u8]) -> Option<(u16, u8)> {
    let mut r = Reader::new(buf, TIMING_STATE_LEN)?;
    Some((r.u16(), r.u8()))
}
