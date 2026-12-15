//! status — `GET /status`: this node's consensus state as text, one line
//! per partition it hosts, read from [`partitions`] when asked, after a line
//! naming the build's surface digest (`surface.rs`): two nodes whose digests
//! differ do not speak the same wire.
//!
//! ```text
//! surface=7107f9ae5522...
//! partition=0 ready=1 role=leader term=4 leader=0 last=812 commit=812
//!   applied=812 durable=812 voters=0,1,2 learners=3 joint=- hold=none
//!   lag=1:0,2:14,3:96 age_ms=120
//! ```
//!
//! (on one line). `ready` is this partition's part of `/readyz`, which
//! is 200 when every line reads 1. `-` is a value this node does not know or
//! has none of: `leader` during an election, `durable` in `relaxed`, `lag`
//! anywhere but on the leader, `joint` outside a configuration change.
//! `age_ms` is how old the reading is: the modules report once a second.

use super::partitions::{self, Partitions};
use super::surface::CLUSTOR_SURFACE_DIGEST;
use super::wire;

/// Room one line is given. The widest is under this: its names, six
/// 19-digit numbers, three id lists and a lag for each of `MAX_NODES`
/// (`status_says_when_it_is_cut` renders one).
const LINE_MAX: usize = 480;

const MAX_NODES: u16 = super::types::MAX_NODES as u16;

struct Text<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Text<'_> {
    fn put(&mut self, t: &[u8]) {
        let n = t.len().min(self.out.len() - self.len);
        self.out[self.len..self.len + n].copy_from_slice(&t[..n]);
        self.len += n;
    }

    fn num(&mut self, v: i64) {
        if v < 0 {
            self.put(b"-");
            return;
        }
        let mut d = [0u8; 20];
        let mut at = d.len();
        let mut v = v as u64;
        loop {
            at -= 1;
            d[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.put(&d[at..]);
    }

    fn opt(&mut self, name: &[u8], v: Option<i64>) {
        self.put(name);
        self.num(v.unwrap_or(-1));
    }

    /// The ids of a replica bitmask.
    fn set(&mut self, name: &[u8], mask: Option<i64>) {
        self.put(name);
        let mask = mask.unwrap_or(0);
        let mut any = false;
        for id in 0..i64::from(MAX_NODES) {
            if mask >> id & 1 == 1 {
                if any {
                    self.put(b",");
                }
                self.num(id);
                any = true;
            }
        }
        if !any {
            self.put(b"-");
        }
    }
}

fn hex(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + (nibble - 10),
    }
}

/// Write the status text into `out` and answer its length. A node hosting
/// more partitions than fit ends with a `truncated=1` line, and one hosting
/// more than it keeps readings for (so never ready) names one of those in an
/// `untracked=` line.
pub fn render(p: &Partitions, now: u64, out: &mut [u8]) -> usize {
    use wire::metric_ids as m;
    let mut w = Text { out, len: 0 };
    w.put(b"surface=");
    for b in CLUSTOR_SURFACE_DIGEST {
        w.put(&[hex(b >> 4), hex(b & 0xF)]);
    }
    w.put(b"\n");
    if let Some(pid) = partitions::left_out(p) {
        w.opt(b"untracked=", Some(i64::from(pid)));
        w.put(b"\n");
    }
    let head = w.len;
    let mut from = 0u32;
    while let Some(row) = partitions::next(p, from) {
        if w.out.len() - w.len < LINE_MAX + 16 {
            w.put(b"truncated=1\n");
            break;
        }
        let pid = row.partition_id();
        from = u32::from(pid) + 1;
        let raft = |id| row.get(wire::SOURCE_ID_RAFT, id);
        let role = raft(m::RAFT_ROLE);
        w.put(b"partition=");
        w.num(i64::from(pid));
        w.opt(b" ready=", Some(i64::from(row.ready(now))));
        w.put(b" role=");
        w.put(match role {
            Some(0) => b"follower",
            Some(1) => b"candidate",
            Some(2) => b"leader",
            _ => b"-",
        });
        w.opt(b" term=", raft(m::RAFT_CURRENT_TERM));
        w.opt(b" leader=", raft(m::RAFT_LEADER_ID));
        w.opt(b" last=", raft(m::RAFT_LAST_LOG_INDEX));
        w.opt(b" commit=", raft(m::RAFT_COMMIT_INDEX));
        w.opt(b" applied=", row.get(wire::SOURCE_ID_APPLY, m::APPLY_INDEX));
        w.opt(
            b" durable=",
            row.get(wire::SOURCE_ID_COMMIT, m::COMMIT_DURABLE_INDEX),
        );
        w.set(b" voters=", raft(m::RAFT_VOTER_SET));
        w.set(b" learners=", raft(m::RAFT_LEARNER_SET));
        w.set(b" joint=", raft(m::RAFT_JOINT_SET));
        w.put(match raft(m::RAFT_HOLD_REASON).unwrap_or(0) as u8 {
            wire::RAFT_HOLD_NONE => b" hold=none",
            wire::RAFT_HOLD_META => b" hold=meta",
            wire::RAFT_HOLD_REPAIRING => b" hold=repairing",
            _ => b" hold=other",
        });
        w.put(b" lag=");
        let mut any = false;
        // The gauges outlive a leadership, so a follower's are stale.
        if role == Some(2) {
            for id in 0..MAX_NODES {
                let gauge = m::REPL_FOLLOWER_LAG + id;
                let Some(v) = row.get(wire::SOURCE_ID_REPLICATOR, gauge) else {
                    continue;
                };
                if any {
                    w.put(b",");
                }
                w.num(i64::from(id));
                w.put(b":");
                w.num(v);
                any = true;
            }
        }
        if !any {
            w.put(b"-");
        }
        w.opt(b" age_ms=", row.age_ms(now));
        w.put(b"\n");
    }
    if w.len == head {
        w.put(b"no partition has reported yet\n");
    }
    w.len
}
