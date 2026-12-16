//! status — `GET /status[?from=<id>]`: this node's consensus state as text, one line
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
//! `age_ms` is how old the reading is: a partition reports four times a
//! second.

use super::partitions::{self, Partitions};
use super::surface::CLUSTOR_SURFACE_DIGEST;
use super::wire;

/// Room one line is given. The widest is under this: its names, six
/// 19-digit numbers, three id lists and a lag for each replica
/// (`status_says_when_it_is_cut` renders one).
const LINE_MAX: usize = 480;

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

    fn num(&mut self, mut v: u64) {
        let mut d = [0u8; 20];
        let mut at = d.len();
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

    fn field(&mut self, name: &[u8], v: u64) {
        self.put(name);
        self.num(v);
    }

    fn opt(&mut self, name: &[u8], v: Option<u64>) {
        match v {
            Some(v) => self.field(name, v),
            None => {
                self.put(name);
                self.put(b"-");
            }
        }
    }

    /// The ids of a replica bitmask.
    fn set(&mut self, name: &[u8], mask: u8) {
        self.put(name);
        let mut any = false;
        for id in 0..wire::MEMBERSHIP_IDS {
            if mask >> id & 1 == 1 {
                if any {
                    self.put(b",");
                }
                self.num(u64::from(id));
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

/// Write the status text into `out` and answer its length: the partitions
/// with ids from `from` on. One with more of them than fit ends with a
/// `truncated=1` line (ask again from the last id and one), and one hosting
/// more than it keeps readings for (so never ready) names one of those in an
/// `untracked=` line.
pub fn render(p: &Partitions, now: u64, from: u16, out: &mut [u8]) -> usize {
    let mut w = Text { out, len: 0 };
    w.put(b"surface=");
    for b in CLUSTOR_SURFACE_DIGEST {
        w.put(&[hex(b >> 4), hex(b & 0xF)]);
    }
    w.put(b"\n");
    if let Some(pid) = partitions::left_out(p) {
        w.field(b"untracked=", u64::from(pid));
        w.put(b"\n");
    }
    let head = w.len;
    let mut from = u32::from(from);
    while let Some((row, s)) = partitions::next(p, from) {
        if w.out.len() - w.len < LINE_MAX + 16 {
            w.put(b"truncated=1\n");
            break;
        }
        from = u32::from(s.partition_id) + 1;
        w.field(b"partition=", u64::from(s.partition_id));
        w.field(b" ready=", u64::from(row.ready(now)));
        w.put(match s.role {
            0 => b" role=follower",
            1 => b" role=candidate",
            2 => b" role=leader",
            _ => b" role=-",
        });
        w.field(b" term=", s.term);
        w.opt(b" leader=", s.leader.map(u64::from));
        w.field(b" last=", s.last_index);
        w.field(b" commit=", s.commit_index);
        w.field(b" applied=", s.applied_index);
        w.opt(b" durable=", s.durable_index);
        w.set(b" voters=", s.voters);
        w.set(b" learners=", s.learners);
        w.set(b" joint=", s.joint);
        w.put(match s.hold {
            wire::RAFT_HOLD_NONE => b" hold=none",
            wire::RAFT_HOLD_META => b" hold=meta",
            wire::RAFT_HOLD_REPAIRING => b" hold=repairing",
            _ => b" hold=other",
        });
        w.put(b" lag=");
        let mut any = false;
        for (id, lag) in s.lag.iter().enumerate() {
            if let Some(lag) = lag {
                if any {
                    w.put(b",");
                }
                w.field(b"", id as u64);
                w.field(b":", *lag);
                any = true;
            }
        }
        if !any {
            w.put(b"-");
        }
        w.field(b" age_ms=", row.age_ms(now));
        w.put(b"\n");
    }
    if w.len == head && partitions::next(p, 0).is_none() {
        w.put(b"no partition has reported yet\n");
    }
    w.len
}
