//! Exactly-once proposing: the proposer's half of the delivery
//! contract, beside `dedup_core.rs`.
//!
//! Consensus answers every tagged proposal it takes exactly once:
//! `MSG_PROPOSAL_ASSIGNED`, after which the entry commits or another
//! term's entry takes its index, or `MSG_PROPOSAL_REFUSED`. None of that is
//! exactly-once apply. An assigned entry can still be truncated, a forward
//! can end `OUTCOME_UNKNOWN` (it may yet commit), a crashed node answers
//! nothing, and an answer can be lost on the proposer's side of the port.
//! An [`Outbox`] turns that into exactly-once:
//!
//! - It keys every command (`dedup_core`'s prefix) under a session it opens
//!   first, so a resend that lands twice applies once.
//! - It resends a command until its entry commits: on a retryable refusal
//!   (`NOT_LEADER`, `THROTTLED`, `FALLBACK`, `STALE_EPOCH`, `NO_SPACE`,
//!   `OUTCOME_UNKNOWN`), when another term's entry commits at its index,
//!   when no answer arrives within `answer_timeout_ms`, and when an
//!   assigned entry has not committed within `commit_timeout_ms`. That last
//!   one covers an entry a leader change truncated, whose index no later
//!   entry reaches: nothing would ever commit there to say it was lost.
//!   Resends back off from `backoff_min_ms`, doubling to `backoff_max_ms`.
//! - A command is done when an entry carrying it commits ([`Outbox::take_done`]).
//!   A refusal that resending cannot change (`TOO_LARGE`, `RESERVED`, anything not
//!   listed above) fails it ([`Outbox::take_failed`]).
//!
//! Done means committed, not applied: the state machine still judges the
//! entry, and answers [`dedup_core::Judgement::Expired`](super::dedup_core)
//! for a session it has evicted. A consumer whose state machine answers its
//! clients reports that answer; an outbox that learns its session expired
//! starts again with [`Outbox::reopen`].
//!
//! One outbox proposes into one partition, through the tagged port. The
//! caller moves frames: [`Outbox::poll`] gives the next tagged proposal to
//! write, and the answers go in through [`Outbox::on_assigned`],
//! [`Outbox::on_refused`] and [`Outbox::on_commit`] (every committed entry
//! of the partition, or at least every term's last). No state machine,
//! port or clock of its own: `now` is passed in.

use super::dedup_core::{encode_key, KEY_LEN, WINDOW};
use super::wire;

/// Correlation ids are `(generation << 48) | n`: `n` is a command's `seq`,
/// or [`OPEN_N`] for the session's open, and the generation counts
/// sessions. An answer to an earlier session's proposal names an old
/// generation and is ignored, so a late answer cannot be taken for a
/// command that reuses its `seq`.
pub const OPEN_N: u64 = (1 << 48) - 1;
const GEN_SHIFT: u32 = 48;

/// Timing, in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A sent proposal with no answer after this long is sent again.
    pub answer_timeout_ms: u64,
    /// An assigned proposal not committed after this long is sent again.
    pub commit_timeout_ms: u64,
    /// First resend delay after a refusal or a lost entry.
    pub backoff_min_ms: u64,
    /// Resend delays double up to this.
    pub backoff_max_ms: u64,
}

impl Timing {
    pub const DEFAULT: Self = Self {
        answer_timeout_ms: 2000,
        commit_timeout_ms: 5000,
        backoff_min_ms: 20,
        backoff_max_ms: 1000,
    };
}

/// Why [`Outbox::submit`] refused a command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SubmitError {
    /// Every slot holds an unfinished command.
    Full,
    /// Longer than a slot's body (`B` less the key).
    TooBig { len: usize, max: usize },
    /// The newest command would run [`WINDOW`] past the oldest unfinished
    /// one; it waits for that one.
    Window,
}

const S_EMPTY: u8 = 0;
/// Waiting for `due` to (re)send.
const S_QUEUED: u8 = 1;
/// Sent; an answer is due by `due`.
const S_SENT: u8 = 2;
/// Assigned `(index, term)`; waits on the commit stream.
const S_ASSIGNED: u8 = 3;
const S_DONE: u8 = 4;
const S_FAILED: u8 = 5;

#[derive(Clone, Copy)]
struct Slot<const B: usize> {
    /// The caller's handle: submit order, never renumbered.
    ticket: u64,
    /// The wire `seq` under the current session.
    seq: u64,
    state: u8,
    status: u8,
    len: u16,
    due: u64,
    backoff: u64,
    index: u64,
    term: u64,
    sends: u32,
    body: [u8; B],
}

impl<const B: usize> Slot<B> {
    const EMPTY: Self = Self {
        ticket: 0,
        seq: 0,
        state: S_EMPTY,
        status: 0,
        len: 0,
        due: 0,
        backoff: 0,
        index: 0,
        term: 0,
        sends: 0,
        body: [0; B],
    };
}

/// True for a refusal a resend can outlive.
pub const fn retryable(status: u8) -> bool {
    matches!(
        status,
        wire::CLIENT_REJECT_NOT_LEADER
            | wire::CLIENT_REJECT_THROTTLED
            | wire::CLIENT_REJECT_FALLBACK
            | wire::CLIENT_REJECT_STALE_EPOCH
            | wire::CLIENT_REJECT_NO_SPACE
            | wire::CLIENT_REJECT_OUTCOME_UNKNOWN
    )
}

/// A proposer's outbox: `N` unfinished commands of up to `B - KEY_LEN`
/// bytes each, plus the session's open.
pub struct Outbox<const N: usize, const B: usize> {
    partition_id: u16,
    timing: Timing,
    /// The session id (the open's commit index); 0 until it commits.
    session: u64,
    /// Sessions started, the high bits of every correlation id.
    generation: u16,
    next_seq: u64,
    next_ticket: u64,
    open: Slot<0>,
    slots: [Slot<B>; N],
    sends: u64,
    resends: u64,
}

impl<const N: usize, const B: usize> Outbox<N, B> {
    const FITS: () = assert!(N <= WINDOW && B > KEY_LEN && B <= u16::MAX as usize);

    /// An outbox proposing into `partition_id`. Its session opens with the
    /// first [`Outbox::poll`].
    pub fn new(partition_id: u16, timing: Timing) -> Self {
        let () = Self::FITS;
        let mut o = Self {
            partition_id,
            timing,
            session: 0,
            generation: 0,
            next_seq: 1,
            next_ticket: 1,
            open: Slot::EMPTY,
            slots: [Slot::EMPTY; N],
            sends: 0,
            resends: 0,
        };
        o.open.state = S_QUEUED;
        o.open.backoff = timing.backoff_min_ms;
        o
    }

    fn cid(&self, n: u64) -> u64 {
        (u64::from(self.generation) << GEN_SHIFT) | n
    }

    /// The `seq` a correlation id names in the current session.
    fn current(&self, cid: u64) -> Option<u64> {
        ((cid >> GEN_SHIFT) == u64::from(self.generation)).then_some(cid & OPEN_N)
    }

    /// The session id, once the open has committed.
    pub fn session(&self) -> Option<u64> {
        (self.session != 0).then_some(self.session)
    }

    /// Proposals written, and how many of them were resends.
    pub fn sends(&self) -> (u64, u64) {
        (self.sends, self.resends)
    }

    /// Unfinished commands (queued, sent or assigned).
    pub fn in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, S_QUEUED | S_SENT | S_ASSIGNED))
            .count()
    }

    /// The largest command a slot holds.
    pub const fn max_command() -> usize {
        B - KEY_LEN
    }

    /// Queue `command`; it is keyed and sent once the session is open.
    /// Returns its ticket, which [`Outbox::take_done`] and
    /// [`Outbox::take_failed`] name it by.
    pub fn submit(&mut self, command: &[u8], now: u64) -> Result<u64, SubmitError> {
        if command.len() > B - KEY_LEN {
            return Err(SubmitError::TooBig {
                len: command.len(),
                max: B - KEY_LEN,
            });
        }
        let oldest = self
            .slots
            .iter()
            .filter(|s| matches!(s.state, S_QUEUED | S_SENT | S_ASSIGNED))
            .map(|s| s.seq)
            .min();
        if oldest.is_some_and(|o| self.next_seq - o >= WINDOW as u64) || self.next_seq >= OPEN_N {
            return Err(SubmitError::Window);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.state == S_EMPTY) else {
            return Err(SubmitError::Full);
        };
        let (seq, ticket) = (self.next_seq, self.next_ticket);
        self.next_seq += 1;
        self.next_ticket += 1;
        *slot = Slot::EMPTY;
        slot.ticket = ticket;
        slot.seq = seq;
        slot.state = S_QUEUED;
        slot.due = now;
        slot.backoff = self.timing.backoff_min_ms;
        slot.len = command.len() as u16;
        slot.body[KEY_LEN..KEY_LEN + command.len()].copy_from_slice(command);
        Ok(ticket)
    }

    /// The next tagged proposal to write to the partition's tagged port
    /// (`MSG_CLIENT_PROPOSAL`): its payload goes in `out`, which must hold
    /// `8 + B`. Returns `(correlation_id, length)`, or `None` when nothing
    /// is due. Call until `None` (or the port is full).
    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Option<(u64, usize)> {
        if self.session == 0 {
            if matches!(self.open.state, S_SENT | S_ASSIGNED) && now >= self.open.due {
                self.open.state = S_QUEUED;
            }
            if self.open.state != S_QUEUED || now < self.open.due {
                return None;
            }
            let mut key = [0u8; KEY_LEN];
            encode_key(&mut key, 0, 0)?;
            let cid = self.cid(OPEN_N);
            let n = wire::encode_tagged_proposal(out, cid, &key);
            if n < 0 {
                return None;
            }
            self.count_send(self.open.sends);
            self.open.sends += 1;
            self.open.state = S_SENT;
            self.open.due = now + self.timing.answer_timeout_ms;
            return Some((cid, n as usize));
        }
        // A send whose answer is overdue goes back in the queue, and the
        // oldest due command goes first.
        let mut best: Option<usize> = None;
        for i in 0..N {
            let s = &mut self.slots[i];
            if matches!(s.state, S_SENT | S_ASSIGNED) && now >= s.due {
                s.state = S_QUEUED;
            }
            let due = s.state == S_QUEUED && now >= s.due;
            if due && best.map_or(true, |b| self.slots[i].seq < self.slots[b].seq) {
                best = Some(i);
            }
        }
        let i = best?;
        let (session, timeout, cid) = (
            self.session,
            self.timing.answer_timeout_ms,
            self.cid(self.slots[i].seq),
        );
        let s = &mut self.slots[i];
        encode_key(&mut s.body, session, s.seq)?;
        let n = wire::encode_tagged_proposal(out, cid, &s.body[..KEY_LEN + s.len as usize]);
        if n < 0 {
            return None;
        }
        let prior = s.sends;
        s.sends += 1;
        s.state = S_SENT;
        s.due = now + timeout;
        self.count_send(prior);
        Some((cid, n as usize))
    }

    fn count_send(&mut self, prior: u32) {
        self.sends += 1;
        if prior > 0 {
            self.resends += 1;
        }
    }

    /// `MSG_PROPOSAL_ASSIGNED`: `cid`'s latest send is the entry at
    /// `index` in `term` of `partition_id`.
    pub fn on_assigned(&mut self, cid: u64, partition_id: u16, index: u64, term: u64, now: u64) {
        let due = now + self.timing.commit_timeout_ms;
        let Some(n) = self.current(cid) else {
            return;
        };
        if partition_id != self.partition_id {
            return;
        }
        if n == OPEN_N {
            if self.session == 0 && self.open.state == S_SENT {
                self.open.state = S_ASSIGNED;
                self.open.index = index;
                self.open.term = term;
                self.open.due = due;
            }
            return;
        }
        if let Some(s) = self
            .slots
            .iter_mut()
            .find(|s| s.seq == n && s.state == S_SENT)
        {
            s.state = S_ASSIGNED;
            s.index = index;
            s.term = term;
            s.due = due;
        }
    }

    /// `MSG_PROPOSAL_REFUSED` for `cid`.
    pub fn on_refused(&mut self, cid: u64, status: u8, now: u64) {
        let Some(n) = self.current(cid) else {
            return;
        };
        let (min, max) = (self.timing.backoff_min_ms, self.timing.backoff_max_ms);
        if n == OPEN_N {
            if self.session == 0 && self.open.state == S_SENT {
                // An open carries no command: every refusal is worth a resend.
                requeue(
                    &mut self.open.state,
                    &mut self.open.due,
                    &mut self.open.backoff,
                    now,
                    min,
                    max,
                );
            }
            return;
        }
        let Some(s) = self
            .slots
            .iter_mut()
            .find(|s| s.seq == n && s.state == S_SENT)
        else {
            return;
        };
        if retryable(status) {
            requeue(&mut s.state, &mut s.due, &mut s.backoff, now, min, max);
        } else {
            s.state = S_FAILED;
            s.status = status;
        }
    }

    /// The entry at `index` of `partition_id`'s log, appended in `term`,
    /// committed. An assigned proposal of that term at or below it is
    /// committed with it; one of another term at that index lost its place
    /// and is sent again.
    pub fn on_commit(&mut self, partition_id: u16, term: u64, index: u64, now: u64) {
        if partition_id != self.partition_id {
            return;
        }
        let (min, max) = (self.timing.backoff_min_ms, self.timing.backoff_max_ms);
        if self.session == 0 && self.open.state == S_ASSIGNED {
            if self.open.term == term && self.open.index <= index {
                self.session = self.open.index;
                self.open.state = S_DONE;
            } else if self.open.index == index {
                requeue(
                    &mut self.open.state,
                    &mut self.open.due,
                    &mut self.open.backoff,
                    now,
                    min,
                    max,
                );
            }
        }
        for s in self.slots.iter_mut().filter(|s| s.state == S_ASSIGNED) {
            if s.term == term && s.index <= index {
                s.state = S_DONE;
            } else if s.index == index {
                requeue(&mut s.state, &mut s.due, &mut s.backoff, now, min, max);
            }
        }
    }

    /// The next committed command's ticket, freeing its slot.
    pub fn take_done(&mut self) -> Option<u64> {
        let s = self.slots.iter_mut().find(|s| s.state == S_DONE)?;
        let t = s.ticket;
        *s = Slot::EMPTY;
        Some(t)
    }

    /// The next failed command's `(ticket, CLIENT_REJECT_* status)`,
    /// freeing its slot.
    pub fn take_failed(&mut self) -> Option<(u64, u8)> {
        let s = self.slots.iter_mut().find(|s| s.state == S_FAILED)?;
        let r = (s.ticket, s.status);
        *s = Slot::EMPTY;
        Some(r)
    }

    /// Start a new session (the state machine answered `Expired`). Every
    /// unfinished command keeps its ticket, is numbered again from 1 in its
    /// old order (a new session's window starts at 1), and is sent under
    /// the new session once it opens. Commands already done or failed keep
    /// their slots until taken. Returns how many were renumbered.
    pub fn reopen(&mut self, now: u64) -> usize {
        self.session = 0;
        self.generation = self.generation.wrapping_add(1);
        self.open = Slot::EMPTY;
        self.open.state = S_QUEUED;
        self.open.due = now;
        self.open.backoff = self.timing.backoff_min_ms;
        let mut order = [usize::MAX; N];
        let mut k = 0;
        for (i, s) in self.slots.iter().enumerate() {
            if matches!(s.state, S_QUEUED | S_SENT | S_ASSIGNED) {
                order[k] = i;
                k += 1;
            }
        }
        order[..k].sort_unstable_by_key(|&i| self.slots[i].seq);
        for (n, &i) in order[..k].iter().enumerate() {
            let s = &mut self.slots[i];
            s.seq = n as u64 + 1;
            s.state = S_QUEUED;
            s.due = now;
            s.backoff = self.timing.backoff_min_ms;
        }
        self.next_seq = k as u64 + 1;
        k
    }
}

/// Send again after the current backoff, and double it.
fn requeue(state: &mut u8, due: &mut u64, backoff: &mut u64, now: u64, min: u64, max: u64) {
    *state = S_QUEUED;
    *due = now + *backoff;
    *backoff = (*backoff * 2).clamp(min, max);
}
