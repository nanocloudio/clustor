//! Exactly-once apply for keyed proposals: the state machine's
//! half of the delivery contract, beside `proposer_core.rs`.
//!
//! A tagged proposal is answered once, but the answer does not settle
//! whether it applies: an assigned entry can be truncated by a leader
//! change, a forward whose leader went silent ends `OUTCOME_UNKNOWN` and
//! may still commit, and a crashed node answers nothing. A proposer that
//! needs its command applied must therefore send it again, and a resend
//! may land in the log twice. The second copy must not apply twice. Only
//! the state machine sees the order entries apply in, so it is the one
//! that decides (the client-session scheme of the Raft paper, §6.3).
//!
//! A keyed body starts with [`KEY_LEN`] bytes:
//! `[IDEMPOTENCY_CMD_MAGIC "IDK1"][proposer_id:u64 LE][seq:u64 LE]`,
//! then the command.
//!
//! **Sessions.** A proposer first proposes an *open*: the key
//! `(0, 0)` and no command. The log index that open commits at is the
//! proposer's id from then on, so ids are unique and never reused, and a
//! duplicated open only opens a session nobody uses. The proposer then
//! numbers its commands 1, 2, 3, … and never has more than [`WINDOW`] of
//! them between its oldest unfinished one and its newest (`proposer_core`
//! enforces both).
//!
//! [`Dedup`] keeps, per proposer, the highest `seq` below which every
//! command has applied, plus a [`WINDOW`]-bit map above it, and judges each
//! keyed entry in apply order:
//!
//! - [`Judgement::Apply`]: first time; apply the command.
//! - [`Judgement::Duplicate`]: applied before; skip it.
//! - [`Judgement::Opened`]: an open; the session `index` now exists.
//! - [`Judgement::Expired`]: not applied, and never will be under this key:
//!   no session has this id (it was evicted, or never opened), or the `seq`
//!   jumped past the window. Applying it could apply a command twice, so
//!   the state machine answers it as expired and the proposer opens a new
//!   session.
//!
//! The table holds `N` proposers. When a new one arrives at a full table
//! the one whose last applied entry is oldest is evicted. Every replica
//! applies the same entries in the same order, so every replica evicts the
//! same proposer: the decision is part of the replicated state. That state
//! rides in the app snapshot ([`Dedup::encode`] / [`Dedup::decode`]), or a
//! replica rebuilt from an image would apply a duplicate the others
//! skipped.

/// The keyed-body prefix length.
pub const KEY_LEN: usize = 20;
/// How far a proposer's newest `seq` may run past its oldest unfinished one.
pub const WINDOW: usize = 64;
/// One proposer's record in [`Dedup::encode`].
pub const ENTRY_LEN: usize = 32;

/// How a keyed body begins. An application's own prefix, written by
/// `proposer_core.rs`: clustor never reads it.
pub const IDEMPOTENCY_CMD_MAGIC: [u8; 4] = *b"IDK1";

/// Write the key prefix for `(proposer_id, seq)` into `out`; `None` when
/// `out` is shorter than [`KEY_LEN`].
pub fn encode_key(out: &mut [u8], proposer_id: u64, seq: u64) -> Option<usize> {
    let o = out.get_mut(..KEY_LEN)?;
    o[0..4].copy_from_slice(&IDEMPOTENCY_CMD_MAGIC);
    o[4..12].copy_from_slice(&proposer_id.to_le_bytes());
    o[12..20].copy_from_slice(&seq.to_le_bytes());
    Some(KEY_LEN)
}

/// Split a committed body into `((proposer_id, seq), command)` when it
/// carries a key; `None` for an unkeyed body.
pub fn decode_key(body: &[u8]) -> Option<((u64, u64), &[u8])> {
    if body.len() < KEY_LEN || body[0..4] != IDEMPOTENCY_CMD_MAGIC {
        return None;
    }
    let mut p = [0u8; 8];
    p.copy_from_slice(&body[4..12]);
    let mut q = [0u8; 8];
    q.copy_from_slice(&body[12..20]);
    Some((
        (u64::from_le_bytes(p), u64::from_le_bytes(q)),
        &body[KEY_LEN..],
    ))
}

/// What to do with one keyed entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Judgement {
    Apply,
    Duplicate,
    Opened,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entry {
    proposer_id: u64,
    /// Every `seq <= high` has applied.
    high: u64,
    /// Bit `i`: `high + 1 + i` has applied.
    bits: u64,
    /// The log index of this proposer's last applied entry (eviction age).
    last_index: u64,
}

const EMPTY: Entry = Entry {
    proposer_id: 0,
    high: 0,
    bits: 0,
    last_index: 0,
};

/// Why [`Dedup::decode`] refused an image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// Shorter than its count says, or a ragged tail.
    Malformed,
    /// More proposers than this table holds.
    TooMany { count: usize, capacity: usize },
}

/// The per-proposer dedup table of one partition's state machine.
#[derive(Clone, Copy)]
pub struct Dedup<const N: usize> {
    entries: [Entry; N],
    len: usize,
    evictions: u64,
}

impl<const N: usize> Default for Dedup<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Dedup<N> {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY; N],
            len: 0,
            evictions: 0,
        }
    }

    /// Proposers held.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Proposers evicted so far (replicated, like the table).
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Judge the keyed entry `(proposer_id, seq)` applied at log `index`,
    /// and record it when it applies. Call once per committed keyed entry,
    /// in apply order.
    pub fn judge(&mut self, proposer_id: u64, seq: u64, index: u64) -> Judgement {
        if proposer_id == 0 && seq == 0 {
            let i = self.admit(index);
            self.entries[i].last_index = index;
            return Judgement::Opened;
        }
        if proposer_id == 0 || seq == 0 {
            return Judgement::Expired;
        }
        let Some(i) = self.entries[..self.len]
            .iter()
            .position(|e| e.proposer_id == proposer_id)
        else {
            return Judgement::Expired;
        };
        let e = &mut self.entries[i];
        if seq <= e.high {
            return Judgement::Duplicate;
        }
        let d = seq - e.high - 1;
        if d >= WINDOW as u64 {
            return Judgement::Expired;
        }
        if e.bits & (1u64 << d) != 0 {
            return Judgement::Duplicate;
        }
        e.bits |= 1u64 << d;
        while e.bits & 1 != 0 {
            e.bits >>= 1;
            e.high += 1;
        }
        e.last_index = index;
        Judgement::Apply
    }

    /// Whether `(proposer_id, seq)` has applied, without recording anything.
    pub fn applied(&self, proposer_id: u64, seq: u64) -> bool {
        let Some(e) = self.entries[..self.len]
            .iter()
            .find(|e| e.proposer_id == proposer_id)
        else {
            return false;
        };
        if seq == 0 {
            return false;
        }
        if seq <= e.high {
            return true;
        }
        let d = seq - e.high - 1;
        d < WINDOW as u64 && e.bits & (1u64 << d) != 0
    }

    /// A slot for a new session: a free one, else the least recently
    /// applied session's (lowest index first, then lowest id, so the
    /// choice is a function of the replicated state alone).
    fn admit(&mut self, proposer_id: u64) -> usize {
        let i = if self.len < N {
            self.len += 1;
            self.len - 1
        } else {
            let mut v = 0;
            for j in 1..N {
                let (a, b) = (&self.entries[j], &self.entries[v]);
                if (a.last_index, a.proposer_id) < (b.last_index, b.proposer_id) {
                    v = j;
                }
            }
            self.evictions += 1;
            v
        };
        self.entries[i] = Entry {
            proposer_id,
            ..EMPTY
        };
        i
    }

    /// The bytes [`Dedup::encode`] writes for this table.
    pub fn encoded_len(&self) -> usize {
        16 + self.len * ENTRY_LEN
    }

    /// Write the table for an app snapshot:
    /// `[count:u32][rsvd:u32][evictions:u64]` then per proposer
    /// `[proposer_id:u64][high:u64][bits:u64][last_index:u64]`, in id order
    /// so equal tables encode equal bytes. `None` when `out` is short.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let n = self.encoded_len();
        let o = out.get_mut(..n)?;
        o[0..4].copy_from_slice(&(self.len as u32).to_le_bytes());
        o[4..8].copy_from_slice(&[0; 4]);
        o[8..16].copy_from_slice(&self.evictions.to_le_bytes());
        let mut sorted = self.entries;
        sorted[..self.len].sort_unstable_by_key(|e| e.proposer_id);
        for (k, e) in sorted[..self.len].iter().enumerate() {
            let b = &mut o[16 + k * ENTRY_LEN..16 + (k + 1) * ENTRY_LEN];
            b[0..8].copy_from_slice(&e.proposer_id.to_le_bytes());
            b[8..16].copy_from_slice(&e.high.to_le_bytes());
            b[16..24].copy_from_slice(&e.bits.to_le_bytes());
            b[24..32].copy_from_slice(&e.last_index.to_le_bytes());
        }
        Some(n)
    }

    /// Replace the table with an image [`Dedup::encode`] wrote, returning
    /// the bytes it took.
    pub fn decode(&mut self, bytes: &[u8]) -> Result<usize, DecodeError> {
        if bytes.len() < 16 {
            return Err(DecodeError::Malformed);
        }
        let u64_at = |b: &[u8], o: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(a)
        };
        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if count > N {
            return Err(DecodeError::TooMany { count, capacity: N });
        }
        let n = 16 + count * ENTRY_LEN;
        if bytes.len() < n {
            return Err(DecodeError::Malformed);
        }
        let mut t = Self::new();
        t.evictions = u64_at(bytes, 8);
        for k in 0..count {
            let o = 16 + k * ENTRY_LEN;
            t.entries[k] = Entry {
                proposer_id: u64_at(bytes, o),
                high: u64_at(bytes, o + 8),
                bits: u64_at(bytes, o + 16),
                last_index: u64_at(bytes, o + 24),
            };
        }
        t.len = count;
        *self = t;
        Ok(n)
    }
}
