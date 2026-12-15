//! A group's configuration, as its log, its stores and its peers carry it:
//! config-change entries, the membership record, the track of the configs a log
//! holds, and the messages that publish one.

use super::*;

/// True when `buf` begins with [`CONFIG_CHANGE_MAGIC`].
#[inline]
pub fn has_config_change_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[..8] == CONFIG_CHANGE_MAGIC
}

/// Whether a replicated admin entry's body,
/// `[ADMIN_MAGIC:8][command_id:u32][op_code:u8]...`, freezes the group
/// (`Some(true)`) or thaws it; `None` for any other body.
pub fn decode_freeze(body: &[u8]) -> Option<bool> {
    if !has_admin_magic(body) {
        return None;
    }
    match *body.get(12)? {
        ADMIN_OP_FREEZE => Some(true),
        ADMIN_OP_THAW => Some(false),
        _ => None,
    }
}

/// Whether `body` is an entry of the substrate's own, told apart from
/// application bytes by the magic it starts with. Only the start of an
/// entry is ever looked at, so such a body is never batched with another.
pub fn is_substrate_entry(body: &[u8]) -> bool {
    has_admin_magic(body) || has_config_change_magic(body) || has_timing_magic(body)
}

pub const CONFIG_CHANGE_OP_JOINT: u8 = 0x01;

pub const CONFIG_CHANGE_OP_NEW: u8 = 0x02;

/// Replace the learner set. Learners receive the log but count toward
/// NO quorum — not the commit tally, not the durability tally, not an
/// election. They exist so a replica can catch up on the real log
/// before it is made a voter: a voter added cold would join with an
/// empty log and immediately count toward both majorities, which can
/// stall commit until it catches up and can lose entries if the leader
/// fails meanwhile.
///
/// Body is the same shape as the voter ops — the id list is the
/// COMPLETE learner set, not a delta, so replay is idempotent.
pub const CONFIG_CHANGE_OP_LEARNER: u8 = 0x03;

/// The voters a forced reconfiguration left (`clustor force-group`), with
/// the cluster epoch it opened as a `u32` after the ids. It replaces the
/// whole configuration: no joint set, no learners. The survivor's first
/// entry as leader, so a member added later replays the old group's config
/// entries, then this one, and ends in the new group.
pub const CONFIG_CHANGE_OP_FORCE: u8 = 0x04;

/// A FORCE body past its ids.
pub const CONFIG_FORCE_EPOCH_LEN: usize = 4;

/// Fixed prefix of a config-change body: the 8-byte magic, the op code
/// and the id count. A buffer must be `CONFIG_CHANGE_HDR + voters.len()`
/// or [`encode_config_change`] refuses it and returns 0.
pub const CONFIG_CHANGE_HDR: usize = 10;

/// Encode a config-change entry body for the WAL log. Layout:
///   `[CONFIG_CHANGE_MAGIC:8][op_code:u8][voter_count:u8][voter_id_0..n-1:u8]`
/// Returns total bytes written or 0 on buffer-too-small.
#[inline]
pub fn encode_config_change(buf: &mut [u8], op_code: u8, voters: &[u8]) -> usize {
    let n = voters.len().min(0xFF);
    let total = CONFIG_CHANGE_HDR + n;
    if buf.len() < total {
        return 0;
    }
    Writer::new(buf)
        .bytes(&CONFIG_CHANGE_MAGIC)
        .u8(op_code)
        .u8(n as u8)
        .bytes(&voters[..n]);
    total
}

/// Decode a config-change body. Returns `(op_code, voter_ids_offset, voter_count)`
/// or `None` if the body doesn't start with `CONFIG_CHANGE_MAGIC` or is
/// truncated.
#[inline]
pub fn decode_config_change(buf: &[u8]) -> Option<(u8, usize, usize)> {
    if !has_config_change_magic(buf) || buf.len() < 10 {
        return None;
    }
    let op_code = buf[8];
    let n = buf[9] as usize;
    if buf.len() < 10 + n {
        return None;
    }
    Some((op_code, 10, n))
}

/// The FORCE entry's body: [`encode_config_change`]'s, then the epoch.
pub fn encode_config_force(buf: &mut [u8], epoch: u32, voters: &[u8]) -> usize {
    let n = encode_config_change(buf, CONFIG_CHANGE_OP_FORCE, voters);
    if n == 0 || buf.len() < n + CONFIG_FORCE_EPOCH_LEN {
        return 0;
    }
    buf[n..n + CONFIG_FORCE_EPOCH_LEN].copy_from_slice(&epoch.to_le_bytes());
    n + CONFIG_FORCE_EPOCH_LEN
}

/// The epoch a FORCE body opens, or `None` when it is another op's or
/// short.
pub fn decode_config_force_epoch(buf: &[u8]) -> Option<u32> {
    let (op, off, n) = decode_config_change(buf)?;
    if op != CONFIG_CHANGE_OP_FORCE {
        return None;
    }
    let e = buf.get(off + n..off + n + CONFIG_FORCE_EPOCH_LEN)?;
    Some(u32::from_le_bytes([e[0], e[1], e[2], e[3]]))
}

/// Replica ids a configuration names: `types::MAX_NODES`. An id at or
/// above it is ignored wherever a configuration is applied.
pub const MEMBERSHIP_IDS: u8 = 7;

/// A group's configuration as bitmasks of replica ids: the voters, the
/// joint set while a change is under way (empty otherwise), and the
/// learners, and whether an operator has frozen the group, with the entry
/// that made it so. On the wire and on
/// disk ([`MEMBERSHIP_LEN`] bytes):
/// `[current:u8][joint:u8][learners:u8][frozen:u8][epoch:u32][config_index:u64]
/// [config_term:u64]`.
///
/// `config_index` is 0 while the group is as it started. `(epoch,
/// config_index)` orders any two configurations of one group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    pub current: u8,
    pub joint: u8,
    pub learners: u8,
    /// `FREEZE` is in force: the group takes no client write until `THAW`.
    /// Part of the configuration so that it outlives the entry that said
    /// so, which compaction retires.
    pub frozen: bool,
    /// The cluster epoch: 0, and one more for each forced reconfiguration.
    pub epoch: u32,
    /// The config, `FREEZE` or `THAW` entry that left this configuration.
    pub config_index: u64,
    pub config_term: u64,
}

pub const MEMBERSHIP_LEN: usize = 24;

/// The `config_index` of a forced configuration dated to the end of a log
/// no one has read yet. Replay puts the index it finds in its place.
pub const CONFIG_AT_LOG_END: u64 = u64::MAX;

impl Membership {
    /// The first `voters` replicas, as a group starts.
    pub fn initial(voters: u8) -> Self {
        let n = voters.min(MEMBERSHIP_IDS);
        Membership {
            current: ((1u16 << n) - 1) as u8,
            ..NO_MEMBERSHIP
        }
    }

    /// A forced reconfiguration whose entry is not in the log yet: the
    /// index is the last one of the old group's, and no term made it.
    pub fn forced(&self) -> bool {
        self.config_index != 0 && self.config_term == 0
    }

    /// The three sets alone.
    pub fn sets(&self) -> [u8; 3] {
        [self.current, self.joint, self.learners]
    }

    pub fn joint_active(&self) -> bool {
        self.joint != 0
    }

    /// Apply the committed config entry `(index, term, body)`: JOINT layers
    /// the joint set, NEW installs the voters and ends the joint state (a
    /// new voter stops being a learner), LEARNER replaces the learners
    /// (never a voter), FORCE replaces the sets and opens its epoch. A
    /// replicated `FREEZE` or `THAW` is one too ([`Self::apply_freeze`]).
    ///
    /// An entry at or below `config_index` is already in, or the old
    /// group's after a forced reconfiguration; a FORCE of an epoch already
    /// open is a second copy of the one that opened it. Those, and
    /// anything else, change nothing and return false.
    pub fn apply_config(&mut self, index: u64, term: u64, body: &[u8]) -> bool {
        if let Some(frozen) = decode_freeze(body) {
            return self.apply_freeze(index, term, frozen);
        }
        let Some((op, off, n)) = decode_config_change(body) else {
            return false;
        };
        if index <= self.config_index {
            return false;
        }
        let mut set = 0u8;
        for &id in &body[off..off + n] {
            if id < MEMBERSHIP_IDS {
                set |= 1 << id;
            }
        }
        match op {
            CONFIG_CHANGE_OP_JOINT => self.joint = set,
            CONFIG_CHANGE_OP_NEW => {
                self.current = set;
                self.joint = 0;
                self.learners &= !set;
            }
            CONFIG_CHANGE_OP_LEARNER => self.learners = set & !self.current & !self.joint,
            CONFIG_CHANGE_OP_FORCE => {
                let Some(epoch) = decode_config_force_epoch(body) else {
                    return false;
                };
                if epoch < self.epoch || (epoch == self.epoch && !self.forced()) {
                    return false;
                }
                self.current = set;
                self.joint = 0;
                self.learners = 0;
                self.epoch = epoch;
            }
            _ => return false,
        }
        self.config_index = index;
        self.config_term = term;
        true
    }

    pub fn encode(&self) -> [u8; MEMBERSHIP_LEN] {
        let mut b = [0u8; MEMBERSHIP_LEN];
        Writer::new(&mut b)
            .bytes(&self.sets())
            .bool(self.frozen)
            .u32(self.epoch)
            .u64(self.config_index)
            .u64(self.config_term);
        b
    }

    /// Apply the committed `FREEZE` (`frozen`) or `THAW` entry
    /// `(index, term)`, in its order among the config entries.
    pub fn apply_freeze(&mut self, index: u64, term: u64, frozen: bool) -> bool {
        if index <= self.config_index {
            return false;
        }
        self.frozen = frozen;
        self.config_index = index;
        self.config_term = term;
        true
    }

    /// `None` when short, or when `frozen` is neither 0 nor 1.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b, MEMBERSHIP_LEN)?;
        let (current, joint, learners) = (r.u8(), r.u8(), r.u8());
        let frozen = match r.u8() {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Membership {
            current,
            joint,
            learners,
            frozen,
            epoch: r.u32(),
            config_index: r.u64(),
            config_term: r.u64(),
        })
    }
}

pub(super) const NO_MEMBERSHIP: Membership = Membership {
    current: 0,
    joint: 0,
    learners: 0,
    frozen: false,
    epoch: 0,
    config_index: 0,
    config_term: 0,
};

/// Config entries the log holds above its configuration base. Raft
/// takes one change at a time, so all but the newest one or
/// two are committed; when the list is full the oldest is folded into
/// the base.
pub(super) const CFG_LOG: usize = 16;

/// The configuration after the config entry at `index`.
#[derive(Clone, Copy)]
pub(super) struct CfgPoint {
    pub(super) index: u64,
    pub(super) membership: Membership,
}

pub(super) const NO_CFG_POINT: CfgPoint = CfgPoint {
    index: 0,
    membership: NO_MEMBERSHIP,
};

/// A group's configuration as a log has it: as of `base_index`, and
/// after each config entry above it (oldest first), so a snapshot at any
/// index the log holds records the configuration as of that index.
#[derive(Clone, Copy)]
pub struct CfgTrack {
    pub(super) base: Membership,
    pub(super) base_index: u64,
    pub(super) points: [CfgPoint; CFG_LOG],
    pub(super) len: u8,
}

pub const NO_CFG_TRACK: CfgTrack = CfgTrack {
    base: NO_MEMBERSHIP,
    base_index: 0,
    points: [NO_CFG_POINT; CFG_LOG],
    len: 0,
};

impl CfgTrack {
    /// The configuration as of `index` (at most the newest the log holds).
    pub fn at(&self, index: u64) -> Membership {
        let mut m = self.base;
        for p in &self.points[..self.len as usize] {
            if p.index > index {
                break;
            }
            m = p.membership;
        }
        m
    }

    /// The configuration is `m` as of `index`: a snapshot's, or the
    /// group's initial one. Nothing the log held at or below it says
    /// otherwise.
    pub fn set(&mut self, index: u64, m: Membership) {
        let n = self.len as usize;
        let keep = self.points[..n].iter().filter(|p| p.index > index).count();
        self.points.copy_within(n - keep..n, 0);
        self.len = keep as u8;
        self.base = m;
        self.base_index = index;
    }

    /// A config entry, `body`, taken at `index` in `term` (above every one
    /// held).
    pub fn note(&mut self, index: u64, term: u64, body: &[u8]) {
        if index <= self.base_index {
            return;
        }
        let mut m = self.at(index);
        m.apply_config(index, term, body);
        if self.len as usize == CFG_LOG {
            let oldest = self.points[0];
            self.set(oldest.index, oldest.membership);
        }
        self.points[self.len as usize] = CfgPoint {
            index,
            membership: m,
        };
        self.len += 1;
    }

    /// Everything through `index` is committed: its config entries are
    /// the base now.
    pub fn fold_through(&mut self, index: u64) {
        if index > self.base_index {
            let m = self.at(index);
            self.set(index, m);
        }
    }

    /// The log above `keep` is gone: so are its config entries.
    pub fn truncate(&mut self, keep: u64) {
        while self.len > 0 && self.points[self.len as usize - 1].index > keep {
            self.len -= 1;
        }
    }
}

/// Payload length of [`MSG_QUORUM_CONFIG`].
pub const QUORUM_CONFIG_LEN: usize = 18;

/// A group's quorum configuration, as [`MSG_QUORUM_CONFIG`] carries it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QuorumConfig {
    pub current: u8,
    pub joint: u8,
    pub joint_active: bool,
    pub learners: u8,
    pub initial: u8,
    pub site_map: u32,
    pub min_sites: u8,
    pub leader_term: u64,
}

#[inline]
pub fn encode_quorum_config(buf: &mut [u8; QUORUM_CONFIG_LEN], c: &QuorumConfig) {
    Writer::new(buf)
        .u8(c.current)
        .u8(c.joint)
        .bool(c.joint_active)
        .u8(c.learners)
        .u8(c.initial)
        .u32(c.site_map)
        .u8(c.min_sites)
        .u64(c.leader_term);
}

/// `None` for a short payload or one naming no current voter: no quorum
/// can be tallied over an empty set.
#[inline]
pub fn decode_quorum_config(buf: &[u8]) -> Option<QuorumConfig> {
    if buf.len() < QUORUM_CONFIG_LEN || buf[0] == 0 {
        return None;
    }
    Some(QuorumConfig {
        current: buf[0],
        joint: buf[1],
        joint_active: buf[2] != 0,
        learners: buf[3],
        initial: buf[4],
        site_map: u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
        min_sites: buf[9],
        leader_term: u64::from_le_bytes([
            buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16], buf[17],
        ]),
    })
}

/// Payload length of [`MSG_MEMBERSHIP_STATE`].
pub const MEMBERSHIP_STATE_LEN: usize = 11 + MEMBERSHIP_LEN + 2;

/// Offset of `caught_up` in [`MSG_MEMBERSHIP_STATE`].
pub const MEMBERSHIP_STATE_CAUGHT_UP: usize = 11 + MEMBERSHIP_LEN;

/// A [`MSG_MEMBERSHIP_STATE`] record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MembershipState {
    pub partition_id: u16,
    /// `None` while the group has no known leader.
    pub leader: Option<u8>,
    pub term: u64,
    pub membership: Membership,
    pub caught_up: u8,
    pub durability_mode: u8,
}

#[inline]
pub fn encode_membership_state(buf: &mut [u8; MEMBERSHIP_STATE_LEN], m: &MembershipState) {
    Writer::new(buf)
        .u16(m.partition_id)
        .u8(m.leader.unwrap_or(0xFF))
        .u64(m.term)
        .bytes(&m.membership.encode())
        .u8(m.caught_up)
        .u8(m.durability_mode);
}

/// `None` for a short payload or one naming no voter.
#[inline]
pub fn decode_membership_state(buf: &[u8]) -> Option<MembershipState> {
    let buf = buf.get(..MEMBERSHIP_STATE_LEN)?;
    let membership = Membership::decode(&buf[11..])?;
    if membership.current == 0 {
        return None;
    }
    Some(MembershipState {
        partition_id: u16::from_le_bytes([buf[0], buf[1]]),
        leader: (buf[2] != 0xFF).then_some(buf[2]),
        term: u64::from_le_bytes([
            buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10],
        ]),
        membership,
        caught_up: buf[MEMBERSHIP_STATE_CAUGHT_UP],
        durability_mode: buf[MEMBERSHIP_STATE_CAUGHT_UP + 1],
    })
}
