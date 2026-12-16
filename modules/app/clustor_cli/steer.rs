//! steer — the decisions of `admit` and `retire`, the two verbs that take a
//! group to a membership rather than send it one command.
//!
//! Each reads a partition's `/status` line and names the next command, or
//! says there is none. Everything is decided from what the group says its
//! members are, and nothing from what this run has done, so a run cut
//! short, or overtaken by an election, is carried on by running it again.

/// What to bring about for one replica.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Goal {
    /// A voter: taken as a learner first, promoted once it has caught up.
    Admit,
    /// No member at all.
    Retire,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// The goal holds.
    Done,
    /// No command helps now: an election or another change is open.
    Wait,
    AddLearner,
    RemoveLearner,
    AddVoter,
    RemoveVoter,
    /// Hand leadership to this replica: a leader is not retired in place.
    TransferTo(u8),
    /// The replica is the group's only voter.
    LastVoter,
}

/// What a status line says of the membership. Sets are bit per replica id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct View {
    /// The replica the node takes for the leader.
    pub leader: Option<u8>,
    pub voters: u8,
    pub learners: u8,
    /// A configuration change is open.
    pub joint: bool,
    /// How old the reading is.
    pub age_ms: u64,
}

pub fn decide(goal: Goal, replica: u8, v: &View) -> Next {
    let bit = 1u8.checked_shl(u32::from(replica)).unwrap_or(0);
    let Some(leader) = v.leader else {
        return Next::Wait;
    };
    // An open change is not final: what it opens with may be undone.
    if v.joint {
        return Next::Wait;
    }
    let voter = v.voters & bit != 0;
    let learner = v.learners & bit != 0;
    match goal {
        Goal::Admit if voter => Next::Done,
        Goal::Admit if learner => Next::AddVoter,
        Goal::Admit => Next::AddLearner,
        Goal::Retire if learner => Next::RemoveLearner,
        Goal::Retire if !voter => Next::Done,
        Goal::Retire => {
            let rest = v.voters & !bit;
            if rest == 0 {
                Next::LastVoter
            } else if leader == replica {
                Next::TransferTo(rest.trailing_zeros() as u8)
            } else {
                Next::RemoveVoter
            }
        }
    }
}

/// Read partition `partition`'s line of a `/status` answer. `None` when the
/// node does not list the partition or leaves out what a decision needs.
pub fn view(status: &[u8], partition: u16) -> Option<View> {
    let line = status
        .split(|&c| c == b'\n')
        .find(|l| field(l, b"partition").and_then(number) == Some(u64::from(partition)))?;
    Some(View {
        leader: field(line, b"leader")
            .and_then(number)
            .and_then(|n| u8::try_from(n).ok()),
        voters: set(field(line, b"voters")?)?,
        learners: set(field(line, b"learners")?)?,
        joint: field(line, b"joint")? != b"-",
        age_ms: field(line, b"age_ms").and_then(number)?,
    })
}

/// Partitions with no line in a `/status` answer, which the node says it has.
pub fn unlisted(status: &[u8]) -> bool {
    status
        .split(|&c| c == b'\n')
        .any(|l| l.starts_with(b"untracked="))
}

/// The first partition a `/status` answer lists, and whether it lists
/// another: the node's only one, if not.
pub fn first(status: &[u8]) -> Option<(u16, bool)> {
    let mut ids = status
        .split(|&c| c == b'\n')
        .filter_map(|l| field(l, b"partition").and_then(number))
        .filter_map(|n| u16::try_from(n).ok());
    let first = ids.next()?;
    Some((first, ids.next().is_some()))
}

/// The value of `name=value` in a status line.
fn field<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    line.split(|&c| c == b' ')
        .find_map(|f| f.strip_prefix(name)?.strip_prefix(b"="))
}

/// Decimal digits and nothing else.
pub fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for &c in text {
        let digit = c.checked_sub(b'0').filter(|d| *d <= 9)?;
        n = n.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(n)
}

/// A comma-separated id list, `-` when empty.
fn set(text: &[u8]) -> Option<u8> {
    let mut bits = 0u8;
    if text == b"-" {
        return Some(bits);
    }
    for id in text.split(|&c| c == b',') {
        bits |= 1u8.checked_shl(u32::try_from(number(id)?).ok()?)?;
    }
    Some(bits)
}
