//! When a group next needs a step, read off its state after one: the
//! earliest timer it runs, whether it holds work the next step takes
//! without waiting on an input, an output or the clock, and a mark that
//! moves whenever a step got something done.

use super::*;

/// How often, in ms, a group whose metadata is still being read or made
/// durable looks again, behind the fs provider's own completion wake.
const META_POLL_MS: u64 = 10;

/// The earliest time this group's step has timed work, or `None` while
/// nothing waits on the clock. A deadline the step services whenever it
/// runs may be at or before `now`, which asks for the next pass at once; a
/// deadline only some paths look at counts only while ahead of `now`.
#[must_use]
pub fn next_due(s: &Raft, now: u64) -> Option<u64> {
    if s.meta_load_pending || !meta_settled(s) {
        return Some(now.saturating_add(META_POLL_MS));
    }
    if s.meta_refused != META_REFUSED_NONE {
        return None;
    }
    let mut at = u64::MAX;
    let mut due = |t: u64| at = at.min(t);
    let timeout = u64::from(s.election_timeout_ms);
    match s.role {
        ROLE_FOLLOWER if !s.learner_mode => due(s.election_deadline_ms),
        ROLE_CANDIDATE => due(s.election_deadline_ms),
        ROLE_LEADER => {
            due(s
                .last_heartbeat_ms
                .saturating_add(u64::from(s.heartbeat_interval_ms)));
            due(s.quorum_ms.saturating_add(timeout));
        }
        _ => {}
    }
    if s.truncate_pending && !s.truncate_delivered {
        due(s.truncate_deadline_ms);
    }
    if s.pending_transfer_to != NO_TRANSFER && s.transfer_deadline_ms != 0 {
        due(s.transfer_deadline_ms);
    }
    for p in s.probes.iter().filter(|p| p.probe_id != 0) {
        due(p.deadline_ms);
    }
    for f in s.fwd_reads.iter().filter(|f| f.read_id != 0) {
        due(f.deadline_ms);
    }
    let mut ahead = |t: u64| {
        if t > now {
            at = at.min(t);
        }
    };
    for f in s
        .fwd_writes
        .iter()
        .filter(|f| f.fwd_id != 0 && f.state == FW_WAIT)
    {
        ahead(f.deadline_ms);
        ahead(f.next_query_ms);
    }
    for a in s
        .admin_fwd
        .iter()
        .filter(|a| a.command_id != 0 && !a.answered)
    {
        ahead(a.deadline_ms);
    }
    if !s.holdoff_over_logged {
        ahead(s.holdoff_until_ms);
    }
    if s.no_leader_since_ms != 0 {
        ahead(s.no_leader_since_ms + NO_LEADER_HOLD_MS.max(2 * timeout));
    }
    (at != u64::MAX).then_some(at)
}

/// Whether this group holds work its next step takes at once: a commit
/// horizon raised after it stepped, read answers backed up behind a queue
/// apply has since drained, or a compaction point apply has since passed.
#[must_use]
pub fn wants_step(s: &Raft, applied: Index) -> bool {
    s.commit_in.dirty
        || s.reply_backlog_len > 0
        || (s.compact_before_pending != 0 && s.compact_before_pending <= applied)
}

/// A mark over what a step moves when it gets something done — role, term,
/// leader, log tip, commit index and every inbox's position — so that a
/// step that moved it is followed by one more, which takes what this one
/// handed on.
#[must_use]
pub fn mark(s: &Raft) -> u64 {
    let mut h = u64::from(s.role) | (u64::from(s.leader_id as u8) << 8);
    let mut mix = |v: u64| h = (h ^ v).wrapping_mul(0x0100_0000_01B3);
    mix(s.current_term);
    mix(s.last_log_index);
    mix(s.commit_index);
    for ib in [
        &s.inbox_rpc,
        &s.inbox_fwd,
        &s.inbox_prop_p,
        &s.inbox_prop_pt,
        &s.inbox_flushed,
        &s.inbox_replay,
        &s.inbox_snap,
        &s.inbox_admin,
    ] {
        mix(u64::from(ib.cursor()));
    }
    mix(s.outbox_ae.used() as u64);
    mix(s.outbox_bodies.used() as u64);
    h
}
