//! Votes, candidacy and the changes of role.

use super::*;

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_vote_request(
    s: &mut Raft,
    sys: &SyscallTable,
    msg_type: u8,
    plen: u16,
) {
    // Slice to the declared payload before decoding. `msg_buf` is a
    // long-lived scratch buffer: handing the decoder the whole array
    // would let a frame shorter than a vote request pass the length
    // check on the strength of whatever message occupied those bytes
    // last, and a vote is granted off the result. Every decode against
    // `msg_buf` in this graph is bounded the same way.
    let Some((term, candidate, last_index, last_term)) =
        wire::decode_vote_request(&s.msg_buf[..plen as usize])
    else {
        return;
    };

    let is_pre_vote = msg_type == wire::MSG_PRE_VOTE;

    // Step down if term is higher (only for real votes, not pre-votes).
    // IN MEMORY only: the persisted record is written exactly once
    // below, folded with the grant decision, so this path never costs
    // two metadata round-trips and never persists a state it later
    // amends.
    let term_advanced = !is_pre_vote && term > s.current_term;
    if term_advanced {
        become_follower_mem(s, term);
    }

    // Grant conditions:
    // 1. Term >= our term
    // 2. We haven't voted for someone else this term (or it's a pre-vote)
    // 3. Candidate's log is at least as up-to-date as ours
    //
    // Our own place in the configuration is not among them. The candidate
    // tallies only the voters of the configuration IT holds
    // (`handle_vote_response`), and near a membership change that can
    // include a replica that does not count itself: a leader that removed
    // itself while the others are still joint, or a learner whose
    // promotion has not reached `C_new`. Withholding the vote there leaves
    // the group unable to elect; one the candidate does not count is
    // ignored.
    let term_ok = term >= s.current_term;
    // A grant still waiting on its durable record holds this term's vote
    // for its candidate exactly as an adopted one does.
    let pending = s.vote_wait && s.vote_wait_term == s.current_term;
    let vote_ok = is_pre_vote
        || (s.voted_for == REPLICA_NONE && (!pending || s.vote_wait_cand == candidate))
        || s.voted_for == candidate as i8;
    let log_ok = last_term > s.last_log_term
        || (last_term == s.last_log_term && last_index >= s.last_log_index);

    let mut granted = term_ok && vote_ok && log_ok;

    // Pre-vote liveness (Raft dissertation §9.6): a server that is in
    // contact with a leader — it IS the leader, or it has heard an
    // AppendEntries within the election timeout — denies pre-votes. A
    // candidate that timed out because its OWN intake stalled would
    // otherwise depose a leader the rest of the cluster can hear
    // perfectly well, and a node whose groups all stall at once turns
    // into a node-wide re-election. The candidate keeps re-campaigning
    // and gets its pre-vote the moment the leader really is gone.
    if granted && is_pre_vote {
        let now = dev_millis(sys);
        let leader_live = s.role == ROLE_LEADER
            || (s.role == ROLE_FOLLOWER
                && s.leader_id >= 0
                && now.wrapping_sub(s.last_ae_ms) < s.election_timeout_ms as u64);
        if leader_live {
            granted = false;
        }
    }

    // Log comparison is only as good as our knowledge of our own log.
    // See `replay_hold`: until the WAL reports its high-water, `log_ok`
    // was computed against a lower bound, so a candidate that is
    // genuinely behind us can look ahead of us. Refuse both real votes
    // and PRE-votes — a pre-vote granted on the same bad comparison is
    // what tells the candidate its real election will succeed.
    //
    // The response still goes out, carrying our term: a candidate
    // learning it is behind is useful, and a silent drop would only
    // stall the election it is entitled to lose.
    if replay_hold(s) {
        granted = false;
    }

    // Volatile posture mitigations for real votes: no grants inside the
    // boot hold-off window (this node may have voted in an election
    // still in flight across its restart), and none in any term at or
    // below the highest term heard from a leader since boot.
    if granted && !is_pre_vote && s.persist_meta == 0 {
        let now = dev_millis(sys);
        if now < s.holdoff_until_ms || term <= s.vote_floor_term {
            granted = false;
        }
    }

    // Write-then-adopt: persist the prospective record, and only on
    // success adopt the vote in memory and answer `granted`. On
    // failure the grant is withheld and NOTHING was mutated by the
    // grant path — no rollback exists or is needed. A failed persist
    // after a term advance leaves the term adopted in memory (the
    // become_follower liveness exception) with the vote unset.
    if !is_pre_vote && (granted || term_advanced) {
        let vote = if granted {
            candidate as i8
        } else {
            s.voted_for
        };
        let current = s.current_term;
        let want = meta_record_now(s, current, vote);
        let busy_other = s.mj_phase != MJ_IDLE && !covers(&s.mj_rec, &want, false);
        match persist_meta_record(s, sys, current, vote) {
            PersistOutcome::Persisted => {
                if granted {
                    s.vote_wait = false;
                    s.voted_for = candidate as i8;
                }
            }
            PersistOutcome::Transient if granted => {
                // The grant's record is not durable yet. Nothing is
                // adopted and nothing is answered: `drive_meta` answers the
                // candidate the step the record is durable (or denies it if
                // the term moves on first). A granted response never leaves
                // ahead of its durable vote.
                s.vote_wait = true;
                s.vote_wait_cand = candidate;
                s.vote_wait_term = current;
                return;
            }
            out => {
                if out == PersistOutcome::Transient && busy_other {
                    // The term advance waits behind another record.
                    s.meta_dirty = true;
                }
                granted = false;
            }
        }
    }

    // Send response routed to the specific candidate
    let resp_type = if is_pre_vote {
        wire::MSG_PRE_VOTE_RESP
    } else {
        wire::MSG_REQUEST_VOTE_RESP
    };
    let mut resp = [0u8; 10];
    wire::encode_vote_response(&mut resp, s.current_term, granted, s.self_id);

    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, candidate, resp_type, &resp[..10]);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn handle_vote_response(
    s: &mut Raft,
    sys: &SyscallTable,
    msg_type: u8,
    plen: u16,
) {
    if s.role != ROLE_CANDIDATE {
        return;
    }
    let Some((term, granted, voter)) = wire::decode_vote_response(&s.msg_buf[..plen as usize])
    else {
        return;
    };

    if term > s.current_term {
        become_follower(s, sys, term);
        return;
    }

    let is_pre_vote_resp = msg_type == wire::MSG_PRE_VOTE_RESP;

    if is_pre_vote_resp != s.pre_vote_active {
        return;
    }

    // A real grant is only valid for the election it answered: the granter
    // adopts our term before responding, so its response echoes it. A
    // response at any other term is a delayed grant from another election,
    // and counting it lets two candidates assemble "majorities" sharing a
    // voter. Pre-vote responses carry the granter's own (unbumped) term, so
    // they are exempt — a stale one can at worst trigger a real,
    // term-checked election.
    if !is_pre_vote_resp && term != s.current_term {
        return;
    }

    if voter as usize >= MAX_NODES {
        return;
    }

    // Only ballots from the active voter set(s) count: a learner or an
    // ex-voter that missed its revoke must not move the tally.
    let in_ballot =
        s.current_voters.contains(voter) || (s.joint_active && s.joint_voters.contains(voter));
    if !in_ballot {
        return;
    }

    if granted {
        s.votes_granted.insert(voter);
    } else {
        s.votes_rejected.insert(voter);
    }
}

/// Quorum rule shared by elections and ReadIndex probes: `votes` ∩ current
/// voter set must reach a majority of it, and — while a joint config is
/// active — a majority of the joint set too. Election-side mirror of
/// commit's dual-median rule: a joint-phase leader must win both configs.
///
/// Under a multi-site map each majority must also span `min_sites`
/// sites (`SiteMap::quorum`), so a leader is never elected, nor a read
/// confirmed, by voters of fewer sites than a commit needs.
pub(super) fn set_majority(
    votes: NodeSet,
    current: NodeSet,
    joint: NodeSet,
    joint_active: bool,
    sites: SiteMap,
) -> bool {
    if !sites.quorum(votes, current) {
        return false;
    }
    if joint_active && joint.count() > 0 && !sites.quorum(votes, joint) {
        return false;
    }
    true
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn step_candidate(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // No leader while campaigning: writes wait on their channel, and
    // are refused once the election has run long.
    forward_tagged_proposals(s, sys, now);
    if set_majority(
        s.votes_granted,
        s.current_voters,
        s.joint_voters,
        s.joint_active,
        s.sites,
    ) {
        if s.pre_vote_active {
            // Pre-vote succeeded — start real election
            start_election(s, sys, now, false);
        } else {
            // Real vote succeeded — become leader
            become_leader(s, sys, now);
        }
        return;
    }

    // Check election timeout
    if now >= s.election_deadline_ms {
        // Restart election
        start_election(s, sys, now, true);
    }
}

/// Send a (real) vote response to `candidate`, carrying our term.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub(super) unsafe fn send_vote_response(
    s: &mut Raft,
    sys: &SyscallTable,
    candidate: u8,
    granted: bool,
) {
    let mut resp = [0u8; 10];
    wire::encode_vote_response(&mut resp, s.current_term, granted, s.self_id);
    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, candidate, wire::MSG_REQUEST_VOTE_RESP, &resp[..10]);
    }
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn become_follower(s: &mut Raft, sys: &SyscallTable, term: Term) {
    become_follower_mem(s, term);
    // Liveness exception to write-then-adopt: refusing to observe a
    // higher term would wedge the cluster, so the adoption stands even
    // if the persist fails (counted inside). Safety holds because the
    // `(term, voted_for)` record is atomic and both voting sites gate
    // on their own persist — an unpersisted term can never pair with a
    // persisted vote at that term.
    save_metadata(s, sys);
}

/// In-memory follower transition: term adoption, vote clear, candidacy
/// and batch state reset — with NO metadata write. Callers that need
/// the record persisted do it themselves (`become_follower` for the
/// adopt-then-count liveness path; `handle_vote_request` folds the
/// adoption into its single grant-gated persist).
pub(super) fn become_follower_mem(s: &mut Raft, term: Term) {
    let count = s.proposal_batch_count as usize;
    // Nobody is known to lead a term until its leader is heard, and this
    // node no longer does.
    if term > s.current_term || s.leader_id == s.self_id as i8 {
        s.leader_id = REPLICA_NONE;
    }
    s.current_term = term;
    s.role = ROLE_FOLLOWER;
    s.voted_for = REPLICA_NONE;
    s.votes_granted.clear();
    s.votes_rejected.clear();
    s.pre_vote_active = false;
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
    // `flush_deferred` means "holding a batch the WAL refused", and the only
    // code that clears it sits past `flush_proposal_batch`'s `count == 0`
    // early return. Left set over a discarded batch it suspends intake
    // permanently, so it must be cleared with the batch it describes.
    s.flush_deferred = false;
    // The discarded batch was never appended: each tagged proposal in it
    // is owed a `NOT_LEADER` refusal (`owe_discarded_batch`).
    owe_discarded_batch(s, count);
}

/// Same-term step-down (a candidate observing the term's elected
/// leader). The vote belongs to the TERM and is kept; the persisted
/// `(term, vote)` record is therefore UNCHANGED and no metadata write
/// happens. Clearing the vote here and restoring it in a second write
/// would leave a window whose crash erases a granted vote from disk,
/// and the restarted node could then vote twice in one term.
pub(super) fn step_down_same_term(s: &mut Raft) {
    let voted = s.voted_for;
    let term = s.current_term;
    become_follower_mem(s, term);
    s.voted_for = voted;
}

/// Whether this leader has gone an election timeout without answers from a
/// quorum. Judged by the rule that elected it (`set_majority`): both
/// configurations during a joint change, enough sites, learners not
/// counted. A group of one always has its quorum.
///
/// Answers add up until they make a quorum, and the time starts again
/// there. Any answer counts, a refusal or `busy` included.
pub(super) fn quorum_lost(s: &mut Raft, now: u64) -> bool {
    let timeout = s.election_timeout_ms as u64;
    let paused = now.saturating_sub(s.quorum_check_ms) >= timeout / 2;
    s.quorum_check_ms = now;
    let mut answered = s.answered;
    answered.insert(s.self_id);
    // After a pause of this node's own, answers may be waiting unread.
    if paused
        || set_majority(
            answered,
            s.current_voters,
            s.joint_voters,
            s.joint_active,
            s.sites,
        )
    {
        s.answered.clear();
        s.quorum_ms = now;
        return false;
    }
    now.saturating_sub(s.quorum_ms) >= timeout
}

/// Give up office in the current term, for want of a quorum. The vote and
/// the log are kept: what was appended may still commit, under whoever
/// leads next, so nothing is answered for it. Only a batch not yet
/// appended is refused.
///
/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` and supply a valid
/// `&SyscallTable` per the module ABI.
pub(super) unsafe fn leave_office(s: &mut Raft, sys: &SyscallTable, now: u64) {
    step_down_same_term(s);
    reset_election_deadline(s, now);
    s.quorum_losses = s.quorum_losses.saturating_add(1);
    log_p(
        sys,
        2,
        b"[raft] quorum lost p=",
        s.partition_id,
        (b" t=", s.current_term.min(u32::MAX as u64) as u32),
        (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
    );
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn become_leader(s: &mut Raft, sys: &SyscallTable, now: u64) {
    // Unreachable while `start_election` holds — candidacy cannot begin
    // during replay — and checked anyway, because this is the step that
    // makes an understated log authoritative for the whole cluster. A
    // future path to office that forgets the hold fails closed here
    // instead of taking office on a tip this node has not recovered.
    if replay_hold(s) {
        return;
    }
    s.role = ROLE_LEADER;
    s.leader_id = s.self_id as i8;
    if s.led_terms[0] != s.current_term {
        s.led_terms.copy_within(0..LED_TERMS - 1, 1);
        s.led_terms[0] = s.current_term;
    }
    s.votes_granted.clear();
    s.votes_rejected.clear();
    s.pre_vote_active = false;
    s.last_heartbeat_ms = now;
    s.no_leader_since_ms = 0;
    s.answered.clear();
    s.quorum_ms = now;
    s.quorum_check_ms = now;
    let count = s.proposal_batch_count as usize;
    s.proposal_batch_len = 0;
    s.proposal_batch_count = 0;
    // See `become_follower`: the discarded batch takes its deferral flag with
    // it, or leadership starts with intake permanently suspended.
    s.flush_deferred = false;
    owe_discarded_batch(s, count);

    log_p(
        sys,
        3,
        b"[raft] leader p=",
        s.partition_id,
        (b" t=", s.current_term.min(u32::MAX as u64) as u32),
        (b" last=", s.last_log_index.min(u32::MAX as u64) as u32),
    );

    // Owe the log a current-term no-op (Raft §5.4.2): committing it is
    // the only safe way prior-term entries become committed.
    //
    // Arm the commit fence NOW, index unknown (0), so nothing commits by
    // counting between taking office and the no-op landing; `append_noop`
    // resolves it to the real index. Only with `out_log` wired: a graph
    // with no WAL edge can never land the no-op, so arming there would
    // block commit forever.
    s.noop_pending = true;
    s.term_first_index = 0;
    s.config_fence = 0;
    // How far the peers had got under an earlier leadership says nothing
    // of where they are now.
    s.peer_match = [0; MAX_NODES];
    // Durability's ledger regathers its evidence too, before the no-op
    // below can reach it.
    s.quorum_owed = true;
    if s.out_log >= 0 {
        s.commit_fence_out = Some((s.current_term, 0));
    }

    // Taking office in a joint configuration: the `C_new` that ends it
    // was owed by the leader that began it, and only in that leader's
    // memory. Owe it again. If that `C_new` is already in this log, the
    // second applies as nothing (`apply_config_change` skips a C_new
    // that matches the configuration it leaves).
    if s.joint_active {
        s.pending_new_voters = s.joint_voters;
        s.pending_new_voters_set = true;
    }

    // Send immediate heartbeat to assert leadership
    send_heartbeat(s, sys);
}

/// # Safety
///
/// Caller must hold an exclusive `&mut Raft` (or shared
/// `&Raft` where the signature uses one) and supply a valid
/// `&SyscallTable` whose function pointers reach live kernel
/// routines per the module ABI in `fluxor_abi`.
pub(super) unsafe fn start_election(s: &mut Raft, sys: &SyscallTable, now: u64, pre_vote: bool) {
    // No candidacy on a tip this node has already agreed to discard:
    // the vote request would advertise a log the WAL is in the middle
    // of shortening, and winning on it is how a stale suffix becomes
    // the cluster's. Applies to pre-votes too — a pre-vote won on that
    // tip converts straight into the real election.
    if s.truncate_pending {
        s.election_deadline_ms = now + s.election_timeout_ms as u64;
        return;
    }
    // No candidacy on a tip we have not yet recovered. See
    // `replay_hold`: the vote request would advertise the persisted
    // hint, which is at or below our real tip, and an election won on
    // an understated log is how this node's own committed tail gets
    // overwritten by the leader it just elected.
    //
    // Gated here rather than only at the timeout site so it also covers
    // the pre-vote→real conversion, the single-node fast path below,
    // and a TimeoutNow-driven start. The deadline re-arms; the WAL
    // answers in milliseconds and the next timeout proceeds normally.
    if replay_hold(s) {
        s.election_deadline_ms = now + s.election_timeout_ms as u64;
        return;
    }
    if !pre_vote {
        // Volatile posture: no REAL elections inside the boot hold-off.
        // Gated here — not just at the timeout site — so the
        // pre-vote→real conversion and the single-node fast path are
        // covered too. The deadline re-arms; the node retries after
        // the window.
        if s.persist_meta == 0 && now < s.holdoff_until_ms {
            s.election_deadline_ms = s.holdoff_until_ms + s.election_timeout_ms as u64;
            return;
        }
        // Write-then-adopt: persist the prospective `(term+1, self)`
        // self-vote FIRST; only on success bump the in-memory term and
        // take candidacy. On failure nothing changed — no term
        // inflation leaks through response terms to depose healthy
        // leaders — and the re-armed deadline retries later.
        //
        // The persist is non-blocking: while its fsync is undecided the
        // candidacy waits (`cand_wait_term`) and `drive_meta` begins it
        // the step the self-vote is durable — never before.
        let prospective = s.current_term + 1;
        let self_vote = s.self_id as i8;
        match persist_meta_record(s, sys, prospective, self_vote) {
            PersistOutcome::Persisted => {
                s.cand_wait_term = 0;
                s.current_term = prospective;
                s.voted_for = self_vote;
            }
            PersistOutcome::Transient => {
                s.cand_wait_term = prospective;
                s.election_deadline_ms = now + s.election_timeout_ms as u64;
                return;
            }
            PersistOutcome::Failed => {
                s.cand_wait_term = 0;
                s.election_deadline_ms = now + s.election_timeout_ms as u64;
                return;
            }
        }
    }
    begin_candidacy(s, sys, now, pre_vote);
}

/// Take candidacy at the current term (its self-vote already durable for
/// a real election): reset the tally, re-arm the jittered deadline, and
/// ask the peers.
///
/// # Safety
/// Exclusive `&mut Raft`; `sys` must reach live kernel routines.
pub(super) unsafe fn begin_candidacy(s: &mut Raft, sys: &SyscallTable, now: u64, pre_vote: bool) {
    s.pre_vote_active = pre_vote;

    s.role = ROLE_CANDIDATE;
    s.votes_granted = NodeSet::empty();
    s.votes_rejected = NodeSet::empty();
    s.votes_granted.insert(s.self_id); // vote for self
    s.elections_started += 1;

    reset_election_deadline(s, now);

    // Check for single-node cluster: already have quorum
    if set_majority(
        s.votes_granted,
        s.current_voters,
        s.joint_voters,
        s.joint_active,
        s.sites,
    ) {
        if pre_vote {
            start_election(s, sys, now, false);
        } else {
            become_leader(s, sys, now);
        }
        return;
    }

    // Send vote requests to all peers via routed broadcast
    let msg_type = if pre_vote {
        wire::MSG_PRE_VOTE
    } else {
        wire::MSG_REQUEST_VOTE
    };
    let mut req = [0u8; 25];
    let req_term = if pre_vote {
        s.current_term + 1
    } else {
        s.current_term
    };
    wire::encode_vote_request(
        &mut req,
        req_term,
        s.self_id,
        s.last_log_index,
        s.last_log_term,
    );

    if wire_channels::writable(sys, s.out_rpc) {
        rpc_send(s, sys, wire::TARGET_BROADCAST, msg_type, &req[..25]);
    }

    log_p(
        sys,
        3,
        b"[raft] elect p=",
        s.partition_id,
        (
            b" since_ae=",
            now.wrapping_sub(s.last_ae_ms).min(u32::MAX as u64) as u32,
        ),
        (b" t=", req_term.min(u32::MAX as u64) as u32),
    );
    log_p(
        sys,
        3,
        b"[raft] elect rx p=",
        s.partition_id,
        (b" rpc=", s.rpc_total),
        (b" stale=", s.ae_stale),
    );
}

/// Wait out a whole election timeout, freshly drawn, before campaigning.
pub(super) fn reset_election_deadline(s: &mut Raft, now: u64) {
    s.election_deadline_ms =
        election_deadline(now, s.election_timeout_ms, s.self_id, s.partition_id);
}
