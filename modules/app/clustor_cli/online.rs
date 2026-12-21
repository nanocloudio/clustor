//! online — the verbs that act on a running node: `status`, and the
//! operator commands `snapshot`, `freeze`, `thaw`, `transfer-leader`,
//! `add-learner`, `remove-learner`, `add-voter` and `remove-voter`, and the
//! two that see a membership change through, `admit` and `retire`.
//!
//! Each of the first is one exchange with the node's HTTP admin surface, the routes any
//! HTTP client can use (`GET /status`, `POST /admin/<op>`), performed by an
//! HTTP client beside this module in the verb's graph. `--node` is the
//! request's `host`. The answer's body is printed, and the exit code
//! follows its status: 0 for a 2xx, 1 for any other answer, 3 for no
//! answer. `admit` and `retire` alternate `/status` with the commands
//! `steer.rs` picks from it until the goal holds, printing each one taken.
//!
//! A command acts on one partition, `--partition <id>`; a node that hosts
//! one need not be told which. `--partition all` is one command per
//! partition ([`walk`]): the groups are independent, so one may take it and
//! the next refuse. Each line of output then says whose it is, the rest are
//! still asked after one fails, and the exit code is the worst of them.

use super::abi::contracts::exchange::{
    self as x, flag, parse_response, write_request_head, ExchangeId, MetaWriter, Record,
    RequestHead,
};
use super::abi::contracts::exchange_http::{self as eh, Http};
use super::abi::SyscallTable;
use super::steer::{self, Goal, Next};
use super::store::Run;
use super::{append, append_u64, dev_millis, Chan, State, SysChan, OUT_BUF};
use super::{EXIT_CLEAN, EXIT_IO, EXIT_TAINTED, EXIT_USAGE};

/// Longest `--node`: a DNS name and its port.
pub const NODE_MAX: usize = 262;
/// The answer's bytes kept, and the credit granted for them: what one
/// output frame holds beside this module's own line.
pub const ANSWER_MAX: usize = OUT_BUF - 128;
/// How long an answer is waited for. A node answers an admin command
/// within 5 s, if only to say its outcome is unknown.
const ANSWER_MS: u64 = 15_000;

/// How often `admit` and `retire` read the status, or retry a command the
/// group would not take yet. Modules report once a second.
const STEER_MS: u64 = 1_000;

/// What `--partition` says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum On {
    /// The node's only partition.
    Only,
    Id(u16),
    All,
    /// None of these.
    Bad,
}

impl On {
    pub fn parse(text: &[u8]) -> Self {
        match text {
            b"" | b"only" => Self::Only,
            b"all" => Self::All,
            _ => steer::number(text)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n < super::wire::ADMIN_PARTITION_ALL)
                .map_or(Self::Bad, Self::Id),
        }
    }
}

/// Which partition the verb is on, for the verbs that must first learn it.
#[derive(Clone, Copy)]
pub struct Walk {
    /// The partition, once known.
    at: Option<u16>,
    /// The next one has this id or a higher one.
    from: u32,
    /// Partitions asked so far, and the worst exit code of them.
    done: u32,
    worst: i32,
}

impl Walk {
    pub const fn new() -> Self {
        Self {
            at: None,
            from: 0,
            done: 0,
            worst: EXIT_CLEAN,
        }
    }
}

/// Longest request target: `/admin/remove-learner?partition=65533` is 37.
const TARGET_MAX: usize = 48;
/// Request-body bytes a HEAD carries inline: the one replica byte, the whole
/// of every body this client sends. `request_out` declares it as its own
/// `inline_body` fact, so the composer refuses a provider taking fewer
/// inline rather than this client sending bytes it never consented to.
pub const INLINE_BODY: usize = 1;

/// One verb's exchanges with the node, one at a time.
#[derive(Clone, Copy)]
pub struct Call {
    /// The exchange under way; each has its own id.
    id: u64,
    asked: bool,
    asked_ms: u64,
    /// The answer's status, once its head is in.
    status: u16,
    /// The client answered, not the node.
    raised: bool,
    len: usize,
}

impl Call {
    pub const fn new() -> Self {
        Self {
            id: 1,
            asked: false,
            asked_ms: 0,
            status: 0,
            raised: false,
            len: 0,
        }
    }
}

/// Where `admit` and `retire` have got to.
#[derive(Clone, Copy)]
pub struct Drive {
    started_ms: u64,
    /// No exchange before this.
    next_ms: u64,
    /// When the last command was answered: a reading from before it does
    /// not show what it did.
    acted_ms: u64,
    /// The command asked or last asked (`CMD_*`, 0 for a status), and the
    /// replica it names.
    command: u8,
    named: u8,
    /// The last command whose line was printed, so a repeat is not.
    printed: u8,
    /// Readings in a row that showed the goal.
    held: u8,
    /// The node has answered at least once.
    reached: bool,
}

impl Drive {
    pub const fn new() -> Self {
        Self {
            started_ms: 0,
            next_ms: 0,
            acted_ms: 0,
            command: 0,
            named: 0,
            printed: 0,
            held: 0,
            reached: false,
        }
    }
}

fn goal_of(command: u8) -> Option<Goal> {
    match command {
        super::CMD_ADMIT => Some(Goal::Admit),
        super::CMD_RETIRE => Some(Goal::Retire),
        _ => None,
    }
}

/// How an exchange stands.
enum Got {
    Pending,
    /// The answer is in: its status in `call`, its body in the buffer.
    Answer,
    Broken,
    /// No answer within `ANSWER_MS`.
    Late,
}

/// The admin op a verb posts, or `None` for `status`.
fn op_of(command: u8) -> Option<&'static [u8]> {
    Some(match command {
        super::CMD_SNAPSHOT => b"/admin/snapshot",
        super::CMD_FREEZE => b"/admin/freeze",
        super::CMD_THAW => b"/admin/thaw",
        super::CMD_TRANSFER_LEADER => b"/admin/transfer-leader",
        super::CMD_ADD_LEARNER => b"/admin/add-learner",
        super::CMD_REMOVE_LEARNER => b"/admin/remove-learner",
        super::CMD_ADD_VOTER => b"/admin/add-voter",
        super::CMD_REMOVE_VOTER => b"/admin/remove-voter",
        _ => return None,
    })
}

/// One step of the verb.
///
/// # Safety
/// `sys` is the kernel's syscall table.
pub unsafe fn step(s: &mut State, sys: &SyscallTable) -> Run {
    let now = dev_millis(sys);
    let requests = SysChan::new(sys, s.request_chan);
    let answers = SysChan::new(sys, s.response_chan);
    run(s, &requests, &answers, now)
}

fn run(s: &mut State, requests: &impl Chan, answers: &impl Chan, now: u64) -> Run {
    if s.command == super::CMD_STATUS {
        return exchange(s, requests, answers, now, None);
    }
    match s.on {
        On::Bad => {
            s.out_len = append(
                &mut s.out,
                0,
                b"error: --partition takes a partition id, or all\n",
            );
            Run::Exit(EXIT_USAGE)
        }
        On::All => walk(s, requests, answers, now),
        On::Id(id) => on_partition(s, requests, answers, now, Some(id)),
        // The node knows whether it has only one, and says so.
        On::Only if goal_of(s.command).is_none() => exchange(s, requests, answers, now, None),
        On::Only => match s.walk.at {
            Some(at) => on_partition(s, requests, answers, now, Some(at)),
            None => locate(s, requests, answers, now),
        },
    }
}

/// The verb, on one partition.
fn on_partition(
    s: &mut State,
    requests: &impl Chan,
    answers: &impl Chan,
    now: u64,
    partition: Option<u16>,
) -> Run {
    match (goal_of(s.command), partition) {
        (Some(goal), Some(at)) => drive(s, requests, answers, now, goal, at),
        _ => exchange(s, requests, answers, now, partition),
    }
}

/// `--partition all`: the verb on each partition the node lists, in id order.
fn walk(s: &mut State, requests: &impl Chan, answers: &impl Chan, now: u64) -> Run {
    let Some(at) = s.walk.at else {
        return locate(s, requests, answers, now);
    };
    let run = on_partition(s, requests, answers, now, Some(at));
    if s.out_len > 0 {
        label(s, at);
    }
    let Run::Exit(code) = run else {
        return run;
    };
    s.walk = Walk {
        from: u32::from(at) + 1,
        done: s.walk.done + 1,
        worst: s.walk.worst.max(code),
        ..Walk::new()
    };
    s.drive = Drive::new();
    next_call(s);
    Run::More
}

/// Learn which partition comes next from `/status`: the first it lists with
/// an id of `walk.from` or more. Where the node's only one is meant, it must
/// be that.
fn locate(s: &mut State, requests: &impl Chan, answers: &impl Chan, now: u64) -> Run {
    if s.walk.from >= u32::from(super::wire::ADMIN_PARTITION_ALL) {
        return Run::Exit(s.walk.worst);
    }
    if !s.call.asked {
        return ask(s, requests, now, super::CMD_STATUS, 0, Some(s.walk.from));
    }
    let got = collect(s, answers, now);
    if matches!(got, Got::Pending) {
        return Run::More;
    }
    let Call {
        status,
        raised,
        len,
        ..
    } = s.call;
    next_call(s);
    if !matches!(got, Got::Answer) || raised || status != 200 {
        return fail(
            s,
            if s.walk.done == 0 {
                b"error: the node cannot be reached\n"
            } else {
                b"error: the node cannot be reached; the partitions after these were not asked\n"
            },
        );
    }
    let listed = steer::first(&s.out[..len]);
    let unlisted = steer::unlisted(&s.out[..len]);
    match listed {
        Some((_, true)) if s.on == On::Only => {
            s.out_len = append(
                &mut s.out,
                0,
                b"error: the node hosts several partitions: --partition takes one, or all\n",
            );
            Run::Exit(EXIT_USAGE)
        }
        Some((at, _)) => {
            s.walk.at = Some(at);
            Run::More
        }
        None if s.walk.done == 0 => {
            s.out_len = append(&mut s.out, 0, b"error: no partition has reported yet\n");
            Run::Exit(EXIT_TAINTED)
        }
        None if unlisted => {
            s.out_len = append(
                &mut s.out,
                0,
                b"error: the node hosts partitions it does not list; those were not asked\n",
            );
            Run::Exit(s.walk.worst.max(EXIT_TAINTED))
        }
        None => Run::Exit(s.walk.worst),
    }
}

/// Ready the next exchange. A late answer to the last one has another id.
fn next_call(s: &mut State) {
    s.call = Call {
        id: s.call.id + 1,
        ..Call::new()
    };
}

/// Say whose each line of the pending output is.
fn label(s: &mut State, partition: u16) {
    let len = s.out_len;
    s.bin[..len].copy_from_slice(&s.out[..len]);
    let mut p = 0;
    for line in s.bin[..len].split_inclusive(|&c| c == b'\n') {
        p = append(&mut s.out, p, b"partition ");
        p = append_u64(&mut s.out, p, u64::from(partition));
        p = append(&mut s.out, p, b": ");
        p = append(&mut s.out, p, line);
    }
    s.out_len = p;
}

/// A verb that is one exchange: ask once the client can take the request,
/// then collect the answer.
fn exchange(
    s: &mut State,
    requests: &impl Chan,
    answers: &impl Chan,
    now: u64,
    partition: Option<u16>,
) -> Run {
    if !s.call.asked {
        let named = partition.map(u32::from);
        return ask(s, requests, now, s.command, s.replica, named);
    }
    match collect(s, answers, now) {
        Got::Pending => Run::More,
        Got::Answer => finish(s),
        Got::Broken => fail(s, b"error: the node broke off the exchange\n"),
        Got::Late => fail(
            s,
            b"error: no answer within 15 s; a command's outcome is unknown\n",
        ),
    }
}

/// Arm the verb's next step: an exchange under way waits for its answer
/// (the client's records step this module) or its `ANSWER_MS`; `admit` and
/// `retire` wait out their steering pace and their overall `wait_s`; a verb
/// ready to ask goes on in the next pass, unless the request port is full
/// (its drain steps this module).
///
/// # Safety
/// `sys` is the kernel's syscall table.
pub unsafe fn arm(s: &State, sys: &SyscallTable) {
    let now = dev_millis(sys);
    if s.call.asked {
        let at = s.call.asked_ms.saturating_add(ANSWER_MS);
        wake_at(sys, now, at);
        return;
    }
    if s.drive.started_ms != 0 && goal_of(s.command).is_some() {
        let give_up = s
            .drive
            .started_ms
            .saturating_add(u64::from(s.wait_s) * 1000);
        if now < s.drive.next_ms {
            wake_at(sys, now, s.drive.next_ms.min(give_up));
            return;
        }
    }
    if s.request_chan >= 0 {
        let ready = SysChan::new(sys, s.request_chan).poll(super::POLL_OUT);
        if ready > 0 && ready as u32 & super::POLL_OUT != 0 {
            super::dev_wake_self(sys);
        }
    }
}

/// Arm the window for `at` on the millisecond clock, or the next pass when
/// it has come.
unsafe fn wake_at(sys: &SyscallTable, now: u64, at: u64) {
    if at <= now {
        super::dev_wake_self(sys);
    } else {
        let ms = (at - now).min(600_000) as u32;
        super::dev_wake_in(sys, ms.saturating_mul(1000));
    }
}

/// Read what the client has answered.
fn collect(s: &mut State, ch: &impl Chan, now: u64) -> Got {
    for _ in 0..8 {
        let n = ch.read(&mut s.bin);
        if n <= 0 {
            break;
        }
        match take(s, n as usize) {
            Got::Pending => {}
            got => return got,
        }
    }
    if now.saturating_sub(s.call.asked_ms) >= ANSWER_MS {
        return Got::Late;
    }
    Got::Pending
}

/// One step of `admit` or `retire` on partition `at`.
fn drive(
    s: &mut State,
    requests: &impl Chan,
    answers: &impl Chan,
    now: u64,
    goal: Goal,
    at: u16,
) -> Run {
    if s.drive.started_ms == 0 {
        s.drive.started_ms = now.max(1);
    }
    if !s.call.asked {
        let spent = now.saturating_sub(s.drive.started_ms);
        if spent >= u64::from(s.wait_s) * 1000 {
            s.out_len = append(
                &mut s.out,
                0,
                b"error: not there yet; run it again to carry on\n",
            );
            return Run::Exit(EXIT_TAINTED);
        }
        if now < s.drive.next_ms {
            return Run::More;
        }
        let (command, named) = match s.drive.command {
            0 => (super::CMD_STATUS, 0),
            c => (c, s.drive.named),
        };
        return ask(s, requests, now, command, named, Some(u32::from(at)));
    }
    let got = collect(s, answers, now);
    if matches!(got, Got::Pending) {
        return Run::More;
    }
    let Call {
        status,
        raised,
        len,
        ..
    } = s.call;
    next_call(s);
    let asked = s.drive.command;
    s.drive.command = 0;
    s.drive.next_ms = now + STEER_MS;
    let answered = matches!(got, Got::Answer) && !raised;
    if !answered {
        // A node that has answered before may be restarting, or electing.
        return if s.drive.reached {
            Run::More
        } else {
            fail(s, b"error: the node cannot be reached\n")
        };
    }
    s.drive.reached = true;
    if asked != 0 {
        s.drive.acted_ms = now;
        return commanded(s, asked, status, len);
    }
    let Some(view) = steer::view(&s.out[..len], at).filter(|_| status == 200) else {
        return Run::More;
    };
    if s.drive.acted_ms != 0 && now.saturating_sub(view.age_ms) <= s.drive.acted_ms {
        return Run::More;
    }
    let next = steer::decide(goal, s.replica, &view);
    if next != Next::Done {
        s.drive.held = 0;
    }
    let (command, named) = match next {
        Next::Wait => return Run::More,
        Next::Done => {
            // A follower's view may trail the group's by a heartbeat, so
            // one reading is not proof.
            s.drive.held += 1;
            if s.drive.held < 2 {
                return Run::More;
            }
            return settled(s, goal);
        }
        Next::LastVoter => {
            s.out_len = append(
                &mut s.out,
                0,
                b"error: the group's only voter cannot be retired\n",
            );
            return Run::Exit(EXIT_TAINTED);
        }
        Next::AddLearner => (super::CMD_ADD_LEARNER, s.replica),
        Next::RemoveLearner => (super::CMD_REMOVE_LEARNER, s.replica),
        Next::AddVoter => (super::CMD_ADD_VOTER, s.replica),
        Next::RemoveVoter => (super::CMD_REMOVE_VOTER, s.replica),
        Next::TransferTo(to) => (super::CMD_TRANSFER_LEADER, to),
    };
    s.drive.command = command;
    s.drive.named = named;
    s.drive.next_ms = now;
    Run::More
}

/// The node answered a command `admit` or `retire` sent.
fn commanded(s: &mut State, command: u8, status: u16, len: usize) -> Run {
    if status == 200 {
        if s.drive.printed != command {
            s.drive.printed = command;
            let path = op_of(command).unwrap_or(b"");
            let name = path.strip_prefix(b"/admin/").unwrap_or(path);
            let mut p = append(&mut s.out, 0, name);
            p = append(&mut s.out, p, b" ");
            p = append_u64(&mut s.out, p, u64::from(s.drive.named));
            s.out_len = append(&mut s.out, p, b"\n");
        }
        return Run::More;
    }
    // Not now: a learner still behind, another change open, leadership on
    // the move, or an outcome nobody saw. The next status tells which.
    if matches!(status, 409 | 421 | 503 | 504) {
        return Run::More;
    }
    let mut p = len;
    if p > 0 && s.out[p - 1] != b'\n' {
        p = append(&mut s.out, p, b"\n");
    }
    s.call.status = status;
    refused(s, p)
}

fn settled(s: &mut State, goal: Goal) -> Run {
    let mut p = append(&mut s.out, 0, b"replica ");
    p = append_u64(&mut s.out, p, u64::from(s.replica));
    let end: &[u8] = match goal {
        Goal::Admit => b" is a voter\n",
        Goal::Retire => b" is not a member\n",
    };
    s.out_len = append(&mut s.out, p, end);
    Run::Exit(EXIT_CLEAN)
}

/// Ask `command` of `partition`, or of the node's only one; for a status,
/// the partitions from that id on.
fn ask(
    s: &mut State,
    ch: &impl Chan,
    now: u64,
    command: u8,
    replica: u8,
    partition: Option<u32>,
) -> Run {
    let node = &s.node[..s.node_len];
    if node.is_empty() || !node.iter().all(|c| (0x21..0x7f).contains(c)) {
        s.out_len = append(&mut s.out, 0, b"error: --node takes <host:port>\n");
        return Run::Exit(EXIT_USAGE);
    }
    if s.request_chan < 0 || s.response_chan < 0 {
        return fail(s, b"error: this graph wires no HTTP client\n");
    }
    let (path, query, posts) = match op_of(command) {
        Some(path) => (path, &b"?partition="[..], true),
        None => (&b"/status"[..], &b"?from="[..], false),
    };
    let verb = if posts {
        eh::method::POST
    } else {
        eh::method::GET
    };
    let mut target = [0u8; TARGET_MAX];
    let mut target_len = append(&mut target, 0, path);
    if let Some(partition) = partition {
        target_len = append(&mut target, target_len, query);
        target_len = append_u64(&mut target, target_len, u64::from(partition));
    }
    // Sent with every op, though some read no replica: the client declares no
    // length for a request without a body, and a server refuses such a POST.
    let body = [replica];
    let mut meta = [0u8; x::meta_field_len(4, NODE_MAX)];
    let mut w = MetaWriter::new(&mut meta);
    w.put(b"host", node);
    let Some(meta_len) = w.finish() else {
        return fail(s, b"error: --node is too long\n");
    };
    let head = RequestHead {
        id: ExchangeId::from_u64(s.call.id),
        flags: 0,
        op: x::op::CALL,
        verb,
        target: &target[..target_len],
        meta: &meta[..meta_len],
        peer: &[],
        resp_credit: ANSWER_MAX as u32,
        body: if posts { &body } else { &[] },
    };
    let Some(n) = write_request_head::<Http>(&head, INLINE_BODY, &mut s.bin) else {
        return fail(s, b"error: the request does not fit a record\n");
    };
    if ch.write(&s.bin[..n]) == n as i32 {
        s.call.asked = true;
        s.call.asked_ms = now;
    }
    Run::More
}

/// Take one record of the client's, `n` bytes at the front of `bin`. The
/// answer gathers in `out`, empty while an exchange is under way.
fn take(s: &mut State, n: usize) -> Got {
    let State { bin, call, out, .. } = s;
    let out = &mut out[..ANSWER_MAX];
    let id = ExchangeId::from_u64(call.id);
    let Ok(record) = parse_response::<Http>(&bin[..n]) else {
        return Got::Pending;
    };
    let more = match record {
        Record::Head(h) if h.id == id && call.status == 0 => {
            call.status = eh::status_of(&h);
            call.raised = h.flags & flag::RAISED != 0;
            call.len = append(out, 0, h.body);
            h.flags & flag::MORE != 0
        }
        Record::Body {
            id: of,
            flags,
            data,
        } if of == id && call.status != 0 => {
            call.len = append(out, call.len, data);
            flags & flag::MORE != 0
        }
        Record::Abort { id: of, .. } if of == id => return Got::Broken,
        _ => return Got::Pending,
    };
    if more {
        Got::Pending
    } else {
        Got::Answer
    }
}

fn finish(s: &mut State) -> Run {
    let Call {
        status,
        raised,
        len,
        ..
    } = s.call;
    // The client's own refusal: the node was never reached.
    if raised {
        return fail(s, b"error: the node cannot be reached\n");
    }
    let mut p = len;
    if p > 0 && s.out[p - 1] != b'\n' {
        p = append(&mut s.out, p, b"\n");
    }
    if !(200..300).contains(&status) {
        return refused(s, p);
    }
    s.out_len = p;
    Run::Exit(EXIT_CLEAN)
}

/// Name the status of a refusal, after the `at` bytes of its body in `out`.
fn refused(s: &mut State, at: usize) -> Run {
    let mut p = append(&mut s.out, at, b"error: the node answered ");
    p = append_u64(&mut s.out, p, u64::from(s.call.status));
    s.out_len = append(&mut s.out, p, b"\n");
    Run::Exit(EXIT_TAINTED)
}

fn fail(s: &mut State, text: &[u8]) -> Run {
    s.out_len = append(&mut s.out, 0, text);
    Run::Exit(EXIT_IO)
}
