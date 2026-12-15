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

/// The admin op a verb posts to `/admin/<op>`, or `None` for `status`, and
/// whether it names a replica.
fn op_of(command: u8) -> Option<(&'static [u8], bool)> {
    Some(match command {
        super::CMD_SNAPSHOT => (b"/admin/snapshot", false),
        super::CMD_FREEZE => (b"/admin/freeze", false),
        super::CMD_THAW => (b"/admin/thaw", false),
        super::CMD_TRANSFER_LEADER => (b"/admin/transfer-leader", true),
        super::CMD_ADD_LEARNER => (b"/admin/add-learner", true),
        super::CMD_REMOVE_LEARNER => (b"/admin/remove-learner", true),
        super::CMD_ADD_VOTER => (b"/admin/add-voter", true),
        super::CMD_REMOVE_VOTER => (b"/admin/remove-voter", true),
        _ => return None,
    })
}

/// One step of the verb: ask once the client can take the request, then
/// collect the answer.
///
/// # Safety
/// `sys` is the kernel's syscall table.
pub unsafe fn step(s: &mut State, sys: &SyscallTable) -> Run {
    let now = dev_millis(sys);
    let requests = SysChan::new(sys, s.request_chan);
    let answers = SysChan::new(sys, s.response_chan);
    if let Some(goal) = goal_of(s.command) {
        return drive(s, &requests, &answers, now, goal);
    }
    if !s.call.asked {
        return ask(s, &requests, now, s.command, s.replica);
    }
    match collect(s, &answers, now) {
        Got::Pending => Run::More,
        Got::Answer => finish(s),
        Got::Broken => fail(s, b"error: the node broke off the exchange\n"),
        Got::Late => fail(
            s,
            b"error: no answer within 15 s; a command's outcome is unknown\n",
        ),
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

/// One step of `admit` or `retire`.
fn drive(s: &mut State, requests: &impl Chan, answers: &impl Chan, now: u64, goal: Goal) -> Run {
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
        return ask(s, requests, now, command, named);
    }
    let got = collect(s, answers, now);
    if matches!(got, Got::Pending) {
        return Run::More;
    }
    let Call {
        status,
        raised,
        len,
        id,
        ..
    } = s.call;
    s.call = Call {
        id: id + 1,
        ..Call::new()
    };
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
    let Some(view) = steer::view(&s.framed[..len], 0).filter(|_| status == 200) else {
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
            let path = op_of(command).map_or(&b""[..], |(path, _)| path);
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
    let kept = len.min(s.framed.len());
    let mut p = append(&mut s.out, 0, &s.framed[..kept]);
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

fn ask(s: &mut State, ch: &impl Chan, now: u64, command: u8, replica: u8) -> Run {
    let node = &s.node[..s.node_len];
    if node.is_empty() || !node.iter().all(|c| (0x21..0x7f).contains(c)) {
        s.out_len = append(&mut s.out, 0, b"error: --node takes <host:port>\n");
        return Run::Exit(EXIT_USAGE);
    }
    if s.request_chan < 0 || s.response_chan < 0 {
        return fail(s, b"error: this graph wires no HTTP client\n");
    }
    let (verb, target, named) = match op_of(command) {
        Some((path, named)) => (eh::method::POST, path, named),
        None => (eh::method::GET, &b"/status"[..], false),
    };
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
        target,
        meta: &meta[..meta_len],
        peer: &[],
        resp_credit: ANSWER_MAX as u32,
        body: if named { &body } else { &[] },
    };
    let Some(n) = write_request_head::<Http>(&head, &mut s.bin) else {
        return fail(s, b"error: the request does not fit a record\n");
    };
    if ch.write(&s.bin[..n]) == n as i32 {
        s.call.asked = true;
        s.call.asked_ms = now;
    }
    Run::More
}

/// Take one record of the client's, `n` bytes at the front of `bin`. The
/// answer gathers in `out`, or in `framed` for the verbs that read it.
fn take(s: &mut State, n: usize) -> Got {
    let read = goal_of(s.command).is_some();
    let State {
        bin,
        call,
        out,
        framed,
        ..
    } = s;
    let out: &mut [u8] = if read { framed } else { &mut out[..ANSWER_MAX] };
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
