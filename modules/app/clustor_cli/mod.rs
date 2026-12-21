//! The clustor operator CLI as a fluxor cli-applet fmod. The applet's
//! verbs are declared in `packaging/applet/clustor/workload.toml`, and the
//! fluxor CLI parses argv against them: it picks the verb's graph, binds
//! its options as params, and answers `--help` and usage errors itself.
//! This module never sees argv. Its graph names the verb (`command`), and
//! the input arrives on standard input (`stdin`, from cli_in.stdin_out) or
//! as a file the verb's operand names (`path`). It writes the result to
//! `stdout` (→ cli_out.bytes_in), latches an exit code on `exit`
//! (→ cli_out.exit_in), and returns Done so the run-to-completion CLI
//! exits.
//!
//! Over standard input (`--input binary|hex`):
//!
//!   clustor crc               CRC32C of the input
//!   clustor wal-frame         frame the input as a WAL entry [len][crc32c][payload]
//!   clustor wal-scan          walk the input as a WAL segment image, replay-exact
//!   clustor frame-decode      print each channel envelope in the input
//!
//! Over a store's files (`store.rs`):
//!
//!   clustor wal-ls            each segment replay reaches, with its entries and verdict
//!   clustor wal-verify        the store's verdict, as replay would reach it
//!   clustor wal-dump          every entry, segment by segment
//!   clustor wal-tail          the last `--count` entries
//!   clustor wal-truncate      cut the log after `--at`, as MSG_WAL_TRUNCATE_AFTER does
//!   clustor meta-dump         both raft meta slots and the boot decision
//!   clustor snapshot-inspect  the snapshot pointer and the header it leads to
//!   clustor snapshot-verify   ... and the body's CRC and sealed chunk chain
//!   clustor force-group       make this replica its group, its majority lost for good
//!
//! Against a running node, `--node <host:port>` (`online.rs`):
//!
//!   clustor status            each partition's role, indexes, members and lag
//!   clustor snapshot | freeze | thaw
//!   clustor transfer-leader | add-learner | remove-learner | add-voter |
//!           remove-voter <replica>
//!   clustor admit <replica>   learner, caught up, voter: all of it, waiting
//!   clustor retire <replica>  no member any more, handing off leadership first
//!
//! All but `status` take `--partition <id>`, needed where the node hosts
//! several, or `--partition all`, which asks each in turn and says how each
//! went.
//!
//! `wal-frame` and `wal-scan` run the same Crc32c core the durability
//! module runs, and `wal-scan` decides through `common/wal_walk.rs`, the
//! verdict functions WAL replay itself calls: a zero-length terminator or
//! a partial header ends the segment cleanly; an impossible length, a CRC
//! mismatch or an index gap stops it, and everything before the stop is
//! the durable prefix a replica would recover. A sealed frame cannot be
//! judged without the vault and stops the scan too. The store verbs walk
//! files through the same functions (see `store.rs`).
//!
//! Exit codes: 0 clean; 1 a stop that taints what follows, a damaged
//! record, a boot that would refuse, or a node that refused the command;
//! 2 a usage error (the CLI's own, or
//! input this module cannot take); 3 a file that could not be opened, read
//! or written, or a node that did not answer; 4 intact, but sealed contents the CLI cannot judge without
//! the vault.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// The repo's single CRC32C owner — identical source to the WAL's.
#[path = "../../common/collections.rs"]
pub mod collections;
use collections::Crc32c;
// The WAL frame contract itself — the same file durability's replay
// compiles, so wal-scan's verdict is replay's by construction.
#[path = "../../common/wal_frame.rs"]
pub mod wal_frame;
use wal_frame::{FRAME_HDR, MAX_ENTRY_LEN};
// Replay's verdict functions themselves: wal-scan stops where, and for
// the reason, replay would.
#[path = "../../common/wal_walk.rs"]
pub mod wal_walk;
// The channel syscalls' seam: the only raw channel call site.
#[path = "../../common/chan_seam.rs"]
pub mod chan_seam;
use chan_seam::{Chan, SysChan};
// The store verbs read files through the fs seam, and decide through the
// same format owners consensus and durability boot through.
#[path = "../../common/fs_seam.rs"]
pub mod fs_seam;
#[path = "../../common/fs_step.rs"]
pub mod fs_step;
#[path = "../../common/meta_slot.rs"]
pub mod meta_slot;
#[path = "../../common/sealed_record.rs"]
pub mod sealed_record;
#[path = "../../common/snap_format.rs"]
pub mod snap_format;
#[path = "../../common/store_dir.rs"]
pub mod store_dir;
#[path = "../../common/store_marker.rs"]
pub mod store_marker;
#[path = "../../common/store_names.rs"]
pub mod store_names;
#[path = "../../common/types.rs"]
pub mod types;
#[path = "../../common/vault_seam.rs"]
pub mod vault_seam;
#[path = "../../common/wire.rs"]
pub mod wire;

mod frame;
mod online;
mod steer;
mod store;

/// Exit codes: a clean scan or a command that did its work; a scan whose
/// stop taints what follows; a usage error.
const EXIT_CLEAN: i32 = 0;
const EXIT_TAINTED: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_IO: i32 = store::EXIT_IO;

const PORT_INPUT: u8 = 0;
const PORT_OUTPUT: u8 = 1;

/// The verbs, as the `command` param names them. 0 is a graph that names
/// none, which no package graph is.
const CMD_CRC: u8 = 1;
const CMD_WAL_FRAME: u8 = 2;
const CMD_WAL_SCAN: u8 = 3;
const CMD_WAL_LS: u8 = 4;
const CMD_WAL_VERIFY: u8 = 5;
const CMD_WAL_DUMP: u8 = 6;
const CMD_WAL_TAIL: u8 = 7;
const CMD_WAL_TRUNCATE: u8 = 8;
const CMD_META_DUMP: u8 = 9;
const CMD_SNAPSHOT_INSPECT: u8 = 10;
const CMD_SNAPSHOT_VERIFY: u8 = 11;
const CMD_FRAME_DECODE: u8 = 12;
const CMD_STATUS: u8 = 13;
const CMD_SNAPSHOT: u8 = 14;
const CMD_FREEZE: u8 = 15;
const CMD_THAW: u8 = 16;
const CMD_TRANSFER_LEADER: u8 = 17;
const CMD_ADD_LEARNER: u8 = 18;
const CMD_REMOVE_LEARNER: u8 = 19;
const CMD_ADD_VOTER: u8 = 20;
const CMD_REMOVE_VOTER: u8 = 21;
const CMD_ADMIT: u8 = 22;
const CMD_RETIRE: u8 = 23;
const CMD_FORCE_GROUP: u8 = 24;

/// The verbs that read a store's files rather than standard input.
const fn store_verb(c: u8) -> bool {
    (c >= CMD_WAL_LS && c <= CMD_SNAPSHOT_VERIFY) || c == CMD_FORCE_GROUP
}

/// The verbs that ask a running node.
const fn online_verb(c: u8) -> bool {
    c >= CMD_STATUS && c <= CMD_RETIRE
}

/// `input` = hex: standard input is hex text (0, the default, is raw bytes).
const INPUT_HEX: u8 = 1;

/// The staged input's cap, in decoded bytes. Input past it is reported as
/// oversize (it is read to its end, never left unread).
const BIN_BUF: usize = 16 * 1024;
/// One standard-input read: the terminal provider sends its input in
/// pieces of at most this many bytes (`fluxor-provider-terminal::CHUNK`).
const CHUNK: usize = 1024;
/// Reads per step. Bounds a step's work; the input's end is a later step.
const READS_PER_STEP: usize = 32;
/// One full framed entry: `[len][crc]` header + a `MAX_ENTRY_LEN` payload.
const FRAMED_BUF: usize = FRAME_HDR + MAX_ENTRY_LEN;
const OUT_BUF: usize = 8192;
/// Tail of `OUT_BUF` kept free for `wal-scan`'s verdict line, so a long
/// entry listing can never crowd out the summary that carries the result.
const SCAN_SUMMARY_RESERVE: usize = 192;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// standard input (input port 0 ← cli_in.stdin_out).
    in_chan: i32,
    /// stdout channel (output port 0 → cli_out.bytes_in).
    out_chan: i32,
    /// exit-code channel (output port 1 → cli_out.exit_in).
    exit_chan: i32,
    /// The verb (`CMD_*`), from the graph.
    command: u8,
    /// `INPUT_*`, bound from `--input`.
    input: u8,
    done: u8,
    /// Hex input: the high nibble waiting for its low one.
    nibble: u8,
    has_nibble: bool,
    /// Hex input held a character that is neither a hex digit nor
    /// whitespace.
    not_hex: bool,
    /// Decoded bytes staged in `bin`, and how many more did not fit.
    staged: usize,
    overflow: usize,
    chunk: [u8; CHUNK],
    bin: [u8; BIN_BUF],
    framed: [u8; FRAMED_BUF],
    out: [u8; OUT_BUF],
    /// Store verbs: output pending in `out`, flushed as whole lines.
    out_len: usize,
    /// The exit code, once the verb has finished, while output drains.
    exit_pending: i32,
    has_exit: bool,
    /// The operand: an absolute path to a store file (`--`/positional).
    operand: [u8; store::PATH_MAX],
    operand_len: usize,
    /// `--partition`: the partition, where the file's name carries none.
    partition: u16,
    /// `--at`: `wal-truncate`'s keep index.
    at: u64,
    at_bad: bool,
    /// `--count`: `wal-tail`'s entries.
    count: u16,
    /// `--envelope`: `frame-decode`'s envelope kind (`frame::ENV_*`).
    envelope: u8,
    /// `force-group`'s second operand: the WAL store beside the metadata.
    wal: [u8; store::PATH_MAX],
    wal_len: usize,
    /// `--lost-majority`: the operator says the others are gone for good.
    lost_majority: u8,
    job: store::Job,
    /// The HTTP client's request and response channels (output port 2,
    /// input port 1), resolved lazily.
    request_chan: i32,
    response_chan: i32,
    /// `--node`: the node's HTTP address, as the request's `host`.
    node: [u8; online::NODE_MAX],
    node_len: usize,
    /// The replica a membership verb names.
    replica: u8,
    /// `--wait`: how long `admit` and `retire` go on, in seconds.
    wait_s: u16,
    /// `--partition` of the online verbs.
    on: online::On,
    call: online::Call,
    drive: online::Drive,
    walk: online::Walk,
}

fluxor_rt::define_params! {
    State;

    // The verb this graph runs. Each verb's graph sets it.
    1, command, u8, 0, enum { crc=1, wal_frame=2, wal_scan=3, wal_ls=4, wal_verify=5, wal_dump=6, wal_tail=7, wal_truncate=8, meta_dump=9, snapshot_inspect=10, snapshot_verify=11, frame_decode=12, status=13, snapshot=14, freeze=15, thaw=16, transfer_leader=17, add_learner=18, remove_learner=19, add_voter=20, remove_voter=21, admit=22, retire=23, force_group=24 }
        => |s, d, len| { s.command = p_u8(d, len, 0, 0); };
    // How standard input is read: raw bytes, or hex text.
    2, input, u8, 0, enum { binary=0, hex=1 }
        => |s, d, len| { s.input = p_u8(d, len, 0, 0); };
    // The store file a store verb reads: an absolute path (fluxor resolves
    // the verb's `file` operand).
    3, path, str, 0
        => |s, d, len| {
            // SAFETY: the params TLV names `len` bytes at `d`.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            let n = raw.len().min(store::PATH_MAX);
            s.operand[..n].copy_from_slice(&raw[..n]);
            s.operand_len = if raw.len() > store::PATH_MAX { 0 } else { n };
        };
    // The partition, for a file whose name carries none.
    4, partition, u16, 0
        => |s, d, len| { s.partition = p_u16(d, len, 0, 0); };
    // `wal-truncate`'s keep index, in decimal (an index is a u64).
    5, at, str, 0
        => |s, d, len| {
            // SAFETY: as above.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            let mut v: u64 = 0;
            let mut bad = raw.is_empty();
            for &c in raw {
                match (c as char).to_digit(10).and_then(|dg| v.checked_mul(10)?.checked_add(u64::from(dg))) {
                    Some(n) => v = n,
                    None => bad = true,
                }
            }
            s.at = v;
            s.at_bad = bad;
        };
    // `wal-tail`'s entry count (at most `store::TAIL_MAX`).
    6, count, u16, 10
        => |s, d, len| { s.count = p_u16(d, len, 0, 10); };
    // `frame-decode`'s envelope.
    7, envelope, u8, 1, enum { standard=0, partitioned=1, routed=2, routed_partitioned=3 }
        => |s, d, len| { s.envelope = p_u8(d, len, 0, 1); };
    // The online verbs' node, `host:port`.
    8, authority, str, 0
        => |s, d, len| {
            // SAFETY: as above.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            let n = raw.len().min(online::NODE_MAX);
            s.node[..n].copy_from_slice(&raw[..n]);
            s.node_len = if raw.len() > online::NODE_MAX { 0 } else { n };
        };
    // The replica a membership verb names.
    9, replica, u8, 0
        => |s, d, len| { s.replica = p_u8(d, len, 0, 0); };
    // How long `admit` and `retire` go on before giving up, in seconds.
    10, wait_s, u16, 120
        => |s, d, len| { s.wait_s = p_u16(d, len, 0, 120); };
    // `force-group`: the WAL store's marker or a file of it.
    11, wal, str, 0
        => |s, d, len| {
            // SAFETY: as above.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            let n = raw.len().min(store::PATH_MAX);
            s.wal[..n].copy_from_slice(&raw[..n]);
            s.wal_len = if raw.len() > store::PATH_MAX { 0 } else { n };
        };
    // `force-group`: without it the verb changes nothing.
    12, lost_majority, u8, 0, enum { no=0, yes=1 }
        => |s, d, len| { s.lost_majority = p_u8(d, len, 0, 0); };
    // The partition an online verb acts on: an id, `all`, or `only`, the
    // node's only one.
    13, target_partition, str, 0
        => |s, d, len| {
            // SAFETY: as above.
            let raw = if len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(d, len) } };
            s.on = online::On::parse(raw);
        };
}

fn append(dst: &mut [u8], at: usize, src: &[u8]) -> usize {
    let n = src.len().min(dst.len().saturating_sub(at));
    dst[at..at + n].copy_from_slice(&src[..n]);
    at + n
}

fn append_u64(dst: &mut [u8], at: usize, mut n: u64) -> usize {
    if at >= dst.len() {
        return at;
    }
    if n == 0 {
        dst[at] = b'0';
        return at + 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = 0;
    while n > 0 && i < tmp.len() {
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }
    let mut p = at;
    while i > 0 && p < dst.len() {
        i -= 1;
        dst[p] = tmp[i];
        p += 1;
    }
    p
}

fn append_i64(dst: &mut [u8], at: usize, n: i64) -> usize {
    if n < 0 {
        let p = append(dst, at, b"-");
        append_u64(dst, p, n.unsigned_abs())
    } else {
        append_u64(dst, at, n as u64)
    }
}

/// `n` in lowercase hex, without leading zeros.
fn append_hex32(dst: &mut [u8], at: usize, n: u32) -> usize {
    let mut digits = [0u8; 8];
    let mut k = 0;
    let mut v = n;
    loop {
        digits[k] = HEX[(v & 15) as usize];
        k += 1;
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    let mut p = at;
    while k > 0 {
        k -= 1;
        p = append(dst, p, &digits[k..k + 1]);
    }
    p
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.len() < bytes.len() * 2 {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    Some(bytes.len() * 2)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = Crc32c::new();
    c.update(bytes);
    c.finalize()
}

/// Stage one read of standard input into `bin`, decoding hex as it goes.
/// Bytes past `BIN_BUF` are counted, not kept.
fn stage(s: &mut State, n: usize) {
    let State {
        input,
        nibble,
        has_nibble,
        not_hex,
        staged,
        overflow,
        chunk,
        bin,
        ..
    } = s;
    let mut put = |b: u8| {
        if *staged < bin.len() {
            bin[*staged] = b;
            *staged += 1;
        } else {
            *overflow += 1;
        }
    };
    for &c in &chunk[..n] {
        if *input != INPUT_HEX {
            put(c);
        } else if c.is_ascii_whitespace() {
            continue;
        } else if let Some(v) = hex_nibble(c) {
            if *has_nibble {
                put((*nibble << 4) | v);
                *has_nibble = false;
            } else {
                *nibble = v;
                *has_nibble = true;
            }
        } else {
            *not_hex = true;
        }
    }
}

/// The input's own refusal, before any verb sees it: hex that is not hex,
/// or more than the staging buffer holds.
fn input_refusal(s: &mut State) -> Option<usize> {
    let State {
        not_hex,
        has_nibble,
        staged,
        overflow,
        out,
        ..
    } = s;
    if *not_hex || *has_nibble {
        return Some(append(
            out,
            0,
            b"error: the input is not hex (an even count of hex digits, whitespace ignored)\n",
        ));
    }
    if *overflow > 0 {
        let mut p = append(out, 0, b"error: the input is ");
        p = append_u64(out, p, (*staged + *overflow) as u64);
        p = append(out, p, b" bytes; at most ");
        p = append_u64(out, p, BIN_BUF as u64);
        p = append(out, p, b" are taken\n");
        return Some(p);
    }
    None
}

/// `crc`: CRC32C of the input — the same Castagnoli core the WAL uses for
/// frame integrity.
fn cmd_crc(s: &mut State) -> (usize, i32) {
    let State {
        bin, staged, out, ..
    } = s;
    let crc = crc32c(&bin[..*staged]);
    let mut hexed = [0u8; 8];
    let Some(hl) = hex_encode(&crc.to_be_bytes(), &mut hexed) else {
        return (append(out, 0, b"error: encode\n"), EXIT_TAINTED);
    };
    let mut p = append(out, 0, &hexed[..hl]);
    p = append(out, p, b"\n");
    (p, EXIT_CLEAN)
}

/// `wal-frame`: print, in hex, the framed entry
/// `[entry_len: u32 LE][crc32c: u32 LE][payload]` — byte-identical to what
/// the WAL appends to a segment, so the output feeds straight into
/// `wal-scan --input hex`.
fn cmd_wal_frame(s: &mut State) -> (usize, i32) {
    let State {
        bin,
        staged,
        framed,
        out,
        ..
    } = s;
    let plen = *staged;
    if plen == 0 || plen > MAX_ENTRY_LEN {
        let mut p = append(out, 0, b"error: a payload is 1..");
        p = append_u64(out, p, MAX_ENTRY_LEN as u64);
        p = append(out, p, b" bytes; the input is ");
        p = append_u64(out, p, plen as u64);
        p = append(out, p, b"\n");
        return (p, EXIT_USAGE);
    }
    let crc = crc32c(&bin[..plen]);
    framed[0..4].copy_from_slice(&(plen as u32).to_le_bytes());
    framed[4..8].copy_from_slice(&crc.to_le_bytes());
    framed[FRAME_HDR..FRAME_HDR + plen].copy_from_slice(&bin[..plen]);
    let mut hexed = [0u8; 2 * FRAMED_BUF];
    let Some(hl) = hex_encode(&framed[..FRAME_HDR + plen], &mut hexed) else {
        return (
            append(out, 0, b"error: frame too large to print\n"),
            EXIT_TAINTED,
        );
    };
    let mut p = append(out, 0, &hexed[..hl]);
    p = append(out, p, b"\n");
    (p, EXIT_CLEAN)
}

/// `wal-scan`: walk the input as a segment image through `wal_walk`, the
/// verdict functions durability's replay calls. Lists term/index per entry,
/// then the clean summary (exit 0) or the stop that taints what follows:
/// a torn header, corrupt payload, index gap or sealed frame (exit 1). An
/// image names no snapshot, so a hole one accounts for reads as a gap here;
/// `wal-verify` on the store reads the snapshot pointer. The
/// durable prefix ends at the stop.
fn cmd_wal_scan(s: &mut State) -> (usize, i32) {
    let State {
        bin, staged, out, ..
    } = s;
    let slen = *staged;
    let seg = &bin[..slen];
    let mut p = 0usize;
    let mut listed = 0u64;
    let mut listing_truncated = false;
    let w = wal_walk::walk(seg, 0, 0, |_, entry, payload| {
        // `append` truncates silently, so a segment with more entry lines
        // than OUT_BUF holds would drop the verdict line itself. Stop
        // listing while SCAN_SUMMARY_RESERVE bytes remain; the walk (and
        // so the exit code) still covers the whole image.
        if p > OUT_BUF - SCAN_SUMMARY_RESERVE {
            if !listing_truncated {
                listing_truncated = true;
                p = append(out, p, b"  ... entry listing truncated\n");
            }
        } else {
            p = append(out, p, b"  entry ");
            p = append_u64(out, p, listed);
            match entry {
                Some((term, index)) => {
                    p = append(out, p, b": term=");
                    p = append_u64(out, p, term);
                    p = append(out, p, b" index=");
                    p = append_u64(out, p, index);
                }
                None => p = append(out, p, b": (short payload, no term/index; not replayed)"),
            }
            p = append(out, p, b" len=");
            p = append_u64(out, p, payload.len() as u64);
            p = append(out, p, b"\n");
        }
        listed += 1;
    });
    if w.stop.tainted() {
        let reason: &[u8] = if w.stop == wal_walk::Stop::Sealed {
            b"sealed frame"
        } else {
            w.stop.reason()
        };
        p = append(out, p, reason);
        p = append(out, p, b" at offset ");
        p = append_u64(out, p, w.at as u64);
        p = append(out, p, b" after ");
        p = append_u64(out, p, w.frames);
        if w.stop == wal_walk::Stop::Sealed {
            p = append(
                out,
                p,
                b" entry(s) - not verifiable offline; durable prefix ends here\n",
            );
        } else {
            p = append(out, p, b" entry(s) - durable prefix ends here\n");
        }
        return (p, EXIT_TAINTED);
    }
    let mut q = append(out, p, b"ok: ");
    q = append_u64(out, q, w.frames);
    q = append(out, q, b" entry(s), ");
    q = append_u64(out, q, w.at as u64);
    q = append(out, q, b" byte(s) durable");
    let rest = slen - w.at;
    if rest >= FRAME_HDR {
        q = append(out, q, b" (");
        q = append_u64(out, q, rest as u64);
        q = append(out, q, b" byte(s) from the zero-length terminator)");
    } else if rest > 0 {
        q = append(out, q, b" (");
        q = append_u64(out, q, rest as u64);
        q = append(out, q, b" trailing byte(s) below a frame header)");
    }
    q = append(out, q, b"\n");
    (q, EXIT_CLEAN)
}

fluxor_rt::module_facts! {
    state: State,
    records: [
        out 2 REQUEST_OUT_MAX_RECORD = abi::contracts::exchange::RECORD_MAX,
    ],
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<State>() {
            return -2;
        }
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan; // input port 0 ← cli_in.stdin_out
        s.out_chan = out_chan; // output port 0 → cli_out.bytes_in
        s.exit_chan = -1; // output port 1 → cli_out.exit_in (resolved lazily)
        s.done = 0;
        s.nibble = 0;
        s.has_nibble = false;
        s.not_hex = false;
        s.staged = 0;
        s.overflow = 0;
        s.out_len = 0;
        s.exit_pending = 0;
        s.has_exit = false;
        s.operand_len = 0;
        s.at = 0;
        s.at_bad = true;
        store::init(&mut s.job);
        s.request_chan = -1;
        s.response_chan = -1;
        s.node_len = 0;
        s.call = online::Call::new();
        s.drive = online::Drive::new();
        s.walk = online::Walk::new();
        s.on = online::On::Only;
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        0
    }
}

/// Read what standard input holds now, answering whether the input has
/// ended with every byte of it staged, and whether this call took any.
/// Ended is the producer's hang-up (having written or not: an empty input
/// never writes) followed by a read that found nothing left.
/// `fluxor_rt::stream_status` reads `POLL_HUP` the same way; this asks
/// through the channel seam.
fn read_input(s: &mut State, ch: &impl Chan) -> (bool, bool) {
    let mut took = false;
    for _ in 0..READS_PER_STEP {
        let n = ch.read(&mut s.chunk);
        if n <= 0 {
            break;
        }
        stage(s, n as usize);
        took = true;
    }
    let ready = ch.poll(POLL_HUP);
    if ready < 0 || ready as u32 & POLL_HUP == 0 {
        return (false, took);
    }
    // Hung up: whatever was written before the hang-up is still queued.
    loop {
        let n = ch.read(&mut s.chunk);
        if n <= 0 {
            return (true, took);
        }
        stage(s, n as usize);
        took = true;
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::Done;
        }
        let s = &mut *(state as *mut State);
        if s.syscalls.is_null() {
            return StepReturn::Done;
        }
        let sys = &*s.syscalls;
        if s.done != 0 {
            return StepReturn::Done;
        }
        if s.exit_chan < 0 {
            s.exit_chan = dev_channel_port(sys, PORT_OUTPUT, 1);
        }

        if store_verb(s.command) || online_verb(s.command) {
            return step_job(s, sys);
        }

        // No standard input wired reads as an empty input.
        if s.in_chan >= 0 {
            let (ended, _took) = read_input(s, &SysChan::new(sys, s.in_chan));
            if !ended {
                return StepReturn::Continue;
            }
        }

        let (olen, code): (usize, i32) = if let Some(p) = input_refusal(s) {
            (p, EXIT_USAGE)
        } else {
            match s.command {
                CMD_CRC => cmd_crc(s),
                CMD_WAL_FRAME => cmd_wal_frame(s),
                CMD_WAL_SCAN => cmd_wal_scan(s),
                CMD_FRAME_DECODE => {
                    let n = s.staged;
                    frame::decode(s, n, s.envelope)
                }
                _ => (
                    append(&mut s.out, 0, b"error: this graph names no verb\n"),
                    EXIT_USAGE,
                ),
            }
        };

        if s.out_chan >= 0 && olen > 0 {
            let _ = SysChan::new(sys, s.out_chan).write(&s.out[..olen]);
        }
        if s.exit_chan >= 0 {
            let c = code.to_le_bytes();
            let _ = SysChan::new(sys, s.exit_chan).write(&c);
        }
        s.done = 1;
        StepReturn::Done
    }
}

/// A store or online verb's step: run its job, drain its output a whole buffer at a
/// time, then latch the exit code.
///
/// # Safety
/// `sys` is the kernel's syscall table.
unsafe fn step_job(s: &mut State, sys: &SyscallTable) -> StepReturn {
    let out = SysChan::new(sys, s.out_chan);
    if s.out_chan >= 0 && !store::flush(s, &out) {
        return StepReturn::Continue;
    }
    if !s.has_exit {
        let fs = store::sys_fs(sys);
        let run = if online_verb(s.command) {
            if s.request_chan < 0 {
                s.request_chan = dev_channel_port(sys, PORT_OUTPUT, 2);
                s.response_chan = dev_channel_port(sys, PORT_INPUT, 1);
            }
            online::step(s, sys)
        } else if s.job.phase == store::P_START {
            if s.operand_len == 0 {
                s.out_len = append(
                    &mut s.out,
                    0,
                    b"error: name a store file (an absolute path of at most 255 bytes)\n",
                );
                store::Run::Exit(EXIT_USAGE)
            } else if s.command == CMD_WAL_TRUNCATE && s.at_bad {
                s.out_len = append(
                    &mut s.out,
                    0,
                    b"error: --at takes the index to keep, in decimal\n",
                );
                store::Run::Exit(EXIT_USAGE)
            } else {
                store::start(s)
            }
        } else {
            store::step(s, &fs)
        };
        match run {
            store::Run::More => {
                if online_verb(s.command) {
                    online::arm(s, sys);
                } else if !fs.pending() {
                    // Stopped on its per-step bound or a full output, not
                    // on the provider: carried on in the next pass.
                    dev_wake_self(sys);
                }
                return StepReturn::Continue;
            }
            store::Run::Exit(code) => {
                s.exit_pending = code;
                s.has_exit = true;
            }
        }
    }
    if s.out_chan >= 0 && !store::flush(s, &out) {
        return StepReturn::Continue;
    }
    if s.exit_chan >= 0 {
        let c = s.exit_pending.to_le_bytes();
        let _ = SysChan::new(sys, s.exit_chan).write(&c);
    }
    s.done = 1;
    StepReturn::Done
}

fluxor_rt::wasm_entry!();
