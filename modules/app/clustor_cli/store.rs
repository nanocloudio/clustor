//! The offline store verbs: `wal-ls | wal-verify | wal-dump |
//! wal-tail | wal-truncate`, `meta-dump` and `snapshot-inspect |
//! snapshot-verify`, over the files a node left on disk.
//!
//! Every verb is named a file (`fluxor` resolves the operand to an
//! absolute path to a regular file), and the file's name says what it
//! is, in either layout (`store_names.rs`):
//!
//! - a store marker (`wal.store` / `WAL.STO`), or a partition's segment
//!   floor, disk-full reserve, seal slot or snapshot pointer, names the
//!   whole WAL store of its directory, and the snapshot store beside it;
//! - a segment names that segment alone;
//! - a snapshot file names that file alone;
//! - `meta.store` / `META.STO` or a raft meta slot names the meta store.
//!
//! The partition comes from the name where it carries one, else from
//! `--partition` (default 0).
//!
//! A whole-store walk finds segments exactly as replay does
//! (`durability/wal.rs::step_replay`): from the floor sidecar's first
//! segment (`wal_walk::first_segment`), probing names until
//! `REPLAY_GAP_TOLERANCE` consecutive misses or an empty segment, and
//! each frame is judged by `wal_walk`'s functions in replay's order, the
//! highest index carried across segments. Meta slots are classified and
//! decided by `meta_slot.rs`, snapshot pointer slots and files by
//! `snap_format.rs` — the files consensus and durability boot through.
//!
//! A sealed frame (`wal_walk::SEALED_PREFIX`) has its own CRC32C checked
//! and its header decoded (`sealed_record.rs`); its term and index are
//! ciphertext, so continuity across it cannot be judged without the
//! vault. `wal-verify` then exits 4 (not verifiable) rather than 0.
//!
//! `wal-truncate --at N` is the offline form of durability's truncation
//! primitive: a zero terminator after the last frame holding index N,
//! fsynced, and every later segment invalidated (a terminator at offset
//! 0, fsynced, then unlinked and the name fsynced) — the same steps, in
//! the same order, as `MSG_WAL_TRUNCATE_AFTER`. It is for a stopped
//! replica only; the CLI cannot know whether a node has the store open.
//!
//! `force-group` writes the metadata slot not in use with
//! `meta_slot::forced_record`: the next boot leads a group of its own, in
//! a new cluster epoch, with every entry its log holds. It walks the log
//! first, because what the record says of it must be so.

use super::chan_seam::Chan;
use super::collections::Crc32c;
use super::fs_seam::{Fs, SysFs, WriteOp};
use super::fs_step::{later, read_into, write_from, Io};
use super::meta_slot::{self, MetaDecision, SlotState, META_SLOTS, META_SLOT_SIZE};
use super::sealed_record as sealed;
use super::snap_format::{
    self, PtrSlot, SNAP_HDR_LEN, SNAP_PTR_SIZE, SNAP_PTR_SLOTS, SNAP_TRAILER_LEN,
};
use super::store_dir::StoreDir;
use super::store_marker::{self, Marker, MARKER_LEN};
use super::store_names::{self, Record};
use super::wal_frame::{FRAME_HDR, MAX_ENTRY_LEN};
use super::wal_walk::{self, Entry, Header, Stop, REPLAY_GAP_TOLERANCE, SEALED_PREFIX};
use super::{append, append_hex32, append_u64, wire, State, EXIT_CLEAN, EXIT_TAINTED, EXIT_USAGE};
use fluxor_abi::answer;
use fluxor_abi::contracts::storage::fs::stat;

/// The file could not be opened, read or written.
pub const EXIT_IO: i32 = 3;
/// The store is intact as far as it can be read, but sealed frames hide
/// what continuity needs: `wal-verify` cannot vouch for it.
pub const EXIT_UNVERIFIABLE: i32 = 4;

/// Longest path the CLI handles: the fs contract's 255.
pub const PATH_MAX: usize = 256;
/// One frame read: a sealed frame around a full entry is the largest.
pub const FRAME_BUF: usize = sealed::wal_frame_len(MAX_ENTRY_LEN) + FRAME_HDR;
/// Entries `wal-tail` keeps.
pub const TAIL_MAX: usize = 64;
/// Frames judged per step: bounds a step's provider calls.
const FRAMES_PER_STEP: u32 = 64;
/// The output buffer is flushed once this little room is left.
const FLUSH_ROOM: usize = 768;

/// What the operand names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operand {
    /// The WAL (and snapshot) store of the directory.
    WalStore,
    /// One WAL segment.
    Segment { seq: u32 },
    /// One snapshot file.
    SnapFile,
    /// The raft meta store of the directory.
    MetaStore,
}

/// An operand's directory, layout and partition, from its path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Named {
    pub operand: Operand,
    /// Bytes of the path before the directory's final `/`.
    pub dir_len: usize,
    pub root: bool,
    /// The partition the name carries, if it carries one.
    pub partition: Option<u16>,
}

fn hex_val(bs: &[u8], upper: bool) -> Option<u64> {
    if bs.is_empty() || bs.len() > 16 {
        return None;
    }
    let mut v = 0u64;
    for &c in bs {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' if !upper => c - b'a' + 10,
            b'A'..=b'F' if upper => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | u64::from(d);
    }
    Some(v)
}

/// Classify an operand path by its file name (both layouts).
pub fn name_operand(path: &[u8]) -> Option<Named> {
    let slash = path.iter().rposition(|&b| b == b'/');
    let (dir_len, base) = match slash {
        Some(i) => (i, &path[i + 1..]),
        None => (0, path),
    };
    let dir = |operand, root, partition| {
        Some(Named {
            operand,
            dir_len,
            root,
            partition,
        })
    };
    // Directory layout.
    match base {
        b"wal.store" => return dir(Operand::WalStore, false, None),
        b"meta.store" => return dir(Operand::MetaStore, false, None),
        b"meta0" | b"meta1" => {
            // `<dir>/meta*` is partition 0; `<dir>/p<pppp>/meta*` names
            // partition pppp, one level down.
            let parent = &path[..dir_len];
            let pslash = parent.iter().rposition(|&b| b == b'/');
            let pbase = &parent[pslash.map_or(0, |i| i + 1)..];
            if pbase.len() == 5 && pbase[0] == b'p' {
                if let Some(p) = hex_val(&pbase[1..], false) {
                    return Some(Named {
                        operand: Operand::MetaStore,
                        dir_len: pslash.unwrap_or(0),
                        root: false,
                        partition: Some(p as u16),
                    });
                }
            }
            return dir(Operand::MetaStore, false, Some(0));
        }
        _ => {}
    }
    if base.len() == 11 && base[0] == b'p' && base.ends_with(b".floor") {
        if let Some(p) = hex_val(&base[1..5], false) {
            return dir(Operand::WalStore, false, Some(p as u16));
        }
    }
    if base.len() > 6 && base[0] == b'p' && base[5] == b'_' {
        if let Some(p) = hex_val(&base[1..5], false) {
            let p = Some(p as u16);
            let rest = &base[6..];
            if rest == b"reserve" || rest.starts_with(b"seal") || rest.starts_with(b"snapptr") {
                return dir(Operand::WalStore, false, p);
            }
            let number = |ext: &[u8]| {
                rest.strip_suffix(ext)
                    .filter(|h| h.len() == 8)
                    .and_then(|h| hex_val(h, false))
            };
            if let Some(seq) = number(b".seg") {
                return dir(Operand::Segment { seq: seq as u32 }, false, p);
            }
            if number(b".snap").is_some() {
                return dir(Operand::SnapFile, false, p);
            }
        }
    }
    // Root (8.3) layout.
    match base {
        b"WAL.STO" => return dir(Operand::WalStore, true, None),
        b"META.STO" => return dir(Operand::MetaStore, true, None),
        _ => {}
    }
    if base.len() == 12 && base.starts_with(b"RAFT") && base[8] == b'.' {
        let ext = &base[9..];
        if ext == b"M0" || ext == b"M1" {
            let p = hex_val(&base[4..8], true)?;
            return dir(Operand::MetaStore, true, Some(p as u16));
        }
    }
    if base.len() >= 9 && base[base.len() - 4] == b'.' {
        let (stem, ext) = (&base[..base.len() - 4], &base[base.len() - 3..]);
        if let Some(p) = hex_val(&stem[..2], false) {
            let p = Some(p as u16);
            let rest = &stem[2..];
            let number = hex_val(rest, false).filter(|_| rest.len() == 6);
            match (ext, number) {
                (b"SEG", Some(seq)) => {
                    return dir(Operand::Segment { seq: seq as u32 }, true, p);
                }
                (b"SNA", Some(_)) => return dir(Operand::SnapFile, true, p),
                (b"WAL", None)
                    if rest == b"FLOOR" || rest == b"RSRV" || rest.starts_with(b"SEAL") =>
                {
                    return dir(Operand::WalStore, true, p);
                }
                (b"SNA", None) if rest.starts_with(b"SPTR") => {
                    return dir(Operand::WalStore, true, p);
                }
                _ => {}
            }
        }
    }
    None
}

/// One entry `wal-tail` keeps.
#[derive(Clone, Copy, Default)]
pub struct TailEntry {
    seq: u32,
    off: u32,
    term: u64,
    index: u64,
    len: u32,
}

/// The job a store verb runs across steps.
pub struct Job {
    pub phase: u8,
    pub named: Option<Named>,
    pub partition: u16,
    pub dir: StoreDir,
    pub path: [u8; PATH_MAX],
    pub path_len: usize,
    pub file: i32,
    pub got: usize,
    pub size: u64,
    /// Read position within the current file.
    pub cursor: u64,
    pub fpos: u64,
    /// Segment walk.
    pub seq: u32,
    pub misses: u8,
    pub segs: u32,
    pub last_seq: u32,
    pub high: u64,
    pub seg_entries: u64,
    pub seg_first: u64,
    pub seg_last: u64,
    pub seg_sealed: u64,
    pub entries: u64,
    pub sealed: u64,
    /// The first tainted stop: its reason, segment and offset.
    pub stop: Stop,
    pub stop_seq: u32,
    pub stop_off: u64,
    pub after_stop: u32,
    pub hdr: [u8; FRAME_HDR],
    pub frame: [u8; FRAME_BUF],
    /// The index the snapshot pointer names (0: none): entries up to it
    /// may be missing from the log, as replay allows.
    pub covered: u64,
    pub floor: wal_walk::Floor,
    pub floor_buf: [u8; 8],
    /// One byte more than a marker, so a longer file reads as damaged.
    pub mark_buf: [u8; MARKER_LEN + 1],
    /// The verb's first phase, once the marker has passed.
    pub after_mark: u8,
    /// `wal-truncate`: the keep point.
    pub keep_found: bool,
    pub keep_seq: u32,
    pub keep_off: u64,
    pub rm_seq: u32,
    pub moved: usize,
    pub tail: [TailEntry; TAIL_MAX],
    pub tail_n: usize,
    pub tail_at: usize,
    /// Meta and snapshot slots.
    pub slot: u8,
    /// The slot just read is whole and all zero: created, never written.
    pub slot_neutral: bool,
    pub meta: [SlotState; META_SLOTS],
    pub ptr: [PtrSlot; SNAP_PTR_SLOTS],
    pub slot_buf: [u8; META_SLOT_SIZE],
    pub seal_buf: [u8; sealed::STATE_LEN],
    pub snap_hdr: [u8; SNAP_HDR_LEN],
    pub snap_trailer: [u8; SNAP_TRAILER_LEN],
    pub snap_crc: Crc32c,
    pub snap_read: u64,
    pub snap_chunks: u32,
    pub snap_chunk_pos: u64,
    pub snap_final: bool,
    pub snap_chunk_bad: bool,
    pub snap_index: u64,
    pub snap_first_chunk: u64,
    /// `force-group`: the last entry the walk accepted, and that the walk
    /// is done and the metadata is next.
    pub last_index: u64,
    pub last_term: u64,
    pub walked: bool,
    pub force_buf: [u8; META_SLOT_SIZE],
}

// Phases. Each verb starts at its own.
pub const P_START: u8 = 0;
const P_FLOOR_OPEN: u8 = 1;
const P_MARK_OPEN: u8 = 10;
const P_MARK_READ: u8 = 26;
const P_SEAL_OPEN: u8 = 27;
const P_SEAL_READ: u8 = 28;
const P_FLOOR_READ: u8 = 2;
const P_SEG_OPEN: u8 = 3;
const P_SEG_STAT: u8 = 4;
const P_HDR: u8 = 5;
const P_BODY: u8 = 6;
const P_SEG_END: u8 = 7;
const P_AFTER_OPEN: u8 = 8;
const P_TRUNC_OPEN: u8 = 9;
const P_TRUNC_WRITE: u8 = 11;
const P_TRUNC_FSYNC: u8 = 12;
const P_RM_OPEN: u8 = 13;
const P_RM_WRITE: u8 = 14;
const P_RM_FSYNC: u8 = 15;
const P_RM_UNLINK: u8 = 16;
const P_RM_NAME: u8 = 17;
const P_META_OPEN: u8 = 18;
const P_META_READ: u8 = 19;
const P_PTR_OPEN: u8 = 20;
const P_PTR_READ: u8 = 21;
const P_SNAP_OPEN: u8 = 22;
const P_SNAP_HDR: u8 = 23;
const P_SNAP_BODY: u8 = 24;
const P_SNAP_TRAILER: u8 = 25;
const P_COVER_OPEN: u8 = 29;
const P_COVER_READ: u8 = 30;
const P_FORCE_OPEN: u8 = 31;
const P_FORCE_WRITE: u8 = 32;
const P_FORCE_FSYNC: u8 = 33;
const P_FORCE_NAME: u8 = 34;

/// Set a job's fields in place: module state is too large to build on
/// the PIC stack and copy.
pub fn init(j: &mut Job) {
    j.phase = P_START;
    j.named = None;
    j.partition = 0;
    j.dir = StoreDir::named(b".");
    j.path_len = 0;
    j.file = -1;
    j.got = 0;
    j.size = 0;
    j.cursor = 0;
    j.fpos = 0;
    j.seq = 0;
    j.misses = 0;
    j.segs = 0;
    j.last_seq = 0;
    j.high = 0;
    j.seg_entries = 0;
    j.seg_first = 0;
    j.seg_last = 0;
    j.seg_sealed = 0;
    j.entries = 0;
    j.sealed = 0;
    j.stop = Stop::Clean;
    j.stop_seq = 0;
    j.stop_off = 0;
    j.after_stop = 0;
    j.covered = 0;
    j.floor = wal_walk::Floor::default();
    j.after_mark = P_FLOOR_OPEN;
    j.keep_found = false;
    j.keep_seq = 0;
    j.keep_off = 0;
    j.rm_seq = 0;
    j.moved = 0;
    j.tail_n = 0;
    j.tail_at = 0;
    j.slot = 0;
    j.slot_neutral = false;
    j.meta = [SlotState::Absent; META_SLOTS];
    j.ptr = [PtrSlot::Absent; SNAP_PTR_SLOTS];
    j.snap_crc = Crc32c::new();
    j.snap_read = 0;
    j.snap_chunks = 0;
    j.snap_chunk_pos = 0;
    j.snap_final = false;
    j.snap_chunk_bad = false;
    j.snap_index = 0;
    j.snap_first_chunk = 0;
    j.last_index = 0;
    j.last_term = 0;
    j.walked = false;
}

/// What a step of the job came to.
pub enum Run {
    /// More work; step again.
    More,
    /// Finished with this exit code (output still to flush).
    Exit(i32),
}

// ── Output ────────────────────────────────────────────────────────────

/// Write the pending output as one frame. False when the channel cannot
/// take it now: the caller steps again and the job waits.
pub fn flush(s: &mut State, ch: &impl Chan) -> bool {
    if s.out_len == 0 {
        return true;
    }
    if ch.write(&s.out[..s.out_len]) < 0 {
        return false;
    }
    s.out_len = 0;
    true
}

fn say(s: &mut State, text: &[u8]) {
    s.out_len = append(&mut s.out, s.out_len, text);
}

fn num(s: &mut State, n: u64) {
    s.out_len = append_u64(&mut s.out, s.out_len, n);
}

fn hex32(s: &mut State, n: u32) {
    s.out_len = append_hex32(&mut s.out, s.out_len, n);
}

fn path_text(s: &mut State, upto: usize) {
    let n = upto.min(s.job.path_len);
    let p = s.job.path;
    s.out_len = append(&mut s.out, s.out_len, &p[..n]);
}

// ── Paths ─────────────────────────────────────────────────────────────

/// Put the path of `record` in `job.path`: the operand's directory and the
/// record's name in the operand's layout.
fn path_of(s: &mut State, record: Record) -> bool {
    let named = match s.job.named {
        Some(n) => n,
        None => return false,
    };
    let j = &mut s.job;
    let mut name = [0u8; PATH_MAX];
    let n = if named.root {
        let n = store_names::encode(j.partition, record, true, &j.dir, &mut name);
        // The root layout's names are bare: put the operand's directory
        // in front.
        let d = s.operand_len.min(named.dir_len);
        if d + 1 + n > PATH_MAX || n == 0 {
            return false;
        }
        j.path[..d].copy_from_slice(&s.operand[..d]);
        j.path[d] = b'/';
        j.path[d + 1..d + 1 + n].copy_from_slice(&name[..n]);
        d + 1 + n
    } else {
        store_names::encode(j.partition, record, false, &j.dir, &mut j.path)
    };
    j.path_len = n;
    n > 0
}

fn operand_as_path(s: &mut State) {
    let n = s.operand_len.min(PATH_MAX);
    s.job.path[..n].copy_from_slice(&s.operand[..n]);
    s.job.path_len = n;
}

// ── Start ─────────────────────────────────────────────────────────────

/// Classify the operand and choose the verb's first phase, or refuse it.
pub fn start(s: &mut State) -> Run {
    if s.command == super::CMD_FORCE_GROUP && !s.job.walked {
        if s.lost_majority == 0 {
            say(s, b"error: this gives up every entry only the other replicas hold, and they can never rejoin with their stores. If a majority is lost for good, add --lost-majority\n");
            return Run::Exit(EXIT_USAGE);
        }
        // The log first, then the metadata.
        swap_operands(s);
    }
    let op = s.operand;
    let named = match name_operand(&op[..s.operand_len]) {
        Some(n) => n,
        None => {
            say(s, b"error: ");
            let n = s.operand_len;
            s.out_len = append(&mut s.out, s.out_len, &op[..n]);
            say(s, b" is not a clustor store file: name a store marker (wal.store, meta.store, WAL.STO, META.STO), a segment, floor, reserve or snapshot, or a meta slot\n");
            return Run::Exit(EXIT_USAGE);
        }
    };
    s.job.named = Some(named);
    let partition = named.partition.unwrap_or(s.partition);
    if s.job.walked && partition != s.job.partition {
        say(s, b"error: the two files are of different partitions\n");
        return Run::Exit(EXIT_USAGE);
    }
    s.job.partition = partition;
    if !named.root {
        let d = named.dir_len;
        let dir = if d == 0 { &b"."[..] } else { &op[..d] };
        s.job.dir.set(dir, b".");
        if s.job.dir.refused() {
            say(
                s,
                b"error: the store's directory path is not usable (too long, or with a `..`)\n",
            );
            return Run::Exit(EXIT_USAGE);
        }
    }
    let wants: &[u8] = match s.command {
        super::CMD_WAL_LS | super::CMD_WAL_VERIFY | super::CMD_WAL_DUMP | super::CMD_WAL_TAIL => {
            match named.operand {
                Operand::WalStore | Operand::Segment { .. } => b"",
                _ => b"a WAL store marker, floor, reserve or segment",
            }
        }
        super::CMD_WAL_TRUNCATE => match named.operand {
            Operand::WalStore => b"",
            _ => b"a WAL store marker or floor (truncation acts on the whole store)",
        },
        super::CMD_FORCE_GROUP if !s.job.walked => match named.operand {
            Operand::WalStore => b"",
            _ => b"a WAL store marker or floor as --wal",
        },
        super::CMD_META_DUMP | super::CMD_FORCE_GROUP => match named.operand {
            Operand::MetaStore => b"",
            _ => b"a meta store marker or meta slot",
        },
        _ => match named.operand {
            Operand::WalStore | Operand::SnapFile => b"",
            _ => b"a WAL store marker or floor (for its pointer), or a snapshot file",
        },
    };
    if !wants.is_empty() {
        say(s, b"error: this verb takes ");
        say(s, wants);
        say(s, b"\n");
        return Run::Exit(EXIT_USAGE);
    }
    match s.command {
        super::CMD_FORCE_GROUP if s.job.walked => {
            store_line(s, b"meta");
            s.job.slot = 0;
            s.job.after_mark = P_META_OPEN;
            s.job.phase = P_MARK_OPEN;
        }
        super::CMD_META_DUMP => {
            store_line(s, b"meta");
            s.job.slot = 0;
            s.job.after_mark = P_META_OPEN;
            s.job.phase = P_MARK_OPEN;
        }
        super::CMD_SNAPSHOT_INSPECT | super::CMD_SNAPSHOT_VERIFY => {
            if named.operand == Operand::SnapFile {
                operand_as_path(s);
                s.job.phase = P_SNAP_OPEN;
            } else {
                store_line(s, b"snapshot");
                s.job.slot = 0;
                s.job.after_mark = P_PTR_OPEN;
                s.job.phase = P_MARK_OPEN;
            }
        }
        _ => match named.operand {
            Operand::Segment { seq } => {
                s.job.seq = seq;
                s.job.phase = P_COVER_OPEN;
            }
            _ => {
                store_line(s, b"wal");
                s.job.after_mark = P_COVER_OPEN;
                s.job.phase = P_MARK_OPEN;
            }
        },
    }
    Run::More
}

fn store_line(s: &mut State, kind: &[u8]) {
    let Some(named) = s.job.named else { return };
    say(s, kind);
    say(s, b" store ");
    let d = named.dir_len.min(s.operand_len);
    let op = s.operand;
    s.out_len = append(&mut s.out, s.out_len, if d == 0 { b"." } else { &op[..d] });
    say(s, b" layout=");
    say(s, if named.root { b"root" } else { b"dir" });
    say(s, b" partition=");
    num(s, u64::from(s.job.partition));
    say(s, b"\n");
}

// ── Steps ─────────────────────────────────────────────────────────────

/// Run the job until it needs a later step, the output needs flushing, or
/// it finishes.
pub fn step(s: &mut State, fs: &impl Fs) -> Run {
    let mut frames = 0u32;
    loop {
        if s.out_len + FLUSH_ROOM > s.out.len() {
            return Run::More;
        }
        let r = match s.job.phase {
            P_MARK_OPEN | P_MARK_READ => step_mark(s, fs),
            P_COVER_OPEN | P_COVER_READ => step_cover(s, fs),
            P_FLOOR_OPEN | P_FLOOR_READ => step_floor(s, fs),
            P_SEAL_OPEN | P_SEAL_READ => step_seal(s, fs),
            P_SEG_OPEN | P_SEG_STAT => step_seg_open(s, fs),
            P_HDR | P_BODY => {
                frames += 1;
                if frames > FRAMES_PER_STEP {
                    return Run::More;
                }
                step_frame(s, fs)
            }
            P_SEG_END => step_seg_end(s),
            P_AFTER_OPEN => step_after(s, fs),
            P_TRUNC_OPEN..=P_RM_NAME => step_truncate(s, fs),
            P_META_OPEN | P_META_READ => step_meta(s, fs),
            P_PTR_OPEN | P_PTR_READ => step_ptr(s, fs),
            P_SNAP_OPEN..=P_SNAP_TRAILER => step_snap(s, fs),
            P_FORCE_OPEN..=P_FORCE_NAME => step_force(s, fs),
            _ => return Run::Exit(EXIT_USAGE),
        };
        match r {
            Some(Run::More) => {}
            Some(exit) => return exit,
            None => return Run::More,
        }
    }
}

/// `None`: wait for a later step. `Some(More)`: go on now.
type Step = Option<Run>;

fn close(s: &mut State, fs: &impl Fs) {
    if s.job.file >= 0 {
        fs.close(s.job.file);
        s.job.file = -1;
    }
}

fn io_fail(s: &mut State, fs: &impl Fs, what: &[u8], rc: i32) -> Step {
    close(s, fs);
    say(s, b"error: ");
    say(s, what);
    say(s, b" ");
    path_text(s, PATH_MAX);
    say(s, b" failed (");
    s.out_len = super::append_i64(&mut s.out, s.out_len, i64::from(rc));
    say(s, b")\n");
    Some(Run::Exit(EXIT_IO))
}

/// The store marker, judged as the boot gate judges it
/// (`store_marker.rs`): another build's store, or a damaged marker, is
/// one no boot would open.
fn step_mark(s: &mut State, fs: &impl Fs) -> Step {
    let record = match s.job.named.map(|n| n.operand) {
        Some(Operand::MetaStore) => Record::MetaStoreMarker,
        _ => Record::WalStoreMarker,
    };
    if s.job.phase == P_MARK_OPEN {
        if !path_of(s, record) {
            return io_fail(s, fs, b"naming", -1);
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return None;
        }
        if f < 0 {
            say(s, b"marker: absent (no boot has written one here)\n");
            s.job.phase = s.job.after_mark;
            return Some(Run::More);
        }
        s.job.file = f;
        s.job.got = 0;
        s.job.phase = P_MARK_READ;
    }
    let mut got = s.job.got;
    let io = read_into(fs, s.job.file, &mut s.job.mark_buf, &mut got);
    s.job.got = got;
    if io == Io::Later {
        return None;
    }
    close(s, fs);
    if let Io::Fail(rc) = io {
        return io_fail(s, fs, b"read", rc);
    }
    let refused = match store_marker::classify_marker(&s.job.mark_buf[..got]) {
        Marker::Current => {
            say(s, b"marker: this build's format\n");
            false
        }
        Marker::Empty => {
            say(
                s,
                b"marker: empty (its creation was interrupted; boot writes it)\n",
            );
            false
        }
        Marker::Foreign(id) => {
            say(s, b"marker: another build's store (format id ");
            num(s, u64::from(id));
            say(s, b"); a boot refuses it\n");
            true
        }
        Marker::Damaged => {
            say(s, b"marker: damaged; a boot refuses the store\n");
            true
        }
    };
    if refused {
        return Some(Run::Exit(EXIT_TAINTED));
    }
    s.job.phase = s.job.after_mark;
    Some(Run::More)
}

/// The snapshot the log is read beside: the highest valid generation, as
/// boot chooses. A slot boot would refuse is `snapshot-inspect`'s to
/// report; here it covers nothing.
fn step_cover(s: &mut State, fs: &impl Fs) -> Step {
    while usize::from(s.job.slot) < SNAP_PTR_SLOTS {
        match read_ptr_slot(s, fs, P_COVER_OPEN, P_COVER_READ) {
            PtrRead::Later => return None,
            PtrRead::Failed(step) => return step,
            PtrRead::Read => s.job.slot += 1,
        }
    }
    s.job.slot = 0;
    s.job.covered = best_ptr(&s.job.ptr).unwrap_or(0);
    if single(s) {
        operand_as_path(s);
        s.job.phase = P_SEG_OPEN;
        return Some(Run::More);
    }
    if s.job.covered > 0 {
        say(s, b"snapshot covers through index ");
        num(s, s.job.covered);
        say(s, b"\n");
    }
    s.job.phase = P_FLOOR_OPEN;
    Some(Run::More)
}

fn step_floor(s: &mut State, fs: &impl Fs) -> Step {
    if s.job.phase == P_FLOOR_OPEN {
        if !path_of(s, Record::Floor) {
            return io_fail(s, fs, b"naming", -1);
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return None;
        }
        if f < 0 {
            // No sidecar: a fresh store, or one never compacted.
            s.job.floor = wal_walk::Floor::default();
            return floor_done(s);
        }
        s.job.file = f;
        s.job.got = 0;
        s.job.phase = P_FLOOR_READ;
    }
    let mut got = s.job.got;
    let io = read_into(fs, s.job.file, &mut s.job.floor_buf, &mut got);
    s.job.got = got;
    if io == Io::Later {
        return None;
    }
    close(s, fs);
    let n = if matches!(io, Io::Fail(_)) { 0 } else { got };
    s.job.floor = wal_walk::decode_floor(&s.job.floor_buf[..n.min(8)]);
    floor_done(s)
}

fn floor_done(s: &mut State) -> Step {
    let f = s.job.floor;
    say(s, b"floor=");
    match f.floor {
        Some(v) => num(s, u64::from(v)),
        None => say(s, b"-"),
    }
    say(s, b" replay_start=");
    match f.replay_start {
        Some(v) => num(s, u64::from(v)),
        None => say(s, b"-"),
    }
    s.job.seq = wal_walk::first_segment(f);
    say(s, b" first_probe=");
    num(s, u64::from(s.job.seq));
    say(s, b"\n");
    s.job.slot = 0;
    s.job.phase = if s.command == super::CMD_WAL_LS {
        P_SEAL_OPEN
    } else {
        P_SEG_OPEN
    };
    Some(Run::More)
}

/// The seal allocator's two slots, where the store is sealed. Their MACs
/// need the vault, so the fields are shown as read, not vouched for.
fn step_seal(s: &mut State, fs: &impl Fs) -> Step {
    let slot = s.job.slot;
    if s.job.phase == P_SEAL_OPEN {
        if slot > 1 {
            s.job.phase = P_SEG_OPEN;
            return Some(Run::More);
        }
        if !path_of(s, Record::Seal { slot }) {
            return io_fail(s, fs, b"naming", -1);
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return None;
        }
        if f < 0 {
            s.job.slot += 1;
            return Some(Run::More);
        }
        s.job.file = f;
        s.job.got = 0;
        s.job.phase = P_SEAL_READ;
    }
    let mut got = s.job.got;
    let io = read_into(fs, s.job.file, &mut s.job.seal_buf, &mut got);
    s.job.got = got;
    if io == Io::Later {
        return None;
    }
    close(s, fs);
    if let Io::Fail(rc) = io {
        return io_fail(s, fs, b"read", rc);
    }
    say(s, b"seal slot ");
    num(s, u64::from(slot));
    let state = if got == sealed::STATE_LEN {
        sealed::seal_state_decode(&s.job.seal_buf)
    } else {
        None
    };
    match state {
        None => say(
            s,
            b": unreadable (short, wrong magic or reserved bytes set)",
        ),
        Some(r) => {
            say(s, b": generation=");
            num(s, r.generation);
            say(s, b" epoch=");
            num(s, u64::from(r.epoch));
            say(s, b" oldest_epoch=");
            num(s, u64::from(r.oldest_epoch));
            say(s, b" incarnations_reserved=");
            num(s, r.inc_reserved);
            say(s, b" epochs_from=");
            for (i, m) in r.marks.iter().enumerate().take(r.mark_count as usize) {
                if i > 0 {
                    say(s, b",");
                }
                num(s, u64::from(m.epoch));
                say(s, b"@seg");
                num(s, u64::from(m.first_segment));
            }
            say(s, b" (MAC needs the vault)");
        }
    }
    say(s, b"\n");
    s.job.slot += 1;
    s.job.phase = P_SEAL_OPEN;
    Some(Run::More)
}

fn single(s: &State) -> bool {
    matches!(
        s.job.named.map(|n| n.operand),
        Some(Operand::Segment { .. })
    )
}

fn step_seg_open(s: &mut State, fs: &impl Fs) -> Step {
    if s.job.phase == P_SEG_OPEN {
        if !single(s) && !path_of(s, Record::Segment { seq: s.job.seq }) {
            return io_fail(s, fs, b"naming", -1);
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return None;
        }
        if f < 0 {
            if single(s) {
                return io_fail(s, fs, b"open", f);
            }
            s.job.misses += 1;
            if s.job.misses >= REPLAY_GAP_TOLERANCE {
                return Some(walk_done(s));
            }
            s.job.seq = s.job.seq.wrapping_add(1);
            return Some(Run::More);
        }
        s.job.misses = 0;
        s.job.file = f;
        s.job.phase = P_SEG_STAT;
    }
    let mut st = [0u8; stat::LEN];
    let rc = fs.stat(s.job.file, &mut st);
    if later(rc) {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&st[stat::SIZE..stat::SIZE + 8]);
    let size = if rc < 0 { 0 } else { u64::from_le_bytes(b) };
    s.job.size = size;
    s.job.cursor = 0;
    s.job.fpos = 0;
    s.job.seg_entries = 0;
    s.job.seg_first = 0;
    s.job.seg_last = 0;
    s.job.seg_sealed = 0;
    s.job.segs += 1;
    s.job.last_seq = s.job.seq;
    if size == 0 && !single(s) {
        // An empty segment is the tombstone a rotation may leave: replay
        // ends here.
        close(s, fs);
        seg_line(s, b"empty (replay ends here)");
        return Some(walk_done(s));
    }
    s.job.got = 0;
    s.job.phase = P_HDR;
    Some(Run::More)
}

fn seek_to(s: &mut State, fs: &impl Fs, at: u64) -> Option<bool> {
    if s.job.fpos == at {
        return Some(true);
    }
    let rc = fs.seek(s.job.file, at);
    if later(rc) {
        return None;
    }
    if rc < 0 {
        return Some(false);
    }
    s.job.fpos = at;
    Some(true)
}

/// Judge one frame: replay's functions, replay's order.
fn step_frame(s: &mut State, fs: &impl Fs) -> Step {
    let remaining = s.job.size.saturating_sub(s.job.cursor);
    if s.job.phase == P_HDR {
        if wal_walk::segment_ends(remaining) {
            return seg_stop(s, fs, Stop::Clean);
        }
        match seek_to(s, fs, s.job.cursor) {
            None => return None,
            Some(false) => return io_fail(s, fs, b"seek", -1),
            Some(true) => {}
        }
        let mut got = s.job.got;
        let io = read_into(fs, s.job.file, &mut s.job.hdr, &mut got);
        s.job.got = got;
        match io {
            Io::Later => return None,
            Io::Done => {}
            Io::End => return seg_stop(s, fs, Stop::Clean),
            Io::Fail(rc) => return io_fail(s, fs, b"read", rc),
        }
        s.job.fpos += FRAME_HDR as u64;
        s.job.frame[..FRAME_HDR].copy_from_slice(&s.job.hdr);
        s.job.got = 0;
        s.job.phase = P_BODY;
    }
    let hdr = s.job.hdr;
    let verdict = wal_walk::classify_header(&hdr, remaining);
    // A sealed frame's length is its own field; read as much as either
    // reading needs, within the file.
    let sealed_prefix = hdr[..4] == SEALED_PREFIX;
    let sealed_len = if sealed_prefix {
        FRAME_HDR as u64 + u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]))
    } else {
        0
    };
    let plain_len = match verdict {
        Header::Frame { len, .. } => len as u64,
        _ => 0,
    };
    let mut want = plain_len;
    if sealed_prefix && sealed_len <= remaining && sealed_len as usize <= FRAME_BUF {
        want = want.max(sealed_len - FRAME_HDR as u64);
    }
    let want = want as usize;
    if want > 0 {
        let mut got = s.job.got;
        let io = read_into(
            fs,
            s.job.file,
            &mut s.job.frame[FRAME_HDR..FRAME_HDR + want],
            &mut got,
        );
        s.job.got = got;
        match io {
            Io::Later => return None,
            Io::Done => {}
            Io::End => return seg_stop(s, fs, Stop::TornHeader),
            Io::Fail(rc) => return io_fail(s, fs, b"read", rc),
        }
        s.job.fpos += want as u64;
    }
    s.job.got = 0;
    s.job.phase = P_HDR;
    let plain = match verdict {
        Header::Frame { len, crc } => {
            let payload = &s.job.frame[FRAME_HDR..FRAME_HDR + len as usize];
            Some((
                len,
                wal_walk::classify_entry(payload, crc, s.job.high, s.job.covered),
            ))
        }
        Header::CleanEnd => return seg_stop(s, fs, Stop::Clean),
        Header::Torn => None,
    };
    match plain {
        Some((len, Entry::Entry { term, index })) => {
            entry(s, Some((term, index)), len);
            s.job.high = wal_walk::advance(s.job.high, index);
            s.job.cursor += FRAME_HDR as u64 + u64::from(len);
            Some(Run::More)
        }
        Some((len, Entry::Undecodable)) => {
            entry(s, None, len);
            s.job.cursor += FRAME_HDR as u64 + u64::from(len);
            Some(Run::More)
        }
        Some((_, Entry::Gap { .. })) => seg_stop(s, fs, Stop::Gap),
        other => {
            // Not an unsealed frame that holds. A sealed one?
            if sealed_prefix && sealed_frame(s, sealed_len) {
                s.job.cursor += sealed_len;
                return Some(Run::More);
            }
            let stop = match other {
                Some((_, Entry::CrcFail)) => {
                    if sealed_prefix {
                        Stop::Sealed
                    } else {
                        Stop::CrcFail
                    }
                }
                _ => Stop::TornHeader,
            };
            seg_stop(s, fs, stop)
        }
    }
}

/// Check a sealed frame of `total` bytes at the frame buffer's start: its
/// CRC and header. True (and listed) when it holds.
fn sealed_frame(s: &mut State, total: u64) -> bool {
    let total = total as usize;
    if !(sealed::WAL_OVERHEAD..=FRAME_BUF).contains(&total) {
        return false;
    }
    let Some(h) = sealed::wal_parse_header(&s.job.frame[..total]) else {
        return false;
    };
    let ct = h.ct_len as usize;
    if sealed::wal_frame_len(ct) != total {
        return false;
    }
    let crc_at = total - 4;
    let f = &s.job.frame;
    let stored = u32::from_le_bytes([f[crc_at], f[crc_at + 1], f[crc_at + 2], f[crc_at + 3]]);
    if sealed::wal_crc(&s.job.frame[..total], ct) != stored {
        return false;
    }
    s.job.sealed += 1;
    s.job.seg_sealed += 1;
    if s.command == super::CMD_WAL_DUMP {
        dump_pos(s);
        say(s, b" sealed epoch=");
        num(s, u64::from(h.epoch));
        say(s, b" frame_seq=");
        num(s, h.seq);
        say(s, b" ct_len=");
        num(s, ct as u64);
        say(s, b" (term/index sealed)\n");
    }
    true
}

fn dump_pos(s: &mut State) {
    num(s, u64::from(s.job.seq));
    say(s, b":");
    num(s, s.job.cursor);
}

/// An accepted frame: count it and list it as the verb asks.
fn entry(s: &mut State, e: Option<(u64, u64)>, len: u32) {
    s.job.entries += 1;
    s.job.seg_entries += 1;
    if let Some((term, index)) = e {
        s.job.last_index = index;
        s.job.last_term = term;
        if s.job.seg_first == 0 {
            s.job.seg_first = index;
        }
        s.job.seg_last = index;
        if s.command == super::CMD_WAL_TRUNCATE && index == s.at {
            s.job.keep_found = true;
            s.job.keep_seq = s.job.seq;
            s.job.keep_off = s.job.cursor + FRAME_HDR as u64 + u64::from(len);
        }
        if s.command == super::CMD_WAL_TAIL {
            let cap = (s.count as usize).clamp(1, TAIL_MAX);
            let at = s.job.tail_at % cap;
            s.job.tail[at] = TailEntry {
                seq: s.job.seq,
                off: s.job.cursor as u32,
                term,
                index,
                len,
            };
            s.job.tail_at = (at + 1) % cap;
            s.job.tail_n = (s.job.tail_n + 1).min(cap);
        }
    }
    if s.command == super::CMD_WAL_DUMP {
        dump_pos(s);
        match e {
            Some((term, index)) => {
                say(s, b" term=");
                num(s, term);
                say(s, b" index=");
                num(s, index);
            }
            None => say(s, b" short payload (no term/index; not replayed)"),
        }
        say(s, b" len=");
        num(s, u64::from(len));
        say(s, b"\n");
    }
}

/// The current segment stopped (cleanly or not).
fn seg_stop(s: &mut State, fs: &impl Fs, stop: Stop) -> Step {
    close(s, fs);
    if stop.tainted() {
        s.job.stop = stop;
        s.job.stop_seq = s.job.seq;
        s.job.stop_off = s.job.cursor;
    }
    s.job.phase = P_SEG_END;
    Some(Run::More)
}

fn seg_line(s: &mut State, verdict: &[u8]) {
    if s.command != super::CMD_WAL_LS {
        return;
    }
    say(s, b"seg ");
    num(s, u64::from(s.job.seq));
    say(s, b" ");
    let p = s.job.path;
    let n = s.job.path_len;
    let base = p[..n].iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    s.out_len = append(&mut s.out, s.out_len, &p[base..n]);
    say(s, b" size=");
    num(s, s.job.size);
    say(s, b" entries=");
    num(s, s.job.seg_entries);
    if s.job.seg_entries > 0 {
        say(s, b" first=");
        num(s, s.job.seg_first);
        say(s, b" last=");
        num(s, s.job.seg_last);
    }
    if s.job.seg_sealed > 0 {
        say(s, b" sealed=");
        num(s, s.job.seg_sealed);
    }
    say(s, b" ");
    say(s, verdict);
    say(s, b"\n");
}

fn step_seg_end(s: &mut State) -> Step {
    if s.job.stop.tainted() && s.job.stop_seq == s.job.seq {
        let reason = s.job.stop.reason();
        let mut buf = [0u8; 96];
        let mut n = append(&mut buf, 0, reason);
        n = append(&mut buf, n, b" at offset ");
        n = append_u64(&mut buf, n, s.job.stop_off);
        seg_line(s, &buf[..n]);
    } else {
        seg_line(s, b"clean");
    }
    if single(s) {
        return Some(walk_done(s));
    }
    s.job.seq = s.job.seq.wrapping_add(1);
    if s.job.stop.tainted() {
        // Replay trusts nothing past a tainted stop. Count (and list)
        // the segments still there without walking them.
        s.job.phase = P_AFTER_OPEN;
        s.job.misses = 0;
    } else {
        s.job.phase = P_SEG_OPEN;
    }
    Some(Run::More)
}

fn step_after(s: &mut State, fs: &impl Fs) -> Step {
    if !path_of(s, Record::Segment { seq: s.job.seq }) {
        return io_fail(s, fs, b"naming", -1);
    }
    let f = fs.open(&s.job.path[..s.job.path_len]);
    if later(f) {
        return None;
    }
    if f < 0 {
        s.job.misses += 1;
        if s.job.misses >= REPLAY_GAP_TOLERANCE {
            return Some(walk_done(s));
        }
    } else {
        fs.close(f);
        s.job.misses = 0;
        s.job.after_stop += 1;
        s.job.last_seq = s.job.seq;
        if s.command == super::CMD_WAL_LS {
            say(s, b"seg ");
            num(s, u64::from(s.job.seq));
            say(s, b" after the stop: not walked, not trusted\n");
        }
    }
    s.job.seq = s.job.seq.wrapping_add(1);
    Some(Run::More)
}

/// The walk is over: the verb's summary and exit code.
fn walk_done(s: &mut State) -> Run {
    if s.command == super::CMD_WAL_TAIL {
        let cap = (s.count as usize).clamp(1, TAIL_MAX);
        let n = s.job.tail_n;
        let first = if n < cap { 0 } else { s.job.tail_at };
        for k in 0..n {
            let e = s.job.tail[(first + k) % cap];
            num(s, u64::from(e.seq));
            say(s, b":");
            num(s, u64::from(e.off));
            say(s, b" term=");
            num(s, e.term);
            say(s, b" index=");
            num(s, e.index);
            say(s, b" len=");
            num(s, u64::from(e.len));
            say(s, b"\n");
        }
    }
    let tainted = s.job.stop.tainted();
    if s.command == super::CMD_WAL_TRUNCATE {
        return truncate_plan(s);
    }
    if s.command == super::CMD_FORCE_GROUP {
        return force_walked(s);
    }
    if tainted {
        say(s, b"stopped: ");
        say(s, s.job.stop.reason());
        say(s, b" in segment ");
        num(s, u64::from(s.job.stop_seq));
        say(s, b" at offset ");
        num(s, s.job.stop_off);
        say(s, b" after ");
        num(s, s.job.entries);
        say(s, b" entries; the durable log ends at index ");
        num(s, s.job.high);
        if s.job.after_stop > 0 {
            say(s, b"; ");
            num(s, u64::from(s.job.after_stop));
            say(s, b" later segment(s) are not trusted");
        }
        say(s, b"\n");
    } else {
        say(s, b"ok: ");
        num(s, u64::from(s.job.segs));
        say(s, b" segment(s), ");
        num(s, s.job.entries);
        say(s, b" entries, last index ");
        num(s, s.job.high);
        if s.job.sealed > 0 {
            say(s, b", ");
            num(s, s.job.sealed);
            say(s, b" sealed frame(s) whose term and index need the vault");
        }
        say(s, b"\n");
    }
    let code = if tainted {
        EXIT_TAINTED
    } else if s.job.sealed > 0 && s.command == super::CMD_WAL_VERIFY {
        EXIT_UNVERIFIABLE
    } else {
        EXIT_CLEAN
    };
    Run::Exit(code)
}

// ── wal-truncate ──────────────────────────────────────────────────────

fn truncate_plan(s: &mut State) -> Run {
    if !s.job.keep_found {
        say(s, b"error: no entry with index ");
        num(s, s.at);
        say(s, b" before the walk stopped (durable log ends at index ");
        num(s, s.job.high);
        say(s, b"); nothing changed\n");
        return Run::Exit(EXIT_TAINTED);
    }
    if s.job.sealed > 0 {
        say(s, b"error: the store holds sealed frames; their indices need the vault, so a keep point cannot be judged offline; nothing changed\n");
        return Run::Exit(EXIT_UNVERIFIABLE);
    }
    say(s, b"truncating after index ");
    num(s, s.at);
    say(s, b": terminator in segment ");
    num(s, u64::from(s.job.keep_seq));
    say(s, b" at offset ");
    num(s, s.job.keep_off);
    if s.job.last_seq > s.job.keep_seq {
        say(s, b"; invalidating segments ");
        num(s, u64::from(s.job.keep_seq) + 1);
        say(s, b"..");
        num(s, u64::from(s.job.last_seq));
    }
    say(s, b"\n");
    s.job.phase = P_TRUNC_OPEN;
    s.job.seq = s.job.keep_seq;
    Run::More
}

/// The zero-length terminator: `[len:u32 = 0]`, as durability writes it.
const TERMINATOR: [u8; 4] = [0; 4];

fn step_truncate(s: &mut State, fs: &impl Fs) -> Step {
    match s.job.phase {
        P_TRUNC_OPEN | P_RM_OPEN => {
            let seq = if s.job.phase == P_TRUNC_OPEN {
                s.job.keep_seq
            } else {
                s.job.rm_seq
            };
            if !path_of(s, Record::Segment { seq }) {
                return io_fail(s, fs, b"naming", -1);
            }
            let f = fs.open(&s.job.path[..s.job.path_len]);
            if later(f) {
                return None;
            }
            if f < 0 {
                if s.job.phase == P_RM_OPEN && f == answer::NOT_FOUND {
                    return next_rm(s);
                }
                return io_fail(s, fs, b"open", f);
            }
            // Reopen for writing: `OPEN_CREATE` opens an existing file
            // without truncating it, as durability's reopen does.
            fs.close(f);
            let f = fs.open_create(&s.job.path[..s.job.path_len]);
            if later(f) {
                return None;
            }
            if f < 0 {
                return io_fail(s, fs, b"open for writing", f);
            }
            s.job.file = f;
            s.job.fpos = u64::MAX;
            let at = if s.job.phase == P_TRUNC_OPEN {
                s.job.keep_off
            } else {
                0
            };
            match seek_to(s, fs, at) {
                None => return None,
                Some(false) => return io_fail(s, fs, b"seek", -1),
                Some(true) => {}
            }
            s.job.moved = 0;
            s.job.phase = if s.job.phase == P_TRUNC_OPEN {
                P_TRUNC_WRITE
            } else {
                P_RM_WRITE
            };
            Some(Run::More)
        }
        P_TRUNC_WRITE | P_RM_WRITE => {
            let mut moved = s.job.moved;
            let io = write_from(fs, WriteOp::Sync, s.job.file, &TERMINATOR, &mut moved);
            s.job.moved = moved;
            match io {
                Io::Later => return None,
                Io::Done => {}
                Io::End => return io_fail(s, fs, b"write", -1),
                Io::Fail(rc) => return io_fail(s, fs, b"write", rc),
            }
            s.job.phase = if s.job.phase == P_TRUNC_WRITE {
                P_TRUNC_FSYNC
            } else {
                P_RM_FSYNC
            };
            Some(Run::More)
        }
        P_TRUNC_FSYNC | P_RM_FSYNC => {
            let rc = fs.fsync(s.job.file);
            if later(rc) {
                return None;
            }
            if rc != 0 {
                return io_fail(s, fs, b"fsync", rc);
            }
            close(s, fs);
            if s.job.phase == P_TRUNC_FSYNC {
                say(s, b"terminator written\n");
                s.job.rm_seq = s.job.keep_seq;
                return next_rm(s);
            }
            s.job.phase = P_RM_UNLINK;
            Some(Run::More)
        }
        P_RM_UNLINK => {
            let rc = fs.unlink(&s.job.path[..s.job.path_len]);
            if later(rc) {
                return None;
            }
            if rc != 0 && rc != answer::NOT_FOUND {
                return io_fail(s, fs, b"unlink", rc);
            }
            s.job.phase = P_RM_NAME;
            Some(Run::More)
        }
        _ => {
            let rc = fs.fsync_name(&s.job.path[..s.job.path_len]);
            if later(rc) {
                return None;
            }
            // The segment already carries a terminator at offset 0, so a
            // name the provider could not make durable leaves an empty
            // segment, never a stale one.
            say(s, b"segment ");
            num(s, u64::from(s.job.rm_seq));
            say(s, b" invalidated\n");
            next_rm(s)
        }
    }
}

fn next_rm(s: &mut State) -> Step {
    s.job.rm_seq = s.job.rm_seq.wrapping_add(1);
    if s.job.rm_seq > s.job.last_seq || s.job.rm_seq <= s.job.keep_seq {
        say(s, b"ok: the log now ends at index ");
        num(s, s.at);
        say(s, b"\n");
        return Some(Run::Exit(EXIT_CLEAN));
    }
    s.job.phase = P_RM_OPEN;
    Some(Run::More)
}

// ── meta-dump ─────────────────────────────────────────────────────────

fn step_meta(s: &mut State, fs: &impl Fs) -> Step {
    let slot = s.job.slot;
    if s.job.phase == P_META_OPEN {
        if usize::from(slot) >= META_SLOTS {
            return meta_done(s);
        }
        if !path_of(s, Record::MetaSlot { slot }) {
            return io_fail(s, fs, b"naming", -1);
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return None;
        }
        if f < 0 {
            s.job.meta[usize::from(slot)] = SlotState::Absent;
            meta_slot_line(s, slot);
            s.job.slot += 1;
            return Some(Run::More);
        }
        s.job.file = f;
        s.job.got = 0;
        s.job.phase = P_META_READ;
    }
    let mut got = s.job.got;
    let io = read_into(fs, s.job.file, &mut s.job.slot_buf, &mut got);
    s.job.got = got;
    if io == Io::Later {
        return None;
    }
    close(s, fs);
    if let Io::Fail(rc) = io {
        return io_fail(s, fs, b"read", rc);
    }
    s.job.slot_neutral = got == META_SLOT_SIZE && s.job.slot_buf.iter().all(|&b| b == 0);
    let class = meta_slot::classify_meta_slot(&s.job.slot_buf, got);
    s.job.meta[usize::from(slot)] = class;
    meta_slot_line(s, slot);
    s.job.slot += 1;
    s.job.phase = P_META_OPEN;
    Some(Run::More)
}

fn meta_slot_line(s: &mut State, slot: u8) {
    say(s, b"slot ");
    num(s, u64::from(slot));
    say(s, b": ");
    match s.job.meta[usize::from(slot)] {
        SlotState::Absent => say(s, b"absent"),
        SlotState::Damaged if s.job.slot_neutral => {
            say(s, b"neutral (created, never written; boot passes over it)")
        }
        SlotState::Damaged => say(s, b"damaged (short, wrong magic, or failing its CRC)"),
        SlotState::Unknown => say(s, b"unknown (an intact record another build wrote)"),
        SlotState::Valid(r) => {
            say(s, b"valid generation=");
            num(s, r.generation);
            say(s, b" term=");
            num(s, r.term);
            say(s, b" voted_for=");
            if r.voted_for < 0 {
                say(s, b"none");
            } else {
                num(s, r.voted_for as u64);
            }
            say(s, b" durable_index=");
            num(s, r.durable_index);
            say(s, b" durable_term=");
            num(s, r.durable_term);
            say(s, b" cluster_epoch=");
            num(s, u64::from(r.cluster_epoch));
            membership_fields(s, &r.membership);
        }
    }
    say(s, b"\n");
}

/// A configuration, as `meta-dump` and `snapshot-inspect` print it.
fn membership_fields(s: &mut State, m: &wire::Membership) {
    for (name, set) in [
        (&b" voters=0x"[..], m.current),
        (b" joint=0x", m.joint),
        (b" learners=0x", m.learners),
    ] {
        say(s, name);
        hex32(s, u32::from(set));
    }
    if m.frozen {
        say(s, b" frozen");
    }
    say(s, b" epoch=");
    num(s, u64::from(m.epoch));
    say(s, b" config_index=");
    num(s, m.config_index);
    say(s, b" config_term=");
    num(s, m.config_term);
    if m.forced() {
        say(s, b" (forced: not in the log yet)");
    }
}

fn meta_done(s: &mut State) -> Step {
    let decision = meta_slot::decide_meta(&s.job.meta);
    if s.command == super::CMD_FORCE_GROUP {
        if let MetaDecision::Adopt(slot, r) = decision {
            return Some(force_plan(s, slot, &r));
        }
        say(s, b"error: no metadata a boot would adopt, so nothing says this replica was ever in the group; nothing changed\n");
        return Some(Run::Exit(EXIT_TAINTED));
    }
    match decision {
        MetaDecision::Adopt(slot, r) => {
            say(s, b"boot: adopts slot ");
            num(s, u64::from(slot));
            say(s, b" (generation ");
            num(s, r.generation);
            say(s, b")\n");
            Some(Run::Exit(EXIT_CLEAN))
        }
        MetaDecision::Fresh => {
            say(s, b"boot: fresh (nothing to adopt, nothing refused)\n");
            Some(Run::Exit(EXIT_CLEAN))
        }
        MetaDecision::Refuse(why) => {
            say(s, b"boot: refuses (");
            say(
                s,
                match why {
                    meta_slot::META_REFUSED_UNKNOWN_SLOT0 => {
                        &b"slot 0 is another build's record"[..]
                    }
                    meta_slot::META_REFUSED_UNKNOWN_SLOT1 => b"slot 1 is another build's record",
                    meta_slot::META_REFUSED_DAMAGED => {
                        b"both slots damaged: media damage, not a crash"
                    }
                    _ => b"refused",
                },
            );
            say(s, b"; recovery is replace-node)\n");
            Some(Run::Exit(EXIT_TAINTED))
        }
    }
}

// ── force-group ───────────────────────────────────────────────────────

fn swap_operands(s: &mut State) {
    core::mem::swap(&mut s.operand, &mut s.wal);
    core::mem::swap(&mut s.operand_len, &mut s.wal_len);
}

/// The log is walked. Judge it, and go on to the metadata.
fn force_walked(s: &mut State) -> Run {
    if s.job.stop.tainted() {
        say(s, b"error: the log is damaged (");
        say(s, s.job.stop.reason());
        say(s, b" after index ");
        num(s, s.job.high);
        say(s, b"). To go on without what follows, cut it there with `clustor wal-truncate` first; nothing changed\n");
        return Run::Exit(EXIT_TAINTED);
    }
    if s.job.entries == 0 && s.job.sealed == 0 && s.job.covered == 0 {
        say(s, b"error: the store holds no entries and no snapshot: start a new group instead; nothing changed\n");
        return Run::Exit(EXIT_TAINTED);
    }
    s.job.walked = true;
    swap_operands(s);
    s.job.phase = P_START;
    start(s)
}

/// Both slots are read and `slot` holds the record a boot would adopt:
/// write the forced one over the other.
fn force_plan(s: &mut State, slot: u8, rec: &meta_slot::MetaRecord) -> Run {
    if rec.membership.forced() {
        say(s, b"ok: forced already, cluster epoch ");
        num(s, u64::from(rec.cluster_epoch));
        say(s, b"; start the node\n");
        return Run::Exit(EXIT_CLEAN);
    }
    let me = s.replica;
    if (rec.membership.current | rec.membership.joint) & (1 << me) == 0 {
        say(s, b"error: replica ");
        num(s, u64::from(me));
        say(s, b" is not a voter of this group; force one that is, whose entries a majority may have relied on; nothing changed\n");
        return Run::Exit(EXIT_USAGE);
    }
    // Where the log's last entry cannot be read offline, replay dates the
    // configuration.
    let last = if s.job.sealed > 0 {
        None
    } else if s.job.entries > 0 && s.job.last_index >= s.job.covered {
        Some((s.job.last_index, s.job.last_term))
    } else {
        Some((s.job.covered, rec.durable_term))
    };
    if last.is_some_and(|(index, _)| index < rec.durable_index) {
        say(s, b"warning: this replica had synced through index ");
        num(s, rec.durable_index);
        say(s, b" and its log is shorter now: those entries are lost\n");
    }
    let forced = meta_slot::forced_record(rec, me, last);
    meta_slot::encode_meta_slot(&mut s.job.force_buf, &forced);
    say(s, b"forcing: replica ");
    num(s, u64::from(me));
    say(s, b" alone, cluster epoch ");
    num(s, u64::from(forced.cluster_epoch));
    say(s, b", term ");
    num(s, forced.term);
    match last {
        Some((index, _)) => {
            say(s, b", its log through index ");
            num(s, index);
        }
        None => say(s, b", its whole log"),
    }
    say(s, b"\n");
    s.job.slot = 1 - slot;
    s.job.phase = P_FORCE_OPEN;
    Run::More
}

fn step_force(s: &mut State, fs: &impl Fs) -> Step {
    match s.job.phase {
        P_FORCE_OPEN => {
            if !path_of(s, Record::MetaSlot { slot: s.job.slot }) {
                return io_fail(s, fs, b"naming", -1);
            }
            let f = fs.open_create(&s.job.path[..s.job.path_len]);
            if later(f) {
                return None;
            }
            if f < 0 {
                return io_fail(s, fs, b"open for writing", f);
            }
            s.job.file = f;
            s.job.moved = 0;
            s.job.phase = P_FORCE_WRITE;
        }
        P_FORCE_WRITE => {
            let mut moved = s.job.moved;
            let io = write_from(fs, WriteOp::Sync, s.job.file, &s.job.force_buf, &mut moved);
            s.job.moved = moved;
            match io {
                Io::Later => return None,
                Io::Done => {}
                Io::End => return io_fail(s, fs, b"write", -1),
                Io::Fail(rc) => return io_fail(s, fs, b"write", rc),
            }
            s.job.phase = P_FORCE_FSYNC;
        }
        P_FORCE_FSYNC => {
            let rc = fs.fsync(s.job.file);
            if later(rc) {
                return None;
            }
            if rc != 0 {
                return io_fail(s, fs, b"fsync", rc);
            }
            close(s, fs);
            s.job.phase = P_FORCE_NAME;
        }
        _ => {
            let rc = fs.fsync_name(&s.job.path[..s.job.path_len]);
            if later(rc) {
                return None;
            }
            if rc < 0 && rc != answer::UNKNOWN_OP {
                return io_fail(s, fs, b"fsync of the name", rc);
            }
            say(s, b"ok: start this node and it leads alone. Wipe each other replica's store before it runs again, then `clustor admit` it\n");
            return Some(Run::Exit(EXIT_CLEAN));
        }
    }
    Some(Run::More)
}

// ── snapshot-inspect | snapshot-verify ───────────────────────────────

/// What reading one pointer slot came to.
enum PtrRead {
    Later,
    Failed(Step),
    Read,
}

/// Read and classify pointer slot `job.slot` into `job.ptr`, between the
/// caller's `open` and `read` phases; `open` again once it is read.
fn read_ptr_slot(s: &mut State, fs: &impl Fs, open: u8, read: u8) -> PtrRead {
    let slot = s.job.slot;
    if s.job.phase == open {
        if !path_of(s, Record::SnapPtrSlot { slot }) {
            return PtrRead::Failed(io_fail(s, fs, b"naming", -1));
        }
        let f = fs.open(&s.job.path[..s.job.path_len]);
        if later(f) {
            return PtrRead::Later;
        }
        if f < 0 {
            s.job.ptr[usize::from(slot)] = PtrSlot::Absent;
            return PtrRead::Read;
        }
        s.job.file = f;
        s.job.got = 0;
        s.job.phase = read;
    }
    let mut got = s.job.got;
    let io = read_into(
        fs,
        s.job.file,
        &mut s.job.slot_buf[..SNAP_PTR_SIZE],
        &mut got,
    );
    s.job.got = got;
    if io == Io::Later {
        return PtrRead::Later;
    }
    close(s, fs);
    if let Io::Fail(rc) = io {
        return PtrRead::Failed(io_fail(s, fs, b"read", rc));
    }
    s.job.slot_neutral =
        got == SNAP_PTR_SIZE && s.job.slot_buf[..SNAP_PTR_SIZE].iter().all(|&b| b == 0);
    s.job.ptr[usize::from(slot)] =
        snap_format::classify_snap_ptr(&s.job.slot_buf[..SNAP_PTR_SIZE], got);
    s.job.phase = open;
    PtrRead::Read
}

/// The index the highest valid generation names.
fn best_ptr(slots: &[PtrSlot; SNAP_PTR_SLOTS]) -> Option<u64> {
    let mut best: Option<(u64, u64)> = None;
    for p in slots {
        if let PtrSlot::Valid(g, i) = *p {
            if best.is_none_or(|(bg, _)| g > bg) {
                best = Some((g, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

fn step_ptr(s: &mut State, fs: &impl Fs) -> Step {
    let slot = s.job.slot;
    if usize::from(slot) >= SNAP_PTR_SLOTS {
        return ptr_done(s, fs);
    }
    match read_ptr_slot(s, fs, P_PTR_OPEN, P_PTR_READ) {
        PtrRead::Later => return None,
        PtrRead::Failed(step) => return step,
        PtrRead::Read => {}
    }
    ptr_line(s, slot);
    s.job.slot += 1;
    Some(Run::More)
}

fn ptr_line(s: &mut State, slot: u8) {
    say(s, b"pointer slot ");
    num(s, u64::from(slot));
    say(s, b": ");
    match s.job.ptr[usize::from(slot)] {
        PtrSlot::Absent => say(s, b"absent"),
        PtrSlot::Damaged if s.job.slot_neutral => {
            say(s, b"neutral (created, never written; boot passes over it)")
        }
        PtrSlot::Damaged => say(s, b"damaged (short, wrong magic, or failing its CRC)"),
        PtrSlot::Unknown => say(s, b"unknown (an intact record another build wrote)"),
        PtrSlot::Valid(g, i) => {
            say(s, b"valid generation=");
            num(s, g);
            say(s, b" index=");
            num(s, i);
        }
    }
    say(s, b"\n");
}

/// Boot's pointer decision (`snapshot.rs` BOOT_PTR): an `Unknown` slot
/// refuses, the highest valid generation wins, two damaged refuse.
fn ptr_done(s: &mut State, fs: &impl Fs) -> Step {
    let slots = s.job.ptr;
    if slots.iter().any(|p| matches!(p, PtrSlot::Unknown)) {
        say(
            s,
            b"boot: refuses (a pointer slot is another build's record)\n",
        );
        return Some(Run::Exit(EXIT_TAINTED));
    }
    let Some(index) = best_ptr(&slots) else {
        if slots.iter().all(|p| matches!(p, PtrSlot::Damaged)) {
            say(s, b"boot: refuses (both pointer slots damaged)\n");
            return Some(Run::Exit(EXIT_TAINTED));
        }
        say(s, b"boot: no local snapshot (replay starts from the log)\n");
        let _ = fs;
        return Some(Run::Exit(EXIT_CLEAN));
    };
    say(s, b"boot: follows the pointer to index ");
    num(s, index);
    say(s, b"\n");
    s.job.snap_index = index;
    if !path_of(s, Record::Snapshot { index }) {
        return io_fail(s, fs, b"naming", -1);
    }
    s.job.phase = P_SNAP_OPEN;
    Some(Run::More)
}

fn step_snap(s: &mut State, fs: &impl Fs) -> Step {
    match s.job.phase {
        P_SNAP_OPEN => {
            let f = fs.open(&s.job.path[..s.job.path_len]);
            if later(f) {
                return None;
            }
            if f < 0 {
                return io_fail(s, fs, b"open", f);
            }
            s.job.file = f;
            let mut st = [0u8; stat::LEN];
            let rc = fs.stat(f, &mut st);
            let mut b = [0u8; 8];
            b.copy_from_slice(&st[stat::SIZE..stat::SIZE + 8]);
            s.job.size = if rc < 0 { 0 } else { u64::from_le_bytes(b) };
            s.job.got = 0;
            s.job.phase = P_SNAP_HDR;
            say(s, b"file ");
            path_text(s, PATH_MAX);
            say(s, b" size=");
            num(s, s.job.size);
            say(s, b"\n");
            Some(Run::More)
        }
        P_SNAP_HDR => {
            let mut got = s.job.got;
            let io = read_into(fs, s.job.file, &mut s.job.snap_hdr, &mut got);
            s.job.got = got;
            match io {
                Io::Later => return None,
                Io::Done => {}
                Io::End => return snap_bad(s, fs, b"shorter than its header"),
                Io::Fail(rc) => return io_fail(s, fs, b"read", rc),
            }
            let Some(h) = snap_format::decode_file_header(&s.job.snap_hdr) else {
                return snap_bad(s, fs, b"not a snapshot header of this build's format");
            };
            say(s, b"header partition=");
            num(s, u64::from(h.partition_id));
            say(s, b" term=");
            num(s, h.term);
            say(s, b" last_index=");
            num(s, h.last_index);
            say(s, b" last_term=");
            num(s, h.last_term);
            say(s, b" dek_epoch=");
            num(s, u64::from(h.dek_epoch));
            say(s, b" body_len=");
            num(s, u64::from(h.body_len));
            membership_fields(s, &h.membership);
            say(s, b"\n");
            if s.job.named.is_some_and(|n| n.operand == Operand::WalStore)
                && h.last_index != s.job.snap_index
            {
                return snap_bad(
                    s,
                    fs,
                    b"the header's index is not the one the pointer names",
                );
            }
            let need = SNAP_HDR_LEN as u64 + u64::from(h.body_len) + SNAP_TRAILER_LEN as u64;
            if s.job.size < need {
                return snap_bad(
                    s,
                    fs,
                    b"shorter than its header says (an interrupted write)",
                );
            }
            if s.command == super::CMD_SNAPSHOT_INSPECT {
                close(s, fs);
                return Some(Run::Exit(EXIT_CLEAN));
            }
            s.job.snap_crc.reset();
            let hdr = s.job.snap_hdr;
            s.job.snap_crc.update(&hdr);
            s.job.snap_read = 0;
            s.job.snap_chunks = 0;
            s.job.snap_chunk_pos = 0;
            s.job.snap_final = false;
            s.job.snap_chunk_bad = false;
            s.job.got = 0;
            s.job.phase = P_SNAP_BODY;
            Some(Run::More)
        }
        P_SNAP_BODY => {
            let body_len = u64::from(
                snap_format::decode_file_header(&s.job.snap_hdr).map_or(0, |h| h.body_len),
            );
            if s.job.snap_read >= body_len {
                s.job.got = 0;
                s.job.phase = P_SNAP_TRAILER;
                return Some(Run::More);
            }
            let want = ((body_len - s.job.snap_read) as usize).min(1024);
            let mut got = s.job.got;
            let io = read_into(fs, s.job.file, &mut s.job.frame[..want], &mut got);
            s.job.got = got;
            match io {
                Io::Later => return None,
                Io::Done => {}
                Io::End => return snap_bad(s, fs, b"body shorter than its header says"),
                Io::Fail(rc) => return io_fail(s, fs, b"read", rc),
            }
            let chunk = s.job.frame;
            s.job.snap_crc.update(&chunk[..want]);
            snap_chunks(s, want);
            s.job.snap_read += want as u64;
            s.job.got = 0;
            Some(Run::More)
        }
        _ => {
            let mut got = s.job.got;
            let io = read_into(fs, s.job.file, &mut s.job.snap_trailer, &mut got);
            s.job.got = got;
            match io {
                Io::Later => return None,
                Io::Done => {}
                Io::End => return snap_bad(s, fs, b"no trailer (an interrupted write)"),
                Io::Fail(rc) => return io_fail(s, fs, b"read", rc),
            }
            close(s, fs);
            let t = s.job.snap_trailer;
            if !snap_format::trailer_closes(&t, s.job.snap_crc.finalize()) {
                return snap_bad(s, fs, b"trailer does not close the file (CRC or end magic)");
            }
            say(s, b"body: crc ok");
            if s.job.snap_chunks > 0 {
                say(s, b", ");
                num(s, u64::from(s.job.snap_chunks));
                say(s, b" sealed chunk(s)");
                if s.job.snap_chunk_bad || !s.job.snap_final {
                    say(
                        s,
                        b", chunk headers do not chain (a final chunk last, each header whole)\n",
                    );
                    return Some(Run::Exit(EXIT_TAINTED));
                }
                say(s, b", headers chain; contents need the vault\n");
                return Some(Run::Exit(EXIT_UNVERIFIABLE));
            }
            say(s, b"\n");
            Some(Run::Exit(EXIT_CLEAN))
        }
    }
}

/// Follow the sealed chunk headers through the body bytes just read
/// (`frame[..n]`, at body offset `snap_read`). A body that does not begin
/// with a chunk magic is unsealed and has none.
fn snap_chunks(s: &mut State, n: usize) {
    let base = s.job.snap_read;
    if base == 0 && (n < 4 || s.job.frame[..4] != sealed::SNAP_MAGIC) {
        s.job.snap_chunk_pos = u64::MAX;
        return;
    }
    // A header is judged when it starts within this read and is whole in
    // it; chunks are far larger than headers, and the reads are 1 KiB.
    while s.job.snap_chunk_pos != u64::MAX
        && s.job.snap_chunk_pos >= base
        && s.job.snap_chunk_pos < base + n as u64
    {
        let at = (s.job.snap_chunk_pos - base) as usize;
        if at + sealed::SNAP_HDR_LEN > n {
            // A header across reads: the chain cannot be followed here.
            s.job.snap_chunk_bad = true;
            s.job.snap_chunk_pos = u64::MAX;
            return;
        }
        let Some(h) =
            sealed::snap_parse_header(&s.job.frame[at..at + sealed::SNAP_HDR_LEN], 1 << 20)
        else {
            s.job.snap_chunk_bad = true;
            s.job.snap_chunk_pos = u64::MAX;
            return;
        };
        if s.job.snap_chunks == 0 {
            s.job.snap_first_chunk = h.chunk_index;
        }
        if s.job.snap_final
            || h.chunk_index
                != s.job
                    .snap_first_chunk
                    .wrapping_add(u64::from(s.job.snap_chunks))
        {
            s.job.snap_chunk_bad = true;
        }
        s.job.snap_chunks += 1;
        s.job.snap_final = h.flags & sealed::SNAP_FLAG_FINAL != 0;
        s.job.snap_chunk_pos += (sealed::SNAP_OVERHEAD + h.ct_len as usize) as u64;
    }
}

fn snap_bad(s: &mut State, fs: &impl Fs, why: &[u8]) -> Step {
    close(s, fs);
    say(s, b"damaged: ");
    say(s, why);
    say(s, b"; boot falls back to the log\n");
    Some(Run::Exit(EXIT_TAINTED))
}

/// The fs seam over the kernel table.
pub fn sys_fs(sys: &fluxor_abi::SyscallTable) -> Watched<SysFs<'_>> {
    Watched::new(SysFs(sys))
}

/// [`Fs`] that remembers whether the last call it carried answered pending
/// (`RETRY` or `IN_PROGRESS`). Such an answer makes the caller the
/// provider's waiter, stepped when the provider moves; a job that stops on
/// anything else is stepped again by its own wake.
pub struct Watched<F> {
    fs: F,
    pending: core::cell::Cell<bool>,
}

impl<F: Fs> Watched<F> {
    pub const fn new(fs: F) -> Self {
        Self {
            fs,
            pending: core::cell::Cell::new(false),
        }
    }

    /// Whether the last call answered pending.
    pub fn pending(&self) -> bool {
        self.pending.get()
    }

    fn note(&self, rc: i32) -> i32 {
        self.pending.set(later(rc));
        rc
    }
}

impl<F: Fs> Fs for Watched<F> {
    fn open(&self, path: &[u8]) -> i32 {
        self.note(self.fs.open(path))
    }
    fn open_create(&self, path: &[u8]) -> i32 {
        self.note(self.fs.open_create(path))
    }
    fn close(&self, file: i32) -> i32 {
        self.note(self.fs.close(file))
    }
    fn seek(&self, file: i32, offset: u64) -> i32 {
        self.note(self.fs.seek(file, offset))
    }
    fn stat(
        &self,
        file: i32,
        out: &mut [u8; crate::abi::contracts::storage::fs::stat::LEN],
    ) -> i32 {
        self.note(self.fs.stat(file, out))
    }
    fn read(&self, file: i32, buf: &mut [u8]) -> i32 {
        self.note(self.fs.read(file, buf))
    }
    fn write(&self, op: WriteOp, file: i32, data: &[u8]) -> i32 {
        self.note(self.fs.write(op, file, data))
    }
    fn fsync(&self, file: i32) -> i32 {
        self.note(self.fs.fsync(file))
    }
    fn fsync_submit(&self, file: i32, ticket: &mut [u8; 8]) -> i32 {
        self.note(self.fs.fsync_submit(file, ticket))
    }
    fn fsync_poll(&self, file: i32, ticket: u64) -> i32 {
        self.note(self.fs.fsync_poll(file, ticket))
    }
    fn fsync_name(&self, path: &[u8]) -> i32 {
        self.note(self.fs.fsync_name(path))
    }
    fn mkdir(&self, path: &[u8]) -> i32 {
        self.note(self.fs.mkdir(path))
    }
    fn unlink(&self, path: &[u8]) -> i32 {
        self.note(self.fs.unlink(path))
    }
    fn preallocate(&self, file: i32, capacity: u32) -> i32 {
        self.note(self.fs.preallocate(file, capacity))
    }
    fn caps(&self, out: &mut [u8; 4]) -> i32 {
        self.note(self.fs.caps(out))
    }
}
