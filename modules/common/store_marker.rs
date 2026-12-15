//! The store marker (WP-F3a): a fixed-name record that says which format a
//! store directory was written in, so a build refuses a store it would
//! misread instead of taking it for an empty one.
//!
//! A store's records are found by name. A layout that names them otherwise
//! would leave this build finding nothing and starting fresh on a full
//! disk: a raft node that forgets its vote, a WAL that appends over a log.
//! The marker's name never changes (`abi-versioning.md` §8). Each store
//! directory has one:
//! `durability` writes `wal.store` under `wal_dir`, `consensus` writes
//! `meta.store` under `meta_dir` (`WAL.STO` / `META.STO` at the root,
//! `store_names.rs`). [`Gate`] runs before either touches anything else:
//!
//! - **Current.** A marker that verifies and carries [`MARKER_FORMAT_ID`]:
//!   the store is this build's. [`Verdict::Ready`].
//! - **Foreign.** A marker whose CRC verifies but whose magic, id or
//!   reserved bytes do not: another build wrote this store.
//!   [`Refusal::Foreign`], and the module refuses to start on it.
//! - **Damaged.** A marker of 1 to 15 bytes, or one whose CRC fails:
//!   [`Refusal::Damaged`]. The marker is written once, at creation, so this
//!   is creation interrupted after its first bytes, or media damage. The
//!   store's other records are this build's format (nothing else writes
//!   the marker), so removing the marker by hand lets it be written again.
//! - **Absent.** `OPEN` answered `NOT_FOUND`, and only that answer:
//!   the store is new. The marker is created: `OPEN_CREATE`, the 16
//!   bytes, `FSYNC`, `CLOSE`, then `FSYNC_NAME` so the name outlives a
//!   crash. An empty marker (created, never written) is creation
//!   interrupted before any byte, claims no format, and is judged as
//!   absent.
//! - **Anything else** (`IO_FAILED`, a provider that is not there yet, a
//!   `DENIED`) proves nothing and holds: [`Verdict::Pending`], asked again
//!   next step, the answer kept in [`Gate::held`] for the log.
//!
//! Record (16 bytes, little-endian):
//! `[magic "CLSM":4][format_id:u16][reserved:6 = 0][crc32c:u32]`, the CRC
//! over the first 12 bytes.

use super::collections::Crc32c;
use super::fs_seam::{Fs, WriteOp};
use super::fs_step::{later, read_into, write_from, Io};
use super::store_dir::STORE_DIR_MAX;
use super::store_names::NAME_MAX;
use fluxor_abi::answer;

pub const MARKER_MAGIC: [u8; 4] = *b"CLSM";
pub const MARKER_FORMAT_ID: u16 = 1;
pub const MARKER_LEN: usize = 16;
const CRC_OFF: usize = 12;

/// The longest marker path: a store directory, its `/`, and a name.
pub const MARKER_PATH_MAX: usize = STORE_DIR_MAX + 1 + NAME_MAX;

/// This build's marker record.
pub fn encode_marker() -> [u8; MARKER_LEN] {
    let mut b = [0u8; MARKER_LEN];
    b[0..4].copy_from_slice(&MARKER_MAGIC);
    b[4..6].copy_from_slice(&MARKER_FORMAT_ID.to_le_bytes());
    let mut c = Crc32c::new();
    c.update(&b[..CRC_OFF]);
    b[CRC_OFF..].copy_from_slice(&c.finalize().to_le_bytes());
    b
}

/// What a marker's bytes say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Marker {
    /// This build's format.
    Current,
    /// Intact, of another format; the id it carries when the magic is ours.
    Foreign(u16),
    /// Torn or damaged.
    Damaged,
    /// No bytes: creation stopped before writing.
    Empty,
}

/// Classify a marker read whole (`bytes` is what the file holds).
pub fn classify_marker(bytes: &[u8]) -> Marker {
    if bytes.is_empty() {
        return Marker::Empty;
    }
    if bytes.len() != MARKER_LEN {
        return Marker::Damaged;
    }
    let mut c = Crc32c::new();
    c.update(&bytes[..CRC_OFF]);
    let want = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if c.finalize() != want {
        return Marker::Damaged;
    }
    let id = u16::from_le_bytes([bytes[4], bytes[5]]);
    let reserved_zero = bytes[6..CRC_OFF].iter().all(|&b| b == 0);
    if bytes[0..4] != MARKER_MAGIC {
        return Marker::Foreign(0);
    }
    if id != MARKER_FORMAT_ID || !reserved_zero {
        return Marker::Foreign(id);
    }
    Marker::Current
}

/// Why a store was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Another build's store (the format id its marker carries, 0 when
    /// the magic is not even ours).
    Foreign(u16),
    /// A torn or damaged marker.
    Damaged,
}

/// Where the gate stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Not decided; ask again next step.
    Pending,
    /// The store is this build's (found, or created).
    Ready,
    /// The store is refused, for good: the module starts nothing on it.
    Refused(Refusal),
}

const G_MKDIR: u8 = 0;
const G_OPEN: u8 = 1;
const G_READ: u8 = 2;
const G_CREATE: u8 = 3;
const G_WRITE: u8 = 4;
const G_FSYNC: u8 = 5;
const G_NAME: u8 = 6;
const G_DONE: u8 = 7;

/// The marker check for one store directory, one fs request per step.
#[derive(Clone, Copy)]
pub struct Gate {
    phase: u8,
    file: i32,
    done: usize,
    /// One byte past a record: a longer file is not a marker.
    buf: [u8; MARKER_LEN + 1],
    path: [u8; MARKER_PATH_MAX],
    path_len: u8,
    /// Bytes of `path` that name the directory (0 at the FS root: no
    /// directory to create).
    dir_len: u8,
    verdict: Verdict,
    /// The last answer that held the gate (0 when none has).
    pub held: i32,
    /// This boot wrote the marker.
    pub created: bool,
}

impl Gate {
    /// A gate for the marker at `path` (`store_names::encode` of the
    /// store's marker record). `dir_len` is how much of it names the
    /// directory, created first if absent; 0 at the FS root. A path that
    /// does not fit refuses nothing and holds forever, which the caller's
    /// own path validation has already ruled out.
    pub fn new(path: &[u8], dir_len: usize) -> Self {
        let mut g = Self {
            phase: if dir_len > 0 { G_MKDIR } else { G_OPEN },
            file: -1,
            done: 0,
            buf: [0; MARKER_LEN + 1],
            path: [0; MARKER_PATH_MAX],
            path_len: 0,
            dir_len: 0,
            verdict: Verdict::Pending,
            held: 0,
            created: false,
        };
        if path.is_empty() || path.len() > MARKER_PATH_MAX || dir_len >= path.len() {
            g.held = answer::INVALID;
            g.phase = G_DONE;
            return g;
        }
        g.path[..path.len()].copy_from_slice(path);
        g.path_len = path.len() as u8;
        g.dir_len = dir_len as u8;
        g
    }

    /// The marker's path.
    pub fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    /// Where the gate stands, without stepping it.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    fn hold(&mut self, rc: i32, phase: u8) -> Verdict {
        self.held = rc;
        self.phase = phase;
        Verdict::Pending
    }

    fn close<F: Fs>(&mut self, fs: &F) {
        if self.file >= 0 {
            fs.close(self.file);
            self.file = -1;
        }
    }

    fn decide(&mut self, v: Verdict) -> Verdict {
        self.verdict = v;
        self.phase = G_DONE;
        v
    }

    /// Advance by at most one fs request (a read or write may take several
    /// asks while bytes keep moving).
    pub fn step<F: Fs>(&mut self, fs: &F) -> Verdict {
        let plen = self.path_len as usize;
        match self.phase {
            G_MKDIR => {
                let rc = fs.mkdir(&self.path[..self.dir_len as usize]);
                if later(rc) {
                    return Verdict::Pending;
                }
                // An existing directory is success; any other failure
                // shows up as the open's answer, which decides.
                self.phase = G_OPEN;
                Verdict::Pending
            }
            G_OPEN => {
                let f = fs.open(&self.path[..plen]);
                if later(f) {
                    return Verdict::Pending;
                }
                if f == answer::NOT_FOUND {
                    self.phase = G_CREATE;
                    return Verdict::Pending;
                }
                if f < 0 {
                    return self.hold(f, G_OPEN);
                }
                self.file = f;
                self.done = 0;
                self.buf = [0; MARKER_LEN + 1];
                self.phase = G_READ;
                Verdict::Pending
            }
            G_READ => match read_into(fs, self.file, &mut self.buf, &mut self.done) {
                Io::Later => Verdict::Pending,
                Io::Fail(rc) => {
                    self.close(fs);
                    self.hold(rc, G_OPEN)
                }
                Io::Done => {
                    self.close(fs);
                    self.decide(Verdict::Refused(Refusal::Damaged))
                }
                Io::End => {
                    self.close(fs);
                    match classify_marker(&self.buf[..self.done]) {
                        Marker::Current => self.decide(Verdict::Ready),
                        Marker::Foreign(id) => self.decide(Verdict::Refused(Refusal::Foreign(id))),
                        Marker::Damaged => self.decide(Verdict::Refused(Refusal::Damaged)),
                        Marker::Empty => {
                            self.phase = G_CREATE;
                            Verdict::Pending
                        }
                    }
                }
            },
            G_CREATE => {
                let f = fs.open_create(&self.path[..plen]);
                if later(f) {
                    return Verdict::Pending;
                }
                if f < 0 {
                    return self.hold(f, G_CREATE);
                }
                self.file = f;
                self.done = 0;
                self.buf[..MARKER_LEN].copy_from_slice(&encode_marker());
                self.phase = G_WRITE;
                Verdict::Pending
            }
            G_WRITE => {
                let rec = &self.buf[..MARKER_LEN];
                match write_from(fs, WriteOp::Sync, self.file, rec, &mut self.done) {
                    Io::Later => Verdict::Pending,
                    Io::Done => {
                        self.phase = G_FSYNC;
                        Verdict::Pending
                    }
                    // A failed write rewrites the whole record from a
                    // fresh handle: the same 16 bytes at offset 0.
                    Io::Fail(rc) => {
                        self.close(fs);
                        self.hold(rc, G_CREATE)
                    }
                    Io::End => {
                        self.close(fs);
                        self.hold(answer::IO_FAILED, G_CREATE)
                    }
                }
            }
            G_FSYNC => {
                let rc = fs.fsync(self.file);
                if later(rc) {
                    return Verdict::Pending;
                }
                self.close(fs);
                if rc < 0 {
                    return self.hold(rc, G_CREATE);
                }
                self.phase = G_NAME;
                Verdict::Pending
            }
            G_NAME => {
                let rc = fs.fsync_name(&self.path[..plen]);
                if later(rc) {
                    return Verdict::Pending;
                }
                // A provider without a name fence has nothing more to
                // make durable, as for every other store record.
                if rc < 0 && rc != answer::UNKNOWN_OP {
                    return self.hold(rc, G_NAME);
                }
                self.created = true;
                self.decide(Verdict::Ready)
            }
            _ => self.verdict,
        }
    }
}
