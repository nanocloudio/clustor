//! The caller's half of the non-blocking `fs` contract
//! (`fluxor_abi::contracts::storage::fs`).
//!
//! No fs call waits on the device. A call answers a result, `RETRY`
//! ("nothing moved, ask again later, with any arguments") or, for the
//! multi-step operations (FSYNC, FSYNC_NAME, RENAME, MKDIR, RMDIR, UNLINK,
//! LINK, TRUNCATE, PREALLOCATE, OPEN_CREATE), `IN_PROGRESS` ("taken, not
//! decided: re-ask the byte-identical request on a later step"). READ,
//! WRITE and WRITE_ASYNC may move fewer bytes than asked. The device only
//! progresses between steps, so a sequence of calls is a step machine that
//! keeps its in-flight request and resumes it where it stopped — it never
//! loops "until done" inside one step and never restarts from the top.
//!
//! The helpers here are the pieces every such machine shares. They are
//! panic-free (PIC modules carry no panic path) and loop only while the
//! provider is still moving bytes, so a step's work stays bounded by the
//! request it was given.

use fluxor_abi::answer;

use super::fs_seam::{Fs, WriteOp};

/// True when `rc` is not an answer yet: the caller keeps its request and
/// asks again on a later step. Never a failure, an end of data, or an
/// absence.
#[inline]
pub const fn later(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

/// The state of a transfer that moves `len` bytes in as many asks, and
/// steps, as the provider needs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Io {
    /// Every byte moved.
    Done,
    /// The provider moved what it could; the rest moves on a later step.
    Later,
    /// READ answered 0 before `len` bytes: the file ends here.
    End,
    /// A real failure of the call.
    Fail(i32),
}

/// Read into `buf[*done..]` from `file`'s current offset, advancing
/// `*done` by what moved. Asks again only while bytes keep moving, so the
/// loop is bounded by `buf.len()`.
#[inline(never)]
pub fn read_into<F: Fs>(fs: &F, file: i32, buf: &mut [u8], done: &mut usize) -> Io {
    while let Some(rest) = buf.get_mut(*done..).filter(|r| !r.is_empty()) {
        let want = rest.len();
        let rc = fs.read(file, rest);
        if later(rc) {
            return Io::Later;
        }
        if rc < 0 {
            return Io::Fail(rc);
        }
        if rc == 0 {
            return Io::End;
        }
        let n = rc as usize;
        *done += if n > want { want } else { n };
    }
    Io::Done
}

/// Write `buf[*done..]` through `file` with `op`, advancing `*done` by
/// what the provider accepted. A written prefix belongs to the provider
/// from then on; the caller resumes after it. A zero count is
/// backpressure, like `RETRY`.
#[inline(never)]
pub fn write_from<F: Fs>(fs: &F, op: WriteOp, file: i32, buf: &[u8], done: &mut usize) -> Io {
    while let Some(rest) = buf.get(*done..).filter(|r| !r.is_empty()) {
        let want = rest.len();
        let rc = fs.write(op, file, rest);
        if later(rc) || rc == 0 {
            return Io::Later;
        }
        if rc < 0 {
            return Io::Fail(rc);
        }
        let n = rc as usize;
        *done += if n > want { want } else { n };
    }
    Io::Done
}
