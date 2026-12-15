//! The `fs` contract's syscall seam (`module-disciplines.md` §3).
//!
//! [`Fs`] is the one interface the durability logic uses to reach the
//! filesystem. [`SysFs`] implements it over the kernel's `provider_call`,
//! and it is the only place an fs opcode meets a raw pointer. Host tests
//! substitute a scripted fake, so this file needs no host coverage: the
//! e2e gates exercise it against the real runtime.
//!
//! A pass-through. There is no buffering, no retry, no reordering and no
//! interpretation: each method is one `provider_call` and returns its
//! answer unchanged (a byte count, a handle, `RETRY`, `IN_PROGRESS` or a
//! negative answer). Every lifecycle decision stays with the caller.

use crate::abi::contracts::storage::fs::{seek, stat};
use crate::abi::SyscallTable;

const OPEN: u32 = crate::abi::registry::fs::OPEN;
const OPEN_CREATE: u32 = crate::abi::registry::fs::OPEN_CREATE;
const CLOSE: u32 = crate::abi::registry::fs::CLOSE;
const SEEK: u32 = crate::abi::registry::fs::SEEK;
const STAT: u32 = crate::abi::registry::fs::STAT;
const READ: u32 = crate::abi::registry::fs::READ;
const WRITE: u32 = crate::abi::registry::fs::WRITE;
const WRITE_ASYNC: u32 = crate::abi::registry::fs::WRITE_ASYNC;
const FSYNC: u32 = crate::abi::registry::fs::FSYNC;
const FSYNC_SUBMIT: u32 = crate::abi::registry::fs::FSYNC_SUBMIT;
const FSYNC_POLL: u32 = crate::abi::registry::fs::FSYNC_POLL;
const FSYNC_NAME: u32 = crate::abi::registry::fs::FSYNC_NAME;
const MKDIR: u32 = crate::abi::registry::fs::MKDIR;
const UNLINK: u32 = crate::abi::registry::fs::UNLINK;
const PREALLOCATE: u32 = crate::abi::registry::fs::PREALLOCATE;
const CAPS: u32 = crate::abi::registry::fs::CAPS;

/// How a data write is issued: `WRITE` (durable on the next fsync) or
/// `WRITE_ASYNC` (queued; the provider may hold it until a later step).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteOp {
    Sync,
    Async,
}

/// The `fs` contract as the durability logic calls it. Each method is one
/// provider call and answers what the provider answered.
pub trait Fs {
    /// `OPEN`: a handle to an existing file at `path`.
    fn open(&self, path: &[u8]) -> i32;
    /// `OPEN_CREATE`: a handle to `path`, created if absent.
    fn open_create(&self, path: &[u8]) -> i32;
    /// `CLOSE`.
    fn close(&self, file: i32) -> i32;
    /// `SEEK` to the absolute byte `offset`.
    fn seek(&self, file: i32, offset: u64) -> i32;
    /// `STAT` into `out`.
    fn stat(&self, file: i32, out: &mut [u8; stat::LEN]) -> i32;
    /// `READ` up to `buf.len()` bytes at the current offset.
    fn read(&self, file: i32, buf: &mut [u8]) -> i32;
    /// `WRITE` or `WRITE_ASYNC` of up to `data.len()` bytes.
    fn write(&self, op: WriteOp, file: i32, data: &[u8]) -> i32;
    /// `FSYNC` (multi-step: `IN_PROGRESS` until decided).
    fn fsync(&self, file: i32) -> i32;
    /// `FSYNC_SUBMIT`: start an fsync, its ticket written to `ticket`.
    fn fsync_submit(&self, file: i32, ticket: &mut [u8; 8]) -> i32;
    /// `FSYNC_POLL` for `ticket`.
    fn fsync_poll(&self, file: i32, ticket: u64) -> i32;
    /// `FSYNC_NAME`: make `path`'s directory entry durable.
    fn fsync_name(&self, path: &[u8]) -> i32;
    /// `MKDIR`.
    fn mkdir(&self, path: &[u8]) -> i32;
    /// `UNLINK`.
    fn unlink(&self, path: &[u8]) -> i32;
    /// `PREALLOCATE` `file` to `capacity` bytes.
    fn preallocate(&self, file: i32, capacity: u32) -> i32;
    /// `CAPS` into `out`.
    fn caps(&self, out: &mut [u8; 4]) -> i32;
}

/// [`Fs`] over the module's syscall table.
#[derive(Clone, Copy)]
pub struct SysFs<'a>(pub &'a SyscallTable);

impl SysFs<'_> {
    /// One call naming a path (the provider only reads `arg`).
    #[inline]
    fn on_path(&self, op: u32, path: &[u8]) -> i32 {
        unsafe {
            (self.0.provider_call)(
                -1,
                op,
                path.as_ptr() as *mut u8,
                path.len(),
                core::ptr::null_mut(),
                0,
            )
        }
    }

    /// One call on a file with an argument record and no data.
    #[inline]
    fn on_file(&self, file: i32, op: u32, arg: &mut [u8]) -> i32 {
        let (p, n) = if arg.is_empty() {
            (core::ptr::null_mut(), 0)
        } else {
            (arg.as_mut_ptr(), arg.len())
        };
        unsafe { (self.0.provider_call)(file, op, p, n, core::ptr::null_mut(), 0) }
    }
}

impl Fs for SysFs<'_> {
    #[inline]
    fn open(&self, path: &[u8]) -> i32 {
        self.on_path(OPEN, path)
    }
    #[inline]
    fn open_create(&self, path: &[u8]) -> i32 {
        self.on_path(OPEN_CREATE, path)
    }
    #[inline]
    fn close(&self, file: i32) -> i32 {
        self.on_file(file, CLOSE, &mut [])
    }
    #[inline]
    fn seek(&self, file: i32, offset: u64) -> i32 {
        self.on_file(file, SEEK, &mut seek::encode(offset))
    }
    #[inline]
    fn stat(&self, file: i32, out: &mut [u8; stat::LEN]) -> i32 {
        self.on_file(file, STAT, out)
    }
    #[inline]
    fn read(&self, file: i32, buf: &mut [u8]) -> i32 {
        unsafe {
            (self.0.provider_call)(
                file,
                READ,
                core::ptr::null_mut(),
                0,
                buf.as_mut_ptr(),
                buf.len(),
            )
        }
    }
    #[inline]
    fn write(&self, op: WriteOp, file: i32, data: &[u8]) -> i32 {
        let op = match op {
            WriteOp::Sync => WRITE,
            WriteOp::Async => WRITE_ASYNC,
        };
        unsafe {
            (self.0.provider_call)(
                file,
                op,
                core::ptr::null_mut(),
                0,
                data.as_ptr() as *mut u8,
                data.len(),
            )
        }
    }
    #[inline]
    fn fsync(&self, file: i32) -> i32 {
        self.on_file(file, FSYNC, &mut [])
    }
    #[inline]
    fn fsync_submit(&self, file: i32, ticket: &mut [u8; 8]) -> i32 {
        self.on_file(file, FSYNC_SUBMIT, ticket)
    }
    #[inline]
    fn fsync_poll(&self, file: i32, ticket: u64) -> i32 {
        self.on_file(file, FSYNC_POLL, &mut ticket.to_le_bytes())
    }
    #[inline]
    fn fsync_name(&self, path: &[u8]) -> i32 {
        self.on_path(FSYNC_NAME, path)
    }
    #[inline]
    fn mkdir(&self, path: &[u8]) -> i32 {
        self.on_path(MKDIR, path)
    }
    #[inline]
    fn unlink(&self, path: &[u8]) -> i32 {
        self.on_path(UNLINK, path)
    }
    #[inline]
    fn preallocate(&self, file: i32, capacity: u32) -> i32 {
        self.on_file(file, PREALLOCATE, &mut capacity.to_le_bytes())
    }
    #[inline]
    fn caps(&self, out: &mut [u8; 4]) -> i32 {
        unsafe { (self.0.provider_call)(-1, CAPS, out.as_mut_ptr(), 4, core::ptr::null_mut(), 0) }
    }
}
