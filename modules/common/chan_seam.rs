//! The channel syscalls' seam (`module-disciplines.md` §3).
//!
//! [`Chan`] is the interface the framing logic in `wire_channels.rs`
//! uses to reach one channel. [`SysChan`] implements it over the kernel's
//! channel syscalls, and it is the only place a channel handle meets a raw
//! pointer. Host tests substitute a scripted fake, so this file needs no
//! host coverage: every e2e gate exercises it against the real runtime.
//!
//! A pass-through. There is no buffering, no retry, no reordering and no
//! interpretation: each method is one syscall and returns its answer
//! unchanged (a byte count, poll bits, `RETRY` or a negative answer).

use crate::abi::SyscallTable;

/// One channel end as the framing logic calls it.
pub trait Chan {
    /// `channel_poll` for `events`.
    fn poll(&self, events: u32) -> i32;
    /// `channel_peek`: copy up to `buf.len()` bytes from the head without
    /// consuming them (from a mailbox, the head record).
    fn peek(&self, buf: &mut [u8]) -> i32;
    /// `channel_read`: take up to `buf.len()` bytes (a mailbox record
    /// whole, or `INVALID` when it does not fit).
    fn read(&self, buf: &mut [u8]) -> i32;
    /// `channel_discard`: drop `len` bytes from the head (a mailbox
    /// record whole when `len` covers it).
    fn discard(&self, len: usize) -> i32;
    /// `channel_write`: one record, whole or not at all.
    fn write(&self, data: &[u8]) -> i32;
}

/// [`Chan`] over the module's syscall table and one channel handle.
#[derive(Clone, Copy)]
pub struct SysChan<'a> {
    sys: &'a SyscallTable,
    handle: i32,
}

impl<'a> SysChan<'a> {
    #[inline]
    pub fn new(sys: &'a SyscallTable, handle: i32) -> Self {
        Self { sys, handle }
    }
}

impl Chan for SysChan<'_> {
    #[inline]
    fn poll(&self, events: u32) -> i32 {
        unsafe { (self.sys.channel_poll)(self.handle, events) }
    }
    #[inline]
    fn peek(&self, buf: &mut [u8]) -> i32 {
        unsafe { (self.sys.channel_peek)(self.handle, buf.as_mut_ptr(), buf.len()) }
    }
    #[inline]
    fn read(&self, buf: &mut [u8]) -> i32 {
        unsafe { (self.sys.channel_read)(self.handle, buf.as_mut_ptr(), buf.len()) }
    }
    #[inline]
    fn discard(&self, len: usize) -> i32 {
        unsafe { (self.sys.channel_discard)(self.handle, len) }
    }
    #[inline]
    fn write(&self, data: &[u8]) -> i32 {
        unsafe { (self.sys.channel_write)(self.handle, data.as_ptr(), data.len()) }
    }
}
