//! The `key_vault` contract's syscall seam (`module-disciplines.md` §3).
//!
//! [`Vault`] is the one interface the sealed-record code
//! (`sealed_record.rs`) uses to reach the key vault and the platform
//! CSPRNG. [`SysVault`] implements it over the kernel's `provider_call`,
//! and it is the only place a vault opcode meets a raw pointer. Host tests
//! substitute a scripted fake, so this file needs no host coverage: the
//! sealed-WAL and encrypted-root e2e gates exercise it against the real
//! runtime.
//!
//! A pass-through. There is no buffering, no retry and no interpretation:
//! each call is one `provider_call` and returns its answer unchanged.
//! Request encoding and answer parsing stay with the caller, on the safe
//! side.

use crate::abi::SyscallTable;

/// The key vault as the sealed-record code calls it.
pub trait Vault {
    /// One `key_vault` operation `op` on `handle` (`-1` for none): `arg`
    /// is the op's request record, which the vault may answer into, and
    /// `data` the span it reads or transforms in place (empty for none).
    fn call(&self, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32;
    /// `RANDOM_FILL`: fill `out` from the platform CSPRNG.
    fn random_fill(&self, out: &mut [u8]) -> i32;
}

/// [`Vault`] over the module's syscall table.
#[derive(Clone, Copy)]
pub struct SysVault<'a>(pub &'a SyscallTable);

/// A slice as the ABI's `(ptr, len)`: null and 0 for an empty one.
#[inline]
fn raw(b: &mut [u8]) -> (*mut u8, usize) {
    if b.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        (b.as_mut_ptr(), b.len())
    }
}

impl Vault for SysVault<'_> {
    #[inline]
    fn call(&self, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
        let (a, an) = raw(arg);
        let (d, dn) = raw(data);
        unsafe { (self.0.provider_call)(handle, op, a, an, d, dn) }
    }
    #[inline]
    fn random_fill(&self, out: &mut [u8]) -> i32 {
        let (d, dn) = raw(out);
        unsafe {
            (self.0.provider_call)(
                -1,
                crate::abi::kernel_abi::RANDOM_FILL,
                core::ptr::null_mut(),
                0,
                d,
                dn,
            )
        }
    }
}
