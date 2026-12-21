//! The self-test graphs: commands the directory proposes to itself so a boot
//! with no client still exercises bind, timing and site loss.

use super::*;

/// Smoke kick-off: propose the BIND once the proposal ring
/// is writable (leadership settles behind it; the proposal
/// simply commits when the group is ready).
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn start_smoke(s: &mut ModuleState, sys: &SyscallTable) {
    if s.smoke_phase == SMOKE_IDLE {
        let mut cmd = [0u8; SR_MAX_CMD];
        let n = build_bind(
            &mut cmd,
            &SMOKE_SID,
            1,
            &SMOKE_ANCHOR,
            &SMOKE_WORKER,
            SR_BIND_FENCE_REQUIRED,
        );
        if n > 0 && propose(s, 0, &cmd[..n]) {
            s.smoke_phase = SMOKE_BIND_SENT;
            dev_log(sys, 3, b"[sess_dir] smoke bind sent".as_ptr(), 26);
        }
    }

    // 3.5) Timing smoke: arm the TTL'd key once duration admission
    //      passes the freshness barrier (asked again on a short period:
    //      see `arm`).
    if s.smoke_phase == SMOKE_KEY_ARM && ensure_time_fresh(s) {
        let mut cmd = [0u8; SR_MAX_CMD];
        let n = build_key_put(&mut cmd, &SMOKE_SID, 1, SMOKE_KEY_TTL_MS, b"smoke-key");
        if n > 0 && propose(s, 0, &cmd[..n]) {
            s.smoke_phase = SMOKE_KEY_SENT;
            dev_log(sys, 3, b"[sess_dir] smoke key sent".as_ptr(), 25);
        }
    }
}

/// The site-loss smoke: the leader commits the smoke region's
/// next INVALIDATE every period. The command is a function of
/// the readiness alone, so two leaders proposing the same one
/// commit one invalidation and a retry is answered from it.
///
/// # Safety
/// The module ABI: `sys` is the live syscall table.
pub(super) unsafe fn smoke_site_loss(s: &mut ModuleState, sys: &SyscallTable) {
    if s.smoke == SMOKE_SITE && is_leader(s) && !s.hold_applies {
        let now = dev_millis(sys);
        if now.wrapping_sub(s.site_smoke_ms) >= SITE_SMOKE_PERIOD_MS {
            let readiness = s.region.invalidated_at(&SITE_SMOKE_REGION) + 1;
            let mut op_id = [0u8; 16];
            op_id[..8].copy_from_slice(&readiness.to_le_bytes());
            op_id[8..].copy_from_slice(b"SITESMKE");
            let mut cmd = [0u8; RG_INVALIDATE_LEN];
            let n =
                region_registry::build_invalidate(&mut cmd, &op_id, &SITE_SMOKE_REGION, readiness);
            if n > 0 && propose_ns(s, 0, &cmd[..n], FACE_NONE, NS_RG) {
                s.site_smoke_ms = now;
            }
        }
    }
}
