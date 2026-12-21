//! The application's snapshot ports, shared by every hosted partition.
//!
//! `app_snapshot_ctl` and `app_snapshot_body` carry one state machine's
//! frames for all of them, each in the partitioned envelope. Two rules
//! keep one partition from holding up another:
//!
//! - **Turns.** One local capture runs at a time, and one transfer to a
//!   peer beside it. Each passes round-robin over the partitions that want
//!   it, and ends when the snapshot is durable, has failed, or has stopped
//!   moving. So at most two streams share the body port, one snapshot
//!   file is being written for a capture, and each partition waits for no
//!   more than the others' turns.
//! - **The body port is always drained.** A frame that answers no capture
//!   or transfer under way is dropped and counted. One that does can wait
//!   at the head only for the disk, or for the link; a transfer whose link
//!   holds up a capture for `EXPORT_BLOCK_MS` is given up, and its peer
//!   asks again.
//!
//! An image going the other way (a peer's install, a boot restore) takes
//! no turn: each partition streams its own, as the control port has room.

use super::abi::SyscallTable;
use super::snapshot::{self, Offer, Snapshot};
use super::{wire, wire_channels};

/// How long a transfer's chunk, waiting for room on the link, may hold the
/// body port against a capture.
const EXPORT_BLOCK_MS: u64 = 1000;
/// Frames taken from the body port a step: at most one of them a
/// capture's, which is disk work.
const BODY_PER_STEP: usize = 4;
/// Acknowledgements taken a step.
const ACKS_PER_STEP: usize = 16;

/// A hosted partition, to this file.
pub trait Hosted {
    fn partition_id(&self) -> u16;
    fn snapshot(&mut self) -> &mut Snapshot;
}

/// One resource the partitions use in turn.
#[derive(Clone, Copy)]
struct Turn {
    /// The slot holding it.
    held: Option<u8>,
    /// Where the next search starts.
    next: u8,
}

impl Turn {
    const IDLE: Self = Self {
        held: None,
        next: 0,
    };

    /// End the turn if its holder is done, then give it to the next slot
    /// that `wants` it and `start`s. A slot that could not start (the
    /// control port is full) keeps its place.
    fn pass<T: Hosted>(
        &mut self,
        slots: &mut [T],
        active: fn(&Snapshot) -> bool,
        wants: fn(&Snapshot) -> bool,
        mut start: impl FnMut(&mut Snapshot) -> bool,
    ) {
        if let Some(i) = self.held {
            if active(slots[i as usize].snapshot()) {
                return;
            }
            self.held = None;
        }
        let k = slots.len();
        for n in 0..k {
            let i = (self.next as usize + n) % k;
            let s = slots[i].snapshot();
            if !wants(s) {
                continue;
            }
            if start(s) {
                self.held = Some(i as u8);
                self.next = ((i + 1) % k) as u8;
            }
            return;
        }
    }
}

pub struct AppPorts {
    /// in: `MSG_APP_SNAPSHOT_CHUNK` and `MSG_APP_SNAPSHOT_EXPORT_CHUNK`.
    pub in_body: i32,
    /// in: `MSG_APP_SNAPSHOT_INSTALLED`.
    pub in_ack: i32,
    capture: Turn,
    export: Turn,
    /// Since when a transfer's chunk has waited at the head of the body
    /// port (`None`: it does not).
    blocked_since_ms: Option<u64>,
    /// Frames whose envelope named a partition not hosted here.
    pub misrouted: u32,
}

impl AppPorts {
    pub const fn unwired() -> Self {
        Self {
            in_body: -1,
            in_ack: -1,
            capture: Turn::IDLE,
            export: Turn::IDLE,
            blocked_since_ms: None,
            misrouted: 0,
        }
    }
}

/// One step: the app's acknowledgements, whose turn it is, then its
/// bodies. `buf` holds one frame
/// (`wire::APP_SNAPSHOT_FRAME_MAX`). Returns whether a body
/// ended, whose finish is disk work.
///
/// # Safety
/// `sys` must reach live kernel routines per the module ABI.
pub unsafe fn step<T: Hosted>(
    p: &mut AppPorts,
    sys: &SyscallTable,
    now: u64,
    slots: &mut [T],
    buf: &mut [u8],
) -> bool {
    drain_acks(p, sys, slots, buf);
    p.capture.pass(
        slots,
        snapshot::capture_active,
        snapshot::wants_capture,
        |s| unsafe { snapshot::start_capture(s, sys) },
    );
    p.export.pass(
        slots,
        snapshot::export_active,
        snapshot::wants_export,
        |s| unsafe { snapshot::start_export(s, sys) },
    );
    drain_bodies(p, sys, now, slots, buf)
}

fn owner<T: Hosted>(slots: &[T], partition_id: u16) -> Option<usize> {
    slots.iter().position(|s| s.partition_id() == partition_id)
}

/// # Safety
/// As [`step`].
unsafe fn drain_acks<T: Hosted>(
    p: &mut AppPorts,
    sys: &SyscallTable,
    slots: &mut [T],
    buf: &mut [u8],
) {
    if p.in_ack < 0 {
        return;
    }
    for _ in 0..ACKS_PER_STEP {
        if !wire_channels::readable(sys, p.in_ack) {
            return;
        }
        let (pid, msg_type, n) = match wire_channels::read_partitioned(sys, p.in_ack, buf) {
            wire_channels::Read::Frame((pid, mt), n) => (pid, mt, n as usize),
            wire_channels::Read::Oversize(_) => continue,
            wire_channels::Read::Empty => return,
        };
        if msg_type != wire::MSG_APP_SNAPSHOT_INSTALLED {
            continue;
        }
        let Some(i) = owner(slots, pid) else {
            p.misrouted = p.misrouted.saturating_add(1);
            continue;
        };
        if let Ok(b) = <[u8; 8]>::try_from(&buf[..n]) {
            snapshot::on_app_ack(slots[i].snapshot(), u64::from_le_bytes(b));
        }
    }
}

/// # Safety
/// As [`step`].
unsafe fn drain_bodies<T: Hosted>(
    p: &mut AppPorts,
    sys: &SyscallTable,
    now: u64,
    slots: &mut [T],
    buf: &mut [u8],
) -> bool {
    if p.in_body < 0 {
        return false;
    }
    for _ in 0..BODY_PER_STEP {
        if !wire_channels::readable(sys, p.in_body) {
            return false;
        }
        let (pid, msg_type, n) = match wire_channels::peek_partitioned(sys, p.in_body, buf) {
            wire_channels::Read::Frame((pid, mt), n) => (pid, mt, n),
            wire_channels::Read::Oversize(_) => continue,
            wire_channels::Read::Empty => return false,
        };
        let Some(i) = owner(slots, pid) else {
            wire_channels::discard_partitioned(sys, p.in_body, n);
            p.misrouted = p.misrouted.saturating_add(1);
            continue;
        };
        let s = slots[i].snapshot();
        match snapshot::offer_app_body(s, sys, msg_type, &buf[..n as usize]) {
            Offer::Taken => {}
            Offer::Body { cold } => {
                wire_channels::discard_partitioned(sys, p.in_body, n);
                p.blocked_since_ms = None;
                return cold;
            }
            Offer::CaptureBusy => return false,
            Offer::ExportBusy => {
                let since = *p.blocked_since_ms.get_or_insert(now);
                if p.capture.held.is_some() && now.saturating_sub(since) > EXPORT_BLOCK_MS {
                    // Offered again, it answers nothing and is dropped.
                    snapshot::xfer_abandon(s, sys);
                    continue;
                }
                return false;
            }
        }
        wire_channels::discard_partitioned(sys, p.in_body, n);
        p.blocked_since_ms = None;
    }
    false
}

/// When a transfer chunk blocked at the head of the body port is given up
/// (`EXPORT_BLOCK_MS`), or `None` while none is.
#[must_use]
pub fn next_due(p: &AppPorts) -> Option<u64> {
    let since = p.blocked_since_ms.filter(|_| p.capture.held.is_some())?;
    Some(since.saturating_add(EXPORT_BLOCK_MS + 1))
}

/// A mark over whose turns the app's ports are, for the engine's.
#[must_use]
pub fn mark(p: &AppPorts) -> u64 {
    let turn = |t: &Turn| u64::from(t.held.map_or(0xFF, |i| i)) | u64::from(t.next) << 8;
    turn(&p.capture) | turn(&p.export) << 16 | u64::from(p.blocked_since_ms.is_some()) << 32
}
