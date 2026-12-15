//! Channel I/O wrappers over fluxor's `SyscallTable`.
//!
//! PIC-only companion to `wire.rs`. The cargo crate `clustor-common` exposes
//! only the pure no_std surface from `wire.rs` (constants and codecs); the
//! wrappers in this file touch `SyscallTable` and so live outside that
//! publishable surface. Each app module mounts both files side by side:
//!
//! ```ignore
//! #[path = "../../common/wire.rs"]
//! mod wire;
//! #[path = "../../common/wire_channels.rs"]
//! mod wire_channels;
//! ```
//!
//! Function bodies reference envelope constants and codecs from
//! `super::wire::*`, which resolves in any consumer that mounts
//! `wire.rs` as a sibling `mod wire` in the same parent module.
//!
//! These wrappers are fluxor-adjacent — they only touch
//! `SyscallTable` and the envelope formats fluxor channels carry —
//! so they would sit just as well upstream in `fluxor-sdk`.

use super::chan_seam::{Chan, SysChan};
use super::wire::{
    encode_header, encode_partitioned_header, ENVELOPE_HDR, MAX_PAYLOAD, PARTITIONED_HDR,
    ROUTED_HDR, ROUTED_PARTITIONED_HDR,
};

/// Emit a batch of metric samples on `chan`, stopping at the first
/// sample the channel has no room for.
///
/// This is the graph-wide telemetry publish contract, held in one
/// place: iterate `[(metric_id, kind, value)]`, check writability, and
/// drop the tail of the batch under backpressure rather than blocking
/// or spinning. Metrics are lossy by design — the next tick re-reports
/// every gauge — and holding a step open for a full metrics channel
/// would trade a real deadline for a disposable sample. Naming the
/// contract keeps a module from quietly deciding otherwise.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a channel
/// handle this module owns, or negative for an unwired port.
#[inline]
pub unsafe fn emit_metrics(
    sys: &super::abi::SyscallTable,
    chan: i32,
    source_id: u8,
    partition_id: u16,
    samples: &[(u16, u8, i64)],
) {
    if chan < 0 {
        return;
    }
    for &(metric_id, kind, value) in samples {
        if !writable(sys, chan) {
            break;
        }
        let mut buf = [0u8; super::wire::METRIC_SAMPLE_LEN];
        super::wire::encode_metric_sample(
            &mut buf,
            source_id,
            partition_id,
            metric_id,
            kind,
            value,
        );
        channel_write_msg(sys, chan, super::wire::MSG_METRIC_SAMPLE, &buf);
    }
}

/// Emit a histogram's buckets as typed samples from `base` on, under the
/// same lossy contract as [`emit_metrics`]. `counts` holds one count per
/// bucket; the wire carries running totals (`wire::hist`), so bucket `i`
/// reads as the samples at or below its bound.
///
/// # Safety
/// As [`emit_metrics`].
pub unsafe fn emit_buckets(
    sys: &super::abi::SyscallTable,
    chan: i32,
    source_id: u8,
    partition_id: u16,
    base: u16,
    counts: &[u32],
) {
    let mut total: i64 = 0;
    for (i, &count) in counts.iter().enumerate() {
        total += i64::from(count);
        emit_metrics(
            sys,
            chan,
            source_id,
            partition_id,
            &[(base + i as u16, super::wire::METRIC_KIND_HISTOGRAM, total)],
        );
    }
}

// ── Poll predicates ─────────────────────────────────────────────────
//
// `channel_poll` returns a bitmask. Every readiness test in the graph
// goes through the two predicates below rather than testing that mask
// in place, because the test has two easy ways to be wrong.
//
// The `poll > 0` half is load bearing: `channel_poll` reports errors as
// negative values, and masking a negative directly (`poll as u32 &
// 0x01`) can leave the bit set, reading an errored channel as ready.
// And the mask has to match the direction being polled — readable where
// writable was meant is a silent always-false that stalls an output
// path. Naming both directions puts each on one side of that line.

/// Poll bit: the channel has at least one byte readable.
pub const POLL_READABLE: u32 = 0x01;
/// Poll bit: the channel has room for at least one byte.
pub const POLL_WRITABLE: u32 = 0x02;

/// Whether `chan` has data to read.
///
/// `false` covers all three "not now" cases uniformly — an unwired port
/// (`chan < 0`, which a composite leaves for every optional edge the
/// graph did not connect), an errored or closed channel, and an empty
/// one — so a caller can treat it as "nothing to do this step" without
/// a separate wiring guard.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a channel
/// handle this module owns, or negative for an unwired port.
#[inline]
pub unsafe fn readable(sys: &super::abi::SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    polls(&SysChan::new(sys, chan), POLL_READABLE)
}

/// Whether `chan` has room to write. Unwired, errored and full all
/// answer `false`, as in [`readable`].
///
/// Note the kernel contract: a `true` here means at least ONE byte is
/// free, never that a whole frame fits. That is why it is a gate and
/// not a guarantee — `write_framed` composes a single all-or-nothing
/// write and its return value is what actually reports whether the
/// frame landed.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a channel
/// handle this module owns, or negative for an unwired port.
#[inline]
pub unsafe fn writable(sys: &super::abi::SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    polls(&SysChan::new(sys, chan), POLL_WRITABLE)
}

/// Whether `c` reports `bit`: a negative (error) answer never does.
#[inline]
pub fn polls<C: Chan>(c: &C, bit: u32) -> bool {
    let poll = c.poll(bit);
    poll > 0 && (poll as u32 & bit) != 0
}

/// Write one raw record to `chan` (one `channel_write`, whole or not at
/// all): the answer unchanged. For records that are not envelopes.
///
/// # Safety
/// `sys` must point to a valid SyscallTable; `chan` must be a channel
/// handle this module owns.
#[inline]
pub unsafe fn write_record(sys: &super::abi::SyscallTable, chan: i32, data: &[u8]) -> i32 {
    SysChan::new(sys, chan).write(data)
}

/// Read one raw record from `chan` into `buf` (one `channel_read`): the
/// answer unchanged. For records that are not envelopes.
///
/// # Safety
/// As [`write_record`].
#[inline]
pub unsafe fn read_record(sys: &super::abi::SyscallTable, chan: i32, buf: &mut [u8]) -> i32 {
    SysChan::new(sys, chan).read(buf)
}

/// Read the next envelope from `chan`, or `None` when the channel has
/// no whole frame (or dropped one this buffer could not hold). Pairs a readiness check with `channel_read_msg` so a drain
/// loop is one `let ... else { break }` rather than a poll block, a
/// read, and a sentinel comparison at each site.
///
/// The buffer stays an explicit parameter rather than being captured:
/// module state owns `msg_buf`, and a closure taking `&mut State` while
/// the buffer is borrowed would not pass the borrow checker.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a channel
/// handle this module owns, or negative for an unwired port.
#[inline]
pub unsafe fn next_msg(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> Option<(u8, u16)> {
    if !readable(sys, chan) {
        return None;
    }
    // An oversize frame was dropped whole and logged by the reader;
    // either way there is no message to hand over.
    match read_msg(sys, chan, buf) {
        Read::Frame(mt, n) => Some((mt, n)),
        Read::Empty | Read::Oversize(_) => None,
    }
}

/// Compose `hdr` + `payload` into one stack buffer and emit a SINGLE
/// `channel_write`. Returns the total bytes written (`hdr.len() +
/// payload.len()`) on success, or `<= 0` when the frame did not fit (the
/// channel is full) or is oversize — in which case NOTHING was written.
///
/// Why one write, not two: a `channel_write` is one record, whole or not
/// at all (`RETRY` when it does not fit now). Writing the header and
/// payload as two separate `channel_write` calls therefore tears a frame
/// whenever the ring has room for the header but not the payload: the
/// header commits, the payload write is refused, and every subsequent
/// frame on the channel is
/// misaligned (the reader takes the next frame's bytes as this one's
/// payload). At saturation a downstream that frees ~one frame per step
/// keeps the ring in exactly that danger zone, so the tear is the common
/// case, not a rare one (raft → wal entries silently shredded → garbage
/// commit_index). A single combined write is atomic against
/// that: the whole
/// frame lands or nothing does, and the return value is a reliable
/// "did it fit" backpressure signal. Mirrors the fluxor SDK's own
/// `msg_write` (`runtime.rs`), which composes into one buffer for the
/// same reason.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a valid handle.
#[inline]
unsafe fn write_framed(
    sys: &super::abi::SyscallTable,
    chan: i32,
    hdr: &[u8],
    payload: &[u8],
) -> i32 {
    write_framed_tail(sys, chan, hdr, payload, &[])
}

/// [`write_framed`] with `tail` after the payload; the header's length
/// covers both.
///
/// # Safety
/// `sys` must point to a valid SyscallTable.
unsafe fn write_framed_tail(
    sys: &super::abi::SyscallTable,
    chan: i32,
    hdr: &[u8],
    payload: &[u8],
    tail: &[u8],
) -> i32 {
    let body = hdr.len() + payload.len();
    let total = body + tail.len();
    // The channel ring caps at CHANNEL_BUFFER_SIZE; a larger frame can
    // never be delivered. Reject up front rather than half-write.
    if total > super::abi::CHANNEL_BUFFER_SIZE {
        return -1;
    }
    let mut buf = [0u8; super::abi::CHANNEL_BUFFER_SIZE];
    buf[..hdr.len()].copy_from_slice(hdr);
    buf[hdr.len()..body].copy_from_slice(payload);
    buf[body..total].copy_from_slice(tail);
    let w = SysChan::new(sys, chan).write(&buf[..total]);
    // `channel_write` returns `total` (whole frame landed), a short
    // non-negative count (partial — shouldn't happen for the all-or-nothing
    // ring), or a NEGATIVE answer (`answer::RETRY` when the channel is full,
    // `answer::INVALID`, …). Compare SIGNED: an unsigned `(w as usize) < total`
    // test wraps a negative answer to a huge usize, so a full-channel RETRY
    // reads as ">= total" and the caller is told the write SUCCEEDED —
    // silently dropping the frame under backpressure.
    // Anything that didn't fully land is a failure: pass a negative answer
    // through (so callers can distinguish full-vs-error) and collapse a short
    // count to 0.
    if w < total as i32 {
        return if w < 0 { w } else { 0 };
    }
    total as i32
}

/// Write a complete envelope (header + payload) into a channel.
/// Returns bytes written (ENVELOPE_HDR + payload_len) on success, or <=0 on
/// failure (channel full or error).
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a valid channel handle.
#[inline]
pub unsafe fn channel_write_msg(
    sys: &super::abi::SyscallTable,
    chan: i32,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    if ENVELOPE_HDR + payload.len() > MAX_PAYLOAD + ENVELOPE_HDR {
        return -1;
    }

    let mut hdr = [0u8; ENVELOPE_HDR];
    encode_header(&mut hdr, msg_type, payload.len() as u16);
    write_framed(sys, chan, &hdr, payload)
}

/// Write a complete partitioned envelope (header + payload) into a channel.
/// Returns total bytes written on success, or <=0 on failure.
///
/// # Safety
/// `sys` must point to a valid SyscallTable. `chan` must be a valid handle.
#[inline]
pub unsafe fn channel_write_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    partition_id: u16,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    if PARTITIONED_HDR + payload.len() > MAX_PAYLOAD + PARTITIONED_HDR {
        return -1;
    }

    let mut hdr = [0u8; PARTITIONED_HDR];
    encode_partitioned_header(&mut hdr, partition_id, msg_type, payload.len() as u16);
    write_framed(sys, chan, &hdr, payload)
}

/// Write a routed message (target_replica prefix + envelope + payload).
///
/// # Safety
/// `sys` must point to a valid SyscallTable.
#[inline]
pub unsafe fn channel_write_routed(
    sys: &super::abi::SyscallTable,
    chan: i32,
    target: u8,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    if ROUTED_HDR + payload.len() > MAX_PAYLOAD + ROUTED_HDR {
        return -1;
    }

    let mut hdr = [0u8; ROUTED_HDR];
    hdr[0] = target;
    hdr[1] = msg_type;
    let lb = (payload.len() as u16).to_le_bytes();
    hdr[2] = lb[0];
    hdr[3] = lb[1];
    write_framed(sys, chan, &hdr, payload)
}

/// Write a routed + partitioned message.
///
/// # Safety
/// `sys` must point to a valid SyscallTable.
#[inline]
pub unsafe fn channel_write_routed_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    target: u8,
    partition_id: u16,
    msg_type: u8,
    payload: &[u8],
) -> i32 {
    if ROUTED_PARTITIONED_HDR + payload.len() > MAX_PAYLOAD + ROUTED_PARTITIONED_HDR {
        return -1;
    }

    let mut hdr = [0u8; ROUTED_PARTITIONED_HDR];
    hdr[0] = target;
    let pid = partition_id.to_le_bytes();
    hdr[1] = pid[0];
    hdr[2] = pid[1];
    hdr[3] = msg_type;
    let lb = (payload.len() as u16).to_le_bytes();
    hdr[4] = lb[0];
    hdr[5] = lb[1];
    write_framed(sys, chan, &hdr, payload)
}

/// Write one of a raft group's frames to a peer: a routed, partitioned
/// message whose payload ends with the sender's cluster epoch
/// (`wire::RPC_EPOCH_LEN` bytes), which the receiver takes off first
/// (`wire::split_rpc_epoch`).
///
/// # Safety
/// `sys` must point to a valid SyscallTable.
pub unsafe fn channel_write_rpc(
    sys: &super::abi::SyscallTable,
    chan: i32,
    target: u8,
    partition_id: u16,
    msg_type: u8,
    payload: &[u8],
    cluster_epoch: u32,
) -> i32 {
    let len = payload.len() + super::wire::RPC_EPOCH_LEN;
    if len > MAX_PAYLOAD {
        return -1;
    }
    let pid = partition_id.to_le_bytes();
    let lb = (len as u16).to_le_bytes();
    let hdr: [u8; ROUTED_PARTITIONED_HDR] = [target, pid[0], pid[1], msg_type, lb[0], lb[1]];
    write_framed_tail(sys, chan, &hdr, payload, &cluster_epoch.to_le_bytes())
}

/// What a reader found at the head of a channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Read<H> {
    /// A whole frame: its decoded header and payload length, with the
    /// payload at `buf[..len]`. The frame was consumed.
    Frame(H, u16),
    /// No whole frame is buffered; nothing was consumed.
    Empty,
    /// A frame larger than the reader's buffer (or the ring) was dropped
    /// whole: `total` header and payload bytes discarded, so the channel
    /// stays frame-aligned. The reader logs it; it is a sizing defect,
    /// never routine.
    Oversize(usize),
}

/// The one read discipline every envelope shares (`module-disciplines.md`
/// §1): peek the `N`-byte header, whose last two bytes are the payload
/// length; peek the whole frame; consume it only once it is all there and
/// fits `buf`. A frame that is not all buffered yet stays put while the
/// channel still has room for the rest. One that cannot fit `buf` or the
/// ring is discarded whole. Nothing is ever half-consumed, and no reader
/// holds a frame of its own.
///
/// With `consume` false a whole frame is copied out and LEFT at the
/// head: the caller places it, then takes it with [`discard_partitioned`], or
/// leaves it there as backpressure (peek, place, discard).
pub fn framed_on<C: Chan, const N: usize>(c: &C, buf: &mut [u8], consume: bool) -> Read<[u8; N]> {
    let mut hdr = [0u8; N];
    if c.peek(&mut hdr) < N as i32 {
        return Read::Empty;
    }
    let plen = u16::from_le_bytes([hdr[N - 2], hdr[N - 1]]) as usize;
    let total = N + plen;
    if plen <= buf.len() && total <= super::abi::CHANNEL_BUFFER_SIZE {
        // Peek header and payload together, into `buf` when both fit it,
        // else into scratch (only a frame within N bytes of `buf`'s size).
        let got = if let Some(whole) = buf.get_mut(..total) {
            let got = c.peek(whole);
            if got == total as i32 {
                buf.copy_within(N..total, 0);
            }
            got
        } else {
            let mut scratch = [0u8; super::abi::CHANNEL_BUFFER_SIZE];
            let got = c.peek(&mut scratch[..total]);
            if got == total as i32 {
                buf[..plen].copy_from_slice(&scratch[N..total]);
            }
            got
        };
        if got == total as i32 {
            if consume {
                c.discard(total);
            }
            return Read::Frame(hdr, plen as u16);
        }
        // Incomplete: it can still complete while the channel has room.
        if polls(c, POLL_WRITABLE) {
            return Read::Empty;
        }
    }
    c.discard(total);
    Read::Oversize(total)
}

/// [`framed_on`] over `chan`, logging an oversize drop.
///
/// # Safety
/// `sys` must point to a valid SyscallTable; `chan` must be a channel
/// handle this module owns, or negative for an unwired port.
unsafe fn framed<const N: usize>(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
    consume: bool,
) -> Read<[u8; N]> {
    if chan < 0 {
        return Read::Empty;
    }
    let r = framed_on::<_, N>(&SysChan::new(sys, chan), buf, consume);
    if let Read::Oversize(_) = r {
        let m = b"[chan] oversize frame dropped";
        fluxor_rt::dev_log(sys, 2, m.as_ptr(), m.len());
    }
    r
}

/// Read a plain envelope: `Frame((msg_type, ()), len)`.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn read_msg(sys: &super::abi::SyscallTable, chan: i32, buf: &mut [u8]) -> Read<u8> {
    match framed::<ENVELOPE_HDR>(sys, chan, buf, true) {
        Read::Frame(h, n) => Read::Frame(h[0], n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// [`read_msg`] without consuming: a whole frame is copied to `buf` and
/// stays at the head until [`discard_msg`] takes it. `Empty` and
/// `Oversize` are as for the reader (an oversize frame is still dropped
/// whole: it can never be placed).
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn peek_msg(sys: &super::abi::SyscallTable, chan: i32, buf: &mut [u8]) -> Read<u8> {
    match framed::<ENVELOPE_HDR>(sys, chan, buf, false) {
        Read::Frame(h, n) => Read::Frame(h[0], n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// Take the frame [`peek_msg`] showed: its header and `payload_len` bytes.
///
/// # Safety
/// As [`framed`]; the frame must be the one just peeked on `chan`.
#[inline]
pub unsafe fn discard_msg(sys: &super::abi::SyscallTable, chan: i32, payload_len: u16) {
    SysChan::new(sys, chan).discard(ENVELOPE_HDR + payload_len as usize);
}

/// Read a partitioned envelope: `Frame((partition_id, msg_type), len)`.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn read_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> Read<(u16, u8)> {
    match framed::<PARTITIONED_HDR>(sys, chan, buf, true) {
        Read::Frame(h, n) => Read::Frame((u16::from_le_bytes([h[0], h[1]]), h[2]), n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// [`read_partitioned`] without consuming: a whole frame is copied to
/// `buf` and stays at the head until [`discard_partitioned`] takes it. `Empty`
/// and `Oversize` are as for the reader (an oversize frame is still
/// dropped whole: it can never be placed).
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn peek_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> Read<(u16, u8)> {
    match framed::<PARTITIONED_HDR>(sys, chan, buf, false) {
        Read::Frame(h, n) => Read::Frame((u16::from_le_bytes([h[0], h[1]]), h[2]), n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// Take the partitioned frame [`peek_partitioned`] showed: its header and
/// `payload_len` bytes.
///
/// # Safety
/// As [`framed`]; the frame must be the one just peeked on `chan`.
#[inline]
pub unsafe fn discard_partitioned(sys: &super::abi::SyscallTable, chan: i32, payload_len: u16) {
    SysChan::new(sys, chan).discard(PARTITIONED_HDR + payload_len as usize);
}

/// Read a routed envelope: `Frame((target, msg_type), len)`.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn read_routed(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> Read<(u8, u8)> {
    match framed::<ROUTED_HDR>(sys, chan, buf, true) {
        Read::Frame(h, n) => Read::Frame((h[0], h[1]), n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// Read a routed and partitioned envelope:
/// `Frame((target, partition_id, msg_type), len)`.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn read_routed_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> Read<(u8, u16, u8)> {
    match framed::<ROUTED_PARTITIONED_HDR>(sys, chan, buf, true) {
        Read::Frame(h, n) => Read::Frame((h[0], u16::from_le_bytes([h[1], h[2]]), h[3]), n),
        Read::Empty => Read::Empty,
        Read::Oversize(t) => Read::Oversize(t),
    }
}

/// [`read_msg`] as `(msg_type, payload_len)`, `(0, 0)` for no frame
/// (empty, or an oversize frame dropped and logged). No `MSG_*` is 0.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn channel_read_msg(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> (u8, u16) {
    match read_msg(sys, chan, buf) {
        Read::Frame(mt, n) => (mt, n),
        _ => (0, 0),
    }
}

/// [`read_partitioned`] as `(partition_id, msg_type, payload_len)`,
/// zeros for no frame.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn channel_read_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> (u16, u8, u16) {
    match read_partitioned(sys, chan, buf) {
        Read::Frame((pid, mt), n) => (pid, mt, n),
        _ => (0, 0, 0),
    }
}

/// [`read_routed_partitioned`] as `(target, partition_id, msg_type,
/// payload_len)`, zeros for no frame.
///
/// # Safety
/// As [`framed`].
#[inline]
pub unsafe fn channel_read_routed_partitioned(
    sys: &super::abi::SyscallTable,
    chan: i32,
    buf: &mut [u8],
) -> (u8, u16, u8, u16) {
    match read_routed_partitioned(sys, chan, buf) {
        Read::Frame((tg, pid, mt), n) => (tg, pid, mt, n),
        _ => (0, 0, 0, 0),
    }
}
