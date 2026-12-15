//! Fixed-layout codec primitives: a bounds-checked reader and writer that walk
//! a record field by field.
//!
//! Every payload in `wire.rs` is a fixed sequence of little-endian
//! scalars, and every codec reads and writes it through `Reader` /
//! `Writer`. Access is positional: fields come off the cursor in
//! declaration order, so an encoder and its decoder can be compared line
//! for line and neither can drift to an offset the other does not share.
//! The length check lives at `Reader::new` — one check per payload, in
//! the decoder rather than in each caller.
//!
//! Both are `#[inline]` and every offset is a compile-time constant, so
//! each accessor folds to the same indexed load or store a literal
//! `buf[9..17]` spells out. Nothing here is benchmarked separately —
//! `benches/wire_codec.rs` covers the facade's codecs, not these — so
//! treat that as the design intent it is built to, not a measured
//! result.

/// Sequential little-endian reader over a payload slice.
///
/// Construct with [`Reader::new`], which is where the single length
/// check lives: a payload shorter than the codec's fixed width yields
/// `None` and the decoder returns `None` in turn, so a truncated frame
/// is reported as absent rather than decoded into zeros.
///
/// The accessors below are unchecked by design — one check per payload,
/// not one per field. That makes `need` a contract: it MUST cover every
/// byte the decoder goes on to consume, skips included. Understating it
/// indexes past the slice, and a `no_std` module cannot unwind, so the
/// panic kills the module rather than failing the frame. Debug builds,
/// so the host tests, hold every read to `need` even where the buffer is
/// longer.
///
/// Each accessor advances the cursor, so call order IS field order.
/// Decoders here build their tuple inline (`Some((r.u64(), r.u8()))`),
/// which is well defined: Rust evaluates a tuple expression's operands
/// left to right.
pub struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    /// Bind a reader to `buf`, requiring at least `need` readable bytes.
    ///
    /// `need` is the codec's whole fixed width — see the type-level note
    /// on why it must cover every subsequent read.
    #[inline]
    pub fn new(buf: &'a [u8], need: usize) -> Option<Self> {
        if buf.len() < need {
            return None;
        }
        let buf = if cfg!(debug_assertions) {
            &buf[..need]
        } else {
            buf
        };
        Some(Self { buf, off: 0 })
    }

    #[inline]
    pub fn u64(&mut self) -> u64 {
        let b = &self.buf[self.off..self.off + 8];
        self.off += 8;
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    #[inline]
    pub fn u32(&mut self) -> u32 {
        let b = &self.buf[self.off..self.off + 4];
        self.off += 4;
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    #[inline]
    pub fn u16(&mut self) -> u16 {
        let b = &self.buf[self.off..self.off + 2];
        self.off += 2;
        u16::from_le_bytes([b[0], b[1]])
    }

    #[inline]
    pub fn u8(&mut self) -> u8 {
        let v = self.buf[self.off];
        self.off += 1;
        v
    }

    #[inline]
    pub fn i64(&mut self) -> i64 {
        self.u64() as i64
    }

    #[inline]
    pub fn i32(&mut self) -> i32 {
        self.u32() as i32
    }

    #[inline]
    pub fn i16(&mut self) -> i16 {
        self.u16() as i16
    }

    /// A `u8` field carrying a boolean. Any non-zero byte is `true`, so
    /// a peer that writes `1` and one that writes `0xFF` agree.
    #[inline]
    pub fn bool(&mut self) -> bool {
        self.u8() != 0
    }

    /// Advance past `n` bytes the decoder does not surface — a field
    /// present on the wire that this caller has no use for, or a
    /// reserved span. Counts toward the `need` the reader was built
    /// with, and keeps every following field positional.
    #[inline]
    pub fn skip(&mut self, n: usize) -> &mut Self {
        self.off += n;
        self
    }
}

/// Sequential little-endian writer over a destination slice.
///
/// Encoders here take a buffer the caller has already sized against the
/// codec's published width — usually a `[u8; N]`, otherwise behind an
/// explicit length check — so `Writer` indexes directly and a short
/// buffer panics rather than silently truncating the frame.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    off: usize,
}

impl<'a> Writer<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, off: 0 }
    }

    #[inline]
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf[self.off..self.off + 8].copy_from_slice(&v.to_le_bytes());
        self.off += 8;
        self
    }

    #[inline]
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf[self.off..self.off + 4].copy_from_slice(&v.to_le_bytes());
        self.off += 4;
        self
    }

    #[inline]
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf[self.off..self.off + 2].copy_from_slice(&v.to_le_bytes());
        self.off += 2;
        self
    }

    #[inline]
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf[self.off] = v;
        self.off += 1;
        self
    }

    #[inline]
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.u64(v as u64)
    }

    #[inline]
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.u32(v as u32)
    }

    #[inline]
    pub fn i16(&mut self, v: i16) -> &mut Self {
        self.u16(v as u16)
    }

    #[inline]
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    /// Copy a byte run verbatim: a magic prefix, a nested body, or a
    /// variable-length tail. Keeps a payload that mixes scalars and
    /// opaque bytes on one cursor.
    #[inline]
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.buf[self.off..self.off + v.len()].copy_from_slice(v);
        self.off += v.len();
        self
    }
}
