//! The peer link's surface check (WP-F2, `rfc_upgrade_compat.md` §3).
//!
//! Two builds replicate to each other only when their surface digests
//! (`common/surface.rs`) are equal: a different digest means a different
//! wire vocabulary, log layout or on-disk format, and the log cannot be
//! refused entry by entry once it is shipped. So the check sits at the
//! link. Once a link binds a replica, each side sends one
//! `MSG_PEER_SURFACE` record carrying its digest, after the 3-byte
//! identity frame. That frame cannot be widened: a longer first frame is
//! classified as client traffic.
//!
//! Until the peer's digest has arrived and matched, the link carries no
//! raft record either way. Records from the peer are dropped and counted,
//! and none is sent to it. A peer whose digest differs stays that way for
//! the life of the link: it is refused as a replication and a snapshot
//! target, and it cannot vote here. Raft sees loss at link start, which it
//! tolerates. An old build that never sends the record is never verified,
//! which is the fail-closed answer for a build whose digest is unknown.
//!
//! Pure: no syscalls, so the host tests mount this file as the router
//! does.

/// `MSG_PEER_SURFACE` payload: the sender's `CLUSTOR_SURFACE_DIGEST`.
pub const DIGEST_LEN: usize = 32;

/// What this node knows of one replica's surface, on its current link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSurface {
    /// Bound, but its digest has not arrived.
    Unknown,
    /// Its digest equals ours: the link carries raft records.
    Equal,
    /// Its digest differs, or its record was malformed.
    Differs,
}

/// What becomes of one record from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inbound {
    /// The peer's surface record, answered here; carries the verdict when
    /// this record decided the link.
    Surface(Option<PeerSurface>),
    /// A raft record on a verified link: route it.
    Route,
    /// A raft record on a link not verified: drop it whole.
    Held,
}

/// One verdict and one owed send per replica id.
pub struct SurfaceGate<const N: usize> {
    peers: [PeerSurface; N],
    /// Bit `rid`: our record is still owed on that replica's link.
    owed: u32,
    /// Bit `rid`: we accepted that link, so ours answers the peer's.
    answers: u32,
    /// Links whose peer's digest differed.
    pub refused_links: u32,
    /// Raft records dropped because their link was not verified, inbound.
    pub held_in: u32,
    /// Raft records not sent because their link was not verified.
    pub held_out: u32,
}

impl<const N: usize> SurfaceGate<N> {
    pub const fn new() -> Self {
        assert!(N <= 32, "the owed and answers masks hold 32 replicas");
        Self {
            peers: [PeerSurface::Unknown; N],
            owed: 0,
            answers: 0,
            refused_links: 0,
            held_in: 0,
            held_out: 0,
        }
    }

    /// A link to `rid` bound: nothing is known of the peer's surface on
    /// it. The end that dialled owes its record now; the end that accepted
    /// owes it once the dialler's has arrived, so nothing follows its
    /// identity reply in the same segment, where a dialler still waiting
    /// on its TLS report would have to refuse the claim.
    pub fn bound(&mut self, rid: u8, dialled: bool) {
        if let Some(p) = self.peers.get_mut(rid as usize) {
            *p = PeerSurface::Unknown;
            let bit = 1 << rid;
            if dialled {
                self.owed |= bit;
                self.answers &= !bit;
            } else {
                self.owed &= !bit;
                self.answers |= bit;
            }
        }
    }

    /// The peer `rid` sent its record. Returns the verdict when this record
    /// decided it, `None` when the link was already decided (a repeat
    /// changes nothing: a differing peer cannot talk its way back in).
    pub fn received(
        &mut self,
        rid: u8,
        payload: &[u8],
        ours: &[u8; DIGEST_LEN],
    ) -> Option<PeerSurface> {
        let p = self.peers.get_mut(rid as usize)?;
        if *p != PeerSurface::Unknown {
            return None;
        }
        // Answer whatever it said: a differing peer learns why too.
        let bit = 1 << rid;
        if self.answers & bit != 0 {
            self.answers &= !bit;
            self.owed |= bit;
        }
        *p = if payload == ours {
            PeerSurface::Equal
        } else {
            self.refused_links = self.refused_links.wrapping_add(1);
            PeerSurface::Differs
        };
        Some(*p)
    }

    /// Classify a record from `rid`: `surface_record` says whether it is a
    /// `MSG_PEER_SURFACE`, whose payload is then the peer's digest.
    pub fn inbound(
        &mut self,
        rid: u8,
        surface_record: bool,
        payload: &[u8],
        ours: &[u8; DIGEST_LEN],
    ) -> Inbound {
        if surface_record {
            return Inbound::Surface(self.received(rid, payload, ours));
        }
        if self.admits(rid) {
            Inbound::Route
        } else {
            Inbound::Held
        }
    }

    /// Whether raft records may cross `rid`'s link.
    pub fn admits(&self, rid: u8) -> bool {
        self.peers.get(rid as usize) == Some(&PeerSurface::Equal)
    }

    /// Whether our record is owed to `rid`.
    pub fn owes(&self, rid: u8) -> bool {
        (rid as usize) < N && self.owed & (1 << rid) != 0
    }

    /// Whether any record is owed (the per-step sweep is skipped when not).
    pub fn owes_any(&self) -> bool {
        self.owed != 0
    }

    /// The link to `rid` is gone: nothing crosses until a new one binds.
    pub fn unbound(&mut self, rid: u8) {
        if let Some(p) = self.peers.get_mut(rid as usize) {
            *p = PeerSurface::Unknown;
            self.owed &= !(1 << rid);
            self.answers &= !(1 << rid);
        }
    }

    /// Our record to `rid` went out.
    pub fn sent(&mut self, rid: u8) {
        if (rid as usize) < N {
            self.owed &= !(1 << rid);
        }
    }
}

impl<const N: usize> Default for SurfaceGate<N> {
    fn default() -> Self {
        Self::new()
    }
}
