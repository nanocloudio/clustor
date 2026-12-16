//! The committed-stream apply core: what every consumer of
//! `consensus.committed_entries` and durability's `app_snapshot_ctl` does
//! between the channel and its state machine.
//!
//! A consumer reads two streams per partition: the committed entries, in
//! index order, and the snapshot images durability sends when the
//! consumer's state must be replaced (a follower's catch-up install, or
//! the node's own snapshot at boot). They arrive on different channels,
//! so neither order nor timing between them is promised. This core holds,
//! per partition, the cursor (the last index applied) and any install
//! under way, and tells the caller what each frame is:
//!
//! - [`Next::Apply`]: the next entry. Apply it, then call
//!   [`CommittedCore::applied`].
//! - [`Next::Duplicate`]: at or below the cursor, or part of the image
//!   being installed. Discard it.
//! - [`Next::Gap`]: above the next index. **Leave it in the channel.** An
//!   image whose base covers the gap may still be on its way: once its
//!   [`Install::Reset`] lands, the same frame reads as `Apply` or
//!   `Duplicate`. A gap no image ever covers is a stream that lost
//!   entries, which `committed_entries` does not do under load (a slow
//!   consumer stalls its producer); count it and surface it.
//! - [`Next::Hold`]: past the image being installed, or abandoned. Leave
//!   the frame; it is judged again after the install. The producer sends
//!   none until that image is acknowledged, so an install keeps no other
//!   partition's entries waiting behind its own.
//!
//! The core never consumes anything. The caller peeks a frame, asks
//! [`CommittedCore::next`], and discards the frame only once it is
//! applied or a duplicate. A frame the state machine cannot take yet
//! simply stays where it is, so no consumer needs a retain buffer.
//!
//! Images arrive as `MSG_APP_SNAPSHOT_RESET` `[term][index]` (optional)
//! and `MSG_APP_SNAPSHOT_CHUNK`s in offset order, the last with
//! `done = 1`. [`CommittedCore::install`] turns each into an [`Install`]:
//! `Begin` (discard state), `Chunk` (feed it), `Reset` (the last chunk: the
//! cursor is now the image's base) or `Abandoned` (a chunk out of order:
//! the partition holds until an image starts again). The state goes when an
//! image begins, and the entries it covers are discarded while it is fed. So
//! if it fails, only an image that covers every entry applied or discarded by
//! then will do: one that does not is `Abandoned` as well, and, never
//! acknowledged, makes way for a later one. An image of a
//! position the partition has already passed is [`Install::Held`] instead,
//! and changes nothing: a leader's image can arrive after the entries that
//! follow it, and one that replaced the state would lose every entry
//! applied since, which the stream does not send twice. Capture requests
//! share that channel: [`capture_request`] names one, and
//! [`encode_capture_chunk`] frames the answer. Every frame on it, and every
//! answer, travels in the partitioned envelope, which alone says whose it
//! is. A chunk at offset 0
//! starts an image whether or not a reset preceded it, so a sender that
//! restarts its transfer is not refused for it.
//!
//! Pure: no syscalls, no allocation; host tests mount it as modules do.

use crate::replica_facade::CommittedEntry;

/// What the next committed entry is to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// The partition's next entry: apply it, then [`CommittedCore::applied`].
    Apply(CommittedEntry<'a>),
    /// At or below the partition's cursor, or covered by the image it is
    /// installing: discard it.
    Duplicate { partition_id: u16, index: u64 },
    /// Past the next index: leave it (see the module docs).
    Gap {
        partition_id: u16,
        expected: u64,
        got: u64,
    },
    /// Past the image the partition is installing (or abandoned): leave it.
    Hold { partition_id: u16 },
}

/// What one snapshot-control frame is to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Install<'a> {
    /// An image of the partition as of `index` begins: discard its state.
    Begin {
        partition_id: u16,
        term: u64,
        index: u64,
    },
    /// Feed `body` to the state being rebuilt. `begins` says this chunk
    /// started the image itself (offset 0): discard state first.
    Chunk {
        partition_id: u16,
        body: &'a [u8],
        begins: bool,
    },
    /// The image's last chunk: feed `body` (after discarding state when
    /// `begins`), and the partition's cursor is now `base_index`. A
    /// consumer whose durability waits for it acknowledges with
    /// [`encode_install_ack`].
    Reset {
        partition_id: u16,
        base_index: u64,
        base_term: u64,
        body: &'a [u8],
        begins: bool,
    },
    /// The last chunk of an image at or below the cursor: the state
    /// holds all of it already. Keep the state and acknowledge
    /// `base_index`, as for [`Install::Reset`]; durability waits for it.
    Held { partition_id: u16, base_index: u64 },
    /// A chunk out of order (or for another image), or an image that lacks
    /// entries an earlier one that failed cost the state: the install is
    /// dropped and the partition holds until an image starts again.
    Abandoned { partition_id: u16 },
}

/// A frame the core cannot place. Each leaves every cursor unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreError {
    /// A payload shorter than its header.
    Malformed { len: usize },
    /// A partition with no cursor, every cursor already held by another.
    /// Size the core (`CommittedCore<P>`) for the partitions the graph
    /// routes to this consumer.
    TooManyPartitions { partition_id: u16, capacity: usize },
    /// The next index under an older term than the last applied: the
    /// producer broke the committed log's order. Stop applying.
    TermRegressed {
        partition_id: u16,
        index: u64,
        term: u64,
        last_term: u64,
    },
    /// [`CommittedCore::applied`] was given an entry that is not its
    /// partition's next, or one under hold: nothing moved.
    NotNext { partition_id: u16, index: u64 },
}

/// A request to capture the state, from the same channel as images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capture {
    /// `MSG_APP_SNAPSHOT_REQUEST`: a snapshot of this node's own, answered
    /// with `MSG_APP_SNAPSHOT_CHUNK`s carrying `capture_id`.
    Local { capture_id: u32 },
    /// `MSG_APP_SNAPSHOT_EXPORT_REQUEST`: a portable copy for a peer's
    /// install, answered with `MSG_APP_SNAPSHOT_EXPORT_CHUNK`s carrying
    /// `xfer_id`.
    Portable { xfer_id: u32 },
}

/// The capture a snapshot-control frame asks for, if it asks for one, of
/// the partition the frame's envelope names. The answer goes out under the
/// same partition. The request's position is a hint: the answer is
/// labelled with the position the state machine has applied that partition
/// through, which is authoritative.
pub fn capture_request(msg_type: u8, payload: &[u8]) -> Option<Capture> {
    use crate::wire;
    if msg_type != wire::MSG_APP_SNAPSHOT_REQUEST
        && msg_type != wire::MSG_APP_SNAPSHOT_EXPORT_REQUEST
    {
        return None;
    }
    let b = payload.get(16..wire::APP_CAPTURE_REQUEST_LEN)?;
    let id = u32::from_le_bytes([b[0], b[1], b[2], 0]);
    Some(if msg_type == wire::MSG_APP_SNAPSHOT_REQUEST {
        Capture::Local { capture_id: id }
    } else {
        Capture::Portable { xfer_id: id }
    })
}

/// Encode one chunk answering `capture`, labelled `(term, index)` (the
/// position applied through), into `buf`. Returns the message type and
/// length, or `None` when `buf` cannot hold it or a portable chunk's
/// body exceeds `XFER_CHUNK_BODY`.
pub fn encode_capture_chunk(
    buf: &mut [u8],
    capture: Capture,
    term: u64,
    index: u64,
    offset: u64,
    done: bool,
    body: &[u8],
) -> Option<(u8, usize)> {
    use crate::wire;
    let (msg_type, id) = match capture {
        Capture::Local { capture_id } => (wire::MSG_APP_SNAPSHOT_CHUNK, capture_id),
        Capture::Portable { xfer_id } => {
            if body.len() > wire::XFER_CHUNK_BODY {
                return None;
            }
            (wire::MSG_APP_SNAPSHOT_EXPORT_CHUNK, xfer_id)
        }
    };
    let n = wire::encode_app_snapshot_chunk(buf, term, index, offset, done, id, body);
    (n != 0).then_some((msg_type, n))
}

/// `MSG_APP_SNAPSHOT_INSTALLED` payload: `[index:u64]`.
pub const INSTALL_ACK_LEN: usize = 8;

/// The acknowledgement a consumer owes durability once an installed
/// image's state is resident (`MSG_APP_SNAPSHOT_INSTALLED`), sent under
/// the partition the image came under.
pub fn encode_install_ack(index: u64) -> [u8; INSTALL_ACK_LEN] {
    index.to_le_bytes()
}

#[derive(Clone, Copy)]
struct Part {
    partition_id: u16,
    cursor: u64,
    term: u64,
    /// An image is being fed: entries hold.
    installing: bool,
    /// An image was abandoned: entries hold until the next one begins.
    held: bool,
    image_term: u64,
    image_index: u64,
    next_offset: u64,
    /// The highest entry the stream will not bring again though the state
    /// lacks it: applied to a state an image has since replaced, or
    /// discarded because an image held it. The next image to land must.
    gone: u64,
}

impl Part {
    /// Whether the state already holds everything an image at `index`
    /// does. Not while an image is replacing the state, or has failed to.
    fn passed(&self, index: u64) -> bool {
        !self.installing && !self.held && index <= self.cursor
    }
}

const NO_PART: Part = Part {
    partition_id: 0,
    cursor: 0,
    term: 0,
    installing: false,
    held: false,
    image_term: 0,
    image_index: 0,
    next_offset: 0,
    gone: 0,
};

/// Per-partition cursors and installs for up to `P` partitions.
pub struct CommittedCore<const P: usize = 1> {
    parts: [Part; P],
    used: usize,
    applied: u64,
}

impl<const P: usize> CommittedCore<P> {
    /// Nothing applied: each partition's first entry must be index 1
    /// unless an image or [`reseed`](Self::reseed) sets its base.
    pub const fn new() -> Self {
        Self {
            parts: [NO_PART; P],
            used: 0,
            applied: 0,
        }
    }

    /// The most partitions this core holds.
    pub const fn capacity(&self) -> usize {
        P
    }

    fn find(&self, partition_id: u16) -> Option<usize> {
        self.parts[..self.used]
            .iter()
            .position(|p| p.partition_id == partition_id)
    }

    fn claim(&mut self, partition_id: u16) -> Result<usize, CoreError> {
        if let Some(i) = self.find(partition_id) {
            return Ok(i);
        }
        if self.used == P {
            return Err(CoreError::TooManyPartitions {
                partition_id,
                capacity: P,
            });
        }
        let i = self.used;
        self.parts[i] = Part {
            partition_id,
            ..NO_PART
        };
        self.used += 1;
        Ok(i)
    }

    /// The last index applied for `partition_id` (its image's base after
    /// an install; 0 when nothing).
    pub fn cursor(&self, partition_id: u16) -> u64 {
        self.find(partition_id).map_or(0, |i| self.parts[i].cursor)
    }

    /// The term of that index (0 when nothing).
    pub fn last_term(&self, partition_id: u16) -> u64 {
        self.find(partition_id).map_or(0, |i| self.parts[i].term)
    }

    /// Whether entries of `partition_id` are held for an install.
    pub fn holding(&self, partition_id: u16) -> bool {
        self.find(partition_id)
            .is_some_and(|i| self.parts[i].installing || self.parts[i].held)
    }

    /// Entries applied across every partition.
    pub fn applied_count(&self) -> u64 {
        self.applied
    }

    /// Judge a `MSG_COMMITTED_ENTRY` payload. No cursor moves; an entry given
    /// up to an image under way is remembered as gone.
    pub fn next<'a>(&mut self, payload: &'a [u8]) -> Result<Next<'a>, CoreError> {
        let Some(e) = CommittedEntry::decode(payload) else {
            return Err(CoreError::Malformed { len: payload.len() });
        };
        let pid = e.partition_id;
        let (cursor, term) = match self.find(pid) {
            Some(i) => {
                let p = &mut self.parts[i];
                if p.installing || p.held {
                    if e.index <= p.image_index {
                        p.gone = p.gone.max(e.index);
                        return Ok(Next::Duplicate {
                            partition_id: pid,
                            index: e.index,
                        });
                    }
                    return Ok(Next::Hold { partition_id: pid });
                }
                (p.cursor, p.term)
            }
            None if self.used == P => {
                return Err(CoreError::TooManyPartitions {
                    partition_id: pid,
                    capacity: P,
                })
            }
            None => (0, 0),
        };
        if e.index <= cursor {
            return Ok(Next::Duplicate {
                partition_id: pid,
                index: e.index,
            });
        }
        if e.index != cursor + 1 {
            return Ok(Next::Gap {
                partition_id: pid,
                expected: cursor + 1,
                got: e.index,
            });
        }
        if e.term < term {
            return Err(CoreError::TermRegressed {
                partition_id: pid,
                index: e.index,
                term: e.term,
                last_term: term,
            });
        }
        Ok(Next::Apply(e))
    }

    /// The entry [`next`](Self::next) returned as `Apply` is applied: its
    /// partition's cursor moves to it. Anything else is refused unchanged
    /// (an entry that is not the partition's next, or one under hold).
    pub fn applied(&mut self, e: &CommittedEntry<'_>) -> Result<(), CoreError> {
        let i = self.claim(e.partition_id)?;
        let p = &mut self.parts[i];
        if p.installing || p.held || e.index != p.cursor + 1 || e.term < p.term {
            return Err(CoreError::NotNext {
                partition_id: e.partition_id,
                index: e.index,
            });
        }
        p.cursor = e.index;
        p.term = e.term;
        self.applied += 1;
        Ok(())
    }

    /// Set `partition_id`'s base from state the consumer restored itself
    /// (its own persisted state, as of `index`): its next entry is
    /// `index + 1`. Ends any hold.
    pub fn reseed(&mut self, partition_id: u16, index: u64, term: u64) -> Result<(), CoreError> {
        let i = self.claim(partition_id)?;
        self.parts[i] = Part {
            partition_id,
            cursor: index,
            term,
            ..NO_PART
        };
        Ok(())
    }

    /// Judge a frame from `partition_id`'s snapshot-control channel.
    /// `Ok(None)` for a message type that is not part of an image
    /// (requests and durability notices share that channel in some
    /// graphs), and for the frames of an image already passed, bar its last.
    pub fn install<'a>(
        &mut self,
        partition_id: u16,
        msg_type: u8,
        payload: &'a [u8],
    ) -> Result<Option<Install<'a>>, CoreError> {
        match msg_type {
            crate::wire::MSG_APP_SNAPSHOT_RESET => {
                let Some((term, index)) = crate::wire::decode_term_index(payload) else {
                    return Err(CoreError::Malformed { len: payload.len() });
                };
                let i = self.claim(partition_id)?;
                if self.parts[i].passed(index) {
                    return Ok(None);
                }
                if index < self.parts[i].gone {
                    return Ok(Some(self.abandon(i)));
                }
                self.begin(i, term, index);
                Ok(Some(Install::Begin {
                    partition_id,
                    term,
                    index,
                }))
            }
            crate::wire::MSG_APP_SNAPSHOT_CHUNK => {
                let Some((term, index, offset, done, hdr)) =
                    crate::wire::decode_app_snapshot_chunk(payload)
                else {
                    return Err(CoreError::Malformed { len: payload.len() });
                };
                let i = self.claim(partition_id)?;
                if self.parts[i].passed(index) {
                    return Ok(done.then_some(Install::Held {
                        partition_id,
                        base_index: index,
                    }));
                }
                if index < self.parts[i].gone {
                    return Ok(Some(self.abandon(i)));
                }
                let begins = offset == 0;
                if begins {
                    self.begin(i, term, index);
                }
                let p = &mut self.parts[i];
                if !p.installing
                    || p.image_term != term
                    || p.image_index != index
                    || p.next_offset != offset
                {
                    return Ok(Some(self.abandon(i)));
                }
                let body = &payload[hdr..];
                p.next_offset = offset.saturating_add(body.len() as u64);
                if !done {
                    return Ok(Some(Install::Chunk {
                        partition_id,
                        body,
                        begins,
                    }));
                }
                *p = Part {
                    partition_id,
                    cursor: index,
                    term,
                    ..NO_PART
                };
                Ok(Some(Install::Reset {
                    partition_id,
                    base_index: index,
                    base_term: term,
                    body,
                    begins,
                }))
            }
            _ => Ok(None),
        }
    }

    fn abandon<'a>(&mut self, i: usize) -> Install<'a> {
        let p = &mut self.parts[i];
        p.gone = p.gone.max(p.cursor);
        p.installing = false;
        p.held = true;
        Install::Abandoned {
            partition_id: p.partition_id,
        }
    }

    fn begin(&mut self, i: usize, term: u64, index: u64) {
        let p = &mut self.parts[i];
        p.gone = p.gone.max(p.cursor);
        p.installing = true;
        p.held = false;
        p.image_term = term;
        p.image_index = index;
        p.next_offset = 0;
    }
}

impl<const P: usize> Default for CommittedCore<P> {
    fn default() -> Self {
        Self::new()
    }
}
