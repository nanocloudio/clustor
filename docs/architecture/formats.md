# On-disk formats

What clustor writes to disk, byte by byte, and what it does with bytes it
does not recognise. All integers are little-endian. CRC32C is Castagnoli.

Each format has one owner in `modules/common/`, compiled into the module
that writes it and into `clustor_cli`, so a verdict the CLI prints is the
one a booting node reaches. Every layout and name here is part of the
[surface digest](compatibility.md#the-surface-digest): changing one fails
the build until the digest is regenerated. Nothing converts a store: a
build reads the one layout it writes.

| File | Writer | Owner |
|---|---|---|
| [Store markers](#store-markers) | `durability`, `consensus` | `store_marker.rs` |
| [WAL segments](#wal-segments) | `durability` | `wal_frame.rs`, `wal_walk.rs` |
| [Segment floor](#segment-floor) | `durability` | `wal_walk.rs` |
| [Disk reserve](#disk-reserve) | `durability` | `wal_reserve.rs` |
| [Snapshot files](#snapshot-files) | `durability` | `snap_format.rs` |
| [Snapshot pointers](#snapshot-pointer-slots) | `durability` | `snap_format.rs` |
| [Raft metadata](#raft-metadata-slots) | `consensus` | `meta_slot.rs` |
| [Sealed records](#sealed-records) | `durability` with `aead` set | `sealed_record.rs` |

## The rules every format follows

- **A record from another build is refused, not guessed at.** A record
  carries a magic, a format id and zeroed reserved bytes. One that is
  intact but has another format id, or anything in its reserved bytes, was
  written by another build, and the node does not start on it. Every
  format id is 1 and stays 1. A changed layout changes the record's size or
  name, so neither build takes the other's record for its own.
- **A damaged record is told apart from a foreign one** by its CRC, and
  from an absent one by the filesystem answering `NOT_FOUND`. Any other
  answer proves nothing: the node waits and asks again.
- **What is rewritten has two copies.** Raft metadata, the snapshot
  pointer and the seal allocator each have two slots in separate files. A
  write goes to the older one, is fsynced, read back and checked, and only
  then counts. Two slots in one file would not do: they can share a sector
  and tear together. Both files are created, sized and named durably before
  the first record counts, so no later write touches the directory.
- **What is appended is judged by a walk from the start.** The log ends at
  the last frame that checks out.
- **A file exists once its name is durable.** A new file's name is fenced
  (`FS_FSYNC_NAME`) before anything in it is acknowledged.

## Names

`store_names.rs` writes every name. The directory layout puts WAL and
snapshot files in `wal_dir` (default `wal`) and raft metadata in `meta_dir`
(default `raft`). With `root_path` set, for bare-metal FAT32, which has no
directories here and only 8.3 names, everything sits at the root.

| Record | Directory layout | Root layout |
|---|---|---|
| WAL segment | `p<pppp>_<ssssssss>.seg` | `<pp><ssssss>.SEG` |
| Segment floor | `p<pppp>.floor` | `<pp>FLOOR.WAL` |
| Disk reserve | `p<pppp>_reserve` | `<pp>RSRV.WAL` |
| Seal allocator slot | `p<pppp>_seal<k>` | `<pp>SEAL<k>.WAL` |
| Snapshot | `p<pppp>_<iiiiiiii>.snap` | `<pp><iiiiii>.SNA` |
| Snapshot pointer slot | `p<pppp>_snapptr<k>.bin` | `<pp>SPTR<k>.SNA` |
| Raft metadata slot | `meta<k>`, or `p<pppp>/meta<k>` past partition 0 | `RAFT<PPPP>.M<k>` |
| Store markers | `wal.store`, `meta.store` | `WAL.STO`, `META.STO` |

`p` is the partition, `s` the segment number, `i` the snapshot's index, `k`
the slot (0 or 1), in hex: lowercase, except raft's root names. Numbers
longer than the field keep their low digits. A snapshot that would take the
name of the one in use is not written: the next one is. The root layout
gives the partition two digits, so it takes partitions 0 to 255 and refuses
the rest.

## Store markers

Each store directory holds one, written when the store is created. Its
name never changes and its format id does, so a build that keeps records
under other names is noticed instead of finding an empty store.

<p align="center">
  <img src="../diagrams/store-marker.svg"
       alt="The 16-byte store marker: magic CLSM at byte 0, format u16 of 1 at 4, six reserved bytes at 6, crc32c at 12."
       width="920">
</p>

The CRC covers bytes 0 to 11. What each state does to boot is in
[compatibility](compatibility.md#the-store-markers).

## WAL segments

Append-only files, numbered from 1, closed at `segment_bytes` (default
64 MiB). A segment has no header, trailer or index. It is a run of frames:

<p align="center">
  <img src="../diagrams/wal-segment.svg"
       alt="A segment is a run of frames ended by a zero entry_len, with stale bytes after it. A frame is entry_len u32 at byte 0, crc32c u32 at 4, term u64 at 8, index u64 at 16 and the body at 24."
       width="920">
</p>

`entry_len` counts everything after the CRC, 16 to `MAX_ENTRY_LEN` (2,064)
bytes, so a body is at most `MAX_ENTRY_BODY` (2,048). The CRC covers those
same bytes. A zero `entry_len` ends the segment's live data: whatever
follows is stale. It is written after the last frame of a preallocated
segment, and wherever the log is cut.

Replay takes segments in number order and judges each frame:

| Found | Verdict |
|---|---|
| Fewer than 8 bytes left, or a zero `entry_len` | The segment ends cleanly. On to the next |
| `entry_len` over the cap, or past the end of the file | Torn |
| The CRC does not match | Corrupt |
| An index past the next one expected | Gap, unless the node's snapshot holds everything missing. Then the log starts here |
| A valid frame shorter than 24 bytes | Passed over |

A torn, corrupt or gapped frame ends the log. Nothing after it is read, in
that segment or a later one, and if later segments exist the node reports
the loss (`REPLAY_FLAG_SKIPPED`). Before it next appends, the node writes a
zero `entry_len` over the bad frame and removes the later segments, so that
the next replay gets past it. See [lifecycle](lifecycle.md).

Replay finds segments by asking for their names one after another, and
stops after 16 in a row are missing (`REPLAY_GAP_TOLERANCE`).

## Segment floor

Where replay starts looking, since compaction deletes the first segments.

<p align="center">
  <img src="../diagrams/segment-floor.svg"
       alt="The 8-byte segment floor: floor u32 at byte 0, replay_start u32 at 4."
       width="920">
</p>

`floor` is the oldest segment compaction kept. `replay_start` is the one
holding the latest snapshot's index: segments between the two are kept for
readers, but a boot does not need them. Replay starts from the larger. A
4-byte file carries the floor alone, and no file means segment 1. It is
made durable before any segment below it is deleted. It has no CRC: a wrong
floor makes replay miss segments, and the durable index in raft's metadata
then shows the loss.

## Disk reserve

A preallocated file with no content that means anything. It is deleted when
the disk fills, to make room for the snapshot that lets the log be
compacted. See [lifecycle](lifecycle.md).

## Snapshot files

<p align="center">
  <img src="../diagrams/snapshot-file.svg"
       alt="A snapshot file: a 64-byte header (magic, partition, format, term, last_index, last_term, dek_epoch, body_len, membership), the body, then crc32c and the end magic."
       width="920">
</p>

`term` is the term the snapshot was taken in and `last_term` that of its
last entry. `membership` is the configuration as of that entry, in the layout
[raft's metadata](#raft-metadata-slots) shares. The CRC covers the header
and the body. The file is written in one pass with
one fsync at its end, so a file without a good trailer was never finished,
and is not used. A snapshot without application state has an empty body.

The body is the application's. Snapshots cross between nodes as
install frames, which are messages, not files: see
[concepts](concepts.md#6-snapshot).

## Snapshot pointer slots

Which snapshot to boot from.

<p align="center">
  <img src="../diagrams/snapshot-pointer.svg"
       alt="The 32-byte pointer slot: magic SPTR at byte 0, format u16 of 1 at 4, pad at 6, generation u64 at 8, index u64 at 16, reserved at 24, crc32c at 28."
       width="920">
</p>

The CRC covers bytes 0 to 27. Slots are classified as
[raft's](#raft-metadata-slots) are. A slot another build wrote, two damaged
slots stop the boot (`snap_ptr_refused`, `[snap] boot ptr refused reason=…`): the log
alone would lack what the snapshot holds. Otherwise boot tries the valid
slots, highest generation first, and takes the first whose snapshot opens
and checks out.

## Raft metadata slots

<p align="center">
  <img src="../diagrams/raft-metadata.svg"
       alt="The 80-byte metadata slot: magic, format, generation, current_term, voted_for, durable_index, durable_term, membership, cluster_epoch and crc32c. Membership expands to voters, joint_voters, learners and frozen, one byte each, then epoch, config_index and config_term."
       width="920">
</p>

`membership` is a group's configuration. The sets have one bit per replica id, and `joint_voters` is empty outside
a change. `frozen` is 1 while a `FREEZE` is in force and 0 otherwise; any
other value is refused. `config_index` and `config_term` name the log entry
that made the configuration (a membership change, `FREEZE` or `THAW`), so replay passes over the entries up to it. Both are 0 for
the group as it started. A `config_term` of 0 beside an index is a [forced
reconfiguration](lifecycle.md#forced-reconfiguration) its log does not
record yet. An index of `u64::MAX` there means the end of the log, which
the next replay fills in. `epoch` is the cluster epoch the configuration
belongs to, and `cluster_epoch` the one this replica takes part in: the
same, or a later one it joined with an empty log and has yet to replay.

The CRC covers bytes 0 to 75. `durable_index` is how far the log was known
to be durable, and `durable_term` the term of the entry there, from the
WAL's own fsync acknowledgement. It is not the term of the log's tip, which
may name entries that are not on disk and would win elections it should
not. Term and vote are written before they are acted on. The durable index
follows at most 64 entries behind, and tells a later boot that a log now
ending short once reached further.

| Slot | Meaning |
|---|---|
| `Absent` | The open answered `NOT_FOUND` |
| `Valid` | Magic, CRC, format id and pad all check out |
| `Unknown` | Magic and CRC check out, but not the format id or the pad: another build's |
| `Damaged` | Short, the wrong magic, or a failing CRC |

| The pair | Boot |
|---|---|
| Either `Unknown` | Refused |
| Both `Damaged` | Refused: one is written at a time, so this is media damage |
| Any `Valid` | The highest generation |
| One `Damaged`, one `Absent` | Fresh: a torn first write, which no vote depended on |
| Both `Absent` | Fresh |

What a refused node does, and how to recover one, is in
[concepts](concepts.md#3-raft-metadata).

## Sealed records

With `aead` set (1 = ChaCha20-Poly1305, 2 = AES-256-GCM), WAL frames and
snapshot bodies are encrypted. Keys, nonces and rotation are in
[security](security.md#sealed-records), and the exact authenticated data and
key derivation heads `sealed_record.rs`. Names, and the files not listed
here, are as above.

**WAL frame.** Follows the segment rules above, in place of the plain frame.

<p align="center">
  <img src="../diagrams/sealed-wal-frame.svg"
       alt="A sealed WAL frame: a 40-byte header (0xA5, reserved, frame_len, epoch, incarnation, sequence, ct_len), the ciphertext, then a 16-byte tag and crc32c."
       width="920">
</p>

`frame_len` counts from `epoch` to the end. The CRC covers everything
before it. A failing CRC is a torn frame, as above. A frame whose CRC holds
but whose tag does not, whose sequence repeats, or whose key is missing
stops the node: it is not the result of a crash.

**Snapshot body.** The file's header and trailer are unchanged. The body is
a run of chunks, each of at most 4,096 bytes of plaintext:

<p align="center">
  <img src="../diagrams/sealed-snapshot-chunk.svg"
       alt="A sealed snapshot chunk: a 40-byte header (magic FXSC, epoch, generation, chunk, flags, reserved, ct_len), the ciphertext, then a 16-byte tag."
       width="920">
</p>

Bit 0 of `flags` marks the last chunk. A body without one is refused.

**Allocator slots.** Which key epoch and nonce ranges have been used.

<p align="center">
  <img src="../diagrams/seal-allocator.svg"
       alt="The 176-byte allocator slot: magic CLWS, generation, epoch, suite, reserved_through, cluster, partition, replica, oldest_epoch, mark_count and eight marks of an epoch and its first segment, then an HMAC-SHA256 at byte 144."
       width="920">
</p>

The HMAC covers bytes 0 to 143. Each mark names a key epoch still in use
and the first segment under it. A slot naming another cluster, partition or
replica is not this store's.
