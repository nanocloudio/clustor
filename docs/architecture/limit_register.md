# Limit register

The inventory of clustor's deliberate finite bounds: a capacity or semantic
ceiling found in source but absent here is a bug. Every checkable
row's `Symbol` must exist in its `Source` file as a `const` whose
value matches `Value`; a ceiling changed in source without updating
this register is a defect. A `Value` of `—` marks a row that is
documented but not value-checkable (the constant is not written as a
plain integer).

`Capacity` bounds retained work or state, `shape` bounds one message or
record, `semantic` changes the guarantee when exhausted, and `pacing` only
limits work per step. Backpressure bounds are registered because they define
the maximum admitted concurrency and dominate throughput/latency. A ring that
overwrites or drops is not pacing: it is a lossy capacity boundary.

### What is not a row

A constant qualifies when reaching it changes observable behaviour —
something is refused, evicted, dropped, deferred, or answered
differently. Four families of constant do not, and are deliberately
absent so that "absent here is a bug" stays a checkable claim:

- **Wire and on-disk record widths.** `AE_HDR_LEN`, `DURABILITY_PROOF_LEN`,
  `META_SLOT_SIZE`, `SNAP_HDR_LEN` and their kin define a layout; they are
  not ceilings anything can reach. The formats are specified in
  [wire.md](wire.md) and the frame contract in `modules/common/wal_frame.rs`.
- **Caps defined in terms of a registered one.** A constant written as
  an expression over a registered symbol tracks it in source, so a
  second row would create two places to update and one to forget. The
  registered symbol is the row; the derivation belongs in its Reason.
  Current cases: `PENDING_BODY_CAP`, `PROPOSAL_BATCH_CAP`,
  `MEMORY_ENTRY_BODY_CAP`, `PROPOSAL_BUF` and `MSG_BUF` are each
  `wal_frame::MAX_ENTRY_BODY`, and `DEMUX_BUF` is that plus a frame
  header; `CMD_MAX` derives from `ENV_BUF`, `EXPORT_BUDGET` and
  `METRICS_CACHE` from `SAFE_EXPORT_MAX` (via the named
  `METRICS_CACHE_SLACK` delta, kept so the cap has one source rather
  than a second literal), `RESP_BODY_MAX` from the exchange contract
  record's own bounds, `SEND_STAGE_MAX` from
  `ROUTE_FRAME_MAX`, `SR_MAX_CMD` from `SR_MAX_WRAPPED_KEY`, `TR_MAX_CMD`,
  `VB_MAX_CMD`, `FO_MAX_CMD`, `RG_MAX_CMD`, `OP_MAX_CMD`, `AT_MAX_CMD` and `RS_MAX_CMD` from the transport, VIP, failover, region, operation, attachment and reservation command layouts (`TR_WIRE_REPLY_LEN` from the transport reply and its token trailer), the session directory's `CMD_MAX`,
  `SNAP_UNIT_MAX` and `REPLY_MAX` from the registries' own bounds, its
  `CHECK_REQ_MAX` from the arm check's layout carrying `ARM_AUTH_MAX` of
  auth (which mirrors Fluxor's identity contract, so a check Fluxor may
  send is never cut),
  `SNAP_PTR_CANDIDATES` from `SNAP_PTR_SLOTS`, `WAL_PATH_MAX`,
  `SNAP_PATH_MAX` and `META_PATH_MAX` from `STORE_DIR_MAX`, `FWD_FRAME_MAX` (one
  routed install frame the replicator holds) from `XFER_CHUNK_BODY`, and `EXPORT_TAIL_RECORDS`
  and `COMP_STEP_BUCKETS` from histogram bucket counts.
- **Striping and resolution factors.** `DEDUP_SHARDS` picks which of 16
  high-water slots an index consults. Nothing is exhausted at 16; a
  different value changes collision behaviour, not a guarantee.
- **Opcodes, protocol ids, state tags, sentinels and timing.** Message
  and op codes, phase and state tags (`PHASE_*`, `SMOKE_*`, `SR_OP_*`,
  `CACHE_*`), reserved sentinels (`PLACEMENT_UNCHANGED`,
  `FLOOR_SLOT_EMPTY`), format versions, and every interval, TTL,
  timeout or retry cadence measured in milliseconds. A timeout changes
  *when* something happens, not what the deployment can hold; where one
  changes a guarantee it is registered as semantic instead
  (`TRUNCATE_HOLD_TIMEOUTS`, `APP_CAPTURE_TIMEOUT_TICKS`).

Modules outside the replicated substrate — the `consensus_bench` and
`nvme_bench` drivers, `clustor_cli`, `example_consumer` — are also out of
scope. Their bounds are measurement apparatus, not deployment envelope.

## Deliberate caps

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Snapshot chunk per channel frame | `MAX_CHUNK_BODY` | modules/app/durability/snapshot.rs | 4096 | Wire pacing: one install-transfer chunk per frame; totals are unbounded because the stream is chunked. |
| Retention-floor table (distinct kpg ids) | `RETENTION_FLOOR_SLOTS` | modules/app/durability/wal.rs | 64 | Fail-closed: the compile-time ceiling of the table; the `floor_slots` param (default `FLOOR_SLOTS_DEFAULT` = 32) picks how many are used. A floor arriving for a kpg the table cannot hold sets the overflow latch, and while it is set the lowest floor answers 0, so compaction retires nothing. Evicting a slot instead would widen the compaction window past a live floor. The latch clears itself once a whole `floor_republish_ms` passes with no floor going unrecorded; publishers release floors with `u64::MAX` (`FLOOR_RELEASE`). |
| Floor republish period default | `FLOOR_REPUBLISH_MS_DEFAULT` | modules/app/durability/wal.rs | — | Semantic; typed value 5000 (`u16`, ms). Default of `floor_republish_ms`, the period within which every floor publisher re-sends its floor; an overflowed table settles after one such period with nothing unrecorded. |
| Command body through the replica facade | `MAX_COMMAND_BYTES` | modules/common/replica_facade.rs | 2048 | Policy: clustor orders metadata, not bulk; larger bodies are refused with `ProposeError::CommandTooLarge`. It is `MAX_ENTRY_BODY` by definition, so the facade and raft refuse the same bodies (see interaction note below). |
| WAL entry body | `MAX_ENTRY_BODY` | modules/common/wal_frame.rs | 2048 | Frame contract: an oversize AppendEntries entry is refused as structurally invalid, and replay treats a larger length as a torn frame. |
| Channel envelope payload | `MAX_PAYLOAD` | modules/common/wire.rs | — | The envelope's u16 length field caps payloads at 0xFFFF; every encoder refuses rather than truncates. |
| Replicas per partition | `MAX_NODES` | modules/common/types.rs | 7 | Topology policy: `voter_count` is clamped at init and higher replica ids are dropped. |
| Partition Raft Groups per `consensus` instance | `K_MAX` | modules/app/consensus/mod.rs | 64 | Capacity: compile-time slot array bound. Hosting K groups in one instance keeps the graph's edge count independent of K; the live count comes from the `partitions` param, clamped to `1..=K_MAX` and held in `active_slots`. A graph asking for more gets the ceiling rather than a silent misroute. Slot state is allocated at `K_MAX` whatever `active_slots` is, so the module-state cost is paid unconditionally and is what bounds this number, not the port budget. |
| Partition Raft Groups per `durability` instance | `K_MAX` | modules/app/durability/mod.rs | 64 | Capacity: mirrors the `consensus` ceiling, and must — a K>1 engine wired to K separate durability instances multiplies edges just the same. Each slot carries a full `wal::Wal`, so `WAL_FOOTPRINT_BUDGET` is a PER-SLOT figure and the module's state is K multiples of it. |
| Partition ids a root-layout store names | `ROOT_LAYOUT_PARTITIONS` | modules/common/types.rs | 256 | Semantic: `root_path = 1` names files by two hex digits of partition id, so ids 256 and above would collide with 0..255. Refused at construction (a hosted range reaching past 255) and at runtime activation (logged, counted in `slot_activations_refused`), never a collision. The directory layout (`root_path = 0`) names four hex digits and is unbounded here. |
| Queued frames per slot inbox | `INBOX_DEPTH` | modules/common/frame_inbox.rs | 16 | Backpressure, not loss: the demux holds an unplaceable frame in its per-channel `carry` and stops draining that channel until the inbox has room, so pressure propagates upstream instead of dropping a frame. Components drain up to 16 frames per step, so a full inbox is one step's work. |
| Per-module frame arena | `ARENA_BYTES` | modules/app/consensus/mod.rs | — | Capacity; typed value 262144 (`256 * 1024`, `u32`). Backs the per-slot inboxes so queued frames cost heap in proportion to what is actually in flight, rather than `K * INBOX_DEPTH * MAX_FRAME` of fixed module state. Exhaustion is backpressure — the demux keeps holding the frame and retries — and is counted in `arena_exhausted`. Without the arena export the kernel grants no heap and every push fails closed. |
| Per-module frame arena | `ARENA_BYTES` | modules/app/durability/mod.rs | — | Capacity; typed value 262144. Same role and exhaustion contract as the `consensus` arena. |
| Follower log-matching term ring | `TAIL_TERM_RING` | modules/app/consensus/raft.rs | 64 | Capacity: recent `(index → term)` for follower-side log matching and Raft §5.3 conflict repair. Only the uncommitted tail can diverge, and it is bounded by `MAX_UNCOMMITTED_INFLIGHT` (48), so the ring covers every index a conflict check can legitimately target; indices at or below `commit_index` are trusted without a ring hit. It must stay above the uncommitted window — the two move together. |
| Commit-latency timestamp ring | `COMMIT_TS_RING` | modules/app/consensus/raft.rs | 64 | Capacity, observability only: append→commit timestamps for the commit-latency histogram. A wrap before commit drops that sample; an equality check keeps a wrapped slot from being attributed to the wrong entry. |
| Leader ReadIndex probes in flight | `MAX_INFLIGHT_PROBES` | modules/app/consensus/raft.rs | 32 | Local and follower-forwarded reads share the table. A full probe table answers unconfirmed (a forwarded read gets a refusing `MSG_READ_INDEX_RESP`), and the read is rejected to the caller for retry. |
| Follower reads forwarded to the leader | `MAX_INFLIGHT_PROBES` | modules/app/consensus/raft.rs | 32 | A full forward table refuses the read at once, retryably; an outstanding forward is refused at its 1500 ms deadline or on any term/leader change. |
| Admin ops forwarded to the leader | `ADMIN_FWD_SLOTS` | modules/app/consensus/raft.rs | 4 | Capacity: leader-only admin ops (membership, transfer) a follower forwarded and has not heard back about. A full table answers the next one `ADMIN_STATUS_NOT_LEADER` at once (retryable); an ask unanswered past `ADMIN_FWD_DEADLINE_MS` is answered the same. |
| Forwarded admin op deadline | `ADMIN_FWD_DEADLINE_MS` | modules/app/consensus/raft.rs | — | Semantic; typed value 2000 (`u64`, ms). Every op that travels this way is idempotent at the leader, so the retry a NOT_LEADER invites is safe even when the lost answer was an OK. |
| Admin answers waiting for their port | `OWED_ANSWERS` | modules/app/operations/admin.rs | 16 | Backpressure, lossless: admin answers (`responses` / `admin_answers`) the port had no room for, oldest first. While full, the admin component takes no further command or apply acknowledgement, so no command loses its outcome. |
| Follower writes forwarded to the leader | `FWD_WINDOW` | modules/app/consensus/raft.rs | 16 | Backpressure, lossless: response-owed writes a follower has forwarded and not yet answered, per group, as a sliding window over its forward sequence. A full window leaves the next proposal on its channel. The leader keeps a record of the same width per origin replica (`FwdSeen`), so every forward a follower can still ask about is in it; widening one without the other lets a query outrun the record. |
| Forward status re-ask period | `FWD_QUERY_MS` | modules/app/consensus/raft.rs | — | Pacing; typed value 250 (`u64`, ms): how often an unanswered forward is asked after, at the leader it was sent to. The answer rides a best-effort rpc write; this is what recovers a lost one without proposing the write again. |
| Forwarded write deadline | `FWD_DEADLINE_MS` | modules/app/consensus/raft.rs | — | Semantic; typed value 4000 (`u64`, ms): past it, a forward no node that led its term could answer for is refused `CLIENT_REJECT_OUTCOME_UNKNOWN` (it may still commit). Below the proposers' own reclaim windows (the directory's 10 s `PENDING_TTL_MS`, the gateway's 30 s `CORR_TTL_MS`), so the proposer hears an outcome before it gives up. |
| No-leader write hold | `NO_LEADER_HOLD_MS` | modules/app/consensus/raft.rs | — | Semantic; typed value 8000 (`u64`, ms), or two election timeouts if longer. A response-owed write on a node with no leader waits on its channel this long — through a boot-time formation or a split-vote election — and is proposed if a leader appears; past it, it is refused NOT_LEADER. Below the directory's 10 s `PENDING_TTL_MS`, so the proposer hears the refusal. |
| Terms a forward record speaks for | `LED_TERMS` | modules/app/consensus/raft.rs | 4 | Capacity: the terms this node led since boot whose forwards it can still answer "never appended" for. A query about an older term is answered unknown, which the asker turns into OUTCOME_UNKNOWN at its deadline — conservative, never a false "not appended". |
| Pending linearizable reads at apply | `PENDING_READ_SLOTS` | modules/app/consensus/apply.rs | 16 | A full queue evicts the oldest read with an explicit client reject, so the submitter fails closed. |
| Pending committed-entry bodies at apply | `PENDING_ENTRY_SLOTS` | modules/app/consensus/apply.rs | 64 | Capacity/backpressure: sized above the 48-entry uncommitted window so committed bodies are not evicted before apply. Changing either side requires a joint review. |
| Coalesced proposals per WAL entry | `MAX_BATCH_PROPOSALS` | modules/app/consensus/raft.rs | 256 | Shape/pacing: caps correlation records in one proposal batch; remaining proposals wait for another step. The byte cap normally binds first. |
| Uncommitted leader entries | `MAX_UNCOMMITTED_INFLIGHT` | modules/app/consensus/raft.rs | — | Typed value 48. Raft stops pulling proposals until commit advances; this is the principal quorum-latency throughput window. It must stay at or below apply and tail-ring capacity. |
| WAL-unacknowledged entries | `MAX_WAL_UNACKED` | modules/app/consensus/raft.rs | — | Typed value 256. Raft stops admission when the WAL falls behind; a stalled WAL becomes backpressure rather than unbounded divergence. |
| Pending WAL requests in replicator | `MAX_PENDING_WAL_REQS` | modules/app/consensus/replicator.rs | 16 | Backpressures further work while WAL request/reply state is occupied. |
| Catch-up resend window | `CATCHUP_WINDOW` | modules/app/consensus/replicator.rs | — | Pacing; typed value 8 entries. What a NACK re-ships to a lagging peer in one round: enough to keep its stream pipelined while the leader appends hundreds a second (one entry per round trip never caught up), bounded so a NACK never re-ships the whole tail. Past it the peer NACKs again and is fed the next window. |
| Configuration entries above the base | `CFG_LOG` | modules/common/wire_config.rs | 16 | Shape: Raft takes one membership change at a time, so all but the newest one or two are committed; when the list is full the oldest is folded into the configuration base. Nothing is refused. |
| Shard-ownership override map | `SHARD_MAP_MAX_ENTRIES` | modules/common/wire_shards.rs | 256 | Wire contract: the producer never emits a larger map, because a consumer that dropped the tail would resolve those shards to their baseline owner while other nodes used the override — split ownership. Quantum's `edge_routing_core::MAX_SHARD_OVERRIDES` is sized to match. |
| ReadIndex seam queue | `PROBE_QUEUE_SLOTS` | modules/app/consensus/seam.rs | 8 | Pacing, lossless: the E7 request and E8 reply queues between apply and Raft. Apply takes a read off its channel only when its probe fits E7 and a pending slot is free, so a full queue is backpressure to the reader, never a read served at a submission-time horizon. A reply that finds E8 full waits in Raft's reply backlog and moves in at the next step. |
| ReadIndex replies Raft may owe apply | `PROBE_REPLIES_OWED_MAX` | modules/app/consensus/raft.rs | — | Typed value `2 * MAX_INFLIGHT_PROBES` (64): local probe slots plus forwarded reads plus queued and backlogged replies. Raft takes no further read off E7 while this many are owed, which is what keeps the reply backlog (this size) from ever overflowing: every read it took gets its confirmation or refusal, none is dropped into the 5 s timeout. |
| Client correlation ids in flight | `CORR_RING` | modules/app/gateway/codec.rs | 64 | Lossy capacity: correlation ids held between proposal submission and commit. Overflow evicts the oldest entry; that client's response is then dropped and counted. Fail-open by design — a dropped response never becomes a misrouted one. |
| Assigned-index → connection map | `IDX_RING` | modules/app/gateway/codec.rs | 64 | Lossy capacity: `wal_index → conn_id` for committed proposals, same eviction and drop-not-misroute contract as `CORR_RING`. |
| Recently applied positions at the codec | `APPLIED_RING` | modules/app/gateway/codec.rs | 64 | Capacity: `(partition, index, term)` of the last committed responses, so an assignment that arrives after its entry applied (a forwarded write answered by a later status query) is answered at once — committed, or superseded (NOT_LEADER). One older than the whole ring is answered OUTCOME_UNKNOWN rather than left to the TTL. |
| Codec answers waiting for the surface | `OWED_REPLIES` | modules/app/gateway/codec.rs | 16 | Backpressure: refusals and immediate answers the codec resolved off the assignment port. A full queue stops the codec reading that port, so nothing it resolved is dropped. |
| Admin commands awaiting their applied record | `CMD_RING` | modules/app/operations/admin.rs | 16 | Lossy capacity: in-memory predecessors for admin ops in flight through replication. The supported op set is double-apply-safe by construction (FREEZE→FREEZE, etc.), so a lost predecessor at worst re-applies an idempotent op. |
| Concurrent partition migrations | `MAX_ACTIVE` | modules/app/control_plane/migration.rs | 1 | Semantic: one slot is the enforceable form of MIG-SERIAL. Concurrent migrations across disjoint groups need a per-group lock first — a control-plane design step, not a larger array here. |
| Conflict-repair truncation hold | `TRUNCATE_HOLD_TIMEOUTS` | modules/app/consensus/raft.rs | — | Semantic; typed value 3 (election timeouts). While held, the node NACKs every AppendEntries, refuses candidacy and suspends the no-op. A WAL that never answers — latched failure, unopenable segment, only one direction of the pair wired — would otherwise take the node out of replication permanently, so the request is abandoned at this bound. Wide enough that ordinary fsync latency and a re-sent request never reach it. |
| Non-voter auto-promotion lag | `VOTING_LAG_THRESHOLD` | modules/app/consensus/replicator.rs | — | Semantic; typed value 64 entries. How far behind a non-voting peer may be before it promotes to voting, which is when its `match_index` starts counting toward quorum. Smaller completes a joint transition sooner; larger biases toward "the new voter is genuinely caught up". |
| Cached small HTTP envelopes | `ENVELOPE_CACHE` | modules/app/operations/http.rs | 1024 | Shape: bounds the cached `/readyz` and `/why` envelopes, which carry a single status byte. |
| `/status` text | `STATUS_MAX` | modules/app/operations/http.rs | 4096 | Shape: one line per partition, rendered on request. A node whose partitions do not fit (about twenty ordinary lines) ends the text with `truncated=1`; `/readyz` still answers for them all. |
| Snapshot verify read granularity | `SNAP_VERIFY_CHUNK` | modules/app/durability/snapshot.rs | 1024 | Shape: read granularity for the finalise-time CRC pass and the boot-time integrity check. A stack buffer, not module state — snapshot bodies are streamed, never held whole. |
| Session-directory snapshot chunk | `SNAP_CHUNK` | modules/app/session_directory/mod.rs | 1024 | Shape: export chunk body. The image streams one record per live slot per namespace (~300 bytes a session, ~230 a flow, ~1.2 KiB a VIP binding) plus the timing section, so an idle rig exports in one chunk and a profile-sized export spans steps; the staging buffer is one chunk plus one unit, independent of the profile. |
| Peer authority | `PEER_AUTHORITY_MAX` | modules/app/peer_router/mod.rs | 64 | Shape: the longest `host[:port]` a `peerN` parameter carries. A 63-byte DNS label with a port fits, which is the longest single label the wire allows; a longer value leaves that peer unconfigured rather than truncated, because a prefix of a name is a different host. One buffer per peer in module state, so the cost is `MAX_NODES × 64` B. |
| Peer key fingerprint | `PEER_FP_MAX` | modules/app/peer_router/mod.rs | 32 | Shape: longest key fingerprint `MSG_PEER_IDENTITY` carries (SHA-256). |
| Peer/client connection staging | `BUF_SIZE` | modules/app/peer_router/mod.rs | 8192 | Shape: per-connection staging, pinned to fluxor's `CHANNEL_BUFFER_SIZE` — nothing larger can transit a channel. Undersizing this drops frames silently at every hop (`channel_read_msg` discards oversized payloads, encoders return 0): followers wedge on the replication path and clients time out on the response path. |
| `/metrics` export staging | `EXPORT_BUF_LEN` | modules/app/operations/telemetry.rs | 8192 | Capacity: one full channel ring. `SAFE_EXPORT_MAX` is the byte budget actually applied when building the payload, so an export always fits one atomic frame. |
| WAL replay-complete handshake attempts | `REPLAY_REEMIT_MAX_ATTEMPTS` | modules/app/durability/wal.rs | — | Semantic; typed value 256. `MSG_WAL_REPLAY_COMPLETE` is re-emitted on a cadence rather than once, because a lone message written before raft's first pump can be missed across the SPSC bridge. raft ignores duplicates, so re-emission is idempotent — but after the last attempt the handshake stops, and a raft that still has not consumed it stays `awaiting_replay` with proposal intake wedged. |
| Disk reserve floor | `RESERVE_FLOOR_BYTES` | modules/app/durability/wal_reserve.rs | — | Semantic; typed value `1 << 20` (1 MiB). The smallest reserve made; the size is `max(disk_reserve_bytes, floor, 2 × last snapshot body)`. A snapshot larger than the reserve in place is logged (`[wal] reserve below snapshot`): the next disk-full recovery may not have room for it. |
| Released-reserve wait | `REMAKE_AFTER_MS` | modules/app/durability/wal_reserve.rs | — | Semantic; typed value 10 000 (`u64`, ms). After a disk-full release the reserve is made again once a snapshot lands, or after this long without one (nothing new to snapshot: compaction already freed what it can). Appends stay held until it is back. |
| Disk-full snapshot re-trigger | `TRIGGER_MS` | modules/app/durability/wal_reserve.rs | — | Semantic; typed value 1000 (`u64`, ms). While the disk is full no rotation comes to fire a snapshot, and one trigger can be deferred, so it is re-fired on this cadence. |
| Reserve creation retry | `RETRY_MS` | modules/app/durability/wal_reserve.rs | — | Semantic; typed value 1000 (`u64`, ms). Pause after a failed reserve creation (`NO_SPACE` included). |
| Disk-full signal re-send | `NO_SPACE_RESEND_MS` | modules/app/durability/wal.rs | — | Semantic; typed value 1000 (`u64`, ms). `MSG_WAL_NO_SPACE` is sent on every change and re-sent on this cadence while full, since one frame can be lost across the bridge. |
| WAL replay segment-gap tolerance | `REPLAY_GAP_TOLERANCE` | modules/common/wal_walk.rs | — | Semantic; typed value 16. Consecutive missing segment sequence numbers replay probes before declaring the log ended, which bounds startup cost on an empty WAL. It covers INTERIOR gaps left by compaction. The leading-gap case — a long-lived log whose first surviving segment sits far past seq 1 — is not left to this budget: replay consults the persisted floor sidecar once per pass and starts from it, because exhausting the miss budget before reaching the survivors would orphan the whole durable log. |
| App-snapshot capture wait | `APP_CAPTURE_TIMEOUT_TICKS` | modules/app/durability/snapshot.rs | — | Semantic; typed value 2000 (~2 s at the rig's 1 ms tick). On expiry the capture is abandoned and counted in `app_captures_timed_out`, so a wedged app costs one rotation's snapshot rather than stalling the snapshot engine. |
| Admin envelope staging | `ENV_BUF` | modules/app/operations/admin.rs | 1024 | Shape: every envelope staging buffer in the admin component, matching the 1 KiB channel-message scratch. The longest command it can carry is `CMD_MAX = ENV_BUF - 12`, because the replicated form prepends `ADMIN_MAGIC` (8) and `command_id` (4) inside the same buffer. |
| HTTP request body accepted | `MAX_EXT_BODY` | modules/app/operations/http.rs | 1024 | The exchange `Collector`'s body bound: a larger body, inline or across BODY records, is answered 413, never truncated. Wire-side body/connection bounds are wave's (`max_body_kib`, per-target slot tables). |
| HTTP request target accepted | `MAX_EXT_TARGET` | modules/app/operations/http.rs | 256 | Path and query. A longer target is answered 413 by the collector; every route this surface serves is far shorter. |
| HTTP forwarded request meta | `MAX_EXT_META` | modules/app/operations/http.rs | 2048 | The exchange meta the server forwards is collected and read past; larger meta is answered 413. |
| Exchanges collected at once | `REQ_SLOTS` | modules/app/operations/http.rs | 4 | Capacity: a slot is held from a request HEAD until the request is whole and handed over — at once for an inline body, at the last BODY record otherwise. A HEAD arriving with none free is answered 503 rather than held unanswered, and a body that never finishes ages out at `REQ_BODY_TIMEOUT_MS` with 408. |
| Concurrent HTTP `/propose` requests | `HTTP_INFLIGHT` | modules/app/operations/http.rs | 64 | Slot exhaustion answers 503 "propose queue unavailable". |
| HTTP admin exchanges waiting on outcomes | `ADMIN_INFLIGHT` | modules/app/operations/http.rs | 8 | Capacity: a `POST /admin/<op>` holds a slot until its outcome answers it. With none free the request is answered 503 `admin busy` before its command is routed, so no op runs with no one to tell. |
| HTTP admin outcome wait | `ADMIN_TIMEOUT_MS` | modules/app/operations/http.rs | — | Semantic; typed value 5000 (`u64`, ms). an admin exchange with no outcome by then is answered 504 `admin outcome unknown` and its slot freed; the op may still apply, and a late outcome is dropped. |
| HTTP-origin admin answers awaiting the surface | `HTTP_ANSWERS` | modules/app/operations/admin.rs | 16 | Backpressure, lossless: admin outcomes for HTTP-origin commands, handed to the http component each step. While full they stay in `OWED_ANSWERS`, which then holds the admin component's intake. Twice `ADMIN_INFLIGHT`, leaving room for outcomes that arrive after their exchange timed out (the surface drops those). |
| Admin op body via HTTP | `ADMIN_BODY_MAX` | modules/common/http_admin.rs | 1021 | Capacity: the 1 KiB `admin_env` staging buffer less the 3-byte envelope header (`conn_id:u16 LE` + `op_code`). An oversize admin POST is answered 503 before any work is staged, and counted in `admin_dropped`. |
| Volatile WAL retention window | `VOLATILE_RETENTION_SLOTS` | modules/app/durability/wal.rs | — | 256 on the `volatile` build, 64 on `volatile_64`, 1024 on `volatile_1024`. Lossy capacity: how far back a volatile replica can serve a random-access refetch. Sizes both WAL rings on that variant, so it is also the knob that sets its module-state cost (2064 B per slot). An index below the floor answers NOT_FOUND and escalates to snapshot install. |
| Retained proposal bodies | `MEMORY_RING_SIZE` | modules/app/durability/wal.rs | — | Variant-dependent: `VOLATILE_RETENTION_SLOTS` on a volatile build, 1 on a disk build, which never populates the ring (`no_fs`, its only write gate, is never set there). |
| WAL entry-location map | `ENTRY_LOC_RING_SIZE` | modules/app/durability/wal.rs | — | Variant-dependent lossy capacity: 8192 on a disk build, `VOLATILE_RETENTION_SLOTS` on a volatile one. On disk an index below the floor still resolves through a bounded segment scan, so the bound is not a recovery ceiling; on volatile there are no segments to scan and the floor is the retention edge. |
| WAL staged write batch | `WRITE_BUF_SIZE` | modules/app/durability/wal.rs | 16384 | Capacity, sized to hold `group_max_pending=4` full frames so a group becomes one provider write rather than merely a grouped fsync. A frame that does not fit the REMAINING space flushes the batch first, and is stashed for the next step if the flush cannot drain. A frame larger than the whole buffer is a hard mis-sizing: it is refused and counted in `write_errors` rather than stashed, because retrying it would spin. `MAX_ENTRY_LEN` (2064) keeps that branch unreachable in a correctly composed graph. |
| `Wal` module-state footprint | `WAL_FOOTPRINT_BUDGET` | modules/app/durability/wal.rs | — | Variant-dependent compile-time assertion, not a runtime ceiling: 320 KiB on a disk build, 72 KiB and 2,112 B per retained entry on a volatile one (204 KiB, 600 KiB and 2.1 MiB for the three), each a little above the actual size. Module state comes from `module_state_size()` rather than BSS, so a ring re-inflated past the budget fails the build instead of silently costing every replica half a megabyte. |
| `Raft` state footprint | `RAFT_FOOTPRINT_BUDGET` | modules/app/consensus/raft.rs | — | Compile-time assertion like the WAL's, held once per hosted group: 40 776 B today. |
| `Repl` state footprint | `REPL_FOOTPRINT_BUDGET` | modules/app/consensus/replicator.rs | — | Compile-time assertion like the WAL's, held once per hosted group: 9 792 B today. |
| `Apply` state footprint | `APPLY_FOOTPRINT_BUDGET` | modules/app/consensus/apply.rs | — | Compile-time assertion like the WAL's, held once per hosted group: 9 256 B today. |
| `Snapshot` state footprint | `SNAPSHOT_FOOTPRINT_BUDGET` | modules/app/durability/snapshot.rs | — | Compile-time assertion like the WAL's, held once per hosted group: 22 536 B today. |
| `peer_router` state footprint | `STATE_FOOTPRINT_BUDGET` | modules/app/peer_router/mod.rs | — | Compile-time assertion like the WAL's, nearly all of it the `MAX_CONNS` table: 3 609 144 B today. |
| `gateway` state footprint | `STATE_FOOTPRINT_BUDGET` | modules/app/gateway/mod.rs | — | Compile-time assertion like the WAL's, mostly its frame buffers: 14 824 B today. |
| `operations` state footprint | `STATE_FOOTPRINT_BUDGET` | modules/app/operations/mod.rs | — | Compile-time assertion like the WAL's, mostly its frame and export buffers: 94 656, and 44 680 without HTTP B today. |
| `session_directory` state footprint | `STATE_FOOTPRINT_BUDGET` | modules/app/session_directory/mod.rs | — | Compile-time assertion like the WAL's, one per profile: 144 KiB, 8 MiB (`pi5`), 144 MiB (`server`). |
| WAL durability-fence ring | `FENCE_RING_MAX` | modules/app/durability/wal.rs | 8 | `fence_depth` is clamped to this capacity. A full ring delays issue/acknowledgement; it must not overwrite an unacknowledged fsync fence. |
| WAL term boundaries | `TERM_BOUNDARIES` | modules/app/durability/wal.rs | 32 | Capacity: the first index of each of this many recent terms, so the term of an index that has left the location ring is still known — what an install clamped to a lagging commit index needs. A term changes only at an election, so 32 covers 32 leader changes; past that, a clamped install waits for commit to move. |
| WAL segment starts | `SEGMENT_STARTS` | modules/app/durability/wal.rs | 64 | Capacity: the first index of each of this many recent segment files, so a walk for an index below the location ring opens the segment holding it rather than the oldest retained one. Past it, an older index walks from the retained floor: correct, slower. |
| Sealed-WAL live key epochs per group | `MAX_MARKS` | modules/common/sealed_record.rs | 8 | Capacity (sealed WAL only): the allocator state records the first segment of each epoch still named by a retained segment. A rotation that would need a ninth is refused and counted in `rotations_refused`; the WAL keeps sealing under the current epoch until compaction retires one — except when the allocator is stale, where appends are held (fail-closed) because the current epoch may repeat a nonce. |
| Sealed-WAL incarnation reservation stride | `INCARNATION_STRIDE` | modules/app/durability/wal_seal.rs | — | Semantic; typed value 64. Incarnation counters are reserved durably this many at a time, so one allocator-state write covers 64 segment opens or truncations. A restart abandons the unused rest of a range; the counter never wraps (exhaustion asks for a new epoch). |
| Older-epoch masters held open for reading | `MASTER_CACHE` | modules/app/durability/wal_seal.rs | 4 | Capacity: vault handles for epochs other than the current one, opened on demand by replay, read-back and the scan. A fifth evicts (destroys the handle of) the lowest epoch; the persisted master is untouched and reopens on next use. Bounds the vault slots one group holds to current + 4 + two derived keys. |
| Replay's incarnation-reappearance window | `SEEN_INCARNATIONS` | modules/app/durability/wal_seal.rs | 16 | Lossy detection capacity: replay remembers the last 16 incarnations it walked past to catch one reappearing in a later segment (a nonce-domain conflict). Older ones are forgotten; the allocator's never-reuse rule, not this window, is the guarantee. |
| Raft metadata copies | `META_SLOTS` | modules/common/meta_slot.rs | 2 | Two alternating metadata records provide recoverable publication; this is redundancy policy, not user capacity. |
| Snapshot pointer copies | `SNAP_PTR_SLOTS` | modules/common/snap_format.rs | 2 | Two alternating pointer records provide recoverable publication; this is redundancy policy, not user capacity. |
| State directory named by a param | `STORE_DIR_MAX` | modules/common/store_dir.rs | 128 | Shape: the longest `wal_dir` (durability) or `meta_dir` (consensus), once trailing `/` are dropped. A longer value — like one with a `..` component, a NUL, `/` alone, or any value beside `root_path = 1` — fails the module's construction rather than placing state elsewhere. Every path a module builds is this directory plus its own name, so the path staging buffers derive from it: `WAL_PATH_MAX` and `SNAP_PATH_MAX` are `STORE_DIR_MAX + 32` (the longest name, `p<NNNN>_snap_<NNNNNNNN>.bin` with a pointer's slot digit, is 24 bytes), `META_PATH_MAX` is `STORE_DIR_MAX + 16` (`/p<NNNN>/meta<slot>`, 12); a builder writes the whole path or none of it, never a truncated name. The longest path, 152 bytes, sits inside the platform fs contract's 255. |
| Concurrent peer + client connections | `MAX_CONNS` | modules/app/peer_router/mod.rs | 16384 | A full connection table drops the accept; overflow clients never complete a handshake. This is the FIRST ceiling every client connection meets, so it must stay at or above the broker-side per-protocol tables it fronts (quantum's `protocol` MAX_CONNS / KCONNS / ACONNS) — a smaller value here silently caps the broker whatever those tables allow. Sized for a 7-node cluster's peer links plus a 10k-client broker. A `Conn` is 72 B and holds no payload buffer, so per-connection BYTES live in the protocol modules — but the table is 1152 KiB of module state at this size, paid whether or not a client ever connects, which makes it the peer_router's dominant fixed cost. Hard ceiling 65536: the slot index is the app-facing `wire::ConnId` (u16). |
| Transport conn-id reverse index | `CONN_ID_SPACE` | modules/app/peer_router/mod.rs | 65536 | Envelope, not a reachable ceiling: transport conn ids are u16, so `slot_by_conn` is sized to the whole id space and every per-frame conn-id lookup is O(1) rather than a walk of the table. It is a FLAT 128 KiB of module state independent of `MAX_CONNS` — raising `MAX_CONNS` does not move it, and lowering `MAX_CONNS` does not recover it. |
| Routed peer/client frame | `ROUTE_FRAME_MAX` | modules/app/peer_router/mod.rs | 4096 | Oversized frames are dropped and counted. All gateway/peer copies must share this bound; undersizing any hop wedges replication or times out clients. |
| Identity reports awaiting their connection | `AWAITING_IDENTITIES` | modules/app/peer_router/mod.rs | 16 | Lossy capacity: a full table drops its oldest report, counted, and that connection opens with no identity — refused wherever one is required. Reports wait at most `peer_policy::AWAIT_MS`. |
| Queued identity revokes | `REVOKES_MAX` | modules/app/peer_router/mod.rs | 64 | Lossy capacity, safe by construction: a slot's next connection delivers its own identity before any of its frames, so a dropped revoke costs rbac a table entry, never a grant. |
| Re-keyed identity fingerprint | `PEER_IDENTITY_FP_MAX` | modules/common/wire.rs | 32 | Shape: one SHA-256, the only fingerprint the transport reports. |
| Portable install frame body | `XFER_CHUNK_BODY` | modules/common/wire.rs | 2048 | Shape: the most state one frame of a peer's portable snapshot transfer carries. An install frame must arrive whole through every hop's carry bound (`MAX_ENTRY_BODY` + 64), header included; the app's export chunks are sized to it, so durability relays chunk for frame. |
| Per-partition output ports per router | `MAX_LOCAL_PARTITIONS` | modules/app/partition_router/mod.rs | 4 | Capacity: one untagged + one tagged port per partition, so 2N channels against fluxor's port budget. It bounds PORTS, not partitions — `pick_chan` falls back to port 0 for a partition without its own port, and the envelope's partition id is what the multi-slot engine demuxes on. |
| Partitions a router will route to | `MAX_ROUTED_PARTITIONS` | modules/app/partition_router/mod.rs | 64 | Capacity: tracks the engine's `K_MAX`, and `num_partitions` is clamped to it at init. Deliberately not clamped to the port count — that would silently give a graph asking for 64 partitions four groups and leave sixty idle. |
| Node-set identifier width | `NODE_SET_CAPACITY` | modules/common/types.rs | — | Typed value 8. This is the bitset envelope; active voters remain capped at `MAX_NODES` (7). |
| Consumer facade default in-flight requests | `DEFAULT_INFLIGHT_CAPACITY` | modules/common/replica_facade.rs | 64 | Per-consumer backpressure table. Callers may select another capacity but must size correlation state and retry policy together. |
| Exactly-once window per proposer | `WINDOW` | modules/common/dedup_core.rs | 64 | Shape: the dedup table keeps a high-water mark plus a 64-bit map per proposer, so a proposer never has more than 64 commands between its oldest unfinished one and its newest. `proposer_core::Outbox::submit` refuses `SubmitError::Window` past it; an entry further ahead is judged `Expired`, never applied. The number of proposers a table holds is the consumer's `Dedup<N>`; at a full table the proposer whose last applied entry is oldest is evicted, and its later entries are `Expired`. |
| Session arena, RP2350 profile | `SR_PROFILE_RP2350` | modules/common/session_registry.rs | 64 | Capacity: the `rp2350` variant's static arena; a BIND past the admitted count is refused `SR_ST_NO_CAPACITY`. The `profile` parameter admits at most the variant's arena. |
| Session arena, Pi 5 profile | `SR_PROFILE_PI5` | modules/common/session_registry.rs | 4096 | Capacity: the `pi5` variant's arena, one group's share of the Pi 5 paired-anchor envelope. |
| Session arena, server profile | `SR_PROFILE_SERVER` | modules/common/session_registry.rs | 65536 | Capacity: the `server` variant's arena, one group's share of the server envelope. |
| Deadline index, RP2350 profile | `SR_DEADLINES_RP2350` | modules/common/session_registry.rs | 128 | Capacity: two deadlines per session (a key TTL and a transfer grant), partitioned per owner so neither starves the other; a `KEY_PUT` or `GRANT_TRANSFER` whose deadline cannot register fails `SR_ST_DEADLINE_CAPACITY` without creating its object. |
| Deadline index, Pi 5 profile | `SR_DEADLINES_PI5` | modules/common/session_registry.rs | 8192 | As above, sized to the Pi 5 arena. |
| Deadline index, server profile | `SR_DEADLINES_SERVER` | modules/common/session_registry.rs | 131072 | As above, sized to the server arena. |
| Standbys per protected flow | `TR_MAX_STANDBYS` | modules/common/transport_registry.rs | 3 | A BIND listing more is refused at encode and `TR_ST_INVALID` at apply; the reported fault tolerance is the number of current standbys, not this length. |
| Flow arena, RP2350 profile | `TR_PROFILE_RP2350` | modules/common/transport_registry.rs | 64 | Capacity: a BIND past the admitted count is refused `TR_ST_NO_CAPACITY`. |
| Flow arena, Pi 5 profile | `TR_PROFILE_PI5` | modules/common/transport_registry.rs | 4096 | Capacity, as above. |
| Flow arena, server profile | `TR_PROFILE_SERVER` | modules/common/transport_registry.rs | 65536 | Capacity, as above. |
| Owners, prepared hosts and fences per VIP binding, default width | `VB_MAX_OWNERS` | modules/common/vip_registry.rs | 8 | Semantic: the owner width `O` of `VipRegistry<N>` (the default of `VipRegistry<N, O>`): an active/active claim past `O` owners is refused `VB_ST_CAPACITY`; a fence confirmation past `O` likewise. The image records `O`, so a registry of another width refuses it. |
| VIP owner width, RP2350 profile | `VB_OWNERS_RP2350` | modules/common/vip_registry.rs | 8 | Semantic, as above: the `rp2350` variant's `vip/` sets. Every binding reserves `O` host-table rows of `VB_SNAP_ROW_LEN` (100) bytes, so the width multiplies the arena. |
| VIP owner width, Pi 5 profile | `VB_OWNERS_PI5` | modules/common/vip_registry.rs | 16 | Semantic, as above (1024 bindings × 16 rows ≈ 1.6 MiB of host tables). |
| VIP owner width, server profile | `VB_OWNERS_SERVER` | modules/common/vip_registry.rs | 32 | Semantic, as above (16384 bindings × 32 rows ≈ 50 MiB of host tables, against 12.5 MiB at the default width: a server cell's ingress set, bought with memory, not a record change). |
| Widest owner set any registry declares | `VB_OWNERS_MAX` | modules/common/vip_registry.rs | 64 | Build-time: a `VipRegistry<N, O>` with `O` above it does not compile (`PROFILE_OK`). Owner counts travel as one byte; the global tier's region sets are the widest consumer. |
| VIP binding arena, RP2350 profile | `VB_PROFILE_RP2350` | modules/common/vip_registry.rs | 16 | Capacity: a claim for a new address past the admitted count is refused `VB_ST_CAPACITY`. VIP records are reserved independently of sessions, and a record lives as long as its group (a released binding keeps its epoch to refuse stale coordinators), so the arena bounds the distinct addresses a group ever claims. |
| VIP binding arena, Pi 5 profile | `VB_PROFILE_PI5` | modules/common/vip_registry.rs | 1024 | Capacity, as above. |
| VIP binding arena, server profile | `VB_PROFILE_SERVER` | modules/common/vip_registry.rs | 16384 | Capacity, as above. |
| Failover-operation arena, RP2350 profile | `FO_PROFILE_RP2350` | modules/common/failover_registry.rs | 16 | Capacity: a new operation with every slot held by a live (non-terminal) record is refused `FO_ST_CAPACITY`; a terminal record is kept for retries until a new operation takes its slot, oldest first. |
| Failover-operation arena, Pi 5 profile | `FO_PROFILE_PI5` | modules/common/failover_registry.rs | 256 | Capacity, as above. |
| Failover-operation arena, server profile | `FO_PROFILE_SERVER` | modules/common/failover_registry.rs | 4096 | Capacity, as above. |
| Global-tier service arena, RP2350 profile | `RG_PROFILE_RP2350` | modules/common/region_registry.rs | 4 | Capacity: a claim for a new service past the admitted count is refused `VB_ST_CAPACITY` (the VIP registry's arena under `rg/`); like `vip/` records, a service's binding lives as long as its group. |
| Global-tier service arena, Pi 5 profile | `RG_PROFILE_PI5` | modules/common/region_registry.rs | 64 | Capacity, as above. |
| Global-tier service arena, server profile | `RG_PROFILE_SERVER` | modules/common/region_registry.rs | 1024 | Capacity, as above. |
| Regions per service owner set, RP2350 profile | `RG_OWNERS_RP2350` | modules/common/region_registry.rs | 8 | Semantic: the `rg/` registry's owner width; a region claim past it is refused `VB_ST_CAPACITY`. |
| Regions per service owner set, Pi 5 profile | `RG_OWNERS_PI5` | modules/common/region_registry.rs | 16 | Semantic, as above. |
| Regions per service owner set, server profile | `RG_OWNERS_SERVER` | modules/common/region_registry.rs | 64 | Semantic, as above (`VB_OWNERS_MAX`). |
| Regions the invalidation table holds | `RG_MAX_REGIONS` | modules/common/region_registry.rs | 64 | Capacity: an INVALIDATE of a region not yet in a full table is refused `VB_ST_CAPACITY`; a later invalidation of a region already held advances its entry, so the table bounds a deployment's distinct regions, not its events. |
| Operation-record arena, RP2350 profile | `OP_PROFILE_RP2350` | modules/common/operation_registry.rs | 16 | Capacity: a new takeover, evacuation or DR operation with every slot held by a live record is refused `OP_ST_CAPACITY`; terminal records are kept for retries until a new operation takes the oldest one's slot. |
| Operation-record arena, Pi 5 profile | `OP_PROFILE_PI5` | modules/common/operation_registry.rs | 256 | Capacity, as above. |
| Operation-record arena, server profile | `OP_PROFILE_SERVER` | modules/common/operation_registry.rs | 4096 | Capacity, as above. |
| Attachment arena, RP2350 profile | `AT_PROFILE_RP2350` | modules/common/attachment_registry.rs | 32 | Capacity: a COMMIT of a new attachment past the admitted count is refused `AT_ST_CAPACITY`. A record lives as long as its group (a generation never restarts lower under a reused id), so the arena bounds the distinct attachments a group ever commits. |
| Attachment arena, Pi 5 profile | `AT_PROFILE_PI5` | modules/common/attachment_registry.rs | 1024 | Capacity, as above. |
| Attachment arena, server profile | `AT_PROFILE_SERVER` | modules/common/attachment_registry.rs | 16384 | Capacity, as above. |
| Attached services, RP2350 profile | `AT_SERVICES_RP2350` | modules/common/attachment_registry.rs | 8 | Capacity: the first attachment of a new service past the admitted count is refused `AT_ST_CAPACITY`; services live as long as the group, as attachments do. |
| Attached services, Pi 5 profile | `AT_SERVICES_PI5` | modules/common/attachment_registry.rs | 256 | Capacity, as above. |
| Attached services, server profile | `AT_SERVICES_SERVER` | modules/common/attachment_registry.rs | 4096 | Capacity, as above. |
| Egress block records, RP2350 profile | `RS_BLOCKS_RP2350` | modules/common/reservation_registry.rs | 64 | Capacity: a RESERVE that would create a block record past the admitted count is not granted one (`RS_ST_EXHAUSTED` when no existing record is grantable either). A block record lives as long as its pool (a released block keeps its generation), so the arena bounds the blocks of every pool the group serves. |
| Egress block records, Pi 5 profile | `RS_BLOCKS_PI5` | modules/common/reservation_registry.rs | 4096 | Capacity, as above. |
| Egress block records, server profile | `RS_BLOCKS_SERVER` | modules/common/reservation_registry.rs | 65536 | Capacity, as above. |
| Address records, RP2350 profile | `RS_ADDRS_RP2350` | modules/common/reservation_registry.rs | 32 | Capacity: a new range past the admitted count takes the slot of a record whose quarantine has passed (its record id is forgotten), else is refused `RS_ST_CAPACITY`. |
| Address records, Pi 5 profile | `RS_ADDRS_PI5` | modules/common/reservation_registry.rs | 1024 | Capacity, as above. |
| Address records, server profile | `RS_ADDRS_SERVER` | modules/common/reservation_registry.rs | 4096 | Capacity, as above. |
| Blocks one egress pool may declare | `RS_POOL_BLOCKS_MAX` | modules/common/reservation_registry.rs | 1024 | Semantic: a RESERVE naming a larger pool is refused `RS_ST_INVALID` at encode and apply; it bounds the blocks one RESERVE searches (65536 ports in blocks of 64). |
| Address record nesting depth | `RS_ADDR_DEPTH_MAX` | modules/common/reservation_registry.rs | 4 | Semantic: an `ADDR_RESERVE` carved from a parent whose ancestor chain (the parent and its own ancestors) would be longer is refused `RS_ST_INVALID`, and a restored image with a deeper chain fails closed. It bounds one reserve's ancestor walk and its overlap exemptions (a BYOIP import, then the VIPs and sub-prefixes carved from it). |
| KEK-wrapped key blob | `SR_MAX_WRAPPED_KEY` | modules/common/session_registry.rs | 80 | A larger blob is refused at encode and at apply; the key is never stored. |
| Pending session-directory proposals | `MAX_PENDING` | modules/app/session_directory/mod.rs | 16 | A full table leaves requests in the input channel. If the proposal channel fills after consumption, the request is dropped and the client must recover by reply-timeout retry; slots expire after 10 seconds. |
| Token checks awaiting their barrier | `MAX_CHECKS` | modules/common/check_barrier.rs | 8 | Backpressure: a ninth check stays in the `checks` channel until a barrier applies and frees a slot. A held check is dropped unanswered (a refusal to the provider) once `CHECK_TTL_MS`, 5 seconds — the longest a Fluxor provider waits on a verdict — passes without its barrier applying here. |
| Requests in flight through one directory front | `FRONT_PENDING` | modules/common/directory_front_core.rs | 8 | Backpressure: a ninth consumer request stays in `request_in` until a reply frees a slot. |
| Directory-front command body | `FRONT_CMD_MAX` | modules/common/directory_front_core.rs | 257 | Shape: the largest command the fronted namespaces carry (an `op/` CAS); a longer request is refused `Malformed`. |
| Directory-front reply | `FRONT_REPLY_MAX` | modules/common/directory_front_core.rs | 264 | Shape: the largest reply the fronted namespaces send (an `op/` reply). |
| Distinct sites a multi-site map names | `SITE_MAX` | modules/common/types.rs | 16 | Semantic: four bits of `site_map` per replica id; a seventeenth site cannot be named. |
| Deterministic-timing owners | `TM_MAX_OWNERS` | modules/common/timing.rs | 4 | Rejects another independently drained timing owner. |
| RBAC connection identities | `IDENTITY_SLOTS` | modules/app/operations/rbac.rs | 32 | Fail-closed capacity: a full table evicts its oldest binding, and with identity wired a connection with no binding is denied (never judged as `default_role`); the eviction is counted. Bindings die with their slot's revoke, so the table holds only connections that reported a verified identity and are still open. |
| RBAC role keys | `ROLE_KEYS_MAX` | modules/app/operations/rbac.rs | 4 | Key fingerprints pinned per role (`operator_keyN`, `observer_keyN`); a fifth pins nothing. |
| RBAC SVID prefix | `SVID_PREFIX_MAX` | modules/app/operations/rbac.rs | 64 | Identity matching sees at most this prefix; longer identities are truncated for role matching and require collision-safe provisioning. |
| Telemetry metric slots | `METRIC_SLOTS` | modules/app/operations/telemetry.rs | 360 | LRU-evicts the oldest metric and increments an eviction counter, so `/metrics` from a node hosting several partitions is incomplete; the telemetry ring carries them all. `/readyz`, `/why` and `/status` do not read this table. |
| Partitions a node answers readiness for | `PARTITION_ROWS` | modules/app/operations/partitions.rs | 64 | Fail-closed capacity: tracks the engine's `K_MAX`. A partition past it has no row, and the node then answers `/readyz` 503 and names it in `/status` as `untracked=`. |
| Metrics export payload | `SAFE_EXPORT_MAX` | modules/app/operations/telemetry.rs | 7400 | The export must fit one atomic channel frame; records past the budget are dropped and counted in the eviction metric. |

## Notes

On snapshot bodies: there is no row for one, because there is no cap.
Bodies stream to and from the snapshot file in `MAX_CHUNK_BODY` wire
chunks and `SNAP_VERIFY_CHUNK` read slices, and are never resident in
module state, so capture, install, export and boot restore are bounded
by the filesystem rather than by a constant here. For a disk state
store the body is a 40 B marker anyway — the store's manifest-named
runs ARE the snapshot; full-fidelity bodies exist only for memory
stores. This is what keeps snapshot install able to close an arbitrary
catch-up gap, which is the path a replica falls back to once the
leader's log has been compacted past its position.

Interaction: `MAX_COMMAND_BYTES` and `MAX_ENTRY_BODY` are one limit
(2048): the facade refuses exactly the bodies raft would, held together
by `tests/consumer_limits.rs` and a `const` assertion in each module
that mounts both. Two paths are tighter by their own choice: the client
wire caps `[correlation_id][body]` at 2048 whole (a 2040-byte body),
and the HTTP `/propose` bridge caps bodies at 1024 via `MAX_EXT_BODY`.

Duplicates: `MAX_NODES` and `MAX_PAYLOAD` are re-declared in
`modules/common/replica_facade.rs` for host-side consumers and must
stay equal to the registered constants above.

Cross-repo note: the ceiling that binds FIRST for the app-snapshot
round-trip is the state worker's export scratch in lattice
(`kv_state_worker` `SNAPSHOT_BODY_MAX` = `SCRATCH_BUF_SIZE −
APP_SNAPSHOT_HDR` ≈ 8 KiB). It is registered on the lattice side; this
register only guards clustor's own constants.

## Topology and composition

`MAX_NODES=7` is a replica-group ceiling, not a cluster-wide scaling target.
Three replicas are generally the useful availability/performance baseline;
five or seven increase failure tolerance at the cost of quorum traffic and do
not add storage capacity because every replica holds the same partition. Scale
well beyond three machines by composing independent partition groups and
routing ranges between them. Each partition router hosts at most four local
partitions, while Lattice currently exposes only two partition ports per KV
request router and 64 ranges per map; those Lattice bounds can bind before
Clustor's local partition capacity.

Single-node mode still exercises the ordered log, deterministic apply,
snapshots, and recovery but removes network quorum latency and availability.
Raw in-memory Lattice mode bypasses Clustor entirely and is a cache profile,
not a durable log. Replicated in-memory mode uses Clustor for ordering and
failover but keeps Lattice's 1024-key/4096-byte-value table and its much smaller
memory-snapshot envelope.

## Pacing limits

These deliberately defer work rather than refuse a finite workload:

| Limit | Symbol | Source | Value | Behaviour |
|---|---|---|---:|---|
| WAL entry pump per step | `MAX_ENTRY_PUMP_RECORDS` | modules/app/durability/wal.rs | 8 | Remaining records wait for another step. |
| WAL sync/fsync pump per step | `MAX_SYNC_FSYNC_RECORDS` | modules/app/durability/wal.rs | 4 | Remaining fences wait for another step. |
| WAL replay frames per step | `REPLAY_FRAMES_PER_STEP` | modules/app/durability/wal.rs | 4 | Remaining frames wait for another step. Each frame costs two reads plus a CRC over up to 2 KiB, so four keeps a step inside the guard while still draining a large segment in reasonable wall-clock. |
| WAL below-floor segment scan per step | `SCAN_RECORDS_PER_STEP` | modules/app/durability/wal.rs | 16 | Remaining records wait for another step. The scan cursor persists across steps and across served requests, so a sequential recovery resumes rather than rescanning from the segment start. |
| WAL segment unlinks per step | `COMPACT_UNLINKS_PER_STEP` | modules/app/durability/wal.rs | 4 | Remaining deletions wait for another step. `FS_UNLINK` is synchronous, so `continue_compaction` paces a deep post-snapshot trim rather than unlinking the whole droppable range in one step. |
| Deterministic-time drain batch | `TM_BATCH_MAX` | modules/common/timing.rs | 8 | Remaining deadlines wait for another committed drain. |
| Reported due backlog | `TM_DUE_DEPTH_MAX` | modules/common/timing.rs | 256 | Shape: the due-depth gauge and `TimeApplied::due_remaining` saturate here. A backlog that deep already keeps the leader proposing `TimeDrain`; counting further would cost apply time in proportion to the backlog. Due work itself is unbounded by it. |

Snapshot chunks are 4096 bytes as registered above. These values must be
benchmarked with the 48-entry quorum window, the
`VOLATILE_RETENTION_SLOTS`-entry WAL window, and WAL fence depth.
Failure to reschedule deferred work is a correctness defect.

## Known risk and maintenance contract

- The 2048-byte WAL body binds before the facade's nominal 4096-byte command.
  Either narrow the advertised facade contract or introduce deterministic
  chunking above consensus.
- Lattice's 8164-byte memory snapshot is the binding figure for a memory
  state store; Clustor imposes no snapshot-body ceiling of its own (bodies
  stream to and from the snapshot file). Snapshot compatibility is a graph
  property, not a local constant.
- Two gates cover this register, and they check different things. The host
  test compares each row's documented value against the source. The
  `limit-register` phase checks the block below — that every named `const`
  is still declared where the register says, with the right-hand side the
  register quotes — and separately COUNTS the ceiling-shaped constants in
  register-named files that no row covers, reporting the number rather than
  failing on it. Between them, a renamed, retuned or deleted ceiling is
  caught; a NEW one in a file this register does not already name is not, and
  non-constant behaviours never will be. New fixed tables, bounded buffers,
  capacity/depth/slot constants, overwrite/drop paths and semantic fallbacks
  must still be added here by the author who introduces them.

## Machine-checked declarations

The tables above are prose: the Reason column is the part that makes a
ceiling reviewable, and prose is not parseable. This block is the same
register in the form a gate can read — for each ceiling, the `const` and
the file it must still be declared in, with the right-hand side compared
as TEXT after whitespace normalisation. Comparing the expression rather
than an evaluated number is deliberate: `256 * 1024` and a variant's
`if VOLATILE { .. } else { .. }` are recorded as what the source says, so
retuning one arm of a variant is drift rather than a silent pass.

Every name here also appears in a table above; the gate requires it, so
the machine-checked list and the human one cannot become two registers.

```limit-register
CATCHUP_WINDOW | modules/app/consensus/replicator.rs | 8
CFG_LOG | modules/common/wire_config.rs | 16
SHARD_MAP_MAX_ENTRIES | modules/common/wire_shards.rs | 256
MAX_CHUNK_BODY | modules/app/durability/snapshot.rs | 4 * 1024
RETENTION_FLOOR_SLOTS | modules/app/durability/wal.rs | 64
FLOOR_SLOTS_DEFAULT | modules/app/durability/wal.rs | 32
FLOOR_REPUBLISH_MS_DEFAULT | modules/app/durability/wal.rs | 5_000
MAX_COMMAND_BYTES | modules/common/replica_facade.rs | 2048
MAX_ENTRY_BODY | modules/common/wal_frame.rs | 2048
MAX_PAYLOAD | modules/common/wire.rs | 0xFFFF
XFER_CHUNK_BODY | modules/common/wire.rs | 2048
MAX_PAYLOAD | modules/common/replica_facade.rs | 0xFFFF
MAX_NODES | modules/common/types.rs | 7
MAX_NODES | modules/common/replica_facade.rs | 7
K_MAX | modules/app/consensus/mod.rs | 64
K_MAX | modules/app/durability/mod.rs | 64
INBOX_DEPTH | modules/common/frame_inbox.rs | 16
ARENA_BYTES | modules/app/consensus/mod.rs | 256 * 1024
ARENA_BYTES | modules/app/durability/mod.rs | 256 * 1024
TAIL_TERM_RING | modules/app/consensus/raft.rs | 64
COMMIT_TS_RING | modules/app/consensus/raft.rs | 64
MAX_INFLIGHT_PROBES | modules/app/consensus/raft.rs | 32
PENDING_READ_SLOTS | modules/app/consensus/apply.rs | 16
PENDING_ENTRY_SLOTS | modules/app/consensus/apply.rs | 64
MAX_BATCH_PROPOSALS | modules/app/consensus/raft.rs | 256
MAX_UNCOMMITTED_INFLIGHT | modules/app/consensus/raft.rs | 48
MAX_WAL_UNACKED | modules/app/consensus/raft.rs | 256
MAX_PENDING_WAL_REQS | modules/app/consensus/replicator.rs | 16
PROBE_QUEUE_SLOTS | modules/app/consensus/seam.rs | 8
PROBE_REPLIES_OWED_MAX | modules/app/consensus/raft.rs | 2 * MAX_INFLIGHT_PROBES
ADMIN_FWD_SLOTS | modules/app/consensus/raft.rs | 4
ADMIN_FWD_DEADLINE_MS | modules/app/consensus/raft.rs | 2_000
OWED_ANSWERS | modules/app/operations/admin.rs | 16
HTTP_ANSWERS | modules/app/operations/admin.rs | 16
ADMIN_INFLIGHT | modules/app/operations/http.rs | 8
ADMIN_TIMEOUT_MS | modules/app/operations/http.rs | 5_000
FWD_WINDOW | modules/app/consensus/raft.rs | 16
FWD_QUERY_MS | modules/app/consensus/raft.rs | 250
FWD_DEADLINE_MS | modules/app/consensus/raft.rs | 4_000
LED_TERMS | modules/app/consensus/raft.rs | 4
NO_LEADER_HOLD_MS | modules/app/consensus/raft.rs | 8_000
CORR_RING | modules/app/gateway/codec.rs | 64
IDX_RING | modules/app/gateway/codec.rs | 64
APPLIED_RING | modules/app/gateway/codec.rs | 64
OWED_REPLIES | modules/app/gateway/codec.rs | 16
CMD_RING | modules/app/operations/admin.rs | 16
MAX_ACTIVE | modules/app/control_plane/migration.rs | 1
TRUNCATE_HOLD_TIMEOUTS | modules/app/consensus/raft.rs | 3
VOTING_LAG_THRESHOLD | modules/app/consensus/replicator.rs | 64
ENVELOPE_CACHE | modules/app/operations/http.rs | 1024
STATUS_MAX | modules/app/operations/http.rs | 4096
REQ_SLOTS | modules/app/operations/http.rs | 4
SNAP_VERIFY_CHUNK | modules/app/durability/snapshot.rs | 1024
SNAP_CHUNK | modules/app/session_directory/mod.rs | 1024
PEER_AUTHORITY_MAX | modules/app/peer_router/mod.rs | 64
PEER_FP_MAX | modules/app/peer_router/mod.rs | 32
BUF_SIZE | modules/app/peer_router/mod.rs | 8192
EXPORT_BUF_LEN | modules/app/operations/telemetry.rs | 8192
REPLAY_REEMIT_MAX_ATTEMPTS | modules/app/durability/wal.rs | 256
NO_SPACE_RESEND_MS | modules/app/durability/wal.rs | 1000
RESERVE_FLOOR_BYTES | modules/app/durability/wal_reserve.rs | 1 << 20
REMAKE_AFTER_MS | modules/app/durability/wal_reserve.rs | 10_000
TRIGGER_MS | modules/app/durability/wal_reserve.rs | 1_000
RETRY_MS | modules/app/durability/wal_reserve.rs | 1000
REPLAY_GAP_TOLERANCE | modules/common/wal_walk.rs | 16
APP_CAPTURE_TIMEOUT_TICKS | modules/app/durability/snapshot.rs | 2000
ENV_BUF | modules/app/operations/admin.rs | 1024
MAX_EXT_BODY | modules/app/operations/http.rs | 1024
MAX_EXT_TARGET | modules/app/operations/http.rs | 256
MAX_EXT_META | modules/app/operations/http.rs | 2048
HTTP_INFLIGHT | modules/app/operations/http.rs | 64
ADMIN_BODY_MAX | modules/common/http_admin.rs | 1021
VOLATILE_RETENTION_SLOTS | modules/app/durability/wal.rs | if cfg!(feature = "retain-64") { 64 } else if cfg!(feature = "retain-1024") { 1024 } else { 256 }
MEMORY_RING_SIZE | modules/app/durability/wal.rs | if VOLATILE { VOLATILE_RETENTION_SLOTS } else { 1 }
ENTRY_LOC_RING_SIZE | modules/app/durability/wal.rs | if VOLATILE { VOLATILE_RETENTION_SLOTS } else { 8192 }
WRITE_BUF_SIZE | modules/app/durability/wal.rs | 16 * 1024
WAL_FOOTPRINT_BUDGET | modules/app/durability/wal.rs | if VOLATILE { 72 * 1024 + VOLATILE_RETENTION_SLOTS * 2112 } else { 320 * 1024 }
RAFT_FOOTPRINT_BUDGET | modules/app/consensus/raft.rs | 44 * 1024
REPL_FOOTPRINT_BUDGET | modules/app/consensus/replicator.rs | 11 * 1024
APPLY_FOOTPRINT_BUDGET | modules/app/consensus/apply.rs | 10 * 1024
SNAPSHOT_FOOTPRINT_BUDGET | modules/app/durability/snapshot.rs | 24 * 1024
STATE_FOOTPRINT_BUDGET | modules/app/peer_router/mod.rs | 4 * 1024 * 1024
STATE_FOOTPRINT_BUDGET | modules/app/gateway/mod.rs | 16 * 1024
STATE_FOOTPRINT_BUDGET | modules/app/operations/mod.rs | if cfg!(feature = "http") { 96 * 1024 } else { 48 * 1024 }
STATE_FOOTPRINT_BUDGET | modules/app/session_directory/mod.rs | if cfg!(feature = "profile-server") { 144 * 1024 * 1024 } else if cfg!(feature = "profile-pi5") { 8 * 1024 * 1024 } else { 144 * 1024 }
FENCE_RING_MAX | modules/app/durability/wal.rs | 8
TERM_BOUNDARIES | modules/app/durability/wal.rs | 32
SEGMENT_STARTS | modules/app/durability/wal.rs | 64
META_SLOTS | modules/common/meta_slot.rs | 2
SNAP_PTR_SLOTS | modules/common/snap_format.rs | 2
STORE_DIR_MAX | modules/common/store_dir.rs | 128
MAX_CONNS | modules/app/peer_router/mod.rs | 16384
CONN_ID_SPACE | modules/app/peer_router/mod.rs | 65536
ROUTE_FRAME_MAX | modules/app/peer_router/mod.rs | 4096
AWAITING_IDENTITIES | modules/app/peer_router/mod.rs | 16
REVOKES_MAX | modules/app/peer_router/mod.rs | 64
PEER_IDENTITY_FP_MAX | modules/common/wire.rs | 32
MAX_LOCAL_PARTITIONS | modules/app/partition_router/mod.rs | 4
MAX_ROUTED_PARTITIONS | modules/app/partition_router/mod.rs | 64
NODE_SET_CAPACITY | modules/common/types.rs | 8
DEFAULT_INFLIGHT_CAPACITY | modules/common/replica_facade.rs | 64
WINDOW | modules/common/dedup_core.rs | 64
SR_PROFILE_RP2350 | modules/common/session_registry.rs | 64
SR_PROFILE_PI5 | modules/common/session_registry.rs | 4096
SR_PROFILE_SERVER | modules/common/session_registry.rs | 65536
SR_DEADLINES_RP2350 | modules/common/session_registry.rs | 128
SR_DEADLINES_PI5 | modules/common/session_registry.rs | 8192
SR_DEADLINES_SERVER | modules/common/session_registry.rs | 131072
TR_MAX_STANDBYS | modules/common/transport_registry.rs | 3
TR_PROFILE_RP2350 | modules/common/transport_registry.rs | 64
TR_PROFILE_PI5 | modules/common/transport_registry.rs | 4096
TR_PROFILE_SERVER | modules/common/transport_registry.rs | 65536
VB_MAX_OWNERS | modules/common/vip_registry.rs | 8
VB_PROFILE_RP2350 | modules/common/vip_registry.rs | 16
VB_PROFILE_PI5 | modules/common/vip_registry.rs | 1024
VB_PROFILE_SERVER | modules/common/vip_registry.rs | 16384
FO_PROFILE_RP2350 | modules/common/failover_registry.rs | 16
FO_PROFILE_PI5 | modules/common/failover_registry.rs | 256
FO_PROFILE_SERVER | modules/common/failover_registry.rs | 4096
VB_OWNERS_RP2350 | modules/common/vip_registry.rs | 8
VB_OWNERS_PI5 | modules/common/vip_registry.rs | 16
VB_OWNERS_SERVER | modules/common/vip_registry.rs | 32
VB_OWNERS_MAX | modules/common/vip_registry.rs | 64
RG_PROFILE_RP2350 | modules/common/region_registry.rs | 4
RG_PROFILE_PI5 | modules/common/region_registry.rs | 64
RG_PROFILE_SERVER | modules/common/region_registry.rs | 1024
RG_OWNERS_RP2350 | modules/common/region_registry.rs | 8
RG_OWNERS_PI5 | modules/common/region_registry.rs | 16
RG_OWNERS_SERVER | modules/common/region_registry.rs | 64
RG_MAX_REGIONS | modules/common/region_registry.rs | 64
OP_PROFILE_RP2350 | modules/common/operation_registry.rs | 16
OP_PROFILE_PI5 | modules/common/operation_registry.rs | 256
OP_PROFILE_SERVER | modules/common/operation_registry.rs | 4096
AT_PROFILE_RP2350 | modules/common/attachment_registry.rs | 32
AT_PROFILE_PI5 | modules/common/attachment_registry.rs | 1024
AT_PROFILE_SERVER | modules/common/attachment_registry.rs | 16384
AT_SERVICES_RP2350 | modules/common/attachment_registry.rs | 8
AT_SERVICES_PI5 | modules/common/attachment_registry.rs | 256
AT_SERVICES_SERVER | modules/common/attachment_registry.rs | 4096
RS_BLOCKS_RP2350 | modules/common/reservation_registry.rs | 64
RS_BLOCKS_PI5 | modules/common/reservation_registry.rs | 4096
RS_BLOCKS_SERVER | modules/common/reservation_registry.rs | 65536
RS_ADDRS_RP2350 | modules/common/reservation_registry.rs | 32
RS_ADDRS_PI5 | modules/common/reservation_registry.rs | 1024
RS_ADDRS_SERVER | modules/common/reservation_registry.rs | 4096
RS_POOL_BLOCKS_MAX | modules/common/reservation_registry.rs | 1024
RS_ADDR_DEPTH_MAX | modules/common/reservation_registry.rs | 4
SR_MAX_WRAPPED_KEY | modules/common/session_registry.rs | 80
MAX_PENDING | modules/app/session_directory/mod.rs | 16
MAX_CHECKS | modules/common/check_barrier.rs | 8
FRONT_PENDING | modules/common/directory_front_core.rs | 8
FRONT_CMD_MAX | modules/common/directory_front_core.rs | 257
FRONT_REPLY_MAX | modules/common/directory_front_core.rs | 264
SITE_MAX | modules/common/types.rs | 16
TM_MAX_OWNERS | modules/common/timing.rs | 4
IDENTITY_SLOTS | modules/app/operations/rbac.rs | 32
ROLE_KEYS_MAX | modules/app/operations/rbac.rs | 4
SVID_PREFIX_MAX | modules/app/operations/rbac.rs | 64
METRIC_SLOTS | modules/app/operations/telemetry.rs | 360
PARTITION_ROWS | modules/app/operations/partitions.rs | 64
SAFE_EXPORT_MAX | modules/app/operations/telemetry.rs | 7400
MAX_ENTRY_PUMP_RECORDS | modules/app/durability/wal.rs | 8
MAX_SYNC_FSYNC_RECORDS | modules/app/durability/wal.rs | 4
REPLAY_FRAMES_PER_STEP | modules/app/durability/wal.rs | 4
SCAN_RECORDS_PER_STEP | modules/app/durability/wal.rs | 16
COMPACT_UNLINKS_PER_STEP | modules/app/durability/wal.rs | 4
MAX_MARKS | modules/common/sealed_record.rs | 8
INCARNATION_STRIDE | modules/app/durability/wal_seal.rs | 64
MASTER_CACHE | modules/app/durability/wal_seal.rs | 4
SEEN_INCARNATIONS | modules/app/durability/wal_seal.rs | 16
TM_BATCH_MAX | modules/common/timing.rs | 8
TM_DUE_DEPTH_MAX | modules/common/timing.rs | 256
```

The coverage half of the gate counts every ceiling-shaped `const` in a file
this register names and reports those no row covers. The block below is the
machine-readable form of *What is not a row* above — each entry is a
constant that LOOKS like a ceiling to the naming convention and is not one,
so the count reaching zero means the register is complete rather than that
someone stopped reading the report.

```limit-register-exempt
# Telemetry metric ids whose names end in a capacity word: a number naming a
# series, not a bound anything reaches.
APPLY_QUEUE_DEPTH | modules/common/wire_metrics.rs | -
REPL_INFLIGHT_DEPTH | modules/common/wire_metrics.rs | -
TIMING_DUE_DEPTH | modules/common/wire_metrics.rs | -
WAL_PENDING_DEPTH | modules/common/wire_metrics.rs | -
RAFT_REPLAY_LOST_ENTRIES | modules/common/wire_metrics.rs | -
# How many readings a component reports: the length of its own list.
METRICS | modules/app/consensus/apply.rs | -
METRICS | modules/app/consensus/raft.rs | -
METRICS | modules/app/consensus/replicator.rs | -
METRICS | modules/app/durability/snapshot.rs | -
METRICS | modules/app/durability/wal.rs | -
METRICS | modules/app/operations/http.rs | -
METRICS | modules/app/operations/telemetry.rs | -
METRICS | modules/app/peer_router/mod.rs | -
METRICS | modules/app/session_directory/mod.rs | -
# A message type byte (the Raft AppendEntries RPC), not an entry count.
MSG_APPEND_ENTRIES | modules/common/wire.rs | -
# The modulus of apply's dedup watermarks (an index's residue picks its
# shard, each holding the highest index applied): a hashing width, nothing
# is refused or evicted at it.
DEDUP_SHARDS | modules/app/consensus/apply.rs | -

# Wire and on-disk record widths: a layout, not a ceiling anything reaches.
META_FLAT_SIZE | modules/app/consensus/raft.rs | -
META_SLOT_SIZE | modules/common/meta_slot.rs | -
SNAP_PTR_FLAT_SIZE | modules/app/durability/snapshot.rs | -
SNAP_PTR_SIZE | modules/common/snap_format.rs | -
# Scratch for labels, contexts and MAC input this file writes itself; every
# caller's length is fixed at build time, so nothing at run time reaches them.
MASTER_LABEL_CAP | modules/common/sealed_record.rs | -
LABEL_CAP | modules/common/sealed_record.rs | -
CONTEXT_CAP | modules/common/sealed_record.rs | -
HMAC_MSG_CAP | modules/common/sealed_record.rs | -

# Derived from a registered symbol, so they track it in source. A second
# row here would be a second place to update and one to forget.
PENDING_BODY_CAP | modules/app/consensus/apply.rs | -
PROPOSAL_BATCH_CAP | modules/app/consensus/raft.rs | -
DEMUX_BUF | modules/app/durability/mod.rs | -
FSYNC_DIM_MAX | modules/app/durability/mod.rs | -
MEMORY_ENTRY_BODY_CAP | modules/app/durability/wal.rs | -
SEALED_FRAME_MAX | modules/app/durability/wal.rs | -
SEAL_CHUNK_PLAIN | modules/app/durability/snapshot.rs | -
SEAL_BUF | modules/app/durability/snapshot.rs | -
MAX_ENTRY_LEN | modules/common/wal_frame.rs | -
CMD_MAX | modules/app/operations/admin.rs | -
RESP_BODY_MAX | modules/app/operations/http.rs | -
EXPORT_BUDGET | modules/app/operations/telemetry.rs | -
CLIENT_FRAME_MAX | modules/app/peer_router/mod.rs | -
INB_STASH_MAX | modules/app/peer_router/mod.rs | -
SEND_STAGE_MAX | modules/app/peer_router/mod.rs | -
FWD_FRAME_MAX | modules/app/consensus/replicator.rs | -
CMD_MAX | modules/app/session_directory/mod.rs | -
SNAP_UNIT_MAX | modules/app/session_directory/mod.rs | -
REPLY_MAX | modules/app/session_directory/mod.rs | -
ARM_AUTH_MAX | modules/app/session_directory/mod.rs | -
CHECK_REQ_MAX | modules/app/session_directory/mod.rs | -
RG_MAX_CMD | modules/common/region_registry.rs | -
OP_MAX_CMD | modules/common/operation_registry.rs | -
AT_MAX_CMD | modules/common/attachment_registry.rs | -
RS_MAX_CMD | modules/common/reservation_registry.rs | -
META_PATH_MAX | modules/app/consensus/raft.rs | -
WAL_PATH_MAX | modules/app/durability/wal.rs | -
SNAP_PATH_MAX | modules/app/durability/snapshot.rs | -

# Status codes. The convention keys on the NAME, and a reply status that
# reports exhaustion reads as a capacity — these are values on the wire,
# and nothing is bounded by them.
SR_ST_NO_CAPACITY | modules/common/session_registry.rs | -
SR_ST_DEADLINE_CAPACITY | modules/common/session_registry.rs | -
TR_ST_NO_CAPACITY | modules/common/transport_registry.rs | -
VB_ST_CAPACITY | modules/common/vip_registry.rs | -
FO_ST_CAPACITY | modules/common/failover_registry.rs | -
OP_ST_CAPACITY | modules/common/operation_registry.rs | -
AT_ST_CAPACITY | modules/common/attachment_registry.rs | -
RS_ST_CAPACITY | modules/common/reservation_registry.rs | -

# Snapshot-stream stage tags. The convention keys on the NAME, and a stage
# named for the records it streams reads as a count — this is a cursor
# position, and nothing is bounded by it.
SR_EXPORT_TIMING_ENTRIES | modules/common/session_registry.rs | -

# Phase tags. The convention keys on the NAME, and a phase named for what
# it loads reads as a slot count — this is a state value, and nothing is
# bounded by it.
ML_SLOTS | modules/app/consensus/raft_meta.rs | -
```
