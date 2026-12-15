# Compatibility and Versioning

What clustor promises across builds today: how the wire format is
versioned, how control-plane proofs age through cache states, and
how a node reports readiness.

## Wire and schema stability

External consumers go through `modules/common/replica_facade.rs`
rather than importing `MSG_*` constants from
`modules/common/wire.rs` directly; the facade is the integration
surface.

The compatibility story is same-build clusters. All nodes
in a cluster run the same build, and the module ABI is digest-pinned
through fluxor epochs: `fluxor.toml` declares
`[required] fluxor = { abi = 1 }`, and the toolchain refuses to load
modules whose ABI digest disagrees with the runtime. There is no
cross-version negotiation and no wire-extension mechanism; what there
is, is a check that the builds really are the same.

### The surface digest

`modules/common/surface.rs` pins `CLUSTOR_SURFACE_DIGEST`, the SHA-256
of clustor's contract surface: every public constant of `wire`,
`wal_frame`, `replica_facade`, `sealed_record`, `committed_core`, `registry`, `dedup_core` and `proposer_core`, the raft meta and
snapshot-pointer layout constants, and a token hash of each codec and
on-disk name builder. `tests/surface_digest.rs` generates that stream
from the sources and checks it against the labelled
`modules/common/surface.lock`, so a change to any contract item fails
the build, naming the item, until the lock and pin are regenerated
(`CLUSTOR_SURFACE_REGEN=1 cargo test --test surface_digest`) and
committed with the change. Comments and formatting do not move it.

Two places use it:

- **Peer links.** Once a link to replica N is bound (after its TLS
  identity, under the pinned policy), each end sends its digest as one
  `MSG_PEER_SURFACE` record: the dialler first, the acceptor in answer
  to it, so nothing ever rides behind the acceptor's identity reply
  (a dialler still waiting on its TLS report must refuse a claim with
  frames behind it). Until the peer's digest has arrived and
  equals ours, the link carries no raft record in either direction:
  inbound ones are dropped whole, outbound ones are not sent. A digest
  that differs, or a malformed record, refuses the link for its life,
  logs `[pr] peer surface differs; link refused p=N` and counts on the
  `[pr] id` line (`surface_refused=`) and as `PEER_SURFACE_REFUSED`. A
  peer that sends nothing, an older build, is never admitted. A new
  link starts the check again, so a node replaced with the right build
  rejoins on its next dial. Mixed-build clusters therefore fail closed,
  as unreachable peers, rather than misparsing each other.
- **Consumers.** A sibling built against `clustor-common` can pin the
  digest it was written against and assert it at build time, so a
  clustor change to the surface it uses is a compile error there, not
  a runtime surprise.

### The store markers

Records on disk are found by name, so a build that renamed them would
leave an older build finding nothing and starting fresh on a full
store: a raft node that forgets its vote, a WAL that appends over its
log. Each store directory therefore holds a marker whose name never
changes (`modules/common/store_marker.rs`):
durability's `<wal_dir>/wal.store` and consensus's
`<meta_dir>/meta.store` (`WAL.STO` / `META.STO` at the FS root). The
record is in [formats.md](formats.md#store-markers).
Before either module touches anything else in its directory:

- A marker of this build's format id lets boot go on.
- A marker whose CRC verifies but whose magic, id or reserved bytes do
  not refuses the store. Durability logs `[store] REFUSED: another
  build wrote this store, format id=N` and starts no slot; raft logs
  `[raft] meta refused p=… reason=5`. The node is never ready.
- A torn or damaged marker (1 to 15 bytes, or a failing CRC) refuses
  the same way (`[store] REFUSED: the store marker is damaged`, raft
  `reason=6`). The marker is written once, when the store is created,
  so this is a creation cut short or media damage. The store's other
  records are this build's, and deleting the marker by hand lets the
  next boot write it again.
- A marker proved absent (`NOT_FOUND`, and only that) means a new store,
  and is created and made durable, name included. An empty marker
  (created, never written) counts as absent.
- Any other answer proves nothing and holds the boot, asked again each
  step (`[store] marker check held`).

Every message uses a 3-byte envelope `[msg_type:u8][len:u16 LE]`
followed by the payload, so the maximum payload is 0xFFFF bytes.
Frames that would exceed a channel's capacity are rejected at the
sender; there is no chunking or wide-frame variant.

## Control-plane cache lifecycle

The admission module's proof cache
(`modules/app/admission/proof_cache.rs`) tracks the age of the most
recent control-plane proof and classifies it into one of four states
defined in `modules/common/types.rs`: `Fresh`, `Cached`, `Stale`,
`Expired`.

With the defaults (`fresh_threshold` 60 s, `grace_period` 120 s) the
ladder is:

| State | Proof age |
|---|---|
| `Fresh` | under 60 s |
| `Cached` | 60 s to 90 s |
| `Stale` | 90 s to 120 s |
| `Expired` | 120 s and beyond |

The `Cached` band ends at `fresh + (grace − fresh) / 2` = 90 s. The
boundary is derived from both thresholds rather than a bare
`grace / 2`: with the defaults, `grace / 2` equals the fresh
threshold, which would leave the `Cached` band empty and jump
straight from `Fresh` to `Stale`.

State transitions are broadcast to two consumers:

- The consensus commit path (`modules/app/consensus/commit.rs`) sets
  `strict_fallback` whenever the state is `Stale` or worse, clamping
  writes to strict durability regardless of the configured mode
  (strict, group_fsync, or relaxed).
- The read gate (`modules/app/admission/read_gate.rs`) issues read
  permits only while the state is `Fresh` or `Cached`; `Stale` and
  `Expired` block linearizable reads.

Today the proof feed is synthetic: the control-plane component
(`modules/app/control_plane/cp.rs`) emits a proof on a fixed 5000 ms
tick, so a healthy node normally stays `Fresh`. A production
control-plane feed that could genuinely withhold proofs is future
work.

## Readiness

`GET /readyz` returns 200 with a one-byte body when the node is
ready and 503 otherwise (`modules/app/operations/http.rs`).
Readiness is computed by the telemetry component
(`modules/app/operations/telemetry.rs`) from its aggregated metric
table: the node is ready when at least one raft instance is present
and every raft instance reports `RAFT_READY=1` (boot replay done,
metadata loaded, consensus established), and, if any apply instance
is present, every one reports `APPLY_CAUGHT_UP=1` (apply cursor at
the commit horizon). Scanning all slots handles multi-partition
graphs without special-casing.

Readiness is level-triggered: it is recomputed every step and drops
back to 503 if a node loses its leader or apply falls behind. A
gauge that has not been re-reported for 3 s counts as not ready, so
a dead producer cannot hold `/readyz` at 200. A 500 ms boot floor
prevents a 200 before the first sample window has populated the
table.
