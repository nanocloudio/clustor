# Substrate-module sharing with downstream products

`clustor/modules/app/` is the single source of truth for substrate
modules. Downstream products that build on the Raft substrate
consume them by **manifest search path**, not by file duplication.

The substrate is a palette of seven modules (`peer_router`,
`consensus`, `durability`, `gateway`, `admission`, `control_plane`,
`operations`) plus the standalone `session_directory` and
`partition_router`. A downstream graph instantiates the palette and
attaches its own modules to the ports enumerated in
[Published attach surface](#published-attach-surface) below. Those
ports are the contract; the message-shaped functions between
components *inside* a module are not, and carry no stability
promise.

A project that needs one replica group for its own state machine does not
wire the palette: it includes a published stack
([building_on_clustor.md](building_on_clustor.md)). The rest of this page
is for a graph that needs the modules themselves.

## How it works

Every YAML graph that wants substrate declares a top-level
`module_search_paths:` key listing additional directories the fluxor
host tool should search when resolving manifests. A consumer graph
that sits in a sibling checkout of clustor declares:

```yaml
target: linux
tick_us: 1000

module_search_paths:
  - ../../clustor/modules/app
```

The path points at `modules/app/` (not `modules/`) because the host
tool's resolver looks for `<search-path>/<type_name>/manifest.toml`
literally; it does not descend tier subdirectories. Clustor's
substrate modules live under `modules/app/` because the substrate
is the consuming application of fluxor's foundation modules.

When the host tool encounters a module entry like
`{ name: consensus_p0, type: consensus }`, it walks (in order):

1. Each entry from `module_search_paths:`, resolved relative to the
   config file's directory.
2. The invoking project's standard module subdirs
   (`modules/drivers`, `modules/foundation`, `modules/app`,
   `modules/builtin/...`, `modules`).
3. The same standard subdirs under the install root, if different
   from the project root.

The first matching `<dir>/<type_name>/manifest.toml` wins. See
`fluxor/tools/src/config/manifest.rs::resolve_module_root` for the canonical
implementation.

## Published attach surface

These are the ports a downstream graph may wire. They are the
palette's API: shapes are stable, names are stable, and a change to
either is a change to every consuming repo. Ports not listed here
exist on the manifests to carry palette-internal plumbing (the
`consensus ⇄ durability` append/flush/refetch legs, the
`peer_router` transport legs); a deployment wires them
exactly as the graph embedded in [running.md](running.md) does,
rather than treating them as extension points.

Every name below is declared in the corresponding
`modules/app/<module>/manifest.toml`, which is authoritative if this
table and a manifest ever disagree.

### `peer_router`

| Direction | Ports |
|---|---|
| in | `net_in`, `peer_tx`, `repl_tx`, `client_resp`, `tls_identity` |
| out | `net_out`, `cleartext`, `peer_rx`, `raft_rpc`, `client_identity` |

The transport anchor. A downstream graph that terminates its own
protocol attaches to `cleartext` / `client_resp`; one that adds a
second peer producer attaches to `peer_tx` or `repl_tx`.

### `consensus`

| Direction | Ports |
|---|---|
| in | `proposals`, `proposals_tagged`, `proposals_partitioned`, `proposals_partitioned_tagged`, `read`, `read_permits`, `admin_proposals`, `rpc`, `ack`, `snapshot_rx` |
| out | `proposal_assigned`, `committed_entries`, `applied`, `leader_state`, `admin_applied`, `log_maintenance`, `durable_horizon`, `snapshot_import`, `snapshot_request`, `rpc_out`, `partition_state` |

`committed_entries` is the per-entry replicated stream every
downstream state machine consumes; `proposals_tagged` +
`proposal_assigned` are the correlated propose path
([proposal_correlation.md](proposal_correlation.md)). `leader_state`
carries two record types: group 0's leader hint, and every group's leader
and configuration (`MSG_MEMBERSHIP_STATE`). Read the type and skip what you
do not use. The
`proposals_partitioned*` pair carries the 5-byte partition
envelope for multi-Raft graphs. `partition_state` is what each hosted
group says of itself four times a second (`wire::state::PartitionState`);
wire it to `operations.partition_state`.

Read probes and the strict-fallback signal are not separately
attachable: the read-probe exchange is interior to the module, and
the fallback signal arrives on the shared `cp_state` fan-in
alongside `MSG_CACHE_STATE`, demuxed by frame type.

### `durability`

| Direction | Ports |
|---|---|
| in | `trigger`, `install_request`, `retention_floor`, `app_snapshot_body`, `import_chunks`, `compact_before`, `cold_read`, `app_install_ack` |
| out | `flushed`, `replay_complete`, `quorum_durable`†, `compaction_signal`, `export_chunks`, `app_snapshot_ctl`, `manifest_auth`, `installed_local`, `cert_refresh`, `cold_read_reply` |

† `disk` variant only. The `volatile` variant compiles the ledger
component out and omits both `ack` and `quorum_durable`, so a
volatile composition cannot emit a durability proof and a graph
that wires one fails validation rather than degrading silently.

`app_snapshot_ctl` / `app_snapshot_body` are the state-machine
snapshot round trip: the substrate asks the consumer for a payload
on `app_snapshot_ctl` and takes the bytes back on
`app_snapshot_body`. `app_install_ack` is where it says an installed
payload is in place. All three carry the partitioned envelope, so one
state machine serves every partition the module hosts. `cold_read` / `cold_read_reply` read committed entries
back from the log. Key epochs reach a consumer's certificate
material on `cert_refresh`; the DEK epoch itself never leaves the
module.

### `gateway`

| Direction | Ports |
|---|---|
| in | `requests`, `client_requests`, `proposals`, `credit_supply`, `placement`, `admin_responses`, `applied`, `proposal_assigned`, `leader_state` |
| out | `responses`, `proposals_tagged`, `reads`, `rejected`, `admin_req`, `client_responses` |

`requests` / `responses` are the `peer_router` side of the client
path. `proposals` is the injection point for producers that are not
on the wire (bench drivers and the `operations` module's
`/propose` and admin-PROPOSE bridges); their traffic is
admitted through the same throttle as wire-side client traffic.
An unwired `credit_supply` means unlimited, not zero.

`client_requests` is the third intake, for producers that own their
own connection namespace and have already demuxed the request:
`[conn_id:u16 LE][body]` framed as `MSG_CLIENT_PROPOSAL` or
`MSG_CLIENT_READ_REQUEST`, entering the correlation hub directly.
`requests` (peer_router's `MSG_CLIENT_FRAME` envelope) and
`proposals` (already correlation-tagged) are the other two. Replies
to all three leave on `responses`.

### `admission`

| Direction | Ports |
|---|---|
| in | `proof`, `input`, `lag` |
| out | `cache_state`, `fresh_state`, `strict_fallback`, `permits`, `credits` |

`proof` and `input` are the same contract on two attach points, as
are `cache_state` and `fresh_state`. Deployments differ in which
name they wire; all four are published, so a graph written against
either name resolves.

### `control_plane`

| Direction | Ports |
|---|---|
| in | `migration_cmd`, `committed_entries`, `leader_state` |
| out | `proof`, `tenant_records`, `capabilities`, `routing`, `epoch_events`, `migration_record`, `slot_activate` |

The inputs, `migration_record` and `slot_activate` are for shard
migration; a graph that never migrates leaves them unwired. `tenant_records`,
`capabilities` and `epoch_events` are optional — a graph without
tenancy or session fencing leaves them unwired.

### `operations`

| Direction | Ports |
|---|---|
| in | `admin_req`, `admin_requests`, `identity`, `admin_applied`, `partition_state`, `proposal_assigned`†, `applied`†, `proposal_rejected`†, `request_in`† |
| out | `responses`, `denied`, `audit_events`, `authorized`, `raft_commands`, `raft_proposal`, `readyz`, `why`, `proposal`†, `response_out`†, `migration_cmd`, `admin_answers` |

† `diag` variant only. The `headless` variant omits the HTTP ports
entirely; readiness still publishes on `readyz` and `why`.

`admin_req` carries wire-side admin commands, evaluated against
identity bindings supplied on `identity`. `admin_requests` accepts
pre-authorized commands from a graph that runs its own admission
upstream, answered on `admin_answers` when that is wired. A command is
`[conn_id:u16][partition:u16][op_code][op_body]`; name the partition, or
`0xFFFF` on a node that hosts one. `raft_commands` carries every consensus
op, so a graph that leaves it out answers none of them. There is no attach point *between* admission and the
admin workflow — an authorized command is delivered inside the
module, so no configuration can route around the role check. The
*decision* is observable on both sides: `denied` carries the
refusals, and `authorized` tees the commands that passed (the same
`MSG_ADMIN_COMMAND` bytes the admin workflow received). The tee is
best-effort and never gates or delays that delivery.
`partition_state` takes `consensus.partition_state`, and
`session_directory.timing_state` in a graph that has one. `/readyz`,
`/why` and `/status` answer from it, so a graph that leaves it unwired
never reads ready.

`request_in` / `response_out` are the HTTP seam: the provider side of
the fluxor SDK exchange contract (`ExchangeRequest` /
`ExchangeResponse`). This module owns what a request means, never the
mechanics: wave's `http` server (`app` variant) terminates the wire and
is the requester, wired `http.request_out → operations.request_in` and
`operations.response_out → http.response_in` with nothing else on
either edge. Answers echo the exchange id the server chose. See
[net_http.md](net_http.md).

## Compiling against clustor's contract

A downstream module that reads or writes clustor's records (wire ids,
refusal codes, the committed-entry layout, `MAX_ENTRY_BODY`, the
facade's codecs) mounts clustor's own definitions rather than copying
them. The supported surface is `clustor-common`: every file under
`clustor/modules/common/`, which `fluxor publish` ships as the
`clustor-common` source layer and the consumer's build pre-flight
stages, at the version `fluxor.lock` pins, into
`<consumer>/target/fluxor/clustor-common/`. Mount files from there,
never from a `deps/` checkout or a sibling path (fluxor's hygiene gate
refuses both):

```rust
#[path = "../../../target/fluxor/clustor-common/wire.rs"]
mod clustor_wire;
#[path = "../../../target/fluxor/clustor-common/replica_facade.rs"]
mod replica_facade;
```

A file that mounts siblings as `crate::wire` (`replica_facade.rs` mounts
`wire` and `wal_frame`) needs those mounted under the same names
beside it, as clustor's own modules do. The pure files, the ones
`crates/clustor-common/src/lib.rs` mounts, are the stable part:
constants, codecs and state machines, no syscalls. The PIC-only files
staged beside them (`wire_channels.rs`, `fs_step.rs`, …) are clustor's
module plumbing and carry no promise.

### Pinning the surface

What the mount compiles against moves when clustor's does, so a
downstream also pins the surface it was written against and fails its
own CI when that moves. `surface.lock`, staged beside the sources, is
clustor's contract surface as a labelled stream: one line per public
constant of `wire`, `wal_frame`, `replica_facade`, `sealed_record`, `committed_core`, `registry`, `dedup_core` and `proposer_core`,
per on-disk layout constant, and per codec and name builder (a hash of
its tokens). `surface.rs` pins its SHA-256 as
`CLUSTOR_SURFACE_DIGEST`. Check a copy of the lock into the downstream
repo and hold the staged one to it:

```rust
//! The clustor surface this repo was written against
//! (`tests/clustor_surface.lock`, a copy of clustor's `surface.lock`).

const STAGED: &str = include_str!("../target/fluxor/clustor-common/surface.lock");
const PINNED: &str = include_str!("clustor_surface.lock");

#[test]
fn clustor_surface_is_the_one_this_repo_was_written_against() {
    let moved: Vec<String> = PINNED
        .lines()
        .filter(|l| !STAGED.lines().any(|s| s == *l))
        .map(|l| format!("- {l}"))
        .chain(
            STAGED
                .lines()
                .filter(|l| !PINNED.lines().any(|p| p == *l))
                .map(|l| format!("+ {l}")),
        )
        .collect();
    assert!(
        moved.is_empty(),
        "clustor's surface moved; check each item against this repo, then \
         copy the staged surface.lock over tests/clustor_surface.lock:\n{}",
        moved.join("\n")
    );
}
```

The failure names each moved item (`const wire.rs::MSG_… = 0x…`,
`fn replica_facade.rs::… = <hash>`), so acknowledging a move is reading those
lines, checking the code that uses them, and committing the new copy
with whatever change they needed. A move in an item this repo does not
use costs only the copy. There is no feature bitset or version label
to consult instead: the lock is the whole answer to "what does the
clustor I build against do".

The lock is the digest's preimage, and clustor's own
`tests/surface_digest.rs` holds the two together, so comparing locks is
pinning the digest, with the diff attached. Where only the short form
fits (a module that wants a build-time assertion, a log line, an
export header), compare `CLUSTOR_SURFACE_DIGEST` from the staged
`surface.rs` instead.

The same digest guards a running cluster: `peer_router` exchanges it
on every peer link and refuses a peer whose digest differs
([compatibility.md](../architecture/compatibility.md#the-surface-digest)),
so a cluster of mixed clustor builds is partitioned, never
misparsing.

### What a log entry may begin with

Every module that reads a log sees every entry in it, clustor's own
included, and tells them apart by how they begin. Two rules keep an
application clear of clustor's, whatever either adds later:

- **Never begin a command with `0xFF`.**
- **Skip committed entries that begin `0xFF`, and empty ones.**

A body that breaks the first is refused for good at every client entrance
(`CLIENT_REJECT_RESERVED`, HTTP 400). That includes raw files sent to
`POST /propose`: a JPEG begins `0xFF`, and so does some UTF-16 text. See
[wire.md](../architecture/wire.md#log-entries) for the kinds and for who may
propose them.

The rest is yours. Clustor neither knows nor checks an application's tags;
modules that share a partition agree on them among themselves. A message
type byte means something only on its own channel, so ids on your own
channels need no agreement with anyone. On a clustor port, send only the ids
clustor defines for it.

### Values larger than an entry

One log entry carries at most `MAX_ENTRY_BODY` (2048 bytes). The
facade's `MAX_COMMAND_BYTES` is the same number, and every entry point
refuses past it: the facade with `ProposeError::CommandTooLarge`, the
gateway with `TOO_LARGE`, and `POST /propose` (1024 bytes) with 413.
Clustor does not chunk above consensus, and it has no body store. A
value larger than an entry goes like this:

1. Store the value's bytes outside the log under a content address (its
   digest), durably, on every replica that will need them, **before**
   proposing anything that names them.
2. Propose a manifest entry that names the blobs: their digests, sizes,
   and the order they join in. It stays well under the entry limit.
3. Apply the manifest like any other entry. The state machine records the
   value as present only when every blob it names is present.
4. Hold a retention floor (`MSG_COMPACTION_FLOOR`) at the oldest manifest
   whose blobs you still keep, re-sent every `floor_republish_ms` and
   released with `u64::MAX` when the partition goes away. Compaction
   then never retires a manifest whose blobs a replaying replica would
   look for. Collect a blob only when no live manifest names it, and
   only after its manifest is below the floor you publish.

A snapshot must carry the manifests, or the blobs, that the state
machine still references. A replica installed from an image needs the
same blobs as one that replayed the log.

loam's body store is this pattern, and so is lattice's chunk-and-manifest
design. Use loam's store rather than build another, unless your blobs
need a different placement.

## Why search paths, not hardlinks

Exposing every substrate module in each downstream tree as a
hardlink to the clustor copy does not work. Tooling that does
atomic-rename-on-write, which includes most editors, silently breaks
a hardlink on the first save, leaving the two paths pointing at
different inodes. Adding a substrate module would require remembering
to `ln -f` it into each downstream tree, with a forgotten link
surfacing as a missing port at `fluxor run` time. And ownership
becomes ambiguous once a downstream tree contains files clustor
owns: "do not modify the downstream repo" stops being checkable, and
one cross-repo change shows as modified in two `git status` outputs.

With search paths, substrate edits land only in
`clustor/modules/app/` and each downstream picks them up at the next
`fluxor run`; a downstream's `git status` shows only its own files;
the substrate/app boundary is visible at the YAML layer in
`module_search_paths:` rather than implicit in disk layout; and
adding a substrate module needs no downstream action.

## Build chain

Each repo packs only what it owns:

| Repo | `fluxor modules build --target bcm2712` packs |
|------|-------------------------------------|
| `clustor` | The seven substrate modules (with the `durability` and `operations` variant fmods), the standalone `session_directory` and `partition_router`, the two bench drivers, `example_consumer`, and the `clustor_cli` applet — full map in [architecture/modules.md](../architecture/modules.md) and the canonical edge set embedded in [running.md](running.md). |
| downstream | That project's own app modules. |

Every project publishes its `.fmod` module artefacts into the
local OCI store (`make publish` per project). A consumer project
that depends on them via
`fluxor.toml::[dependencies]` runs `fluxor modules build --all`; the
build pre-flight materialises the digest-pinned palette from
`fluxor.lock` into the consumer's own
`target/fluxor/<silicon>/modules/<name>.fmod` layout, so no separate
sync step is required. At runtime fluxor's host tool composes the
graph using the manifests it discovers via search paths and resolves
each module's `.fmod` against that output directory.

To build a fresh downstream graph from scratch:

```sh
cd clustor && fluxor modules build --target bcm2712
cd ../<downstream> && fluxor modules build --target bcm2712
fluxor run <graph>.yaml
```

The two module builds are independent. Either order
works; both have to run at least once on a clean tree.

## What lives where

- `clustor/modules/app/<name>/` — substrate source. **Edit here.**
- `clustor/modules/common/*.rs` — the helpers substrate modules share,
  each `#[path]`-mounted from `modules/app/<name>/mod.rs`
  (`#[path = "../../common/wire.rs"]`). The pure ones (constants,
  codecs, state machines) are the ones `crates/clustor-common/src/lib.rs`
  mounts; `surface.rs` and `surface.lock` pin their contract surface.
  The whole directory is published as the `clustor-common` source
  layer and staged into each consumer's
  `target/fluxor/clustor-common/`.
- `clustor/modules/common/wire_channels.rs` — PIC-only channel I/O
  wrappers over `SyscallTable`. Same-project app modules
  `#[path]`-include it; the `clustor-common` cargo crate does not
  export it, so downstream host consumers never see it.
- `clustor/crates/clustor-common/` — the published cargo crate
  façade over the pure files above. Downstream Rust code that wants
  to compile against clustor's helpers depends on `clustor-common`
  rather than reaching into `modules/common/`.
- `<downstream>/modules/app/<name>/` — that product's own source.
- `<downstream>/modules/common/` — that product's own wire and type
  helpers, distinct from clustor's `common/wire.rs`.
- `<consuming-project>/target/fluxor/<silicon>/modules/<name>.fmod` —
  packed artefacts read at runtime. The build pre-flight lands the
  store-resolved fmods here from `fluxor.lock`; `fluxor modules
  build` lands the ones the consumer owns.

## PIC module pitfalls

- **No `core::panicking` symbols.** PIC modules link with
  `--no-undefined` against an arena-only runtime; `rustc` will happily
  emit panic landing pads for runtime arithmetic checks
  (`rem_by_zero`, `div_by_zero`, `index_out_of_bounds`,
  `arithmetic_overflow`) and the linker will then refuse the module
  with `undefined symbol: core::panicking::panic_const_*`. Fix at the
  call site, not the linker:
  - For `x % n` / `x / n`: write `x % n.max(1)` (or `x / n.max(1)`)
    when `n` is a runtime value, even if `module_new` clamps it.
    The optimizer can't see across module boundaries to prove `n != 0`.
  - For slice indexing: prefer `slice.get(i)` / `slice.get_mut(i)` when
    the index is dynamic.
  - Example: `partition_router`'s `(h % num_partitions)` pulls in
    `panic_const_rem_by_zero` unless written as
    `(h % num_partitions.max(1))`.
