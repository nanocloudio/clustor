# Clustor

Clustor is a Raft replication substrate for the nanocloud products
(Lattice, Loam, Quantum). It provides a consensus kernel with
durable log replication, quorum tracking, diagnostic surfaces, and a
typed consumer facade for replicated state machines. It runs
standalone, as shown below, or embedded as the replication layer of
a downstream product.

The implementation is native to the [fluxor](../fluxor/) runtime: a
palette of seven substrate modules (`peer_router`, `consensus`,
`durability`, `gateway`, `admission`, `control_plane`, `operations`)
ships as position-independent `no_std` ELFs and runs cooperatively
on a wired module graph. Alongside the palette sit the standalone
`session_directory`, `directory_front` and `partition_router`
modules, two bench drivers, `example_consumer`, and the
`clustor_cli` applet. A group may span sites, its quorum a majority
across a declared number of them
([multi_site.md](docs/architecture/multi_site.md)).

## Quick start

```sh
fluxor modules build --all      # build the module palette
fluxor run --replicas 3 - <<'EOF'
<the cluster config — embedded in docs/guides/running.md>
EOF
```

The deployment config pipes straight into `fluxor run` from the run
guide, which carries it inline: nothing else to fetch. A node is
ready when `GET /readyz` on its HTTP port (wire port + 10000, so
19090 for the defaults) returns 200; `POST /propose` commits a
replicated entry and answers `committed`. Ports and node identity
come from the command line (`--base-port`, `--http-offset`,
`--var`); the config carries only the graph.
[`docs/guides/running.md`](docs/guides/running.md) has the full
config plus bring-up, smoke checks, and a failover.

## Setup

Clustor consumes fluxor through the local OCI store
(`$FLUXOR_STORE`, default `~/.local/share/fluxor/store`). The
day-to-day guide is
[`docs/guides/consuming_fluxor.md`](docs/guides/consuming_fluxor.md).

```sh
# one-time, per developer machine
git clone git@github.com:nanocloudio/fluxor.git ../fluxor
make -C ../fluxor install    # put the fluxor CLI launcher on PATH
make -C ../fluxor publish    # publish SDK, module palette, runtime into the store

# in clustor's checkout
fluxor modules build --all   # build; pre-flight materialises pinned
                             # artefacts from fluxor.lock
```

To pick up new fluxor changes: `make publish` in fluxor, then
`fluxor update` in clustor to advance `fluxor.lock` to the latest
published digests, and commit the lockfile. When iterating on both
repos at once, add them to `~/.fluxor/workspace.toml`; workspace
members resolve `:latest` automatically and `fluxor sync` writes the
resolved digests through the lockfile.

### Publishing clustor downstream

Projects that depend on clustor pin it through the same store
mechanism by declaring `clustor = "X.Y"` in their
`fluxor.toml [dependencies]`. From clustor's checkout, `make publish`
publishes the `clustor-common` source tree (store reference
`clustor/src/clustor-common`; the cargo crate lives at
`crates/clustor-common/`) and one module artefact per module under
`modules/app/`, each digest-addressed and epoch-annotated.
Downstream consumers then run `fluxor update` in their own
checkouts. Bump `[workspace.package].version` (Cargo.toml), the
matching version in `crates/clustor-common/Cargo.toml`, and
`[project].version` in `fluxor.toml` together before publishing;
`fluxor publish` rejects mismatches.

### The clustor CLI applet

The product CLI is itself a PIC fmod, run by fluxor rather than
built as a host cargo binary:

```sh
fluxor install packaging/applet/clustor/workload.toml     # one-time registration
fluxor exec clustor -- --help                               # the verbs; `<verb> --help` for one
fluxor exec clustor -- crc < payload.bin                    # CRC32C of the input
fluxor exec clustor -- wal-frame < payload.bin              # frame the input as a WAL entry (hex)
fluxor exec clustor -- wal-scan < segment.wal               # durable-prefix scan of a segment
printf '%s' "$FRAME" | fluxor exec clustor -- wal-scan --input hex  # the same, from hex text
fluxor exec clustor -- wal-verify wal/wal.store             # a whole store, as replay would walk it
fluxor exec clustor -- wal-ls wal/wal.store                 # ... segment by segment
fluxor exec clustor -- wal-tail -n 20 wal/wal.store         # its last entries (wal-dump: all of them)
fluxor exec clustor -- meta-dump raft/meta.store            # both raft meta slots, and what boot would do
fluxor exec clustor -- snapshot-verify wal/wal.store        # the snapshot pointer and the file it names
fluxor exec clustor -- wal-truncate --at 1200 wal/wal.store # cut a STOPPED replica's log after index 1200
fluxor exec clustor -- force-group --lost-majority --replica 1 --wal wal/wal.store raft/meta.store  # go on alone, a majority lost for good
fluxor exec clustor -- frame-decode --input hex < frames    # name the messages in a channel capture
```

The online verbs ask a running node over its HTTP admin surface:

```sh
fluxor exec clustor -- status --node 10.0.0.1:18180            # role, indexes, members, follower lag
fluxor exec clustor -- add-learner 3 --node 10.0.0.1:18180     # start replicating to replica 3
fluxor exec clustor -- add-voter 3 --node 10.0.0.1:18180       # promote it once it has caught up
fluxor exec clustor -- remove-voter 1 --node 10.0.0.1:18180    # retire replica 1
fluxor exec clustor -- transfer-leader 2 --node 10.0.0.1:18180 # also: remove-learner, snapshot, freeze, thaw
```

Any node takes a command and passes it to the leader where it is the
leader's. On a node that hosts several partitions, `--partition <id>` says
which one a command is for, and `--partition all` sends it to each in turn
([operating.md](docs/guides/operating.md#nodes-with-several-partitions)).
The node must grant HTTP admin (`default_role`,
[net_http.md](docs/guides/net_http.md#endpoints-and-method-handling)).

The verbs are declared in the applet's `workload.toml`, and fluxor parses
argv against them: it answers `--help` and refuses an unknown verb or
option, or a value outside `--input binary|hex`, with exit 2 before
anything runs. `crc`, `wal-frame`, `wal-scan` and `frame-decode` read
standard input, at most 16 KiB.

The store verbs take a file instead, and its name says what to read: a
store marker (`wal.store`, `meta.store`; `WAL.STO`, `META.STO` on FAT32)
or a partition's floor, reserve or seal slot names the whole store of its
directory; a segment, snapshot or meta slot names that record.
`--partition` picks the partition when the name carries none. They find
and judge records through the code a booting node uses, so their verdict
is the boot's.

`wal-scan` decides through the same verdict functions as the
`durability` module's replay (`modules/common/wal_walk.rs`), so its
verdict on a segment image is the durable prefix a replica would
recover. Exit codes, for every verb: 0 clean; 1 a stop that taints what
follows (torn header, corrupt payload, index gap, with its offset and
reason), a damaged record, a store a boot would refuse, or a
node that refused the command; 2 a usage error; 3 a file that could not be
read or written, or a node that did not answer; 4 intact, but sealed
contents that need the vault. Module source:
[`modules/app/clustor_cli/`](modules/app/clustor_cli/); packaging:
[`packaging/applet/clustor/`](packaging/applet/clustor/).

## Repository layout

| Path              | Contents |
|-------------------|----------|
| `modules/app/`    | `no_std` PIC modules: the seven substrate modules, `session_directory`, `directory_front`, `partition_router`, the `consensus_bench` / `nvme_bench` drivers, `example_consumer`, and `clustor_cli`. `fluxor modules build` packs each into a `.fmod`, plus one per declared variant (`durability` has three `volatile` variants, `operations` a `headless` one). |
| `modules/common/` | Shared types, wire constants, the WAL frame contract, the consumer facade, and the HTTP admin mapping. Pulled into each app module via `#[path]`. |
| `crates/`         | `clustor-common`, the publishable cargo crate re-exporting the pure `no_std` subset of `modules/common/` for host consumers. |
| `packaging/`      | Distribution packaging; `packaging/applet/clustor/` holds the CLI applet's graph and workload manifest. |
| `tools/`          | The `clustor-bench` host crate (`clustor-scrape`, `clustor-loadgen`) and repository scripts. |
| `docs/`           | Stable reference: guides (`docs/guides/`) and architecture (`docs/architecture/`). Indexed by [`docs/overview.md`](docs/overview.md). |
| `fluxor.toml`     | Project manifest for the `fluxor` CLI: identity, dependencies, project policy. |
| `Makefile`        | Thin alias layer over the `fluxor` CLI; `make help` lists the targets. |

## Module map

Each module is one scheduler entity with one arena; components are
source subtrees inside it, stepped by an explicit dispatch table so
intra-tick ordering is owned in one place. Cross-module edges are
fluxor mailbox channels.

| Module          | Components | Role |
|-----------------|------------|------|
| `consensus`     | raft, replicator, commit, apply | Elections, log replication, commit ordering, apply fan-out |
| `durability`    | wal, ledger, snapshot, keys | Segment WAL, quorum durability tracking, snapshots |
| `peer_router`   | — | Wire envelope demux between replicas and clients |
| `gateway`       | surface, codec, throttle | Client framing, proposal tagging, admission |
| `admission`     | proof_cache, read_gate, flow | Proof cache, read gating, PID flow control |
| `control_plane` | cp, placement | Control-plane proof and placement feed |
| `operations`    | rbac, admin, health, http | Admin commands, readiness, diagnostic HTTP |

The full wiring is the graph embedded in
[`docs/guides/running.md`](docs/guides/running.md);
[`docs/architecture/modules.md`](docs/architecture/modules.md) has
the per-module reference and design rationale.

## Consumer facade

Replicated applications integrate against the `no_std` helper at
[`modules/common/replica_facade.rs`](modules/common/replica_facade.rs):

```rust
#[path = "../common/replica_facade.rs"]
mod replica_facade;
```

It provides `build_tagged_proposal`, `InflightTable`,
`CommittedSubscriber`, `MembershipView`, and `ReadGateInputs`;
`committed_core` beside it applies the committed stream and handles app
snapshot capture, export and install. The normative contract is
[`docs/architecture/consumer_facade.md`](docs/architecture/consumer_facade.md).

## Status

| Surface | State |
|---------|-------|
| `consensus` (raft) | Leader election, AppendEntries, log matching, conflict repair, leadership transfer: working. |
| `durability` (wal / ledger) | Per-partition WAL, fsync acknowledgement, quorum durability: working. |
| `consensus` (apply) | Strict commit-order delivery, snapshot reset, per-entry fan-out: working. |
| `durability` (snapshot) | Manifest handling, chunked install/export, follower catch-up: working. |
| `admission` | Fresh→Cached→Stale proof ladder, strict-fallback transitions, read permits: working. |
| `operations` (admin) | `FREEZE`, `THAW`, `TRANSFER_LEADER`, `DURABILITY_MODE` and `SNAPSHOT_TRIGGER` route through. `ADD/REMOVE_VOTER` and `ADD/REMOVE_LEARNER` run joint consensus with union quorum enforced during the joint phase. See [`docs/architecture/lifecycle.md`](docs/architecture/lifecycle.md#membership-changes-and-joint-consensus). |
| `partition_router` | FNV-1a partition routing; 2-partition graphs working. Every admin command names its partition. |
| `control_plane` | Emits a synthetic proof on a fixed schedule; a production control-plane feed is the next milestone. |
| Telemetry | Every module reports on the fluxor telemetry ring, read with `fluxor-collect`; `/readyz`, `/why` and `/status` served per node by `operations`. |

## Documentation

- [`docs/guides/running.md`](docs/guides/running.md) — bring-up and smoke checks.
- [`docs/overview.md`](docs/overview.md) — index of everything below.
- [`docs/architecture/`](docs/architecture/) — concepts, wire format,
  replication, lifecycle, security posture, observability,
  compatibility, consumer facade, session directory.
- [`docs/guides/`](docs/guides/) — guides: proposal correlation,
  substrate sharing, HTTP surface, fluxor consumption.

## License

See [`LICENSE`](LICENSE).
