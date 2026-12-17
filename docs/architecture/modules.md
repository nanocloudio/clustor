# Module Graph

Clustor is a graph of seven cooperative fluxor substrate modules,
plus `example_consumer` as a minimal downstream demo wired into the
smoke graph. The modules implement Raft consensus, durability, and
a small control plane. They ship as position-independent `no_std`
ELFs, communicate over mailbox channels, and run on the fluxor
runtime — Pi 5 hardware or a `linux` host harness. There is no
separate library layer beneath the graph.

Each module is one source tree, one `manifest.toml`, one scheduler
entity, one arena. Inside a module the work is split into
**components** — `consensus/raft.rs`, `durability/wal.rs`, and so
on — one state struct each, interacting only through
message-shaped functions with the same payloads the wire layer
uses. The module's step function is an explicit ordered dispatch
table over those components, so intra-tick delivery order is
owned in exactly one place. The practical consequence is
that a component is liftable back out into a standalone graph node
by reintroducing a manifest and replacing its message-shaped calls
with ports.

The decomposition pins each module to a single scheduling concern
with bounded step time — each component declares its own per-step
bound and the dispatch table cites them, because the ~2 ms step
guard budgets the *sum*. Modules with shared deadlines and tight
data dependencies sit on the same core; cross-core hops use
SEV/WFE-woken mailbox channels. The consensus hot path is interior: `raft → replicator →
commit → apply` runs as one fused dispatch inside `consensus`
with no scheduler dispatch and no tick boundary between the
components, and the log-append leg reaches `durability` over a
single channel hop.

---

## Module reference

### Network surface

The network stack comes from fluxor: a per-target NIC driver plus
the foundation modules `ip` and `tls`, expanded into the graph by
the `platform.net` stack. The rest are clustor's own.

| Module | Description |
|--------|-------------|
| NIC driver | The target's NIC driver, selected by the `platform.net` expansion — `rp1_gem` on Pi 5 / bcm2712 (`e810`, `virtio_net` on other targets); exchanges raw frames with the IP stack at line rate. *(fluxor driver)* |
| `ip` | TCP/UDP socket service with connection tracking; provides the transport substrate for all HTTP and Raft RPC traffic. *(fluxor foundation)* |
| `tls` | TLS 1.3 termination (ChaCha20-Poly1305, AES-GCM, P-256 ECDH) with SPIFFE identity and X.509 validation. *(fluxor foundation)* |

### `peer_router`

Multi-peer connection routing. Maps replica_id to TCP connections,
dials peers by authority with reconnection backoff, demuxes routed
envelopes per peer, and splits inbound traffic between the client path
(`cleartext` → `gateway.requests`) and the peer paths (`peer_rx` →
`consensus.ack`, `raft_rpc` → `consensus.rpc`). Outbound peer traffic
arrives on `peer_tx` / `repl_tx`; client responses on `client_resp`.

`tls_identity` carries each handshake's outcome, and the router decides
which replica a connection may claim to be from the key it presented
(see [security.md](security.md#peer-identity)). A bound link then
carries no raft record until the peer's `MSG_PEER_SURFACE` shows it runs
the same contract surface
(see [compatibility.md](compatibility.md#the-surface-digest)). `dial_in` / `dial_out`
give the dialled links a transport of their own, so a TLS client can sit
in front of them while a TLS server fronts the listener, each module in
the one role it holds; unwired, dials share `net_in` / `net_out`.
`client_identity` re-keys each connection's identity to the id its
client frames carry, for an admission stage that judges commands by key.
With `forward_peer: 1` each client connection's peer (the transport's
`MSG_PEER`) goes out on `cleartext` as `MSG_CLIENT_PEER` under the
client id, ahead of its first frame — what Quantum's MQTT anchor matches
a connection the transport moved to it by — its mirrored output horizon
(the transport's `MSG_HORIZON`) as `MSG_CLIENT_HORIZON`, and, for a
connection a takeover resumed here, its predecessor's position (the
transport's `MSG_RESUMED`) as `MSG_CLIENT_RESUMED`. The consumer's
`MSG_CLIENT_DELIVERED` on `client_resp` goes to the transport as
`CMD_DELIVERED`, in order with the client's responses, so the cursor it
carries is the one a successor resumes from.

A client response is only ever written to a client's connection. A
response tagged with a slot holding a replica link is dropped and
counted: a peer link carries partitioned peer records, and a client
frame written onto it would be read as a record header and desync the
stream. A tag like that belongs to no wire client — another namespace's
connection number, or one already closed.

| | |
|---|---|
| Inputs | `net_in`, `peer_tx`, `repl_tx`, `client_resp`, `tls_identity`, `dial_in` |
| Outputs | `net_out`, `cleartext`, `peer_rx`, `raft_rpc`, `dial_out`, `client_identity`, `learner_admin` |
| Params | `self_id`, `peer_count`, `listen_port`, `peer{0..4}`, `peer{0..4}_key`, `require_identity`, `partitions`, `max_link_s`, `forward_peer`, `metrics_interval_ms` |
| Metrics | `connections_open`, `bytes_in`, `bytes_out`, `frames_dropped`, `tx_refused`, `client_refused`, `surface_refused` |

### `consensus`

Raft leader election, log replication, quorum commit and ordered
apply. Declares `capabilities = ["replication.state_machine"]` — the
replicated state-machine role from fluxor's `capability_surface.md`,
typo-checked against the capability vocabulary. The declaration is
vocabulary, not wiring: graphs attach to the surface's ports
explicitly until a fluxor validator/resolver consumes the name.

| Component | Responsibility |
|---|---|
| `raft` | Elections with pre-vote, proposal batching, follower log matching and §5.3 conflict repair, admin/config apply, two-slot CRC metadata persistence (`RAFT<pppp>.M<slot>`). |
| `replicator` | AppendEntries pipelining to followers, ack processing, WAL read-back catch-up, snapshot chunk transfer. |
| `commit` | Fuses quorum match indices with durability acks into the commit horizon, gated on durability mode (strict / group_fsync / relaxed). |
| `apply` | Ordered, deduplicated delivery of committed entries plus the linearizable-read queue. Committed entries wait in a bounded buffer. When it is full, the entry strict order is waiting for displaces the newest buffered entry that has not begun delivery; the displaced entry is still durable in the WAL and is refetched once it is the head, so a long replay behind live commits cannot wedge the head out of the buffer. |

The dispatch order is `raft → replicator → commit → apply`. The
hot edges between them — AppendEntries fan-out, log-body
observation, match indices, commit horizons, read probes,
committed admin/config bodies, voter-set updates — are interior
seams, not ports: producer-owned byte rings for the AE and body
fan-outs, a coalesced per-replica max array for match indices,
monotone latches for the commit horizons, and small fixed queues
for read probes. `commit` dispatches after `raft`, so the horizon
raised in step N reaches `raft` in step N+1: a deliberate one-tick
feedback, the same shape a channel edge has.

| | |
|---|---|
| Inputs | `rpc`, `proposals`, `admin_proposals`, `proposals_tagged`, `proposals_partitioned`, `proposals_partitioned_tagged`, `snapshot_installed`, `wal_flushed`, `wal_replay_complete`, `ack`, `snapshot_rx`, `durable`, `cp_state`, `read_permits`, `read`, `entry_reply` |
| Outputs | `rpc_out`, `net_out`, `log_append`, `partition_state`, `proposal_assigned`, `leader_state`, `admin_applied`, `log_maintenance`, `lag_signal`, `snapshot_import`, `snapshot_request`, `cross_durability_ack`, `committed_entries`, `applied`, `entry_request`, `durable_horizon` |
| Params | `self_id`, `voter_count`, `election_timeout_ms`, `heartbeat_interval_ms`, `proposal_batch_max`, `proposal_batch_timeout_ms`, `partition_id`, `root_path`, `meta_dir`, `peer_count`, `pipeline_depth`, `durability_mode`, `persist_meta`, `name_fence`, `site_map`, `min_sites`, `metrics_interval_ms` |

Two inputs and one output are shared handles with an in-module
demux, because fluxor caps a module at 16 ports per direction:

- `cp_state` carries both admission signals — `MSG_CACHE_STATE` to
  `commit`, `MSG_FALLBACK_SIGNAL` to `raft`. Both `admission`
  outputs wire here and fan in.
- `entry_request` / `entry_reply` serve both WAL read-back
  consumers. Request ids with bit 31 set belong to the `apply` component's gap
  refetch; the bit-31-clear half belongs to the `replicator`
  component's catch-up read-back.

`consensus` requires an `fs` write contract: `raft` persists term,
`voted_for` and the durable index/term pair to two CRC-protected slot
files, `RAFT<pppp>.M<slot>` (root-level 8.3 names when
`root_path = 1`) or `<meta_dir>/meta<slot>` otherwise (`meta_dir`
defaults to `raft`), with that directory created at first persist.
`meta_dir` may name an absolute path — a volume — up to 128 bytes
with no `..` component; its parents must exist, and a value it
refuses (too long, a `..`, a NUL, `/` alone, or any value beside
`root_path = 1`) fails construction. Keep it on the same storage as
durability's `wal_dir`: a log that outlives the term and vote it was
written under lets a restarted replica vote twice in one term. A persist failure
is counted (`meta_write_errors`), logged once, and withholds vote
grants and election starts until the store recovers. Setting
`persist_meta = none` disables metadata persistence deliberately:
the agreement-only posture described in
[replication.md](replication.md#agreement-without-durability),
paired with the durability module's `volatile` variant and
`durability_mode = relaxed`. Consensus refuses `persist_meta = none`
beside any other durability mode (`[raft] persist_meta=0 refused`): a
replica that forgets its vote but keeps a durable log could vote twice
over entries a client was told were durable.

### `durability`

Write-ahead log, quorum durability ledger, snapshots and key
epochs.

| Component | Responsibility |
|---|---|
| `wal` | Segment-file WAL: CRC32C framing (or sealed v1 frames with `aead` set), replay, group/async-fenced fsync, truncation, compaction bounded by the retention floors, gap-refetch and cold-read serving. Sealed, it also owns the nonce-domain allocator and the key epochs (see [security.md](security.md)). |
| `ledger` | Per-replica durable indices → quorum durability proofs. |
| `snapshot` | Manifest persistence, chunked install transfer, app-snapshot round trip; sealed chunk bodies with `aead` set. |
| `keys` | DEK epoch timer. Unsealed it hands the epoch label to `snapshot`; sealed it asks `wal` for a new key epoch, and `snapshot` seals under the epoch `wal` has established. |

Dispatch order is `keys → wal → ledger → snapshot`. `wal`'s
durable high-water and its rotation trigger land in monotone
latest-wins latches drained between components, so ledger progress
and snapshot triggering are placed at the durability points
themselves rather than behind channel capacity.

| | |
|---|---|
| Inputs | `entries`, `entry_request`, `compact_before`, `ack`, `import_chunks`, `trigger`, `install_request`, `retention_floor`, `app_snapshot_body`, `slot_activate`, `cold_read`, `app_install_ack` |
| Outputs | `flushed`, `replay_complete`, `entry_reply`, `compaction_signal`, `quorum_durable`, `export_chunks`, `manifest_auth`, `installed_local`, `app_snapshot_ctl`, `cert_refresh`, `cold_read_reply` |
| Params | `encoding`, `segment_bytes`, `aead`, `cluster`, `partition_id`, `partitions`, `self_id`, `fsync_mode`, `group_window_ms`, `group_max_pending`, `root_path`, `wal_dir`, `skip_replay`, `bench_only`, `fixed_segment`, `preallocate_settle_ms`, `fence_depth`, `voter_count`, `name_fence`, `disk_reserve_bytes`, `floor_slots`, `floor_republish_ms`, `metrics_interval_ms` |
| Variants | `disk` (default), `volatile`, `volatile_64`, `volatile_1024` |

`disk` is the durable composition: FS-backed segments and
snapshots, quorum proofs on `quorum_durable`. `volatile` selects
the WAL's in-memory retention at compile time, skips replay, and
**compiles the ledger component out** — `ack` and `quorum_durable`
are absent from its port set, so a volatile composition cannot
emit a durability proof. Acknowledgements on `flushed` mean
replicated-volatile at best, and graph validation rejects a
wiring that expects a proof from a volatile node.

The variant also decides the module's state footprint, which is
what makes it deployable on a constrained target. Each build
carries only the ring its retention model uses: a disk build holds
the 8192-slot entry-location map and a single body slot, a
volatile build holds `VOLATILE_RETENTION_SLOTS` of each. `Wal` is
the largest component either way, so it is the dominant term:
`size_of::<Wal>()` is bounded at compile time by
`WAL_FOOTPRINT_BUDGET`, and comes to:

| Variant | Entries retained | `size_of::<Wal>()` |
|---|---|---|
| `disk` | in segments | 296,240 B |
| `volatile_64` | 64 | 166,176 B |
| `volatile` | 256 | 568,608 B |
| `volatile_1024` | 1024 | 2,178,336 B |

The three volatile builds differ in nothing else. Choose by how far a
replica may fall behind, or how long it may be away, before catching it
up by snapshot costs less than holding the entries.

The kernel allocates module state from `module_state_size()` rather
than BSS, so nothing in the linker output would show a regression
here and that assertion is what catches one.

A volatile build takes snapshots on demand only. It never rotates a
segment, so the rotation trigger never fires. When a follower needs an
entry the ring no longer holds, consensus raises `install_request`. The
install is then made for that request:

- With an app state machine, it is a portable copy the leader's app
  exports at that moment (`MSG_APP_SNAPSHOT_EXPORT_REQUEST`).
- Without one, it is a manifest at the commit index.

Nothing is stored ahead of time that could be stale or missing when it
is needed, and a cadence trigger would only capture images nobody asks
for. `volatile_restarted_follower_rejoins_via_snapshot` (manifest),
`example_consumer_e2e` and `session_directory_e2e` (app state) each
restart a follower empty past the ring and rebuild it this way.

`partition_id`, `self_id`, `root_path` and `wal_dir` are shared
across all four components, so the on-disk layout for segments and
snapshots is chosen once per module rather than per component.

`wal_dir` (default `wal`) is the directory segments, the floor
sidecar, the seal state and snapshots live in when `root_path = 0`:
relative to the working directory, or absolute — how a workload keeps
its log on a volume lent at an absolute path. Up to 128 bytes
(`STORE_DIR_MAX`, `modules/common/store_dir.rs`), no `..` component;
its last component is created at first open and its name fenced, its
parents must exist. A value it refuses (too long, a `..`, a NUL, `/`
alone, or any value beside `root_path = 1`) fails construction
(`[wal] wal_dir refused`) rather than writing elsewhere.

`root_path = 1` names files by two hex digits of partition id, so it
hosts partition ids 0..255 only (`ROOT_LAYOUT_PARTITIONS`,
`modules/common/types.rs`). A hosted range reaching past 255 fails
construction, and a runtime `MSG_SLOT_ACTIVATE` past it is refused,
logged and counted in `slot_activations_refused`; two partitions never
share a file name.

`skip_replay = 1` starts the log fresh, discarding what is on disk. A
`disk` build refuses it unless the graph also sets `bench_only = 1`,
which marks the graph as a benchmark (`[wal] skip_replay refused`).
The `volatile` variant has nothing to replay and always skips.

`disk_reserve_bytes` is the minimum size of the disk reserve the WAL
releases when the disk fills ([lifecycle.md](lifecycle.md#disk-full));
0 (the default) means the 1 MiB floor, and the size made is never less
than twice the last snapshot body.

Application retention floors (`MSG_COMPACTION_FLOOR`, one per kpg)
bound segment retirement. The table holds `floor_slots` of them
(default 32, at most 64). A publisher re-sends each floor at least every
`floor_republish_ms` (default 5000) and releases it with `u64::MAX` when
the kpg goes away. A floor that finds the table full fails compaction
closed (`[wal] floor full`, gauge `wal_floor_overflow`); the latch clears
itself once a whole republish period passes with no floor going
unrecorded, because by then every live floor has been re-sent into the
table (`[wal] floor overflow cleared`). Floors never expire.

### `gateway`

Client envelope routing, framing/correlation and admission.

| Component | Responsibility |
|---|---|
| `surface` | Demuxes inbound clustor wire envelopes from `peer_router` to the raft-RPC, client and admin routes; frames outbound responses, rejects and telemetry payloads back toward the connection namespace that asked. Not an HTTP parser — `operations` owns HTTP framing. |
| `codec` | Request framer and `conn_id` correlation hub: stamps correlation ids (dense from 1, bit 63 clear), binds them to assigned WAL indices (a follower's writes are forwarded to the leader by consensus, and their refusals come back on the assignment port), applies placement-epoch fencing. |
| `throttle` | Credit-based admission. Consumes credits from `admission` and rejects or admits requests against the throttle envelope. |

Dispatch order is `codec → throttle → surface`, and the client
path runs `surface → codec → throttle` **within one step**: every
frame the module consumes has a terminal route in that same step —
admitted, rejected, or structurally dropped — so no consumed
proposal is ever held. An unwired `credit_supply` means unlimited:
a graph with no admission module runs the gateway unthrottled by
design, rather than inheriting a hidden bootstrap ceiling.

| | |
|---|---|
| Inputs | `requests`, `admin_responses`, `applied`, `placement`, `proposal_assigned`, `leader_state`, `credit_supply`, `proposals`, `client_requests` |
| Outputs | `raft_rpc`, `responses`, `admin_req`, `proposals_tagged`, `rejected`, `reads`, `client_responses` |
| Params | `self_id`, `min_epoch`, `client_replies`, `metrics_interval_ms` |
| Metrics | `throttle_admitted`, `throttle_rejected`, `surface_responses_dropped`, `surface_client_replies_discarded` |

`proposals` is the external injection point for already-correlated
traffic: bench drivers and the `operations` module's `/propose` and
admin-PROPOSE bridges feed it, and it is admitted through the same
throttle as wire-side client traffic. `client_requests` is the
intake for producers that own their own connection namespace and
have already demuxed the request — `[conn_id:u16 LE][body]` framed as
`MSG_CLIENT_PROPOSAL` or `MSG_CLIENT_READ_REQUEST`, drained in the
dispatch table after `surface` and handed straight to the codec.

Wire clients and a `client_requests` producer number their connections
independently, so a reply leaves toward the namespace that asked: wire
clients on `responses`, producers on `client_responses`. Each
correlation entry carries its namespace, which is what decides the
egress. A graph with producers only may leave `client_responses`
unwired and take their replies on `responses`; a graph wiring both
intakes must wire it, or declare `client_replies = 0`, and otherwise
refuses to start — on a shared port a reply would reach whichever
namespace held that connection number. `client_replies = 0` says the
producers read no replies at all, so theirs are discarded and counted.
Traffic on `proposals` arrives already correlated by its producer, and
the gateway answers only correlations it issued itself; a reply it
cannot place is dropped and counted rather than misrouted.

### `admission`

Control-plane proof freshness, linearizable-read gating and flow
control.

| Component | Responsibility |
|---|---|
| `proof_cache` | CP proof age ladder (Fresh / Cached / Stale / Expired); publishes transitions and the strict-fallback signal when proofs age past the grace period. |
| `read_gate` | Issues standing linearizable-read permits while the cache is Fresh or Cached; withholds them during strict fallback. |
| `flow` | Credit controller (entry and byte pools) steered by the replication and durability lag the leader reports; publishes credits, carrying the throttle envelope on the same `credits` path. |

Dispatch order is `proof_cache → read_gate → flow`; a ladder
transition is delivered into the read gate in the same step it
happens, so the permit state can never lag the cache state by a
tick.

| | |
|---|---|
| Inputs | `proof`, `input`, `lag` |
| Outputs | `cache_state`, `fresh_state`, `strict_fallback`, `permits`, `credits` |
| Params | `entry_credit_max`, `byte_credit_max_kib`, `sample_period_ms`, `entry_rate_per_sec`, `fresh_threshold_s`, `grace_period_s`, `metrics_interval_ms` |
| Metrics | `flow_entry_credits`, `flow_byte_credits`, `flow_lag` |

`proof` and `input` are the same contract on two attach points, as
are `cache_state` and `fresh_state`. Deployments differ in which
name they wire; all four are part of the published surface.

### `control_plane`

| Component | Responsibility |
|---|---|
| `cp` | Periodic control-plane proofs on a fixed 5 s refresh tick (`REFRESH_FRESH_MS`), plus tenant records and capability manifests. |
| `placement` | Epoch-based partition-to-node routing and kpg-keyed epoch events. |

`cp` is a timer-driven source. `placement` also runs shard migrations: it
takes operator commands on `migration_cmd`, writes each phase to
`migration_record`, moves on when that record comes back on
`committed_entries`, and starts the new group through `slot_activate`.
Only the leader named on `leader_state` accepts a command.

| | |
|---|---|
| Inputs | `migration_cmd`, `committed_entries`, `leader_state` |
| Outputs | `proof`, `tenant_records`, `capabilities`, `routing`, `epoch_events`, `migration_record`, `slot_activate` |
| Params | `self_id`, `peer_count`, `auto_topology`, `metrics_interval_ms` |

`tenant_records`, `capabilities` and `epoch_events` are optional:
graphs without tenancy or session fencing leave them unwired. A graph that
never migrates a shard leaves the three inputs, `migration_record` and
`slot_activate` unwired too.

### `operations`

Admin admission, admin workflows, readiness and the HTTP diagnostic
surface.

| Component | Responsibility |
|---|---|
| `rbac` | Evaluates RBAC roles (Operator / Observer / BreakGlass) from the commanding connection's identity: key fingerprints pinned by `operator_keyN` / `observer_keyN` first, then a verified name as a prefix match against `admin_svid_prefix` / `observer_svid_prefix`. An operator match also grants BreakGlass. Writes the audit stream on `audit_events`. |
| `admin` | Idempotency-keyed admin envelope. Finds the partition a command is for and refuses one that does not say where the node hosts several. Sends the consensus ops to that partition's `consensus` on `raft_commands`, and the migration / placement / tenant-quota / shard-map ops to the control-plane controller. Answers with the `ADMIN_STATUS_*` outcome; the joint-consensus path is documented in [lifecycle.md](lifecycle.md#membership-changes-and-joint-consensus). |
| `health` | Keeps the newest state of each partition the node hosts, as `consensus` and `session_directory` report it, and answers `/readyz`, `/why` and `/status` from it. |
| `http` | Owns what each request means: serves `/readyz`, `/why`, `/status`, `POST /admin/<op>` and `POST /propose` as the provider of wave `http`'s application-route exchanges (fluxor SDK exchange contract). HTTP mechanics live in wave's `http` module on a dedicated listener — by convention `LISTEN_PORT + 10000`. See [../net_http.md](../guides/net_http.md). |

Every admin command is admitted through `rbac` and there is no
path around it. Wire commands arriving on `admin_req` are
evaluated against identity bindings; `POST /admin/<op>` evaluates
as `default_role`, because HTTP carries no peer identity, and is
denied with 403 when that role is insufficient. `default_role` is
observer unless the graph sets operator (`default_role: 1`), so HTTP
admin, and wire admin with `identity` unwired, are refused by default;
an operator default logs `[rbac] WARN default_role=operator` at boot. `admin_requests`
accepts pre-authorized commands from a graph that runs its own
admission upstream; their answers leave on `admin_answers` when it is
wired (the includer of `clustor-directory-group` reads them there), on
`responses` otherwise, and an answer the port cannot take waits rather
than being dropped. The decision is externally observable on both
sides: `denied` carries the refusals and `authorized` tees the
commands that passed, carrying the same `MSG_ADMIN_COMMAND` bytes
the `admin` component received, the partition among them. The tee is best-effort — dropped
on backpressure — and is never in the path of that delivery.

Dispatch order is `health → rbac → admin → http`. An authorized command delivers into `admin` in the same step
`rbac` admits it.

| | |
|---|---|
| Inputs | `admin_req`, `identity`, `admin_applied`, `admin_requests`, `partition_state`, `proposal_assigned`†, `applied`†, `proposal_rejected`†, `request_in`† |
| Outputs | `responses`, `denied`, `audit_events`, `raft_commands`, `raft_proposal`, `readyz`, `why`, `proposal`†, `authorized`, `response_out`†, `migration_cmd`, `admin_answers` |
| Params | `admin_svid_prefix`, `observer_svid_prefix`, `default_role`, `emit_interval_ms`, `operator_key{0..3}`, `observer_key{0..3}`, `metrics_interval_ms` |
| Variants | `diag` (default), `headless` |

† Present in the `diag` variant only.

`request_in` / `response_out` are the provider side of the fluxor
SDK exchange contract (`ExchangeRequest` / `ExchangeResponse`), wired
to wave `http`'s `request_out` / `response_in`. Requests are
collected whole with the contract's `Collector` and every answer is
one record placed through `ExchangeOutbox`. Answers echo the exchange
id the server chose, so a deferred `/propose` answer can never land on
a client that merely inherited a recycled connection.

`diag` carries the full HTTP diagnostic surface. `headless`
compiles the `http` component out and omits its ports entirely;
readiness still publishes on `readyz` and `why`, so a deployment that must not expose HTTP selects the
variant rather than trusting a config flag.

### Standalone modules

These are not part of any composite. `session_directory` joins
none because it internalizes no edge inside one; the bench drivers
and the example consumer are driver-side.

| Module | Description |
|--------|-------------|
| `session_directory` | Session directory / reservation authority: single-writer session bindings, quorum-committed counter-block grants, wrapped-key custody, fence ordering, and unsafe-recovery voiding, as a replicated consumer over `modules/common/session_registry.rs`. Replies only from the committed-entry stream. See [session_directory.md](session_directory.md). |
| `directory_front` | One directory namespace behind a consumer's own port pair — the broker and egress surfaces: `rs/` egress block and address-range reservations, `att/` attachment boundaries, `op/` operation records (`op_kind: evacuation` for a failure-domain controller's). Tags each request with an id of its own, resends one unanswered after `retry_ms` (the command's operation id makes it a retry), streams an `op/` REPLAY, skips other requesters' replies and refuses what is not its namespace or kind. Logic in `modules/common/directory_front_core.rs`. See [session_directory.md](session_directory.md#fronts-the-broker-and-egress-surfaces). |
| `partition_router` | Places each proposal on a raft partition — by the proposer's shard id, or by a hash of the body — and writes it to that partition's output with the correlation prefix kept. A proposal leaves its input only when its output has taken it whole. One full output therefore holds back its input port for every partition, so that a key's proposals stay in order and the proposer sees the wait; the tagged and untagged ports do not hold each other. A partition that has lost its quorum stops taking proposals, so it holds up the others until it recovers: give partitions that must not share that fate a router each. A tagged proposal whose partition has no output is answered `MSG_PROPOSAL_REFUSED` (`NOT_LEADER`) on `refused`, which a graph wires where `consensus.proposal_assigned` goes; an untagged one is dropped and logged, `[prtn] proposal dropped`. |
| `consensus_bench` | Load injector for the consensus path (bench graphs only). |
| `nvme_bench` | Device-floor and WAL-path storage driver (bench graphs only). |
| `example_consumer` | The reference state machine, built on `modules/common/committed_core.rs`: applies `consensus.committed_entries` in order (peek, apply, discard), installs images from `durability.app_snapshot_ctl` and acknowledges them, and answers capture requests (local and portable) on `snapshot_export`, labelled with its own applied position. One instance serves every partition the group hosts. Logs `[example] p=<n> acc=<hex> idx=<n>` for each, each second. `configs/example-consumer-3node-volatile.yaml` wires it, and `configs/example-consumer-3node-2p.yaml` over two partitions on disk; `tests/example_consumer_e2e.rs` checks the replicas agree after a restart and after a follower is rebuilt from an image. See [consumer_facade.md](consumer_facade.md#applying-the-committed-stream). |
| `clustor_cli` | The operator CLI as a fluxor cli-applet: one PIC module behind `fluxor exec clustor -- <verb>`. The verbs are declared in `packaging/applet/clustor/workload.toml`, one graph per verb; fluxor parses argv, and the module reads its verb and options from the graph. `crc`, `wal-frame`, `wal-scan` and `frame-decode` read standard input (`--input binary\|hex`). `wal-ls`, `wal-verify`, `wal-dump`, `wal-tail`, `wal-truncate`, `meta-dump`, `snapshot-inspect` and `snapshot-verify` read a store's files through the `fs` contract. All of them decide through the code a node runs: replay's verdicts and segment discovery (`common/wal_walk.rs`), raft's slot classification and boot decision (`common/meta_slot.rs`), the snapshot pointer and file checks (`common/snap_format.rs`) and the store names (`common/store_names.rs`). `wal-truncate` and `force-group` (one survivor becomes the group) are for a stopped replica only. `status` and the operator commands (`snapshot`, `freeze`, `thaw`, `transfer-leader`, `add-`/`remove-learner`, `add-`/`remove-voter`) are one HTTP exchange each with the node `--node` names, through wave's client (`online.rs`). `admit` and `retire` see a membership change through: they read `/status`, send the command it calls for (`steer.rs`) and repeat until the replica is a voter, or no member. They decide only from what the group reports, so a run cut short is carried on by running it again. Exit codes: 0 clean, 1 a tainted stop, a damaged record or a store boot would refuse, 2 usage, 3 I/O, 4 sealed contents that need the vault. |

---

## Graph definition

The canonical graph definition is embedded in
[the run guide](../guides/running.md). It enumerates:

- **7 substrate modules** — `peer_router`, `gateway`, `consensus`,
  `durability`, `control_plane`, `admission`, `operations` — with
  no execution-domain block; every module runs in the default
  domain.
- **The full edge set**, grouped by concern: `linux_net` ↔
  `peer_router` (no TLS in this config), peer_router → application
  routes, HTTP routing, the client pipeline, the HTTP `/propose`
  bridge (`operations.proposal` → `gateway.proposals`,
  `consensus.proposal_assigned` → `operations.proposal_assigned`,
  `gateway.rejected` → `operations.proposal_rejected`,
  `consensus.applied` → `operations.applied`), flow control, Raft
  replication, persistence, commit → apply, snapshots, keys,
  control plane, admin, telemetry, and the HTTP diagnostic
  surface.
- **Platform integration** via `platform: net: {}`, which injects
  the target's network module (`linux_net` on the host harness);
  `peer_router` wires to it directly.
- **Response path:** `consensus.applied` → `gateway.applied` →
  `gateway.responses` → `peer_router.client_resp` → `linux_net`
  → client. Throttle rejects (`MSG_CLIENT_REJECT`) ride the same
  path, framed by the gateway's surface component.

The yaml is the authoritative module list and edge set; per-module
port contracts live in each module's
[`manifest.toml`](../../modules/app/).

The graph is intentionally cyclic. `accept_cycles: true` tells
fluxor's `prepare_graph` to route the remaining feedback edges via
the end-of-tick fixed point: `consensus ⇄ durability` (append →
flush → durable → commit) and `consensus ⇄ peer_router`
(AppendEntries → response). Those two are the whole of it — the
raft election and commit-feedback cycles are in-module control
flow, not graph edges.

```mermaid
graph LR
  net[linux_net] <--> pr[peer_router]
  net <--> ops[operations]
  pr -->|cleartext| gw[gateway]
  pr -->|raft_rpc, peer_rx| cons[consensus]
  gw -->|proposals_tagged, reads| cons
  gw -->|responses| pr
  gw -->|admin_req| ops
  cons -->|proposal_assigned, leader_state, applied| gw
  cons -->|rpc_out, net_out| pr
  cons -->|log_append, entry_request, cross_durability_ack, snapshot_import| dur[durability]
  dur -->|flushed, replay_complete, quorum_durable, entry_reply, export_chunks, installed_local| cons
  dur -->|manifest_auth| pr
  cons -->|lag_signal| adm[admission]
  cp[control_plane] -->|proof| adm
  cp -->|routing| gw
  adm -->|cache_state, strict_fallback, permits| cons
  adm -->|credits| gw
  ops -->|raft_commands, raft_proposal| cons
  ops -->|proposal| gw
  cons -->|admin_applied| ops
  ops -->|denied, responses| gw
  cons -->|partition_state| ops
```

---

## Four-domain core layout (design target)

The intended layout partitions the graph across four execution
domains so the consensus hot path never waits for a tick boundary.
**No shipped config wires this yet.** The only configs that define
execution domains (`single-pi5-throughput.yaml` and its siblings)
define a single `main` domain on core 0; a second Pi 5 execution
domain currently fails the boot/readiness gate on this firmware.

| Core | Domain | Tier | Modules | Rationale |
|------|--------|------|---------|-----------|
| 0 | ops | Tier 0, 1ms | `operations`, `control_plane` | Neither is latency-critical. A 1ms tick is fine for CP proof refresh (5s intervals), admin operations and the HTTP diagnostic surface. |
| 1 | consensus | Tier 3, poll | `consensus`, `durability` | The persistence pipeline must never wait for a tick boundary. Poll-mode steps continuously: log append → WAL write → group fsync → durability ack → commit advance. Everything except the append hop is interior to one of the two modules. |
| 2 | network | Tier 3, poll | NIC driver (`rp1_gem`), `ip`, `tls`, `peer_router` | `peer_router` sits with the network stack so an AppendEntries dispatch is a single channel write followed by immediate TLS framing and NIC TX. |
| 3 | apply | Tier 1, 250µs | `gateway`, `admission` | 250µs tick gives a 4 kHz client-admission rate. The flow controller and the throttle are one hop apart — the credit path is `admission.credits` → `gateway.credit_supply` — and the admitted proposal leaves on `proposals_tagged`. |

### Cross-domain edges

In this layout, edges between domains use CrossCore mailbox
channels with SEV/WFE hardware wake signalling. The write commit
path crosses two domain boundaries:

```
client request (apply) →[cross-core]→ consensus (consensus domain)
                                       ↓ interior dispatch
                                       raft → replicator → commit → apply
                                       ↓ one channel hop
                                       durability (consensus domain)
                                       →[cross-core]→ gateway (apply)
                                                       → peer_router (network)
```

The two crossings cost mailbox-wake latency, small against the
fsync and network legs of the same path.

---

## Hot-path properties

**Single-owner Raft state.** Each module steps single-threaded,
and the `consensus` module owns all Raft state exclusively: no
mutexes, no atomics, no contention. Fluxor's cooperative scheduling provides
the serialisation guarantee Raft requires.

**Interior consensus loop.** The `raft`, `replicator`, `commit` and
`apply` components step 1:1 with their module, in one dispatch
table, so the propose → apply → respond path costs four channel
hops end to end rather than one per stage. Step-count budgets — the
replicator's WAL read-back TTL, inflight decay, tip-probe cooldown
— are counted in module steps, which is exactly one step per
component.

**Proposal coalescing.** `raft` accumulates up to
`proposal_batch_max` client proposals per step, bounded by
`proposal_batch_timeout_ms`. One batched AppendEntries message is
emitted per peer rather than one per proposal. This amortises RPC
framing, serialisation, and WAL entry overhead across many client
writes. The default is 1 — raising it requires the committed-entry
consumer to split the entry body back into its N self-delimiting
proposals.

**Single-hop WAL path.** The `consensus.log_append` →
`durability.entries` edge is one mailbox channel hop. `raft`
frames the batched entry into a stack buffer and sends it with a
single atomic channel write (`flush_proposal_batch` in
`consensus/raft.rs`); a batch is capped at
`PROPOSAL_BATCH_CAP = MAX_ENTRY_BODY` (2048 bytes), so the copy
cost is bounded and small.

**Replication fan-out.** The `replicator` component writes to all
peer channels in a single step, and `peer_router` frames them
onward. The NIC driver (`rp1_gem` on Pi 5) then transmits all
queued frames in its next poll iteration, so the AppendEntries
RPCs for one batch leave close together.

**One fsync for the records waiting.** The WAL stages what the append edge
holds, up to 8 records a step and `group_max_pending` a batch, fsyncs once,
and hands the durable high-water to the ledger component through an
in-module latch at the durability point, so ledger progress never depends on
channel capacity. The same watermark leaves the module on `flushed` for the
consensus fan-out leg.

That needs `rate: transaction` on the append edge, which gives `durability` a
byte budget each step. On an edge without a rate it takes one record a step
and syncs each alone: about one commit per fsync, however many are waiting.
`tests/config_check.rs` requires it of every graph here.

---

## Backpressure as graph structure

When the WAL or fsync pipeline stalls, `durability`'s input mailbox
stays in STREAMING state (not released). `consensus`'s next step
sees `log_append` as not-ready via `channel_poll(out, POLL_OUT)`
and stops accepting proposals. Backpressure propagates upstream:
`consensus` stops reading `proposals_tagged` → `gateway`'s
`proposals_tagged` output fills → the throttle component begins
rejecting requests with throttle envelopes. The propagation is
structural (channel fullness), not imperative (credit counters
checked in application code).

## Control plane resilience

`admission`'s proof-cache ladder (Fresh → Cached → Stale →
Expired) drives strict-fallback transitions to `consensus` over
`cache_state` and `strict_fallback`, both landing on the
`cp_state` fan-in and demuxed to the commit and raft components.
When CP proofs expire, the graph degrades to strict durability
mode and blocks linearizable reads.

## Observability

Every module reports its metrics on the fluxor telemetry ring, where
`fluxor-collect` reads them, a composite's components apart and their step
times included. No metric crosses a channel. What the node answers about
itself over HTTP comes from `consensus.partition_state`.
See [observability.md](observability.md).

## Security boundaries

mTLS termination (`tls`), RBAC evaluation (the `rbac` component of
`operations`), and key custody (the `keys` component of
`durability`) sit behind explicit boundaries. Every admin request
— wire or HTTP — traverses `rbac` before reaching the admin
component; the module's dispatch table enforces this, so no edge a
config could add routes around it. Key material flows
unidirectionally from `keys` to the WAL and snapshot components.
Break-glass authority is granted by the admin SVID-prefix match
and every admission decision is audit-logged on `audit_events`.

---

## Embedding as substrate

Applications like Quantum (MQTT broker) and Lattice (KV store)
plug into `consensus.committed_entries`. The graph exposes the full
consensus, persistence, and control-plane machinery while the
application only implements the state machine transform. The
`gateway` module can be extended with application-specific routes
by wiring additional modules to its request fan-out ports. In the
four-domain design target above, the application's state-machine
module sits in the apply domain with the gateway for low-latency
committed-entry delivery.

The ports a downstream graph may attach to are enumerated in
[../substrate_sharing.md](../guides/substrate_sharing.md). Ports are the
API; the message-shaped functions between components inside a
module carry no stability promise.

The typed integration surface for downstream consumers is the
`replica_facade` helper at
[`modules/common/replica_facade.rs`](../../modules/common/replica_facade.rs).
Consumers include it the same way they include `wire.rs` and
`types.rs` (`#[path = "../common/replica_facade.rs"] mod
replica_facade;`). The full contract — bounded/opaque command
invariants, propose lifecycle, leader-change protocol, snapshot
install layout, and read-gate predicate — lives in
[consumer_facade.md](consumer_facade.md).
