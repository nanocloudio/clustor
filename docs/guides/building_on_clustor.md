# Building a state machine on Clustor

For an engineer whose project needs state that survives the loss of a
node. You write a module that applies a list of commands; Clustor gives
every member the same list in the same order, and rebuilds a member that
falls behind.

`modules/app/example_consumer` is the smallest complete module, and
`configs/replica-group-disk.yaml` the smallest complete graph around it.
Copying the two and changing them is a good way to start.

## 1. Choose where the log lives

| | `clustor-replica-group-disk` | `clustor-replica-group-volatile` |
|---|---|---|
| A write is acknowledged when | a majority has it on disk | a majority has it in memory |
| A member that restarts | reads its own log back | comes back empty; the others rebuild it |
| A majority lost at once | comes back with every acknowledged write | loses the state |
| Use it for | anything you cannot recompute | state that expires or can be rebuilt, where latency matters most |

The choice is a stack and not a parameter, so a graph cannot mix the two.

## 2. Include the stack

Each member's graph includes the stack once, with its own `self_id` and
the same peers (fluxor's `docs/architecture/stacks.md`, "Including a
stack", covers pinning one by name):

```yaml
include:
  - stack: clustor-replica-group-disk
    as: group
    params:
      self_id: 0
      voters: 3
      listen_port: 18790
      peer0: "10.0.0.1:18790"
      peer1: "10.0.0.2:18790"
      peer2: "10.0.0.3:18790"
      principal_prefix: "spiffe://cluster.example/peers/replica-"
      wal_dir: /data/wal
      meta_dir: /data/raft
```

Wire the transport and your module to its exports:

```yaml
wiring:
  - from: group.committed
    to: my_app.committed_entries
  - from: group.snapshot_ctl
    to: my_app.snapshot_ctl
  - from: my_app.snapshot_export
    to: group.snapshot_body
  - from: my_app.install_ack
    to: group.install_ack
  - from: my_app.proposals
    to: group.proposals_tagged
  - from: group.assigned
    to: my_app.assigned
```

**Peers must prove who they are.** By default a peer joins only with a
certificate naming `principal_prefix` and its id, so a graph that wires
plain sockets to `net_in` / `net_out` never elects a leader. Put `tls`
modules on the peer ports as `packaging/stack/clustor-directory-group.yaml`
does. `require_identity: open` takes a peer's word for its id; use it only
on a network nobody else can reach.

The header of each stack lists every export and what travels on it.

## 3. Apply what is committed

Build on `committed_core` (in `clustor-common`). It keeps your position in
the log, spots duplicates and gaps, and handles being handed a whole new
state. [consumer_facade.md](../architecture/consumer_facade.md#applying-the-committed-stream)
has its calls; the rules it leaves to you are:

- **Be deterministic.** The same commands in the same order must give the
  same state on every member. Take no time, random number or hash seed
  from the node; put them in the command.
- **Ignore what you do not know.** The log also carries entries that are
  not yours. Skip entries that begin `0xFF`, which are clustor's, and
  empty ones, and never begin a command of your own with `0xFF`: it is
  refused. If several of your modules share a partition, agree on a tag
  for each.
- **Keep commands small.** A command is at most 2048 bytes
  (`MAX_COMMAND_BYTES`). Replicate a reference and store bulk elsewhere.
- **Leave a frame you cannot take yet.** Peek, apply, then discard. A
  full queue then slows the group down and loses nothing.

## 4. Give and take snapshots

Clustor does not keep the log forever. A member that needs entries already
dropped is sent your state instead, so wire all three snapshot ports or
none. With none, such a member can never catch up with your state.

- Asked to capture, write your state in chunks labelled with the index
  **you** have applied through, not the one in the request.
- Handed an image, discard your state at its first chunk, load it, and
  acknowledge it once it is all resident.
- Everything that decides how an entry applies belongs in the image,
  duplicate-detection tables included. A member rebuilt without them
  diverges from the rest.

- An image is never empty. If you keep your state durably yourself, answer
  a capture with a marker of at least one byte.
- Every snapshot frame comes and goes in the partitioned envelope
  (`wire_channels::read_partitioned`, `channel_write_partitioned`). Answer
  under the partition that asked.

The stacks host one partition. For several, wire the modules yourself as
`configs/example-consumer-3node-2p.yaml` does: the snapshot edges do not
change, and one state machine keeps the state of each partition apart
([consumer_facade.md](../architecture/consumer_facade.md#several-partitions)).

## 5. Propose commands

Any member takes proposals; a follower passes them to the leader.
`proposals_tagged` answers each with the index it was given, or a refusal
saying whether retrying is safe. **An index is not a commit.** The command
has happened only when an entry with that index *and term* comes back on
`committed`.

If a command must apply exactly once, do not write the retry yourself:
`proposer_core::Outbox` resends until it commits, and `dedup_core::Dedup`
in your state machine drops the repeats
([proposal_correlation.md](proposal_correlation.md#delivery-contract)).

## 6. Answer reads

Your state on any member is correct but may be a moment old. For a read
that must see every write acknowledged before it, send
`MSG_CLIENT_READ_REQUEST [correlation_id:u64][body]` on `reads`. Answer
from your state when `applied` returns `MSG_CLIENT_READ_RESPONSE` with
that id, after applying what is already waiting on `committed`. It works
on followers. A `MSG_CLIENT_REJECT_INTERNAL` means ask again.

## 7. Test it

`tests/replica_group_e2e.rs` is the conformance test: three members agree,
the leader is killed, the other two carry on, and the dead member returns
and agrees again. It runs on both stacks. To run it on your module:

1. Log one line a second containing `acc=<8 hex digits> idx=<n>`: a digest of your
   state, and the index it is applied through.
2. Copy the test, `tests/support/` and the two `configs/replica-group-*.yaml`,
   and put your module where `example_consumer` is.

Add one case of your own: keep a member down while you write more than the
log retains, then restart it. Only a snapshot can bring it back, so that
is what shows your capture and install work. `tests/example_consumer_e2e.rs`
does it for the example.

Pin `clustor_common::surface::CLUSTOR_SURFACE_DIGEST` in a test as well. It
changes when the messages or file formats you depend on do.

## 8. Run it

Wire `diag_in` / `diag_out` to an `http` module for `/readyz`, `/status`
([net_http.md](net_http.md)). [operating.md](operating.md)
covers rolling restarts, replacing a member and what to do when something
is wrong.

Whatever you wire to `admin_in` can change the group's membership. It is
trusted as it arrives, so check who is asking first.
