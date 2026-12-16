# Operating a clustor group

For whoever runs the nodes. It assumes a group on disk with the diagnostic
HTTP listener enabled; [running](running.md) covers bringing one up.

Install the CLI once per machine:

```sh
fluxor install packaging/applet/clustor/workload.toml
fluxor exec clustor -- status --node 127.0.0.1:18180
```

Below, `clustor` is short for `fluxor exec clustor --`. Commands that
change something need the node to let HTTP admin act
([access](net_http.md)), and may be sent to any member: a follower passes
them to the leader.

## Is the group healthy?

`clustor status --node <host:port>`, asked of every node, answers most
questions:

```text
partition=0 ready=1 role=leader term=4 leader=0 last=812 commit=812 applied=812 durable=812 voters=0,1,2 learners=- joint=- hold=none lag=1:0,2:14 age_ms=120
```

Healthy is: one node with `role=leader`, the rest naming it in `leader=`,
`ready=1` and `hold=none` everywhere, `joint=-`, `applied` close to
`commit`, and no entry in `lag` that keeps growing. `/readyz` gives the
same answer per node as 200 or 503.

## Nodes with several partitions

`status` prints a line per partition. Each partition is its own group, with
its own leader and members, so every command acts on one of them:
`--partition <id>`. A node that hosts one partition needs no option; a node
that hosts several refuses a command that does not say.

`--partition all` sends the command once for each partition the node hosts
and starts every line of output with the partition it is about. If one
fails the rest are still asked, and the exit code is the worst of them. Run
it again for those that failed: `admit` and `retire` pass over what is
already done.

## Restarting nodes one at a time

For an upgrade or a configuration change, followers first, leader last:

1. Check the group is healthy. Do not start otherwise: with three voters
   it can spare one.
2. For the leader, hand over first: `clustor transfer-leader <other>
   --node <host:port>`, then check `status`. `ok` means the transfer
   began. If the leader has not changed after a few seconds, ask again.
   A node can lead some partitions and follow in others: hand over each one
   it leads, with `--partition <id>`.
3. Stop the node with SIGTERM and let it exit
   ([what it does](running.md#stopping-a-node)).
4. Start it. Wait for `/readyz` 200 and for its `lag` on the leader to
   return to near zero.
5. Only then take the next one.

Never start a node on an older build than the one that last wrote its
disk unless the release notes allow it: it refuses records it does not know
([compatibility](../architecture/compatibility.md)).

## Replacing a node

For a lost or wiped disk, a node that refuses to boot, or new hardware
under the same replica id. The group must still have a majority without it.

```sh
clustor retire 2 --node <a working node>   # hands leadership off if needed
# stop replica 2, empty its wal_dir and meta_dir, start it
clustor admit 2 --node <a working node>    # learner, caught up, voter
```

A node is wiped whole, so with several partitions retire and admit it in
all of them: add `--partition all` to both commands, and stop the replica
only when the first has exited 0.

**Retire before wiping.** A voter that comes back empty has forgotten its
votes and what it acknowledged, and the group still counts on both.

Each command repeats until the change is complete or `--wait` seconds
(default 120) pass. If one stops early, run it again: it carries on from
what the group reports. A group that stays one voter short has no spare, so
do not leave it there. A dead voter also keeps the leader from compacting
its log, and its disk fills until the voter is back or retired.

## Changing the store format

A build reads the one store layout it writes. When the
[formats](../architecture/formats.md) a release writes are not those of the
build you run, the data moves through your application, not through the
files:

1. While the old build runs, export what you need through your application.
2. Stop every node. Copy each node's `wal_dir` and `meta_dir` somewhere
   safe; only the build that wrote the copy can read it.
3. Empty `wal_dir` and `meta_dir` on **every** node. Do not start the new
   build on a store it did not write: files under names it does not know
   are not seen, so the node can start empty beside them.
4. Start the new build on every node, wait for `/readyz` 200, and import.

To go back, stop every node, put the copies back and start the old build.
Writes made since are not in them.

## Backups

A backup is a copy of one stopped replica's `wal_dir` and `meta_dir`.

1. Pick a follower that keeps up: its `lag` on the leader stays near 0.
   `status` is a reading up to `age_ms` old, not the exact end of the log.
2. Stop it with SIGTERM, which writes out what it holds, copy both directories, start it again. A copy made while the
   node runs can catch a segment half written or miss one it compacted.
   Never start the copy beside the group: two nodes would vote under one id.
3. Check the copy: `clustor wal-verify <copy>/wal.store` and `clustor
   meta-dump <copy>/meta.store`.

With a [sealed store](../architecture/security.md), keep the vault's keys
too, and apart from the copy. It is unreadable without them.

Stop the whole old group before a restore, and keep it stopped. The copy
becomes a new group that knows nothing of writes made since:

1. Wipe every node's `wal_dir` and `meta_dir`.
2. Put the copy on one node. Any member of the group as of the copy will
   do. To go back to an earlier point, cut the log: `clustor wal-truncate
   --at <index> <wal_dir>/wal.store`. The index cannot be below the
   snapshot's. `clustor wal-dump` shows what each entry holds.
3. Carry on from step 3 of [a majority is gone for
   good](#a-majority-is-gone-for-good): force that node, start it, then
   start and admit the others one at a time.

What your application gave out since the copy (ids, leases, fencing tokens)
can be given out again. Whatever compares them must be told of the restore.

## Snapshots

Nodes snapshot on their own as segments close. `clustor snapshot --node
<host:port>` asks one node for one now; its `ok` means asked, not written.
Add `--partition <id>` or `--partition all` on a node with several.
A snapshot stays in the node's own store. To keep a copy elsewhere, see
[backups](#backups).

## Looking at a store

These read the files directly and reach the verdict a boot would:

| Question | Command |
|---|---|
| Is the log whole? | `wal-verify <wal_dir>/wal.store` |
| What is in it? | `wal-ls`, `wal-tail`, `wal-dump` |
| Would raft boot, in what term? | `meta-dump <meta_dir>/meta.store` |
| Which snapshot would it use, and is it sound? | `snapshot-inspect`, `snapshot-verify` |

Exit 0 is clean, 1 damaged or refused, 2 wrong usage, 3 unreadable, 4
encrypted and in need of the vault. Run them on a stopped node, or expect a
running one's tail to move. `wal-truncate` changes the store. It discards
entries that may be committed, so it is a last resort, on a stopped node,
with a copy of the store made first.

## Troubleshooting

### No leader, or the leader keeps changing

- `leader=-` on every node: count the nodes that are up with `hold=none`.
  Fewer than a majority of `voters` cannot elect. Bring nodes back.
- A majority is up: they cannot reach each other. Check the peer addresses
  and links; with mutual TLS, the certificates.
- The leader changes every few seconds (`[raft] leader` lines with a rising
  `t=`): look for `[raft] hb late`. The engine is being starved and
  followers take the silence for a dead leader. Give it more CPU, or raise
  `election_timeout_ms`.

### A follower stays behind

`lag` for one replica does not fall.

- Its node is down or unreachable.
- Its disk is full, or failed: look for `[wal] disk full` and `[wal] FATAL`
  on that node. After a `FATAL` line the WAL takes nothing more until the
  node restarts. If it comes back after a restart, replace the disk.
- It needs entries the leader has compacted. The leader then sends a
  snapshot: `[snap] xfer sent` there, `[snap] installed` on the follower.
  `[snap] stateless install refused` means the snapshot came without the
  application's state and was turned down. The leader sends another; if the
  line repeats, check that the graph wires
  [the snapshot edges](running.md#reading-the-graph).

- `ready=1` and `last` level with the leader, but `applied` does not move:
  restart the node, and report it with its log. It is a bug.

### `hold=repairing`

The node came back with less log than it had acknowledged: a damaged
segment, or a missing one. It does not vote until the leader has restored
what it lost, then logs `[raft] repaired` and becomes ready. Let it finish
before restarting any other node. If it never finishes, the group has no
leader: see above. If a majority are repairing at once, none may lead. The
group is stopped but nothing has been overwritten. Keep copies of every
store before doing anything else.

### `hold=meta`

The node refuses its raft metadata, and says why once: `[raft] meta refused
p=… reason=…`.

| Reason | Meaning | Do |
|---|---|---|
| 1, 2, 4 | Another build wrote the record or the store | Start the build that wrote it, or [move the group to this one](#changing-the-store-format) |
| 3, 5 | Both slots, or the marker, are damaged | [Replace the node](#replacing-a-node) |

Nothing on the node can recover the vote it cast, which is why deleting the
files and restarting under the same id is not a way out.

### Disk full

A new store on a disk with no room never becomes ready, and logs `[store]
meta marker check held rc=-28`. Free some space; it carries on by itself.

Writes answer 507 (`CLIENT_REJECT_NO_SPACE`) and the log says `[wal] disk
full`. The node frees space itself, by a snapshot and compaction, and logs
`[wal] disk space back` ([how](../architecture/lifecycle.md#disk-full)). If
it does not, one of these is holding it up:

- a replica that is down (`lag`), or a consumer that still needs old
  entries. Bring back or retire the replica, or add disk;
- the log is one or two segments long, so there is none to retire: something
  else filled the disk. Free some space;
- the graph lacks `consensus.log_maintenance → durability.compact_before`,
  and no segment is ever retired. Add the edge and restart;
- the log says `[raft] log kept: snapshot has no app state`: the graph feeds
  a state machine from the log and does not wire its snapshot ports, so the
  log is the only copy of that state and is never trimmed. Wire the three
  ports, or add disk;
- the node runs on Linux without `fixed_segment: 1`. Fluxor's Linux file
  writes report a full disk as a plain failure, so the log says `[wal] FATAL
  group write failed` and the node does not start its own recovery. Free some
  space and it carries on.

Do not delete segments by hand.

### Writes are refused

| Answer | Meaning |
|---|---|
| 503, `NOT_LEADER` | No leader for several seconds. Safe to retry |
| `THROTTLED` | Over the group's credits, usually because a follower lags. Retry after the delay given |
| `FALLBACK` | Frozen (`clustor thaw`), or the control-plane proof has expired |
| `OUTCOME_UNKNOWN` | The leader went away mid-write. It may have committed: check before repeating it |

Every one is defined in [errors](../architecture/errors.md).

### A majority is gone for good

With most voters lost, the group cannot elect or change its own members.
First try to get one back: a disk moved to a new machine keeps every
acknowledged write. If that is out of the question, one survivor can be made
the whole group. **Writes that only the lost nodes held are lost, even
acknowledged ones.**

1. Stop every surviving node, and make sure no lost one can start again.
2. Pick the survivor with the longest log: `clustor wal-verify
   <wal_dir>/wal.store` ends with its last index. If they differ in last
   term (`wal-tail`), the highest term comes first.
3. Copy its stores, then force it, with its own replica id:

   ```sh
   clustor force-group --lost-majority --replica 1 \
     --wal <wal_dir>/wal.store <meta_dir>/meta.store
   ```

   Do it for each partition (`--partition`). It refuses a damaged log: cut
   the damage off with `wal-truncate` first, if you accept the loss.
4. Start that node. `clustor status` shows it leading alone.
5. Bring the others back **one at a time**: wipe the node's `wal_dir` and
   `meta_dir`, start it, `clustor admit` it, and wait for that to finish
   before the next. Two wiped nodes started together can be a majority of
   the old members, and would start an empty group of their own.

A node that is started without being wiped stays out. The group ignores it,
and `raft_epoch_refused` climbs. See [what happens
underneath](../architecture/lifecycle.md#forced-reconfiguration).

## Soak testing a build

```sh
CLUSTOR_REQUIRE_E2E=1 CLUSTOR_CHAOS_SECS=600 CLUSTOR_FAULT_SEED=7 \
  cargo test --test linearizable_chaos_e2e every_history -- --nocapture
```

This runs a three-node group under writes and reads while nodes are killed
and links cut, then checks that the history is linearizable and that the
replicas' logs agree. The seed picks the schedule of faults, so a failing
seed is worth running again, though process timing still varies.
`CLUSTOR_KEEP_TEST_SANDBOXES=1` keeps each node's files and log under
`target/test-sandboxes/`.
