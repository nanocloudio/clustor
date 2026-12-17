# Security

What clustor implements today for transport security, access
control, and data integrity. Clustor targets the crash-only fault
model described in [concepts.md](concepts.md): the mechanisms below
detect corruption and gate administrative access; they do not
provide Byzantine fault tolerance. Operators remove replicas that
actively lie.

## Transport security

Clustor does not implement TLS itself. Transport security is
delegated to fluxor's foundation `tls` module: `peer_router` sits on
the cleartext side and routes decrypted traffic to the gateway or to
per-partition consensus instances (`modules/app/peer_router/mod.rs`).
`configs/multi-3node-mtls.yaml` is the mutually authenticated
composition:

<p align="center">
  <img src="../diagrams/mtls-links.svg"
       alt="The network module exchanges ciphertext with two tls modules. The server one verifies peers and carries accepted links to peer_router on net_in and net_out. The client one carries dialled links on dial_in and dial_out. Both report the peer identity on tls_identity."
       width="920">
</p>

Each `tls` holds the one role it is built for, and peer_router keeps
their connections apart. Graphs that wire `peer_router` straight to the
network module carry no TLS at all: whether a deployment is encrypted
is a property of its module graph, not of clustor code.

### Peer identity

`tls` reports each handshake's outcome as `MSG_PEER_IDENTITY`
(`modules/common/wire.rs`): which checks ran and the SHA-256 of the
peer's subject public key. Under `peer_auth: pinned` the key must be one
of the `trust` anchors, which says the peer is *some* member; it does
not say which replica. peer_router decides that
(`modules/common/peer_policy.rs`):

- **Pinned binding.** `peerN_key` pins replica N's key. A claim of
  replica N binds only from a verified identity under that key, whatever
  the policy; with `require_identity: pinned`, a claim without a
  verified identity, or of a replica with no pin, binds nothing.
- **The bind waits for the identity.** The report travels on its own
  channel and can trail the claim; a claim that needs it is held until
  it lands, and refused after `peer_policy::AWAIT_MS`. A report that
  arrives before its connection opens waits for it the same way.
- **One identity per connection.** A transport that numbers its sessions
  puts the number on both the connection and the report, so a report
  outliving its session and landing on a recycled connection id is
  recognised as another session's and dropped. A second report that
  contradicts the one a live session already gave closes it.
- **Expiry.** A link closes at its credential's `not_after` on trusted
  time, counting the time's uncertainty against it, or after
  `max_link_s` when the end cannot be judged; the peer redials and
  handshakes again.
- **Partition scope.** A bound peer's frames may name only the groups the
  graph hosts, as `partitions` declares; a frame naming another is dropped.
  Default 0 leaves the id unchecked.
- **Same surface.** A bound link carries no raft record until the
  peer's `MSG_PEER_SURFACE` digest has arrived and equals this build's;
  one that differs refuses the link for its life
  ([compatibility.md](compatibility.md#the-surface-digest)).

Refusals and closes are counted on the `[pr] id` line. A compromised key
is contained by removing its pin and anchor; there is no revocation
feed.

## RBAC

RBAC is implemented in `modules/app/operations/rbac.rs`. Three role
bits exist: `ROLE_OPERATOR` (0x01), `ROLE_OBSERVER` (0x04) and
`ROLE_BREAKGLASS` (0x08). Bit 0x02 is unassigned: no identity
resolves to a tenant-admin role.

Identity resolution depends on the request origin:

- **Wire** commands are judged by the commanding connection's key.
  peer_router's `client_identity` output re-keys each connection's
  identity to the id its commands carry, and revokes the id when the
  connection closes; wired to rbac's `identity` input, it binds
  `conn_id → role`. `operator_keyN` / `observer_keyN` pin key
  fingerprints to roles; a verified name is consulted after them, as a
  prefix match (`admin_svid_prefix`, `observer_svid_prefix`). Once keys
  are pinned, a key matching none is an observer. With identity wired,
  a connection with no binding is **denied**: a 32-slot table that
  fills evicts its oldest binding rather than leaving a new one
  unbound, so overflow fails closed. A connection's frames reach the
  admission stage only after its identity, so a grant is never
  inherited across connection reuse. Without identity wired, wire
  commands evaluate as `default_role`.
- **HTTP** requests carry no peer identity and always evaluate as
  the module-wide `default_role`.

`default_role` defaults to observer, which no admin command admits:
unauthenticated admin fails closed. A graph that wants it, such as a
dev or test template, sets `default_role: 1` (operator) explicitly, and
`operations` then logs `[rbac] WARN default_role=operator: admin is
unauthenticated` at boot. A deployment that must never offer HTTP
admin ships the `headless` variant.

Administrative commands are authorised when the resolved role
carries `ROLE_OPERATOR` or `ROLE_BREAKGLASS`. Each evaluation emits
an audit envelope `{authorized, role, conn_id}` on the
`audit_events` channel for external consumers; there is no on-disk
audit log.

## Data integrity and key epochs

WAL frames carry per-frame CRC32C checksums, verified on replay and
on follower ingest (`modules/app/durability`). This detects
corruption; it is not tamper-proofing, since anyone who can write
the file can rewrite the checksum.

By default WAL segments and snapshots are written in cleartext and
the `dek_epoch` stamped into snapshot headers is a label from a local
168-hour timer (`modules/app/durability/keys.rs`), with no key behind
it.

## Sealed records

The durability module's `aead` parameter selects sealed records by
suite id: 1 = ChaCha20-Poly1305, 2 = AES-256-GCM, the latter only
where the vault offers it. Any other value fails the WAL closed.
`cluster` (up to 16 bytes) names the cluster every sealed record is
bound to. Sealing sits below the consumer facade: proposals,
acknowledgements, read-backs, replay and snapshots carry the same bytes
either way.

Layouts are in [formats.md](formats.md#sealed-records). Each record has its
own key, derived from the replica's master key:

| Record | Key |
| --- | --- |
| WAL frame | `DERIVE(master, "clustor/wal", cluster ‖ partition ‖ replica ‖ epoch ‖ incarnation)` |
| Snapshot chunk | `DERIVE(master, "clustor/snapshot", cluster ‖ partition ‖ generation ‖ epoch)`, with a random 128-bit generation per snapshot |
| Allocator slot (HMAC) | `DERIVE(master, "clustor/wal-state", cluster ‖ partition ‖ replica)` |

Keys live in the `key_vault` the graph composes; no key byte enters the module. Each
group and replica has one persisted `KDF_KEY` master per key epoch,
labelled `wal/p<partition>/r<replica>/e<epoch>` in the durability
module's vault namespace — a vault label, not a path: it does not
follow `wal_dir`, and the masters live wherever that vault keeps
them (its block source). A master the vault would not give back after
a restart is refused.

**Nonces.** A frame's nonce is `"WAL0" ‖ frame sequence` under a key
unique to one segment incarnation. Incarnations are `salt(8) ‖
counter(8)`: the counter is reserved durably, ahead, in the allocator
state; the salt is drawn from the platform CSPRNG at each writer start.
Every segment, every truncation and every restart opens a new
incarnation, so a sequence is never resumed; a staged frame is sealed once and a retry rewrites its
exact bytes.

**Replay.** A CRC mismatch, a short frame or an incomplete prefix is a
torn tail, handled as unsealed. A whole frame whose tag fails, whose
header lengths disagree, whose `(incarnation, sequence)` repeats, or
whose epoch's master is missing fails the replica closed: no replay
handshake, no append. Only authenticated frames are acknowledged,
served or applied. A sealed snapshot is judged the same way at boot.

**Rotation.** The keys timer, or media newer than the allocator state,
starts a new key epoch at the next segment boundary: master first, then
the allocator state naming it, then the first frame. A master is
destroyed only once no retained segment and no retained snapshot names
its epoch.

**Scope.** Raft term/vote metadata, snapshot pointer slots and the
floor sidecar are not sealed; only an encrypted durability root covers
those. `clustor_cli` has no vault. `wal-scan` stops at a sealed frame, exit
1. `wal-ls`, `wal-dump` and `wal-verify` check each sealed frame's CRC32C and
print its epoch and sequence, but its term and index are ciphertext, so
`wal-verify` exits 4: intact as far as it can be read, not verifiable.
`wal-truncate` refuses a sealed store.

## Encrypted durability root

Sealing protects records one at a time, so the files around them —
metadata slots, pointer records, directory entries — stay in the clear.
Encrypting the storage beneath the filesystem covers all of it instead,
and the two compose.

`configs/single-encrypted-root.yaml` is that composition: `fat32` over
`crypt_block` over a `storage.block` source, with the WAL segments,
snapshots, snapshot pointers and Raft metadata slots all on the
decrypted device. Clustor writes its ordinary formats; only the
`file.data` provider beneath them differs, and the lower image holds
ciphertext alone. `crypt_block` holds its container's master key in the
vault, so a vault with no block source cannot unwrap across a
restart what it wrote before one.

The two postures answer different threats. Sealing authenticates every
record against tampering and survives a filesystem that is readable by
others; an encrypted root hides everything at rest but authenticates
only what its own container does.

## Not implemented

The following do not exist in the codebase:

- SPIFFE identities, OCSP or CRL revocation checking, and
  revocation-driven quarantine; a key is removed by removing its pin.
- KEK/DEK fetching from a control plane, attachment envelopes and
  recovery shares for the WAL master; with `aead = 0` the `dek_epoch`
  is a local timer label with no key material behind it.
- RBAC manifest refresh; roles come from static module parameters.
- Break-glass TTL tokens and signed audit log files.
- An Ed25519 key purpose registry and zeroisation machinery.
