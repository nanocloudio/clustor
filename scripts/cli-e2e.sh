#!/usr/bin/env bash
# CLI-applet E2E: the clustor operator CLI as a PIC fmod behind
# `fluxor exec clustor <verb>` (rfc_cli_execution.md). The verbs are
# declared in packaging/applet/clustor/workload.toml and fluxor parses argv
# against them, so its usage errors are checked here too (exit 2). Input is
# standard input, raw or `--input hex`. wal-scan decides through
# `common/wal_walk.rs`, the verdict functions replay calls, so a frame
# produced here must scan clean, and a corrupt, torn or gapped image must
# fail closed with exit 1. The store verbs run over copies of the sample
# store the package ships, damaged in each way a boot would refuse or stop
# at.
set -u
cd "$(dirname "$0")/.."
FLX=${FLUXOR_BIN:-fluxor}

pass=0
fail=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
no() { echo "  FAIL  $1: $2"; fail=$((fail + 1)); }
finish() { echo "== $pass passed, $fail failed =="; [ "$fail" -eq 0 ]; }
want() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac }

# A prereq that fails takes its own output with it, so its tail is
# reported: "build failed" with nothing else names no cause, and these
# two run before any assertion this script makes.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout 900 "$FLX" modules build --target bcm2712 >"$log" 2>&1 \
  || { no cli "fluxor modules build failed: $(tail -3 "$log" | tr '\n' ' ')"; finish; exit; }
timeout 300 "$FLX" install packaging/applet/clustor/workload.toml >"$log" 2>&1 \
  || { no cli "applet install failed: $(tail -3 "$log" | tr '\n' ' ')"; finish; exit; }

# `cli <args...>`: run the applet, standard input from the caller.
cli() { timeout 30 "$FLX" exec clustor -- "$@"; }
# `hex <verb> <hex>`: run a verb over hex input.
hex() { printf '%s' "$2" | cli "$1" --input hex 2>/dev/null; }
# `rc <args...>`: the applet's exit status, standard input empty.
rc() { cli "$@" </dev/null >/dev/null 2>&1; echo $?; }

got=$(cli --help </dev/null 2>/dev/null)
if want "$got" "wal-scan" && want "$got" "wal-frame" && want "$got" "crc"; then
  ok "cli --help lists the verbs"
else
  no "cli help" "got='$got'"
fi

# CRC32C("123456789"), the canonical Castagnoli check vector, read raw and
# read as hex. Proves the applet runs the same core the WAL uses for frame
# integrity.
got=$(printf '123456789' | cli crc 2>/dev/null)
got_hex=$(printf '31 32 33 34 35 36 37 38 39\n' | cli crc -i hex 2>/dev/null)
if want "$got" "e3069283" && want "$got_hex" "e3069283"; then
  ok "cli crc matches the canonical crc32c vector, raw and hex"
else
  no "cli crc" "raw='$got' hex='$got_hex'"
fi

# Frame a 16-byte payload (term=3, index=7 LE — the WAL entry prologue) and
# require the scan to recover exactly that entry: frame → scan round-trip
# through the replay-identical validation path, as hex and as raw bytes.
PAYLOAD=03000000000000000700000000000000
FRAME=$(hex wal-frame $PAYLOAD)
got=$(hex wal-scan "$FRAME")
got_raw=$(printf '%s' "$FRAME" | xxd -r -p | cli wal-scan 2>/dev/null)
if want "$got" "term=3 index=7 len=16" && want "$got" "ok: 1 entry(s), 24 byte(s) durable" \
  && want "$got_raw" "ok: 1 entry(s), 24 byte(s) durable"; then
  ok "cli wal-frame round-trips through the replay-exact wal-scan, hex and raw"
else
  no "cli wal-frame/scan" "frame='$FRAME' got='$got' raw='$got_raw'"
fi

# Exit codes (WP-A3): 0 clean, 1 a tainted stop, 2 usage.
scan_rc() { printf '%s' "$1" | cli wal-scan --input hex >/dev/null 2>&1; echo $?; }

# Corrupt one payload byte (first byte after the 8-byte header): the stored
# CRC no longer matches, so the scan must stop with exit 1.
CORRUPT="${FRAME:0:16}ff${FRAME:18}"
r=$(scan_rc "$CORRUPT")
if [ "$r" = 1 ]; then
  ok "cli wal-scan exits 1 on a corrupt payload"
else
  no "cli wal-scan corrupt" "rc=$r"
fi

# A header claiming an impossible length is a torn header — replay stops
# there, and so must the scan.
r=$(scan_rc ffffffff00000000)
if [ "$r" = 1 ]; then
  ok "cli wal-scan exits 1 on a torn header"
else
  no "cli wal-scan torn-header" "rc=$r"
fi

# An index gap: entries 1 then 3. Replay stops there, tainted, and so must
# the scan, naming the reason.
E1=$(hex wal-frame 01000000000000000100000000000000)
E3=$(hex wal-frame 01000000000000000300000000000000)
got=$(hex wal-scan "$E1$E3")
r=$(scan_rc "$E1$E3")
if [ "$r" = 1 ] && want "$got" "index gap at offset 24 after 1 entry(s)"; then
  ok "cli wal-scan stops at an index gap (exit 1)"
else
  no "cli wal-scan gap" "rc=$r got='$got'"
fi

# The zero-length terminator ends a segment cleanly; bytes past it are
# stale, never scanned.
r=$(scan_rc "${E1}0000000000000000${E3}")
if [ "$r" = 0 ]; then
  ok "cli wal-scan treats the zero-length terminator as a clean end (exit 0)"
else
  no "cli wal-scan terminator" "rc=$r"
fi

# Input the module cannot take is a usage error: text that is not hex, an
# odd digit count, and more than the 16 KiB staging buffer.
r=$(scan_rc "not-hex")
r_odd=$(scan_rc "abc")
got=$(head -c 16385 /dev/zero | cli wal-scan 2>/dev/null)
r_big=$(head -c 16385 /dev/zero | cli wal-scan >/dev/null 2>&1; echo $?)
if [ "$r" = 2 ] && [ "$r_odd" = 2 ] && [ "$r_big" = 2 ] && want "$got" "16385 bytes"; then
  ok "cli refuses input it cannot take (exit 2)"
else
  no "cli input refusal" "not-hex=$r odd=$r_odd big=$r_big got='$got'"
fi

# The verbs are fluxor's to parse, and it fails closed: an unknown verb, no
# verb, an option value outside its declared values and an unknown option
# are usage errors that run no graph.
r_verb=$(rc frobnicate)
r_none=$(rc)
r_val=$(rc wal-scan --input base64)
r_opt=$(rc crc --segment x)
if [ "$r_verb" = 2 ] && [ "$r_none" = 2 ] && [ "$r_val" = 2 ] && [ "$r_opt" = 2 ]; then
  ok "cli refuses an unknown verb, no verb, a bad value and an unknown option (exit 2)"
else
  no "cli usage" "verb=$r_verb none=$r_none value=$r_val option=$r_opt"
fi

# ── Store verbs, over copies of the sample store ─────────────────────
#
# tests/fixtures/store is a store in this build's format
# (tests/cli_store.rs writes and checks it): segments 1 (entries 1..=3)
# and 2 (4..=5), a snapshot at 3, both pointer slots and both meta slots.
work=$(mktemp -d)
trap 'rm -f "$log"; rm -rf "$work"' EXIT
SAMPLE=tests/fixtures/store
fresh() { rm -rf "$work/s"; cp -r "$SAMPLE" "$work/s"; W="$work/s/wal"; M="$work/s/raft"; }
# `poke <file> <offset> <hex bytes>`: overwrite bytes in place.
poke() { printf '%s' "$3" | xxd -r -p | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null; }
# `crcle <file> <n>`: the CRC32C of the file's first n bytes, as LE hex.
crcle() {
  local h
  h=$(head -c "$2" "$1" | cli crc 2>/dev/null)
  printf '%s' "${h:6:2}${h:4:2}${h:2:2}${h:0:2}"
}
# `run <verb...>`: the verb's output in $got and its exit code in $r.
run() { got=$(cli "$@" </dev/null 2>/dev/null); r=$?; }

fresh
run wal-ls "$W/wal.store"
if [ "$r" = 0 ] && want "$got" "seg 1 p0000_00000001.seg size=101 entries=3 first=1 last=3 clean" \
  && want "$got" "ok: 2 segment(s), 5 entries, last index 5"; then
  ok "cli wal-ls walks the store from its marker, across segments"
else
  no "cli wal-ls" "rc=$r got='$got'"
fi

run wal-tail -n 2 "$W/p0000.floor"
tail_got=$got
run wal-dump "$W/p0000_00000002.seg"
if want "$tail_got" "2:0 term=2 index=4 len=23" && ! want "$tail_got" "index=3" \
  && [ "$r" = 0 ] && want "$got" "2:31 term=2 index=5 len=23"; then
  ok "cli wal-tail and wal-dump print entries with their segment and offset"
else
  no "cli wal-tail/wal-dump" "tail='$tail_got' rc=$r dump='$got'"
fi

# A corrupt byte in segment 1's second frame (its payload starts at 39)
# stops the walk there; segment 2 is not trusted past it.
poke "$W/p0000_00000001.seg" 60 ff
run wal-verify "$W/wal.store"
if [ "$r" = 1 ] && want "$got" "stopped: corrupt payload in segment 1 at offset 31 after 1 entries" \
  && want "$got" "1 later segment(s) are not trusted"; then
  ok "cli wal-verify stops at corruption and distrusts what follows (exit 1)"
else
  no "cli wal-verify corrupt" "rc=$r got='$got'"
fi

# Index 3 missing from the log is where the log resumes after the snapshot
# at 3 that holds it, and a gap once no snapshot does.
fresh
truncate -s 62 "$W/p0000_00000001.seg"
run wal-verify "$W/wal.store"
hole_rc=$r; hole_got=$got
rm "$W"/p0000_snapptr*
run wal-verify "$W/wal.store"
if [ "$hole_rc" = 0 ] && want "$hole_got" "snapshot covers through index 3" \
  && want "$hole_got" "ok: 2 segment(s), 4 entries, last index 5" \
  && [ "$r" = 1 ] && want "$got" "stopped: index gap in segment 2 at offset 0 after 2 entries"; then
  ok "cli wal-verify reads across a hole the snapshot holds, and only then"
else
  no "cli wal-verify hole" "rc=$hole_rc got='$hole_got' then rc=$r '$got'"
fi

# wal-truncate: keep through index 2, as MSG_WAL_TRUNCATE_AFTER would.
fresh
run wal-truncate --at 2 "$W/wal.store"
cut_rc=$r; cut_got=$got
run wal-verify "$W/wal.store"
if [ "$cut_rc" = 0 ] && want "$cut_got" "ok: the log now ends at index 2" \
  && [ ! -e "$W/p0000_00000002.seg" ] && [ "$r" = 0 ] \
  && want "$got" "ok: 1 segment(s), 2 entries, last index 2"; then
  ok "cli wal-truncate cuts after an index and removes later segments"
else
  no "cli wal-truncate" "rc=$cut_rc got='$cut_got' then rc=$r '$got'"
fi
# An index the log does not hold changes nothing.
before=$(cat "$W"/p0000_0*.seg | cksum)
run wal-truncate --at 9 "$W/wal.store"
after=$(cat "$W"/p0000_0*.seg | cksum)
run2=$r
run wal-truncate --at x "$W/wal.store"
if [ "$run2" = 1 ] && [ "$r" = 2 ] && [ "$before" = "$after" ]; then
  ok "cli wal-truncate refuses an index the log does not hold, and writes nothing"
else
  no "cli wal-truncate refusal" "rc=$run2 bad-at=$r before='$before' after='$after'"
fi

fresh
run meta-dump "$M/meta.store"
if [ "$r" = 0 ] && want "$got" "slot 1: valid generation=2 term=2" \
  && want "$got" "boot: adopts slot 1 (generation 2)"; then
  ok "cli meta-dump shows both slots and the one boot adopts"
else
  no "cli meta-dump" "rc=$r got='$got'"
fi
# One damaged slot: boot adopts the other. Both: it refuses.
poke "$M/meta1" 20 ff
run meta-dump "$M/meta0"
one_rc=$r; one_got=$got
poke "$M/meta0" 20 ff
run meta-dump "$M/meta.store"
if [ "$one_rc" = 0 ] && want "$one_got" "slot 1: damaged" && want "$one_got" "adopts slot 0" \
  && [ "$r" = 1 ] && want "$got" "both slots damaged"; then
  ok "cli meta-dump reports damaged slots and the boot that refuses them"
else
  no "cli meta-dump damaged" "one=$one_rc '$one_got' both=$r '$got'"
fi
# A foreign slot: intact (its CRC holds) but another build's format id.
fresh
poke "$M/meta1" 4 0300
poke "$M/meta1" 76 "$(crcle "$M/meta1" 76)"
run meta-dump "$M/meta.store"
if [ "$r" = 1 ] && want "$got" "slot 1: unknown" && want "$got" "slot 1 is another build's record"; then
  ok "cli meta-dump names a foreign slot and the refusal it causes"
else
  no "cli meta-dump foreign" "rc=$r got='$got'"
fi
# A foreign store marker refuses the whole store, as the boot gate does.
fresh
poke "$M/meta.store" 4 0300
poke "$M/meta.store" 12 "$(crcle "$M/meta.store" 12)"
run meta-dump "$M/meta.store"
if [ "$r" = 1 ] && want "$got" "another build's store (format id 3)"; then
  ok "cli refuses a store whose marker is another build's"
else
  no "cli foreign marker" "rc=$r got='$got'"
fi

fresh
run snapshot-verify "$W/wal.store"
snap_rc=$r; snap_got=$got
run snapshot-inspect "$W/p0000_00000003.snap"
if [ "$snap_rc" = 0 ] && want "$snap_got" "boot: follows the pointer to index 3" \
  && want "$snap_got" "body: crc ok" && [ "$r" = 0 ] && want "$got" "last_index=3"; then
  ok "cli snapshot-verify follows the pointer and checks the file"
else
  no "cli snapshot-verify" "rc=$snap_rc got='$snap_got' inspect=$r '$got'"
fi
poke "$W/p0000_00000003.snap" 70 ff
run snapshot-verify "$W/p0000_00000003.snap"
if [ "$r" = 1 ] && want "$got" "trailer does not close the file"; then
  ok "cli snapshot-verify fails a corrupt body (exit 1)"
else
  no "cli snapshot-verify corrupt" "rc=$r got='$got'"
fi

# force-group: refused without the operator's word, for a replica the group
# does not have, and over a damaged log; then written, and once only.
fresh
run force-group --wal "$W/wal.store" --replica 0 "$M/meta.store"
word=$r
run force-group --lost-majority --wal "$W/wal.store" --replica 4 "$M/meta.store"
who=$r; who_got=$got
cp "$W/p0000_00000002.seg" "$work/seg"
poke "$W/p0000_00000002.seg" 20 ff
run force-group --lost-majority --wal "$W/wal.store" --replica 0 "$M/meta.store"
torn=$r; torn_got=$got
mv "$work/seg" "$W/p0000_00000002.seg"
if [ "$word" = 2 ] && [ "$who" = 2 ] && want "$who_got" "not a voter" \
  && [ "$torn" = 1 ] && want "$torn_got" "the log is damaged (corrupt payload after index 3)" \
  && diff -r "$SAMPLE" "$work/s" >/dev/null; then
  ok "cli force-group refuses without --lost-majority, a stranger, and a damaged log, and writes nothing"
else
  no "cli force-group refusal" "word=$word who=$who '$who_got' torn=$torn '$torn_got'"
fi
run force-group --lost-majority --wal "$W/wal.store" --replica 0 "$M/meta.store"
did=$r; did_got=$got
run meta-dump "$M/meta.store"
dump=$got
run force-group --lost-majority --wal "$W/wal.store" --replica 0 "$M/meta.store"
if [ "$did" = 0 ] && want "$did_got" "replica 0 alone, cluster epoch 1, term 3, its log through index 5" \
  && want "$dump" "adopts slot 0 (generation 3)" \
  && want "$dump" "config_index=5 config_term=0 (forced: not in the log yet)" \
  && [ "$r" = 0 ] && want "$got" "forced already, cluster epoch 1"; then
  ok "cli force-group leaves the replica alone in a new cluster epoch, once"
else
  no "cli force-group" "rc=$did '$did_got' dump='$dump' again=$r '$got'"
fi

# frame-decode: one partitioned envelope (partition 3, APPEND_ENTRIES,
# two payload bytes), then the same cut short.
got=$(printf '0300010200beef' | cli frame-decode --input hex 2>/dev/null); r=$?
cut=$(printf '03000102' | cli frame-decode --input hex >/dev/null 2>&1; echo $?)
if [ "$r" = 0 ] && want "$got" "APPEND_ENTRIES (0x01) partition=3 len=2 payload=beef" && [ "$cut" = 1 ]; then
  ok "cli frame-decode names the message and fails a short envelope"
else
  no "cli frame-decode" "rc=$r got='$got' cut=$cut"
fi

# A file that is not a store's is a usage error, and so is the wrong kind.
run wal-ls scripts/cli-e2e.sh
bad=$r
run wal-ls "$M/meta.store"
if [ "$bad" = 2 ] && [ "$r" = 2 ]; then
  ok "cli store verbs refuse a file that is not theirs (exit 2)"
else
  no "cli operand" "not-a-store=$bad wrong-kind=$r"
fi

finish
