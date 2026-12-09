#!/usr/bin/env bash
# Two-pass confidence-grid receipt battery (audit-family convention).
#
# Runs kdf (reps 9), cbc-dec (reps 7) and cbc-enc (reps 7) twice, one core per
# run (taskset -c 3), engines interleaved inside each conf_audit section, every
# run inside the fleet lock (/tmp/jz-fleet/bench.lock). Raw logs land in
# study/raw/lockzippy-grid3-pass{1,2}.log — see study/confidence-audit-lockzippy.md.
#
# Usage: scripts/grid_receipt.sh [reps-kdf] [reps-cbc]  (defaults 9 7)
set -euo pipefail

cd "$(dirname "$0")/.."
KD=9; CD=7
[ $# -ge 1 ] && KD=$1
[ $# -ge 2 ] && CD=$2

BIN=target/release/examples/conf_audit
CT=/tmp/lockzippy-conf/cbc16m.bin

[ -x "$BIN" ] || { echo "build first: cargo build --release --features ffi-anchor --example conf_audit" >&2; exit 1; }

mkdir -p study/raw /tmp/jz-fleet
while ! mkdir /tmp/jz-fleet/bench.lock 2>/dev/null; do
  echo "waiting for fleet bench lock /tmp/jz-fleet/bench.lock …"; sleep 60
done
trap 'rmdir /tmp/jz-fleet/bench.lock 2>/dev/null || true' EXIT

for PASS in 1 2; do
  LOG=study/raw/lockzippy-grid3-pass$PASS.log
  {
    date -u +"# grid3 pass $PASS  $(date -u +%Y-%m-%dT%H:%M:%SZ)  loadavg=$(cat /proc/loadavg | cut -d' ' -f1-3)  box=$(uname -m)"
    taskset -c 3 "$BIN" kdf 7zippy-census 19 "$KD"
    taskset -c 3 "$BIN" cbc-dec "$CT" "$CD"
    taskset -c 3 "$BIN" cbc-enc "$CT" "$CD"
  } > "$LOG" 2>&1
  echo "== pass $PASS =="; cat "$LOG"
done
