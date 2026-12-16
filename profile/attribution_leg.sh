#!/bin/bash
# attribution_leg.sh - Step 1a acceptance leg: run the step1a binary with
# -debug=bench on the resumed (1.07 M-era) datadir, then decompose the bench
# log with leg_stages.py and pull the E4 / scoresCache counters.
#
# Comparison baseline (same tool, archived tipbench log, h~1.07 M era):
#   Connect block 18.47 | Accept SQLite 13.66 | IndexRatings 3.35
#   Checking rewards 2.96 | Sanity checks 2.14 | Load block from disk 0.62
# Expected if Step 1a works: Checking rewards down ~1 ms (GetScoresData served
# from the cache), scoresCache hit rate high, Load/Sanity down on batch blocks
# (E4 hand-off), E4 cache counter >> reread.
#
# Usage: attribution_leg.sh [minutes] [label]
set -u

MIN="${1:-25}"
LABEL="${2:-step1a_attr}"
SRC=/root/pocketnet.core
DATADIR=/root/.pocketcoin-test
DAEMON="$SRC/bin/pocketcoind-step1a"
CLI="$SRC/bin/pocketcoin-cli-tip"
OUT="$SRC/profile/4h"

log() { echo "$(date -Is) $*" | tee -a "/root/${LABEL}.runlog"; }

if pgrep -f pocketcoind >/dev/null; then
    log "ERROR: a node is running"; exit 1
fi

H0=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null || echo 0)
log "=== attribution leg: ${MIN} min, start height $H0, daemon $DAEMON"

setsid nohup "$DAEMON" -static -rest -datadir="$DATADIR" \
    -debug=bench -sqlsync=normal -sqlcachesize=512 \
    > "/root/${LABEL}.stdout" 2>&1 </dev/null &

for i in $(seq 1 90); do
    "$CLI" -datadir="$DATADIR" getblockcount >/dev/null 2>&1 && break
    sleep 5
done

T0=$(date +%s)
sleep $((MIN * 60))
T1=$(date +%s)
H1=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null || echo "$H0")

log "stopping node at height $H1"
"$CLI" -datadir="$DATADIR" stop >/dev/null 2>&1
for i in $(seq 1 90); do pgrep -f pocketcoind-step1a >/dev/null || break; sleep 2; done

cp "$DATADIR/debug.log" "$OUT/$LABEL.debug.log" 2>/dev/null && gzip -f "$OUT/$LABEL.debug.log"
log "log archived at $OUT/$LABEL.debug.log.gz"

python3 - "$H0" "$H1" "$T0" "$T1" <<'PY'
import sys
h0, h1, t0, t1 = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
dt = max(1, t1 - t0)
print(f"rate: {h1-h0} blocks / {dt}s = {(h1-h0)/dt:.1f} blk/s (h {h0} -> {h1})")
PY

log "=== stage decomposition (compare vs tipbench baseline above):"
python3 "$SRC/profile/leg_stages.py" "$OUT/$LABEL.debug.log.gz" 2>/dev/null | head -20

log "=== E4 / scores-cache counters:"
ionice -c3 nice -n19 zcat "$OUT/$LABEL.debug.log.gz" 2>/dev/null | grep -a "E4 hand-off:" | tail -4
log "=== error scan:"
ionice -c3 nice -n19 zcat "$OUT/$LABEL.debug.log.gz" 2>/dev/null | grep -acE "ERROR|invalid block|Corrupt|database is locked" || true
log "=== done"