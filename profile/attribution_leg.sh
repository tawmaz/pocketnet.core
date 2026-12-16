#!/bin/bash
# attribution_leg.sh - bench leg + stage decomposition + E4/scoresCache counters.
#
# Usage: attribution_leg.sh [minutes] [label] [daemon]
#   daemon defaults to bin/pocketcoind-step1a; pass bin/pocketcoind-tip to run
#   the same leg on the control binary (same datadir, same flags) - the
#   control isolates environmental stage-cost drift (resumed vs fresh
#   datadir) from code effects.
#
# Comparison baseline (leg_stages.py on the archived tipbench log, h~1.07 M):
#   Connect block 18.47 | Accept SQLite 13.66 | IndexRatings 3.35
#   Checking rewards 2.96 | Sanity checks 2.14 | Load block from disk 0.62
set -u

MIN="${1:-25}"
LABEL="${2:-step1a_attr}"
SRC=/root/pocketnet.core
DATADIR=/root/.pocketcoin-test
DAEMON="${3:-$SRC/bin/pocketcoind-step1a}"
CLI="$SRC/bin/pocketcoin-cli-tip"
OUT="$SRC/profile/4h"
PROCNAME=$(basename "$DAEMON")

log() { echo "$(date -Is) $*" | tee -a "/root/${LABEL}.runlog"; }

if ps -eo comm= | grep -q "^pocketcoind"; then
    log "ERROR: a node is running"; exit 1
fi

log "=== attribution leg: ${MIN} min, daemon $DAEMON"

setsid nohup "$DAEMON" -static -rest -datadir="$DATADIR" \
    -debug=bench -sqlsync=normal -sqlcachesize=512 \
    > "/root/${LABEL}.stdout" 2>&1 </dev/null &
DAEMON_PID=$!

for i in $(seq 1 90); do
    "$CLI" -datadir="$DATADIR" getblockcount >/dev/null 2>&1 && break
    sleep 5
done

H0=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null || echo 0)
log "start height $H0"

T0=$(date +%s)
sleep $((MIN * 60))
T1=$(date +%s)
H1=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null || echo "$H0")

log "stopping node at height $H1"
"$CLI" -datadir="$DATADIR" stop >/dev/null 2>&1
for i in $(seq 1 90); do kill -0 "$DAEMON_PID" 2>/dev/null || break; sleep 2; done

cp "$DATADIR/debug.log" "$OUT/$LABEL.debug.log" 2>/dev/null && gzip -f "$OUT/$LABEL.debug.log"
log "log archived at $OUT/$LABEL.debug.log.gz"

python3 - "$H0" "$H1" "$T0" "$T1" <<'PY'
import sys
h0, h1, t0, t1 = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
dt = max(1, t1 - t0)
print(f"rate: {h1-h0} blocks / {dt}s = {(h1-h0)/dt:.1f} blk/s (h {h0} -> {h1})")
PY

log "=== stage decomposition:"
python3 "$SRC/profile/leg_stages.py" "$OUT/$LABEL.debug.log.gz" 2>/dev/null | head -20 | tee -a "/root/${LABEL}.runlog"

log "=== E4 / scores-cache counters:"
ionice -c3 nice -n19 zcat "$OUT/$LABEL.debug.log.gz" 2>/dev/null | grep -a "E4 hand-off:" | tail -3 | tee -a "/root/${LABEL}.runlog"
log "=== error scan:"
ionice -c3 nice -n19 zcat "$OUT/$LABEL.debug.log.gz" 2>/dev/null | grep -acE "ERROR|invalid block|Corrupt|database is locked" | tee -a "/root/${LABEL}.runlog"
log "=== done"