#!/bin/bash
# Measures the web indexer's per-height cost with the sync path removed.
#
# Why this exists: during IBD the worker manages ~12 heights/s, alone on the
# same datadir it does ~114 (measured 2026-12-15, 313,595 -> 347,888 over
# 300 s). The difference is contention, and the question is *what* it is
# contending for. Running the worker with -maxconnections=0 freezes the chain,
# so the only thing left is the worker grinding its own backlog - its
# uncontended cost, with the new per-region timers in the binary.
#
# Usage: webpp_isolated.sh <seconds> <tag> [daemon] [cli]
set -u

SECS="${1:-900}"
TAG="${2:-webpviso}"
DAEMON="${3:-/root/pocketnet.core/bin/pocketcoind-webt}"
CLI="${4:-/root/pocketnet.core/bin/pocketcoin-cli-tip}"
DATADIR=/root/.pocketcoin-test
OUT=/root/pocketnet.core/profile/4h
LOG=/root/${TAG}_runlog.txt

cursor() {
    python3 -c "
import sqlite3
try:
    c = sqlite3.connect('file:$DATADIR/pocketdb/web.sqlite3?mode=ro', uri=True)
    print(c.execute(\"select Value from System where Key='LastBlock'\").fetchone()[0]); c.close()
except Exception:
    print('NA')
" 2>/dev/null
}

log() { echo "$(date -Is) $*" | tee -a "$LOG"; }

log "=== isolated webpp leg: ${SECS}s, tag $TAG, daemon $DAEMON"
setsid nohup "$DAEMON" -static -rest -datadir="$DATADIR" -maxconnections=0 \
    -webpauseibd=0 -debug=bench -sqlsync=normal -sqlcachesize=512 \
    > "/root/${TAG}.stdout" 2>&1 </dev/null &
sleep 5

for i in $(seq 1 60); do
    "$CLI" -datadir="$DATADIR" getblockcount >/dev/null 2>&1 && break
    sleep 5
done

C0=$(cursor); T0=$(date +%s)
log "start: chain=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null) web_cursor=$C0"
sleep "$SECS"
C1=$(cursor); T1=$(date +%s)
log "end:   web_cursor=$C1"
awk -v a="$C0" -v b="$C1" -v t0="$T0" -v t1="$T1" \
    'BEGIN { if (a ~ /^[0-9]+$/ && b ~ /^[0-9]+$/) printf "ISOLATED RATE: %.1f heights/s over %d s\n", (b-a)/(t1-t0), t1-t0 }' | tee -a "$LOG"

"$CLI" -datadir="$DATADIR" stop >/dev/null 2>&1
for i in $(seq 1 60); do pgrep -f "pocketcoind-webt" >/dev/null || break; sleep 2; done
log "node stopped"

cp "$DATADIR/debug.log" "$OUT/$TAG.debug.log" 2>/dev/null && gzip -f "$OUT/$TAG.debug.log" \
    && log "log archived at $OUT/$TAG.debug.log.gz"
