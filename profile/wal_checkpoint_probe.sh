#!/bin/bash
# wal_checkpoint_probe.sh - RPC-liveness probe for the Step 2a A/B.
#
# Probes getblockcount (which takes cs_main) every ~100 ms with a hard
# timeout, logging epoch, latency-ns and failures. Step 2a moves the WAL cap
# TRUNCATE outside cs_main; before it, each inline checkpoint (mean 5.62 s,
# max 37.3 s in the 4 h tip window) froze every cs_main consumer - this probe
# is the liveness measurement: failures/gaps during checkpoint stalls = the
# freeze; zero failures while checkpoints fire = the fix works.
#
# Usage: wal_checkpoint_probe.sh <seconds> <label>
set -u

SECS="${1:-1200}"
LABEL="${2:-probe_base}"
SRC=/root/pocketnet.core
DATADIR=/root/.pocketcoin-test
CLI="$SRC/bin/pocketcoin-cli-tip"
OUT="$SRC/profile/4h"

log() { echo "$(date -Is) $*" | tee -a "/root/${LABEL}.probe.log"; }

if ! ps -eo comm= | grep -q "^pocketcoind"; then
    log "ERROR: node not running"; exit 1
fi

H0=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null | tr -d '[:space:]')
T0=$(date +%s)
log "=== probe ${SECS}s from height ${H0:-?} (label $LABEL)"

END=$((T0 + SECS))
FAILS=0
N=0
SUM=0
MAX=0
while [ "$(date +%s)" -lt "$END" ]; do
    S=$(date +%s%N)
    if ! timeout 3 "$CLI" -datadir="$DATADIR" getblockcount >/dev/null 2>&1; then
        FAILS=$((FAILS + 1))
        echo "$(date +%s) FAIL" >> "/root/${LABEL}.probes"
    else
        E=$(date +%s%N)
        D=$(( (E - S) / 1000 ))   # microseconds
        echo "$S $D" >> "/root/${LABEL}.probes"
        N=$((N + 1)); SUM=$((SUM + D))
        [ "$D" -gt "$MAX" ] && MAX=$D
    fi
    sleep 0.1
done

H1=$("$CLI" -datadir="$DATADIR" getblockcount 2>/dev/null | tr -d '[:space:]')
T1=$(date +%s)
RATE=$(awk -v a="${H0:-0}" -v b="${H1:-0}" -v t0="$T0" -v t1="$T1" 'BEGIN { printf "%.1f", (b-a)/(t1-t0) }')
log "done: probes=$N fails=$FAILS max_latency_us=$MAX avg_latency_us=$(( N > 0 ? SUM / N : 0 ))"
log "height ${H0:-?} -> ${H1:-?} over $((T1 - T0))s = $RATE blk/s"
cp "$DATADIR/debug.log" "$OUT/$LABEL.debug.log" 2>/dev/null && gzip -f "$OUT/$LABEL.debug.log"
log "debug.log archived at $OUT/$LABEL.debug.log.gz"