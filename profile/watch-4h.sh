#!/bin/bash
# watch-4h.sh TAG [WINDOW_SECONDS]
#
# External sampler for the profile/4h mainnet re-runs (the "tip" scenario), so a
# December run carries the same evidence as a testnet leg: height trajectory,
# blk/min, RSS, WAL size, PocketDb WAL checkpoint counters, peer supply.
#
# It never touches the node's lifecycle - profile/run-4h-test.sh owns the start,
# the 4 h window and the graceful stop. This script only reads.
#
# Datadir/PID notes: the 4 h harness uses /root/.pocketcoin-test (mainnet). The
# PID is found by the datadir argument with a trailing space, because
# 'datadir=/root/.pocketcoin-test' is a prefix of the testnet legs'
# 'datadir=/root/.pocketcoin-testnet' and would otherwise match a running leg.
set -u

SRC=/root/pocketnet.core
DATADIR=/root/.pocketcoin-test
TAG="${1:-tip}"
WINDOW="${2:-14400}"
# Stop sampling 90 s before the harness stops the node so the final RPC probes
# still answer.
SAMPLES=$(( (WINDOW - 90) / 300 ))
OUT=$SRC/profile/4h/$TAG.watch.log
PEERS=$SRC/profile/4h/$TAG.peers.txt
CLI=$SRC/bin/pocketcoin-cli-tip
DBG=$DATADIR/debug.log

: > "$OUT"
: > "$PEERS"
log() { echo "$(date -Is) $*" | tee -a "$OUT"; }

rpc() { "$CLI" -datadir="$DATADIR" "$@" 2>/dev/null; }

log "watcher started for $TAG (window=$WINDOW s, samples=$SAMPLES)"

PID=""
h0=""
for i in $(seq 1 180); do
    PID=$(pgrep -f "datadir=$DATADIR " | head -1 || true)
    h=$(rpc getblockcount)
    if [ -n "${PID:-}" ] && [ -n "$h" ]; then break; fi
    sleep 10
done
if [ -z "${PID:-}" ]; then
    log "ERROR: no node on $DATADIR after 30 min - giving up"
    exit 1
fi
log "node pid=$PID height=$h"

prev_h="$h"
prev_t=$(date +%s)
for i in $(seq 1 "$SAMPLES"); do
    sleep 300
    h=$(rpc getblockcount)
    now=$(date +%s)
    rss=$(awk '/VmRSS/ {print int($2/1024)}' /proc/"$PID"/status 2>/dev/null)
    wal=$(stat -c %s "$DATADIR/pocketdb/main.sqlite3-wal" 2>/dev/null || echo NA)
    dbsz=$(du -sb "$DATADIR/pocketdb" 2>/dev/null | cut -f1)
    # Per-file split. Matters on legs where the web indexer runs during IBD
    # (-webpauseibd=0): there is no RPC for the webpp worker's cursor, so the
    # web.sqlite3 file plus its WAL is the only external read on how far behind
    # the reporting index is. -wal files may not exist at all, hence the find.
    walall=$(find "$DATADIR/pocketdb" -name '*-wal' -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')
    webwal=$(stat -c %s "$DATADIR/pocketdb/web.sqlite3-wal" 2>/dev/null || echo NA)
    webdb=$(stat -c %s "$DATADIR/pocketdb/web.sqlite3" 2>/dev/null || echo NA)
    maindb=$(stat -c %s "$DATADIR/pocketdb/main.sqlite3" 2>/dev/null || echo NA)
    conns=$(rpc getconnectioncount)
    # Web indexer cursor and lag. The worker exposes no RPC, but web.sqlite3's
    # System table carries it (LastBlock), and it is read-only so it is safe to
    # sample while the node runs. On 2026-12-15 this was the measurement that
    # showed the reporting index 825,300 heights behind a syncing node - a number
    # nothing else on the node could see.
    webcur=$(python3 -c "
import sqlite3
try:
    c = sqlite3.connect('file:$DATADIR/pocketdb/web.sqlite3?mode=ro', uri=True)
    print(c.execute(\"select Value from System where Key='LastBlock'\").fetchone()[0]); c.close()
except Exception:
    print('NA')
" 2>/dev/null)
    if [ "$webcur" != "NA" ] && [ -n "$h" ]; then weblag=$(( h - webcur )); else weblag=NA; fi
    stats=$(awk '
      /WAL checkpoint \((cap|close)\) completed/ { ck++; if (match($0, /copied [0-9]+ of [0-9]+ frames/)) { s = substr($0, RSTART + 7, RLENGTH - 11); split(s, a, " of "); ckf += a[1] } }
      /WAL checkpoint \((cap|close)\) busy/ { ckb++ }
      /WAL preflush \(bg\)/ { pr++; if (match($0, /copied [0-9]+ of [0-9]+ frames/)) { s = substr($0, RSTART + 7, RLENGTH - 11); split(s, a, " of "); prf += a[1] } }
      END { printf "%d %d %d %d %d", ck, ckb, ckf, pr, prf }
    ' "$DBG" 2>/dev/null)
    set -- $stats
    cap=${1:-0} cap_busy=${2:-0} cap_frames=${3:-0} pre=${4:-0} pre_frames=${5:-0}
    if [ -n "$h" ] && [ -n "$prev_h" ]; then
        rate=$(awk -v a="$h" -v b="$prev_h" -v t="$now" -v p="$prev_t" \
            'BEGIN { printf "%.1f", (a - b) * 60.0 / (t - p) }')
    else
        rate="?"
    fi
    echo "$(date -u +%FT%TZ) h=${h:-?} blk_per_min=$rate rss_mb=${rss:-?} wal_bytes=$wal pocketdb_bytes=${dbsz:-?} conns=${conns:-?} cap_ckpt=$cap cap_busy=$cap_busy cap_frames=$cap_frames pre_frames=$pre_frames web_cursor=${webcur:-NA} web_lag=${weblag:-NA} wal_all_bytes=${walall:-NA} web_wal_bytes=${webwal:-NA} web_db_bytes=${webdb:-NA} main_db_bytes=${maindb:-NA}" >> "$OUT"
    if [ -n "$h" ]; then prev_h="$h"; fi
    prev_t=$now
done

# Supply evidence, taken just before the harness stops the node. Raw JSON on
# purpose (no jq on this host) - grep it afterwards for "subver"/"startheight".
{
    echo "== getconnectioncount"; rpc getconnectioncount
    echo "== getnettotals"; rpc getnettotals
    echo "== getpeerinfo"; rpc getpeerinfo
    echo "== getmemoryinfo"; rpc getmemoryinfo
    echo "== getblockcount"; rpc getblockcount
    echo "== getchaintips"; rpc getchaintips
} > "$PEERS" 2>&1
log "watcher done; peer evidence in $PEERS"
