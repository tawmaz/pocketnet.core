#!/bin/bash
# webpp_batch_equivalence.sh - golden web.* dump comparison of batch sizes,
# plus the throughput comparison. Step 3 of profile/ibd-next-phase-plan.md.
#
# Runs the web worker isolated (-maxconnections=0 freezes the chain, so there
# are no reorgs and both runs see identical inputs):
#
#   run A: POCKETNET_WEBPP_BATCH=1    process N heights from the baseline cursor
#   run B: POCKETNET_WEBPP_BATCH=100  the same N heights, web.sqlite3 restored
#
# Then dumps every web table (rows sorted deterministically, so B-tree page
# order cannot mask or fake a difference) and diffs. Acceptance:
#   - dumps byte-identical          (equivalence)
#   - run B rate >> run A rate      (the commit-floor amortisation webpviso
#                                    priced at 95.2% of per-height time)
#
# Prereq: the node is STOPPED and the datadir has a web backlog (web cursor
# well below the chain height). Usage:
#   webpp_batch_equivalence.sh [daemon] [cli] [N-heights]
set -u

DATADIR=${DATADIR:-/root/.pocketcoin-test}
BIN=${1:-/root/pocketnet.core/bin/pocketcoind-webb}
CLI=${2:-/root/pocketnet.core/bin/pocketcoin-cli-tip}
N=${3:-20000}
OUT=${OUT:-/root/webpp_equiv}
PROCNAME=$(basename "$BIN")
mkdir -p "$OUT"

# Test-only knob consumed by the worker: both runs process exactly N heights
# from startup and then idle, so they end at the SAME cursor and their web.*
# states are comparable. Without it the fast (B=100) run overshoots the
# polled stop target by thousands of heights.
export POCKETNET_WEBPP_LIMIT_HEIGHTS="$N"

log() { echo "$(date -Is) $*" | tee -a "$OUT/equiv.log"; }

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

# Dump every table of a web.sqlite3 to a deterministic text file.
dump_web() {  # $1 = db path, $2 = output file
    python3 - "$1" "$2" <<'PY'
import sqlite3, sys
db, out = sys.argv[1], sys.argv[2]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
tables = sorted(r[0] for r in con.execute("select name from sqlite_master where type='table'"))
with open(out, "w") as f:
    for t in tables:
        try:
            rows = con.execute(f"select * from \"{t}\"").fetchall()
        except sqlite3.Error as e:
            f.write(f"== {t} ERROR {e}\n"); continue
        rows.sort(key=repr)
        f.write(f"== {t} ({len(rows)} rows)\n")
        for r in rows:
            f.write(repr(r) + "\n")
con.close()
PY
}

run_leg() {  # $1 = batch value, $2 = label
    local batch="$1" label="$2"
    local start; start=$(cursor)
    [ "$start" = "NA" ] && start=0
    local target=$((start + N))
    log "=== run $label: BATCH=$batch cursor $start -> $target"

    POCKETNET_WEBPP_BATCH="$batch" setsid nohup "$BIN" -static -rest \
        -datadir="$DATADIR" -maxconnections=0 -webpauseibd=0 -debug=bench \
        -sqlsync=normal -sqlcachesize=512 \
        > "/root/${label}.stdout" 2>&1 </dev/null &
    RUN_PID=$!

    for i in $(seq 1 90); do
        "$CLI" -datadir="$DATADIR" getblockcount >/dev/null 2>&1 && break
        sleep 5
    done

    local t0 t1 c
    t0=$(date +%s)
    while true; do
        c=$(cursor)
        if [ "$c" != "NA" ] && [ "$c" -ge "$target" ]; then break; fi
        kill -0 "$RUN_PID" 2>/dev/null || { log "RUN $label DIED at cursor $c"; return 1; }
        sleep 10
    done
    t1=$(date +%s)

    "$CLI" -datadir="$DATADIR" stop >/dev/null 2>&1
    for i in $(seq 1 60); do kill -0 "$RUN_PID" 2>/dev/null || break; sleep 2; done

    local elapsed=$((t1 - t0))
    local rate; rate=$(python3 -c "print(f'{$N/max(1,$elapsed):.1f}')")
    log "run $label: $N heights in ${elapsed}s = $rate heights/s (worker-only window, excl. startup)"

    cp "$DATADIR/debug.log" "$OUT/$label.debug.log" 2>/dev/null && gzip -f "$OUT/$label.debug.log"
    mv "$DATADIR/pocketdb/web.sqlite3" "$OUT/web.$label.sqlite3"
    rm -f "$DATADIR/pocketdb/web.sqlite3-shm" "$DATADIR/pocketdb/web.sqlite3-wal"
    # restore the baseline so the next run starts from the same cursor
    cp "$OUT/web.baseline.sqlite3" "$DATADIR/pocketdb/web.sqlite3"
}

# ---- main ----
if ps -eo comm= | grep -q "^pocketcoind"; then
    log "ERROR: a node is running - stop it first"; exit 1
fi

BASE=$(cursor)
# A fresh datadir whose web worker never ran has an empty System table -> NA.
# The worker starts from GetCurrentHeight()=0, so the baseline is 0.
[ "$BASE" = "NA" ] && BASE=0
# No node is running yet at this point, so the chain height is unknown;
# run_leg reads the real start cursor after startup.
log "=== Step 3 equivalence: N=$N, daemon=$BIN"
log "baseline cursor=$BASE (chain height read per-run after startup)"

cp "$DATADIR/pocketdb/web.sqlite3" "$OUT/web.baseline.sqlite3"

run_leg 1 runA || exit 1
dump_web "$OUT/web.runA.sqlite3" "$OUT/dumpA.txt"
run_leg 100 runB || exit 1
dump_web "$OUT/web.runB.sqlite3" "$OUT/dumpB.txt"

if diff -q "$OUT/dumpA.txt" "$OUT/dumpB.txt" >/dev/null; then
    log "EQUIVALENCE: PASS - web.* dumps byte-identical (B=1 vs B=100, $N heights)"
else
    log "EQUIVALENCE: FAIL - dumps differ:"
    diff "$OUT/dumpA.txt" "$OUT/dumpB.txt" | head -20 | tee -a "$OUT/equiv.log"
    exit 1
fi

log "=== done. Dumps: $OUT/dumpA.txt $OUT/dumpB.txt"