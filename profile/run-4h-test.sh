#!/bin/bash
# 4-hour sync experiment: baseline vs Phase 1 vs Phase 2
# Same conditions for each scenario: fresh test datadir, local peer alongside
# internet peers, 4-hour window of actual BLOCK syncing.
#
# Runs the daemon in the foreground under setsid with a captured PID so liveness
# can be monitored reliably. Never touches the production /root/.pocketcoin.
set -u

SRC=/root/pocketnet.core
BIN=$SRC/bin
DATADIR=/root/.pocketcoin-test
LOGDIR=$SRC/profile/4h
DURATION=${DURATION:-14400}   # 4 hours (overridable for a smoke test)
LOCAL_PEER=192.168.1.20:37070

mkdir -p "$LOGDIR"

log() { echo "$(date -Is) $*"; }

kill_daemon() {
    # Graceful stop via CLI, wait up to 30s, then SIGKILL as a fallback.
    # No datadir may be deleted while a daemon using it is still shutting down.
    local cli="$1"
    "$cli" -datadir="$DATADIR" stop >/dev/null 2>&1 || true
    for i in $(seq 1 30); do
        pgrep -af "pocketcoind.*-datadir=$DATADIR" | grep -v "bash -c" >/dev/null 2>&1 || return 0
        sleep 1
    done
    pgrep -af "pocketcoind.*-datadir=$DATADIR" | grep -v "bash -c" | awk '{print $1}' | xargs -r kill 2>/dev/null || true
    sleep 3
    pgrep -af "pocketcoind.*-datadir=$DATADIR" | grep -v "bash -c" >/dev/null 2>&1 && \
        pgrep -af "pocketcoind.*-datadir=$DATADIR" | grep -v "bash -c" | awk '{print $1}' | xargs -r kill -9 2>/dev/null || true
    for i in $(seq 1 10); do
        pgrep -af "pocketcoind.*-datadir=$DATADIR" | grep -v "bash -c" >/dev/null 2>&1 || return 0
        sleep 1
    done
    return 0
}

run_scenario() {
    local name="$1"
    local daemon="$2"
    local cli="$3"
    local extra_args="$4"
    # 5th arg = resume: keep the existing datadir instead of wiping it. Used by
    # the -debug=bench split leg, which wants to continue the height range the
    # previous 4 h row covered (same blocks, same regime, bench logging on).
    local resume="${5:-0}"

    echo ""
    log "================================================================"
    log "=== Scenario: $name ==="
    log "daemon=$daemon"
    log "extra_args=$extra_args"
    log "================================================================"

    # Ensure no prior daemon is running on this datadir
    kill_daemon "$cli" || true
    sleep 2

    # Fresh, empty datadir (this is what "clear out the blockchain data" means
    # here: a dedicated test datadir, identical for every scenario)
    if [ "$resume" = "1" ]; then
        local h_resume
        h_resume=$("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null || echo NA)
        log "RESUME=1: keeping the existing datadir at $DATADIR (last known height $h_resume)"
    else
        rm -rf "$DATADIR"
        mkdir -p "$DATADIR"
        log "cleared datadir at $DATADIR"
    fi

    # Launch the daemon in the foreground under setsid (no -daemon) with a captured PID
    log "launching daemon (fresh datadir)"
    nohup "$daemon" -static -rest -datadir="$DATADIR" -addnode="$LOCAL_PEER" $extra_args \
        > "$LOGDIR/$name.stdout" 2>&1 < /dev/null &
    local pid=$!
    log "daemon launched, pid=$pid"

    # Wait for the node to come up (getblockcount responds)
    local up=0
    for i in $(seq 1 120); do
        if ! kill -0 "$pid" 2>/dev/null; then
            log "ERROR: daemon pid $pid died during startup"
            tail -20 "$LOGDIR/$name.stdout" 2>/dev/null
            tail -20 "$DATADIR/debug.log" 2>/dev/null
            echo "NA (startup failure)" > "$LOGDIR/$name.height"
            return 1
        fi
        local h
        h=$("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null)
        if [ -n "$h" ] && [ "$h" != "NA" ]; then
            log "node is UP at height $h"
            up=1
            break
        fi
        sleep 5
    done
    if [ "$up" -ne 1 ]; then
        log "ERROR: node did not come up after 600s; aborting scenario"
        kill_daemon "$cli" || true
        echo "NA (startup failure)" > "$LOGDIR/$name.height"
        return 1
    fi

    # Wait (up to 15 min) for the node to start syncing BLOCKS (height > 0) so the
    # window actually reflects PocketDb sync-path processing, not headers syncing.
    log "waiting for blocks to start syncing (height > 0)..."
    for i in $(seq 1 180); do
        if ! kill -0 "$pid" 2>/dev/null; then
            log "ERROR: daemon pid $pid died during block-sync wait"
            tail -20 "$DATADIR/debug.log" 2>/dev/null
            echo "NA (daemon died)" > "$LOGDIR/$name.height"
            return 1
        fi
        local h
        h=$("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null)
        if [ -n "$h" ] && [ "$h" != "NA" ] && [ "$h" -gt 0 ] 2>/dev/null; then
            log "blocks syncing at height $h — starting window"
            break
        fi
        sleep 5
    done

    # Sync for the fixed window; check liveness every 5 minutes
    local start end
    start=$(date +%s)
    end=$((start + DURATION))
    log "sync start: $("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null || echo NA)"
    local died=0
    local heartbeat_at=0
    while [ "$(date +%s)" -lt "$end" ]; do
        sleep 60
        if ! kill -0 "$pid" 2>/dev/null; then
            log "ERROR: daemon pid $pid died mid-window"
            died=1
            break
        fi
        local elapsed=$(( $(date +%s) - start ))
        if [ "$elapsed" -ge "$heartbeat_at" ]; then
            log "  heartbeat: $("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null || echo NA) @ +${elapsed}s"
            heartbeat_at=$(( heartbeat_at + 300 ))
        fi
    done

    # Record the final height
    local final
    final=$("$cli" -datadir="$DATADIR" getblockcount 2>/dev/null || echo "NA")
    log "sync end — final height: $final (died=$died)"

    kill_daemon "$cli" || true

    echo "$final" > "$LOGDIR/$name.height"
    log "scenario $name COMPLETE — height $final"
    return 0
}

# --- Scenarios (same conditions: fresh datadir, local peer alongside internet, 4h window) ---
# Selection is explicit and validated *before* anything is launched. This used to
# default to "baseline phase1 phase2" from the environment alone, so on
# 2026-12-15 a stray `./run-4h-test.sh badscenario` (positional args are not how
# this script selects) wiped the test datadir and started `baseline` on the
# 0.22.21 binary, which only stopped when it was noticed 4 minutes later.
SCENARIOS="${*:-${SCENARIOS:-}}"
declare -A KNOWN_SCENARIOS=([baseline]=1 [phase1]=1 [phase2]=1 [tip]=1 [tipflush]=1 [tipweb]=1 [tipbench]=1 [tipnobench]=1 [tipwebbench]=1 [tipcap0]=1 [tipcap2048]=1 [tip-defaults]=1)
if [ -z "${SCENARIOS//[[:space:]]/}" ]; then
    echo "ERROR: no scenario named. Pass names as arguments (./run-4h-test.sh tipweb) or set SCENARIOS." >&2
    exit 1
fi
for scenario in $SCENARIOS; do
    if [ -z "${KNOWN_SCENARIOS[$scenario]:-}" ]; then
        echo "ERROR: unknown scenario '$scenario'. Known: ${!KNOWN_SCENARIOS[*]}" >&2
        exit 1
    fi
done

for scenario in $SCENARIOS; do
    case "$scenario" in
        baseline)
            run_scenario "baseline" "$BIN/pocketcoind-orig" "$BIN/pocketcoin-cli-orig" ""
            ;;
        phase1)
            run_scenario "phase1" "$BIN/pocketcoind-orig" "$BIN/pocketcoin-cli-orig" "-sqlsync=normal -sqlcachesize=512"
            ;;
        phase2)
            run_scenario "phase2" "$BIN/pocketcoind-phase2" "$BIN/pocketcoin-cli-phase2" "-sqlsync=normal -sqlcachesize=512"
            ;;
        tip)
            # 2026-12-14 re-run: same conditions as the phase2 scenario, but the
            # current syncing_performance_optimization branch build (S1 IBD
            # throttle, S2d WAL cap + TRUNCATE, S3b prevblock cache, S6a web
            # attach split). Flags deliberately identical to phase2 so the only
            # changed variable is the code. TIP_DAEMON/TIP_CLI let the launcher
            # point at a frozen copy of the binary being measured. The S2
            # background flusher is OFF here: -sqlwalflush defaults to 0.
            run_scenario "tip" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512"
            ;;
        tipflush)
            # Same binary as `tip`, plus the S2d background flusher, i.e. the
            # candidate default (-sqlwalflush=2 -sqlwalflushcap=16
            # -sqlflushcachesize=32). The one experiment that can answer whether
            # the flusher helps at mainnet rates (~30 blk/s, ~5x the testnet WAL
            # growth), because the mainnet 4 h window is the only A/B here whose
            # throughput metric is valid.
            run_scenario "tipflush" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -sqlwalflush=2 -sqlwalflushcap=16 -sqlflushcachesize=32"
            ;;
        tipweb)
            # 2026-12-15: prices S1. Same frozen December binary, identical flags
            # to `tip`, with only -webpauseibd=0, i.e. the web indexer runs
            # inline during IBD the way it did for the Dec-4 phase2 row.
            #   tip - tipweb        = S1's share of the December win
            #   tipweb - phase2     = the December code work with the web worker
            #                         back inside the measured window
            # The webpp worker costs two cs_main acquisitions and one WAL fsync
            # per height (WebPostProcessing.cpp), so this leg is also the first
            # mainnet evidence of what that worker costs at 70+ blk/s.
            run_scenario "tipweb" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -webpauseibd=0"
            ;;
        tipbench)
            # The -debug=bench split on mainnet: every other mainnet row ran
            # without bench logging, so the accept-path breakdown has only ever
            # existed for testnet (profile/leg_stages.py, leg_acceptfit.py's
            # ms/blk = 24.6 + 2.764 x payload_tx). This leg RESUMEs the previous
            # datadir instead of wiping it, so it covers the same height range
            # and the same flags as `tip` - the only difference is bench logging,
            # which costs a little I/O and is why its blk/s is not a headline.
            # Window is short (DURATION env); mine the log afterwards.
            run_scenario "tipbench" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -debug=bench" 1
            ;;
        tipnobench)
            # Control for `tipbench`: same resumed datadir, same flags, but no
            # -debug=bench. The bench leg ran at 28.5 blk/s where the 4 h `tip`
            # row did 76-122 blk/s in nearby height ranges, and without this
            # control there is no way to say whether the bench split's absolute
            # ms/blk figures are inflated by the logging or the peer supply was
            # simply slower that afternoon. 5 minutes is enough to separate the
            # two; it is not a throughput measurement in its own right.
            run_scenario "tipnobench" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512" 1
            ;;
        tipwebbench)
            # Prices S6b (the web hand-off ring) before anyone builds it. The webpp
            # worker already emits per-height bench timers that split its work into
            # the main.sqlite3 read-back - ProcessTags/ProcessSearchContent
            # (Select) and (Prepare) - and the web.sqlite3 writes that stay no
            # matter what - (Upsert). This leg runs the worker inline during IBD
            # with bench on, so S6b's ceiling becomes a measured fraction of the
            # worker's cost instead of an estimate. Resumes the datadir; the worker
            # burns its backlog first, then follows the chain.
            run_scenario "tipwebbench" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -webpauseibd=0 -debug=bench" 1
            ;;
        tipcap0)
            # The cap checkpoint costs 36.6% of the `tip` window (936 TRUNCATEs,
            # 5,264.7 s). -sqlwalcap=0 makes maybeCheckpoint() return immediately
            # and hands checkpointing back to SQLite's built-in per-commit
            # auto-checkpoint. Never run on mainnet. Watch wal_all_bytes: SQLite's
            # auto-checkpoint does not guarantee a WAL restart, so the file may
            # grow - that outcome is itself the answer.
            run_scenario "tipcap0" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -sqlwalcap=0"
            ;;
        tipcap2048)
            # Same build, cap quadrupled: tests "fewer, bigger truncations"
            # directly. Expect roughly half the truncation count and a higher RSS
            # peak, since the WAL's dirty pages are resident.
            run_scenario "tipcap2048" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" "-sqlsync=normal -sqlcachesize=512 -sqlwalcap=2048"
            ;;
        tip-defaults)
            # Same December build, out-of-the-box pragmas (no -sqlsync /
            # -sqlcachesize on the command line): the honest "what a user gets"
            # row, comparable to the Dec-4 `baseline` row only in protocol, not
            # in code, because -sqlsync now defaults to normal (then: full).
            run_scenario "tip-defaults" "${TIP_DAEMON:-$BIN/pocketcoind-tip}" "${TIP_CLI:-$BIN/pocketcoin-cli-tip}" ""
            ;;
        *)
            echo "ERROR: unknown scenario '$scenario'" >&2
            exit 1
            ;;
    esac
done

log "ALL SCENARIOS COMPLETE"
