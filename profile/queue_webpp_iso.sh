#!/bin/bash
# Queued after the tipcap0/tipcap2048 pair: build the instrumented binary, then
# run the isolated webpp leg. Gated on the sync legs finishing because compiling
# while a node is syncing perturbs the measurement under test.
set -u

SRC=/root/pocketnet.core
LOG=/root/queue_webpp_iso.log

q() { echo "$(date -Is) $*" | tee -a "$LOG"; }

q "waiting for the caps pair to finish"
for i in $(seq 1 720); do
    grep -qa "ALL SCENARIOS COMPLETE" /root/4h_caps_runlog.txt && break
    sleep 60
done
q "caps pair done; building the instrumented binary (-j5)"

cd "$SRC/src" || exit 1
# Target is `pocketcoind` relative to src/ (it lands at src/pocketcoind); the
# earlier "$SRC/bin/pocketcoind" form named a path make has no rule for.
if make -j5 pocketcoind > /root/build_webt.log 2>&1; then
    q "build ok"
else
    q "BUILD FAILED - see /root/build_webt.log; not running the leg"
    tail -30 /root/build_webt.log >> "$LOG"
    exit 1
fi

grep -cE "error:" /root/build_webt.log | xargs -I{} q "error lines in build log: {}"
cp "$SRC/src/pocketcoind" "$SRC/bin/pocketcoind-webt" && q "installed bin/pocketcoind-webt"

q "running the isolated leg (900 s)"
bash "$SRC/profile/webpp_isolated.sh" 900 webpviso >> "$LOG" 2>&1
q "done"
