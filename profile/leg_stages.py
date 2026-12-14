#!/usr/bin/env python3
"""leg_stages.py <debug.log(.gz)> [t0 t1]

Per-block accept-path split from the BCLog::BENCH lines this build actually
emits (dash depth = nesting):

    --- ProcessBlock: <hash>
     - Connect block / -- Lock cs_main / -- Check block / -- Social check block
       -- Accept SQLite / -- Accept LeveDb / - Connect total / - Connect
       postprocess / - Load block from disk / - Flush / - Writing chainstate
       and the Index* writers under Connect postprocess.

Totals are summed over the window; "ms/blk" divides by ProcessBlock count, so
a stage that fires once per block reads directly as its per-block cost. Stages
that only fire on some blocks (Index*) are marked with their own count.
"""
import gzip, re, sys, datetime as dt

TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z \[bench\]\s+(-+) ([^:]+): ([0-9.]+)ms")
PB = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z \[bench\]\s+--- ProcessBlock")

def main():
    path = sys.argv[1]
    w0 = w1 = None
    if len(sys.argv) > 3:
        p = lambda s: dt.datetime.strptime(s.rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
        w0, w1 = p(sys.argv[2]), p(sys.argv[3])
    tot, cnt = {}, {}
    blocks = 0
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", errors="replace") as f:
        for line in f:
            if "[bench]" not in line:
                continue
            if PB.match(line):
                t = dt.datetime.strptime(line[:19], "%Y-%m-%dT%H:%M:%S")
                if w0 and not (w0 <= t <= w1):
                    continue
                blocks += 1
                continue
            m = TS.match(line)
            if not m:
                continue
            if w0:
                t = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
                if not (w0 <= t <= w1):
                    continue
            name = m.group(3).strip()
            depth = len(m.group(2))
            key = ("  " * (depth - 1)) + name
            tot[key] = tot.get(key, 0.0) + float(m.group(4))
            cnt[key] = cnt.get(key, 0) + 1
    print(f"blocks (ProcessBlock) in window: {blocks}")
    print(f"{'stage':34s} {'count':>7s} {'total s':>9s} {'ms/blk':>8s} {'ms/occ':>8s}")
    for k, v in sorted(tot.items(), key=lambda kv: -kv[1]):
        c = cnt[k]
        print(f"{k:34s} {c:7d} {v/1000:9.1f} {v/max(blocks,1):8.2f} {v/c:8.2f}")

main()
