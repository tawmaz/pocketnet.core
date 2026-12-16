#!/usr/bin/env python3
"""probe_analysis.py - Step 2a liveness A/B analysis.

Compares two probe runs (baseline = inline cap checkpoints under cs_main;
step2a = TRUNCATE at the block boundary outside cs_main):

  - probe outcomes: total, failures (getblockcount > 3 s timeout), latency
    percentiles
  - correlation with the node's own checkpoint log: for every "WAL
    checkpoint (cap) completed ... in X s" event, how the probes behaved
    inside the stall window

Usage: probe_analysis.py <label1> <label2>
  labels match /root/<label>.probes and profile/4h/<label>.debug.log.gz
"""
import gzip, re, sys, statistics, datetime as dt

def load_probes(label):
    ok, fails = [], []
    for line in open(f"/root/{label}.probes"):
        p = line.split()
        if p[1] == "FAIL":
            fails.append(int(p[0]))
        else:
            ok.append((int(p[0]), int(p[1])))
    return ok, fails

def load_checkpoints(label):
    """(start_epoch, duration_s) for every cap checkpoint in the leg's log."""
    events = []
    path = f"/root/pocketnet.core/profile/4h/{label}.debug.log.gz"
    pat = re.compile(r"^(\S+)Z PocketDb: WAL checkpoint \(cap\) completed:.*in ([0-9.]+) s")
    try:
        with gzip.open(path, "rt", errors="replace") as f:
            for line in f:
                m = pat.match(line)
                if m:
                    ts = dt.datetime.strptime(m.group(1)[:19], "%Y-%m-%dT%H:%M:%S")
                    events.append((ts.timestamp(), float(m.group(2))))
    except OSError:
        pass
    return events

def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p))] if v else 0

def report(label, ok, fails, cps):
    lat = [d for _, d in ok]
    print(f"\n=== {label}")
    print(f"probes: {len(ok) + len(fails)}  fails: {len(fails)}  "
          f"latency us: p50={pct(lat,0.5)} p95={pct(lat,0.95)} p99={pct(lat,0.99)} max={max(lat) if lat else 0}")
    if cps:
        durs = [d for _, d in cps]
        print(f"cap checkpoints in log: {len(cps)}  durations s: mean={statistics.mean(durs):.2f} max={max(durs):.1f}")
        # probes inside each stall window. The log line is printed at
        # COMPLETION, so the stall window is [ts - duration, ts]. The probe
        # file stores ok-timestamps in NANoseconds and FAIL-timestamps in
        # seconds - normalize.
        inside_n = inside_f = 0
        inside_lat = []
        for t0, dur in cps:
            t_start = t0 - dur
            for ts_ns, d in ok:
                ts = ts_ns // 1000000000
                if t_start <= ts <= t0:
                    inside_n += 1; inside_lat.append(d)
            for ts in fails:
                if t_start <= ts <= t0:
                    inside_f += 1
        print(f"probes inside stall windows: {inside_n} ok (+{inside_f} timed-out)")
        if inside_lat:
            print(f"  in-window latency us: p50={pct(inside_lat,0.5)} p95={pct(inside_lat,0.95)} max={max(inside_lat)}")
    else:
        print("cap checkpoints in log: 0 (no events to correlate)")

def main():
    l1, l2 = sys.argv[1], sys.argv[2]
    for label in (l1, l2):
        ok, fails = load_probes(label)
        cps = load_checkpoints(label)
        report(label, ok, fails, cps)

if __name__ == "__main__":
    main()
