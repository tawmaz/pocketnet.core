#!/usr/bin/env python3
"""matched_height.py - cross-run sync comparison at matched height.

Partial windows are not comparable across runs (AGENTS.md: tipcap0 looked
neutral mid-run and finished 25% down; tip's rate curve is non-monotonic).
The only sound cross-run number is the wall time each run needed to reach
the SAME height, interpolated between 5-minute watcher samples.

Usage: matched_height.py <watchA.log> <startA-epoch> <watchB.log> <startB-epoch> [target-height]
  - watch logs: profile/4h/<scenario>.watch.log format (key=value samples)
  - start epochs: the "sync start" epoch of each run
  - target: optional; defaults to the lower of the two runs' final heights
"""
import sys, datetime as dt


def load(path):
    rows = []
    for line in open(path):
        if " h=" not in line:
            continue
        d = dict(kv.split("=", 1) for kv in line.split() if "=" in kv)
        if d.get("h", "").isdigit():
            rows.append((dt.datetime.strptime(line[:19], "%Y-%m-%dT%H:%M:%S"), int(d["h"])))
    return rows


def time_to_reach(rows, start, target):
    """Epoch seconds from `start` until the chain first reached `target`,
    linearly interpolated between samples. None if never reached."""
    prev = None
    for ts, h in rows:
        if h >= target:
            if prev is None:
                return (ts - start).total_seconds()
            t0, h0 = prev
            frac = (target - h0) / (h - h0) if h > h0 else 1.0
            return (t0 + frac * (ts - t0) - start).total_seconds()
        prev = (ts, h)
    return None


def main():
    a_path, a_start, b_path, b_start = sys.argv[1], float(sys.argv[2]), sys.argv[3], float(sys.argv[4])
    target = int(sys.argv[5]) if len(sys.argv) > 5 else None
    A, B = load(a_path), load(b_path)
    sa = dt.datetime.fromtimestamp(a_start)
    sb = dt.datetime.fromtimestamp(b_start)
    if target is None:
        target = min(A[-1][1], B[-1][1])
        print(f"(target defaulted to lower final height: {target:,})")
    ta = time_to_reach(A, sa, target)
    tb = time_to_reach(B, sb, target)
    print(f"A: {a_path}  final h={A[-1][1]:,}")
    print(f"B: {b_path}  final h={B[-1][1]:,}")
    if ta is None or tb is None:
        print(f"one run never reached {target:,} - not comparable at that height")
        if ta: print(f"  A reached it at {ta:,.0f}s")
        if tb: print(f"  B reached it at {tb:,.0f}s")
        return
    print(f"\ntime to reach {target:,}:")
    print(f"  A: {ta:,.0f} s   ({target/ta:.2f} blk/s effective)")
    print(f"  B: {tb:,.0f} s   ({target/tb:.2f} blk/s effective)")
    print(f"  ratio: A/B = {ta/tb:.3f}  ({'B' if tb < ta else 'A'} is {max(ta,tb)/min(ta,tb):.2f}x faster)")
    # window rates for context
    print(f"\n  A window rate: {(A[-1][1]-A[0][1])/(A[-1][0]-A[0][0]).total_seconds():.2f} blk/s over {(A[-1][0]-A[0][0]).total_seconds():,.0f} s")
    print(f"  B window rate: {(B[-1][1]-B[0][1])/(B[-1][0]-B[0][0]).total_seconds():.2f} blk/s over {(B[-1][0]-B[0][0]).total_seconds():,.0f} s")


if __name__ == "__main__":
    main()
