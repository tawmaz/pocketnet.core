#!/usr/bin/env python3
"""leg_acceptfit.py <debug.log(.gz)> [t0 t1]

Splits the `-- Accept SQLite:` cost per block into a fixed per-block part and a
per-payload-transaction part, which is the question the RowidWriter/PREPOP work
hinges on: is the 116 ms/blk of pocketdb insert work proportional to the number
of transactions in the block (statement count -> statement-shape work wins) or
independent of it (per-block commit/WAL overhead -> checkpoint work wins)?

The bench line already carries both numbers:

    -- Accept SQLite: Xms (Y.YYYms/txin)

and the denominator in validation.cpp:4617 is `pocketBlock->size() - 1`, i.e.
the payload transaction count of that block (the label says txin, it is not).
So n = X / Y per block. Fit ms = a + b*n by grouping blocks into deciles of n
(robust), and report the least-squares line too.
"""
import gzip, re, sys, datetime as dt

LINE = re.compile(r"\[bench\]\s+-- Accept SQLite: ([0-9.]+)ms \(([0-9.]+)ms/txin\)")

def main():
    path = sys.argv[1]
    w0 = w1 = None
    if len(sys.argv) > 3:
        p = lambda s: dt.datetime.strptime(s.rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
        w0, w1 = p(sys.argv[2]), p(sys.argv[3])
    pts = []
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", errors="replace") as f:
        for line in f:
            if "Accept SQLite" not in line:
                continue
            if w0:
                t = dt.datetime.strptime(line[:19], "%Y-%m-%dT%H:%M:%S")
                if not (w0 <= t <= w1):
                    continue
            m = LINE.search(line)
            if not m:
                continue
            ms, per = float(m.group(1)), float(m.group(2))
            if per <= 0:
                pts.append((0, ms))
            else:
                pts.append((int(round(ms / per)), ms))
    if not pts:
        print("no Accept SQLite lines in window")
        return
    pts.sort()
    n = len(pts)
    print(f"blocks: {n}  payload txs: min {pts[0][0]} median {pts[n//2][0]} "
          f"max {pts[-1][0]}  mean {sum(p[0] for p in pts)/n:.1f}")
    print(f"total Accept SQLite: {sum(p[1] for p in pts)/1000:.1f} s")
    # deciles of payload tx count
    print(f"{'txs bucket':>16s} {'n':>6s} {'mean ms/blk':>12s} {'ms/tx':>8s} {'fixed per blk':>14s}")
    step = max(1, n // 10)
    for i in range(0, n, step):
        grp = pts[i:i+step]
        cnt = len(grp)
        tms = sum(g[1] for g in grp) / 1000.0
        ttx = sum(g[0] for g in grp)
        mean_ms = sum(g[1] for g in grp) / cnt
        mean_tx = ttx / cnt
        print(f"{grp[0][0]:4d}-{grp[-1][0]:4d} {cnt:6d} {mean_ms:12.2f} "
              f"{tms/max(ttx,1)*1000:8.3f} {mean_ms - (tms/max(ttx,1)*1000)*mean_tx:14.2f}")
    # least squares
    sx = sum(p[0] for p in pts); sy = sum(p[1] for p in pts)
    sxx = sum(p[0]*p[0] for p in pts); sxy = sum(p[0]*p[1] for p in pts)
    den = n*sxx - sx*sx
    b = (n*sxy - sx*sy) / den if den else 0.0
    a = (sy - b*sx) / n
    print(f"\nleast squares: ms/block = {a:.2f} + {b:.4f} ms x payload_tx")
    print(f"  fixed per-block part  {a:8.2f} ms/blk = {a*n/1000:7.1f} s total")
    tx = sum(p[0] for p in pts)
    print(f"  per-transaction part  {b:8.4f} ms/tx x {tx} txs = {b*tx/1000:7.1f} s total "
          f"({100*(b*tx)/sy:.1f}% of Accept SQLite time)")

main()
