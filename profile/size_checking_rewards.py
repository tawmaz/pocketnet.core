#!/usr/bin/env python3
"""size_checking_rewards.py — price the queries inside `Checking rewards`.

Step 1b of profile/ibd-next-phase-plan.md. The `Checking rewards` bench stage
recorded 2.96 ms/blk on the tipbench leg (h≈1.07 M). Inside it,
Lottery::Winners runs GetScoresData(H-1) + GetAccountsData(...) + per-candidate
referrer queries. This script measures the SQL cost of GetScoresData (the
cacheable unit) per height, so the Step 1a-Part-A gate (≥ 0.4 ms/blk mean or
≥ 20% of Checking rewards) can be decided on evidence.

Two phases (see the plan's corrections block):
  (a) lower bound — run against whatever heights the datadir currently has;
      a sub-gate result here is INCONCLUSIVE (shallower Registry/Transactions
      underestimates the 1.07 M-era cost), not a veto.
  (b) faithful — re-run after a resume-sync to 1.071 M, sampling
      1,070,000-1,070,999. The gate applies to this phase.

Read-only: opens the DB with mode=ro. Lifts the R"sql()" literal straight out
of ConsensusRepository.cpp so it cannot drift from the shipped query.

Usage: size_checking_rewards.py [db] [--from H] [--count N] [--depth D]
"""
import os, re, sqlite3, sys, time, statistics

SRC = "/root/pocketnet.core/src/pocketdb/repositories/ConsensusRepository.cpp"
DEFAULT_DB = "/root/.pocketcoin-test/pocketdb/main.sqlite3"


def lift_sql(method):
    """Extract the R"sql(...) literal from ConsensusRepository::<method>.

    Line comments must be stripped *before* flattening: the queries carry
    `--` comments, and joining newlines to spaces would turn everything after
    the first `--` into one giant comment (which is how this script first
    failed with "no such column: csa.Uid" - the alias definitions lived
    after a comment).
    """
    text = open(SRC, errors="replace").read()
    m = re.search(
        r"ConsensusRepository::" + method + r"\b.*?R\"sql\((.*?)\)sql\"",
        text, re.S)
    if not m:
        raise SystemExit(f"could not lift SQL for {method}")
    raw = m.group(1)
    # strip /* */ block comments, then -- line comments, then flatten
    raw = re.sub(r"/\*.*?\*/", " ", raw, flags=re.S)
    raw = re.sub(r"--[^\n]*", " ", raw)
    return " ".join(raw.split())


def main():
    db = DEFAULT_DB
    h_from, count, depth = None, 300, 172800  # depth: mainnet scores_one_to_one_depth for h>=322700
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--from": h_from = int(args[i+1]); i += 2
        elif args[i] == "--count": count = int(args[i+1]); i += 2
        elif args[i] == "--depth": depth = int(args[i+1]); i += 2
        elif not args[i].startswith("--"): db = args[i]; i += 1
        else: i += 1

    sql_scores = lift_sql("GetScoresData")
    n_params = sql_scores.count("?")
    if n_params != 2:
        raise SystemExit(f"expected 2 binds (height, depth), got {n_params}")

    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    # Mirror the node's connection pragmas (SQLiteDatabase.cpp:349-385):
    # temp_store=memory (the -sqltempstore default; matters for the CTE-heavy
    # GetScoresData) and a 512 MiB page cache (the -sqlcachesize=512 legs ran
    # with). Without these, python's 2 MiB default turns every page access
    # into a pread syscall and inflates the measurement - the first faithful
    # run measured 5.6 ms/height mean, above the entire recorded 2.96 ms
    # Checking rewards stage, which is impossible for the same query on the
    # node's warm 512 MiB cache.
    con.execute("PRAGMA temp_store = memory")
    con.execute("PRAGMA cache_size = -524288")
    max_h = con.execute("select max(Height) from Chain").fetchone()[0]
    reg = con.execute("select count(*) from Registry").fetchone()[0]
    print(f"db={db}")
    print(f"Chain max height={max_h:,}  Registry rows={reg:,}  depth={depth:,}s")
    if h_from is None:
        h_from = max(1, max_h - count)
    print(f"heights {h_from:,} .. {h_from+count-1:,}\n")

    rows_per_h, score_heights = [], 0
    warm_times = []
    for h in range(h_from, h_from + count):
        # Pass 1 warms the OS page cache (the node keeps main.sqlite3 hot
        # through continuous writes; a cold single-pass measurement conflates
        # disk IO with query cost - first run of this script measured a 475 ms
        # max that is pure IO, 5x the entire recorded Checking rewards stage).
        con.execute(sql_scores, [h, depth]).fetchall()
        t0 = time.perf_counter()
        rows = con.execute(sql_scores, [h, depth]).fetchall()
        dt = (time.perf_counter() - t0) * 1000.0
        warm_times.append(dt)
        rows_per_h.append(len(rows))
        if rows:
            score_heights += 1

    ts = sorted(warm_times)
    n = len(ts)
    print(f"GetScoresData over {n} heights (pass 2, OS-cache warm):")
    print(f"  mean={statistics.mean(warm_times):.3f} ms  median={ts[n//2]:.3f}  "
          f"p95={ts[int(n*0.95)]:.3f}  max={ts[-1]:.3f}  total={sum(warm_times)/1000:.2f} s")
    print(f"  heights with score rows: {score_heights}/{n} ({100*score_heights/n:.1f}%)  "
          f"rows/height mean={statistics.mean(rows_per_h):.2f}")
    if score_heights:
        st = sorted(t for t, r in zip(warm_times, rows_per_h) if r)
        print(f"  score-bearing subset: mean={statistics.mean(st):.3f} ms  "
              f"median={st[len(st)//2]:.3f}  p95={st[int(len(st)*0.95)] if len(st)>1 else st[-1]:.3f}")
    gate = 0.4
    mean = statistics.mean(warm_times)
    verdict = "PASS (>= 0.4 ms/blk)" if mean >= gate else \
              "BELOW GATE - inconclusive at this depth (lower bound only)"
    print(f"\n  gate (0.4 ms/blk mean): {verdict}")
    con.close()


if __name__ == "__main__":
    main()
