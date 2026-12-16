# 4-hour baseline vs Phase 1 vs Phase 2 — controlled sync experiment

> **Standing directive (2026-12-16): no further buffer-size experiments.**
> `-sqlcachesize`, `-dbcache`, `-sqlwalcap`, `-sqlwalflush` and friends are
> closed. They measure one machine's RAM against another's I/O and do not
> generalise; the remaining wins are architectural — code off the critical
> path, and parallelism where a component is starved rather than busy. See
> `AGENTS.md` at the repository root.


**Date:** 2026-12-04/05 (UTC)
**Repo:** `/root/pocketnet.core` (PocketNet Core v0.22.21, mainnet)
**Script:** `profile/run-4h-test.sh` (same conditions for every scenario)
**Heights recorded:** `profile/4h/baseline.height`, `phase1.height`, `phase2.height`
**Daemon logs:** `profile/4h/<scenario>.stdout`, `profile/4h-main.log`

## Setup (identical conditions for all three scenarios)

| Parameter | Value |
|---|---|
| Test datadir | `/root/.pocketcoin-test` (fresh, cleared per scenario) |
| Local peer | `192.168.1.20:37070` (`-addnode`, alongside internet peers) |
| Internet peers | default outbound full-relay (auto) |
| Window | 4 h of **block syncing** (timer starts only after height > 0, so the window reflects PocketDb sync-path processing, not headers syncing) |
| Fresh datadir per scenario | yes |

**Scenario definitions**

| Scenario | Code | Runtime flags |
|---|---|---|
| Baseline | original (`278b2620`) | **defaults** (`-sqlsync=full`, ~100 MB cache) |
| Phase 1 | original (`278b2620`) | `-sqlsync=normal -sqlcachesize=512` |
| Phase 2 | modified (`8e7bf89e`: nested outer-transaction batching over IndexChain→Ratings→Moderation→Badges and WebPostProcessor pass) | `-sqlsync=normal -sqlcachesize=512` |

The local LAN peer is connected in every scenario. The peer is not ahead of the node, so the newest blocks still arrive from the internet peers; the LAN peer's fast path mainly lowers latency and keeps the sync fed.

## Results

| Scenario | Start height | Final height | Blocks | Window | Avg rate |
|---|---|---|---|---|---|
| **Baseline** | 258 | **271,499** | +271,241 | 04:17:52 → 08:18:03 (14,411 s ≈ 4.00 h) | **18.82 blk/s** |
| **Phase 1** | 192 | **279,233** | +279,041 | 08:19:16 → 12:19:40 (14,424 s ≈ 4.01 h) | **19.35 blk/s** |
| **Phase 2** | 48 | **466,986** | +466,938 | 03:40:36 → 07:40:46 (14,410 s ≈ 4.00 h) | **32.40 blk/s** |

**Relative to baseline:**
- Phase 1: **+2.9%** (19.35 vs 18.82 blk/s)
- Phase 2: **+72.1%** (32.40 vs 18.82 blk/s)
- Phase 2 vs Phase 1: **+67.3%**

No scenario recorded any errors, deaths, or startup failures (`died=0` on all three).

## Interpretation

1. **Phase 1 (runtime pragmas) alone gives a small win.** Bumping `synchronous` to `normal` (WAL checkpoint fsync instead of per-commit fsync) and enlarging the per-connection page cache is +2.9% here — much less than the warm-cache measurements suggested (~26 vs ~2.5 blk/s in the earlier gdb-frozen window). With the LAN peer feeding blocks at high speed, the sync is largely network-throughput-bound, so the write-side savings are largely hidden. Honest expectation: Phase 1 helps most in cold/slow-storage situations, and is nearly free to adopt.
2. **Phase 2 (nested outer-transaction batching) is the real win in this controlled setup.** It holds the PocketDb connection mutex for exactly one commit per block (and one commit per processed height) instead of 4–6 commits per block, and is **+72% over baseline** and **+67% over Phase 1**. This is the opposite of the earlier warm-cache gdb-era finding, which suggested Phase 2 regressed ~25% — that earlier measurement was confounded (a peer disconnect at the 01:42 mark, and a warm cache where the network is the bottleneck). In this fresh-datadir / local-peer / 4-hour-window setup, the write path is the bottleneck and batching helps dramatically.
3. **Cold-cache caveat:** all three scenarios start cold. Phase 1 and Phase 2 share the same 512 MB cache and warm up; the comparison is fair because the cache state is equivalent per scenario, but Phase 2's advantage should narrow once all caches are fully warm — the window is too short to measure steady state.

## Limitations

- **4 h windows on a fresh datadir** — no steady-state measurement; the comparison is for the fresh-sync experience, not for a long-running node.
- **Single run per scenario.** Noise in peer latency and block arrival means rates vary ±10–20% interval-to-interval; the overall averages are stable, but individual heartbeats fluctuate.
- **Local peer not ahead.** It keeps the sync fed but does not change the source of newest blocks (internet peers remain the authoritative source).
- **Phase 2 restart after mid-run power loss.** The first Phase 2 attempt was interrupted at ~15:30 UTC (height ~328K); it was re-run from scratch on this fresh datadir for a clean comparison. Baseline and Phase 1 are unaffected (completed before the power event).
- The 512 MB cache is a launch flag, not a committed default; the pragmas are deliberately not committed as defaults (the durability trade-off is accepted by the node operator).
- Phase 2 was not re-validated against a fully warm cache in this experiment.

## Recommendation

**Adopt both Phase 1 and Phase 2.**

- **Phase 1 is a safe, near-free adoption**: runtime flags, no code change, +2.9% in this test, and it is the right pragmas for the derived PocketDb index (WAL mode, checkpoint-time fsync).
- **Phase 2 is the substantial win**: +72% over baseline and +67% over Phase 1 in this controlled fresh-datadir experiment. Committed as `8e7bf89e`. It holds the connection mutex for exactly one commit per block instead of 4–6, which is the single biggest write-path reduction. The earlier warm-cache regression signal should be treated as a confounded measurement, not a reliable rejection.
- Keep `-sqlcachesize=512` alongside `-sqlsync=normal` at launch; for nodes that restart frequently, evaluate a smaller cache (the 512 MB cache is oversized until warm).
- The Phase 3 report in `profile/report.md` documents the older warm-cache comparison and still holds for that scenario.

### December update (December 14 re-run, `rev2`/`972b0098` build)

Headlines, with the confounds in the December section below read against them:

- **Mainnet cold sync, same protocol, 4 h from genesis: 32.40 blk/s (Dec-4
  `phase2`) → 76.37 blk/s** (raw, +135.7%). On matched height — time to reach
  `phase2`'s finishing 466,938 — it is **2.22x** (6,484 s vs 14,409 s).
- **That win is the write path, not the S1 web pause.** `tipweb` ran the same
  build with `-webpauseibd=0`, so the web indexer ground through every height
  inside the window: **71.95 blk/s (−5.8%, inside ±7%)** and **2.16x** matched
  height. Deferring `web.*` buys a few percent, not the 2.2x. What the inline
  worker does cost is WAL headroom: 42% of cap checkpoints degraded to
  `passive ret=0` because the webpp write transaction holds the database
  (`truncate ret=5, database is locked`), the WAL peaked at 553 MiB against a
  512 MB cap, and `busy=0` is unattainable with a second writer in the file.
- **The background WAL flusher is not a win at mainnet rates.** `tipflush`
  (flusher on) vs `tip` (off): 79.29 vs 76.37 blk/s, +3.8%, inside the ±7%
  noise band. The mechanism works (critical-path checkpoint time falls from
  36.6% to 26.5% of the window) and costs ~430 GB of extra background WAL
  copying per 4 h. `-sqlwalflush` stays default 0.
- **The measured cost centre is now the WAL cap checkpoint itself:** 936
  TRUNCATE checkpoints, 5,264.7 s, 36.6% of the `tip` window (26.5% with the
  flusher on). `busy` was 0 in both legs, so the checkpoint mutex is doing its
  job — the remaining cost is the checkpoint work, not contention. Next lever:
  `-sqlwalcap` sizing and moving the truncation off the commit path entirely,
  not more background preflushing.
- Phase 2's nested outer-transaction batching (`8e7bf89e`) is still in the tree
  and still in these rows (`OuterTransaction` in `BaseRepository.h`,
  `ChainPostProcessing.cpp`, `WebPostProcessing.cpp`); S6a (`2ce96890`) changed
  the *webpp* height shape from one outer transaction to a read phase + scoped
  write phase. The plan item about reconciling `8e7bf89e`'s sign with the older
  warm-cache regression report (`profile/report.md`) is **still open** — the
  December rows do not settle it.

---

# December 14 re-run — `rev2` build, same protocol

**Date:** 2026-12-14/15 (UTC). **Harness:** unchanged (`profile/run-4h-test.sh`,
4 h window that starts when height > 0, fresh datadir, LAN peer + internet
peers). **Purpose:** re-measure the cold mainnet sync with the December branch
work, and A/B the one new runtime option (`-sqlwalflush`) at mainnet rates.

**Build under test** (both December rows, frozen before launch so nothing later
compiled can be mistaken for what was measured):

| | |
|---|---|
| Binaries | `bin/pocketcoind-tip` sha1 `f86e0f00ca0c25a06fa4696eddb9a753ab932104`, `bin/pocketcoin-cli-tip` sha1 `1872c2d014b9df5f2e4aa47eebfeca20d06ed694` |
| Source | `4559b9cf` on `syncing_performance_optimization`, tag **`rev2`** |
| Contains | Phase 2 (`8e7bf89e`, an ancestor) **plus** S1 IBD web-indexer pause (`-webpauseibd`, default on), S2d WAL cap→TRUNCATE + checkpoint serialisation + bounded retry backoff (flusher default off), S3b prevblock cache, S6a web attach split. The "PREPOP" insert work is **test-only** (`POCKETDB_INSERT_PREPOP` in `src/test/pocketdb_insert_batch_tests.cpp`) — a benchmark knob for the insert path, not production code |
| Flags `tip` | `-static -rest -datadir=/root/.pocketcoin-test -addnode=192.168.1.20:37070 -sqlsync=normal -sqlcachesize=512` — deliberately identical to the Dec-4 `phase2` row |
| Flags `tipflush` | same + `-sqlwalflush=2 -sqlwalflushcap=16 -sqlflushcachesize=32` |
| Launched | `tip` 18:03:12Z (node pid 112992), `tipflush` immediately after it stops |
| Supply check | 10 outbound full-relay peers within 4 min, including the LAN peer `192.168.1.20:37070`; all at headers height 4,153,998 (verified 18:07Z and 18:13Z) |

## Results (December)

| Scenario | Start height | Final height | Blocks | Window | Avg rate |
|---|---|---|---|---|---|
| **tip** (December, flusher off) | 240 | **1,103,961** | +1,103,721 | 18:05:43 → 22:06:35 (14,452 s ≈ 4.01 h) | **76.37 blk/s** |
| **tipflush** (December, flusher on) | 2,612 | **1,145,001** | +1,142,389 | 22:07:56 → 02:08:03 (14,407 s ≈ 4.00 h) | **79.29 blk/s** |
| **tipweb** (December, web worker inline during IBD) | 1,940 | **1,039,645** | +1,037,705 | 02:53:02 → 06:53:24 (14,422 s ≈ 4.01 h) | **71.95 blk/s** |

`died=0` on both December rows; the harness stopped `tip` at the window end and
started `tipflush` on a freshly wiped datadir at 22:06:56, then stopped
`tipflush` at its own window end (02:08:03) and exited.

**Versus `phase2` (466,938 blocks / 32.40 blk/s):** **+135.7%** on the raw
4 h numbers (76.37 vs 32.40 blk/s), i.e. **2.36x** the blocks in the same
window. Against the decision rule in section 6 of
`profile/sync-bottleneck-20261214.md` (≥ ~500k win / ±7% neutral / < ~430k
investigate `-sqlwalcap=0`), 1,103,961 is **a clear win**.
(**Corrected Dec 15**: this originally concluded the "investigate
`-sqlwalcap=0`" branch was not needed. The cap checkpoint was later measured at
36.6% of this very window, so that comparison is back on the table — see the
`tipflush`/`tipweb` sections and section 6 of `profile/sync-bottleneck-20261214.md`.)

### Matched-height comparison (the honest one)

Raw blk/s is not a like-for-like comparison: `phase2`'s window ended at height
467k, while `tip` ran to 1.10 M, and mainnet blocks get larger and denser with
height — `tip` did strictly *more work per block* on average. Comparing the
time each run took to **reach the same heights** removes that:

| height reached | `tip` (Dec-14) | `phase2` (Dec-4) | speedup |
|---|---|---|---|
| 100,000 | 560 s | 1,383 s | 2.47x |
| 250,000 | 2,535 s | 5,394 s | 2.13x |
| **466,938** (`phase2`'s finish) | **6,484 s** | **14,409 s** | **2.22x** |

So the December build reaches `phase2`'s finishing line in **2.22x less time**
(+122%), and its 4 h window then keeps going to 1.10 M. Interpolated from the
watcher's 5-minute samples (`profile/4h/tip.watch.log`) and the Dec-4
heartbeats (`profile/4h-main.log`).

Rate by height band, both runs:

| height band | `tip` blk/s | `phase2` blk/s |
|---|---|---|
| 0 – 250k | 107.0 | 46.9 |
| 250k – 500k | 58.5 | 24.1 (250k – 467k) |
| 500k – 750k | 112.3 | — |
| 750k – 1.0 M | 122.6 | — |

Unexplained and worth a follow-up look: the December rate is **not** monotonic
in height — the 250k–500k band (58 blk/s) is half the 750k–1.0 M band
(123 blk/s) even though the later blocks are bigger. Mainnet has a known
activity dip in the mid range, so block *weight*, not block *count*, probably
explains it; the run has no `-debug=bench` data to prove that (see the note at
the end of section 6), and the peer mix also changes hour to hour.

### `tipflush` row, WAL and flusher evidence

Same binary, same flags, only the `-sqlwalflush=2 -sqlwalflushcap=16
-sqlflushcachesize=32` triple
added, same 4 h window, fresh datadir. This pair isolates the flusher and
nothing else. Numbers from `profile/4h/tipflush.stdout` (the harness's tee'd
log, which carries the whole run's checkpoint lines plus the close-time
counters) and `profile/4h/tipflush.debug.log.gz` (the run's `debug.log`, copied
out at 02:20Z before the next leg wipes the datadir; `tip`'s own `debug.log` was
lost to the 22:06:56 wipe, but `tip.stdout` survived, which is what makes this
table possible at all).

| | `tip` (flusher off) | `tipflush` (flusher on) |
|---|---|---|
| blocks / rate | +1,103,721, 76.37 blk/s | +1,142,389, 79.29 blk/s (**+3.8%**, inside the ±7% band) |
| close-time `WAL checkpoint stats` — Chain write handle | cap attempts=936, busy=0, skipped=0, preflush 0 | cap attempts=976, busy=0, **skipped=388**, preflush 0 |
| close-time `WAL checkpoint stats` — flusher connection | none (no flusher) | cap attempts=0, preflush cycles=4492, **copied=105,014,528 frames** |
| commit-path cap checkpoints, measured duration | **936 checkpoints, 5,264.7 s = 36.6% of the window**, mean 5.62 s, max 37.3 s | **976 checkpoints, 3,819.1 s = 26.5% of the window**, mean 3.91 s, max 44.0 s |
| background flush work (off the critical path) | 0 | 3,765 flushes, 2,362.5 s total, mean 0.63 s; ~430 GB of WAL frame copies |
| WAL high-water (watcher, all `*-wal` files) | 496 MiB | 1,007 MiB |
| RSS peak | 3,546 MB | 3,415 MB |
| pocketdb footprint at stop | not captured (datadir wiped) | 5.4 GB: `main.sqlite3` 5.79 GB (apparent), `web.sqlite3` 114 KB, no `-wal` left (clean shutdown truncated them) |
| `database is locked` / `payload reconstruct FAILED` / `BLOCK_INCOMPLETE` in the run log | 0 / 0 / 0 | 0 / 0 / 0 |
| connections | 8–11 all window, LAN peer present | 11 at stop, LAN peer present |

Reading: the flusher does what it was built to do — it moves ~1,446 s
(10 percentage points) of checkpoint work off the block-accept path (mean cap
checkpoint 5.62 s → 3.91 s) and keeps `busy` at 0 while doing it. It does **not**
raise throughput by more than the noise: +3.8% on blk/s, which the ±7% rule
calls flat. So the WAL cap checkpoint, though expensive (over a quarter of the
wall clock in *both* legs), is not the binding constraint at 76–79 blk/s —
something else is, and neither leg ran with `-debug=bench`, so there is no
mainnet accept-path split to say what (see "Not measured in the December run"
below).

**Decision: `-sqlwalflush` stays default 0.** The mechanism works, but paying
~430 GB of extra background WAL copying per 4 h for a statistically flat blk/s
gain is not worth the disk wear and I/O headroom. The follow-up lever this run
*does* justify is the cap itself: 976 TRUNCATE checkpoints still cost 26.5% of
the window with the flusher on, so `-sqlwalcap` sizing (RAM) and/or letting the
flusher own the truncation so the commit path never calls it are the next
experiments — not the flusher's current background-preflush form.

### `tip` row, resource and WAL evidence

From `profile/4h/tip.watch.log` (47 samples, every 300 s) and
`profile/4h/tip.peers.txt`:

| | |
|---|---|
| RSS peak | 3,546 MB (plateau from ~h=1.05 M upward; 1.7 GB at h=42k) |
| WAL peak | 519,985,232 B = 496 MiB — **inside the 512 MB `-sqlwalcap`**, and the WAL returned to a few hundred bytes after each truncation |
| pocketdb size | 57 MB at h=42k; not captured at the stop — the 5.34 GB figure first written in this row was taken at 01:10Z, by which time the `tip` datadir had already been wiped and `tipflush` was running, so it belongs to `tipflush` mid-run, not to this row |
| cap checkpoints observed | 918 by the last watcher sample (22:00), **`cap_busy=0` in every sample**; the authoritative close-time line is below |
| connections | 8–11 the whole window, never 0; 11 at the end; LAN peer `192.168.1.20:37070` present in `getpeerinfo` |
| close-time `WAL checkpoint stats` line | recovered from `profile/4h/tip.stdout` (the harness's tee'd stdout survived the datadir wipe; only `debug.log` did not): `cap attempts=936 busy=0 skipped=0, preflush cycles=0 copied=0 frames` |
| per-checkpoint cap cost, summed from `tip.stdout` | 936 checkpoints, **5,264.7 s = 36.6% of the window**, mean 5.62 s, max 37.32 s — the single largest measured cost in the run |

The `tipflush` row is read against this `tip` row with the same ±7% rule; that
pair isolates exactly the `-sqlwalflush` triple, nothing else.


## What changed between the Dec-4 `phase2` row and these rows (confounds)

These rows are not a single-variable comparison even though the flag line is
identical. Known differences, all part of "the December work" but worth naming
because they move the same levers:

| change | Dec-4 `phase2` (`8e7bf89e`) | December `tip` |
|---|---|---|
| WAL checkpoint regime | SQLite default: auto-checkpoint around every 4 MB of WAL, no explicit cap option | `-sqlwalcap=512` (MB) with a TRUNCATE checkpoint on the commit path, serialised by a process-wide checkpoint mutex |
| `-sqlsync` default | `full` unless passed | `normal` by default (the row passes it explicitly, so no difference here) |
| S1 web throttle during IBD (`-webpauseibd`, default on) | absent — `phase2` built the reporting-only `web.*` tables inline for every block in its window | **active for the whole window**, verified in the run log: `18:03:15Z WebPostProcessor: pausing web indexing during initial block download`. Measured afterwards by the `tipweb` row: with the worker inline instead, the rate is 71.95 blk/s vs 76.37 — **a few percent**, so this is a footnote to the win, not its cause. It is not free, though: it changes the WAL cap behaviour (see the `tipweb` section). |
| S3b prevblock cache | absent | present |
| S6a web attach split | absent | present |
| background WAL flusher | absent | present in the binary, **off** in `tip`, **on** in `tipflush` |
| machine/network | same host, same LAN peer | same host; peer set differs run to run (10 peers here) |

## Notes captured during the December run

- Watcher `profile/watch-4h.sh` samples every 300 s into
  `profile/4h/<tag>.watch.log` (height, blk/min, RSS, WAL bytes, pocketdb size,
  connections, cap-checkpoint tallies) and dumps raw `getpeerinfo`/`getnettotals`
  into `profile/4h/<tag>.peers.txt` when its window ends.
- Its `cap_frames` column reads 0 on this build by design: SQLite reports no
  frame counters for a TRUNCATE checkpoint, so the WAL byte columns plus the
  close-time `PocketDb: WAL checkpoint stats (…)` line carry that evidence.
- First sample (18:09Z, h=42,024): RSS 1.7 GB, WAL 5 MB, 8 connections,
  16 cap checkpoints, **0 busy**. Early-mainnet blocks are near-empty, so the
  first hour's blk/min is not representative of the 4 h average — the Dec-4 rows
  show the same shape.
- **Mining these logs, mind the file names**: this build has exactly two
  PocketDb files, `pocketdb/main.sqlite3` and `pocketdb/web.sqlite3`
  (`grep -oE "[a-z_]+\.(db|sqlite3)" profile/4h/tipflush.debug.log.gz` returns
  only those two). There is no `chain.db` / `tx.db` in this tree, so any
  per-file WAL table naming those files is wrong — the watcher's `walmax` column
  is a `du` over all `*-wal` files in the datadir and is a *sum*, not a per-file
  figure. Two write handles can each sit near the 512 MB cap at once, which is
  why `tipflush` peaks at 1,007 MiB while `tip` peaks at 496 MiB.
- The close-time `PocketDb: WAL checkpoint stats (<folder>)` line prints the
  **folder**, not the file, and two handles print it (the flusher's own
  connection and the Chain write handle). They are distinguishable only by
  their counters: the flusher's line has the `preflush cycles=` numbers, the
  Chain line has the `cap attempts=`/`skipped=` numbers. A cheap follow-up is to
  add `m_file_path` to that line so it stops needing inference.

## `tipweb` row — the S1 attribution, complete 06:53:33Z

Started 2026-12-15 02:52:11Z, window **02:53:02Z → 06:53:24Z** (14,422 s),
height **1,940** at window start, `died=0`. Frozen `bin/pocketcoind-tip` (sha1
`f86e0f00`), `extra_args=-sqlsync=normal -sqlcachesize=512 -webpauseibd=0` per
the run log, fresh datadir, same LAN peer. The worker was verifiably inline for
the whole window: zero `pausing web indexing` lines in `debug.log`
(`WebPostProcessor: starting thread worker` at 02:52:14, exit at 06:53:25),
`web.sqlite3` growing from 192 KB to **61.5 MB** where in `tip`/`tipflush` it
never moved off 114 KB. Evidence: `profile/4h/tipweb.{stdout,watch.log,peers.txt}`
and `profile/4h/tipweb.debug.log.gz` (copied out at 15:40Z, before any further
leg could wipe the datadir).

### The answer to "how much of the 2.22x was just deferring web indexing?"

| | `tip` (web paused) | `tipweb` (web inline) | `phase2` (Dec-4, web inline, old code) |
|---|---|---|---|
| 4 h rate | 76.37 blk/s | **71.95 blk/s (−5.8%)** | 32.40 blk/s |
| time to reach 466,938 | ~6,491 s | **~6,657 s** | 14,410 s |
| matched-height speedup vs `phase2` | 2.22x | **2.16x** | 1.00x |
| commit-path cap checkpoints | 936, 5,264.7 s (36.6%) | 775 completed, 2,232.4 s (15.5%) | n/a |
| cap `busy` | 0 | **568 of 1,343 attempts (42%)** | n/a |
| WAL peak | 496 MiB | **553 MiB — over the 512 MB cap** | n/a |
| RSS peak | 3,546 MB | 2,668 MB | n/a |
| `web.sqlite3` at stop | 114 KB | 61.5 MB | n/a |

**Verdict: S1 is not where the win comes from.** The pre-registered rule said
≥ ~71 blk/s means "the web worker costs almost nothing at mainnet rates and S1
is not a material contributor"; the leg landed at 71.95, i.e. −5.8%, inside the
±7% neutral band. Even with the web worker grinding through every height inside
the window — two `cs_main` acquisitions and one WAL commit per height — the
December build still reaches `phase2`'s finishing height **2.16x** faster than
`phase2` itself. The 2.2x is the write path, not deferral.

The part that *is* not neutral is WAL accounting, and it is worth a line in the
bottleneck doc: with the web writer live, **42% of cap checkpoints degraded** —
`truncate ret=5 (database is locked), passive ret=0 (not an error), copied
130321 of 130321 frames, wal 536922552 -> 536922552 bytes`. The TRUNCATE hits
SQLITE_LOCKED because the webpp write transaction holds the database, so the
commit path falls back to a passive checkpoint that copies frames but does not
truncate. Consequences: the WAL cap stops being enforced (peak 553 MiB against
`-sqlwalcap=512`, and the WAL parked around 537 MB), the measured cap cost drops
to 15.5% of the window only because fewer truncates completed, and `busy=0` —
which the other two legs reported — is not achievable while a second writer is
in the file. This is the S6a/S2 contention story reappearing at a different
layer, and it is the reason not to read "−5.8% = free" too generously.

**Not measured here**: the webpp worker's lag. There is no RPC for its cursor and
the worker logs nothing while running (exactly two `WebPostProcessor` lines in
the whole 4 h), so "the worker kept up" is inferred from `web_db_bytes` growing
steadily (6 → 59 B/height as blocks got denser) with no plateau, not from a
counter. A cheap diagnostic — log cursor-vs-tip every N heights, or expose it in
`getrpcinfo`-style output — would turn that inference into a measurement, and
would be needed to say whether `-webpauseibd` protects against unbounded lag at
higher block rates or only moves the cost around.

## `tipcap0`: what `-sqlwalcap=0` costs (Dec 15 21:24Z → Dec 16 01:24Z)

The cap checkpoint measured 36.6% of the `tip` window, so the obvious question
was whether our explicit regime beats SQLite's built-in checkpointing at all.
`-sqlwalcap=0` makes `maybeCheckpoint()` return immediately (`SQLiteDatabase.cpp:963`)
and hands checkpointing back to SQLite's auto-checkpoint. Same frozen binary,
fresh datadir, same 4 h window.

| | `tipcap0` (cap off) | `tip` (512 MB cap) |
|---|---|---|
| blocks / window | 820,222 / 14,407 s | 1,103,721 / 14,452 s |
| rate | **56.93 blk/s** | 76.37 blk/s (**−25.5%**) |
| **matched height 820,308** | 14,407 s | ~9,526 s → **`tip` 1.51x faster** |
| WAL high-water | **4.2–17.3 MiB** | 496 MiB |
| our cap checkpoints | 0 | 936 |
| RSS peak | 3,309 MB | 3,546 MB |
| pocketdb at stop | 2.77 GiB at h=820,308 | — |
| errors | 0 locked / 0 incomplete / 0 payload failures | 0 |

**Answer: the 512 MB cap regime is worth about 1.5x.** With the cap off, SQLite
checkpoints whenever the WAL passes ~1,000 pages, so the file never leaves the
4–17 MiB range and the checkpoint work happens in small frequent PASSIVE passes
on whichever thread committed. That is *more* total work than our 936 large
TRUNCATEs, not less.

This corrects a mid-run reading from the same night: at +5,400 s the two looked
within ~5% in the then-current height band, which would have made the result
neutral. `tipcap0` ran at a steady 57–61 blk/s throughout while `tip` varied
58–122 and averaged 76 — the gap only shows up over the full window. **Partial
windows are not usable for this comparison**; `tip`'s rate curve is
non-monotonic and band-to-band matching across runs is unreliable.

What it means for the plan: the 36.6% is not waste. You cannot remove the
checkpoint work, only reshape it — and the reshape SQLite offers is 25% worse.
So "move the truncation off the commit path" still has a ceiling worth chasing,
but the prize is bounded by how much of that 36.6% can be moved rather than
eliminated.

Evidence gap worth noting: `tipcap0`'s `debug.log` was deleted when the next
scenario wiped the datadir, so its per-checkpoint timings did not survive (the
harness has no archive step). Its `stdout` and the watcher samples did. Fix
queued for the harness between runs, not during one.

## `tipbench` / `tipnobench`: the mainnet accept-path split (Dec 15, 15:55–16:24Z)

Every mainnet row so far ran without `-debug=bench`, so the accept path had only
ever been split on testnet. Two short legs closed that gap: `tipbench` (1,200 s,
resumed the `tipweb` datadir at h=1,039,645, `-sqlsync=normal -sqlcachesize=512
-debug=bench`) and `tipnobench` (425 s control, same datadir, same flags, no
bench). Both `died=0`. Mined with `profile/leg_stages.py` and
`profile/leg_acceptfit.py`; log archived at `profile/4h/tipbench.debug.log.gz`
(5.4 MB gz, 65 MB raw, 35,084 `ProcessBlock` samples).

### Per-stage cost, ms per block (35,084 blocks)

| stage | ms/blk | share of `Connect block` |
|---|---|---|
| **`Connect block` (total)** | **18.47** | 100% |
| `-- Accept SQLite` (`TransRepoInst.InsertTransactions`) | **13.66** | 74% |
| `SQLite indexing` (`ChainPostProcessing::Index`) | 10.82 | 59% |
| `-- IndexRatings` | 3.35 | |
| `-- IndexChain` | 1.43 | |
| `-- IndexBlock` | 1.42 | |
| `-- IndexModeration` + `IndexBadges` | 0.03 | |
| `Checking rewards` (PoS coinage) | 2.96 | 16% |
| `Sanity checks` | 2.14 | 12% |
| `Consensus validation` (`SocialConsensusHelper::Validate`) | 1.60 | 9% |
| `Load block from disk` | 0.62 | 3% |
| `Accept LeveDb`, `Flush`, `Writing chainstate`, everything else | ≤ 0.06 each | < 1% |

The stages do not sum to the parent (they nest and overlap), but the ranking is
unambiguous: **the payload insert is three quarters of connect**, and the second
biggest item is the ratings index.

### The per-transaction fit, mainnet vs testnet

`leg_acceptfit.py` splits `Accept SQLite` into a fixed and a per-transaction part
using the bench line's own `ms/txin` denominator (which is really payload tx
count — `validation.cpp:4617`):

| | intercept (fixed per block) | slope (per payload tx) | mean tx/blk | per-tx share of the insert |
|---|---|---|---|---|
| **mainnet (this leg)** | **2.42 ms** | **1.093 ms** | 10.3 (median 6, max 255) | 82.3% (394.2 s of 479.1 s) |
| testnet (s2dv2 leg) | 24.6 ms | 2.764 ms | ~46 | 84% |

Same shape, very different magnitude: mainnet's per-tx cost is **2.5x cheaper**
and its fixed part **10x cheaper**. So the testnet fit does not transfer — the
plan's `2.764 ms/tx` would have predicted 28 ms/blk here against 13.66 measured.
Why testnet is dearer per transaction is **not established**; candidates are
block composition at 1.75 M, the restored archive's page/freelist layout, and
cache warmth at the time of that leg. Treat the testnet numbers as a shape
model, not a magnitude model.

What this means for the remaining levers: on mainnet the addressable slice for
PREPOP/RowidWriter is the per-tx term, 1.093 ms × 10.3 tx ≈ **11.3 ms/blk of the
18.5 ms/blk connect path** (61%), i.e. up to ~40% of the wall clock at this
leg's 28.5 blk/s and ~15% at the 4 h rows' 76 blk/s. The fixed per-block part is
only 2.42 ms, so checkpoint/commit-shaped work is *not* where the insert cost
sits on mainnet.

### Control: what bench logging costs, and why these legs are slow

| | `tipbench` (bench on) | `tipnobench` (control) |
|---|---|---|
| window | 15:55:06 → 16:15:19 (1,200 s) | 16:16:56 → 16:24:01 (425 s) |
| heights | 1,039,645 → 1,073,852 (+34,207) | 1,074,047 → 1,087,343 (+13,296) |
| rate | 28.51 blk/s | **31.28 blk/s** |

**Bench logging costs ~8.9%** — real, but an order of magnitude short of
explaining the gap to the 4 h rows (76–122 blk/s in nearby height ranges). Both
legs ran at ~28–31 blk/s in the same afternoon while the 4 h rows ran at 76+ at
18:00–22:00Z and 02:00–06:00Z, with the same 11 peers and the LAN peer up in
both. Cumulative `getnettotals` says the node was fed at 0.2 MiB/s here against
0.3–0.4 MiB/s in the 4 h rows, and these blocks are ~9.2 KiB each against the
4 h run's ~4.8 KiB average. So in the afternoon the node was **supply-bound, not
write-bound** — which is fine for this experiment (per-block stage costs do not
depend on how fast blocks arrive) but means these two legs must never be quoted
as throughput results.

## `step1a 4h`: the Step 1a regression + matched-height run (Dec 16, 11:02–15:03Z)

Fresh datadir (harness-wiped), `bin/pocketcoind-step1a` (Step 1a: one-slot
`scoresData` cache + E4 block/payload hand-off + empty-`GetAccountsData`
fast path; `68d2abe0`), `tip` scenario flags (`-sqlsync=normal
-sqlcachesize=512`), DURATION=14400. Same binary family and flags as the
Dec-14 `tip` baseline row.

| | `step1a 4h` | `tip` (Dec 14 baseline) |
|---|---|---|
| window | 11:02:29 → 15:02:59 (14,430 s) | 18:05:43 → 22:06Z (14,452 s) |
| height | 1,408 → **1,048,033** (died=0) | 240 → 1,103,961 |
| window rate | **72.53 blk/s** | 76.37 blk/s |
| matched height 1,048,033 | 14,430 s | ~11,146 s → **1.295x** |
| cap checkpoints | **806, busy=0, skipped=0** | 936, busy=0 |
| RSS peak | 3,562 MB | 3,546 MB |
| WAL | ≤ cap throughout | peaked 496 MB |
| errors | 3 benign startup missing-file lines | — |

### The Step 1a machinery, measured over 1.05 M blocks

From the run's own (unconditional) diagnostics:

- **`scoresCache: hits=944,998 misses=0`** — the one-slot cache served every
  single `Winners` query after the first block. Zero misses across the run.
- **`E4 hand-off: cache=881,230 direct=163,769 reread=1`** — 84.3% of
  connects were served the checked block + payload from the intake hand-off
  cache, 15.7% forwarded directly by `ActivateBestChain`, and exactly **one**
  block in 1.05 M fell back to `ReadBlockFromDisk`/`Accessor::GetBlock`.
  `handoffSize` stayed at 7–28 entries (memory bounded as designed).

### The matched-height number is supply-confounded — do not quote it as a regression

The 1.295x matched-height deficit against the Dec-14 evening baseline cannot
be attributed to the code:

| height band | `tip` blk/s | `step1a` blk/s |
|---|---:|---:|
| 1k–250k | 106.2 | **133.0** |
| 250k–500k | 63.6 | 50.1 |
| 500k–750k | **138.1** | 99.2 |
| 750k–1000k | **138.0** | 83.2 |
| 1000k–1048k | 40.3 | 24.2 |

- **step1a was FASTER in the first band** (133.0 vs 106.2) — the bands where
  the per-block savings (−2.45 ms `Checking rewards`, −0.49 ms `Load block
  from disk`, plus the E4 skips) are the largest fraction of cheap early
  blocks.
- The deficit opens exactly where the **evening supply peaked** (tip's
  138 blk/s bands vs today's 83–99). tip's own curve swung 3.4x within its
  run (63.6 → 138 → 40.3): supply dominated both runs, and the two runs drew
  different supply regimes (evening vs midday, different days, different peer
  availability). AGENTS.md already warns afternoon/evening rates are not
  comparable across runs.
- The per-block evidence is unambiguous and same-night: the attribution leg
  (37,169 blocks) showed `Checking rewards` 2.96 → 0.51 ms/blk (−83%) and
  `Load block from disk` 0.62 → 0.13 (−79%) with 100% cache hit rate, and the
  old-binary control on the same datadir was **slower on every stage**
  (Accept SQLite 20.27 vs 17.76, Connect 26.29 vs 21.80) — the residual
  stage inflation is the resumed-datadir state, not the change.
- No mechanism exists for a 23% slowdown: Step 1a adds no work to any write
  path; its only changes are a cache read, a hand-off map lookup, and a
  skipped duplicate query.

**Verdict: regression check CLEAN (1,048,033 blocks, died=0, busy=0, one
disk re-read, zero misses, bounded memory). Rate question deferred to the
same-night A/B pair (ctrl2 vs step1a2, bench on, adjacent bands) whose
results follow in the execution log.**

### File-hygiene note

The watcher names its log by scenario, so this run **overwrote
`4h/tip.watch.log`** (the Dec-14 baseline's watcher samples are gone as a
file; its heartbeat timeline survives as `4h/tip_baseline_runlog_dec14.txt`,
copied out of `/root` before it could be lost). This run's samples are in
`4h/step1a_4h.watch.log`; the bench-off debug.log is
`4h/step1a_4h.debug.log.gz`.

## Same-night A/B pair: Step 1a under identical conditions (Dec 16, 15:05–16:06Z)

Three bench-on legs on the post-4h datadir, back-to-back, adjacent height
bands — the cleanest same-night comparison available:

| leg | binary | heights | rate | Checking rewards | Load from disk | Accept SQLite | Connect block |
|---|---|---|---:|---:|---:|---:|---:|
| ctrl2 | old (`tip`) | 1,048,039→1,076,059 | 23.4 blk/s | 3.62 | 0.76 | 19.86 | 21.91 |
| step1a2 | **step1a** | 1,076,086→1,097,487 | 17.8 blk/s | **1.00** | **0.11** | 32.49 | 22.59 |
| ctrl3 | old (`tip`) | 1,097,545→1,111,068 | 15.0 blk/s | 2.23 | 0.51 | **32.48** | 26.59 |

**The two stages Step 1a changes drop in every comparison** — same-night
pair: Checking rewards −72%, Load −78%; in the slow datadir state (ctrl3 vs
step1a2): −55% and −78%. Mechanism counters on step1a2: scoresCache
19,998 hits / 1 miss; E4 cache=19,123 / reread=3; zero errors.

**The Accept SQLite jump between ctrl2 and step1a2 (19.86 → 32.49) is
datadir state, not code — proven three ways:**

1. **ctrl3 (old binary, same state) = 32.48 ≈ step1a2's 32.49.** The slow
   insert cost is identical for both binaries.
2. **Same-binary cross-datadir:** the attribution leg (step1a binary,
   resumed datadir) measured 17.76 on heights 1,071,653–1,108,789 —
   overlapping step1a2's range — 83% cheaper purely by datadir lineage.
3. **Internally inconsistent as a code effect:** the delta is uniform
   across every 5-min window of the leg (27–39 ms, no checkpoint stalls)
   and Step 1a adds no work to any write path (a cache read, a map lookup,
   a skipped duplicate query).

**New observation for the DB-optimization handoff:** `main.sqlite3` insert
cost varies **~2.4x with datadir write-history alone** — 13.66 ms/blk on
the fresh Dec-15 datadir, 19.86 after the 4 h run, 32.48 after ~50k more
blocks — identically for both binaries. Whatever the mechanism (file
fragmentation / B-tree page scatter growing with write history on this
RAID-Z volume), absolute insert cost is a property of the file's age, not
just the schema. Any future index-write-amplification work should measure
on a fixed, aged datadir and report its state, or numbers will not be
comparable across nights.

**Rate:** the three legs decline monotonically (23.4 → 17.8 → 15.0 blk/s)
regardless of binary — afternoon supply decay. Combined with the 4 h run's
supply-confounded matched-height deficit, the honest statement is: **Step
1a reduces per-block work measurably (−1.2 to −2.6 ms/blk on Checking
rewards, −0.4 to −0.65 on Load), leaves the insert path untouched, and its
wall-clock effect on IBD rate could not be established tonight because
supply varied more than the effect across every comparable pair of runs.**

## Not measured in the December run (next session's starting list)

- `tip-defaults` (no `-sqlsync`/`-sqlcachesize` overrides) — still just planned
  in `profile/run-4h-test.sh`; it would separate the pragma win from the code
  win at mainnet rates.
- The webpp worker's **lag**: no RPC exposes its cursor and it logs nothing while
  running, so "it kept up" is inferred from `web_db_bytes`, not measured. Needs
  a counter (log cursor-vs-tip, or surface it in RPC) before anyone builds a
  catch-up story on top of it.
- A `-debug=bench` split **under supply conditions like the 4 h rows**: the
  split above was taken at 28–31 blk/s (afternoon, supply-bound), so its
  per-stage ranking is sound but its absolute ms/blk were measured with the
  write path idle-ish. Re-running it inside a 4 h row would put those numbers on
  the same footing as the 76 blk/s regime. The testnet-only fit
  (`profile/leg_stages.py`, `profile/leg_acceptfit.py`:
  `ms/blk = 24.6 + 2.764 × payload_tx`) is the best available shape model and
  has not been checked against mainnet block mix.
- PREPOP (`POCKETDB_INSERT_PREPOP`) / rowid-writer bench: never run. This was the
  plan's top lever (per-tx insert cost 2.76 ms × 1.67 M tx ≈ 77 min of a
  115-min testnet window) and it is still unquantified.
- E4 step 0 counters (`payload_reconstruct_attempted/_ok/_cached`,
  `payload_rowids_injected`) — the spec is written, not implemented.
- S6b (the second half of the webpp split).
- Steady state / warm cache: both legs are cold-start 4 h windows from genesis,
  as in December. No restart-after-sync measurement.

