# 4-hour baseline vs Phase 1 vs Phase 2 — controlled sync experiment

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

`died=0` on both December rows; the harness stopped `tip` at the window end and
started `tipflush` on a freshly wiped datadir at 22:06:56, then stopped
`tipflush` at its own window end (02:08:03) and exited.

**Versus `phase2` (466,938 blocks / 32.40 blk/s):** **+135.7%** on the raw
4 h numbers (76.37 vs 32.40 blk/s), i.e. **2.36x** the blocks in the same
window. Against the decision rule in section 6 of
`profile/sync-bottleneck-20261214.md` (≥ ~500k win / ±7% neutral / < ~430k
investigate `-sqlwalcap=0`), 1,103,961 is **a clear win** — the "investigate"
branch is not needed.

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
| S1 web throttle during IBD (`-webpauseibd`, default on) | absent — `phase2` built the reporting-only `web.*` tables inline for every block in its window | **active for the whole window**, verified in the run log: `18:03:15Z WebPostProcessor: pausing web indexing during initial block download`. So the December rows defer the web backlog until IBD ends and do strictly less work per block; a December win is partly "web indexing moved out of the measured window" rather than a like-for-like write-path speedup |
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

## Running now: `tipweb` (web worker enabled during IBD)

Started 2026-12-15 02:52:11Z, window **02:53:02 → ~06:53:02Z** (14,400 s),
height **1,940** at window start. Frozen `bin/pocketcoind-tip` (sha1
`f86e0f00`), `extra_args=-sqlsync=normal -sqlcachesize=512 -webpauseibd=0` per
the run log, fresh datadir, same LAN peer. Verified active at 02:55Z: zero
`pausing web indexing` lines in `debug.log`, and `web.sqlite3` is growing
(192 KB, WAL 4.1 MB) where in `tip`/`tipflush` it stayed at 114 KB all window.
Scenario row in `profile/run-4h-test.sh` (`tipweb`), watcher writes
`profile/4h/tipweb.watch.log` with the new per-file columns
(`wal_all_bytes`, `web_wal_bytes`, `web_db_bytes`, `main_db_bytes`).

This is the leg that prices S1, and the two comparisons it makes:

| comparison | what it isolates |
|---|---|
| `tip` (76.37 blk/s) − `tipweb` | S1's IBD web-pause: the share of the December win that is "web indexing moved out of the window" |
| `tipweb` vs Dec-4 `phase2` (32.40 blk/s) | the December code work (S2 WAL regime, S3b cache, S6a attach split) with the web worker back inside the window, i.e. closest to a like-for-like re-measurement of the `phase2` row |

Pre-registered read (±7% band as everywhere else):

- `tipweb` ≥ ~71 blk/s → the web worker costs almost nothing at mainnet rates
  and **S1 is not a material contributor** to the 2.22x; the win is the write
  path, and `-webpauseibd` stays a courtesy rather than a perf feature.
- `tipweb` ~45–60 blk/s → S1 is worth roughly a third of the December gain, and
  the honest headline becomes "2.2x total, of which ~1.4x code, ~1.5x deferral".
- `tipweb` ~32–40 blk/s → S1 **is** the win; the remaining December work is
  nearly invisible at mainnet rates.

Secondary evidence to mine, regardless of which branch fires:

- `web_db_bytes` growth: the size of the reporting backlog that `tip` deferred.
  In `tip`/`tipflush` `web.sqlite3` ended at 114 KB. For scale only (different
  height range, older build): the preserved `/root/.pocketcoin-test.saved-20261213`
  datadir carries a 193 MB `web.sqlite3`. The like-for-like number is `tipweb`'s
  own final `web_db_bytes`.
- `cap_ckpt` / `cap_busy` and the close-time `WAL checkpoint stats` lines: with
  the worker live, a second writer is in the WAL accounting again, so this is
  the leg where checkpoint `busy` could come back.
- Whether the worker can keep up at all: at 70 blk/s the chain produces a height
  every 14 ms, so any per-height web cost above that makes its lag grow without
  bound during IBD. If `web_db_bytes` plateaus or the web WAL pins at the cap,
  that is the finding — and it argues the pause is a *correctness of resource
  use* choice for IBD, with catch-up-after-sync as its own problem to solve.

## Not measured in the December run (next session's starting list)

- `tip-defaults` (no `-sqlsync`/`-sqlcachesize` overrides) — still just planned
  in `profile/run-4h-test.sh`; it would separate the pragma win from the code
  win at mainnet rates.
- The `-webpauseibd=0` A/B on mainnet, which is the only way to price S1's
  web-pause contribution to the 2.22x.
- Any `-debug=bench` split on mainnet: both legs ran **without** it, so there is
  no mainnet accept-path breakdown. The testnet-only split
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

