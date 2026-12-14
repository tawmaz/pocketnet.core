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
| **tipflush** (December, flusher on) | 2,611 | *TBD* | *TBD* | 22:07:56 → ~02:08Z | *TBD blk/s* |

`died=0` on the `tip` row; the harness stopped it at the window end and started
`tipflush` on a freshly wiped datadir at 22:06:56.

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

### `tip` row, resource and WAL evidence

From `profile/4h/tip.watch.log` (47 samples, every 300 s) and
`profile/4h/tip.peers.txt`:

| | |
|---|---|
| RSS peak | 3,546 MB (plateau from ~h=1.05 M upward; 1.7 GB at h=42k) |
| WAL peak | 519,985,232 B = 496 MiB — **inside the 512 MB `-sqlwalcap`**, and the WAL returned to a few hundred bytes after each truncation |
| pocketdb size | 5.34 GB at h=1,095,976 (vs 57 MB at h=42k) |
| cap checkpoints observed | 918 by the last sample (22:00), **`cap_busy=0` in every sample** |
| connections | 8–11 the whole window, never 0; 11 at the end; LAN peer `192.168.1.20:37070` present in `getpeerinfo` |
| close-time `WAL checkpoint stats` lines | **not available**: the harness wipes the datadir for the next scenario (`rm -rf /root/.pocketcoin-test` at 22:06:56), which deletes the run's `debug.log`. The watcher's running tallies above are what survived. (`tipflush`'s debug log *will* survive, because it is the last scenario - copy it out before anything else touches it.) |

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
