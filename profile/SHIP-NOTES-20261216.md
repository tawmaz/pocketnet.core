# Ship notes — 2026-12-16 session (`syncing_performance_optimization` @ `54633e21`)

Fast-forward merge of `db_optimization` (26 commits). Everything below is
proven, tested, and consensus-neutral by construction; the standing rules are
in `AGENTS.md` (no buffer-size tuning; no consensus changes without proof;
every change ships with tests).

## What shipped

### 1. Step 1a — duplicate `GetScoresData` elimination + E4 block/payload hand-off
`68d2abe0` (+ follow-ups). Two one-slot caches in `pocketdb/services/`:

- **`ScoresDataCache`**: `Lottery::Winners` ran `GetScoresData(H-1, depth)`
  during `ConnectBlock(H)`, milliseconds after `IndexRatings(H-1)` ran the
  identical query. The cache bridges the two calls (keyed
  `(height, blockHash, depth)`; consumer gets a copy — `Winners` uses
  `operator[]`; mutex — the wallet thread also reaches `Winners`; published
  only after `outer.Commit()`; cleared on `DisconnectTip`/`InvalidateBlock`/
  `Rollback`; every miss falls back to the DB query verbatim).
- **`BlockHandoffCache` (E4)**: `ProcessNewBlock` hands the checked `CBlock`
  (`fChecked=true`) + parsed `PocketBlockRef` to `ConnectTip`, so multi-block
  `ActivateBestChain` batches skip `ReadBlockFromDisk`, the SQLite payload
  reconstruction, and the duplicate `CheckBlock` (merkle + PoS ECDSA).
- **`GetAccountsData({})` fast path**: empty address list compiles to
  `in ()` — always-false in SQLite; returning the empty map directly is
  bit-identical and skips a prepare+execute per score-less height.

**Evidence** (`profile/4h-results.md`, plan §7 execution log):
- Attribution leg (37,169 blocks): `Checking rewards` 2.96 → **0.51 ms/blk
  (−83%)**, `Load block from disk` 0.62 → **0.13 (−79%)**; counters
  `scoresCache hits=34,998 / misses=1`, `E4 cache=33,109 / reread=6`.
- Same-night A/B (ctrl2 old / step1a2 / ctrl3 old, adjacent bands, same
  datadir): the two changed stages drop in every comparison (−72%/−86% pair,
  −55%/−78% in the slow state); `Accept SQLite` identical for both binaries
  on the same state (32.48 vs 32.49) → **insert path untouched**.
- 4 h mainnet run: 1,048,033 blocks, `died=0`, **944,998 cache hits / 0
  misses**, **84.3% hand-off rate with exactly 1 disk re-read**, 806 WAL
  checkpoints `busy=0`, RSS on par with baseline.
- Live reorg exercise (`invalidateblock`/`reconsiderblock`): clean disconnect
  + reconnect through the cache-clear/fallback paths, zero errors.
- Matched-height vs the Dec-14 `tip` baseline reads 1.295x but is
  **supply-confounded** (step1a faster in band 1; deficit tracks tip's
  evening supply peak; no mechanism). A sound rate number needs a
  same-evening back-to-back pair with the node's IBD paused.

### 2. Step 3 — web indexer multi-height commit batching
`57ecfc90`. `writeTx.Commit()` was **95.2%** of `ProcessNextHeight`
(webpviso, 130,417 heights: 2.14 ms floor, 3.73 ms median per commit).
Batches of B heights now share one write transaction: B=100 while catching
up, B=1 within a block of tip, B=1 forced during IBD;
`POCKETNET_WEBPP_BATCH` overrides. S6a preserved (no main snapshot pinned
across the write phase); reorg semantics unchanged in kind (batch tip hash
pinned once — cumulative hashes guard the whole batch; rollback re-runs).

**Evidence**: isolated A/B over the identical 20,000-height window
(`POCKETNET_WEBPP_LIMIT_HEIGHTS` knob so both runs end at the exact same
cursor): **web.\* dumps byte-identical** (33 MB, sha256 match; Content
21,513 rows, TagsMap 41,053, FTS internals equal) and **19x throughput**
(105.3 → 2,000.0 heights/s). Post-IBD reporting backlog: ~2.9 h → **~9 min**.

### 3. Step 2a — WAL cap TRUNCATE off the commit path, outside `cs_main`
`c238a334` (design: `profile/step2-intake-split-design.md`). Over-cap commits
set an atomic `m_checkpoint_due` flag (O(1), no blocking); `RunDueCheckpoint()`
consumes it at the block boundary after `ProcessNewBlock`'s `ActivateBestChain`
— outside `cs_main` — and from the web worker after its batch commit. The old
backoff / try-lock / busy-fallback machinery moved into the runner;
close-time checkpointing unchanged (durability at shutdown preserved).

**Evidence** (`profile/wal_checkpoint_probe.sh` + `probe_analysis.py`,
20-min RPC-probe legs, same datadir/supply regime):

| | baseline (inline) | Step 2a (boundary) |
|---|---|---|
| probe failures | 87 / 5,548 (1.59%) | 1 / 9,336 (**0.011%**) |
| probes inside checkpoint stall windows | 350 ok + **85 timed out** | 4,853 ok + **0 timed out** |
| in-window p50 / p95 | 19.8 ms / **1.32 s** | 4.0 ms / **8.9 ms** |
| overall p50 / p95 / p99 | 21.2 / 201.5 / 970.6 ms | **4.5 / 97.9 / 234.7 ms** |
| cap checkpoints in leg | 102 | 193 (fired 2x more, RPC never noticed) |
| sync rate | ~24 blk/s | 23.9 blk/s (unchanged, as designed) |

The connect thread still blocks during the TRUNCATE (that is phase 2b's
overlap problem); what 2a fixes is that `cs_main` is free while it runs.

## Tests

- Step 1a: 9 unit cases (`pocketnet_step1a_caches`) + transaction/busy/lock
  suites green.
- Step 3: isolated golden-dump equivalence (above) + limit-knob design.
- Step 2a: **all nine WAL suites green** — cap1 (incl. new
  `commits_defer_and_boundary_runs`), cap0, busy_reader (2 rewritten:
  boundary must not wait for a pinned reader; retry rate bounded by the
  backoff clock), attached (boundary-driven), flush coexist (3 rewritten for
  the deferral model), preflush, flusher_cache.

## Known caveats / open items

1. **Wall-clock rate for Step 1a is not established** — every comparable
   pair tonight was supply-confounded (daytime 24 vs evening 138 blk/s
   swings). Sound design: same-evening back-to-back pair from genesis with
   the node's IBD paused; tonight's supply was moderate (~38 blk/s) and the
   expected effect (~3 ms/blk of ~29 ms/blk stage work, i.e. up to ~+10%
   if work-bound) may be under-powered at that rate.
2. **`main.sqlite3` insert cost varies ~2.4x with datadir write-history**
   (13.66 → 19.86 → 32.48 ms/blk across tonight's legs, identically for both
   binaries) — recorded in the DB handoff addendum; future storage
   experiments must measure on a fixed, aged datadir and report its state.
3. **Step 2b (intake/connect split)** remains a design-pass deliverable:
   3–8% throughput ceiling, threading refactor requiring TSAN +
   reorg-under-load + equivalence suites (`step2-intake-split-design.md`
   §4-5). Phase 2c (pre-validation pool) deferred until 2b data says it is
   needed.
4. The Dec-14 `tip` baseline watcher log was overwritten by the
   scenario-named watcher; its heartbeat timeline is preserved as
   `4h/tip_baseline_runlog_dec14.txt`.

## Reproduction

```sh
# Step 1b sizing
python3 profile/size_checking_rewards.py --from 1068000 --count 1000
# Step 1a attribution / control legs
profile/attribution_leg.sh 25 <label> [daemon]
# Step 3 equivalence
profile/webpp_batch_equivalence.sh bin/pocketcoind-webb bin/pocketcoin-cli-tip 20000
# Step 2a liveness A/B
profile/wal_checkpoint_probe.sh 1200 <label>   # node must be running
python3 profile/probe_analysis.py <label_base> <label_2a>
# WAL test suites
cd src && ./test/test_pocketcoin -t pocketdb_wal_cap1_checkpoint   # etc.
```