# Sync bottleneck after the storage migration — 2026-12-14

> **Standing directive (2026-12-16): no further buffer-size experiments.**
> `-sqlcachesize`, `-dbcache`, `-sqlwalcap`, `-sqlwalflush` and friends are
> closed. They measure one machine's RAM against another's I/O and do not
> generalise; the remaining wins are architectural — code off the critical
> path, and parallelism where a component is starved rather than busy. See
> `AGENTS.md` at the repository root.


Branch: `syncing_performance_optimization` @ `445f7f2a` (testnet node, iSCSI storage)
Measurements below were taken live at heights ~1.71–1.73 M with `-debug=bench` enabled
at runtime via RPC (`logging ["+bench"]`) — no restart was needed.

For the full consensus-critical path this pipeline runs through, see
[`doc/consensus.md`](../doc/consensus.md) — what must run for a block to be
accepted, which pocketdb tables are consensus state vs. reporting-only, and the
duplicated-work inventory that the experiments below target.

## 1. What we measured

The NFS-era stall (msghand blocked in page writeback) is gone. After the iSCSI move,
random 4 KB reads measure 115 µs / 8,600 IOPS (~50× better) and the disk is mostly idle
(~10–17 MB/s). Sync now runs 400–700 blk/min (bursts to ~1,600) and is limited by
**our own code on the block pipeline, serialized under `cs_main`.**

### Pipeline shape (code map)

- `b-msghand`: receives a block → `ChainstateManager::ProcessNewBlock`
  (validation.cpp:4475) which, **while holding `cs_main`**, does:
  `CheckBlock` → `SocialConsensusHelper::Check` (payload completeness) →
  `AcceptBlock` (store + leveldb) → `PocketDb::TransRepoInst.InsertTransactions`
  (pocketdb payload insert, bench tag `-- Accept SQLite`) → then
  `ActivateBestChain(pblock, pocketBlock)` (connect).
- `b-loadblk` (LWP 6356): `ThreadImport`'s loop — gdb sampling (E1, 2026-12-14)
  shows it **asleep** in `CThreadInterrupt::sleep_for` during network-driven IBD.
  Blocks are received *and connected* by msghand (`--- ProcessBlock` + `Connect
  block` bench lines interleave in one stack). The persistent-ABC-ping-pong theory
  is dead (see E5).
- **The hot thread (72–91% CPU) is the WebPostProcessor worker** — its LWP 6357
  shows up under the inherited thread name "b-loadblk" (two tasks carry it).
  Samples: `ProcessNextHeight` waiting on `cs_main` (via `ChainActive()` —
  validation.cpp:131), `UpsertContentTags` stepping SQLite, and
  `sqlite3WalFrames → fdatasync` on commit. At sample time it was ~350k heights
  behind the chain tip, and its loop (WebPostProcessing.cpp:63-68) **never sleeps
  when there is work** — pure catch-up grind, writing to the same main.sqlite3
  WAL it shares (attached `web` schema) with the consensus path.
- Script-check threads: ~9% CPU. UTXO apply (`Connect N transactions`) ≈ 1 ms/blk.
  Flush/chainstate writes ≈ 0.2 ms/blk. None of these matter.

### Per-block cost at ~1.72 M (467-block bench sample, 00:50–00:55Z)

| Phase | median | p90 | max | notes |
|---|---|---|---|---|
| `-- Accept SQLite` (intake `InsertTransactions`) | 49 ms | 151 ms | **6,170 ms** | mean 94 ms |
| `- Connect block` (total connect) | 50 ms | 135 ms | **5,461 ms** | mean 84 ms; cum 65.6 ms/blk since restart |
| `Consensus validation` (`SocialConsensusHelper::Validate`) | ~24 ms | | | pocketdb reads |
| `SQLite indexing` (`ChainPostProcessing::Index`) | ~22 ms | | | IndexChain ~8 + IndexRatings ~6–9 + IndexBlock ~8 ms |
| `Checking rewards` (PoS coinage) | ~6–13 ms | | | |
| sanity checks / tx connect / leveldb / disk | 1–2 ms each | | | negligible |

Cumulative connect since restart: 909 s over ~13.9k blocks = **65.6 ms/blk**, of which
the pocketdb-dependent trio (rewards + Validate + Index) is the bulk. Note the bench
accumulator quirk: `nTimeVerify` is shared between `ProcessNewBlock` and ConnectBlock's
three phases, so the `[x s (y ms/blk)]` running totals on those lines are mixed-path —
trust the per-call first column. (Worth a small cleanup patch later.)

### WAL checkpoint churn on the critical path

`PocketDb: WAL checkpoint (cap)` fires every ~20–35 s (512 MB cap). In the 5-min sample:
17 checkpoint events, several of them `busy - truncate ret=5 (database is locked)`, and
the 3.5–6.2 s outliers in both SQLite-accept and connect lines line up with checkpoint
events. The forced truncate runs on whichever thread hits the cap — i.e., on `cs_main`'s
critical path.

### Bandwidth vs. processing

- One peer, tip 5,518,133; `inflight` = 15 = `MAX_BLOCKS_IN_TRANSIT_PER_PEER` (16) —
  the per-peer window is *saturated*, but that window is tiny: total RX is only
  **3.5 Mbit/s**. The peer could feed an order of magnitude more; we never ask.
- Request window advances with *downloads*, so receive and connect overlap; throughput
  = min(receive, connect). Everything measured says the critical path is
  msghand's serialized pocketdb work (~150 ms median per block ⇒ ~400 blk/min,
  matching observations, with checkpoint spikes eating more).

**Answer to "are we receiving as fast as the peer can send?" — No, and it doesn't
matter: we are processing-limited. ~3.8 M blocks to go ≈ 5+ days at 500 blk/min.**

## 2. Why more threads won't help

`cs_main` serializes the whole pipeline (intake checks, leveldb, pocketdb insert, and
connect all run under it, in both callers). Script verification — the one genuinely
parallel stage — is already ~free. Adding threads adds `cs_main` contention only.
The levers are **less work per block** and **moving non-consensus work out of the
lock**, not more parallel workers.

## 3. Experiments, in execution order

*(Revised 2026-12-14 twice: after E1's results, then per the 2026-12-14
decision to **freeze all cache/buffer sizing** — `dbcache`, `sqlcachesize`,
`-sqlwalcap` stay identical on every leg. No memory/WAL-size tuning legs; the
only variables are code changes that remove work from, or move work off, the
`cs_main`-serialized path. Original E-IDs kept as tags so `doc/consensus.md`
and earlier notes still resolve. E1 is DONE, E5 CLOSED — see "Completed /
closed" at the end of this section.)*

**Frozen baseline for every leg:** restore from
`/root/archives/testnet3_h1750549_20261214T0213Z.tar.gz` (start height
1,750,549, see `ARCHIVE_MANIFEST.md`) with the **same conf used in previous
runs** — no `dbcache`/`sqlcachesize` overrides (the 8 GB-target values were
commented back out on 2026-12-14 so legs stay comparable with all prior testnet
measurements), `sqlwalcap=512`. One code variable per leg.

### S1 — Throttle the web indexer during IBD (code; formerly S1b/E7)

- The reporting-only web indexer is the hottest thread (72–91% CPU): 350k-heights
  backlog grind, one SQLite commit (WAL `fdatasync`) per height, one `cs_main`
  acquisition per height via `ChainActive()`, and WAL volume feeding the forced
  checkpoint churn that stalls the consensus threads. Consensus-safe by
  construction (`web.*` is never consensus-read, never rolled back, failures
  swallowed — `doc/consensus.md` §3/§7).
- Changes (implemented, branch `syncing_performance_optimization`):
  (a) worker pauses while `ChainstateActive().IsInitialBlockDownload()` is
  true — `-webpauseibd=0` restores the legacy always-indexing loop; the full
  backlog is indexed after sync; (b) the thread renames itself `webpp`
  (`util::ThreadRename`) so profiling can't misattribute it as "b-loadblk";
  (c) batching N heights per `SqlTransaction` deferred — one variable per leg.
- Tests: new suite `pocketnet_web_throttle_tests` (pause-decision truth table,
  default-on); leg protocol re-checks web tables complete after IBD ends and
  the chain is bit-identical (`verifychain` clean).

### S2 — Move WAL checkpoint execution off the consensus threads (code only)

- **Implemented `e36f966b`; leg pair run 2026-12-14. Verdict: mechanism works,
  implementation has a defect → see S2d before shipping.**
  Conf for the leg: `sqlwalflush=30`, `sqlwalflushcap=512` (`-sqlwalcap` stays
  512 — only the actor moves).

- Not a size experiment: `-sqlwalcap` stays 512 on every leg. The issue is
  *who pays*: the truncate-cap checkpoint currently runs inline on whichever
  thread hit the cap — a msghand/consensus thread — which is why the multi-second
  spikes and RPC freezes align with forced WAL truncates.
- Change: the existing `WalController` flush thread performs cap-triggered
  checkpoints as sole actor (2026-12-12 revert lesson in `pocketcoin.conf`:
  the flusher must be the only actor). Prove it never blocks readers
  (busy-retry already logged).
- Metrics: p99 per-call `Accept SQLite` / `Connect block`,
  `busy - truncate ret=5` rate, RPC-freeze count — same archive, same cap.
- **Measured (S2c leg 11:59→12:59Z, full write-up `profile/s2c_leg_20261214.md`;
  leg only usable to 12:34:30Z — see §0 there for the `BLOCK_INCOMPLETE` stall
  that froze the tip for the last 25 min):** goal met on its own terms — **0** cap
  checkpoints, checkpoint-attributed stall **7.6%** of the usable window vs 35–43%
  in the flusher-off controls, only 3% of stalls contain a checkpoint completion,
  RPC unanswered 6/34 vs ~25%, RSS down to 3.34 GB. But TRUNCATE loses to the
  writer during continuous IBD (**24 busy / 9 completed** in the usable window,
  44/16 whole leg), the PASSIVE fallback cannot reset the WAL write offset, so the
  WAL *file* grew to **3.92 GB** clean / **7.95 GB** whole leg, and msghand CPU rose
  to **113.6 ms/blk** vs 71.6–85.7 in controls (same start height, so directly
  comparable). **Verdict: do not ship `e36f966b` as-is; `sqlwalflush` stays off in
  every leg until S2d lands.**

### S2d — flusher as PASSIVE pre-copier, commit path stays the only TRUNCATE actor (code, tests first; NEW 12:30Z, redesigned 14:10Z from the S2c leg)

Root cause: `WalController::Worker` (`pocketdb/services/WalController.cpp:85-95`)
tries at most one `runCheckpoint("bg")` per 30 s cycle, and `runCheckpoint`
(`pocketdb/SQLiteDatabase.cpp:702-756`) does TRUNCATE → on BUSY one PASSIVE, then
gives up for the cycle. Measured in the S2c leg: **9 completed / 24 busy** in the
usable window (16/44 whole leg), i.e. TRUNCATE loses the race ~73% of the time.
Correction to the earlier model: a PASSIVE checkpoint *does* copy the frames into
the DB (`passive ret=0`, `wal 7,504,637,712 -> 7,538,166`) — what it cannot do is
reset the WAL **write offset**, which only TRUNCATE/RESTART does. So the WAL *file*
high-water grows to everything written since the last successful TRUNCATE: S2c
reached **3.92 GB** in the clean window / **7.95 GB** whole leg, against ~520 MB in
the capped controls. The commit path is suppressed by
`SetBackgroundCheckpointOwner(true)`, so nothing bounds it.

**Redesign (what the S2c numbers actually imply).** The controls' commit-path cap
checkpoint is a *great* actor: it runs on the writing connection right after its own
commit, so it wins 97/97, 80/80, 83/83 with **zero** BUSY and it resets the file. Its
only problem is *how much* it copies: the whole 512 MB, ~18 s inline. A foreign
connection can never get a TRUNCATE window during continuous IBD (73% BUSY). So:

* **the flusher stops truncating** and only does PASSIVE pre-flushes, frequently
  (default `-sqlwalflush=2`, trigger `-sqlwalflushcap=16` MB in the leg conf):
  PASSIVE never blocks a reader or a writer, and it copies the frames that are
  already committed — the bulk of the copy work, off the consensus path;
* **the commit path keeps its `-sqlwalcap` TRUNCATE** (cap stays 512 MB, frozen):
  it now finds most frames already checkpointed, so it copies only what the flusher
  lagged behind (~2 s × ~10 MB/s ≈ 20 MB → sub-second instead of ~18 s) and resets
  the file. That is the whole point: *same total copy work, paid on a background
  thread; the inline part becomes proportional to the flusher's lag*;
* **no backstop needed**: if the flusher dies, hangs, or is not running, the commit
  path behaves exactly like today's controls — degradation is the status quo, not a
  multi-GB WAL. (This also removes the `SetBackgroundCheckpointOwner` early-return
  that suppressed the commit path — the flag becomes
  `SetBackgroundFlusherActive/IsBackgroundFlusherActive`, meaning only "a PASSIVE
  pre-flusher is alive".)
* **the flusher connection gets a real page cache**: `WalController.cpp:18` hard-codes
  `PRAGMA cache_size = -8192` (8 MB) while every other connection gets
  `-sqlcachesize` (default 100 MB). New `-sqlflushcachesize` MB, default 32.

Only one actor ever TRUNCATEs (the commit path) — the 2026-12-12 revert was about
*two* actors racing to truncate, so this keeps that invariant.

Tests first, in `src/test/pocketdb_wal_checkpoint_tests.cpp`, with a new public
`SQLiteDatabase::WalCheckpointInfo` (`result`, `n_log`, `n_ckpt` from
`sqlite3_wal_checkpoint_v2`, `wal_before/after`, `seconds`) returned by
`runCheckpoint(reason)` (TRUNCATE) and the new `preFlushWal(reason)` (PASSIVE), so
"the pre-flush already copied the frames" is directly observable instead of
inferred from file sizes:
(a) `pocketdb_wal_preflush` / `passive_preflush_copies_every_frame_but_keeps_the_file`
    — PASSIVE from a second connection copies *all* committed frames
    (`n_ckpt == n_log > 0`) and leaves the file; `truncate_reports_its_own_counters`
    then takes it to 0 on the write connection with every row intact (data safety
    under a foreign pre-flush — the S2c payload-loss lead);
(b) `pocketdb_wal_flush_background` — with the real `WalController` thread running,
    it pre-copies but never takes the file to 0;
(c) `pocketdb_wal_commit_path_with_flusher` /
    `commit_path_still_checkpoints_while_the_flusher_is_active` — with the flusher
    alive (trigger set unreachable on purpose) the commit-path cap checkpoint keeps
    truncating, and still does after the flusher's connection is dropped
    (replaces `pocketdb_wal_sole_source`, deleted: the sole-source ownership it
    pinned is exactly what S2d removes);
(d) `pocketdb_wal_flusher_cache` / `cache_pragma_follows_sqlflushcachesize` —
    `PocketServices::FlushCachePragma` honours `-sqlflushcachesize` (default 32,
    clamped) and is emitted for both `main` and the attached `web` schema, because
    `cache_size` is per-database and a `zDb == NULL` checkpoint copies both files.
Leg: S2d binary + `/root/legs/conf_s2d_flush.conf` (`sqlwalflush=2`,
`sqlwalflushcap=16`, `sqlflushcachesize=32`; base conf keeps `sqlwalcap=512`), judged on WAL peak (must stay
near the 512 MB cap), cap-checkpoint busy count (must stay ~0), cap-checkpoint
duration (stall time attributed to checkpoints must fall far below the controls'
35–43%), and msghand ms/blk (must return to ~71–86).

**Extra pass criterion, baselined 15:58Z from the archived leg logs.** Lock
contention introduced by a second writer is directly observable, and the flusher-OFF
series is a hard zero:

| leg (archive) | `Indexing block … database locked` | `database is locked` msgs | `WAL checkpoint (cap) busy` | payload FAILED |
|---|---|---|---|---|
| s1c / s2b / s3b / s6a / s3b-prewin | 0 | 0 | 0 | 0 |
| **s2c (flusher ON, foreign TRUNCATE)** | **8** | **52** | 0 | 1 |

So S2d must also show **0 lock retries and 0 `database is locked` messages** —
a PASSIVE checkpoint takes the WAL read lock and copies frames, it never asks for
the write lock, so any contention here is the flusher's doing and would be a
regression S2d is specifically meant to avoid. Tally with:

```
zcat /root/logs/debug_leg_*_s2d.log.gz | awk '
  /Indexing block .* database locked/ {l++} /database is locked/ {d++}
  /WAL checkpoint \((cap|close)\) busy/ {b++} /payload reconstruct FAILED/ {p++}
  END {printf "lock_retries=%d db_locked=%d ckpt_busy=%d payload_failed=%d\n", l, d, b, p}'
```

**Status 15:45Z — implemented, tested, pushed; leg scheduled 16:15Z.**
Commits `1ab43d15` (S2d proper) + `512f6c9b` (follow-up), branch tip `512f6c9b`,
binary `/root/bins/pocketcoind_s2d`. All six WAL suites green
(`pocketdb_wal_{cap1_checkpoint,cap0_disabled,cap1_busy_reader,cap1_attached,flush_background,commit_path_with_flusher,preflush,flusher_cache}`),
plus the 19-suite regression filter and the consensus set
(`pocketnet_block/social, blockchain, txindex, txvalidation*, validation_block/chainstate`) —
`/root/s2d_consensus_tests.log`, `/root/s2d_regression2.log` both `EXIT=0`.

The follow-up was found by a regtest smoke run, not by a unit test: `nCkpt` from
`sqlite3_wal_checkpoint_v2` is the checkpoint **position** (mxFrame), not a
per-call frame count, so an idle WAL re-reported the same position and the flusher
logged "copied 247 of 247 frames" **once per second** (699 identical lines in 100 s).
`WalCheckpointInfo::frames_moved` now takes the delta against a per-connection
`m_ckpt_position`, reset by an empty WAL, by a WAL whose position went backwards
(a fully checkpointed WAL restarts its cycle on the next write transaction without
touching the file size), and by a successful TRUNCATE. The pre-flush line is gated
on `frames_moved > 0` (idle regtest: 1 line, not 699), and the cap-checkpoint lines
report it too — so "how much the pre-flush took off the commit path" is readable
straight from `debug.log` per leg: compare `copied N of M frames` on the
`(cap)` lines against the controls' ≈M≈512 MB.

Deferred polish (post-leg, needs a rebuild): `FlushCachePragma` clamps non-positive
values but not absurd ones - `-sqlflushcachesize=2097152` (2 TB in KiB) overflows
the `cacheMb * 1024` int. An upper clamp (say 4096 MB) plus a case in
`pocketdb_wal_flusher_cache` covers it; deliberately left out of the leg binary so
the tree stays exactly what is being measured.

**Early evidence from the s2d leg (first sample, 16:22:24Z, node up 16:21:46Z).**
`WalController: starting worker (every 2 s, pre-flush at 16777216 bytes, cache
PRAGMA cache_size = -32768;)` confirms the S2d defaults reached the worker
(`-sqlflushcachesize` 32 MB → 32768 KiB), and 62 s of syncing already shows
`preflush (bg) ok: copied N of M frames` doing real work (11,807 frames ≈ 46 MB
cumulative, WAL 32.8 MB, `cap_busy=0`). The partial ratios (`copied 2827 of 16085
frames`) are expected: with a continuous writer, frames keep landing while PASSIVE
copies, so a cycle copies what was there when it started. The one
`WAL checkpoint (…)` line at that point is the startup `(close)` on the init handle
(0 frames) — `leg_watch.sh`'s `cap_ckpt` counter matches `(cap|close)`, so subtract
1-2 close lines when reading it (the real cap checkpoints are separated by
`leg_stalls.py`).

**Tagging rule for `rev2`.** Tag the branch *tip when the verdict is written*
(through `b37e56dd`), not the later commits: the measured binary is
`/root/bins/pocketcoind_s2d`, sha1 `2d169a7474493f5ade9a68c1903f21462124168e`,
built from `5a6dd230`; `786f6a9f` (CI only) and `b37e56dd` (.gitignore) change no
source file, so `rev2` and the measured tree are the same program. Anything that
needs a rebuild after that (the clamp polish, E4 counters, S4) is outside `rev2`,
and the 4 h mainnet re-run (§6) deliberately uses the frozen sha regardless of
where the branch has moved.


### S3 — E2: InsertTransactions statement-shape work (offline first)

- Replay captured `PocketBlock` payloads (~1.71–1.73 M) into temp SQLite via
  pocketdb test fixtures. Premise corrected: it already commits once per
  block (`SqlTransaction`, TransactionRepository.cpp:295) — levers are:
  (a) `InsertRegistry` loop → prepared multi-row `VALUES`; (b) per-tx
  statement count (model/inputs/outputs/payload). Journal/sync settings are
  **out of scope** (frozen-baseline decision).
- Ship as new suite `pocketdb_insert_batch_tests` + measurement.
- S3b quick win bundled here: `GetRatingRewards` re-reads the previous block
  from disk every block (`pos.cpp:625`) that `ConnectTip` just read — cache
  the last-connected `CBlock` keyed by `pindex` (6–13 ms/blk band).

#### S3 measurement (2026-12-14, offline bench) — statement shape is **not** the lever

Harness: `src/test/pocketdb_insert_batch_tests.cpp`. 224 real testnet blocks
(heights 1,740,000–1,750,500, stride 47, captured read-only over RPC) replayed
into scratch databases built from the production migrations. Two writers, same
rows: production `InsertTransactions` (reference) vs. a candidate that collapses
the Registry interning to one `json_each` run per block and inputs/outputs to one
run per transaction. Correctness first: `pocketdb_insert_shape_equiv` compares
full rowid-inclusive dumps of Registry/Transactions/TxInputs/TxOutputs/Payload/
Lists between the two writers, and replays every block twice to prove the
anti-joins swallow it (guards require non-empty tables, so it cannot pass
vacuously).

Sample inventory (224 blocks): 43.8 tx, 47.7 inputs, 163.2 outputs per block;
**`Payload` and `Lists` rows are zero at these heights** — the payload/list
statements do not fire in this range at all (payload rows are written by
`ChainPostProcessing::Index`, not by intake). Statement runs: production 466/blk,
batched candidate 132/blk (3.5x fewer).

Timing (2 rounds = 448 block-inserts, fresh DB per round):

| writer | runs/blk | total | median/blk | p95 |
|---|---|---|---|---|
| production | 466 | 1704 ms | 3.34 ms | 9.70 ms |
| `json_each` batched | 132 | 2012 ms | 3.94 ms | 12.17 ms |

Verdict: **3.5x fewer statement runs is 18% slower.** Run count is not the cost
driver — the per-row `json_extract` + correlated `Registry` subselect costs more
than a bound-parameter prepared statement. Also instructive: these inserts cost
3.3 ms/blk against a fresh database, versus the 49 ms/blk median `Accept SQLite`
measured on the live 23 GB node — so the live cost is index-probe depth and page
faults in a huge `Registry` index, not statement plumbing. Candidate stays in the
test as a pinned reference; **not promoted**. Remaining S3 idea (unmeasured):
resolve each distinct Registry string once per block and bind numeric RowIds into
the per-row statements — that cuts *index probes* (≈588 descents/blk today: 160
distinct strings, ~428 repeat lookups across model/inputs/outputs) rather than
runs, and has to be measured against a database large enough for the difference
to show.

Implemented as `RowidWriter` in the same harness (`cd2bc57c`): one Registry
resolution SELECT per block (samples average ~420 distinct strings/block), then
the model/input/output statements bind integers — no `String = ?` descents, and
the per-output `vTx`-by-hash resolution (Registry descent + Transactions PK,
one per *output*) collapses to the rowid the model step already knew. Runs as
third bench variant; equivalence (`rowid_writer_matches_production`, two full
passes so the second pass exercises the map path) is green on the committed
samples, dumps identical including rowids. First timing (10-block sample,
fresh DB): rowid ≈ prod (median 1.90 vs 1.86 ms/blk) — on a small cached
B-tree there is nothing to save, so the promotion decision waits on a
big-index measurement (synthetic pre-populated Registry offline, or the leg).

- S3b implemented instead (test-first, see `pocketnet_prevblock_cache_tests`,
  commit `ae642633`):
  `LastConnectedBlockCache` in `validation.{h,cpp}` keyed (CBlockIndex*, expected
  hash), handed to `CheckBlockRatingRewards` → `GetRatingRewards` as
  `blockPrevHint`, cleared on `DisconnectTip`/`InvalidateBlock`. Hit rate logged
  every 20k blocks (`PrevBlock cache at height …`).

### S4 — E4/E4b + models hand-off: payload hand-off + shared read context (code, tests first)

- E4: connect re-fetches from SQLite (`Accessor::GetBlock`) the payload intake
  just inserted. Scoped hand-off cache keyed (hash, height), strict reorg
  invalidation, fall back to reconstruction on miss — removes one full
  pocketdb round-trip per block from the `cs_main` path.
- E4b: share the per-tx consensus read context between intake `Check` and
  connect `Validate` (~24 ms/blk) within one block-height scope.
- **S4-core (audit 2026-12-14, 06:40Z):** `ChainPostProcessing::Index` runs
  *inside* ConnectTip (validation.cpp:2547), on msghand/cs_main, and
  `IndexRatings` re-SELECTs the scores the same block just wrote
  (`GetScoresData(height)` + `GetAccountsData`). Hand the parsed tx models
  built for `InsertTransactions` straight to CPP::Index (same thread — this
  is a function argument, not a queue); keep genuinely non-local lookups
  (content author RowId, content creation time). Equivalence: maindb dumps
  incl. rowids via the S3 harness pattern; fall back to the SELECT path on
  any gap.
- Both re-check, never skip: consensus outcome bit-identical. Tests: hit,
  miss, reorg/disconnect invalidation, negative results not cached, cache
  never consulted at a different height.
- **S4 recon (07:30Z, tip tree):** the two re-reads are one query each:
  `ConsensusRepository::GetScoresData(height, depth)`
  (ConsensusRepository.cpp:1550) is one row per score of the block wrapped in
  6 correlated scalar subqueries (4 Registry-string lookups + 2 time-window
  `count()` scans over `Transactions_Type_RegId1_Int1_Time`), and
  `GetAccountsData` (:1461) is a 10-way join per distinct account. The
  hand-off can eliminate the score *row* re-read (fields are in the parsed
  models; RowIds were just interned by IndexChain in the same outer txn) and
  fold the per-score correlated subqueries into one batched aggregate — but
  balances/reputation/likers in `GetAccountsData` are DB state and stay.
  Priority note (corrected 09:2xZ): the earlier "~10.8 ms/blk" for the S2
  leg was a unit bug — the sampler `ms=` field is already ms (ticks ×
  1000/HZ); the write-up divided raw ticks by blocks. Recomputed: **114.1
  ms/blk (S2 leg, starved)** and **71.5 ms/blk (S1c re-run)** — ~half the
  150–240 ms accept wall is real msghand CPU, so S4 has a ~70 ms/blk
  target, not ~11 ms; the wait-side levers (S5/S6) address the other half.
- **S4 pre-read 15:50Z - the missing measurement first.** `ChainPostProcessing::Index`
  (`pocketdb/services/ChainPostProcessing.cpp:17-93`) already logs a per-sub-index
  split behind `BCLog::BENCH`: `- IndexChain:`, `- IndexRatings:`,
  `- IndexModeration:`, `- IndexBadges:` (plus `- Consensus validation:` and
  `- SQLite indexing:` in `validation.cpp:2531/2566`). None of it is visible with
  the legs' `-debug=consensus`. Before writing any S4 code, spend one **short
  diagnostic leg** (900 s, same archived baseline + same conf, only
  `-debug=consensus,bench` added, so *not* comparable on blk/min or CPU - it is a
  breakdown measurement, run outside the frozen series) to get the real share of
  the 71-86 ms/blk that is `IndexRatings` (S4's target) versus `IndexChain`
  (S3's dead end) versus consensus validation (E4/E4b). Cheap, and it decides how
  much of S4 to build. The tooling for that leg is ready: `/root/legs/conf_bench_diag.conf`
  (`debug=bench`; `-debug` accumulates on top of run_leg.sh's `-debug=consensus`)
  and `/root/leg_bench.py <debug.log.gz> [t0 t1]`, which prints per-stage totals
  plus p50/p95/max for the four `Index*` stages over blocks that have the full
  set. Its fixture/regression input is `/root/leg_bench_selftest.log`.
  Reading the rule for that leg (16:30Z, verified against the code): `- SQLite
  indexing:` brackets the whole `ChainPostProcessing::Index` call
  (`validation.cpp:2551-2561`), while `nTime1` is taken **after**
  `PrepareTransactions` (`ChainPostProcessing.cpp:19-22`), so
  `SQLite indexing − (IndexChain+IndexRatings+IndexModeration+IndexBadges)` is
  `PrepareTransactions` + the outer `Commit()` + any retry backoff - a large
  residual means the shape/commit cost, not the sub-index SQL, is the target.
  `- Consensus validation:` (`:2531`) is the pre-indexing consensus work that E4
  attacks, and ProcessNewBlock's own `- Lock cs_main:` / `-- Accept SQLite:`
  lines quantify the intake side.
- Also confirmed by reading the code: `Index` wraps all four sub-indexes in one
  `OuterTransaction` and retries the *whole* block up to 8 times with a 500 ms
  backoff on lock contention (`IsLockContentionError`), so writer contention shows
  up as an inline 0.5-4 s stall on the accept path rather than an error. Worth
  counting `Indexing block ... database locked` lines in the next legs.
- **E4 recon 15:55Z (branch `786f6a9f`) - the hand-off already exists, for one
  block at a time.** `ProcessNewBlock` passes the parsed payload to
  `ActivateBestChain` (`validation.cpp:4645`) and `ConnectTip` uses it only when
  `pindexConnect == pindexMostWork` (`:3254-3257`). Every *other* block of a
  multi-block connect falls into `if (!pocketBlockPart)` (`:3027`) and re-reads the
  social payload from pocketdb (`Accessor::GetBlock` -> `TransactionRepository::List`)
  *inside* `cs_main` - that is the round-trip E4 removes, and it is also the exact
  origin of the S2c `payload reconstruct FAILED` -> `BLOCK_INCOMPLETE` re-request
  stalls (a throw in that re-read marks a perfectly good block incomplete and sends
  it back to the single live peer). With one peer feeding ~170 blk/min into a 16-slot
  window, gaps make multi-block connects routine, so **the share of blocks taking the
  db path is the number that sizes E4** - measure it, don't guess it.
- Where the cache goes: intake already keeps a scoped `hash -> height` map,
  `pocketProcessed` (`:4601`, pruned below `ChainActive().Height() - 100` at
  `:4631-4639`), to avoid double-inserting a payload. E4's `hash -> PocketBlockRef`
  belongs beside it with the same pruning, plus: consume-on-connect, drop on
  disconnect/`InvalidateBlock`, never serve unless the cached height equals
  `pindexNew->nHeight` (the S6a-style reorg guard), and always fall back to
  `Accessor::GetBlock` on a miss - so the consensus outcome is unchanged by
  construction. Open detail to verify before coding: the exact lock context of the
  intake `InsertTransactions` call (if it runs outside `cs_main`, the cache needs its
  own small mutex, like the prevblock cache) — **resolved 16:18Z**: there is no
  such context. `ChainstateManager::ProcessNewBlock` takes `LOCK(cs_main)` at
  `:4538` and the intake `InsertTransactions` (`:4601-4607`) runs inside that
  scope, so a payload cache next to `pocketProcessed` is already serialised by
  `cs_main` and needs no extra lock. (`pocketProcessed` itself is a file-scope
  global in `validation.cpp:68`, declared `extern` in `validation.h:47` - a
  single-chain assumption, so the cache inherits it and must be cleared by height,
  never left to grow.)
- **E4 step 0 (cheap, diagnostics-only, bit-identical)** — spec ready to
  implement (not implemented; the 2026-12-14 budget went to the mainnet pair):
  in `ConnectTip` the two branches at `validation.cpp:3026-3046` are exactly the
  two sources, so count them there:
  `hand-off` when `pocketBlockPart` is non-null, `db re-read` when
  `Accessor::GetBlock` is called, plus the microseconds spent inside that call
  (`GetTimeMicros()` before/after, cost ~0) and a `failed` count for the
  existing `payload reconstruct FAILED` exit. Emit one line every 5,000 connects
  (and it is automatically re-printed at the next milestone after a reorg):
  `PocketDb: payload source stats: hand-off=N db re-read=M (T s) failed=F`.
  **Put the counters in a new small header** (e.g. `src/pocketdb/payload_source_stats.h`,
  defined in a matching .cpp) rather than in `validation.h`: `validation.h` is
  included by most of `libbitcoin_node`, so a counter there costs a full rebuild
  (~30 min at -j5) instead of two files. Tests: in a `TestingSetup` fixture,
  `ProcessNewBlock` of a valid block must increment `hand-off` (the
  `pindexConnect == pindexMostWork` case), and an `InvalidateBlock` +
  `ActivateBestChain(state, params)` with no payload argument must increment
  `db re-read`; read the counters as a delta, not absolute, because the counters
  are process-wide across fixtures.
  Value: the s2dv2 leg proved the db path is not taken on testnet IBD
  (`Load block from disk` 0.25 ms/blk), but mainnet `ActivateBestChain` connects
  many blocks per call, so the re-read may be the common case there - and the
  December 4 h rows cannot answer it, because they run without `-debug=bench`.
- **Mainnet accept-path evidence is missing from the M4 rows.** The 4 h harness
  launches without `-debug=bench`, so the December rows give height, RSS, WAL and
  checkpoint counters but no per-stage split. A cheap follow-up for the next
  session: a 15 min mainnet catch-up run (fresh datadir, same flags,
  `-debug=bench`) mined with `profile/leg_stages.py` - that puts the testnet
  152/88/41/33 ms/blk split against real mainnet block sizes (~5x the payload
  tx count per block, and the insert cost is linear in that count).

### S5 — Continuous / passive

- **BIP30 cliff at height 1,983,702** (`validation.cpp:2280`): full
  per-output `view.HaveCoin` scan forced above it; testnet crosses it in
  ~10 h at current rate — watch blk/min through the crossing as a free A/B.
  If material, height-gating it like upstream is a **consensus decision**,
  not a perf patch.
- **E6 (retagged): RSS guardrail — monitor only.** Log VmRSS in the watcher;
  cache sizing is frozen (no knob changes mid-experiment), so if RSS trends
  toward the host OOM line the only response is to stop the leg, not tune.
- Keep `-debug=bench` off during steady runs (logging cost); re-enable per-leg
  for measurements.

### S6 — Web indexer: hand-off pipeline + connection topology (audit 2026-12-14)

Audit facts: `web.*` is already its own file (`pocketdb/web.sqlite3`, ATTACHed
as a schema); WebPostProcessor already has its own connection with `main`
read-only; **no** repository on the consensus path touches `web.*`; yet the
main consensus connection still ATTACHes web (pocketdb.cpp:143). The real
contention left: webpp's one outer txn per height *reads main + writes web*,
pinning a main-WAL snapshot across the whole height (the 14 TRUNCATE busy
collisions in the S2 leg) — plus the shared `Index` lock-retry loop behind
`database is locked`.

- **S6a — connection topology isolation (cheap, first):** drop the `web`
  attach from the main consensus connection; two-phase `ProcessNextHeight`
  (short main read txn → web-file-only write txn); count `Index` lock
  retries. Success on a leg: WAL `busy` → ~0, lock retries → 0. Tests:
  maindb-dump equivalence with the attach removed; web.*-dump equivalence
  for the phase split; attach-topology unit tests.
- **S6b — web hand-off ring:** producer (block path) publishes
  `(height, hash, pre-parsed web fields)` into a bounded ring (64–256,
  S3b-style hash validation, cleared on DisconnectTip/InvalidateBlock);
  webpp gets a condvar instead of polling; the existing SQL read path stays
  as the permanent fallback (gap/overflow/restart/IBD catch-up). Expectation
  set by S1: web work overlaps msghand, so this buys web-db catch-up time and
  less total I/O — **not** blk/min.
- **S6c — optional inline-at-tip (`-webinline=1`):** when `!IBD && at tip`,
  ConnectTip indexes web directly with the hand-off entry (zero races, no
  lag); disabled during IBD (overlap model). Gate on measured ms/height from
  `-debug=bench` catch-up data (E1 suggests ~160 ms CPU/blk, which must stay
  invisible at ~1 blk/min).
- **S6d — index-role inventory (passive):** classify maindb secondary indexes
  consensus-required / RPC-required / reporting-only; reporting-only ones are
  per-block write amplification candidates to move to web.sqlite3.
- **Rejected (with reasons):** main-as-(height,hash) KV — maindb answers
  txid-keyed (consensus) and address-keyed (RPC) queries; the inverted-index
  work just moves to the web side and consensus reads get rewritten (max
  risk). The measurements attribute cost to waits + read-back, not to
  relational writes.

### S6a — landed `2ce96890` (14:00Z, pushed to `tawmaz`); leg scheduled 14:30Z

(Parked as "s6a-dev" in `stash@{0}` at 07:14Z; patch backup
`/root/s6a_dev/s6a_changes.patch`.) Implementation as committed:

- `SQLiteDatabase::WithAttached(dbName, fn)` — scoped ATTACH + RAII detach +
  rethrow; the global connection no longer ATTACHes `web` permanently (the
  search migration is its only consumer, now wrapped in `WithAttached`).
- `WebPostProcessor` split: `InitDb()/ShutdownDb()/ProcessNextHeight()`
  public, `SelectTags()/SelectSearchContent()` private; **two-phase** height:
  read main (commit = free) → re-check blockhash → write web in original
  statement order, hash guard before commit (reorg ⇒ rollback, cursor stays).
  Rationale in §S6a: the old single txn pinned a main WAL snapshot for the
  whole height (~1.5 s catch-up) — that's what backed off TRUNCATE checkpoints
  (busy=14 in the S2 leg).
- Tests written before implementation: `pocketdb_attach_topology_tests`
  (no web attach on the global conn; webpp-style ro-main/writable-web conn;
  WithAttached lifecycle incl. throw path) and `pocketnet_webpp_pipeline_tests`
  (cursor/idempotence over TestChain100 + golden web.* dump env knob
  `POCKETNET_WEBPP_GOLDEN` for pre/post-split byte comparison).
- **Done 13:45Z:** both suites green (7 cases total). Compile fallout, fixed
  test-first: the attach-topology suite needed `<pocketdb/pocketnet.h>` /
  `<util/system.h>` / `<fs.h>` / `<memory>` and uses `SQLiteDbInst` as the
  *global object* (`PocketDb::SQLiteDbInst`, already initialized by
  `TestingSetup`), and the webpp suite needed `<validation.h>` for `::ChainActive`.
  Runtime fallout, also fixed in the implementation: the first run aborted with
  `Failed detach database web` — `CloseNodeDB()` (`init.cpp:192`) detaches `web`
  unconditionally at shutdown, and after S6a the main connection never had the
  attach, so SQLite's error escaped as an exception through a shutdown path.
  `DetachDatabase()` is now a no-op for an unattached schema (still throwing when
  the schema *is* attached, so real `SQLITE_BUSY` detach failures stay visible),
  backed by the new public `IsSchemaAttached()`; both halves covered by the new
  `detach_of_unattached_schema_is_a_noop` case.
- Regression filters green (build5 rebuild of the committed tree pending):
  `pocketnet_web_throttle, pocketdb_transaction, pocketdb_lock,
  pocketdb_wal_cap1_checkpoint, pocketdb_wal_cap0_disabled,
  pocketdb_wal_cap1_busy_reader, pocketdb_wal_cap1_attached,
  pocketdb_wal_flush_background, pocketdb_wal_commit_path_with_flusher,
  pocketdb_wal_preflush, pocketdb_wal_flusher_cache, pocketdb_open_mode,
  pocketdb_uri, pocketdb_busy, pocketdb_sqlite_pragmas,
  pocketnet_prevblock_cache, pocketdb_insert_shape_equiv` plus
  `pocketnet_block, pocketnet_social, blockchain, txindex, txvalidation,
  txvalidationcache, validation_block, validation_chainstate`.

### Completed / closed

- **E1 — DONE (gdb × 3, 2026-12-14):** the 90% "b-loadblk" thread is
  `WebPostProcessor` (inherited thread name — sample LWP 6357:
  `ProcessNextHeight` on `cs_main`, `UpsertContentTags` sqlite steps,
  `sqlite3WalFrames → fdatasync`); `ThreadImport` (LWP 6356) sleeps during
  network IBD; msghand is the sole connector. Lesson: gdb over thread names.
- **E5 — CLOSED by E1:** no double-ABC contention exists; nothing to fix.

### Leg log

- 02:1xZ cap-512 control attempt: degraded-network artifact, not usable (see
  `s1_leg_20261214.md` note).
- 04:20Z **S2 leg** (`e36f966b`, `sqlwalflush=30`, cap 512 unchanged):
  **mechanism PASS** — `checkpoint (cap)` fired **0** times; 20 bg cycles
  checkpointed 16.3 GB, 14 busy-collisions all retried, WAL peak ~975 MB,
  clean close. Throughput unusable (peer starved ~40 min; ~36 blk/min).
  Notable: msghand CPU ~**10.8 ms/blk** — the 50-240 ms/block accept wall
  times are *waiting*, not executing [CORRECTED 09:2xZ: true value **114.1
   ms/blk** — the 10.8 figure divided raw ticks by blocks (1 tick = 10 ms),
   understating execution 10x; see S1c entry below] (artifacts:
   `/root/legs/s2/`,
  `s2_leg_20261214.md`).
- ~06:05Z: user moved the VM to a reliable connection. **Decision: re-run the
  series from the S1 control** under the new network — the (later corrected,
  see S1c entry) 10.8 ms/blk finding
  means the ~340 blk/min plateau is either peer-supply-limited or wait-limited,
  and only a good-network control can separate those before S4/S5 get priority.
- ~06:15Z incident: first S1-control start lost `-testnet` (shell quoting) and
  came up on the parked **mainnet** datadir for ~40 min (resumed to height
  415,582, clean shutdown, no damage; mainnet stays parked). Restarted
  correctly 06:57:33Z with the saved S1 binary (`/root/bins/pocketcoind_s1_54fe8e65`)
  + `-testnet`; watcher standardized as `/root/leg_watch.sh` (never inline
  one-liners again). Leg starts on RPC-ready (~07:45Z), 1 h window.
- ~07:15Z process-management incidents (three, all fixed):
  1. `pkill -x pocketcoind` in `restore_testnet.sh` never matched the renamed
     leg binaries (`pocketcoind_s1_54fe8e65`), so an earlier "stopped" node
     (06:57Z start) actually kept running — and without `-datadir` it used
     `~/.pocketcoin/testnet3` (stray chain, removed; parked mainnet untouched).
     Fix: scripts now locate the node by `datadir=/root/.pocketcoin-testnet`
     in its command line — the only reliable marker.
  2. A first `run_leg.sh` used `pgrep -f pocketcoind` and SIGTERM'd the
     *build* wrapper instead of the node. Same fix; the intercept happened
     before any datadir wipe (datadir verified intact).
  3. `leg_watch.sh` logged RPC *error codes* as heights (`h=28` = error -28,
     chainstate still loading). Fixed to require a numeric `"result"`; real
     S1c baseline confirmed 1,750,550 at 07:18:32Z.
- 07:2xZ decision: legs and builds are **serialized** — interrupted builds
  produced a suspect `pocketcoind_tip_b2e50be9` (stale link); no compiles
  while a leg node is syncing (CPU/IO skews blk/min). Re-issued plan:
  clean tip build (started 07:23:44Z) → **S1c control 08:05Z** →
  **S2b re-run 09:20Z** → **S3b re-run ~10:40Z** (each: `run_leg.sh` =
  stop → restore baseline → `-testnet -datadir=/root/.pocketcoin-testnet
  -debug=consensus` → watchers, 3600 s window; automations drive the hand-offs).
  S6a tests + build resume after the last leg.
- 08:05–09:12Z **S1c control re-run** (`54fe8e65`, clean run_leg chain):
  steady **206 blk/min** — below the 354 the same binary gave at 02:4xZ;
  cause is supply, not code: one outbound peer (ping ~3 s, inflight pinned
  at 15 ⇒ ~300 blk/min ceiling), LAN 0.23.0 peer idle. Bursty sawtooth
  (40–450 blk/min per minute). 81 cap-checkpoints (all complete, busy=0,
  ~537 MB each on consensus threads), WAL peak 520 MB, RSS peak 3,882 MB.
  RPC unanswered 17/56 probes during the leg, fully frozen from ~09:11 while
  consensus advanced — recurring RPC-freeze signature, next diagnostic
  target. **Unit correction:** sampler `ms=` field is already ms; true
  msghand CPU = **71.5 ms/blk (S1c)**, **114.1 ms/blk (S2 leg)** — earlier
  "10.8" was ticks-as-ms. Half the accept wall is execution: S4 back on the
  table with a ~70 ms/blk target. Details: `s1c_leg_20261214.md`.
- 09:23–10:37Z **S2b re-run** (`e36f966b`): **INVALID for the S2 mechanism**
  — the archived datadir conf lacks `sqlwalflush*` (they lived only in the
  04:20Z leg's conf copy), so the bg flusher never started (bg=0, cap=77).
  Valuable as control #2: 166–173 steady blk/min (vs S1c 206 — control-vs-
  control spread ~20% under the single-peer supply ceiling), msghand CPU
  84.5 ms/blk (noise band ±15% vs S1c), WAL peak 524 MB, RPC unanswered
  17/57. Fix: `run_leg.sh` now pins a base conf after restore + optional
  per-leg overlay (`/root/legs/conf_s2_flush.conf` ready). Re-run scheduled
  as **S2c**. Details: `s2b_leg_20261214.md`.
- 10:43-11:43Z **S3b leg** (`b2e50be9` tip: PrevBlock-cache diagnostic +
  PREPOP harness; conf = base, no flusher): **mechanism verified, no cost, no
  measurable gain.** `debug.log` printed `PrevBlock cache at height 1760000:
  9450 hits, 1 misses` - one lookup per connected block, 99.99% hit, the only
  miss being the cold start (diagnostic prints at chain height % 20000 with
  cumulative counters, `validation.cpp:2601`). msghand CPU **82.0 ms/blk** vs
  S1c 71.6 / S2b 85.7 - inside the +-15% noise band; WAL peak 518 MB, 73 cap
  checkpoints (busy 0), RSS peak 3,738 MB, RPC unanswered 14/55 (the freeze
  signature is unchanged). Throughput 169.3 blk/min mean, sitting between the
  two controls. Verdict: keep the cache (removes a per-block db lookup for
  free), close S3, no further work there. Details: `s3b_leg_20261214.md`.
- **Method note (all legs):** per-minute rates now come from the
  `[consensus] Block: ... validated at height:N` lines in `<tag>_console.log`
  (one timestamp per accepted block - finer and less lossy than the 5-min RPC
  samples). Same method, same 3,600 s window: **S1c 183.9 mean / 166 median,
  S2b 149.0 / 145, S3b 169.3 / 174** - a ~23% control-vs-control spread, which
  is the noise floor for blk/min under the supply ceiling. Earlier figures in
  this log (S1c 206, S2b 166-173) came from the coarser 5-min RPC sampling and
  are superseded.
- **Harness fix (found in S3b):** `leg_watch.sh` printed "window done" but
  never stopped the node and never archived the leg debug.log - the S3b node
  kept syncing 9 min past its window and the next restore would have eaten the
  log. It now SIGINTs the datadir-matched pid, waits up to 10 min for a clean
  exit, and gzips debug.log to `/root/logs/debug_leg_<ts>_<height>_<tag>.log.gz`.
- **Stall/supply model (new tool `leg_stalls.py`, write-up
  `stall-analysis-20261214.md`):** in every flusher-off control leg, **all**
  cap checkpoints (80/80, 67/67, 74/74) complete inside a validation gap >=2 s;
  a 512 MB cap checkpoint costs **~18 s of synchronous accept-path stall**
  (mean WAL 540 MB, ~70/hour) = **35-43% of the window**, and the same window is
  why RPC probes go unanswered. In the 04:20Z flusher-on leg the equivalent
  number was 3.7%. Separately, live probes show arrival ~99 KB/s from the single
  live testnet peer (116.203.219.28, tip 5,519,408, inflight pinned at 16) =
  ~168 blk/min = exactly the observed leg rate, so throughput today is
  *peer-delivery*, with the accept path (~200-330 ms/blk = 180-300 blk/min
  ceiling) and the checkpoint stalls costing latency/queue growth instead. Two
  of the three fixed testnet seeds are down; do not tune
  MAX_BLOCKS_IN_TRANSIT_PER_PEER on these numbers.
- 11:53Z **S2c leg** started (`e36f966b` + `/root/legs/conf_s2_flush.conf`
  overlay: `sqlwalflush=30`, `sqlwalflushcap=512` - cap unchanged from base, so
  only the checkpoint *actor* moves). Node start ~11:59Z, window to ~12:59Z,
  mining slot 13:10Z. Then the S6a build/test phase.
- 11:59–12:59Z **S2c leg** (`e36f966b`, flusher ON): **mechanism PASS, code FAIL**
  (full page `s2c_leg_20261214.md`). `checkpoint (cap)` events **0**;
  checkpoint-attributed stall **7.6%** of the usable window vs 35–43% in the
  controls; only 3% of stalls contain a checkpoint completion. But
  `checkpoint (bg)`: **9 completed / 24 busy** in the usable window (16/44 whole
  leg) — TRUNCATE from the flusher's second connection loses to the writer ~73%
  of the time — so the WAL file grew to **3.92 GB** (clean window) / **7.95 GB**
  (whole leg) instead of the ~520 MB cap, and msghand CPU rose to
  **113.6 ms/blk** vs 71.6 / 85.7 / 82.0. Mechanism correction learned here: a
  PASSIVE fallback *does* copy the frames into the DB (`wal 7,504,637,712 ->
  7,538,166`), it just cannot reset the WAL write offset, so the *file*
  high-water grows to everything written since the last successful TRUNCATE.
  **Keep `sqlwalflush` off until S2d.** Leg contamination: at 12:34:51Z the
  pre-existing `BLOCK_INCOMPLETE` path fired for block `da7948a0…`
  (height 1,753,683 — its social payload was never relayed by the one live
  peer), the tip froze at 1,753,682 while `checked at height` ran on to
  1,759,376, so only 11:59:08–12:34:30Z (2,058 s, 3,133 blocks, 91.3 blk/min) is
  usable. The same block validated fine in S1c/S2b/S3b.
- ~13:40Z **S6a landed** (rebased onto the remote CI work, pushed to `tawmaz`):
  tip **`2ce96890`** (the old local tip `b2e50be9` was rebased to `da1ee6fd`).
  Both new suites green (`pocketdb_attach_topology_tests` 6 cases,
  `pocketnet_webpp_pipeline_tests` 1) plus the regression filter (wal
  cap0/cap1/busy_reader/attached/flush_background/sole_source, open_mode, uri,
  busy, sqlite_pragmas, transaction, lock, prevblock_cache,
  insert_shape_equiv, web_throttle) and pocketnet_block, pocketnet_social,
  blockchain, txindex, txvalidation(cache), validation_block,
  validation_chainstate. Test-first fallout, fixed in the implementation: the
  first run aborted with `Failed detach database web` from `CloseNodeDB()`
  (`init.cpp:192`) — S6a removed the permanent attach that that shutdown detach
  assumed. `DetachDatabase()` is now a no-op when the schema is not attached
  (still throwing when it *is* attached, so real BUSY failures stay visible) and
  `IsSchemaAttached()` was added, each covered by a test.
- ~14:03Z **S6a leg** (`2ce96890`, flusher OFF, cap 512): **clean and
  topology-neutral** — window 3,602 s, 8,912 blk, 148.5 blk/min (inside the
  149-184 control spread), stalls 252/1,367 s = 38.0%, 66 cap checkpoints all
  completing with **0 busy**, mean WAL at checkpoint 540 MB, 7.4 ckpts/1k blocks
  vs controls' 7.3-9.6, WAL peak 523 MB, RSS peak 3,412 MB (lowest of the
  series), RPC-unanswered 9/58, **no** `payload reconstruct FAILED` /
  `candidate missing`, clean shutdown (no `Failed detach database web` abort).
  One outlier: block-connection CPU 91.4 ms/blk whole-leg, and on matched
  height ranges 91.4 (1,750,550-1,759,140) / 106.5 (1,750,550-1,753,683) against
  controls' 75.3-89.0 (+11-28%). **No mechanism exists** for S6a to cause it in
  an IBD leg: the only frequent consumer of the changed code is the
  `WebPostProcessor` worker, which the S1 throttle pauses for the whole leg, and
  the per-block consensus-path indexing (`ChainRepository::IndexBlockData`) is
  untouched. Read as I/O-condition noise (`utime+stime` includes kernel I/O
  time; this leg had the series' lowest RSS, 3,412 MB). Same reasoning means an
  IBD leg also cannot show S6a's *benefit* - it can only show no harm, which it
  does. Re-measure on the S2d leg. Checkpoint-attributed stall fell to 25.3% of
  window, but that follows from 22-35% fewer blocks, not cheaper checkpoints.
  Details `s6a_leg_20261214.md`.

- 16:21-16:46Z **S2d leg 1** (S2d tree, flusher ON `-sqlwalflush=2 -sqlwalflushcap=16
  -sqlflushcachesize=32`): **stopped at 25 min — mechanism FAIL, throughput
  fine**. 188.4 blk/min (top of the control spread), WAL peak ~542 MB, 0
  payload/BLOCK_INCOMPLETE lines — but the cap checkpoint lost **838 of 867
  attempts (97%) with SQLITE_BUSY** (`truncate ret=5, passive ret=5`). Cause:
  `maybeCheckpoint` triggers on the WAL *file size*, which is a high-water
  mark, so while the WAL sits above the cap it retried on nearly every commit;
  and the flusher opens its **own** sqlite3 connection (`WalController::Worker`),
  so its PASSIVE copy makes the commit path's checkpoint the *second*
  concurrent checkpoint on that database — with `busy_timeout=0` SQLite answers
  BUSY immediately. The WAL peak stayed acceptable by luck (write rate ~11
  MB/s), not by design. Fix (same day): process-wide `CheckpointMutex()` so at
  most one checkpoint runs at a time — the flusher may wait, the commit path
  uses `try_lock` and skips; plus exponential retry backoff **500 ms → 4 s**,
  armed by a skip, a BUSY, *or* a checkpoint that copied without resetting the
  write offset, and cleared only by a real truncation (so the attempt rate
  follows the clock in every failure state, while the flusher-OFF controls -
  where every attempt truncates - keep their one-checkpoint-per-cap-cycle
  behaviour unchanged); plus per-handle counters and one `WAL checkpoint stats`
  line per write handle at close, so legs read one line instead of grepping.
  Also fixed the log wording: SQLite's nLog/nCkpt outputs are meaningless for
  TRUNCATE (always 0), so successful truncates now log their byte delta.
  New tests in `pocketdb_wal_checkpoint_tests.cpp`: suite
  `pocketdb_wal_commit_path_with_flusher/
  commit_path_skips_while_a_checkpoint_holds_the_lock` (lock held elsewhere:
  `cap_attempts` must stay 0, `cap_skipped` must stay ≤ one per 500 ms window)
  and new suite `pocketdb_wal_flusher_under_load/
  commit_path_and_flusher_do_not_collide_under_load` (flusher trigger 1 MB under
  a 2 MB cap, 6,000 commits: BUSY ≤ 20 % of attempts, ≥1 truncation, WAL peak
  ≤ 8 MB), plus `pocketdb_wal_cap1_busy_reader/
  a_pinned_wal_does_not_make_the_commit_path_retry_every_commit` (reader pins
  the WAL above the cap: ≤ ~2 attempts/s against thousands of commits). All 14
  WAL cases pass, and each new assertion was verified to **fail** when the
  matching half of the fix is commented out and rebuilt (lock disabled →
  "the WAL never passed the 1 mb cap"; backoff disabled → 114,010 attempts in
  6 s / 6,001 skips in 163 ms). Details `s2d_leg_20261214.md`. **`rev2` not
  tagged until the corrected build legs clean.**
- 17:36–17:57Z **s2dv2 leg** (build `f86e0f00…`, source `4559b9cf`, conf
  `/root/legs/conf_s2dv2.conf` = `sqlwalflush=2 sqlwalflushcap=16
  sqlflushcachesize=32` + `debug=bench`, 900 s window, 1,750,550 → **1,754,242**
  = 3,692 blocks): **mechanism PASS.** Close-time counters — chain handle
  `cap attempts=24 busy=0 skipped=21`, flusher handle
  `preflush cycles=281 copied=3,274,416 frames` — against leg 1's 29 OK / 838
  BUSY. All 24 truncations reset the WAL (`wal N -> 0`, zero "still over cap"
  warnings), and `database is locked` / `payload reconstruct FAILED` /
  `BLOCK_INCOMPLETE` / failed-statement greps are all **0** (leg 1: 1,676+
  locked lines). The 21 skips ≈ one per 43 s, i.e. the retry window works.
  Remaining cost, unchanged by the flusher: the commit-path TRUNCATE still runs
  with the connection held — **134.8 s total = 15.1 % of window** (mean 5.62 s,
  max 32.2 s), 19/24 completions inside a ≥2 s stall, mean WAL at checkpoint
  563 MB (max 749 MB, so skipping delays the truncate and the file overshoots
  the 512 MB cap more than the controls' ~540 MB — bounded, nothing like S2c's
  7.95 GB). Stalls 25.4 % (controls 35.1–42.6 %) and 246 blk/min are **not
  comparable**: `-debug=bench` adds ~88,600 log lines. **Flusher stays default
  off** (`-sqlwalflush=0`); keep/drop is decided by the mainnet `tip`/`tipflush`
  pair below, which is the only throughput-valid A/B. Full write-up
  `s2dv2_leg_20261214.md`.
- 17:5xZ **accept-path split, first leg with `-debug=bench` (miner now
  `profile/leg_stages.py`; `profile/leg_bench.py` expects a different bench
  shape and prints nothing for this build)**, 3,692 blocks: `Accept SQLite`
  **152.5 ms/blk = 62.5 % of wall clock**, `Connect block` 87.5, `Consensus
  validation` 40.5, `SQLite indexing` 33.1, `IndexChain` 13.6 / `IndexBlock`
  13.6 / `IndexRatings` 13.4 / `IndexModeration` 2.2 / `IndexBadges` 0.7,
  `Checking rewards` 6.4, `Sanity checks` 1.9, `Load block from disk` 0.25,
  `Accept LeveDb` 0.20, `Lock cs_main` 0.00.
- ~18:20Z **S4 vs E4 ordering - decided, and an earlier guess here corrected.**
  My first read of that split (written ~17:5xZ) said the 152 ms/blk was
  "un-attributed PocketDb work" and that E4 step 0 (payload-source counters)
  therefore had to come first. That was wrong: reading the timer code,
  `-- Accept SQLite:` (`validation.cpp:4613-4618`) brackets *only*
  `PocketDb::TransRepoInst.InsertTransactions(*pocketBlock)` (`:4602`), so the
  152 ms/blk is already attributed to one function - the pocketdb payload
  insert - and after the WAL cap checkpoint's 36 ms/blk (which runs inside that
  insert's `Commit()`) about **116 ms/blk is statement execution**. That is
  exactly the code `RowidWriter` would replace, so **the PREPOP/insert-batch
  benchmark (`src/test/pocketdb_insert_batch_tests.cpp`, already written, IO
  heavy so it may only run with no node syncing) moves to the front of the
  queue**. E4's hand-off round-trip turns out not to be paid on testnet IBD at
  all: `- Load block from disk:` (`:3014-3049`) *includes* the
  `if (!pocketBlockPart) Accessor::GetBlock(...)` payload re-read and averaged
  **0.25 ms/blk**, which cannot hide a 400-row db read. E4 step 0 is still
  worth the ~15 lines of diagnostics - mainnet connects many blocks per
  `ActivateBestChain`, so there the db path may well be the common case - but
  it gates nothing and does not explain the testnet cost. (`Lock cs_main`
  0.00 ms/blk again shows no `cs_main` wait during IBD, matching S6a.)

## 4. Expected payoff (revised 18:2xZ after the s2dv2 `-debug=bench` split)

Measured on the s2dv2 leg (3,692 blocks, 900 s, testnet catch-up rate ~246
blk/min), per block of wall clock, from the bench timers themselves
(`profile/leg_stages.py`):

| path | ms/blk | what it is |
|---|---|---|
| `-- Accept SQLite` | **152.5** | `TransRepoInst.InsertTransactions` - the pocketdb payload insert, incl. its `Commit()` and therefore the WAL cap TRUNCATE (36.5 of it) |
| `- Connect block` | 87.5 | consensus validation 40.5 + `SQLite indexing` 33.1 (the four `Index*` writers) + rewards 6.4 + sanity 1.9 |
| everything else | ~1 | block read, payload re-read (never taken), LevelDB accept, `cs_main` wait 0.00 |

Those two timers alone sum to **886 s of a 900 s window**: at this rate the
msghand thread is not waiting for blocks, it is inside those two calls — and
only ~70 ms/blk of the 240 ms/blk is msghand *CPU* (from the 10 ms cpu-log
samples), so most of the rest is blocking inside SQLite (disk and locks), not
computation. That makes the lever I/O shape — WAL/checkpoint behaviour, commit
batching, statement count — rather than CPU or threads. Target list, ordered by
measured cost:

1. **The insert (152 ms/blk)**: 36 ms is the WAL cap checkpoint (S2 territory,
   see the cap-rework note) and ~116 ms is statement execution — which is what
   `RowidWriter`/PREPOP would attack, and its benchmark already exists
   (`src/test/pocketdb_insert_batch_tests.cpp`, `POCKETDB_INSERT_PREPOP`). Run
   it (no node syncing) before writing production code for it. The cost is
   **linear in the block's payload transaction count** (`/root/leg_acceptfit.py`
   on the s2dv2 log: `ms/blk = 24.6 + 2.764 x payload_tx`, and the per-tx term
   is 84 % of the timer) — so the unit of work to optimise is one social
   transaction, not one block, and per-block batching alone will not move it.
2. **`SQLite indexing` (33 ms/blk)**: S4-core (hand the parsed tx models to
   `CPP::Index`, stop `IndexRatings` re-SELECTing rows the same block wrote).
3. **Consensus validation (40 ms/blk)**: S3's statement-shape work was a dead
   end, so this needs a fresh look at what the 40 ms actually is.

S1 (web throttle) and S6a are what make those numbers reachable at all (they
remove the writer contention and the second core's interference); S2's flusher
is still default-off pending the mainnet pair. The old "400 blk/min ceiling"
framing is replaced by this: the accept path costs ~240 ms/block, so the
realistic ceiling at current block sizes is **~250 blk/min per node thread**
and every ms/blk cut moves throughput roughly 1:1 while supply allows.

## 5. Standing rules for all of the above

- No consensus/validation rule changes; anything that touches validation must be a
  pure re-check with bit-identical outcomes.
- Every code path we touch ships with tests first; regression baseline is the 11-suite
  pocketdb filter recorded in `/root/sqlite_flush_experiment.md`, plus new suites per
  experiment (S1: web-throttle regtest + `verifychain` identity; S3:
  `pocketdb_insert_batch_tests`; S4: cache-path suite).
- A/B protocol (upgraded from the 4 h mainnet experiment): every leg starts from the
  archived baseline via `/root/archives/restore_testnet.sh` (start height 1,750,549),
  same frozen conf, fixed wall-clock window, blocks/4 h as the headline metric;
  log kept in this `profile/` directory.

---

## 6. M4 — mainnet 4 h re-run from genesis (requested 16:05Z, staged 16:16Z)

**Goal.** Repeat the controlled mainnet experiment in `profile/4h-results.md`
(fresh datadir, from genesis, 4 h of block syncing, record final height) with the
December branch build, and add a row to that document next to `baseline`
(271,241 blocks, 18.82 blk/s), `phase1` (279,041, 19.35) and `phase2`
(466,938, 32.40 blk/s).

**Why `phase2` is the comparison row.** `8e7bf89e` (the `phase2` build) is an
ancestor of this branch, so the December build *is* Phase 2 plus the December
work; running it with the identical flag line isolates the December delta.
`baseline`/`phase1` used `bin/pocketcoind-orig` (`278b2620`), which does not
contain `8e7bf89e`.

**Protocol** (identical to the Dec-4 runs, `profile/run-4h-test.sh`):

```
SCENARIOS=tip DURATION=14400 setsid nohup /root/pocketnet.core/profile/run-4h-test.sh \
    >> /root/4h_tip_runlog.txt 2>&1 < /dev/null &
setsid nohup /root/pocketnet.core/profile/watch-4h.sh tip 14400 \
    > /root/4h_tip_watch_stdout.log 2>&1 < /dev/null &
```

- Harness wipes and recreates `/root/.pocketcoin-test` (mainnet layout, no conf
  file), launches `-static -rest -datadir=/root/.pocketcoin-test
  -addnode=192.168.1.20:37070 -sqlsync=normal -sqlcachesize=512`, waits for
  height > 0, then runs a 14,400 s window with 5-min heartbeats, records
  `getblockcount` into `profile/4h/tip.height` and stops the node gracefully.
- Before wiping, the current occupant of that datadir (a Dec-12/13 from-genesis
  attempt that reached 1,536,897 in a 15.5 h span, not a controlled window) is
  renamed to `/root/.pocketcoin-test.saved-20261213` rather than deleted.
  `/root/.pocketcoin-test.pre-genesis-20261212` stays untouched.
- `profile/watch-4h.sh` samples height, blk/min, RSS, WAL bytes, PocketDb size,
  connection count and the WAL checkpoint counters (same awk as
  `/root/leg_watch.sh`, self-tested against `/tmp/opencode/wal_synth2.log`)
  every 5 min into `profile/4h/tip.watch.log`, and dumps `getpeerinfo` /
  `getnettotals` / `getmemoryinfo` (raw JSON, no `jq` on this host) into
  `profile/4h/tip.peers.txt` right before the harness stops the node - that is
  the supply evidence the Dec-4 runs never recorded.
- **Binary pin**: the corrected S2d build (checkpoint serialisation + retry
  backoff, see `s2d_leg_20261214.md`), frozen copy at `bin/pocketcoind-tip` +
  `bin/pocketcoin-cli-tip` with recorded sha1s, so nothing built later (e.g. E4
  counters) can enter the benchmark. No compiling while this node syncs. The
  first S2d build (`/root/bins/pocketcoind_s2d`, sha1 `2d169a74…`) is *not*
  pinned: its cap checkpoint lost 97% of its attempts when the flusher was on,
  and the pinned row must be a build whose flusher-off path is the shipping
  default.

**Flag semantics that changed since Dec 4** (record in the doc so the row is not
misread as "same binary, more blocks"):

| flag | Dec-4 `phase2` build | December build |
|---|---|---|
| `-sqlsync=normal` | real change (built-in default was `full`) | now the built-in default; flag kept for parity |
| WAL checkpointing | SQLite auto-checkpoint (~1000 pages ≈ 4 MB) after each commit, on the commit path | explicit TRUNCATE at the `-sqlwalcap=512` MB cap (built-in default), close checkpoint at shutdown; background pre-flush off (`-sqlwalflush=0` default) |
| `-sqlcachesize=512` | per-connection page cache 512 MB | unchanged semantics (negative `cache_size` in KiB), default still 100 MB |
| S1 IBD/web throttle (`-webpauseibd`, default on) | absent | **active for the whole window** — verified in the run's own log: `18:03:15Z WebPostProcessor: pausing web indexing during initial block download (-webpauseibd=0 restores always-indexing)`. (An earlier note here claimed it was inactive; that was wrong - it gates on `CChainState::IsInitialBlockDownload()`, which stays true for the entire catch-up, and has nothing to do with `-checkblocks`/`nCheckDepth`, which only exists inside `CVerifyDB::VerifyDB`.) Consequence for reading the row: the December runs do **strictly less work per block** than the Dec-4 `phase2` runs, because `phase2` built the reporting-only `web.*` tables inline for all ~467k blocks while these runs defer that backlog until IBD ends. So a December win is partly "web indexing moved out of the window", which is a real sync-speed win but not a like-for-like write-path comparison. Same for S6a (web attach split): exercised at startup, but with the worker idle the difference is small. |
| S3b prevblock cache, S6a web-attach split | absent | active |

**Expectation / decision rule.** 4 h at the `phase2` rate (32.4 blk/s) lands near
467,000 blocks; the chain is far longer (the Dec-13 attempt passed 1.5 M without
reaching the tip), so the window stays write-path-bound and no row is tip-capped.
- ≥ ~500,000 blocks (≥ +7% over `phase2`): S2/S6a/S3b help the cold mainnet path;
  fold into the `rev2` message and the reviewer doc.
- within ±7%: December work is neutral on the cold mainnet path (consistent with
  the testnet legs: mechanisms verified by counters, throughput peer-limited);
  say so plainly, do not claim a win.
- < ~430,000 (−7%): the WAL-cap TRUNCATE pattern (512 MB WAL vs. 4 MB
  auto-checkpoints) hurts on cold mainnet storage. Then re-run the scenario with
  `-sqlwalcap=0` (built-in per-commit checkpointing) before touching S2 code, and
  report both heights, because that is the only confound that changed the
  fsync/checkpoint pattern.

**Second row, `tipflush`** (added 16:5xZ, after the s2d leg showed the flusher
interfering with the commit path). `-sqlwalflush` defaults to **0**, so the `tip`
row measures the *current shipping default*: the background pre-flush is not part
of it. The one open S2 question that no testnet leg can answer is whether the
flusher helps or hurts at **mainnet** write rates (~30 blk/s, about 5x the
testnet WAL growth rate), and the 4 h window is the only experiment in this
series whose throughput metric is valid (no peer-supply ceiling: `phase2` reached
32.4 blk/s against testnet's ~3). So the pair to run back to back with one binary
is `tip` then `tipflush` (`-sqlwalflush=2 -sqlwalflushcap=16 -sqlflushcachesize=32`),
which isolates exactly that flag pair. Read it with the same ±7% rule: a flusher
row within ±7% means "no reason to change the default"; a clear win says the
flusher is worth shipping on for cold syncs, and a clear loss (or a WAL peak far
above the 512 MB cap in `profile/4h/tipflush.watch.log`) closes S2 as a default
and leaves `-sqlwalflush=0` documented as the recommended setting.
`tip-defaults` (no pragmas at all) stays defined in the harness but is last in
priority: time budget runs out at ~03:00Z, and the Dec-4 `baseline` row already
covers the out-of-the-box comparison.

**Run record (launched 18:03:12Z).**
- Frozen build: `bin/pocketcoind-tip` sha1 `f86e0f00ca0c25a06fa4696eddb9a753ab932104`,
  `bin/pocketcoin-cli-tip` sha1 `1872c2d014b9df5f2e4aa47eebfeca20d06ed694`,
  built from source `4559b9cf` (the s2dv2 leg binary, i.e. S1 + S2d-v2 + S3b +
  S6a; tagged `rev2`). Nothing is compiled while it syncs.
- Old occupant preserved as `/root/.pocketcoin-test.saved-20261213` (24 GB);
  `/root/.pocketcoin-test.pre-genesis-20261212` untouched.
- `SCENARIOS="tip tipflush" DURATION=14400`: each scenario gets its own 4 h
  window (harness pid 112976). `tip`: window 18:05:43Z → 22:06:35Z (node pid
  112992). `tipflush` starts on a freshly wiped datadir immediately after
  (node pid 120268, window 22:07:56Z → ~02:07:56Z), so **both rows complete
  inside the overnight budget** — no manual stop needed, and nothing is
  measured after 02:08Z.
- Watcher `profile/watch-4h.sh tip 14400` started 18:04:01Z →
  `profile/4h/tip.watch.log` + `tip.peers.txt` (47 samples). Note its
  `cap_frames` counter reads 0 on this build: SQLite reports no frame counters
  for a TRUNCATE checkpoint, so the WAL byte columns and the close-time
  `WAL checkpoint stats` line carry that information instead.

**M4 first row — `tip`, complete 22:06:35Z.** 1,103,721 blocks in 14,452 s =
**76.37 blk/s** vs `phase2`'s 32.40 blk/s (**+135.7%**), well past the "win"
threshold. (**Corrected Dec 15**: this line originally said the
"`-sqlwalcap=0`" investigation was therefore off the table. It is not — the
`tip`/`tipweb` logs later showed the cap checkpoint costing 36.6% and 26.5% of
the window, so comparing against SQLite's built-in per-commit checkpointing is
now the highest-value cheap experiment on the branch, not a settled question.)
WAL
stayed inside the cap (peak 496 MiB against `-sqlwalcap=512`), 918 cap
checkpoints by the last watcher sample with `cap_busy=0` in every sample
(the authoritative close-time line in `profile/4h/tip.stdout` says 936 cap
attempts, 0 busy), RSS peak 3,546 MB, 8-11 connections the whole window with
the LAN peer up. (The pocketdb footprint for this row was never captured — the
5.34 GB figure first written here was sampled at 01:10Z, after the datadir had
been wiped for `tipflush`, so it belongs to the second leg.)
Two readings that matter more than the headline:

1. **The like-for-like number is 2.22x, not 2.36x.** `tip` reached `phase2`'s
   finishing height 466,938 in 6,484 s where `phase2` took 14,409 s; the raw
   4 h ratio flatters the December build because it covers blocks up to 1.10 M,
   which are individually heavier.
2. **A large share of the win is probably S1, not the WAL work.** The run's own
   log shows `WebPostProcessor: pausing web indexing during initial block
   download`, i.e. the `web.*` tables that `phase2` built inline for all 467k
   blocks are simply deferred out of the December window. That is a legitimate
   sync-speed improvement (and the tables are reporting-only), but the
   attribution needs an A/B to be claimed: same December binary with
   `-webpauseibd=0`, next window. Also still open: the December rate is not
   monotonic in height (58 blk/s over 250k-500k vs 123 blk/s over 750k-1.0 M),
   and the rows carry no `-debug=bench` split to explain it.

**M4 second row — `tipflush`, complete 02:08:03Z, and the flusher verdict.**
Same binary (`bin/pocketcoind-tip`, sha1 `f86e0f00`), same flags plus
`-sqlwalflush=2 -sqlwalflushcap=16 -sqlflushcachesize=32`, fresh datadir, 14,407 s, height
**1,145,001** = **79.29 blk/s**, **+3.8% over `tip`** — flat under the ±7% rule.
The close-time counters (both legs print them; `tip`'s survived in
`profile/4h/tip.stdout` even though its `debug.log` was wiped, and `tipflush`'s
`debug.log` is archived at `profile/4h/tipflush.debug.log.gz`):

| | `tip` | `tipflush` |
|---|---|---|
| Chain handle | cap attempts=936 busy=0 skipped=0 | cap attempts=976 busy=0 **skipped=388** |
| flusher connection | — | preflush cycles=4492, **copied=105,014,528 frames** |
| commit-path TRUNCATE, summed | 936 events, **5,264.7 s = 36.6% of window**, mean 5.62 s, max 37.3 s | 976 events, **3,819.1 s = 26.5%**, mean 3.91 s, max 44.0 s |
| background flush work | 0 | 3,765 flushes, 2,362.5 s, mean 0.63 s |
| WAL high-water / RSS peak | 496 MiB / 3,546 MB | 1,007 MiB / 3,415 MB |
| `database is locked` / `payload reconstruct FAILED` / `BLOCK_INCOMPLETE` | 0/0/0 | 0/0/0 |

So M4's mechanism half passed on mainnet too — the flusher takes ~10 points of
wall clock off the block-accept path — and M4's throughput half says it does not
matter: +3.8% is noise, and the price is ~430 GB of extra WAL copying per 4 h.
**`-sqlwalflush` stays default 0.** The finding worth acting on is instead that
the cap checkpoint itself is the largest single cost in mainnet IBD (a third of
the wall clock off, a quarter on), with contention fully gone (`busy=0`,
388 skips handled by the mutex). Next levers, in order: `-sqlwalcap` sizing,
then moving the TRUNCATE out of the commit path so only a background actor pays
it, then the still-unmeasured PREPOP/insert-batch work.

**Not measured in December** (full list at the end of `profile/4h-results.md`):
`tip-defaults`, the `-webpauseibd=0` A/B, any `-debug=bench` mainnet split,
PREPOP (`POCKETDB_INSERT_PREPOP`), E4 step 0 counters, S6b, warm-cache steady
state. The December binaries are frozen (`bin/pocketcoind-tip`,
`bin/pocketcoin-cli-tip`) and the tree has moved on since (`972b0098` + comment
edits), so a leg that wants "the current tree" must rebuild first.

---

## 9. Status at Dec 15 02:30Z (session handoff)

**Done this session**: s2dv2 mechanism leg mined and PASS (`profile/s2dv2_leg_20261214.md`);
two new miners `profile/leg_stages.py` (per-stage accept split) and
`profile/leg_acceptfit.py` (per-transaction fit); **both mainnet 4 h legs run and
written up** in `profile/4h-results.md` (December section) with the flusher
verdict. Tags on `tawmaz/syncing_performance_optimization`: `rev1` → `445f7f2a`,
`rev2` → `1e704806`, `m4-mainnet-4h` → `5ab03af0`; the branch tip is the latest
`profile:` commit (see `git log`). **Update at 02:53Z: a third mainnet leg is running** —
`tipweb`, the same frozen binary and flag line as `tip` with only
`-webpauseibd=0`, window 02:53:02Z → ~06:53:02Z, to price S1's share of the
2.22x (protocol and pre-registered decision rule at the end of
`profile/4h-results.md`). The box is otherwise idle.

**Environment state to know before starting anything**
- `/root/.pocketcoin-test` currently holds the **`tipflush`** leg's datadir
  (main.sqlite3 5.79 GB). It is *not* a resume point for anything - the harness
  wipes it per scenario. `/root/.pocketcoin-test.saved-20261213` (18 GB,
  Nov-29-build sync) is still there and can be deleted if disk is wanted.
  `/root/.pocketcoin-test.pre-genesis-20261212` is untouched, as required.
- `/root/.pocketcoin-testnet` is dirty at height 1,754,242 (s2dv2 leg). Restore
  the frozen baseline with `/root/archives/restore_testnet.sh`
  (`testnet3_h1750549_20261214T0213Z.tar.gz`, ~6 min) before any testnet leg.
- Frozen measured binaries: `bin/pocketcoind-tip` / `bin/pocketcoin-cli-tip`
  (sha1 `f86e0f00` / `1872c2d0`), built from the `972b0098` tree. The tree has
  moved on (`37e7799f` is docs/profile only, so the binaries still match the
  code; rebuild if code changes).
- Launch only via `setsid nohup /root/run_leg.sh <bin> <tag> <secs> [overlay] >>/root/<tag>_runlog.txt 2>&1 </dev/null &`.
  Never build test binaries while a node is syncing; `-j5` or lower.

**Next, in priority order**
1. **PREPOP / insert-batch bench** (`POCKETDB_INSERT_PREPOP`,
   `src/test/pocketdb_insert_batch_tests.cpp`): the plan's top lever
   (per-tx insert 2.76 ms x 1.67 M tx ~ 77 min of a 115 min testnet window) is
   still unquantified. Needs a restored testnet datadir and a quiet machine.
2. **Cut the cap-checkpoint cost** now measured at 36.6% / 26.5% of the mainnet
   window: try a larger `-sqlwalcap` and/or a shape where the commit path never
   calls TRUNCATE (background actor owns it, commit path only arms it). Watch
   RSS: `-sqlwalcap` is a memory trade, and `dbcache=500` + `sqlcachesize=512`
   already peaked at 3.4-3.5 GB.
3. `-webpauseibd=0` mainnet A/B (prices S1's share of the 2.22x) and
   `tip-defaults`, both one-line changes in `profile/run-4h-test.sh`.
4. A short mainnet catch-up leg with `-debug=bench`, mined by
   `profile/leg_stages.py`, to test the testnet fit
   `ms/blk = 24.6 + 2.764 x payload_tx` against mainnet block mix - it should
   also explain why the December rate is not monotonic in height.
5. E4 step 0 counters (spec in section 4), then S6b.

**Standing correction**: testnet blk/min A/B is void (one live peer, 150-190
blk/min); judge testnet legs by counters. The mainnet 4 h pair is the only
throughput-valid experiment, and it is now complete.

**M4 third row — `tipweb`, complete 06:53:33Z: the S1 attribution.** Same frozen
binary, `tip`'s flag line plus `-webpauseibd=0`, so the web indexer ran through
every height inside the window (zero `pausing web indexing` lines,
`web.sqlite3` 192 KB → 61.5 MB). Window 02:53:02Z → 06:53:24Z, 14,422 s,
height **1,039,645** = **71.95 blk/s**, `died=0`.

- **−5.8% vs `tip` (76.37), inside the ±7% neutral band**, and **2.16x** vs
  `phase2` on matched height (≈6,657 s to 466,938, interpolated between the
  +6,609 s and +6,909 s heartbeats) against `tip`'s 2.22x and `phase2`'s 1.00x.
  So the 2.2x is the write path: deferring `web.*` out of the IBD window is worth
  a few percent, not the headline.
- The inline worker is not free, it just is not free in blk/s. **568 of 1,343 cap
  attempts (42%) degraded**: `truncate ret=5 (database is locked), passive ret=0
  (not an error), copied 130321 of 130321 frames, wal 536922552 -> 536922552` —
  the webpp write transaction holds the database, so TRUNCATE fails and the
  commit path settles for a passive checkpoint that does not truncate. The WAL
  peaked at **553 MiB against a 512 MB cap** and parked near 537 MB, i.e. the cap
  stopped being enforced; measured cap cost fell to 15.5% of the window only
  because fewer truncates completed. `busy=0`, which `tip` and `tipflush` both
  achieved, is unattainable with a second writer in the file. This is the S2/S6a
  contention story at a different layer, and it is the reason not to read −5.8%
  as "the worker is free".
- Unmeasured: the worker's lag. No RPC exposes the cursor and the worker logs
  nothing while running (two `WebPostProcessor` lines in 4 h), so "it kept up"
  rests on `web_db_bytes` growing steadily with no plateau. A cursor-vs-tip
  counter is a cheap prerequisite for any catch-up-after-sync claim.

Full write-up with the decision rule that was registered before launch:
`profile/4h-results.md` (`tipweb` section).

## 10. Mainnet accept-path split (Dec 15, 15:55–16:24Z) — the number section 4 was missing

All mainnet rows ran without `-debug=bench`, so until now the accept path had
only ever been split on testnet. `tipbench` (1,200 s, resumed at h=1,039,645,
`-debug=bench`) plus a `tipnobench` control (425 s, same datadir, no bench)
closed that. Full tables in `profile/4h-results.md`; the two findings that
change the plan:

1. **The payload insert is 74% of connect on mainnet** — `Accept SQLite`
   13.66 ms/blk of `Connect block` 18.47 ms/blk (35,084 blocks). Next largest
   items: `SQLite indexing` 10.82 (of which `IndexRatings` 3.35), `Checking
   rewards` 2.96, `Sanity checks` 2.14, `Consensus validation` 1.60.
2. **The testnet fit does not transfer.** Mainnet is
   `ms/blk = 2.42 + 1.093 × payload_tx` (mean 10.3 tx/blk) against testnet's
   `24.6 + 2.764 × payload_tx`: per-tx 2.5x cheaper, fixed part 10x cheaper.
   The per-tx term is still 82% of the insert on mainnet, so PREPOP/RowidWriter
   remains the right target — but its mainnet ceiling is ~11.3 ms/blk of an
   18.5 ms/blk connect path, not the testnet-sized number. Why testnet is dearer
   per tx is unestablished (block composition, restored-archive layout, cache
   warmth); use the testnet numbers as a shape model only.

Two cautions that go with those numbers: bench logging costs **8.9%** (control
leg, 31.28 vs 28.51 blk/s), and both legs ran **supply-bound** at 28–31 blk/s
that afternoon against 76–122 blk/s in the 4 h rows, with the same 11 peers and
the LAN peer up in both. Per-block stage costs are supply-independent, so the
ranking stands; the absolute ms/blk were measured with the write path idle-ish,
and neither leg is a throughput result.

## 11. PREPOP / RowidWriter bench (Dec 15, 18:00–18:30Z) — the plan's top lever, measured, and it does not pay

Section 10 put the payload insert at 74% of mainnet connect, and the plan's
answer to that was PREPOP plus the `RowidWriter`/`BatchWriter` shapes in
`src/test/pocketdb_insert_batch_tests.cpp`. That bench has now been run for the
first time.

**Setup.** No testnet restore is needed — `InsertBenchFixture` is a regtest
`TestingSetup` and each variant gets a fresh scratch DB built with the real
schema (`PocketDbMainMigration` + `CreateStructure`). Samples are 500 consecutive
mainnet blocks, h=1,070,000–1,070,499, dumped with `getblock <hash> 0` from the
synced test datadir into `profile/4h/samples-mainnet-1070000.txt` (4.5 MB, mean
4,644 B/block) — the same height range section 10 measured. Two depths:
`POCKETDB_INSERT_PREPOP=0` and `6595140`, the real `Registry` row count at
h≈1.09 M (read out of `main.sqlite3`: Registry 6,595,140; Transactions 3,889,125;
TxInputs 5,089,171; TxOutputs 10,121,334; Payload 882,353). Test binary rebuilt
first — the checked-in one predated `pocketdb_insert_batch_tests.cpp`.

**Results, µs per block (500 blocks, one round):**

| variant | depth 0 median | depth 0 p95 | depth 6.6 M median | depth 6.6 M p95 | depth 6.6 M max |
|---|---|---|---|---|---|
| `prod` (`TransactionRepository::InsertTransactions`, what ships) | **912** | 2,581 | **1,153** | 3,442 | 1,096,385 |
| `batch` (`BatchWriter`, 3.18x fewer statement runs) | 1,082 (+19%) | 3,307 | 1,441 (**+25%**) | 4,562 | 1,176,181 |
| `rowid` (`RowidWriter`, bound integers instead of descents) | 919 (+0.7%) | 2,557 | 1,246 (+8%) | 3,828 | 1,187,208 |

Statement runs per block: prod 129.75, batch 40.84, rowid 130.75.

**So: cutting statement runs 3.18x makes it 25% slower, and replacing Registry
descents with bound integers is a wash.** The premise behind PREPOP — that
statement count is the cost — is not supported at either depth. Index depth does
matter (median +26% from an empty Registry to 6.6 M rows), which is the part of
the hypothesis that survives.

**Why this is not a final verdict on the writers.** The harness reproduces only
~8% of the real per-block cost (1.15 ms median here vs the 13.66 ms/blk measured
in section 10), and the reasons are all in the same direction:

- The sample contains **zero payload rows and zero list rows** (`payload
  txs=0 list txs=0`), while the real DB holds 882,353 `Payload` rows (0.81 per
  height). The payload statement path is simply not exercised.
- Depth exists only in `Registry`. `Transactions`, `TxInputs`, `TxOutputs` hold
  6,640 / 8,776 / 15,865 rows in the scratch DB against 3.9 M / 5.1 M / 10.1 M
  in the real one, so the descents that dominate a synced node are shallow here.
- No concurrency: one writer, no webpp worker, no RPC readers, no WAL
  contention, no fsync competing with the checkpoint path.

The bench can therefore *rank* the shapes on identical payloads, and it does so
consistently at both depths — but it cannot predict the production delta, and
the writers are **test-only**: nothing outside `src/test/` references
`BatchWriter` or `RowidWriter`, and `validation.cpp` calls
`TransRepoInst.InsertTransactions` at all three call sites. There is no runtime
switch to A/B.

**Recommendation: do not ship either writer on this evidence.** If the insert is
still to be attacked, the decisive experiment is wiring one of them behind a flag
and running a 4 h mainnet A/B at production depth and contention — with the bench
extended first to payload-bearing samples and full depth in the other four
tables, so the offline number and the live number can be compared.

## 12. The webpp worker, measured (`tipwebbench`, Dec 15 20:29–20:59Z) — and the lag nobody could see

Leg: resumed datadir, `-webpauseibd=0 -debug=bench`, 1,801 s, h 1,087,977 →
1,121,473 (18.6 blk/s, `died=0`). The worker was verifiably inline (zero pause
lines) and processed **21,573 heights**. Log: `profile/4h/tipwebbench.debug.log.gz`.

### What S6b would remove, priced

| stage | heights | total | mean | median | p95 |
|---|---|---|---|---|---|
| `ProcessTags (Select)` ← main read-back | 3,269 | 1.33 s | 0.407 ms | 0.100 | 1.290 |
| `ProcessSearchContent (Select)` ← main read-back | 7,056 | 0.19 s | 0.027 ms | 0.010 | 0.030 |
| `ProcessTags (Prepare)` / `(Upsert)` | 3,269 | 0.07 / 2.14 s | 0.021 / 0.656 ms | | |
| `ProcessSearchContent (Prepare)` / `(Upsert)` | 7,056 | 0.22 / 0.56 s | 0.031 / 0.080 ms | | |
| **`ProcessNextHeight` (total)** | **21,573** | **546.62 s** | **25.34 ms** | 11.25 | 78.77 |

The read-back S6b's ring would replace is **1.52 s of 546.62 s = 0.28%** of the
worker's time. All instrumented DB work together is 4.5 s = 0.8%.

**Verdict: do not build the ring for that reason.** The input's *provenance* is
not this worker's cost.

### Two things the numbers do say

1. **~99% of the worker's time is unattributed** to any timer in the function, and
   the untimed part is not idle: `UpsertBarteronAccounts`/`UpsertBarteronOffers`
   (`WebPostProcessing.cpp:201-202`) run **outside** every bench timer and read
   `Chain` and `Transactions` out of `main` per height (`WebRepository.cpp:420+`)
   before writing `web.BarteronAccountTags`. So "the worker reads main" is bigger
   than the two Selects — but it is spread across uninstrumented statements, which
   is a different problem from where the data comes from.
2. **The worker's ceiling is ~12 heights/s, and the lag is enormous.** Cursor at
   stop: **296,173** against a chain at **1,121,473** — **825,300 heights behind**,
   and widening (21,573 processed while the chain advanced 33,496 in 30 min). At
   12 heights/s the backlog needs ~19 h to clear. This is not a pause artefact:
   zero pause lines, zero `chain changed ... retrying`, zero exceptions.

The lag was previously unmeasurable because nothing exposed the cursor. It does:
`web.sqlite3`'s `System` table (`Key`/`Value`, row `LastBlock`) — one `select`
away, which is also the cheap "lag counter" this plan has been asking for.
`profile/watch-4h.sh` now samples it as `web_cursor` / `web_lag` on every sample.

### Correction: 12 heights/s was starvation, not the worker's ceiling

The ~19 h catch-up estimate above assumed the 12 heights/s seen during IBD
persisted. It does not. Measured with the sync path removed entirely — same
datadir, node up with `-maxconnections=0` so the chain is frozen, worker
grinding its backlog with nothing else on the box:

**313,595 → 347,888 over 300 s = 114.3 heights/s**, stable across the window
(353,371 at stop).

So the worker runs **9.5x faster with the machine to itself**. Consequences:

- The 825,300-height backlog clears in **~2.0 h** after IBD, not 19 h. A fresh
  node using the default pause lands on a ~1.1 M-height backlog: **~2.7 h**.
  Alarming-sounding, but not a crisis.
- During IBD the worker gets **~10% of its isolated throughput**. That is the
  parallelism finding: the one component that is embarrassingly parallel — no
  `cs_main` writer, no single-writer constraint on the web file, independent
  rows — is the one being starved by the sync path.
- It also explains why running it inline costs only 5.8% (`tipweb`): a thread
  running at a tenth of its rate cannot slow much else down. The pause is
  protecting the sync path from a worker that is already mostly waiting.
- And it removes the last argument for S6b: the worker is not busy doing the
  work, it is waiting for something. Moving the data does not fix waiting.

Open question, now the interesting one: **what is it waiting for?** CPU
starvation against the script-check workers, I/O against `main.sqlite3`, or the
two `cs_main` acquisitions per height. `ProcessNextHeight` was only 30% busy
during the sync leg, which argues against CPU-bound-inside-the-function and for
scheduling or I/O. Settling it needs a measurement the current build cannot give
(no per-stage wall-clock outside the timers), so it is a code-change prerequisite,
not an experiment.

### What this means for the parallelism question

The worker is the one part of the pipeline that is *embarrassingly* parallel —
heights are independent rows, the web tables are reporting-only, and there is no
consensus reader. Yet it runs at 12 heights/s on a 10-core box while 825k heights
wait. That is a far bigger parallelism opportunity than anything on the connect
path, and unlike the connect path it has no `cs_main` or single-writer constraint
over the *web* file. The open question is whether 12 heights/s is intrinsic (per
height commit/fsync) or contention with the sync path; `ProcessNextHeight` is only
30% busy, so ~58 ms per height is spent outside the function, which points at
scheduling or I/O rather than the work itself.

## 13. Where the web indexer's time actually goes (`webpviso`, Dec 16 03:00-03:17Z)

The isolated leg (chain frozen with `-maxconnections=0`, worker grinding its own
backlog) with the eight new `ProcessNextHeight` timers. **130,417 heights at
144.9 heights/s, 100% occupancy** - the worker was busy every millisecond, which
is what makes this decomposition trustworthy.

| stage | total | mean | median | p95 | share |
|---|---|---|---|---|---|
| **`Write commit`** (`writeTx.Commit()`) | **856.30 s** | 6.566 ms | 3.730 | 13.68 | **95.2%** |
| `Read txn commit` | 13.25 s | 0.102 ms | 0.030 | 0.130 | 1.5% |
| `Barteron upserts` (read `Chain`/`Transactions` from main) | 8.80 s | 0.067 ms | 0.040 | 0.070 | 1.0% |
| `ProcessTags (Select)` | 3.89 s | 0.419 ms | 0.040 | 1.750 | 0.4% |
| `ProcessSearchContent (Select/Prepare/Upsert)`, `ProcessTags (Prepare/Upsert)` | 1.84 s | - | - | - | 0.2% |
| **`Pin identity`** (`ChainActive()`, the cs_main read) | **0.11 s** | 0.001 ms | 0.000 | 0.010 | **0.01%** |
| `Recheck after read` / `Recheck after write` | 0.00 s | 0.000 ms | 0.000 | 0.000 | 0.00% |
| `SetCurrentHeight`, `Write txn open`, `Read txn open` | 0.24 s | - | - | - | 0.03% |

### What this kills, and what it points at

- **S6b, the hand-off ring, is dead.** Everything it would remove - the two
  SELECTs from main and the two `cs_main` identity checks - is **1.4%** of the
  worker's time combined. The `cs_main` reads are 0.01%: uncontended, they cost
  nothing. There is no lock to bypass and no read to skip.
- **The barteron main-reads are 1.0%.** Also not worth a redesign.
- **95.2% is one thing: `writeTx.Commit()`.** One commit per height, and its
  median alone (3.73 ms) is 94% of a typical height's 3.98 ms median.

### What the commit cost is made of, and the one thing still unknown

`synchronous` is **1 (NORMAL)** for the whole run and **zero cap checkpoints
fired**, so this is not durability waiting and not our checkpoint path - it is
`sqlite3_exec("COMMIT TRANSACTION")` itself. The distribution matters:

| | value |
|---|---|
| minimum | **2.14 ms** |
| median | 3.73 ms |
| p90 / p99 | 11.56 / 22.81 ms |
| maximum | 2,410 ms |

**Even the cheapest commit in 130,417 costs 2.14 ms.** That floor is the
amortisable part: a commit that writes almost nothing still pays it. If the
remainder is proportional to the pages the height dirtied, batching several
heights into one transaction saves the floor per height and nothing else; if a
material part of the 3.73 ms median is also fixed, batching saves more. Only a
measurement settles it, and it is cheap: add a batch-size knob to the webpp
write phase, run the same isolated leg, compare heights/s.

That is the next change, and it is an architectural one in the sense that
matters here - it removes per-height work from a component that is otherwise
embarrassingly parallel, rather than tuning a buffer. Expected shape: the
backlog that clears in ~1.6 h today (825,300 heights at 144.9/s) clearing in
minutes if the floor dominates.

Caution carried forward: during IBD the worker still only managed ~12 heights/s
against this 144.9. Batching cuts the *number* of commits, so it also cuts the
worker's I/O footprint against the sync path - which is the plausible mechanism
for the IBD starvation - but that has to be re-measured under contention, not
assumed from this isolated number.
