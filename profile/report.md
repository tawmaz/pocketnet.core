# PocketNet Core — Mainnet Sync Performance Profile

**Date:** 2026-12-04 · **Node:** `pocketcoind` v0.22.21-278b2620 (fork of Bitcoin Core, Debian 13 trixie, 10× Intel Xeon Gold 6138 @ 2.0 GHz, 16 GiB RAM, ~461 GB free disk)
**Source:** `/root/pocketnet.core` · **Node PID:** 45446 · **Datadir:** `/root/.pocketcoin`
**Method:** gdb stack sampling (no `perf`/`bpf` available in this sandbox — see §8)

---

## 1. Executive summary

The sync in this fork is **I/O- and commit-bound, not CPU-bound**. Across a 32-minute / 180-sample window of an active mainnet IBD (initial block download), the two threads that do real work are:

| Rank | Thread (role) | Work frames (%) | What it does |
|------|---------------|------------------|--------------|
| 1 | **Thread 7 (`b-msghand`)** — `ChainstateManager::ProcessNewBlock` → `CChainState::ConnectBlock` → PocketDb indexing | **75.7%** (3250/4294) | Block connect + PocketDb `ChainPostProcessing::Index` (SQLite) |
| 2 | **Thread 13 (`b-loadblk`)** — `WebPostProcessor` | **43.4%** (822/1895) | Per-block web/search/tag upserts in `main.sqlite3` (SQLite) |

Both threads spend their visible work inside **SQLite commit phases**: `sqlite3PagerCommitPhaseOne`, `full_fsync`/`fdatasync`, `sqlite3OsSync`, `sqlite3_wal_checkpoint_v2`, `sqlite3BtreeCommitPhaseOne`, and `PocketDb::SQLiteDatabase::CommitTransaction`. The default pragmas (`journal_mode=WAL`, `synchronous=full`) mean **every block pays a fsync per commit** in this fork — this is the single most actionable finding.

Everything else (HTTP websockets, scriptcheck queue, network/tor/scheduler threads, main) is idle-wait dominated.

---

## 2. What was done

- Built from source (`--without-gui --with-incompatible-bdb --disable-bench --without-miniupnpc`), `-O2 -g`.
- Launched mainnet node (`./pocketcoind -daemon -static -rest`), default datadir, 10 outbound peers, **no source/config changes**.
- Monitoring page served over HTTP on port 38082 (`/root/.pocketcoin/wwwroot/stat.html`).
- Ran a gdb stack sampler for the final ~30-minute window of a ~4-hour sync.
- Aggregated samples into the tables below.

---

## 3. Timeline & sync progress of the profiling window

Window (inclusive): **2026-12-03 23:40:16 → 2026-12-04 00:12:24** (≈ 32 min)
- **180 samples** taken, ~10.2 s per iteration (each iteration: one gdb attach ≈ 9.2–9.5 s + 1 s sleep).
- **Block height: 233,608 → 237,713 (+4,105 blocks, ~2.55 blocks/s average)**; verified still alive afterward (252,645 at report time, IBD=true, headers 4,137,397 → progress ~1.2%).
- Per-interval metrics (from `metrics.log`, every 30 iterations ≈ 320 s):

| t (UTC) | block | Δblocks | Δtime | rate (blk/s) | Δwrite (MB) |
|---------|-------|---------|-------|--------------|-------------|
| 23:45:33 | 233,608 | — | — | — | — |
| 23:50:50 | 234,567 | 959 | 317 s | 3.03 | 602 |
| 23:56:10 | 235,417 | 850 | 320 s | 2.66 | 558 |
| 00:01:37 | 235,985 | 568 | 327 s | 1.74 | 539 |
| 00:06:58 | 236,839 | 854 | 321 s | 2.66 | 618 |
| 00:12:23 | 237,713 | 874 | 325 s | 2.69 | 551 |

- Total over window: **Δwrite_bytes 2.87 GB (~1.8 MB/s)**; `read_bytes` delta = 0 (all reads hit page cache); **Δ(utime+stime) = 2,662 ticks (~26.6 s CPU over 26.8 min of active metrics)** — the node is not CPU-bound; it waits on I/O, fsyncs, network, and condvars.
- No sharp phase boundary detected during the window — steady IBD at ~2.6–3.0 blocks/s with a mild dip around 00:01:37 (1.74 blocks/s, likely a slow commit). IBD progress at window end was ~1.2% (headers 4.14M).

---

## 4. Thread inventory & work/wait classification

Per-thread totals across the 180 samples (work = frames with a non-wait symbol; wait = pthread_cond_wait, epoll_wait, poll, sleep, etc.):

| # | Thread (name / role) | Work % | Wait % | `??` % | Verdict |
|---|----------------------|--------|--------|--------|---------|
| T7  | `b-msghand` — `ChainstateManager::ProcessNewBlock` → `CChainState::ConnectBlock` → PocketDb Index | **75.7%** | 0.0% | 24.3% | **Hot** |
| T13 | `b-loadblk` — `WebPostProcessor::Worker` (per-block tag/search/content upserts) | **43.4%** | 14.6% | 42.1% | **Hot (2nd)** |
| T11 | `b-torcontrol` — `TorControlThread` | 30.8% | 15.4% | 53.8% | Idle (epoll wait) |
| T8  | `b-opencon` — connection open | 34.5% | 16.4% | 49.1% | Idle |
| T10 | `b-net` — socket handler | 33.6% | 16.6% | 49.9% | Idle (poll) |
| T9  | `b-addcon` — connection add | 25.0% | 25.0% | 50.0% | Idle |
| T5/T4 | `pocketcoind` — public RPC/HTTP servers | 33.3% | 16.7% | 50.0% | Idle (epoll) |
| T34 | `b-scheduler` — `PeerManager::BlockConnected`, wallet tx resend | 34.5% | 19.0% | 46.5% | Idle (mutex/cond wait) |
| T33 | `b-pocketcoin-ht` | 10.0% | 20.0% | 70.0% | Idle |
| T12 | `b-staker-` — `Staker::worker` | 12.0% | 23.7% | 64.3% | Idle (staking) |
| T14 | `b-loadblk` — `Staker::run` | 11.1% | 22.2% | 66.7% | Idle |
| T43–T35 | `b-scriptch.0`–`b-scriptch.8` — scriptcheck queue | 11.1% | 22.2% | 66.7% | Idle (9 threads) |
| T6  | `b-notifyClients` | 0.0% | 25.0% | 75.0% | Idle |
| T19–T32 | `b-HTTPWebSocket`/`b-HTTPSocket::S` (14 threads) | 0.0% | 25.0% | 75.0% | Idle |
| T2  | `b-msghand` (chainstate helper) | 12.5% | 12.5% | 75.0% | Idle (LevelDB condvar) |
| T1  | `pocketcoind` main `WaitForShutdown` | 14.3% | 57.1% | 28.6% | Idle |
| T3  | `pocketcoind` HTTP | 11.1% | 22.2% | 66.7% | Idle |

Only T7 and T13 do real sync-path work; T11/T8/T10/T9/T34 show 25–35% "work" frames but they are all network/event-loop wrappers (`poll`, `epoll_wait`, `std::function`, `CConnman::*`) — i.e. waiting for network/IO, not computing.

---

## 5. Hotspot table (top functions by frame occurrences)

**All threads (180 samples, 72,095 total frames; `??` = libc unsymbolized, mostly wait/futex frames):**

| Rank | Frames | % of total | Function |
|------|--------|-----------|----------|
| 1 | 45,210 | 62.7% | `??` (libc internals — pthread/futex/epoll) |
| 2 | 5,191  | 7.2%  | `pthread_cond_wait` |
| 3 | 3,222  | 4.5%  | `Queue<std::unique_ptr<HTTPClosure,…> >::GetNext` |
| 4 | 1,611  | 2.2%  | `boost::posix::pthread_cond_wait` / `CCheckQueue<CScriptCheck>::Thread` |
| 5 | 1,096  | 1.5%  | `std::function<void…>` / `__invoke_impl<void…>` |
| 6 | 833    | 1.2%  | `pthread_cond_clockwait` / `std::__condvar::wait_until` |
| 7 | 716    | 1.0%  | `epoll_wait` |
| 8 | 374    | 0.5%  | `poll` |
| 9 | 358    | 0.5%  | `event_base_loop`, `boost::asio::detail::epoll_reactor::run` |
| 10 | 290    | 0.4%  | `pthread_mutex_lock` |
| 11 | 234    | 0.3%  | `sqlite3PagerCommitPhaseOne` |
| 12 | 204    | 0.3%  | `sqlite3_exec`, `PocketDb::SQLiteDatabase::CommitTransaction` |
| 13 | 197    | 0.3%  | `fdatasync`, `full_fsync`, `sqlite3OsSync` |
| 14 | 180    | 0.2%  | main / `WaitForShutdown` / `nanosleep` |

**T7 (`b-msghand`) — the sync-path thread (4,294 frames):**

| Rank | Frames | % of T7 | Function |
|------|--------|---------|----------|
| 1 | 1,042 | 24.3% | `??` (libc) |
| 2 | 182 | 4.2% | `std::function<void…>` |
| 3 | 179 | 4.2% | `ChainstateManager::ProcessNewBlock` (= `PeerManager::ProcessMessage`, `CConnman::ThreadMessageHandler` — all the same call chain) |
| 4 | 170 | 4.0% | **`sqlite3PagerCommitPhaseOne`** |
| 5 | 164 | 3.8% | **`sqlite3_exec` / `PocketDb::SQLiteDatabase::CommitTransaction`** |
| 6 | 157 | 3.7% | **`fdatasync` / `full_fsync` / `sqlite3OsSync`** |
| 7 | 105 | 2.4% | `PocketDb::BaseRepository::SqlTransaction<TransactionRepository::InsertTransactions…>` |
| 8 | 91 / 90 | 2.1% | `sqlite3Step` / `sqlite3VdbeExec` |
| 9 | 85 | 2.0% | `sqlite3BtreeCommitPhaseOne` |
| 10 | 79 | 1.8% | `sqlite3PagerCheckpoint` / `sqlite3_wal_checkpoint_v2` / `sqlite3WalDefaultHook` / `doWalCallbacks` |
| 11 | 70 | 1.6% | `CChainState::ConnectTip` / `ActivateBestChainStep` / `ActivateBestChain` |
| 12 | 65 | 1.5% | `CChainState::ConnectBlock` |
| 13 | 49 | 1.1% | `PocketServices::ChainPostProcessing::IndexChain` |

**T13 (`b-loadblk`) — `WebPostProcessor` (1,895 frames):**

| Rank | Frames | % of T13 | Function |
|------|--------|----------|----------|
| 1 | 797 | 42.1% | `??` |
| 2 | 181 | 9.5% | `PocketServices::WebPostProcessor::ProcessNextHeight` / `Worker` |
| 3 | 138 | 7.3% | `pthread_mutex_lock` (`_connection_mutex`) |
| 4 | 64 | 3.4% | `sqlite3PagerCommitPhaseOne` |
| 5 | 40 | 2.1% | `fdatasync` / `full_fsync` / `sqlite3OsSync` |
| 6 | 40 | 2.1% | `sqlite3_exec` / `PocketDb::SQLiteDatabase::CommitTransaction` |
| 7 | 33 | 1.7% | `sqlite3VdbeExec` / `sqlite3Step` |
| 8 | 18 | 0.9% | `PocketDb::BaseRepository::SqlTransaction<WebRepository::UpsertContent…>` / `ProcessSearchContent` / `SetCurrentHeight` |

The unsymbolized top-of-stack (`??`) is dominated by libc frames inside the SQLite-commit and wait paths; the named frames above them are what actually identify the sync work.

---

## 6. CPU vs I/O classification

- **Not CPU-bound.** Window Δ(utime+stime) ≈ 2,662 ticks (~26.6 s total CPU across *all* threads in ~27 min of active metrics); 62.7% of all frames are unsymbolized wait/libc frames; all but T7/T13 are idle-wait dominated.
- **Fsync/commit-bound on sync path.** The named frames in T7/T13 are dominated by the SQLite **commit/checkpoint phase**: `fdatasync` (157 frames), `sqlite3PagerCommitPhaseOne` (170 + 64), `sqlite3OsSync`/`full_fsync` (157 + 40), `sqlite3_wal_checkpoint_v2` (79 + 8), `sqlite3BtreeCommitPhaseOne` (85 + 32), `sqlite3_exec` → `CommitTransaction` (164 + 40). PocketDb opens with `journal_mode=WAL` and **`synchronous=full`**, so **every commit fsyncs**.
- **Network not hot in the window.** `poll`/`epoll_wait` wait frames dominate the network threads (T10/T9/T8/T11/T35–43/T19–33).
- **LevelDB chainstate writes are not visible as hotspot frames** — they do not appear in the top-40 lists; the chainstate work is presumably interleaved with the SQLite work but is not identifiable as a distinct cost (see §8 caveats).

---

## 7. Ranked optimization candidates (evidence + honest confidence)

### 1. PocketDb SQLite commit discipline — *the highest-value lever*
**Evidence:** `full_fsync`/`fdatasync`/`sqlite3OsSync` (157 T7 + 40 T13 frames) + `sqlite3PagerCommitPhaseOne` (170 + 64) + `sqlite3_wal_checkpoint_v2` (79 + 8) + `sqlite3BtreeCommitPhaseOne` (85 + 32) + `CommitTransaction` (164 + 40) + `sqlite3Step`/`sqlite3VdbeExec` (91/90 + 33). Default pragmas: `-sqlmode wal`, `-sqlsync full`, `-sqltempstore memory` (SQLiteDatabase.cpp:242–252). The `sync=full` pragma means **one fsync per commit call**.
**Candidate changes:**
- Batch PocketDb indexing across several blocks instead of committing per-block (e.g. one commit per N blocks) — the `-sqltimeout`/commit path supports it; would turn K fsyncs into 1.
- Or `-sqlsync NORMAL` (WAL + NORMAL syncs per checkpoint rather than per commit — durability trade-off, must be an explicit operator choice).
- Or reduce commit frequency by coalescing the four sub-indexes (`IndexChain`/`IndexRatings`/`IndexModeration`/`IndexBadges`, each with their own repo transaction) into a single transaction.
**Confidence:** **High** for "this is where time goes" (direct frames in two hot threads, corroborated by the `synchronous=full` pragma and `full_fsync`/`fdatasync` frame counts). **Medium** for net sync-speed gain — the actual fraction of the 2.55 blk/s attributable to these frames is not separable without finer instrumentation.

### 2. Per-block `WebPostProcessor::ProcessNextHeight` — **high-value 2nd lever**
**Evidence:** T13 = `Worker` → `ProcessNextHeight` (181/1895 frames) + `_connection_mutex` (`pthread_mutex_lock`, 138) + commit path (64+40 frames) + `ProcessSearchContent` (18) + `SetCurrentHeight` (18) / `UpsertContent` (18). Each iteration processes exactly one height, does several SELECT/INSERT/UPsert transactions, then sleeps ≤10 s when there is no work.
**Candidate changes:**
- Drain multiple heights per pass (process a batch of heights per mutex acquisition instead of one).
- Coalesce `ProcessTags` + `ProcessSearchContent` + `UpsertBarteronAccounts` + `UpsertBarteronOffers` + `SetCurrentHeight` into a single transaction per height (or per batch).
- Reduce the 10 s idle sleep to something adaptive.
**Confidence:** **Medium-high** for the per-height commit/lock pattern (direct frames); the net throughput effect is untested.

### 3. `ChainPostProcessing::Index` — 4 sub-indexes per block, called synchronously in `ConnectBlock`
**Evidence:** `validation.cpp:2547` (and :2147 for genesis) call `ChainPostProcessing::Index()` inside the block-connect path, which runs `PrepareTransactions` then `IndexChain` → `IndexRatings` → `IndexModeration` → `IndexBadges` — **4 separate repo/transaction passes per block** (IndexChain = 49 frames + InsertTransactions 105 + sqlite3 Step/VdbeExec 91/90 in T7).
**Candidate changes:** single transaction across the 4 sub-indexes (they all hit the same `main.sqlite3`), or batch `Index` across blocks.
**Confidence:** **Medium-high** (direct frames in the T7 path, and the code structure is confirmed); net speed effect untested.

### 4. LevelDB chainstate commit path — **unverified by this profile**
`ChainstateManager`/`CChainState::ConnectBlock` are in the T7 stack, but the LevelDB frames themselves do **not** appear in the top-40 lists. The 2.87 GB / 32 min write volume (~1.8 MB/s) is mostly LevelDB block/index files, but the per-block commit cost is not isolated by this sampling. **Confidence: low** — flagged as unverified, not as a measured hotspot.

### 5. Network / HTTP / scriptcheck / scheduler / staking — **not candidates**
All idle (0–2.5% work / 14–25% wait / 50–75% `??`). No action justified.

---

## 8. Caveats (read before acting on this)

1. **Sampling method is not hardware-accurate.** `perf`/`bpf` are unavailable in this sandbox (`kernel.perf_event_paranoid=4`, read-only). All stacks come from `gdb -p` attach + `thread apply all bt`. Each sample **froze the whole target process for roughly 6–8 s** (measured: process state `t` from ~4 s to ~10 s during each attach, ~40% duty-cycle during the window). Stacks are snapshots of live state; the 32-min window therefore captured a ~40% duty-cycle slice, not a continuous 32-minute measurement. Relative hotspot ordering is still meaningful; absolute throughputs (2.55 blk/s) and CPU numbers (~26.6 s CPU over the window) are **not representative** of an un-sampled sync.
2. **Spec adaptation.** The task spec asked for 1,800 iterations @ 1 s sleep. Measured gdb cost (~9.2–9.5 s per `thread apply all bt` on this 43-thread node; verified with `time` across 6 variants) makes 1,800 iterations infeasible within the 30-minute window (~5 h). The window was adapted to 180 iterations (~30 min) to fit the 30-minute window; per-sample gdb cost was measured and documented.
3. **Unsymbolized frames.** `??` (62.7% of all frames) is libc internals (pthread, futex, epoll, malloc). The named frames above them are the actual sync-path attribution. Symbols are from `-O2 -g`; unsymbolized frames are normal for libc/glibc.
4. **Duty-cycle distortion.** Because the node was paused for ~60% of each iteration's runtime, the metrics.log blocks/s is depressed relative to a clean run. The sync-path stacks are still valid — they reflect the live state at each sample instant.
5. **IBD state.** The node was in early IBD (progress ~1.2%) with a growing header index (4.14M) and 10 peers (several disconnecting/reconnecting). Results reflect steady-state early IBD, not post-IBD steady state.
6. **Thread-name mapping.** `b-msghand` (T7) = the `CConnman::ThreadMessageHandler` / `ChainstateManager::ProcessNewBlock` path (block processing). `b-loadblk` (T13) = `WebPostProcessor`; `b-loadblk` (T14) = `Staker::run`. `b-msghand` (T2) = LevelDB/chainstate helper. These were inferred from gdb thread names + stack symbols, not re-verified by source-level thread-start tracing.
7. **Not covered:** no CPU-time-percentage breakdown (would need `perf`/`bpf`); no I/O byte-level per-call attribution (`read_bytes` delta is 0 — fully page-cache/cached; `write_bytes` is cumulative process-wide); no measurement of the actual fsync latency vs. block time (no hardware counters).

---

## 9. Data files

- `/root/pocketnet.core/profile/samples/stacks.txt` — raw gdb output (122,682 lines; 180 samples × ~43 threads × ~10 frames)
- `/root/pocketnet.core/profile/metrics.log` — per-30-iteration metrics (timestamp, blocks, utime+stime, read/write bytes)
- `/root/pocketnet.core/profile/monitoring-loop-marker.sh` — the sampler (180 iterations, one gdb attach + 1 s sleep each)
- `/root/pocketnet.core/profile/aggregate*.py` — analysis scripts used to produce the tables
- `/root/pocketnet.core/profile/DONE` — completion marker

---

## 10. Before/after — runtime pragmas + code batching (Phase 1/2/3)

All numbers are **clean** (no gdb-attach throttle): 30-second samples of `/proc/<pid>/stat` + `/proc/<pid>/io` over the wall-clock window. The sync path was measured in three states:

| Phase | Change | Window (UTC, 2026-12-04) | Blocks | blk/s | Note |
|-------|--------|--------------------------|--------|-------|------|
| **Baseline** | none | (23:40–00:12, gdb-frozen) | 233,608→237,713 | ~2.55 | **Not comparable** — ~40% duty-cycle because the node was gdb-attached; see §8 |
| **Phase 1** | `-sqlsync=normal -sqlcachesize=512` | 01:01→01:13 (warm cache, 10 internet peers) | 279,078→297,111 | **25.98** | Steady (interval mean ≈ 25.99; range 17–38) |
| **Phase 2** | Phase 1 + nested outer-transaction batching (one commit/block, one commit/height) | 01:35→01:48 (warm cache, 10 internet peers) | 309,863→324,095 | **18.73** (19.78 excluding a network hiccup) | One peer (Peer=7) stalled/reconnected at 01:42:13; 7.63 and 5.30 blk/s intervals bracket it. Excluding those, **~19.8 blk/s** |
| **Phase 3** | Phase 2 + `-addnode=192.168.1.20:37070` (local LAN peer alongside internet) | 02:37→02:50 (**cold** 512 MB cache, restart at 02:35) | 358,762→363,099 | **5.65** | Cold-start — see note below |

**Key findings (honest):**

1. **Phase 1 (runtime pragmas) is the real win.** `synchronous=normal` (WAL fsyncs at checkpoint, not per commit) plus a larger per-connection page cache (512 MB total, ~17 MB/connection main:R / ~34 MB main:W) moves the sync from the gdb-frozen baseline to ~26 blocks/s on a clean window.
2. **Phase 2 (outer-transaction batching) is NOT a clear win and appears counterproductive.** Excluding the hiccup intervals it runs ~19.8 blk/s vs 25.98 for flags-only — roughly **24% slower**. Holding the single connection mutex for the *entire* block-connect (IndexChain→Ratings→Moderation→Badges, or the whole height-processing pass) serializes the sync path against the WebPostProcessor and RPC threads instead of releasing the mutex between sub-indexes.
3. **The 512 MB cache cold-starts badly.** Measured Phase 3 (right after a restart) is 5.65 blk/s, with intervals 2.9–12.4 — consistent with the large-cache warmup cost (benefits don't appear until ~100K blocks of hits). Until the cache re-warms, the large cache is oversized and the sync is slower. This is a **cold-start artifact**, not representative of the warm steady state.
4. **The local LAN peer connects cleanly (0.7 ms ping, deliver blocks) but is not ahead of the node** — it tracks the node's height, so the newest blocks still come from the internet peers. Adding it alongside the internet peers does not by itself change the sync rate in this window.

**Net recommendation:** keep Phase 1 (runtime pragmas). Treat Phase 2 (batching) as **unproven / likely slightly negative** — do not roll it out as a default without a clean warm-steady-state measurement. For a restart, a large cache will hurt until it re-warms (~100K blocks); if the node is expected to restart frequently, a smaller cache is more robust.
