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
