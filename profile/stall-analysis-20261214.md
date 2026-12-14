# Leg stall / supply analysis (2026-12-14, derived from existing leg logs)

Tool: `/root/leg_stalls.py <tag|logfile.gz> <t0> <t1>` — per-block acceptance
cadence plus WAL-checkpoint correlation. Source of truth is **debug.log**, not
the console copy: `logging.cpp:62` does `setbuf(m_fileout, nullptr)`, so
debug.log writes are unbuffered and its timestamps are exact (stdout, which
feeds `<tag>_console.log`, is fully buffered when redirected — the numbers below
are identical from both, checked on all three legs).

## 1. Wall time is dominated by validation gaps, and they line up with WAL checkpoints

Every control leg (flusher **off**, `sqlwalcap=512`), own 3,600 s window:

| leg (window) | blk/min | stalls ≥2 s | stall time | % of window | cap checkpoints | cap ckpts finishing inside a stall | stall seconds up to that completion | % of window |
|---|---|---|---|---|---|---|---|---|
| S1c 08:10–09:10 | 182.4 | 196 | 1,807 s | 50.6% | 80 | **80/80** | 1,521 s | **42.6%** |
| S2b 09:29–10:29 | 153.7 | 228 | 1,700 s | 47.8% | 67 | **67/67** | 1,247 s | **35.1%** |
| S3b 10:44–11:44 | 168.4 | 225 | 1,652 s | 46.2% | 74 | **74/74** | 1,280 s | **35.8%** |

Every single cap checkpoint completes inside a validation gap, at a mean WAL size
of **540 MB** with a mean enclosing gap of **17–19 s**. I.e. a 512 MB WAL cap
checkpoint is a **~18 s synchronous stall on the block-accept path**, ~70 times
per hour, burning ~1,300–1,500 s of every 3,600 s window. That single fact also
explains the recurring RPC-freeze signature (25–30% of one-second RPC probes get
no answer while consensus advances): the same 18 s is spent holding `cs_main`.

For contrast, the 04:20Z **S2 leg (flusher ON)** in its first hour: **0 cap
checkpoints**, 9 `checkpoint (bg)`, checkpoint-attributable stall only **127 s =
3.7%** of the window. It ran at 29 blk/min only because that hour was
peer-starved (ping 48 s) — see §2.

## 2. …but throughput itself is set by peer supply, not by those stalls

Live probe of the running S2c leg (two `getnettotals` samplers, 2 s apart —
`getnettotals` does **not** take `cs_main`, so this does not perturb consensus;
script `/root/netprobe.sh <tag> <secs>`):

- inbound total ≈ **99 KB/s**, nearly continuous (48/59 samples > 60 KB per 2 s,
  only 5/59 idle);
- blocks arrive ≈ 35 KB average ⇒ ≈ **2.8 blocks/s ≈ 168 blk/min**, which is
  exactly the S3b leg rate (168.4) — arrival rate *is* the acceptance rate;
- peer state (`getpeerinfo`): 2 peers total — one inbound LAN node
  (`/Satoshi:0.23.0/`, 0.32 ms, but stuck at height 485,161 so it can serve
  nothing) and one outbound `/Satoshi:0.22.21/` at **116.203.219.28:36060**,
  tip 5,519,408, ping 0.85 s, `inflight = 16`;
- `MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16` (`net_processing.cpp:99`): at 0.85 s RTT
  16 in-flight permits ≈ 19 blk/s, far above the 2.8 blk/s seen ⇒ **the in-flight
  window is not the limiter — the peer's delivery rate is.**

Why checkpoints then cost *latency* but not throughput: the socket reader keeps
pulling bytes into the per-node receive buffer while the accept path is busy
(checkpoints/RPC freeze ⇒ queue grows; RSS peaks 3.7–3.9 GB partly reflect that
queue), so gaps get smoothed by buffering until TCP backpressure bites.

Supply options checked and rejected for now: the testnet fixed seed list
(`chainparamsseeds.h:34`, decoded: 94.156.128.149, 116.203.219.28,
157.90.228.34 on :36060) has **only one live node** — the other two are
port-closed/unreachable, and the leg's debug.log contains **zero** connection
attempts beyond it (post-restore addrman holds that one entry, and there are no
DNS seeds for testnet: `chainparams.cpp:316-322` is the copy-pasted signet
list). So one peer at ~99 KB/s is genuinely the whole testnet supply here.

## 3. S2c (11:59→12:59Z, flusher ON: `sqlwalflush=30`, `sqlwalflushcap=512`, cap still 512): the flusher has a defect

Final leg numbers in `profile/s2c_leg_20261214.md`. The leg is only usable up to
**12:34:30Z** (2,058 s): at 12:34:51Z `ConnectTip` hit the pre-existing `BLOCK_INCOMPLETE`
path for block `da7948a0…` (height 1,753,683 — its social payload was never relayed to us by
the single live peer) and the tip then sat at 1,753,682 for the remaining 25 min.

| metric | controls (S1c/S2b/S3b, flusher off) | S2c clean window |
|---|---|---|
| `WAL checkpoint (cap)` events | 67–80 | **0** (as designed) |
| checkpoint-attributed stall | 35–43% of window | **7.6%** (as designed) |
| `WAL checkpoint (bg)` completed / busy | – / – | **9 completed / 24 busy** (16 / 44 whole window) |
| WAL size sampled every 5 min | ≤540 MB always | 11 MB → 1.09 GB → 0.38 GB → 1.12 GB → 2.85 GB → 6.98 GB (peak 3.92 GB clean, 7.95 GB whole window) |
| msghand CPU | 71.6 / 85.7 / 82.0 ms/blk | **113.6 ms/blk** |
| blk/min | 182 / 154 / 168 | 91 (peer delivered ~76 KB/s at 12:05 per `netprobe`) |
| RPC unanswered | 18/56, 17/52, 14/55 | 6/34 |
| RSS | 3.7–3.9 GB | 3.34 GB |

Same starting height (1,750,550) as every other leg, so the per-block CPU numbers
are directly comparable: **the flusher made the per-block work ~33–59% more
expensive** — the checkpoint work was not removed, it was moved to a connection
that mostly loses the lock race and re-pays it.

Why the *commit path* never sees BUSY but the *background thread* almost always
does: from `debug_leg_*.log.gz` greps, the cap checkpoint completed **97/97,
80/80, 83/83 with zero busy events**, because it runs on the writing connection
immediately after its own commit — no reader pinned, no writer active. That is
also why it is paid synchronously. The bg flusher checkpoints from a *different*
connection while the main connection is mid-transaction, so it loses the race
(24 busy / 9 completed in the clean window, 44 / 16 over the whole leg). Any fix
must exploit the quiet window
*right after a commit*, not a fixed 30 s timer.

Mechanism, from `WalController.cpp:85-95` + `SQLiteDatabase.cpp:702-756`: the
worker wakes every 30 s, and only when WAL ≥ 512 MB calls
`runCheckpoint("bg")` = `wal_checkpoint(TRUNCATE)`. TRUNCATE needs *no* readers
and no active writer, which during continuous IBD it rarely gets — 24 BUSY vs 9
successes. The BUSY path falls back to `PASSIVE`, which **does** copy the frames
into the DB (`passive ret=0`, e.g. `wal 7,504,637,712 -> 7,538,166`), but it
**cannot reset the WAL write pointer**, so the WAL *file* high-water keeps
climbing — only TRUNCATE/RESTART does that. Over this leg the file reached
**7.95 GB** where the controls are pinned at ~520 MB by the cap. With the
commit-path cap checkpoint suppressed by `SetBackgroundCheckpointOwner(true)`
there is no backstop at all. A multi-GB WAL plus a 23.5 GB `main.sqlite3` working
set is exactly what makes every subsequent read/write pass more
expensive — hence the CPU regression.

The 04:20Z S2 leg looked healthy (peak ~975 MB, 20 completed / 14 busy) only
because it ran peer-starved at 29 blk/min: less WAL written per second, more
quiet windows for TRUNCATE.

### Fix to run as S2d (not yet implemented)
1. Worker should not rely on TRUNCATE alone: try `PASSIVE` every cycle
   (incremental, never blocks either side, keeps frames flowing into the DB) and
   `TRUNCATE` opportunistically; retry within the cycle until the WAL is below a
   low-water mark or a bounded number of attempts.
2. Add a hard backstop on the commit path: while the bg owner flag is set, still
   checkpoint if the WAL exceeds a *hard* limit (e.g. 2×`sqlwalcap`, or 2 GB),
   so a stuck flusher can never balloon the WAL. This keeps the S2 promise (no
   18 s stall in the common case) without the unbounded-growth failure mode.
3. Tests: extend `src/test/pocketdb_wal_checkpoint_tests.cpp` with (a) a pinned
   reader forcing TRUNCATE-BUSY, asserting the WAL stays bounded across N
   cycles; (b) the commit-path backstop firing when the flusher is alive but
   ineffective; (c) sole-owner handover unchanged.


## 4. What this means for the plan

1. **blk/min is capped at ~168 right now** by one peer's upload. Any leg that
   compares throughput is measuring the peer. This is now quantified, not
   assumed: mechanism counters (checkpoint attribution above, bg/cap counters,
   msghand CPU, stall seconds) are the only honest A/B metrics until supply
   changes.
2. **S2 (bg WAL flusher) does remove the synchronous checkpoint stalls** — 1.6%
   of the window attributed vs 35–43% in the controls — but as implemented it is
   **not shippable**: it cannot TRUNCATE during continuous IBD, the WAL balloons
   to multiple GB, and per-block CPU rises ~45% (§3). S2d (bounded retry +
   commit-path hard backstop) is now the highest-priority code item, ahead of
   S4.
3. **Accept-path work (S4, S6a) still pays, but only against the *ceiling*.**
   Accept wall is ~200–330 ms/blk (≈ 3–5 blk/s = 180–300 blk/min single-thread),
   and history shows ~340–400 blk/min when a peer could feed that. Halving the
   accept wall is what turns a good connection into 600–800 blk/min (~3 days of
   catch-up instead of ~7–15).
4. **Ops lever for catch-up (no code):** supply, not code, decides the current
   ETA — at 168 blk/min the remaining 3.77M blocks take ~16 days. Options are a
   better-connected testnet peer (the two dead seeds are worth pinging again
   later) or a blocks-file bootstrap from an up-to-date node. Flagging it here
   because no amount of accept-path optimization changes 168 blk/min today.
5. Do **not** raise `MAX_BLOCKS_IN_TRANSIT_PER_PEER` on the strength of these
   numbers. The 16 slots are always full and the peer streams continuously at
   ~99 KB/s, which points at its delivery/bandwidth rate, not at our request
   window — a deeper window would only lengthen the queue. Worth revisiting if a
   second healthy peer shows up (then per-peer window and peer count are the
   knobs to A/B together).
