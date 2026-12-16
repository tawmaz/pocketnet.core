# The sync bottleneck is WAL-checkpoint stalls, not supply or churn

**Date:** 2026-12-16 · **Status:** mechanism measured; **the "recoverable tax"
hypothesis was REFUTED by experiment** — see "Confirmation" below. The TRUNCATE
stalls are real but are NOT a throughput tax that can be removed; the capped-WAL
regime is a net-positive equilibrium.

## The question

The node synced at 13–27 blk/s while peers at tip (including a LAN peer,
.20) were available and b-msghand looked idle. Churn (WAN stall-disconnects)
was the obvious suspect. It is not — and neither is peer delivery.

## What is ruled out (measured)

- **Churn is not the limiter.** Stall-disconnects are ~12 min apart (WAN
  peers only), 18 total in the log. .20 (LAN, at tip) is never disconnected.
- **.20 is fully eligible to feed.** services `0x409` = NODE_NETWORK +
  NODE_WITNESS + NODE_NETWORK_LIMITED. The `m_limited_node` gate is
  `(!NODE_NETWORK) && NODE_NETWORK_LIMITED` → **false** for .20 (it does
  advertise NODE_NETWORK). .20 is an `-addnode` outbound connection →
  `fPreferredDownload = true` → `fFetch = true`. The IBD request gate
  `(fFetch && !m_limited_node)` is **open** for .20. The node may and does
  request from it.
- **The node is not CPU-starved.** b-msghand runs at ~30% (multi-sample),
  not the 0% a single sample showed (that was an inter-burst idle gap).

## The actual mechanism: TRUNCATE checkpoints block the connect thread

Step 2a moved the WAL cap TRUNCATE out of `cs_main` (so RPC stays alive —
the 145x liveness win), but the TRUNCATE still runs **on the connect thread**
at block boundaries. The log shows what that costs:

```
20:25:47  WAL checkpoint (cap) completed: wal 537058512 -> 0 in 8.616 s
20:26:11  ... in 4.262 s
20:26:39  ... in 2.665 s
20:27:13  ... in 9.057 s
20:27:31  ... in 3.603 s
```

- The WAL fills to the 512 MB cap every **~24 s** (at ~21 MB/s of WAL writes).
- Each TRUNCATE copies that 512 MB into the DB file, **blocking the connect
  thread for 2.6–9.1 s** — during which **zero blocks connect**. These are the
  "0 blk/s" moments.
- Over the ~104 s span above: **28.3 s in checkpoints = 27% of wall clock.**
- Stable rate 21 blk/s. Removing a ~25% stall tax implies a no-stall ceiling
  of ~28 blk/s — consistent with the insert-path ceiling below.

## Root cause: write amplification (~1 MB of WAL per ~5 KB block)

~21 MB/s of WAL ÷ 21 blk/s ≈ **1.1 MB of WAL per block** — a ~200x
amplification of the ~5 KB block. Each block's insert touches `Transactions`,
`TxInputs`, `TxOutputs`, `Registry`, `Chain` **plus their 44 secondary
indexes**, dirtying hundreds of pages that WAL must record. That amplification
is what fills the 512 MB cap every ~24 s and drives the checkpoint cadence.

It compounds with the separately-measured **slow-datadir insert cost**
(`Accept SQLite` 13.66 ms/blk fresh → 32.48 ms/blk after write-history
accumulates, the `db-optimization-handoff.md` addendum): per-block insert
work alone ceilings at ~31 blk/s in the slow state, and the ~25% checkpoint
tax brings the effective rate to ~21–23 blk/s. Both taxes are on the serial
connect path; .20 delivers faster than either allows the node to consume.

## Implications for the levers

| Lever | Effect on the ~25% tax |
|---|---|
| P2P constants (`BLOCK_STALLING_TIMEOUT` 2→60, `MAX_BLOCKS_IN_TRANSIT_PER_PEER` 16→64) | **None on throughput.** They aid WAN-peer stability/burst capture, but the node is connect-bound, not supply-bound. Measured: 21 blk/s with them vs 13–27 before — no clear move. |
| Faster / more peers (.20, .241) | **None.** .20 already feeds as fast as the node consumes. |
| **Reduce WAL/block (write amplification)** | **Direct.** Halve it → half the checkpoints → recover ~12%. DB-side; the indexes are load-bearing (25 of 44 `INDEXED BY`-hinted). |
| **TRUNCATE not blocking the writer** | **Direct.** Needs the checkpointed WAL separated from the written one (database-split / 3a) — a large change. A detached-thread TRUNCATE does **not** work: TRUNCATE needs the writer idle, so a background thread only earns SQLITE_BUSY. |
| Larger WAL cap | **None on total stall.** Total TRUNCATE time = total WAL volume / disk speed, independent of cap size; a bigger cap only makes fewer, longer stalls. (Consistent with the closed buffer-tuning track.) |

## Confirmation: REFUTED — removing the checkpoints made it SLOWER

The `POCKETNET_NO_WALCHECKPOINT` diagnostic build skips the boundary checkpoint
entirely (WAL grows unbounded; close-time checkpoint still flushes on a clean
stop). Prediction: suppressing the stalls would lift the rate from ~21 toward
the ~28–31 blk/s insert ceiling. Result (2026-12-16 20:54Z, 60 s window):

| | rate | checkpoints in window | WAL |
|---|---:|---:|---:|
| baseline (capped) | ~21 blk/s | ~3 / 60 s | <=512 MB |
| **nockpt (suppressed)** | **16 blk/s** | **0** | **grew to 4.8 G (6.1 G at stop)** |

**The prediction failed.** Suppressing the checkpoints made the node *slower*,
not faster. Mechanism: with no cap the WAL grows unbounded, and a multi-GB WAL
*degrades* per-block throughput — the connect path's reads (`TxOutputs` index
probe inside `InsertTransactionOutputs`, `GetStakeKernelHashTx`, …) scan a huge
WAL and the 512 MB page cache cannot hold it. Per-block work slows by more than
the ~25% stall time it avoids. This matches the earlier `tipcap0` result
(cap=0 -> 1.51x worse): **uncapped WAL loses.**

Caveat: supply drifted between the two measurements (historical same-binary
range 13–27 blk/s), so 16-vs-21 is not perfectly clean. But the prediction was
28–31 — above the entire historical range — and 16 is nowhere near it. Removing
the checkpoints did not recover throughput; the diagnosis is refuted either way.

## Corrected model

~21 blk/s is **not** "insert ceiling minus a removable 25% tax." It is an
**equilibrium** of the capped-WAL regime: small-fast-WAL operations + periodic
multi-second TRUNCATE freezes. The cap is what keeps the WAL small enough for
fast per-block reads/writes; the TRUNCATE stall is the price, and it is the
*cheaper* side of the trade (removing it costs more, as measured). The TRUNCATE
stalls are real (2.6–9.1 s, ~25% of wall clock in the sampled window) but are
**not recoverable** by removing or reshaping checkpoints.

## What this means for the levers

- **Reduce WAL/block (write amplification)** — still the only real throughput
  lever, and now known to help *twice*: fewer stalls **and** a smaller WAL
  (faster reads). But it must keep the cap, and it is DB-side / bounded by the
  load-bearing indexes. Not a quick win.
- **Remove / reshape checkpoints, detached-thread TRUNCATE, DB-split to dodge
  the stall** — **empirically closed.** Suppressing checkpoints is worse (16
  blk/s); a detached TRUNCATE earns SQLITE_BUSY (needs the writer idle); and
  the cap size is settled (buffer-tuning track closed).
- **Step 2b (intake/connect split)** — a liveness win (the node keeps
  downloading during a TRUNCATE freeze), **not** a throughput win: the connect
  /DB-write half stays serial and the cap regime is already near-optimal.
- **Accept the ~21 blk/s equilibrium** and optimize per-block DB work or other
  axes. This is the leading conclusion.

Net: the checkpoint "tax" framed above is not a tax to remove. The sync rate is
bounded by per-block DB work under a cap regime that is already near-optimal,
and the honest path to more throughput is reducing write amplification while
keeping the cap — a DB-side effort, not a threading or checkpoint-mechanics one.