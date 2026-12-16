# Step 2 — Intake/Connect Split + WAL Checkpoint Yield Handshake: Design Pass

**Status:** design only — NOT implemented in the 2026-12-16 phase. This document
resolves review items 5 (`InsertTransactions` ownership) and 6 (checkpoint BUSY
policy) from `profile/ibd-next-phase-plan.md`, and phases the work so the
liveness win can ship independently of the threading refactor.

**Honest ceiling (re-stated, because the original task list overstated it):**
the 936 inline TRUNCATEs cost 36.6% of the `tip` window (mean 5.62 s, max
37.3 s), but that copy work is irreducible — `tipcap0` proved SQLite's default
checkpointing is 1.51x worse and `tipflush` proved background PASSIVE copying
costs ~430 GB for a flat rate. What overlap can hide is only the work that
would otherwise serialize behind a stall: intake of already-in-flight blocks
(`MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16` × ~11 peers ≈ 176 blocks × ~2–3 ms of
deserialize + context-free `CheckBlock` ≈ **~0.5 s per 5.6 s stall**). Realistic
throughput ceiling: **3–8% on 4 h IBD wall clock**, plus **full liveness**
(`cs_main` free during 5–37 s checkpoints: no more RPC/P2P freezes).

---

## 1. Current topology (verified 2026-12-16)

- `b-msghand` runs intake and connect serially: `ProcessNewBlock`
  (`validation.cpp:4522`) → `CheckBlock` (`:4546`, sets `fChecked`) →
  `SocialConsensusHelper::Check` (`:4564`) → `AcceptBlock` (`:4590`) →
  `InsertTransactions` (`:4604`) → `pocketProcessed` (`:4605`) →
  `ActivateBestChain` → `ConnectTip` loop (`:3252` forwards `pblock`/
  `pocketBlock` only to `pindexMostWork`) → `ConnectBlock` →
  `ChainPostProcessing::Index` (`:2552`).
- `cs_main` is held across the whole `ActivateBestChainState` loop.
- `maybeCheckpoint()` runs inside `CommitTransaction()` on the committing
  thread — both the `InsertTransactions` commit and the `Index` commit can
  trigger a 2–37 s `TRUNCATE` **under `cs_main`**.
- During a stall: socket draining, header/tx relay and RPC all freeze; the
  in-flight window backs up against TCP.

## 2. Target topology

```
Stage 1  intake (b-msghand, NO cs_main):   deserialize + context-free CheckBlock
                                            (merkle + CheckBlockSignature -> fChecked)
                 |
                 v  bounded queue {pblock, pocketBlock}  (256 blocks / 64 MB, backpressure)
Stage 2  connect thread (sole main.sqlite3 writer, cs_main per block):
                 AcceptBlock + SocialConsensusHelper::Check + InsertTransactions
                 + ActivateBestChain/ConnectTip + ChainPostProcessing::Index
                 + Step 1a E4 hand-off (already in place for batch-internal blocks)
                 |
Stage 3  checkpoint handshake: CommitTransaction sets checkpoint_due instead of
         running TRUNCATE inline; the connect thread runs it at a block boundary
         OUTSIDE cs_main, with zero writers active, under a bounded retry policy.
```

**The state-dependency rule that drives the split:** everything that reads
committed chain state stays on the connect thread; only context-free work
(deserialization, merkle root, block signature) moves to intake. This is
non-negotiable for consensus safety — see §3.

## 3. Design decisions

### 3.1 `SocialConsensusHelper::Check` moves OFF intake (consensus-critical)

Today intake runs `SocialConsensusHelper::Check` (`:4564`) and it reads
pocketdb state. With intake running ahead of connect, that read would see
state as of the connect cursor — stale by up to the queue depth — and could
pass/fail differently than at connect time. **Decision:** intake performs no
state-dependent validation; `SocialConsensusHelper::Check` runs only at
`ConnectTip` (`:3047`), where it already runs today as defense-in-depth and
where all prior blocks are guaranteed committed (sequential connect thread).

Consequence to accept and test: a block with a bad social payload is now
indexed (`AcceptBlock`) before rejection, instead of rejected pre-index. The
chain outcome is identical (the block still fails `ConnectTip` with
`BLOCK_INCOMPLETE` and is re-requested — that path already exists at `:3047-3056`);
only node-local bookkeeping differs (block present-but-incomplete vs absent).

### 3.2 `InsertTransactions` ownership (review item 5 — RESOLVED)

The connect thread owns **all** block-path writes to `main.sqlite3`. Intake
must not write: two writers on one file breaks the single-writer model *and*
the checkpoint handshake's zero-writers premise. This means Step 2 performs
the relocation Step 1 deliberately deferred. The visibility-window analysis
that deferred it:

- **`MemPoolAccept::Finalize` (`validation.cpp:1078`):** a mempool tx without
  an in-memory payload falls back to `!TransRepoInst.Exists(hash)` → payload
  lookup in the DB. A mempool tx whose payload rows belong to a *pending*
  (received-but-not-yet-inserted) block would be rejected with
  `TX_SOCIAL_UNWARRANT "payload data not found"` instead of proceeding to
  normal duplicate handling. **No consensus impact** — mempool acceptance is
  not consensus (the tx is rejected either way, only the reject code differs),
  and the window is bounded by queue depth × per-block connect time
  (~256 × ~18 ms ≈ 4.6 s worst case; <1 s in practice post-IBD, ~0 during IBD
  where the mempool is idle). Must be covered by a test, not by argument.
- **Block-path readers:** `SocialConsensusHelper::Check/Validate` and
  `AcceptBlock`'s `ExistsBlock` all run on the connect side (sequential, so
  every prior block is committed). ✓
- **RPC / web readers:** reporting-only; lag is the accepted `web.*` precedent.

### 3.3 Checkpoint yield handshake + BUSY policy (review item 6 — RESOLVED)

- `CommitTransaction()`: if `wal_bytes >= cap` → set an atomic
  `checkpoint_due` flag on `SQLiteDbInst` and **return** (no inline TRUNCATE).
  Close-time checkpointing is unchanged.
- Connect thread, at each block boundary (after `ActivateBestChain` returns,
  before pulling the next block — zero writers active by construction): if
  `checkpoint_due` → clear it → acquire the connection mutex → run
  `TRUNCATE` **outside `cs_main`**.
- **BUSY policy (new risk, stated plainly):** today's `busy=0` is partly an
  artifact of `cs_main` blocking RPC readers during the inline checkpoint.
  With `cs_main` free, readers can run *during* the checkpoint and hold main
  read snapshots, so `SQLITE_BUSY` becomes possible. Policy: retry up to 3×
  with 1 s backoff at the boundary; if still busy, leave `checkpoint_due` set
  for the next boundary. WAL overshoot per skipped round is one block's inserts
  (~5 MB) — bounded, and the `cap_busy` counter already logs every event.
- **Gates:** `cap_busy == 0` across a 4 h run (or every busy event explained
  by a reader), WAL peak ≤ ~520 MiB, and **0 unanswered RPC probes** (a probe
  thread pinging `getblockchaininfo` every 100 ms through checkpoint stalls —
  the liveness acceptance criterion).

### 3.4 Queue and backpressure

Bounded at 256 blocks / 64 MB. Full queue → intake stalls → peer send windows
fill → TCP backpressure (natural, no new mechanism). Memory bounded by the cap,
surviving a 37 s checkpoint (176 in-flight × ~10 KB ≈ 2 MB wire, more parsed —
the 64 MB cap covers it).

## 4. Phasing (each independently shippable and testable)

| Phase | Content | Win | Risk |
|---|---|---|---|
| **2a** | Checkpoint outside `cs_main` only: flag + block-boundary TRUNCATE + retry policy. **No threading change** — the connect thread still does everything, but TRUNCATE moves out of `cs_main`. | Full liveness (RPC/relay unfrozen); small throughput (checkpoint no longer blocks *itself* mid-commit... it still blocks the thread, but at a quiet boundary) | Low — single-threaded, testable with the RPC-probe gate |
| **2b** | Intake/connect split: queue + connect thread + §3.1/§3.2 moves. | The 3–8% throughput ceiling | High — threading refactor; needs TSAN + reorg-under-load + equivalence suites |
| **2c** | Pre-validation worker pool (parallel `CheckBlock`). | Marginal over 2b (intake already overlaps connect); measure first | Deferred until 2b data says it's needed |

### 2b.2 design finding (2026-12-16): the net_processing caller requires SYNCHRONOUS connect

The design phase for 2b.2 hit a hard constraint that makes it an
**interface redesign, not a surgical patch**. `HandleBlockMessage`
(`net_processing.cpp:3731`) calls `ProcessNewBlock` and then *immediately*,
synchronously, reads state that only exists once the block is fully connected:

```cpp
m_chainman.ProcessNewBlock(state, ..., &fNewBlock);
if (fNewBlock) pfrom.nLastBlockTime = GetTime();
else { LOCK(cs_main); mapBlockSource.erase(pblock->GetHash()); }
LOCK(cs_main);
if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS))   // needs ConnectBlock DONE
    MarkBlockAsReceived(pblock->GetHash());       // clears in-flight download state
```

`fNewBlock`, `pindex->IsValid(BLOCK_VALID_TRANSACTIONS)`, and
`MarkBlockAsReceived` all require `AcceptBlock` **and** `ConnectBlock` (inside
`ActivateBestChain`) to have completed before `ProcessNewBlock` returns. If the
connect half moved to another thread, the block would not yet be
`BLOCK_VALID_TRANSACTIONS`, `MarkBlockAsReceived` would be skipped, and
download-state tracking (in-flight marks, `mapBlockSource`) would break —
risking redundant re-downloads and stale peer state.

**There is no narrow path around this.** Any split that lets intake run while
connect is stalled must move `ActivateBestChain` off the caller's synchronous
path, which breaks the caller's invariants. Keeping `ProcessNewBlock` fully
synchronous preserves them but keeps the TRUNCATE stall on `b-msghand` (the
status quo). So 2b.2 means redesigning the `net_processing` ↔ `validation`
interface to be async-aware — the same problem Bitcoin Core solved with its
validation interface (28+), across many PRs — not a flag-gated patch.

Combined with the refuted checkpoint diagnosis (the cap regime is a
near-optimal equilibrium; the ~25% TRUNCATE stall is not recoverable), 2b.2's
payoff is ~8–10% throughput (offloading ~2–3 ms/block of intake) plus a
cosmetic liveness win (the node is connect/DB-bound, not supply-bound, so
keeping downloads alive during a stall does not raise the connect rate). The
risk/effort (days, consensus-sensitive threading, full TSAN + reorg +
equivalence + 4 h suite) is disproportionate to that payoff. Recorded here so
the decision is made with the true scope, not the original §4 estimate.

> **2a IMPLEMENTED + MEASURED 2026-12-16** (`c238a334` on `db_optimization`):
> commits over cap set an atomic `m_checkpoint_due` flag instead of running
> the TRUNCATE inline; `RunDueCheckpoint()` consumes it at the boundary after
> `ProcessNewBlock`'s `ActivateBestChain` (outside `cs_main`) and from the web
> worker after its batch commit. The old backoff / try-lock / busy-fallback
> machinery moved into the runner; close-time checkpointing unchanged. All
> nine WAL test suites green (cap1/busy_reader/attached/flush rewritten for
> the deferral model; new `commits_defer_and_boundary_runs` proves commits
> attempt nothing and the boundary consumes the flag).
>
> **Liveness A/B** (`profile/wal_checkpoint_probe.sh`, 20 min each, same
> datadir/supply regime, `profile/probe_analysis.py`):
>
> | | baseline (inline) | Step 2a (boundary) |
> |---|---|---|
> | probes / fails | 5,548 / **87** (1.59%) | 9,336 / **1** (0.011%) |
> | probes inside checkpoint stall windows | 350 ok + **85 timed out** | 4,853 ok + **0 timed out** |
> | in-window latency p50 / p95 | 19.8 ms / **1.32 s** | 4.0 ms / **8.9 ms** |
> | overall latency p50 / p95 / p99 | 21.2 / 201.5 / 970.6 ms | **4.5 / 97.9 / 234.7 ms** |
> | cap checkpoints in leg | 102 (mean 5.88 s, max 31.3 s) | 193 (mean 6.25 s, max 44.7 s) |
> | sync rate | ~24 blk/s | 23.9 blk/s |
>
> 98% of baseline failures landed inside checkpoint windows; under 2a, more
> than half of all probes landed inside windows and every one was answered,
> while checkpoints fired ~2x more often. The single 2a failure sat in a gap
> between windows (not a checkpoint; likely a chainstate leveldb flush) -
> 0.01% of probes, out of 2a's scope. Throughput unchanged, as designed: the
> connect thread still blocks during the TRUNCATE (that is phase 2b's
> overlap); what 2a fixes is that `cs_main` is free while it does.

**Recommendation:** ship 2a next phase, measure with the RPC-probe +
matched-height gates, then decide 2b on evidence. 2a captures the liveness win
at a fraction of 2b's risk, and 2b's design (this document) is unchanged by
2a shipping first — the handshake is a prerequisite for the split, not the
reverse.

## 5. Test plan for 2b (before any merge)

1. **TSAN build** of the queue + connect thread (data races on `pocketProcessed`,
   the E4 cache, `checkpoint_due`, block index).
2. **Regtest reorg under load:** mined competing chain while the queue is full;
   connect thread processes disconnects while intake continues; no deadlock/UB.
3. **Queue overflow:** inject 300 blocks; verify backpressure (intake stalls,
   no OOM, 64 MB cap enforced).
4. **Handshake:** force cap checkpoints during queue load; verify `cap_busy`
   events are bounded and explained, WAL peak ≤ 520 MiB, RPC probes 100%
   answered through 5–37 s checkpoints.
5. **Mempool edge (§3.2):** a tx previously seen in a pending block, broadcast
   while the block is queued; verify the documented reject code, no crash, no
   consensus effect.
6. **Equivalence:** identical block hashes + pocketdb dumps old-vs-new on a
   regtest chain, then a 4 h mainnet matched-height A/B.

## 6. Why this is not implemented tonight

It is a threading refactor of the sync path whose ceiling is single-digit
percent; the liveness win (its most valuable output) is available from 2a at a
fraction of the risk. Shipping 2b without the full §5 suite would violate the
consensus-neutrality directive's "every code change ships with tests" in
substance if not in letter. The design above is the deliverable for this phase;
2a is the recommended first implementation.