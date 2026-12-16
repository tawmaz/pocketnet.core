# IBD Sync Optimization — Next-Phase Execution Plan

**Date:** 2026-12-16
**Branch:** `db_optimization` (from `syncing_performance_optimization`)
**Context:** Database schema/engine changes (options 3a SQLite split, 3b LevelDB
migration, and index pruning) are closed (`profile/db-optimization-handoff.md`).
Buffer/cache/WAL sizing knobs are closed by standing directive (`AGENTS.md`).
All remaining wins must come from removing duplicate work from the `cs_main`
critical path, decoupling non-consensus/intake work from SQLite stalls, and
batching post-IBD commits.

> **Review corrections applied 2026-12-16** (independent verification pass;
> every claim below was checked against code or the live datadir). The plan's
> architecture and ordering stand. Corrections, by section:
>
> 1. **§2 Step 1b target data does not exist.** The datadir is at h=424,869
>    (`Chain` max), `Registry` 2.1 M rows, `main.sqlite3` 1.5 GB — the harness
>    wiped the 1.09 M datadir at `tipcap2048` start and stopped at ~425 k.
>    Heights 1,070,000–1,070,999 are unavailable. Two-phase protocol replaces
>    the single measurement: (a) lower bound now at available heights — a
>    result *under* the gate does **not** close the question because the
>    shallower `Registry` (2.1 M vs 6.6 M rows) underestimates; (b) faithful
>    number after resume-syncing 425 k → 1.071 M (~2.4 h at 76 blk/s), which
>    also restores the reference datadir. Depth is era-stable: mainnet
>    `scores_one_to_one_depth` = 172,800 s for all heights ≥ 322,700
>    (`Base.h:479-480`), so both phases use identical window parameters.
> 2. **§3 Part A needs thread safety.** `Winners`/`GetScoresData` is reached
>    from the **wallet thread** (`wallet.cpp:4990` → `GetRatingRewards` →
>    `Winners`), not only the connect thread under `cs_main`. The one-slot
>    cache must carry a `std::mutex` (or `atomic<shared_ptr<const Entry>>`);
>    as originally written it is a data race. Note also `Winners` uses
>    `scoresData[hash]` (`Lottery.h:142`) — `operator[]` inserts a null ref
>    on a missing key — so the consumer must receive a **copy** of the map
>    (the plan's mutation-isolation note is confirmed necessary, not optional).
> 3. **§3 Part A producer hook must cover both `Index()` call paths** — the
>    repair path (`validation.cpp:2147`) and the main path (`:2552`, wrapped
>    in `enablePocketConnect` + try/catch) — and must publish **only after
>    `outer.Commit()` succeeds**, never inside a retry attempt. An unpublished
>    slot degrades to a consumer miss → DB fallback, which is correct.
> 4. **§1 pre-flight is incomplete: the live tip must be verified > 3,454,494.**
>    The assumevalid skip requires the block to be *in the block index* and
>    `pindexBestHeader->nChainWork >= nMinimumChainWork`. The repo cannot
>    confirm the chain reached 3.45 M (mainnet `checkpointData` is empty;
>    `chainTxData` is stale at March 2021). If the live tip is below 3.45 M,
>    `fScriptChecks` never goes false, script checks run on **every** block,
>    and §1's "Consequence" inverts — for-validation becomes valuable again.
>    Check: start a node, read `getblockchaininfo` headers height after header
>    sync, stop (~5 min). Also: the 2-week time gate means blocks within ~2
>    weeks of the best header keep script checks even past 3.45 M (the IBD
>    tail, already parallel via `scriptcheckqueue`) — "zero work to overlap
>    across the entire window" is true for the bulk, overstated for the tail.
> 5. **§4 Step 2 silently forces the deferred `InsertTransactions` relocation.**
>    Step 1 defers moving `InsertTransactions` out of `ProcessNewBlock` over
>    DB-visibility risk, but Step 2's connect thread must own **all**
>    block-path writes to `main.sqlite3` — otherwise intake inserts and connect
>    indexing are two writers on one file, breaking both the single-writer
>    model and the checkpoint handshake's "zero writers" premise. Step 2's
>    design pass must do the visibility analysis now (mempool double-spend
>    `TransRepoInst.Exists` at `validation.cpp:1064`, any reader between
>    intake and connect) or explicitly keep inserts on the intake side and
>    redesign the handshake for two writers.
> 6. **§4 checkpoint BUSY policy is unspecified.** Today's `busy=0` is partly
>    an artifact of `cs_main` blocking RPC readers during the inline
>    checkpoint. Moving the checkpoint outside `cs_main` lets readers run
>    *during* it → `SQLITE_BUSY` risk rises. Specify retry/backoff and
>    sustained-BUSY behavior (WAL grows past cap — bounded how?). Keep
>    `cap_busy == 0` as the gate.
> 7. **§1 baseline table denominator is wrong.** "`SQLite indexing` 10.82 = 59%
>    of `Connect block`" cannot coexist with `Connect block` = 18.47 and
>    `Accept SQLite` = 13.66 (74%) — 13.66 + 10.82 > 18.47. The 18.47 is the
>    `ConnectBlock` stage alone; `Index` (10.82) is a **sibling** stage. Fixed
>    in the table below.
> 8. **Gate threshold was inconsistent** (§2 said ≥ 0.4 ms/blk or ≥ 20%; §6
>    said skip if < 0.3). Unified at **≥ 0.4 ms/blk mean or ≥ 20% of
>    `Checking rewards`**, measured at the faithful (1.07 M-era) datadir.
> 9. **§3 Part B needs a decision rule.** E4's payoff is batch-frequency-
>    dependent: if IBD connects ~1 block per `ActivateBestChain`, the hand-off
>    saves nothing. The bundled step-0 diagnostics decide: if `handoff_cache`
>    is < 20% of connects after 100 k blocks, stop and keep the tombstone
>    only. (The recorded 0.62 ms/blk `Load block from disk` on the tipbench
>    leg suggests re-reads do happen, so it is probably not zero.) Memory note:
>    ~1 MB/100 blocks is right at current density (~9.4 KB/block), but
>    `PocketBlockRef` models exceed wire size and the sweep runs every 100
>    `ProcessNewBlock`s, so the map can transiently exceed 100 entries — still
>    a few MB, bounded by in-flight count.
> 10. **Add "archive `debug.log` before any datadir wipe" to every leg
>     procedure** — known harness gap that already cost `tipcap0`'s evidence.

Verified-correct claims (evidence): assumevalid constants and `fScriptChecks`
logic (`chainparams.cpp:139,141,259`; `validation.cpp:2202-2231`); `accountsData`
non-cacheability — `GetAccountsData` joins `Ratings`/`vBadges`/`Balances`/`Last`,
and `InsertRatings` (`ChainPostProcessing.cpp:279`) mutates `Ratings` **between**
the two reads, with address sets also differing below h=151,600
(`Reputation.h:63-72`) and converging above it (`ReputationConsensus_checkpoint_151600`,
`Reputation.h:224-227`); `scoresData` invariant — `InsertTransactions` writes no
`Chain`/`Last` rows (verified programmatically), `GetScoresData` reads only
`Registry`/`Chain`/`Transactions`/`Last`, `IndexChain` precedes `IndexRatings`
in the same outer txn; E4 mechanism — intake `CheckBlock` uses default args
(`validation.h:334`) setting `fChecked`, `ConnectTip` re-reads only non-`pindexMostWork`
blocks (`:3017-3029`), `ConnectBlock` re-runs `CheckBlock` (`:2107`) which
early-returns on `fChecked` (`:3844`), `CheckProofOfStake` (`:2172`) is **not**
fChecked-gated; empty-`scoresData` fast path — SQLite accepts `IN ()` (zero
rows), so `GetAccountsData({})` today returns an empty map via a wasted query
and the fast path is **consensus-identical**; Step 2's 3–8% ceiling arithmetic.

---

## 1. Baseline & Scope Boundary

Recorded mainnet accept-path breakdown (`profile/4h-results.md:405-419`,
`tipbench` leg, 35,084 `ProcessBlock` samples around h≈1.07 M):

| Stage (serialized under `cs_main` on `b-msghand`) | ms/blk | Share |
|---|---:|---|
| `Connect block` (total, `ConnectBlock` stage alone) | **18.47** | 100% |
| `-- Accept SQLite` (`TransRepoInst.InsertTransactions`, nested in `Connect block`) | **13.66** | 74% of 18.47 |
| `SQLite indexing` (`ChainPostProcessing::Index`, **sibling** stage — not nested: 13.66 + 10.82 > 18.47) | **10.82** | — |
| `-- IndexRatings` | **3.35** | — |
| `-- IndexChain` / `-- IndexBlock` | **1.43 / 1.42** | — |
| `-- IndexModeration` + `IndexBadges` | **0.03** | — |
| `Checking rewards` (`CheckBlockRatingRewards`) | **2.96** | 16% |
| `Sanity checks` (`CheckBlock` + `CheckProofOfStake` + stake modifier) | **2.14** | 12% |
| `Consensus validation` (`SocialConsensusHelper::Validate`) | **1.60** | 9% |
| `Load block from disk` (`ReadBlockFromDisk` + `Accessor::GetBlock`) | **0.62** | 3% |
| `Accept LeveDb`, `Flush`, `Writing chainstate`, etc. | **≤ 0.06** | < 1% |

*(Stages nest and overlap; WAL cap `TRUNCATE` checkpoints — 936 events, 5,264.7 s
= 36.6% of the 4 h `tip` window — land inline inside whichever `Accept SQLite`
or `SQLite indexing` commit crosses 512 MB.)*

### Pre-flight verification of `assumevalid` (collapses standalone "for-validation")

Verified directly in `src/chainparams.cpp` and `src/validation.cpp:2202-2231`:

- **Mainnet (`chainparams.cpp:139-141`):** `defaultAssumeValid` is block
  `ddfe32b9...` at height **3,454,494** (matching `nMinimumChainWork`). Once
  headers sync past 3.45 M, `fScriptChecks` evaluates to **`false`** for every
  block below 3,454,494 whose timestamp is >2 weeks behind `pindexBestHeader`.
  Bitcoin-style parallel script verification (`CScriptCheck` worker queue) has
  **zero work to overlap** across the entire 0 → 3.45 M mainnet IBD window.
- **Testnet (`chainparams.cpp:259`):** `defaultAssumeValid` is genesis (height 0),
  so script checks run on every testnet block (~9% CPU across script workers,
  already parallel via `g_parallel_script_checks`).
- **What `assumevalid` does *not* skip on mainnet:** `CheckBlock` (merkle root +
  `CheckBlockSignature` PoS ECDSA verification, `validation.cpp:2107`),
  `Serializer::DeserializeBlock` (`PocketBlock` payload parsing), and
  `SocialConsensusHelper::Check`.

**Consequence:** A standalone Bitcoin-style "for-validation" project does not
exist for mainnet IBD. Its remaining ~2–3 ms/blk of context-free CPU (`CheckBlock`
+ payload deserialization) collapses cleanly into **Step 2** (intake/connect
separation), while duplicate `CheckBlock` re-runs during multi-block connects
are eliminated even earlier by **Step 1a (E4)**.

### Explicitly deferred / out of scope for this phase

- **Relocating `InsertTransactions` from `ProcessNewBlock` into `ConnectTip`:**
  cut from Step 1. Moving when block $H$'s rows become visible in `main.sqlite3`
  alters intake-vs-connect DB visibility (`TransRepoInst.Exists` in mempool
  acceptance at `validation.cpp:1064`, plus any reader between intake and
  connect) for at most a refactor of `InsertTransactionChainData`'s `RowId`
  re-queries (~1.43 ms/blk ceiling). Defer until cache/hand-off changes have
  landed and been validated.

---

## 2. Step 1b — Read-Only Sizing Measurement (First Action, Zero Consensus Risk)

Before writing consensus-adjacent caching code in `IndexRatings` / `Lottery`,
price the exact ceiling of the `scoresData` cache offline against the existing
4.9 GB mainnet datadir (`/root/.pocketcoin-test/pocketdb/main.sqlite3`, h≈1.09 M).

### Why `scoresData` is the exact cacheable unit (and `accountsData` is not)

1. **`scoresData` is identical across both call sites:**
   - `ChainPostProcessing::IndexRatings(H-1)` (`ChainPostProcessing.cpp:154-157`)
     queries `ConsensusRepoInst.GetScoresData(H-1, depth)` with
     `depth = Reputation.Instance(H-1)->GetConsensusLimit(ConsensusLimit_scores_one_to_one_depth)`.
   - On the very next block $H$ (`validation.cpp:2485-2505`, every PoS block,
     not gated by `assumevalid`), `CheckBlockRatingRewards` → `GetRatingRewards`
     (`pos.cpp:635-637`) → `LotteryConsensus::Winners(*prevBlock)`
     (`Lottery.h:102-107`) queries `ConsensusRepoInst.GetScoresData(H-1, depth)`
     with the exact same `Height = pindexPrev->nHeight = H-1` and `depth`.
2. **`GetAccountsData` is *not* identical across the two sites:**
   - `IndexRatings` builds its address vector via
     `SelectAddressScoreContent(score, /*lottery=*/false)` (`ChainPostProcessing.cpp:162`);
     for `height < 151,600` on content scores this selects `ContentAddressHash`,
     whereas `Winners` passes `/*lottery=*/true` (`Lottery.h:111`), which always
     selects `ScoreAddressHash` (`Reputation.h:63-72`).
   - More importantly, even for `height >= 151,600` (where both return
     `ScoreAddressHash`), `IndexRatings(H-1)` **mutates `Ratings`** at line 279
     (`InsertRatings`), updating `Last = 1` reputation and liker counts *after*
     its own `GetAccountsData` read and *before* `ConnectBlock(H)`'s
     `Lottery::Winners` runs `GetAccountsData`. Caching `accountsData` across
     that boundary would serve pre-`IndexRatings(H-1)` reputation/liker values
     to `Winners` whenever an author both scored and received a score in block
     $H-1$ — a consensus bug. **Only `scoresData` may be cached.**
3. **Other work inside `Checking rewards` (2.96 ms/blk):**
   - `Lottery::Winners` also runs `ExtendReferrer` (`GetAccountRegistrationTime`
     + `GetReferrer` per candidate between heights 514,185 and 2,162,400,
     `Lottery.h:214-246`), `SortWinners` (SHA256 hashing), and `GenerateOuts` +
     `CTxOut` comparison.

### Measurement script (`profile/size_checking_rewards.py`, read-only)

> **Corrected 2026-12-16:** the 1,070,000-era heights below are **not in the
> current datadir** (it is at h=424,869 after the `tipcap2048` wipe). Two-phase
> protocol: **(a) lower bound now** at available heights (e.g. 300,000–300,299;
> `Registry` 2.1 M rows vs 6.6 M at 1.07 M — a sub-gate result here does not
> close the question); **(b) faithful number after resume-sync to 1.071 M**
> (~2.4 h), sampling 1,070,000–1,070,999 as originally specified. The gate
> (§6) applies to phase (b). Depth is identical in both phases (172,800 s for
> all heights ≥ 322,700).

1. Sample 1,000 consecutive mainnet heights near `tipbench`'s window
   (e.g., `h = 1,070,000 .. 1,070,999`) against `file:/root/.pocketcoin-test/pocketdb/main.sqlite3?mode=ro`.
2. Time separately per height:
   - `GetScoresData(h, depth)` SQL execution + row materialization;
   - `GetAccountsData(addresses)` SQL execution for the `lottery=true` address
     set derived from `scoresData` (noting empty-set short-circuit vs. SQLite
     `IN ()` behavior: when `scoresData` is empty, `GetAccountsData({})` in C++
     currently prepares `accs.String in (  )` or runs an empty `IN` — verify and
     measure both score-bearing and score-empty heights!);
   - `GetAccountRegistrationTime` + `GetReferrer` calls triggered on positive
     content/comment scores.
3. Report mean, median, p95, and total ms/blk across all 1,000 heights (and the
   subset of heights containing type `300`/`301` scores).
4. **Go/no-go gate for Step 1a's `scoresData` half:** proceed with the
   `scoresData` cache if `GetScoresData` accounts for a material slice (≥ 0.4 ms/blk
   mean on mainnet, or ≥ 20% of `Checking rewards`); also check whether fast-path
   skipping `GetAccountsData` when `scoresData` is empty is already a free
   consensus-identical win (note: `ConsensusRepoInst.GetAccountsData({})` with an
   empty vector currently executes `where accs.String in (  )` in SQLite!).

### Step 1b results

**Lower bound (phase a, 2026-12-16, h=420,000–420,299, `Registry` 2.1 M rows,
depth 172,800 s, OS-cache warm two-pass):**

| | mean | median | p95 | max |
|---|---:|---:|---:|---:|
| all 300 heights | **1.025 ms** | 0.567 | 4.170 | 8.948 |
| score-bearing subset (212/300) | 1.432 ms | 0.920 | 4.783 | — |

**Gate: PASS** — 2.6x the 0.4 ms/blk threshold, and ~35% of the recorded
2.96 ms `Checking rewards` stage (also clears the ≥20% prong). The faithful
phase (b) at 1.07 M-era heights will confirm, but the margin is too large for
the era effect (deeper `Registry`) to flip it. Step 1a-Part-A proceeds.

Measurement note: the first cold-cache pass averaged **14.55 ms/height**
(max 475 ms) — pure disk IO, 5x the entire recorded stage. The node keeps
`main.sqlite3` hot through continuous writes, so the warm pass is the
production-relevant number; the script now always reports pass 2.

**Faithful phase (b, 2026-12-16 10:05Z, h=1,068,000–1,068,999, `Registry`
6.29 M rows, node pragmas mirrored: `cache_size=-524288`, `temp_store=memory`):**

| | mean | median | p95 | max |
|---|---:|---:|---:|---:|
| all 1,000 heights | **4.983 ms** | 1.903 | 22.20 | 158.0 |
| score-bearing subset (906/1,000, mean 8.08 rows) | 5.499 ms | 2.307 | 23.5 | — |

**Gate: PASS** under every reading. Interpretation caveat, recorded honestly:
a repeat-same-height diagnostic settles at **~2.93 ms per warm call** in
python's system SQLite, while the recorded stage arithmetic (IndexRatings
3.35 ms total incl. this query; Checking rewards 2.96 ms total) implies the
node's bundled-SQLite per-call cost is lower, ~1–1.5 ms (the C++ wrapper
prepares per call too — `stmt.cpp` — so the gap is the SQLite build and the
node's write-path-primed cache, not statement caching). The Python number is
therefore an **upper bound** on the duplicate query's on-node cost; the gate
passes at 2.5x even on the most conservative reading, and the attribution leg
measures the real on-node drop directly — that measurement, not this one, is
the acceptance evidence. The era effect is real and large: 1.025 ms/height at
420 k (Registry 2.1 M) vs 4.98 ms at 1.07 M (Registry 6.3 M, 3x the score
rows per height) — the lower bound alone would have understated by ~5x, which
is exactly why the faithful phase was required.

---

## 3. Step 1a — `scoresData` One-Slot Cache + E4 Block/Payload Hand-Off Map

Combined target: **~2–4 ms/blk** removed directly from `Connect block` under
`cs_main`, plus elimination of `Accessor::GetBlock` DB re-reads during
multi-block `ActivateBestChain` batches.

### Part A: One-Slot `LastIndexedScoresCache` (`IndexRatings(H-1)` → `Lottery::Winners(H-1)`)

#### Consensus-Safety Invariant (must be documented in code & tested)

`ConsensusRepository::GetScoresData(height, time_depth)` (`ConsensusRepository.cpp:1550-1731`)
reads **only** `Registry`, `Chain`, `Transactions`, and `Last`:
- Outer anchor: `from Chain c, Transactions t where c.TxId = t.RowId and c.Height = height.value and t.Type in (300, 301)`.
- Joins: `sa`/`ca` (`Transactions` + `Chain` + `Last`), `c` (`Transactions` + `Chain`).
- Four correlated window subqueries (`allScoresCount`, `positiveScoresCount`):
  `Transactions c_s` × `Chain c_sc` × `Transactions c_c` × `Last l` with
  `c_s.Time >= s.Time - time_depth and c_s.Time < s.Time`.

Why `IndexRatings(H-1)` and `ConnectBlock(H) → Lottery::Winners(H-1)` are
guaranteed to observe bit-identical `GetScoresData` results:
1. **Visibility gate is `Chain` + `Last`, not `Transactions`:** When block $H$
   runs intake (`ProcessNewBlock`), `InsertTransactions` writes block $H$'s rows
   into `Registry`, `Transactions`, `TxInputs`, `TxOutputs`, `Payload`, `Lists` —
   **never** `Chain` or `Last`. Every table reference in `GetScoresData` is
   inner/cross-joined to `Chain` (and `Last` for mutable entities), so block
   $H$'s unindexed intake rows are invisible to `GetScoresData(H-1, depth)` at
   `ConnectBlock(H)` time.
2. **Post-`IndexChain(H-1)` stability:** Inside `ChainPostProcessing::Index(H-1)`,
   `IndexChain(H-1)` runs *before* `IndexRatings(H-1)` (`ChainPostProcessing.cpp:44-48`).
   `IndexRatings`, `IndexModeration`, and `IndexBadges` write only to `Ratings`,
   `Jury*`, and `Badges` — none of which `GetScoresData` touches. And
   `outer.Commit()` commits before `ConnectBlock(H-1)` returns.
3. **Commit-gated publication:** The cache entry is published **only after
   `outer.Commit()` succeeds** in `ChainPostProcessing::Index(H-1)` (never inside
   a retryable attempt before commit), and cleared on `ChainPostProcessing::Rollback`,
   `DisconnectTip`, and `InvalidateBlock`.
4. **Hash + height + depth key:** Keying on `(height, blockHash, scoresTimeDepth)`
   where `blockHash == prevBlock.GetHash()` guarantees that a reorg to a
   different block at height $H-1$ can never hit a stale entry: identical block
   hash on a valid connected chain implies identical ancestor chain and identical
   `Chain`/`Last`/`Transactions` projection at $H-1$.

#### Concrete Design

- **Type & ownership:** `LastIndexedScoresCache` (modeled directly on S3b's
  `LastConnectedBlockCache`, `validation.h:356-377`), placed in a dedicated
  small header `src/pocketdb/services/ScoresDataCache.h` (+ `.cpp`) so touching
  it does not trigger a 30-minute `validation.h` full rebuild.
- **Data stored:**
  `struct Entry { int height; uint256 blockHash; int64_t timeDepth; std::map<std::string, ScoreDataDtoRef> scores; };`
  - Deep-immutability check: verify neither `IndexRatings` nor `Lottery::Winners`
    mutates any `ScoreDataDto` field through `ScoreDataDtoRef` (verified in
    `ChainPostProcessing.cpp:166-226` and `Lottery.h:122-159`; expose cached
    value as `const std::map<std::string, ScoreDataDtoRef>*` or return a copy of
    the `ScoreDataDto` map / `const` refs so callers cannot mutate cached DTOs;
    note `operator[]` on `scoresData[hash]` inserts a null `shared_ptr` if a key
    is missing, so consumer lookup must use `.find()` or copy the small map —
    blocks average <5 score txs, so copying `std::map<string, ScoreDataDtoRef>`
    is nanoseconds and prevents `operator[]` map-mutation hazards!).
- **Lifecycle:**
  - **Producer:** `ChainPostProcessing::Index(block, height)` captures the
    `scoresData` map produced by `IndexRatings` and calls
    `g_scores_data_cache.Put(height, block.GetHash(), timeDepth, std::move(scoresData))`
    **immediately after `outer.Commit()`** (`ChainPostProcessing.cpp:60`).
  - **Consumer:** `LotteryConsensus::Winners(const CBlock& block, ...)` checks
    `g_scores_data_cache.Get(Height, block.GetHash(), timeDepth)` (when a test/debug
    bypass flag is not forcing DB query); on hit, uses the returned copy; on
    miss (genesis, node restart, `CreateCoinStake` on a non-tip parent, `VerifyDB`,
    reorg), falls back to `ConsensusRepoInst.GetScoresData(Height, timeDepth)`.
  - **Invalidation:** `Clear()` called in `ChainPostProcessing::Rollback`,
    `CChainState::DisconnectTip`, and `CChainState::InvalidateBlock`, even though
    the `uint256 blockHash` check already prevents cross-branch hits.
  - **Counters:** `Hits()` / `Misses()` logged alongside `PrevBlock cache` every
    20,000 blocks.

### Part B: E4 Hand-Off Map (`CBlock` + `PocketBlock` across Intake → `ConnectTip`)

#### Mechanism & Invariants

1. Today, `ProcessNewBlock` (`validation.cpp:4556-4645`) deserializes `pblock`
   and `pocketBlock`, runs `CheckBlock` (setting `pblock->fChecked = true`,
   which memoizes merkle root + `CheckBlockSignature` PoS ECDSA), runs
   `SocialConsensusHelper::Check`, inserts payload rows into SQLite, records
   `pocketProcessed.emplace(hash, pindex->nHeight)`, and calls
   `ActivateBestChain(..., pblock, pocketBlock)`.
2. Inside `ActivateBestChain` (`validation.cpp:3252-3257`), `pblock` and
   `pocketBlock` are forwarded to `ConnectTip` **only** when
   `pindexConnect == pindexMostWork`. For every earlier block in a multi-block
   connect batch (or orphan/out-of-order resolution):
   - `ConnectTip` calls `ReadBlockFromDisk` into a fresh `CBlock` with
     `fChecked == false` (`validation.cpp:3015-3020`);
   - `ConnectTip` calls `PocketServices::Accessor::GetBlock` →
     `TransRepoInst.List` to reconstruct `PocketBlock` out of SQLite
     (`validation.cpp:3027-3041`);
   - `ConnectBlock` calls `CheckBlock` (`validation.cpp:2107`), which re-runs
     full merkle + `CheckBlockSignature` ECDSA because `fChecked` was lost!
   - *(Note: `CheckProofOfStake` at `validation.cpp:2172` is **not** gated on
     `fChecked` and continues to run on every `ConnectBlock`, preserving full
     contextual PoS kernel validation.)*
3. **E4 change:** Replace `pocketProcessed`'s value (`int height`) with a small
   struct (or companion cache in a dedicated header to avoid `validation.h`
   churn, keeping `cs_main` lock discipline):
   ```cpp
   struct ProcessedPocketBlock {
       int height;
       uint256 blockHash;
       std::shared_ptr<const CBlock> block; // carries fChecked = true from intake
       PocketBlockRef pocketBlock;          // parsed social payload models
   };
   ```
   - Populated under `cs_main` in `ProcessNewBlock` at the exact site where
     `pocketProcessed.emplace(hash, pindex->nHeight)` runs today (`:4605`),
     only after `CheckBlock`, `SocialConsensusHelper::Check`, `AcceptBlock`, and
     `InsertTransactions` have all succeeded.
   - Consulted in `ConnectTip` (`:3014-3046`) under `cs_main` when `pblock` or
     `pocketBlockPart` is null: requires **both** `entry.blockHash == pindexNew->GetBlockHash()`
     and `entry.height == pindexNew->nHeight`.
   - **Consume + prune policy:** Erase `pocketBlock` / `block` pointers (or keep
     only the `int height` dedup tombstone in `pocketProcessed` so duplicate
     delivery within 100 blocks still skips re-running `InsertTransactions`!)
     once `ConnectTip` consumes the entry, and keep the existing
     `height < ChainActive().Height() - 100` sweep (`:4631-4639`) + clear payload
     pointers on `DisconnectTip` / `InvalidateBlock` so RAM footprint stays
     bounded to ≤ ~100 in-flight blocks (~0.5–1 MB).
   - **Fallback:** Any miss falls back verbatim to `ReadBlockFromDisk` and
     `Accessor::GetBlock`. `SocialConsensusHelper::Check` at `ConnectTip:3047`
     still runs on the handed-off `pocketBlock` (cheap in-memory check, preserves
     defense-in-depth).
   - **Diagnostics (E4 step 0 bundled):** Track `handoff_direct` (passed via
     `ActivateBestChain` args), `handoff_cache` (served from map), `db_reread`
     (fell back to `Accessor::GetBlock`, plus cumulative µs), and `failed`,
     logged every 5,000 connected blocks.

### Step 1 Test Suite (Mandatory Before Merge / Leg)

1. **Unit tests (`pocketnet_scores_cache_tests` & `pocketnet_block_handoff_tests`):**
   - `LastIndexedScoresCache`: empty miss, exact hit, height mismatch → miss,
     `blockHash` mismatch at same height (simulated competing fork tip) → miss,
     `timeDepth` mismatch → miss, consumer mutation isolation (mutating/indexing
     the returned map with `scores["missing"]` does not corrupt the cached entry),
     `Clear()` on rollback/disconnect/invalidate.
   - E4 hand-off: hit serves `fChecked == true` `CBlock` and `PocketBlockRef`;
     consuming payload preserves the `pocketProcessed` duplicate-insert tombstone;
     height mismatch (same hash stubbed at wrong height) refuses hand-off;
     `DisconnectTip` / `InvalidateBlock` drops cached payload pointers and forces
     clean `Accessor::GetBlock` reconstruction on reconnect.
2. **Regtest reorg integration test:**
   - Build chain A across score-bearing PoS blocks (exercising `IndexRatings` →
     `CheckBlockRatingRewards` cache hits), invalidate/reorg onto competing
     chain B with different scores at the same heights, verify `DisconnectTip`
     clears caches and chain B's reward validation + ratings state match a fresh
     node connected directly to chain B.
3. **Cache on/off bit-equivalence test:**
   - Connect a multi-block sequence with `scoresData` cache + E4 hand-off
     **enabled** vs. **forced-miss** (always querying SQLite / reading disk),
     asserting bit-identical `LotteryWinners`, generated coinstake `CTxOut`s,
     and full `DumpDb` table/rowid dumps (`Chain`, `Ratings`, `Balances`,
     `Transactions`, `TxInputs`, `TxOutputs`, `Payload`).

---

## 4. Step 2 — Intake / Connect Split + WAL Checkpoint Yield Handshake

**Honest framing & throughput expectation:**
- In `tip`, 936 inline `TRUNCATE` checkpoints took 5,264.7 s (36.6% of the 4 h
  window, mean 5.62 s, max 37.3 s). That 36.6% is irreducibly physical page-copy
  work (`tipcap0` proved SQLite's frequent passive autocheckpoints are 1.51×
  slower, and `tipflush` proved continuous background `PASSIVE` copying burns
  430 GB of extra I/O for a flat +3.8%).
- Moving intake onto its own stage ahead of the connect/SQLite thread can only
  overlap work that would otherwise serialize behind the 5.6 s checkpoint stall:
  the in-flight peer transit window (`MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16` ×
  ~11 peers ≈ 176 blocks × ~2–3 ms of network receive, `DeserializeBlock`, and
  context-free `CheckBlock` / `CheckBlockSignature` ≈ **~0.4–0.5 s hidden per
  5.6 s stall**).
- **Realistic throughput ceiling:** **single-digit percent (3–8%)** on 4 h IBD
  wall-clock rate (higher during afternoon supply-constrained windows if socket
  draining keeps peer windows moving), **plus full node liveness** (`cs_main` is
  no longer held across 5–37 s WAL `TRUNCATE` stalls, eliminating the recurring
  RPC / P2P / `getblockcount` freezes documented in `s1c` and `tip`).

### Architecture (One Cohesive Project)

1. **Pre-`cs_main` Intake Stage (`b-msghand` / bounded pre-check worker):**
   - Outside `cs_main`: deserialize `CBlock`, run context-free `CheckBlock`
     (merkle root + `CheckBlockSignature` ECDSA → `block.fChecked = true`), and
     run `Serializer::DeserializeBlock` (`PocketBlock` parsing).
   - Enqueue validated `{pblock, pocketBlock}` into a bounded byte/count-capped
     connect queue (e.g., 256 blocks / 64 MB cap with backpressure so memory
     cannot run away during a 37 s checkpoint).
2. **Dedicated Connect / SQLite Writer Thread:**
   - Sole owner of block-path `main.sqlite3` writes (`AcceptBlock` +
     `InsertTransactions` + `ActivateBestChain` / `ConnectTip`).
   - Acquires `cs_main` **per block** (or short batch), releasing `cs_main`
     between blocks so RPC readers, header processing, and peer management make
     forward progress.
3. **Checkpoint Yield Handshake (Zero Background `PASSIVE` Copying):**
   - `-sqlwalcap=512` stays unchanged; no `WalController` continuous pre-flushing.
   - When `CommitTransaction()` sees `wal_bytes >= m_wal_cap_bytes`: instead of
     running `sqlite3_wal_checkpoint_v2(TRUNCATE)` while holding `cs_main`,
     `CommitTransaction()` records a `checkpoint_due` flag on `SQLiteDbInst` and
     returns immediately.
   - At the end of the current block's `ConnectTip` (once `cs_main` is released,
     while the connect thread itself pauses pulling the next block so **zero
     writers** are in `main.sqlite3`), the connect thread acquires
     `m_connection_mutex` and runs `runCheckpoint("cap")` (`TRUNCATE`) **outside
     `cs_main`**.
   - Result: `main.sqlite3` still has the writing connection as sole `TRUNCATE`
     actor with zero writer contention (`busy=0` preserved, WAL bounded at
     512 MB), `cs_main` is completely free during the 3–37 s disk flush, and
     `b-msghand` continues draining peer sockets and pre-validating up to the
     bounded queue cap while the checkpoint completes.

---

## 5. Step 3 — `WebPostProcessor` Multi-Height Commit Batching (Post-IBD Catch-Up)

Already isolated and priced in `webpviso` (`bdd5ec7d`,
`profile/sync-bottleneck-20261214.md` §13):

- During IBD, `-webpauseibd=1` (default) pauses `WebPostProcessor`, leaving a
  ~1.1 M-height `web.sqlite3` backlog at the end of a 4 h sync (~2.7 h to clear
  at 114–145 heights/s).
- In isolation, **`writeTx.Commit()` is 95.2% of `ProcessNextHeight`** (856.3 s
  of 899 s across 130,417 heights; 2.14 ms minimum floor, 3.73 ms median per
  commit even when a height dirties almost nothing). `cs_main` identity checks
  are 0.01% and `main.sqlite3` reads are 1.4%.
- **Design:**
  1. Phase 1 (read `main.sqlite3` across `[H+1 .. H+B]`, e.g., `B = 100` heights
     while catching up, `B = 1` when within 1 block of tip): materialize tags +
     search content for the batch and close the read-only `main` transaction so
     no `main.sqlite3` WAL snapshot stays pinned across the write phase (preserving
     S6a).
  2. Phase 2 (single `OuterTransaction writeTx` on `web.sqlite3`): apply tag,
     search-content, and barteron upserts in exact ascending height order,
     advance `SetCurrentHeight(H + k)` inside the transaction, re-verify the
     batch's tip block hash (`ChainActive()[H+B]->GetBlockHash() == pinnedHash`)
     before `writeTx.Commit()` (rolling back and falling back to `B = 1` on any
     reorg).
  3. **Tests:** golden `web.*` table dump equivalence (`POCKETNET_WEBPP_GOLDEN`
     in `pocketnet_webpp_pipeline_tests`) comparing `B = 1` vs `B = 100`, plus a
     mid-batch reorg rollback test; measured with a 300 s `-maxconnections=0`
     isolated catch-up leg.

---

## 6. Execution Sequence & Decision Checkpoints

> **Pre-flight gate (added 2026-12-16, before Step 1b):** verify the live
> mainnet tip is past 3,454,494 — start a node, read `getblockchaininfo`
> `headers` after header sync, stop (~5 min). If the tip is below 3.45 M,
> §1's assumevalid "Consequence" inverts (script checks run on every block;
> for-validation regains value) and Step 2's scope must be re-evaluated
> before proceeding. Piggybacks on the resume-sync for free.
>
> **Pre-flight RESOLVED 2026-12-16:** the live mainnet header chain stands at
> **4,156,290** — well past 3,454,494. The assumevalid block is in the header
> chain with chainwork ≥ `nMinimumChainWork`, so `fScriptChecks` is false for
> every block more than 2 weeks behind the best header, §1's conclusion
> holds (Bitcoin-style for-validation has no script work to overlap across
> mainnet IBD below 3.45 M), and Step 2's scope stands as written.
>
> **Step 2 status:** per the review corrections (items 5, 6 above), Step 2
> requires a **design pass before implementation** — the `InsertTransactions`
> ownership question and the checkpoint BUSY policy are unresolved, and it is
> a threading refactor of the sync path that must not be shipped overnight
> without full concurrency + reorg validation. Deliverable for this phase:
> a written design doc (`profile/step2-intake-split-design.md`) resolving
> both, not code.

| Order | Deliverable | Gate / Acceptance Criterion |
|---|---|---|
| **1. Step 1b** | Read-only `profile/size_checking_rewards.py` against `/root/.pocketcoin-test/pocketdb/main.sqlite3` — **two phases**: lower bound at current heights now, faithful number at 1.07 M-era heights after resume-sync | Quantifies `GetScoresData` vs `GetAccountsData` vs referrer queries inside the 2.96 ms/blk `Checking rewards` stage. Gate (unified, applies to the faithful phase): proceed with the `scoresData` cache if ≥ 0.4 ms/blk mean **or** ≥ 20% of `Checking rewards`; otherwise skip 1a-Part-A and ship 1a-Part-B (E4) + the empty-`GetAccountsData` fast path alone. A sub-gate *lower bound* is inconclusive (shallower `Registry`), not a veto. |
| **2. Step 1a** | `LastIndexedScoresCache` (if 1b passes gate) + E4 `ProcessedPocketBlock` hand-off + unit/reorg/equivalence tests | All unit + regtest reorg + dump-equivalence suites green (`-j5` build while idle); short `-debug=bench` attribution check confirms `Checking rewards` and `Load block from disk` / `Sanity checks` drop as predicted, followed by a full 4 h mainnet run (matched-height comparison vs `tip`). |
| **3. Step 2** | Intake pre-validation queue + checkpoint-outside-`cs_main` yield handshake + concurrency/reorg tests | `cap_busy == 0`, WAL peak ≤ ~520 MiB, **0 unanswered RPC probes** across WAL checkpoints, and matched-height 4 h comparison vs Step 1a. |
| **4. Step 3** | `WebPostProcessor` multi-height write batching + golden `web.*` equivalence tests | Bit-identical `web.*` tables vs single-height indexing; ≥ 5–10× speedup over the 144.9 heights/s `webpviso` baseline. |

---

## 7. Execution log (2026-12-16, autonomous session)

| UTC | event |
|---|---|
| 07:26 | Session start. Branch `db_optimization` at `bed94c6e` (another agent had closed the DB handoff: 3a/3b settled, safe index drops ~0.3-0.4 ms/blk = noise). Plan file found untracked. |
| 07:40 | Review corrections committed (`393d401d`). Step 1b lower bound run: **1.025 ms/height mean** (gate 0.4) — PASS, Part A proceeds (`d3f3222c`). |
| 07:45 | Step 1a implemented + committed (`68d2abe0`): ScoresDataCache, BlockHandoffCache (E4), GetAccountsData({}) fast path. 9 unit cases green; transaction/busy/lock suites green. Full `pocketcoind-step1a` built. |
| 07:47 | Resume-sync started (old frozen binary, 424,869 → 1,071,000) for the faithful 1b + attribution legs. |
| 08:02 | **Pre-flight #4 resolved: live header chain = 4,156,290 > 3,454,494** — assumevalid fires, §1 conclusion holds. |
| 08:15 | Step 3 batched `ProcessNextHeight` written (spliced, not yet compiled — no compiles during sync). Equivalence harness + Step 2 design doc committed (`f595d639`, `f70199f1`). |
| ~10:25 | (expected) sync reaches 1,071,000 → stop node → faithful 1b phase (b) at 1.07 M. |
| 10:01 | Sync reached 1,071,533; node stopped cleanly; log archived (`resume-sync.debug.log.gz`). |
| 10:05 | **Faithful Step 1b (phase b): 4.983 ms/height mean** at h=1,068,000-1,068,999 (Registry 6.29 M, node pragmas mirrored) — gate PASS under every reading; era effect ~5x the lower bound. Repeat-diagnostic caveat recorded: python upper bound ~2.93 ms/call vs node-implied ~1-1.5 ms; the attribution leg is the acceptance evidence (`8ff34908`). |
| 10:06 | Attribution leg launched: `pocketcoind-step1a` + `-debug=bench` from h=1,071,653, 25 min. (Script H0 bug: rate line will read garbage; real start height 1,071,653 — fix after the leg.) |
| ~10:40 | Attribution leg: `pocketcoind-step1a` + `-debug=bench`, 25 min from 1.071 M. Baseline: tipbench via `leg_stages.py` (Connect 18.47 / Accept SQLite 13.66 / Checking rewards 2.96 / Sanity 2.14 / Load 0.62). |
| 10:33 | **Attribution leg result (37,169 blocks, h 1,071,653→1,108,789, ~24 blk/s):** `scoresCache hits=34,998 misses=1` (100% hit rate); `E4 hand-off cache=33,109 direct=1,885 reread=6` (94.6% served from the hand-off cache, 6 disk fallbacks, handoffSize ≤ 14); error scan 0. **Checking rewards 2.96 → 0.51 ms/blk (−83%)**; **Load block from disk 0.62 → 0.13 (−79%)**. Reconciles: node-side GetScoresData ≈ 2.45 ms (tipbench 2.96 = 2.45 GSD + 0.51 rest; now only the rest remains). All SQLite stages inflated ~30% uniformly (Accept SQLite 13.66→17.76, IndexRatings 3.35→4.63, Consensus validation 1.60→2.07) — code Step 1a never touched, points at the resumed datadir vs fresh (fragmentation/WAL state), not the change. Control leg (old binary, same datadir) launched 10:35 to confirm. |
| 10:51 | **Control leg (old binary, same resumed datadir, 50,565 blocks, h 1,108,809→~1,160k, 56 blk/s — supply recovering):** Accept SQLite **20.27**, IndexChain **2.60**, IndexBlock **2.58**, Connect block **26.29** — the old binary is slower than step1a on *every* stage on the same datadir. The inflation is environmental (datadir state + the control ran at deeper heights), **not a Step 1a effect**. Checking rewards: control 1.66 (no cache, adjacent range) vs step1a 0.51 (cache) — consistent with the counters. Caveat recorded: control vs attribution is range-confounded (different height bands), but the acceptance rests on the counters (35k hits / 1 miss, 94.6% hand-off, 0 errors), not on cross-range stage deltas. **Step 1a: CONFIRMED, no regression.** |
| ~11:25 | Build `pocketcoind-webb` (Step 1a + Step 3). |
| 10:52 | Step 3 binary built clean (0 errors). |
| 11:00 | **Step 3 equivalence: PASS.** Isolated legs (-maxconnections=0, chain frozen), B=1 vs B=100 over the identical window (heights 130,419-150,418, `POCKETNET_WEBPP_LIMIT_HEIGHTS=20000` so both runs end at the exact same cursor): **web.* dumps byte-identical** (33 MB each, sha256 67e893bb..., Content 21,513 rows / TagsMap 41,053 / FTS internals all equal; barteron+statistic tables 0 rows in both - no activity at these early heights, consistent). **Throughput: 105.3 → 2,000.0 heights/s = 19x** (gate was ≥5-10x). Post-IBD backlog math: ~1.1 M heights clear in ~2.9 h at B=1, **~9 min at B=100**. Step 3 code committed `57ecfc90`. |
| ~12:00 | 4 h mainnet A/B: `TIP_DAEMON=bin/pocketcoind-step1a run-4h-test.sh tip` + watcher. Matched-height vs `tip`; supply caveat per AGENTS.md (afternoon windows can be supply-bound — watcher samples blk/min). |
| 11:02 | 4 h run started (h 1,408). Checkpoints healthy: +75 min h=385,092 (~85 blk/s avg), cap_busy=0 throughout. |
| 15:03 | **4 h run complete: h=1,048,033, died=0, 72.53 blk/s window.** Step 1a machinery over 1.05 M blocks: **scoresCache hits=944,998 / misses=0**; **E4 cache=881,230 / direct=163,769 / reread=1** (84.3% hand-off, ONE disk re-read in 1.05 M connects); handoffSize 7-28; cap attempts=806 busy=0 skipped=0; RSS 3,562 ≈ tip's 3,546; only errors = 3 benign startup missing-file lines. Matched height 1,048,033: tip ~11,146 s vs step1a 14,430 s = 1.295x — **supply-confounded, not a regression**: step1a was FASTER in band 1 (133.0 vs 106.2 blk/s), the deficit opens exactly where tip's evening supply peaked (138 blk/s bands), tip's own curve swung 3.4x within-run, and no mechanism exists (Step 1a adds no write-path work). Full write-up in `4h-results.md` §`step1a 4h`. **Regression check CLEAN.** |
| 15:05 | Same-night A/B pair launched to settle the rate question: ctrl2 (old binary, bench, 20 min from h=1,048,033) then step1a2 (step1a binary, bench, 20 min, adjacent band), same datadir, back-to-back. |
| 15:47 | **A/B pair done.** ctrl2 (old, h 1,048,039→1,076,059, 23.4 blk/s): Checking rewards **3.62**, Load **0.76**, Accept SQLite 19.86, Connect 21.91. step1a2 (step1a, h 1,076,086→1,097,487, 17.8 blk/s): Checking rewards **1.00 (−72%)**, Load **0.11 (−86%)**, Accept SQLite **32.49**, Connect 22.59. Counters: scoresCache 19,998/1, E4 cache=19,123/reread=3, 0 errors. The Accept SQLite jump (+64%) is internally inconsistent (a nested-stage delta cannot exceed its parent's) and uniform across every 5-min window (27-39, zero checkpoint stalls) → investigated, not code. |
| 15:50 | **ctrl3** (old binary, current datadir state, h 1,097,545→1,111,068, 15.0 blk/s): Accept SQLite **32.48 ≈ step1a2's 32.49** — the insert cost belongs to the datadir state, identically for both binaries. Decisive cross-check: the attribution leg (step1a binary, resumed datadir, h 1,071,653-1,108,789) measured Accept SQLite **17.76** on heights that overlap step1a2's — same binary, overlapping heights, 83% apart by datadir lineage. In the slow state the two Step 1a stages still drop (ctrl3 2.23/0.51 vs step1a2 1.00/0.11). Rate series across the three legs declines monotonically (23.4 → 17.8 → 15.0) regardless of binary — supply-driven. **Verdict: Step 1a confirmed; insert-stage and rate deltas are environmental. New observation for the DB handoff: main.sqlite3 insert cost varies ~2.4x with datadir write-history alone (13.66 fresh Dec-15 → 19.86 → 32.48 tonight), for both binaries.** |
| ~16:00 | 4 h analysis + commit. |
| ~16:15 | Step 3 equivalence legs (B=1 vs B=100, golden web.* dump diff + rate) on the 4 h datadir (web cursor ~0, full backlog). |
| ~17:30 | Step 3 commit + final summary. |

Step 2: **design-pass deliverable only** this phase (`step2-intake-split-design.md`) —
phased 2a/2b/2c with the recommendation to ship 2a (checkpoint outside `cs_main`,
liveness win, low risk) and decide 2b on evidence. Not implemented: threading
refactor of the sync path at a single-digit-% ceiling, without the full §5 test
suite, would violate the spirit of the consensus-neutrality directive.
| 17:39 | Node restarted (user asked about LAN peer 192.168.1.20) + second peer 192.168.1.241 added. Started the Step 2a task (plan §4 phase 2a): checkpoint TRUNCATE off the commit path. |
| 17:51-18:11 | **Baseline liveness probe** (pre-2a binary, inline checkpoints): 5,541+ probes, **87 timeouts (1.6%)**, 85 of 87 inside checkpoint stall windows; in-window p95 1.32 s. The freeze, captured live. |
| 18:11-18:46 | Step 2a implemented + committed (`c238a334`): commits defer (`m_checkpoint_due`), `RunDueCheckpoint()` at the block boundary outside cs_main. All nine WAL suites green (cap1/busy/attached/flush rewritten for the deferral model; new `commits_defer_and_boundary_runs`). |
| 18:46-19:07 | **Step 2a liveness probe**: 9,336 probes, **1 failure (0.011%)**; inside 193 checkpoint windows: **4,853 ok, 0 timeouts**, in-window p50 4.0 ms / p95 8.9 ms; overall p50 4.5 ms (baseline 21.2). Sync rate unchanged (23.9 blk/s). Failure rate down **145x**; checkpoints fired ~2x more often and RPC stayed alive. The single failure sat between windows (not a checkpoint). |
| 19:07 | Node left running on `pocketcoind-step2a` with both LAN peers (.20, .241), syncing toward tip. Step 2a acceptance met: liveness win measured, throughput unchanged, all tests green. |
