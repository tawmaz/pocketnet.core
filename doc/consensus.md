# PocketNet Core — consensus critical path

Design/analysis document, 2026-12-14. Written against `syncing_performance_optimization`
@ `rev1` (`445f7f2a`). All file:line citations verified by code reading at that commit.
Companion measurement doc: `profile/sync-bottleneck-20261214.md` (live per-block cost
breakdown of the path described here).

This document maps **what must run, in what order, for a block to be accepted**, and
draws the line between consensus-critical state and reporting-only state. It ends with
improvement areas; those feed the experiment list in the sync-bottleneck doc.

---

## 1. Big picture: two consensus domains in one critical path

PocketNet validates a block in two domains that share one lock (`cs_main`) and one
ordered pipeline:

1. **Core chain rules** — inherited Bitcoin PoS fork: header/PoW rules, PoS kernel
   proof, block signature, UTXO/coin rules, BIPs, script signatures.
2. **Social chain rules** — PocketNet additions backed by the pocketdb SQLite
   database (`pocketdb/`): payload completeness (`Check`), per-type social rules
   (`Validate`), reward/rating checks, and indexer writes whose outputs *are read
   back by later blocks' consensus decisions*.

pocketdb (`main.sqlite3`) is therefore **consensus-critical state**, not an index.
`web.sqlite3` is **not** — see §7.

The pipeline has two stages, both running entirely under `cs_main`:

```
receive (b-msghand, net_processing)
  └ ProcessNewBlock                    validation.cpp:4475
      LOCK(cs_main) 4489 ──────────────────────────────────────────
      1 CheckBlock                     4499   (structural, context-free)
      2 SocialConsensusHelper::Check   4517   (payload completeness)
      3 AcceptBlock                    4543   (header acceptance + store to disk)
      4 TransRepoInst.InsertTransactions 4557 (pocketdb payload write, 1 SQL tx)
      unlock 4594
      NotifyHeaderTip 4596; ActivateBestChain 4598 (re-locks cs_main)
          └ ConnectTip                 2990
              ReadBlockFromDisk 2999
              Accessor::GetBlock       3013   (payload re-read from pocketdb)
              SocialConsensusHelper::Check 3031
              ConnectBlock             2070   ← the rest of consensus
```

`ActivateBestChain` has two potential callers (msghand per block; the `ThreadImport`
loop in `init.cpp`), but gdb sampling (2026-12-14) shows the import loop **sleeps**
during network-driven IBD — msghand is the sole connector. A third `cs_main`
participant matters instead: the reporting-only `WebPostProcessor` worker acquires
`cs_main` (via `ChainActive()`) once per height while catching up (see §7).

---

## 2. Stage-by-stage critical path

### 2.1 `CheckBlockHeader` — validation.cpp:3810-3819
- PoW hash check runs **only** while `g_chainman.BlockIndex().size() <= nPosFirstBlock`
  (1020 main) — uses the in-memory index size as pseudo-height (3814-3815).
- `CheckProofOfWork(..., height)` (pow.cpp:133-155) additionally **returns true
  unconditionally for height ≥ nPosFirstBlock**. Two independent PoS bypasses.
- No version/time/checkpoint logic here (all in `ContextualCheckBlockHeader`).

### 2.2 `CheckBlock` — validation.cpp:3821-3915 (context-free; called 3×, see §5)
| Line | Check |
|---|---|
| 3825 | `block.fChecked` memoization short-circuit (per CBlock object) |
| 3830 | `CheckBlockHeader` |
| 3840-3850 | merkle root; txid-duplication (malleability) |
| 3853-3865 | **PoS structural**: `vtx[1]` must be the coinstake; no other coinstake |
| 3874-3882 | max weight; coinbase presence/uniqueness |
| 3885-3889 | **`CheckBlockSignature` (3917-3949)**: PoS block must carry a signature by the staker key (`vtx[1] vout[1]`) over the block hash. PoW ⇒ sig must be empty |
| 3893-3909 | per-tx `CheckTransaction`; legacy sigop cost |

### 2.3 `AcceptBlockHeader` (4256-4342) / `ContextualCheckBlockHeader` (4073-4116)
- `CheckBlockHeader`, prev-exists, prev `IsValid(BLOCK_VALID_TREE)`,
  `ContextualCheckBlockHeader`, raise `BLOCK_VALID_TREE` (4300).
- Contextual: nBits retarget **only for PoW-era heights** (4080-4083);
  **median-time-past rule is commented out** (4097-4102 — dead code: blocks may
  have `nTime ≤ MTP`); future-time check (4104); BIP34/66/65 version gates
  (4109-4113).
- **Checkpoint gate is dead**: `checkpointData = {{}}` for *both* mainnet
  (chainparams.cpp:185) and testnet (297). No height is checkpointed.
  `-checkpoints` is irrelevant. The single hard-coded hash gate is
  `sVersion_1_0_0_pre_checkpoint`, enforced at ConnectBlock (see 2.6).

### 2.4 `AcceptBlock` (4398-4473) → `ContextualCheckBlock` (4124-4253)
- `CheckBlock` re-run at 4446 — note the arg bug: `CheckBlock(block, state,
  params, GetAdjustedTime())` binds a *time integer* to `bool fCheckPOW` (always
  true; benign but wrong).
- Contextual: PoW/PoS height gates vs `nPosFirstBlock` (4135-4141,
  `BLOCK_PROOF_INVALID`); `CheckCoinStakeTimestamp` (pos.cpp:372-378: block time
  == coinstake time, low 4 bits of stake time zero, `STAKE_TIMESTAMP_MASK=15`);
  finality, BIP34 coinbase height, witness commitment (PoS variant: reserved
  field is in **coinstake**, 4177-4196), weight cap.
- 4217-4251: "payment request" op_return loop is a **no-op** (`valRequest` is a
  freshly-parsed empty array; the `BLOCK_CONSENSUS` at 4246 is unreachable).
- Store block to disk (`SaveBlockToDisk` 4458), `ReceivedBlockTransactions`
  (raises `BLOCK_VALID_TRANSACTIONS`), raise `BLOCK_VALID_CHAIN` at end.

### 2.5 Social payload *completeness*: `SocialConsensusHelper::Check`
Helper.cpp:66-114: needs the `PocketBlock` payload (one entry per PocketNet tx);
`ConsensusResult_PocketDataNotFound` if missing. Runs at **three** places:
intake (validation.cpp:4517), `ConnectTip` (3031), `VerifyDB` (5096). Failure at
connect re-clears `BLOCK_HAVE_DATA` (3022) and returns `BLOCK_INCOMPLETE` → block
re-requested (the silent-stall loop fixed for visibility in `rev1`; new ERROR logs
+ `LogIncompleteBlockPayload` at these sites).

Payload reconstruction on the connect side is `PocketServices::Accessor::GetBlock`
(Accessor.cpp:9-33): every Pocket tx in the block must be listable from pocketdb
(`TransRepoInst.List`); a single missing payload row ⇒ whole block is incomplete.
**This is why pocketdb writes at intake are consensus-critical**: the connect stage
depends on rows the intake stage wrote.

### 2.6 `ConnectBlock` — validation.cpp:2070-2594 (the full consensus gauntlet)
Order of operations, with what each guards:

1. PoS fields on `CBlockIndex` (2079-2089).
2. **Re-`CheckBlock`** (2107) — includes `CheckBlockSignature` again. Note
   comment 2094-2106: `ContextualCheckBlock(Header)` are deliberately *not*
   re-run here (`-reindex-chainstate` therefore skips them entirely).
3. **nBits retarget** (2157-2161, `BLOCK_STAKE_BITS`) — the only nBits rule for
   PoS-era blocks.
4. **PoS kernel proof** `CheckProofOfStake` (2172; pos.cpp:206-273): staking
   UTXO found via pocketdb `TransRepoInst.GetStakeKernelHashTx` (!), stake
   modifier chain, min-age (3600 s main / 1800 test), value-threshold weighting,
   kernel hash ≤ target. Failure = plain `error()` → block re-tried, not
   marked invalid. Note: **the kernel's own signature check is disabled here**
   (`fCheckSignature=false` default, pos.h:66); staking-key authorization comes
   from `CheckBlockSignature` in step 2.
5. Entropy bit (2185-2188) + **stake modifier** (2195-2200, `ComputeNextStakeModifier`
   pos.cpp:393-487, deterministic from a candidate-selection interval) — both
   `BLOCK_STAKE_BITS`.
6. **`fScriptChecks`** (2202-2231): the only script-skip mechanism (§4).
7. **BIP30** (2249-2327): PocketNet mod `fEnforceBIP30 = (!pindex->phashBlock)` —
   always false for indexed blocks — **but** `BIP34_IMPLIES_BIP30_LIMIT =
   1983702` (2280) forces the full per-output `view.HaveCoin` scan for every
   block at height ≥ 1,983,702 regardless. (Testnet crosses it soon; watch for
   a sync-rate change — free A/B.)
8. Script flags from `GetBlockScriptFlags` (2006-2055): P2SH, segwit at height 1,
   DERSIG/CLTV/CSV at BIP heights, Taproot `NEVER_ACTIVE` (chainparams.cpp:128-131).
9. Per-tx loop (2356-2437): `CheckTxInputs`, fee range, BIP68 sequences, sigop
   cost, coinstake reward extraction (`nStakeReward`, `bad-blk-stake-inputs`
   threshold is 0 main ⇒ vacuous), `CheckInputScripts` (parallel queue only if
   `fScriptChecks && g_parallel_script_checks`; results **not** cached during
   real connects, `fCacheResults = fJustCheck` 2420), `UpdateCoins` (with the
   PocketNet `IsPocketTransaction` coin-flag mod, 1579).
10. Coinbase subsidy (PoW-era) `bad-cb-amount` (2441-2448).
11. **PoS reward ceiling** (2485-2491): `nStakeReward ≤ GetProofOfStakeReward`
    (pos.cpp:138-152, `5 COIN >> halvings`).
12. **Rating rewards** `CheckBlockRatingRewards` (2495-2500; def 3951-3999):
    recomputes the lottery/rating payout outs (`GetRatingRewards` pos.cpp:619-641,
    `ConsensusFactoryInst_Lottery` winners) and compares `PUBKEYHASH` outs
    pairwise. **Failure ⇒ bare `return false`** — block not marked invalid
    (deliberate, comment 2497-2498). Fallback: DB-stored lottery checkpoint
    (`CheckpointRepoInst.IsLotteryCheckpoint`, CheckpointRepository.cpp:21-31) —
    a *database allow-list* that can override recomputation (§6).
13. **Social rules** `SocialConsensusHelper::Validate` (2511; Helper.cpp:9-33 →
    per-type `validate()` dispatch 206-278) → `BLOCK_INCOMPLETE` + "incompleted"
    on failure (retry semantics, not invalid).
14. Relay signal (2538-2539), then — only for real connects —
    **`ChainPostProcessing::Index`** (2547): all four indexers in one
    `OuterTransaction` with 8 lock-retry attempts (ChainPostProcessing.cpp:37-88);
    on throw ⇒ `Rollback(height)` + `return false`.
15. Undo data (2568), raise `BLOCK_VALID_SCRIPTS` (2571), `view.SetBestBlock`.

### 2.7 Social consensus rule machinery (pocketdb/consensus/)
- `SocialConsensusResult` codes: Base.h:20-88 (strings 90-163; note
  `ScoreLowReputation` string at :111 missing from enum — cosmetic bug).
- **Height activation**: no inline `height >= N` per rule. Rule *versions* are
  registered as checkpoints per network (`ConsensusCheckpoint`, Base.h:886-906;
  factories register `Checkpoint({mainnet, testnet, …, class})` — e.g.
  Reputation.h:341-346, badges activate at mainnet 1,757,000 / testnet 947,500).
  `BaseConsensusFactory::Instance(height)` (Base.h:909-941) picks the active
  version; numeric limits step via `GetConsensusLimit` upper_bound tables
  (Base.h:305-805, :843-851).
- Rule classes read pocketdb through `ConsensusRepoInst` (ConsensusRepository.cpp):
  `Registry`, `Transactions`, `Chain`, `Last`, `First`, `Payload`, `Ratings`,
  `Balances`, `BlockingLists`, `Jury*`, `Badges`/`vBadges` — the tables written by
  the indexers (§3).
- **Checkpoint allow-lists** (separate from activation):
  `IsSocialCheckpoint(txHash, txType, code)` / `IsLotteryCheckpoint(height, hash)`
  (CheckpointRepository.cpp:9-31) — in-memory hard-coded tuples consulted ~30× in
  rule bodies (e.g. Social.h:114) as emergency bypasses. They *are* consensus:
  a node on a different code version has different bypass behavior.

---

## 3. What pocketdb state is consensus-critical

`ConnectBlock` order means for block at height H: intake wrote `Transactions*`
rows for H's payload; `Validate` reads history (incl. H-1 indexer outputs);
`Index` writes H's derived state. So the indexer tables are read back by H+1's
consensus:

| Indexer (ChainPostProcessing.cpp:44-56) | Writes | Read by consensus later? |
|---|---|---|
| `IndexChain` | `Chain`, `Last`, `First`, `SocialRegistry`, `Balances`, `BlockingLists` | **YES** — user existence, name uniqueness, balances, blocking |
| `IndexRatings` | `Ratings` (append-only "Last chain" + liker rows) | **YES** — reputation, `ExistsLiker`, account data |
| `IndexModeration` | `Jury`, `JuryModerators`, `JuryVerdict`, `JuryBan` | **YES** — jury/ban gates (`ExistsActiveJury`, `ExistsAccountBan`) |
| `IndexBadges` (every `BadgePeriod()`: 1440 main / 100 test) | `Badges` (+ `vBadges` view) | **YES** — Flag/Vote/Register eligibility |
| `WebPostProcessor` (own thread, own cursor) | `web.*` schema (attached on same main.sqlite3 connection) | **NO** — RPC/API only |

Consistency mechanisms:
- All four indexers commit as **one** `OuterTransaction` (cpp:42,60) — atomic per block.
- `InsertTransactions` (intake) is likewise **one** `SqlTransaction`
  (TransactionRepository.cpp:295-321): Registry interning (`insert or ignore`,
  :1285-1298) → per-tx model/inputs/outputs/payload. Statement count is high;
  commit count is already minimal (corrects the E2 premise in the bottleneck doc —
  the win there is fewer/fatter statements, not autocommit batching).
- Reorg: `ChainPostProcessing::Rollback` (cpp:91-114) loops
  `ChainRepository::Restore` (ChainRepository.cpp:1516-1532) which restores
  Last/Ratings/Balances/BlockingLists/Jury/Badges/SocialRegistry and deletes
  `Height >= h` rows; `RestoreChain` runs **last** (the height cursor). Entry
  points: `DisconnectTip` (validation.cpp:2880), `ConnectBlock` idempotency guard
  (2460-2467 via `ChainRepoInst.ExistsBlock`), index-failure rollback (2547-2558),
  `restoreto` RPC, `-reindex[-chainstate]`/`-reindex=3` (init.cpp:789-872).
- **The web schema is never rolled back** — no `web.` reference in `Restore` or
  `ClearDatabase`; `WebPostProcessor` only advances (`WebPostProcessing.cpp:93-98`)
  and its failures are swallowed (:137-141). After a deep reorg, web tables are
  stale until manually rebuilt (migration exists). Acceptable because nothing on
  the consensus path reads `web.*` (verified: zero `web.` references under
  `pocketdb/consensus/`, and consensus repos bind only to the main DB —
  pocketnet.h:35-45).
- Mempool shares the same rule classes: acceptance runs `Check` (validation.cpp:1078)
  + `Validate` (:1082) against the same tables plus `Mempool*` mirror rows
  (`MempoolInsert/Remove/Clear` driven from txmempool.cpp:431/530/725).

---

## 4. Trust boundaries (what a node must believe)

1. **No checkpoints, all networks.** `checkpointData = {{}}` (chainparams.cpp:185,
   297). Chain selection is pure work; nothing is trusted by height.
2. **`assumevalid` is the only script-check skip** (validation.cpp:2202-2231):
   skip iff block is ancestor of assumevalid ∧ of best header ∧ chainwork ≥
   `nMinimumChainWork` ∧ proof-time-distance ≤ 2 weeks.
   - Mainnet: assumevalid at 3,454,494 (chainparams.cpp:141) ⇒ historical IBD
     below that height skips signature verification.
   - **Testnet: assumevalid = genesis (height 0)** (chainparams.cpp:259) ⇒
     script checks run for *every* block. (Live testnet node: consistent with
     ~9% script-thread CPU.)
   - PoS **block signature** and kernel checks are *not* skipped by assumevalid —
     they run in the re-`CheckBlock` (2107) regardless.
3. **`-skip-validation=<n>`** (validation.cpp:2471-2473) skips the whole PoS +
   social + rewards stage for blocks ≤ n during `-reindex*`. Operator-trust
   footgun; never use on a consensus node.
4. **DB-embedded emergency checkpoints** (`IsSocialCheckpoint`,
   `IsLotteryCheckpoint`, `sVersion_1_0_0_pre_checkpoint`): consensus outcomes at
   specific heights/hashes can depend on compiled-in tuples and, for the lottery
   fallback, on rows in the `Checkpoints` table. Nodes must run compatible data
   dirs for these to agree — a divergence vector if `Checkpoints` rows were ever
   made mutable.
5. **`-reindex-chainstate` skips `ContextualCheckBlock(Header)`** (noted at
   2094-2106, 4122): a reindexed node trusts on-disk blocks for those rules
   except where re-checked in ConnectBlock (nBits, kernel, rewards, social).

## 5. Duplicated work (perf-relevant, benign for consensus)

| Check | Sites |
|---|---|
| `CheckBlock` | ProcessNewBlock:4499, AcceptBlock:4446, ConnectBlock:2107 — memoized by `fChecked` only for the *same CBlock object*; the connect-side re-run (different object from disk) always re-verifies, incl. block signature ECDSA |
| Social `Check` | intake 4517 + ConnectTip 3031 |
| pocketdb payload read | intake insert (TransRepo) + connect reconstruct (`Accessor::GetBlock`) + `Validate` history reads + `Index` writes — 4 pocketdb touches per block under `cs_main` |

## 6. Quirks / latent issues found (documented, not fixed)

1. `AcceptBlock:4446` `GetAdjustedTime()` bound to `bool fCheckPOW` — always true.
2. Median-time-past rule commented out (`ContextualCheckBlockHeader`:4097-4102).
3. `ContextualCheckBlock` payment-request loop is a no-op; :4246 unreachable.
4. `Social.h:39-97` — `ExistsAccountBan` call at :88 is dead (`return false` at :86).
5. `SocialConsensusResult` string table missing enum member (`Base.h:111`).
6. BIP30 full scan forced at height ≥ 1,983,702 on *all* blocks (§2.6.7).
7. `BLOCK_RECENT_CONSENSUS_CHANGE` never produced; `BLOCK_TIMESTAMP_INVALID`
   unpunished (net_processing.cpp:1324) — a peer can feed timestamp-bad blocks
   for free CPU.
8. `CheckProofOfStake` failure leaves state *unset* (2172-2177) → the block gets
   retried forever from disk instead of being marked invalid (safe but masks
   attacks; same pattern as the rating-reward `return false`).
9. Bench logging shares `nTimeVerify` across `ProcessNewBlock` and `ConnectBlock`
   accumulators — running `[N s (M ms/blk)]` totals conflate the paths.

## 7. Areas for improvement

**Consensus-safe perf (validated by tests, bit-identical outcomes):**
- *WebPostProcessor during catch-up (highest value/risk ratio)*: the web indexer
  is provably off the consensus path (§3: no consensus reads; failures swallowed;
  never rolled back), yet while behind it runs a sleepless per-height loop that
  burns a core, commits one WAL `fdatasync` per height into the **same**
  main.sqlite3 WAL, grabs `cs_main` once per height (`ChainActive()` in
  `ProcessNextHeight`), and adds WAL volume that triggers the forced-checkpoint
  stalls. Throttle/pause during IBD and batch heights per transaction —
  consensus outcomes bit-identical by construction (S1b in the bottleneck doc,
  formerly E7).
- *Payload pipeline redundancy*: intake already holds `PocketBlock`; connect
  re-reads it from SQLite (`Accessor::GetBlock`). A validated hand-off cache
  (keyed by hash+height, strict reorg invalidation, fall back to reconstruction)
  removes one full pocketdb read/block from the `cs_main` path — this is the E4
  experiment; §5 quantifies it. Same result set, fewer reads; `Check` still runs
  at both sites.
- *Social `Validate` context reuse*: intake `Check` and connect `Validate`
  re-derive identical per-tx context (~24 ms/blk of `ConsensusRepo` reads).
  Share read-only query results within the block-height scope (experiment E4b).
- *Statement shape in `InsertTransactions`*: single tx already; batch
  `InsertRegistry` into multi-row `VALUES`, reuse prepared statements, reduce
  index-maintenance passes (experiment E2, corrected premise §3).
- *WAL checkpoint placement*: forced 512 MB truncate runs inline on whichever
  thread hits the cap, under `cs_main`, and loses to readers 852 times in a
  45-min window. Move to the existing WalController thread with a
  sole-source design (E3). No consensus impact — journaling is invisible to rules.
- *The two `ActivateBestChain` owners* (msghand vs ThreadImport loop) during IBD:
  **closed by E1** — the import loop sleeps during network IBD; no contention to
  remove (see bottleneck doc "Completed / closed").

**Robustness (behavior-preserving):**
- Set `state` explicitly on the `CheckProofOfStake` failure path (2172-2177) so
  retry loops are diagnosable (rev1's ERROR logs already cover the social side).
- BIP30 scan at 1.98M+: measure cost at crossing (live testnet will tell us); if
  material, gate it like upstream (only pre-BIP34-exemption heights need it —
  PocketNet has BIP34 from height 1, so the blanket scan is likely overkill —
  **requires a consensus decision**, not just a perf patch).

**Explicitly not on the list:** enabling/disabling any check, changing reward or
kernel math, removing checkpoint allow-lists, touching `assumevalid` defaults, or
promoting/demoting pocketdb tables — all consensus-visible.
