# SQLite database optimisation — handoff

**Written:** 2026-12-16 05:42Z
**Branch:** `db_optimization` @ `cc1a651b`, branched from `bdd5ec7d`
(`syncing_performance_optimization`)
**Box:** idle, no node running, `/root/pocketnet.core` clean
**Task:** decide whether splitting PocketDb (option 3a) or migrating
`TxInputs`/`TxOutputs` to a key-value store (option 3b) is worth building.

**Current assessment: weak promise.** The write-amplification cost is real and
measured, but most of it is load-bearing for reads. Details and evidence below;
read §4 before proposing any schema change.

---

## 1. Why the database came up at all

From the mainnet accept-path split (`profile/4h-results.md`, `tipbench` leg,
35,084 blocks at h≈1.07 M):

| stage | ms/blk |
|---|---|
| `Connect block` (total, all under `cs_main`) | 18.47 |
| `-- Accept SQLite` (`TransRepoInst.InsertTransactions`) | **13.66 (74%)** |
| `SQLite indexing` (`ChainPostProcessing::Index`) | 10.82 |
| `Checking rewards` / `Sanity checks` / `Consensus validation` | 2.96 / 2.14 / 1.60 |

Per-transaction fit on mainnet: **`ms/blk = 2.42 + 1.093 × payload_tx`**
(mean 10.3 tx/blk), 82.3% of insert time in the per-tx term. The testnet fit
(`24.6 + 2.764 × payload_tx`) does **not** transfer — per-tx is 2.5x cheaper and
the fixed part 10x cheaper on mainnet.

Table sizes in the real DB at h≈1.09 M: `Registry` 6.6 M, `TxOutputs` 10.1 M,
`TxInputs` 5.1 M, `Transactions` 3.9 M, `Payload` 882 k.

The idea that started this: `TxInputs`/`TxOutputs` are the two largest tables,
they are point-lookup/range-scan shaped, and Bitcoin already uses LevelDB for
exactly that kind of data.

## 2. What was ruled out *before* the split idea

Do not re-litigate these; they were measured.

- **Deferring the `TxInputs`/`TxOutputs` writes is not safe.** `TxOutputs` is
  read synchronously inside `ConnectBlock`: `TransactionRepository::
  GetStakeKernelHashTx` runs a four-way join (`vTx × Chain × TxOutputs ×
  Registry`) and is called from `CheckProofOfStake` (`pos.cpp:219`) and
  `CheckKernel` (`pos.cpp:281`), both reached from `ContextualCheckBlock` →
  `validation.cpp:2172` on **every PoS block**. `TxInputs`/`TxOutputs` are also
  read by `AddOrCancelBadge`, which `IndexBadges` calls in the same block.
  Block N+1's validation reads block N's rows, so a lagging writer breaks
  consensus.
- **`TransactionGetCoinAge` is dead code.** It loops over every input running
  that same join (~17.55 queries/block) and is replaceable from the in-memory
  `CCoinsView` — but it is never called. Declared `pos.h:41`, defined
  `pos.cpp:575`, no callers. The `Checking rewards` bench stage is actually
  `CheckBlockRatingRewards`, already optimised by S3b (`ae642633`).
- **The batched and rowid writers are slower, not faster.** `POCKETDB_INSERT_
  VARIANTS=batch` cut statement runs 3.18x and was **25% slower**; `rowid` was
  a wash. Neither is wired into the sync path. Harness:
  `src/test/pocketdb_insert_batch_tests.cpp`, suite `pocketdb_insert_bench`.

## 3. The two experiments run on this branch

### 3.1 Index-drop ladder

`pocketdb_insert_bench` with `POCKETDB_INSERT_DROP_INDEXES` (comma-separated
exact index names), 500 real mainnet blocks
(`profile/4h/samples-mainnet-1070000.txt`, h=1,070,000–1,070,499),
`POCKETDB_INSERT_PREPOP=6595140` (the real `Registry` depth):

| rung | median µs/blk | p95 |
|---|---|---|
| baseline (all 44 indexes) | 1,161 | 3,456 |
| −10 unhinted `Transactions` indexes | 930 (−20%) | 2,976 |
| −1 unhinted `TxOutputs` index | 1,117 | 3,424 |
| −all 18 unhinted indexes | **856 (−26%)** | 2,871 |

Run-to-run variance is ~4% (the same baseline measured 1,209 on another run).

### 3.2 Planner analysis — `profile/queryplan.py`

Lifts every `R"sql(...)"` literal out of `src/pocketdb`, prepares each against
the real schema with `EXPLAIN QUERY PLAN` (`web.sqlite3` attached), and records
which indexes the plan names.

**Coverage: 250 of 689 literals (36%).** 158 are fragments assembled in C++
that start mid-statement and cannot prepare alone; 281 fail for other reasons.
**64% of the query corpus could not be analysed** — every "unused" verdict
below is provisional.

Of the 18 indexes that no query *names* with `indexed by`:

- **10 are picked by the planner anyway** — `Transactions_Type_RegId1_RegId2_
  RegId3` in **81** prepared queries, `Transactions_Type_RegId1_Time` in 27,
  `Transactions_Type_RegId2_RegId1` in 18, `Chain_Height_BlockNum` in 9.
- **8 look unused**: `Transactions_Type_RegId4_RegId1`,
  `Transactions_Type_RegId1_Int1_Time`, `Transactions_Type_RegId3_RegId4_RegId5`,
  `TxOutputs_ScriptPubKeyId_TxId`, `Ratings_Last_Uid_Height`,
  `Payload_String1`, `Payload_String2_nocase`, `Payload_String7`.

## 4. The constraint that reframes the whole task

**`main.sqlite3` carries 44 secondary indexes, and 25 of them are named in an
`indexed by` hint somewhere in the code** — 39 distinct names, 105 of them in
`ConsensusRepository.cpp` alone. SQLite's `INDEXED BY` is a hard requirement:
a query naming a missing index **fails**, it does not fall back.

The first attempt at the ladder used policy tiers and threw on rung two, which
is how this was found. The insert path is not exempt —
`TransactionRepository::InsertTransactionOutputs` contains:

```sql
not exists (select 1 from TxOutputs indexed by TxOutputs_TxId_Number_AddressId
            where TxId = tx.RowId and Number = ?)
```

**The writer reads the index it is writing to, once per output row.**

Regenerate the two lists with:

```sh
grep -rhoE "indexed by [A-Za-z_]+" --include=*.cpp src | awk '{print $3}' | sort -u   # 39 hinted
# then: select name from sqlite_master where type='index' and sql is not null        # 44 total
```

**Consequence for §3.1:** the 26% was measured by dropping indexes that real
queries depend on. It is an upper bound that trades write cost for read cost —
not a free win. The genuinely-suspicious set is the 8 from §3.2, worth perhaps
**5–10% of the insert (~1 ms/blk)**, with degradation risk on the 64% of
queries that could not be analysed.

## 5. Assessment of the two options

**3a — split SQLite by access pattern** (separate files for `TxInputs`/
`TxOutputs`, own writer, own WAL). SQLite in WAL mode already allows one writer
plus unlimited concurrent readers, and the lock is per *file*, not per database.
The question is what actually contends with the consensus writer on
`main.sqlite3` — after S6a removed the web attach from the main connection
there may be nothing, in which case 3a buys no contention relief and only
moves index maintenance between files. **Unverified; worth one measurement.**

**3b — migrate `TxInputs`/`TxOutputs` to LevelDB.** Its pitch was that LSM
writes beat B-tree index maintenance. But the indexes are mostly read-bearing:
removing them from SQLite means hand-rebuilding them as secondary structures —
new write cost, new code — on top of compaction write amplification (10–30x),
write stalls on the sync path, loss of SQL, and a memory question that moves
rather than disappears. **Plausibly a wash for a very large change.**

Background on the historical memory concern: there are **two** databases here.
The chainstate (UTXO set, block index) is Bitcoin's LevelDB and is still
LevelDB today (`src/txdb.cpp`, `chainstate/`, 68 MB); PocketDb is SQLite. The
"gigabytes of chainstate in RAM" problem is a property of the UTXO cache
bounded by `-dbcache` (`init.cpp:1720-1729`), not of PocketDb, and the SQLite
migration did not address it. `-txindex` exists, is `DEFAULT_TXINDEX = false`
(`validation.h:93`), and is never populated — vestigial.

## 6. Open questions, in the order I'd take them

1. **Close the coverage gap.** 64% of the corpus could not be prepared. The
   fragments are SQL concatenated in C++; reconstructing them is the only way
   to turn §3.2's "8 unused" into a verdict. Until then, dropping any index is
   a guess about the explorer/RPC side.
2. **Measure read-side degradation** for the 8 candidates: drop the index in a
   scratch schema, re-run `EXPLAIN QUERY PLAN`, and count how many plans degrade
   from `SEARCH ... USING INDEX` to a scan. Bind-free, cheap, and it is the
   missing half of the equation.
3. **Settle 3a's premise**: is there any concurrent writer on `main.sqlite3`
   during IBD? If not, 3a is dead and the decision reduces to 3b-vs-stop.
4. **Then decide.** My current recommendation is **stop on the database** —
   the insert's cost is structural (consensus-read tables, planner-used
   indexes, a writer that reads the index it writes) — and spend the effort on
   **for-validation** instead, the one remaining lever that adds cores to a
   path that is single-threaded by construction and touches no database.

## 7. How to reproduce

```sh
cd /root/pocketnet.core/src
make -j5 test/test_pocketcoin            # ~4 min; never while a node is syncing

# the ladder (one rung per invocation; lists are in profile/queryplan.py's docstring method)
POCKETDB_INSERT_SAMPLES=/root/pocketnet.core/profile/4h/samples-mainnet-1070000.txt \
POCKETDB_INSERT_ROUNDS=1 POCKETDB_INSERT_VARIANTS=prod \
POCKETDB_INSERT_DROP_INDEXES="<Name1,Name2>" \
POCKETDB_INSERT_PREPOP=6595140 \
./test/test_pocketcoin -t pocketdb_insert_bench -l message

# the planner pass (needs the datadir present; read-only)
python3 profile/queryplan.py             # QP_DETAIL=1 prints which queries use each index
```

Other knobs on that bench: `POCKETDB_INSERT_VARIANTS=prod,batch,rowid`,
`POCKETDB_INSERT_PREPOP=<registry rows>`, `POCKETDB_INSERT_ROUNDS=<n>`.

## 8. Constraints that apply to any change here

From `AGENTS.md` at the repository root — read it first:

- **No buffer-size experiments.** `-sqlcachesize`, `-dbcache`, `-sqlwalcap`,
  `-sqlwalflush` and friends are closed.
- **Consensus neutrality is non-negotiable.** `web.*` is reporting-only and may
  move freely; anything consensus-read may not move without proof of identical
  outcomes. Every code change ships with tests.
- **Never compile while a node is syncing**; `-j5` or lower otherwise.
- Partial windows are not comparable across runs; `-debug=bench` costs ~9%;
  archive `debug.log` before any run that wipes the datadir.

## 9. Environment

- `/root/.pocketcoin-test` holds a mainnet datadir at h≈1.09 M with
  `main.sqlite3` ≈ 4.9 GB — used read-only by `queryplan.py`. The node is
  stopped. It is a *test* datadir; the harness wipes it per scenario.
- `/root/archives/testnet3_h1750549_20261214T0213Z.tar.gz` +
  `/root/archives/restore_testnet.sh` restore the frozen testnet baseline
  (~6 min) if a testnet leg is ever needed.
- Sample blocks for the bench: `profile/4h/samples-mainnet-1070000.txt`
  (500 blocks, `height hash hex`, dumped with `getblock <hash> 0`).
- Full experiment history: `profile/4h-results.md` and
  `profile/sync-bottleneck-20261214.md`.
