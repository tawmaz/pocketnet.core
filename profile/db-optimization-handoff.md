# SQLite database optimisation — handoff

**Written:** 2026-12-16 05:42Z (updated 2026-12-16 06:05Z — §6.1–6.4 resolved)
**Branch:** `db_optimization`, branched from `bdd5ec7d`
(`syncing_performance_optimization`)
**Box:** idle, no node running, `/root/pocketnet.core` clean
**Task:** decide whether splitting PocketDb (option 3a) or migrating
`TxInputs`/`TxOutputs` to a key-value store (option 3b) is worth building.

**Final assessment: stop on the database (both 3a and 3b closed).** Closing the
query-corpus coverage gap (36% → 98.3% of `Sql()` call sites / 97.6% of
repository literals), running the read-side degradation pass, and verifying
writer contention during IBD made the case against database schema/engine work
stronger, not weaker:

- **35 of the 43 user-defined indexes** (not 25 — ten index names contain
  digits and were missed by `[A-Za-z_]+`) are hard-wired by `INDEXED BY`.
- Only **8** indexes are unhinted, and **only 2** (`Payload_String1`,
  `Ratings_Last_Uid_Height`) are genuinely unused; another **2**
  (`Transactions_Type_RegId3_RegId4_RegId5`, `Chain_Height_BlockNum`) fail over
  cleanly to sibling prefix indexes without scan degradation. Together those 4
  save **~3%** on `InsertTransactions` (~0.3–0.4 ms/blk).
- **Zero concurrent writers** touch `main.sqlite3` during IBD (`tipbench`
  logged 75 cap checkpoints with `busy=0 skipped=0`), so 3a buys zero
  contention relief.

Details and evidence below.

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

**First pass (`cc1a651b`, raw `R"sql()"` literals):** lifted 689 `R"sql(...)"`
literals, prepared 250 (36%), and left 64% unanalysed (C++ string
concatenations, `join(...)` `IN`-lists, ternaries, and `?` characters inside
SQL `--` comments inflating the bind count). From that 36% slice plus a
digit-less `[A-Za-z_]+` hint grep, 18 indexes appeared unhinted and 8 appeared
unused.

**Full-corpus pass (updated `profile/queryplan.py`):** reconstructs every
`Sql(...)` call site across `src/pocketdb/repositories` (expanding C++ string
concatenations, `join(...)` placeholders, ternaries, local SQL variables,
helper methods, and `NotifierRepository` union maps) and strips SQL
comments/string literals before counting `?` parameters.

- **Coverage: 340 of 346 `Sql()` call sites (98.3%)**, producing **456 prepared
  query variants** and covering **638 of 654 repository `R"sql()"` literals
  (97.6%)** (the remaining 35 of 689 literals are DDL in `migrations/`).
- The **6** unprepared call sites cannot execute in production either or are
  one-shot legacy DDL:
  - `MigrationRepository.cpp:450,468` (`Migrate_SearchIndex`) — references the
    transient `web.ContentMap_NEW` table created and dropped inside that
    one-time `dbVersion < 3` migration.
  - `ExplorerRepository.cpp:617` (`GetBalanceHistory`, marked `TODO`) — hints
    non-existent `Balances_Height`.
  - `WebRpcRepository.cpp:2749` (`GetTopAccounts`, marked `TODO`) — hints
    non-existent v1 index `Transactions_Last_Id_Height`.
  - `ConsensusRepository.cpp:1276` (`Exists_HS1S2T`, zero callers in `src/`) —
    missing comma between CTEs (`near "str2": syntax error`).
  - `SearchRepository.cpp:226` (`GetRecommendedAccountByAddressSubscriptions`) —
    writes `indexed by Transactions_Type_RegId2_RegId1 and` instead of `on` at
    line 330 (`near "and": syntax error`).

## 4. The constraint that reframes the whole task

**`main.sqlite3` carries 43 user-defined secondary indexes (44 with
`sqlite_autoindex_BlockingLists_1`), and 35 of the 43 are named in an
`INDEXED BY` hint somewhere in the code.** SQLite's `INDEXED BY` is a hard
requirement: a query naming a missing index **fails**, it does not fall back.

*(Correction to the earlier 25-of-44 count: ten index names contain digits —
`Payload_String2_nocase`, `Transactions_RowId_desc_Type_RegId1`,
`Transactions_Type_RegId1_Int1_Time`, `Transactions_Type_RegId1_RegId2_RegId3`,
`Transactions_Type_RegId1_RegId3`, `Transactions_Type_RegId1_Time`,
`Transactions_Type_RegId2_RegId1`, `Transactions_Type_RegId3_RegId1`,
`Transactions_Type_RegId4_RegId1`, `Transactions_Type_RegId5_RegId1` — so
`[A-Za-z_]+` truncated at the first digit and under-counted hinted schema
indexes by 10.)*

The first attempt at the ladder used policy tiers and threw on rung two, which
is how this was found. The insert path is not exempt —
`TransactionRepository::InsertTransactionOutputs` contains:

```sql
not exists (select 1 from TxOutputs indexed by TxOutputs_TxId_Number_AddressId
            where TxId = tx.RowId and Number = ?)
```

**The writer reads the index it is writing to, once per output row.**

Regenerate the two lists with (note `0-9` and `-i`):

```sh
grep -rhoiE "indexed[[:space:]]+by[[:space:]]+[A-Za-z0-9_]+" --include=*.cpp src | awk '{print $3}' | sort -u
# then: select name from sqlite_master where type='index' and sql is not null   # 43 user-defined (+1 autoindex = 44)
```

### Read-side degradation across all 8 unhinted indexes + the 3 digit-named candidates

Running `python3 profile/queryplan.py --drop-check` clones the production
`main` + `web` schemas into `:memory:` (verified 0 plan differences vs. the
4.9 GB `main.sqlite3`, which carries no `sqlite_stat1`), drops each index one
at a time, and diffs all 456 `EXPLAIN QUERY PLAN` outputs:

| Index | Table | Hinted? | Drop outcome across 456 query variants |
|---|---|---|---|
| `Transactions_Type_RegId4_RegId1` | `Transactions` | **Yes (4)** | **Hard-fails** `GetLastComments`, `GetComments` |
| `Transactions_Type_RegId1_Int1_Time` | `Transactions` | **Yes (2)** | **Hard-fails** `ConsensusRepository::GetScoresData` (consensus!), `SearchRepository` |
| `Payload_String2_nocase` | `Payload` | **Yes (1)** | **Hard-fails** `GetUserAddress`; degrades `ConsensusRepository::ExistsAnotherByName` to table scan |
| `TxOutputs_ScriptPubKeyId_TxId` | `TxOutputs` | No | **Degrades to full table scan (`SCAN o`, 10.1 M rows)** in `ExplorerRepository::GetFromToTransactions` |
| `Payload_String7` | `Payload` | No | **Degrades to full table scan (`SCAN p`, 882 k rows)** in `WebRpcRepository::SearchLinks` |
| `BlockingLists_IdTarget_IdSource` | `BlockingLists` | No | **Degrades to full table scan (`SCAN bl`)** in `GetAccountProfiles`, `GetBlockers` |
| `SocialRegistry_Height` | `SocialRegistry` | No | **Degrades 2 range `DELETE`s to full index scan** in `ChainRepository::EnsureAndTrimSocialRegistry` (consensus indexing) |
| `Transactions_Type_RegId3_RegId4_RegId5` | `Transactions` | No | **Safe switch (0 scans):** 3 plans switch cleanly to `Transactions_Type_RegId3_RegId1` / `Transactions_Type_RegId1_Time` |
| `Chain_Height_BlockNum` | `Chain` | No | **Safe switch (0 scans):** 10 plans (`CurrentHeight`, `GetScoresData`, `WebRepository::Get*`, rollbacks) only filter/bound `Height` and switch to `Chain_Height_Uid` |
| `Ratings_Last_Uid_Height` | `Ratings` | No | **Genuinely unused** (0 hints, 0 planner picks) |
| `Payload_String1` | `Payload` | No | **Genuinely unused** (0 hints, 0 planner picks) |

**Consequence for §3.1:** 3 of the original 8 "unused" candidates are actually
hard-wired by `INDEXED BY` (one in consensus `GetScoresData`), and 2 more
degrade RPC queries into multi-million-row full table scans. Only **2 indexes
are genuinely unused** (`Payload_String1`, `Ratings_Last_Uid_Height`) and **2
more are redundant prefix/covering indexes** (`Transactions_Type_RegId3_RegId4_RegId5`,
`Chain_Height_BlockNum`). Of those 4 safe drops, only
`Transactions_Type_RegId3_RegId4_RegId5` and `Payload_String1` even sit on
`InsertTransactions` tables (`Chain` and `Ratings` are written later in
`ChainPostProcessing::Index`). Measured on `pocketdb_insert_bench` across the
500 mainnet sample blocks, dropping `Transactions_Type_RegId3_RegId4_RegId5`
moves `InsertTransactions` by **−2.9%** (median 855 → 829 µs at `PREPOP=0`;
total 1,935 → 1,866 ms, −3.6%, at `PREPOP=6,595,140` with all 4 safe indexes
dropped) — roughly **0.3–0.4 ms/blk** on mainnet, inside run-to-run noise.

## 5. Assessment of the two options

**3a — split SQLite by access pattern** (separate files for `TxInputs`/
`TxOutputs`, own writer, own WAL). SQLite in WAL mode already allows one writer
plus unlimited concurrent readers, and the lock is per *file*, not per database.
**Verified dead (§6.3):** audit of every `SQLiteDatabase` handle in `src/` plus
the mainnet `tipbench` log proves there is **no concurrent writer** on
`main.sqlite3` during IBD:

- `PocketDb::SQLiteDbInst` (`OpenMode::ReadWriteMain`) is the **sole**
  read-write handle when `-sqlwalflush=0` (the default). All block-connect
  writes (`InsertTransactions`, `ChainPostProcessing::Index`) run sequentially
  under `cs_main`, and mempool writes during IBD are negligible and serialized
  by `m_connection_mutex`.
- `WebPostProcessor` opens `main.sqlite3` with
  `OpenMode::ReadOnlyMainWritableAttached` (URI `mode=ro`) and is paused during
  IBD (`-webpauseibd=1` default) anyway.
- `SQLiteConnection` (RPC workers) and `NotifyBlockProcessor` (WS) open
  `OpenMode::ReadOnlyMain` (`SQLITE_OPEN_READONLY`).
- `WalController` is disabled by default (`-sqlwalflush=0`).
- Empirically, `profile/4h/tipbench.debug.log.gz` shows `main:W` opened once
  and shutdown stats: `cap attempts=75 busy=0 skipped=0`.

Splitting `TxInputs`/`TxOutputs` into a second SQLite file would therefore
relieve zero lock or WAL-checkpoint contention while doubling `COMMIT`/fsync
coordination across two WALs and breaking atomic single-file rollbacks.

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

## 6. Resolution of open questions (§6.1–6.4)

1. **Coverage gap — CLOSED.** `profile/queryplan.py` now reconstructs C++
   query assembly across all 346 `Sql()` call sites in
   `src/pocketdb/repositories`: **340/346 (98.3%) prepare** (456 variants,
   covering **638/654 = 97.6%** of repository `R"sql()"` literals). The 6
   unprepared sites are two one-time migration statements on a temp table and
   four dead/`TODO` methods with broken SQL or stale v1 index names.
2. **Read-side degradation — MEASURED (`queryplan.py --drop-check`).** Of the
   43 user-defined indexes, **35** are hard-wired by `INDEXED BY` (including 3
   of the original 8 candidates once digit-containing names are matched). Of
   the 8 unhinted indexes, 4 degrade queries to full table/index scans, 2
   switch cleanly to sibling prefix indexes (`Transactions_Type_RegId3_RegId4_RegId5`,
   `Chain_Height_BlockNum`), and 2 are genuinely unused (`Payload_String1`,
   `Ratings_Last_Uid_Height`). Dropping all 4 safe indexes saves only **~3%** on
   `InsertTransactions` (~0.3–0.4 ms/blk).
3. **3a contention premise — SETTLED (no contention).** `PocketDb::SQLiteDbInst`
   is the only writable connection to `main.sqlite3` during IBD; `tipbench`
   recorded 75 WAL cap checkpoints with `busy=0 skipped=0`. Option 3a is dead.
4. **Decision — STOP on the database.** Neither 3a (no contention to relieve),
   3b (consensus-read tables + 35 hard-wired indexes + `TxOutputs` anti-join
   probe per output row = rebuilding SQLite's B-trees by hand on top of LSM
   compaction), nor index pruning (~0.3 ms/blk ceiling for safe drops) can
   meaningfully move sync throughput. Spend the effort on **for-validation**
   instead — adding cores to a single-threaded validation path that touches no
   database.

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
python3 profile/queryplan.py                 # QP_DETAIL=1 prints which queries use each index
python3 profile/queryplan.py --drop-check    # simulates dropping each unhinted index and diffs all 456 plans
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

- `/root/.pocketcoin-test` holds a mainnet datadir — **corrected 2026-12-16:
  it is at h≈424,869 with `main.sqlite3` ≈ 1.5 GB and `Registry` ≈ 2.1 M rows,
  not h≈1.09 M / 4.9 GB / 6.6 M.** The harness wiped the 1.09 M datadir when
  `tipcap2048` started and the run was stopped at ~425 k; `webpviso` then ran
  on top of it. Anything that needs the 1.07 M-era data (query-plan analysis at
  production depth, insert-bench fidelity, `Checking rewards` sizing) must
  resume-sync this datadir to ~1.07 M first (~2.4 h at 76 blk/s) or synthesize
  the depth in the bench harness. The node is stopped. It is a *test* datadir;
  the harness wipes it per scenario.
- `/root/archives/testnet3_h1750549_20261214T0213Z.tar.gz` +
  `/root/archives/restore_testnet.sh` restore the frozen testnet baseline
  (~6 min) if a testnet leg is ever needed.
- Sample blocks for the bench: `profile/4h/samples-mainnet-1070000.txt`
  (500 blocks, `height hash hex`, dumped with `getblock <hash> 0`).
- Full experiment history: `profile/4h-results.md` and
  `profile/sync-bottleneck-20261214.md`.

### Addendum (2026-12-16, from the Step 1a night): insert cost is datadir-state-driven

Three bench-on legs on adjacent height bands of the same datadir measured
`Accept SQLite` at 19.86, 32.49 (step1a binary) and **32.48 (old binary,
same state)** ms/blk — and the same step1a binary measured 17.76 on a
*different* datadir lineage at overlapping heights. Insert cost varies
~2.4x with the datadir's write history alone (13.66 fresh → 19.86 → 32.48
as the file aged through tonight's runs), identically for both binaries.
Any index-write-amplification or storage-engine experiment must therefore
measure on a fixed, aged datadir and report its state (height, file size,
write history), or cross-night numbers will not be comparable. See
`profile/4h-results.md` §"Same-night A/B pair".
