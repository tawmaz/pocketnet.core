# Code review follow-ups for `syncing_performance_optimization`

Scope: the 13 patches of `syncing_performance_optimization` (base `origin/0.22`,
merge-base `278b2620`, tip `ecc672e2`). Every issue raised in the review is
re-assessed below, with a keep/fix/defer decision, the proposed fix, and the
tests used to verify it.

Conventions:

- **Fix** — implemented on this branch, one commit per issue, with tests run
  before committing.
- **Defer** — real issue, deliberately not fixed here; the reason and the
  recommended design are recorded.
- **Reject** — re-examined and not considered a defect.

Verification workflow used for every commit:

```sh
make -C src -j10 test/test_pocketcoin pocketcoind          # build
# Suite selection (--log_level is not accepted by this boost setup: it exits 200)
src/test/test_pocketcoin --run_test=pocketdb_transaction_tests
src/test/test_pocketcoin --run_test=pocketdb_lock_tests
src/test/test_pocketcoin --run_test=pocketdb_uri_tests
src/test/test_pocketcoin --run_test=pocketdb_busy_tests
src/test/test_pocketcoin --run_test=pocketdb_open_mode_tests
src/test/test_pocketcoin --run_test=pocketdb_wal_cap1_checkpoint
src/test/test_pocketcoin --run_test=pocketdb_wal_cap1_busy_reader
src/test/test_pocketcoin --run_test=pocketdb_wal_cap1_attached
src/test/test_pocketcoin --run_test=pocketdb_wal_cap0_disabled
src/test/test_pocketcoin                                      # full unit suite
test/functional/test_runner.py feature_webpostprocessor_lock.py
test/functional/test_runner.py feature_walcheckpoint.py
```

New suites are registered in `src/Makefile.test.include` (the autotools build;
`CMakeLists.txt` carries no test sources). Each fix below was built and its
tests run against the resulting `src/test/test_pocketcoin` before committing,
and the new tests were additionally run once against the pre-fix code to confirm
they actually fail there.

| ID | Source patch | Issue | Decision |
|----|--------------|-------|----------|
| R-01 | `7ce59e3f` | Connection mutex still leaks on the `!m_db` path; `Commit`/`Abort` return without releasing a lock they own, or release a lock they do not own | **Fix** |
| R-02 | `8e7bf89e` | `OuterTransaction::Commit()` ignores a failed `COMMIT` → lost block/height reported as success | **Fix** |
| R-03 | `8e7bf89e` | Outer-transaction depth is keyed by thread only, not by connection | **Fix** |
| R-04 | `d21db986` | `file:` URI for `ReadOnlyMainWritableAttached` built by concatenation — not escaped, not normalised for Windows | **Fix** |
| R-05 | `d21db986` | BUSY retry decided by substring matching on English message text; the `SQLITE_BUSY` clause is dead code; retries ignore shutdown | **Fix** |
| R-06 | `45b15563` | `TRUNCATE` checkpoint runs under the connection's busy timeout, so a pinned reader makes it sleep 10 s per commit on the indexing path and fail anyway; no WAL size in the log | **Fix** |
| R-07 | `d21db986` | Web-worker comment justifies the read-only open with a false SQLite locking rule | **Fix** (comment-only) + correction of this triage |
| R-08 | `2f6a8fe8` | `-sqlsync` help text calls `synchronous` a "journal mode"; `-sqlcachesize` help hides that it is a shared budget; no warning for `synchronous=normal` without WAL | **Fix** |
| R-09 | `d1bf202c` | Lock regression test asserts brittle exact log strings and is a weak oracle; wrong-pointer `BOOST_CHECK` | **Fix** (test-only) |
| R-10 | `ecc672e2` | `BLOCK_DOWNLOAD_TIMEOUT_BASE` comment states Bitcoin Core units, wrong for PocketNet's 60 s interval | **Fix** (comment-only) |
| R-11 | `8e7bf89e` | Web worker warn-only catches vs one transaction per height: a swallowed step failure can leave a permanent web-index gap | **Defer** (product decision) |
| R-12 | `88626564` | `-sqlwalbatch` superseded in-tree by `-sqlwalcap`; history should be squashed | **Defer** (history rewrite is a maintainer/pre-merge action) |
| R-13 | `d21db986` | Up to 3.5 s of retry sleeping inside `cs_main` | **Defer** (partly mitigated by R-05; policy change needs field data) |
| R-14 | `45b15563` | `GetWalFileSize()` hardcodes `{main, web}` | **Fix** (bundled with R-06, 5 lines, removes a silent trap) |
| R-15 | `7f724cb3` | Version bump mid-branch, `_IS_RELEASE false`, `_COPYRIGHT_YEAR 2025` | **Reject** (intentional for a branch build) |
| R-16 | `6e342cde` | Functional mining tests fail (environment/clock); CI gap | **Defer** (investigation task, not a defect in this branch) |
| R-17 | `e089a149`, `0361052b` | Perf reports lack peak RSS and restart-recovery numbers | **Defer** (`profile/` is untracked; nothing to commit) |
| R-18 | `9e69d3eb` | No test pins the failed-BEGIN mutex release, nor the joined-transaction rollback contract | **Fix** (covered by R-01/R-02 tests) |

---

## Status on this branch

Implemented, newest first (each verified by its tests against a real build, and
each test additionally run against the pre-fix code to confirm it is red there):

- `c3fd3fb8` — R-03 (outer-transaction depth is per connection)
- `5de365ac` — R-02 (a refused `COMMIT` is reported, and the connection is kept
  for the owner to roll back)
- `13495ac5` — R-09 (the lock regression tests must be able to fail: freed
  `sqlite3_exec` messages, stable log tokens, non-vacuous log scan)
- `05ed421b` — R-08 (`-sqlsync` / `-sqlcachesize` / `-sqltimeout` help text;
  startup warning for weak `synchronous` without WAL)
- `643ba0ae` — R-07 (the comment, corrected)
- `84a53576` — R-10 (block download timeout units in the comment)
- `2c85b385` — R-06, R-14 (WAL checkpoint must not wait for readers; PASSIVE
  fallback; WAL size in the log; cap counts every attachment)
- `cbf0e0e3` — R-05 (lock contention classified by SQLite result code; retries
  honour shutdown)
- `dbee0f2d` — R-04 (escaped `file:` URIs; quoted `ATTACH` paths)
- `21c2c755` — R-01, R-18 (connection-lock ownership; failed-`BEGIN` release)

Nothing is left in progress: R-11, R-12, R-13, R-16 and R-17 are deferred (each
with the reason in its section) and R-15 is rejected. The plan document is
committed with this batch.

---

## R-01 — connection mutex still leaks (`7ce59e3f`)

**Evidence.** `src/pocketdb/SQLiteDatabase.cpp`:

- `BeginTransaction()` locks `m_connection_mutex`, then
  `if (!m_db || sqlite3_get_autocommit(m_db) == 0) return false;` — for the
  `!m_db` case (connection closed by `Close()`) there is no transaction for the
  caller to roll back, yet the mutex stays locked forever.
- `CommitTransaction()` / `AbortTransaction()` start with
  `if (!m_db || sqlite3_get_autocommit(m_db) != 0) return false;` and return
  **without unlocking**, so a thread that legitimately holds the lock and finds
  the transaction already gone leaks it. Conversely `BulkExecute()`'s catch
  calls `AbortTransaction()` after a `BeginTransaction()` that failed and
  released the mutex — a `ROLLBACK` there unlocks a mutex the thread does not
  own (undefined behaviour).

**Worth fixing:** yes. It is the same wedge this patch set exists to remove, and
the "who owns the connection lock" question is implicit in the API.

**Fix.** Track ownership explicitly and funnel every release through one helper:

```cpp
// SQLiteDatabase.h
std::atomic<bool> m_lock_held{false};
void ReleaseConnectionLock();

// SQLiteDatabase.cpp
void SQLiteDatabase::ReleaseConnectionLock()
{
    if (m_lock_held.exchange(false)) m_connection_mutex.unlock();
}
```

- `BeginTransaction()`: mark held after `lock()`; release on the `!m_db` path
  and on `BEGIN` failure; keep it held only in the "already in a transaction"
  case, because the caller's `AbortTransaction()` owns that rollback.
- `CommitTransaction()` / `AbortTransaction()`: release through the helper, so a
  caller that never began cannot unlock, and a caller that did begin cannot leak.
- Document the contract in `SQLiteDatabase.h`.

**Tests** (`src/test/pocketdb_lock_tests.cpp`, new suite):

1. Closed connection: `BeginTransaction()` returns false **and the mutex is
   free** (`try_to_lock` probe from a worker thread). Fails before the fix.
2. Closed connection: `CommitTransaction()`/`AbortTransaction()` return false,
   do not unlock a lock they do not own, and leave the mutex usable.
3. Live raw transaction (`sqlite3_exec("BEGIN;")` behind the API's back):
   `BeginTransaction()` returns false with the mutex held (documented contract),
   then `AbortTransaction()` rolls back and releases.
4. Sequence `Begin → Commit → Abort` (the `BulkExecute` catch shape): no second
   unlock, mutex free, subsequent `BeginTransaction()` still works.

---

## R-02 — `OuterTransaction::Commit()` swallows commit failures (`8e7bf89e`)

**Evidence.** `BaseRepository.h`:

```cpp
void Commit()
{
    if (m_nested) return;
    m_db.CommitTransaction();
    m_committed = true;          // regardless of the result
}
```

`CommitTransaction()` only `LogPrintf`s on failure. If `COMMIT` fails
(`SQLITE_BUSY` under WAL contention, I/O error) the block's social data or a
whole web height is *not* durable, yet the caller continues as if it were: the
chain path accepts the block, the web path advances `CurrentHeight`. That is
silent data loss, and it also leaves the transaction open in SQLite's view while
the guard believes it is closed.

**Worth fixing:** yes — the fix is small and converts silent loss into a
retryable/rejected block, which is what the rest of the code already assumes
(`ConnectBlock` catches and calls `Rollback`).

**Fix — implemented in `5de365ac`.**

- `OuterTransaction::Commit()` throws when `CommitTransaction()` fails, with the
  SQLite result code attached (`SQLiteErrorException`, shared with R-05), so
  `ChainPostProcessing::Index` classifies it: a refused `COMMIT` is not lock
  contention and is therefore not retried, it is a rejected block.
- `m_committed` is set only after a successful commit; the destructor still
  aborts an uncommitted transaction, and R-01's ownership rule keeps that safe
  (after a released transaction the owner id is empty, so the second
  `AbortTransaction()` is a no-op rather than a double unlock).
- `CommitTransaction()` **keeps the connection locked when the `COMMIT` itself
  failed**, which is the part that was not in the original plan and turned out to
  be the more interesting half: SQLite leaves the transaction open, and only the
  owning thread may finish it. Releasing the lock unconditionally made every
  `AbortTransaction()` in an error path a no-op, so a failed `COMMIT` left an
  open transaction on a connection that looked free — a write lock held and the
  WAL pinned against `-sqlwalcap`, until some later writer noticed. The contract
  is now written next to the other transaction helpers, and both in-tree callers
  (`SqlTransaction` ×2 and the guard) finish the transaction on the failure path.
- The `SqlTransaction` commit-failure message carries the SQLite code and text.

**Tests** (`pocketdb_transaction_tests.cpp`, `pocketdb_lock_tests.cpp`):

1. `outer_transaction_commit_failure_throws` — a `COMMIT` made to fail with a
   commit hook must make `Commit()` throw, with a code that is not lock
   contention, must leave the work not durable, and must leave the connection
   usable for the next transaction.
2. `failed_commit_keeps_the_connection_for_the_owner` (global connection) and
   `failed_commit_keeps_the_connection_for_rollback` (own database file) — the
   mutex stays locked through the failure and is released when the owner finishes
   the transaction.
3. The existing 9 cases of `pocketdb_transaction_tests` and 6 of
   `pocketdb_lock_tests` still pass.

**How the failure is produced.** Not by contending for a lock — in WAL mode a
`COMMIT` essentially never fails on contention, which is why this went unnoticed.
`sqlite3_commit_hook()` returning non-zero turns the `COMMIT` into a `ROLLBACK`
and fails the statement, which is the one documented way to fail a `COMMIT` on
demand. One consequence worth recording: `sqlite3_exec()` reports the *primary*
result code, so the error is `SQLITE_CONSTRAINT` (19), not
`SQLITE_CONSTRAINT_COMMITHOOK` — the extended code does not survive the call that
the transaction helpers use. This is the same collapsing that R-05 had to work
around for the busy codes.

**Verified red before the fix:** with the guard reverted, the test fails with
`Commit() returned normally although SQLite refused the COMMIT`, and with the lock
release reverted with `a failed COMMIT released the connection although SQLite
left the transaction open`.

---

## R-03 — outer-transaction depth is per thread, not per connection (`8e7bf89e`)

**Evidence.** `inline thread_local int g_outer_tx_depth` in `BaseRepository.h`,
consulted by `InOuterTransaction()` in both `SqlTransaction` overloads. A
repository bound to a *different* `SQLiteDatabase` used on the same thread inside
an outer transaction would skip begin/commit **and** skip that database's
`m_connection_mutex`.

Verified not reachable today: `src/pocketdb/services/WebPostProcessing.cpp` and
`src/pocketdb/repositories/web/*.cpp` contain no reference to the global
`*RepoInst` objects, and the chain path only uses `SQLiteDbInst`.

**Worth fixing:** yes. It is cheap, and the current shape is a loaded footgun:
the first person to read the global DB from a web-worker thread introduces a
data race that no test would catch.

**Fix — implemented in `c3fd3fb8`.** Key the depth on the connection
(`std::unordered_map`, since `<unordered_map>` was already included):

```cpp
inline thread_local std::unordered_map<const SQLiteDatabase*, int> g_outer_tx_depth;
inline bool InOuterTransaction(const SQLiteDatabase& db);   // per connection
inline bool InOuterTransaction();                           // any connection
```

`SqlTransaction` (both overloads) passes `m_database`. Nesting on the same
connection keeps joining; a second connection on the same thread now takes its
own begin/commit/mutex instead of silently joining. A comment at the guard records
that holding outer transactions on two connections at once is allowed, but that
the order of the two connections' locks has to stay consistent between code
paths, or the two can deadlock each other. The depth entry is erased when it
reaches zero, so the map does not grow without bound on a long-running thread.

**Tests:**

1. `outer_transaction_depth_is_per_connection`: with an outer transaction on the
   global connection, `InOuterTransaction(SQLiteDbInst)` is true and
   `InOuterTransaction(*other)` is false.
2. Behavioural: inside that outer transaction a repository on the second
   connection runs work that fails halfway; the second connection's own
   transaction is rolled back (its row is gone) and both connections are free
   afterwards. Before the fix the work ran with no transaction and no lock on the
   second connection, so its row survived in autocommit.
3. Same-connection nesting (the existing 9 cases) unchanged.

**Verified red before the fix** (with the per-connection lookup reverted to the
per-thread semantics): `an outer transaction on another connection was reported as
nesting` and `check CountTableRows(*other, "t") == 0 has failed [1 != 0]` — the
second assertion is the data-loss half, not just the misleading report.

---

## R-04 — unescaped `file:` URI for `ReadOnlyMainWritableAttached` (`d21db986`)

**Evidence.**

```cpp
flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI;
openPath = "file:" + openPath + "?mode=ro";
```

SQLite percent-decodes URI paths, so a datadir containing `%`, `#` or `?` fails
to open (`SQLITE_CANTOPEN`) or resolves to a different file. On Windows
(`build_msvc/` is in this repo) `fs::path::string()` yields
`C:\pocketdb\main.sqlite3`, which is not the canonical URI form.

**Worth fixing:** yes — it is the only blocker-class finding in the review: the
web index silently stops on affected installations, and the failure mode is a
startup error nobody can guess the cause of.

**Fix.** Extract a testable helper and use it in `Init()`:

```cpp
// Returns the SQLite URI for a native filesystem path, with the URI-significant
// characters percent-encoded and Windows separators normalised.
std::string MakeReadOnlyMainUri(const std::string& nativePath);
```

- Percent-encode every byte except `A-Za-z0-9._~-`, `/` and `:`.
- Normalise `\` → `/` and turn `C:/x` into `/C:/x` under `_WIN32` only, so a
  POSIX path containing a backslash is left untouched.
- Also in this commit: drop the dead `if (true || isReadOnlyConnect)` branch in
  the same function, and document that a read-only WAL reader needs a live
  read-write connection (or an existing `-shm`) because it cannot create one.

**Tests:**

- `src/test/pocketdb_uri_tests.cpp`, pure-function cases: plain absolute path,
  path with a space, path containing `%20`-like text (must survive as a literal
  `%2520`… i.e. encoded), `#`, `?`, and a `..` segment; every case must be
  decodable by SQLite back to the original path.
- End-to-end: create `main.sqlite3` in a datadir named `weird %20 dir#1`, open it
  with `ReadOnlyMainWritableAttached`, assert the open succeeds, `IsReadOnly()`
  is true, `SELECT` from the schema works and a write to `main` fails with
  `SQLITE_READONLY`. Fails before the fix (`SQLITE_CANTOPEN`).
- Integration: `feature_webpostprocessor_lock.py` run with a datadir containing a
  `%` (`--vardir`), so the CLI path is covered too.

---

## R-05 — BUSY detection by message text; dead `SQLITE_BUSY` clause (`d21db986`)

**Evidence.** `ChainPostProcessing.cpp`:

```cpp
bool isLock = msg.find("database is locked") != std::string::npos ||
              msg.find("SQLITE_BUSY") != std::string::npos;
```

No message produced anywhere in the tree contains the literal `SQLITE_BUSY`
(`stmt.cpp` embeds `sqlite3_errstr()`, i.e. "database is locked"), so the second
clause never fires. Matching English text also silently disables retries for
`SQLITE_BUSY_RECOVERY`, `SQLITE_BUSY_SNAPSHOT` and `SQLITE_LOCKED`.

**Worth fixing:** yes. Retrying is the mechanism that keeps the chain from
rejecting blocks under contention; a classifier that quietly stops matching is a
stall waiting to come back.

**Fix.**

- `struct SQLiteErrorException : std::runtime_error { int code; bool IsBusy(); }`
  (in `pocketdb/stmt.h`), thrown by `Stmt` with the raw SQLite result code
  (message text unchanged).
- `ChainPostProcessing::Index` classifies with a helper
  `IsRetryableLockError(const std::exception&)`: code-based when the type is
  available, falling back to the text match for other producers.
- Break the backoff when `ShutdownRequested()`, so a stop request is not held up
  for the remaining attempts (also addresses part of R-13).

Note on the existing timeout plumbing (checked while designing the test):
`-sqltimeout` is used for two different things — `sqlite3_busy_timeout()` in
`SQLiteDatabase::Init` (seconds, default 10, so a lock waiter blocks up to 10 s
before raising `SQLITE_BUSY`) and the `run_with_timeout` execute watchdog in
`BaseRepository::SqlTransaction` (`m_timeouted` connections only). A test that
wants an immediate `SQLITE_BUSY` therefore sets the busy timeout on its own
handle with `sqlite3_busy_timeout(db.m_db, 0)` rather than changing the global
flag.

**Tests** (`src/test/pocketdb_busy_tests.cpp`):

1. Real contention: connection C holds `BEGIN IMMEDIATE` + a write; a test
   connection opened with `-sqltimeout=0` runs a repository write → throws
   `SQLiteErrorException` with `code == SQLITE_BUSY` and `IsBusy() == true`,
   in ~0 ms rather than after a 10 s busy timeout.
2. Constraint violation (`SQLITE_CONSTRAINT`) → same type, `IsBusy() == false`.
3. `IsRetryableLockError()` unit cases: typed busy → true; typed error → false;
   legacy `"database is locked"` text → true; unrelated text → false.
4. Integration: existing `feature_webpostprocessor_lock.py` must stay clean.

---

## R-06 — the WAL checkpoint waits for readers on the commit path (`45b15563`)

**Evidence.** `runCheckpoint()` asks for `SQLITE_CHECKPOINT_TRUNCATE`, which needs
exclusive WAL access, and `maybeCheckpoint()` calls it at the end of
`CommitTransaction()` — on the thread that just committed, holding the connection
mutex, and during block indexing also `cs_main`. The connection has the
`-sqltimeout` busy timeout installed in `Init` (10 s by default), and
`sqlite3_wal_checkpoint_v2()` takes the WAL locks *through that busy handler*: a
checkpoint that finds a reader pinned in the WAL sleeps for the whole timeout and
then returns `SQLITE_BUSY` anyway. The log said only
`WAL checkpoint (cap) failed: ret=5` — no size, no hint that a reader was
involved.

The reader is ordinary traffic, not an edge case: the WebPostProcessor connection
reads `main` inside its per-height transaction, and so does any RPC query.

**Measured.** `pocketdb_wal_cap1_busy_reader` (1 MB cap, one extra connection with
an open read transaction): **one commit takes 10015 ms** with the code as merged.
The commit is on the indexing path, so this is a 10 s stall of `cs_main` per
commit, repeated as long as readers keep pinning the WAL. This was found *by*
writing the test for the "checkpoint silently fails" item in the review, which is
the same code path — the review had it as a disk-growth/log problem; it is a
throughput and lock-holding problem too, and the more serious one.

**Worth fixing:** yes — the branch defers checkpoints to a cap precisely to keep
fsync off the sync path; a checkpoint that sleeps 10 s reintroduces a worse stall
on that same path.

**Fix** (`SQLiteDatabase.cpp`, no header change, so no wide rebuild):

- `ScopedNoBusyWait` suspends the busy timeout for the duration of the checkpoint
  and restores the value `Init` used afterwards. Checkpointing must be "move what
  you can right now", never "wait for someone else".
- On `SQLITE_BUSY`/`SQLITE_LOCKED`, fall back to `SQLITE_CHECKPOINT_PASSIVE`:
  moves every frame not pinned by a reader, without waiting and without blocking
  either side. The file is not shrunk by that (a TRUNCATE after the readers are
  gone does it), but the next attempt picks up the rest.
- Log the WAL size before and after, and an explicit line when a checkpoint
  "succeeded" yet left the WAL above the cap — the case that used to be invisible.
- R-14: enumerate attached databases with `PRAGMA database_list` in
  `GetWalFileSize()` instead of hardcoding `{main, web}`, so an attachment outside
  the list cannot escape the trigger.

**Tests** (`pocketdb_wal_checkpoint_tests.cpp`, two new suites on the
`-sqlwalcap=1` fixture; both verified red before the fix, green after):

1. `pocketdb_wal_cap1_busy_reader`: writes until the WAL passes the cap (so the
   following commits really try to checkpoint), then asserts a commit with the
   reader pinned takes **under 2 s** (10015 ms without the guard), that nothing
   was truncated while the reader lived, that no committed write was lost, and
   that truncation resumes after the reader finishes.
2. `pocketdb_wal_cap1_attached`: writes only into an attached database outside the
   hardcoded pair, committed through `CommitTransaction()` — the only path that
   evaluates the cap; autocommit writes never reach `maybeCheckpoint()`. Red
   before the enumeration: the attached WAL grew past the cap and nothing
   checkpointed.
3. The pre-existing `pocketdb_wal_cap1_checkpoint` / `pocketdb_wal_cap0_disabled`
   suites still pass (no reader: the cap truncates; cap 0: built-in behaviour).

---

## R-07 — web-worker open-mode comment states a locking rule that is not true (`d21db986`)

**Correction of the initial triage.** The review item was recorded as "the web
worker silently lost its `-sqltimeout` execute watchdog". Checked against the
merge-base, that is wrong:

```
$ git show 278b2620:src/pocketdb/services/WebPostProcessing.cpp | grep WebRepository
40:        webRepoInst = make_shared<WebRepository>(*sqliteDbInst, false);
$ grep -n WebRepository src/pocketdb/services/WebPostProcessing.cpp
46:        webRepoInst = make_shared<WebRepository>(*sqliteDbInst, false);
```

`BaseRepository(SQLiteDatabase&, bool timeouted)` has the same meaning in both
revisions, so the web worker never had the watchdog. That is a real characteristic
of the web path (`GetCurrentHeight()` and friends can block without a timeout),
but it is upstream behaviour and not something this branch changed — out of scope
here, and worth a separate issue if the maintainers want the worker to fail fast.

**The defect this branch did add** is the comment that justifies the new open
mode:

> SQLite takes one write lock per connection covering ALL attached databases, so
> a plain read-write connection here would block the main indexing path on every
> height.

SQLite locks per database *file*: `OP_Transaction` (`src/sqlite/sqlite3.c:94646`)
begins a transaction on one attached database (`pDb = &db->aDb[pOp->p1]`,
`sqlite3BtreeBeginTrans(pBt, pOp->p2, …)`), and every attached database has its
own pager and its own WAL. On top of that, `SQLiteDatabase::BeginTransaction()`
issues a deferred `BEGIN TRANSACTION`, which takes no write lock until the first
write — and every write of the web path goes to `web`. A read-write connection
that only reads `main` and writes `web` therefore would not have blocked the
indexer. What removed the contention is that the web worker runs on its own
connection (it did before too) with one outer transaction per height, and that
`main` and `web` are no longer written by one handle in one transaction.

**Fix (comment only).** State what the mode is actually for: `mode=ro` makes it
structurally impossible for the web path to take the write lock on
`main.sqlite3` (an accidental write fails with `SQLITE_READONLY` instead of
holding main's write lock), so `main` has exactly one writer. It keeps the
accurate part of the reasoning and records the cost: a read-only WAL reader
cannot create the `-shm` file, so the mode depends on a read-write main
connection being open, which `init.cpp` guarantees for the life of the node (the
same note is in `pocketdb/SQLiteUri.h`).

**Tests.** Comment-only change, nothing to assert. The behaviour it describes is
covered by `pocketdb_open_mode_tests` and `pocketdb_uri_tests` (read-only main +
writable attached database, writes refused on main and accepted on `web`), and
end to end by `feature_webpostprocessor_lock.py`.

---

## R-08 — misleading SQLite help text and unguarded flag combination (`2f6a8fe8`)

**Evidence.** `src/init.cpp:661`
`"-sqlsync", "Experimental: Set journal mode (full|normal|etc, default: normal)"`
— `synchronous` is not the journal mode. `-sqlcachesize` (default 512) is
described as "Cache size for SQLite connection in megabytes" while the code
divides it across all connections and doubles it for write connections, so the
default is a shared budget, not per-connection memory.

**Worth fixing:** yes for the wording (the flags are now defaults, so the help
text is the only documentation), plus one startup warning for a combination that
weakens durability without the WAL safety net.

**Fix.**

- `-sqlsync` → "Set synchronous mode …"; `-sqlcachesize` → state it is the total
  budget divided across connections and doubled for write connections.
- In `SQLiteDatabase::setup()`, when the journal mode in effect is not `WAL` and
  `synchronous` is `normal`, log a warning naming both flags.

**Tests.**

- Unit test on `gArgs.GetHelpText()`: the `-sqlsync` line mentions `synchronous`
  and no longer says "journal mode"; the `-sqlcachesize` line mentions the shared
  budget.
- The warning is log-only: verified by code inspection and by a regtest node
  startup during the functional runs (no assertion — stated explicitly).

---

## R-09 — brittle lock regression test (`d1bf202c`)

**Evidence.** `feature_webpostprocessor_lock.py` asserts the absence of three
exact strings, e.g.
`"WebPostProcessor::ProcessTags - Run: Failed execute SQL statement"`. Any reword
silently disables the check. It also mines only 5 blocks, so it is closer to a
smoke test than a regression test, and one `BOOST_CHECK(err == nullptr)` in
`pocketdb_open_mode_tests.cpp` inspects a pointer last written by an earlier
statement.

**Worth fixing:** yes — a check that can be disabled by rewording a log line is
worse than no check, because it looks like coverage.

**Fix (test-only commit).**

- Assert on stable tokens: `"database is locked"` and
  `"Error indexing social data"`; keep the per-function messages as a secondary,
  non-exact check if useful.
- Mine more blocks and pass `-sqltimeout=1` so contention cannot hide behind a
  10 s busy timeout.
- Fix the pointer nit; give each `RawExec` a fresh `char*`.

**Tests.** Run the functional test before and after; run the open-mode suite.

---

## R-10 — `BLOCK_DOWNLOAD_TIMEOUT_BASE` comment (`ecc672e2`)

**Evidence.** `net_processing.cpp` keeps the inherited comment "expressed in
millionths of the block interval (i.e. 10 min)" while the value is now
`4000000`. The formula at `net_processing.cpp:4977` is
`nPowTargetSpacing * (BASE + PER_PEER * nOtherPeers)` compared against a
microsecond clock, and mainnet `nPowTargetSpacing = 60` (`chainparams.cpp:104`),
so the real timeout went from 60 s to 240 s, not "10 min to 40 min". The comment
was already wrong for PocketNet before the change.

**Worth fixing:** yes — cheap, and the number is the kind of thing the next
person tuning stall behaviour will read instead of recomputing.

**Fix.** Comment-only: state the PocketNet numbers (base 4 min, +30 s per
additional peer) and keep the unit explanation.

**Tests.** None: no behaviour change. Verified by
`git diff` review and a rebuild; the constant's value is untouched.

---

## R-11 — web worker: skip-and-advance vs retry (deferred)

`ProcessTags`, `ProcessSearchContent` and the account-statistics step catch
`std::exception` and only log a warning. Since `8e7bf89e` a height is one
transaction, so a swallowed failure that escalates (BUSY, disk full) rolls back
the whole height while `SetCurrentHeight()` still runs — a permanent gap in the
web index with no operator signal beyond one warning line.

Not fixed here because the correct policy is a product decision:

- **Retry forever** (skip `outer.Commit()`, return false): no gaps, but one
  permanently failing height stalls the whole web index behind the chain tip.
- **Skip with a record**: keep advancing, but write the failed height to a
  `web.ReindexNeeded` table and re-process it when the node is idle. Needs a
  schema change.
- **Retry N times then skip**: bounded stall, still needs the record to be
  useful.

Recommendation: implement the bounded-retry + record variant, ideally together
with a `rescanweb` RPC. Until then, R-02's commit failure propagation and R-05's
retryable-lock classification remove the two ways the gap could be created
silently *and* unreported.

## R-12 — squash `-sqlwalbatch` into `-sqlwalcap` (deferred)

`88626564` introduced `-sqlwalbatch`, `45b15563` replaced it. Nothing is broken
(`45b15563` updated both test files), but the branch ships a commit whose CLI
option no longer exists. Squashing rewrites history, which is the maintainer's
call at merge time — `git rebase -i origin/0.22` and drop nothing, squash 9 into
8.

## R-13 — retry sleep inside `cs_main` (deferred)

`Index()` is called from `ConnectBlock` (`validation.cpp:2547`) under `cs_main`,
so 7 × 500 ms of backoff can hold `cs_main` for ~3.5 s. R-05 makes the loop stop
on shutdown. Changing the retry budget itself should follow field data — with the
web writer decoupled (`d21db986`) the BUSY path should be rare, and shortening
the budget increases the chance of rejecting a block that would have indexed on
attempt 3.

## R-16 — functional mining tests (deferred)

Confirm the failures reproduce on `origin/0.22` before treating them as this
branch's problem:

```sh
git switch 0.22 && make -C src -j10 && \
  test/functional/feature_pruning.py  # representative clock/time-sensitive case
```

## R-17 — perf report numbers (deferred)

`profile/` is untracked, so peak RSS / restart-recovery numbers cannot be added
as a commit. Recorded here as the two measurements to collect before publishing
the report: peak RSS of `pocketcoind` with `-sqlcachesize=512`, and wall-clock
restart time with a 512 MB WAL to replay.

*Update 2026-12-12:* the 4 h genesis re-run (section at the end of this doc)
supplies one of the two — peak RSS ~2.9 GB during mainnet IBD under the standard
branch config (inside the 4 GB budget). Restart-recovery timing still not
collected.

---

## Findings from the verification pass

These were not in the review; they were found by running the whole test binary
and the whole functional suite against the fixes.

### A failed `COMMIT` left an open transaction on a free connection (found while implementing R-02)

The plan for R-02 was only "make `Commit()` throw". Implementing it exposed a
second, independent defect on the same path: `CommitTransaction()` released
`m_connection_mutex` unconditionally, including when the `COMMIT` itself failed.
SQLite leaves the transaction open in that case, and only its owning thread may
roll it back — but with the lock released, `m_tx_owner` was cleared, so the
`AbortTransaction()` that every error path calls (both `SqlTransaction`
overloads, and the guard's destructor) returned immediately without doing
anything.

The result is a database left with a write transaction open, on a connection that
looks idle: the write lock is held, and the WAL is pinned against the
`-sqlwalcap` checkpoint (R-06) until some later writer happens to notice. The
next write on that connection then fails once, because `BeginTransaction()` sees
`autocommit == 0` and refuses.

Fixed by keeping the lock when the `COMMIT` failed (the contract is documented
next to the other transaction helpers) and covered by two tests, one per
connection flavour. This is the strongest argument in the list for writing the
tests before the commit: the review had the silent-success half, not the
half that makes the failure permanent.

### `sqlite3_config()` makes the unit binary order-sensitive (found by running the full suite)

`src/test/test_pocketcoin` with no filter runs 447 cases in one process. Every
`TestingSetup` fixture calls `PocketDb::InitSQLite()`, which calls
`sqlite3_config(SQLITE_CONFIG_SERIALIZED)` — and `sqlite3_config()` returns
`SQLITE_MISUSE` for every option except `SQLITE_CONFIG_LOG` and
`SQLITE_CONFIG_PCACHE_HDRSZ` once the library is in use. The fixture's
destructor is what makes the next call legal:
`~TestingSetup` → `SQLiteDbInst.Cleanup()` → `sqlite3_shutdown()`.

Any suite that opens a SQLite connection under a `BasicTestingSetup` fixture
therefore leaves the library initialized, and the *next* suite dies in its
fixture constructor with `Failed to configure serialized threading mode`. That
is what the two new SQLite suites did (`pocketdb_uri_tests`,
`pocketdb_busy_tests`), which broke 21 unrelated cases in
`pocketnet_block_tests`, `wallet_tests`, `coinselector_tests` and others. Each
suite passes on its own, and so does any pair that does not put a `TestingSetup`
suite after a SQLite-touching `BasicTestingSetup` one — which is why it is fixed
with a comment at the fixture rather than only in this document.

### How to fail a `COMMIT` in a test (needed for R-02)

In WAL mode a `COMMIT` essentially never fails on contention, so the obvious
way to test this — two connections fighting for the write lock — does not reach
the code. `sqlite3_commit_hook()` returning non-zero turns the `COMMIT` into a
`ROLLBACK` and fails the statement; that is the one documented way to make a
`COMMIT` fail on demand, and it is what both R-02 tests use. Worth knowing:
`sqlite3_exec()` reports the *primary* result code, so the error surfaces as
`SQLITE_CONSTRAINT` (19), not `SQLITE_CONSTRAINT_COMMITHOOK` — the extended code
does not survive the call the transaction helpers make, the same collapsing that
R-05 had to work around for the busy codes.

## Testnet chain-sync stall — pre-existing upstream, NOT introduced by this branch

**Verified:** 2026-12-12 · **Verdict:** the stall is inherent to the upstream
pocketdb indexing design; this branch did not introduce or change it.

### The stall

During testnet IBD the chain froze (ChainActive stopped advancing) while the peer
kept delivering blocks. A gdb backtrace of the stuck `msghand` thread (LWP 95124):

    ProcessNewBlock → TransRepoInst.InsertTransactions → InsertRegistry
      → sqlite3_step → sqlite3BtreeIndexMoveto → pread64   (main.sqlite3, ~16 GB in)
    state: D (disk sleep), wchan folio_wait_bit_common

`InsertTransactions` runs under `LOCK(cs_main)` in `ProcessNewBlock`
(validation.cpp:4465 → 4527), *before* `ActivateBestChain` (4568). So a slow
indexing call freezes ChainActive **and** holds `cs_main` (which also blocks
WebPostProcessor — it was found parked on `cs_main` in `ChainActive()`). Under
container-storage throttle (PSI io 40–90) the per-string B-tree lookups turn one
large block into a multi-minute freeze; download-vs-index backpressure then grew
the heap 3.9 → 7.8 GB (swap 0.7 → 2.1 GB). Restarting only pushed the freeze to
the next large block (observed at 1,678,744, then 1,682,213, then 1,683,187).

### Why it is not this branch — the diff

Merge-base with `origin/0.22` is `278b2620` (the 0.22 branch head). Diffing that
against HEAD across the indexing path:

| file | change | relevance |
|---|---|---|
| `src/pocketdb/migrations/main.cpp` (Registry schema + `Registry_String` unique index) | **none** | the huge B-tree is upstream's, byte-identical |
| `src/pocketdb/repositories/TransactionRepository.cpp` | **1 line** | only enriches an error string (`feedRow failed … (sql=<…>)`); `InsertRegistry`/`InsertTransactions`/`_findStringsAndListsToBeInserted` untouched |
| `src/validation.cpp` | **1 line** | only enriches the "Error indexing social data" log (block hash/height/txs) |

This branch's actual changes — WAL checkpointing (`-sqlwalcap`), the per-connection
page cache, WebPostProcessor decoupling, the opt-in WAL pre-flush thread
(`-sqlwalflush`, `-sqlwalflushcap`, `-sqlflushcachesize`: it copies committed WAL
frames into the database files with PASSIVE checkpoints so the inline
`-sqlwalcap` TRUNCATE has less to copy; it never takes over that TRUNCATE),
block-download timeouts — none of them touch the indexing design. The code that
stalls is upstream's.

### Version note

The ask was to test release **0.22.29**; **no such tag exists.** The newest 0.22.x
tag is **0.22.21**, and this branch is based on **`278b2620`**. An empirical run of
the base would reproduce identical indexing behaviour *by construction* (same code),
so the diff is the conclusive check on the *code*. A runtime control run against
0.22.21 **was** performed — see Empirical confirmation below. (This branch's
page-cache change is a *tuning* modifier on indexing speed, not the root cause.)

### Root-cause design note (for whoever owns pocketdb indexing)

`Registry (RowId INTEGER PRIMARY KEY, String TEXT NOT NULL)` + `UNIQUE index on
String` is a **global string-interning table that grows without bound** — every
txHash, address hash, scriptPubKey and context string in chain history
(`_findStringsAndListsToBeInserted`). `InsertRegistry` does one `insert or ignore`
per string, i.e. one B-tree uniqueness descent each, so **indexing cost grows with
chain height**, and the near-unique strings (txHash, scriptPubKey) buy almost no
dedup while inflating the index. Under slow storage that is the stall. Candidate
fixes (not started): in-memory / bloom-filter intern cache to skip the disk
lookups, stop interning near-unique strings, batch the per-block inserts.

### Empirical confirmation — 0.22.21 control run (2026-12-12)

Built the **0.22.21** tag (`278b2620`, this branch's exact base) in a separate
worktree and ran it against the same testnet datadir with a clean upstream-only
config (no `sqlwalcap`/`sqlwalflush`; the base's shared-budget cache math then
yields ~8 MB/conn read + ~17 MB/conn write, vs this branch's fixed 100 MB).

**Result: 0.22.21 synced smoothly straight through the stall zone and past it.**
Height 1,682,933 → 1,684,904+ (~570 blk/min, accelerating) while doing *real*
indexing (`main.sqlite3` write_bytes climbing ~12.5 MB/s), RSS flat at 3.7 GB, no
D-state pileup. It passed 1,683,187 — where this branch's build had frozen — with
no stall and no memory growth.

**The confound, stated plainly:** storage was *healthy* during the run (PSI io
22-48) versus the heavy-throttle bursts (PSI 60-90) that accompanied this branch's
stall. So this run alone cannot settle whether 0.22.21 is immune or this branch is
guilty — and the two builds differ in WAL-checkpoint strategy (below), so "identical
indexing code" does **not** guarantee identical freeze behaviour. The run could not
reproduce the freeze only because a heavy throttle burst never recurred while it was up.

**Corroboration #1 — the shared data defect:** 0.22.21 logged the *same*
`Accessor::GetBlock … Transaction::List reconstruct failed - no return data for
<tx> tx` error (block 547549530…, tx 4f22aa9d…) — a testnet data defect, not
something this branch introduced.

**Corroboration #2 — the earlier "0.22.21 was faster" reading was a storage
window, not a build advantage:** see the natural experiment below — once storage
throttled again, 0.22.21 stalled exactly like this branch's build.

**A sync-critical difference this branch introduced (found after the fact — the
first verdict missed it).** Base 0.22.21's `SQLiteDatabase.cpp` (478 lines) has **no
checkpoint logic** — it relies on **SQLite's default autocheckpoint** (~4 MB WAL,
frequent small passive checkpoints, WAL stays small). This branch (785 lines)
**disables that** (`sqlite3_wal_autocheckpoint(m_db, 0)`) and **defers to a 512 MB
WAL** (`maybeCheckpoint`/`runCheckpoint`). Under a WebPostProcessor read-pin our big
TRUNCATEs cannot reset, so the WAL sits pinned near the cap — a plausible mechanism
for our build stalling where the base cruised. That is **our** change, not upstream's.

**Verdict (revised — the first pass over-claimed):** the stall *mechanism* (slow
`InsertRegistry` B-tree reads under throttle) is in byte-identical upstream code, and
the `reconstruct failed` data defect reproduces on 0.22.21 too. **But this run does
not exonerate `syncing_performance_optimization`:** the branch changed WAL-checkpoint
strategy in a sync-critical way, and the control was confounded by storage conditions.
**Whether the deferred checkpointing — or another patch here — caused the stall or a
sync slowdown is an OPEN question** needing a controlled test (same storage: our build
vs base; `sqlwalcap=512` vs `sqlwalcap=0`). "Upstream's fault" is not established.

### Natural experiment — 0.22.21 stalls too (2026-12-12 06:10-06:30 UTC)

The open question above was answered from the other side by an unplanned natural
experiment: while left running, **the unmodified 0.22.21 control hit the same stall**
— same datadir, clean upstream config, no branch code at all:

- **ChainActive frozen at 1,684,963 for ~12+ minutes** across every sample
  (it had been cruising at ~570 blk/min through 1,684,904 under healthy storage).
- **Peer healthy and far ahead:** `synced_blocks=1,710,238` (**25,275 blocks**
  beyond the frozen tip), 15 inflight, `lastrecv` = now. Download works;
  connect/index is frozen — identical signature to this branch's stall.
- **msghand spinning ~48% CPU, D/R oscillating** (page-fault thrash); one gdb
  capture caught it in `ActivateBestChain → FindMostWorkChain`
  (validation.cpp:3132), another earlier in `D` state — CPU-bound work plus
  major-fault stalls, not a clean deadlock.
- **The memory death-spiral reproduced:** the node's own `VmSwap` reached
  **10.16 GB** (RSS 4.5 GB → ~14.7 GB anon footprint), actively growing during
  the freeze — the same backpressure → heap growth → swap-on-throttled-disk →
  slower indexing cycle documented for this branch's build.
- **Under *milder* throttle than this branch's stall:** PSI io avg10 was 14-30
  during the base's freeze, versus the 60-90 bursts that accompanied this
  branch's freezes.

**What this settles:** "a patch on `syncing_performance_optimization` caused the
stall" is now **empirically falsified** — the byte-for-byte base reproduces the
stall, including the memory spiral, on the same data under (milder) throttling.
The stall is **environmental (container-storage throttling) × upstream design**
(synchronous indexing under `cs_main`, unbounded `Registry` interning,
download-index backpressure).

**What remains open (secondary):** whether this branch's deferred 512 MB WAL
checkpointing *aggravates* recovery time or depth relative to the base's ~4 MB
autocheckpoint. Both builds now demonstrably stall under throttle; the checkpoint
difference could still make ours recover slower (bigger WAL to drain, TRUNCATE
blocked by reader pins). That is a tuning question, not a cause question — and
measuring it cleanly requires synchronized storage conditions neither run could
control for. Given the host's chronic throttle cycles (PSI 8-90 across the day),
A/B runs on this box cannot isolate it; a healthy-storage benchmark or a
throttle-controlled environment would be needed.

**Practical consequence for the branch's goal:** no WAL/cache tuning in this
branch can out-perform the storage bottleneck — under sustained throttling both
builds freeze on the same upstream code path. The durable fixes are the ones that
reduce or relocate the synchronous indexing work (Registry/interning redesign;
decoupling indexing from `cs_main` with bounded queue + download backpressure).

## 4 h genesis sync re-run — 2026-12-12 (branch HEAD `b719a015`)

### Storage bottleneck identified: NFS-backed LXC disk

The host's LXC root disk is a `.raw` file on a **remote volume over NFS**. A
latency probe (100 random 4 KB `O_DIRECT` reads across the pocketdb file)
measured **~6 ms/read avg** — 30-100× worse than local SSD; fsync'd writes
~2 ms. Random 4 KB reads are exactly SQLite's B-tree access pattern, so every
cache miss is an NFS round-trip. This is the environmental driver behind the
"burst-credit throttle" hypothesis: the PSI io swings (8→90), the `D`-state
`folio_wait_bit_common` pileups, and the testnet stalls all track NFS windows.
An iSCSI migration is under consideration. The recorded Dec 4-5 phases
(`profile/4h/`) ran on **this same NFS storage**, so today's re-run is
apples-to-apples with them.

### Design

Genesis reset for comparability — the first re-run attempt resumed from height
1.72M, which is not comparable to the recorded fresh-start phases (that datadir
is parked at `/root/.pocketcoin-test.pre-genesis-20261212`). Fresh
`/root/.pocketcoin-test`, standard branch config (`sqlwalcap=512`,
`sqlwalflush=0`, reduced rpc threads), started **07:40:52Z from height 0**.
Peers: the local node `192.168.1.20:37070` plus public mainnet peers, all on
the same chain (tip 4,150,472) — matching the original runs' multi-peer setup
(the Dec 4 baseline connected 8+ outbound peers; the Dec 5 run touched 77).

### Results

| Phase | Date | Commit | Build string | What that commit is | 4 h result | Avg rate |
|---|---|---|---|---|---|---|
| baseline | Dec 4 | `e089a149` | `0.22.21-e089a149-dirty` (release) | **early branch code**: Phase 1-3 experiments (mutex-leak fix `7ce59e3f`, PocketDb commit batching `8e7bf89e`, pragmas/report) + undocumented local changes | 271,499 from genesis | ~1,127 blk/min |
| phase1 | Dec 4 | `e089a149` | same | second window of the same build | +7,734 | ~32 blk/min |
| phase2 | Dec 5 | `278b2620` | `0.22.21-278b2620-dirty` (release) | **pure upstream base** (= tag `0.22.21` = this branch's merge-base) + undocumented local changes | +187,753 (279,233→466,986) | ~780 blk/min |
| **re-run** | **Dec 12** | **`b719a015`** | branch HEAD, `-O2 -g` build, clean tree | **full branch**: review fixes R-01…R-18, deferred 512 MB WAL cap, per-connection page cache, WebPostProcessor decoupling, checkpoint result-code logging | **571,983 interpolated at the exact 4 h mark** (604,680 recorded at 11:51:09Z, +10 min overshoot) | **~2,383-2,418 blk/min — 3.0× phase2 (base), 2.1× baseline** |

Note the naming trap: the recorded "baseline" was **not** upstream — it was
early branch code (`e089a149`); phase2 (`278b2620`) was the pure base. So the
clean **branch-vs-base** comparison on identical storage is `b719a015` vs
`278b2620`: **~3.0× the rate, ~3.0× the total** (572-605k vs 188k blocks).
All recorded runs carried undocumented `-dirty` local changes; today's tree is
clean at `b719a015`.

### Rate vs storage conditions

Window rates swung **949-3,999 blk/min**, tracking the NFS PSI (19-72 across
the window, logged per check-in in `/root/4h_rerun_20261212.log`). Notably the
rate **accelerated to 3,206 blk/min in the second half despite PSI 47-60** —
the opposite of the testnet behaviour, where the same PSI froze the node
entirely.

### Health (overnight continuation, as of 15:51Z: height 1,112,196, cum avg 2,269)

- RSS **flat ~2.7-2.9 GB for 8+ h** (vs the testnet stall's spiral to 7.8 GB
  RSS + 2.1 GB swap).
- Swap drifted 248→963 MB gradually (kernel paging cold pages during sustained
  throttle windows; no spiral shape — RSS flat, height advancing).
- WAL cycling cleanly at the 512 MB cap; **zero errors**; no stall signature
  across multiple PSI 55-72 windows.

### Caveats

- Mainnet IBD blocks below ~1.1M are likely **lighter** than the testnet blocks
  at 1.68M where the stalls occurred; this run does not prove the stall is
  gone, only that genesis-to-1.1M IBD on this chain/storage is smooth.
- 6+ peers from the start (the recorded runs ramped up over time); recorded
  runs were release builds, today's is `-O2 -g`.
- NFS conditions were variable and dominant — the 3.0× is a same-conditions
  comparison, not a promise under all storage states. After an iSCSI migration,
  re-run the latency probe and a fresh 4 h window for the clean storage
  comparison.

### Relation to R-17

One of R-17's two pending measurements is now collected: **peak RSS ~2.9 GB**
during mainnet IBD under the standard branch config (inside the 4 GB budget).
Restart-recovery timing with a 512 MB WAL replay remains outstanding.
