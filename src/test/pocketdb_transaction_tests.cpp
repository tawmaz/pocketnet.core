// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/repositories/BaseRepository.h>
#include <pocketdb/pocketnet.h>
#include <pocketdb/services/ScoresDataCache.h>
#include <pocketdb/services/BlockHandoffCache.h>
#include <primitives/block.h>
#include <test/util/setup_common.h>
#include <string>
#include <univalue.h>

#include <boost/test/unit_test.hpp>

// Unit tests for the Phase 2 nested outer-transaction batching in
// PocketDb/repositories/BaseRepository.h:
//   - thread-local g_outer_tx_depth accounting
//   - InOuterTransaction()
//   - OuterTransaction RAII guard (outer begin/commit/abort vs nested join)
//   - SqlTransaction nested skip-behavior (runs the work without its own
//     begin/commit/mutex, letting the outer caller own the transaction)
//
// These tests exercise the global PocketDb connection (the same write
// connection the daemon uses), which is initialized by TestingSetup. No extra
// connections are opened, so the serialized-mode configuration performed by
// InitSQLite/Cleanup stays valid for the surrounding test suite. The
// commit-failure tests do call sqlite3 directly (a scratch table and a temporary
// commit hook, both restored on scope exit).

namespace pocketdb_transaction_tests
{
    using namespace PocketDb;

    // Minimal repository exposing the protected SqlTransaction overloads so the
    // nested skip-behavior can be verified.
    class TestRepository : public BaseRepository
    {
    public:
        explicit TestRepository(SQLiteDatabase& db, bool timeouted = false)
            : BaseRepository(db, timeouted) {}

        template<typename T>
        void RunSqlTransaction(const string& func, T execute)
        {
            SqlTransaction(func, execute);
        }

        void RunSqlTransactionSplit(const string& func,
                                    const function<Stmt&()>& prepare,
                                    const function<void(Stmt&)>& execute)
        {
            SqlTransaction(func, prepare, execute);
        }
    };

    // Returns true if the global connection's mutex is currently NOT held (i.e. no
    // transaction is active on it). False means an outer guard is holding the mutex.
    static bool MutexAvailable()
    {
        std::unique_lock<std::mutex> lock(SQLiteDbInst.m_connection_mutex, std::try_to_lock);
        return lock.owns_lock();
    }

    // A scratch table for the commit-failure tests below, so that they do not have
    // to depend on the schema of a real table.
    static void CreateCommitTestTable()
    {
        BOOST_CHECK_EQUAL(sqlite3_exec(SQLiteDbInst.m_db,
            "CREATE TABLE IF NOT EXISTS CommitFailureTest (v INTEGER);", nullptr, nullptr, nullptr),
            SQLITE_OK);
    }

    static void InsertCommitTestRow(int value)
    {
        BOOST_CHECK_EQUAL(sqlite3_exec(SQLiteDbInst.m_db,
            ("INSERT INTO CommitFailureTest (v) VALUES (" + std::to_string(value) + ");").c_str(),
            nullptr, nullptr, nullptr), SQLITE_OK);
    }

    static int CountCommitTestRows()
    {
        sqlite3_stmt* stmt = nullptr;
        int rows = -1;

        if (sqlite3_prepare_v2(SQLiteDbInst.m_db, "SELECT COUNT(*) FROM CommitFailureTest;", -1, &stmt, nullptr) == SQLITE_OK)
        {
            if (sqlite3_step(stmt) == SQLITE_ROW)
                rows = sqlite3_column_int(stmt, 0);
            sqlite3_finalize(stmt);
        }
        return rows;
    }

    static void ClearCommitTestTable()
    {
        BOOST_CHECK_EQUAL(sqlite3_exec(SQLiteDbInst.m_db, "DELETE FROM CommitFailureTest;", nullptr, nullptr, nullptr),
            SQLITE_OK);
    }

    static int CountTableRows(SQLiteDatabase& db, const string& table)
    {
        sqlite3_stmt* stmt = nullptr;
        int rows = -1;

        if (sqlite3_prepare_v2(db.m_db, ("SELECT COUNT(*) FROM " + table + ";").c_str(), -1, &stmt, nullptr) == SQLITE_OK)
        {
            if (sqlite3_step(stmt) == SQLITE_ROW)
                rows = sqlite3_column_int(stmt, 0);
            sqlite3_finalize(stmt);
        }
        return rows;
    }

    static bool ConnectionLockFree(SQLiteDatabase& db)
    {
        std::unique_lock<std::mutex> lock(db.m_connection_mutex, std::try_to_lock);
        return lock.owns_lock();
    }

    // Makes the next COMMIT fail.
    //
    // sqlite3_commit_hook() is the one documented way to fail a COMMIT on demand:
    // when the hook returns non-zero SQLite turns the COMMIT into a ROLLBACK and
    // the statement returns SQLITE_CONSTRAINT_COMMITHOOK. The hook is removed on
    // destruction, including when a test aborts early, so a failing COMMIT can
    // never leak into the tests that follow.
    class FailingCommit
    {
    public:
        explicit FailingCommit(sqlite3* db) : m_db(db)
        {
            m_previous = sqlite3_commit_hook(db, +[](void*) -> int { return 1; }, nullptr);
        }

        ~FailingCommit()
        {
            sqlite3_commit_hook(m_db, reinterpret_cast<int (*)(void*)>(m_previous), nullptr);
        }

        FailingCommit(const FailingCommit&) = delete;
        FailingCommit& operator=(const FailingCommit&) = delete;

    private:
        sqlite3* m_db;
        void* m_previous{nullptr};
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_transaction_tests, TestingSetup)

    // 1. InOuterTransaction() is initially false on a fresh thread-local counter.
    BOOST_AUTO_TEST_CASE(not_nested_initially)
    {
        BOOST_CHECK(!InOuterTransaction());
    }

    // 2. OuterTransaction on the outer path opens a transaction (mutex held), runs
    //    the body, and commits it on success (mutex released, depth restored).
    BOOST_AUTO_TEST_CASE(outer_transaction_commits)
    {
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());
        {
            OuterTransaction outer(SQLiteDbInst);
            BOOST_CHECK(InOuterTransaction());
            BOOST_CHECK(!MutexAvailable());   // mutex held by the transaction
            outer.Commit();
            BOOST_CHECK(MutexAvailable());    // commit released the mutex
        }
        BOOST_CHECK(!InOuterTransaction());
    }

    // 3. OuterTransaction aborts the transaction when the body throws (no commit).
    BOOST_AUTO_TEST_CASE(outer_transaction_aborts_on_exception)
    {
        BOOST_CHECK(!InOuterTransaction());
        try
        {
            OuterTransaction outer(SQLiteDbInst);
            BOOST_CHECK(InOuterTransaction());
            BOOST_CHECK(!MutexAvailable());
            throw std::runtime_error("boom");
        }
        catch (const std::runtime_error&)
        {
            // transaction must have been aborted by ~OuterTransaction
            BOOST_CHECK(MutexAvailable());
            BOOST_CHECK(!InOuterTransaction());
        }
        BOOST_CHECK(!InOuterTransaction());
    }

    // 4. A nested OuterTransaction joins the existing transaction: it does not begin
    //    a new one or commit it, only adjusts the depth counter.
    BOOST_AUTO_TEST_CASE(nested_outer_transaction_joins_parent)
    {
        BOOST_CHECK(!InOuterTransaction());
        {
            OuterTransaction outer(SQLiteDbInst);
            BOOST_CHECK(InOuterTransaction());
            bool mutex_held_before_nested;
            {
                OuterTransaction nested(SQLiteDbInst);  // must NOT re-begin or commit
                BOOST_CHECK(InOuterTransaction());
                BOOST_CHECK(!MutexAvailable());  // still the same outer txn
                mutex_held_before_nested = !MutexAvailable();
                nested.Commit();  // nested commit is a no-op
                BOOST_CHECK(!MutexAvailable());  // still the outer's transaction
            }
            // nested scope exited: no commit/abort from the nested guard
            BOOST_CHECK(!MutexAvailable());  // mutex still held -> outer txn still active
            BOOST_CHECK(mutex_held_before_nested);
            // outer is still active and can still commit normally
            outer.Commit();
        }
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());
    }

    // 5. A normal SqlTransaction on a non-nested call opens, runs and commits its
    //    own transaction (mutex released at the end).
    BOOST_AUTO_TEST_CASE(normal_sql_transaction_commits)
    {
        TestRepository repo(SQLiteDbInst);
        BOOST_CHECK(!InOuterTransaction());
        bool ran = false;
        repo.RunSqlTransaction("test.commit", [&](void)
        {
            ran = true;
            BOOST_CHECK(!InOuterTransaction());  // nested path not active
        });
        BOOST_CHECK(ran);
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());  // own transaction was committed
    }

    // 6. A normal SqlTransaction aborts and rethrows as a JSONError when the work throws.
    BOOST_AUTO_TEST_CASE(normal_sql_transaction_aborts_on_exception)
    {
        TestRepository repo(SQLiteDbInst);
        bool ran = false;
        try
        {
            repo.RunSqlTransaction("test.abort", [&](void)
            {
                ran = true;
                throw std::runtime_error("inner failure");
            });
            BOOST_CHECK_MESSAGE(false, "expected JSONError to be thrown");
        }
        catch (const UniValue& err)
        {
            BOOST_CHECK(ran);
            // the JSONError shape: {"code":500, "message":"..."}
            BOOST_CHECK(err.isObject());
            BOOST_CHECK(err["code"].get_int() == 500);
            BOOST_CHECK(err["message"].get_str().find("inner failure") != std::string::npos);
        }
        // the transaction must have been aborted (mutex released)
        BOOST_CHECK(MutexAvailable());
        BOOST_CHECK(!InOuterTransaction());
    }

    // 7. A nested SqlTransaction skips its own begin/commit/mutex: the work runs and
    //    the outer transaction remains open (mutex still held at the end).
    BOOST_AUTO_TEST_CASE(nested_sql_transaction_skips_own_transaction)
    {
        TestRepository repo(SQLiteDbInst);
        {
            OuterTransaction outer(SQLiteDbInst);
            bool ran = false;
            repo.RunSqlTransaction("test.nested", [&](void)
            {
                ran = true;
                BOOST_CHECK(InOuterTransaction());
                // nested: the outer transaction owns the mutex, so this must not
                // begin a new transaction (that would deadlock on the mutex)
            });
            BOOST_CHECK(ran);
            // no commit happened: the outer transaction is still open
            BOOST_CHECK(!MutexAvailable());
            outer.Commit();
        }
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());
    }

    // 8. A nested SqlTransaction with the prepare/execute split also runs without its
    //    own transaction.
    BOOST_AUTO_TEST_CASE(nested_sql_transaction_split_skips_own_transaction)
    {
        TestRepository repo(SQLiteDbInst);
        Stmt stmt;
        stmt.Init(SQLiteDbInst, "SELECT 1");
        {
            OuterTransaction outer(SQLiteDbInst);
            bool ran = false;
            repo.RunSqlTransactionSplit(
                "test.nested.split",
                [&](void) -> Stmt& { return stmt; },
                [&](Stmt& s)
                {
                    ran = true;
                    BOOST_CHECK(InOuterTransaction());
                    (void)s;
                });
            BOOST_CHECK(ran);
            BOOST_CHECK(!MutexAvailable());
            outer.Commit();
        }
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());
    }

    // 9. Exceptions from nested SqlTransaction work propagate to the outer caller,
    //    which owns the transaction and aborts it.
    BOOST_AUTO_TEST_CASE(nested_sql_transaction_exception_propagates_to_outer)
    {
        TestRepository repo(SQLiteDbInst);
        bool ran = false;
        try
        {
            OuterTransaction outer(SQLiteDbInst);
            repo.RunSqlTransaction("test.nested.boom", [&](void)
            {
                ran = true;
                throw std::runtime_error("nested boom");
            });
            BOOST_CHECK_MESSAGE(false, "expected the exception to propagate");
        }
        catch (const std::runtime_error& ex)
        {
            BOOST_CHECK(ran);
            BOOST_CHECK(std::string(ex.what()).find("nested boom") != std::string::npos);
        }
        // outer transaction aborted on exception; mutex released; depth back to 0
        BOOST_CHECK(MutexAvailable());
        BOOST_CHECK(!InOuterTransaction());
    }

    // 10. A COMMIT that SQLite refuses must not be reported as success. The
    //     caller of Commit() owns everything the transaction carried - a block's
    //     social data, a whole web height - so a silent "success" there accepts a
    //     block on top of a write that is not durable.
    BOOST_AUTO_TEST_CASE(outer_transaction_commit_failure_throws)
    {
        CreateCommitTestTable();
        ClearCommitTestTable();

        {
            FailingCommit failCommit(SQLiteDbInst.m_db);

            OuterTransaction outer(SQLiteDbInst);
            // The hook only runs for a transaction that changes the database.
            InsertCommitTestRow(777001);

            int code = SQLITE_OK;
            bool threw = false;
            try
            {
                outer.Commit();
            }
            catch (const SQLiteErrorException& ex)
            {
                threw = true;
                code = ex.Code();
                // A refused COMMIT is not lock contention: the indexing path must
                // not spend its retries on it.
                BOOST_CHECK(!ex.IsLockContention());
                BOOST_CHECK(std::string(ex.what()).find("failed to commit") != std::string::npos);
            }

            BOOST_CHECK_MESSAGE(threw, "Commit() returned normally although SQLite refused the COMMIT");
            BOOST_CHECK_EQUAL(code, SQLITE_CONSTRAINT);
        }

        // The guard is gone: nesting depth back to zero, connection free.
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());

        // The work is not durable.
        BOOST_CHECK_EQUAL(CountCommitTestRows(), 0);

        // And the connection still works: the failed COMMIT did not leave it
        // wedged, so the next transaction commits normally.
        OuterTransaction retry(SQLiteDbInst);
        InsertCommitTestRow(777002);
        BOOST_CHECK_NO_THROW(retry.Commit());
        BOOST_CHECK_EQUAL(CountCommitTestRows(), 1);

        BOOST_CHECK(MutexAvailable());
    }

    // 11. The same failure seen from the connection's side: SQLite refused the
    //     COMMIT, so the connection is still the caller's to finish with.
    //     CommitTransaction() keeps the mutex in that case - releasing it would
    //     leave the transaction open on a connection that looks free, which is how
    //     a write transaction ends up pinning the WAL until the next writer
    //     happens to notice it.
    BOOST_AUTO_TEST_CASE(failed_commit_keeps_the_connection_for_the_owner)
    {
        CreateCommitTestTable();
        ClearCommitTestTable();

        {
            FailingCommit failCommit(SQLiteDbInst.m_db);

            BOOST_CHECK(SQLiteDbInst.BeginTransaction());
            InsertCommitTestRow(777003);

            BOOST_CHECK(!SQLiteDbInst.CommitTransaction());
            // The extended code (SQLITE_CONSTRAINT_COMMITHOOK) is collapsed to its
            // primary code by sqlite3_exec(), which is what the transaction helper
            // reports.
            BOOST_CHECK_EQUAL(SQLiteDbInst.LastTransactionError(), SQLITE_CONSTRAINT);
            BOOST_CHECK(!SQLiteDbInst.LastTransactionErrorMessage().empty());

            BOOST_CHECK_MESSAGE(!MutexAvailable(),
                "a failed COMMIT released the connection although SQLite left the transaction open");

            // The commit hook turned the COMMIT into a ROLLBACK, so there is
            // nothing left to roll back here; what AbortTransaction() still has to
            // do is hand the connection back to its owner.
            BOOST_CHECK(!SQLiteDbInst.AbortTransaction());
            BOOST_CHECK_MESSAGE(sqlite3_get_autocommit(SQLiteDbInst.m_db) != 0,
                "the transaction was still open after AbortTransaction()");
            BOOST_CHECK(MutexAvailable());
        }

        BOOST_CHECK_EQUAL(CountCommitTestRows(), 0);
    }

    // 12. The nesting depth describes a connection, not a thread. A repository
    //     bound to a different database must not join an outer transaction opened
    //     on another one: it needs its own begin/commit and its own lock, and an
    //     exception from its work has to roll its own work back.
    //     Before the fix the depth was a single per-thread counter, so the call
    //     below ran on the second connection with no transaction and no lock at
    //     all - and its insert survived in autocommit even though the test fails.
    BOOST_AUTO_TEST_CASE(outer_transaction_depth_is_per_connection)
    {
        // The scratch table is shared with the commit-failure tests above; the
        // suite does not promise an order, so it is cleared here as well.
        CreateCommitTestTable();
        ClearCommitTestTable();

        auto other = std::make_shared<SQLiteDatabase>(false);
        other->Init((GetDataDir() / "pocketdb").string(), "r03test");
        BOOST_CHECK_EQUAL(sqlite3_exec(other->m_db, "CREATE TABLE IF NOT EXISTS t (v INTEGER);",
                                       nullptr, nullptr, nullptr), SQLITE_OK);

        TestRepository repoA(SQLiteDbInst);
        TestRepository repoB(*other);

        BOOST_CHECK(!InOuterTransaction(SQLiteDbInst));
        BOOST_CHECK(!InOuterTransaction(*other));
        BOOST_CHECK(ConnectionLockFree(*other));

        bool propagated = false;
        try
        {
            OuterTransaction outer(SQLiteDbInst);

            // This connection is inside its outer transaction...
            BOOST_CHECK(InOuterTransaction(SQLiteDbInst));
            // ...the other one is not, however the thread feels about it.
            BOOST_CHECK_MESSAGE(!InOuterTransaction(*other),
                "an outer transaction on another connection was reported as nesting");

            repoA.RunSqlTransaction("test.perconn.a", [&]() { InsertCommitTestRow(777010); });

            // B's work fails halfway, so B's own transaction has to be rolled back.
            repoB.RunSqlTransaction("test.perconn.b", [&]() {
                BOOST_CHECK_EQUAL(sqlite3_exec(other->m_db, "INSERT INTO t (v) VALUES (1);",
                                               nullptr, nullptr, nullptr), SQLITE_OK);
                throw std::runtime_error("b boom");
            });

            BOOST_CHECK_MESSAGE(false, "expected the exception from the second connection to propagate");
        }
        catch (const UniValue& ex)
        {
            // SqlTransaction rethrows repository failures as a JSON error value,
            // which is not derived from std::exception.
            propagated = ex.write().find("b boom") != std::string::npos ||
                         ex.write().find("test.perconn.b") != std::string::npos;
        }
        catch (const std::exception& ex)
        {
            propagated = std::string(ex.what()).find("b boom") != std::string::npos ||
                         std::string(ex.what()).find("test.perconn.b") != std::string::npos;
        }

        BOOST_CHECK_MESSAGE(propagated, "the failure of the second connection's work was not reported");

        // B rolled its own transaction back, so its insert is gone.
        BOOST_CHECK_EQUAL(CountTableRows(*other, "t"), 0);

        // Both connections are usable afterwards: no leaked lock, no nesting left
        // over, and A's failed work rolled back too.
        BOOST_CHECK(!InOuterTransaction());
        BOOST_CHECK(MutexAvailable());
        BOOST_CHECK(ConnectionLockFree(*other));
        BOOST_CHECK_EQUAL(CountCommitTestRows(), 0);

        other->Close();
    }

    BOOST_AUTO_TEST_SUITE_END()
}

// ----------------------------------------------------------------------------
// Sync-perf Step 1a (profile/ibd-next-phase-plan.md §3): unit tests for the
// two one-slot caches added for IBD. Pure logic - no DB, no chain, no node.
//
// These live in an existing test file rather than a new one because the
// generated Makefile inlines the test source list and there is no
// config.status in-tree to regenerate it from Makefile.test.include.
// ----------------------------------------------------------------------------
BOOST_AUTO_TEST_SUITE(pocketnet_step1a_caches)

namespace
{
    PocketServices::ScoresDataCache::ScoresMap MakeScoresMap(int n)
    {
        PocketServices::ScoresDataCache::ScoresMap m;
        for (int i = 0; i < n; i++)
            m["hash" + std::to_string(i)] = std::make_shared<PocketTx::ScoreDataDto>();
        return m;
    }

    std::shared_ptr<const CBlock> MakeBlock(int nTime)
    {
        auto b = std::make_shared<CBlock>();
        b->nTime = nTime;
        return b;
    }

    uint256 MakeHash(int n)
    {
        uint256 h;
        h.SetHex(std::string(63, '0') + std::to_string(n % 10));
        return h;
    }
}

BOOST_AUTO_TEST_CASE(scores_cache_empty_misses)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    c.Clear();
    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(!c.Get(1, MakeHash(1), 100, out));
    BOOST_CHECK(out.empty());
}

BOOST_AUTO_TEST_CASE(scores_cache_exact_hit)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    c.Clear();
    const uint256 h = MakeHash(7);
    c.Put(42, h, 172800, MakeScoresMap(3));

    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(c.Get(42, h, 172800, out));
    BOOST_CHECK_EQUAL(out.size(), 3u);
    c.Clear();
}

BOOST_AUTO_TEST_CASE(scores_cache_key_components_must_all_match)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    c.Clear();
    const uint256 h = MakeHash(8);
    c.Put(42, h, 172800, MakeScoresMap(2));

    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(!c.Get(43, h, 172800, out));   // height mismatch
    BOOST_CHECK(!c.Get(42, MakeHash(9), 172800, out)); // hash mismatch (reorg to a different block)
    BOOST_CHECK(!c.Get(42, h, 86400, out));    // depth mismatch
    BOOST_CHECK(c.Get(42, h, 172800, out));    // exact still hits
    c.Clear();
}

BOOST_AUTO_TEST_CASE(scores_cache_single_slot_overwrite)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    c.Clear();
    const uint256 a = MakeHash(1), b = MakeHash(2);
    c.Put(10, a, 100, MakeScoresMap(2));
    c.Put(11, b, 100, MakeScoresMap(3));

    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(!c.Get(10, a, 100, out));      // evicted by the second Put
    BOOST_CHECK(c.Get(11, b, 100, out));
    BOOST_CHECK_EQUAL(out.size(), 3u);
    c.Clear();
}

BOOST_AUTO_TEST_CASE(scores_cache_consumer_copy_isolated)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    c.Clear();
    const uint256 h = MakeHash(3);
    c.Put(7, h, 100, MakeScoresMap(2));

    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(c.Get(7, h, 100, out));

    // The consumer (Lottery::Winners) uses operator[] on the scores map,
    // which inserts a null ref for a missing key. That mutation must stay in
    // the caller's copy - this is why Get returns a copy, not a reference.
    PocketServices::ScoresDataCache::ScoresMap::iterator injected = out.insert({"missing", nullptr}).first;
    BOOST_CHECK(injected->second == nullptr);
    BOOST_CHECK_EQUAL(out.size(), 3u);

    // The cached entry is untouched.
    PocketServices::ScoresDataCache::ScoresMap out2;
    BOOST_CHECK(c.Get(7, h, 100, out2));
    BOOST_CHECK_EQUAL(out2.size(), 2u);
    c.Clear();
}

BOOST_AUTO_TEST_CASE(scores_cache_clear_drops_entry)
{
    auto& c = PocketServices::ScoresDataCache::Instance();
    const uint256 h = MakeHash(4);
    c.Put(7, h, 100, MakeScoresMap(2));
    c.Clear();
    PocketServices::ScoresDataCache::ScoresMap out;
    BOOST_CHECK(!c.Get(7, h, 100, out));
}

BOOST_AUTO_TEST_CASE(handoff_empty_misses)
{
    auto& c = PocketServices::BlockHandoffCache::Instance();
    c.Clear();
    PocketServices::HandoffEntry e;
    BOOST_CHECK(!c.Get("nope", 1, MakeHash(1), e));
}

BOOST_AUTO_TEST_CASE(handoff_exact_hit_serves_block_and_payload)
{
    auto& c = PocketServices::BlockHandoffCache::Instance();
    c.Clear();
    const uint256 h = MakeHash(5);
    auto block = MakeBlock(1234);
    auto payload = std::make_shared<PocketHelpers::PocketBlock>();
    c.Put("abc", 10, h, block, payload);

    PocketServices::HandoffEntry e;
    BOOST_CHECK(c.Get("abc", 10, h, e));
    BOOST_CHECK_EQUAL(e.height, 10);
    // Same objects: the handed-off CBlock keeps fChecked = true from intake,
    // which is what makes ConnectBlock's CheckBlock a no-op.
    BOOST_CHECK(e.block == block);
    BOOST_CHECK(e.pocketBlock == payload);
    c.Clear();
}

BOOST_AUTO_TEST_CASE(handoff_key_and_sweep)
{
    auto& c = PocketServices::BlockHandoffCache::Instance();
    c.Clear();
    const uint256 h1 = MakeHash(1), h2 = MakeHash(2);
    c.Put("a", 5, h1, MakeBlock(1), std::make_shared<PocketHelpers::PocketBlock>());
    c.Put("b", 50, h2, MakeBlock(2), std::make_shared<PocketHelpers::PocketBlock>());

    PocketServices::HandoffEntry e;
    BOOST_CHECK(!c.Get("a", 6, h1, e));        // height mismatch
    BOOST_CHECK(!c.Get("a", 5, h2, e));        // hash mismatch
    BOOST_CHECK(!c.Get("z", 5, h1, e));        // unknown key
    BOOST_CHECK(c.Get("a", 5, h1, e));

    c.Sweep(10);                               // drops h=5, keeps h=50
    BOOST_CHECK(!c.Get("a", 5, h1, e));
    BOOST_CHECK(c.Get("b", 50, h2, e));

    c.Erase("b");                              // consume-on-connect
    BOOST_CHECK(!c.Get("b", 50, h2, e));
    BOOST_CHECK_EQUAL(c.Size(), 0u);
    c.Clear();
}

BOOST_AUTO_TEST_SUITE_END()
