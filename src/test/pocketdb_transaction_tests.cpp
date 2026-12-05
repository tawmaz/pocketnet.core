// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/repositories/BaseRepository.h>
#include <pocketdb/pocketnet.h>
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
// connections are opened and no direct sqlite3 calls are made, so the
// serialized-mode configuration performed by InitSQLite/Cleanup stays valid
// for the surrounding test suite.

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

    BOOST_AUTO_TEST_SUITE_END()
}
