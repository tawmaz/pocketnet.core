// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/SQLiteDatabase.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <sqlite3.h>
#include <thread>

#include <boost/test/unit_test.hpp>

// Unit tests for the connection-ownership contract of
// PocketDb::SQLiteDatabase::BeginTransaction/CommitTransaction/AbortTransaction
// (documented in SQLiteDatabase.h).
//
// The failure mode these tests pin down is a wedged write connection: the
// connection mutex (m_connection_mutex) is taken by BeginTransaction() and must
// be released by the helper that ends the transaction, exactly once, by the
// thread that owns it. Before that contract was made explicit:
//
//   - BeginTransaction() on a closed connection returned false with the mutex
//     still locked, so every later write on that connection blocked forever;
//   - CommitTransaction()/AbortTransaction() decided what to do from
//     sqlite3_get_autocommit() alone, so they could roll back a transaction
//     belonging to another owner and unlock a mutex they never held.
//
// All tests run against a throwaway database file in the temp datadir, never
// against the global PocketDb write connection.

namespace pocketdb_lock_tests
{
    using namespace PocketDb;

    // A fresh read-write connection on its own database file.
    static std::shared_ptr<SQLiteDatabase> OpenTestConnection()
    {
        auto db = std::make_shared<SQLiteDatabase>(false);
        db->Init((GetDataDir() / "pocketdb").string(), "locktest");
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "CREATE TABLE IF NOT EXISTS t (v INTEGER);",
                                       nullptr, nullptr, nullptr), SQLITE_OK);
        return db;
    }

    // True when the connection mutex is not held. try_lock() reports EBUSY for a
    // locked std::mutex regardless of which thread locked it, so this also works
    // as a "still held by me" probe.
    static bool ConnectionLockFree(SQLiteDatabase& db)
    {
        if (!db.m_connection_mutex.try_lock())
            return false;
        db.m_connection_mutex.unlock();
        return true;
    }

    static bool InTransaction(SQLiteDatabase& db)
    {
        return db.m_db && sqlite3_get_autocommit(db.m_db) == 0;
    }

    // Makes the next COMMIT on a connection fail. sqlite3_commit_hook() is the one
    // documented way to fail a COMMIT on demand: when the hook returns non-zero
    // SQLite turns the COMMIT into a ROLLBACK and the statement returns
    // SQLITE_CONSTRAINT_COMMITHOOK. The hook is removed on destruction, so a
    // failing COMMIT can never leak into the tests that follow.
    class FailingCommit
    {
    public:
        explicit FailingCommit(SQLiteDatabase& db) : m_db(db)
        {
            m_previous = sqlite3_commit_hook(db.m_db, +[](void*) -> int { return 1; }, nullptr);
        }

        ~FailingCommit()
        {
            sqlite3_commit_hook(m_db.m_db,
                reinterpret_cast<int (*)(void*)>(m_previous), nullptr);
        }

        FailingCommit(const FailingCommit&) = delete;
        FailingCommit& operator=(const FailingCommit&) = delete;

    private:
        SQLiteDatabase& m_db;
        void* m_previous{nullptr};
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_lock_tests, TestingSetup)

    // 1. A failed BEGIN on a closed connection must not leave the connection
    //    locked: there is no transaction for the caller to roll back, so the
    //    mutex has to come back free.
    BOOST_AUTO_TEST_CASE(begin_on_closed_connection_releases_lock)
    {
        auto db = OpenTestConnection();
        db->Close();
        BOOST_CHECK(db->m_db == nullptr);

        BOOST_CHECK(!db->BeginTransaction());
        BOOST_CHECK_EQUAL(db->LastTransactionError(), SQLITE_MISUSE);
        BOOST_CHECK_MESSAGE(ConnectionLockFree(*db),
                            "BeginTransaction() leaked the connection mutex on a closed database");

        // A second attempt must behave the same (no accumulated locks).
        BOOST_CHECK(!db->BeginTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        // Reopening makes the connection usable again.
        db->Init((GetDataDir() / "pocketdb").string(), "locktest");
        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK(!ConnectionLockFree(*db));
        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    // 2. Commit/Abort without an owned transaction are inert: they must not
    //    unlock a mutex the calling thread never held.
    BOOST_AUTO_TEST_CASE(commit_abort_without_begin_leave_lock_alone)
    {
        auto db = OpenTestConnection();

        BOOST_CHECK(!db->CommitTransaction());
        BOOST_CHECK(!db->AbortTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        // The connection stays usable afterwards.
        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    // 3. The core regression: with the connection owned elsewhere, Commit and
    //    Abort must neither end that transaction nor release its lock.
    BOOST_AUTO_TEST_CASE(commit_abort_do_not_touch_a_foreign_transaction)
    {
        auto db = OpenTestConnection();

        // A transaction that this thread did not begin (another worker, or a raw
        // BEGIN) plus a connection lock held by its owner.
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "BEGIN;", nullptr, nullptr, nullptr), SQLITE_OK);
        db->m_connection_mutex.lock();

        BOOST_CHECK(!db->AbortTransaction());
        BOOST_CHECK(!db->CommitTransaction());

        BOOST_CHECK_MESSAGE(InTransaction(*db), "Commit/Abort ended a transaction they do not own");
        BOOST_CHECK_MESSAGE(!ConnectionLockFree(*db),
                            "Commit/Abort released a connection lock they do not own");

        // The owner releases the connection again.
        db->m_connection_mutex.unlock();
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "ROLLBACK;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    // 4. A BEGIN that finds a transaction already open keeps the lock, because
    //    the caller is expected to roll that transaction back.
    BOOST_AUTO_TEST_CASE(begin_inside_existing_transaction_keeps_lock_until_abort)
    {
        auto db = OpenTestConnection();

        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "BEGIN;", nullptr, nullptr, nullptr), SQLITE_OK);

        BOOST_CHECK(!db->BeginTransaction());
        BOOST_CHECK_MESSAGE(!ConnectionLockFree(*db),
                            "BeginTransaction() must keep the connection for the caller's rollback");

        // AbortTransaction() owns the cleanup of that case.
        BOOST_CHECK(db->AbortTransaction());
        BOOST_CHECK(!InTransaction(*db));
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    // 5. The BulkExecute shape: Begin, work, Commit, and then an unconditional
    //    AbortTransaction() from an error path. The second call must be a no-op
    //    instead of a second unlock, and the connection must stay usable.
    BOOST_AUTO_TEST_CASE(commit_then_abort_is_not_a_second_release)
    {
        auto db = OpenTestConnection();

        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO t (v) VALUES (1);",
                                       nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK(!InTransaction(*db));

        BOOST_CHECK(!db->AbortTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK_EQUAL(db->LastTransactionError(), SQLITE_OK);
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    // 6. Only the thread that opened the transaction may end it. A worker that
    //    tries to abort must leave the transaction (and the lock) untouched, so
    //    the owner can still commit normally.
    BOOST_AUTO_TEST_CASE(a_different_thread_cannot_end_the_transaction)
    {
        auto db = OpenTestConnection();

        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO t (v) VALUES (2);",
                                       nullptr, nullptr, nullptr), SQLITE_OK);

        bool foreign_abort = true;
        std::thread other([&]() { foreign_abort = db->AbortTransaction(); });
        other.join();

        BOOST_CHECK(!foreign_abort);
        BOOST_CHECK_MESSAGE(InTransaction(*db), "another thread ended a transaction it did not own");

        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK(!InTransaction(*db));
        BOOST_CHECK(ConnectionLockFree(*db));

        // The committed row is really there.
        sqlite3_stmt* stmt = nullptr;
        BOOST_CHECK_EQUAL(sqlite3_prepare_v2(db->m_db, "SELECT COUNT(*) FROM t WHERE v = 2;", -1, &stmt, nullptr), SQLITE_OK);
        BOOST_CHECK_EQUAL(sqlite3_step(stmt), SQLITE_ROW);
        BOOST_CHECK_EQUAL(sqlite3_column_int(stmt, 0), 1);
        sqlite3_finalize(stmt);

        db->Close();
    }

    // 7. A COMMIT that SQLite refuses leaves the connection to its owner. The
    //    caller still has to finish the transaction, and only the thread that owns
    //    the connection may do that, so the mutex must stay locked: releasing it
    //    on a failed COMMIT turned every AbortTransaction() in an error path into
    //    a no-op and left an open transaction on a connection that looked free.
    //
    //    The failure is produced with a commit hook (returning non-zero turns the
    //    COMMIT into a ROLLBACK and makes the statement fail), which is the one
    //    documented way to fail a COMMIT on demand.
    BOOST_AUTO_TEST_CASE(failed_commit_keeps_the_connection_for_rollback)
    {
        auto db = OpenTestConnection();

        {
            FailingCommit failCommit(*db);

            BOOST_CHECK(db->BeginTransaction());
            BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO t (v) VALUES (3);",
                                           nullptr, nullptr, nullptr), SQLITE_OK);

            BOOST_CHECK(!db->CommitTransaction());
            // The extended code (SQLITE_CONSTRAINT_COMMITHOOK) is collapsed to its
            // primary code by sqlite3_exec().
            BOOST_CHECK_EQUAL(db->LastTransactionError(), SQLITE_CONSTRAINT);
            BOOST_CHECK_MESSAGE(!ConnectionLockFree(*db),
                "a failed COMMIT released the connection although the transaction was still the caller's");

            // The commit hook turned the COMMIT into a ROLLBACK, so there is no
            // work left to discard - but the connection is still the caller's, and
            // finishing with it is what releases the lock.
            BOOST_CHECK(!db->AbortTransaction());
            BOOST_CHECK(!InTransaction(*db));
            BOOST_CHECK(ConnectionLockFree(*db));
        }

        // Nothing was committed...
        sqlite3_stmt* stmt = nullptr;
        BOOST_CHECK_EQUAL(sqlite3_prepare_v2(db->m_db, "SELECT COUNT(*) FROM t;", -1, &stmt, nullptr), SQLITE_OK);
        BOOST_CHECK_EQUAL(sqlite3_step(stmt), SQLITE_ROW);
        BOOST_CHECK_EQUAL(sqlite3_column_int(stmt, 0), 0);
        sqlite3_finalize(stmt);

        // ...and the connection is usable again.
        BOOST_CHECK(db->BeginTransaction());
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO t (v) VALUES (4);",
                                       nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_CHECK(db->CommitTransaction());
        BOOST_CHECK(ConnectionLockFree(*db));

        db->Close();
    }

    BOOST_AUTO_TEST_SUITE_END()
}
