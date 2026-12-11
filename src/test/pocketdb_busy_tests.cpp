// Copyright (c) 2026 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/SQLiteError.h>
#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/stmt.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <sqlite3.h>
#include <memory>
#include <stdexcept>
#include <string>

#include <boost/test/unit_test.hpp>

// Unit tests for the code-based classification of SQLite lock contention
// (PocketDb::SQLiteErrorException / IsLockContentionError), which is what the
// block indexing retry loop uses to decide between "wait and try again" and
// "reject the block".
//
// The loop used to decide by searching the message text for "database is
// locked" or "SQLITE_BUSY". Nothing in the tree ever produced a message
// containing "SQLITE_BUSY" (the wrappers embed sqlite3_errstr(), i.e. "database
// is locked"), so that half of the condition was dead, and the extended busy
// codes (SQLITE_BUSY_RECOVERY, SQLITE_BUSY_SNAPSHOT) and SQLITE_LOCKED were
// never recognised at all.
//
// The tests drive real contention between two connections instead of
// constructing messages by hand, so they fail if the code stops reaching the
// caller. All of them use their own database file in the temp datadir.

namespace pocketdb_busy_tests
{
    using namespace PocketDb;

    static void RawExec(sqlite3* db, const std::string& sql)
    {
        char* err = nullptr;
        const int res = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
        if (res != SQLITE_OK)
        {
            const std::string message = err ? err : sqlite3_errstr(res);
            sqlite3_free(err);
            BOOST_FAIL("unexpected SQLite error for `" + sql + "`: " + message);
        }
    }

    // TestingSetup, not BasicTestingSetup: see the note in pocketdb_uri_tests.cpp.
    // These tests open two raw connections of their own, so the fixture has to be
    // the one that shuts the SQLite library down again - otherwise the suite that
    // runs next fails in PocketDb::InitSQLite with "Failed to configure serialized
    // threading mode".
    BOOST_FIXTURE_TEST_SUITE(pocketdb_busy_tests, TestingSetup)

    // 1. A write that loses the race against another connection's open write
    //    transaction must surface as a typed busy error, and the same write must
    //    succeed once the other connection releases the lock.
    BOOST_AUTO_TEST_CASE(contention_raises_a_typed_busy_error)
    {
        const fs::path dir = GetDataDir() / "busy";
        fs::create_directories(dir);
        const std::string mainFile = (dir / "main.sqlite3").string();

        // The contender: holds the write lock in an open transaction.
        sqlite3* writer = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_open(mainFile.c_str(), &writer), SQLITE_OK);
        RawExec(writer, "PRAGMA journal_mode = wal;");
        RawExec(writer, "CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (1);");
        RawExec(writer, "BEGIN IMMEDIATE; UPDATE t SET v = v + 1;");

        // The victim: a fresh connection that does not sit in the busy timeout
        // (the production default is -sqltimeout=10, i.e. 10 s of waiting first).
        auto db = std::make_shared<SQLiteDatabase>(false);
        BOOST_REQUIRE_NO_THROW(db->Init(dir.string(), "main"));
        BOOST_REQUIRE_EQUAL(sqlite3_busy_timeout(db->m_db, 0), SQLITE_OK);

        bool typed = false;
        int code = SQLITE_OK;
        try
        {
            Stmt stmt;
            stmt.Init(*db, "UPDATE t SET v = 42;");
            stmt.Run();
            BOOST_FAIL("expected the blocked write to throw");
        }
        catch (const SQLiteErrorException& ex)
        {
            typed = true;
            code = ex.Code();

            BOOST_CHECK_EQUAL(code & 0xff, SQLITE_BUSY);
            BOOST_CHECK(ex.IsLockContention());
            BOOST_CHECK(IsLockContentionError(ex));
            // The message is unchanged for the log, and it still says what the
            // text-based classifier was looking for.
            BOOST_CHECK_MESSAGE(std::string(ex.what()).find("locked") != std::string::npos, ex.what());
        }
        catch (const std::exception& ex)
        {
            BOOST_FAIL(std::string("expected a typed SQLite error, got: ") + ex.what());
        }

        BOOST_CHECK(typed);

        // Release the lock: the identical write is fine now, which shows the
        // error was contention and not something permanent.
        RawExec(writer, "COMMIT;");

        bool retryOk = true;
        std::string retryMessage;
        try
        {
            Stmt retry;
            retry.Init(*db, "UPDATE t SET v = 42;");
            retry.Run();
        }
        catch (const std::exception& ex)
        {
            retryOk = false;
            retryMessage = ex.what();
        }
        BOOST_CHECK_MESSAGE(retryOk, "the write still failed after the lock was released: " + retryMessage);

        db->Close();
        sqlite3_close(writer);
    }

    // 2. An ordinary error keeps its own code and is not retried.
    BOOST_AUTO_TEST_CASE(other_errors_are_not_lock_contention)
    {
        const fs::path dir = GetDataDir() / "busy_other";
        fs::create_directories(dir);

        auto db = std::make_shared<SQLiteDatabase>(false);
        BOOST_REQUIRE_NO_THROW(db->Init(dir.string(), "main"));

        bool typed = false;
        int code = SQLITE_OK;
        try
        {
            Stmt stmt;
            stmt.Init(*db, "SELECT * FROM no_such_table;");
        }
        catch (const SQLiteErrorException& ex)
        {
            typed = true;
            code = ex.Code();
            BOOST_CHECK(!ex.IsLockContention());
            BOOST_CHECK(!IsLockContentionError(ex));
        }

        BOOST_CHECK(typed);
        BOOST_CHECK_EQUAL(code, SQLITE_ERROR);

        db->Close();
    }

    // 3. The classification rules themselves, including the extended codes the
    //    text match could never see.
    BOOST_AUTO_TEST_CASE(classification_by_code)
    {
        BOOST_CHECK(IsLockContentionError(SQLiteErrorException(SQLITE_BUSY, "x")));
        BOOST_CHECK(IsLockContentionError(SQLiteErrorException(SQLITE_BUSY_RECOVERY, "x")));
        BOOST_CHECK(IsLockContentionError(SQLiteErrorException(SQLITE_BUSY_SNAPSHOT, "x")));
        BOOST_CHECK(IsLockContentionError(SQLiteErrorException(SQLITE_LOCKED, "x")));
        BOOST_CHECK(IsLockContentionError(SQLiteErrorException(SQLITE_LOCKED_SHAREDCACHE, "x")));

        BOOST_CHECK(!IsLockContentionError(SQLiteErrorException(SQLITE_ERROR, "x")));
        BOOST_CHECK(!IsLockContentionError(SQLiteErrorException(SQLITE_READONLY, "x")));
        BOOST_CHECK(!IsLockContentionError(SQLiteErrorException(SQLITE_CORRUPT, "x")));

        // A typed error is classified by its code alone, so a message that
        // happens to mention a lock cannot turn a permanent error into a retry.
        BOOST_CHECK(!IsLockContentionError(SQLiteErrorException(SQLITE_CONSTRAINT, "database is locked")));

        // Producers that lose the code (repository errors are rewrapped into JSON
        // messages) still fall back to the text.
        BOOST_CHECK(IsLockContentionError(std::runtime_error(
            "Stmt::Run(): Failed execute SQL statement (err=5, database is locked)")));
        BOOST_CHECK(IsLockContentionError(std::runtime_error("database table is locked")));
        BOOST_CHECK(!IsLockContentionError(std::runtime_error("no such table: t")));
    }

    BOOST_AUTO_TEST_SUITE_END()
}
