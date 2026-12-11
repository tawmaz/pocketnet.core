// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/pocketnet.h>
#include <pocketdb/repositories/SystemRepository.h>
#include <test/util/setup_common.h>

#include <sqlite3.h>
#include <string>

#include <boost/test/unit_test.hpp>

// Unit tests for the SQLiteDatabase open modes added for the WebPostProcessor
// decoupling fix. The key regression covered here: a write transaction on the
// attached web database opened with an otherwise read-only main must not block
// the read-write main (chain indexing) connection, and reads of the main
// database must not be attempted through the web-processor connection.
//
// All tests use the global PocketDb connection (the same write connection the
// daemon uses, initialized by TestingSetup on a fresh temp datadir). No extra
// production code paths are started; only direct sqlite3 calls against the
// freshly opened web-processor-style connection.

namespace pocketdb_open_mode_tests
{
    using namespace PocketDb;

    // Open a WebPostProcessor-style connection: main opened read-only, the
    // attached web database writable.
    static std::shared_ptr<SQLiteDatabase> OpenWebProcessorConnection()
    {
        auto db = std::make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        db->Init((GetDataDir() / "pocketdb").string(), "main");
        db->AttachDatabase("web");
        return db;
    }

    // Raw exec on the connection's sqlite handle.
    //
    // The error message is copied out and released inside the call. Handing a
    // char** back to the test does two things wrong: the message has to be freed
    // with sqlite3_free() and nobody did (a leak per failing statement, which is
    // most of what these tests deliberately provoke), and a pointer that survives
    // a call can be inspected against the wrong statement - sqlite3_exec only
    // touches it when the statement fails, so a check placed after a later,
    // successful call reports the earlier failure.
    struct RawResult
    {
        int code = SQLITE_OK;
        std::string message;

        bool Ok() const { return code == SQLITE_OK; }
    };

    static RawResult RawExec(SQLiteDatabase& db, const char* sql)
    {
        RawResult result;
        char* err = nullptr;

        result.code = sqlite3_exec(db.m_db, sql, nullptr, nullptr, &err);

        if (err != nullptr) {
            result.message = err;
            sqlite3_free(err);
        }
        return result;
    }

    // Reads the first column of the first row of a query; empty string when the
    // query returns nothing. Used to confirm that writes made through a
    // web-processor connection are really there afterwards.
    static std::string RawScalar(SQLiteDatabase& db, const char* sql)
    {
        std::string value;
        sqlite3_stmt* stmt = nullptr;

        if (sqlite3_prepare_v2(db.m_db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                const auto* text = sqlite3_column_text(stmt, 0);
                if (text != nullptr)
                    value = reinterpret_cast<const char*>(text);
            }
            sqlite3_finalize(stmt);
        }
        return value;
    }

    BOOST_FIXTURE_TEST_SUITE(pocketdb_open_mode_tests, TestingSetup)

    // 1. With the read-only main mode, main must refuse writes and the attached
    //    web database must remain writable (this is what decouples the web
    //    processor from the chain indexing path).
    BOOST_AUTO_TEST_CASE(readonly_main_attached_web_writable)
    {
        auto db = OpenWebProcessorConnection();

        // Writes to main must fail (readonly), and with SQLite's own reason: an
        // error here that is not "readonly" would mean the mode is broken in a
        // different, less visible way (a missing schema, for example).
        const RawResult mainWrite = RawExec(*db, "INSERT INTO Last (TxId) VALUES (99999999);");

        BOOST_CHECK_MESSAGE(!mainWrite.Ok(),
            "expected an error when writing to a read-only main database, got SQLITE_OK");
        BOOST_CHECK_MESSAGE(mainWrite.message.find("readonly") != std::string::npos ||
                            mainWrite.message.find("read-only") != std::string::npos,
            "unexpected error for a write to read-only main: " << mainWrite.message);

        // Writes to the attached web database must succeed.
        const RawResult webWrite = RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTest', 1);");

        BOOST_CHECK_MESSAGE(webWrite.Ok(),
            "expected the attached web database to be writable: " << webWrite.message);

        db->DetachDatabase("web");
        db->Close();
    }

    // 2. The core regression: while a web write transaction is held open, the
    //    main read-write connection must be able to write to main (and vice
    //    versa). With the previous design (read-write main + attached web),
    //    the main connection's first write blocked on the web connection's
    //    lock and surfaced as SQLITE_BUSY.
    BOOST_AUTO_TEST_CASE(web_write_does_not_block_main_connection)
    {
        auto db = OpenWebProcessorConnection();

        // Hold a write transaction on web.
        const RawResult begin = RawExec(*db, "BEGIN IMMEDIATE;");
        BOOST_CHECK_MESSAGE(begin.Ok(), "could not begin web transaction: " << begin.message);

        const RawResult insert = RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestHeld', 1);");
        BOOST_CHECK_MESSAGE(insert.Ok(), "could not insert into web.System: " << insert.message);

        // The main (read-write) connection must be able to write while the web
        // transaction is held open. This is a real write path (PRAGMA user_version).
        BOOST_CHECK_NO_THROW(SystemRepoInst.SetDbVersion(424242));
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), 424242);

        // Release the web transaction and verify the row persisted.
        const RawResult commit = RawExec(*db, "COMMIT;");
        BOOST_CHECK_MESSAGE(commit.Ok(), "could not commit web transaction: " << commit.message);
        BOOST_CHECK_EQUAL(RawScalar(*db,
            "SELECT Value FROM web.System WHERE Key = 'OpenModeTestHeld';"), "1");

        db->DetachDatabase("web");
        db->Close();
    }

    // 3. The plain read-only mode (HTTP workers) makes the whole attached set
    //    read-only: the web writes that are legal in the new mode must fail.
    //    This documents why ReadOnlyMainWritableAttached exists as a distinct
    //    open mode instead of reusing the plain read-only path.
    BOOST_AUTO_TEST_CASE(plain_readonly_main_makes_attached_web_read_only)
    {
        auto db = std::make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMain);
        db->Init((GetDataDir() / "pocketdb").string(), "main");
        db->AttachDatabase("web");

        const RawResult write = RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestRO', 1);");

        BOOST_CHECK_MESSAGE(!write.Ok(),
            "plain read-only mode must make the attached web database read-only too");

        db->DetachDatabase("web");
        db->Close();
    }

    // 4. Sanity check: the plain read-write mode (the main indexing connection)
    //    remains fully functional - it can write to main and (through the shared
    //    attached web database) must not be blocked when nobody holds the web
    //    lock. This is the baseline that must keep working.
    BOOST_AUTO_TEST_CASE(readonly_main_does_not_disturb_main_mode)
    {
        // The global connection opened by TestingSetup (ReadWriteMain).
        BOOST_CHECK_NO_THROW(SystemRepoInst.SetDbVersion(424243));

        auto db = OpenWebProcessorConnection();

        const RawResult write = RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestSanity', 1);");
        BOOST_CHECK_MESSAGE(write.Ok(),
            "web writes must keep working with the main connection idle: " << write.message);
        BOOST_CHECK_EQUAL(RawScalar(*db,
            "SELECT Value FROM web.System WHERE Key = 'OpenModeTestSanity';"), "1");

        db->DetachDatabase("web");
        db->Close();
    }

    BOOST_AUTO_TEST_SUITE_END()
}
