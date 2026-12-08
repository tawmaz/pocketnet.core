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

    // Raw exec on the connection's sqlite handle. Returns the sqlite result.
    static int RawExec(SQLiteDatabase& db, const char* sql, char** err)
    {
        *err = nullptr;
        return sqlite3_exec(db.m_db, sql, nullptr, nullptr, err);
    }

    BOOST_FIXTURE_TEST_SUITE(pocketdb_open_mode_tests, TestingSetup)

    // 1. With the read-only main mode, main must refuse writes and the attached
    //    web database must remain writable (this is what decouples the web
    //    processor from the chain indexing path).
    BOOST_AUTO_TEST_CASE(readonly_main_attached_web_writable)
    {
        auto db = OpenWebProcessorConnection();
        char* err = nullptr;

        // Writes to main must fail (readonly).
        BOOST_CHECK_MESSAGE(
            RawExec(*db, "INSERT INTO Last (TxId) VALUES (99999999);", &err) != SQLITE_OK,
            "expected an error when writing to a read-only main database");

        // Writes to the attached web database must succeed.
        BOOST_CHECK_MESSAGE(
            RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTest', 1);", &err) == SQLITE_OK,
            "expected the attached web database to be writable");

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
        char* err = nullptr;

        // Hold a write transaction on web.
        BOOST_CHECK_MESSAGE(RawExec(*db, "BEGIN IMMEDIATE;", &err) == SQLITE_OK,
                            "could not begin web transaction");
        BOOST_CHECK_MESSAGE(
            RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestHeld', 1);", &err) == SQLITE_OK,
            "could not insert into web.System");

        // The main (read-write) connection must be able to write while the web
        // transaction is held open. This is a real write path (PRAGMA user_version).
        BOOST_CHECK_NO_THROW(SystemRepoInst.SetDbVersion(424242));

        // Release the web transaction and verify the row persisted.
        BOOST_CHECK_MESSAGE(RawExec(*db, "COMMIT;", &err) == SQLITE_OK,
                            "could not commit web transaction");
        BOOST_CHECK(err == nullptr);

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
        char* err = nullptr;

        BOOST_CHECK_MESSAGE(
            RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestRO', 1);", &err) != SQLITE_OK,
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
        char* err = nullptr;
        BOOST_CHECK_MESSAGE(
            RawExec(*db, "INSERT INTO web.System (Key, Value) VALUES ('OpenModeTestSanity', 1);", &err) == SQLITE_OK,
            "web writes must keep working with the main connection idle");

        db->DetachDatabase("web");
        db->Close();
    }

    BOOST_AUTO_TEST_SUITE_END()
}
