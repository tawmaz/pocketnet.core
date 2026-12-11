// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/SQLiteUri.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <sqlite3.h>
#include <string>

#include <boost/test/unit_test.hpp>

// Unit tests for PocketDb::MakeSQLiteFileUri / MakeSQLiteReadOnlyFileUri /
// EscapeSqlLiteral and for the open modes that depend on them.
//
// The regression these pin down: the ReadOnlyMainWritableAttached mode (the
// WebPostProcessor connection) opens main through a "file:<path>?mode=ro" URI,
// and the path used to be concatenated raw. SQLite parses URIs - it cuts the
// name at the first '?' and percent-decodes the rest - so an ordinary data
// directory containing '%' was looked up under a different name and one
// containing '?' was truncated. Both fail with SQLITE_CANTOPEN, i.e. the web
// index does not start on such an installation. The same class of bug affects
// ATTACH, whose statement is built by concatenating the database path into a
// quoted SQL literal.

namespace pocketdb_uri_tests
{
    using namespace PocketDb;

    // TestingSetup, not BasicTestingSetup, even though these tests only need a
    // data directory: the fixture is what shuts the SQLite library down again
    // (~TestingSetup -> SQLiteDbInst.Cleanup() -> sqlite3_shutdown()). Opening a
    // connection leaves the library initialized, and the next suite's fixture then
    // fails in PocketDb::InitSQLite with "Failed to configure serialized
    // threading mode", because sqlite3_config() refuses to run once the library is
    // in use. Every other SQLite-using suite here uses TestingSetup for the same
    // reason.
    BOOST_FIXTURE_TEST_SUITE(pocketdb_uri_tests, TestingSetup)

    // 1. Ordinary paths must survive untouched, otherwise nothing opens.
    BOOST_AUTO_TEST_CASE(plain_paths_are_not_rewritten)
    {
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/home/user/.pocketcoin/pocketdb/main.sqlite3"),
            "file:/home/user/.pocketcoin/pocketdb/main.sqlite3");
        BOOST_CHECK_EQUAL(MakeSQLiteReadOnlyFileUri("/tmp/db/main.sqlite3"),
            "file:/tmp/db/main.sqlite3?mode=ro");
    }

    // 2. Everything SQLite would interpret has to be percent-encoded, so that
    //    its decoder returns the original path.
    BOOST_AUTO_TEST_CASE(uri_significant_characters_are_escaped)
    {
        // A literal "%20" must not become a space.
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/100%20/main.sqlite3"),
            "file:/tmp/100%2520/main.sqlite3");
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/a b/main.sqlite3"),
            "file:/tmp/a%20b/main.sqlite3");
        // '?' would end the path and start the query.
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/a?b/main.sqlite3"),
            "file:/tmp/a%3fb/main.sqlite3");
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/a#b/main.sqlite3"),
            "file:/tmp/a%23b/main.sqlite3");
        // A '%' that is not a valid escape must not reach SQLite either.
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/a%zz/main.sqlite3"),
            "file:/tmp/a%25zz/main.sqlite3");
        // Bytes above ASCII are encoded, so a UTF-8 path round-trips.
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri(std::string("/tmp/\xC3\xA9/main.sqlite3")),
            "file:/tmp/%c3%a9/main.sqlite3");
#ifndef WIN32
        // A backslash is an ordinary character in a POSIX path: escaping it is
        // correct, rewriting it to '/' would change which file is opened.
        BOOST_CHECK_EQUAL(MakeSQLiteFileUri("/tmp/a\\b/main.sqlite3"),
            "file:/tmp/a%5cb/main.sqlite3");
#endif
    }

    // 3. ATTACH builds its statement from a quoted literal.
    BOOST_AUTO_TEST_CASE(sql_literal_escaping)
    {
        BOOST_CHECK_EQUAL(EscapeSqlLiteral("/home/o'brien/.pocketcoin"),
            "/home/o''brien/.pocketcoin");
        BOOST_CHECK_EQUAL(EscapeSqlLiteral("/home/user/.pocketcoin"),
            "/home/user/.pocketcoin");
    }

    // 4. End to end: the WebPostProcessor open pattern from a data directory
    //    whose name SQLite cannot parse raw. Before the URI was escaped this
    //    failed with SQLITE_CANTOPEN.
    BOOST_AUTO_TEST_CASE(readonly_main_writable_attached_from_an_escaped_path)
    {
        const fs::path dir = GetDataDir() / "weird %20 dir#1";
        fs::create_directories(dir);
        const std::string mainFile = (dir / "main.sqlite3").string();

        // A real main database, in WAL mode, kept open by its read-write
        // connection: a read-only WAL reader cannot create the -shm file, so it
        // needs that connection (or its -shm) to exist. This mirrors init.cpp,
        // which keeps the read-write main connection open.
        sqlite3* writer = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_open(mainFile.c_str(), &writer), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(writer, "PRAGMA journal_mode = wal;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(writer, "CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (7);",
                                          nullptr, nullptr, nullptr), SQLITE_OK);

        // The attached database has to exist already: the connection is opened
        // without SQLITE_OPEN_CREATE (mode=ro), and ATTACH inherits the
        // connection's flags, so it cannot create the file either. That is why
        // init.cpp builds the web schema through a read-write connection before
        // the WebPostProcessor worker is started.
        {
            sqlite3* web = nullptr;
            BOOST_REQUIRE_EQUAL(sqlite3_open((dir / "web.sqlite3").string().c_str(), &web), SQLITE_OK);
            sqlite3_close(web);
        }

        auto db = std::make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        BOOST_REQUIRE_NO_THROW(db->Init(dir.string(), "main"));
        BOOST_CHECK(db->IsReadOnly());
        BOOST_REQUIRE_NO_THROW(db->AttachDatabase("web"));

        // main is readable...
        sqlite3_stmt* stmt = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_prepare_v2(db->m_db, "SELECT v FROM t;", -1, &stmt, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_step(stmt), SQLITE_ROW);
        BOOST_CHECK_EQUAL(sqlite3_column_int(stmt, 0), 7);
        sqlite3_finalize(stmt);

        // ...it refuses writes, and the attached database stays writable.
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO t VALUES (8);", nullptr, nullptr, nullptr), SQLITE_READONLY);
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "CREATE TABLE web.w (v INTEGER);", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "INSERT INTO web.w VALUES (9);", nullptr, nullptr, nullptr), SQLITE_OK);

        db->DetachDatabase("web");
        db->Close();
        sqlite3_close(writer);
    }

    // 5. The same installation problem from the ATTACH side: a quote in the
    //    data directory used to break the statement ("... o'brien db ...").
    BOOST_AUTO_TEST_CASE(attach_from_a_path_containing_a_quote)
    {
        const fs::path dir = GetDataDir() / "o'brien db";
        fs::create_directories(dir);

        auto db = std::make_shared<SQLiteDatabase>(false);
        BOOST_REQUIRE_NO_THROW(db->Init(dir.string(), "main"));
        BOOST_REQUIRE_NO_THROW(db->AttachDatabase("web"));
        BOOST_CHECK_EQUAL(sqlite3_exec(db->m_db, "CREATE TABLE web.w (v INTEGER);", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_CHECK(fs::exists(dir / "web.sqlite3"));

        db->DetachDatabase("web");
        db->Close();
    }

    BOOST_AUTO_TEST_SUITE_END()
}
