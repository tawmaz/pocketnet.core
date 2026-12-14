// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Sync-perf S6a: connection topology between the consensus write path and the
// web database.
//
// Target topology: the global main (read-write) connection carries ONLY the
// main schema - nothing on the ConnectBlock/ChainPostProcessing path reads or
// writes web.* (grep audit 2026-12-14), so attaching web to it only widens the
// files its transactions can lock. The WebPostProcessor connection (main
// read-only + web writable) keeps its own attach, RPC reader connections keep
// theirs, and the WAL checkpoint connection keeps its own (it must checkpoint
// both files). The one legitimate main-connection use of the web schema - the
// legacy search-index migration - goes through WithAttached(), which scopes
// the attach to the migration.
//
// Reporting-only guarantee relied on: web.* is never consensus-read and never
// rolled back (doc/consensus.md §3), so topology changes cannot alter
// consensus outcomes.

#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/pocketnet.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <memory>
#include <sqlite3.h>
#include <stdexcept>
#include <string>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pocketdb_attach_topology_tests, TestingSetup)

namespace
{
    using namespace PocketDb;

    int ExecInt(SQLiteDatabase& db, const std::string& sql)
    {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db.m_db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
            throw std::runtime_error("prepare failed: " + std::string(sqlite3_errmsg(db.m_db)));

        int value = -1;
        if (sqlite3_step(stmt) == SQLITE_ROW)
            value = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
        return value;
    }

    bool HasSchema(SQLiteDatabase& db, const std::string& name)
    {
        const auto sql = "select count(*) from pragma_database_list where name = '" + name + "'";
        return ExecInt(db, sql) == 1;
    }

    std::shared_ptr<SQLiteDatabase> OpenWebProcessorConnection()
    {
        auto db = std::make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        db->Init((GetDataDir() / "pocketdb").string(), "main");
        db->AttachDatabase("web");
        return db;
    }
}

// The global write connection must not carry the web schema: every main-file
// transaction (InsertTransactions, ChainPostProcessing::Index) then has zero
// exposure to the web file, and its WAL accounting tracks main only.
BOOST_AUTO_TEST_CASE(main_connection_has_no_web_attach)
{
    BOOST_REQUIRE(HasSchema(SQLiteDbInst, "main"));
    BOOST_CHECK(!HasSchema(SQLiteDbInst, "web"));
    BOOST_CHECK(!SQLiteDbInst.IsSchemaAttached("web"));
}

// Detaching a schema that was never attached must be a no-op. The node shutdown
// path (init.cpp) still calls DetachDatabase("web") on the main connection, and
// after S6a that connection never carries the attach - SQLite answers with an
// error, which escaped as an exception from a shutdown/destructor path and
// aborted the process. A detach that fails while the schema *is* attached must
// still throw, so genuine SQLITE_BUSY failures stay visible.
BOOST_AUTO_TEST_CASE(detach_of_unattached_schema_is_a_noop)
{
    BOOST_REQUIRE(!SQLiteDbInst.IsSchemaAttached("web"));

    BOOST_CHECK_NO_THROW(SQLiteDbInst.DetachDatabase("web"));
    BOOST_CHECK(!SQLiteDbInst.IsSchemaAttached("web"));

    // The connection is still usable afterwards.
    BOOST_CHECK(ExecInt(SQLiteDbInst, "select count(*) from main.sqlite_master") > 0);
}

// The web-processor-style connection keeps working: main read-only, web
// writable. This is the invariant the WebPostProcessor relies on.
BOOST_AUTO_TEST_CASE(web_writes_work_on_own_connection)
{
    auto webpp = OpenWebProcessorConnection();

    BOOST_CHECK(HasSchema(*webpp, "web"));

    // Write to a web-schema table through the webpp-style connection.
    char* err = nullptr;
    const std::string sql = "insert into web.ContentMap (ContentId, FieldType) values (987654, 1)";
    BOOST_CHECK_MESSAGE(sqlite3_exec(webpp->m_db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK,
        "web write failed: " + std::string(err ? err : "?"));
    if (err)
        sqlite3_free(err);

    BOOST_CHECK_EQUAL(ExecInt(*webpp, "select count(*) from web.ContentMap where ContentId = 987654"), 1);

    webpp->Close();
}

// Reads of main through the webpp connection must still work (it SELECTs from
// main every height), and its accidental-write guard must hold: a write to the
// main schema fails instead of taking the main write lock.
BOOST_AUTO_TEST_CASE(webpp_connection_main_is_read_only)
{
    auto webpp = OpenWebProcessorConnection();

    BOOST_CHECK_EQUAL(ExecInt(*webpp, "select count(*) from main.sqlite_master"),
        ExecInt(SQLiteDbInst, "select count(*) from main.sqlite_master"));

    char* err = nullptr;
    const std::string sql = "insert into main.Chain (TxId, BlockId, BlockNum, Height) values (99999, 1, 1, 1)";
    const int res = sqlite3_exec(webpp->m_db, sql.c_str(), nullptr, nullptr, &err);
    const std::string msg = err ? err : "";
    if (err)
        sqlite3_free(err);
    BOOST_CHECK_MESSAGE(res != SQLITE_OK, "main write through a read-only main connection must fail");
    BOOST_CHECK_MESSAGE(res == SQLITE_READONLY || msg.find("readonly") != std::string::npos ||
                        msg.find("read-only") != std::string::npos,
        "unexpected error for a write to read-only main: " << msg);

    webpp->Close();
}

// WithAttached(): scoped attach for the one main-connection code path that
// legitimately writes web.* (the legacy search-index migration). The schema
// must be visible inside the callable and gone afterwards, including when the
// callable throws.
BOOST_AUTO_TEST_CASE(with_attached_lifecycle)
{
    BOOST_CHECK(!HasSchema(SQLiteDbInst, "web"));

    int insideRows = -1;
    SQLiteDbInst.WithAttached("web", [&]() {
        BOOST_CHECK(HasSchema(SQLiteDbInst, "web"));
        insideRows = ExecInt(SQLiteDbInst, "select count(*) from web.sqlite_master");
    });

    BOOST_CHECK(insideRows >= 0);
    BOOST_CHECK(!HasSchema(SQLiteDbInst, "web"));

    // Exception inside the callable must still detach.
    BOOST_CHECK_THROW(SQLiteDbInst.WithAttached("web", [&]() {
        BOOST_CHECK(HasSchema(SQLiteDbInst, "web"));
        throw std::runtime_error("boom");
    }), std::runtime_error);
    BOOST_CHECK(!HasSchema(SQLiteDbInst, "web"));
}

// The migration-style usage works: web.* writes through the main connection
// are possible only while the schema is attached, and the result is visible
// from the webpp connection afterwards.
BOOST_AUTO_TEST_CASE(web_writes_work_inside_with_attached)
{
    SQLiteDbInst.WithAttached("web", [&]() {
        char* err = nullptr;
        const std::string sql = "insert into web.ContentMap (ContentId, FieldType) values (987655, 1)";
        BOOST_CHECK_MESSAGE(sqlite3_exec(SQLiteDbInst.m_db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK,
            "scoped web write failed: " + std::string(err ? err : "?"));
        if (err)
            sqlite3_free(err);
    });

    BOOST_CHECK(!HasSchema(SQLiteDbInst, "web"));

    // Outside the scope the schema is gone from the main connection...
    char* err = nullptr;
    BOOST_CHECK(sqlite3_exec(SQLiteDbInst.m_db,
        "insert into web.ContentMap (ContentId, FieldType) values (987656, 1)", nullptr, nullptr, &err) != SQLITE_OK);
    if (err)
        sqlite3_free(err);

    // ...but the row landed in the web file, visible from its own connection.
    auto webpp = OpenWebProcessorConnection();
    BOOST_CHECK_EQUAL(ExecInt(*webpp, "select count(*) from web.ContentMap where ContentId = 987655"), 1);
    webpp->Close();
}

BOOST_AUTO_TEST_SUITE_END()
