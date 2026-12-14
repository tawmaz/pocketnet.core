// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/LICENSE-2.0

// Sync-perf S6a: the web indexer's per-height pipeline.
//
// WebPostProcessor::ProcessNextHeight was refactored from one outer
// transaction (main reads interleaved with web writes, pinning a main WAL
// snapshot for the whole height) into a read phase that materializes rows
// into memory and a write phase scoped to the web file. That split must not
// change what lands in web.*: these tests drive the full pipeline over the
// TestChain100Setup chain and (a) assert cursor/idempotence behavior and
// (b) dump every web.* table - RowId included - so dumps produced by the
// pre-split and post-split binaries can be compared byte for byte.
//
// Golden mode: POCKETNET_WEBPP_GOLDEN=/path/to/dump.txt writes the dump.

#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/services/WebPostProcessing.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <sqlite3.h>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pocketnet_webpp_pipeline_tests, TestChain100Setup)

namespace
{
    using namespace PocketDb;
    using namespace PocketServices;

    // Reader connection over the same files webpp just wrote (main ro + web
    // attached), mirroring the WebPostProcessor/RPC topology.
    SQLiteDatabaseRef OpenWebReader()
    {
        auto db = std::make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        db->Init((GetDataDir() / "pocketdb").string(), "main");
        db->AttachDatabase("web");
        return db;
    }

    int CountRows(SQLiteDatabase& db, const std::string& table)
    {
        sqlite3_stmt* stmt = nullptr;
        const std::string sql = "select count(*) from web." + table;
        if (sqlite3_prepare_v2(db.m_db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
            return -1;

        int count = -1;
        if (sqlite3_step(stmt) == SQLITE_ROW)
            count = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
        return count;
    }

    std::string DumpTable(SQLiteDatabase& db, const std::string& table)
    {
        std::ostringstream out;

        sqlite3_stmt* stmt = nullptr;
        const std::string sql = "select rowid, * from web." + table + " order by rowid";
        if (sqlite3_prepare_v2(db.m_db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            out << "prepare failed: " << sqlite3_errmsg(db.m_db) << "\n";
            return out.str();
        }

        const int cols = sqlite3_column_count(stmt);
        for (int i = 0; i < cols; i++) {
            if (i) out << '|';
            out << sqlite3_column_name(stmt, i);
        }
        out << "\n";

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            for (int i = 0; i < cols; i++) {
                if (i) out << '|';
                if (sqlite3_column_type(stmt, i) == SQLITE_NULL) {
                    out << "<null>";
                } else {
                    out << reinterpret_cast<const char*>(sqlite3_column_text(stmt, i));
                }
            }
            out << "\n";
        }
        sqlite3_finalize(stmt);

        return out.str();
    }

    const char* kWebTables[] = {"System", "Tags", "TagsMap", "ContentMap",
                                "BarteronAccountTags", "BarteronOffers",
                                "BarteronOfferTags", "AccountStatistic"};

    std::string DumpWebState(SQLiteDatabase& db)
    {
        std::ostringstream out;
        for (const auto* table : kWebTables)
            out << "== " << table << " ==\n" << DumpTable(db, table);
        return out.str();
    }
}

// The full pipeline over the 100 connected blocks: cursor reaches the tip,
// further calls report no work, and the content-driven tables stay empty
// (the fixture chain carries no pocketnet content transactions - an
// unexpected row would mean the pipeline fabricated data). The complete
// dump is emitted in golden mode for pre/post-split binary comparison.
BOOST_AUTO_TEST_CASE(process_all_heights_and_idempotence)
{
    const int tipHeight = ::ChainActive().Height();
    BOOST_REQUIRE_EQUAL(tipHeight, 100);

    WebPostProcessor webpp;
    webpp.InitDb();

    int processed = 0;
    while (webpp.ProcessNextHeight()) {
        BOOST_REQUIRE(++processed < 1000); // no runaway loop
    }

    // Fresh web db: the cursor read starts at 1, so heights 2..tip are the
    // work (this is the pre-existing production semantics of
    // WebRepository::GetCurrentHeight, not a S6a change).
    BOOST_CHECK_EQUAL(processed, tipHeight - 1);

    auto reader = OpenWebReader();

    // Cursor persisted in web.System (same key the worker itself uses).
    sqlite3_stmt* stmt = nullptr;
    BOOST_CHECK_EQUAL(sqlite3_prepare_v2(reader->m_db,
        "select Value from web.System where Key = 'LastBlock' limit 1", -1, &stmt, nullptr), SQLITE_OK);
    int cursor = -2;
    if (sqlite3_step(stmt) == SQLITE_ROW)
        cursor = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    BOOST_CHECK_EQUAL(cursor, tipHeight);

    // Idempotence: nothing left to do.
    BOOST_CHECK(!webpp.ProcessNextHeight());

    // Content-driven tables empty for a content-free chain.
    for (const auto* table : {"Tags", "TagsMap", "ContentMap",
                              "BarteronAccountTags", "BarteronOffers",
                              "BarteronOfferTags"}) {
        BOOST_CHECK_EQUAL(CountRows(*reader, table), 0);
    }

    if (const char* golden = std::getenv("POCKETNET_WEBPP_GOLDEN")) {
        std::ofstream f(golden, std::ios::binary | std::ios::trunc);
        f << DumpWebState(*reader);
        BOOST_TEST_MESSAGE("webpp golden dump written to " << golden);
    }

    reader->DetachDatabase("web");
    reader->Close();

    webpp.ShutdownDb();
}

BOOST_AUTO_TEST_SUITE_END()
