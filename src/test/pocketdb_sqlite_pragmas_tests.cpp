// Copyright (c) 2026 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/SQLiteDurability.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <string>

#include <boost/test/unit_test.hpp>

// Unit tests for the SQLite startup configuration that the node reports (or
// stays quiet about):
//
//   - PocketDb::SQLiteWeakSynchronousWithoutWal, the predicate behind the
//     startup warning for "synchronous weaker than FULL with a rollback
//     journal";
//   - the -sql* help text, which for these flags is the only documentation
//     users get. Two of them described the wrong thing: -sqlsync was announced
//     as setting the "journal mode" (that is -sqlmode), and -sqlcachesize was
//     announced as per-connection memory although the code divided it across
//     all connections. The cache is per-connection again now; the test pins
//     the help text to the semantics the code actually implements.

namespace pocketdb_sqlite_pragmas_tests
{
    using PocketDb::SQLiteWeakSynchronousWithoutWal;

    BOOST_FIXTURE_TEST_SUITE(pocketdb_sqlite_pragmas_tests, BasicTestingSetup)

    // 1. The default configuration (-sqlmode=wal with -sqlsync=normal) is the
    //    intended one and must not produce a warning, or every node would start
    //    with one.
    BOOST_AUTO_TEST_CASE(wal_is_not_warned_about)
    {
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("wal", "1"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("wal", "normal"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("wal", "0"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("wal", "off"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("WAL", "NORMAL"));

        // An unreadable journal mode means "unknown", not "unsafe".
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("", "1"));
    }

    // 2. Rollback journal plus weak synchronous: commits are not durable and
    //    there is no WAL behind them.
    BOOST_AUTO_TEST_CASE(weak_synchronous_without_wal)
    {
        BOOST_CHECK(SQLiteWeakSynchronousWithoutWal("delete", "1"));
        BOOST_CHECK(SQLiteWeakSynchronousWithoutWal("delete", "normal"));
        BOOST_CHECK(SQLiteWeakSynchronousWithoutWal("persist", "0"));
        BOOST_CHECK(SQLiteWeakSynchronousWithoutWal("truncate", "off"));
        BOOST_CHECK(SQLiteWeakSynchronousWithoutWal("memory", "normal"));

        // FULL and EXTRA are not weak.
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("delete", "2"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("delete", "full"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("delete", "3"));
        BOOST_CHECK(!SQLiteWeakSynchronousWithoutWal("delete", ""));
    }

    // 3. The help text has to describe the pragma the flag actually sets, and the
    //    memory it actually limits.
    BOOST_AUTO_TEST_CASE(sqlite_help_text_describes_the_right_settings)
    {
        const std::string help = m_node.args ? m_node.args->GetHelpMessage() : gArgs.GetHelpMessage();

        // HelpMessageOpt() writes the option on its own line and the text, wrapped
        // to the screen width, on the lines that follow, ending in a blank line.
        // The wrapping is collapsed so that a phrase split over two lines still
        // matches.
        const auto entry_for = [&help](const std::string& option) {
            const std::size_t start = help.find(option);
            BOOST_REQUIRE_MESSAGE(start != std::string::npos, "no help entry for " + option);

            const std::size_t end = help.find("\n\n", start);
            const std::string entry = help.substr(start, end == std::string::npos ? std::string::npos : end - start);

            std::string flat;
            bool pendingSpace = false;
            for (const char ch : entry) {
                if (ch == ' ' || ch == '\n' || ch == '\t') {
                    pendingSpace = true;
                    continue;
                }
                if (pendingSpace && !flat.empty())
                    flat += ' ';
                pendingSpace = false;
                flat += ch;
            }
            return flat;
        };

        // -sqlsync sets PRAGMA synchronous; -sqlmode sets PRAGMA journal_mode.
        const std::string sync = entry_for("-sqlsync");
        BOOST_CHECK_MESSAGE(sync.find("synchronous") != std::string::npos, sync);
        BOOST_CHECK_MESSAGE(sync.find("Set journal mode") == std::string::npos,
            "-sqlsync must not be offered as the journal mode: " + sync);

        const std::string journal = entry_for("-sqlmode");
        BOOST_CHECK_MESSAGE(journal.find("journal mode") != std::string::npos, journal);

        // -sqlcachesize is a fixed per-connection cache, not a shared budget
        // divided across the RPC worker counts.
        const std::string cache = entry_for("-sqlcachesize");
        BOOST_CHECK_MESSAGE(cache.find("per SQLite connection") != std::string::npos, cache);
        BOOST_CHECK_MESSAGE(cache.find("Total") == std::string::npos, cache);

        // -sqltimeout feeds both sqlite3_busy_timeout() and the query watchdog.
        const std::string timeout = entry_for("-sqltimeout");
        BOOST_CHECK_MESSAGE(timeout.find("lock") != std::string::npos, timeout);
        BOOST_CHECK_MESSAGE(timeout.find("query") != std::string::npos, timeout);
    }

    BOOST_AUTO_TEST_SUITE_END()
}
