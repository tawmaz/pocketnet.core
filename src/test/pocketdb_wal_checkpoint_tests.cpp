// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/repositories/SystemRepository.h>
#include <pocketdb/pocketnet.h>
#include <pocketdb/SQLiteDatabase.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <boost/test/unit_test.hpp>

#include <chrono>

// Unit tests for the deferred WAL checkpoint support added to SQLiteDatabase
// (the -sqlwalcap flag). These exercise the user-visible effect rather than
// internal counters:
//
//   - cap > 0: the built-in per-commit autocheckpoint is replaced by an
//     explicit TRUNCATE-mode checkpoint whenever the WAL file reaches the cap.
//   - cap > 0: the WAL re-grows after a checkpoint.
//   - cap == 0: the deferred path is disabled and the built-in per-commit
//     behavior applies (no checkpoint fires for a few tiny commits).
//
// The global PocketDb connection is the same write connection the daemon
// uses, initialized by TestingSetup (fresh temp datadir per fixture).
// Regtest mode.

namespace pocketdb_wal_checkpoint_tests
{
    using namespace PocketDb;

    static fs::path WalPath()
    {
        return GetDataDir() / "pocketdb" / "main.sqlite3-wal";
    }

    static fs::path DbPath(const std::string& dbName)
    {
        return GetDataDir() / "pocketdb" / fs::path(dbName + ".sqlite3");
    }

    static size_t WalFileSizeOf(const std::string& dbName)
    {
        const auto path = fs::path(DbPath(dbName).string() + "-wal");
        if (!fs::exists(path)) return 0;
        return fs::file_size(path);
    }

    static size_t WalFileSize()
    {
        auto path = WalPath();
        if (!fs::exists(path)) return 0;
        return fs::file_size(path);
    }

    // One real committed write (touching the database header page).
    static void CommitOneWrite(int version)
    {
        SystemRepoInst.SetDbVersion(version);
    }

    struct WalCap1Fixture : public TestingSetup
    {
        WalCap1Fixture() : TestingSetup(CBaseChainParams::REGTEST, {"-sqlwalcap=1"}) {}
    };

    struct WalCap0Fixture : public TestingSetup
    {
        WalCap0Fixture() : TestingSetup(CBaseChainParams::REGTEST, {"-sqlwalcap=0"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_cap1_checkpoint, WalCap1Fixture)

    // The WAL grows past the 1 MB cap and the explicit checkpoint fires.
    BOOST_AUTO_TEST_CASE(checkpoint_fires_at_cap)
    {
        bool truncated = false;
        for (int i = 1; i <= 400 && !truncated; i++)
        {
            CommitOneWrite(i);
            if (WalFileSize() == 0)
                truncated = true;
        }
        BOOST_CHECK(truncated);
    }

    // After a checkpoint the WAL re-grows (each commit writes frames).
    BOOST_AUTO_TEST_CASE(wal_regrows_after_checkpoint)
    {
        for (int i = 1; i <= 400; i++)
        {
            CommitOneWrite(i);
            if (WalFileSize() == 0)
                break;
        }
        BOOST_CHECK(WalFileSize() == 0);

        CommitOneWrite(1000);
        BOOST_CHECK(WalFileSize() > 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_cap0_disabled, WalCap0Fixture)

    // With -sqlwalcap=0 the deferred path is disabled: the WAL keeps growing
    // (the built-in per-commit autocheckpoint applies, but it only fires at the
    // 1000-frame threshold).
    BOOST_AUTO_TEST_CASE(disabled_deferred_checkpoint_does_not_fire)
    {
        CommitOneWrite(1);
        BOOST_CHECK(WalFileSize() > 0);
        CommitOneWrite(2);
        CommitOneWrite(3);
        BOOST_CHECK(WalFileSize() > 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // A reader that keeps the WAL pinned: the checkpoint cannot truncate, and
    // that must not cost anything beyond the checkpoint itself.
    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_cap1_busy_reader, WalCap1Fixture)

    BOOST_AUTO_TEST_CASE(checkpoint_falls_back_when_a_reader_holds_the_wal)
    {
        const size_t capBytes = 1024 * 1024;   // the fixture runs -sqlwalcap=1

        // Second connection with an open read transaction: it pins the WAL at
        // its current end, so SQLITE_CHECKPOINT_TRUNCATE cannot finish.
        sqlite3* reader = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_open(DbPath("main").string().c_str(), &reader), SQLITE_OK);
        sqlite3_busy_timeout(reader, 0);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "BEGIN;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "SELECT COUNT(*) FROM Last;", nullptr, nullptr, nullptr), SQLITE_OK);

        // Write until the WAL is past the cap, so that the commits after this
        // point really do try to checkpoint - and really do find the WAL pinned.
        int version = 0;
        while (WalFileSize() < capBytes && version < 4000)
            CommitOneWrite(++version);

        BOOST_REQUIRE_MESSAGE(WalFileSize() >= capBytes,
            "the WAL never reached the cap (" << WalFileSize() << " bytes after " << version << " commits)");

        // The checkpoint must not wait for the reader. sqlite3_wal_checkpoint_v2()
        // takes the WAL locks through the connection's busy handler, so a TRUNCATE
        // that meets a pinned reader used to sleep for the whole -sqltimeout
        // (10 s by default) inside CommitTransaction(), on the committing thread
        // and holding the connection lock.
        const auto start = std::chrono::steady_clock::now();
        CommitOneWrite(++version);
        const auto commitMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();

        BOOST_CHECK_MESSAGE(commitMs < 2000,
            "a commit with the reader pinned took " << commitMs
            << " ms: the checkpoint waited for the reader instead of falling back");

        // Nothing could be truncated while the reader was active...
        BOOST_CHECK_MESSAGE(WalFileSize() > 0, "the WAL was truncated while a reader held it open");

        // ...and nothing was lost: the committed work is readable.
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        // The reader goes away, so the next attempt can truncate again.
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "COMMIT;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_close(reader), SQLITE_OK);

        bool truncated = false;
        while (!truncated && version < 8000)
        {
            CommitOneWrite(++version);
            truncated = WalFileSize() == 0;
        }

        BOOST_CHECK_MESSAGE(truncated, "the checkpoint never truncated the WAL after the reader finished");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // The cap has to count every attached database, not a hardcoded list.
    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_cap1_attached, WalCap1Fixture)

    BOOST_AUTO_TEST_CASE(checkpoint_covers_attached_databases)
    {
        auto& db = SQLiteDbInst;

        BOOST_REQUIRE_NO_THROW(db.AttachDatabase("extra"));

        sqlite3_stmt* stmt = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_prepare_v2(db.m_db, "PRAGMA extra.journal_mode = wal;", -1, &stmt, nullptr), SQLITE_OK);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        BOOST_REQUIRE_EQUAL(sqlite3_exec(db.m_db, "CREATE TABLE extra.t (v BLOB);", nullptr, nullptr, nullptr), SQLITE_OK);

        // Only the attached database's WAL grows here, so the cap can only fire if
        // the enumeration sees the attachment. The writes go through the
        // connection's transaction API because that is the only path that
        // evaluates the cap (CommitTransaction -> maybeCheckpoint); autocommit
        // writes never reach it and would prove nothing.
        const size_t capBytes = 1024 * 1024;   // the suite fixture runs -sqlwalcap=1
        bool grew = false;
        bool truncated = false;

        for (int batch = 0; batch < 20 && !truncated; ++batch)
        {
            BOOST_REQUIRE_MESSAGE(db.BeginTransaction(), "BeginTransaction() failed");
            for (int i = 0; i < 100; ++i)
                BOOST_REQUIRE_EQUAL(sqlite3_exec(db.m_db, "INSERT INTO extra.t VALUES (zeroblob(4096));",
                                                 nullptr, nullptr, nullptr), SQLITE_OK);
            BOOST_REQUIRE_MESSAGE(db.CommitTransaction(), "CommitTransaction() failed");

            const size_t wal = WalFileSizeOf("extra");
            grew = grew || wal > 0;

            // The attachment stays far below the cap on its own: main's WAL is the
            // only other one and it is not written to here, so a checkpoint can
            // only be explained by the attached database being counted.
            BOOST_CHECK_MESSAGE(WalFileSize() < capBytes, "main's WAL alone reached the cap");

            // Before the first commit into the attachment there is no -wal file at
            // all, so only a WAL that has grown can count as truncated.
            if (grew && wal == 0)
                truncated = true;
        }

        BOOST_CHECK_MESSAGE(grew, "the attached database never produced a WAL file");
        BOOST_CHECK_MESSAGE(truncated, "writes to an attached database never triggered the WAL cap");

        BOOST_CHECK_NO_THROW(db.DetachDatabase("extra"));
    }

    BOOST_AUTO_TEST_SUITE_END()

    // The background WAL flush thread (-sqlwalflush): a dedicated connection
    // checkpoints the WAL on its own schedule. The commit-path cap is left
    // far away (512 mb), so the only checkpoint source in these tests is the
    // thread itself.
    struct WalFlushFixture : public TestingSetup
    {
        WalFlushFixture() : TestingSetup(CBaseChainParams::REGTEST,
            {"-sqlwalcap=512", "-sqlwalflush=1", "-sqlwalflushcap=1"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_flush_background, WalFlushFixture)

    BOOST_AUTO_TEST_CASE(background_thread_checkpoints_the_wal)
    {
        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        // Grow the WAL past the 1 mb flush threshold.
        int version = 0;
        while (WalFileSize() < 1024 * 1024 && version < 4000)
            CommitOneWrite(++version);

        BOOST_REQUIRE_MESSAGE(WalFileSize() >= 1024 * 1024,
            "the WAL never reached the flush threshold (" << WalFileSize()
            << " bytes after " << version << " commits)");

        // The thread wakes every second and no reader is in the way, so a
        // TRUNCATE checkpoint can finish within a few seconds.
        bool flushed = false;
        for (int i = 0; i < 20 && !flushed; i++)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            flushed = WalFileSize() == 0;
        }

        BOOST_CHECK_MESSAGE(flushed,
            "the background flush never truncated the WAL (" << WalFileSize() << " bytes left)");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        // Stop() blocks until the worker closed its checkpoint connection.
        controller.Stop();
        threads.join_all();
    }

    BOOST_AUTO_TEST_CASE(background_thread_stops_cleanly_without_writes)
    {
        // The thread must also exit promptly when the WAL stays empty -
        // otherwise a shutdown could hang on it.
        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        std::this_thread::sleep_for(std::chrono::seconds(2));
        controller.Stop();
        threads.join_all();

        BOOST_CHECK(WalFileSize() == 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // Sole-source checkpoint ownership (S2): while the background flusher
    // is alive it is the ONLY cap-checkpoint actor and the commit path
    // skips its inline -sqlwalcap checkpoint; once the flusher exits, the
    // inline fallback resumes. The fixture gives the inline path a 1 mb cap
    // (it would fire on nearly every commit) and the flusher a 64 mb cap
    // (which these tests never reach), so any truncation of the WAL is
    // attributable to exactly one actor.
    struct WalSoleSourceFixture : public TestingSetup
    {
        WalSoleSourceFixture() : TestingSetup(CBaseChainParams::REGTEST,
            {"-sqlwalcap=1", "-sqlwalflush=1", "-sqlwalflushcap=64"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_sole_source, WalSoleSourceFixture)

    BOOST_AUTO_TEST_CASE(ownership_handoff_between_flusher_and_commit_path)
    {
        BOOST_REQUIRE(!PocketDb::SQLiteDatabase::IsBackgroundCheckpointOwner());

        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        // Ownership flips only once the flusher's connection is open.
        bool owner = false;
        for (int i = 0; i < 100 && !owner; i++) {
            owner = PocketDb::SQLiteDatabase::IsBackgroundCheckpointOwner();
            if (!owner)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_REQUIRE_MESSAGE(owner, "the flusher never took checkpoint ownership");

        // Grow the WAL to twice the inline cap. While the flusher owns
        // checkpoints (and sits below its own 64 mb cap) nothing may
        // truncate the WAL.
        int version = 0;
        while (WalFileSize() < 2 * 1024 * 1024 && version < 8000)
            CommitOneWrite(++version);
        BOOST_REQUIRE_MESSAGE(WalFileSize() >= 2 * 1024 * 1024,
            "the WAL never grew past the inline cap (" << WalFileSize() << " bytes)");

        // Give the flusher a few of its own cycles: it must NOT checkpoint
        // either (64 mb cap not reached) - sole-source means source #1 idle
        // too, not just the commit path.
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));
        BOOST_CHECK_GE(WalFileSize(), 1024 * 1024);

        // Stop the flusher: ownership returns to the commit path. (Stop()
        // closes the flusher connection, whose Close() checkpoint truncates
        // the WAL once - so "wal == 0" right after Stop() is not evidence.)
        controller.Stop();
        threads.join_all();
        BOOST_REQUIRE(!PocketDb::SQLiteDatabase::IsBackgroundCheckpointOwner());

        // The commit path must checkpoint again: grow the WAL past the
        // inline cap and watch for a post-commit truncation. Plain commits
        // never take the WAL file back to zero, so a 0 observation after
        // the WAL has re-grown proves the inline cap checkpoint resumed.
        bool resumed = false;
        bool regrew = false;
        for (int i = 0; i < 4000 && !resumed; i++) {
            CommitOneWrite(++version);
            const size_t wal = WalFileSize();
            if (wal > 1024)
                regrew = true;
            if (regrew && wal == 0)
                resumed = true;
        }
        BOOST_CHECK_MESSAGE(resumed,
            "the inline checkpoint did not resume after the flusher exited");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    BOOST_AUTO_TEST_SUITE_END()
}
