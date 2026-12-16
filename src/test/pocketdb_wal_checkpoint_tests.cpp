// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/repositories/SystemRepository.h>
#include <pocketdb/pocketnet.h>
#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/services/WalController.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <fs.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <thread>
#include <functional>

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

    // The checkpoint counters live on the process-wide chain handle
    // (PocketDb::SQLiteDbInst), which every fixture in this file re-opens but
    // never resets, so a test can only assert on what changed while it ran.
    static PocketDb::SQLiteDatabase::WalCheckpointStats WalStatsDelta(
        const PocketDb::SQLiteDatabase::WalCheckpointStats& from,
        const PocketDb::SQLiteDatabase::WalCheckpointStats& to)
    {
        PocketDb::SQLiteDatabase::WalCheckpointStats d;
        d.cap_attempts = to.cap_attempts - from.cap_attempts;
        d.cap_busy = to.cap_busy - from.cap_busy;
        d.cap_skipped = to.cap_skipped - from.cap_skipped;
        d.bg_preflushes = to.bg_preflushes - from.bg_preflushes;
        d.bg_frames = to.bg_frames - from.bg_frames;
        d.cap_deferred = to.cap_deferred - from.cap_deferred;
        d.cap_boundary = to.cap_boundary - from.cap_boundary;
        return d;
    }

    // Sync-perf Step 2a: over-cap commits now DEFER the TRUNCATE to a boundary
    // runner (RunDueCheckpoint) instead of doing it inline in
    // CommitTransaction. The regtest fixtures produce no blocks - and
    // therefore no ProcessNewBlock boundaries - so tests drive the boundary
    // explicitly. This helper absorbs the retry-backoff window an earlier
    // suite may have left armed on the process-wide handle (up to 4 s): it
    // retries every 100 ms for up to maxTries, and reports whether the WAL
    // file the predicate watches ended up truncated.
    static bool DriveBoundaryUntilTruncated(std::function<size_t()> walSize, int maxTries = 60)
    {
        for (int i = 0; i < maxTries; i++)
        {
            PocketDb::SQLiteDbInst.RunDueCheckpoint();
            if (walSize() == 0)
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return false;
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

    // The WAL grows past the 1 MB cap and a commit defers the checkpoint; the
    // boundary runner (Step 2a) then truncates. The fixture produces no blocks,
    // so the test drives the boundary explicitly.
    BOOST_AUTO_TEST_CASE(checkpoint_fires_at_cap)
    {
        bool due = false;
        for (int i = 1; i <= 400 && !due; i++)
        {
            CommitOneWrite(i);
            due = SQLiteDbInst.CheckpointDue();
        }
        BOOST_REQUIRE_MESSAGE(due, "400 commits never put the WAL over the 1 MB cap");
        BOOST_CHECK(DriveBoundaryUntilTruncated(WalFileSize));
    }

    // After a checkpoint the WAL re-grows (each commit writes frames) - and
    // under Step 2a the regrowth commit DEFERS: the WAL stays over cap until
    // the next boundary, with no inline checkpoint in between.
    BOOST_AUTO_TEST_CASE(wal_regrows_after_checkpoint)
    {
        bool due = false;
        for (int i = 1; i <= 400 && !due; i++)
        {
            CommitOneWrite(i);
            due = SQLiteDbInst.CheckpointDue();
        }
        BOOST_REQUIRE(due);
        BOOST_REQUIRE(DriveBoundaryUntilTruncated(WalFileSize));
        BOOST_CHECK_EQUAL(WalFileSize(), 0u);

        CommitOneWrite(1000);
        // The WAL regrew from 0 (and a single small commit stays under the
        // 1 MB cap, so nothing is deferred yet).
        BOOST_CHECK(WalFileSize() > 0);

        // Grow back past the cap, then truncate again at the next boundary.
        bool due2 = false;
        for (int i = 2000; i <= 2400 && !due2; i++)
        {
            CommitOneWrite(i);
            due2 = SQLiteDbInst.CheckpointDue();
        }
        BOOST_REQUIRE(due2);
        BOOST_CHECK(DriveBoundaryUntilTruncated(WalFileSize));
        BOOST_CHECK_EQUAL(WalFileSize(), 0u);
    }

    // Step 2a core behaviour: over-cap commits set the due-flag and make ZERO
    // checkpoint attempts; the boundary runner consumes the flag. This is the
    // property that moves the 5-37 s TRUNCATE off the commit path (and off
    // cs_main, in the daemon's block-boundary caller).
    BOOST_AUTO_TEST_CASE(commits_defer_and_boundary_runs)
    {
        const auto from = SQLiteDbInst.GetWalCheckpointStats();

        bool due = false;
        for (int i = 1; i <= 800 && !due; i++)
        {
            CommitOneWrite(2000 + i);
            due = SQLiteDbInst.CheckpointDue();
        }
        BOOST_REQUIRE_MESSAGE(due, "the WAL never reached the cap");

        const auto mid = SQLiteDbInst.GetWalCheckpointStats();
        const auto dm = WalStatsDelta(from, mid);
        BOOST_CHECK_MESSAGE(dm.cap_deferred > 0, "no commit deferred a checkpoint");
        BOOST_CHECK_MESSAGE(dm.cap_attempts == 0,
            "the commit path attempted a cap checkpoint - deferral is not working");
        BOOST_CHECK_MESSAGE(WalFileSize() > 0, "the WAL was truncated inline despite deferral");

        SQLiteDbInst.RunDueCheckpoint();
        const auto to = SQLiteDbInst.GetWalCheckpointStats();
        const auto d = WalStatsDelta(from, to);
        BOOST_CHECK_MESSAGE(!SQLiteDbInst.CheckpointDue(), "the boundary runner did not consume the flag");
        BOOST_CHECK_MESSAGE(d.cap_attempts > 0 && d.cap_boundary > 0,
            "the boundary runner made no attempt");
        BOOST_CHECK_MESSAGE(WalFileSize() == 0, "the boundary runner did not truncate the WAL");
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

        // Write past the cap. Step 2a: these commits only DEFER - the commit
        // path makes no checkpoint attempt at all, so it cannot wait for the
        // pinned reader even in principle.
        const auto base = SQLiteDbInst.GetWalCheckpointStats();
        int version = 0;
        while (WalFileSize() < capBytes && version < 4000)
            CommitOneWrite(++version);

        BOOST_REQUIRE_MESSAGE(WalFileSize() >= capBytes,
            "the WAL never reached the cap (" << WalFileSize() << " bytes after " << version << " commits)");

        const auto dCommits = WalStatsDelta(base, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_CHECK_MESSAGE(dCommits.cap_attempts == 0,
            "the commit path attempted a cap checkpoint with the reader pinned");
        BOOST_CHECK_MESSAGE(dCommits.cap_deferred > 0, "no commit deferred the checkpoint");
        BOOST_CHECK(SQLiteDbInst.CheckpointDue());

        // The boundary runner must not wait for the reader either.
        // sqlite3_wal_checkpoint_v2() takes the WAL locks through the
        // connection's busy handler, so a TRUNCATE that meets a pinned reader
        // used to sleep for the whole -sqltimeout (10 s by default) inside
        // CommitTransaction(), on the committing thread and holding the
        // connection lock. RunDueCheckpoint keeps the no-wait property: the
        // busy TRUNCATE falls back (passive copy, WAL stays) and returns.
        const auto start = std::chrono::steady_clock::now();
        SQLiteDbInst.RunDueCheckpoint();
        const auto boundaryMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();

        BOOST_CHECK_MESSAGE(boundaryMs < 2000,
            "RunDueCheckpoint waited " << boundaryMs
            << " ms for the pinned reader instead of falling back");

        // Nothing could be truncated while the reader was active...
        BOOST_CHECK_MESSAGE(WalFileSize() > 0, "the WAL was truncated while a reader held it open");
        // ...the flag stays set for a later boundary, and nothing was lost.
        BOOST_CHECK(SQLiteDbInst.CheckpointDue());
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        // The reader goes away, so the next boundary can truncate. The failed
        // attempt armed the retry backoff (up to 4 s, ArmCapRetryBackoff),
        // which DriveBoundaryUntilTruncated absorbs by waiting on the clock.
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "COMMIT;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_close(reader), SQLITE_OK);

        BOOST_CHECK_MESSAGE(DriveBoundaryUntilTruncated(WalFileSize),
            "the checkpoint never truncated the WAL after the reader finished");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    // The other half of the same situation. Step 2a moves the retry-rate
    // control to the boundary runner: commits are O(1) flag sets, so even a
    // permanently pinned WAL cannot turn the commit path into a
    // checkpoint-retry loop (the 2026-12-14 s2d testnet leg: 867 attempts in
    // 25 minutes, 838 refused, each paying two sqlite3_wal_checkpoint_v2
    // calls and a log line). And the boundary runner, driven as fast as a hot
    // loop can, is rate-limited by the backoff clock - not by the call count.
    BOOST_AUTO_TEST_CASE(a_pinned_wal_bounds_the_boundary_retry_rate)
    {
        const size_t capBytes = 1024 * 1024;   // the fixture runs -sqlwalcap=1

        sqlite3* reader = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_open(DbPath("main").string().c_str(), &reader), SQLITE_OK);
        sqlite3_busy_timeout(reader, 0);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "BEGIN;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "SELECT COUNT(*) FROM Last;", nullptr, nullptr, nullptr), SQLITE_OK);

        int version = 0;
        while (WalFileSize() < capBytes && version < 4000)
            CommitOneWrite(++version);
        BOOST_REQUIRE_MESSAGE(WalFileSize() >= capBytes,
            "the WAL never reached the cap (" << WalFileSize() << " bytes after " << version << " commits)");

        // Thousands of commits against a pinned WAL: zero attempts, only flag
        // sets. Roughly 0.5 ms per commit, so this is thousands of deferrals.
        const auto base = SQLiteDbInst.GetWalCheckpointStats();
        const auto t0 = std::chrono::steady_clock::now();
        std::chrono::milliseconds commitMs{0};
        while (commitMs < std::chrono::milliseconds(2000)) {
            CommitOneWrite(++version);
            commitMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0);
        }
        const auto dCommit = WalStatsDelta(base, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_CHECK_MESSAGE(dCommit.cap_attempts == 0,
            "the commit path attempted checkpoints against a pinned WAL");
        BOOST_CHECK_MESSAGE(dCommit.cap_deferred > 0, "the commits did not defer");

        // Now drive the boundary as fast as the clock allows for 6 s - the
        // runner must try, find the reader's refusal, and stay rate-limited by
        // the backoff (500 ms, doubling to 4 s). Six seconds spans three
        // retry windows, so the test can see both directions.
        const auto bBase = SQLiteDbInst.GetWalCheckpointStats();
        const auto bt0 = std::chrono::steady_clock::now();
        std::chrono::milliseconds elapsed{0};
        while (elapsed < std::chrono::milliseconds(6000)) {
            SQLiteDbInst.RunDueCheckpoint();
            elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - bt0);
        }

        const auto d = WalStatsDelta(bBase, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_REQUIRE_MESSAGE(d.cap_attempts > 0,
            "the boundary runner never tried a cap checkpoint, so this test proved nothing");
        BOOST_REQUIRE_MESSAGE(d.cap_busy > 0,
            "the reader did not actually refuse the checkpoint, so this test proved nothing");

        // Upper bound: one attempt per retry window, and the shortest window
        // is 500 ms, so at most ~2 per second.
        BOOST_CHECK_MESSAGE(d.cap_attempts <= elapsed.count() / 500 + 2,
            "the boundary runner attempted " << d.cap_attempts << " cap checkpoints in "
            << elapsed.count() << " ms - retry rate is not bounded");

        // The WAL is still pinned: the flag stays set for a later boundary.
        BOOST_CHECK(SQLiteDbInst.CheckpointDue());
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
        BOOST_REQUIRE_EQUAL(sqlite3_exec(reader, "COMMIT;", nullptr, nullptr, nullptr), SQLITE_OK);
        BOOST_REQUIRE_EQUAL(sqlite3_close(reader), SQLITE_OK);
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

        // More batches than the 20 that were needed before the retry backoff, and
        // a pause between them: an earlier suite may have left the commit path
        // inside a retry window of up to 4 s, and these batches commit fast.
        for (int batch = 0; batch < 200 && !truncated; ++batch)
        {
            BOOST_REQUIRE_MESSAGE(db.BeginTransaction(), "BeginTransaction() failed");
            for (int i = 0; i < 100; ++i)
                BOOST_REQUIRE_EQUAL(sqlite3_exec(db.m_db, "INSERT INTO extra.t VALUES (zeroblob(4096));",
                                                 nullptr, nullptr, nullptr), SQLITE_OK);
            BOOST_REQUIRE_MESSAGE(db.CommitTransaction(), "CommitTransaction() failed");

            // Step 2a: the commit only deferred the cap checkpoint; drive the
            // boundary (the fixture produces no blocks). The attachment's WAL
            // is what exceeds the cap, and GetWalFileSize() sums every
            // attached database, so the boundary runner sees it.
            db.RunDueCheckpoint();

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

            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }

        BOOST_CHECK_MESSAGE(grew, "the attached database never produced a WAL file");
        BOOST_CHECK_MESSAGE(truncated, "writes to an attached database never triggered the WAL cap");

        BOOST_CHECK_NO_THROW(db.DetachDatabase("extra"));
    }

    BOOST_AUTO_TEST_SUITE_END()

    // S2d: the background WAL flush thread (-sqlwalflush) is a PASSIVE
    // pre-copier only. It moves committed frames into the database file so the
    // commit-path cap checkpoint has little left to copy, but it never TRUNCATEs:
    // measured in the S2c leg, a TRUNCATE from a second connection during
    // continuous writes fails ~73% of the time and, while it fails, nothing
    // bounds the WAL file (it reached 7.95 GB). The commit-path cap is left far
    // away (512 mb) here, so anything that resets the WAL file in this suite
    // must be the flusher - and it must never be.
    struct WalFlushFixture : public TestingSetup
    {
        WalFlushFixture() : TestingSetup(CBaseChainParams::REGTEST,
            {"-sqlwalcap=512", "-sqlwalflush=1", "-sqlwalflushcap=1"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_flush_background, WalFlushFixture)

    BOOST_AUTO_TEST_CASE(background_thread_pre_copies_but_never_truncates)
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

        // Give the flusher several cycles: as a PASSIVE pre-copier it must leave
        // the WAL file alone (only a TRUNCATE/RESTART resets the write offset,
        // and that stays the commit path's job).
        const size_t walAfterWrites = WalFileSize();
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));
        BOOST_CHECK_MESSAGE(WalFileSize() > 0,
            "the background flusher truncated the WAL file (" << WalFileSize()
            << " bytes) - only the commit path may do that");

        // What it *did* do is copy the committed frames, so the write
        // connection's own checkpoint finishes immediately and loses nothing.
        SQLiteDbInst.runCheckpoint("test");
        BOOST_CHECK_MESSAGE(WalFileSize() == 0,
            "the write connection could not truncate after the pre-flush ("
            << WalFileSize() << " bytes left, was " << walAfterWrites << ")");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        // Stop() blocks until the worker closed its checkpoint connection.
        controller.Stop();
        threads.join_all();
    }

    BOOST_AUTO_TEST_CASE(background_thread_stops_cleanly_without_writes)
    {
        // The thread must also exit promptly when there is nothing to flush -
        // otherwise a shutdown could hang on it.
        //
        // S2d changed the expectation here: the old worker ran a TRUNCATE on its
        // way out, which emptied the file but is exactly the cross-connection
        // TRUNCATE that lost 24 of 33 races in the S2c leg. The worker now closes
        // with Close(false), so it must leave the file to the commit path.
        CommitOneWrite(1);
        const size_t walBefore = WalFileSize();
        BOOST_REQUIRE(walBefore > 0);

        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        std::this_thread::sleep_for(std::chrono::seconds(2));
        controller.Stop();
        threads.join_all();

        BOOST_CHECK_EQUAL(WalFileSize(), walBefore);

        // And the write connection can still reclaim it afterwards: dropping the
        // flusher must not cost the commit path its checkpoint.
        SQLiteDbInst.runCheckpoint("test");
        BOOST_CHECK_EQUAL(WalFileSize(), 0);
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), 1);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // S2d checkpoint ownership. The flusher no longer suppresses the commit-path
    // cap checkpoint (that suppression is what let the WAL grow to 7.95 GB in the
    // S2c leg): under Step 2a the boundary runner (RunDueCheckpoint, on the
    // writing connection at a quiet point) is the only TRUNCATE actor - commits
    // only defer - and it runs where no other writer of this connection is in
    // the way (97/97, 80/80, 83/83 with zero BUSY in the control legs).
    // The fixture gives the boundary runner a 1 mb cap (a commit defers on
    // nearly every commit) and the flusher a 64 mb trigger (which these tests
    // never reach), so any truncation of the WAL is attributable to exactly one
    // actor.
    struct WalCoexistFixture : public TestingSetup
    {
        WalCoexistFixture() : TestingSetup(CBaseChainParams::REGTEST,
            {"-sqlwalcap=1", "-sqlwalflush=1", "-sqlwalflushcap=64"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_commit_path_with_flusher, WalCoexistFixture)

    // Step 2a: commits only defer; the boundary runner (RunDueCheckpoint) is
    // the TRUNCATE actor. The property this guards: the boundary keeps
    // truncating while the flusher is alive - the flusher holds
    // CheckpointMutex only for the duration of its (tiny, far-below-trigger)
    // copies, and the runner skips-and-backs-off around them instead of
    // stalling.
    BOOST_AUTO_TEST_CASE(boundary_runner_still_truncates_while_the_flusher_is_active)
    {
        BOOST_REQUIRE(!PocketDb::SQLiteDatabase::IsBackgroundFlusherActive());

        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        // The flag flips once the flusher's connection is open - it means "a
        // pre-copier is alive", not "the boundary may stop truncating".
        bool active = false;
        for (int i = 0; i < 100 && !active; i++) {
            active = PocketDb::SQLiteDatabase::IsBackgroundFlusherActive();
            if (!active)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_REQUIRE_MESSAGE(active, "the flusher never registered itself");

        // The flusher sits far below its own 64 mb trigger, so a truncating WAL
        // can only come from the boundary runner - and it must keep happening
        // while the flusher is alive.
        int version = 0;
        bool truncated = false;
        for (int i = 0; i < 8000 && !truncated; i++) {
            CommitOneWrite(++version);
            SQLiteDbInst.RunDueCheckpoint();
            truncated = WalFileSize() == 0;
        }
        BOOST_CHECK_MESSAGE(truncated,
            "the boundary runner stopped truncating while the flusher was alive (wal "
            << WalFileSize() << " bytes)");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        controller.Stop();
        threads.join_all();
        BOOST_REQUIRE(!PocketDb::SQLiteDatabase::IsBackgroundFlusherActive());

        // Nothing changes when the flusher goes away: the boundary runner is
        // still the actor (that is the whole point of the design - a dead
        // flusher degrades to the pre-S2 behaviour instead of growing the WAL).
        bool stillCheckpointing = false;
        for (int i = 0; i < 8000 && !stillCheckpointing; i++) {
            CommitOneWrite(++version);
            SQLiteDbInst.RunDueCheckpoint();
            stillCheckpointing = WalFileSize() == 0;
        }
        BOOST_CHECK_MESSAGE(stillCheckpointing,
            "the boundary runner stopped truncating after the flusher exited");
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    // What the counters and the backoff do, measured through the counters rather
    // than through timing: while another connection holds the checkpoint lock
    // (a PASSIVE copy in flight), the boundary runner must skip - not stall on
    // the caller, and not retry on every call afterwards. Under Step 2a the
    // commit path cannot collide with the lock at all: it only sets a flag.
    BOOST_AUTO_TEST_CASE(boundary_runner_skips_while_a_checkpoint_holds_the_lock)
    {
        BOOST_REQUIRE(!PocketDb::SQLiteDatabase::IsBackgroundFlusherActive());

        int version = 0;

        // Hold the lock the way the flusher holds it while it copies.
        std::unique_lock<std::mutex> held(SQLiteDatabase::CheckpointMutex());

        // The counters and the retry window live on the process-wide chain
        // handle, which every fixture in this file re-uses, so measure what this
        // test changes, and wait out any retry window an earlier suite left armed
        // (at most 4 s).
        std::this_thread::sleep_for(std::chrono::milliseconds(4200));
        const auto before = SQLiteDbInst.GetWalCheckpointStats();

        bool grew = false;
        for (int i = 0; i < 8000 && !grew; i++) {
            CommitOneWrite(++version);
            grew = WalFileSize() >= 1024 * 1024;
        }
        BOOST_REQUIRE_MESSAGE(grew, "the WAL never passed the 1 mb cap ("
            << WalFileSize() << " bytes after " << version << " commits)");

        // Step 2a: with the WAL over the cap and the lock held, commits only
        // DEFER - zero attempts, zero stalls, flag stays set. The shape that
        // produced 659 attempts in eight minutes on testnet cannot arise: the
        // commit path no longer attempts anything.
        std::this_thread::sleep_for(std::chrono::milliseconds(4200));
        const int over_cap_commits = 6000;
        const auto locked_t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < over_cap_commits; i++)
            CommitOneWrite(++version);
        const auto locked_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - locked_t0).count();

        BOOST_CHECK_MESSAGE(WalFileSize() >= 1024 * 1024,
            "something checkpointed while the checkpoint lock was held ("
            << WalFileSize() << " bytes)");

        const auto locked = WalStatsDelta(before, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_CHECK_MESSAGE(locked.cap_attempts == 0,
            "the commit path tried " << locked.cap_attempts << " checkpoints while another one "
            "held the lock");
        BOOST_CHECK_MESSAGE(locked.cap_deferred > 0,
            "the commits never deferred, so this test proved nothing");
        BOOST_CHECK(SQLiteDbInst.CheckpointDue());

        // Now drive the boundary runner as fast as the clock allows while the
        // lock is held: it must reach the try-lock (cap_skipped > 0), start no
        // attempt (cap_attempts == 0), truncate nothing, and stay rate-limited
        // by the backoff - one skip per retry window, never one per call.
        const auto bBase = SQLiteDbInst.GetWalCheckpointStats();
        const auto bt0 = std::chrono::steady_clock::now();
        std::chrono::milliseconds elapsed{0};
        while (elapsed < std::chrono::milliseconds(6000)) {
            SQLiteDbInst.RunDueCheckpoint();
            elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - bt0);
        }
        const auto bd = WalStatsDelta(bBase, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_CHECK_MESSAGE(bd.cap_attempts == 0,
            "the boundary runner started " << bd.cap_attempts << " attempts while the lock was held");
        BOOST_CHECK_MESSAGE(bd.cap_skipped > 0,
            "the boundary runner never reached the try-lock, so this test proved nothing");
        BOOST_CHECK_MESSAGE(bd.cap_skipped <= elapsed.count() / 500 + 2,
            "the boundary runner skipped " << bd.cap_skipped << " times in "
            << elapsed.count() << " ms while a checkpoint held the lock - no retry backoff");
        BOOST_CHECK(SQLiteDbInst.CheckpointDue());

        held.unlock();

        // Once the lock is free the boundary truncates, after the backoff the
        // last skip armed (at most 4 s).
        std::this_thread::sleep_for(std::chrono::milliseconds(4200));
        const auto freed = SQLiteDbInst.GetWalCheckpointStats();
        BOOST_CHECK_MESSAGE(DriveBoundaryUntilTruncated(WalFileSize),
            "the cap checkpoint never ran once the lock was free (wal "
            << WalFileSize() << " bytes)");
        BOOST_CHECK_GT(WalStatsDelta(freed, SQLiteDbInst.GetWalCheckpointStats()).cap_attempts, 0);
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // The two actors at the same time, with their thresholds overlapping on
    // purpose: the flusher's 1 mb trigger sits below the commit path's 2 mb cap,
    // so the WAL is being pre-copied while the commit path wants to truncate -
    // the exact shape that produced 659 busy cap checkpoints in the 2026-12-14
    // s2d leg before CheckpointMutex() serialised them.
    struct WalFlushLoadFixture : public TestingSetup
    {
        WalFlushLoadFixture() : TestingSetup(CBaseChainParams::REGTEST,
            {"-sqlwalcap=2", "-sqlwalflush=1", "-sqlwalflushcap=1"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_flusher_under_load, WalFlushLoadFixture)

    // Step 2a: the boundary runner is driven here at the commit rate - hotter
    // than production (one boundary per block), which is the stronger form of
    // the no-collision property against a live flusher.
    BOOST_AUTO_TEST_CASE(boundary_runner_and_flusher_do_not_collide_under_load)
    {
        PocketServices::WalController controller;
        boost::thread_group threads;
        controller.Start(threads);

        bool active = false;
        for (int i = 0; i < 100 && !active; i++) {
            active = PocketDb::SQLiteDatabase::IsBackgroundFlusherActive();
            if (!active)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_REQUIRE_MESSAGE(active, "the flusher never registered itself");

        const auto base = SQLiteDbInst.GetWalCheckpointStats();

        int version = 0;
        size_t wal_peak = 0;
        int truncations = 0;

        for (int i = 0; i < 6000; i++) {
            CommitOneWrite(++version);
            SQLiteDbInst.RunDueCheckpoint();
            const size_t wal = WalFileSize();
            if (wal > wal_peak)
                wal_peak = wal;
            if (wal == 0)
                truncations++;
        }

        const auto stats = WalStatsDelta(base, SQLiteDbInst.GetWalCheckpointStats());
        BOOST_REQUIRE_MESSAGE(stats.cap_attempts > 0,
            "the boundary runner never attempted a checkpoint, so this test proved nothing");
        BOOST_CHECK_MESSAGE(stats.cap_deferred > 0,
            "the commits never deferred, so the boundary had nothing to run");

        // The point of the fix: a BUSY cap checkpoint must be the exception, not
        // the rule. A BUSY can still be legitimate here (some other connection
        // holds a read mark, which is what pocketdb_wal_cap1_busy_reader
        // measures), and the runner must not wait for it - but the shape this
        // guards is the collision case, where BUSY dominates: 838 busy against
        // 29 successes in the 2026-12-14 s2d leg.
        BOOST_CHECK_MESSAGE(stats.cap_busy * 5 <= stats.cap_attempts,
            "cap checkpoints went BUSY " << stats.cap_busy << " of " << stats.cap_attempts
            << " attempts");

        // Skipping is allowed (the flusher was really working); what is not
        // allowed is the WAL running away, which is what the busy thrash looked
        // like on testnet - and what the suppressed commit path in S2c produced
        // at 7.95 gb. (The flusher's own pre-flush counters live on its own
        // connection, so they are not in these numbers; the WAL peak and the
        // truncation count are what they leave behind here.)
        BOOST_CHECK_MESSAGE(truncations > 0,
            "the WAL was never truncated (peak " << wal_peak << " bytes)");
        BOOST_CHECK_MESSAGE(wal_peak <= 8u * 1024u * 1024u,
            "the WAL grew to " << wal_peak << " bytes with a 2 mb cap and a live flusher");

        controller.Stop();
        threads.join_all();
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // through timing: sqlite3_wal_checkpoint_v2 reports how many frames the log
    // holds (nLog) and how many were copied (nCkpt), so "the pre-flush already
    // moved the frames" is directly observable. The commit-path cap is parked at
    // 512 mb so nothing else checkpoints.
    struct WalPreflushFixture : public TestingSetup
    {
        WalPreflushFixture() : TestingSetup(CBaseChainParams::REGTEST, {"-sqlwalcap=512"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_preflush, WalPreflushFixture)

    BOOST_AUTO_TEST_CASE(passive_preflush_copies_every_frame_but_keeps_the_file)
    {
        int version = 0;
        while (WalFileSize() < 1024 * 1024 && version < 4000)
            CommitOneWrite(++version);
        BOOST_REQUIRE_MESSAGE(WalFileSize() >= 1024 * 1024,
            "the WAL never grew to 1 mb (" << WalFileSize() << " bytes)");

        // A second connection, exactly like the flusher's.
        PocketDb::SQLiteDatabase preflush(false);
        preflush.Init((GetDataDir() / "pocketdb").string(), "main");

        const auto info = preflush.preFlushWal("test");
        BOOST_CHECK_EQUAL(info.result, SQLITE_OK);
        BOOST_CHECK_MESSAGE(info.n_log > 0, "the WAL reported no frames");
        BOOST_CHECK_MESSAGE(info.n_ckpt == info.n_log,
            "a passive pre-flush copied " << info.n_ckpt << " of " << info.n_log << " frames");
        // SQLite reports a *position*, not a per-call count, so frames_moved is
        // the delta this code tracks. The flusher's log line is gated on it - a
        // naive "n_ckpt > 0" gate logs every idle cycle (seen in the regtest
        // smoke run: 247 of 247 frames, once per second, forever).
        BOOST_CHECK_MESSAGE(info.frames_moved == info.n_log,
            "first pre-flush reported " << info.frames_moved << " frames moved of " << info.n_log);

        // Nothing new written: the next pre-flush must report nothing moved.
        const auto idle = preflush.preFlushWal("test");
        BOOST_CHECK_EQUAL(idle.result, SQLITE_OK);
        BOOST_CHECK_EQUAL(idle.frames_moved, 0);

        // PASSIVE copies frames; it does not reset the write offset, so the file
        // stays (this is exactly what made the S2c WAL grow to gigabytes while
        // the frames were being copied just fine).
        BOOST_CHECK_MESSAGE(WalFileSize() > 0, "a passive checkpoint reset the WAL file");

        // The writer is unaffected by the foreign pre-flush...
        CommitOneWrite(++version);
        CommitOneWrite(++version);
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);

        // ...and the frames those commits wrote are visible to the next
        // pre-flush. Those two commits land in a *restarted* WAL cycle (the
        // pre-flush above checkpointed every frame, and SQLite restarts the cycle
        // on the next write transaction without touching the file size), so the
        // delta against the previous position would come out negative - the
        // baseline has to notice the restart.
        const auto second = preflush.preFlushWal("test");
        BOOST_CHECK_EQUAL(second.result, SQLITE_OK);
        BOOST_CHECK_MESSAGE(second.frames_moved > 0,
            "a pre-flush after new commits reported no frames moved (pos "
            << second.n_ckpt << ", log " << second.n_log << ")");

        // ...and the write connection's own TRUNCATE reclaims the file with every
        // committed row still there. Data-safety check for running a checkpoint
        // from another connection while the writer is live.
        SQLiteDbInst.runCheckpoint("test");
        BOOST_CHECK_EQUAL(WalFileSize(), 0u);
        BOOST_CHECK_EQUAL(SystemRepoInst.GetDbVersion(), version);
    }

    BOOST_AUTO_TEST_CASE(truncate_reports_its_own_counters)
    {
        int version = 0;
        while (WalFileSize() < 256 * 1024 && version < 4000)
            CommitOneWrite(++version);

        const auto info = SQLiteDbInst.runCheckpoint("test");
        BOOST_CHECK_EQUAL(info.result, SQLITE_OK);
        BOOST_CHECK_MESSAGE(info.n_ckpt == info.n_log,
            "a truncate checkpoint copied " << info.n_ckpt << " of " << info.n_log << " frames");
        BOOST_CHECK_MESSAGE(info.frames_moved == info.n_log,
            "a truncate checkpoint reported " << info.frames_moved << " frames moved of " << info.n_log);
        BOOST_CHECK_EQUAL(WalFileSize(), 0u);

        // A successful TRUNCATE restarts the WAL, so the delta baseline has to
        // follow it - otherwise the next checkpoint would report the same frames
        // as copied twice.
        const auto again = SQLiteDbInst.runCheckpoint("test");
        BOOST_CHECK_EQUAL(again.result, SQLITE_OK);
        BOOST_CHECK_EQUAL(again.n_log, 0);
        BOOST_CHECK_EQUAL(again.frames_moved, 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // The flusher connection used to hard-code an 8 mb page cache while every
    // other connection honours -sqlcachesize. Copying hundreds of MB of WAL into
    // a 23 GB database through 8 mb of cache is a stream of random writes, so the
    // size is now configurable (and clamped, like the other WAL knobs). No chain
    // fixture needed: this only reads -sqlflushcachesize.
    BOOST_AUTO_TEST_SUITE(pocketdb_wal_flusher_cache)

    BOOST_AUTO_TEST_CASE(cache_pragma_follows_sqlflushcachesize)
    {
        gArgs.ForceSetArg("-sqlflushcachesize", "64");
        BOOST_CHECK_EQUAL(PocketServices::FlushCachePragma(-1), "PRAGMA cache_size = -65536;");

        // Default when unset / 0 / negative: 32 mb, cheap against a 3.3 GB RSS.
        gArgs.ForceSetArg("-sqlflushcachesize", "0");
        BOOST_CHECK_EQUAL(PocketServices::FlushCachePragma(-1), "PRAGMA cache_size = -32768;");
        BOOST_CHECK_EQUAL(PocketServices::FlushCachePragma(-3), "PRAGMA cache_size = -32768;");

        // A non-positive explicit value falls back to the argument/default too.
        BOOST_CHECK_EQUAL(PocketServices::FlushCachePragma(0), "PRAGMA cache_size = -32768;");
        BOOST_CHECK_EQUAL(PocketServices::FlushCachePragma(1), "PRAGMA cache_size = -1024;");
    }

    BOOST_AUTO_TEST_SUITE_END()
}
