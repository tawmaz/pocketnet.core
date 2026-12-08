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

// Unit tests for the deferred WAL checkpoint support added to SQLiteDatabase
// (the -sqlwalbatch flag). These exercise the user-visible effect rather than
// internal counters, so they do not depend on the commit-counter residue left
// by fixture initialization (which runs many commits of its own):
//
//   - batch > 1 : the WAL is truncated periodically (an explicit TRUNCATE-mode
//     checkpointed runs whenever the batch size is reached).
//   - batch > 1 : the WAL re-grows after a checkpoint.
//   - batch <= 1: the deferred path is disabled, the WAL keeps growing.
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

    struct WalBatch3Fixture : public TestingSetup
    {
        WalBatch3Fixture() : TestingSetup(CBaseChainParams::REGTEST, {"-sqlwalbatch=3"}) {}
    };

    struct WalBatch1Fixture : public TestingSetup
    {
        WalBatch1Fixture() : TestingSetup(CBaseChainParams::REGTEST, {"-sqlwalbatch=1"}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_batch3_checkpoint, WalBatch3Fixture)

    // A batch checkpoint eventually fires: the WAL is truncated back to ~0
    // within a couple of batches of commits.
    BOOST_AUTO_TEST_CASE(checkpoint_eventually_truncates_wal)
    {
        bool truncated = false;
        for (int i = 1; i <= 8 && !truncated; i++)
        {
            CommitOneWrite(i);
            if (WalFileSize() == 0)
                truncated = true;
        }
        BOOST_CHECK(truncated);
    }

    // After a checkpoint the WAL grows again (each commit writes frames).
    BOOST_AUTO_TEST_CASE(wal_regrows_after_checkpoint)
    {
        // Drive the connection until a checkpoint has fired.
        for (int i = 1; i <= 8; i++)
        {
            CommitOneWrite(i);
            if (WalFileSize() == 0)
                break;
        }
        BOOST_CHECK(WalFileSize() == 0);

        // One new commit must re-grow the WAL (a checkpoint would only run at
        // the next batch boundary, not immediately after the first frame).
        CommitOneWrite(100);
        BOOST_CHECK(WalFileSize() > 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    BOOST_FIXTURE_TEST_SUITE(pocketdb_wal_batch1_disabled, WalBatch1Fixture)

    // With -sqlwalbatch=1 the deferred path is disabled: the WAL keeps growing
    // and stays non-empty across commits (the built-in per-commit autocheckpoint
    // is unchanged, but it only fires at the 1000-frame threshold).
    BOOST_AUTO_TEST_CASE(disabled_deferred_checkpoint_does_not_fire)
    {
        CommitOneWrite(1);
        BOOST_CHECK(WalFileSize() > 0);
        CommitOneWrite(2);
        CommitOneWrite(3);
        BOOST_CHECK(WalFileSize() > 0);
    }

    BOOST_AUTO_TEST_SUITE_END()
}
