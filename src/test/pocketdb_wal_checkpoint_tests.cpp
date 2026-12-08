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
}
