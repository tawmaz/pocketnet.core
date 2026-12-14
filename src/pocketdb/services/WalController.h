
// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_WAL_CONTROLLER_H
#define POCKETDB_WAL_CONTROLLER_H

#include <boost/thread.hpp>
#include <atomic>
#include <chrono>
#include "util/time.h"
#include "sync.h"
#include "util/html.h"

#include "pocketdb/SQLiteDatabase.h"
#include "pocketdb/repositories/web/WebRepository.h"
#include "pocketdb/models/web/WebTag.h"
#include "pocketdb/models/web/WebContent.h"

namespace PocketServices
{
    using namespace PocketDb;
    using namespace PocketDbWeb;

    // The `PRAGMA cache_size = ...` statement for the flusher's own connection
    // (page cache in MB, default -sqlflushcachesize=32). Exposed for testing:
    // it used to be hard-coded to 8 MB, which is far too little to copy a few
    // hundred MB of WAL into a multi-GB database. `schema` qualifies the
    // statement for an attached database (cache_size is per-database).
    std::string FlushCachePragma(int mb, const char* schema = nullptr);

    // Background WAL pre-flush thread, opt-in via -sqlwalflush.
    //
    // Wakes up every -sqlwalflush seconds and, once the total WAL size across
    // the PocketDb databases (main + attached) reaches -sqlwalflushcap
    // megabytes, runs a PASSIVE checkpoint from a dedicated connection: the
    // already committed frames are copied into the database files, so the
    // writing connection's own -sqlwalcap checkpoint has little left to copy
    // inline (and stops costing ~18 s per commit on a syncing node).
    //
    // It deliberately never runs a TRUNCATE/RESTART checkpoint: only the writing
    // connection may reset the WAL write offset, because it does that right
    // after its own commit, where no other writer is in the way. Measured on
    // testnet 2026-12-14: a TRUNCATE from this connection during continuous
    // writes failed 24 of 33 attempts, and with the commit path suppressed the
    // WAL file grew to 8 GB (profile/s2c_leg_20261214.md).
    //
    // This is a rework of the original WalController (commit 79a8276b,
    // Apr 2023, disabled again in 73d2fe12): same idea - poll and copy the WAL
    // from a helper connection - but with configurable interval/threshold,
    // PASSIVE-only mode, logged results and a clean shutdown.
    class WalController
    {
    public:
        WalController();
        void Start(boost::thread_group& threadGroup);
        void Stop();

    private:
        // Dedicated pre-flush connection (main read-write, web attached).
        // Never used for application reads or writes, and never for TRUNCATE.
        SQLiteDatabaseRef sqliteDbInst;

        std::atomic<bool> shutdown{false};
        std::chrono::seconds interval{1};
        size_t walFlushCapBytes{64 * 1024 * 1024};

        // Page cache for that connection (-sqlflushcachesize MB).
        int flushCacheMb{32};

        // Held by the worker for its whole lifetime. Stop() waits on it, so
        // shutdown never races the closing of the checkpoint connection.
        Mutex _running_mutex;

        void Worker();
    };

} // PocketServices

#endif // POCKETDB_WAL_CONTROLLER_H
