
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

    // Background WAL flush thread, opt-in via -sqlwalflush.
    //
    // Wakes up every -sqlwalflush seconds and, once the total WAL size across
    // the PocketDb databases (main + attached) reaches -sqlwalflushcap
    // megabytes, checkpoints it from a dedicated connection. The checkpoint
    // work stays off the commit path: the write connection never waits for a
    // checkpoint, and the WAL stays small instead of growing to the
    // -sqlwalcap size between checkpoints.
    //
    // This is a rework of the original WalController (commit 79a8276b,
    // Apr 2023, disabled again in 73d2fe12): same idea - poll every second,
    // truncate the WAL when it grows too big - but with configurable
    // interval/threshold, logged results and a clean shutdown.
    class WalController
    {
    public:
        WalController();
        void Start(boost::thread_group& threadGroup);
        void Stop();

    private:
        // Dedicated checkpoint connection (main read-write, web attached).
        // Never used for application reads or writes.
        SQLiteDatabaseRef sqliteDbInst;

        std::atomic<bool> shutdown{false};
        std::chrono::seconds interval{1};
        size_t walFlushCapBytes{64 * 1024 * 1024};

        // Held by the worker for its whole lifetime. Stop() waits on it, so
        // shutdown never races the closing of the checkpoint connection.
        Mutex _running_mutex;

        void Worker();
    };

} // PocketServices

#endif // POCKETDB_WAL_CONTROLLER_H
