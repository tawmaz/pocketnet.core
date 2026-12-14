// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/services/WalController.h"
#include "util/system.h"

#include <fs.h>

#include <algorithm>

namespace {
    // The dedicated connection only copies WAL frames back into the database
    // files; it never serves queries. A small page cache is plenty, and it
    // keeps the flush thread from holding a second full -sqlcachesize budget
    // (Init() applies -sqlcachesize like every other connection; this resets
    // that to 8 MB - cache_size is changeable at runtime).
    const char* CHECKPOINT_CACHE_PRAGMA = "PRAGMA cache_size = -8192;";
}

namespace PocketServices
{
    WalController::WalController() = default;

    void WalController::Start(boost::thread_group& threadGroup)
    {
        // Clamp: a zero or negative interval would turn the worker into a
        // busy loop.
        const int intervalSec = std::max<int64_t>(1, gArgs.GetArg("-sqlwalflush", 1));
        interval = std::chrono::seconds(intervalSec);

        const int64_t capMb = std::max<int64_t>(0, gArgs.GetArg("-sqlwalflushcap", 64));
        walFlushCapBytes = static_cast<size_t>(capMb) * 1024 * 1024;

        shutdown = false;
        threadGroup.create_thread([this] { Worker(); });
    }

    void WalController::Stop()
    {
        shutdown = true;

        // The worker holds _running_mutex until it has closed the checkpoint
        // connection; waiting here means the connection is gone before the
        // rest of the shutdown touches the databases.
        LOCK(_running_mutex);
    }

    void WalController::Worker()
    {
        LogPrintf("WalController: starting worker (every %d s, flush at %zu bytes)\n",
            (int)interval.count(), walFlushCapBytes);

        LOCK(_running_mutex);

        // Run database
        auto dbBasePath = (GetDataDir() / "pocketdb").string();

        try
        {
            sqliteDbInst = make_shared<SQLiteDatabase>(false);
            sqliteDbInst->Init(dbBasePath, "main");
            sqliteDbInst->AttachDatabase("web");
        }
        catch (const std::exception& e)
        {
            // A failed checkpoint connection must not take the node down:
            // the commit-path -sqlwalcap checkpoints keep working without it.
            LogPrintf("WalController: failed to open the checkpoint connection: %s\n", e.what());
            sqliteDbInst = nullptr;
            return;
        }

        // Shrink the checkpoint connection's page cache (see CHECKPOINT_CACHE_PRAGMA).
        if (sqlite3_exec(sqliteDbInst->m_db, CHECKPOINT_CACHE_PRAGMA, nullptr, nullptr, nullptr) != SQLITE_OK)
            LogPrintf("WalController: failed to apply %s\n", CHECKPOINT_CACHE_PRAGMA);

        // From here on this thread is the SOLE cap-checkpoint actor: the
        // commit path skips maybeCheckpoint() while the flag is set, so the
        // inline cap checkpoints and the background flusher never both run
        // (the racing pair behind the 2026-12-12 stall/revert).
        PocketDb::SQLiteDatabase::SetBackgroundCheckpointOwner(true);

        // Start worker infinity loop
        while (!shutdown.load())
        {
            UninterruptibleSleep(interval);
            if (shutdown.load())
                break;

            // A cap of 0 means "flush whenever there is a WAL at all".
            const size_t wal = sqliteDbInst->GetWalFileSize();
            if (wal > 0 && wal >= walFlushCapBytes)
                sqliteDbInst->runCheckpoint("bg");
        }

        // Hand cap-checkpoint ownership back to the commit path before
        // closing this connection, so no window exists where neither actor
        // checkpoints (and none where both do).
        PocketDb::SQLiteDatabase::SetBackgroundCheckpointOwner(false);

        // Shutdown DB
        sqliteDbInst->m_connection_mutex.lock();

        sqliteDbInst->DetachDatabase("web");
        sqliteDbInst->Close();

        sqliteDbInst->m_connection_mutex.unlock();
        sqliteDbInst = nullptr;

        LogPrintf("WalController: thread worker exit\n");
    }
} // PocketServices