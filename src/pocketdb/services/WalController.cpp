// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/services/WalController.h"
#include "util/system.h"

#include <fs.h>

#include <algorithm>
#include <string>

namespace PocketServices
{
    std::string FlushCachePragma(int mb, const char* schema)
    {
        // The flusher connection only copies WAL frames back into the database
        // files; it never serves queries. Init() gives it -sqlcachesize like
        // every other connection, and this resets that budget. It used to be
        // hard-coded to 8 MB, which is far too small to copy a few hundred MB of
        // WAL into a multi-GB database without a storm of random writes - hence
        // the dedicated -sqlflushcachesize (default 32 MB, cheap next to the
        // ~3.3 GB a syncing node already holds).
        int cacheMb = mb;
        if (cacheMb <= 0)
            cacheMb = static_cast<int>(gArgs.GetArg("-sqlflushcachesize", 32));
        if (cacheMb <= 0)
            cacheMb = 32;

        // cache_size is a per-database setting, so the attached databases need
        // their own statement (their WALs are covered by the same checkpoint).
        const std::string prefix = schema ? std::string("PRAGMA ") + schema + ".cache_size" : "PRAGMA cache_size";

        return prefix + " = -" + std::to_string(cacheMb * 1024) + ";";
    }

    WalController::WalController() = default;

    void WalController::Start(boost::thread_group& threadGroup)
    {
        // Clamp: a zero or negative interval would turn the worker into a
        // busy loop.
        const int intervalSec = std::max<int64_t>(1, gArgs.GetArg("-sqlwalflush", 1));
        interval = std::chrono::seconds(intervalSec);

        const int64_t capMb = std::max<int64_t>(0, gArgs.GetArg("-sqlwalflushcap", 64));
        walFlushCapBytes = static_cast<size_t>(capMb) * 1024 * 1024;

        flushCacheMb = static_cast<int>(gArgs.GetArg("-sqlflushcachesize", 32));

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
        LogPrintf("WalController: starting worker (every %d s, pre-flush at %zu bytes, cache %s)\n",
            (int)interval.count(), walFlushCapBytes, FlushCachePragma(flushCacheMb));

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

        // Size the flusher connection's page cache (see FlushCachePragma).
        // cache_size is per-database, and a NULL-zDb checkpoint copies frames for
        // main and web, so both get the budget.
        for (const std::string& pragma : { FlushCachePragma(flushCacheMb), FlushCachePragma(flushCacheMb, "web") })
        {
            if (sqlite3_exec(sqliteDbInst->m_db, pragma.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
                LogPrintf("WalController: failed to apply %s\n", pragma);
        }

        // This thread is a PASSIVE pre-copier only. It never runs a TRUNCATE
        // checkpoint: on testnet (S2c leg, 2026-12-14) a foreign TRUNCATE lost the
        // race to the writer 24 of 33 times, and because nothing else was
        // truncating, the WAL file grew to 8 GB. The commit path keeps its own
        // -sqlwalcap TRUNCATE - this thread only makes it cheaper.
        PocketDb::SQLiteDatabase::SetBackgroundFlusherActive(true);

        // Start worker infinity loop
        while (!shutdown.load())
        {
            UninterruptibleSleep(interval);
            if (shutdown.load())
                break;

            // A cap of 0 means "pre-flush whenever there is a WAL at all".
            const size_t wal = sqliteDbInst->GetWalFileSize();
            if (wal > 0 && wal >= walFlushCapBytes)
                sqliteDbInst->preFlushWal("bg");
        }

        // Stop counting as a pre-copier before closing, so the log and any
        // diagnostics agree with what is actually running.
        PocketDb::SQLiteDatabase::SetBackgroundFlusherActive(false);

        // Shutdown DB. Close() without the close-time checkpoint: that one would
        // be a TRUNCATE from this foreign connection, and the writing connection
        // already checkpoints when it closes.
        sqliteDbInst->m_connection_mutex.lock();

        sqliteDbInst->DetachDatabase("web");
        sqliteDbInst->Close(false);

        sqliteDbInst->m_connection_mutex.unlock();
        sqliteDbInst = nullptr;

        LogPrintf("WalController: thread worker exit\n");
    }
} // PocketServices