// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/services/WebPostProcessing.h"
#include "pocketdb/consensus/Reputation.h"
#include "init.h"
#include "util/system.h"
#include "util/threadnames.h"
#include "validation.h"

namespace PocketServices
{
    WebPostProcessor::WebPostProcessor() = default;

    bool WebPostProcessor::ShouldPauseForIBD(bool ibd, bool pauseEnabled)
    {
        return ibd && pauseEnabled;
    }

    void WebPostProcessor::Start(boost::thread_group& threadGroup)
    {
        shutdown = false;
        threadGroup.create_thread([this] { Worker(); });
    }

    void WebPostProcessor::Stop()
    {
        shutdown = true;

        // Wait all tasks completed
        LOCK(_running_mutex);
    }

    void WebPostProcessor::InitDb()
    {
        // Run database
        auto dbBasePath = (GetDataDir() / "pocketdb").string();

        // Open `main` read-only (URI mode=ro) and keep the attached `web`
        // database writable.
        //
        // SQLite locks per database file, and BEGIN TRANSACTION is deferred, so a
        // connection only ever takes the write lock of the file it writes to: this
        // worker reads main and writes web, so it does not hold the write lock of
        // main.sqlite3 anyway. What mode=ro adds is a guarantee: an accidental
        // write to main fails with SQLITE_READONLY instead of taking that lock, so
        // main keeps exactly one writer - the block indexing path.
        //
        // The cost of mode=ro: a read-only WAL reader cannot create the -shm file,
        // so it needs a read-write connection to main to be open. init.cpp keeps
        // SQLiteDbInst open for the life of the node, which is what makes this
        // mode usable here.
        sqliteDbInst = make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        sqliteDbInst->Init(dbBasePath, "main");
        sqliteDbInst->AttachDatabase("web");

        webRepoInst = make_shared<WebRepository>(*sqliteDbInst, false);
    }

    void WebPostProcessor::ShutdownDb()
    {
        // Shutdown DB
        sqliteDbInst->m_connection_mutex.lock();

        webRepoInst->Destroy();
        webRepoInst = nullptr;

        sqliteDbInst->DetachDatabase("web");
        sqliteDbInst->Close();

        sqliteDbInst->m_connection_mutex.unlock();
        sqliteDbInst = nullptr;
    }

    void WebPostProcessor::Worker()
    {
        LogPrintf("WebPostProcessor: starting thread worker\n");

        // This worker used to inherit the name of whatever thread created it
        // (seen as "b-loadblk" in profiling, which misled analysis). Give it
        // its own name so diagnostics can't misattribute it.
        util::ThreadRename("webpp");

        LOCK(_running_mutex);

        InitDb();

        // Start worker infinity loop
        const bool pauseEnabled = gArgs.GetBoolArg("-webpauseibd", DEFAULT_WEB_PAUSE_IBD);
        bool pauseLogged = false;
        while (true)
        {
            if (shutdown)
                break;

            // Sync-perf S1: the web.* schema is reporting-only — never
            // consensus-read, never rolled back, failures swallowed
            // (doc/consensus.md §3). While the node is in IBD this worker
            // cannot meaningfully catch up anyway, yet every height costs a
            // SQLite commit (WAL fdatasync into main.sqlite3) and two
            // cs_main acquisitions (ChainActive()/pindexBestHeader in
            // ProcessNextHeight) — stealing resources from the consensus
            // path that is trying to sync. Stay idle and index the whole
            // backlog once the chain is at tip.
            if (ShouldPauseForIBD(::ChainstateActive().IsInitialBlockDownload(), pauseEnabled)) {
                if (!pauseLogged) {
                    LogPrintf("WebPostProcessor: pausing web indexing during initial block "
                              "download (-webpauseibd=0 restores always-indexing)\n");
                    pauseLogged = true;
                }

                UninterruptibleSleep(std::chrono::milliseconds{10000});
                continue;
            }
            pauseLogged = false;

            if (!ProcessNextHeight())
                UninterruptibleSleep(std::chrono::milliseconds{10000});
        }

        ShutdownDb();

        LogPrintf("WebPostProcessor: thread worker exit\n");
    }

    bool WebPostProcessor::ProcessNextHeight()
    {
        try
        {
            int64_t nTime1 = GetTimeMicros();

            int currHeight = webRepoInst->GetCurrentHeight();
            gStatEngineInstance.HeightWeb = currHeight;

            // Return 'false' for non found work
            if (ChainActive().Height() - currHeight <= 0)
                return false;

            // Proccess next block height
            currHeight += 1;

            // Sync-perf S6a: the height is processed in two phases.
            //
            // The old shape was one outer transaction spanning the whole
            // height - main SELECTs interleaved with web writes. In WAL mode
            // that pins a main.sqlite3 read snapshot from the first SELECT
            // until the final COMMIT (~1.5 s per height while catching up),
            // which is what made TRUNCATE checkpoints back off "busy"
            // (14 collisions in the S2 leg).
            //
            // Phase 1 reads main and materializes everything into memory,
            // then commits a read-only transaction (free - no WAL write).
            // Between the phases main has no reader on this connection at
            // all, so a checkpoint can complete. Phase 2 writes web.* from
            // the buffered rows; only its barteron/statements re-read main,
            // and that hold is much shorter.
            //
            // The split drops single-snapshot isolation across the height,
            // so the height's block identity is pinned here and re-checked
            // before phase 2 starts and again before the phase-2 commit:
            // any reorg completing in between aborts the height (nothing
            // is written, the cursor stays behind, the height is re-run).
            // Timers for the regions that had none. Measured on 2026-12-15
            // (tipwebbench): the six instrumented statements accounted for 4.51 s
            // of this function's 546.62 s, so 99.2% of the worker's in-function
            // time - 25.1 ms of a 25.3 ms mean per height - was invisible. That
            // region holds the cs_main-touching identity checks, the barteron
            // upserts (which read Chain/Transactions out of main per height) and
            // the write-phase commit, i.e. exactly the parts an S6b hand-off ring
            // would change. Without these lines that question cannot be answered.
            int64_t nTimeP1 = GetTimeMicros();
            const uint256 activeHash = ChainActive()[currHeight]->GetBlockHash();
            int64_t nTimeP2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Pin identity): %.2fms\n", 0.001 * (double)(nTimeP2 - nTimeP1));

            vector<WebTag> contentTags;
            vector<WebContent> contentList;

            {
                int64_t nTimeR1 = GetTimeMicros();
                PocketDb::OuterTransaction readTx(*sqliteDbInst);
                int64_t nTimeR2 = GetTimeMicros();

                contentTags = SelectTags(currHeight);
                contentList = SelectSearchContent(currHeight);

                readTx.Commit();
                int64_t nTimeR3 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Read txn open): %.2fms\n", 0.001 * (double)(nTimeR2 - nTimeR1));
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Read txn commit): %.2fms\n", 0.001 * (double)(nTimeR3 - nTimeR2));
            }

            int64_t nTimeC1 = GetTimeMicros();
            const bool readPhaseStable = ChainActive()[currHeight]->GetBlockHash() == activeHash;
            int64_t nTimeC2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Recheck after read): %.2fms\n", 0.001 * (double)(nTimeC2 - nTimeC1));
            if (!readPhaseStable) {
                LogPrintf("WebPostProcessor: chain changed at height %d during read phase, retrying\n", currHeight);
                return false;
            }

            // Nested repository calls join this outer transaction, so a height
            // still costs exactly one web commit (one fsync).
            int64_t nTimeO1 = GetTimeMicros();
            PocketDb::OuterTransaction writeTx(*sqliteDbInst);
            int64_t nTimeO2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Write txn open): %.2fms\n", 0.001 * (double)(nTimeO2 - nTimeO1));

            if (!contentTags.empty()) {
                int64_t nTimeW1 = GetTimeMicros();
                webRepoInst->UpsertContentTags(contentTags);
                int64_t nTimeW2 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessTags (Upsert): %.2fms\n", 0.001 * (double)(nTimeW2 - nTimeW1));
            }

            if (!contentList.empty()) {
                int64_t nTimeW1 = GetTimeMicros();
                webRepoInst->UpsertContent(contentList);
                int64_t nTimeW2 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessSearchContent (Upsert): %.2fms\n", 0.001 * (double)(nTimeW2 - nTimeW1));
            }

            int64_t nTimeB1 = GetTimeMicros();
            webRepoInst->UpsertBarteronAccounts(currHeight);
            webRepoInst->UpsertBarteronOffers(currHeight);
            int64_t nTimeB2 = GetTimeMicros();
            // Both of these read Chain/Transactions out of main for this height
            // (WebRepository.cpp:420+), so this is the second main-read site in
            // the height - the first being the two Selects above - and neither
            // was instrumented before.
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Barteron upserts): %.2fms\n", 0.001 * (double)(nTimeB2 - nTimeB1));

            int period = 60;
            if (gArgs.GetChainName() == CBaseChainParams::REGTEST)
                period = 1;

            if (currHeight % period == 0 && pindexBestHeader && (pindexBestHeader->nHeight - currHeight) < period)
            {
                int64_t nTime2 = GetTimeMicros();

                webRepoInst->CollectAccountStatistic();

                int64_t nTime3 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (CollectAccountStatistic): %.2fms\n", 0.001 * (double)(nTime3 - nTime2));
            }

            int64_t nTimeS1 = GetTimeMicros();
            webRepoInst->SetCurrentHeight(currHeight);
            int64_t nTimeS2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (SetCurrentHeight): %.2fms\n", 0.001 * (double)(nTimeS2 - nTimeS1));

            // Reorg completing while the writes were running: discard the
            // height (the destructor rolls the transaction back; the cursor
            // advance is inside it, so nothing partial survives).
            int64_t nTimeC3 = GetTimeMicros();
            const bool writePhaseStable = ChainActive()[currHeight]->GetBlockHash() == activeHash;
            int64_t nTimeC4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Recheck after write): %.2fms\n", 0.001 * (double)(nTimeC4 - nTimeC3));
            if (!writePhaseStable) {
                LogPrintf("WebPostProcessor: chain changed at height %d during write phase, retrying\n", currHeight);
                return false;
            }

            int64_t nTimeK1 = GetTimeMicros();
            writeTx.Commit();
            int64_t nTimeK2 = GetTimeMicros();
            // The one fsync per height. If this dominates, the fix is batching
            // several heights per commit, not moving the data.
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Write commit): %.2fms\n", 0.001 * (double)(nTimeK2 - nTimeK1));

            int64_t nTime4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight: %.2fms\n", 0.001 * (double)(nTime4 - nTime1));

            return true;
        }
        catch (const std::exception& e)
        {
            LogPrintf("Warning: WebPostProcessor::ProcessNextHeight - %s\n", e.what());
	        return false;
        }
    }


    vector<WebTag> WebPostProcessor::SelectTags(int height)
    {
        try
        {
            int64_t nTime1 = GetTimeMicros();

            auto contentTags = webRepoInst->GetContentTags(height);
            auto appTags = webRepoInst->GetAppTags(height);
            contentTags.insert(contentTags.end(), appTags.begin(), appTags.end());

            if (contentTags.empty())
                return {};

            int64_t nTime2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessTags (Select): %.2fms\n", 0.001 * (double)(nTime2 - nTime1));

            // Decode contentTags before upsert
            for (auto& contentTag : contentTags)
            {
                contentTag.Value = HtmlUtils::UrlDecode(contentTag.Value);
                HtmlUtils::StringToLower(contentTag.Value);
            }

            int64_t nTime3 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessTags (Prepare): %.2fms\n", 0.001 * (double)(nTime3 - nTime2));

            return contentTags;
        }
        catch (const std::exception& e)
        {
            LogPrintf("Warning: WebPostProcessor::ProcessTags - %s\n", e.what());
            return {};
        }
    }

    vector<WebContent> WebPostProcessor::SelectSearchContent(int height)
    {
        try
        {
            int64_t nTime1 = GetTimeMicros();

            vector<WebContent> contentList = webRepoInst->GetContent(height);
            if (contentList.empty())
                return {};

            int64_t nTime2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessSearchContent (Select): %.2fms\n", 0.001 * (double)(nTime2 - nTime1));

            // Decode content before upsert
            for (auto& contentItm : contentList)
            {
                if (contentItm.Value.empty())
                    continue;

                switch (contentItm.FieldType)
                {
                    case ContentFieldType_ContentPostCaption:
                    case ContentFieldType_ContentVideoCaption:
                    case ContentFieldType_ContentPostMessage:
                    case ContentFieldType_ContentVideoMessage:
                    case ContentFieldType_AccountUserAbout:
                    case ContentFieldType_AccountUserName:
                        contentItm.Value = HtmlUtils::UrlDecode(contentItm.Value);
                        break;
                    case ContentFieldType_CommentMessage:
                        // TODO (aok): get message from JSON
                        break;
                    default:
                        break;
                }

            }

            int64_t nTime3 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessSearchContent (Prepare): %.2fms\n", 0.001 * (double)(nTime3 - nTime2));

            return contentList;
        }
        catch (const std::exception& e)
        {
            LogPrintf("Warning: WebPostProcessor::ProcessSearchContent - %s\n", e.what());
            return {};
        }
    }

} // PocketServices
