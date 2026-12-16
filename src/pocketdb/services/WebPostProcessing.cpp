// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/services/WebPostProcessing.h"
#include "pocketdb/consensus/Reputation.h"
#include "init.h"
#include "util/system.h"
#include "util/threadnames.h"
#include "validation.h"
#include <cstdlib>
#include <atomic>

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

            // Sync-perf Step 3 (profile/ibd-next-phase-plan.md §5): process a
            // batch of heights per web commit. webpviso (bdd5ec7d) measured
            // writeTx.Commit() at 95.2% of this function - a 2.14 ms floor and
            // 3.73 ms median per commit even for heights that dirty almost
            // nothing - so amortising the commit over B heights is the lever;
            // moving the data (S6b) was priced at 1.4% and is dead.
            //
            // Batch size: 1 within a block of tip (keep tip-adjacent indexing
            // maximally fresh), 100 while catching up, forced to 1 during IBD
            // (batching would widen the window in which the attached main read
            // snapshot is pinned while main.sqlite3 is being written hard).
            // POCKETNET_WEBPP_BATCH overrides for the A/B equivalence tests.
            static const int envBatch = []() {
                const char* e = getenv("POCKETNET_WEBPP_BATCH");
                return e && *e ? atoi(e) : 0;
            }();
            int batch = envBatch > 0 ? envBatch : 100;
            if (ChainActive().Height() - currHeight <= 1)
                batch = 1;
            if (envBatch <= 0 && ::ChainstateActive().IsInitialBlockDownload())
                batch = 1;

            // Test-only knob (POCKETNET_WEBPP_LIMIT_HEIGHTS): process exactly
            // this many heights from startup, then idle. Without it, stopping
            // the node by polling the cursor lets the two runs of the B=1 vs
            // B=100 equivalence test end at different cursors (the fast run
            // overshoots by thousands of heights per poll interval) and their
            // web.* states could never be compared. Default 0 = unlimited;
            // production behaviour is unchanged.
            static const int limitHeights = []() {
                const char* e = getenv("POCKETNET_WEBPP_LIMIT_HEIGHTS");
                return e && *e ? atoi(e) : 0;
            }();
            static std::atomic<int> s_processed{0};
            if (limitHeights > 0)
            {
                int remaining = limitHeights - s_processed.load();
                if (remaining <= 0)
                    return false;
                batch = std::min(batch, remaining);
            }

            const int startHeight = currHeight + 1;
            const int endHeight = std::min(startHeight + batch - 1, ChainActive().Height());

            // Pin the batch's tip identity. A reorg cannot change any height
            // in [startHeight, endHeight] without changing the block at
            // endHeight (hashes are cumulative: the same hash at endHeight
            // implies the same ancestor chain), so one pinned hash guards the
            // whole batch - checked after the read phase and again before the
            // commit, exactly as S6a checked per height.
            int64_t nTimeP1 = GetTimeMicros();
            const uint256 activeHash = ChainActive()[endHeight]->GetBlockHash();
            int64_t nTimeP2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Pin identity): %.2fms\n", 0.001 * (double)(nTimeP2 - nTimeP1));

            // Phase 1 (S6a): read main for the whole batch inside one
            // read-only transaction and materialize everything into memory,
            // then commit it (free - no WAL write). Between the phases main
            // has no reader on this connection at all, so a checkpoint can
            // complete.
            vector<vector<WebTag>> batchTags;
            vector<vector<WebContent>> batchContent;
            batchTags.reserve(endHeight - startHeight + 1);
            batchContent.reserve(endHeight - startHeight + 1);

            {
                int64_t nTimeR1 = GetTimeMicros();
                PocketDb::OuterTransaction readTx(*sqliteDbInst);
                int64_t nTimeR2 = GetTimeMicros();

                for (int h = startHeight; h <= endHeight; h++)
                {
                    batchTags.push_back(SelectTags(h));
                    batchContent.push_back(SelectSearchContent(h));
                }

                readTx.Commit();
                int64_t nTimeR3 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Read txn open): %.2fms\n", 0.001 * (double)(nTimeR2 - nTimeR1));
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Read txn commit): %.2fms\n", 0.001 * (double)(nTimeR3 - nTimeR2));
            }

            int64_t nTimeC1 = GetTimeMicros();
            const bool readPhaseStable = ChainActive().Height() >= endHeight &&
                                         ChainActive()[endHeight]->GetBlockHash() == activeHash;
            int64_t nTimeC2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Recheck after read): %.2fms\n", 0.001 * (double)(nTimeC2 - nTimeC1));
            if (!readPhaseStable) {
                LogPrintf("WebPostProcessor: chain changed at height %d during read phase, retrying\n", endHeight);
                return false;
            }

            // Phase 2: ONE write transaction for the whole batch - one commit
            // (one fsync) per B heights instead of per height. Nested
            // repository calls join this outer transaction. The barteron
            // upserts re-read the attached main per height, exactly as before;
            // batching consolidates those short holds into a single window of
            // the same total duration rather than adding pin time.
            int64_t nTimeO1 = GetTimeMicros();
            PocketDb::OuterTransaction writeTx(*sqliteDbInst);
            int64_t nTimeO2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Write txn open): %.2fms\n", 0.001 * (double)(nTimeO2 - nTimeO1));

            int period = 60;
            if (gArgs.GetChainName() == CBaseChainParams::REGTEST)
                period = 1;

            for (int h = startHeight, idx = 0; h <= endHeight; h++, idx++)
            {
                if (!batchTags[idx].empty()) {
                    int64_t nTimeW1 = GetTimeMicros();
                    webRepoInst->UpsertContentTags(batchTags[idx]);
                    int64_t nTimeW2 = GetTimeMicros();
                    LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessTags (Upsert): %.2fms\n", 0.001 * (double)(nTimeW2 - nTimeW1));
                }

                if (!batchContent[idx].empty()) {
                    int64_t nTimeW1 = GetTimeMicros();
                    webRepoInst->UpsertContent(batchContent[idx]);
                    int64_t nTimeW2 = GetTimeMicros();
                    LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessSearchContent (Upsert): %.2fms\n", 0.001 * (double)(nTimeW2 - nTimeW1));
                }

                int64_t nTimeB1 = GetTimeMicros();
                webRepoInst->UpsertBarteronAccounts(h);
                webRepoInst->UpsertBarteronOffers(h);
                int64_t nTimeB2 = GetTimeMicros();
                // Both read Chain/Transactions out of main for this height
                // (WebRepository.cpp:420+) - the second main-read site in the
                // height; instrumented in b63a059f.
                LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Barteron upserts): %.2fms\n", 0.001 * (double)(nTimeB2 - nTimeB1));

                if (h % period == 0 && pindexBestHeader && (pindexBestHeader->nHeight - h) < period)
                {
                    int64_t nTime2 = GetTimeMicros();

                    webRepoInst->CollectAccountStatistic();

                    int64_t nTime3 = GetTimeMicros();
                    LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (CollectAccountStatistic): %.2fms\n", 0.001 * (double)(nTime3 - nTime2));
                }
            }

            int64_t nTimeS1 = GetTimeMicros();
            webRepoInst->SetCurrentHeight(endHeight);
            int64_t nTimeS2 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (SetCurrentHeight): %.2fms\n", 0.001 * (double)(nTimeS2 - nTimeS1));

            // Reorg completing while the writes were running: discard the
            // batch (the destructor rolls the transaction back; the cursor
            // advance is inside it, so nothing partial survives and the whole
            // batch re-runs from its start height).
            int64_t nTimeC3 = GetTimeMicros();
            const bool writePhaseStable = ChainActive().Height() >= endHeight &&
                                          ChainActive()[endHeight]->GetBlockHash() == activeHash;
            int64_t nTimeC4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Recheck after write): %.2fms\n", 0.001 * (double)(nTimeC4 - nTimeC3));
            if (!writePhaseStable) {
                LogPrintf("WebPostProcessor: chain changed at height %d during write phase, retrying\n", endHeight);
                return false;
            }

            int64_t nTimeK1 = GetTimeMicros();
            writeTx.Commit();
            int64_t nTimeK2 = GetTimeMicros();
            // The one fsync per batch (was: per height - 95.2% of the
            // worker's in-function time in webpviso).
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight (Write commit): %.2fms\n", 0.001 * (double)(nTimeK2 - nTimeK1));

            // Sync-perf Step 2a: the web worker is its own block boundary -
            // consume any cap checkpoint its commits deferred. web.sqlite3 is
            // small and this thread is off the sync critical path, so running
            // it here keeps the commit path stall-free like the main handle.
            sqliteDbInst->RunDueCheckpoint();

            int64_t nTime4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessNextHeight: %.2fms _ batch=%d\n", 0.001 * (double)(nTime4 - nTime1), endHeight - startHeight + 1);

            // Counted only after a successful commit: a rolled-back batch
            // (reorg) or an exception re-runs and must not consume the limit.
            if (limitHeights > 0)
                s_processed.fetch_add(endHeight - startHeight + 1);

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
