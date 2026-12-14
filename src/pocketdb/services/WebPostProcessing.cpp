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

    void WebPostProcessor::Worker()
    {
        LogPrintf("WebPostProcessor: starting thread worker\n");

        // This worker used to inherit the name of whatever thread created it
        // (seen as "b-loadblk" in profiling, which misled analysis). Give it
        // its own name so diagnostics can't misattribute it.
        util::ThreadRename("webpp");

        LOCK(_running_mutex);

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
        // Note that this worker already had a connection of its own before the
        // open modes existed, so the connection is not what changed here: what
        // changed is that a whole height is now one outer transaction instead of
        // one transaction per section, which is what shortens the time the web
        // database spends locked per height.
        //
        // The cost of mode=ro: a read-only WAL reader cannot create the -shm file,
        // so it needs a read-write connection to main to be open. init.cpp keeps
        // SQLiteDbInst open for the life of the node, which is what makes this
        // mode usable here.
        sqliteDbInst = make_shared<SQLiteDatabase>(OpenMode::ReadOnlyMainWritableAttached);
        sqliteDbInst->Init(dbBasePath, "main");
        sqliteDbInst->AttachDatabase("web");

        webRepoInst = make_shared<WebRepository>(*sqliteDbInst, false);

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

        // Shutdown DB
        sqliteDbInst->m_connection_mutex.lock();

        webRepoInst->Destroy();
        webRepoInst = nullptr;

        sqliteDbInst->DetachDatabase("web");
        sqliteDbInst->Close();

        sqliteDbInst->m_connection_mutex.unlock();
        sqliteDbInst = nullptr;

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

            // Launch all needed processes inside a single outer transaction so a
            // height costs exactly one commit (one fsync) instead of several.
            // Nested repository calls join the outer transaction (BaseRepository).
            PocketDb::OuterTransaction outer(*sqliteDbInst);

            ProcessTags(currHeight);
            ProcessSearchContent(currHeight);

            webRepoInst->UpsertBarteronAccounts(currHeight);
            webRepoInst->UpsertBarteronOffers(currHeight);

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

            webRepoInst->SetCurrentHeight(currHeight);

            outer.Commit();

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


    void WebPostProcessor::ProcessTags(int height)
    {
        try
        {
            int64_t nTime1 = GetTimeMicros();

            auto contentTags = webRepoInst->GetContentTags(height);
            auto appTags = webRepoInst->GetAppTags(height);
            contentTags.insert(contentTags.end(), appTags.begin(), appTags.end());
            
            if (contentTags.empty())
                return;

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

            // Insert content tags
            webRepoInst->UpsertContentTags(contentTags);

            int64_t nTime4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessTags (Upsert): %.2fms\n", 0.001 * (double)(nTime4 - nTime3));
        }
        catch (const std::exception& e)
        {
            LogPrintf("Warning: WebPostProcessor::ProcessTags - %s\n", e.what());
        }
    }

    void WebPostProcessor::ProcessSearchContent(int height)
    {
        try
        {
            int64_t nTime1 = GetTimeMicros();

            vector<WebContent> contentList = webRepoInst->GetContent(height);
            if (contentList.empty())
                return;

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

            // Insert content
            webRepoInst->UpsertContent(contentList);

            int64_t nTime4 = GetTimeMicros();
            LogPrint(BCLog::BENCH, "    - WebPostProcessor::ProcessSearchContent (Upsert): %.2fms\n", 0.001 * (double)(nTime4 - nTime3));
        }
        catch (const std::exception& e)
        {
            LogPrintf("Warning: WebPostProcessor::ProcessSearchContent - %s\n", e.what());
        }
    }

} // PocketServices
