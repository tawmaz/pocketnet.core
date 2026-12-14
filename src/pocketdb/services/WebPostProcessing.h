// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_WEB_POST_PROCESSING_H
#define POCKETDB_WEB_POST_PROCESSING_H

#include <boost/thread.hpp>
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

    //! Default: pause the reporting-only web indexer while the chain is in
    //! initial block download so it does not compete with the consensus path
    //! for CPU, WAL commits and cs_main (the backlog is indexed after sync).
    static constexpr bool DEFAULT_WEB_PAUSE_IBD = true;

    class WebPostProcessor
    {
    public:
        WebPostProcessor();
        void Start(boost::thread_group& threadGroup);
        void Stop();

        // Sync-perf S6a: DB connection setup and one indexing step exposed for
        // tests (pocketnet_webpp_pipeline_tests) - the worker loop only calls
        // InitDb, then ProcessNextHeight repeatedly.
        void InitDb();
        void ShutdownDb();
        bool ProcessNextHeight();
 
        //! Sync-perf S1: true when the worker loop must stay idle instead of
        //! touching pocketdb/cs_main. Pure function so the decision is unit
        //! testable (pocketnet_web_throttle_tests).
        static bool ShouldPauseForIBD(bool ibd, bool pauseEnabled);

    private:
        SQLiteDatabaseRef sqliteDbInst;
        WebRepositoryRef webRepoInst;

        bool shutdown = false;
        Mutex _running_mutex;

        void Worker();

        // Read phase of ProcessNextHeight: SELECT from main + decode/prepare,
        // materialized into memory (bench-logged like the old ProcessTags /
        // ProcessSearchContent kept their names' metrics).
        std::vector<WebTag> SelectTags(int height);
        std::vector<WebContent> SelectSearchContent(int height);

    };

} // PocketServices

#endif // POCKETDB_WEB_POST_PROCESSING_H