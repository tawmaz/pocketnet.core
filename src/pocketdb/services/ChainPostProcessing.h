// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_CHAIN_POST_PROCESSING_H
#define POCKETDB_CHAIN_POST_PROCESSING_H

#include "util/system.h"
#include "chain.h"
#include "primitives/block.h"
#include "chainparams.h"

#include "pocketdb/consensus/Reputation.h"
#include "pocketdb/helpers/TransactionHelper.h"
#include "pocketdb/models/base/DtoModels.h"
#include "pocketdb/pocketnet.h"

#include <map>

namespace PocketServices
{
    using namespace std;
    using namespace PocketTx;
    using namespace PocketDb;
    using namespace PocketHelpers;
    using namespace PocketConsensus;

    using std::make_tuple;
    using std::tuple;
    using std::vector;
    using std::find;

    struct ModerationCondition
    {
        int flag_count = 0;
        int moders_count = 0;
        int vote_count = 0;
    };

    class ChainPostProcessing
    {
    public:
        static void Index(const CBlock& block, int height);
        static bool Rollback(int height);

        static void Migrate_Jury();
        static ModerationCondition GetConditions(int height, int accountLikers);

    protected:
        static void PrepareTransactions(const CBlock& block, vector<TransactionIndexingInfo>& txs);
        static void IndexChain(const string& blockHash, int height, vector<TransactionIndexingInfo>& txs);
        static void IndexRatings(int height, vector<TransactionIndexingInfo>& txs,
                                 map<string, ScoreDataDtoRef>* outScores = nullptr,
                                 int64_t* outTimeDepth = nullptr);
        static void IndexModeration(int height, vector<TransactionIndexingInfo>& txs);
        static void IndexBadges(int height, vector<TransactionIndexingInfo>& txs);

        static void IndexModerationFlag(const TransactionIndexingInfo& txInfo, int height);
        static void IndexModerationVote(const TransactionIndexingInfo& txInfo, int height);

    private:
        static int BadgePeriod()
        {
            switch (Params().NetworkID())
            {
            case NetworkMain:
                return 1440;
            case NetworkTest:
                return 100;
            case NetworkRegTest:
                return 5;
            default:
                throw std::runtime_error(strprintf("Not supported network"));
            }
        }
    };
} // namespace PocketServices

#endif // POCKETDB_CHAIN_POST_PROCESSING_H
