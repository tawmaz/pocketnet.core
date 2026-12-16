// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/services/ChainPostProcessing.h"
#include "pocketdb/services/ScoresDataCache.h"
#include "pocketdb/helpers/PocketnetHelper.h"
#include "pocketdb/models/base/PocketTypes.h"
#include "pocketdb/pocketnet.h"
#include "pocketdb/SQLiteError.h"
#include "shutdown.h"

#include <thread>
#include <chrono>

namespace PocketServices
{
    void ChainPostProcessing::Index(const CBlock& block, int height)
    {
        vector<TransactionIndexingInfo> txs;
        PrepareTransactions(block, txs);

        int64_t nTime1 = GetTimeMicros();

        // All sub-indexes run inside a single outer transaction so the block
        // costs exactly one commit (one fsync) instead of one per sub-index.
        // Nested repository calls join the outer transaction (BaseRepository).
        //
        // The WebPostProcessor worker thread opens its own connection and
        // writes to the same databases (e.g. collective account statistics
        // once every 60th height). The two writers contend for the single
        // SQLite write lock. The connection's busy timeout only waits a fixed
        // window, so a long web-processor transaction can still slip past it
        // and surface as "database is locked". Rather than reject the block
        // (which stalls the chain), retry the whole Index with a short backoff:
        // the guard rolls back the failed attempt first, so retries always
        // start from a clean state.
        static constexpr int maxIndexAttempts = 8;
        // Sync-perf Step 1a: IndexRatings fills these on every attempt; they
        // are published to the one-slot cache only after a successful Commit,
        // never from an attempt that failed and is being retried.
        map<string, ScoreDataDtoRef> attemptScores;
        int64_t attemptScoresDepth = 0;
        for (int attempt = 0;; ++attempt)
        {
            try
            {
                PocketDb::OuterTransaction outer(SQLiteDbInst);

                IndexChain(block.GetHash().GetHex(), height, txs);
                int64_t nTime2 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - IndexChain: %.2fms _ %d\n", 0.001 * (double)(nTime2 - nTime1), height);

                IndexRatings(height, txs, &attemptScores, &attemptScoresDepth);
                int64_t nTime3 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - IndexRatings: %.2fms _ %d\n", 0.001 * (double)(nTime3 - nTime2), height);

                IndexModeration(height, txs);
                int64_t nTime4 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - IndexModeration: %.2fms _ %d\n", 0.001 * (double)(nTime4 - nTime3), height);

                IndexBadges(height, txs);
                int64_t nTime5 = GetTimeMicros();
                LogPrint(BCLog::BENCH, "    - IndexBadges: %.2fms _ %d\n", 0.001 * (double)(nTime5 - nTime4), height);

                outer.Commit();

                // Sync-perf Step 1a: publish after the commit - the consumer
                // (Lottery::Winners on the next ConnectBlock) must never see
                // data from an attempt that failed and got rolled back. A
                // retried attempt recomputes attemptScores before this point
                // is reached, so the published values always belong to the
                // committed projection of `height`.
                ScoresDataCache::Instance().Put(height, block.GetHash(), attemptScoresDepth, std::move(attemptScores));
                return;
            }
            catch (const std::exception& e)
            {
                // Classified on the SQLite result code, not on the message text:
                // the text match never recognised the extended busy codes
                // (SQLITE_BUSY_RECOVERY / SQLITE_BUSY_SNAPSHOT) or SQLITE_LOCKED,
                // and it silently stops working as soon as a message is reworded.
                const bool isLock = PocketDb::IsLockContentionError(e);

                if (isLock && attempt + 1 < maxIndexAttempts)
                {
                    if (ShutdownRequested())
                        // A shutdown is in progress: the chain is going away
                        // anyway, so do not hold it here for the backoff.
                        throw;

                    LogPrintf("Indexing block %s (height %d): database locked (attempt %d/%d), retrying in 500ms: %s\n",
                        block.GetHash().GetHex(), height, attempt + 1, maxIndexAttempts, e.what());
                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                    continue;
                }

                LogPrintf("Indexing block %s (height %d): %sindexing failed after %d attempt(s): %s\n",
                    block.GetHash().GetHex(), height, isLock ? "lock contention - " : "", attempt + 1, e.what());
                throw;
            }
        }
    }

    bool ChainPostProcessing::Rollback(int height)
    {
        // Sync-perf Step 1a: the one-slot scores cache holds the projection of
        // the most recently indexed height - exactly what is being rolled back
        // here. Clear it; the next Index republishes.
        ScoresDataCache::Instance().Clear();

        try
        {
            // Loop restore
            int curHeight = -1;
            do
            {
                curHeight = ChainRepoInst.CurrentHeight();

                LogPrint(BCLog::SYNC, "Rollback current block to prev at height %d\n", curHeight - 1);
                
                ChainRepoInst.Restore(curHeight);
            }
            while (curHeight > height);

            return true;
        }
        catch (std::exception& ex)
        {
            LogPrintf("Error: Rollback to height %d failed with message: %s\n", height, ex.what());
            return false;
        }
    }

    void ChainPostProcessing::PrepareTransactions(const CBlock& block, vector<TransactionIndexingInfo>& txs)
    {
        for (size_t i = 0; i < block.vtx.size(); i++)
        {
            auto& tx = block.vtx[i];
            auto txType = PocketHelpers::TransactionHelper::ParseType(tx);

            auto hash = tx->GetHash().GetHex();
            TransactionIndexingInfo txInfo;
            txInfo.Hash = hash;
            txInfo.BlockNumber = (int) i;
            txInfo.Time = tx->nTime;
            txInfo.Type = txType;
            txInfo.OrReturn = PocketHelpers::TransactionHelper::GetOrReturn(tx);

            if (!tx->IsCoinBase())
            {
                for (const auto& inp : tx->vin)
                    txInfo.Inputs.emplace_back(inp.prevout.hash.GetHex(), inp.prevout.n);
            }

            txs.emplace_back(txInfo);
        }
    }

    // Set block height for all transactions in block
    void ChainPostProcessing::IndexChain(const string& blockHash, int height, vector<TransactionIndexingInfo>& txs)
    {
        ChainRepoInst.IndexBlock(blockHash, height, txs);
    }

    void ChainPostProcessing::IndexRatings(int height, vector<TransactionIndexingInfo>& txs,
                                           map<string, ScoreDataDtoRef>* outScores,
                                           int64_t* outTimeDepth)
    {
        map<RatingType, map<int, int>> ratingValues;
        vector<ScoreDataDtoRef> distinctScores;
        map<RatingType, map<int, vector<int>>> likersValues;

        // Actual consensus checker instance by current height
        auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);

        // Need select content id for saving rating
        int64_t scoresTimeDepth = reputationConsensus->GetConsensusLimit(ConsensusLimit_scores_one_to_one_depth);
        auto scoresData = ConsensusRepoInst.GetScoresData(height, scoresTimeDepth);

        // Sync-perf Step 1a: hand the scores map + depth out so Index() can
        // publish them to the one-slot cache after the outer transaction
        // commits. The consumer is Lottery::Winners on the next ConnectBlock -
        // same height, same depth, same DB projection (invariant documented in
        // ScoresDataCache.h). The copy is small (mean ~2.7 rows/block, Step
        // 1b measurement); the map stays in use locally below.
        if (outTimeDepth)
            *outTimeDepth = scoresTimeDepth;
        if (outScores)
            *outScores = scoresData;

        // Get all accounts information in one query
        vector<string> accountsAddresses;
        for (auto& scoreData : scoresData)
            accountsAddresses.push_back(reputationConsensus->SelectAddressScoreContent(scoreData.second, false));
        auto accountsData = ConsensusRepoInst.GetAccountsData(accountsAddresses);

        // Loop all transactions for find scores and increase ratings for accounts and contents
        for (const auto& txInfo : txs)
        {
            // Only scores allowed in calculating ratings
            if (!txInfo.IsActionScore())
                continue;

            auto& scoreData = scoresData[txInfo.Hash];
            auto& accountData = accountsData[reputationConsensus->SelectAddressScoreContent(scoreData, false)];

            // Old posts denied change reputation
            auto allowModifyOldPosts = reputationConsensus->AllowModifyOldPosts(
                scoreData->ScoreTime,
                scoreData->ContentTime,
                scoreData->ContentType);

            if (!allowModifyOldPosts)
                continue;

            // Check whether the current rating has the right to change the recipient's reputation
            if (!reputationConsensus->AllowModifyReputation(scoreData, accountData, false))
                continue;

            // Calculate ratings values
            // Rating for users over posts = equals -0.2 and 20 - saved in int 20 = 2.0
            // Rating for users over comments = equals -0.1 or 0.1
            // Rating for posts equals between -2 and 2 - as is
            // Rating for comments equals between -1 and 2 - as is
            switch (scoreData->ScoreType)
            {
                case PocketTx::ACTION_SCORE_CONTENT:
                    ratingValues[RatingType::RATING_ACCOUNT][scoreData->ContentAddressId] +=
                        reputationConsensus->GetScoreContentAuthorValue(scoreData->ScoreValue);

                    ratingValues[RatingType::RATING_CONTENT][scoreData->ContentId] +=
                        scoreData->ScoreValue - 3;

                    break;

                case PocketTx::ACTION_SCORE_COMMENT:
                    ratingValues[RatingType::RATING_ACCOUNT][scoreData->ContentAddressId] +=
                        reputationConsensus->GetScoreCommentAuthorValue(scoreData->ScoreValue);

                    ratingValues[RatingType::RATING_COMMENT][scoreData->ContentId] +=
                        scoreData->ScoreValue;

                    break;

                // Not supported score type
                default:
                    break;
            }
            
            // Extend list of ratings with likers values
            reputationConsensus->DistinctScores(scoreData, distinctScores);
        }

        // Filter all distinct records
        for (const auto& _scoreData : distinctScores)
        {
            reputationConsensus->ValidateAccountLiker(_scoreData, likersValues, ratingValues);
        }
            
        // Prepare all ratings model records for increase ratings
        shared_ptr<vector<Rating>> ratings = make_shared<vector<Rating>>();
        for (const auto& tp : ratingValues)
        {
            for (const auto& itm : tp.second)
            {
                // Skip not changed reputations - e.g. +2 and -2
                if (itm.second == 0)
                    continue;

                Rating rtg;
                rtg.SetType(tp.first);
                rtg.SetHeight(height);
                rtg.SetId(itm.first);
                rtg.SetValue(itm.second);

                ratings->push_back(rtg);
            }
        }

        // Prepare likers models
        for (const auto& tp : likersValues)
        {
            for (const auto& cnt : tp.second)
            {
                for (const auto& lkr : cnt.second)
                {
                    // Skip not changed likers count
                    if (lkr == 0 && (
                        tp.first == RatingType::ACCOUNT_LIKERS_POST_LAST ||
                        tp.first == RatingType::ACCOUNT_LIKERS_COMMENT_ROOT_LAST ||
                        tp.first == RatingType::ACCOUNT_LIKERS_COMMENT_ANSWER_LAST ||
                        tp.first == RatingType::ACCOUNT_DISLIKERS_COMMENT_ANSWER_LAST
                    ))
                        continue;
                        
                    Rating rtg;
                    rtg.SetType(tp.first);
                    rtg.SetHeight(height);
                    rtg.SetId(cnt.first);
                    rtg.SetValue(lkr);

                    ratings->push_back(rtg);
                }
            }
        }

        if (ratings->empty())
            return;

        // Save all ratings in one transaction
        RatingsRepoInst.InsertRatings(ratings);
    }

    // Indexing of the moderation subsystem includes the creation of "Jury" entries in case of collecting a sufficient number of flags.
    // The verdicts of the moderators within the jury are also taken into account.
    void ChainPostProcessing::IndexModeration(int height, vector<TransactionIndexingInfo>& txs)
    {
        for (const auto& txInfo : txs)
        {
            IndexModerationFlag(txInfo, height);
            IndexModerationVote(txInfo, height);
        }
    }

    ModerationCondition ChainPostProcessing::GetConditions(int height, int accountLikers)
    {
        auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
        ModerationCondition cond;

        if (accountLikers < reputationConsensus->GetConsensusLimit(moderation_jury_likers_cat1))
        {
            cond.flag_count = reputationConsensus->GetConsensusLimit(moderation_jury_flag_cat1_count);
            cond.moders_count = reputationConsensus->GetConsensusLimit(moderation_jury_moders_cat1_count);
            cond.vote_count = reputationConsensus->GetConsensusLimit(moderation_jury_vote_cat1_count);
        }
        else if (accountLikers < reputationConsensus->GetConsensusLimit(moderation_jury_likers_cat2))
        {
            cond.flag_count = reputationConsensus->GetConsensusLimit(moderation_jury_flag_cat2_count);
            cond.moders_count = reputationConsensus->GetConsensusLimit(moderation_jury_moders_cat2_count);
            cond.vote_count = reputationConsensus->GetConsensusLimit(moderation_jury_vote_cat2_count);
        }
        else if (accountLikers < reputationConsensus->GetConsensusLimit(moderation_jury_likers_cat3))
        {
            cond.flag_count = reputationConsensus->GetConsensusLimit(moderation_jury_flag_cat3_count);
            cond.moders_count = reputationConsensus->GetConsensusLimit(moderation_jury_moders_cat3_count);
            cond.vote_count = reputationConsensus->GetConsensusLimit(moderation_jury_vote_cat3_count);
        }
        else
        {
            cond.flag_count = reputationConsensus->GetConsensusLimit(moderation_jury_flag_cat4_count);
            cond.moders_count = reputationConsensus->GetConsensusLimit(moderation_jury_moders_cat4_count);
            cond.vote_count = reputationConsensus->GetConsensusLimit(moderation_jury_vote_cat4_count);
        }

        return cond;
    }

    void ChainPostProcessing::IndexModerationFlag(const TransactionIndexingInfo& txInfo, int height)
    {
        if (!txInfo.IsModerationFlag())
            return;

        auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
        int flag_depth = reputationConsensus->GetConsensusLimit(moderation_jury_flag_depth);
        int likers = ConsensusRepoInst.LikersByFlag(txInfo.Hash);
        auto cond = GetConditions(height, likers);

        ChainRepoInst.IndexModerationJury(
            txInfo.Hash,
            reputationConsensus->GetHeight() - flag_depth,
            cond.flag_count,
            cond.moders_count
        );
    }

    void ChainPostProcessing::IndexModerationVote(const TransactionIndexingInfo& txInfo, int height)
    {
        if (!txInfo.IsModerationVote())
            return;

        auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
        int likers = ConsensusRepoInst.LikersByVote(txInfo.Hash);
        auto cond = GetConditions(height, likers);
            
        ChainRepoInst.IndexModerationBan(
            txInfo.Hash,
            cond.vote_count,
            height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_1_time),
            height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_2_time),
            height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_3_time)
        );
    }

    void ChainPostProcessing::IndexBadges(int height, vector<TransactionIndexingInfo>& txs)
    {
        auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
        if (reputationConsensus->UseBadges() && height % BadgePeriod() == 0)
        {
            const BadgeSharkConditions sharkConditions = {
                (int)reputationConsensus->GetConsensusLimit(threshold_shark_likers_all),
                (int)reputationConsensus->GetConsensusLimit(threshold_shark_likers_content),
                (int)reputationConsensus->GetConsensusLimit(threshold_shark_likers_comment),
                (int)reputationConsensus->GetConsensusLimit(threshold_shark_likers_comment_answer),
                (int)reputationConsensus->GetConsensusLimit(threshold_shark_reg_depth)
            };
            ChainRepoInst.IndexBadges(height, sharkConditions);

            const BadgeModeratorConditions moderatorConditions = {
                (int)reputationConsensus->GetConsensusLimit(threshold_moderator_likers_all),
                (int)reputationConsensus->GetConsensusLimit(threshold_moderator_likers_content),
                (int)reputationConsensus->GetConsensusLimit(threshold_moderator_likers_comment),
                (int)reputationConsensus->GetConsensusLimit(threshold_moderator_likers_comment_answer),
                (int)reputationConsensus->GetConsensusLimit(threshold_moderator_reg_depth)
            };
            ChainRepoInst.IndexBadges(height, moderatorConditions);
        }

        // Index badges by OP_RETURN data
        for (const auto& tx : txs)
        {
            // Skip non-money transactions
            if (tx.Type != PocketTx::TX_DEFAULT)
                continue;

            // Skip if OP_RETURN data is empty or has less than 3 elements
            if (tx.OrReturn.empty() || tx.OrReturn.size() < 3)
                continue;

            // Get badge part from OP_RETURN data
            auto opreturnV = ParseHex(tx.OrReturn[1]);
            string opreturnS(opreturnV.begin(), opreturnV.end());
            vector<string> opreturn;
            boost::split(opreturn, opreturnS, boost::is_any_of("\t "));

            if (opreturn.size() < 2)
                continue;

            if (opreturn[0].substr(0, 2) != "a:")
                continue;

            // Get address from OP_RETURN data
            auto address = opreturn[1];

            // Add badge
            if (opreturn[0].substr(2, 2) == "b:")
            {
                BadgeType badgeType = BadgeSet::ParseBadgeType(opreturn[0].substr(4));
                if (badgeType == BadgeType_None)
                    continue;

                if (badgeType == PocketTx::BadgeType_Verificated)
                    ChainRepoInst.AddOrCancelBadge(false, height, address, tx.Hash, BadgeType_Verificated, BadgeType_None, PocketnetDevelopers[Params().NetworkID()]);
                else if (badgeType == PocketTx::BadgeType_Validator)
                    ChainRepoInst.AddOrCancelBadge(false, height, address, tx.Hash, BadgeType_Validator, BadgeType_None, PocketnetDevelopers[Params().NetworkID()]);
                else if (badgeType == PocketTx::BadgeType_Verificated_ZN)
                    ChainRepoInst.AddOrCancelBadge(false, height, address, tx.Hash, BadgeType_Verificated_ZN, BadgeType_Validator, PocketnetDevelopers[Params().NetworkID()]);
                else
                    continue;
            }
            // Remove badge
            else if (opreturn[0].substr(2, 2) == "u:")
            {
                BadgeType badgeType = BadgeSet::ParseBadgeType(opreturn[0].substr(4));
                if (badgeType == BadgeType_None)
                    continue;

                if (badgeType == PocketTx::BadgeType_Verificated)
                    ChainRepoInst.AddOrCancelBadge(true, height, address, tx.Hash, BadgeType_Verificated, BadgeType_None, PocketnetDevelopers[Params().NetworkID()]);
                else if (badgeType == PocketTx::BadgeType_Validator)
                    ChainRepoInst.AddOrCancelBadge(true, height, address, tx.Hash, BadgeType_Validator, BadgeType_None, PocketnetDevelopers[Params().NetworkID()]);
                else if (badgeType == PocketTx::BadgeType_Verificated_ZN)
                    ChainRepoInst.AddOrCancelBadge(true, height, address, tx.Hash, BadgeType_Verificated_ZN, BadgeType_Validator, PocketnetDevelopers[Params().NetworkID()]);
                else
                    continue;
            }
        }
    }


    void ChainPostProcessing::Migrate_Jury()
    {
        // Before reindex - clear all existing juries
        MigrationRepoInst.ClearAllJuries();

        // Reindex all modTxs
        auto modTxs = MigrationRepoInst.GetAllModTxs();
        for (const auto&[height, txs] : modTxs)
        {
            for (const auto&[hash, type] : txs)
            {
                if (type == 410)
                {
                    auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
                    int flag_depth = reputationConsensus->GetConsensusLimit(moderation_jury_flag_depth);
                    int likers = MigrationRepoInst.LikersByFlag(hash, height);
                    auto cond = GetConditions(height, likers);

                    MigrationRepoInst.IndexModerationJury(
                        hash,
                        height - flag_depth,
                        height,
                        cond.flag_count,
                        cond.moders_count
                    );
                }
                else if (type == 420)
                {
                    auto reputationConsensus = ConsensusFactoryInst_Reputation.Instance(height);
                    int likers = MigrationRepoInst.LikersByVote(hash, height);
                    auto cond = GetConditions(height, likers);
                        
                    MigrationRepoInst.IndexModerationBan(
                        hash,
                        height,
                        cond.vote_count,
                        height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_1_time),
                        height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_2_time),
                        height + reputationConsensus->GetConsensusLimit(moderation_jury_ban_3_time)
                    );
                }
            }
        }
    }

} // namespace PocketServices
