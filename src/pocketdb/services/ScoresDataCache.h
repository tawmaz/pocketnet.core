#ifndef POCKETDB_SERVICES_SCORES_DATA_CACHE_H
#define POCKETDB_SERVICES_SCORES_DATA_CACHE_H

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include "uint256.h"
#include "pocketdb/models/base/DtoModels.h"

namespace PocketServices
{
    // Sync-perf Step 1a (profile/ibd-next-phase-plan.md §3): a one-slot cache
    // bridging the two call sites that query the same GetScoresData result a
    // few milliseconds apart during IBD:
    //
    //   Producer: ChainPostProcessing::IndexRatings(H-1), published here only
    //             after the Index(H-1) outer transaction commits.
    //   Consumer: LotteryConsensus::Winners(*prevBlock) inside ConnectBlock(H)
    //             (CheckBlockRatingRewards -> GetRatingRewards), keyed
    //             (Height = H-1, prevBlock.GetHash(), depth).
    //
    // Consensus-safety invariant: GetScoresData(h, depth) reads only Registry,
    // Chain, Transactions and Last. A transaction's rows become visible to
    // this query only when its block is indexed (Chain membership), and
    // IndexChain(B) commits before ConnectBlock(B+1) runs. Both call sites
    // therefore observe the identical projection of height H-1: block H's
    // intake-inserted Transactions rows are filtered out by the Chain/Last
    // joins, and nothing between the two calls mutates H-1's
    // Chain/Last/Registry/Transactions rows. Keying on the block hash makes a
    // stale entry unhit-able across a reorg to a different block at the same
    // height (same height+hash => same block => same indexed projection);
    // DisconnectTip/InvalidateBlock/Rollback additionally Clear() it. A miss
    // (restart, genesis, wallet/mining thread, reorg, first block of a batch)
    // falls back to the DB query, so a missing entry can never change results
    // - only re-pay one query.
    //
    // Thread safety: the producer runs on the connect thread under cs_main;
    // the consumer runs under cs_main (ConnectBlock) AND on the wallet thread
    // (wallet.cpp -> GetRatingRewards -> Winners). Hence the mutex.
    //
    // The consumer receives a COPY of the map: Winners uses operator[] on the
    // scores map (Lottery.h), which would insert a null ref for a missing
    // key; copying confines that mutation to the caller's local map and keeps
    // the cached DTOs intact. (Neither IndexRatings nor Winners mutates
    // ScoreDataDto fields through the refs - verified by inspection - so
    // sharing the DTO objects across the copy is safe.)
    class ScoresDataCache
    {
    public:
        using ScoresMap = std::map<std::string, PocketTx::ScoreDataDtoRef>;

        static ScoresDataCache& Instance()
        {
            static ScoresDataCache instance;
            return instance;
        }

        void Put(int height, const uint256& blockHash, int64_t timeDepth, ScoresMap&& scores)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_height = height;
            m_blockHash = blockHash;
            m_timeDepth = timeDepth;
            m_scores = std::move(scores);
            m_valid = true;
        }

        // Fills `out` with a copy of the cached map on a hit; returns false on
        // a miss (the caller must fall back to the DB query). Counts both for
        // diagnostics.
        bool Get(int height, const uint256& blockHash, int64_t timeDepth, ScoresMap& out)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (!m_valid || m_height != height || m_blockHash != blockHash || m_timeDepth != timeDepth)
            {
                ++m_misses;
                return false;
            }
            out = m_scores;
            ++m_hits;
            return true;
        }

        void Clear()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_valid = false;
            m_scores = ScoresMap();
        }

        uint64_t Hits() const
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return m_hits;
        }

        uint64_t Misses() const
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return m_misses;
        }

    private:
        ScoresDataCache() = default;
        ScoresDataCache(const ScoresDataCache&) = delete;
        ScoresDataCache& operator=(const ScoresDataCache&) = delete;

        mutable std::mutex m_mutex;
        bool m_valid = false;
        int m_height = 0;
        uint256 m_blockHash;
        int64_t m_timeDepth = 0;
        ScoresMap m_scores;
        uint64_t m_hits = 0;
        uint64_t m_misses = 0;
    };
}

#endif // POCKETDB_SERVICES_SCORES_DATA_CACHE_H