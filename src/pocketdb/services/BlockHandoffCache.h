#ifndef POCKETDB_SERVICES_BLOCK_HANDOFF_CACHE_H
#define POCKETDB_SERVICES_BLOCK_HANDOFF_CACHE_H

#include <cstdint>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "uint256.h"
#include "primitives/block.h"
#include "pocketdb/helpers/TransactionHelper.h"

namespace PocketServices
{
    // Sync-perf Step 1a / E4 (profile/ibd-next-phase-plan.md §3 Part B): hands
    // deserialized, checked blocks from intake (ProcessNewBlock) to ConnectTip
    // so that the non-first blocks of a multi-block ActivateBestChain batch -
    // every block whose pblock/pocketBlock ActivateBestChain did not forward
    // (validation.cpp: pindexConnect == pindexMostWork ? pblock : nullptr) -
    // do not have to:
    //
    //   - re-read the block from disk (ReadBlockFromDisk),
    //   - reconstruct the social payload from SQLite (Accessor::GetBlock),
    //   - re-run CheckBlock: the handed-off CBlock keeps fChecked = true from
    //     intake, and CheckBlock returns early on it (validation.cpp:3844),
    //     skipping merkle + CheckBlockSignature PoS ECDSA.
    //
    // Entries are stored only after CheckBlock + SocialConsensusHelper::Check
    // + AcceptBlock + InsertTransactions have all succeeded for the block (the
    // same point where pocketProcessed records the height), and a read
    // verifies BOTH height and blockHash. ConnectTip consumes (Erases) the
    // entry it uses; anything unconsumed is Swept by height on the same
    // 100-block cadence as pocketProcessed, and the cache is Cleared on
    // DisconnectTip/InvalidateBlock. Every miss falls back verbatim to
    // ReadBlockFromDisk + Accessor::GetBlock, so the cache is a pure
    // optimization: its absence can never change behaviour, only cost time.
    struct HandoffEntry
    {
        int height = 0;
        uint256 blockHash;
        std::shared_ptr<const CBlock> block;   // carries fChecked = true from intake
        PocketBlockRef pocketBlock;
    };

    class BlockHandoffCache
    {
    public:
        static BlockHandoffCache& Instance()
        {
            static BlockHandoffCache cache;
            return cache;
        }

        void Put(const std::string& hashHex, int height, const uint256& blockHash,
                 const std::shared_ptr<const CBlock>& block, const PocketBlockRef& pocketBlock)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_map[hashHex] = HandoffEntry{height, blockHash, block, pocketBlock};
            ++m_puts;
        }

        // Serves only when BOTH height and blockHash match the caller's
        // expectation; `out` receives a copy of the entry (shared_ptr copies
        // are cheap and the caller holds ownership for as long as it needs
        // the block).
        bool Get(const std::string& hashHex, int height, const uint256& blockHash, HandoffEntry& out)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_map.find(hashHex);
            if (it == m_map.end() || it->second.height != height || it->second.blockHash != blockHash)
            {
                ++m_misses;
                return false;
            }
            out = it->second;
            ++m_hits;
            return true;
        }

        void Erase(const std::string& hashHex)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_map.erase(hashHex);
        }

        // Drops entries below minHeight (same cadence as the pocketProcessed
        // 100-block sweep): accepted-but-never-connected blocks (side
        // branches) must not linger.
        void Sweep(int minHeight)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto it = m_map.begin(); it != m_map.end(); )
                it = (it->second.height < minHeight) ? m_map.erase(it) : std::next(it);
        }

        void Clear()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_map.clear();
        }

        size_t Size()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return m_map.size();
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

        uint64_t Puts() const
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return m_puts;
        }

    private:
        BlockHandoffCache() = default;
        BlockHandoffCache(const BlockHandoffCache&) = delete;
        BlockHandoffCache& operator=(const BlockHandoffCache&) = delete;

        mutable std::mutex m_mutex;
        std::unordered_map<std::string, HandoffEntry> m_map;
        uint64_t m_hits = 0;
        uint64_t m_misses = 0;
        uint64_t m_puts = 0;
    };
}

#endif // POCKETDB_SERVICES_BLOCK_HANDOFF_CACHE_H