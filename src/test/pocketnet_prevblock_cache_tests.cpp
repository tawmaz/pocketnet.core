// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <consensus/merkle.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>

// LastConnectedBlockCache: the single-entry cache that lets the rating-reward
// recalculation of a block being connected reuse the parent block ConnectTip
// already had in memory, instead of reading it out of the block files again
// (pos.cpp: GetRatingRewards).
//
// The cache is deliberately keyed on (CBlockIndex*, expected block hash), so the
// tests below pin down the cases that matter: a miss must never damage the
// entry, a mismatching hash must never be served from the cache, and the entry
// must never outlive the chain state it belongs to.

BOOST_FIXTURE_TEST_SUITE(pocketnet_prevblock_cache_tests, BasicTestingSetup)

namespace
{
    // A minimal but well-formed block, distinct per nonce.
    CBlock MakeBlock(uint32_t nonce)
    {
        CBlock block;
        block.nTime = 1700000000 + nonce;
        block.nNonce = nonce;

        CMutableTransaction mtx;
        mtx.nVersion = 1;
        mtx.vin.emplace_back();
        mtx.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        block.vtx.push_back(MakeTransactionRef(mtx));

        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    }
} // namespace

BOOST_AUTO_TEST_CASE(miss_on_empty_cache)
{
    LastConnectedBlockCache cache;
    CBlockIndex index;
    const CBlock block = MakeBlock(1);

    BOOST_CHECK(cache.Get(&index, block.GetHash()) == nullptr);
    BOOST_CHECK_EQUAL(cache.Hits(), 0u);
    BOOST_CHECK_EQUAL(cache.Misses(), 1u);
}

BOOST_AUTO_TEST_CASE(hit_after_put)
{
    LastConnectedBlockCache cache;
    CBlockIndex index;
    const CBlock block = MakeBlock(2);

    cache.Put(&index, block.GetHash(), block);

    const CBlock* cached = cache.Get(&index, block.GetHash());
    BOOST_REQUIRE(cached != nullptr);
    BOOST_CHECK(cached->GetHash() == block.GetHash());
    BOOST_CHECK_EQUAL(cached->vtx.size(), block.vtx.size());
    BOOST_CHECK_EQUAL(cache.Hits(), 1u);
    BOOST_CHECK_EQUAL(cache.Misses(), 0u);
}

BOOST_AUTO_TEST_CASE(put_ignores_block_that_is_not_the_expected_hash)
{
    LastConnectedBlockCache cache;
    CBlockIndex index;
    const CBlock block = MakeBlock(3);
    const uint256 other = uint256S("0000000000000000000000000000000000000000000000000000000000000002");

    // The index says "other", the block hashes to something else: nothing may be
    // cached, otherwise a corrupt association could be served back.
    cache.Put(&index, other, block);

    BOOST_CHECK(cache.Get(&index, other) == nullptr);
    BOOST_CHECK(cache.Get(&index, block.GetHash()) == nullptr);
}

BOOST_AUTO_TEST_CASE(miss_for_a_different_index_leaves_the_entry_usable)
{
    LastConnectedBlockCache cache;
    CBlockIndex wanted;
    CBlockIndex other;
    const CBlock block = MakeBlock(4);

    cache.Put(&wanted, block.GetHash(), block);

    BOOST_CHECK(cache.Get(&other, block.GetHash()) == nullptr);
    // The miss must not have evicted the entry.
    BOOST_CHECK(cache.Get(&wanted, block.GetHash()) != nullptr);
    BOOST_CHECK_EQUAL(cache.Hits(), 1u);
    BOOST_CHECK_EQUAL(cache.Misses(), 1u);
}

BOOST_AUTO_TEST_CASE(miss_when_expected_hash_disagrees)
{
    LastConnectedBlockCache cache;
    CBlockIndex index;
    const CBlock block = MakeBlock(5);
    const uint256 other = uint256S("0000000000000000000000000000000000000000000000000000000000000005");

    cache.Put(&index, block.GetHash(), block);

    // Same index, different block content expected (reorg over the same height,
    // or a stale caller): the cached block is not what was asked for.
    BOOST_CHECK(cache.Get(&index, other) == nullptr);
    BOOST_CHECK(cache.Get(&index, block.GetHash()) != nullptr);
}

BOOST_AUTO_TEST_CASE(put_replaces_the_previous_entry)
{
    LastConnectedBlockCache cache;
    CBlockIndex first;
    CBlockIndex second;
    const CBlock blockA = MakeBlock(6);
    const CBlock blockB = MakeBlock(7);

    cache.Put(&first, blockA.GetHash(), blockA);
    cache.Put(&second, blockB.GetHash(), blockB);

    BOOST_CHECK(cache.Get(&first, blockA.GetHash()) == nullptr);
    const CBlock* cached = cache.Get(&second, blockB.GetHash());
    BOOST_REQUIRE(cached != nullptr);
    BOOST_CHECK(cached->GetHash() == blockB.GetHash());
}

BOOST_AUTO_TEST_CASE(clear_drops_the_entry_but_keeps_the_counters)
{
    LastConnectedBlockCache cache;
    CBlockIndex index;
    const CBlock block = MakeBlock(8);

    cache.Put(&index, block.GetHash(), block);
    BOOST_CHECK(cache.Get(&index, block.GetHash()) != nullptr);

    cache.Clear();
    BOOST_CHECK(cache.Get(&index, block.GetHash()) == nullptr);

    // The counters exist to report the hit rate of a sync run, so clearing the
    // entry for a reorg must not throw that history away.
    BOOST_CHECK_EQUAL(cache.Hits(), 1u);
    BOOST_CHECK_EQUAL(cache.Misses(), 1u);
}

BOOST_AUTO_TEST_CASE(null_index_is_never_stored_nor_served)
{
    LastConnectedBlockCache cache;
    const CBlock block = MakeBlock(9);

    cache.Put(nullptr, block.GetHash(), block);
    BOOST_CHECK(cache.Get(nullptr, block.GetHash()) == nullptr);

    CBlockIndex index;
    BOOST_CHECK(cache.Get(&index, block.GetHash()) == nullptr);
}

BOOST_AUTO_TEST_CASE(repeated_connects_hit_once_per_block)
{
    // Walking a chain: Put(N) then ask for N-1 ... which is exactly what the
    // cache is for, so every step after the first block hits.
    LastConnectedBlockCache cache;

    std::vector<std::unique_ptr<CBlockIndex>> indices;
    std::vector<CBlock> blocks;
    for (uint32_t i = 0; i < 5; i++) {
        blocks.push_back(MakeBlock(10 + i));
        indices.push_back(std::make_unique<CBlockIndex>());
    }

    // Block 0 is connected: nothing cached yet, its parent is off-chain.
    BOOST_CHECK(cache.Get(indices[0].get(), blocks[0].GetHash()) == nullptr);
    cache.Put(indices[0].get(), blocks[0].GetHash(), blocks[0]);

    for (size_t i = 1; i < blocks.size(); i++) {
        const CBlock* parent = cache.Get(indices[i - 1].get(), blocks[i - 1].GetHash());
        BOOST_REQUIRE(parent != nullptr);
        BOOST_CHECK(parent->GetHash() == blocks[i - 1].GetHash());

        cache.Put(indices[i].get(), blocks[i].GetHash(), blocks[i]);
    }

    BOOST_CHECK_EQUAL(cache.Hits(), blocks.size() - 1);
    BOOST_CHECK_EQUAL(cache.Misses(), 1u);
}

BOOST_AUTO_TEST_SUITE_END()
