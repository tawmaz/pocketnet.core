// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <key.h>
#include <txmempool.h>
#include <validation.h>
#include <random.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <core_io.h>
#include <policy/policy.h>
#include "pocketdb/web/PocketRpc.h"
#include "pocketdb/services/Serializer.h"
#include "pocketdb/pocketnet.h"

#include <algorithm>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(pocketnet_social_tests)

BOOST_FIXTURE_TEST_CASE(pocketnet_ratings, TestChain100Setup)
{
    const auto ToMemPool = [this](const CMutableTransaction& tx, const PTransactionRef ptx) {
        LOCK(cs_main);
        LOCK(m_node.mempool->cs);

        TxValidationState state;
        return AcceptToMemoryPool(*m_node.mempool, state, MakeTransactionRef(tx), ptx,
            nullptr /* plTxnReplaced */, true /* bypass_limits */);
    };

	CScript scriptPubKey = CScript() <<  ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
	RPCHelpMan rpc = GenerateAddress();
	UniValue keys;
	keys.setArray();
	UniValue key;
	key.setObject();
	key.pushKV("wallet", "testwallet");
	key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(coinbaseKey.GetPubKey())));
	key.pushKV("timestamp", 0);
	key.pushKV("internal", UniValue(true));
	keys.push_back(key);
	key.clear();
	key.setObject();
	CKey futureKey;
	futureKey.MakeNewKey(true);
	key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(futureKey.GetPubKey())));
	//key.pushKV("timestamp", GetTime() + TIMESTAMP_WINDOW + 1);
	key.pushKV("internal", UniValue(true));
	keys.push_back(key);
	util::Ref context;
	JSONRPCRequest request(context);

	request.params.setArray();
	request.params.push_back(keys);


    // Create a ACCOUNT_USER transaction
	CMutableTransaction mTx;
	mTx.nVersion = 1;
	mTx.vin.resize(1);
	// Create a transaction with input from earlier block
	mTx.vin[0].prevout.hash = m_coinbase_txns[0]->GetHash();
	mTx.vin[0].prevout.n = 0;
	mTx.vout.resize(1);
	mTx.vout[0].nValue = 11*CENT;
	mTx.vout[0].scriptPubKey = scriptPubKey;

	// Sign:
	std::vector<unsigned char> vchSig;
	uint256 hash = SignatureHash(scriptPubKey, mTx, 0, SIGHASH_ALL, 0, SigVersion::BASE);
	BOOST_CHECK(coinbaseKey.Sign(hash, vchSig));
	vchSig.push_back((unsigned char)SIGHASH_ALL);
	mTx.vin[0].scriptSig << vchSig;

	const auto tx = MakeTransactionRef(mTx);

	auto txOutput = PocketDb::TransRepoInst.GetTxOutput(tx->vin[0].prevout.hash.GetHex(), tx->vin[0].prevout.n);
	if (!txOutput) throw JSONRPCError(RPC_INVALID_PARAMS, "Invalid address");
	string address = *txOutput->GetAddressHash();

	UniValue pocketData;
	pocketData.pushKV("r", "fakeaddress");
	pocketData.pushKV("l", "en");
	pocketData.pushKV("n", "bob");
	pocketData.pushKV("a", "bob avatar");
	pocketData.pushKV("s", "url");
	pocketData.pushKV("k", "bob pubkey");
	pocketData.pushKV("b", "bob donations");
	
	// Deserialize incoming data
	auto[deserializeOk, ptx] = PocketServices::Serializer::DeserializeTransactionRpc(tx, pocketData);
	if (!deserializeOk)
		throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX deserialize failed");

	// Set required fields
	ptx->SetString1(address);

	// Insert into mempool
	//return _accept_transaction(tx, ptx, *node.mempool, *node.connman); // TODO (losty-fur): possible null
	BOOST_CHECK(ToMemPool(mTx, ptx));


}

// Verify pocketdb payload-missing diagnostics used by the BLOCK_INCOMPLETE paths
// (validation.cpp LogIncompleteBlockPayload). These fire when a block's social payload
// cannot be reconstructed from pocketdb - historically silent (BCLog::CONSENSUS only)
// and the cause of the recurring sync stalls around old chain fixups.
BOOST_AUTO_TEST_CASE(incomplete_block_payload_diagnostics)
{
    // Coinbase: skipped
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig << OP_0;
    coinbase.vout.resize(1);
    coinbase.vout[0] = CTxOut(50 * COIN, CScript() << OP_TRUE);

    // CoinStake: skipped (non-null prevout, >=2 outputs, vout[0] empty)
    CMutableTransaction coinstake;
    coinstake.vin.resize(1);
    coinstake.vin[0].prevout = COutPoint(uint256{uint256::ONE}, 0);
    coinstake.vout.resize(2);
    coinstake.vout[0] = CTxOut(0, CScript());
    coinstake.vout[1] = CTxOut(10 * COIN, CScript() << OP_TRUE);

    // Regular transaction: reported
    CMutableTransaction regular;
    regular.vin.resize(1);
    regular.vin[0].prevout = COutPoint(uint256{uint256::ONE}, 1);
    regular.vout.resize(1);
    regular.vout[0] = CTxOut(1 * COIN, CScript() << OP_TRUE);

    // Pocket-style transaction with OP_RETURN payload output: reported
    CMutableTransaction pocket;
    pocket.vin.resize(1);
    pocket.vin[0].prevout = COutPoint(uint256{uint256::ONE}, 2);
    pocket.vout.resize(2);
    pocket.vout[0] = CTxOut(0, CScript() << OP_TRUE);
    pocket.vout[1] = CTxOut(0, CScript() << OP_RETURN << std::vector<unsigned char>(32, 0xab));

    CBlock block;
    block.vtx = {MakeTransactionRef(coinbase), MakeTransactionRef(coinstake),
                 MakeTransactionRef(regular), MakeTransactionRef(pocket)};

    std::vector<std::string> lines;
    LogIncompleteBlockPayload(block, [&lines](const std::string& line) { lines.push_back(line); });

    BOOST_CHECK_EQUAL(lines.size(), 2);
    BOOST_CHECK(std::find(lines.begin(), lines.end(),
        strprintf("candidate missing pocketdb payload: tx %s", regular.GetHash().GetHex())) != lines.end());
    BOOST_CHECK(std::find(lines.begin(), lines.end(),
        strprintf("candidate missing pocketdb payload: tx %s", pocket.GetHash().GetHex())) != lines.end());
    BOOST_CHECK(std::none_of(lines.begin(), lines.end(), [&](const std::string& line) {
        return line.find(coinbase.GetHash().GetHex()) != std::string::npos ||
               line.find(coinstake.GetHash().GetHex()) != std::string::npos;
    }));

    // Empty block produces nothing
    lines.clear();
    LogIncompleteBlockPayload(CBlock{}, [&lines](const std::string& line) { lines.push_back(line); });
    BOOST_CHECK(lines.empty());

    // Coinbase-only block: the coinbase is still skipped
    CBlock cb_only;
    cb_only.vtx = {MakeTransactionRef(coinbase)};
    lines.clear();
    LogIncompleteBlockPayload(cb_only, [&lines](const std::string& line) { lines.push_back(line); });
    BOOST_CHECK(lines.empty());
}

BOOST_AUTO_TEST_SUITE_END()