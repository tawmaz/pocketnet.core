// Copyright (c) 2026 The Pocketnet developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocketdb/helpers/TransactionHelper.h>
#include <pocketdb/migrations/main.h>
#include <pocketdb/pocketnet.h>
#include <pocketdb/repositories/TransactionRepository.h>
#include <pocketdb/SQLiteDatabase.h>
#include <pocketdb/services/Serializer.h>
#include <primitives/block.h>
#include <test/util/setup_common.h>
#include <fs.h>
#include <streams.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <boost/algorithm/string/join.hpp>
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <numeric>
#include <string>
#include <vector>

// S3: transaction-insert shape experiments for the sync path.
//
// During IBD the only hot thread is msghand, and a sizeable part of its
// per-block time is PocketDb::TransactionRepository::InsertTransactions, which
// issues one prepared-statement run per Registry string, per input, per output
// and per transaction. A block with ~10 transactions costs on the order of a
// hundred statement runs, each doing one to three Registry index probes plus an
// anti-join probe.
//
// The candidate writer below (BatchWriter) writes exactly the same rows with
// far fewer statement runs: the Registry interning collapses to one statement
// per block (json_each over a JSON array of the strings, in the same order the
// production writer feeds them, because that order decides Registry.RowId),
// and the inputs/outputs of one transaction collapse from one run per row to
// one run per transaction.
//
// What this file guarantees before anything is measured on a real leg:
//   - BatchWriter produces the identical database, down to rowids, for every
//     captured block (pocketdb_insert_shape_equiv, and the replay variant that
//     inserts each block twice to exercise the anti-joins).
//   - An offline micro-benchmark (pocketdb_insert_bench, only active when
//     POCKETDB_INSERT_SAMPLES points at a sample file) that compares the two
//     writers on the same captured payloads with a fresh database per round.
//
// The samples are raw block hex ("height hash hex" per line), captured
// read-only over RPC from a synced testnet node around the height the legs
// start at. A small committed sample drives the equivalence tests; a large
// untracked file drives the benchmark.

namespace pocketdb_insert_batch_tests
{
    using namespace std;
    using namespace PocketDb;
    using namespace PocketTx;
    using namespace PocketHelpers;

    // ---------------------------------------------------------------- samples

    struct Sample
    {
        int height = 0;
        string hash;
        PocketBlock pocketBlock;
    };

    static fs::path SamplesPath(const char* envVar, const string& committedName)
    {
        if (const char* env = getenv(envVar); env && *env)
            return env;

        // The test binary is normally started from src/ (./test/test_pocketcoin).
        for (const string& candidate : { "test/data/" + committedName,
                                         "../test/data/" + committedName,
                                         "data/" + committedName }) {
            if (fs::exists(candidate))
                return candidate;
        }
        return {};
    }

    // Decodes "height hash hex" lines into PocketBlocks using the same
    // deserializer the sync path uses. Blocks that fail to decode are skipped
    // (and reported), which keeps a partially unreadable sample file usable.
    static vector<Sample> LoadSamples(const fs::path& path, vector<string>& problems)
    {
        vector<Sample> samples;
        ifstream file(path.string());
        if (!file.is_open()) {
            problems.emplace_back("cannot open " + path.string());
            return samples;
        }

        string line;
        int lineNo = 0;
        while (getline(file, line)) {
            lineNo++;
            if (line.empty())
                continue;

            // height hash hex
            const auto first = line.find(' ');
            const auto second = line.find(' ', first + 1);
            if (first == string::npos || second == string::npos) {
                problems.emplace_back("malformed line " + to_string(lineNo));
                continue;
            }

            Sample sample;
            sample.height = atoi(line.substr(0, first).c_str());
            sample.hash = line.substr(first + 1, second - first - 1);
            const string hex = line.substr(second + 1);

            CDataStream stream(ParseHex(hex), SER_NETWORK, PROTOCOL_VERSION);
            CBlock block;
            try {
                stream >> block;
            } catch (const std::exception& e) {
                problems.emplace_back("undecodable block at line " + to_string(lineNo));
                continue;
            }

            auto[ok, pocketBlock] = PocketServices::Serializer::DeserializeBlock(block);
            if (!ok || pocketBlock.empty()) {
                problems.emplace_back("no pocket payload at line " + to_string(lineNo));
                continue;
            }

            sample.pocketBlock = move(pocketBlock);
            samples.emplace_back(move(sample));
        }

        return samples;
    }

    // ------------------------------------------------------------- scratch DB

    // A standalone PocketDb main database, created from the production
    // migrations, so a writer can be exercised without touching the global
    // connection the rest of the test process uses.
    struct ScratchDb
    {
        unique_ptr<SQLiteDatabase> db;

        ScratchDb(const fs::path& base, const string& name)
            : db(make_unique<SQLiteDatabase>(false))
        {
            fs::create_directories(base);
            db->Init(base.string(), name, make_shared<PocketDbMainMigration>());
            db->CreateStructure();
        }

        ~ScratchDb()
        {
            try {
                db->Close();
            } catch (...) {
                // Never throw from a destructor: the point of the scratch DB is
                // to be disposable in tests.
            }
        }
    };

    // Reads a table back as plain text, rowid included, so two databases can be
    // compared for full equality (same rows, same rowids, same column values).
    // Uses the sqlite3 C API directly: it is a read-only dump outside any
    // transaction and it knows the column count, which the repository cursor
    // wrapper does not expose.
    static vector<string> DumpTable(SQLiteDatabase& db, const string& table)
    {
        vector<string> rows;
        const string sql = "select rowid, * from " + table + " order by rowid;";

        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db.m_db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            rows.emplace_back("prepare failed: " + string(sqlite3_errmsg(db.m_db)));
            return rows;
        }

        const int columns = sqlite3_column_count(stmt);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            string row;
            for (int i = 0; i < columns; i++) {
                if (i)
                    row += "|";
                if (sqlite3_column_type(stmt, i) == SQLITE_NULL)
                    row += "<null>";
                else
                    row += reinterpret_cast<const char*>(sqlite3_column_text(stmt, i));
            }
            rows.emplace_back(move(row));
        }

        sqlite3_finalize(stmt);
        return rows;
    }

    static const vector<string>& DumpedTables()
    {
        static const vector<string> tables = { "Registry", "Transactions", "TxInputs", "TxOutputs", "Payload", "Lists" };
        return tables;
    }

    static vector<string> DumpDb(SQLiteDatabase& db)
    {
        vector<string> dump;
        for (const auto& table : DumpedTables()) {
            dump.emplace_back("== " + table);
            auto rows = DumpTable(db, table);
            dump.insert(dump.end(), make_move_iterator(rows.begin()), make_move_iterator(rows.end()));
        }
        return dump;
    }

    static map<string, size_t> RowCounts(SQLiteDatabase& db)
    {
        map<string, size_t> counts;
        for (const auto& table : DumpedTables())
            counts[table] = DumpTable(db, table).size();
        return counts;
    }

    // Grow Registry (and its unique index) to a realistic size before timing,
    // so index-probe depth resembles a synced node instead of a fresh database.
    // Strings look like the workload's (64 hex chars) but are unique and
    // deterministic; one explicit transaction keeps the bulk insert fast.
    // This only ever runs in the bench suite.
    // Dose-response knob for the "indexes are the write amplification" question.
    //
    // main.sqlite3 carries 44 secondary indexes; a block's insert touches ~480
    // B-tree operations of which roughly 60% is index maintenance rather than
    // the rows themselves. Before moving any of that data to another store
    // (separate SQLite files, or LevelDB), measure what the indexes actually
    // cost: drop a tier of them here and compare ms/block against the full
    // schema. If removing indexes does not move the number, the whole direction
    // is dead and no migration can pay for itself.
    //
    // POCKETDB_INSERT_DROP_INDEXES is a comma-separated list of exact index
    // names to drop before the timed inserts. Explicit names rather than a
    // policy tier, because the answer turned out to depend on something the
    // schema cannot tell you:
    //
    //   * 25 of the 44 schema indexes are named in an `indexed by` hint
    //     somewhere in the codebase (39 distinct names across the repositories).
    //     SQLite's INDEXED BY is a hard requirement, not a suggestion: a query
    //     that names a missing index fails. The first attempt at this ladder
    //     dropped TxOutputs_TxId_Number_AddressId and the insert path threw,
    //     because InsertTransactionOutputs() itself contains
    //     `not exists (select 1 from TxOutputs indexed by
    //     TxOutputs_TxId_Number_AddressId ...)` - the writer reads the index it
    //     is writing to, once per output row.
    //   * so only indexes no query names can be dropped for free. There are 18
    //     of those, nine of them on Transactions (the table with ten indexes).
    //
    // Deriving the two lists:
    //   grep -rhoE "indexed by [A-Za-z_]+" --include=*.cpp src | awk '{print $3}' | sort -u
    //   select name from sqlite_master where type='index' and sql is not null
    //
    // sqlite_autoindex_* entries back PRIMARY KEY / UNIQUE constraints and are
    // never dropped.
    static void DropSchemaIndexes(SQLiteDatabase& db, const string& csv)
    {
        vector<string> names;
        size_t pos = 0;
        while (pos <= csv.size()) {
            const size_t comma = csv.find(',', pos);
            const string one = csv.substr(pos, comma == string::npos ? string::npos : comma - pos);
            if (!one.empty())
                names.push_back(one);
            if (comma == string::npos)
                break;
            pos = comma + 1;
        }

        size_t dropped = 0;
        for (const auto& n : names) {
            const string sql = "drop index if exists " + n;
            if (sqlite3_exec(db.m_db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
                throw runtime_error("drop index " + n + " failed: " + string(sqlite3_errmsg(db.m_db)));
            ++dropped;
        }
        if (dropped) {
            string list;
            for (const auto& n : names)
                list += (list.empty() ? "" : ", ") + n;
            BOOST_TEST_MESSAGE("dropped " << dropped << " indexes: " << list);
        }
    }

    static void PrePopulateRegistry(SQLiteDatabase& db, size_t rows)
    {
        if (rows == 0)
            return;

        if (sqlite3_exec(db.m_db, "begin;", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw runtime_error("prepop: begin failed: " + string(sqlite3_errmsg(db.m_db)));

        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db.m_db, "insert or ignore into Registry (String) values (?);", -1, &stmt, nullptr) != SQLITE_OK)
            throw runtime_error("prepop: prepare failed: " + string(sqlite3_errmsg(db.m_db)));

        string value(64, '0');
        for (size_t i = 0; i < rows; i++) {
            // deterministic, distinct, hex-shaped key
            for (size_t nib = 0; nib < 16; nib++)
                value[nib] = "0123456789abcdef"[(i >> (nib * 4)) & 0xF];
            sqlite3_bind_text(stmt, 1, value.c_str(), (int)value.size(), SQLITE_STATIC);
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                sqlite3_finalize(stmt);
                throw runtime_error("prepop: step failed: " + string(sqlite3_errmsg(db.m_db)));
            }
            sqlite3_reset(stmt);
        }

        sqlite3_finalize(stmt);

        if (sqlite3_exec(db.m_db, "commit;", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw runtime_error("prepop: commit failed: " + string(sqlite3_errmsg(db.m_db)));
    }

    // ------------------------------------------------------------ JSON helper    // JSON array of the given strings (each element is a JSON string, so an
    // element that is itself JSON text stays a string - json_each(...) on the
    // array yields it as TEXT, which is what the nested json_each calls want).
    static string JsonArrayOf(const vector<string>& items)
    {
        UniValue array(UniValue::VARR);
        for (const auto& item : items)
            array.push_back(item);
        return array.write();
    }

    static void PushOptionalString(UniValue& row, const optional<string>& value)
    {
        if (value)
            row.push_back(*value);
        else
            row.push_back(UniValue(UniValue::VNULL));
    }

    // Numbers go in as JSON strings on purpose: a JSON *number* becomes a SQLite
    // REAL/INTEGER and large sat amounts would lose precision past 2^53, while a
    // well-formed integer TEXT is converted exactly by the column's INTEGER
    // affinity, and comparisons against the INTEGER columns apply the same
    // affinity. The production writer binds these as integers instead.
    static void PushOptionalInt(UniValue& row, const optional<int64_t>& value)
    {
        if (value)
            row.push_back(to_string(*value));
        else
            row.push_back(UniValue(UniValue::VNULL));
    }

    // ---------------------------------------------------- candidate writer

    // Same logical writes as TransactionRepository::InsertTransactions, fewer
    // statement runs. Kept here (not in the repository) until the benchmark
    // says it is actually faster; if it is promoted, this copy stays as the
    // pinned reference the equivalence tests compare against.
    class BatchWriter : public BaseRepository
    {
    public:
        explicit BatchWriter(SQLiteDatabase& db) : BaseRepository(db, false) {}

        void Insert(PocketBlock& pocketBlock)
        {
            vector<CollectData> collectDataVec;
            for (const auto& ptx : pocketBlock) {
                auto collectData = TransactionRepository::ModelToCollectDataRow(ptx);
                BOOST_REQUIRE_MESSAGE(collectData, "model without CollectData");
                collectDataVec.emplace_back(move(*collectData));
            }

            auto[registryStrings, lists] = TransactionRepository::CollectRegistryStrings(collectDataVec);

            SqlTransaction(__func__, [&]()
            {
                InsertRegistryBatched(registryStrings);
                InsertRegistryListsBatched(lists);

                for (const auto& collectData : collectDataVec)
                {
                    InsertTransactionModel(collectData);

                    if (collectData.txContextData.list)
                        InsertList(*collectData.txContextData.list, collectData.txHash);

                    InsertTransactionInputs(collectData.inputs, collectData.txHash);
                    InsertTransactionOutputs(collectData.outputs, collectData.txHash);

                    if (collectData.payload)
                        InsertTransactionPayload(*collectData.payload);
                }
            });
        }

    private:
        // One run per block instead of one per string. std::set order is kept:
        // it is the order the production writer interns strings in, and Registry
        // RowIds are assigned in insertion order.
        void InsertRegistryBatched(const set<string>& strings)
        {
            if (strings.empty())
                return;

            const vector<string> ordered(strings.begin(), strings.end());

            Sql(R"sql(
                insert or ignore into Registry (String)
                select value from json_each(?)
            )sql")
            .Bind(JsonArrayOf(ordered))
            .Run();
        }

        // `lists` are JSON array texts; feed them as an array of strings and
        // expand each element. Flattening order (lists in set order, elements in
        // array order) matches the production loop.
        void InsertRegistryListsBatched(const set<string>& lists)
        {
            if (lists.empty())
                return;

            const vector<string> ordered(lists.begin(), lists.end());

            Sql(R"sql(
                insert or ignore into Registry (String)
                select item.value
                from json_each(?) lst, json_each(lst.value) item
            )sql")
            .Bind(JsonArrayOf(ordered))
            .Run();
        }

        // One run per transaction instead of one per input.
        void InsertTransactionInputs(const vector<TransactionInput>& inputs, const string&)
        {
            if (inputs.empty())
                return;

            UniValue rows(UniValue::VARR);
            for (const auto& input : inputs) {
                // [ spentTxHash, txHash, number ] - the tx hash travels per row
                // because the production statement resolves TxId from
                // input.GetTxHash(), not from the block-level hash.
                UniValue row(UniValue::VARR);
                PushOptionalString(row, input.GetSpentTxHash());
                PushOptionalString(row, input.GetTxHash());
                PushOptionalInt(row, input.GetNumber());
                rows.push_back(move(row));
            }

            Sql(R"sql(
                with
                    data as (
                        select
                            (select RowId from Registry where String = json_extract(item.value, '$[0]')) as spentTx,
                            (select RowId from Registry where String = json_extract(item.value, '$[1]')) as tx,
                            json_extract(item.value, '$[2]') as number
                        from json_each(?) item
                    )

                insert or fail into TxInputs (SpentTxId, TxId, Number)
                select
                    data.spentTx,
                    data.tx,
                    data.number
                from
                    data
                where
                    not exists (
                        select 1
                        from TxInputs i
                        where
                            i.SpentTxId = data.spentTx and
                            i.TxId = data.tx and
                            i.Number = data.number
                    )
            )sql")
            .Bind(rows.write())
            .Run();
        }

        // One run per transaction instead of one per output. The `tx` CTE is the
        // production one (vTx, so outputs are only written when the
        // Transactions row exists).
        //
        // The anti-join uses `is` rather than `=`: production picks `Number = ?`
        // or `Number IS ?` per row depending on whether the model carries a
        // Number, and one batched statement has to cover both. Consensus outputs
        // always have a Number, so this only matters for degenerate models.
        void InsertTransactionOutputs(const vector<TransactionOutput>& outputs, const string& txHash)
        {
            if (outputs.empty())
                return;

            UniValue rows(UniValue::VARR);
            for (const auto& output : outputs) {
                // [ number, addressHash, value, scriptPubKey ]
                UniValue row(UniValue::VARR);
                PushOptionalInt(row, output.GetNumber());
                PushOptionalString(row, output.GetAddressHash());
                PushOptionalInt(row, output.GetValue());
                PushOptionalString(row, output.GetScriptPubKey());
                rows.push_back(move(row));
            }

            Sql(R"sql(
                with
                    tx as (
                        select RowId from vTx where Hash = ?
                    ),
                    data as (
                        select
                            json_extract(item.value, '$[0]') as number,
                            (select RowId from Registry where String = json_extract(item.value, '$[1]')) as addressId,
                            json_extract(item.value, '$[2]') as value,
                            (select RowId from Registry where String = json_extract(item.value, '$[3]')) as scriptPubKeyId
                        from json_each(?) item
                    )

                insert or fail into TxOutputs (TxId, Number, AddressId, Value, ScriptPubKeyId)
                select
                    tx.RowId,
                    data.number,
                    data.addressId,
                    data.value,
                    data.scriptPubKeyId
                from
                    tx, data
                where
                    not exists (
                        select 1
                        from TxOutputs indexed by TxOutputs_TxId_Number_AddressId
                        where TxId = tx.RowId and Number is data.number
                    )
            )sql")
            .Bind(txHash, rows.write())
            .Run();
        }

        // Unchanged from production: already one run per transaction.
        void InsertTransactionModel(const CollectData& collectData)
        {
            Sql(R"sql(
                with
                    h as (
                        select RowId as TxId
                        from Registry
                        where String = ?
                    )
                insert or fail into
                    Transactions (
                        RowId,
                        Type,
                        Time,
                        Int1,
                        RegId1,
                        RegId2,
                        RegId3,
                        RegId4,
                        RegId5
                    )
                select
                    h.TxId,
                    ?,
                    ?,
                    ?,
                    (select RowId from Registry where String = ?),
                    (select RowId from Registry where String = ?),
                    (select RowId from Registry where String = ?),
                    (select RowId from Registry where String = ?),
                    (select RowId from Registry where String = ?)
                from
                    h
                where
                    not exists(
                        select 1 from Transactions a where a.RowId = h.TxId
                    )
            )sql")
            .Bind(
                collectData.txHash,
                (int)*collectData.ptx->GetType(),
                collectData.ptx->GetTime(),
                collectData.txContextData.int1,
                collectData.txContextData.string1,
                collectData.txContextData.string2,
                collectData.txContextData.string3,
                collectData.txContextData.string4,
                collectData.txContextData.string5)
            .Run();
        }

        void InsertList(const string& list, const string& txHash)
        {
            Sql(R"sql(
                with
                    t as (
                        select r.RowId from Registry r where r.String = ?
                    )
                insert or ignore into Lists (TxId, OrderIndex, RegId)
                select * from
                    (select t.RowId from t),
                    (
                        select
                            key,
                            (select RowId from Registry where String = value)
                        from json_each(?)
                    )
            )sql")
            .Bind(txHash, list)
            .Run();
        }

        void InsertTransactionPayload(const Payload& payload)
        {
            Sql(R"sql(
                with
                    tx as (
                        select RowId from vTx where Hash = ?
                    )

                insert or fail into
                    Payload (
                        TxId,
                        String1,
                        String2,
                        String3,
                        String4,
                        String5,
                        String6,
                        String7,
                        Int1
                    )
                select
                    tx.RowId,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?
                from tx
                where
                    not exists(
                        select 1 from Payload p where p.TxId = tx.RowId
                    )
            )sql").Bind(
                payload.GetTxHash(),
                payload.GetString1(),
                payload.GetString2(),
                payload.GetString3(),
                payload.GetString4(),
                payload.GetString5(),
                payload.GetString6(),
                payload.GetString7(),
                payload.GetInt1()
            ).Run();
        }
    };

    // ------------------------------------------------- second candidate writer

    // Resolves a value the way the production subselects do: no value bound ->
    // NULL, value that Registry does not know -> NULL (a `String = ?` subselect
    // over an unknown string yields no row, i.e. NULL).
    static optional<int64_t> ResolveRowId(const map<string, int64_t>& rowids, const optional<string>& value)
    {
        if (!value)
            return nullopt;
        if (const auto it = rowids.find(*value); it != rowids.end())
            return it->second;
        return nullopt;
    }

    // RowidWriter keeps production's statement *shape* (one run per row) but
    // replaces the repeated `select RowId from Registry where String = ?` and
    // vTx-by-hash subqueries with rowids resolved once per block.
    //
    // The 2026-12-14 offline bench showed statement *runs* are not the cost
    // driver (BatchWriter's 3.5x fewer runs were 18% slower). What the
    // production statements repeat are index descents: every input runs two
    // `Registry where String = ?` probes, every output runs two plus a vTx
    // resolution (a Registry descent plus a Transactions PK probe), the model
    // up to six - and the same string appearing in several rows is resolved
    // over and over. Interning is unchanged (it must be: it assigns the
    // rowids); the extra cost is one resolution SELECT per block. The saved
    // descents should matter most on the multi-GB Registry a live node has,
    // which is where the leg measurement decides whether this is promoted.
    //
    // Equivalence notes:
    //   - Every string used below is interned by the same InsertRegistry pass
    //     production runs first, so a resolution miss can only be a
    //     std::nullopt, and binding NULL reproduces the NULL the subselect
    //     would have produced.
    //   - vTx.RowId exists exactly when a Transactions row exists; in this
    //     flow the model insert runs before the same tx's inputs/outputs and
    //     every txHash is interned, so Registry.RowId(txHash) is the rowid
    //     production's vTx resolution would return.
    //   - Inputs keep resolving from *their own* SpentTxHash/TxHash fields
    //     (like production), not from the block-level tx hash.
    class RowidWriter : public BaseRepository
    {
    public:
        explicit RowidWriter(SQLiteDatabase& db) : BaseRepository(db, false) {}

        void Insert(PocketBlock& pocketBlock)
        {
            vector<CollectData> collectDataVec;
            for (const auto& ptx : pocketBlock) {
                auto collectData = TransactionRepository::ModelToCollectDataRow(ptx);
                BOOST_REQUIRE_MESSAGE(collectData, "model without CollectData");
                collectDataVec.emplace_back(move(*collectData));
            }

            auto[registryStrings, lists] = TransactionRepository::CollectRegistryStrings(collectDataVec);

            SqlTransaction(__func__, [&]()
            {
                // Interning identical to production, statement for statement -
                // Registry.RowIds are assigned in this order.
                int lastRunResult = -1;
                InsertRegistryLikeProduction(registryStrings, lastRunResult);
                InsertRegistryListsLikeProduction(lists);

                const map<string, int64_t> rowids = ResolveRegistryRowIds(registryStrings);

                for (const auto& collectData : collectDataVec)
                {
                    const optional<int64_t> txRowId = ResolveRowId(rowids, collectData.txHash);
                    if (!txRowId) {
                        // Diagnostics before failing: was the string in the
                        // interned set at all, and does Registry have a row for
                        // it when probed directly?
                        const bool inSet = registryStrings.count(collectData.txHash) > 0;
                        size_t directRows = 0;
                        Sql(R"sql(
                            select RowId from Registry where String = ?
                        )sql")
                        .Bind(collectData.txHash)
                        .Select([&directRows](Cursor& cursor)
                        {
                            while (cursor.Step()) {
                                if (auto[ok, rowId] = cursor.TryGetColumnInt64(0); ok)
                                    directRows++;
                            }
                        });
                        size_t registryRows = 0;
                        Sql(R"sql(
                            select count(*) from Registry
                        )sql")
                        .Select([&registryRows](Cursor& cursor)
                        {
                            if (auto[ok, value] = cursor.TryGetColumnInt64(0); ok)
                                registryRows = (size_t)value;
                        });
                        BOOST_TEST_MESSAGE("rowid debug: hash=" << collectData.txHash
                            << " inSet=" << inSet << " directRows=" << directRows
                            << " mapSize=" << rowids.size() << " set=" << registryStrings.size()
                            << " registryRows=" << registryRows << " lastRun=" << lastRunResult);
                    }
                    BOOST_REQUIRE_MESSAGE(txRowId, "txHash not interned: " + collectData.txHash);

                    InsertTransactionModel(collectData, rowids, *txRowId);

                    // Lists and payload are one run per tx in production
                    // already; keeping them verbatim shrinks the surface this
                    // variant could possibly change.
                    if (collectData.txContextData.list)
                        InsertListLikeProduction(*collectData.txContextData.list, collectData.txHash);

                    InsertTransactionInputs(collectData.inputs, rowids);
                    InsertTransactionOutputs(collectData.outputs, rowids, *txRowId);

                    if (collectData.payload)
                        InsertTransactionPayloadLikeProduction(*collectData.payload);
                }
            });
        }

    private:
        void InsertRegistryLikeProduction(const set<string>& strings, int& lastRunResult)
        {
            if (strings.empty())
                return;

            auto& stmt = Sql(R"sql(
                insert or ignore into Registry (String)
                values (?)
            )sql");

            for (const auto& str : strings)
                lastRunResult = stmt.Bind(str).Run();
        }

        void InsertRegistryListsLikeProduction(const set<string>& lists)
        {
            if (lists.empty())
                return;

            auto& stmt = Sql(R"sql(
                insert or ignore into Registry (string)
                select value from json_each(?)
            )sql");

            for (const auto& list : lists)
                stmt.Bind(list).Run();
        }

        // The one extra statement of this variant: all block strings at once.
        // N index descents here replace the ~3 descents per single *use* of a
        // string below, and a string used k times is resolved once.
        map<string, int64_t> ResolveRegistryRowIds(const set<string>& strings)
        {
            map<string, int64_t> rowids;
            if (strings.empty())
                return rowids;

            const vector<string> ordered(strings.begin(), strings.end());

            Sql(R"sql(
                select String, RowId
                from Registry indexed by Registry_String
                where String in (select value from json_each(?))
            )sql")
            .Bind(JsonArrayOf(ordered))
            .Select([&rowids](Cursor& cursor)
            {
                while (cursor.Step()) {
                    if (auto[ok, value] = cursor.TryGetColumnString(0); ok) {
                        if (auto[ok2, rowId] = cursor.TryGetColumnInt64(1); ok2)
                            rowids.emplace(value, rowId);
                    }
                }
            });

            return rowids;
        }

        // Model, one run per tx like production - but RegIds come from the map.
        // The anti-join keeps its exact production form (`a.RowId = h.TxId`,
        // here bound directly).
        void InsertTransactionModel(const CollectData& collectData, const map<string, int64_t>& rowids,
            int64_t txRowId)
        {
            const auto& txContextData = collectData.txContextData;

            Sql(R"sql(
                insert or fail into
                    Transactions (
                        RowId,
                        Type,
                        Time,
                        Int1,
                        RegId1,
                        RegId2,
                        RegId3,
                        RegId4,
                        RegId5
                    )
                select
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?
                where
                    not exists(
                        select
                            1
                        from
                            Transactions a
                        where
                            a.RowId = ?
                    )
            )sql")
            .Bind(
                txRowId,
                (int)*collectData.ptx->GetType(),
                collectData.ptx->GetTime(),
                txContextData.int1,
                ResolveRowId(rowids, txContextData.string1),
                ResolveRowId(rowids, txContextData.string2),
                ResolveRowId(rowids, txContextData.string3),
                ResolveRowId(rowids, txContextData.string4),
                ResolveRowId(rowids, txContextData.string5),
                txRowId)
            .Run();
        }

        // One run per input like production; the two Registry subselects become
        // two bound integers. The anti-join keeps the production `=` semantics,
        // including the NULL-never-matches behaviour for spent inputs.
        void InsertTransactionInputs(const vector<TransactionInput>& inputs, const map<string, int64_t>& rowids)
        {
            auto& stmt = Sql(R"sql(
                insert or fail into TxInputs
                (
                    SpentTxId,
                    TxId,
                    Number
                )
                select
                    ?,
                    ?,
                    ?
                where
                    not exists (
                        select 1
                        from TxInputs i
                        where
                            i.SpentTxId = ? and
                            i.TxId = ? and
                            i.Number = ?
                    )
            )sql");

            for (const auto& input : inputs)
            {
                stmt.Bind(
                    ResolveRowId(rowids, input.GetSpentTxHash()),
                    ResolveRowId(rowids, input.GetTxHash()),
                    input.GetNumber(),
                    ResolveRowId(rowids, input.GetSpentTxHash()),
                    ResolveRowId(rowids, input.GetTxHash()),
                    input.GetNumber()
                ).Run();
            }
        }

        // One run per output like production; the vTx CTE (Registry descent +
        // Transactions PK probe, per output) collapses to the tx rowid already
        // known from the model step.
        void InsertTransactionOutputs(const vector<TransactionOutput>& outputs, const map<string, int64_t>& rowids,
            int64_t txRowId)
        {
            auto& stmt = Sql(R"sql(
                insert or fail into
                    TxOutputs (
                        TxId,
                        Number,
                        AddressId,
                        Value,
                        ScriptPubKeyId
                    )
                select
                    ?,
                    ?,
                    ?,
                    ?,
                    ?
                where
                    not exists(
                        select
                        1
                    from
                        TxOutputs indexed by TxOutputs_TxId_Number_AddressId
                    where
                        TxId = ? and
                        Number = ?
                    )
            )sql");

            for (const auto& output : outputs)
            {
                stmt.Bind(
                    txRowId,
                    output.GetNumber(),
                    ResolveRowId(rowids, output.GetAddressHash()),
                    output.GetValue(),
                    ResolveRowId(rowids, output.GetScriptPubKey()),
                    txRowId,
                    output.GetNumber()
                ).Run();
            }
        }

        // Verbatim production statements for the two paths the samples do not
        // contain at these heights (Payload/Lists): this variant must not
        // change them, and they stay exercised by the equivalence dumps.
        void InsertListLikeProduction(const string& list, const string& txHash)
        {
            Sql(R"sql(
                with
                    t as (
                        select r.RowId from Registry r where r.String = ?
                    )
                insert or ignore into Lists (TxId, OrderIndex, RegId)
                select * from
                    (select t.RowId from t),
                    (
                        select
                            key,
                            (select RowId from Registry where String = value)
                        from json_each(?)
                    )
            )sql")
            .Bind(txHash, list)
            .Run();
        }

        void InsertTransactionPayloadLikeProduction(const Payload& payload)
        {
            Sql(R"sql(
                with
                    tx as (
                        select RowId from vTx where Hash = ?
                    )

                insert or fail into
                    Payload (
                        TxId,
                        String1,
                        String2,
                        String3,
                        String4,
                        String5,
                        String6,
                        String7,
                        Int1
                    )
                select
                    tx.RowId,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?
                from tx
                where
                    not exists(
                        select 1 from Payload p where p.TxId = tx.RowId
                    )
            )sql").Bind(
                payload.GetTxHash(),
                payload.GetString1(),
                payload.GetString2(),
                payload.GetString3(),
                payload.GetString4(),
                payload.GetString5(),
                payload.GetString6(),
                payload.GetString7(),
                payload.GetInt1()
            ).Run();
        }
    };

    // ---------------------------------------------------------------- fixture

    struct InsertBatchFixture : public TestingSetup
    {
        InsertBatchFixture() : TestingSetup(CBaseChainParams::REGTEST, {}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_insert_shape_equiv, InsertBatchFixture)

    // The candidate writer must produce the identical database, rowid included.
    BOOST_AUTO_TEST_CASE(batched_writer_matches_production)
    {
        vector<string> problems;
        const auto path = SamplesPath("POCKETDB_INSERT_SAMPLES_SMALL", "pocketdb_insert_samples_small.txt");
        if (path.empty()) {
            BOOST_TEST_MESSAGE("no sample file - skipping insert-shape equivalence");
            return;
        }

        const auto samples = LoadSamples(path, problems);
        BOOST_REQUIRE_MESSAGE(!samples.empty(), "no usable samples in " + path.string());
        if (!problems.empty())
            BOOST_TEST_MESSAGE("sample problems: " + boost::algorithm::join(problems, "; "));

        const fs::path base = GetDataDir() / "insert_shape";
        fs::remove_all(base);
        ScratchDb prodDb(base, "prod");
        ScratchDb batchDb(base, "batch");

        TransactionRepository prodRepo(*prodDb.db, false);
        BatchWriter batchWriter(*batchDb.db);

        for (const auto& sample : samples) {
            PocketBlock prodBlock = sample.pocketBlock;
            PocketBlock batchBlock = sample.pocketBlock;

            prodRepo.InsertTransactions(prodBlock);
            batchWriter.Insert(batchBlock);
        }

        const auto prodDump = DumpDb(*prodDb.db);
        const auto batchDump = DumpDb(*batchDb.db);

        // Guard against a vacuous pass: both dumps empty would compare equal.
        const auto prodCounts = RowCounts(*prodDb.db);
        for (const auto& [table, count] : prodCounts)
            BOOST_TEST_MESSAGE("production " << table << "=" << count);
        BOOST_REQUIRE(prodCounts.at("Registry") > 0);
        BOOST_REQUIRE(prodCounts.at("Transactions") > 0);
        BOOST_REQUIRE(prodCounts.at("TxInputs") > 0);
        BOOST_REQUIRE(prodCounts.at("TxOutputs") > 0);

        BOOST_CHECK_EQUAL(prodDump.size(), batchDump.size());
        if (prodDump.size() != batchDump.size()) {
            auto batchCounts = RowCounts(*batchDb.db);
            for (const auto& table : DumpedTables())
                BOOST_TEST_MESSAGE(table << ": prod=" << prodCounts.at(table) << " batch=" << batchCounts[table]);
        } else {
            for (size_t i = 0; i < prodDump.size(); i++) {
                if (prodDump[i] != batchDump[i]) {
                    BOOST_ERROR("first row difference at dump line " << i
                        << "\n  production: " << prodDump[i]
                        << "\n  batched:    " << batchDump[i]);
                    break;
                }
            }
        }
    }

    // Replaying the same blocks a second time exercises the anti-joins
    // (`not exists`) and the `insert or ignore` paths: both writers must still
    // agree, and neither may add or change rows on the second pass.
    BOOST_AUTO_TEST_CASE(batched_writer_matches_production_on_replay)
    {
        vector<string> problems;
        const auto path = SamplesPath("POCKETDB_INSERT_SAMPLES_SMALL", "pocketdb_insert_samples_small.txt");
        if (path.empty()) {
            BOOST_TEST_MESSAGE("no sample file - skipping insert-shape replay");
            return;
        }

        const auto samples = LoadSamples(path, problems);
        BOOST_REQUIRE(!samples.empty());

        const fs::path base = GetDataDir() / "insert_shape_replay";
        fs::remove_all(base);
        ScratchDb prodDb(base, "prod");
        ScratchDb batchDb(base, "batch");

        TransactionRepository prodRepo(*prodDb.db, false);
        BatchWriter batchWriter(*batchDb.db);

        vector<string> prevDump;

        for (int pass = 0; pass < 2; pass++) {
            for (const auto& sample : samples) {
                PocketBlock prodBlock = sample.pocketBlock;
                PocketBlock batchBlock = sample.pocketBlock;

                prodRepo.InsertTransactions(prodBlock);
                batchWriter.Insert(batchBlock);
            }

            const auto prodDump = DumpDb(*prodDb.db);
            const auto batchDump = DumpDb(*batchDb.db);

            // Production vs. batched, same pass.
            BOOST_CHECK_EQUAL(prodDump.size(), batchDump.size());
            BOOST_CHECK_EQUAL_COLLECTIONS(prodDump.begin(), prodDump.end(), batchDump.begin(), batchDump.end());

            // Pass 1 must not have changed anything at all: the `not exists`
            // guards and `insert or ignore` have to swallow the whole replay.
            if (pass == 1) {
                BOOST_CHECK_EQUAL(prevDump.size(), prodDump.size());
                BOOST_CHECK_EQUAL_COLLECTIONS(prevDump.begin(), prevDump.end(), prodDump.begin(), prodDump.end());

                const auto counts = RowCounts(*prodDb.db);
                BOOST_TEST_MESSAGE("after replay production rows: Registry=" << counts.at("Registry")
                    << " Transactions=" << counts.at("Transactions")
                    << " TxInputs=" << counts.at("TxInputs")
                    << " TxOutputs=" << counts.at("TxOutputs")
                    << " Payload=" << counts.at("Payload")
                    << " Lists=" << counts.at("Lists"));
                BOOST_REQUIRE(counts.at("Registry") > 0);
                BOOST_REQUIRE(counts.at("Transactions") > 0);
            }

            prevDump = prodDump;
        }
    }

    // The rowid-resolution writer must also produce the identical database,
    // and must stay identical when the same blocks are replayed (rowids come
    // from a map built after interning, so the second pass - where every
    // string already exists - is the interesting one).
    BOOST_AUTO_TEST_CASE(rowid_writer_matches_production)
    {
        vector<string> problems;
        const auto path = SamplesPath("POCKETDB_INSERT_SAMPLES_SMALL", "pocketdb_insert_samples_small.txt");
        if (path.empty()) {
            BOOST_TEST_MESSAGE("no sample file - skipping rowid-writer equivalence");
            return;
        }

        const auto samples = LoadSamples(path, problems);
        BOOST_REQUIRE_MESSAGE(!samples.empty(), "no usable samples in " + path.string());
        if (!problems.empty())
            BOOST_TEST_MESSAGE("sample problems: " + boost::algorithm::join(problems, "; "));

        const fs::path base = GetDataDir() / "insert_rowid";
        fs::remove_all(base);
        ScratchDb prodDb(base, "prod");
        ScratchDb rowidDb(base, "rowid");

        TransactionRepository prodRepo(*prodDb.db, false);
        RowidWriter rowidWriter(*rowidDb.db);

        for (int pass = 0; pass < 2; pass++) {
            for (const auto& sample : samples) {
                PocketBlock prodBlock = sample.pocketBlock;
                PocketBlock rowidBlock = sample.pocketBlock;

                prodRepo.InsertTransactions(prodBlock);
                rowidWriter.Insert(rowidBlock);
            }

            const auto prodDump = DumpDb(*prodDb.db);
            const auto rowidDump = DumpDb(*rowidDb.db);

            BOOST_CHECK_EQUAL(prodDump.size(), rowidDump.size());
            if (prodDump.size() != rowidDump.size()) {
                auto rowidCounts = RowCounts(*rowidDb.db);
                auto prodCounts = RowCounts(*prodDb.db);
                for (const auto& table : DumpedTables())
                    BOOST_TEST_MESSAGE(table << ": prod=" << prodCounts[table] << " rowid=" << rowidCounts[table]);
                continue;
            }

            for (size_t i = 0; i < prodDump.size(); i++) {
                if (prodDump[i] != rowidDump[i]) {
                    BOOST_ERROR("pass " << pass << " first row difference at dump line " << i
                        << "\n  production: " << prodDump[i]
                        << "\n  rowid:      " << rowidDump[i]);
                    break;
                }
            }
        }

        const auto counts = RowCounts(*prodDb.db);
        BOOST_TEST_MESSAGE("rowid-equivalence rows: Registry=" << counts.at("Registry")
            << " Transactions=" << counts.at("Transactions")
            << " TxInputs=" << counts.at("TxInputs")
            << " TxOutputs=" << counts.at("TxOutputs")
            << " Payload=" << counts.at("Payload")
            << " Lists=" << counts.at("Lists"));
        BOOST_REQUIRE(counts.at("Registry") > 0);
        BOOST_REQUIRE(counts.at("Transactions") > 0);
        BOOST_REQUIRE(counts.at("TxInputs") > 0);
        BOOST_REQUIRE(counts.at("TxOutputs") > 0);
    }

    BOOST_AUTO_TEST_SUITE_END()

    // ---------------------------------------------------------------- bench
    // Offline micro-benchmark: replays captured payloads through each writer
    // with a fresh database per round. Only runs when POCKETDB_INSERT_SAMPLES
    // points at a sample file, so it never slows the normal suite down.
    //
    //   POCKETDB_INSERT_SAMPLES   sample file (required to run)
    //   POCKETDB_INSERT_ROUNDS    rounds per variant (default 1)
    //   POCKETDB_INSERT_VARIANTS  comma list: prod,batch,rowid (default all)
    //   POCKETDB_INSERT_PREPOP    Registry rows to pre-insert per fresh DB
    //                             (index depth like a synced node; pairs with
    //                             rounds=1)

    struct InsertBenchFixture : public TestingSetup
    {
        InsertBenchFixture() : TestingSetup(CBaseChainParams::REGTEST, {}) {}
    };

    BOOST_FIXTURE_TEST_SUITE(pocketdb_insert_bench, InsertBenchFixture)

    BOOST_AUTO_TEST_CASE(insert_shape_benchmark)
    {
        const char* env = getenv("POCKETDB_INSERT_SAMPLES");
        if (!env || !*env) {
            BOOST_TEST_MESSAGE("POCKETDB_INSERT_SAMPLES not set - skipping insert benchmark");
            return;
        }

        vector<string> problems;
        auto samples = LoadSamples(env, problems);
        BOOST_REQUIRE_MESSAGE(!samples.empty(), "no usable samples in " + string(env));
        if (!problems.empty())
            BOOST_TEST_MESSAGE("sample problems: " + boost::algorithm::join(problems, "; "));

        const char* roundsEnv = getenv("POCKETDB_INSERT_ROUNDS");
        const int rounds = max(1, roundsEnv ? atoi(roundsEnv) : 1);
        const char* variantsEnv = getenv("POCKETDB_INSERT_VARIANTS");
        const string variants = (variantsEnv && *variantsEnv) ? variantsEnv : "prod,batch,rowid";
        const char* dropEnv = getenv("POCKETDB_INSERT_DROP_INDEXES");
        const string dropIndexes = (dropEnv && *dropEnv) ? dropEnv : "";
        const char* prepopEnv = getenv("POCKETDB_INSERT_PREPOP");
        const size_t prepop = prepopEnv ? (size_t)atoll(prepopEnv) : 0;

        size_t txCount = 0;
        size_t inputCount = 0;
        size_t outputCount = 0;
        // Statement runs per block, the quantity the batched shape is trying to
        // cut. Computed from the same pre-pass the writers use, so it is exact
        // for the current code: production runs one statement per Registry
        // string, per list string, and per tx (model) / input / output /
        // payload; the batched writer runs one per block for the Registry and
        // the lists, and one per tx for inputs and outputs.
        size_t prodRuns = 0;
        size_t batchRuns = 0;
        // The rowid writer changes the *work per run* (Registry/vTx descents
        // replaced by bound integers), not the run count: same runs as
        // production plus one resolution SELECT per block.
        size_t rowidRuns = 0;
        // Total distinct Registry strings over all blocks: each block's
        // resolution SELECT costs this many Registry descents, and every
        // production per-row use of a repeated string re-descends instead.
        size_t distinctStrings = 0;
        // What the sample actually contains: Payload/Lists rows and the tx type
        // histogram. This decides which of the six per-tx statements the sync
        // path really runs at these heights.
        size_t payloadRows = 0;
        size_t listRows = 0;
        map<int, size_t> typeHist;
        for (const auto& sample : samples) {
            txCount += sample.pocketBlock.size();
            for (const auto& ptx : sample.pocketBlock) {
                inputCount += ptx->Inputs().size();
                outputCount += ptx->OutputsConst().size();
                typeHist[(int)*ptx->GetType()]++;
            }

            vector<CollectData> rows;
            for (const auto& ptx : sample.pocketBlock) {
                if (auto collectData = TransactionRepository::ModelToCollectDataRow(ptx); collectData)
                    rows.emplace_back(move(*collectData));
            }
            auto[strings, lists] = TransactionRepository::CollectRegistryStrings(rows);

            prodRuns += strings.size() + lists.size();
            batchRuns += (strings.empty() ? 0 : 1) + (lists.empty() ? 0 : 1);
            rowidRuns += strings.size() + lists.size() + (strings.empty() ? 0 : 1);
            distinctStrings += strings.size();
            for (const auto& row : rows) {
                prodRuns += 1 + (row.inputs.size()) + (row.outputs.size())
                    + (row.txContextData.list ? 1 : 0) + (row.payload ? 1 : 0);
                batchRuns += 1 + (row.inputs.empty() ? 0 : 1) + (row.outputs.empty() ? 0 : 1)
                    + (row.txContextData.list ? 1 : 0) + (row.payload ? 1 : 0);
                rowidRuns += 1 + (row.inputs.size()) + (row.outputs.size())
                    + (row.txContextData.list ? 1 : 0) + (row.payload ? 1 : 0);
                payloadRows += row.payload ? 1 : 0;
                listRows += row.txContextData.list ? 1 : 0;
            }
        }
        {
            string hist;
            for (const auto& [type, count] : typeHist)
                hist += to_string(type) + ":" + to_string(count) + " ";
            BOOST_TEST_MESSAGE("tx types: " << hist << " payload txs=" << payloadRows
                << " list txs=" << listRows);
        }
        BOOST_TEST_MESSAGE("samples=" << samples.size() << " txs=" << txCount
            << " inputs=" << inputCount << " outputs=" << outputCount
            << " statement runs: prod=" << prodRuns << " batch=" << batchRuns
            << " rowid=" << rowidRuns
            << " (batch " << (double)prodRuns / (double)max<size_t>(batchRuns, 1) << "x)");
        BOOST_TEST_MESSAGE("per block: txs=" << (double)txCount / (double)samples.size()
            << " inputs=" << (double)inputCount / (double)samples.size()
            << " outputs=" << (double)outputCount / (double)samples.size()
            << " distinct registry strings=" << (double)distinctStrings / (double)samples.size()
            << " prod runs=" << (double)prodRuns / (double)samples.size()
            << " batch runs=" << (double)batchRuns / (double)samples.size()
            << " rowid runs=" << (double)rowidRuns / (double)samples.size());

        for (const string variant : { "prod", "batch", "rowid" }) {
            if (variants.find(variant) == string::npos)
                continue;

            vector<double> perBlockUs;
            map<string, size_t> counts;

            for (int round = 0; round < rounds; round++) {
                const fs::path base = GetDataDir() / ("insert_bench_" + variant);
                fs::remove_all(base);
                ScratchDb scratch(base, "bench");
                DropSchemaIndexes(*scratch.db, dropIndexes);
                if (prepop > 0)
                    PrePopulateRegistry(*scratch.db, prepop);

                unique_ptr<TransactionRepository> prodRepo;
                unique_ptr<BatchWriter> batchWriter;
                unique_ptr<RowidWriter> rowidWriter;
                if (variant == "prod")
                    prodRepo = make_unique<TransactionRepository>(*scratch.db, false);
                else if (variant == "batch")
                    batchWriter = make_unique<BatchWriter>(*scratch.db);
                else
                    rowidWriter = make_unique<RowidWriter>(*scratch.db);

                for (const auto& sample : samples) {
                    PocketBlock block = sample.pocketBlock;

                    const auto t0 = chrono::steady_clock::now();
                    if (variant == "prod")
                        prodRepo->InsertTransactions(block);
                    else if (variant == "batch")
                        batchWriter->Insert(block);
                    else
                        rowidWriter->Insert(block);
                    const auto t1 = chrono::steady_clock::now();

                    perBlockUs.push_back(chrono::duration<double, micro>(t1 - t0).count());
                }

                counts = RowCounts(*scratch.db);
            }

            sort(perBlockUs.begin(), perBlockUs.end());
            const double total = accumulate(perBlockUs.begin(), perBlockUs.end(), 0.0);
            const size_t n = perBlockUs.size();
            const string countsText = [&]() {
                string s;
                for (const auto& [table, count] : counts)
                    s += table + "=" + to_string(count) + " ";
                return s;
            }();

            BOOST_TEST_MESSAGE(variant << ": blocks=" << n
                << " total=" << total / 1000.0 << "ms"
                << " mean=" << total / (double)n << "us"
                << " median=" << perBlockUs[n / 2] << "us"
                << " p95=" << perBlockUs[(size_t)((double)n * 0.95)] << "us"
                << " max=" << perBlockUs.back() << "us  [" << countsText << "]");
        }
    }

    BOOST_AUTO_TEST_SUITE_END()
}
