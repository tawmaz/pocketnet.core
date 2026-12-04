// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_BASEREPOSITORY_H
#define POCKETDB_BASEREPOSITORY_H

#include <utility>
#include <util/system.h>
#include <unordered_map>
#include <boost/algorithm/string/replace.hpp>

#include "shutdown.h"
#include "pocketdb/SQLiteDatabase.h"
#include "pocketdb/helpers/TransactionHelper.h"
#include "pocketdb/stmt.h"

namespace PocketDb
{
    using namespace std;
    using namespace PocketHelpers;

    // ----------------------------------------------------------------------------
    // Nested outer-transaction support
    //
    // An outer caller (e.g. PocketServices::ChainPostProcessing::Index or the
    // WebPostProcessor worker) opens a single outer transaction over many
    // repository calls. Nested SqlTransaction calls then skip their own
    // begin/commit/mutex and simply run their work, letting any exception
    // propagate to the outer caller which owns the transaction and aborts it on
    // failure (this also guarantees exactly one fsync per block/height).
    //
    // g_outer_tx_depth is thread-local: the PocketDb write-side is accessed from
    // a small number of threads (chain connect, WebPostProcessor, the
    // Pocketnet-RPC worker threads) and only the sync-path threads ever open an
    // outer transaction. Read-only callers always take the normal path.
    inline thread_local int g_outer_tx_depth = 0;

    inline bool InOuterTransaction()
    {
        return g_outer_tx_depth > 0;
    }

    class OuterTransaction
    {
    public:
        // Joins an already-open outer transaction on this thread if one exists.
        explicit OuterTransaction(SQLiteDatabase& db) : m_db(db), m_nested(false), m_committed(false)
        {
            if (g_outer_tx_depth > 0)
            {
                m_nested = true;
                g_outer_tx_depth++;
                return;
            }
            if (!m_db.BeginTransaction())
            {
                // BeginTransaction failed while holding the connection mutex.
                // Defensively roll back any pre-existing transaction and release
                // the lock before throwing.
                m_db.AbortTransaction();
                throw std::runtime_error("OuterTransaction: failed to begin transaction");
            }
            g_outer_tx_depth++;
        }

        ~OuterTransaction()
        {
            if (m_nested)
            {
                g_outer_tx_depth--;
                return;
            }
            if (!m_committed)
                m_db.AbortTransaction();
            g_outer_tx_depth--;
        }

        // Normal path: commit the outer transaction. Must not throw.
        void Commit()
        {
            if (m_nested)
                return;   // nested: the outermost guard owns the commit
            m_db.CommitTransaction();
            m_committed = true;
        }

    private:
        SQLiteDatabase& m_db;
        bool m_nested;
        bool m_committed;
    };

    struct Pagination {
        int TopHeight;
        int PageStart;
        int PageSize;
        string OrderBy;
        bool OrderDesc;
    };

    class BaseRepository
    {
    private:
        unordered_map<string, shared_ptr<Stmt>> _statements;

    protected:
        SQLiteDatabase& m_database;
        bool m_timeouted;

        string EscapeValue(string value);

        UniValue JSONError(int code, const string& message)
        {
            UniValue error(UniValue::VOBJ);
            error.pushKV("code", code);
            error.pushKV("message", message);
            return error;
        }

        // General method for SQL operations
        // Locked with shutdownMutex
        // When called inside an outer transaction, the work runs without its own
        // transaction: the outer caller owns begin/commit/mutex/abort.
        template<typename T>
        void SqlTransaction(const string& func, T execute)
        {
            if (InOuterTransaction())
            {
                execute();
                return;
            }
            try
            {
                int64_t nTime1 = GetTimeMicros();

                if (!m_database.BeginTransaction())
                    throw JSONError(500, strprintf("%s: can't begin transaction\n", func));

                execute();
                
                if (!m_database.CommitTransaction())
                    throw JSONError(500, strprintf("%s: can't commit transaction\n", func));

                int64_t nTime2 = GetTimeMicros();

                BenchLog(func, 0.001 * (nTime2 - nTime1));
            }
            catch (const UniValue& objError)
            {
                m_database.AbortTransaction();
                throw JSONError(500, objError.write());
            }
            catch (const exception& ex)
            {
                m_database.AbortTransaction();
                throw JSONError(500, ex.what());
            }
        }

        // General method for SQL operations with splitted prepare and excute parts
        // Locked with shutdownMutex
        // Timeouted for ReadOnly connections
        void SqlTransaction(const string& func, const function<Stmt&()>& prepare, const function<void(Stmt&)>& execute)
        {
            if (InOuterTransaction())
            {
                execute(prepare());
                return;
            }
            try
            {
                bool timeouted = false;
                int64_t nTime1 = GetTimeMicros();

                if (!m_database.BeginTransaction())
                    throw JSONError(500, strprintf("%s: can't begin transaction\n", func));

                // Prepare transaction binds
                auto& stmt = prepare();

                LogPrint(BCLog::SQLQUERY, "Sql query `%s`:\n%s\n", func, stmt.Log());

                // We are running SQL logic with timeout only for read-only connections
                if (m_timeouted)
                {
                    auto timeoutValue = chrono::seconds(gArgs.GetArg("-sqltimeout", 10));

                    run_with_timeout(
                        [&]()
                        {
                            execute(stmt);
                        },
                        timeoutValue,
                        [&]()
                        {
                            m_database.InterruptQuery();
                            LogPrint(BCLog::WARN, "`%s` failed with execute timeout:\n%s\n", func, stmt.Log());
                            timeouted = true;
                        }
                    );
                }
                else
                {
                    execute(stmt);
                }
                
                if (!m_database.CommitTransaction())
                    throw JSONError(500, strprintf("%s: can't commit transaction\n", func));

                int64_t nTime2 = GetTimeMicros();
                BenchLog(func, 0.001 * (nTime2 - nTime1));

                if (m_timeouted && timeouted)
                    throw JSONError(408, func + ": sql request timeout");
            }
            catch (const UniValue& objError)
            {
                m_database.AbortTransaction();
                throw JSONError(500, objError.write());
            }
            catch (const exception& ex)
            {
                m_database.AbortTransaction();
                throw JSONError(500, ex.what());
            }
        }

        Stmt SqlSingleton(const string& sql);

        Stmt& Sql(const string& sql);

        void SetLastInsertRowId(int64_t value);

        int64_t GetLastInsertRowId();

        void BenchLog(const string& func, double time);

        string FormatSearchKeyword(const string& keyword);

    public:

        explicit BaseRepository(SQLiteDatabase& db, bool timeouted) : m_database(db), m_timeouted(timeouted)
        {
        }

        virtual ~BaseRepository() = default;

        virtual void Init() { }

        virtual void Destroy()
        {
            _statements.clear();
        }
    };
}

#endif //POCKETDB_BASEREPOSITORY_H