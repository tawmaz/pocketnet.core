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
#include "pocketdb/SQLiteError.h"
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
    // The depth is thread-local, because the guard it belongs to is a stack object
    // of the calling thread, and per connection, because that is what it describes:
    // an outer transaction is a property of a SQLiteDatabase, not of a thread.
    // Keying it on the thread alone made a repository bound to a *different*
    // connection join an outer transaction it was not part of - skipping both its
    // own begin/commit and its own m_connection_mutex, on a connection nobody had
    // locked. Only the sync-path threads ever open an outer transaction, and
    // read-only callers always take the normal path.
    // Defined in BaseRepository.cpp — must be extern + single definition rather
    // than inline thread_local: mingw-w64 GCC emits a per-TU "TLS init function"
    // for dynamic-initialized inline thread_local variables, and they collide
    // with multiple definitions at link time when this header lands in several
    // static archives (pocketcoind.exe). Per-thread semantics are identical.
    extern thread_local std::unordered_map<const SQLiteDatabase*, int> g_outer_tx_depth;

    // Whether this thread is inside an outer transaction on this connection.
    inline bool InOuterTransaction(const SQLiteDatabase& db)
    {
        const auto entry = g_outer_tx_depth.find(&db);
        return entry != g_outer_tx_depth.end() && entry->second > 0;
    }

    // Whether this thread is inside an outer transaction on any connection. Held
    // open for callers that only want to know that batching is in progress; the
    // transaction itself is always per connection.
    inline bool InOuterTransaction()
    {
        for (const auto& entry : g_outer_tx_depth)
        {
            if (entry.second > 0)
                return true;
        }
        return false;
    }

    class OuterTransaction
    {
    public:
        // Joins an already-open outer transaction on this connection if one
        // exists. An outer transaction on a *different* connection is not joined:
        // that connection needs its own begin/commit and its own lock. Holding
        // outer transactions on two connections at once is allowed, as long as the
        // order in which the two are taken and released stays consistent between
        // code paths, or the two can deadlock each other.
        explicit OuterTransaction(SQLiteDatabase& db) : m_db(db), m_nested(false), m_committed(false)
        {
            if (InOuterTransaction(db))
            {
                m_nested = true;
                ++g_outer_tx_depth[&db];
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
            ++g_outer_tx_depth[&db];
        }

        ~OuterTransaction()
        {
            auto entry = g_outer_tx_depth.find(&m_db);
            if (entry != g_outer_tx_depth.end())
            {
                if (--entry->second <= 0)
                    g_outer_tx_depth.erase(entry);
            }

            if (m_nested)
                return;

            // Also covers a Commit() that threw: Commit() has already rolled the
            // work back by then, and AbortTransaction() on a connection whose
            // transaction is closed does nothing, so this is a no-op there.
            if (!m_committed)
                m_db.AbortTransaction();
        }

        // Commits the outer transaction.
        //
        // Throws when SQLite refused the COMMIT. The caller owns everything this
        // transaction carried - a block's social data, a whole web height - and a
        // refused COMMIT means none of it is durable: returning normally would
        // accept the block, or advance the web height, on top of a write that is
        // not there. The SQLite result code travels with the exception so the
        // indexing path can tell "the lock was busy, retry" from "reject".
        void Commit()
        {
            if (m_nested)
                return;   // nested: the outermost guard owns the commit

            if (m_db.CommitTransaction())
            {
                m_committed = true;
                return;
            }

            // CommitTransaction() deliberately keeps the connection on this path:
            // SQLite left the transaction open, and only its owning thread may roll
            // it back. Leaving it open would keep a write lock on the database and
            // pin the WAL against the -sqlwalcap checkpoint until something else
            // came along to notice, so roll it back before reporting the failure.
            const int code = m_db.LastTransactionError();
            const string reason = m_db.LastTransactionErrorMessage();

            m_db.AbortTransaction();

            throw SQLiteErrorException(code, strprintf("OuterTransaction: failed to commit transaction: %s",
                reason.empty() ? sqlite3_errstr(code) : reason));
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
            if (InOuterTransaction(m_database))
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
                {
                    // Carry the SQLite result code: a refused COMMIT is the one
                    // failure here that says nothing about what SQLite thought it
                    // was doing, and it decides whether the caller may retry.
                    throw JSONError(500, strprintf("%s: can't commit transaction (sqlite %d: %s)\n", func,
                        m_database.LastTransactionError(), m_database.LastTransactionErrorMessage()));
                }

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
            if (InOuterTransaction(m_database))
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
                {
                    // Carry the SQLite result code: a refused COMMIT is the one
                    // failure here that says nothing about what SQLite thought it
                    // was doing, and it decides whether the caller may retry.
                    throw JSONError(500, strprintf("%s: can't commit transaction (sqlite %d: %s)\n", func,
                        m_database.LastTransactionError(), m_database.LastTransactionErrorMessage()));
                }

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