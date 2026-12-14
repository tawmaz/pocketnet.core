// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_SQLITEDATABASE_H
#define POCKETDB_SQLITEDATABASE_H

#include "logging.h"
#include "sync.h"
#include "tinyformat.h"
#include "fs.h"

#include <sqlite3.h>
#include <atomic>
#include <functional>
#include <iostream>
#include <thread>

#include "pocketdb/migrations/base.h"
#include "pocketdb/migrations/main.h"
#include "pocketdb/migrations/web.h"

namespace PocketDb
{
    using namespace std;

    void InitSQLite(fs::path path);

    void MaybeMigrate0_22(const fs::path& pocketPath);

    // How the primary database ("main") is opened. Attached databases inherit
    // the corresponding flags.
    enum class OpenMode
    {
        // Plain path + SQLITE_OPEN_READWRITE|CREATE: fully read-write.
        ReadWriteMain,
        // Plain path + SQLITE_OPEN_READONLY: fully read-only (HTTP workers).
        ReadOnlyMain,
        // URI "file:<path>?mode=ro" with SQLITE_OPEN_READWRITE: the main
        // database opens read-only, but attached databases stay writable.
        // Used by the WebPostProcessor worker, which only reads main and
        // writes the attached web database. This keeps its write lock off
        // the main database so it never blocks the chain indexing path.
        ReadOnlyMainWritableAttached
    };

    class SQLiteDatabase
    {
    private:
        PocketDbMigrationRef m_db_migration;
        string m_file_path;
        string m_db_path;
        bool isReadOnlyConnect;
        OpenMode m_openMode;

        // Deferred WAL checkpoint support (see Init / maybeCheckpoint).
        // The built-in per-commit autocheckpoint is disabled and the WAL is
        // checkpointed explicitly whenever its file reaches m_wal_cap_bytes.
        // A value of 0 leaves the built-in per-commit behavior untouched.
        size_t m_wal_cap_bytes{0};

        // Shared across instances: true while the background flusher is
        // alive and therefore the sole cap-checkpoint actor.
        static std::atomic<bool> m_bg_checkpoint_owner;

        bool BulkExecute(string sql);
        string GetPragmaValue(const string& pragmaName);

        // The thread that currently owns m_connection_mutex, following the
        // BeginTransaction() contract. Only the four transaction helpers touch
        // it, so it never disagrees with the mutex. It is atomic because the
        // helpers that read it (Commit/Abort) cannot take the mutex first -
        // that is exactly the case they have to detect.
        std::atomic<std::thread::id> m_tx_owner{std::thread::id{}};
        int m_last_tx_error{SQLITE_OK};
        std::string m_last_tx_error_message;

        void ReleaseConnectionLock();

    public:
        sqlite3* m_db{nullptr};
        mutex m_connection_mutex;

        explicit SQLiteDatabase(bool readOnly);
        explicit SQLiteDatabase(OpenMode openMode);

        bool IsReadOnly() const;

        void Init(const std::string& dbBasePath, const string& dbName, const PocketDbMigrationRef& migration = nullptr, bool drop = false);

        void CreateStructure(bool includeIndexes = true);

        void DropIndexes();

        void Cleanup() noexcept;
        
        /* void InitMigration(bool& cleanMempool); */

        void Close();

        // Transaction helpers. They own m_connection_mutex:
        //
        //   BeginTransaction() locks m_connection_mutex and keeps it locked when
        //   it returns true - the calling thread owns the connection until it
        //   commits or rolls back. It also keeps the lock when it returns false
        //   because the connection is already inside a transaction: that
        //   transaction belongs to this thread and only Commit/Abort may close
        //   it. In every other failure (closed connection, failed BEGIN) it
        //   returns false with the lock released, so the caller owns nothing and
        //   does not have to (and must not) roll back.
        //
        //   CommitTransaction()/AbortTransaction() commit or roll back and
        //   release the lock if - and only if - this thread owns it. They are
        //   safe to call unconditionally from error paths.
        //
        //   CommitTransaction() keeps the lock when the COMMIT itself failed,
        //   because SQLite leaves the transaction open in that case: the
        //   connection still belongs to this thread and the work still has to be
        //   rolled back, which only its owner may do. A caller that sees false
        //   must therefore call AbortTransaction() (or throw and let a guard do
        //   it); ignoring false here would leave a write transaction open - and
        //   the connection locked - for the rest of the process.
        bool BeginTransaction();

        bool CommitTransaction();

        bool AbortTransaction();

        // SQLite result code and message of the last failed transaction
        // statement (BEGIN/COMMIT/ROLLBACK). Reset by BeginTransaction().
        int LastTransactionError() const { return m_last_tx_error; }
        std::string LastTransactionErrorMessage() const { return m_last_tx_error_message; }

        void InterruptQuery();

        void DetachDatabase(const string& dbName);
        void AttachDatabase(const string& dbName);

        // True when dbName is one of the schemas visible on this connection
        // ("main" plus whatever is attached). Public so the S6a topology tests
        // can assert the topology through the class API, and so that
        // DetachDatabase's "not attached -> no-op" case is observable.
        bool IsSchemaAttached(const string& dbName) const;

        // Runs fn() with dbName attached, then always detaches (also when fn()
        // throws). For the rare code paths that need an attached database on a
        // connection that otherwise must stay scoped to its own file - e.g.
        // the legacy search-index migration on the main write connection
        // (sync-perf S6a: the write connection carries no permanent `web`
        // attach so its transactions can never lock the web file).
        void WithAttached(const string& dbName, const std::function<void()>& fn);

        void RebuildIndexes();

        // Called after every committed transaction on a write connection.
        // Runs the explicit WAL checkpoint when the WAL file reaches the
        // configured cap. Read-only connections are a no-op, and so are all
        // connections while a background flusher (-sqlwalflush) is alive:
        // the flusher is then the sole checkpoint source.
        void maybeCheckpoint();

        // Total WAL size in bytes over the main database and every attached
        // database. Public for the background flush thread (WalController),
        // which uses it to decide when the WAL is big enough to checkpoint.
        size_t GetWalFileSize() const;

        // Checkpoint the WAL (TRUNCATE mode, with a PASSIVE fallback when a
        // reader holds the WAL open) and log the result under `reason`. Used
        // by the commit-path cap (maybeCheckpoint), by Close(), and by the
        // background flush thread (WalController, reason "bg").
        void runCheckpoint(const char* reason);

        // Sole-source checkpoint ownership (-sqlwalflush): while the
        // background flush thread is alive it is the ONLY actor running
        // cap-triggered checkpoints; the commit path then skips
        // maybeCheckpoint() entirely. The background thread sets this flag
        // once its connection is open and clears it on exit, so the inline
        // cap checkpoint remains the fallback whenever no flusher is
        // running (and the two never race - the 2026-12-12 revert lesson).
        static void SetBackgroundCheckpointOwner(bool active);
        static bool IsBackgroundCheckpointOwner();
    };

    typedef shared_ptr<SQLiteDatabase> SQLiteDatabaseRef;

} // namespace PocketDb

#endif // POCKETDB_SQLITEDATABASE_H
