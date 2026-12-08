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
#include <iostream>

#include "pocketdb/migrations/base.h"
#include "pocketdb/migrations/main.h"
#include "pocketdb/migrations/web.h"

namespace PocketDb
{
    using namespace std;

    void InitSQLite(fs::path path);

    void MaybeMigrate0_22(const fs::path& pocketPath);

    class SQLiteDatabase
    {
    private:
        PocketDbMigrationRef m_db_migration;
        string m_file_path;
        string m_db_path;
        bool isReadOnlyConnect;

        // Deferred WAL checkpoint support (see Init / maybeCheckpoint).
        // m_checkpoint_batch is the number of commits after which an explicit
        // WAL checkpoint is performed (0/1 = keep the built-in per-commit
        // autocheckpoint, i.e. the historical behavior). m_checkpoint_counter
        // tracks commits since the last checkpoint. The hard cap on the WAL
        // file forces an early checkpoint so the WAL cannot grow without
        // bound (e.g. very slow storage).
        int m_checkpoint_batch{0};
        int m_checkpoint_counter{0};
        size_t m_wal_hard_cap_bytes{256 * 1024 * 1024};

        bool BulkExecute(string sql);
        string GetPragmaValue(const string& pragmaName);
        size_t GetWalFileSize() const;
        void runCheckpoint(const char* reason);

    public:
        sqlite3* m_db{nullptr};
        mutex m_connection_mutex;

        explicit SQLiteDatabase(bool readOnly);

        bool IsReadOnly() const;

        void Init(const std::string& dbBasePath, const string& dbName, const PocketDbMigrationRef& migration = nullptr, bool drop = false);

        void CreateStructure(bool includeIndexes = true);

        void DropIndexes();

        void Cleanup() noexcept;
        
        /* void InitMigration(bool& cleanMempool); */

        void Close();

        bool BeginTransaction();

        bool CommitTransaction();

        bool AbortTransaction();

        void InterruptQuery();

        void DetachDatabase(const string& dbName);
        void AttachDatabase(const string& dbName);

        void RebuildIndexes();

        // Called after every committed transaction on a write connection.
        // Runs the explicit WAL checkpoint when the configured batch size or
        // the hard WAL-size cap is reached. Read-only connections are a no-op.
        void maybeCheckpoint();
    };

    typedef shared_ptr<SQLiteDatabase> SQLiteDatabaseRef;

} // namespace PocketDb

#endif // POCKETDB_SQLITEDATABASE_H
