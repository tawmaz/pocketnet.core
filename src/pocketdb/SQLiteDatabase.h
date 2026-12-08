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

        bool BulkExecute(string sql);
        string GetPragmaValue(const string& pragmaName);
        size_t GetWalFileSize() const;
        void runCheckpoint(const char* reason);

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

        bool BeginTransaction();

        bool CommitTransaction();

        bool AbortTransaction();

        void InterruptQuery();

        void DetachDatabase(const string& dbName);
        void AttachDatabase(const string& dbName);

        void RebuildIndexes();

        // Called after every committed transaction on a write connection.
        // Runs the explicit WAL checkpoint when the WAL file reaches the
        // configured cap. Read-only connections are a no-op.
        void maybeCheckpoint();
    };

    typedef shared_ptr<SQLiteDatabase> SQLiteDatabaseRef;

} // namespace PocketDb

#endif // POCKETDB_SQLITEDATABASE_H
