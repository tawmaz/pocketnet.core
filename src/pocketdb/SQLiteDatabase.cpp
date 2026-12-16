// Copyright (c) 2018-2022 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#include "pocketdb/SQLiteDatabase.h"
#include "pocketdb/SQLiteUri.h"
#include "pocketdb/SQLiteDurability.h"
#include "util/system.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <vector>
#include "pocketdb/pocketnet.h"
#include "util/translation.h"
#include "validation.h"
#include <node/ui_interface.h>
#include "pocketdb/services/ChainPostProcessing.h"
namespace PocketDb
{
    static int dbActualVersion = 3;

    // The connection's busy timeout (-sqltimeout, applied in Init). Kept in one
    // place so that code which temporarily suspends it can put it back exactly.
    static int BusyTimeoutMs()
    {
        return static_cast<int>(gArgs.GetArg("-sqltimeout", 10)) * 1000;
    }

    // Suspends the busy timeout for the scope.
    //
    // A WAL checkpoint runs on the thread that has just committed, holding the
    // connection lock (and, on the indexing path, cs_main). sqlite3_wal_checkpoint_v2()
    // takes the WAL locks through the connection's busy handler, so a TRUNCATE
    // checkpoint that finds a reader pinned in the WAL does not fail fast: it
    // sleeps up to -sqltimeout (10 s by default) and then still returns busy. On
    // every commit. Checkpointing has to be a "do what you can right now"
    // operation, so the timeout is cleared while one runs and restored after.
    class ScopedNoBusyWait
    {
    public:
        explicit ScopedNoBusyWait(sqlite3* db)
            : m_db(db)
        {
            sqlite3_busy_handler(m_db, nullptr, nullptr);
        }

        ~ScopedNoBusyWait()
        {
            const int ms = BusyTimeoutMs();
            if (ms > 0)
                sqlite3_busy_timeout(m_db, ms);
            else
                sqlite3_busy_handler(m_db, nullptr, nullptr);
        }

        ScopedNoBusyWait(const ScopedNoBusyWait&) = delete;
        ScopedNoBusyWait& operator=(const ScopedNoBusyWait&) = delete;

    private:
        sqlite3* m_db;
    };

    static void ErrorLogCallback(void* arg, int code, const char* msg)
    {
        // From sqlite3_config() documentation for the SQLITE_CONFIG_LOG option:
        // "The void pointer that is the second argument to SQLITE_CONFIG_LOG is passed through as
        // the first parameter to the application-defined logger function whenever that function is
        // invoked."
        // Assert that this is the case:
        assert(arg == nullptr);
        LogPrint(BCLog::WARN, "%s, error: %d; Message: %s\n", sqlite3_errstr(code), code, msg);
    }

    static void InitializeSqlite()
    {
        LogPrintf("SQLite usage version: %d\n", (int)sqlite3_libversion_number());
        
        int ret = sqlite3_config(SQLITE_CONFIG_LOG, ErrorLogCallback, nullptr);
        if (ret != SQLITE_OK)
            throw std::runtime_error(
                strprintf("%s: %d Failed to setup error log: %s\n", __func__, ret, sqlite3_errstr(ret)));

        // Force serialized threading mode
        ret = sqlite3_config(SQLITE_CONFIG_SERIALIZED);
        if (ret != SQLITE_OK)
        {
            throw std::runtime_error(
                strprintf("%s: %d; Failed to configure serialized threading mode: %s\n",
                    __func__, ret, sqlite3_errstr(ret)));
        }

        // Initialize
        ret = sqlite3_initialize();
        if (ret != SQLITE_OK)
            throw std::runtime_error(
                strprintf("%s: %d; Failed to initialize SQLite: %s\n", __func__, ret, sqlite3_errstr(ret)));
    }

    void InitSQLite(fs::path path)
    {
        auto dbBasePath = path.string();

        InitializeSqlite();

        PocketDbMigrationRef mainDbMigration = std::make_shared<PocketDbMainMigration>();
        PocketDb::SQLiteDbInst.Init(dbBasePath, "main", mainDbMigration);
        SQLiteDbInst.CreateStructure();
        
        TransRepoInst.Init();
        ChainRepoInst.Init();
        RatingsRepoInst.Init();
        ConsensusRepoInst.Init();
        ExplorerRepoInst.Init();
        SystemRepoInst.Init();
        MigrationRepoInst.Init();

        auto dbVersion = SystemRepoInst.GetDbVersion();
        // Set db version to actual version if it is not set
        if (dbVersion == -1) {
            dbVersion = dbActualVersion;
            SystemRepoInst.SetDbVersion(dbVersion);
        }

        // Detect old version of database and migrate moderation juries
        int juryMigrationVersion = 2;
        if (dbVersion < juryMigrationVersion) {
            LOCK(cs_main);
            LogPrintf("Migrating moderation juries\n");
            PocketServices::ChainPostProcessing::Migrate_Jury();
            dbVersion = juryMigrationVersion;
            PocketDb::SystemRepoInst.SetDbVersion(dbVersion);
        }

        // Drop web database if reindex
        bool dropWebDb = gArgs.GetArg("-reindex", 0) == 5;

        // Open, create structure and close `web` db
        PocketDbMigrationRef webDbMigration = std::make_shared<PocketDbWebMigration>();
        SQLiteDatabase sqliteDbWebInst(false);
        sqliteDbWebInst.Init(dbBasePath, "web", webDbMigration, dropWebDb);
        sqliteDbWebInst.CreateStructure();
        sqliteDbWebInst.Close();

        // Detect old version of database and migrate search index.
        //
        // Sync-perf S6a: the `web` schema used to be attached permanently to
        // the main write connection. Nothing on the ConnectBlock /
        // ChainPostProcessing path reads or writes web.* (the webpp worker and
        // the RPC reader connections have their own connections/attaches), so
        // the permanent attach only widened the set of files a consensus
        // transaction could lock and pinned a second WAL for the checkpoint
        // accounting. The one main-connection consumer - this legacy
        // migration - now attaches only for its own duration.
        int searchMigrationVersion = 3;
        if (dbVersion < searchMigrationVersion) {
            LOCK(cs_main);
            LogPrintf("Migrating search index\n");
            SQLiteDbInst.WithAttached("web", []() {
                PocketServices::MigrationRepoInst.Migrate_SearchIndex();
            });
            dbVersion = searchMigrationVersion;
            PocketDb::SystemRepoInst.SetDbVersion(dbVersion);
        }

        LogPrintf("SQLite database version: %d\n", dbVersion);
    }

    SQLiteDatabase::SQLiteDatabase(bool readOnly)
        : isReadOnlyConnect(readOnly),
          m_openMode(readOnly ? OpenMode::ReadOnlyMain : OpenMode::ReadWriteMain)
    {
    }

    SQLiteDatabase::SQLiteDatabase(OpenMode openMode)
        : isReadOnlyConnect(openMode != OpenMode::ReadWriteMain),
          m_openMode(openMode)
    {
    }

    void SQLiteDatabase::Cleanup() noexcept
    {
        Close();

        int ret = sqlite3_shutdown();
        if (ret != SQLITE_OK)
        {
            LogPrintf("%s: %d; Failed to shutdown SQLite: %s\n", __func__, ret, sqlite3_errstr(ret));
        }
    }

    bool SQLiteDatabase::BulkExecute(std::string sql)
    {
        try
        {
            char* errMsg = nullptr;
            size_t pos;
            std::string token;

            while ((pos = sql.find(';')) != std::string::npos)
            {
                token = sql.substr(0, pos);

                LogPrint(BCLog::MIGRATION, "Migration Sqlite database `%s` structure..\n---\n%s\n---\n", m_file_path, token);

                BeginTransaction();

                if (sqlite3_exec(m_db, token.c_str(), nullptr, nullptr, &errMsg) != SQLITE_OK)
                    throw std::runtime_error("Failed to create init database");

                CommitTransaction();

                sql.erase(0, pos + 1);
            }
        }
        catch (const std::exception&)
        {
            AbortTransaction();
            LogPrintf("%s: Failed to create init database structure\n", __func__);
            return false;
        }

        return true;
    }

    bool SQLiteDatabase::IsReadOnly() const { return isReadOnlyConnect; }

    void SQLiteDatabase::Init(const std::string& dbBasePath, const std::string& dbName, const PocketDbMigrationRef& migration, bool drop)
    {
        m_db_migration = migration;
        m_db_path = dbBasePath;
        fs::path dbPath(m_db_path);
        m_file_path = dbName + ".sqlite3";

        // Create directory structure
        try
        {
            if (!m_db_path.empty())
                fs::create_directories(m_db_path);
        }
        catch (const fs::filesystem_error&)
        {
            if (!fs::exists(m_db_path) || !fs::is_directory(m_db_path))
                throw;
        }

        if (drop)
        {
            try
            {
                if (fs::exists(dbPath / (dbName + ".sqlite3")))
                    fs::remove(dbPath / (dbName + ".sqlite3"));

                if (fs::exists(dbPath / (dbName + ".sqlite3-shm")))
                    fs::remove(dbPath / (dbName + ".sqlite3-shm"));

                if (fs::exists(dbPath / (dbName + ".sqlite3-wal")))
                    fs::remove(dbPath / (dbName + ".sqlite3-wal"));
            }
            catch (const fs::filesystem_error& e)
            {
                throw std::runtime_error(strprintf("Database remove file error: %s", e.what()));
            }
        }

        try
        {
            int flags = SQLITE_OPEN_READWRITE |
                        SQLITE_OPEN_CREATE;
            string openPath = (dbPath / m_file_path).string();

            if (m_openMode == OpenMode::ReadOnlyMain)
            {
                // Plain path + SQLITE_OPEN_READONLY: fully read-only (the whole
                // attached set), suitable for read-only HTTP worker connections.
                flags = SQLITE_OPEN_READONLY;
                if (gArgs.GetBoolArg("-sqlsharedcache", false))
                    flags |= SQLITE_OPEN_SHAREDCACHE;
            }
            else if (m_openMode == OpenMode::ReadOnlyMainWritableAttached)
            {
                // URI with mode=ro: the main database opens read-only, but the
                // attached databases stay writable (used by the WebPostProcessor,
                // which only reads main and writes the attached web database).
                // A plain path with SQLITE_OPEN_READONLY would also make the
                // attached databases read-only and fail the web writes.
                // SQLITE_OPEN_URI is required for the URI to be parsed at all.
                // The path has to be escaped for the URI form - see SQLiteUri.h.
                flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI;
                openPath = MakeSQLiteReadOnlyFileUri(openPath);
            }

            if (m_db == nullptr)
            {
                int ret = sqlite3_open_v2(openPath.c_str(), &m_db, flags, nullptr);
                if (ret != SQLITE_OK)
                    throw std::runtime_error(strprintf("%s: %d; Failed to open database: %s\n",
                        __func__, ret, sqlite3_errstr(ret)));

                // Setting up busy timeout per connection
                ret = sqlite3_busy_timeout(m_db, BusyTimeoutMs());
                if (ret != SQLITE_OK)
                    throw std::runtime_error(strprintf("%s: %d; Failed to setup busy_timeout: %s\n",
                        __func__, ret, sqlite3_errstr(ret)));
            }

            if (!isReadOnlyConnect && sqlite3_db_readonly(m_db, dbName.c_str()) == 1)
                throw std::runtime_error("Database opened in readonly");

            if (!isReadOnlyConnect)
            {
                string mode = gArgs.GetArg("-sqlmode", "wal");
                if (sqlite3_exec(m_db, ("PRAGMA journal_mode = " + mode + ";").c_str(), nullptr, nullptr, nullptr) != 0)
                    throw std::runtime_error("Failed apply journal_mode = " + mode);

                string sync = gArgs.GetArg("-sqlsync", "normal");
                if (sqlite3_exec(m_db, ("PRAGMA synchronous = " + sync + ";").c_str(), nullptr, nullptr, nullptr) != 0)
                    throw std::runtime_error("Failed apply synchronous = " + sync);

                // Say out loud when the connection ends up weaker than FULL without
                // WAL behind it. The values are read back from SQLite instead of
                // trusting -sqlmode/-sqlsync: a filesystem that cannot do WAL
                // silently downgrades journal_mode, and then -sqlsync=normal means
                // something else than the user thinks it does. Main only, so the
                // node says it once rather than once per write connection.
                if (dbName == "main")
                {
                    const string effectiveMode = GetPragmaValue("journal_mode");
                    const string effectiveSync = GetPragmaValue("synchronous");

                    if (SQLiteWeakSynchronousWithoutWal(effectiveMode, effectiveSync))
                        LogPrintf("PocketDb: WARNING: synchronous=%s with journal_mode=%s: committed transactions can be lost after a crash or a power "
                            "failure. Use -sqlsync=full, or keep the default -sqlmode=wal\n", effectiveSync, effectiveMode);
                }

                // Deferred WAL checkpoint support: by default the WAL is checkpointed
                // explicitly whenever its file reaches -sqlwalcap megabytes (instead
                // of at every commit). This removes the per-block fsync from the sync
                // path while keeping the database crash-consistent.
                m_wal_cap_bytes = static_cast<size_t>(gArgs.GetArg("-sqlwalcap", 512)) * 1024 * 1024;
                if (m_wal_cap_bytes > 0)
                {
                    // Disable the built-in per-commit autocheckpoint; the explicit
                    // checkpoints in maybeCheckpoint()/Close() provide the durability.
                    if (sqlite3_wal_autocheckpoint(m_db, 0) != SQLITE_OK)
                        throw std::runtime_error("Failed to disable per-commit WAL autocheckpoint");
                }
            }

            // TEMP store
            string tmpType = gArgs.GetArg("-sqltempstore", "memory");
            if (sqlite3_exec(m_db, ("PRAGMA temp_store = " + tmpType + ";").c_str(), nullptr, nullptr, nullptr) != 0)
                throw std::runtime_error("Failed apply temp_store = " + tmpType);
            
            if (tmpType == "file")
            {
                string tmpPath = dbPath.string();
                if (sqlite3_exec(m_db, ("PRAGMA temp_store_directory = '" + tmpPath + "';").c_str(), nullptr, nullptr, nullptr) != 0)
                    throw std::runtime_error("Failed apply temp_store_directory = " + tmpPath);
            }

            // Cache size: a fixed per-connection budget of -sqlcachesize
            // megabytes, applied to every connection, read-only or write.
            // A negative PRAGMA cache_size is in KiB, not pages, hence the
            // negated kilobytes.
            //
            // This used to be a "total budget" divided across
            // (6 + the RPC worker counts): the cache of every connection
            // then shrank whenever a worker count grew (reducing rpcthreads
            // to save memory quietly raised all caches), and the budget was
            // never a real cap - it assumed three write connections x 2
            // shares where the node has two write connections. A fixed
            // per-connection cache is what the pragma actually controls, and
            // it scales with the machine instead of fighting it: larger
            // systems running with more RPC workers get proportionally more
            // cache, one predictable share per connection. The worst-case
            // total is connections x -sqlcachesize, a ceiling that SQLite
            // fills lazily.
            int cacheSize = static_cast<int>(gArgs.GetArg("-sqlcachesize", 100)) * -1024;

            string cmd = "PRAGMA cache_size = " + to_string(cacheSize) + ";";
            if (sqlite3_exec(m_db, cmd.c_str(), nullptr, nullptr, nullptr) != 0)
                throw std::runtime_error("Failed to apply cache size");

            LogPrintf("SQLite cache_size (%s:%s): %d\n", dbName, isReadOnlyConnect ? "R" : "W", cacheSize);
        }
        catch (const std::runtime_error&)
        {
            // If open fails, cleanup this object and rethrow the exception
            Cleanup();
            throw;
        }
    }

    void SQLiteDatabase::CreateStructure(bool includeIndexes)
    {
        assert(m_db && m_db_migration);

        try
        {
            uiInterface.InitMessage(tfm::format("Updating Pocket DB `%s` structure..", m_file_path));
            LogPrintf("Updating Pocket DB `%s` structure..\n", m_file_path);

            if (sqlite3_get_autocommit(m_db) == 0)
                throw std::runtime_error(strprintf("%s: Database `%s` not opened?\n", __func__, m_file_path));

            std::string tables;
            for (const auto& tbl : m_db_migration->Tables())
                tables += tbl + "\n";
            if (!BulkExecute(tables))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (Tables)\n", __func__, m_file_path));

            std::string views;
            for (const auto& vw : m_db_migration->Views())
                views += vw + "\n";
            if (!BulkExecute(views))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (Views)\n", __func__, m_file_path));

            if (!BulkExecute(m_db_migration->PreProcessing()))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (PreProcessing)\n", __func__, m_file_path));

            if (!BulkExecute(m_db_migration->RequiredIndexes()))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (RequiredIndexes)\n", __func__, m_file_path));

            if (includeIndexes && !BulkExecute(m_db_migration->Indexes()))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (Indexes)\n", __func__, m_file_path));

            if (!BulkExecute(m_db_migration->PostProcessing()))
                throw std::runtime_error(strprintf("%s: Failed to create database `%s` structure (PostProcessing)\n", __func__, m_file_path));
        }
        catch (const std::exception& ex)
        {
            throw std::runtime_error(ex.what());
        }
    }

    void SQLiteDatabase::DropIndexes()
    {
        std::string indexesDropSql;

        // Get all indexes in DB
        try
        {
            std::string sql = "SELECT name FROM sqlite_master WHERE type == 'index' and name not like '%autoindex%'";

            BeginTransaction();

            sqlite3_stmt* stmt;
            int res = sqlite3_prepare_v2(m_db, sql.c_str(), (int) sql.size(), &stmt, nullptr);
            if (res != SQLITE_OK)
                throw std::runtime_error(strprintf("SQLiteDatabase: Failed to setup SQL statements: %s\nSql: %s\n",
                    sqlite3_errstr(res), sql));

            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                indexesDropSql += "DROP INDEX IF EXISTS ";
                indexesDropSql += std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)));
                indexesDropSql += ";\n";
            }

            CommitTransaction();
        }
        catch (const std::exception& ex)
        {
            AbortTransaction();
            throw std::runtime_error(ex.what());
        }

        if (!BulkExecute(indexesDropSql))
            throw std::runtime_error(strprintf("%s: Failed drop indexes\n", __func__));
    }

    void SQLiteDatabase::Close(bool walCheckpoint)
    {
        if (walCheckpoint && !isReadOnlyConnect && m_wal_cap_bytes > 0 && m_db)
        {
            // Flush the pending WAL before closing so the database file on disk
            // reflects the committed work (no stale WAL to replay on restart).
            // Callers that must never run a TRUNCATE checkpoint from their
            // connection pass false (the background WAL flusher, see
            // WalController); SQLite still checkpoints when the last connection
            // to the database closes.
            runCheckpoint("close");
        }

        if (!isReadOnlyConnect && m_db)
        {
            // One authoritative line per write handle instead of grepping the
            // per-checkpoint lines: the s2d leg produced 659 "cap busy" lines
            // before the checkpoint paths were serialised, and counting them was
            // a grep over a 90 mb log. Two handles print this at shutdown: the
            // background flusher's own connection (its preflush counters) and the
            // Chain write handle (its cap counters) - m_db_path tells them apart.
            const WalCheckpointStats stats = GetWalCheckpointStats();
            if (stats.cap_attempts || stats.cap_busy || stats.cap_skipped || stats.bg_preflushes
                || stats.cap_deferred || stats.cap_boundary)
                LogPrintf("PocketDb: WAL checkpoint stats (%s): cap attempts=%d busy=%d skipped=%d "
                          "deferred=%d boundary=%d, preflush cycles=%d copied=%lld frames\n",
                    m_db_path, stats.cap_attempts, stats.cap_busy, stats.cap_skipped,
                    stats.cap_deferred, stats.cap_boundary,
                    stats.bg_preflushes, stats.bg_frames);
        }

        int res = sqlite3_close(m_db);
        if (res != SQLITE_OK)
            LogPrintf("Error: %s: %d; Failed to close database %s: %s\n", __func__, res, m_file_path, sqlite3_errstr(res));

        m_db = nullptr;
    }

    void SQLiteDatabase::ReleaseConnectionLock()
    {
        // Only the thread that took the lock may release it: unlocking a
        // std::mutex from another thread is undefined behaviour.
        if (m_tx_owner.exchange(std::thread::id{}) == std::this_thread::get_id())
            m_connection_mutex.unlock();
    }

    bool SQLiteDatabase::BeginTransaction()
    {
        m_connection_mutex.lock();
        m_tx_owner = std::this_thread::get_id();
        m_last_tx_error = SQLITE_OK;
        m_last_tx_error_message.clear();

        if (!m_db)
        {
            // Nothing to begin on and nothing for the caller to roll back, so
            // the connection must not stay locked: a leaked connection lock
            // wedges every later write on this connection.
            m_last_tx_error = SQLITE_MISUSE;
            m_last_tx_error_message = "database is not open";
            ReleaseConnectionLock();
            return false;
        }

        // Already inside a transaction: the lock stays held. The transaction
        // belongs to this thread, so only CommitTransaction/AbortTransaction
        // may close it and release the connection.
        if (sqlite3_get_autocommit(m_db) == 0)
            return false;

        int res = sqlite3_exec(m_db, "BEGIN TRANSACTION", nullptr, nullptr, nullptr);
        if (res != SQLITE_OK)
        {
            m_last_tx_error = res;
            m_last_tx_error_message = sqlite3_errstr(res);
            LogPrintf("%s: %d; Failed to begin the transaction: %s\n", __func__, res, sqlite3_errstr(res));
            // No transaction was started, so the caller cannot roll one back:
            // release the connection instead of leaking the lock.
            ReleaseConnectionLock();
            return false;
        }

        return true;
    }

    bool SQLiteDatabase::CommitTransaction()
    {
        if (m_tx_owner != std::this_thread::get_id())
        {
            // BeginTransaction() did not succeed on this thread (or never ran),
            // so there is nothing owned to commit and no lock to release.
            LogPrintf("%s: called without an owned transaction\n", __func__);
            return false;
        }

        bool ok = false;

        if (m_db && sqlite3_get_autocommit(m_db) == 0)
        {
            int res = sqlite3_exec(m_db, "COMMIT TRANSACTION", nullptr, nullptr, nullptr);
            m_last_tx_error = res;
            if (res != SQLITE_OK)
                m_last_tx_error_message = sqlite3_errstr(res);
            else
                m_last_tx_error_message.clear();

            if (res != SQLITE_OK)
                LogPrintf("%s: %d; Failed to commit the transaction: %s\n", __func__, res, sqlite3_errstr(res));

            if (res == SQLITE_OK)
            {
                maybeCheckpoint();
                ok = true;
                ReleaseConnectionLock();
            }
            // On failure the lock stays held: SQLite leaves the transaction open,
            // so the owning thread still owns the connection and is the only
            // thread that may roll the work back (see the contract above).
        }
        else
        {
            // No transaction in flight: the connection was closed, or the
            // transaction was ended outside of this API. There is nothing to
            // commit, but this thread still owns the connection.
            m_last_tx_error = SQLITE_DONE;
            ReleaseConnectionLock();
        }

        return ok;
    }

    bool SQLiteDatabase::AbortTransaction()
    {
        if (m_tx_owner != std::this_thread::get_id())
        {
            // Nothing owned: do not roll back a transaction belonging to
            // someone else, and do not unlock a mutex this thread never held.
            return false;
        }

        bool ok = false;

        if (m_db && sqlite3_get_autocommit(m_db) == 0)
        {
            int res = sqlite3_exec(m_db, "ROLLBACK TRANSACTION", nullptr, nullptr, nullptr);
            m_last_tx_error = res;
            if (res != SQLITE_OK)
                m_last_tx_error_message = sqlite3_errstr(res);
            else
                m_last_tx_error_message.clear();

            if (res != SQLITE_OK)
                LogPrintf("%s: %d; Failed to abort the transaction: %s\n", __func__, res, sqlite3_errstr(res));

            ok = res == SQLITE_OK;
        }

        ReleaseConnectionLock();
        return ok;
    }

    void SQLiteDatabase::InterruptQuery()
    {
        if (m_db)
            sqlite3_interrupt(m_db);
    }

    void SQLiteDatabase::AttachDatabase(const string& dbName)
    {
        assert(m_db);

        fs::path dbPath(m_db_path);
        string cmnd = "attach database '" + EscapeSqlLiteral((dbPath / (dbName + ".sqlite3")).string()) + "' as " + dbName + ";";
        if (sqlite3_exec(m_db, cmnd.c_str(), nullptr, nullptr, nullptr) != 0)
            throw std::runtime_error("Failed attach database " + dbName);
    }

    bool SQLiteDatabase::IsSchemaAttached(const string& dbName) const
    {
        assert(m_db);

        // pragma_database_list is a table-valued function, so this needs no
        // transaction and, because the statement is finalized here, it leaves no
        // read snapshot behind.
        sqlite3_stmt* stmt = nullptr;
        const string sql = "select count(*) from pragma_database_list where name = '"
            + EscapeSqlLiteral(dbName) + "'";

        if (sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
            throw std::runtime_error("Failed to inspect attached schemas: " + dbName);

        bool attached = false;
        if (sqlite3_step(stmt) == SQLITE_ROW)
            attached = sqlite3_column_int(stmt, 0) > 0;

        sqlite3_finalize(stmt);
        return attached;
    }

    void SQLiteDatabase::DetachDatabase(const string& dbName)
    {
        assert(m_db);

        // Sync-perf S6a: the main write connection no longer carries a permanent
        // `web` attach, so the shutdown path that used to detach unconditionally
        // (init.cpp) now runs against a connection that never had the schema - and
        // SQLite answers `detach web` with an error in that case, which used to
        // escape as an exception from a destructor. Detaching a schema that is not
        // attached is therefore a no-op. A detach that fails while the schema *is*
        // attached still throws, so real failures (SQLITE_BUSY from an open read
        // transaction) stay visible.
        if (!IsSchemaAttached(dbName))
            return;

        string cmnd = "detach " + dbName + ";";
        if (sqlite3_exec(m_db, cmnd.c_str(), nullptr, nullptr, nullptr) != 0)
            throw std::runtime_error("Failed detach database " + dbName);
    }

    void SQLiteDatabase::WithAttached(const string& dbName, const std::function<void()>& fn)
    {
        AttachDatabase(dbName);

        try {
            fn();
        } catch (...) {
            // Best-effort detach before propagating: leaving the schema
            // attached on a connection that assumes it isn't would resurrect
            // exactly the cross-file lock exposure S6a removes.
            try {
                DetachDatabase(dbName);
            } catch (...) {
            }
            throw;
        }

        DetachDatabase(dbName);
    }

    void SQLiteDatabase::RebuildIndexes()
    {
        LogPrintf("Deleting database indexes..\n");
        DropIndexes();

        LogPrintf("Creating database indexes..\n");
        CreateStructure();
    }

    size_t SQLiteDatabase::GetWalFileSize() const
    {
        // Summed over every attached database, taken from SQLite itself rather
        // than from a hardcoded name list: an attachment that is not listed here
        // silently escapes the cap, so its WAL would never trigger a checkpoint.
        size_t total = 0;

        if (!m_db)
            return total;

        std::vector<std::string> files;

        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(m_db, "PRAGMA database_list;", -1, &stmt, nullptr) == SQLITE_OK)
        {
            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                const unsigned char* file = sqlite3_column_text(stmt, 2);
                if (file && file[0] != '\0')
                    files.emplace_back(reinterpret_cast<const char*>(file));
            }

            sqlite3_finalize(stmt);
        }
        else
        {
            // The enumeration is a convenience, not a requirement: fall back to
            // the main database so the cap keeps working.
            if (stmt)
                sqlite3_finalize(stmt);

            files.emplace_back((fs::path(m_db_path) / m_file_path).string());
        }

        for (const auto& file : files)
        {
            const std::string walPath = file + "-wal";
            try
            {
                if (fs::exists(walPath))
                    total += fs::file_size(walPath);
            }
            catch (const std::exception&)
            {
                // Missing/unreadable WAL file - treat as zero. The checkpoint
                // reports its own result; we do not want a throw here.
            }
        }

        return total;
    }

    // Shared flag: true while the background flusher (WalController) is alive,
    // see SQLiteDatabase.h. Diagnostics only - it no longer suppresses the
    // commit-path cap checkpoint.
    std::atomic<bool> SQLiteDatabase::m_bg_flusher_active{false};

    void SQLiteDatabase::SetBackgroundFlusherActive(bool active)
    {
        m_bg_flusher_active.store(active, std::memory_order_relaxed);
    }

    bool SQLiteDatabase::IsBackgroundFlusherActive()
    {
        return m_bg_flusher_active.load(std::memory_order_relaxed);
    }

    SQLiteDatabase::WalCheckpointInfo SQLiteDatabase::preFlushWal(const char* reason)
    {
        if (!m_db)
            return WalCheckpointInfo{};

        // Same database as the commit path's cap checkpoint: queue rather than
        // collide (see CheckpointMutex). This is the background thread, so
        // waiting here costs nothing on the commit path.
        std::lock_guard<std::mutex> lock(CheckpointMutex());

        const size_t walBefore = GetWalFileSize();

        // Never wait for readers (see ScopedNoBusyWait). PASSIVE is the
        // non-blocking mode anyway: it copies what it can and returns.
        ScopedNoBusyWait noBusyWait(m_db);

        const auto started = std::chrono::steady_clock::now();

        int nLog = 0;
        int nCkpt = 0;
        const int ret = sqlite3_wal_checkpoint_v2(m_db, nullptr, SQLITE_CHECKPOINT_PASSIVE, &nLog, &nCkpt);

        WalCheckpointInfo info;
        info.result = ret;
        info.n_log = nLog;
        info.n_ckpt = nCkpt;
        info.wal_before = walBefore;
        info.wal_after = GetWalFileSize();
        info.seconds = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count() / 1000.0;

        // nCkpt is a position, not a per-call count (see WalCheckpointInfo): an
        // idle WAL reports the same position every cycle. The delta is what was
        // copied now, which is also what the log line below is gated on.
        //
        // A fully checkpointed WAL gets its cycle restarted by the next write
        // transaction (mxFrame back to 0, file size untouched), so a position
        // smaller than the last one means the old position is not comparable
        // any more. Restart-with-more-frames-than-before is the one case this
        // under-reports, never "did anything move".
        if (walBefore == 0 || info.n_log < m_ckpt_position)
            m_ckpt_position = 0;
        info.frames_moved = std::max(0, info.n_ckpt - m_ckpt_position);
        m_ckpt_position = (info.n_log == 0 ? 0 : info.n_ckpt);

        ++m_bg_preflushes;
        m_bg_frames += info.frames_moved;

        // Logged only when frames actually moved, otherwise a 1 s cycle would
        // spam debug.log during IBD.
        if (info.frames_moved > 0 || (ret != SQLITE_OK && (ret & 0xff) != SQLITE_BUSY))
            LogPrintf("PocketDb: WAL preflush (%s) %s: copied %d of %d frames (pos %d) in %.3f s, "
                      "wal %zu -> %zu bytes\n",
                reason, ret == SQLITE_OK ? "ok" : sqlite3_errstr(ret), info.frames_moved, info.n_log,
                info.n_ckpt, info.seconds, info.wal_before, info.wal_after);

        return info;
    }

    std::mutex& SQLiteDatabase::CheckpointMutex()
    {
        // Created on first use, never destroyed: a shutdown-path checkpoint may
        // take it long after static-init order could matter.
        static std::mutex m;
        return m;
    }

    SQLiteDatabase::WalCheckpointInfo SQLiteDatabase::runCheckpoint(const char* reason)
    {
        // Queues behind a PASSIVE pre-flush instead of colliding with it (see
        // CheckpointMutex). Used by the close-time checkpoint and by the tests;
        // the commit path uses maybeCheckpoint(), which never blocks.
        std::lock_guard<std::mutex> lock(CheckpointMutex());
        return runCheckpointLocked(reason);
    }

    SQLiteDatabase::WalCheckpointInfo SQLiteDatabase::runCheckpointLocked(const char* reason)
    {
        WalCheckpointInfo info;
        if (!m_db)
            return info;

        info.wal_before = GetWalFileSize();

        // Never wait for readers (see ScopedNoBusyWait): a busy checkpoint is
        // handled below by falling back to a passive checkpoint, not by sleeping
        // on the committing thread.
        ScopedNoBusyWait noBusyWait(m_db);

        const auto started = std::chrono::steady_clock::now();

        // TRUNCATE mode so the WAL file is actually shrunk back to ~0 after
        // the checkpoint. A NULL zDb checks every attached database (e.g. the
        // main database and the web database).
        int nLog = 0;
        int nCkpt = 0;
        int ret = sqlite3_wal_checkpoint_v2(m_db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, &nLog, &nCkpt);

        if (ret != SQLITE_OK && (ret & 0xff) == SQLITE_BUSY)
        {
            // A reader is still inside the WAL and TRUNCATE needs it to be fully
            // consumable, so nothing was checkpointed. Retry as PASSIVE: it
            // checkpoints everything that is not pinned by a reader, without
            // waiting and without blocking either side. The WAL file is not
            // shrunk by this (that needs a TRUNCATE once the readers are gone),
            // but the frames that can be moved are, and the next checkpoint can
            // pick the rest up.
            nLog = 0;
            nCkpt = 0;
            const int passive = sqlite3_wal_checkpoint_v2(m_db, nullptr, SQLITE_CHECKPOINT_PASSIVE, &nLog, &nCkpt);

            info.result = ret;
            info.n_log = nLog;
            info.n_ckpt = nCkpt;
            if (info.wal_before == 0 || nLog < m_ckpt_position)
                m_ckpt_position = 0;   // empty WAL or a restarted cycle
            info.frames_moved = std::max(0, nCkpt - m_ckpt_position);
            m_ckpt_position = (nLog == 0 ? 0 : nCkpt);   // no TRUNCATE happened
            info.wal_after = GetWalFileSize();
            info.seconds = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count() / 1000.0;

            // Log the actual result codes, not just done/failed. A reader-BUSY on
            // the backfill lock is reset to SQLITE_OK inside SQLite (walCheckpoint),
            // so a non-OK `passive` here is a genuine error (I/O, NOMEM, interrupt)
            // - and `ret` tells us why TRUNCATE bailed. The old "(a reader holds the
            // WAL open)" wording was a guess and could be wrong.
            LogPrintf("PocketDb: WAL checkpoint (%s) busy - truncate ret=%d (%s), passive ret=%d (%s), "
                      "copied %d of %d frames, wal %zu -> %zu bytes\n",
                reason, ret, sqlite3_errstr(ret), passive, sqlite3_errstr(passive),
                info.frames_moved, info.n_log, info.wal_before, info.wal_after);

            return info;
        }

        if (ret != SQLITE_OK)
        {
            LogPrintf("PocketDb: WAL checkpoint (%s) failed: ret=%d (%s), wal %zu bytes\n",
                reason, ret, sqlite3_errstr(ret), info.wal_before);

            info.result = ret;
            info.wal_after = info.wal_before;
            info.seconds = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count() / 1000.0;
            return info;
        }

        info.result = ret;
        info.n_log = nLog;
        info.n_ckpt = nCkpt;
        if (info.wal_before == 0 || nLog < m_ckpt_position)
            m_ckpt_position = 0;   // empty WAL or a restarted cycle (see preFlushWal)
        info.frames_moved = std::max(0, nCkpt - m_ckpt_position);
        m_ckpt_position = 0;   // a successful TRUNCATE restarts the WAL
        info.wal_after = GetWalFileSize();
        info.seconds = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count() / 1000.0;

        if (info.wal_after >= m_wal_cap_bytes && m_wal_cap_bytes > 0)
            LogPrintf("PocketDb: WAL checkpoint (%s) completed, but the WAL is still %zu bytes "
                      "(cap %zu bytes)\n", reason, info.wal_after, m_wal_cap_bytes);
        else if (info.n_log == 0 && info.wal_before > 0)
            // A TRUNCATE checkpoint restarts the WAL header, so SQLite reports
            // nLog = nCkpt = 0 afterwards and the frame counters say nothing
            // (SQLite: the output values are not meaningful for TRUNCATE). The
            // file sizes still tell the whole story for stall attribution, so
            // log those instead of a meaningless "copied 0 of 0 frames".
            LogPrintf("PocketDb: WAL checkpoint (%s) completed: wal %zu -> %zu bytes in %.3f s "
                      "(TRUNCATE reports no frame counters)\n",
                reason, info.wal_before, info.wal_after, info.seconds);
        else
            LogPrintf("PocketDb: WAL checkpoint (%s) completed: wal %zu -> %zu bytes, copied %d of %d frames "
                      "in %.3f s\n",
                reason, info.wal_before, info.wal_after, info.frames_moved, info.n_log, info.seconds);

        return info;
    }

    void SQLiteDatabase::maybeCheckpoint()
    {
        if (isReadOnlyConnect)
            return;
        if (m_wal_cap_bytes == 0)
            return;   // deferred checkpoints disabled; the built-in per-commit autocheckpoint applies

        const size_t wal_bytes = GetWalFileSize();
        if (wal_bytes < m_wal_cap_bytes)
            return;

        // Sync-perf Step 2a: DEFER the TRUNCATE to a block boundary instead of
        // running it inline. The inline form ran inside CommitTransaction on
        // the committing thread - which for the block path is under cs_main -
        // and the 936 checkpoints of the 4 h tip window cost a mean 5.62 s
        // (max 37.3 s) each of frozen RPC/P2P. Setting the flag is O(1);
        // RunDueCheckpoint() consumes it at a boundary outside cs_main, with
        // the same backoff / try-lock / busy machinery this function used to
        // own (now living in RunDueCheckpoint).
        //
        // The file size is a high-water mark, not un-checkpointed data: once
        // the WAL has been this big it stays "over cap" until a TRUNCATE
        // resets the write offset, so the flag stays set across commits -
        // fine, the boundary runner rate-limits attempts via the backoff.
        ++m_cap_deferred;
        m_checkpoint_due.store(true);
    }

    void SQLiteDatabase::RunDueCheckpoint()
    {
        // Diagnostic build ONLY (POCKETNET_NO_WALCHECKPOINT): skip the boundary
        // checkpoint entirely so the connect thread never blocks on TRUNCATE.
        // Used to confirm the checkpoint-stall diagnosis (does the rate recover
        // toward the insert ceiling without the stalls?). NOT for production -
        // the WAL then grows unbounded during the window; the close-time
        // checkpoint still flushes on a clean stop.
        static const bool kNoCheckpoint = getenv("POCKETNET_NO_WALCHECKPOINT") != nullptr;
        if (kNoCheckpoint)
            return;

        if (isReadOnlyConnect)
            return;
        if (m_wal_cap_bytes == 0)
            return;
        if (!m_checkpoint_due.load())
            return;

        // Something already truncated it (the close-time checkpoint, or a
        // successful run between the flag read and here): nothing left to do.
        if (GetWalFileSize() < m_wal_cap_bytes)
        {
            m_checkpoint_due.store(false);
            return;
        }

        const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        if (now < m_cap_retry_after_ms)
            return;   // backoff window - retry at a later boundary

        // The background flusher checkpoints the same databases from its own
        // connection. Take the lock only if it is free: waiting here would put
        // the flusher's copy time on the boundary - the hitch the S2c design
        // note warns about - so the flag stays set and the next boundary tries.
        std::unique_lock<std::mutex> lock(CheckpointMutex(), std::try_to_lock);
        if (!lock.owns_lock())
        {
            ++m_cap_skipped;
            ArmCapRetryBackoff(now, true);
            return;
        }

        ++m_cap_attempts;
        ++m_cap_boundary;

        // Called on the writing connection at a quiet point (our own last
        // transaction is committed; the close-time and flusher paths keep
        // their own locking). Other threads may hold a transaction on this
        // connection - wallet/mempool/RPC on the main handle - which is safe
        // (SQLite is in serialized mode) and surfaces as SQLITE_BUSY if it
        // conflicts: handled below by keeping the flag set and backing off,
        // never by blocking the boundary. The backoff fields are only touched
        // by each instance's single boundary caller (connect thread for the
        // main handle, web worker for the web handle).
        const WalCheckpointInfo info = runCheckpointLocked("cap");
        const bool failed = info.result != SQLITE_OK
            || (info.result & 0xff) == SQLITE_BUSY
            // A checkpoint that reports success but still leaves the WAL over
            // the cap (TRUNCATE refused, PASSIVE copied instead) did not reset
            // the write offset either: keep the flag set and retry at a
            // bounded rate rather than on every following boundary.
            || info.wal_after >= m_wal_cap_bytes;
        if (info.result != SQLITE_OK && (info.result & 0xff) == SQLITE_BUSY)
            ++m_cap_busy;

        if (failed)
        {
            ArmCapRetryBackoff(now, true);   // flag stays set; next boundary retries
        }
        else
        {
            m_checkpoint_due.store(false);
            ArmCapRetryBackoff(now, false);  // healthy cycle resets the window
        }
    }

    void SQLiteDatabase::ArmCapRetryBackoff(int64_t now_ms, bool failed)
    {
        // 500 ms, doubling up to 4 s while the WAL stays un-truncatable. At the
        // ~10 mb/s write rate measured during testnet IBD, a 4 s window adds
        // about 40 mb over the cap - the point is to bound the retry rate without
        // letting the WAL file run away, which is what the suppressed commit path
        // in S2c looked like (7.95 gb). A skip is transient by nature (the
        // flusher yields at the end of its copy, a second or two later), so a
        // long backoff would only delay the truncate it wants; but the retry never
        // goes back to one attempt per commit, because when truncation is
        // impossible, more attempts do not make it possible. A healthy cycle (the
        // WAL really truncated) resets the window, so the flusher-off controls
        // behave exactly as before.
        m_cap_backoff_ms = failed ? std::min(4000, std::max(500, m_cap_backoff_ms * 2)) : 0;
        m_cap_retry_after_ms = now_ms + m_cap_backoff_ms;
    }

    string SQLiteDatabase::GetPragmaValue(const string& pragmaName)
    {
        string value;
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(m_db, ("PRAGMA " + pragmaName + ";").c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                // Получаем значение в зависимости от типа колонки
                switch (sqlite3_column_type(stmt, 0)) {
                    case SQLITE_INTEGER:
                        value = to_string(sqlite3_column_int(stmt, 0));
                        break;
                    case SQLITE_FLOAT:
                        value = to_string(sqlite3_column_double(stmt, 0));
                        break;
                    case SQLITE_TEXT:
                        value = string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)));
                        break;
                    default:
                        value = "null";
                }
                LogPrintf("SQLite %s value: %s\n", pragmaName.c_str(), value.c_str());
            }
            sqlite3_finalize(stmt);
        }
        return value;
    }

} // namespace PocketDb

