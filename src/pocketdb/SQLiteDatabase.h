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
#include <mutex>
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
    public:
        // What one checkpoint attempt did, taken from SQLite's own counters
        // (sqlite3_wal_checkpoint_v2) rather than inferred from timings.
        //
        // Note what SQLite reports: nLog is the number of frames in the WAL when
        // the call started and nCkpt is the checkpoint *position* (mxFrame) when
        // it ended - not the number of frames this call copied. A PASSIVE
        // checkpoint over an already-checkpointed WAL reports the same position
        // again, so "did this call move anything" is the change in that position,
        // tracked per connection in m_ckpt_position and reported as frames_moved.
        struct WalCheckpointInfo
        {
            int result = SQLITE_OK;   // SQLITE_OK, SQLITE_BUSY, ...
            int n_log = 0;            // frames in the WAL when it started
            int n_ckpt = 0;           // checkpoint position when it ended
            int frames_moved = 0;     // frames THIS call copied (see below)
            size_t wal_before = 0;    // WAL file size before / after (bytes)
            size_t wal_after = 0;
            double seconds = 0;
        };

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

        // Shared across instances: true while the background flusher thread is
        // alive with its connection open (diagnostics only - the commit path
        // checkpoints either way, see SQLiteDatabase.h).
        static std::atomic<bool> m_bg_flusher_active;

        // Checkpoint position (SQLite's nCkpt / mxFrame) as of the last
        // checkpoint call on THIS connection, so WalCheckpointInfo::frames_moved
        // can report what that call actually copied. Only the two WAL
        // checkpoint entry points read or write it, and each connection has its
        // own; a successful TRUNCATE or an empty WAL resets it to 0.
        int m_ckpt_position{0};

        // Cap-checkpoint counters + retry backoff (diagnostics and rate control,
        // see maybeCheckpoint).
        std::atomic<int> m_cap_attempts{0};
        std::atomic<int> m_cap_busy{0};
        std::atomic<int> m_cap_skipped{0};
        std::atomic<int> m_bg_preflushes{0};
        std::atomic<long long> m_bg_frames{0};
        int64_t m_cap_retry_after_ms{0};
        int m_cap_backoff_ms{0};

        // Sync-perf Step 2a: a commit that finds the WAL over cap sets this
        // flag instead of running the TRUNCATE inline - the inline form stalled
        // the committing thread, and with it cs_main, for 5-37 s per checkpoint
        // (936 of them cost 36.6% of the 4 h tip window). RunDueCheckpoint()
        // consumes the flag at a block boundary, outside cs_main.
        std::atomic<bool> m_checkpoint_due{false};
        std::atomic<int> m_cap_deferred{0};   // commits that deferred a checkpoint
        std::atomic<int> m_cap_boundary{0};   // boundary runs that attempted one

        void ArmCapRetryBackoff(int64_t now_ms, bool failed);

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

        void Close(bool walCheckpoint = true);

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
        // configured cap. Read-only connections are a no-op.
        void maybeCheckpoint();

        // Total WAL size in bytes over the main database and every attached
        // database. Public for the background flush thread (WalController),
        // which uses it to decide when the WAL is big enough to pre-flush.
        size_t GetWalFileSize() const;

        // WAL checkpoints must not overlap. They usually come from different
        // sqlite3 handles: the commit path checkpoints the Chain write handle
        // while the background flusher (-sqlwalflush) opens its OWN connection to
        // main+web (WalController::Worker), and SQLite lets only one checkpoint
        // per database run at a time - the second returns SQLITE_BUSY right away
        // because both entry points set busy_timeout = 0. Measured in the s2d
        // testnet leg (2026-12-14, 16:22-16:30): 659 cap checkpoints failed that
        // way in eight minutes while the WAL sat just above the cap, against 0
        // busy out of 66 in the flusher-off controls. The lock is process-wide
        // (static) because those actors live in different SQLiteDatabase
        // instances; checkpoints are rare (about one a minute) and short, so
        // serialising them globally costs nothing.
        //
        // Lock order, to keep shutdown cycle-free: the flusher worker holds
        // WalController's _running_mutex for its whole loop and then takes this
        // mutex; nothing holding this mutex ever takes _running_mutex. The commit
        // path holds its connection lock (BeginTransaction contract) and then
        // takes this one only with try_lock, so a commit never waits behind the
        // flusher's copy - it just lets the next commit truncate.
        //
        // Public so a test can hold it and prove the commit-path skip path.
        static std::mutex& CheckpointMutex();

        // TRUNCATE-mode checkpoint: copies the WAL into the database files AND
        // resets the WAL write offset, so the file returns to 0. Only the
        // writing connection may run one: it does it right after its own commit,
        // where no other writer can be in the way (measured 0 BUSY out of 260
        // cap checkpoints in the 2026-12-14 control legs), while a TRUNCATE from
        // a second connection during continuous writes failed 24 of 33 attempts
        // (S2c leg) and grew the WAL file to 8 GB.
        WalCheckpointInfo runCheckpoint(const char* reason);

        // Sync-perf Step 2a: block-boundary checkpoint runner. Consumes the
        // m_checkpoint_due flag that commits set when the WAL is over cap, and
        // runs the TRUNCATE here - called from the connect thread at a block
        // boundary OUTSIDE cs_main (after ProcessNewBlock's ActivateBestChain
        // returns) and from the web worker after its batch commit. Never blocks
        // the caller for long: try-locks CheckpointMutex, respects the cap
        // retry backoff, and on busy/failure leaves the flag set so the next
        // boundary retries. A no-op when no commit deferred anything.
        void RunDueCheckpoint();

        // Diagnostics/tests: whether a commit has deferred a cap checkpoint.
        bool CheckpointDue() const { return m_checkpoint_due.load(); }

        // The checkpoint body, with CheckpointMutex() already held. Call it
        // directly only from a place that owns the lock (maybeCheckpoint via
        // try_lock); everyone else uses runCheckpoint / preFlushWal.
        WalCheckpointInfo runCheckpointLocked(const char* reason);

        // PASSIVE-mode checkpoint for the background flusher (-sqlwalflush):
        // copies the already-committed frames into the database file. It never
        // waits, never blocks a reader or a writer, and never resets the WAL
        // write offset - so all it does is shrink the copy work that the writer's
        // own TRUNCATE has to do inline. The flusher must never TRUNCATE.
        WalCheckpointInfo preFlushWal(const char* reason);

        // What the commit path's cap checkpoints did since this handle opened:
        // attempts, attempts that came back SQLITE_BUSY, and attempts skipped
        // because the background flusher already held the checkpoint lock when
        // try_lock ran. (Skips because the handle is still inside its retry
        // window are not counted: they cost nothing, and the whole point of the
        // window is that the attempt rate follows the clock instead of the commit
        // count.) Diagnostics only; logged once per handle at close, and read by
        // the WAL tests to prove the flusher and the commit path do not collide.
        struct WalCheckpointStats
        {
            int cap_attempts = 0;
            int cap_busy = 0;
            int cap_skipped = 0;
            int bg_preflushes = 0;
            long long bg_frames = 0;
            int cap_deferred = 0;   // Step 2a: commits that deferred past the commit path
            int cap_boundary = 0;   // Step 2a: boundary runs that attempted a checkpoint
        };

        WalCheckpointStats GetWalCheckpointStats() const
        {
            return WalCheckpointStats{m_cap_attempts.load(), m_cap_busy.load(), m_cap_skipped.load(),
                m_bg_preflushes.load(), m_bg_frames.load(), m_cap_deferred.load(), m_cap_boundary.load()};
        }

        // True while the background flusher thread is alive with its connection
        // open, i.e. a PASSIVE pre-copier is working. Diagnostics only: the
        // commit path keeps checkpointing whether or not the flusher runs, so a
        // dead flusher degrades to the pre-S2 behaviour instead of growing the WAL.
        static void SetBackgroundFlusherActive(bool active);
        static bool IsBackgroundFlusherActive();
    };

    typedef shared_ptr<SQLiteDatabase> SQLiteDatabaseRef;

} // namespace PocketDb

#endif // POCKETDB_SQLITEDATABASE_H
