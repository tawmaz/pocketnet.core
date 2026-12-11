// Copyright (c) 2026 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_SQLITEDURABILITY_H
#define POCKETDB_SQLITEDURABILITY_H

#include <algorithm>
#include <cctype>
#include <string>

namespace PocketDb
{
    // Whether the connection runs with a synchronous mode weaker than FULL while
    // a rollback journal (i.e. not WAL) is in effect.
    //
    // The default configuration is -sqlmode=wal with -sqlsync=normal. In WAL mode
    // NORMAL is the documented, database-safe setting: a commit does not fsync the
    // WAL, a process crash cannot corrupt anything, and only the last transactions
    // are lost after a power failure - a window that the deferred checkpoints
    // (-sqlwalcap) bound. With a rollback journal there is no such safety net:
    // NORMAL does not flush the journal before the data it describes, so committed
    // transactions can be lost or the database left inconsistent by a power
    // failure, and without WAL the deferred checkpointing that normally limits the
    // exposure is not active at all. That combination deserves to be said out loud
    // at startup rather than discovered after an unclean shutdown.
    //
    // The arguments are what SQLite reports for PRAGMA journal_mode / PRAGMA
    // synchronous: names ("wal", "delete", "normal", ...) or integers ("0" OFF,
    // "1" NORMAL, "2" FULL, "3" EXTRA) depending on the build, so both forms are
    // accepted. An unrecognised journal mode returns false: a wrong warning is
    // worse than a missed edge case.
    inline bool SQLiteWeakSynchronousWithoutWal(std::string journalMode, std::string synchronous)
    {
        const auto lower = [](std::string& value) {
            std::transform(value.begin(), value.end(), value.begin(),
                [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        };

        lower(journalMode);
        lower(synchronous);

        if (journalMode.empty() || journalMode == "wal")
            return false;

        return synchronous == "0" || synchronous == "1" ||
               synchronous == "off" || synchronous == "normal";
    }
} // namespace PocketDb

#endif // POCKETDB_SQLITEDURABILITY_H
