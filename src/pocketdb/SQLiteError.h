// Copyright (c) 2026 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_SQLITEERROR_H
#define POCKETDB_SQLITEERROR_H

#include <sqlite3.h>

#include <stdexcept>
#include <string>
#include <utility>

namespace PocketDb
{
    // Error raised by the SQLite wrappers, carrying the raw SQLite result code.
    //
    // Callers that have to react to a specific error (the indexing path retries
    // on lock contention, everything else is a rejected block) used to look at
    // the English error text. That is fragile in both directions: rewording a
    // message silently disables the handling, and the extended result codes
    // (SQLITE_BUSY_RECOVERY, SQLITE_BUSY_SNAPSHOT, SQLITE_LOCKED_SHAREDCACHE)
    // never appeared in the text at all.
    //
    // The message itself is unchanged, so log output and anything that only
    // reports the error keeps working.
    class SQLiteErrorException : public std::runtime_error
    {
    public:
        SQLiteErrorException(int code, const std::string& message)
            : std::runtime_error(message), m_code(code)
        {
        }

        // The SQLite result code, extended codes included.
        int Code() const { return m_code; }

        // True for "another connection holds the lock" - the retryable family.
        // The extended codes share the primary code in the low byte.
        bool IsLockContention() const
        {
            const int primary = m_code & 0xff;
            return primary == SQLITE_BUSY || primary == SQLITE_LOCKED;
        }

    private:
        int m_code;
    };

    // Whether an error came from lock contention and the operation is worth
    // retrying. Typed where the producer provided a code; the text match is only
    // a fallback for errors that were rethrown after losing it (BaseRepository
    // wraps repository errors into JSON messages, which keep the text).
    inline bool IsLockContentionError(const std::exception& ex)
    {
        if (const auto* sqliteError = dynamic_cast<const SQLiteErrorException*>(&ex))
            return sqliteError->IsLockContention();

        const std::string message(ex.what());
        return message.find("database is locked") != std::string::npos ||
               message.find("database table is locked") != std::string::npos;
    }
} // namespace PocketDb

#endif // POCKETDB_SQLITEERROR_H
