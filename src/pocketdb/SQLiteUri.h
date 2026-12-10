// Copyright (c) 2026 The Pocketnet developers
// Distributed under the Apache 2.0 software license, see the accompanying
// https://www.apache.org/licenses/LICENSE-2.0

#ifndef POCKETDB_SQLITEURI_H
#define POCKETDB_SQLITEURI_H

#include <string>

namespace PocketDb
{
    // Builds the "file:" URI that SQLite expects for a native filesystem path.
    //
    // sqlite3_open_v2() parses the name as a URI when SQLITE_OPEN_URI is set:
    // everything from the first '?' is treated as query parameters and the rest
    // is percent-decoded. Concatenating a raw path onto "file:" therefore
    // misreads ordinary paths: a data directory containing '%' is decoded into
    // something else (a directory literally named "100%20" is looked up as
    // "100 20"), and a path containing '?' is truncated at that character.
    // Both surface as SQLITE_CANTOPEN on a perfectly valid installation.
    //
    // Everything except the characters that are safe inside a URI path
    // component is percent-encoded, so SQLite's decoder returns the original
    // path unchanged.
    //
    // Under Windows the native separators are normalised to '/' and a drive
    // letter gets the leading slash SQLite's win32 VFS expects
    // ("file:/C:/pocketdb/main.sqlite3"), because fs::path::string() yields
    // "C:\pocketdb\main.sqlite3" there. A backslash in a POSIX path is an
    // ordinary character and is left escaped instead of being rewritten.
    inline std::string MakeSQLiteFileUri(const std::string& nativePath)
    {
        static const char* HEX = "0123456789abcdef";

        std::string path;
        path.reserve(nativePath.size() + 8);

        for (size_t i = 0; i < nativePath.size(); ++i)
        {
            const char ch = nativePath[i];

#ifdef WIN32
            if (ch == '\\')
            {
                path += '/';
                continue;
            }

            if (i == 0 && nativePath.size() > 1 && nativePath[1] == ':' &&
                ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')))
                path += '/';
#endif

            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                ch == '.' || ch == '_' || ch == '-' || ch == '~' || ch == '/' || ch == ':')
            {
                path += ch;
                continue;
            }

            path += '%';
            path += HEX[(static_cast<unsigned char>(ch) >> 4) & 0x0f];
            path += HEX[static_cast<unsigned char>(ch) & 0x0f];
        }

        return "file:" + path;
    }

    // Same as MakeSQLiteFileUri(), with "mode=ro" appended: the main database is
    // opened read-only while attached databases stay writable (SQLite applies
    // the query parameters to the main database only). This is how the
    // WebPostProcessor connection keeps its write lock off main.sqlite3.
    //
    // Note that a read-only connection in WAL mode needs the -shm file to
    // already exist: a read-only handle cannot create it. It is created by the
    // read-write main connection, which the WebPostProcessor keeps open.
    inline std::string MakeSQLiteReadOnlyFileUri(const std::string& nativePath)
    {
        return MakeSQLiteFileUri(nativePath) + "?mode=ro";
    }

    // Escapes a string for use inside a single-quoted SQL literal, i.e. doubles
    // every single quote. ATTACH statements are built by concatenating the
    // database path, so a data directory containing a quote (a perfectly legal
    // character, and common in names like "C:\Users\O'Brien\...") otherwise
    // breaks the statement or turns the path into SQL.
    inline std::string EscapeSqlLiteral(const std::string& value)
    {
        std::string escaped;
        escaped.reserve(value.size() + 8);

        for (const char ch : value)
        {
            if (ch == '\'')
                escaped += "''";
            else
                escaped += ch;
        }

        return escaped;
    }
} // namespace PocketDb

#endif // POCKETDB_SQLITEURI_H
