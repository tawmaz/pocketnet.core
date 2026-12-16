#!/usr/bin/env python3
"""queryplan.py — which indexes does the planner actually choose?

The index-drop ladder showed 26% of the insert's median cost is index
maintenance, and that 18 of the 44 schema indexes are named by no `indexed by`
hint anywhere in the code. "No query names it" is not "no query uses it":
SQLite's planner picks indexes on its own for queries that do not hint, and
dropping one the planner relies on can turn an index lookup into a scan.

This answers that. It lifts every `R"sql( ... )sql"` statement out of the
pocketdb repositories, prepares each against the real main.sqlite3 with
EXPLAIN QUERY PLAN (no execution), and records which indexes the plan names.
Output: per index, the queries that would use it — so a drop candidate can be
judged on evidence instead of on its name.

Usage: queryplan.py [db-path] [--tables T1,T2]
"""
import os, re, sqlite3, sys, collections

SRC = "/root/pocketnet.core/src/pocketdb"
DB = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") \
     else "/root/.pocketcoin-test/pocketdb/main.sqlite3"

BLOCK = re.compile(r'R"sql\((.*?)\)sql"', re.S)


def corpus():
    """Every R"sql(...) literal in the pocketdb sources, tagged with its file."""
    out = []
    for root, _dirs, files in os.walk(SRC):
        for fn in files:
            if not fn.endswith(".cpp"):
                continue
            path = os.path.join(root, fn)
            try:
                text = open(path, errors="replace").read()
            except OSError:
                continue
            for m in BLOCK.finditer(text):
                sql = m.group(1).strip()
                if not sql:
                    continue
                line = text.count("\n", 0, m.start()) + 1
                out.append((os.path.relpath(path, SRC), line, sql))
    return out


def main():
    want = None
    if "--tables" in sys.argv:
        want = set(sys.argv[sys.argv.index("--tables") + 1].split(","))

    items = corpus()
    print(f"extracted {len(items)} R\"sql()\" statements from {SRC}")

    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    # Half the corpus lives against the web schema; without it those statements
    # fail with "no such table" and the coverage numbers below are a lie.
    web = os.path.join(os.path.dirname(DB), "web.sqlite3")
    if os.path.exists(web):
        try:
            con.execute(f"attach database 'file:{web}?mode=ro' as web")
        except sqlite3.Error as e:
            print(f"(web.sqlite3 not attached: {e})")
    schema_idx = {r[0]: r[1] for r in con.execute(
        "select name, tbl_name from sqlite_master where type='index' and sql is not null")}

    used_by = collections.defaultdict(list)   # index -> [(file,line)]
    prepared = failed = incomplete = 0
    mentions = collections.Counter()

    for path, line, sql in items:
        flat = " ".join(sql.split())
        low = flat.lower()
        tables = {t for t in schema_idx.values() if re.search(rf"\b{t.lower()}\b", low)}
        for t in tables:
            mentions[t] += 1
        if want is not None and not (tables & want):
            continue
        # EXPLAIN QUERY PLAN does not need values, but python's sqlite3 still
        # insists the parameter count matches, so supply Nones. Fragments that
        # are assembled in C++ (`PRAGMA user_version =`) can never prepare and
        # are counted separately rather than silently dropped.
        nparams = flat.count("?")
        try:
            rows = con.execute("EXPLAIN QUERY PLAN " + flat, [None] * nparams).fetchall()
            prepared += 1
        except sqlite3.Error as e:
            if "incomplete input" in str(e):
                incomplete += 1
            else:
                failed += 1
            continue
        plan = " ".join(" ".join(str(c) for c in r[1:]) for r in rows)
        for name in schema_idx:
            if name in plan:
                used_by[name].append((path, line))

    print(f"prepared {prepared}, C++-assembled fragments skipped {incomplete}, other failures {failed}")
    print()
    print(f"{'index':46s} {'table':14s} {'queries using it':>16s}")
    for name, tbl in sorted(schema_idx.items(), key=lambda kv: (-len(used_by[kv[0]]), kv[0])):
        n = len(used_by[name])
        mark = "" if n else "   <-- planner never picks it"
        print(f"{name:46s} {tbl:14s} {n:16d}{mark}")

    print()
    print("statements mentioning each table:")
    for t, n in mentions.most_common(12):
        print(f"  {t:22s} {n}")

    if os.environ.get("QP_DETAIL"):
        print()
        for name in sorted(used_by):
            if not used_by[name]:
                continue
            print(f"\n{name}:")
            for path, line in used_by[name][:8]:
                print(f"   {path}:{line}")


if __name__ == "__main__":
    main()
