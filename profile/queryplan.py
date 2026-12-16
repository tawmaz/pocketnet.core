#!/usr/bin/env python3
"""queryplan.py — which indexes does the planner actually choose, and what breaks without them?

The index-drop ladder showed 26% of the insert's median cost is index
maintenance. Before dropping any schema index, two questions have to be answered
across the full SQL corpus rather than only standalone literals:

  1. Does any query name the index in an `INDEXED BY` hint? (Note: index names
     contain digits — `RegId1..5`, `String1..7`, `Int1` — so a `[A-Za-z_]+`
     pattern misses 10 hinted indexes. SQLite treats `INDEXED BY` as a hard
     requirement and fails preparation if the named index is missing.)
  2. Does SQLite's query planner pick the index on its own, and if the index is
     dropped, does the plan switch cleanly to another covering/prefix index or
     degrade to a table/index scan?

This script reconstructs full SQL statements across every `Sql(...)` call site
in `src/pocketdb/repositories` (expanding C++ string concatenations, `join(...)`
IN-lists, ternaries, local SQL variables, helper methods, and `NotifierRepository`
union maps), prepares each against `main.sqlite3` (`web.sqlite3` attached) with
`EXPLAIN QUERY PLAN`, and optionally simulates dropping candidate indexes in an
in-memory clone of the production schema (`--drop-check`).

Usage:
  queryplan.py [db-path] [--tables T1,T2] [--drop-check [IDX1,IDX2,...]]
"""
import collections
import os
import re
import sqlite3
import sys

SRC = "/root/pocketnet.core/src/pocketdb"
REPO_SRC = os.path.join(SRC, "repositories")
DB = (
    sys.argv[1]
    if len(sys.argv) > 1 and not sys.argv[1].startswith("--")
    else "/root/.pocketcoin-test/pocketdb/main.sqlite3"
)

BLOCK = re.compile(r'R"sql\((.*?)\)sql"', re.S)
TOKEN = re.compile(r'R"sql\((.*?)\)sql"|"((?:[^"\\]|\\.)*)"', re.S)
HINT_RE = re.compile(r"\bindexed\s+by\s+([A-Za-z0-9_]+)", re.I)


def strip_comments_and_strings(sql: str) -> str:
    """Strip SQL comments and single-quoted literals so `?` parameter counting is exact."""
    out, i, n = [], 0, len(sql)
    while i < n:
        if sql[i : i + 2] == "--":
            j = sql.find("\n", i)
            if j == -1:
                break
            out.append("\n")
            i = j + 1
        elif sql[i : i + 2] == "/*":
            j = sql.find("*/", i + 2)
            if j == -1:
                break
            out.append(" ")
            i = j + 2
        elif sql[i] == "'":
            out.append("''")
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def find_matching(text: str, open_pos: int, open_ch: str = "(", close_ch: str = ")") -> int:
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        if text[i : i + 6] == 'R"sql(':
            j = text.find(')sql"', i + 6)
            if j == -1:
                return -1
            i = j + 5
            continue
        if text[i : i + 2] == "//":
            j = text.find("\n", i)
            i = n if j == -1 else j + 1
            continue
        if text[i : i + 2] == "/*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if text[i] == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def replace_calls(code: str, prefix: str, replacement: str) -> str:
    while True:
        m = re.search(rf"\b{prefix}\s*\(", code)
        if not m:
            break
        open_p = m.end() - 1
        close_p = find_matching(code, open_p)
        if close_p == -1:
            break
        code = code[: m.start()] + replacement + code[close_p + 1 :]
    return code


def pick_ternary_branch(text: str, pick_first: bool = True) -> str:
    res, idx, length = [], 0, len(text)
    while idx < length:
        if text[idx : idx + 6] == 'R"sql(':
            end = text.find(')sql"', idx + 6)
            res.append(text[idx : end + 5])
            idx = end + 5
            continue
        if text[idx] == '"':
            end = idx + 1
            while end < length:
                if text[end] == "\\":
                    end += 2
                elif text[end] == '"':
                    end += 1
                    break
                else:
                    end += 1
            res.append(text[idx:end])
            idx = end
            continue
        if text[idx] == "(":
            close = find_matching(text, idx)
            if close != -1:
                inner = text[idx + 1 : close]
                d, q_pos, c_pos, k = 0, -1, -1, 0
                while k < len(inner):
                    if inner[k : k + 6] == 'R"sql(':
                        k = inner.find(')sql"', k + 6) + 5
                        continue
                    if inner[k] == '"':
                        k += 1
                        while k < len(inner):
                            if inner[k] == "\\":
                                k += 2
                            elif inner[k] == '"':
                                k += 1
                                break
                            else:
                                k += 1
                        continue
                    if inner[k] == "(":
                        d += 1
                    elif inner[k] == ")":
                        d -= 1
                    elif d == 0 and inner[k] == "?" and q_pos == -1:
                        q_pos = k
                    elif d == 0 and inner[k] == ":" and q_pos != -1 and c_pos == -1:
                        c_pos = k
                        break
                    k += 1
                if q_pos != -1 and c_pos != -1:
                    chosen = inner[q_pos + 1 : c_pos] if pick_first else inner[c_pos + 1 :]
                    res.append("(" + pick_ternary_branch(chosen, pick_first) + ")")
                    idx = close + 1
                    continue
        res.append(text[idx])
        idx += 1
    return "".join(res)


def eval_expr(expr: str, env=None):
    """Evaluate a C++ SQL string expression into one or more concrete SQL strings."""
    env = env or {}
    chunks, i, n = [], 0, len(expr)
    while i < n:
        j = expr.find('R"sql(', i)
        if j == -1:
            chunks.append((False, expr[i:]))
            break
        if j > i:
            chunks.append((False, expr[i:j]))
        k = expr.find(')sql"', j + 6)
        chunks.append((True, expr[j + 6 : k]))
        i = k + 5

    rebuilt_variants = [""]
    for is_raw, val in chunks:
        if is_raw:
            rebuilt_variants = [rv + 'R"sql(' + val + ')sql"' for rv in rebuilt_variants]
        else:
            while True:
                m = re.search(r"\bjoin\s*\(", val)
                if not m:
                    break
                op = m.end() - 1
                cp = find_matching(val, op)
                if cp == -1:
                    break
                inner_arg = val[op + 1 : cp]
                rep = '" 302 "' if "transformed" in inner_arg else '" ? "'
                val = val[: m.start()] + rep + val[cp + 1 :]
            val = replace_calls(val, "to_string", '" 1 "')
            val = replace_calls(val, "ShortTxTypeConvertor::toString", '"x"')
            val = re.sub(r"SocialRegistryTypes::[A-Za-z0-9_]+\.ToString\(\)", '" 200 "', val)

            sub_variants = [val]
            for var_name, var_vals in sorted(env.items(), key=lambda kv: -len(kv[0])):
                next_sub = []
                pat = re.compile(rf"(?<![A-Za-z0-9_.]){re.escape(var_name)}(?![A-Za-z0-9_])")
                for sv in sub_variants:
                    parts, p_idx, found = [], 0, False
                    while p_idx < len(sv):
                        if sv[p_idx : p_idx + 6] == 'R"sql(':
                            end_r = sv.find(')sql"', p_idx + 6) + 5
                            parts.append((True, sv[p_idx:end_r]))
                            p_idx = end_r
                        elif sv[p_idx] == '"':
                            end_q = p_idx + 1
                            while end_q < len(sv):
                                if sv[end_q] == "\\":
                                    end_q += 2
                                elif sv[end_q] == '"':
                                    end_q += 1
                                    break
                                else:
                                    end_q += 1
                            parts.append((True, sv[p_idx:end_q]))
                            p_idx = end_q
                        else:
                            nq1, nq2 = sv.find('"', p_idx), sv.find('R"sql(', p_idx)
                            cands = [x for x in (nq1, nq2) if x != -1]
                            next_q = min(cands) if cands else len(sv)
                            seg = sv[p_idx:next_q]
                            if pat.search(seg):
                                found = True
                            parts.append((False, seg))
                            p_idx = next_q
                    if not found:
                        next_sub.append(sv)
                    else:
                        for vv in var_vals[:4]:
                            escaped = 'R"sql(' + vv + ')sql"'
                            rejoined = "".join(
                                seg if is_q else pat.sub(lambda _, e=escaped: e, seg)
                                for is_q, seg in parts
                            )
                            if rejoined not in next_sub:
                                next_sub.append(rejoined)
                sub_variants = next_sub[:12]
            rebuilt_variants = [rv + sv for rv in rebuilt_variants for sv in sub_variants][:16]

    out = []
    for s in rebuilt_variants:
        for pf in (True, False):
            tb = pick_ternary_branch(s, pf)
            sql = "".join(
                (m.group(1) if m.group(1) is not None else m.group(2))
                for m in TOKEN.finditer(tb)
            ).strip()
            if sql and sql not in out:
                out.append(sql)
    return out


def extract_methods(text: str):
    methods = []
    for m in re.finditer(
        r"(?:^|\n)([ \t]*[A-Za-z0-9_<>:,\s*&]+::([A-Za-z0-9_]+)\s*\([^{;]*\)\s*)\{", text
    ):
        bo = m.end() - 1
        bc = find_matching(text, bo, "{", "}")
        if bc != -1:
            methods.append(
                (m.group(2), text.count("\n", 0, m.start()) + 1, bo, bc, text[bo : bc + 1])
            )
    return methods


def reconstruct_calls():
    """Return (call_sites, all_literals) where call_sites = [(rel, line, method, [sql_variants])]."""
    all_literals = []
    for root, _dirs, files in os.walk(SRC):
        for fn in sorted(files):
            if not fn.endswith(".cpp"):
                continue
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, SRC)
            t = open(p, errors="replace").read()
            for m in BLOCK.finditer(t):
                s = m.group(1).strip()
                if s:
                    all_literals.append((rel, t.count("\n", 0, m.start()) + 1, s))

    call_sites = []
    skip_vars = {
        "result", "ids", "authors", "allUIDs", "subsIds", "txs",
        "_locationStr", "tags", "location", "_keyword", "keyword",
    }

    for root, _dirs, files in os.walk(REPO_SRC):
        for fn in sorted(files):
            if not fn.endswith(".cpp") or fn == "BaseRepository.cpp":
                continue
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, SRC)
            text = open(p, errors="replace").read()
            methods = extract_methods(text)

            helper_returns = {}
            for name, _sline, _bo, _bc, body in methods:
                if "Sql(" not in body and 'R"sql(' in body:
                    rets = []
                    for rm in re.finditer(r'\breturn\s+(R"sql\(.*?\)sql")\s*;', body, re.S):
                        rets.extend(eval_expr(rm.group(1)))
                    if rets:
                        helper_returns[name] = rets

            for name, _sline, bo, _bc, body in methods:
                for sm in re.finditer(r"\bSql\s*\(", body):
                    call_line = text.count("\n", 0, bo + sm.start()) + 1
                    open_p = sm.end() - 1
                    close_p = find_matching(body, open_p)
                    arg_expr = body[open_p + 1 : close_p].strip()

                    if name == "IndexSocialLastTx":
                        variants = [v for vs in helper_returns.values() for v in vs]
                    elif rel == "repositories/web/NotifierRepository.cpp" and arg_expr in (
                        "sql",
                        "query",
                        "_sql",
                    ):
                        select_entries = []
                        for em in re.finditer(
                            r'ShortTxType::[A-Za-z0-9_]+\s*,\s*(R"sql\(.*?)(?=\n\s*\}|\n\s*\},)',
                            body,
                            re.S,
                        ):
                            select_entries.extend(eval_expr(em.group(1)))
                        hdr_m = re.search(
                            r'\bheader\s*=\s*(R"sql\(.*?\)sql"\s*(?:\+[^;]+)?)', body, re.S
                        )
                        ftr_m = re.search(r'\bfooter\s*=\s*(R"sql\(.*?\)sql")', body, re.S)
                        hdrs = eval_expr(hdr_m.group(1)) if hdr_m else [""]
                        ftrs = eval_expr(ftr_m.group(1)) if ftr_m else [""]
                        if arg_expr == "query":
                            variants = select_entries
                        elif "_constructSelectsBasedOnFilters" in body:
                            variants = [h + "\n" + se for h in hdrs for se in select_entries]
                        else:
                            variants = [
                                h + "\n" + se + "\n" + f
                                for h in hdrs
                                for se in select_entries
                                for f in ftrs
                            ]
                    else:
                        prefix_body = body[: sm.start()]
                        local_env = {}
                        stmts, cur, idx, length = [], [], 0, len(prefix_body)
                        while idx < length:
                            if prefix_body[idx : idx + 6] == 'R"sql(':
                                end = prefix_body.find(')sql"', idx + 6)
                                if end == -1:
                                    end = length - 5
                                cur.append(prefix_body[idx : end + 5])
                                idx = end + 5
                                continue
                            if prefix_body[idx : idx + 2] == "//":
                                end = prefix_body.find("\n", idx)
                                idx = length if end == -1 else end + 1
                                continue
                            if prefix_body[idx : idx + 2] == "/*":
                                end = prefix_body.find("*/", idx + 2)
                                idx = length if end == -1 else end + 2
                                continue
                            if prefix_body[idx] == '"':
                                end = idx + 1
                                while end < length:
                                    if prefix_body[end] == "\\":
                                        end += 2
                                    elif prefix_body[end] == '"':
                                        end += 1
                                        break
                                    else:
                                        end += 1
                                cur.append(prefix_body[idx:end])
                                idx = end
                                continue
                            ch = prefix_body[idx]
                            if ch in (";", "{", "}"):
                                s_stmt = "".join(cur).strip()
                                if s_stmt:
                                    stmts.append(s_stmt)
                                cur = []
                            else:
                                cur.append(ch)
                            idx += 1

                        for st in stmts:
                            while st.startswith("if") and st[2:3] in (" ", "("):
                                op = st.find("(")
                                cp = find_matching(st, op)
                                if cp != -1:
                                    st = st[cp + 1 :].strip()
                                else:
                                    break
                            if st.startswith("else "):
                                st = st[5:].strip()

                            rep_m = re.match(
                                r"([A-Za-z0-9_]+)\s*=\s*\1\.replace\([^,]+,\s*\d+,\s*([A-Za-z0-9_]+)\)",
                                st,
                            )
                            if rep_m:
                                v_target, v_rep = rep_m.group(1), rep_m.group(2)
                                if v_target in local_env:
                                    reps = list(local_env.get(v_rep, [""]))
                                    if "" not in reps:
                                        reps.append("")
                                    out_v = [
                                        tv.replace("<FULLPART>", rv)
                                        for tv in local_env[v_target]
                                        for rv in reps
                                    ]
                                    local_env[v_target] = list(dict.fromkeys(out_v))[:8]
                                continue

                            am = re.match(
                                r"(?:(?:const\s+)?(?:std::)?(?:string|auto)\s+)?([A-Za-z0-9_]+)\s*(\+?=)\s*(.+)$",
                                st,
                                re.S,
                            )
                            if not am:
                                continue
                            vname, op_sym, rhs = am.group(1), am.group(2), am.group(3).strip()
                            if vname in skip_vars:
                                continue
                            hm = re.match(r"([A-Za-z0-9_]+)\s*\(\s*\)$", rhs)
                            if hm and hm.group(1) in helper_returns:
                                rhs_vals = helper_returns[hm.group(1)]
                            elif (
                                'R"sql(' in rhs
                                or '"' in rhs
                                or any(k in rhs for k in local_env)
                            ):
                                rhs_vals = eval_expr(rhs, local_env)
                            else:
                                continue
                            if not rhs_vals:
                                rhs_vals = [""]
                            if op_sym == "=":
                                prev_vals = local_env.get(vname, [])
                                local_env[vname] = (
                                    prev_vals + [v for v in rhs_vals if v not in prev_vals]
                                )[-6:]
                            elif op_sym == "+=":
                                base_vals = local_env.get(vname, [""])
                                new_vals = list(base_vals)
                                for bv in base_vals:
                                    for rv in rhs_vals:
                                        nv = bv + " " + rv
                                        if nv not in new_vals:
                                            new_vals.append(nv)
                                local_env[vname] = new_vals[-8:]

                        variants = eval_expr(arg_expr, local_env)

                    call_sites.append((rel, call_line, name, variants))

    return call_sites, all_literals


def build_scratch_schema(ro_main: sqlite3.Connection, web_path: str) -> sqlite3.Connection:
    """Clone the DDL (and any sqlite_stat1 rows) of main + web into an in-memory connection."""
    mem = sqlite3.connect(":memory:")
    mem.execute("attach database ':memory:' as web")
    for typ in ("table", "index", "view"):
        for _name, sql in ro_main.execute(
            "select name, sql from main.sqlite_master where type=? and sql is not null and name not like 'sqlite_%'",
            (typ,),
        ):
            mem.execute(sql)
    if os.path.exists(web_path):
        ro_web = sqlite3.connect(f"file:{web_path}?mode=ro", uri=True)
        for typ in ("table", "index", "view"):
            for name, sql in ro_web.execute(
                "select name, sql from sqlite_master where type=? and sql is not null and name not like 'sqlite_%'",
                (typ,),
            ):
                if name.startswith("Content_"):
                    continue
                sql_w = re.sub(
                    r"(?i)\b(create\s+(?:virtual\s+)?table\s+(?:if\s+not\s+exists\s+)?)(?!web\.)",
                    r"\1web.",
                    sql,
                    count=1,
                )
                sql_w = re.sub(
                    r"(?i)\b(create\s+(?:unique\s+)?index\s+(?:if\s+not\s+exists\s+)?)(?!web\.)",
                    r"\1web.",
                    sql_w,
                    count=1,
                )
                sql_w = re.sub(
                    r"(?i)\b(create\s+view\s+(?:if\s+not\s+exists\s+)?)(?!web\.)",
                    r"\1web.",
                    sql_w,
                    count=1,
                )
                mem.execute(sql_w)
        if ro_web.execute(
            "select count(*) from sqlite_master where name='sqlite_stat1'"
        ).fetchone()[0]:
            mem.execute("ANALYZE web")
            mem.executemany(
                "insert into web.sqlite_stat1 values (?,?,?)",
                ro_web.execute("select tbl, idx, stat from sqlite_stat1").fetchall(),
            )
            mem.execute("ANALYZE sqlite_master")
        ro_web.close()
    if ro_main.execute(
        "select count(*) from main.sqlite_master where name='sqlite_stat1'"
    ).fetchone()[0]:
        mem.execute("ANALYZE main")
        mem.executemany(
            "insert into main.sqlite_stat1 values (?,?,?)",
            ro_main.execute("select tbl, idx, stat from main.sqlite_stat1").fetchall(),
        )
        mem.execute("ANALYZE sqlite_master")
    return mem


def main():
    want = None
    if "--tables" in sys.argv:
        want = set(sys.argv[sys.argv.index("--tables") + 1].split(","))

    drop_check = None
    if "--drop-check" in sys.argv:
        idx = sys.argv.index("--drop-check")
        if idx + 1 < len(sys.argv) and not sys.argv[idx + 1].startswith("--"):
            drop_check = [x for x in sys.argv[idx + 1].split(",") if x]
        else:
            drop_check = []  # default: check all unhinted schema indexes

    call_sites, all_literals = reconstruct_calls()
    repo_literals = [x for x in all_literals if x[0].startswith("repositories/")]

    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    web_path = os.path.join(os.path.dirname(DB), "web.sqlite3")
    if os.path.exists(web_path):
        try:
            con.execute(f"attach database 'file:{web_path}?mode=ro' as web")
        except sqlite3.Error as e:
            print(f"(web.sqlite3 not attached: {e})")

    schema_idx = {
        r[0]: r[1]
        for r in con.execute(
            "select name, tbl_name from sqlite_master where type='index' and sql is not null"
        )
    }

    hinted_by = collections.defaultdict(set)
    for rel, lno, s in all_literals:
        for hm in HINT_RE.finditer(s):
            if hm.group(1) in schema_idx:
                hinted_by[hm.group(1)].add((rel, lno))

    used_by = collections.defaultdict(list)
    prepared_sites = 0
    unprepared_sites = []
    prepared_variants = []  # (loc, sql, nparams, plan_lines)
    mentions = collections.Counter()

    for rel, call_line, method, variants in call_sites:
        site_ok = False
        site_err = ""
        for sql in variants:
            low = sql.lower()
            tables = {t for t in schema_idx.values() if re.search(rf"\b{t.lower()}\b", low)}
            if want is not None and not (tables & want):
                site_ok = True
                continue
            for hm in HINT_RE.finditer(sql):
                if hm.group(1) in schema_idx:
                    hinted_by[hm.group(1)].add((rel, call_line))
            nparams = strip_comments_and_strings(sql).count("?")
            try:
                rows = con.execute("EXPLAIN QUERY PLAN " + sql, [None] * nparams).fetchall()
                site_ok = True
            except sqlite3.Error as e:
                site_err = str(e)
                continue
            for t in tables:
                mentions[t] += 1
            plan_lines = [str(r[3]) for r in rows]
            plan_text = "\n".join(plan_lines)
            loc = f"{rel}:{call_line} ({method})"
            prepared_variants.append((loc, sql, nparams, plan_lines))
            for name in schema_idx:
                if re.search(rf"\b{re.escape(name)}\b", plan_text):
                    if (rel, call_line) not in used_by[name]:
                        used_by[name].append((rel, call_line))
        if site_ok:
            prepared_sites += 1
        else:
            unprepared_sites.append((rel, call_line, method, site_err))

    norm_variants = [" ".join(sql.split()) for _, sql, _, _ in prepared_variants]
    covered_lits = sum(
        1 for _, _, s in repo_literals if any(" ".join(s.split()) in pv for pv in norm_variants)
    )

    print(
        f"reconstructed {len(call_sites)} Sql() call sites from {REPO_SRC} "
        f"({len(repo_literals)} repository R\"sql()\" literals, {len(all_literals)} total incl. migrations)"
    )
    print(
        f"prepared {prepared_sites}/{len(call_sites)} call sites ({100.0 * prepared_sites / max(1, len(call_sites)):.1f}%), "
        f"{len(prepared_variants)} query variants, covering {covered_lits}/{len(repo_literals)} "
        f"({100.0 * covered_lits / max(1, len(repo_literals)):.1f}%) repository literals"
    )
    if unprepared_sites:
        print(f"unprepared call sites ({len(unprepared_sites)}):")
        for rel, line, method, err in unprepared_sites:
            print(f"  {rel}:{line} ({method}) -> {err}")

    unhinted = [n for n in sorted(schema_idx) if not hinted_by[n]]
    print(
        f"\nschema indexes: {len(schema_idx)} user-defined "
        f"({len(schema_idx) - len(unhinted)} hinted by INDEXED BY, {len(unhinted)} unhinted)"
    )
    print()
    print(f"{'index':46s} {'table':15s} {'hinted':>7s} {'plan sites':>11s}  verdict")
    for name, tbl in sorted(
        schema_idx.items(),
        key=lambda kv: (len(hinted_by[kv[0]]) > 0, len(used_by[kv[0]]), kv[0]),
    ):
        nh = len(hinted_by[name])
        nu = len(used_by[name])
        if nh:
            verdict = "hard-wired (INDEXED BY)"
        elif nu:
            verdict = "unhinted, planner-used"
        else:
            verdict = "<-- UNUSED (unhinted & planner never picks it)"
        print(f"{name:46s} {tbl:15s} {nh:7d} {nu:11d}  {verdict}")

    if os.environ.get("QP_DETAIL"):
        print()
        for name in sorted(schema_idx):
            if not used_by[name]:
                continue
            print(f"\n{name} (hinted={len(hinted_by[name])}, plan_sites={len(used_by[name])}):")
            for path, line in used_by[name][:12]:
                print(f"   {path}:{line}")

    if drop_check is not None:
        targets = drop_check if drop_check else unhinted
        print(f"\n--- read-side degradation check ({len(targets)} indexes) ---")
        base_mem = build_scratch_schema(con, web_path)
        base_plans = []
        for loc, sql, nparams, _ in prepared_variants:
            rows = base_mem.execute("EXPLAIN QUERY PLAN " + sql, [None] * nparams).fetchall()
            base_plans.append((loc, sql, nparams, [str(r[3]) for r in rows]))
        base_mem.close()

        for cand in targets:
            if cand not in schema_idx:
                print(f"\n[{cand}] not in main.sqlite3 schema")
                continue
            scratch = build_scratch_schema(con, web_path)
            scratch.execute(f"DROP INDEX {cand}")
            hard_fails, scan_degrades, index_switches = [], [], []
            seen_fail, seen_scan, seen_switch = set(), set(), set()
            for loc, sql, nparams, bplan in base_plans:
                try:
                    nplan = [
                        str(r[3])
                        for r in scratch.execute(
                            "EXPLAIN QUERY PLAN " + sql, [None] * nparams
                        ).fetchall()
                    ]
                except sqlite3.Error as e:
                    if loc not in seen_fail:
                        seen_fail.add(loc)
                        hard_fails.append((loc, str(e)))
                    continue
                if nplan != bplan:
                    rem = [x for x in bplan if x not in nplan]
                    add = [x for x in nplan if x not in bplan]
                    if any(x.startswith("SCAN ") for x in add):
                        if loc not in seen_scan:
                            seen_scan.add(loc)
                            scan_degrades.append((loc, rem, add))
                    else:
                        if loc not in seen_switch:
                            seen_switch.add(loc)
                            index_switches.append((loc, rem, add))
            scratch.close()
            print(
                f"\n[{cand}] ({schema_idx[cand]}): "
                f"hard_fail={len(hard_fails)} degrade_to_scan={len(scan_degrades)} switch_index={len(index_switches)}"
            )
            for loc, err in hard_fails:
                print(f"  HARD FAIL: {loc} -> {err}")
            for loc, rem, add in scan_degrades:
                print(f"  DEGRADE TO SCAN: {loc}\n    was: {rem}\n    now: {add}")
            for loc, rem, add in index_switches:
                print(f"  SWITCH INDEX: {loc}\n    was: {rem}\n    now: {add}")


if __name__ == "__main__":
    main()
