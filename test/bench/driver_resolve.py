#!/usr/bin/env python3
"""What a function-driver policy (spec 008) costs a statement: the driver's callbacks mocked as SQL table macros (as
acl_functions_driver.test does), N relations, R roles; distinct names and distinct roles - every statement a new
resolution (no acl_objects hit). Prints the median ms a statement over a run of each, against a native baseline.

    python3 test/bench/driver_resolve.py [--duckdb build/release/duckdb] [--names 2000] [--roles 200]
"""
import argparse, os, statistics, subprocess, sys, tempfile, time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run(duckdb, sql):
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as f:
        f.write(sql)
        path = f.name
    try:
        start = time.time()
        out = subprocess.run([duckdb, "-no-agent", "-unsigned", "-csv", "-init", "/dev/null"], stdin=open(path),
                             capture_output=True, text=True, env={k: v for k, v in os.environ.items()
                                                                   if k not in ("AI_AGENT", "CLAUDECODE")})
        wall = time.time() - start
        errors = [l for l in (out.stdout + out.stderr).splitlines() if "Error" in l]
        return wall, errors
    finally:
        os.unlink(path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--duckdb", default=os.path.join(REPO, "build/release/duckdb"))
    p.add_argument("--names", type=int, default=200)
    p.add_argument("--roles", type=int, default=50)
    p.add_argument("--statements", type=int, default=600)
    a = p.parse_args()
    rel = ", ".join(f"('c', 't{i:05d}', 'alias', 'phys.main.t', NULL, NULL)" for i in range(a.names))
    grants = ", ".join(f"('r{j:04d}', 'c', true, '{{\"select\": true}}')" for j in range(a.roles))
    caps = ", ".join(f"('r{j:04d}', 'c', 't{j:05d}', '{{\"select\": true}}')" for j in range(min(a.roles, a.names)))
    head = f"""ATTACH ':memory:' AS phys;
CREATE TABLE phys.main.t(id INT); INSERT INTO phys.main.t VALUES (1);
SET allow_parser_override_extension='fallback';
SET GLOBAL acl_version_check_interval=0;
CREATE MACRO pol_version() AS TABLE SELECT 1::BIGINT AS version;
CREATE MACRO pol_role_catalogs(rs) AS TABLE SELECT * FROM (VALUES {grants}) t(role, vcat, is_main, caps) WHERE list_contains(rs, role);
CREATE MACRO pol_relations(cats, names) AS TABLE SELECT * FROM (VALUES {rel}) t(vcat, vname, form, phys, view_sql, rls) WHERE list_contains(cats, vcat) AND list_contains(names, vname);
CREATE MACRO pol_columns(cats, names) AS TABLE SELECT * FROM (VALUES ('c', 'none', 0, 'id', NULL)) t(vcat, vname, pos, name, expr) WHERE false;
CREATE MACRO pol_aliases(cats) AS TABLE SELECT * FROM (VALUES ('c', 'raw', 'phys.main')) t(vcat, alias_path, phys_path) WHERE list_contains(cats, vcat);
CREATE MACRO pol_functions(cats, names) AS TABLE SELECT * FROM (VALUES ('c', 'none', 'table', 'macro', NULL, 'SELECT 1')) t(vcat, vname, kind, form, target, template) WHERE false;
CREATE MACRO pol_object_caps(rs, cats, names) AS TABLE SELECT * FROM (VALUES {caps}) t(role, vcat, vname, caps) WHERE list_contains(rs, role) AND list_contains(cats, vcat) AND list_contains(names, vname);
SELECT acl_use_functions('{{"policy_version": "pol_version", "role_catalogs": "pol_role_catalogs", "relations": "pol_relations", "relation_columns": "pol_columns", "schema_aliases": "pol_aliases", "functions": "pol_functions", "object_caps": "pol_object_caps"}}');
"""
    n = a.statements
    # every statement a new resolution: a (role, name) pair not seen before in the process
    pairs = [(i % a.roles, (i // a.roles + i) % a.names) for i in range(n)]
    cases = {
        "native (phys.main.t)": ["SELECT count(*) FROM phys.main.t;" for _ in range(n)],
        "a relation, new (role, name)": [f'ACL ROLE "r{r:04d}" SELECT count(*) FROM t{t:05d};' for r, t in pairs],
        "under the alias, new role": [f'ACL ROLE "r{i % a.roles:04d}" SELECT count(*) FROM raw.t;' for i in range(n)],
    }
    base, errors = run(a.duckdb, head)
    if errors:
        print("setup errors:", errors[:3])
        sys.exit(1)
    print(f"driver resolution: {a.names} relations, {a.roles} roles, {n} statements a case")
    for label, statements in cases.items():
        body = "\n".join(statements) + "\n"
        walls = [run(a.duckdb, head + body)[0] for _ in range(3)]
        wall = statistics.median(walls)
        _, errs = run(a.duckdb, head + "\n".join(statements[:20]) + "\n")
        print(f"  {label}: {(wall - base) * 1000 / n:6.3f} ms a statement" + (f"  ERRORS {errs[:1]}" if errs else ""))


if __name__ == "__main__":
    main()
