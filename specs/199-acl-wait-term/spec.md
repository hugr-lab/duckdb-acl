# Spec 199: a node from one file - `PRAGMA acl_wait_term`

- **Status**: implemented
- **Date**: 2026-12-07
- **Author**: hugr-lab (the owner, 2026-12-07: "PRAGMA wait_term - we start as now, and it only waits")

## Summary

An open node is a DuckDB CLI reading one file: `duckdb -init node.sql`. It starts in memory; the file installs and
loads acl from community-extensions (`INSTALL acl FROM community; LOAD acl;` - signed, so no `-unsigned`; that flag is
for a GitHub release's file only), attaches the databases (the policy catalog, the sources), writes the policy, serves the doors - and its last statement, `PRAGMA acl_wait_term`, waits until the
process is asked to stop. Then the rest of the file runs (a drain, the doors' stop, if the operator wrote them) and the
CLI exits. One command, in a container too, where the CLI's input is closed.

## Problem

- The file works today on one connection: the CLI sends each line's statements on their own, so `ATTACH`,
  `acl_use_db`, `SET GLOBAL …` and `ACL ADMIN …` lines follow each other (`test/live/serve.sh` does it).
- But after the file the CLI reads its input. With a terminal it waits; with the input closed - a container without
  `-i`, systemd - it reads the end at once and exits, and the doors with it. `tail -f /dev/null | duckdb …` or
  `docker run -i` keep it open, and SIGTERM then kills the process without the file's own end.

## Design

`PRAGMA acl_wait_term` (no arguments) blocks until one of:

- **SIGTERM** (Linux, macOS) - the orchestrator's stop. The statement answers one row, `ended = 'sigterm'`, and the
  CLI goes on with the file.
- **Ctrl-C** - the CLI interrupts the running statement. It ends as an interrupted statement does
  (`INTERRUPT Error`), and the CLI goes on with the file too; with a terminal, the prompt comes back and the doors keep
  serving.
- **Windows:** the OS sends no SIGTERM. The wait ends on the console's Ctrl-C and Ctrl-Break
  (`SetConsoleCtrlHandler`), `ended = 'console'`; a console close or a shutdown terminates the process as before (a
  handler could only delay it).

It does nothing else: no drain, no stop. What follows it in the file is the operator's:

```sql
SELECT acl_flight_serve('grpc+tls://0.0.0.0:31337', '/certs/tls.crt', '/certs/tls.key');
PRAGMA acl_wait_term;
SELECT acl_drain();                                   -- seat no one new
SELECT acl_flight_stop('grpc+tls://0.0.0.0:31337');   -- end the sessions, release the port
```

Without them, the CLI exits after the wait, and the doors stop at exit (spec 084).

### Rules

- **The SIGTERM handler is the wait's alone.** It is installed when the wait begins and the previous one is put back
  when it ends, so SIGTERM outside the wait does what it did. The handler sets a flag; the wait looks at it and at the
  statement's interrupt every 100 ms.
- **One wait at a time per process.** A second is refused while one waits: one signal cannot end two.
- **A principal cannot reach it**: under a prefix every PRAGMA but `table_info` / `show_tables` is refused. `ACL
  NATIVE` stays the break-glass it is (the owner, 2026-10-15: nothing is refused there): a passthrough principal can
  call it as it can any SQL. The node's own wait - the last line of its file, before any session exists - holds the
  one wait of the process, so a later one is refused.
- **What the wait holds.** A PRAGMA that answers a query runs where duckdb expands statements, on the connection's
  own thread (never a scheduler worker - `SET threads` joins those, hugr-node #6), inside the auto-commit transaction
  duckdb opens for the expansion. Transactions are per database and lazy: the statement holds one only on the
  databases it touched - the default database and the system catalog (the pragma's name is looked up on the search
  path), never an attached one. A node starts in memory and attaches its databases, so nothing it serves is held:
  their commits checkpoint and their old row versions are cleaned up as before. A checkpoint is per database - at a
  commit past `checkpoint_threshold`, by `CHECKPOINT`, at DETACH - and it is skipped only for a commit that updated or
  dropped something while another transaction is open on THAT database. So the one layout that is held is a file as
  the default database (`duckdb node.duckdb`, or `USE` of a file before the wait): there such commits skip their
  automatic checkpoint until the wait ends. The docs say to start in memory.
- The name starts with `acl_`, our functions' prefix.

## Enforcement & security

Nothing a principal can reach but through `ACL NATIVE`, the break-glass: refused under every other prefix. The
handler is installed only while a statement waits, and one statement waits at a time.

## Testing

- `test/cpp/test_acl_wait_term.cpp`:
  - a child process loads acl and waits; SIGTERM ends the wait - it answers `sigterm`, the statement after it runs,
    the process exits 0;
  - a child that sleeps after its wait: a second SIGTERM terminates it by the signal - the handler was put back;
  - `Interrupt()` (the CLI's Ctrl-C) ends the wait with `INTERRUPT Error: Interrupted!`;
  - a second wait while one waits is refused (the other connection runs with `max_execution_time`, so a wait it
    should not have got cannot hang the test);
  - what the wait holds: an attached file database, `checkpoint_threshold = '1KB'`. Control - a transaction open on
    it keeps an updating commit's WAL. Subject - with only the wait open, the updating commit checkpoints it (WAL 0
    bytes).
- `test/sql/acl_wait_term.test`: registered as a pragma; `ACL ROLE "r" PRAGMA acl_wait_term` refused.
- By hand: `duckdb -init node.sql < /dev/null` serves the Flight door, waits, and on SIGTERM answers `sigterm`, runs
  the file's last lines (the door's stop) and exits 0.
- Windows: built by the distribution workflow, not driven (no console in CI).
- Docs: deployment.md, "A node from one file".

## Alternatives considered

- **Keep the input open** (`docker run -i`, `tail -f /dev/null |`): no code, but SIGTERM kills the process without
  the file's end - no drain, no stop, no final checkpoint.
- **A table function** that blocks: it runs on a scheduler worker; `SET threads` would wait for it forever.
- **Drain and stop inside the wait:** the owner's call - it only waits; the file says what happens next.

## Follow-ups

- hugr-node's `hugr_node_run` waits the same way, inside the expansion's transaction, for the node's life - check
  that its default database is in memory (then nothing is held).
- hugr-node builds this acl in and has its own SIGTERM handling: an `acl_wait_term` there (only through `ACL NATIVE`)
  would take SIGTERM for its wait. The platform part may refuse it on a cluster node.
