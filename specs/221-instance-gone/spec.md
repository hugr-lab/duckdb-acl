# Spec 221: nothing acl answers while its instance is torn down stops the process

- **Status**: implemented
- **Date**: 2026-12-14
- **Author**: the hugr-platform load test (an etl node's scale-down, relayed by the platform session), Claude
- **Builds on**: spec 069 (gauges, read by whoever snapshots), 076 (acl-otel reads them on its own thread), 203 (the
  store's settings read through the instance)

## Problem

An etl node stopped cleanly, then died:

```
hugr_node: stopped
terminate called after throwing an instance of 'duckdb::BinderException'
  what():  {"exception_type":"Binder","exception_message":"acl catalog: database instance is gone"}
```

A DuckDB instance goes when its last `shared_ptr` does; its destructor then detaches every database (the policy store,
the sources - checkpoints after dbt's writes) before it resets its object cache. In that window the policy store and the
audit registry are alive (the system catalog's function infos and the object cache hold them) while the instance is not.
acl-otel's metrics thread - stopped only when the object cache is reset - reads every gauge each tick; acl's
`acl.sessions.max` reads `PolicyStore::MaxSessions` → `CatalogBackend::SettingInt64` → `Db()`, which throws when the
instance is gone. Nothing on that thread catches it: `std::terminate`. (Not new: the chain is the same at duckdb-acl
8f9ba53.)

## Design

- **A setting read never throws**: `CatalogBackend::SettingInt64` / `SettingBool` / `SettingString` lock the instance
  themselves and answer the fallback when it is gone. Nothing that reads a setting may stop the process; while the
  instance is torn down nothing it decides matters.
- **A gauge reader never throws**: the store's readers (`with_store`, `acl.sessions.live`, `acl.jwks.age`) catch what
  their reading throws - a reading not made is -1 (or no series). They run on whoever snapshots.
- `SweepCaches`' check of a gone instance is real (it called `Db()`, which throws, so the check was dead).

Outside acl (reported, not changed here): acl-otel's metrics tick has no catch around it, and duckdb-ext-common's
`AuditGauges::Snapshot` calls each reader bare - a reader of any extension that throws stops the process the same way.

## Testing

`test_acl_instance_gone.cpp`: an object-cache entry whose destructor - run while the instance is torn down, its weak
pointer expired, the store and the registry alive - snapshots every gauge and reads `MaxSessions`: no throw, the
gauges answer, the setting is its fallback (1000, not the instance's 7). It fails without the change with the node's
exact error.

## Alternatives considered

- **Stopping acl-otel before the instance's teardown**: acl-otel's (it stops with the object cache); acl's readers must
  not throw whoever calls them.
- **Holding the instance in the store**: a cycle - the store is the instance's.
