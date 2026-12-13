-- duckdb-acl schema migration: v31 -> v32 (spec 214, a source's metadata cache reset on every node).
-- min_reader: 30 - a v31 or v30 build reads the policy as before; it does not run a source's reset (it never did)
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- source_cache_reset: the SQL that resets an attached physical catalog's metadata cache on the other nodes, per level.
CREATE TABLE IF NOT EXISTS acl."source_cache_reset"("database" VARCHAR, "level" VARCHAR, "sql" VARCHAR, PRIMARY KEY ("database", "level"));
-- changes_pruned: the highest version whose policy_changes rows may have been pruned.
INSERT INTO acl."meta" SELECT 'changes_pruned', '0' WHERE NOT EXISTS (SELECT 1 FROM acl."meta" WHERE "key" = 'changes_pruned');
UPDATE acl."meta" SET "value" = '32' WHERE "key" = 'schema_version';
