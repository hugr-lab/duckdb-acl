-- duckdb-acl schema migration: v30 -> v31 (spec 213, a policy version and what it changed).
-- min_reader: 30 - a v30 build reads the policy as before and never reads the log: it drops every cache at every version, as it did
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- policy_changes: what a policy version changed, written in the write's transaction beside its bump - kind 'object' (an
-- object of one catalog, by its virtual name); a version with no row changed anything else.
CREATE TABLE IF NOT EXISTS acl."policy_changes"("version" BIGINT, "kind" VARCHAR, "vcat" VARCHAR, "name" VARCHAR);
UPDATE acl."meta" SET "value" = '31' WHERE "key" = 'schema_version';
