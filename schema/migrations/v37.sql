-- duckdb-acl schema migration: v36 -> v37 (spec 239, policy as code: the sets of files and what each wrote).
-- min_reader: 34 - no right is read from the new tables: an older build that ignores them serves the same policy
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
CREATE TABLE IF NOT EXISTS acl."policy_sets"("set" VARCHAR PRIMARY KEY, "parts" VARCHAR, "within" VARCHAR, "repository" VARCHAR, "comment" VARCHAR);
CREATE TABLE IF NOT EXISTS acl."policy_set_items"("kind" VARCHAR, "id" VARCHAR, "role" VARCHAR, "set" VARCHAR, "vcat" VARCHAR, "vname" VARCHAR, "state" VARCHAR, PRIMARY KEY ("kind", "id", "role"));
UPDATE acl."meta" SET "value" = '37' WHERE "key" = 'schema_version';
