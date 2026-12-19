-- duckdb-acl schema migration: v33 -> v34 (spec 223, a service's pool runs a statement as its user).
-- min_reader: 34 - an older build does not know the right and would run an acting call as the pool's own principal
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- role_act_for: the roles a role (a pool's) may act for - ALTER ROLE <pool> SET ACT FOR ROLES (...).
CREATE TABLE IF NOT EXISTS acl."role_act_for"("role" VARCHAR, "target" VARCHAR, PRIMARY KEY ("role", "target"));
UPDATE acl."meta" SET "value" = '34' WHERE "key" = 'schema_version';
