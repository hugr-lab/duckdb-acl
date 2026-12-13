-- duckdb-acl schema migration: v32 -> v33 (spec 212, a call in the user's context: a script of its own).
-- min_reader: 30 - an older build runs a user context call without the script, as it did
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- call_script / call_on_error: the SQL a call in the user's context runs on its own connection first, as the node in the
-- user's context, and 'fail' (NULL) or 'continue' - beside session_script, at the same three places.
ALTER TABLE acl."roles" ADD COLUMN IF NOT EXISTS "call_script" VARCHAR;
ALTER TABLE acl."roles" ADD COLUMN IF NOT EXISTS "call_on_error" VARCHAR;
ALTER TABLE acl."resource_groups" ADD COLUMN IF NOT EXISTS "call_script" VARCHAR;
ALTER TABLE acl."resource_groups" ADD COLUMN IF NOT EXISTS "call_on_error" VARCHAR;
ALTER TABLE acl."role_resource_groups" ADD COLUMN IF NOT EXISTS "call_script" VARCHAR;
ALTER TABLE acl."role_resource_groups" ADD COLUMN IF NOT EXISTS "call_on_error" VARCHAR;
UPDATE acl."meta" SET "value" = '33' WHERE "key" = 'schema_version';
