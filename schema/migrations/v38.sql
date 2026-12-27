-- duckdb-acl schema migration: v37 -> v38 (spec 251, which doors a role may use).
-- min_reader: 38 - an older build does not know the restriction and would seat a role at every door
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- role_doors: the doors a role may come through - ALTER ROLE <role> SET DOORS (...); the door '' is "none".
CREATE TABLE IF NOT EXISTS acl."role_doors"("role" VARCHAR, "door" VARCHAR, PRIMARY KEY ("role", "door"));
UPDATE acl."meta" SET "value" = '38' WHERE "key" = 'schema_version';
