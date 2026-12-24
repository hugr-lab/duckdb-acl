-- duckdb-acl schema migration: v35 -> v36 (spec 234, the comment of a catalog's and an object's grant).
-- min_reader: 34 - a comment changes no right: an older build that ignores it serves the same policy
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
ALTER TABLE acl."role_catalogs" ADD COLUMN IF NOT EXISTS "comment" VARCHAR;
ALTER TABLE acl."role_object_caps" ADD COLUMN IF NOT EXISTS "comment" VARCHAR;
UPDATE acl."meta" SET "value" = '36' WHERE "key" = 'schema_version';
