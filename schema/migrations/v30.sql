-- duckdb-acl schema migration: v29 -> v30 (spec 207, a function granted in the user's context).
-- min_reader: 30 - a v29 build does not know the column: it would admit a grant AS USER as an ordinary one, read with the node's secrets - wider than granted
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- context: 'user' - the call is admitted in the user's context (spec 207: routed to a call on a connection marked
-- the user's, where a secrets service acting for sessions resolves the user's own secrets); NULL - as before.
ALTER TABLE acl."function_grants" ADD COLUMN IF NOT EXISTS "context" VARCHAR;
UPDATE acl."meta" SET "value" = '30' WHERE "key" = 'schema_version';
