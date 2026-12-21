-- duckdb-acl schema migration: v34 -> v35 (spec 225, the cluster's own issuer).
-- min_reader: 34 - an older build reads such an issuer's keys without the node's service account and trusts no token of it
-- Run against the database that holds the `acl` policy schema, then re-open with acl_use_db.
-- Written for the duckdb dialect; see schema/acl_schema.sql for what another engine may need changing.
-- kubernetes: the issuer's documents are read with the node's service account token, over TLS verified by the cluster's CA.
ALTER TABLE acl."issuers" ADD COLUMN IF NOT EXISTS "kubernetes" BOOLEAN;
UPDATE acl."meta" SET "value" = '35' WHERE "key" = 'schema_version';
