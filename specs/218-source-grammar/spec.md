# Spec 218: a source's cache reset scripts and its refresh, as management statements

- **Status**: implemented
- **Date**: 2026-12-13
- **Author**: the owner (2026-12-13: "let's add the grammar" - over showing `platform.*` calls in the DBeaver plugin),
  Claude

## Summary

Spec 214's reset scripts and refresh had functions only (`acl_set_source_cache_reset`, `acl_drop_source_cache_reset`,
`acl_refresh_source` and their `platform.*` forms); its grammar was left "not built". The DBeaver plugin shows what it
runs as management SQL, never a `platform.*` call (acl-clients spec 008), so the plugin's editor for these needs
statements. They are added, on the same word as `GRANT | REVOKE SOURCE`:

```sql
ALTER SOURCE <database> SET CACHE RESET TABLE | SCHEMA | SOURCE '<sql>'   -- '' = nothing at that level
ALTER SOURCE <database> DROP CACHE RESET [TABLE | SCHEMA | SOURCE]        -- back to the extension's default
REFRESH SOURCE <database>[.<schema>[.<table>]]
```

## Design

- **One level a statement**, as the writer takes one (`acl_set_source_cache_reset(database, level, sql)`); an editor
  setting three levels writes three statements. Spec 214's sketch (`ALTER PHYSICAL CATALOG … SET CACHE RESET (TABLE
  '…', SCHEMA '…', SOURCE '…')`) gave way to the word acl already uses for a physical source (`GRANT SOURCE`, spec
  118.3) and to the writer's shape.
- **Rules** (acl_mgmt_grammar.cpp): `AclAlterSource <- 'ALTER' 'SOURCE' AclName AclSourceChange`, `AclSourceChange <-
  AclSetCacheReset / AclDropCacheReset`, `AclSetCacheReset <- 'SET' 'CACHE' 'RESET' AclCacheResetLevel
  AclQuotedValue`, `AclDropCacheReset <- 'DROP' 'CACHE' 'RESET' AclCacheResetLevel?`, `AclCacheResetLevel <- 'TABLE' /
  'SCHEMA' / 'SOURCE'`; `AclRefreshSource <- 'REFRESH' 'SOURCE' AclPath` - the path's parts (`NamePath`), one to three,
  as the function's arguments. The script is one literal, stored as written (spec 214's writer).
- **Routing** (spec 193): `ALTER SOURCE` joins `AclRouteAlter`, `REFRESH SOURCE` `AclRouteWords`; `refresh` is reserved
  from a module's keywords. A form no rule reads is refused in its own words (`AclFormAlterSource`,
  `AclFormRefreshSource`, `FormUsage`).
- **Rights**: the compiled calls are judged as their functions are (`AuthorizeMgmt`): the scripts the `policy` bundle's
  (POLICY), the refresh the `cluster` bundle's (INFRASTRUCTURE) or passthrough. Every statement answers `(ok,
  message)` (spec 179).

## Enforcement & security

Nothing new is reachable: each statement compiles to the function spec 214 already authorizes, with its arguments as
values. The script is the node's power (it runs as the node), written only by the policy bundle.

## Testing

`acl_source_cache_reset.test`, spec 218's section: a level's script set by statement (and `''` = nothing), `REFRESH
SOURCE` of a table and of a database running the bound scripts, a path past the table refused, the scripts refused to
the cluster bundle and the refresh to a principal without it, `DROP CACHE RESET` of one level and of all, the forms'
usage texts.

## Alternatives considered

- **`ALTER PHYSICAL CATALOG`** (spec 214's sketch): a second word for the same object.
- **All three levels in one statement**: a statement compiles to one call today; the plugin writes up to three
  statements, each answered.
- **The plugin showing `platform.*` calls**: against acl-clients spec 008's rule (the preview is the grammar).
