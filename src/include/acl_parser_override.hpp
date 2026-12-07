// The `ACL` prefix's parser_override entry (specs/001): reads `ACL ROLE "<role>"` / `ACL TOKEN '<token>'` /
// `ACL SESSION` / `ACL ADMIN` with a grammar rule (spec 150, acl_grammar.hpp), takes exactly one prefix, verifies
// the principal offline, parses the remainder as its own text and rewrites it. FALLBACK semantics: anything
// unrecognized falls through to the native parser; a recognized prefix that fails enforcement throws (a non-success
// result would be silently re-parsed natively - an enforcement bypass).

#pragma once

#include "acl_policy.hpp"

namespace duckdb {
class DBConfig;
class SQLStatement;
struct ParserOptions;

namespace acl {

class AclGrammarCache;

//! Register the ACL parser override on the database config, carrying the shared policy store
void RegisterAclParser(DBConfig &config, shared_ptr<PolicyStore> store);

//! spec 114: `USE SCHEMA <path>[;]` as the one statement of the text -> `SET acl_use_schema = '<path>'` (no duckdb
//! grammar has it), `USE <catalog>.<schema path>` of three parts or more -> `SET schema = '…'`; any other text
//! unchanged. Read by the routing rules (spec 193). The override and the Flight door read it alike.
string UseSchemaAsSet(AclGrammarCache &grammar, const string &text);

//! spec 200 stage 4: a top-level statement of a bound connection, decided when duckdb reaches it (the bound grammar's
//! transform calls this) - `text` is what duckdb gives the statement, which its decision's note is found by. A
//! statement duckdb parses while a query runs (a type, a column list), one of the door's own, or one on no bound
//! connection comes back as it is.
unique_ptr<SQLStatement> DecideBoundStatement(ParserOptions &options, unique_ptr<SQLStatement> statement,
                                              const string &text);

} // namespace acl
} // namespace duckdb
