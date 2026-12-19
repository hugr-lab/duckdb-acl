// The `ACL` prefix's parser_override entry (specs/001): reads `ACL ROLE "<role>"` / `ACL TOKEN '<token>'` /
// `ACL SESSION` / `ACL ADMIN` with a grammar rule (spec 150, acl_grammar.hpp), takes exactly one prefix, verifies
// the principal offline, parses the remainder as its own text and rewrites it. FALLBACK semantics: anything
// unrecognized falls through to the native parser; a recognized prefix that fails enforcement throws (a non-success
// result would be silently re-parsed natively - an enforcement bypass).

#pragma once

#include "acl_grammar.hpp"
#include "acl_policy.hpp"

namespace duckdb {
struct DBConfig;
class ExtensionLoader;
class SQLStatement;
struct ParserOptions;

namespace acl {

class AclGrammarCache;

//! Register acl's grammars (`acl`, `acl_bound`) on the database config; the store keeps their cache (spec 200 stage 4b:
//! no parser override). They are compiled, and the open connections switched to `acl`, when the extension loading acl
//! (`acl`, or a module that builds it in) has loaded
void RegisterAclParser(ExtensionLoader &loader, shared_ptr<PolicyStore> store);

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

//! spec 200 stage 4b: a prefixed statement of an ordinary connection (`ACL <principal> … <statement>`) as the grammar
//! read it
struct PrefixedRead {
	GrammarPrefix head;
	//! the statement a rule read - none when no rule read what follows the head (`rest`)
	unique_ptr<SQLStatement> statement;
	//! the statement's text as duckdb gives it - the head included
	string text;
	//! what follows the head when no rule read it
	string rest;
	//! where what follows the head starts in `text`
	idx_t rest_offset = 0;
	//! another statement follows in the text: a prefix covers the last one only
	bool more_statements = false;
	//! why the head does not read ('' when it does): refused where the statement is decided, audited
	string head_refusal;
};
//! spec 200 stage 4b: a prefixed statement decided when duckdb reaches it
unique_ptr<SQLStatement> DecidePrefixedStatement(ParserOptions &options, PrefixedRead read);
//! spec 200 stage 4b: a statement nobody prefixed - duckdb's own, but for a quack server's drain while a door is open
unique_ptr<SQLStatement> DecideTopStatement(ParserOptions &options, unique_ptr<SQLStatement> statement,
                                            const string &text);

} // namespace acl
} // namespace duckdb
