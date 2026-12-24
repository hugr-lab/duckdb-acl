//===----------------------------------------------------------------------===//
// acl_admin_sql.hpp — the ACL management grammar (spec 008) and its authorization gate
//
// `ACL ADMIN CREATE VIRTUAL CATALOG ...`, `GRANT CATALOG ... TO ROLE ...`, `ALTER ...`, `DROP ...`
// and the rest compile, with no parse-time side effects, into calls of the acl_* admin functions - the
// families spec 150 moved by the grammar's rules (acl_mgmt_grammar.cpp), the rest here from their text;
// AuthorizeMgmt (acl_platform.hpp) then judges every compiled call against the principal's rights
// (spec 009 / 117) before anything runs. The parser override (acl_parser_override.cpp) is the only caller:
// it recognises the `ACL <management>` marker after a principal and hands the text here.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_grammar.hpp"
#include "acl_policy.hpp"

#include "duckdb/common/types/value.hpp"
#include "duckdb/parser/parser_options.hpp"

namespace duckdb {
class SQLStatement;

namespace acl {
class AclGrammarCache;

//! `SELECT <function>(<args>)` - what every management form compiles to (the authorizer judges the call), and the
//! call ATTACH … LINEAGE adds (spec 112 §9)
unique_ptr<SQLStatement> MakeAdminCall(const string &function, const vector<Value> &args);

//! Where in a batch's text its statements start (spec 239): of each one answered, and of the one a refusal thrown out
//! of the reader is about - nothing when that is the text as a whole
struct BatchPlaces {
	vector<optional_idx> starts;
	optional_idx refused;
};

//! Compile a management batch (statements separated by `;`) into admin-function calls. Parse-time
//! only: nothing is written until the statements execute. A statement that does not read is refused (a
//! ParserException from the tokenizer, a BinderException from a form).
//! `current_session` is the ops id of the session the batch runs under ('' off a session): what
//! `PROFILE SESSION CURRENT` names (spec 074 slice 3).
//! spec 150, stage 3: the batch is read by `grammar`'s management rules; a statement no rule reads is refused.
vector<unique_ptr<SQLStatement>> ParseMgmtBatch(const string &text, const string &current_session,
                                                AclGrammarCache &grammar, const ParserOptions &options,
                                                optional_ptr<BatchPlaces> places = nullptr);
//! spec 200: one management statement a rule read (MgmtParsed, not unread) compiled into its admin-function call -
//! what ParseMgmtBatch does to each statement of its batch
unique_ptr<SQLStatement> CompileMgmtStatement(MgmtParsed entry, const string &current_session);

//! spec 082: whether text opens with `GRANT SECRET` / `REVOKE SECRET` - the node's secrets service,
//! not the ACL: judged by the `secrets` capability, never by an administration scope.
//! spec 193: each statement judged by its head on the routing rules (`AclGrammarCache::RouteStatements`)
bool IsSecretsStart(const vector<StatementRoute> &routes);
//! Compile a batch of GRANT / REVOKE SECRET statements (nothing else may be in it) into the service
//! catalog's own calls; the catalog is the one each statement names or the one attached
//! (PolicyStore::SecretService).
//! spec 150 3g-2a: the statements are read by the management grammar's rules (`grammar`, `options` as
//! ParseMgmtBatch's).
vector<unique_ptr<SQLStatement>> ParseSecretsBatch(const string &text, PolicyStore &store, AclGrammarCache &grammar,
                                                   const ParserOptions &options);
//! spec 200: one GRANT / REVOKE SECRET statement a rule read compiled into the service catalog's call
unique_ptr<SQLStatement> CompileSecretsCall(const MgmtParsed &entry, PolicyStore &store);
//! The secrets service's own call (tresor spec 009), built on the AST - `<service>.main.grant_secret(name, principal,
//! ['use'])` or `revoke_secret(name, principal)` in FROM: spec 082's GRANT / REVOKE SECRET, and spec 192's grant of a
//! native user to the nodes' principal
unique_ptr<SQLStatement> ServiceSecretCall(const string &service, const string &name, const string &principal,
                                           bool grant);

//! spec 117: a statement after the first that starts with its own `ACL` prefix - refused with a message of its
//! own (a second prefix inside a batch is text, never a prefix)
void RefuseRepeatedPrefix(const vector<StatementRoute> &routes);
//! spec 117: whether any statement of the batch opens with a management form - each judged by its head on the routing
//! rules (spec 193; a comment between the words is gone, `;` ends a statement as duckdb ends it)
bool BatchHasMgmtStatement(const vector<StatementRoute> &routes);
//! spec 117: whether every statement of the batch opens with a management form
bool BatchIsAllMgmt(const vector<StatementRoute> &routes);
//! spec 117: whether the batch's first statement - past what opens it but says nothing (whitespace,
//! comments) - opens with a management form: what decides a batch is management
bool StartsWithMgmt(const vector<StatementRoute> &routes);
//! A client's statement text (a door's - spec 111 runs a management statement where Flight SQL runs a command) as the
//! override will read it behind the door's prefix: duckdb's normalized text (a Unicode space is a space), the markers a
//! client writes itself, its `ACL` marker (management unless NATIVE follows), else the first statement's head.
//! `rest`: the normalized text past those markers, for the door's other judgments of the client's statement
//! (spec 193: the markers and the head read by the routing rules)
bool ClientTextIsMgmt(AclGrammarCache &grammar, const string &query, string &rest);
//! spec 153: a client's DDL - its text past the markers it writes, read by the plain parser as ONE `CREATE`, `DROP` or
//! `ALTER` with no parameter. Not a `CREATE SECRET`: it answers a row (the secrets service's), so the door's prepared
//! path takes it as a query (a `DROP SECRET` answers none, and is DDL here). The Flight door runs it as text, never
//! prepared: a principal's DDL in a schema that records its objects is the DDL and its record, two statements
bool ClientTextIsDdl(AclGrammarCache &grammar, const string &query);

// The authorization gate (spec 009) moved to acl_platform.hpp (spec 117): AuthorizeMgmt is the one
// authorizer of the grammar and of a direct platform.<op>(…) call alike.

} // namespace acl
} // namespace duckdb
