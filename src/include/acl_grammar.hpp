//===----------------------------------------------------------------------===//
// acl_grammar.hpp
//
// Spec 150 / 200: our grammar as rules of duckdb's PEG parser. Every ordinary connection parses with `acl`: a prefixed
// statement (`ACL <ROLE|TOKEN|SESSION> '<value>' | ACL [CLAIMS (…)] ROLE … | ACL ADMIN`, its markers - TRACE, PARENT,
// LINEAGE … - and the statement it stands before: ACL NATIVE, a management statement, duckdb's) is one top-level
// statement, the last of its text, decided when duckdb reaches it; a bound connection parses with `acl_bound`. The
// management, routing and forms rules are compiled here for their readers.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb.hpp"
#include "duckdb/parser/parser_options.hpp"

namespace duckdb {
class CompiledGrammar;
class GrammarExtension;
class GrammarChange;

namespace acl {

//! What the prefix rule read off a text's head
struct GrammarPrefix {
	enum class Kind : uint8_t { ROLE, TOKEN, SESSION, INGEST, ADMIN };
	enum class MarkerKind : uint8_t { TRACE, PARENT, LINEAGE_PARENT, LINEAGE_ROOT, LINEAGE_JOB };
	//! how many marker kinds there are - LINEAGE_JOB is the last
	static constexpr uint8_t MARKER_KINDS = static_cast<uint8_t>(MarkerKind::LINEAGE_JOB) + 1;
	//! a marker, in the order written
	struct Marker {
		MarkerKind kind;
		string value;
	};
	Kind kind = Kind::ROLE;
	//! the principal's value, as written inside its quotes (none for ADMIN)
	string value;
	vector<Marker> markers;
	//! how many times LINEAGE was written (more than once is refused by the reader)
	idx_t lineage_written = 0;
	//! spec 200: `ACL CLAIMS (k = v, …) ROLE "r"` - the claims that replace the role's defaults of those names
	case_insensitive_map_t<string> claims;
};

//! spec 150, stage 3: a management statement as the grammar read it - a call of an acl_* function a rule compiled, or
//! (`unread`: no rule reads it) the statement's own text, refused in its form's words
struct MgmtParsed {
	bool unread = false;
	//! unread: the statement as written, its first token to its last
	string text;
	//! unread: why a name in it may not read (spec 150 4a) - a keyword or a leading digit the rules read no name in,
	//! with the quoting that reads it; '' when the parse stopped at nothing so
	string hint;
	//! a rule's: the acl_* function and its arguments
	string function;
	vector<Value> args;
	//! the first argument is the session the batch runs under (`PROFILE SESSION CURRENT`)
	bool current_session = false;
	//! the call is a table function, read in FROM (`CHECK VIRTUAL CATALOG`)
	bool table_call = false;
	//! spec 082: `GRANT | REVOKE SECRET` - the secrets service's call, not an acl_* one: `function` is grant_secret /
	//! revoke_secret, `args` the secret's name, the principal (`role:r` / `group:g`) and the service named ('' none)
	bool secrets = false;
	//! arguments written as a list or a body, as text their readers take: a grant's legacy quoted list for
	//! UnquoteGrantColumns (GRANT_COLUMNS: a quoted name stored bare where the stored list reads it back so, spec 150
	//! 4e), the rest as is (a group's limits are a rule since spec 150 4b, a client's lists since 4c, a role's claims
	//! since 4d, a grant's columns since 4e, an object's own column list since 4f)
	enum class TextKind : uint8_t { GRANT_COLUMNS, TEXT };
	struct TextArg {
		idx_t arg;
		string text;
		TextKind kind;
	};
	vector<TextArg> texts;
};

//! spec 200: a statement that names a principal (`ACL ROLE | TOKEN | SESSION | INGEST | ADMIN …`), as
//! AclGrammarCache::ParseStatements reads it
bool IsPrincipalPrefixStatement(const SQLStatement &statement);
//! spec 200: the statement `ACL NATIVE` stands in front of, taken out with its own text - nullptr for any other
unique_ptr<SQLStatement> TakeNativeStatement(SQLStatement &statement);
//! spec 200 stage 4b: `ACL NATIVE` in front of `statement`, its own text `text` - what TakeNativeStatement takes out
unique_ptr<SQLStatement> MakeNativeStatement(unique_ptr<SQLStatement> statement, string text);
//! spec 201: whether `ACL NATIVE` stands in front of the statement (TakeNativeStatement would take one out)
bool IsNativeStatement(const SQLStatement &statement);

//! A marker's words as a client writes them: `TRACE`, `LINEAGE JOB`, ...
const char *MarkerWords(GrammarPrefix::MarkerKind kind);

//! spec 150, stage 3g-1: one token of a statement's head as duckdb's tokenizer reads it (comments are gone): a bare
//! word (lower-cased), a quoted name (`"…"` or a backtick one), a number written with a leading digit (`1x` is the
//! tokenizer's number then word: a name to our rules), a single-quoted string, or anything else
struct HeadToken {
	enum class Kind : uint8_t { WORD, QUOTED_NAME, NUMBER, STRING, OTHER };
	Kind kind = Kind::OTHER;
	string word;
	//! the token as written, where it starts in the text read, and its place in its statement
	string text;
	idx_t offset = 0;
	idx_t index = 0;
	//! a string or a quoted name the text ends inside
	bool unterminated = false;
	bool IsWord(const char *keyword) const {
		return kind == Kind::WORD && word == keyword;
	}
};
//! A batch's statements, as duckdb's tokenizer ends them (`;` outside a literal or a comment), each by its first
//! `count` tokens - what decides whose statement it is (the management grammar's or duckdb's) - and, past them, its
//! last `tail` (what ends it: `ATTACH … LINEAGE '<x>'`; a token's `index` says where a gap is). Never throws: a text
//! that ends inside a block comment has the heads before it, one ending inside a string or a quoted name has that
//! token last (`unterminated`), and its own reader refuses either; `open`, when given, says whether it does (a
//! comment never becomes a token, so no head shows one)
vector<vector<HeadToken>> ReadStatementHeads(const string &text, idx_t count, bool *open = nullptr, idx_t tail = 0);

//! spec 193: what a statement of a batch is, by its head as the routing rules read it (`AclRoute`, on duckdb's PEG
//! parser) - which statements are the management grammar's, the secrets service's, or a second prefix's
struct StatementRoute {
	enum class Kind : uint8_t { NONE, OTHER, MGMT, SECRETS_GRANT, SECRETS_REVOKE, USE };
	Kind kind = Kind::NONE;
	//! a client's markers (TRACE / PARENT / LINEAGE …) before it, and an `ACL [NATIVE]` mode marker
	bool marked = false;
	bool mode = false;
	bool native = false;
	//! where the statement's first token is, and the first token past its markers and its mode (none: nothing follows)
	idx_t start = 0;
	optional_idx rest;
	//! spec 114: `USE SCHEMA <path>` (use_schema) or `USE <path of three parts or more>` - the path as written, parts
	//! joined by dots ('' for any other USE: duckdb's)
	bool use_schema = false;
	string use_path;
	//! the statement held more tokens than were read
	bool truncated = false;

	bool Secrets() const {
		return !marked && !mode && (kind == Kind::SECRETS_GRANT || kind == Kind::SECRETS_REVOKE);
	}
	//! the management grammar's (the secrets service's statements are management too)
	bool Mgmt() const {
		return !marked && !mode && (kind == Kind::MGMT || Secrets());
	}
	//! it starts with `ACL` - a second prefix
	bool Prefix() const {
		return !marked && mode;
	}
	//! duckdb's USE (spec 114 reads `USE SCHEMA` and a path of more parts on it)
	bool Use() const {
		return !marked && !mode && kind == Kind::USE;
	}
};

//! spec 193: the form a management statement no rule reads is written in, as the forms' rules read its head: the
//! rule taken (`AclFormCreateRole`, `AclFormDropOther`, ...), its first word, the word after its verb
struct StatementForm {
	string form;
	string verb;
	string noun;
};

//! spec 193: the prefix's marker and mode rules (`AclMarker`, `AclMode`, their words) - one definition for the prefix
//! and for the routing that reads a client's markers
void AddPrefixMarkerRules(vector<GrammarChange> &changes);
//! spec 150 3g-3: whether `word` heads a linked module's statements (RegisterMgmtRules, acl_mgmt_rules.hpp), and how
//! the module says what a statement with that `verb` (the word after it) is when its rules do not read one
bool MgmtRulesKeyword(const string &word, string *usage = nullptr, const string &verb = string());
//! spec 193: the registered modules' keywords - the routing rules' `AclRouteModule`
vector<string> MgmtRulesKeywords();

//! acl's grammars and the ones its readers compile: every ordinary connection's (`acl`), a bound one's (`acl_bound`),
//! the management, routing and forms rules
class AclGrammarCache {
public:
	AclGrammarCache();
	~AclGrammarCache();

	//! spec 150, stage 3: a management batch's statements, each by its rule or as text. Throws a ParserException for a
	//! text the grammar refuses.
	vector<MgmtParsed> ReadManagement(const string &text, const ParserOptions &options);
	//! A management batch's statements as duckdb's tokenizer ends them, for a batch it refuses to read whole (a `""`
	//! in one statement): each statement's text, first token to last. Throws a ParserException when the text ends
	//! inside a comment, a string or a quoted name - what it hides is never run without it
	vector<string> SplitManagement(const string &text);
	//! spec 193: each statement of `text` by its head, on the routing rules - its first `tokens` tokens are read
	//! `open`, when given, says whether the text ends inside a comment, a string or a quoted name
	vector<StatementRoute> RouteStatements(const string &text, idx_t tokens = 8, bool *open = nullptr);
	//! spec 193: the form a statement no rule reads is written in (its first statement's head)
	StatementForm FormOf(const string &text);

	//! spec 200 stage 4: the grammar a bound connection parses with (AclBinding::GRAMMAR), registered at load
	shared_ptr<GrammarExtension> BoundExtension() const;

	//! spec 200 stage 4b: every ordinary connection's grammar (`acl`), registered at load and switched on as a
	//! connection opens
	shared_ptr<GrammarExtension> Extension() const;

	//! spec 200 stage 4b: both grammars compiled when the load that registered them ends - after a module that builds
	//! acl in registered its rules (hugr-node registers CLUSTER after LoadAclCore); a grammar that does not compile
	//! fails that load. No connection is switched to `acl` before it
	void FinishLoad();
	bool Loaded() const;

private:
	shared_ptr<CompiledGrammar> ManagementGrammar();
	shared_ptr<CompiledGrammar> RoutingGrammar();
	shared_ptr<CompiledGrammar> FormsGrammar();
	struct Impl;
	unique_ptr<Impl> impl;
};

} // namespace acl
} // namespace duckdb
