// The ACL management grammar (spec 008). Since spec 150's stage 3 every management statement is a rule
// (acl_mgmt_grammar.cpp); what is left here reads the lists a rule hands over (ParseMgmtBatch's readers), builds the
// secrets service's call from its rule's reading (spec 082), and refuses a statement no rule reads in its form's own
// words (RefuseUnreadStatement). The authorizer every management statement passes is acl_platform.cpp's (spec 117).
// The parser override is its only caller.

#include "acl_admin_sql.hpp"
#include "duckdb/parser/parser.hpp"
#include "acl_grammar.hpp"
#include "acl_platform.hpp"

#include "acl_door_common.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/emptytableref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

#include <cstring>
#include <unordered_map>

namespace duckdb {
namespace acl {

unique_ptr<SQLStatement> MakeAdminCall(const string &function, const vector<Value> &args) {
	vector<unique_ptr<ParsedExpression>> children;
	for (auto &arg : args) {
		children.push_back(ConstantExpression::FromValue(arg));
	}
	auto node = make_uniq<SelectNode>();
	auto call = make_uniq<FunctionExpression>(Identifier(function), std::move(children));
	// spec 117: the column is named as the platform call names it, so the two forms answer alike
	if (auto operation = PlatformFunctionByTarget(function)) {
		call->SetAlias(Identifier(operation->name));
	}
	node->select_list.push_back(std::move(call));
	node->from_table = make_uniq<EmptyTableRef>();
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return std::move(statement);
}

namespace {

//! `SELECT * FROM acl_<fn>(...)`: the compiled form of a management statement that answers rows
//! (CHECK VIRTUAL CATALOG, spec 039); authorized by the same name-and-catalog rule as a scalar call
unique_ptr<SQLStatement> MakeAdminTableCall(const string &function, const vector<Value> &args) {
	vector<unique_ptr<ParsedExpression>> children;
	for (auto &arg : args) {
		children.push_back(ConstantExpression::FromValue(arg));
	}
	auto node = make_uniq<SelectNode>();
	node->select_list.push_back(make_uniq<StarExpression>());
	auto ref = make_uniq<TableFunctionRef>();
	ref->function = make_uniq<FunctionExpression>(Identifier(function), std::move(children));
	node->from_table = std::move(ref);
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return std::move(statement);
}

//! True when the ADMIN remainder starts with a management form (decides the whole batch)

} // namespace

namespace {

//! spec 150, stage 3: a moved family's form written so its rule did not read it - the form's own words. Its own type,
//! so a batch whose tokenizer refused that very statement says the tokenizer's words instead (an unterminated string)
class MovedFormRefusal : public BinderException {
public:
	explicit MovedFormRefusal(const string &usage) : BinderException("acl admin: " + usage) {
	}
};

[[noreturn]] void RefuseMovedForm(const string &usage) {
	throw MovedFormRefusal(usage);
}

//! A GRANT / REVOKE SECRET its rule did not read (spec 082 / 150 3g-2a): the form in its own words
[[noreturn]] void RefuseSecretsForm(bool grant) {
	RefuseMovedForm(grant
	                    ? "write GRANT SECRET <name> TO ROLE <role> | GROUP <group> [FROM | IN <service>] (a role or a "
	                      "group, never one user; the service one name - a dotted one quoted: IN \"a.b\")"
	                    : "write REVOKE SECRET <name> FROM ROLE <role> | GROUP <group> [FROM | IN <service>] (the "
	                      "service one name - a dotted one quoted: IN \"a.b\")");
}

//! A CREATE / ALTER / DROP after the `ACL` marker that is no management statement: said so, naming what it is
[[noreturn]] void RefuseNotManagement(const string &verb, const string &noun) {
	if (noun.empty()) {
		throw BinderException("acl admin: unknown management statement \"%s\"", verb);
	}
	throw BinderException("acl admin: %s %s is no management statement", StringUtil::Upper(verb),
	                      StringUtil::Upper(noun));
}

//! spec 193: what each form a statement no rule reads is written in (the forms' rules, acl_mgmt_grammar.cpp) says - in
//! the form's own words
const char *FormUsage(const string &form) {
	static const std::unordered_map<string, const char *> USAGE = {
	    {"AclFormProfile", "write PROFILE SESSION CURRENT | '<id>' ON | ALL | SAMPLED | OFF"},
	    {"AclFormKill", "write KILL SESSION '<id>'"},
	    {"AclFormSet", "write SET SESSION '<id>' AUDIT LEVEL OFF | DENIED | DECISIONS | ALL | DEFAULT, SET SESSION "
	                   "VIEW AS ROLE <role>, or SET SESSION [ '<id>' ] TRACE [ FOR <n> MINUTES ]"},
	    {"AclFormReset", "write RESET SESSION VIEW AS, or RESET SESSION [ '<id>' ] TRACE"},
	    {"AclFormNode", "write DRAIN NODE / RESUME NODE"},
	    {"AclFormMigrate",
	     "write MIGRATE POLICY CATALOG <database>[.<schema>] - a name that is an SQL keyword in double quotes"},
	    {"AclFormDeny", "write DENY FUNCTION [CATEGORY] <name> [TABLE | SCALAR] TO ROLE <role> | ALL ROLES, or DENY "
	                    "VIEW platform.<view> TO ROLE <role>"},
	    {"AclFormCreateVirtualCatalog",
	     "write CREATE [OR REPLACE] VIRTUAL CATALOG [IF NOT EXISTS] <catalog> [COMMENT '<text>']"},
	    {"AclFormCreateVirtualReference",
	     "write CREATE [OR REPLACE] VIRTUAL REFERENCE [IF NOT EXISTS] <catalog>.<name> FROM <object> TO <object> ON "
	     "(<pairs>) | ON EXPRESSION '<sql>' - or TO FUNCTION <function>[(<param> => <column>, ...)] [ON ...] - "
	     "[CARDINALITY <kind>] [OPTIONAL] [JOIN <method>] [COMMENT '<text>']"},
	    {"AclFormCreateVirtualSchema", "write CREATE [OR REPLACE] VIRTUAL SCHEMA [IF NOT EXISTS] <catalog>.<path> AS | "
	                                   "FROM <physical schema> [COMMENT '<text>']"},
	    {"AclFormCreateVirtualView", "write CREATE [OR REPLACE] VIRTUAL VIEW [IF NOT EXISTS] <catalog>.<name> "
	                                 "[(<columns>)] [PRIMARY KEY (<columns>)] [COMMENT '<text>'] AS <sql>"},
	    {"AclFormCreateVirtualFunction",
	     "write CREATE [OR REPLACE] VIRTUAL SCALAR | TABLE FUNCTION [IF NOT EXISTS] <catalog>.<name>[(<parameters>)] "
	     "[RETURNS <type> | RETURNS TABLE (<columns>)] [PRIMARY KEY (<columns>)] [COMMENT '<text>'] AS <body> | ALIAS "
	     "OF <function> [COMMENT '<text>']"},
	    {"AclFormCreateVirtualTable",
	     "write CREATE [OR REPLACE] VIRTUAL TABLE [IF NOT EXISTS] <catalog>.<name> AS <physical table> [COLUMNS "
	     "(...)] [RLS (...)] [PRIMARY KEY (...)] [COMMENT '<text>']"},
	    {"AclFormCreateVirtual", "write CREATE [OR REPLACE] VIRTUAL CATALOG | REFERENCE | SCHEMA | VIEW | SCALAR | "
	                             "TABLE FUNCTION | TABLE ..."},
	    {"AclFormCreateRole", "write CREATE [OR REPLACE] ROLE [IF NOT EXISTS] <role> [CLAIMS (name = 'value', ...)]"},
	    {"AclFormCreateUser",
	     "write CREATE USER <login> PASSWORD '<password>' | VERIFIER '<verifier>' [ROLES (<role>, ...)] [CLAIMS (name "
	     "= 'value', ...)] [COMMENT '<text>'] [IN <service>]"},
	    {"AclFormCreateResource", "write CREATE [OR REPLACE] RESOURCE GROUP <group> [WITH] [(<limit> <value>, ...)] "
	                              "[DEFAULT] [COMMENT '<text>']"},
	    {"AclFormCreateCategory", "write CREATE [OR REPLACE] FUNCTION CATEGORY <category> [COMMENT '<text>']"},
	    {"AclFormCreateClient", "write CREATE [OR REPLACE] CLIENT [IF NOT EXISTS] <client> ISSUER <issuer> [FROM "
	                            "SECRET <secret> [IN <service>]] [<client clause> ...]"},
	    {"AclFormCreateIssuer",
	     "write CREATE [OR REPLACE] ISSUER [IF NOT EXISTS] <issuer> | '<url>' [URL '<url>'] [FROM SECRET <secret> [IN "
	     "<service>]] [KUBERNETES] [CLIENT FROM SECRET <secret> [IN <service>]] [<client clause> ...]"},
	    {"AclFormAddView", "write ADD VIEW <catalog>.<name> [(<columns>)] AS <sql>"},
	    {"AclFormAddSchema", "write ADD SCHEMA <physical schema> AS <catalog>.<alias>"},
	    {"AclFormAddFunction", "write ADD SCALAR | TABLE FUNCTION <catalog>.<name>[(<parameters>)] [RETURNS <type> | "
	                           "RETURNS TABLE (<columns>)] MACRO <body> | ALIAS [OF] <function>"},
	    {"AclFormAddTable", "write ADD TABLE <physical table> AS <catalog>.<name> [COLUMNS (...)] [RLS (...)]"},
	    {"AclFormAdd", "write ADD VIEW | SCHEMA | SCALAR | TABLE FUNCTION | TABLE ..."},
	    {"AclFormGrantSource", "write GRANT SOURCE <database>[.<schema>] TO ROLE <role>"},
	    {"AclFormAlterSource", "write ALTER SOURCE <database> SET CACHE RESET TABLE | SCHEMA | SOURCE '<sql>' | DROP "
	                           "CACHE RESET [TABLE | SCHEMA | SOURCE]"},
	    {"AclFormRefreshSource", "write REFRESH SOURCE <database>[.<schema>[.<table>]]"},
	    {"AclFormGrantResource", "write GRANT RESOURCE GROUP <group> TO ROLE <role>"},
	    {"AclFormGrantSet", "write GRANT PLAN | SYNC ON POLICY SET <set> TO ROLE <role>, or REVOKE PLAN | SYNC ON "
	                        "POLICY SET <set> FROM ROLE <role>"},
	    {"AclFormGrantAdmin", "write GRANT ADMIN <scope> TO ROLE <role>"},
	    {"AclFormGrantFunction", "write GRANT FUNCTION [CATEGORY] <name> [TABLE | SCALAR] TO ROLE <role> | ALL ROLES"},
	    {"AclFormGrantCatalog",
	     "write GRANT CATALOG <catalog> TO ROLE <role> [WITH (<capability>, ...) | CAPS '<json>'] [RLS (<predicate>) | "
	     "RLS '<predicate>'] [VERSIONS <versions> | VERSIONS '<versions>'] [MAIN] "
	     "[COMMENT '<text>']"},
	    {"AclFormGrantSchema", "write GRANT SCHEMA <catalog>.<path> TO ROLE <role> [WITH (<capability>, ...) | CAPS "
	                           "'<json>'] [INTO <physical schema> | VIRTUAL ONLY] [COMMENT '<text>']"},
	    {"AclFormGrantObject",
	     "write GRANT TABLE | VIEW | OBJECT <catalog>.<name> TO ROLE <role> [WITH (<capability>, ...) | CAPS "
	     "'<json>'] [RLS (<predicate>) | RLS '<predicate>'] [COLUMNS (<list>)] [MASK (<column> AS <expression>, ...) | "
	     "MASK '<items>'] [VERSIONS <versions> | VERSIONS '<versions>'] [COMMENT '<text>']"},
	    {"AclFormGrant", "write GRANT CATALOG | SCHEMA | TABLE | VIEW | OBJECT | ADMIN | FUNCTION | SOURCE | RESOURCE "
	                     "GROUP ... TO ROLE <role>"},
	    {"AclFormRevokeSource", "write REVOKE SOURCE <database>[.<schema>] FROM ROLE <role>"},
	    {"AclFormRevokeAdmin", "write REVOKE ADMIN [<scope>] FROM ROLE <role>"},
	    {"AclFormRevokeResource", "write REVOKE RESOURCE GROUP <group> FROM ROLE <role>"},
	    {"AclFormRevokeFunction",
	     "write REVOKE FUNCTION [CATEGORY] <name> [TABLE | SCALAR] FROM ROLE <role> | ALL ROLES"},
	    {"AclFormRevokeCatalog", "write REVOKE CATALOG <catalog> FROM ROLE <role>"},
	    {"AclFormRevokeSchema", "write REVOKE SCHEMA <catalog>.<path> FROM ROLE <role>"},
	    {"AclFormRevokeObject", "write REVOKE TABLE | VIEW | OBJECT <catalog>.<name> FROM ROLE <role>"},
	    {"AclFormRevoke", "write REVOKE CATALOG | SCHEMA | TABLE | VIEW | OBJECT | ADMIN | FUNCTION | SOURCE | "
	                      "RESOURCE GROUP ... FROM ROLE <role>"},
	    {"AclFormMap", "write MAP GROUP | CLAIM '<value>' FROM CLIENT | ISSUER <name> TO ROLE <role>"},
	    {"AclFormAlterCategory", "write ALTER FUNCTION CATEGORY <category> ADD | DROP (<function> [TABLE | SCALAR], "
	                             "...) | SET COMMENT '<text>'"},
	    {"AclFormAlterResource",
	     "write ALTER RESOURCE GROUP <group> SET (<limit> <value>, ...) | SET COMMENT '<text>' | SET DEFAULT | DROP "
	     "DEFAULT | [FOR ROLE <role>] SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE] | [FOR ROLE "
	     "<role>] SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE] | [FOR ROLE <role>] DROP SESSION "
	     "SCRIPT | [FOR ROLE <role>] DROP USER CONTEXT SCRIPT"},
	    {"AclFormAlterRole",
	     "write ALTER ROLE <role> SET COMMENT '<text>' | SET CLAIMS (name = 'value', ...) | SET SESSION SCRIPT '<sql>' "
	     "[ON ERROR FAIL SESSION | CONTINUE] | SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE] | DROP "
	     "SESSION SCRIPT | DROP USER CONTEXT SCRIPT"},
	    {"AclFormAlterUser", "write ALTER USER <login> SET ROLES (<role>, ...) | SET CLAIMS (name = 'value', ...) | "
	                         "SET COMMENT '<text>' | SET PASSWORD '<password>' | SET VERIFIER '<verifier>'"},
	    {"AclFormAlterIssuer", "write ALTER ISSUER <issuer> SET URL '<url>' | [CLIENT] FROM SECRET <secret> [IN "
	                           "<service>] | KUBERNETES | <client clause> ... | DROP [CLIENT] FROM SECRET | DROP "
	                           "KUBERNETES"},
	    {"AclFormAlterClient", "write ALTER CLIENT <client> SET FROM SECRET <secret> [IN <service>] | <client clause> "
	                           "... | DROP FROM SECRET"},
	    {"AclFormAlterGrant", "write ALTER GRANT CATALOG <catalog> TO ROLE <role> SET CAPS '<json>' | SET RLS "
	                          "'<predicate>' | SET COLUMNS '<list>' | SET MAIN true | false"},
	    {"AclFormAlterVirtualReference", "write ALTER VIRTUAL REFERENCE <catalog>.<name> SET COMMENT '<text>' | SET "
	                                     "CARDINALITY <kind> | SET OPTIONAL true | false"},
	    {"AclFormAlterVirtualCatalog", "write ALTER VIRTUAL CATALOG <catalog> SET COMMENT '<text>'"},
	    {"AclFormAlterVirtualView", "write ALTER VIRTUAL VIEW <catalog>.<name> SET AS <sql> | SET TYPES (...) | SET "
	                                "PRIMARY KEY (...) | DROP PRIMARY KEY"},
	    {"AclFormAlterVirtualSchema",
	     "write ALTER VIRTUAL SCHEMA <catalog>.<path> REFRESH [PRUNE] | SET PHYS <physical schema>"},
	    {"AclFormAlterVirtualFunction",
	     "write ALTER VIRTUAL SCALAR | TABLE FUNCTION <catalog>.<name> SET MACRO <body> | SET ALIAS [OF] <function> - "
	     "a table function also SET PRIMARY KEY (...) | DROP PRIMARY KEY"},
	    {"AclFormAlterVirtualTable",
	     "write ALTER VIRTUAL TABLE <catalog>.<name> SET PHYS <physical table> | SET COLUMNS (...) | SET RLS (...) | "
	     "SET TYPES (...) | SET PRIMARY KEY (...) | DROP PRIMARY KEY"},
	    {"AclFormAlterVirtual",
	     "write ALTER VIRTUAL CATALOG | SCHEMA | TABLE | VIEW | SCALAR | TABLE FUNCTION | REFERENCE ..."},
	    {"AclFormComment",
	     "write COMMENT ON VIRTUAL TABLE | VIEW | SCHEMA | SCALAR | TABLE FUNCTION <catalog>.<name> "
	     "[COLUMN <column>] IS '<text>', or COMMENT ON VIRTUAL REFERENCE <catalog>.<name> IS '<text>'"},
	    {"AclFormLoad", "write LOAD POLICY '<json>' | FROM (<query>), or CHECK POLICY LOAD '<json>' | FROM (<query>)"},
	    {"AclFormPolicySet",
	     "write CREATE POLICY SET [IF NOT EXISTS] <set> CONTAINS (resource_groups | functions | roles | scripts | "
	     "bootstrap | objects | "
	     "grants "
	     "| all, ...) [IN (CATALOG <catalog> | SCHEMA <catalog>.<schema>, ...)] [COMMENT '<text>'], ALTER POLICY SET "
	     "<set> SET CONTAINS (...) [IN (...)] | SET REPOSITORY '<name>' | DROP REPOSITORY | SET COMMENT '<text>', or "
	     "DROP "
	     "POLICY SET [IF EXISTS] <set>"},
	    {"AclFormSync", "write PLAN POLICY SET <set> FROM (<query>) | '<json>' | EMPTY [REPOSITORY '<name>'], or SYNC "
	                    "POLICY SET <set> FROM (<query>) | '<json>' | EMPTY [REPOSITORY '<name>'] [PLAN '<id>'] - "
	                    "SETS FROM (<query>) | '<json>' plans and syncs several, each entry with its \"set\""},
	    {"AclFormExport", "write EXPORT POLICY [SET <set> | CATALOG <catalog>] [AS SQL]"},
	    {"AclFormBackup", "write BACKUP POLICY"},
	    {"AclFormRestore", "write RESTORE POLICY FROM (<query>) | '<the backup's lines>'"},
	    {"AclFormCheck", "write CHECK VIRTUAL CATALOG <catalog>"},
	    {"AclFormRepair", "write REPAIR VIRTUAL TABLE <catalog>.<name> REMAP (<expression> AS <column>, ...) | DROP "
	                      "MISSING COLUMNS [AND MASKS]"},
	    {"AclFormAnalyze", "write ANALYZE VIRTUAL CATALOG <catalog>, or ANALYZE VIRTUAL [TABLE | VIEW | SCALAR | "
	                       "TABLE FUNCTION] <catalog>.<name>"},
	    {"AclFormDropRelation", "write DROP RELATION [IF EXISTS] <catalog>.<name>"},
	    {"AclFormDropResource", "write DROP RESOURCE GROUP [IF EXISTS] <group>"},
	    {"AclFormDropCategory", "write DROP FUNCTION CATEGORY [IF EXISTS] <category>"},
	    {"AclFormDropReference", "write DROP [VIRTUAL] REFERENCE [IF EXISTS] <catalog>.<name>"},
	    {"AclFormDropRole", "write DROP ROLE [IF EXISTS] <role>"},
	    {"AclFormDropUser", "write DROP USER [IF EXISTS] <login>"},
	    {"AclFormDropIdentity", "write DROP ISSUER | CLIENT [IF EXISTS] <name>"},
	    {"AclFormDropMap", "write DROP MAP GROUP | CLAIM '<value>' FROM CLIENT | ISSUER <name> TO ROLE <role>"},
	    {"AclFormDropVirtualCatalog", "write DROP VIRTUAL CATALOG [IF EXISTS] <catalog> [CASCADE]"},
	    {"AclFormDropVirtualSchema", "write DROP VIRTUAL SCHEMA [IF EXISTS] <catalog>.<path> [CASCADE]"},
	    {"AclFormDropVirtual",
	     "write DROP VIRTUAL TABLE | VIEW | SCALAR | TABLE FUNCTION | REFERENCE [IF EXISTS] <catalog>.<name>"},
	};
	auto entry = USAGE.find(form);
	return entry == USAGE.end() ? nullptr : entry->second;
}

//! spec 150 3g-3c: a management statement no rule reads - refused in its form's own words, the form the forms' rules
//! read off its head (spec 193; every form is a rule: nothing is compiled from text any more)
[[noreturn]] void RefuseUnreadStatement(AclGrammarCache &grammar, const string &text) {
	auto form = grammar.FormOf(text);
	if (form.form == "AclFormModule") {
		// a linked module's statement its rules did not read - said in the module's words
		string usage;
		if (MgmtRulesKeyword(form.verb, &usage, form.noun)) {
			RefuseMovedForm(usage);
		}
	}
	if (form.form == "AclFormGrantSecret" || form.form == "AclFormRevokeSecret") {
		RefuseSecretsForm(form.form == "AclFormGrantSecret");
	}
	if (StringUtil::EndsWith(form.form, "Other")) {
		RefuseNotManagement(form.verb, form.noun); // a CREATE / ALTER / DROP of none of ours
	}
	if (auto usage = FormUsage(form.form)) {
		RefuseMovedForm(usage);
	}
	throw BinderException("acl admin: unknown management statement \"%s\"", form.form.empty() ? "" : form.verb);
}

} // namespace

void RefuseRepeatedPrefix(const vector<StatementRoute> &routes) {
	// the rest after the prefix (and its marker) never starts with ACL either: `ACL ROLE "r" ; ACL …`
	for (idx_t i = 0; i < routes.size(); i++) {
		if (routes[i].Prefix()) {
			throw BinderException("acl admin: one ACL prefix per batch - the statements after the prefix are written "
			                      "without one of their own (statement %llu starts with ACL)",
			                      i + 1);
		}
	}
}

bool BatchHasMgmtStatement(const vector<StatementRoute> &routes) {
	for (auto &route : routes) {
		if (route.Mgmt()) {
			return true;
		}
	}
	return false;
}

bool BatchIsAllMgmt(const vector<StatementRoute> &routes) {
	for (auto &route : routes) {
		if (!route.Mgmt()) {
			return false;
		}
	}
	return !routes.empty();
}

unique_ptr<SQLStatement> CompileMgmtStatement(MgmtParsed entry, const string &current_session) {
	for (auto &list : entry.texts) {
		entry.args[list.arg] = Value(list.text); // the writer reads it (spec 202)
	}
	if (entry.current_session) {
		if (current_session.empty()) {
			throw BinderException("acl admin: %s needs a session - the statement runs under no ACL SESSION prefix",
			                      entry.function == "acl_session_trace" ? "SET SESSION TRACE"
			                                                            : "PROFILE SESSION CURRENT");
		}
		entry.args[0] = Value(current_session);
	}
	return entry.table_call ? MakeAdminTableCall(entry.function, entry.args)
	                        : MakeAdminCall(entry.function, entry.args);
}

vector<unique_ptr<SQLStatement>> ParseMgmtBatch(const string &text, const string &current_session,
                                                AclGrammarCache &grammar, const ParserOptions &options,
                                                optional_ptr<BatchPlaces> places) {
	auto routes = grammar.RouteStatements(text);
	// a file (spec 239, `places`) is read by the management rules alone: what is none of them is refused at its line
	if (!places) {
		RefuseRepeatedPrefix(routes);
	}
	if (!places && !BatchIsAllMgmt(routes) && BatchHasMgmtStatement(routes)) {
		// spec 117: a batch is all management or all queries - a mix would run half of it in each world
		throw BinderException("acl admin: a batch mixing management statements and queries is refused - send each "
		                      "kind in a batch of its own");
	}
	// spec 150, stage 3: statement by statement as duckdb's grammar splits the batch - each by its rule; one no rule
	// reads is refused in its form's words
	struct Piece {
		MgmtParsed parsed;
		//! the tokenizer refused this statement: a moved form says the tokenizer's words
		shared_ptr<ErrorData> refused;
	};
	vector<Piece> pieces;
	try {
		for (auto &parsed :
		     grammar.ReadManagement(text, options, places ? optional_ptr<optional_idx>(&places->refused) : nullptr)) {
			pieces.push_back(Piece {std::move(parsed), nullptr});
		}
	} catch (ParserException &batch_refusal) {
		// a text duckdb's tokenizer refuses (an empty quoted name): statement by statement as that tokenizer ends them
		// - never a split of ours, which read quotes and comments otherwise (`$1$`, backticks, `E'\''`) and so could
		// hide a statement end or an open comment. Each statement the grammar reads is its rules', and the one it
		// refuses is refused in its form's words (or the tokenizer's)
		ErrorData batch_error(batch_refusal);
		pieces.clear();
		for (auto &piece : grammar.SplitManagement(text)) {
			try {
				for (auto &parsed : grammar.ReadManagement(piece, options)) {
					parsed.offset = optional_idx(); // the piece's, not the text's
					pieces.push_back(Piece {std::move(parsed), nullptr});
				}
			} catch (ParserException &refusal) {
				MgmtParsed parsed;
				parsed.unread = true;
				parsed.text = piece;
				pieces.push_back(Piece {std::move(parsed), make_shared_ptr<ErrorData>(refusal)});
			}
		}
		bool reproduced = false;
		for (auto &piece : pieces) {
			reproduced = reproduced || piece.refused;
		}
		if (!reproduced) {
			// no statement holds what the tokenizer refused: the batch is refused as a whole, never run without it
			auto info = batch_error.ExtraInfo();
			info.erase("position");
			info.erase("location");
			throw ParserException(info, batch_error.RawMessage());
		}
	}
	vector<unique_ptr<SQLStatement>> statements;
	for (auto &piece : pieces) {
		auto &entry = piece.parsed;
		if (places) {
			places->refused = entry.offset;
		}
		if (entry.secrets || (entry.unread && IsSecretsStart(grammar.RouteStatements(entry.text)))) {
			throw BinderException("acl admin: GRANT / REVOKE SECRET goes in a batch of its own - its right is the "
			                      "secrets capability, not an administration scope");
		}
		if (entry.unread) {
			// a statement no rule reads: refused in its form's own words (or, when the tokenizer refused it, in its)
			try {
				RefuseUnreadStatement(grammar, entry.text);
			} catch (MovedFormRefusal &refusal) {
				if (piece.refused) {
					// the tokenizer's words - its position counts in the piece, not in the batch, so it goes
					auto info = piece.refused->ExtraInfo();
					info.erase("position");
					info.erase("location");
					throw ParserException(info, piece.refused->RawMessage());
				}
				if (!entry.hint.empty()) {
					throw BinderException(ErrorData(refusal).RawMessage() + entry.hint);
				}
				throw;
			}
			continue;
		}
		statements.push_back(CompileMgmtStatement(entry, current_session));
		if (places) {
			places->starts.push_back(entry.offset);
		}
	}
	if (statements.empty()) {
		throw BinderException("acl admin: empty management batch");
	}
	return statements;
}

bool StartsWithMgmt(const vector<StatementRoute> &routes) {
	return !routes.empty() && routes[0].Mgmt();
}

bool ClientTextIsMgmt(AclGrammarCache &grammar, const string &query, string &rest) {
	// as the override reads it behind the door's prefix (`ACL SESSION '<h>' ` + the door's markers + this text):
	// duckdb's normalized text; the markers a client may write itself and its mode marker read by the routing rules
	// (spec 193: `AclRoute <- AclMarker* AclMode? AclRouteKind? …`, the prefix's own marker rules) - `ACL` without
	// NATIVE is management, which compiles or is refused at Prepare; else the first statement's head past an empty
	// one. `rest`: the text past the markers and the mode marker, for the door's other checks
	string normalized;
	vector<StatementRoute> routes;
	try {
		normalized = Parser::NormalizeSQLString(query);
		routes = grammar.RouteStatements(normalized, 32);
	} catch (std::exception &) {
		rest = query;
		return false; // text duckdb cannot normalize (invalid UTF-8): Prepare refuses it
	}
	rest = normalized;
	if (routes.empty()) {
		return false;
	}
	auto &first = routes[0];
	auto rest_from = [&](const optional_idx &offset) {
		rest = offset.IsValid() ? normalized.substr(offset.GetIndex()) : string();
	};
	if (first.mode) {
		rest_from(first.rest);
		return !first.native;
	}
	if (first.kind != StatementRoute::Kind::NONE) {
		rest_from(first.rest);
		return first.kind == StatementRoute::Kind::MGMT || first.kind == StatementRoute::Kind::SECRETS_GRANT ||
		       first.kind == StatementRoute::Kind::SECRETS_REVOKE;
	}
	// the markers alone, then `;` (an empty statement)
	rest = routes.size() > 1 ? normalized.substr(routes[1].start) : string();
	return routes.size() > 1 && routes[1].Mgmt();
}

bool ClientTextIsDdl(AclGrammarCache &grammar, const string &query) {
	string rest;
	if (ClientTextIsMgmt(grammar, query, rest)) {
		return false;
	}
	try {
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(rest);
		if (parser.statements.size() != 1) {
			return false;
		}
		auto &statement = *parser.statements[0];
		if (!statement.named_param_map.empty() || statement.has_anonymous_parameters) {
			return false;
		}
		switch (statement.type) {
		case StatementType::DROP_STATEMENT:
		case StatementType::ALTER_STATEMENT:
			return true;
		case StatementType::CREATE_STATEMENT: {
			auto &info = statement.Cast<CreateStatement>().info;
			return info && info->type != CatalogType::SECRET_ENTRY;
		}
		default:
			return false;
		}
	} catch (std::exception &) {
		return false; // not ours to judge: the prepared path refuses it in duckdb's words
	}
}

//===--------------------------------------------------------------------===//
// The node's secrets service (spec 082)
//===--------------------------------------------------------------------===//

bool IsSecretsStart(const vector<StatementRoute> &routes) {
	return !routes.empty() && routes[0].Secrets();
}

namespace {

//! `GRANT SECRET <name> TO ROLE|GROUP <principal> [FROM|IN <catalog>]` /
//! `REVOKE SECRET <name> FROM ROLE|GROUP <principal> [FROM|IN <catalog>]` ->
//! `SELECT * FROM <catalog>.main.grant_secret('<name>', 'role:<r>', ['use'])` /
//! `... revoke_secret('<name>', 'role:<r>')` - the service's own calls (tresor spec 009), which it
//! refuses to anyone it does not know as an administrator.
struct SecretsStatement {
	bool grant = false;
	string name;
	string principal;
	string named; // the catalog the statement names ('' = none)
};

SecretsStatement SecretsStatementOf(const MgmtParsed &entry) {
	SecretsStatement statement;
	statement.grant = entry.function == "grant_secret";
	statement.name = entry.args[0].ToString();
	statement.principal = entry.args[1].ToString();
	statement.named = entry.args[2].ToString();
	return statement;
}

unique_ptr<SQLStatement> CompileSecretsStatement(const SecretsStatement &parsed, PolicyStore &store) {
	return ServiceSecretCall(store.SecretService(parsed.named), parsed.name, parsed.principal, parsed.grant);
}

} // namespace

unique_ptr<SQLStatement> ServiceSecretCall(const string &service, const string &name, const string &principal,
                                           bool grant) {
	vector<unique_ptr<ParsedExpression>> children;
	children.push_back(ConstantExpression::FromValue(Value(name)));
	children.push_back(ConstantExpression::FromValue(Value(principal)));
	if (grant) {
		children.push_back(ConstantExpression::FromValue(Value::LIST(LogicalType::VARCHAR, {Value("use")})));
	}
	auto call = grant ? "grant_secret" : "revoke_secret";
	auto function = make_uniq<FunctionExpression>(Identifier(call), std::move(children));
	function->SetQualifiedName(Identifier(service), Identifier("main"), Identifier(call));
	auto node = make_uniq<SelectNode>();
	node->select_list.push_back(make_uniq<StarExpression>());
	auto ref = make_uniq<TableFunctionRef>();
	ref->function = std::move(function);
	node->from_table = std::move(ref);
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return std::move(statement);
}

unique_ptr<SQLStatement> CompileSecretsCall(const MgmtParsed &entry, PolicyStore &store) {
	return CompileSecretsStatement(SecretsStatementOf(entry), store);
}

vector<unique_ptr<SQLStatement>> ParseSecretsBatch(const string &text, PolicyStore &store, AclGrammarCache &grammar,
                                                   const ParserOptions &options) {
	// the whole batch is read by its rules before any service is chosen: a malformed batch says so first
	vector<SecretsStatement> parsed;
	for (auto &entry : grammar.ReadManagement(text, options)) {
		auto routes = entry.unread ? grammar.RouteStatements(entry.text) : vector<StatementRoute>();
		if (IsSecretsStart(routes)) {
			// a GRANT / REVOKE SECRET its rule did not read, in that form's own words - nothing is compiled from text
			RefuseSecretsForm(routes[0].kind == StatementRoute::Kind::SECRETS_GRANT);
		}
		if (!entry.secrets) {
			throw BinderException(
			    "acl admin: a GRANT / REVOKE SECRET batch holds GRANT / REVOKE SECRET statements only");
		}
		parsed.push_back(SecretsStatementOf(entry));
	}
	vector<unique_ptr<SQLStatement>> statements;
	for (auto &statement : parsed) {
		statements.push_back(CompileSecretsStatement(statement, store));
	}
	if (statements.empty()) {
		throw BinderException("acl admin: empty management batch");
	}
	return statements;
}

} // namespace acl
} // namespace duckdb
