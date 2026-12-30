//===----------------------------------------------------------------------===//
// acl_platform.hpp — the `platform` catalog (spec 117)
//
// A system virtual catalog that answers an administrator's questions and takes its changes without
// `ACL NATIVE`: views over the policy and the node (typed columns, rows scoped to the caller) and
// management functions `platform.<op>(…)` called at the top level of a statement. It is synthesized -
// never stored in the policy catalog - and its name is reserved.
//
// This module is the ONE authorizer of administration: every compiled management call - the grammar's
// (`ACL <mgmt>`, or the bare form under a principal) and a direct `platform.<op>(…)` - is judged here by
// the right its operation requires, against the principal's bundles, its catalogs' manage and its point
// grants on `platform`. The views and functions a principal holds are what the listings show of
// `platform`, so a tool's tree is exactly what the admin may use.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"
#include "acl_function_categories.hpp"

#include <functional>

namespace duckdb {

class TypeExpression;
class SQLStatement;
class ExtensionLoader;
class ParsedExpression;

namespace acl {

//! The reserved name of the catalog
constexpr const char *PLATFORM_CATALOG = "platform";

//! Whether a catalog name (a key or an identifier) is the reserved `platform` (compared as names compare)
bool IsPlatformCatalog(const string &name);

//! Who reads a view with a bundle, and how its rows narrow
enum class PlatformViewClass : uint8_t {
	NODE,    //! the node's state - the observe bundle
	POLICY,  //! the policy - the policy bundle, all rows
	CATALOG, //! the policy - the policy bundle (all rows), or a catalog admin (its catalogs' rows)
	ROLES,   //! role names - the policy bundle (every role), or a catalog admin (the roles holding its catalogs)
	CLUSTER  //! the cluster profile and its drift - the cluster bundle (spec 118)
};

//! The right a management operation requires (what spec 009's provenance table said, as a class)
enum class PlatformRight : uint8_t {
	CATALOG,        //! the policy bundle, or manage on the catalog its catalog argument names
	POLICY,         //! the policy bundle (not catalog-specific)
	HANDS_OUT,      //! the policy bundle: handing out access is privilege administration
	ESCALATES,      //! passthrough only: the admin scopes and the grants on `platform`
	INFRASTRUCTURE, //! the cluster bundle (spec 118): the cluster profile (spec 093) - never a point grant
	OPERATE,        //! the operate bundle (spec 118): the node's runtime - sessions, drain / resume
	OPEN,           //! every principal holding anything on `platform` (console_info)
	EACH_ENTRY //! spec 234: whoever administers anything - what is loaded is judged entry by entry, as it is written
};

struct PlatformColumn {
	const char *name;
	const char *type;
};

struct PlatformView {
	const char *name;
	PlatformViewClass view_class;
	vector<PlatformColumn> columns;
	const char *comment;
	//! spec 126: a view read through a table function - its SELECT (a registered view carries its own)
	const char *body = nullptr;
};

struct PlatformParam {
	const char *name;
	//! carries authorization (a catalog, a role, an object): must be a constant - it is judged before
	//! the call runs, and a parameter cannot be
	bool authz;
	//! the argument's type in the target signature ("VARCHAR" | "BOOLEAN" | "VARCHAR[]")
	const char *type;
	//! what an argument left out stands for when a later one is given (the target's own fallback): a
	//! NULL would make the whole call NULL, the admin functions' NULL handling being the default one
	const char *fallback;
};

struct PlatformFunction {
	const char *name;   //! platform.main.<name>
	const char *target; //! the acl_* function it is
	vector<PlatformParam> params;
	vector<idx_t> arities; //! the target's signatures, ascending
	int catalog_arg;       //! the parameter naming the catalog, -1 none
	PlatformRight right;
	bool table;          //! a table function, called in FROM (read-only)
	const char *returns; //! the result type, for the listings
	const char *comment;
	//! spec 126: a rule on one constant argument the INFRASTRUCTURE right applies for a bundle holder (not for
	//! passthrough) - e.g. the settings the cluster bundle may put in the profile; `rule_refusal` has one %s
	int rule_arg = -1;
	bool (*rule)(const string &value) = nullptr;
	const char *rule_refusal = nullptr;
};

//! spec 126: a module linked into the extension adds its views and functions to the `platform` registry at load,
//! before the first statement; the ONE authorizer judges them by their class like acl's own. Idempotent by name
//! (a second instance loading in the same process registers nothing new).
void RegisterPlatformView(PlatformView view);
void RegisterPlatformFunction(PlatformFunction function);

const vector<PlatformView> &PlatformViews();
const vector<PlatformFunction> &PlatformFunctions();
optional_ptr<const PlatformView> FindPlatformView(const string &name);
optional_ptr<const PlatformFunction> FindPlatformFunction(const string &name);
//! The platform function an acl_* call is, or nullptr
optional_ptr<const PlatformFunction> PlatformFunctionByTarget(const string &target);
//! The calls only the policy bundle (or passthrough) makes - never a point grant: view-as (spec 120.3) and the
//! session scripts (spec 181), which run as the node, so a grant by name would hand out the node's power
bool PolicyBundleOnly(const string &target);

//! The leaf a written name gives `platform`'s objects - `platform.x` / `platform.main.x` (parts as
//! written, the object's own name last); false when the name is not `platform`'s
bool PlatformObjectName(const vector<string> &parts, string &leaf);

//! What a principal holds on `platform`, decided from its rights (spec 117 §5)
struct PlatformAccess {
	const PolicyStore::AdminRights *rights = nullptr;
	//! may read this view; `rows_scoped` = only the rows of `rights->catalogs` (a catalog admin)
	bool ReadsView(const PlatformView &view, bool &rows_scoped) const;
	//! may call this function at all (the per-call judgement - which catalog - is the authorizer's)
	bool CallsFunction(const PlatformFunction &function) const;
	//! holds anything on `platform`: the catalog appears in the listings, console_info answers
	bool Any() const;
};

//! The one authorizer (spec 009's AuthorizeMgmt, moved and widened): every compiled management call of
//! the batch is judged against `rights`, a refusal anywhere throws before any statement runs, and a call
//! it does not know is refused, never waved through.
void AuthorizeMgmt(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights);
//! spec 239: a statement of a policy set's files under a right to the set: the set's scope is judged where it is read,
//! here - that it is a write of the policy the right reaches (`scripts`: the set may hold them). A body, a source and a
//! role that administers are judged as for anyone
void AuthorizeSetCall(SQLStatement &statement, const PolicyStore::AdminRights &rights, bool scripts);
//! spec 176: on a node that attaches only its group's declared sources (hugr-node spec 035) every management call
//! that writes - the policy, the cluster profile - is refused, naming where to run it; the node's operation (OPERATE)
//! and console_info (OPEN) run. Whoever the principal is: the write would be judged against sources the node lacks.
void RefuseWritesOnPartialNode(const vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store);
//! spec 177: attach every source the node keeps lazy (best effort) - what the policy's probes and the check read
void WakeLazySources(PolicyStore &store);
//! spec 232: which of `sources` an object of a virtual catalog reads (its relation, body, columns, the alias it is
//! under, the grants' bodies on it); `vname` '' - anything in the catalog
vector<string> SourcesRead(PolicyStore &store, const string &vcat, const string &vname, const vector<string> &sources);
//! spec 177: ...for a batch holding a call that probes the sources (a policy write: not the profile's, not the node's
//! operation) - run once the calls are authorized, before the bodies are qualified and probed
void WakeLazySourcesForCalls(const vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store);
void AuthorizeAdminCall(SQLStatement &statement, const PolicyStore::AdminRights &rights);
//! What the static table cannot see (spec 117 review): a role mapping whose target role administers hands
//! that administration to whoever holds the claim - spec 095 admits it because the mapping is the client's
//! own - so mapping to a privileged role is the passthrough scope's alone, as granting the bundle is
void AuthorizeRoleTargets(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                          PolicyStore &store);

//! The shape a stored definition body is written in
//! COLUMNS a grant's MASK items (`ReadMasks`, spec 158), DECLARED_COLUMNS an object's own list (`SplitDeclaredColumns`)
//! SET_ITEMS: an object's ON INSERT / ON UPDATE items (spec 172, `ReadWriteValues`)
enum class BodyShape : uint8_t { SELECT, EXPRESSION, COLUMNS, DECLARED_COLUMNS, FUNCTION_NAME, SET_ITEMS };
//! Every function a stored body calls, as written (a table function's kind TABLE) - the markers acl_claim /
//! acl_arg left out; with `type` every type it names too, as written (a cast's, a JSON structure's leaf - spec 264).
//! Throws when the body does not parse (a body nobody can judge is refused).
void WalkBodyCalls(const string &text, BodyShape shape,
                   const std::function<void(const QualifiedName &name, FunctionKind kind)> &call,
                   const std::function<void(const TypeExpression &type)> &type = nullptr);
//! spec 117 review D1: the bodies a compiled management call stores (a view, a macro template, an alias
//! target, an RLS, a column / mask expression, a remap) run as the node when read - so a principal who is
//! not passthrough may store only what its OWN function gate admits (spec 072: its roles' categories and
//! grants by name, a deny wins, the never set always refused). The anonymous gateway and the operator's
//! connection stay trusted.
void AuthorizeBodies(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                     PolicyStore &store, const Principal &author);
//! spec 117 review D2: a change to an issuer or a client that carries a mapping to a role holding
//! administration repoints the trust anchor behind it - passthrough's alone. Inside AuthorizeRoleTargets.

//! A top-level `SELECT platform.f(<args>)` (one item, no FROM / WHERE / CTE / modifiers) or
//! `CALL platform.f(<args>)` of a management function, compiled to the acl_* call it is (named
//! arguments put in place, typed ones converted, gaps filled). False when the statement is not one;
//! throws when it is one written wrongly (an unknown function, a parameter where authorization is
//! carried, an argument it does not take).
bool CompilePlatformCall(SQLStatement &statement, unique_ptr<SQLStatement> &compiled);

//! spec 117: whether a written function name is one of `platform`'s management functions
bool IsPlatformFunctionName(const vector<string> &parts);

//! The SQL that answers one view for this principal, or false when the principal may not read it (the
//! object then does not exist for it). Throws when the view needs a policy catalog the store lacks.
bool PlatformViewSql(PolicyStore &store, const PolicyStore::AdminRights &rights, const string &view, string &sql);
//! spec 222: `platform.traces` for this principal - every record (literals as `?`) for a reader of the view (observe,
//! a point grant; never on the quack door), else its own for a principal holding the trace capability; false when
//! neither. The reader's scope is kept under a key the SQL carries
bool PlatformTracesSql(PolicyStore &store, const PolicyStore::AdminRights &rights, const Principal &principal,
                       bool quack, string &sql);
//! `FROM platform.check_catalog([vcat])` / `platform.console_info()`: the read functions, compiled; the
//! arguments are constants. False when the principal may not call it.
bool PlatformReadFunctionSql(PolicyStore &store, const Principal &principal, const PolicyStore::AdminRights &rights,
                             const string &function, const vector<Value> &arguments, string &sql);

//! The listings' share (spec 117 §1): CTE bodies of the objects and the columns of `platform` this
//! principal holds, as constant VALUES - `pobjects(vname, kind, comment)` and
//! `pcolumns(vname, pos, name, type)` - or empty strings when it holds nothing (the catalog is absent)
//! spec 119: `scope` (what the query asks about) narrows the physical tree's read - another catalog asked about
//! reads none of it, `attached.<alias>[.<schema>]` reads only that
void PlatformListingCtes(const PolicyStore::AdminRights &rights, string &objects, string &columns,
                         const ListingScope &scope = ListingScope());
//! The functions of `platform` this principal may call, for duckdb_functions()
struct PlatformFunctionRow {
	string name;
	string kind; // table | scalar
	string returns;
	vector<string> parameters;
	vector<string> parameter_types;
	string comment;
};
vector<PlatformFunctionRow> PlatformFunctionRows(const PolicyStore::AdminRights &rights);

//! The node-state table functions behind the node views (acl_platform_*) and the typed conversions the
//! policy views read packed columns through (acl_platform_caps / _list / _map / _conditions /
//! _attributes). Every one is an acl_* name - in the never set, reached only by substitution.
void RegisterAclPlatform(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

//! spec 118.3 (acl_platform_sources.cpp): the physical tree `platform.attached.<alias>.<schema>` - its
//! table functions acl_platform_attached[_columns]([sources]) and acl_grant_source / acl_revoke_source
void RegisterAclPlatformSources(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);
//! spec 147: acl_principal_function_rows - a principal's virtual and platform functions (and their columns) as rows,
//! for duckdb_functions() / acl_function_columns() under a principal (acl_principal_functions.cpp)
void RegisterAclPrincipalFunctionRows(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);
//! spec 120.2 (acl_platform_rights.cpp): acl_effective_rights(role, catalog[, object]), acl_exposures(source[, …])
void RegisterAclPlatformRights(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);
//! spec 138: the table / view names a stored body writes, as written - a one-part name that is a CTE of its scope
//! left out. Throws when the body does not parse (or is no SELECT / expression).
void BodyReferences(const string &body, bool expression, vector<vector<string>> &references);
//! spec 177: the databases a rewritten statement may name - the first part of every table name of two parts or more
//! it reads or writes, an INSERT's target and a CREATE / DROP / ALTER target's catalog, an EXPLAIN's statement. A
//! superset (a two-part name's first part may be a schema): the caller keeps only the names it knows
void StatementDatabases(SQLStatement &statement, case_insensitive_set_t &databases);
//! spec 160: a body with each table it names written whole (`<db>.<schema>.<table>`, as the binder resolves it on the
//! node) - a principal's CTE or temp table can then never stand in for one; the rest of the text as written
//! A list's item expressions (a grant's masks, an object's computed columns) are qualified one by one when the list
//! as a whole is no select list.
//! `unwritable`: the tables (whole) it names in a form not rewritten in place - a string, backticks, a comment between
//! the parts, a SUMMARIZE / DESCRIBE / SHOW's table.
string QualifiedBodyTables(DatabaseInstance &db, const string &text, bool select,
                           const vector<std::pair<idx_t, string>> &item_expressions = {},
                           vector<string> *unwritable = nullptr);
//! spec 169: a SELECT with each relation it names (not a CTE of its scope) written as `resolve` reads it - the parts it
//! answers, or itself when it answers none; the rest of the text as written. `unwritable`: names `resolve` rewrote that
//! are written in a form not replaced in place (see QualifiedBodyTables). Throws when the text is not one SELECT.
string QualifyWrittenNames(const string &text, const std::function<vector<string>(const vector<string> &)> &resolve,
                           vector<string> &unwritable);
//! spec 160: ResolvedReference on a context the caller holds a transaction on (one connection for many names)
vector<string> ResolvedReference(ClientContext &context, const vector<string> &parts);
//! spec 160: a list body's item expressions where they stand in it (offset, text) - a grant's masks, which read as no
//! select list as a whole; empty for other shapes (an object's own list reads as one, or is refused where written)
vector<std::pair<idx_t, string>> BodyItemExpressions(const string &text, BodyShape shape);
//! spec 160: every body a compiled management call stores, its tables written whole (QualifiedBodyTables)
void QualifyBodies(vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store);
//! spec 138: the catalog entry a reference names, as duckdb's binder resolves it (catalog-or-schema, the search path,
//! the defaults): `<db>.<schema>.<object>`, empty when it names no entry. Throws duckdb's own refusal of an ambiguous
//! name, and whatever the lookup throws (a gate refuses then).
vector<string> ResolvedReference(DatabaseInstance &db, const vector<string> &parts);
//! the sources granted to the principal (`<alias>` or `<alias>.<schema>` keys, kind `source`)
vector<string> GrantedSources(const PolicyStore::AdminRights &rights);
//! passthrough, policy and the cluster bundle see every source (only passthrough and policy build over every
//! one - the cluster bundle hands out no data)
bool SeesAllSources(const PolicyStore::AdminRights &rights);
//! a physical name (parts: `<db>.<schema>.<object>`, a schema path `<db>[.<schema>…]`) inside a granted source
bool SourceGranted(const vector<string> &sources, const vector<string> &parts, bool schema_path);
//! spec 137: the same with a two-part object name read the way duckdb binds it - the database's own default
//! schema (Postgres `public`), never an assumed `main`
//! Throws for a name that reads two ways. (A body's names are judged by their entries - ResolvedReference, spec 138.)
bool SourceGranted(DatabaseInstance &db, const vector<string> &sources, const vector<string> &parts, bool schema_path);
//! spec 137: what a two-part object name `a.b` is stored as - one reading `a.<schema>.b` when `a` is an attached
//! database (the entry duckdb's own lookup finds there, else its default schema's real name); two when `a` is also a
//! schema of the node's default database (duckdb refuses the name as ambiguous - the second only for that); none
//! otherwise. `unknown` (optional) is set when the source could not say (it threw): a gate must then refuse.
vector<vector<string>> PhysicalObjectReadings(DatabaseInstance &db, const vector<string> &parts,
                                              bool *unknown = nullptr);
//! The refusal of a name that reads two ways - naming neither reading (a principal may not learn the node's default
//! database or what it holds)
[[noreturn]] void ThrowAmbiguousPhysical(const string &name);
//! spec 136: the comment mark of what a listing could not read - `acl: source <db> could not be read (<class>)` -
//! as a value, and as SQL over two VARCHAR expressions (one text, written once here); an empty / NULL database leaves
//! the name out (a principal that may not read the object, review 136)
string UnreadSourceMark(const string &database, const string &error_class);
string UnreadSourceMarkSql(const string &database_expr, const string &class_expr);
//! spec 118.3: a catalog admin (neither policy, passthrough nor cluster) builds only over its granted
//! sources - every physical name and every table a stored body reads; anything else is refused at write
void AuthorizeSources(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                      PolicyStore &store);

} // namespace acl
} // namespace duckdb
