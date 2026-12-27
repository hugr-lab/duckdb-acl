//===----------------------------------------------------------------------===//
// acl_principal_functions.cpp — a principal's `duckdb_functions()` (spec 098)
//
// Under a principal, `duckdb_functions()` is substituted (before the function gate, like every
// metadata surface of spec 035) by this listing, in duckdb's own shape:
//  (a) the engine's functions the spec 072 model admits for the principal's roles - the gate's own
//      judgement, enumerated from the model, never a SQL re-implementation of its rules; a function
//      outside the system catalog keeps no database, schema, definition or oid (a macro of an
//      attached catalog names physical objects);
//  (b) the virtual functions a call of the principal reaches - each resolved the way a call is, and
//      kept only with `select` (a call is a read) - with their parameters and comment and no
//      definition (a template is physical SQL).
// The admitted keys are constants this code writes into the SQL - never a parameter (the golden rule).
//===----------------------------------------------------------------------===//

#include "acl_policy.hpp"
#include "acl_result_rows.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_platform.hpp"
#include "duckdb/common/types/hash.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <set>
#include <unordered_map>

namespace duckdb {
namespace acl {

namespace {

string Quote(const string &value) {
	return "'" + StringUtil::Replace(value, "'", "''") + "'";
}

string QuoteOrNull(const Value &value) {
	return value.IsNull() ? "NULL" : Quote(value.ToString());
}

//! a VARCHAR[] literal; an empty item is NULL (a parameter declared without a type)
string ListLiteral(const vector<string> &items) {
	if (items.empty()) {
		return "[]::VARCHAR[]";
	}
	vector<string> quoted;
	for (auto &item : items) {
		quoted.push_back(item.empty() ? string("NULL") : Quote(item));
	}
	return "[" + StringUtil::Join(quoted, ", ") + "]::VARCHAR[]";
}

//! The oid a virtual object gets on every surface (spec 035 addendum): stable, derived from the
//! virtual name, unrelated to any physical catalog - quack reads oids as int64 and cannot take NULL
string OidOf(const string &kind, const string &name) {
	return "(hash(" + Quote(kind) + " || chr(31) || " + Quote(name) + ") >> 1)::BIGINT";
}

//! a declared column name as the operator wrote it (`"Name"`) -> the name itself (`Name`)
string Unquoted(const string &name) {
	if (name.size() >= 2 && name.front() == '"' && name.back() == '"') {
		return StringUtil::Replace(name.substr(1, name.size() - 2), "\"\"", "\"");
	}
	return name;
}

//! a column name as SQL writes it: bare when it is a plain lower-case identifier, else quoted
string QuoteIdentifier(const string &name) {
	bool plain = !name.empty() && (StringUtil::CharacterIsAlpha(name[0]) || name[0] == '_');
	for (auto c : name) {
		plain = plain && (StringUtil::CharacterIsAlphaNumeric(c) || c == '_') && !(c >= 'A' && c <= 'Z');
	}
	return plain ? name : "\"" + StringUtil::Replace(name, "\"", "\"\"") + "\"";
}

//! The result columns a call returns to this principal: the declared ones, narrowed by the grant's
//! projection the way the read narrows them (spec 011 - WrapWithGrantPolicy). The projection is bound,
//! on the node's own connection, over an empty relation of the declared columns, so names and types are
//! the binder's - a mask's included. A projection that does not bind here (a claim marker, a call the
//! node lacks) withholds the list: nothing rather than more than the call returns.
vector<acl_detail::CatalogBackend::VisibleFunction::Column>
NarrowedColumns(DatabaseInstance *db, const TablePolicy &policy,
                const vector<acl_detail::CatalogBackend::VisibleFunction::Column> &declared,
                std::unordered_map<string, string> &mask_types) {
	using Column = acl_detail::CatalogBackend::VisibleFunction::Column;
	if (policy.wrap_sql.empty() && policy.projection.empty()) {
		return declared;
	}
	if (!db || declared.empty() || !policy.granted_restricts) {
		return vector<Column>();
	}
	// spec 158: what the read's wrap keeps (ApplyFunctionGrantPolicy) - the declared columns, in their order, the
	// united test admits; a mask keeps its column's type (it is cast to it where the grant is written). A mask naming
	// no declared column refuses the read (REPLACE), and nothing is listed then. The row filter is not judged here, as
	// a relation's listing does not.
	auto &granted = policy.granted_columns;
	for (auto &mask : granted.masks) {
		bool returned = false;
		for (auto &column : declared) {
			returned = returned || StringUtil::CIEquals(Unquoted(column.name), mask.first);
		}
		if (!returned && granted.test.Admits(mask.first)) {
			return vector<Column>();
		}
	}
	vector<Column> out;
	for (auto &candidate : declared) {
		if (candidate.type.empty()) {
			return vector<Column>();
		}
		if (granted.test.Admits(Unquoted(candidate.name))) {
			out.push_back(candidate);
		}
	}
	(void)mask_types;
	return out;
}

shared_ptr<const vector<acl_detail::CatalogBackend::VisibleFunction>>
BuildCallable(PolicyStore &store, acl_detail::CatalogBackend &backend, const Principal &principal,
              const string &cache_key, uint64_t read_at);

//! The virtual functions a call of this principal reaches, in every catalog it holds (spec 115), each
//! resolved the way a call is - by the qualified name it can always be called with - and kept only with
//! `select` (a call is a read)
vector<acl_detail::CatalogBackend::VisibleFunction>
CallableFunctions(PolicyStore &store, acl_detail::CatalogBackend *catalog, const Principal &principal) {
	vector<acl_detail::CatalogBackend::VisibleFunction> out;
	if (!catalog) {
		return out;
	}
	// spec 147: kept whole per role set and policy version (a listing computes it twice, a tool lists again)
	using Callable = vector<acl_detail::CatalogBackend::VisibleFunction>;
	// spec 205: the store's version now - VisibleFunctions reads its facts at it (refused against a lagging one); a
	// function driver lists none (VisibleFunctions answers nothing there)
	if (!catalog->function_mode) {
		catalog->Recheck();
	}
	catalog->EnsureFresh();
	uint64_t read_at;
	// spec 220: the role set's roles and the functions' generation (a virtual function, the function model)
	auto cache_key = catalog->CacheKey(
	    catalog->RoleSig(principal) + "\x1f" + std::to_string(catalog->FunctionsGeneration()), read_at);
	// spec 203: from the node's duckdb_functions() - an extension loaded adds some: built again past the TTL.
	// spec 205 step 4e: one build of a role set's at a time; a listing asked meanwhile takes what it kept
	auto callable = catalog->KeptOnce<Callable>("acl_callable", cache_key, catalog->CacheTtlMs(), [&]() {
		return BuildCallable(store, *catalog, principal, cache_key, read_at);
	});
	return *callable;
}

//! CallableFunctions' build, kept under `cache_key` unless the version moved since `read_at`
shared_ptr<const vector<acl_detail::CatalogBackend::VisibleFunction>>
BuildCallable(PolicyStore &store, acl_detail::CatalogBackend &backend, const Principal &principal,
              const string &cache_key, uint64_t read_at) {
	using Callable = vector<acl_detail::CatalogBackend::VisibleFunction>;
	auto catalog = &backend;
	catalog->CountLoad("callable");
	Callable out;
	auto db = store.instance.lock();
	auto visible = catalog->VisibleFunctions(principal);
	// spec 147: resolved together - one query a chunk, not one per function (minutes over 10,000 functions)
	vector<acl_detail::CatalogBackend::VirtualFunctionKey> keys;
	for (auto &function : visible) {
		keys.push_back({function.vcat, function.vname, function.kind == "table"});
	}
	vector<acl_detail::CatalogBackend::ResolvedVirtualFunction> resolved;
	catalog->ResolveFunctions(principal, keys, resolved);
	std::unordered_map<string, string> mask_types; // spec 147: a mask that reads columns, bound once per shape
	for (idx_t i = 0; i < visible.size(); i++) {
		// what refuses the call (a scalar under a grant that carries a policy) keeps it out of the listing - never
		// the whole listing out with it
		if (resolved[i].refused || !resolved[i].found || !resolved[i].policy.caps.count("select")) {
			continue; // a call needs select (spec 012)
		}
		auto function = std::move(visible[i]);
		function.columns = NarrowedColumns(db.get(), resolved[i].policy, function.columns, mask_types);
		out.push_back(std::move(function));
	}
	// spec 189: weighed into the pool, which evicts it when it needs room (a listing of a big catalog is large)
	idx_t bytes = TextBytes(cache_key);
	for (auto &function : out) {
		bytes += sizeof(function) + TextBytes(function.vcat) + TextBytes(function.vname) + TextBytes(function.params) +
		         ValueBytes(function.comment) + ValueBytes(function.returns);
		for (auto &parameter : function.parameters) {
			bytes += sizeof(parameter) + TextBytes(parameter.first) + TextBytes(parameter.second);
		}
		for (auto &column : function.columns) {
			bytes += sizeof(column) + TextBytes(column.name) + TextBytes(column.type) + ValueBytes(column.comment);
		}
	}
	auto built = make_shared_ptr<const Callable>(std::move(out));
	catalog->Keep("acl_callable", cache_key, read_at, built, bytes,
	              acl_detail::CatalogBackend::CacheTags().Roles(principal.roles).Functions());
	return built;
}

//! spec 117: the platform functions a principal may call, none on the quack door
vector<PlatformFunctionRow> PlatformRowsFor(PolicyStore &store, const Principal &principal, bool quack_door) {
	if (quack_door) {
		return {};
	}
	return PlatformFunctionRows(store.AdminRightsOf(principal));
}

//! the door a principal's session came through, as the rows below need it
bool QuackDoor(PolicyStore &store, const Principal &principal) {
	return !principal.session.empty() && store.SessionDoorOf(principal.session) == "quack";
}

//! spec 147: the oid OidOf writes as SQL (`(hash(kind || chr(31) || name) >> 1)::BIGINT`), computed here - duckdb's
//! own string hash, so a surface that writes the SQL and one that answers rows agree
int64_t OidValue(const string &kind, const string &name) {
	auto text = kind + '\x1f' + name;
	return int64_t(Hash<string_t>(string_t(text.c_str(), UnsafeNumericCast<uint32_t>(text.size()))) >> 1);
}

Value TextOrNull(const Value &value) {
	return value.IsNull() ? Value(LogicalType::VARCHAR) : Value(value.ToString());
}

//! a VARCHAR[] value; an empty item is NULL (a parameter declared without a type), as ListLiteral writes it
Value ListOf(const vector<string> &items) {
	vector<Value> values;
	for (auto &item : items) {
		values.push_back(item.empty() ? Value(LogicalType::VARCHAR) : Value(item));
	}
	return Value::LIST(LogicalType::VARCHAR, std::move(values));
}

//! spec 147: the rows of (b) - the virtual functions a call reaches and the platform's - as values: answered by a
//! table function a chunk at a time, never written into the listing's SQL (ten thousand UNION branches planned for
//! minutes, one VALUES of ten thousand rows took 8 s and 3 GiB to parse and bind)
//! spec 224 A2: whether a function's displayed catalog / schema / name is inside a listing's scope (lowercased, as
//! ScopeOf took it); a schema takes its descendants, a superset the WHERE above cuts
bool InScope(const ListingScope &scope, const string &catalog, const string &schema, const string &name) {
	auto in = [](const vector<string> &list, const string &value, bool descendants) {
		if (list.empty()) {
			return true;
		}
		auto lower = StringUtil::Lower(value);
		for (auto &item : list) {
			if (lower == item || (descendants && StringUtil::StartsWith(lower, item + "."))) {
				return true;
			}
		}
		return false;
	};
	return in(scope.catalogs, catalog, false) && in(scope.schemas, schema, true) && in(scope.tables, name, false);
}

vector<vector<Value>> FunctionRows(PolicyStore &store, acl_detail::CatalogBackend *catalog, const Principal &principal,
                                   bool quack_door, const ListingScope &scope) {
	vector<vector<Value>> rows;
	auto empty_map = Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, vector<Value>(), vector<Value>());
	auto no_items = Value::LIST(LogicalType::VARCHAR, vector<Value>());
	auto null_text = Value(LogicalType::VARCHAR);
	for (auto &function : CallableFunctions(store, catalog, principal)) {
		string parent, leaf;
		NamePath::SplitLeaf(function.vname, parent, leaf);
		auto schema = parent.empty() ? string("main") : NamePath::Display(parent);
		if (!InScope(scope, NamePath::Unquote(function.vcat), schema, leaf)) {
			continue;
		}
		vector<string> names;
		vector<string> types;
		for (auto &parameter : function.parameters) { // spec 194: read as duckdb reads a macro's, once
			names.push_back(parameter.first);
			types.push_back(parameter.second);
		}
		// spec 115: a table function's declared result columns are its result type
		Value returns = function.returns;
		if (function.kind == "table" && !function.columns.empty()) {
			vector<string> items;
			for (auto &column : function.columns) {
				items.push_back(QuoteIdentifier(Unquoted(column.name)) +
				                (column.type.empty() ? "" : " " + column.type));
			}
			returns = Value("TABLE(" + StringUtil::Join(items, ", ") + ")");
		}
		rows.push_back(
		    {Value(NamePath::Unquote(function.vcat)),
		     Value(std::to_string(OidValue("database", function.vcat))),
		     Value(schema),
		     Value(leaf),
		     null_text,
		     Value(function.kind),
		     null_text,
		     TextOrNull(function.comment),
		     empty_map,
		     TextOrNull(returns),
		     ListOf(names),
		     ListOf(types),
		     null_text,
		     null_text,
		     Value(LogicalType::BOOLEAN),
		     Value::BOOLEAN(false),
		     null_text,
		     Value::BIGINT(OidValue("function", function.vcat + "\x1f" + function.vname + "\x1f" + function.kind)),
		     no_items,
		     null_text,
		     no_items});
	}
	// spec 117: the platform catalog's functions this principal may call - absent on the quack door
	for (auto &function : PlatformRowsFor(store, principal, quack_door)) {
		if (!InScope(scope, "platform", "main", function.name)) {
			continue;
		}
		rows.push_back({Value("platform"),
		                Value(std::to_string(OidValue("database", "platform"))),
		                Value("main"),
		                Value(function.name),
		                null_text,
		                Value(function.kind),
		                null_text,
		                Value(function.comment),
		                empty_map,
		                Value(function.returns),
		                ListOf(function.parameters),
		                ListOf(function.parameter_types),
		                null_text,
		                null_text,
		                Value::BOOLEAN(function.kind != "table"),
		                Value::BOOLEAN(false),
		                null_text,
		                Value::BIGINT(OidValue("function", "platform\x1fmain\x1f" + function.name)),
		                no_items,
		                null_text,
		                no_items});
	}
	return rows;
}

//! spec 115's rows of acl_function_columns: one per parameter and per declared result column of every function the
//! principal can call, and each scalar's return
vector<vector<Value>> FunctionColumnRows(PolicyStore &store, acl_detail::CatalogBackend *catalog,
                                         const Principal &principal, bool quack_door) {
	vector<vector<Value>> rows;
	auto null_text = Value(LogicalType::VARCHAR);
	auto null_bool = Value(LogicalType::BOOLEAN);
	for (auto &function : CallableFunctions(store, catalog, principal)) {
		// spec 116: each name as a listing shows it - the catalog and the function unquoted, the schema
		// unquoted unless it is a path
		string parent, leaf;
		NamePath::SplitLeaf(function.vname, parent, leaf);
		auto schema = parent.empty() ? string("main") : NamePath::Display(parent);
		vector<Value> head = {Value(NamePath::Unquote(function.vcat)), Value(schema), Value(leaf),
		                      Value(function.kind)};
		auto row = [&](const char *kind, int32_t position, Value name, Value type, Value nullable, Value comment) {
			auto values = head;
			values.insert(values.end(), {Value(kind), Value::INTEGER(position), std::move(name), std::move(type),
			                             std::move(nullable), std::move(comment)});
			rows.push_back(std::move(values));
		};
		vector<string> names;
		vector<string> types;
		for (auto &parameter : function.parameters) { // spec 194: read as duckdb reads a macro's, once
			names.push_back(parameter.first);
			types.push_back(parameter.second);
		}
		for (idx_t i = 0; i < names.size(); i++) {
			row("param", int32_t(i + 1), Value(names[i]), types[i].empty() ? null_text : Value(types[i]), null_bool,
			    null_text);
		}
		for (idx_t i = 0; i < function.columns.size(); i++) {
			auto &column = function.columns[i];
			row("column", int32_t(i + 1), Value(Unquoted(column.name)),
			    column.type.empty() ? null_text : Value(column.type),
			    column.nullable.IsNull() ? null_bool : column.nullable.DefaultCastAs(LogicalType::BOOLEAN),
			    TextOrNull(column.comment));
		}
		if (function.kind == "scalar" && !function.returns.IsNull()) {
			row("return", 0, null_text, Value(function.returns.ToString()), null_bool, null_text);
		}
	}
	// spec 117: and the platform catalog's functions' parameters
	for (auto &function : PlatformRowsFor(store, principal, quack_door)) {
		vector<Value> head = {Value("platform"), Value("main"), Value(function.name), Value(function.kind)};
		for (idx_t i = 0; i < function.parameters.size(); i++) {
			auto values = head;
			values.insert(values.end(), {Value("param"), Value::INTEGER(int32_t(i + 1)), Value(function.parameters[i]),
			                             Value(function.parameter_types[i]), null_bool, null_text});
			rows.push_back(std::move(values));
		}
		if (function.kind == "scalar") {
			auto values = head;
			values.insert(values.end(), {Value("return"), Value::INTEGER(0), null_text, Value(function.returns),
			                             null_bool, null_text});
			rows.push_back(std::move(values));
		}
	}
	return rows;
}

//! acl_principal_function_rows(roles, quack_door, columns): (b)'s rows for the roles named - in the never set (an
//! acl_* name), reached only by the listing's substitution, which writes the principal's own roles
struct FunctionRowsInfo : TableFunctionInfo {
	explicit FunctionRowsInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

struct FunctionRowsBind : TableFunctionData {
	vector<vector<Value>> rows;
};

struct FunctionRowsState : GlobalTableFunctionState {
	idx_t offset = 0;
};

unique_ptr<FunctionData> FunctionRowsBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                            vector<Identifier> &names) {
	auto bind = make_uniq<FunctionRowsBind>();
	auto &store = *input.info->Cast<FunctionRowsInfo>().store;
	Principal principal;
	if (!input.inputs[0].IsNull()) {
		for (auto &role : ListValue::GetChildren(input.inputs[0])) {
			if (!role.IsNull()) {
				principal.roles.push_back(role.ToString());
			}
		}
	}
	auto quack_door = !input.inputs[1].IsNull() && input.inputs[1].GetValue<bool>();
	auto columns = !input.inputs[2].IsNull() && input.inputs[2].GetValue<bool>();
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		types.push_back(type);
	};
	auto text = LogicalType::VARCHAR;
	auto list = LogicalType::LIST(LogicalType::VARCHAR);
	if (columns) {
		for (auto name : {"database_name", "schema_name", "function_name", "function_type", "column_kind"}) {
			column(name, text);
		}
		column("position", LogicalType::INTEGER);
		column("column_name", text);
		column("data_type", text);
		column("is_nullable", LogicalType::BOOLEAN);
		column("comment", text);
		bind->rows = FunctionColumnRows(store, store.catalog.get(), principal, quack_door);
		return std::move(bind);
	}
	for (auto name : {"database_name", "database_oid", "schema_name", "function_name", "alias_of", "function_type",
	                  "description", "comment"}) {
		column(name, text);
	}
	column("tags", LogicalType::MAP(text, text));
	column("return_type", text);
	column("parameters", list);
	column("parameter_types", list);
	column("varargs", text);
	column("macro_definition", text);
	column("has_side_effects", LogicalType::BOOLEAN);
	column("internal", LogicalType::BOOLEAN);
	column("extension_name", text);
	column("function_oid", LogicalType::BIGINT);
	column("examples", list);
	column("stability", text);
	column("categories", list);
	// spec 224 A2: (…, catalogs, schemas, names) - the listing's scope, rows outside it never built
	ListingScope scope;
	if (input.inputs.size() == 6) {
		auto list = [&](idx_t at, vector<string> &out) {
			if (!input.inputs[at].IsNull()) {
				for (auto &value : ListValue::GetChildren(input.inputs[at])) {
					if (!value.IsNull()) {
						out.push_back(value.ToString());
					}
				}
			}
		};
		list(3, scope.catalogs);
		list(4, scope.schemas);
		list(5, scope.tables);
	}
	bind->rows = FunctionRows(store, store.catalog.get(), principal, quack_door, scope);
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> FunctionRowsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<FunctionRowsState>();
}

void FunctionRowsScan(ClientContext &, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<FunctionRowsBind>();
	auto &state = input.global_state->Cast<FunctionRowsState>();
	idx_t count = 0;
	for (; state.offset < bind.rows.size() && count < STANDARD_VECTOR_SIZE; state.offset++, count++) {
		auto &row = bind.rows[state.offset];
		for (idx_t c = 0; c < row.size(); c++) {
			output.SetValue(c, count, row[c]);
		}
	}
	output.SetCardinality(count);
}

//! the roles and door as constants of the listing's SQL (the golden rule: no parameter added)
string FunctionRowsCall(PolicyStore &store, const Principal &principal, bool columns,
                        const ListingScope &scope = ListingScope()) {
	auto list = [](const vector<string> &values) {
		vector<string> items;
		for (auto &value : values) {
			items.push_back(Quote(value));
		}
		return "[" + StringUtil::Join(items, ", ") + "]::VARCHAR[]";
	};
	auto head = "acl_principal_function_rows(" + list(principal.roles) + ", " +
	            (QuackDoor(store, principal) ? "true" : "false") + ", " + (columns ? "true" : "false");
	if (scope.catalogs.empty() && scope.schemas.empty() && scope.tables.empty()) {
		return head + ")";
	}
	return head + ", " + list(scope.catalogs) + ", " + list(scope.schemas) + ", " + list(scope.tables) + ")";
}

} // namespace

string PolicyStore::PrincipalFunctionColumnsSql(const Principal &principal) {
	// spec 115: one row per parameter and per declared result column of every function the principal
	// can call - what a JDBC driver's getFunctionColumns / getProcedureColumns read; spec 147: answered by
	// acl_principal_function_rows a chunk at a time
	if (!catalog && PlatformRowsFor(*this, principal, QuackDoor(*this, principal)).empty()) {
		return "SELECT NULL::VARCHAR AS database_name, NULL::VARCHAR AS schema_name, NULL::VARCHAR AS function_name, "
		       "NULL::VARCHAR AS function_type, NULL::VARCHAR AS column_kind, NULL::INTEGER AS position, NULL::VARCHAR "
		       "AS column_name, NULL::VARCHAR AS data_type, NULL::BOOLEAN AS is_nullable, NULL::VARCHAR AS comment "
		       "WHERE false";
	}
	return "SELECT * FROM " + FunctionRowsCall(*this, principal, true);
}

string PolicyStore::PrincipalFunctionsSql(const Principal &principal, const ListingScope &scope) {
	// (b) first: the virtual functions a call of this principal reaches, each resolved the way a call
	// is. A virtual function also takes the bare call of every engine function of its name and kind
	// (the rewriter resolves virtual functions first, by bare name), so those leave (a). Its rows come from
	// acl_principal_function_rows (spec 147); the resolutions here are the ones it reads back from the cache.
	std::set<string> shadowed; // kind \x1f name
	bool any = !PlatformRowsFor(*this, principal, QuackDoor(*this, principal)).empty();
	for (auto &function : CallableFunctions(*this, catalog.get(), principal)) {
		any = true;
		string parent, leaf;
		NamePath::SplitLeaf(function.vname, parent, leaf);
		if (function.bare) {
			shadowed.insert(function.kind + "\x1f" + StringUtil::Lower(leaf));
		}
	}

	// (a) the engine's functions the gate admits and a bare call reaches - one string key each,
	// `database \x1f schema \x1f name \x1f kind` (a row-value IN over a thousand tuples binds ~4x slower)
	vector<string> keys;
	for (auto &key : FunctionModel()->AdmittedKeys(principal.roles)) {
		auto kind = string(FunctionKindName(key.kind));
		if (shadowed.count(kind + "\x1f" + StringUtil::Lower(key.name))) {
			continue;
		}
		// spec 224 A2: a scope naming a virtual catalog reads no builtin; a schema / a name narrows the rest
		if (!InScope(scope, key.database, key.schema, key.name)) {
			continue;
		}
		keys.push_back(Quote(StringUtil::Lower(key.database) + "\x1f" + StringUtil::Lower(key.schema) + "\x1f" +
		                     StringUtil::Lower(key.name) + "\x1f" + kind));
	}
	// a row outside the system catalog keeps its name and signature only: its database, schema, oids,
	// definition and the operator's prose about it may all name physical objects
	auto in_system = KeyFoldSql("database_name") + " = 'system'";
	auto only_system = [&](const char *column, const char *otherwise = "NULL") {
		return string("CASE WHEN ") + in_system + " THEN " + column + " ELSE " + otherwise + " END AS " + column;
	};
	string engine =
	    "SELECT " + only_system("database_name") + ", " + only_system("database_oid") + ", " +
	    only_system("schema_name") + ", function_name, alias_of, function_type, " + only_system("description") + ", " +
	    only_system("comment") + ", " + only_system("tags", "MAP {}::MAP(VARCHAR, VARCHAR)") +
	    ", return_type, parameters, parameter_types, varargs, " + only_system("macro_definition") +
	    ", has_side_effects, internal, extension_name, " + only_system("function_oid") + ", " +
	    only_system("examples", "[]::VARCHAR[]") +
	    ", stability, categories FROM system.main.duckdb_functions() WHERE function_type <> 'pragma' AND " +
	    (keys.empty() ? string("false")
	                  : "(" + KeyFoldSql("database_name") + " || chr(31) || " + KeyFoldSql("schema_name") +
	                        " || chr(31) || " + KeyFoldSql("function_name") +
	                        " || "
	                        "chr(31) || CASE WHEN function_type IN ('table', 'table_macro') THEN 'table' ELSE 'scalar' "
	                        "END) IN (" +
	                        StringUtil::Join(keys, ", ") + ")");
	if (!any) {
		return engine;
	}
	return "SELECT * FROM (" + engine + ") UNION ALL SELECT * FROM " + FunctionRowsCall(*this, principal, false, scope);
}

void RegisterAclPrincipalFunctionRows(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	auto list = LogicalType::LIST(LogicalType::VARCHAR);
	TableFunctionSet set((Identifier("acl_principal_function_rows")));
	for (auto &arguments : {vector<LogicalType> {list, LogicalType::BOOLEAN, LogicalType::BOOLEAN},
	                        vector<LogicalType> {list, LogicalType::BOOLEAN, LogicalType::BOOLEAN, list, list, list}}) {
		TableFunction rows(Identifier("acl_principal_function_rows"), arguments, FunctionRowsScan, FunctionRowsBindFn,
		                   FunctionRowsInit);
		rows.function_info = make_shared_ptr<FunctionRowsInfo>(store);
		set.AddFunction(rows);
	}
	loader.RegisterFunction(set);
}

} // namespace acl
} // namespace duckdb
