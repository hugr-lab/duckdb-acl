// The metadata surfaces of the catalog backend (specs 025/026/030/046): the SQL that answers a
// principal's information_schema / duckdb_* / SHOW listings from the policy it is granted, and the
// acl_* introspection rows an administrator reads. Split from acl_policy_catalog.cpp (plan 4.2).

#include "acl_result_rows.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_rewriter.hpp"
#include "acl_list_items.hpp"
#include "acl_platform.hpp"
#include "acl_types.hpp"

#include <map>

namespace duckdb {
namespace acl {
namespace acl_detail {

vector<CatalogBackend::VisibleFunction> CatalogBackend::VisibleFunctions(const Principal &principal) {
	vector<VisibleFunction> out;
	if (function_mode || principal.roles.empty()) {
		return out; // a function driver enumerates no functions (spec 008); no role holds none
	}
	EnsureFresh();
	// spec 205 step 4: which functions a row of the principal's sees, and a flat name of the one MAIN catalog read bare
	// - the resolver's rule over the chunks (acl_principal_objects' rows); their facts read at the same version
	auto version = AdoptedScope().version;
	std::map<std::tuple<string, string, string>, bool> visible; // (vcat, vname, kind) -> bare; ORDER BY 1, 2, 3
	auto listed = ListingObjectRows(principal.roles, ListingScope(), version, true); // held: a range-for would not
	for (auto &row : *listed) {
		auto &bare = visible[std::make_tuple(row[0].ToString(), row[1].ToString(), row[2].ToString())];
		bare = bare || (!row[3].IsNull() && row[3].GetValue<bool>());
	}
	if (visible.empty()) {
		return out;
	}
	// spec 213 B: the functions' facts as they stand now - which ones are seen is the version's above; a fact is the
	// function's own, never a grant's, so a newer one shows nothing a role may not see. Spec 249: of those seen alone
	std::set<std::pair<string, string>> seen;
	for (auto &entry : visible) {
		seen.emplace(std::get<0>(entry.first), std::get<1>(entry.first));
	}
	const LogicalType text(LogicalType::VARCHAR);
	auto read = ListingFacts(
	    "functions",
	    {{"functions", "\"vcat\", \"vname\", \"kind\", \"params\", \"comment\"", {text, text, text, text, text}, ""},
	     {"object_columns",
	      "\"vcat\", \"vname\", \"name\", \"type\", \"nullable\", \"comment\", \"kind\"",
	      {text, text, text, text, LogicalType::BOOLEAN, text, text},
	      " AND \"kind\" IN ('scalar', 'table') ORDER BY \"vcat\", \"vname\", \"pos\""}},
	    seen, {});
	auto &facts = read->parts[0], &columns = read->parts[1];
	ResultRows column_rows(*columns);
	std::map<std::pair<string, string>, Value> returns; // a scalar's one stored column: its type
	for (idx_t row = 0; row < column_rows.Count(); row++) {
		if (column_rows.GetValue(6, row).ToString() == "scalar") {
			returns.emplace(
			    std::make_pair(column_rows.GetValue(0, row).ToString(), column_rows.GetValue(1, row).ToString()),
			    column_rows.GetValue(3, row));
		}
	}
	std::map<std::tuple<string, string, string>, idx_t> fact_rows;
	ResultRows rows(*facts);
	for (idx_t row = 0; row < rows.Count(); row++) {
		fact_rows[std::make_tuple(rows.GetValue(0, row).ToString(), rows.GetValue(1, row).ToString(),
		                          rows.GetValue(2, row).ToString())] = row;
	}
	case_insensitive_map_t<idx_t> table_functions; // vcat \x1f vname -> index in out
	for (auto &entry : visible) {
		auto fact = fact_rows.find(entry.first);
		if (fact == fact_rows.end()) {
			continue; // gone from the catalog (it would have been refused at the version check)
		}
		auto row = fact->second;
		VisibleFunction function;
		function.vcat = std::get<0>(entry.first);
		function.vname = std::get<1>(entry.first);
		function.kind = std::get<2>(entry.first);
		auto params = rows.GetValue(3, row);
		function.params = params.IsNull() ? string() : params.ToString();
		for (auto &parameter : StoredParameters(function.params)) {
			function.parameters.emplace_back(parameter.name, parameter.type);
		}
		function.comment = rows.GetValue(4, row);
		if (function.kind == "scalar") {
			auto type = returns.find({function.vcat, function.vname});
			function.returns = type == returns.end() ? Value() : type->second;
		}
		function.bare = entry.second;
		if (function.kind == "table") {
			table_functions[function.vcat + "\x1f" + function.vname] = out.size();
		}
		out.push_back(std::move(function));
	}
	if (!table_functions.empty()) {
		for (idx_t row = 0; row < column_rows.Count(); row++) {
			auto entry = table_functions.find(column_rows.GetValue(0, row).ToString() + "\x1f" +
			                                  column_rows.GetValue(1, row).ToString());
			if (entry == table_functions.end() || column_rows.GetValue(6, row).ToString() != "table") {
				continue;
			}
			VisibleFunction::Column column;
			column.name = column_rows.GetValue(2, row).ToString();
			auto type = column_rows.GetValue(3, row);
			column.type = type.IsNull() ? string() : type.ToString();
			column.nullable = column_rows.GetValue(4, row);
			column.comment = column_rows.GetValue(5, row);
			out[entry->second].columns.push_back(std::move(column));
		}
	}
	return out;
}

//! a declared column that reads one source column by name - no expression, or a bare (spec 150 4a: what duckdb's
//! tokenizer keeps in a word - no ASCII punctuation but `_`, and `$` not first) or quoted identifier (either quote)
//! that is no special value - and the name it reads (ReadNameSql): spec 039's broken mark and spec 143's tags alike
static string ReadsByNameSql(const string &c) {
	return "(" + c + ".\"expr\" IS NULL OR " + c + ".\"expr\" = '' OR regexp_matches(" + c +
	       ".\"expr\", '^[^\\x00\\t-\\r !-@\\[-^`{-~]([^\\x00\\t-\\r !-/:-@\\[-^`{-~]|\\$)*$') OR "
	       "regexp_matches(" +
	       c + ".\"expr\", '^\"[^\"]+\"$') OR regexp_matches(" + c +
	       ".\"expr\", '^`[^`]+`$'))"
	       " AND " +
	       KeyFoldSql("coalesce(" + c + ".\"expr\", '')") +
	       " NOT IN ('null', 'true', 'false', 'current_catalog',"
	       " 'current_date', 'current_role', 'current_schema', 'current_time', 'current_timestamp',"
	       " 'current_user', 'localtime', 'localtimestamp', 'session_user', 'user')";
}

static string ReadNameSql(const string &c) {
	return "CASE WHEN " + c + ".\"expr\" IS NULL OR " + c + ".\"expr\" = '' THEN " + c + ".\"name\" WHEN " + c +
	       ".\"expr\" LIKE '\"%\"' OR " + c + ".\"expr\" LIKE '`%`' THEN substr(" + c + ".\"expr\", 2, length(" + c +
	       ".\"expr\") - 2) ELSE " + c + ".\"expr\" END";
}

//! spec 224 A: past this many relations of one physical schema in a scope, the schema is read whole
static constexpr idx_t LISTING_OBJECT_KEYS_MAX = 50000;

idx_t CatalogBackend::ListingKeys::Bytes() const {
	idx_t bytes = sizeof(ListingKeys);
	for (auto list : {&sources, &aliases, &declared}) {
		for (auto &key : *list) {
			bytes += sizeof(string) + key.capacity();
		}
	}
	return bytes;
}

shared_ptr<const CatalogBackend::ListingKeys> CatalogBackend::ListingSourceKeys(const vector<string> &roles,
                                                                                const ListingScope &asked) {
	if (function_mode) {
		throw BinderException("acl: this policy source does not expose enumeration");
	}
	// spec 249: the catalogs the roles hold, never every catalog of the policy: a source only another catalog names is
	// not read for them
	auto scope = asked;
	scope.catalogs.clear();
	auto at = AdoptedScope();
	for (auto &vcat : ListedCatalogs(RoleChunks(roles, at), asked)) {
		NamePath path;
		string error;
		if (NamePath::TryFromKey(vcat, path, error) && path.Size() == 1) {
			scope.catalogs.push_back(path.Head()); // as shown: one part, unquoted
		}
	}
	if (scope.catalogs.empty()) {
		return make_shared_ptr<ListingKeys>();
	}
	// the scope and the roles as a key: each list and each value length-prefixed (a value may hold any byte). Spec 260:
	// the roles, as what they see is what is read - each with its generation, so a grant's write builds the keys again
	auto sorted_roles = roles;
	std::sort(sorted_roles.begin(), sorted_roles.end());
	sorted_roles.erase(std::unique(sorted_roles.begin(), sorted_roles.end()), sorted_roles.end());
	// `narrowed` is of the key too: the roles' own catalogs, which the scope now names, are no narrowing of what the
	// query asks, and a listing that asks for them by name reads by object where one that asks for nothing reads whole
	bool narrowed = !asked.Empty();
	auto sig = RoleSetSig(sorted_roles) + (narrowed ? "\x1fn" : "\x1fw");
	for (auto list : {&scope.catalogs, &scope.schemas, &scope.tables}) {
		sig += std::to_string(list->size()) + "[";
		for (auto &value : *list) {
			sig += std::to_string(value.size()) + ":" + value;
		}
		sig += "]";
	}
	// spec 213 C / 220: a targeted object or catalog write keeps the epoch and moves the objects' generation, so that
	// generation is in the key - spec 249: of the asked catalogs when the query names them, so a write in another
	// leaves the keys
	std::set<string> asked_catalogs;
	for (auto &catalog : scope.catalogs) {
		asked_catalogs.insert(KeyFold(NamePath::QuotePart(catalog)));
	}
	sig += "\x1f" + CatalogsSig(asked_catalogs);
	uint64_t epoch;
	auto cache_key = CacheKey(sig, epoch);
	if (auto kept = Kept<ListingKeys>("acl_listing_keys", cache_key)) {
		return kept;
	}
	auto keys = make_shared_ptr<ListingKeys>();
	std::set<string> seen;
	std::set<string> alias_seen;
	auto add_key = [&](const vector<string> &parts, bool alias) {
		auto key = NamePath(parts).ToKey();
		if (seen.insert(StringUtil::Lower(key)).second) {
			keys->sources.push_back(key);
		}
		if (alias && alias_seen.insert(StringUtil::Lower(key)).second) {
			keys->aliases.push_back(key);
		}
	};
	// the physical schemas, each with the seen relations' objects in it and how many relations of the catalogs name it
	struct PhysicalSchema {
		vector<vector<string>> seen;
		idx_t named = 0;
	};
	vector<string> schema_order;
	std::unordered_map<string, PhysicalSchema> by_schema;
	auto add_relation = [&](const string &phys, bool is_seen) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(phys, path, error) || path.Parts().size() < 2) {
			return;
		}
		auto parts = path.Parts();
		if (parts.size() == 2) {
			parts.insert(parts.begin() + 1, "main"); // <db>.<table>: the database's main
		}
		auto schema_key = StringUtil::Lower(NamePath({parts[0], parts[1]}).ToKey());
		auto found = by_schema.find(schema_key);
		if (found == by_schema.end()) {
			found = by_schema.emplace(schema_key, PhysicalSchema()).first;
			schema_order.push_back(schema_key);
		}
		found->second.named++;
		if (is_seen) {
			found->second.seen.push_back(std::move(parts));
		}
	};
	// spec 224 C: a scope that names its relations (a table's columns, a page) finds them in the names index and their
	// physical objects in their chunks. Any other takes them from the listing's own facts of the objects the roles see
	// (spec 260): the store is asked once for both, by name or by catalog - the keys had a query of their own over
	// every relation of the policy, whose folded names no store's index serves, and a role that saw ten tables of
	// 18,000 read the columns of them all
	bool whole = false; // the rows hold every relation of the catalogs, else of the seen ones alone
	idx_t seen_count = 0, named_count = 0;
	vector<string> phys_values;
	if (NamedRelationKeys(scope, phys_values, keys->declared)) {
		for (auto &phys : phys_values) {
			add_relation(phys, true);
		}
	} else {
		phys_values.clear();
		keys->declared.clear();
		auto listed = ListingObjectRows(roles, asked, -1, false); // held while it is walked
		ListedObjects names(*listed);
		seen_count = listed->size();
		if (seen_count > 0) {
			CountLoad("listing_keys");
			auto facts = ListingFacts(LISTING_RELATIONS, RelationFactReads(), names.objects, names.catalogs);
			auto &relations = *facts->parts[0];
			whole = names.objects.empty();
			named_count = relations.Count();
			auto name_of = [](const string &vcat, const string &vname) {
				return std::to_string(vcat.size()) + ":" + vcat + vname;
			};
			bool all_seen = !whole || named_count == seen_count;
			std::unordered_set<string> seen_names, declared_names;
			if (!all_seen) {
				for (auto &row : *listed) {
					seen_names.insert(name_of(StringValue::Get(row[0]), StringValue::Get(row[1])));
				}
			}
			for (auto &chunk : facts->parts[2]->Chunks({0, 1})) { // relation_columns: the declared lists
				for (idx_t row = 0; row < chunk.size(); row++) {
					declared_names.insert(
					    name_of(chunk.data[0].GetValue(row).ToString(), chunk.data[1].GetValue(row).ToString()));
				}
			}
			std::set<string> declared_seen;
			for (auto &chunk : relations.Chunks({0, 1, 2, 3})) { // vcat, vname, form, phys
				for (idx_t row = 0; row < chunk.size(); row++) {
					auto phys = chunk.data[3].GetValue(row);
					if (phys.IsNull()) {
						continue;
					}
					string name;
					if (!all_seen || !declared_names.empty()) {
						name = name_of(chunk.data[0].GetValue(row).ToString(), chunk.data[1].GetValue(row).ToString());
					}
					bool is_seen = all_seen || seen_names.count(name) > 0;
					auto &object = StringValue::Get(phys);
					add_relation(object, is_seen);
					if (!is_seen || declared_names.empty() || !declared_names.count(name)) {
						continue;
					}
					auto form = chunk.data[2].GetValue(row).ToString();
					if ((form == "alias" || form == "subquery") && declared_seen.insert(object).second) {
						keys->declared.push_back(object);
					}
				}
			}
			if (!whole && !narrowed) {
				auto counted = Query("SELECT count(*) FROM " + Tbl("relations") + " WHERE \"vcat\" IN (" +
				                     LitList(vector<string>(names.held.begin(), names.held.end())) + ")");
				named_count = counted->Collection().GetValue(0, 0).GetValue<idx_t>();
			}
		}
	}
	// a relation: its physical object, or - where the roles see most of what the catalogs name of a physical schema -
	// that schema, read once (spec 260). One lookup a relation costs about three times a scanned entry (spec 224 A).
	// Of a listing narrowed to a thousand relations or fewer (`whole` false) each is looked up: how much more its
	// schemas hold is not known, and nobody asked for it
	static constexpr idx_t LOOKUP_COST = 3;
	bool most_seen = seen_count * LOOKUP_COST > named_count;
	for (auto &schema_key : schema_order) {
		auto &schema = by_schema[schema_key];
		if (schema.seen.empty()) {
			continue;
		}
		bool most = whole ? schema.seen.size() * LOOKUP_COST > schema.named : !narrowed && most_seen;
		bool scanned = most || schema.seen.size() > LISTING_OBJECT_KEYS_MAX;
		if (scanned) {
			add_key({schema.seen[0][0], schema.seen[0][1]}, false);
			continue;
		}
		for (auto &parts : schema.seen) {
			add_key(parts, false);
		}
	}
	// a schema alias the roles see: its physical schema - or, when the query names tables, those tables of it
	for (auto &row : ListingAliasRows(roles, asked, -1)) { // acl_principal_aliases' rows
		NamePath path;
		string error;
		if (!row[8].GetValue<bool>() || row[3].IsNull() || !NamePath::TryFromKey(row[3].ToString(), path, error) ||
		    path.Parts().size() != 2) {
			continue;
		}
		if (scope.tables.empty()) {
			add_key(path.Parts(), true);
			continue;
		}
		for (auto &table : scope.tables) {
			add_key({path.Parts()[0], path.Parts()[1], table}, true);
		}
	}
	shared_ptr<const ListingKeys> answer = keys;
	CacheTags tags;
	for (auto &catalog_fold : asked_catalogs) {
		tags.Catalog(catalog_fold).Objects(catalog_fold);
	}
	Keep<ListingKeys>("acl_listing_keys", cache_key, epoch, answer, keys->Bytes(), std::move(tags));
	return answer;
}

string CatalogBackend::ListingPageArg(const ListingPage &page, const vector<string> &roles) {
	auto item = [](bool stated, const string &value) {
		return stated ? Lit(value) : string("NULL");
	};
	vector<string> items {item(true, page.catalog),           item(page.has_schema, page.schema),
	                      item(page.has_bound, page.bound),   item(page.has_bound, page.inclusive ? ">=" : ">"),
	                      item(page.has_prefix, page.prefix), Lit(std::to_string(page.count))};
	for (auto &role : roles) {
		items.push_back(Lit(role));
	}
	return "[" + StringUtil::Join(items, ", ") + "]::VARCHAR[]";
}

bool CatalogBackend::ListingPageFromArg(const Value &arg, ListingPage &page, vector<string> &roles) {
	if (arg.IsNull() || arg.type().id() != LogicalTypeId::LIST) {
		return false;
	}
	auto &items = ListValue::GetChildren(arg);
	if (items.size() < 6 || items[0].IsNull() || items[5].IsNull()) {
		return false;
	}
	page = ListingPage();
	page.catalog = items[0].ToString();
	page.has_schema = !items[1].IsNull();
	page.schema = page.has_schema ? items[1].ToString() : string();
	page.has_bound = !items[2].IsNull() && !items[3].IsNull();
	page.bound = page.has_bound ? items[2].ToString() : string();
	page.inclusive = page.has_bound && items[3].ToString() == ">=";
	page.has_prefix = !items[4].IsNull();
	page.prefix = page.has_prefix ? items[4].ToString() : string();
	try {
		page.count = NumericCast<idx_t>(std::stoll(items[5].ToString()));
	} catch (std::exception &) { // NOLINT: no count the listing wrote - no page
		return false;
	}
	roles.clear();
	for (idx_t i = 6; i < items.size(); i++) {
		if (!items[i].IsNull()) {
			roles.push_back(items[i].ToString());
		}
	}
	return true;
}

string CatalogBackend::MetadataListingSql(const Principal &principal, const string &surface,
                                          const string &platform_objects, const string &platform_columns,
                                          const ListingScope &asked) {
	// spec 121: objects named by key (the keys / references surfaces) become the schemas and tables to read - with,
	// for references, every object at a reference's other end (its columns decide whether the reference shows)
	ListingScope scope = asked;
	if (!asked.objects.empty() && asked.schemas.empty() && asked.tables.empty()) {
		vector<string> objects = asked.objects;
		if (surface == "references" && !function_mode) {
			vector<string> keys;
			for (auto &object : asked.objects) {
				keys.push_back(Lit(StringUtil::Lower(object)));
			}
			auto in_objects = " IN (" + StringUtil::Join(keys, ", ") + ")";
			auto ends =
			    Query("SELECT DISTINCT \"from_vname\", \"to_vname\" FROM " + Tbl("references") + " WHERE " +
			          KeyFoldSql("\"from_vname\"") + in_objects + " OR " + KeyFoldSql("\"to_vname\"") + in_objects);
			ResultRows end_rows(*ends);
			for (idx_t i = 0; i < end_rows.Count(); i++) {
				for (idx_t c = 0; c < 2; c++) {
					auto value = end_rows.GetValue(c, i);
					if (!value.IsNull()) {
						objects.push_back(StringUtil::Lower(value.ToString()));
					}
				}
			}
		}
		std::set<string> schemas, tables;
		for (auto &object : objects) {
			string parent, leaf;
			if (!NamePath::SplitLeaf(object, parent, leaf)) {
				scope = ListingScope(); // a name that is no key narrows nothing
				scope.catalogs = asked.catalogs;
				schemas.clear();
				tables.clear();
				break;
			}
			schemas.insert(parent.empty() ? string("main") : NamePath::Display(parent));
			tables.insert(leaf);
		}
		scope.schemas.assign(schemas.begin(), schemas.end());
		scope.tables.assign(tables.begin(), tables.end());
	}
	// spec 117: the system catalog's views this principal holds - constants, one `platform.main` schema
	bool platform = !platform_objects.empty();
	if (function_mode) {
		throw BinderException("acl: this policy source does not expose enumeration, so %s cannot be listed "
		                      "for a principal",
		                      surface);
	}
	// spec 205 step 4: the relations' and the functions' visibility, writability and column lists come from the
	// policy's chunks (acl_principal_objects, the resolver's rule, only the objects in the scope and the principal's
	// own roles); the facts this SQL reads of the policy tables are as they stand when it runs. Spec 213 B: a version
	// that moves meanwhile refuses nothing - a fact is the object's own, never a grant's, and visibility is the
	// chunks'; the version is still read now, so a listing starts from the newest a node knows
	Recheck();
	EnsureFresh();
	// spec 249: a listing kept prepared names no version, roles or scope: its producers take the run's (ListingRun)
	auto listing_version = scope.of_run ? -1 : AdoptedScope().version;
	auto lit_list = [&](const vector<string> &values) -> string {
		if (scope.of_run) {
			return "NULL::VARCHAR[]";
		}
		vector<string> items;
		for (auto &value : values) {
			items.push_back(Lit(value));
		}
		return "[" + StringUtil::Join(items, ", ") + "]::VARCHAR[]";
	};
	// spec 224 B: a level statement's page goes to the producers that narrow by tables - the first to run walks it
	// (once an execution, in its transaction) and each narrows by its names; what the SQL is shaped by here is the
	// page's catalog and schema, a superset
	auto page_arg = scope.page ? ", " + ListingPageArg(*scope.page, principal.roles) : string();
	auto principal_objects = [&](bool functions) {
		return "(SELECT * FROM acl_principal_objects(" + lit_list(principal.roles) + ", " + lit_list(scope.catalogs) +
		       ", " + lit_list(scope.schemas) + ", " + lit_list(scope.tables) + ", " + std::to_string(listing_version) +
		       ", " + (functions ? "true" : "false") + page_arg + "))";
	};
	// spec 249: the policy's rows of the objects shown alone (acl_listing_facts): the store is asked by their names
	auto facts = [&](const char *part) {
		return "(SELECT * FROM acl_listing_facts('" + string(part) + "', " + lit_list(principal.roles) + ", " +
		       lit_list(scope.catalogs) + ", " + lit_list(scope.schemas) + ", " + lit_list(scope.tables) + ", " +
		       std::to_string(listing_version) + page_arg + "))";
	};
	string principal_relations =
	    "prel AS MATERIALIZED " + principal_objects(false) + ", pfun AS MATERIALIZED " + principal_objects(true) +
	    ", palias AS MATERIALIZED (SELECT * FROM acl_principal_aliases(" + lit_list(principal.roles) + ", " +
	    lit_list(scope.catalogs) + ", " + lit_list(scope.schemas) + ", " + std::to_string(listing_version) + "))";
	// spec 039: a declared-list object whose source lost a column is MARKED, not narrowed. The
	// declared entries that read a bare source column (a name, or a quoted one - an expression is
	// not judged, and neither is a constant or one of SQL's bare-word functions) with no column of
	// that name in the physical table are what the mark names - a join over catalog facts and ONE
	// scan of the same information_schema the columns surface already reads, never a probe (spec
	// 065). The columns surface keeps the contract as written; the mark on the object says the read
	// will fail anyway, and acl_check_catalog (which probes) has the rest.
	// spec 119: the physical facts are read per source - the schemas the policy's objects and aliases name,
	// each read directly (acl_physical_tables / _columns) - never duckdb's information_schema, which walks
	// every attached database; the broken-list mark only over the relations that declare a list
	// spec 224 A: the keys are the backend's (kept per version and scope); the SQL names the scope and each reader
	// asks for its part - 200,000 keys as literals cost seconds and gigabytes to parse
	auto keys = ListingSourceKeys(principal.roles, scope);
	auto scope_args = lit_list(scope.catalogs) + ", " + lit_list(scope.schemas) + ", " + lit_list(scope.tables);
	auto reader = [&](const string &part) {
		return scope_args + ", '" + part + "', " + lit_list(principal.roles) + page_arg;
	};
	// spec 143: the alias schemas' tags are read by key (acl_physical_schemas) - one a live alias, never a table's
	string physcols =
	    keys->declared.empty()
	        ? string("physcols AS (SELECT NULL::VARCHAR AS table_catalog, NULL::VARCHAR AS table_schema, NULL::VARCHAR"
	                 " AS table_name, NULL::VARCHAR[] AS cols WHERE false)")
	        : "physcols AS (SELECT database_name AS table_catalog, schema_name AS table_schema, table_name, list(" +
	              KeyFoldSql("column_name") + ") AS cols FROM acl_physical_columns(" + reader("declared") +
	              ") GROUP BY 1, 2, 3)";
	// duckdb's own information_schema.tables / .columns views, over the per-source reader
	// spec 243: each join reads the part of the sources it can meet, never all of them again; the surface of the views
	// (the tables) reads the columns of views (of tables) alone
	const char *kind = surface == "duckdb_views" ? "/views" : surface == "duckdb_tables" ? "/tables" : "";
	// spec 136: the source schemas the readers could not read in this statement - each read once, whichever
	// reader came first (their per-statement cache) - and the exception's class, never its text. Only the
	// surfaces that show the mark ask: the tables surfaces over every source they read, duckdb_schemas over the
	// alias schemas it marks; any other (databases, schemata, columns, keys) reads no source it did not before
	bool tables_mark =
	    surface == "tables" || surface == "show_tables" || surface == "duckdb_tables" || surface == "duckdb_views";
	const char *unread_part = tables_mark ? "sources" : surface == "duckdb_schemas" ? "aliases" : nullptr;
	bool unread_none = !unread_part || (tables_mark ? keys->sources.empty() : keys->aliases.empty());
	string unread =
	    unread_none ? string("unread AS (SELECT NULL::VARCHAR AS db, NULL::VARCHAR AS fdb, NULL::VARCHAR AS fsch,"
	                         " NULL::VARCHAR AS cls WHERE false)")
	                : "unread AS (SELECT min(database_name) AS db, " + KeyFoldSql("database_name") + " AS fdb, " +
	                      KeyFoldSql("schema_name") + " AS fsch, min(error_class) AS cls FROM acl_physical_unread(" +
	                      reader(unread_part) + ") GROUP BY 2, 3)";
	// inlined where they are joined, as duckdb's own views are - a CTE referenced from correlated
	// subqueries is materialized, and decorrelating over it blew the planner up (measured: minutes)
	auto itables = [&](const char *part) {
		return "(SELECT database_name table_catalog, schema_name table_schema, table_name, CASE WHEN is_view THEN"
		       " 'VIEW' WHEN temporary THEN 'LOCAL TEMPORARY' ELSE 'BASE TABLE' END table_type, NULL::VARCHAR"
		       " self_referencing_column_name, NULL::VARCHAR reference_generation, NULL::VARCHAR "
		       "user_defined_type_catalog,"
		       " NULL::VARCHAR user_defined_type_schema, NULL::VARCHAR user_defined_type_name, CASE WHEN is_view THEN "
		       "'NO'"
		       " ELSE 'YES' END is_insertable_into, 'NO' is_typed, CASE WHEN temporary AND NOT is_view THEN 'PRESERVE' "
		       "ELSE"
		       " NULL END commit_action, comment AS TABLE_COMMENT, tags AS acl_tags FROM acl_physical_tables(" +
		       reader(part) + "))";
	};
	auto icolumns = [&](const char *part) {
		return "(SELECT database_name table_catalog, schema_name table_schema, table_name, column_name,"
		       " column_index ordinal_position, column_default, CASE WHEN is_nullable THEN 'YES' ELSE 'NO' END "
		       "is_nullable,"
		       " data_type, character_maximum_length, NULL::INT character_octet_length, numeric_precision,"
		       " numeric_precision_radix, numeric_scale, NULL::INT datetime_precision, NULL::VARCHAR interval_type, "
		       "NULL::INT"
		       " interval_precision, NULL::VARCHAR character_set_catalog, NULL::VARCHAR character_set_schema, "
		       "NULL::VARCHAR"
		       " character_set_name, NULL::VARCHAR collation_catalog, NULL::VARCHAR collation_schema, NULL::VARCHAR"
		       " collation_name, NULL::VARCHAR domain_catalog, NULL::VARCHAR domain_schema, NULL::VARCHAR domain_name,"
		       " NULL::VARCHAR udt_catalog, NULL::VARCHAR udt_schema, NULL::VARCHAR udt_name, NULL::VARCHAR "
		       "scope_catalog,"
		       " NULL::VARCHAR scope_schema, NULL::VARCHAR scope_name, NULL::BIGINT maximum_cardinality, NULL::VARCHAR"
		       " dtd_identifier, NULL::BOOL is_self_referencing, NULL::BOOL is_identity, NULL::VARCHAR "
		       "identity_generation,"
		       " NULL::VARCHAR identity_start, NULL::VARCHAR identity_increment, NULL::VARCHAR identity_maximum, "
		       "NULL::VARCHAR"
		       " identity_minimum, NULL::BOOL identity_cycle, CASE WHEN is_generated THEN 'ALWAYS' ELSE 'NEVER' END"
		       " is_generated, generation_expression, NULL::BOOL is_updatable, comment AS COLUMN_COMMENT,"
		       " tags AS acl_tags FROM acl_physical_columns(" +
		       reader(string(part) + kind) + "))";
	};
	string declared = "declared AS (SELECT dc.\"vcat\" AS vcat, dc.\"vname\" AS vname,"
	                  " list(dc.\"name\" ORDER BY dc.\"pos\") AS names, list(" +
	                  KeyFoldSql(ReadNameSql("dc")) + " ORDER BY dc.\"pos\") AS reads FROM " +
	                  facts("relation_columns") + " dc WHERE " + ReadsByNameSql("dc") +
	                  " AND EXISTS (SELECT 1 FROM prel p WHERE p.vcat = dc.\"vcat\" AND p.vname = dc.\"vname\")"
	                  " GROUP BY 1, 2)";
	string missing =
	    "CASE WHEN r.\"form\" IN ('alias', 'subquery') AND len(" + KeyPartsSql("r.\"phys\"") +
	    ") = 3"
	    " AND d.names IS NOT NULL THEN nullif(array_to_string(list_transform(list_filter("
	    "range(1, len(d.names) + 1), lambda i: NOT list_contains(coalesce(p.cols, []::VARCHAR[]), d.reads[i])),"
	    " lambda i: d.names[i]), ', '), '') ELSE NULL END";
	string relations_marked =
	    "(SELECT r.*, " + missing + " AS missing, u.db AS unread_db, u.cls AS unread_cls FROM " + facts("relations") +
	    " r LEFT JOIN declared d ON d.vcat = r.\"vcat\" AND d.vname = r.\"vname\""
	    " LEFT JOIN physcols p ON p.table_catalog = " +
	    KeyPartsSql("r.\"phys\"") +
	    "[1]"
	    " AND p.table_schema = " +
	    KeyPartsSql("r.\"phys\"") +
	    "[2]"
	    " AND p.table_name = " +
	    KeyPartsSql("r.\"phys\"") +
	    "[3] LEFT JOIN unread u ON u.fdb = " + KeyFoldSql(KeyPartsSql("r.\"phys\"") + "[1]") +
	    " AND u.fsch = " + KeyFoldSql(KeyPartsSql("r.\"phys\"") + "[2]") +
	    // spec 205: the objects the listing shows - none of the rest is read
	    " WHERE EXISTS (SELECT 1 FROM prel p WHERE p.vcat = r.\"vcat\" AND p.vname = r.\"vname\"))";
	// spec 136: a source that could not be read is said first - the broken mark needs its columns, so the
	// two never meet, and nothing is known of the declared list then
	string own_comment = "CASE WHEN r.\"comment\" IS NULL OR r.\"comment\" = '' THEN '' ELSE '; ' || r.\"comment\" END";
	// review 136: the physical database is named only to a principal that may read the object - its failed read
	// would say as much; one that only sees it (a grant without `select`) learns the class alone (spec 035)
	string may_read = "EXISTS (SELECT 1 FROM prel p WHERE p.vcat = r.\"vcat\" AND p.vname = r.\"vname\" AND p.reads)";
	string marked = "CASE WHEN r.unread_cls IS NOT NULL THEN " +
	                UnreadSourceMarkSql("CASE WHEN " + may_read + " THEN r.unread_db END", "r.unread_cls") + " || " +
	                own_comment +
	                " WHEN r.missing IS NOT NULL THEN 'acl: broken - declared column(s) ' || r.missing ||"
	                " ' no longer exist in the source' || " +
	                own_comment + " ELSE r.\"comment\" END";
	// the written path splits into a virtual schema and a name; a bare name sits in `main`
	// spec 099: the type policy in force for the object - its own, else the node's - so every column
	// row below describes what the read casts it to. The read casts only what the object's type facts
	// name, so an object with none (its source unprobed since a migration, or nothing to cast) is
	// described as it is read: uncast.
	auto instance = Db();
	string has_facts = "EXISTS (SELECT 1 FROM " + facts("relation_types") +
	                   " t WHERE t.\"vcat\" = r.\"vcat\" AND t.\"vname\" = r.\"vname\")";
	string strip_alias = "(coalesce(r.\"alias_types\" = 'base', " +
	                     string(NodeStripsAliases(*instance) ? "true" : "false") + ") AND " + has_facts + ")";
	string enums_to_varchar = "(coalesce(r.\"enum_types\" = 'varchar', " +
	                          string(NodeEnumsToVarchar(*instance) ? "true" : "false") + ") AND " + has_facts + ")";
	string objects =
	    "objects AS (SELECT DISTINCT r.\"vcat\" AS vcat,"
	    " CASE WHEN " +
	    KeyNestedSql("r.\"vname\"") + " THEN " + KeyParentSql("r.\"vname\"") + " ELSE 'main' END AS vschema, " +
	    KeyLeafSql("r.\"vname\"") +
	    " AS vname, r.\"vname\" AS stored_name,"
	    " r.\"form\" AS form, " +
	    strip_alias + " AS strip_alias, " + enums_to_varchar + " AS enums_to_varchar, " + marked +
	    " AS comment, r.unread_cls IS NOT NULL AS unread,"
	    " " +
	    KeyPartsSql("r.\"phys\"") + " AS parts FROM " + relations_marked +
	    // spec 205: relations_marked holds the objects some role sees (prel); its facts read at that version
	    " r)";
	// an alias schema shows the physical schema live, so its visibility is the role's capabilities
	// on that schema (its own grant if it has one, otherwise the catalog's) - without this filter a
	// role granted an explicit nothing would still read the names out of the source
	// spec 205: the live aliases some row of the principal's sees - acl_principal_aliases' rows (the resolver's chain:
	// the longest schema grant over a name under the alias, else the catalog's), or an object grant under one shows
	string aliases = "aliases AS (SELECT DISTINCT p.vcat AS vcat, p.path AS path, " + KeyPartsSql("p.phys_path") +
	                 " AS parts FROM palias p WHERE p.shown)";
	// a schema exists for the principal when something inside it does - a relation, an alias, or a
	// function it can see (spec 115) - and so does every schema above a nested one, so a tool can build
	// the tree from the parents
	string function_schemas = "fschemas AS (SELECT DISTINCT f.vcat AS vcat, CASE WHEN " + KeyNestedSql("f.vname") +
	                          " THEN " + KeyParentSql("f.vname") + " ELSE 'main' END AS path FROM pfun f)";
	string schemas = function_schemas +
	                 ", leafschemas AS (SELECT vcat, path FROM aliases UNION SELECT vcat, vschema FROM objects"
	                 " UNION SELECT vcat, path FROM fschemas" +
	                 string(platform ? " UNION SELECT 'platform' AS vcat, 'main' AS path UNION SELECT 'platform' AS"
	                                   " vcat, path FROM pobjects" // spec 118.3: platform.attached.<alias>.<schema>
	                                 : "") +
	                 "),"
	                 " vschemas AS (SELECT vcat, path FROM leafschemas UNION SELECT vcat, unnest(list_transform("
	                 "range(1, len(" +
	                 KeyTokensSql("path") + ")), lambda i: array_to_string(" + KeyTokensSql("path") +
	                 "[1:i], '.')))"
	                 " FROM leafschemas WHERE " +
	                 KeyNestedSql("path") + ")";
	// spec 011 narrows columns per grant level, and the listing has to narrow with it: the object
	// row is kept per role here (unlike `objects`, which collapses them) so that "visible for at
	// least one role" can be asked column by column.
	string vfunctions = "vfunctions AS (SELECT DISTINCT vcat, vname FROM pfun WHERE kind = 'table')";
	// spec 145: what narrows a listing is what narrows the read - the rows that hold `select` (the read unites their
	// policies alone); an object no row of the principal's may read (it only writes) keeps every visible row's lists,
	// as before - a role without `select` must not see the columns its own lists hide (the review's regression)
	// spec 145 / 205: what narrows a listing is what narrows the read - the distinct lists of the rows that hold
	// `select`, else (write-only) of every visible row: acl_principal_objects' rows
	string grant_columns = "glists AS (SELECT DISTINCT vcat, vname, cat_columns, obj_columns FROM prel)";
	// The names a grant states, split where the read path splits them (ParseColumnList: at top level, so a mask's
	// own commas - `note = concat(id, amount)` - never make a name of its arguments; review 143: a SQL split on every
	// comma listed `amount` as kept) and each item's column - a masked item's left of '=', spec 102's path its head
	// (a quoted head unquoted, else the part before the first '.' or '['), folded. Read here, from the grants of the
	// principal's roles, and written as a constant CASE over the stored text: no subquery for the planner to
	// decorrelate under the listing's own
	std::map<string, acl_detail::ColumnTest> stated_lists;
	// spec 144: does any of the principal's roles hold a catalog grant's list, or an object grant's list on an object
	// no relation names (an object under a live alias)? Only then the alias leg narrows - and only then by that level
	bool catalog_lists = false, alias_object_lists = false;
	if (!function_mode) {
		// spec 158: an object grant's COLUMNS is a test on names - read here, once per stored text
		if (HasObjectCaps()) {
			// spec 205: from the role chunks of the listing's version (a text no row of it holds keeps nothing)
			vector<shared_ptr<const RoleChunk>> chunks;
			int64_t read_at;
			RoleSetChunks(principal, chunks,
			              read_at); // spec 213 B: a newer version's texts are as good as the listing's
			std::set<string> texts;
			for (auto &chunk : chunks) {
				for (auto &object : chunk->objects) {
					if (object.ocols.IsNull() || object.ocols.type().id() != LogicalTypeId::STRUCT) {
						continue;
					}
					auto &columns = StructValue::GetChildren(object.ocols)[0];
					auto text = columns.IsNull() ? string() : columns.ToString();
					auto bare = text;
					StringUtil::Trim(bare);
					if (!bare.empty()) {
						texts.insert(text);
					}
				}
			}
			for (auto &text : texts) {
				try {
					stated_lists[text] = ReadColumnTest(text);
				} catch (std::exception &) {
					// a stored list that does not read refuses the read: it keeps nothing here either (fail closed)
					acl_detail::ColumnTest none;
					none.kind = acl_detail::ColumnTest::Kind::ONLY;
					stated_lists[text] = none;
				}
			}
		}
		// spec 205: whether a list of the principal's could narrow the alias leg - from the same role chunks and names
		// (any stated text counts: the leg's own tests decide what it keeps)
		vector<shared_ptr<const RoleChunk>> list_chunks;
		int64_t lists_at;
		RoleSetChunks(principal, list_chunks, lists_at);
		auto name_scope = AdoptedScope();
		AskedNames object_names;
		std::set<string> object_catalogs; // the catalogs an object grant names a column list in
		for (auto &chunk : list_chunks) {
			for (auto &object : chunk->objects) {
				object_catalogs.insert(object.vcat);
				object_names.folds.insert(KeyFold(object.vname));
			}
		}
		auto names = Names(object_catalogs, object_names, name_scope);
		auto stated = [](const Value &value) {
			return !value.IsNull() && !StringValue::Get(value).empty();
		};
		for (auto &chunk : list_chunks) {
			for (auto &grant : chunk->catalogs) {
				catalog_lists = catalog_lists || stated(grant.columns);
			}
			for (auto &object : chunk->objects) {
				if (alias_object_lists || object.ocols.IsNull() || object.ocols.type().id() != LogicalTypeId::STRUCT ||
				    !stated(StructValue::GetChildren(object.ocols)[0])) {
					continue;
				}
				alias_object_lists = !names->HasRelation(object.vcat, KeyFold(object.vname));
			}
		}
	}
	// spec 158: whether an object grant's stored COLUMNS (`column_expr`) admits the column `name_expr` - a constant
	// CASE over the texts read above; a text read after this was composed admits nothing (fail closed)
	auto keeps = [&](const string &column_expr, const string &name_expr) {
		string cases;
		for (auto &list : stated_lists) {
			vector<string> names;
			for (auto &name : list.second.names) {
				names.push_back(Lit(acl_detail::FoldColumn(name)));
			}
			auto in =
			    "list_contains([" + StringUtil::Join(names, ", ") + "]::VARCHAR[], " + KeyFoldSql(name_expr) + ")";
			string admits = list.second.All()                                          ? string("true")
			                : list.second.kind == acl_detail::ColumnTest::Kind::EXCEPT ? "NOT " + in
			                                                                           : in;
			cases += " WHEN " + Lit(list.first) + " THEN " + admits;
		}
		return "(" + column_expr + " IS NULL OR trim(" + column_expr + ") = ''" +
		       (cases.empty() ? string() : " OR CASE " + column_expr + cases + " ELSE false END") + ")";
	};
	// spec 158: a catalog grant states no columns - one stored (an older build's) refuses every read under it, and
	// keeps no column here
	auto keeps_catalog = [](const string &column_expr) {
		return "(" + column_expr + " IS NULL OR trim(" + column_expr + ") = '')";
	};
	// Visible for at least one role: a principal may read what any of its roles may (spec 011). A
	// row with no grant row at all is not an object of the catalog - it is a column of a live
	// schema alias, whose visibility is the schema's, decided in `aliases` - so it is left alone.
	auto column_visible = [&](const string &vcat_expr, const string &vname_expr, const string &name_expr) {
		string key = "gc.vcat = " + vcat_expr + " AND gc.vname = " + vname_expr;
		return "(NOT EXISTS (SELECT 1 FROM glists gc WHERE " + key + ")" +
		       " OR EXISTS (SELECT 1 FROM glists gc"
		       " WHERE " +
		       key + " AND " + keeps_catalog("gc.cat_columns") + " AND " + keeps("gc.obj_columns", name_expr) + "))";
	};
	auto prelude =
	    "WITH " + principal_relations + ", " +
	    (platform ? "pobjects AS (" + platform_objects + "), pcolumns AS (" + platform_columns + "), " : string()) +
	    physcols + ", " + unread + ", " + declared + ", " + objects + ", " + aliases + ", " + schemas + ", " +
	    grant_columns + ", " + vfunctions + " ";
	// spec 035: each surface answers in its own standard shape, column for column and type for
	// type. A value that would describe the physical object rather than the virtual one is not
	// borrowed - an oid identifies a physical catalog entry, a path is the physical database.
	auto empty_map = "MAP {}::MAP(VARCHAR, VARCHAR)";
	// spec 116: the CTEs above work on stored keys (a part holding `.` or `"` quoted), which is what
	// every join and oid reads; what a surface answers is each name as duckdb shows one - a catalog and
	// an object unquoted (`Order Items`), a schema unquoted when it is one part (`Raw Data`) and its key
	// when it is a path (`a."b.c"`). `order` re-states the order the body asked for.
	enum class Shown { CATALOG, SCHEMA, NAME };
	auto named = [](const string &body, const vector<std::pair<const char *, Shown>> &columns,
	                const string &order = string()) {
		vector<string> items;
		for (auto &column : columns) {
			auto ref = string("\"") + column.first + "\"";
			auto shown = column.second == Shown::SCHEMA ? KeyDisplaySql(ref) : KeyUnquoteSql(ref);
			items.push_back(shown + " AS " + ref);
		}
		return "SELECT * REPLACE (" + StringUtil::Join(items, ", ") + ") FROM (" + body + ") __acl_named" +
		       (order.empty() ? string() : " ORDER BY " + order);
	};
	// An oid a client can key on, with nothing physical in it. Spec 035 answered every oid with
	// NULL - a physical catalog entry's identifier is not a fact about a virtual object - and that
	// held until quack started joining tables to schemas by oid and reading it as int64 (its
	// nested-schema catalog load, 2026-08-26): a NULL there is a client-side internal error, and an
	// ATTACH that never completes. So the ids are synthesized from the virtual name - stable
	// across calls, the same for the same object on every surface (a table's schema_oid *is* its
	// schema's oid, by construction), and unrelated to anything in a physical catalog. The kind is
	// salted in so a schema and a table can never share one; chr(31) keeps `a` + `b.c` apart from
	// `a.b` + `c`; the shift keeps a UBIGINT hash inside BIGINT.
	auto oid_of = [](const string &kind, const string &name_expr) {
		return "(hash('" + kind + "' || chr(31) || " + name_expr + ") >> 1)::BIGINT";
	};
	auto database_oid = [&](const string &vcat_expr) {
		return oid_of("database", vcat_expr);
	};
	auto schema_oid = [&](const string &vcat_expr, const string &path_expr) {
		return oid_of("schema", vcat_expr + " || chr(31) || " + path_expr);
	};
	auto object_oid = [&](const string &kind, const string &vcat_expr, const string &schema_expr,
	                      const string &name_expr) {
		return oid_of(kind, vcat_expr + " || chr(31) || " + schema_expr + " || chr(31) || " + name_expr);
	};
	if (surface == "databases") {
		// one row per granted catalog, and no physical database name ever appears
		// the catalog's own comment (spec 117 §7) - the system catalog's says what it is
		string catalog_comment =
		    "CASE WHEN d.vcat = 'platform' AND " + string(platform ? "true" : "false") +
		    " THEN 'the system catalog of administration (spec 117)' ELSE (SELECT nullif(max(c.\"comment\"), '') "
		    "FROM " +
		    Tbl("catalogs") + " c WHERE " + KeyFoldSql("c.\"vcat\"") + " = " + KeyFoldSql("d.vcat") + ") END";
		return prelude + named("SELECT vcat AS database_name, " + database_oid("vcat") +
		                           " AS database_oid, NULL::VARCHAR AS path, " + catalog_comment +
		                           "::VARCHAR AS comment, " + empty_map +
		                           " AS tags, false AS internal, NULL::VARCHAR AS type,"
		                           " false AS readonly, false AS encrypted, NULL::VARCHAR AS cipher, " +
		                           empty_map + " AS options FROM (SELECT DISTINCT vcat FROM vschemas) d",
		                       {{"database_name", Shown::CATALOG}});
	}
	if (surface == "schemata") {
		return prelude + named("SELECT DISTINCT vcat AS catalog_name, path AS schema_name,"
		                       " NULL::VARCHAR AS schema_owner, NULL::VARCHAR AS default_character_set_catalog,"
		                       " NULL::VARCHAR AS default_character_set_schema,"
		                       " NULL::VARCHAR AS default_character_set_name, NULL::VARCHAR AS sql_path"
		                       " FROM vschemas",
		                       {{"catalog_name", Shown::CATALOG}, {"schema_name", Shown::SCHEMA}});
	}
	if (surface == "duckdb_schemas") {
		// spec 115: duckdb's own shape for a nested schema - the leaf as schema_name, the parent's leaf as
		// parent_schema and its oid: a client (quack) builds the tree by the oids, and a full path there
		// doubled its levels (`raw` -> `raw.eu`). The oid stays the full path's, as every other surface's
		// schema_oid is.
		// (spec 116: the leaves unquoted - a part holding a dot is one schema, never two levels)
		// a schema's stored comment (an alias or an expansion carries one; spec 117 §7)
		string schema_comment = "(SELECT nullif(max(sc.\"comment\"), '') FROM " + Tbl("schemas") + " sc WHERE " +
		                        KeyFoldSql("sc.\"vcat\"") + " = " + KeyFoldSql("d.vcat") + " AND " +
		                        KeyFoldSql("sc.\"path\"") + " = " + KeyFoldSql("d.path") + ")";
		// spec 136: an alias schema over a source that could not be read lists nothing - it says why; so
		// does an admin's `platform.attached.<alias>` whose source failed (its reader's own row)
		// (the database named only where the schema's caps admit `select`, as on an object)
		string alias_may_read = "EXISTS (SELECT 1 FROM palias p WHERE p.kind = 'alias' AND p.vcat = a.vcat AND"
		                        " p.path = a.path AND p.reads)";
		string schema_marks =
		    "(SELECT mvcat, mpath, min(mark) AS mark FROM (SELECT a.vcat AS mvcat, a.path AS mpath, " +
		    UnreadSourceMarkSql("CASE WHEN " + alias_may_read + " THEN u.db END", "u.cls") +
		    " AS mark FROM aliases a JOIN unread u ON u.fdb = " + KeyFoldSql("a.parts[1]") +
		    " AND u.fsch = " + KeyFoldSql("a.parts[2]") + " WHERE len(a.parts) = 2" +
		    (platform ? string(" UNION ALL SELECT 'platform', path, comment FROM pobjects WHERE vname IS NULL AND"
		                       " comment IS NOT NULL")
		              : string()) +
		    ") GROUP BY ALL)";
		string comment = "CASE WHEN m.mark IS NULL THEN " + schema_comment + " ELSE m.mark || coalesce('; ' || " +
		                 schema_comment + ", '') END";
		// spec 143: a live alias schema carries its physical schema's tags (its comment stays the virtual one)
		string alias_tags =
		    keys->aliases.empty()
		        ? string("(SELECT NULL::VARCHAR AS tvcat, NULL::VARCHAR AS tpath, ") + empty_map +
		              " AS tags WHERE false)"
		        : "(SELECT a.vcat AS tvcat, a.path AS tpath, ps.tags FROM aliases a JOIN acl_physical_schemas(" +
		              reader("aliases") + ") ps ON " + KeyFoldSql("ps.database_name") + " = " +
		              KeyFoldSql("a.parts[1]") + " AND " + KeyFoldSql("ps.schema_name") + " = " +
		              KeyFoldSql("a.parts[2]") + " WHERE len(a.parts) = 2)";
		return prelude +
		       named("SELECT " + schema_oid("vcat", "path") + " AS oid, vcat AS database_name, " +
		                 database_oid("vcat") + " AS database_oid, " + KeyUnquoteSql(KeyLeafSql("path")) +
		                 " AS schema_name, (" + comment + ")::VARCHAR AS comment, coalesce(t.tags, " + empty_map +
		                 ") AS tags, false AS internal, NULL::VARCHAR AS sql, " + KeyUnquoteSql(KeyLeafSql("parent")) +
		                 " AS parent_schema, CASE WHEN parent IS NULL THEN NULL ELSE " + schema_oid("vcat", "parent") +
		                 " END AS parent_schema_oid FROM (SELECT DISTINCT vcat, path, CASE WHEN " +
		                 KeyNestedSql("path") + " THEN " + KeyParentSql("path") + " END AS parent FROM vschemas) d" +
		                 " LEFT JOIN " + schema_marks + " m ON m.mvcat = d.vcat AND m.mpath = d.path LEFT JOIN " +
		                 alias_tags + " t ON t.tvcat = d.vcat AND t.tpath = d.path",
		             {{"database_name", Shown::CATALOG}});
	}
	// spec 031: the SHOW forms, each in the shape duckdb answers it with. They are the same catalog
	// the information_schema surfaces describe - only a client asking `SHOW DATABASES` wants one
	// column called `database_name`, not an information_schema row.
	if (surface == "show_databases") {
		return prelude +
		       named("SELECT DISTINCT vcat AS database_name FROM vschemas", {{"database_name", Shown::CATALOG}}, "1");
	}
	if (surface == "show_schemas") {
		// `current` is the schema an unqualified name resolves in: `main` of the catalog the
		// principal holds as MAIN, which is exactly what resolution falls back to
		auto main = MainCatalog(principal); // spec 205: the one MAIN catalog, as a bare name reads - none with two
		return prelude +
		       named("SELECT DISTINCT s.vcat AS database_name, s.path AS schema_name,"
		             " (s.path = 'main' AND s.vcat = " +
		                 (main.empty() ? string("NULL") : Lit(main)) + " IS TRUE) AS \"current\" FROM vschemas s",
		             {{"database_name", Shown::CATALOG}, {"schema_name", Shown::SCHEMA}}, "ALL");
	}
	auto physical = "i.\"table_catalog\" = o.parts[1] AND i.\"table_schema\" = o.parts[2]"
	                " AND i.\"table_name\" = o.parts[3]";
	// spec 065: is_insertable_into follows the grant, not the physical row - a role row that may insert
	// (acl_principal_objects' `inserts`, the resolver's EffectiveCaps); a listing is a hint, the write path the
	// authority. writability is the stored authority's verdict, not re-derived: the relation's form was decided where
	// it was written (RenameOnlyColumns) - only the plain alias form takes writes, a mask or an RLS'd relation is the
	// read-only SUBQUERY form
	string object_insertable = "CASE WHEN o.form = 'alias' AND EXISTS (SELECT 1 FROM prel p WHERE p.vcat = o.vcat AND "
	                           "p.vname = o.stored_name AND p.inserts) THEN 'YES' ELSE 'NO' END AS is_insertable_into";
	// spec 205: a table under a live alias (`a`, its physical row `i`) is judged per role as its read is - the role's
	// object grant on `<alias>.<table>` where one names it (acl_principal_aliases' object rows), else the alias's chain
	string alias_object = "a.path || '.' || " + KeyQuotePartSql("i.\"table_name\"");
	string alias_rows =
	    "(SELECT ar.role AS role, ar.cat_columns AS cat, orow.obj_columns AS obj, coalesce(orow.shown, ar.shown) AS "
	    "shown,"
	    " coalesce(orow.reads, ar.reads) AS reads, coalesce(orow.inserts, ar.inserts) AS inserts FROM palias ar LEFT"
	    " JOIN palias orow ON orow.kind = 'object' AND orow.vcat = ar.vcat AND orow.role = ar.role AND orow.fvname = " +
	    KeyFoldSql(alias_object) + " WHERE ar.kind = 'alias' AND ar.vcat = a.vcat AND ar.path = a.path)";
	string alias_insertable = "CASE WHEN EXISTS (SELECT 1 FROM " + alias_rows +
	                          " x WHERE x.inserts) THEN 'YES' ELSE 'NO' END AS is_insertable_into";
	// the comment is the virtual object's own: a physical comment describes the physical table, and
	// may say things about it the role is not reading (spec 035)
	// spec 136: an object over a source that could not be read stays listed - with no physical row, as a
	// table, its comment saying why - instead of vanishing
	// spec 268: `acl_object` is the name an object is stored under, beside the two parts a surface shows of it - what
	// its grants and facts are joined on; no surface shows it
	auto listed_name = [](const string &row) {
		return "coalesce(" + row + ".acl_object, CASE WHEN " + row + ".table_schema = 'main' THEN " + row +
		       ".table_name ELSE " + row + ".table_schema || '.' || " + row + ".table_name END)";
	};
	string tables_sql =
	    string("SELECT i.* REPLACE (o.vcat AS table_catalog, o.vschema AS table_schema, o.vname AS table_name,"
	           " coalesce(i.table_type, 'BASE TABLE') AS table_type, o.comment AS \"TABLE_COMMENT\", ") +
	    object_insertable + "), o.stored_name AS acl_object FROM objects o LEFT JOIN " + itables("sources") + " i ON " +
	    physical +
	    " WHERE len(o.parts) = 3 AND (i.table_name IS NOT NULL OR o.unread)"
	    " UNION ALL BY NAME"
	    // a view's own comment (spec 117 §7: it never reached duckdb_views / information_schema.tables)
	    " SELECT o.vcat AS table_catalog, o.vschema AS table_schema, o.vname AS table_name,"
	    " 'VIEW' AS table_type, 'NO' AS is_insertable_into, o.comment AS \"TABLE_COMMENT\","
	    " o.stored_name AS acl_object FROM objects o WHERE o.form = 'view'"
	    " UNION ALL BY NAME"
	    " SELECT i.* REPLACE (a.vcat AS table_catalog, a.path AS table_schema, " +
	    KeyQuotePartSql("i.\"table_name\"") + " AS table_name, " + alias_insertable + ") FROM aliases a JOIN " +
	    itables("aliases") +
	    " i ON i.\"table_catalog\" = a.parts[1] AND i.\"table_schema\" = a.parts[2]"
	    " WHERE len(a.parts) = 2 AND EXISTS (SELECT 1 FROM " +
	    alias_rows +
	    " x WHERE x.shown)"
	    // review 144: an object a relation of the catalog names is that relation's - the relation wins the read
	    " AND NOT EXISTS (SELECT 1 FROM " +
	    facts("under_aliases") + " ar WHERE ar.\"vcat\" = a.vcat AND " + KeyFoldSql("ar.\"vname\"") + " = " +
	    KeyFoldSql("a.path || '.' || " + KeyQuotePartSql("i.\"table_name\"")) + ")" +
	    // spec 117: the system catalog's views the principal holds
	    string(platform ? " UNION ALL BY NAME SELECT 'platform' AS table_catalog, p.path AS table_schema,"
	                      " p.vname AS table_name, p.type AS table_type, 'NO' AS is_insertable_into,"
	                      " p.comment AS \"TABLE_COMMENT\" FROM pobjects p WHERE p.vname IS NOT NULL"
	                    : "");
	const vector<std::pair<const char *, Shown>> table_names = {
	    {"table_catalog", Shown::CATALOG}, {"table_schema", Shown::SCHEMA}, {"table_name", Shown::NAME}};
	if (surface == "tables") {
		return prelude + named("SELECT * EXCLUDE (acl_tags, acl_object) FROM (" + tables_sql + ")", table_names);
	}
	if (surface == "tables_tagged") {
		// spec 143: information_schema.tables with the hidden acl_tags kept - DescribeObject's and ObjectTags'
		return prelude + named("SELECT * EXCLUDE (acl_object) FROM (" + tables_sql + ")", table_names);
	}
	if (surface == "show_tables") {
		// a bare `SHOW TABLES` is the schema an unqualified name resolves in - `main` of the MAIN
		// catalog. Filtering on the schema alone listed the `main` of every granted catalog, whose
		// tables a bare name does not reach (spec 031).
		auto main = MainCatalog(principal); // spec 205: the one MAIN catalog, as a bare name reads - none with two
		return prelude + named("SELECT t.table_name AS name FROM (" + tables_sql +
		                           ") t WHERE t.table_schema = 'main' AND t.table_catalog = " +
		                           (main.empty() ? string("NULL") : Lit(main)) + " IS TRUE",
		                       {{"name", Shown::NAME}}, "1");
	}
	if (surface != "columns" && surface != "columns_tagged" && surface != "references" && surface != "keys" &&
	    surface != "show_tables_expanded" && surface != "show_tables" && surface != "duckdb_tables" &&
	    surface != "duckdb_views" && surface != "duckdb_columns") {
		throw BinderException("acl: unknown metadata surface \"%s\"", surface);
	}
	// the columns a role actually sees: an object's own projection when it has one (its rows in
	// relation_columns name the visible columns, and for an alias form they map virtual -> physical)
	string projection =
	    " LEFT JOIN " + facts("relation_columns") + " c ON c.\"vcat\" = o.vcat AND c.\"vname\" = o.stored_name";
	// An `alias` relation is the physical table under a virtual name (possibly with renamed
	// columns), so its listing is the physical row with the identity columns replaced - the rich
	// shape, for free. So is a relation that only filters (an RLS predicate and no column list): its
	// shape IS the physical row's, and nothing was probed for it at write time. Anything else - a
	// projection, a view - is described by its own stored schema: a masked or computed column has no
	// physical row to borrow, and leaving it out would hide a column the role can read. (An RLS-only
	// relation once fell through both branches - listed as a table, with no columns at all, so a
	// client building its catalog from the columns could not see it: found by spec 043's
	// cross-source leg.)
	// spec 048: one nullability precedence everywhere - the declared mark wins, the physical
	// answer flows where nothing is declared, and a declared-key column reports NOT NULL
	auto pk_implies = [&](const string &vcat_expr, const string &vname_expr, const string &column_expr) {
		return "EXISTS (SELECT 1 FROM " + facts("keys") + " pk WHERE pk.\"vcat\" = " + vcat_expr +
		       " AND pk.\"vname\" = " + vname_expr + " AND pk.\"kind\" = 'relation'" + " AND " +
		       KeyFoldSql("pk.\"column\"") + " = " + KeyFoldSql(column_expr) + ")";
	};
	// spec 268: an object's facts are found by the name it is stored under - `main.x` is stored so or bare
	string alias_vname = "o.stored_name";
	string alias_nullable = "CASE WHEN c.\"nullable\" IS NOT NULL THEN"
	                        " CASE WHEN c.\"nullable\" THEN 'YES' ELSE 'NO' END WHEN " +
	                        pk_implies("o.vcat", alias_vname, "coalesce(c.\"name\", i.\"column_name\")") +
	                        " THEN 'NO' ELSE i.\"is_nullable\" END";
	// spec 144: a live alias's object is read under the grants of its catalog, each role's two levels (RowPolicy): the
	// catalog grant's list and the role's object grant on the object, under the alias - a column the read does not
	// return is not listed. No list of the principal's names anything: nothing to narrow (the common case is free)
	// spec 145 / 205: the rows that read the object, or - a write-only principal - every row that shows it (alias_rows:
	// a role's object grant's chain where one names the object, else the alias's); none: the table is not listed
	string alias_grants = "(SELECT x.*, bool_or(x.reads) OVER () AS any_reads FROM " + alias_rows +
	                      " x) ag WHERE (ag.reads OR (NOT ag.any_reads AND ag.shown))";
	string alias_visible = " AND EXISTS (SELECT 1 FROM " + alias_grants +
	                       (catalog_lists ? " AND " + keeps_catalog("ag.cat") : string()) +
	                       (alias_object_lists ? " AND " + keeps("ag.obj", "i.\"column_name\"") : string()) + ")";
	// review 144: an object a relation of the catalog names is that relation's, read through it (LookupRelation wins
	// over an alias) - the alias leg leaves it alone
	alias_visible += " AND NOT EXISTS (SELECT 1 FROM " + facts("under_aliases") +
	                 " ar WHERE ar.\"vcat\" = a.vcat AND " + KeyFoldSql("ar.\"vname\"") + " = " +
	                 KeyFoldSql(alias_object) + ")";
	// spec 143: an alias relation's column shows its virtual comment over its source's
	string columns_sql =
	    string("SELECT i.* REPLACE (o.vcat AS table_catalog, o.vschema AS table_schema, o.vname AS table_name,"
	           " coalesce(c.\"name\", i.\"column_name\") AS column_name,"
	           " acl_exposed_type(i.\"data_type\", o.strip_alias, o.enums_to_varchar) AS data_type, ") +
	    alias_nullable +
	    " AS is_nullable, coalesce(ocv.\"comment\", cc.\"comment\", i.\"COLUMN_COMMENT\") AS \"COLUMN_COMMENT\","
	    // spec 172: a column the object computes on an INSERT shows that expression as its default
	    " coalesce(wv.\"expr\", i.\"column_default\") AS column_default)," +
	    " o.stored_name AS acl_object FROM objects o JOIN " + icolumns("sources") + " i ON " + physical + projection +
	    // a renaming list keeps its columns' comments in object_columns (the writer's), under the virtual name
	    " AND c.\"expr\" = i.\"column_name\" LEFT JOIN " + facts("object_columns") +
	    " ocv ON c.\"name\" IS NOT NULL AND ocv.\"vcat\" = o.vcat AND ocv.\"kind\" = 'relation' AND ocv.\"vname\" = " +
	    alias_vname + " AND ocv.\"name\" = c.\"name\" LEFT JOIN " + facts("column_comments") +
	    " cc ON c.\"name\" IS NULL AND cc.\"vcat\" = o.vcat AND cc.\"vname\" = " + alias_vname +
	    " AND cc.\"column_name\" = i.\"column_name\" LEFT JOIN " + facts("relation_write_values") +
	    " wv ON wv.\"vcat\" = o.vcat AND wv.\"vname\" = " + alias_vname + " AND wv.\"verb\" = 'insert' AND " +
	    KeyFoldSql("wv.\"column\"") + " = " + KeyFoldSql("coalesce(c.\"name\", i.\"column_name\")") +
	    // spec 171: the source's row for an object with no list of its own (an alias, an RLS-only relation); an object
	    // that declares its columns - whatever its form - is described by its snapshot below (spec 158)
	    " WHERE len(o.parts) = 3 AND o.form IN ('alias', 'subquery') AND NOT EXISTS"
	    " (SELECT 1 FROM " +
	    facts("relation_columns") +
	    " c3 WHERE c3.\"vcat\" = o.vcat AND c3.\"vname\" = o.stored_name)"
	    " UNION ALL BY NAME"
	    " SELECT o.vcat AS table_catalog, o.vschema AS table_schema, o.vname AS table_name,"
	    " oc.\"name\" AS column_name, oc.\"pos\" + 1 AS ordinal_position,"
	    " acl_exposed_type(oc.\"type\", o.strip_alias, o.enums_to_varchar) AS data_type," +
	    string(" CASE WHEN oc.\"nullable\" IS NOT NULL THEN CASE WHEN oc.\"nullable\" THEN 'YES'"
	           " ELSE 'NO' END WHEN ") +
	    pk_implies("o.vcat", alias_vname, "oc.\"name\"") +
	    " THEN 'NO' ELSE NULL END AS is_nullable,"
	    // `COLUMN_COMMENT` is what information_schema.columns calls it; a `comment` of our own
	    // added a 46th column to a surface whose shape is fixed (spec 035)
	    // spec 171 (143's rule): the column's own comment, else - a column read by name - its source column's
	    " coalesce(oc.\"comment\", ip.\"COLUMN_COMMENT\") AS \"COLUMN_COMMENT\", ip.acl_tags AS acl_tags,"
	    // spec 172: a column the object computes on an INSERT shows that expression as its default
	    " (SELECT wv.\"expr\" FROM " +
	    facts("relation_write_values") + " wv WHERE wv.\"vcat\" = o.vcat AND wv.\"vname\" = " + alias_vname +
	    " AND wv.\"verb\" = 'insert' AND " + KeyFoldSql("wv.\"column\"") + " = " + KeyFoldSql("oc.\"name\"") +
	    ") AS column_default, o.stored_name AS acl_object FROM objects o"
	    " JOIN " +
	    facts("object_columns") +
	    " oc ON oc.\"vcat\" = o.vcat AND oc.\"kind\" = 'relation'"
	    " AND oc.\"vname\" = o.stored_name"
	    // spec 143: a declared list's column carries its source column's tags - a column it reads by name
	    " LEFT JOIN " +
	    facts("relation_columns") +
	    " rc ON o.form <> 'view' AND rc.\"vcat\" = o.vcat AND rc.\"vname\" = " + alias_vname +
	    " AND rc.\"name\" = oc.\"name\" AND " + ReadsByNameSql("rc") +
	    // spec 158 stage 2: a column a star passes (no named item of its name) carries its source column's by name
	    " LEFT JOIN " + facts("relation_columns") +
	    " rs ON o.form <> 'view' AND rc.\"name\" IS NULL AND rs.\"vcat\" = " + "o.vcat AND rs.\"vname\" = " +
	    alias_vname + " AND rs.\"name\" IS NULL AND NOT EXISTS (SELECT 1 FROM " + facts("relation_columns") +
	    " rn WHERE rn.\"vcat\" = o.vcat AND rn.\"vname\" = " + alias_vname + " AND " + KeyFoldSql("rn.\"name\"") +
	    " = " + KeyFoldSql("oc.\"name\"") + ") LEFT JOIN " + icolumns("declared") +
	    " ip ON (rc.\"name\" IS NOT NULL OR rs.\"expr\" IS NOT NULL) AND len(o.parts) = 3 AND ip.\"table_catalog\" = "
	    "o.parts[1] AND ip.\"table_schema\" = o.parts[2] AND ip.\"table_name\" = o.parts[3] AND " +
	    KeyFoldSql("ip.\"column_name\"") + " = " + KeyFoldSql("coalesce(" + ReadNameSql("rc") + ", oc.\"name\")") +
	    " WHERE o.form <> 'alias' OR EXISTS (SELECT 1 FROM " + facts("relation_columns") +
	    " c4 WHERE c4.\"vcat\" = o.vcat AND c4.\"vname\" = " + alias_vname +
	    ")"
	    " UNION ALL BY NAME"
	    " SELECT * FROM (SELECT i.* REPLACE (a.vcat AS table_catalog, a.path AS table_schema, " +
	    KeyQuotePartSql("i.\"table_name\"") +
	    " AS table_name)"
	    " FROM aliases a JOIN " +
	    icolumns("aliases") +
	    " i ON i.\"table_catalog\" = a.parts[1] AND i.\"table_schema\" = a.parts[2]"
	    " WHERE len(a.parts) = 2" +
	    alias_visible + ") __acl_alias_columns WHERE data_type IS NOT NULL";
	string listed_path = listed_name("l");
	// spec 158: what a role reads of an object is the object's columns its grants' tests admit - a grant names, types
	// and adds no column of its own (a mask keeps its column's type)
	prelude += ", lcols AS (" + columns_sql + ") ";
	string effective_columns_body =
	    "SELECT * FROM lcols l WHERE " + column_visible("l.table_catalog", listed_path, "l.column_name") +
	    // spec 117: the columns of the system catalog's views - the types each view declares
	    (platform ? " UNION ALL BY NAME SELECT 'platform' AS table_catalog, pc.path AS table_schema, pc.vname AS"
	                " table_name, pc.name AS column_name, pc.pos AS ordinal_position, pc.type AS data_type,"
	                " 'YES' AS is_nullable FROM pcolumns pc"
	              : string());
	// spec 144: a column the levels' union leaves nothing of drops out, and - where a list narrowed anything - the
	// positions close up per object, as the read's (spec 036: a consumer counts them)
	string effective_columns =
	    stated_lists.empty()
	        ? effective_columns_body
	        : "SELECT * REPLACE (CAST(row_number() OVER (PARTITION BY table_catalog, table_schema, table_name,"
	          " acl_object ORDER BY ordinal_position, column_name) AS INTEGER) AS ordinal_position) FROM (" +
	              effective_columns_body + ") __acl_kept WHERE data_type IS NOT NULL";
	// spec 205: the surfaces that count a table's columns or list them in their order (duckdb_tables / _views, the
	// expanded SHOW TABLES, keys, references) never show a position - the renumbering is the columns surfaces' alone;
	// the window ran over every column of the catalog for a count
	string kept_columns = stated_lists.empty()
	                          ? effective_columns_body
	                          : "SELECT * FROM (" + effective_columns_body + ") __acl_kept WHERE data_type IS NOT NULL";
	if (surface == "columns") {
		return prelude + named("SELECT * EXCLUDE (acl_tags, acl_object) FROM (" + effective_columns + ")", table_names);
	}
	if (surface == "columns_tagged") {
		// spec 143: DescribeObject's
		return prelude + named("SELECT * EXCLUDE (acl_object) FROM (" + effective_columns + ")", table_names);
	}
	if (surface == "duckdb_columns") {
		// the same rows as information_schema.columns, in duckdb's own shape. `is_nullable` and
		// `is_generated` are booleans there and strings here, and a synthesized row (a mask, a
		// computed column) has neither - duckdb always answers, so a default is closer than a NULL.
		return prelude +
		       named("SELECT c.table_catalog AS database_name, " + database_oid("c.table_catalog") +
		                 " AS database_oid, c.table_schema AS schema_name, " +
		                 schema_oid("c.table_catalog", "c.table_schema") +
		                 " AS schema_oid, c.table_name AS table_name, " +
		                 object_oid("table", "c.table_catalog", "c.table_schema", "c.table_name") + " AS table_oid," +
		                 " c.column_name AS column_name, c.ordinal_position::INTEGER AS column_index," +
		                 " c.\"COLUMN_COMMENT\" AS comment, false AS internal," +
		                 " c.column_default AS column_default," +
		                 " coalesce(c.is_nullable = 'YES', true) AS is_nullable," +
		                 " c.data_type AS data_type, NULL::BIGINT AS data_type_id," +
		                 " c.character_maximum_length::INTEGER AS character_maximum_length," +
		                 " c.numeric_precision::INTEGER AS numeric_precision," +
		                 " c.numeric_precision_radix::INTEGER AS numeric_precision_radix," +
		                 " c.numeric_scale::INTEGER AS numeric_scale, coalesce(c.acl_tags, " + empty_map +
		                 ") AS tags, coalesce(c.is_generated = 'YES', false) AS is_generated," +
		                 " c.generation_expression AS generation_expression FROM (" + effective_columns + ") c",
		             {{"database_name", Shown::CATALOG}, {"schema_name", Shown::SCHEMA}, {"table_name", Shown::NAME}});
	}
	if (surface == "duckdb_tables" || surface == "duckdb_views") {
		bool views = surface == "duckdb_views";
		// the columns the role reads, used for both the count and the synthesized DDL - so
		// `DESCRIBE`, the columns listing and `sql` cannot describe three different objects
		// spec 205: one aggregation of the columns by table (tcols), joined once - never three subqueries a table
		string column_count = "coalesce(tc.n, 0)::BIGINT AS column_count";
		auto quoted = [](const string &expr) {
			return "'\"' || replace(" + expr + ", '\"', '\"\"') || '\"'";
		};
		// what the role reads, spelled as DDL a client can parse and bind - never the physical
		// `CREATE TABLE`, which names the physical object and its full set of columns
		string ddl = "tc.ddl";
		string table_columns = "tcols AS (SELECT c.table_catalog, c.table_schema, c.table_name, count(*) AS n,"
		                       " 'CREATE TABLE ' || " +
		                       quoted(KeyUnquoteSql("c.table_name")) + " || '(' || string_agg(" +
		                       quoted("c.column_name") + " || ' ' || c.data_type, ', ' ORDER BY c.ordinal_position)" +
		                       " || ');' AS ddl FROM vcolumns c GROUP BY 1, 2, 3)";
		string head = string("SELECT t.table_catalog AS database_name, ") + database_oid("t.table_catalog") +
		              " AS database_oid, t.table_schema AS schema_name, " +
		              schema_oid("t.table_catalog", "t.table_schema") + " AS schema_oid, t.table_name AS " +
		              (views ? "view_name" : "table_name") + ", " +
		              object_oid("table", "t.table_catalog", "t.table_schema", "t.table_name") + " AS " +
		              (views ? "view_oid" : "table_oid") + ", t.\"TABLE_COMMENT\" AS comment, coalesce(t.acl_tags, " +
		              empty_map + ") AS tags, false AS internal, false AS temporary, ";
		// has_primary_key stops being a refused physical fact and reports the *declared* key
		// (spec 048) - the same rows acl_keys() answers with, so the two cannot disagree
		string key_path = listed_name("t");
		// the same rule as acl_keys(): a key over a hidden column is not this role's to see, so
		// has_primary_key and the keys listing cannot disagree under any grant
		string key_col_path = listed_name("vc");
		string has_key = "EXISTS (SELECT 1 FROM " + facts("keys") +
		                 " k WHERE k.\"vcat\" = t.table_catalog AND k.\"vname\" = " + key_path +
		                 " AND k.\"kind\" = 'relation'"
		                 " AND NOT EXISTS (SELECT 1 FROM " +
		                 facts("keys") +
		                 " k2 WHERE k2.\"vcat\" = k.\"vcat\" AND k2.\"vname\" = k.\"vname\""
		                 " AND k2.\"kind\" = 'relation'"
		                 " AND NOT EXISTS (SELECT 1 FROM vcolumns vc WHERE vc.table_catalog = k.\"vcat\" AND " +
		                 key_col_path + " = k2.\"vname\" AND " + KeyFoldSql("vc.column_name") + " = " +
		                 KeyFoldSql("k2.\"column\"") + ")))";
		string tail = views ? column_count + ", NULL::VARCHAR AS sql, true AS is_bound"
		                    : has_key + " AS has_primary_key, NULL::BIGINT AS estimated_size, " + column_count +
		                          ", NULL::BIGINT AS index_count, NULL::BIGINT AS check_constraint_count, " + ddl +
		                          " AS sql";
		// spec 065: an object with no visible column has no DDL to synthesize - a NULL `sql` broke
		// a quack client on the whole catalog, so the row is not listed at all (catalog facts only:
		// vcolumns is the same fold every other answer here uses)
		// the filter is the tables branch's own: only there is `sql` synthesized from the columns,
		// and a view whose shape was never probed must stay listed (its read still answers)
		return prelude + ", vcolumns AS (" + kept_columns + "), " + table_columns + " " +
		       named(head + tail + " FROM (" + tables_sql +
		                 ") t LEFT JOIN tcols tc ON tc.table_catalog = t.table_catalog AND tc.table_schema ="
		                 " t.table_schema AND tc.table_name = t.table_name WHERE t.table_type " +
		                 (views ? "=" : "<>") + " 'VIEW'" + (views ? string() : " AND tc.n IS NOT NULL"),
		             {{"database_name", Shown::CATALOG},
		              {"schema_name", Shown::SCHEMA},
		              {views ? "view_name" : "table_name", Shown::NAME}});
	}
	if (surface == "show_tables_expanded") {
		// `SHOW ALL TABLES`: every table of every catalog the principal holds, with the columns it
		// reads - the same fold duckdb does over duckdb_tables + duckdb_columns
		return prelude + ", vcolumns AS (" + kept_columns + ") " +
		       named("SELECT c.table_catalog AS database, c.table_schema AS schema, c.table_name AS name,"
		             " list(c.column_name ORDER BY c.ordinal_position) AS column_names,"
		             " list(c.data_type ORDER BY c.ordinal_position) AS column_types, false AS temporary"
		             " FROM vcolumns c GROUP BY ALL",
		             {{"database", Shown::CATALOG}, {"schema", Shown::SCHEMA}, {"name", Shown::NAME}}, "ALL");
	}
	// spec 048: the declared keys a principal may see - the object visible, and every column the
	// key names visible (a listed key over a hidden column describes what the role cannot read).
	// A grant's columns list narrows a table function's result exactly as it narrows a relation
	// (spec 011), so a function's key hides with any key column the narrowing takes away.
	if (surface == "keys") {
		string kcolumn_path = listed_name("vc");
		// spec 145: as gcolumns - the rows that may call it (a call is a read), else every visible row's
		string gfcolumns = "gfcolumns AS (SELECT vcat, vname, cat_columns, obj_columns FROM pfun WHERE kind = 'table')";
		string fkey = "gf.vcat = k.\"vcat\" AND gf.vname = k.\"vname\"";
		string fcolumn_visible = "(NOT EXISTS (SELECT 1 FROM gfcolumns gf WHERE " + fkey +
		                         ") OR EXISTS (SELECT 1 FROM gfcolumns gf WHERE " + fkey + " AND " +
		                         keeps_catalog("gf.cat_columns") + " AND " + keeps("gf.obj_columns", "k2.\"column\"") +
		                         "))";
		return prelude + ", vcolumns AS (" + kept_columns + "), " + gfcolumns + " " +
		       named("SELECT k.\"vcat\" AS vcat, k.\"vname\" AS object, k.\"kind\" AS kind,"
		             " k.\"pos\" + 1 AS key_sequence, k.\"column\" AS \"column\" FROM " +
		                 Tbl("keys") +
		                 " k WHERE (CASE WHEN k.\"kind\" = 'table'"
		                 " THEN EXISTS (SELECT 1 FROM vfunctions vf WHERE vf.vcat = k.\"vcat\""
		                 " AND vf.vname = k.\"vname\")"
		                 " ELSE EXISTS (SELECT 1 FROM objects o WHERE o.vcat = k.\"vcat\" AND " +
		                 "o.stored_name" +
		                 " = k.\"vname\") END)"
		                 " AND NOT EXISTS (SELECT 1 FROM " +
		                 Tbl("keys") +
		                 " k2 WHERE k2.\"vcat\" = k.\"vcat\" AND k2.\"vname\" = k.\"vname\""
		                 " AND k2.\"kind\" = k.\"kind\" AND NOT CASE WHEN k.\"kind\" = 'table' THEN " +
		                 fcolumn_visible +
		                 " ELSE EXISTS (SELECT 1 FROM vcolumns vc WHERE vc.table_catalog = k.\"vcat\" AND " +
		                 kcolumn_path + " = k2.\"vname\" AND " + KeyFoldSql("vc.column_name") + " = " +
		                 KeyFoldSql("k2.\"column\"") + ") END)",
		             {{"vcat", Shown::CATALOG}}, "vcat, object, key_sequence");
	}
	// spec 022: a reference is visible when both of its ends are, and when every column it names is
	// a column the role can see. Anything else would describe an object - or a column - the role
	// has no access to, which is what a listing must never do.
	string column_path = listed_name("vc");
	return prelude + ", vcolumns AS (" + kept_columns + ") " +
	       named("SELECT r.\"vcat\" AS vcat, r.\"name\" AS name, r.\"from_vname\" AS from_object,"
	             " r.\"to_vname\" AS to_object,"
	             // the arguments a function end is called with, and - separately - the columns of the join
	             // condition: an argument's source column is a `from` column that also names a parameter
	             " (SELECT string_agg(rc.\"param\" || ' => ' || rc.\"column\", ', ' ORDER BY rc.\"pos\") FROM " +
	                 Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\" AND rc.\"param\" IS NOT NULL)"
	                 " AS arguments,"
	                 " (SELECT string_agg(rc.\"column\", ', ' ORDER BY rc.\"pos\") FROM " +
	                 Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\" AND rc.\"side\" = 'from'"
	                 " AND rc.\"param\" IS NULL)"
	                 " AS from_columns,"
	                 " (SELECT string_agg(rc.\"column\", ', ' ORDER BY rc.\"pos\") FROM " +
	                 Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\" AND rc.\"side\" = 'to')"
	                 " AS to_columns,"
	                 // The same two, as lists. `string_agg` reads well for a human and for an agent, but a
	                 // consumer that has to *pair* the sides by position cannot get there from a joined
	                 // string - splitting on ', ' breaks on a column name containing one. Flight SQL's
	                 // key RPCs need exactly that pairing (spec 046), so the lists are published beside the
	                 // strings rather than instead of them.
	                 " (SELECT list(rc.\"column\" ORDER BY rc.\"pos\") FROM " +
	                 Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\" AND rc.\"side\" = 'from'"
	                 " AND rc.\"param\" IS NULL)"
	                 " AS from_column_list,"
	                 " (SELECT list(rc.\"column\" ORDER BY rc.\"pos\") FROM " +
	                 Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\" AND rc.\"side\" = 'to')"
	                 " AS to_column_list,"
	                 // spec 121: whether the far end declares a key the role sees (all its columns visible) - what a
	                 // tool's foreign-key listing names, without a second listing of every key
	                 " (r.\"to_kind\" = 'relation' AND EXISTS (SELECT 1 FROM " +
	                 Tbl("keys") +
	                 " k WHERE k.\"vcat\" = r.\"vcat\" AND k.\"vname\" = r.\"to_vname\" AND k.\"kind\" = 'relation')"
	                 " AND NOT EXISTS (SELECT 1 FROM " +
	                 Tbl("keys") +
	                 " k2 WHERE k2.\"vcat\" = r.\"vcat\" AND k2.\"vname\" = r.\"to_vname\" AND k2.\"kind\" = 'relation'"
	                 " AND NOT EXISTS (SELECT 1 FROM vcolumns vc WHERE vc.table_catalog = r.\"vcat\" AND " +
	                 column_path + " = r.\"to_vname\" AND " + KeyFoldSql("vc.column_name") + " = " +
	                 KeyFoldSql("k2.\"column\"") +
	                 "))) AS to_has_key,"
	                 " r.\"to_kind\" AS to_kind, r.\"expr\" AS expression, r.\"cardinality\" AS cardinality,"
	                 " r.\"optional\" AS optional, r.\"join_method\" AS join_method, r.\"comment\" AS comment FROM " +
	                 Tbl("references") + " r WHERE EXISTS (SELECT 1 FROM objects o WHERE o.vcat = r.\"vcat\" AND " +
	                 "o.stored_name" + " = r.\"from_vname\")" +
	                 // the far end is an object, or - for a lateral call - a table function the role may use
	                 " AND (CASE WHEN r.\"to_kind\" = 'function'"
	                 " THEN EXISTS (SELECT 1 FROM vfunctions vf WHERE vf.vcat = r.\"vcat\""
	                 " AND vf.vname = r.\"to_vname\")"
	                 " ELSE EXISTS (SELECT 1 FROM objects o WHERE o.vcat = r.\"vcat\" AND " +
	                 "o.stored_name" + " = r.\"to_vname\") END)" +
	                 // every column it names must be one the role sees. The `to` side of a lateral call names
	                 // parameters, not columns, so there is nothing there to hide or to check.
	                 " AND NOT EXISTS (SELECT 1 FROM " + Tbl("reference_columns") +
	                 " rc WHERE rc.\"vcat\" = r.\"vcat\" AND rc.\"name\" = r.\"name\""
	                 " AND NOT (r.\"to_kind\" = 'function' AND rc.\"side\" = 'to')"
	                 " AND NOT EXISTS (SELECT 1 FROM vcolumns vc WHERE vc.table_catalog = r.\"vcat\" AND " +
	                 column_path +
	                 " = CASE WHEN rc.\"side\" = 'from' THEN r.\"from_vname\" ELSE r.\"to_vname\" END"
	                 " AND vc.column_name = rc.\"column\"))",
	             {{"vcat", Shown::CATALOG}});
}

} // namespace acl_detail

using acl_detail::CatalogBackend;
using acl_detail::Lit;

namespace {

//! The three category listings answered from a model rather than from tables (spec 072)
IntrospectionRows FunctionListing(const string &listing, const FunctionCategoryModel &model) {
	IntrospectionRows out;
	if (StringUtil::CIEquals(listing, "function_categories")) {
		out.names = {"category", "comment", "builtin"};
		out.types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN};
		for (auto &row : model.Categories()) {
			out.rows.push_back({Value(row.name), Value(row.comment), Value::BOOLEAN(row.builtin)});
		}
		return out;
	}
	if (StringUtil::CIEquals(listing, "function_category_members")) {
		out.names = {"category", "database", "schema", "name", "kind"};
		out.types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		             LogicalType::VARCHAR};
		for (auto &member : model.Members()) {
			out.rows.push_back({Value(member.first), Value(member.second.database), Value(member.second.schema),
			                    Value(member.second.name), Value(FunctionKindName(member.second.kind))});
		}
		return out;
	}
	out.names = {"role", "category", "database", "schema", "name", "kind", "allowed", "context"};
	out.types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	             LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::VARCHAR};
	for (auto &grant : model.Grants()) {
		auto context = grant.user_context ? Value("user") : Value(); // spec 207
		if (grant.IsCategory()) {
			out.rows.push_back({Value(grant.role), Value(grant.category), Value(""), Value(""), Value(""), Value(""),
			                    Value::BOOLEAN(grant.allowed), context});
		} else {
			out.rows.push_back({Value(grant.role), Value(""), Value(grant.key.database), Value(grant.key.schema),
			                    Value(grant.key.name), Value(FunctionKindName(grant.key.kind)),
			                    Value::BOOLEAN(grant.allowed), context});
		}
	}
	return out;
}

} // namespace

IntrospectionRows PolicyStore::Introspect(const string &listing) {
	// what an operator may read of the policy source itself. No key and no credential is in it to begin
	// with (spec 095: they live in the secrets service).
	static const case_insensitive_map_t<string> LISTINGS = {
	    {"catalogs", "SELECT \"vcat\", \"comment\" FROM %s"},
	    {"schemas", "SELECT \"vcat\", \"path\", \"phys_path\", \"origin\", \"comment\" FROM %s"},
	    {"relations", "SELECT \"vcat\", \"vname\", \"form\", \"phys\", \"view_sql\", \"rls\", \"rls_checked\","
	                  " \"origin\", \"comment\" FROM %s"},
	    {"relation_columns", "SELECT \"vcat\", \"vname\", \"pos\", \"name\", \"expr\", \"nullable\" FROM %s"},
	    {"object_columns", "SELECT \"vcat\", \"vname\", \"kind\", \"pos\", \"name\", \"type\", \"comment\","
	                       " \"derived\", \"nullable\" FROM %s"},
	    {"functions", "SELECT \"vcat\", \"vname\", \"kind\", \"form\", \"target\", \"template\", \"params\","
	                  " \"comment\" FROM %s"},
	    {"references", "SELECT \"vcat\", \"name\", \"from_vname\", \"to_vname\", \"to_kind\", \"expr\","
	                   " \"cardinality\", \"optional\", \"join_method\", \"comment\" FROM %s"},
	    {"reference_columns", "SELECT \"vcat\", \"name\", \"pos\", \"side\", \"column\", \"param\" FROM %s"},
	    {"keys", "SELECT \"vcat\", \"vname\", \"kind\", \"pos\", \"column\" FROM %s"},
	    {"roles", "SELECT \"role\", \"comment\" FROM %s"},
	    {"role_claims", "SELECT \"role\", \"claim\", \"value\" FROM %s"},
	    {"grants", "SELECT \"role\", \"vcat\", \"is_main\", \"caps\", \"rls\", \"rls_checked\", \"columns\","
	               " \"versions\", \"comment\" FROM %s"},
	    {"schema_grants", "SELECT \"role\", \"vcat\", \"schema_path\", \"caps\", \"inherited\", \"into\","
	                      " \"virtual_only\", \"comment\" FROM %s"},
	    {"object_grants", "SELECT \"role\", \"vcat\", \"vname\", \"caps\", \"rls\", \"rls_checked\", \"columns\","
	                      " \"masks\", \"versions\", \"comment\" FROM %s"}, // spec 170: what spec 158 / 167 store
	    {"admins", "SELECT \"role\", \"scope\", \"vcat\" FROM %s"},
	    // spec 095: what is stored - a value kept in a secret is NULL here, beside the secret's name;
	    // nothing in these tables is a key or a credential
	    {"issuers",
	     "SELECT \"name\", \"url\", \"secret_service\", \"secret\", coalesce(\"kubernetes\", false) AS \"kubernetes\" "
	     "FROM %s ORDER BY \"name\""},
	    {"clients", "SELECT \"name\", \"issuer\", \"audiences\", \"azp\", \"requires\", \"roles_from\","
	                " \"roles_constant\", \"unmapped\", \"attributes\", \"subject\", \"token_type\", \"client_id\","
	                " \"flows\", \"secret_service\", \"secret\", \"implicit\" FROM %s ORDER BY \"issuer\", \"name\""},
	    {"role_mappings", "SELECT \"scope_kind\", \"scope_name\", \"source\", \"external_value\", \"role\" FROM %s"},
	    {"function_categories", "SELECT \"category\", \"comment\", \"builtin\" FROM %s"},
	    {"function_category_members", "SELECT \"category\", \"database\", \"schema\", \"name\", \"kind\" FROM %s"},
	    {"function_grants", "SELECT \"role\", \"category\", \"database\", \"schema\", \"name\", \"kind\", "
	                        "\"allowed\", \"context\" FROM %s"},
	    {"resource_groups",
	     "SELECT \"group\", \"window_start\", \"window_max\", \"batch_bytes\", "
	     "\"max_result_rows\", \"queue_priority\", \"max_sessions\", \"comment\", \"is_default\" FROM %s"},
	    {"role_resource_groups", "SELECT \"role\", \"group\" FROM %s"},
	    {"role_act_for", "SELECT \"role\", \"target\" FROM %s"},
	    {"role_doors", "SELECT \"role\", \"door\" FROM %s"},
	};
	static const case_insensitive_map_t<string> TABLES = {
	    {"catalogs", "catalogs"},
	    {"schemas", "schemas"},
	    {"relations", "relations"},
	    {"relation_columns", "relation_columns"},
	    {"object_columns", "object_columns"},
	    {"functions", "functions"},
	    {"references", "references"},
	    {"reference_columns", "reference_columns"},
	    {"keys", "keys"},
	    {"roles", "roles"},
	    {"role_claims", "role_claims"},
	    {"grants", "role_catalogs"},
	    {"schema_grants", "role_schemas"},
	    {"object_grants", "role_object_caps"},
	    {"admins", "admins"},
	    {"issuers", "issuers"},
	    {"clients", "clients"},
	    {"role_mappings", "role_mappings"},
	    {"function_categories", "function_categories"},
	    {"function_category_members", "function_category_members"},
	    {"function_grants", "function_grants"},
	    {"resource_groups", "resource_groups"},
	    {"role_resource_groups", "role_resource_groups"},
	    {"role_act_for", "role_act_for"},
	    {"role_doors", "role_doors"},
	};
	IntrospectionRows out;
	if (StringUtil::CIEquals(listing, "status")) {
		out.names = {"backend", "schema_version", "policy_version", "version_check_interval", "enumerates"};
		out.types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
		             LogicalType::BOOLEAN};
		string backend = catalog ? (catalog->FunctionMode() ? "functions" : "catalog") : "memory";
		Value schema_version, policy_version;
		int64_t interval = 0;
		if (catalog && !catalog->FunctionMode()) {
			schema_version = Value(catalog->MetaValue("schema_version"));
			policy_version = Value(catalog->MetaValue("policy_version"));
			interval = catalog->SettingInt64("acl_version_check_interval", 1000);
		}
		out.rows.push_back({Value(backend), schema_version, policy_version, Value::BIGINT(interval),
		                    Value::BOOLEAN(catalog && !catalog->FunctionMode())});
		return out;
	}
	auto entry = LISTINGS.find(listing);
	if (entry == LISTINGS.end()) {
		throw BinderException("acl: there is no listing called \"%s\"", listing);
	}
	if (!catalog || catalog->FunctionMode()) {
		// spec 072: the function categories exist in every mode - the seed in memory and behind a
		// function-driver source without the slots - so these three answer from the model itself
		if (StringUtil::CIEquals(listing, "function_categories") ||
		    StringUtil::CIEquals(listing, "function_category_members") ||
		    StringUtil::CIEquals(listing, "function_grants")) {
			return FunctionListing(listing, *FunctionModel());
		}
	}
	if (!catalog) {
		throw BinderException("acl: no policy source is active, so there is nothing to list - run acl_use_db() or "
		                      "acl_use_functions() first (the in-memory store is a dev stub and does not enumerate)");
	}
	if (catalog->FunctionMode()) {
		throw BinderException("acl: this policy source does not expose enumeration, so \"%s\" cannot be listed - "
		                      "the driver contract is keyed lookup, and an empty answer would read as \"nothing is "
		                      "configured\"",
		                      listing);
	}
	auto table = TABLES.find(listing)->second;
	auto result = catalog->Query(StringUtil::Replace(entry->second, "%s", catalog->Tbl(table.c_str())));
	ResultRows result_rows(*result);
	for (auto &name : result->GetNames()) {
		out.names.push_back(name.GetIdentifierName());
	}
	out.types = result->GetTypes();
	for (idx_t row = 0; row < result->RowCount(); row++) {
		vector<Value> values;
		for (idx_t col = 0; col < result->ColumnCount(); col++) {
			values.push_back(result_rows.GetValue(col, row));
		}
		out.rows.push_back(std::move(values));
	}
	return out;
}

bool PolicyStore::MetadataListing(const Principal &principal, const string &surface, string &sql,
                                  const ListingScope &scope) {
	if (surface == "duckdb_functions") {
		sql = PrincipalFunctionsSql(principal, scope); // spec 098: every mode answers the engine's half
		return true;
	}
	if (surface == "duckdb_types") {
		// spec 099: the built-ins and the loaded extensions' types, once - never another database's
		// name, a user type or an ENUM's labels; every mode, no policy needed
		sql = "SELECT * FROM system.main.duckdb_types() WHERE database_name = 'system'";
		return true;
	}
	if (surface == "duckdb_indexes" || surface == "duckdb_constraints") {
		// spec 113: a principal's catalogs hold no index or constraint (it creates neither, and a physical one is the
		// source's) - the answer is empty, in duckdb's shape, every mode
		sql = "SELECT * FROM system.main." + surface + "() WHERE false";
		return true;
	}
	if (!catalog) {
		return false; // the memory store has no catalog to list; the surface stays denied
	}
	// spec 117: the platform catalog's share - absent on the quack door (quack loads a catalog whole and
	// the console is Flight / JDBC), and for a principal holding nothing on it
	string platform_objects, platform_columns;
	if (principal.session.empty() || SessionDoorOf(principal.session) != "quack") {
		PlatformListingCtes(AdminRightsOf(principal), platform_objects, platform_columns, scope);
	}
	sql = catalog->MetadataListingSql(principal, surface, platform_objects, platform_columns, scope);
	return true;
}

bool PolicyStore::ListingShared(const Principal &principal, const string &surface, const ListingScope &scope) {
	static const std::set<string> SHARED {"tables",        "columns",        "schemata",     "databases",
	                                      "duckdb_tables", "duckdb_columns", "duckdb_views", "duckdb_schemas"};
	if (!catalog || catalog->FunctionMode() || scope.page || !scope.objects.empty() || !SHARED.count(surface) ||
	    catalog->SettingInt64("acl_listing_connections", acl_detail::LISTING_CONNECTIONS) <= 0) {
		return false;
	}
	string platform_objects, platform_columns; // as MetadataListing asks: the platform catalog's rows are constants
	if (principal.session.empty() || SessionDoorOf(principal.session) != "quack") {
		PlatformListingCtes(AdminRightsOf(principal), platform_objects, platform_columns, scope);
	}
	return platform_objects.empty();
}

shared_ptr<const vector<vector<Value>>>
PolicyStore::ListingObjects(const vector<string> &roles, const ListingScope &scope, int64_t version, bool functions) {
	if (!catalog) {
		throw BinderException("acl: acl_principal_objects needs a policy catalog");
	}
	return catalog->ListingObjectRows(roles, scope, version, functions);
}

vector<vector<Value>> PolicyStore::ListingAliases(const vector<string> &roles, const ListingScope &scope,
                                                  int64_t version) {
	if (!catalog) {
		throw BinderException("acl: acl_principal_aliases needs a policy catalog");
	}
	return catalog->ListingAliasRows(roles, scope, version);
}

namespace {

//! The principal without its session: a session's temps and the platform's share are no virtual object's, so a
//! description kept per role set holds for every session of it
Principal Listed(const Principal &principal) {
	Principal listed = principal;
	listed.session.clear();
	return listed;
}

} // namespace

namespace {

idx_t DescriptionBytes(const string &key, optional_ptr<const PolicyStore::ObjectDescription> description) {
	idx_t bytes = TextBytes(key) + sizeof(PolicyStore::CachedDescription);
	if (description) {
		bytes += sizeof(PolicyStore::ObjectDescription) + TextBytes(description->catalog) +
		         TextBytes(description->schema) + TextBytes(description->table) + ValueBytes(description->comment) +
		         ValueBytes(description->tags);
		for (auto &column : description->columns) {
			bytes += TextBytes(column.first) + ValueBytes(column.second.comment) + ValueBytes(column.second.tags) + 40;
		}
	}
	return bytes;
}

} // namespace

//! spec 143: an object as the principal's listing describes it (the platform catalog's views, spec 242)
shared_ptr<const PolicyStore::ObjectDescription> PolicyStore::DescribeListed(const Principal &principal,
                                                                             const string &catalog_name,
                                                                             const string &schema,
                                                                             const string &table) {
	uint64_t read_at; // spec 189: the key carries the policy version's epoch
	// spec 213 C: the table's name generation - a change the log proves is this name's describes it again
	// spec 220: the role set as RoleSig writes it - each role with its generation
	auto key = catalog->CacheKey(catalog->RoleSig(principal) + "\x1e" + StringUtil::Lower(catalog_name) + "\x1e" +
	                                 StringUtil::Lower(schema) + "\x1e" + StringUtil::Lower(table) + "\x1e" +
	                                 std::to_string(catalog->NameGeneration(catalog_name, NamePath::QuotePart(table))),
	                             read_at);
	// spec 203: the source's comments and tags - built again past acl_policy_cache_ttl (it was a fixed ten minutes)
	auto kept = catalog->Kept<CachedDescription>("acl_description", key, catalog->CacheTtlMs());
	if (kept) {
		return kept->description;
	}
	// information_schema's two surfaces with their tags kept - the listing's cheap bodies (duckdb_tables'
	// shape costs a planner pass over its per-table subqueries), narrowed to the object
	ListingScope scope;
	scope.catalogs = {catalog_name};
	scope.schemas = {schema};
	scope.tables = {table};
	string tables_sql, columns_sql;
	auto listed = Listed(principal);
	MetadataListing(listed, "tables_tagged", tables_sql, scope);
	MetadataListing(listed, "columns_tagged", columns_sql, scope);
	// names compare as the catalog compares them (one ASCII fold, spec 116): a name written in another case than the
	// object's - a live alias schema's object keeps the spelling it was read under - is the same object
	auto where = " WHERE " + KeyFoldSql("table_catalog") + " = " + KeyFoldSql(Lit(catalog_name)) + " AND " +
	             KeyFoldSql("table_schema") + " = " + KeyFoldSql(Lit(schema)) + " AND " + KeyFoldSql("table_name") +
	             " = " + KeyFoldSql(Lit(table));
	shared_ptr<ObjectDescription> description;
	auto objects = catalog->Query("SELECT \"TABLE_COMMENT\", acl_tags, table_catalog, table_schema, table_name FROM (" +
	                              tables_sql + ")" + where);
	ResultRows object_rows(*objects);
	if (object_rows.Count() == 1) {
		description = make_shared_ptr<ObjectDescription>();
		description->comment = object_rows.GetValue(0, 0);
		description->tags = object_rows.GetValue(1, 0);
		description->catalog = object_rows.GetValue(2, 0).ToString();
		description->schema = object_rows.GetValue(3, 0).ToString();
		description->table = object_rows.GetValue(4, 0).ToString();
		auto columns =
		    catalog->Query("SELECT column_name, \"COLUMN_COMMENT\", acl_tags FROM (" + columns_sql + ")" + where);
		ResultRows column_rows(*columns);
		for (idx_t i = 0; i < column_rows.Count(); i++) {
			description->columns.emplace(column_rows.GetValue(0, i).ToString(),
			                             ColumnDescription {column_rows.GetValue(1, i), column_rows.GetValue(2, i)});
		}
	}
	// kept whatever it says - none (an object the listings do not show) included, so a statement over one does not
	// pay for the listing again; weighed into the pool, which evicts it when it needs room (spec 189)
	catalog->Keep(
	    "acl_description", key, read_at,
	    make_shared_ptr<const CachedDescription>(CachedDescription {std::chrono::steady_clock::now(), description}),
	    DescriptionBytes(key, description.get()),
	    CatalogBackend::CacheTags().Roles(principal.roles).Name({KeyFold(catalog_name)}, NamePath::QuotePart(table)));
	return description;
}

//! spec 242: what a description of one object is made of, in one narrow read of the policy's tables: its row, its
//! declared columns (with the source column each reads by name, the listing's rule), its columns' snapshot, its
//! virtual column comments
shared_ptr<PolicyStore::ObjectDescription> CatalogBackend::DescribeRelation(const string &vcat, const string &vname) {
	auto of = [&](const string &alias) {
		return alias + ".\"vcat\" = " + Lit(vcat) + " AND " + alias + ".\"vname\" = " + Lit(vname);
	};
	auto relation =
	    Query("SELECT r.\"form\", r.\"phys\", r.\"comment\" FROM " + Tbl("relations") + " r WHERE " + of("r"));
	ResultRows relation_rows(*relation);
	if (relation_rows.Count() != 1) {
		return nullptr;
	}
	auto form = relation_rows.GetValue(0, 0).ToString();
	auto phys = relation_rows.GetValue(1, 0);
	auto out = make_shared_ptr<PolicyStore::ObjectDescription>();
	string parent, leaf;
	out->catalog = vcat;
	out->schema = NamePath::SplitLeaf(vname, parent, leaf) && !parent.empty() ? NamePath::Display(parent) : "main";
	out->table = leaf;
	out->comment = relation_rows.GetValue(2, 0);

	PolicyStore::ObjectDescription source; // the physical object's own, when the relation reads one
	if (form != "view" && !phys.IsNull()) {
		NamePath path;
		string error;
		if (NamePath::TryFromKey(phys.ToString(), path, error) && path.Parts().size() == 3) {
			DescribePhysical(phys.ToString(), source);
			out->tags = source.tags;
		}
	}
	// the declared columns: name, whether it reads a source column by name, the name it reads
	struct Declared {
		bool by_name;
		string reads;
	};
	std::unordered_map<string, Declared> declared; // by the name as stored
	std::set<string> named;                        // folded
	bool star = false;                             // an item with no name: the source's other columns pass
	auto list = Query("SELECT c.\"name\", " + ReadsByNameSql("c") + ", " + ReadNameSql("c") + ", c.\"expr\" FROM " +
	                  Tbl("relation_columns") + " c WHERE " + of("c"));
	ResultRows list_rows(*list);
	for (idx_t i = 0; i < list_rows.Count(); i++) {
		auto name = list_rows.GetValue(0, i);
		if (name.IsNull()) {
			star = star || !list_rows.GetValue(3, i).IsNull();
			continue;
		}
		auto by_name = list_rows.GetValue(1, i);
		auto reads = list_rows.GetValue(2, i);
		declared[name.ToString()] = {!by_name.IsNull() && by_name.GetValue<bool>() && !reads.IsNull(),
		                             reads.IsNull() ? string() : reads.ToString()};
		named.insert(KeyFold(name.ToString()));
	}
	if (list_rows.Count() == 0 && form != "view") {
		// no list of its own: the source's columns, a virtual comment over the source's
		auto comments =
		    Query("SELECT c.\"column_name\", c.\"comment\" FROM " + Tbl("column_comments") + " c WHERE " + of("c"));
		ResultRows comment_rows(*comments);
		std::unordered_map<string, Value> own;
		for (idx_t i = 0; i < comment_rows.Count(); i++) {
			own[comment_rows.GetValue(0, i).ToString()] = comment_rows.GetValue(1, i);
		}
		out->columns = std::move(source.columns);
		for (auto &column : out->columns) {
			auto found = own.find(column.first);
			if (found != own.end() && !found->second.IsNull()) {
				column.second.comment = found->second;
			}
		}
		if (form == "alias") {
			return out;
		}
	}
	// a list or a view: the stored snapshot of its columns; one that reads a source column by name takes that one's
	// tags, and its comment where it has none of its own
	auto snapshot = Query("SELECT c.\"name\", c.\"comment\", c.\"pos\" FROM " + Tbl("object_columns") +
	                      " c WHERE c.\"kind\" = 'relation' AND " + of("c") + " ORDER BY c.\"pos\"");
	ResultRows columns(*snapshot);
	for (idx_t i = 0; i < columns.Count(); i++) {
		auto name = columns.GetValue(0, i).ToString();
		PolicyStore::ColumnDescription column;
		column.comment = columns.GetValue(1, i);
		auto item = declared.find(name);
		string reads;
		if (item != declared.end()) {
			reads = item->second.by_name ? item->second.reads : string();
		} else if (star && !named.count(KeyFold(name))) {
			reads = name;
		}
		auto read = reads.empty() || form == "view" ? source.columns.end() : source.columns.find(reads);
		if (read != source.columns.end()) {
			column.tags = read->second.tags;
			if (column.comment.IsNull()) {
				column.comment = read->second.comment;
			}
		}
		out->columns.emplace(name, std::move(column));
	}
	return out;
}

//! spec 242: a physical object's comment and tags, and its columns' - the listing's own readers, asked for one key
bool CatalogBackend::DescribePhysical(const string &key, PolicyStore::ObjectDescription &out) {
	auto objects = Query("SELECT table_name, comment, tags FROM acl_physical_tables([" + Lit(key) + "]::VARCHAR[])");
	ResultRows object_rows(*objects);
	if (object_rows.Count() != 1) {
		return false;
	}
	out.table = object_rows.GetValue(0, 0).ToString();
	out.comment = object_rows.GetValue(1, 0);
	out.tags = object_rows.GetValue(2, 0);
	auto columns = Query("SELECT column_name, comment, tags FROM acl_physical_columns([" + Lit(key) +
	                     "]::VARCHAR[]) ORDER BY column_index");
	ResultRows column_rows(*columns);
	for (idx_t i = 0; i < column_rows.Count(); i++) {
		PolicyStore::ColumnDescription column;
		column.comment = column_rows.GetValue(1, i);
		column.tags = column_rows.GetValue(2, i);
		out.columns.emplace(column_rows.GetValue(0, i).ToString(), std::move(column));
	}
	return true;
}

namespace {

//! a grant's stored list as written, empty where it states none
string StatedList(const Value &value) {
	auto out = value.IsNull() ? string() : value.ToString();
	auto bare = out;
	StringUtil::Trim(bare);
	return bare.empty() ? string() : out;
}

//! spec 242: the live alias `scope` names (one schema, one table) as the listing's alias leg sees the table under it:
//! per role its object grant on `<alias>.<table>` where one names it, else the alias's own row; the rows that read it,
//! else - a write-only principal - every row that shows it. False: no alias, or no row of the principal's shows it
bool DescribedAlias(CatalogBackend &catalog, const vector<string> &roles, const ListingScope &scope, string &vcat,
                    string &alias, string &phys, std::set<std::pair<string, string>> &lists) {
	auto asked = KeyFold(NamePath::FromDisplay(scope.schemas[0]));
	auto rows = catalog.ListingAliasRows(roles, scope, -1);
	auto flag = [](const Value &value) {
		return !value.IsNull() && value.GetValue<bool>();
	};
	struct Seen {
		bool shown, reads;
		std::pair<string, string> lists;
	};
	vector<Seen> seen;
	bool any_reads = false;
	for (auto &row : rows) {
		if (row[0].ToString() != "alias" || row[3].IsNull() || KeyFold(row[2].ToString()) != asked) {
			continue; // the scope takes a schema's descendants too
		}
		vcat = row[1].ToString();
		alias = row[2].ToString();
		phys = row[3].ToString();
		auto object = KeyFold(NamePath::ChildKey(alias, scope.tables[0]));
		bool own = false;
		for (auto &grant : rows) {
			if (grant[0].ToString() == "object" && grant[1] == row[1] && grant[5] == row[5] && !grant[4].IsNull() &&
			    grant[4].ToString() == object) {
				own = true;
				seen.push_back({flag(grant[8]), flag(grant[9]), {StatedList(row[6]), StatedList(grant[7])}});
			}
		}
		if (!own) {
			seen.push_back({flag(row[8]), flag(row[9]), {StatedList(row[6]), string()}});
		}
	}
	NamePath path;
	string error;
	if (phys.empty() || !NamePath::TryFromKey(phys, path, error) || path.Parts().size() != 2) {
		return false;
	}
	for (auto &row : seen) {
		any_reads = any_reads || row.reads;
	}
	for (auto &row : seen) {
		if (row.reads || (!any_reads && row.shown)) {
			lists.insert(row.lists);
		}
	}
	phys = NamePath::ChildKey(phys, scope.tables[0]);
	return !lists.empty();
}

//! spec 242: a description as a principal may have it - the columns some of its grants' lists admit (the listing's
//! column_visible): a hidden column's comment and tags are never said, whatever name a result gives its columns. The
//! kept one itself where a grant states no list
shared_ptr<const PolicyStore::ObjectDescription>
AdmittedColumns(const shared_ptr<const PolicyStore::ObjectDescription> &description,
                const std::set<std::pair<string, string>> &lists) {
	if (!description || lists.count({string(), string()})) {
		return description;
	}
	vector<acl_detail::ColumnTest> tests;
	for (auto &list : lists) {
		if (!list.first.empty()) {
			continue; // spec 158: a catalog grant states no columns - one stored refuses every read under it
		}
		try {
			tests.push_back(ReadColumnTest(list.second));
		} catch (std::exception &) { // NOLINT: a list that does not read refuses the read - it admits nothing here
		}
	}
	auto out = make_shared_ptr<PolicyStore::ObjectDescription>(*description);
	for (auto column = out->columns.begin(); column != out->columns.end();) {
		bool admitted = false;
		for (auto &test : tests) {
			admitted = admitted || test.Admits(column->first);
		}
		column = admitted ? std::next(column) : out->columns.erase(column);
	}
	return out;
}

} // namespace

shared_ptr<const PolicyStore::ObjectDescription> PolicyStore::DescribeObject(const Principal &principal,
                                                                             const string &catalog_name,
                                                                             const string &schema,
                                                                             const string &table) {
	if (!catalog || catalog->FunctionMode()) {
		return nullptr; // the memory store and a function driver list nothing
	}
	if (StringUtil::CIEquals(catalog_name, "platform")) {
		return DescribeListed(principal, catalog_name, schema, table); // the node's own views: the listing knows them
	}
	// spec 242: whether the principal sees the object, and which of its columns, is the resolver's rule over the chunks
	// (the listing's own rows); what the object is said to be is no role's - kept per object, so a role's grant
	// describes nothing again
	ListingScope scope;
	scope.catalogs = {catalog_name};
	scope.schemas = {schema};
	scope.tables = {table};
	auto listed = Listed(principal);
	string vcat, vname, alias, phys;
	std::set<std::pair<string, string>> lists; // the grants' column lists that read it: a catalog's, an object's
	auto rows = catalog->ListingObjectRows(listed.roles, scope, -1, false); // held: a range-for would not
	for (auto &row : *rows) {
		auto name = row[1].ToString();
		if (!vname.empty() && (name != vname || row[0].ToString() != vcat)) {
			// spec 268: `x` and `main.x` are two objects shown under one name - `main.x` is what that name reads
			if (NamePath::KeySize(name) < NamePath::KeySize(vname)) {
				continue;
			}
			lists.clear();
		}
		vcat = row[0].ToString();
		vname = name;
		lists.insert({StatedList(row[6]), StatedList(row[7])});
	}
	if (vname.empty() && !DescribedAlias(*catalog, listed.roles, scope, vcat, alias, phys, lists)) {
		return nullptr;
	}
	uint64_t read_at; // spec 189: the key carries the policy version's epoch
	// spec 213 C: the table's name generation - a change the log proves is this name's describes it again
	auto key = catalog->CacheKey("object\x1e" + vcat + "\x1e" + (vname.empty() ? alias + "\x1e" + phys : vname) +
	                                 "\x1e" + std::to_string(catalog->NameGeneration(vcat, NamePath::QuotePart(table))),
	                             read_at);
	// spec 203: the source's comments and tags - built again past acl_policy_cache_ttl
	auto kept = catalog->KeptOnce<CachedDescription>("acl_description", key, catalog->CacheTtlMs(), [&]() {
		catalog->CountLoad("description");
		shared_ptr<ObjectDescription> description;
		if (!vname.empty()) {
			description = catalog->DescribeRelation(vcat, vname);
		} else {
			description = make_shared_ptr<ObjectDescription>();
			description->catalog = vcat;
			description->schema = alias;
			if (!catalog->DescribePhysical(phys, *description)) {
				description = nullptr;
			}
		}
		// kept whatever it says; weighed into the pool, which evicts it when it needs room (spec 189)
		auto entry =
		    make_shared_ptr<const CachedDescription>(CachedDescription {std::chrono::steady_clock::now(), description});
		catalog->Keep("acl_description", key, read_at, entry, DescriptionBytes(key, description.get()),
		              CatalogBackend::CacheTags().Name({KeyFold(vcat)}, NamePath::QuotePart(table)));
		return shared_ptr<const CachedDescription>(entry);
	});
	return AdmittedColumns(kept->description, lists);
}

std::map<std::tuple<string, string, string>, Value>
PolicyStore::ObjectTags(const Principal &principal, const vector<std::tuple<string, string, string>> &objects) {
	std::map<std::tuple<string, string, string>, Value> out;
	if (!catalog || objects.empty()) {
		return out;
	}
	ListingScope scope;
	std::set<string> catalogs, schemas, tables;
	for (auto &object : objects) {
		catalogs.insert(std::get<0>(object));
		schemas.insert(std::get<1>(object));
		tables.insert(std::get<2>(object));
	}
	scope.catalogs.assign(catalogs.begin(), catalogs.end());
	scope.schemas.assign(schemas.begin(), schemas.end());
	// spec 241: names narrow a listing while they are few; thousands cost more than the listing of their schemas, whose
	// other rows nobody looks up
	static constexpr idx_t NAMES_MAX = 256;
	if (tables.size() <= NAMES_MAX) {
		scope.tables.assign(tables.begin(), tables.end());
	}
	string sql;
	MetadataListing(Listed(principal), "tables_tagged", sql, scope);
	auto rows = catalog->Query("SELECT table_catalog, table_schema, table_name, acl_tags FROM (" + sql +
	                           ") WHERE acl_tags IS NOT NULL AND cardinality(acl_tags) > 0");
	ResultRows tagged(*rows);
	for (idx_t i = 0; i < tagged.Count(); i++) {
		out.emplace(std::make_tuple(tagged.GetValue(0, i).ToString(), tagged.GetValue(1, i).ToString(),
		                            tagged.GetValue(2, i).ToString()),
		            tagged.GetValue(3, i));
	}
	return out;
}

} // namespace acl
} // namespace duckdb
