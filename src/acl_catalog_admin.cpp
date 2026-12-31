// The writers of the catalog backend: every PolicyStore::Catalog* method an administration
// function or a management statement compiles to, with the statement builders they share. Each
// write is validated where it is written (acl_catalog_validation.cpp) and lands in one
// transaction. Split from acl_policy_catalog.cpp (plan 4.2).

#include "acl_door_common.hpp"
#include "acl_result_rows.hpp"
#include "acl_probe.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_versions.hpp"
#include "acl_platform.hpp"
#include "acl_scan_util.hpp"
#include "acl_lineage.hpp"
#include "acl_rewriter.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/lambda_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/entry_lookup_info.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database_manager.hpp"

namespace duckdb {
namespace acl {

namespace acl_detail {

vector<string> CatalogBackend::KeyStatements(const string &vcat, const string &vname, const string &kind,
                                             const string &pk, const vector<string> &known,
                                             const case_insensitive_map_t<int8_t> &nullable_marks,
                                             const vector<std::pair<string, string>> *masked, bool carried) {
	vector<string> statements;
	statements.push_back("DELETE FROM " + Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
	                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
	vector<string> inserts;
	idx_t pos = 0;
	// spec 194: the key's columns read by duckdb's parser - a quoted name is its name, as a column's is
	for (auto &column : ReadNameList(pk, "the primary key")) {
		if (!known.empty() && std::find(known.begin(), known.end(), StringUtil::Lower(column)) == known.end()) {
			if (carried) {
				return statements;
			}
			throw InvalidInputException("acl: the primary key of \"%s\" names \"%s\", which is not a column "
			                            "of its declaration",
			                            vname, column);
		}
		auto mark = nullable_marks.find(column);
		if (mark != nullable_marks.end() && mark->second != 0) {
			if (carried) {
				return statements;
			}
			throw InvalidInputException("acl: \"%s\" is declared nullable and named in the primary key of "
			                            "\"%s\" - a key column cannot be nullable",
			                            column, vname);
		}
		// a computed or masked column may be NULL whatever the physical rows hold, so a key over one
		// is a promise the declaration cannot see through - unless the admin states NOT NULL
		// explicitly, which is theirs to make (spec 048)
		if (masked && (mark == nullable_marks.end() || mark->second != 0)) {
			for (auto &pair : *masked) {
				if (StringUtil::CIEquals(pair.first, column) && !pair.second.empty() && !BareIdentifier(pair.second)) {
					if (carried) {
						return statements;
					}
					throw InvalidInputException(
					    "acl: \"%s\" is computed by an expression, so the primary key of \"%s\" cannot "
					    "vouch that it is never NULL - declare the column NOT NULL explicitly to key it",
					    column, vname);
				}
			}
		}
		inserts.push_back("INSERT INTO " + Tbl("keys") + " VALUES (" + Lit(vcat) + ", " + Lit(vname) + ", " +
		                  Lit(kind) + ", " + std::to_string(pos++) + ", " + Lit(column) + ")");
	}
	statements.insert(statements.end(), inserts.begin(), inserts.end());
	return statements;
}

vector<string> CatalogBackend::ColumnSchemaStatements(const string &vcat, const string &vname, const string &kind,
                                                      const vector<std::pair<string, string>> &columns, bool derived,
                                                      const case_insensitive_map_t<int8_t> &nullable_marks) {
	vector<string> statements;
	statements.push_back("DELETE FROM " + Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
	idx_t pos = 0;
	for (auto &column : columns) {
		auto mark = nullable_marks.find(column.first);
		string nullable = mark == nullable_marks.end() ? "NULL" : (mark->second ? "true" : "false");
		statements.push_back("INSERT INTO " + Tbl("object_columns") + " VALUES (" + Lit(vcat) + ", " + Lit(vname) +
		                     ", " + Lit(kind) + ", " + std::to_string(pos++) + ", " + Lit(column.first) + ", " +
		                     Lit(column.second) + ", NULL, " + (derived ? "true" : "false") + ", " + nullable + ")");
	}
	return statements;
}

} // namespace acl_detail

using acl_detail::CatalogBackend;
using acl_detail::DECLARED_CHANGES_MAX;
using acl_detail::Lit;
using acl_detail::OneExpression;
using acl_detail::RequireOneExpression;
using acl_detail::StoredExpressionsOk;

namespace {

//! spec 120.5: the `created_by, created_roles` a (re)written row carries. created_by is who defined the object first:
//! the stored one when it exists (a row from before v22 stays unknown), else the statement's author. created_roles is
//! the CURRENT definition's: the roles of the writer the source gate bound, or NULL - a definition another writer made
//! (the operator, policy) is no longer the first author's to answer for (the review: its repair widened that role)
string CreatedByLit(CatalogBackend &catalog, const char *table, const string &where) {
	if (catalog.FunctionMode()) {
		return "NULL, NULL"; // a driver's tables are no store of ours - its write is refused as read-only first
	}
	auto rows = catalog.Query("SELECT \"created_by\" FROM " + catalog.Tbl(table) + where);
	string created_by;
	if (rows->RowCount() > 0) {
		auto stored = rows->Collection().GetValue(0, 0);
		created_by = stored.IsNull() ? string("NULL") : Lit(stored.ToString());
	} else {
		auto author = AuthorInScope();
		created_by = author.empty() ? string("NULL") : Lit(author);
	}
	auto roles = AuthorRolesInScope();
	return created_by + ", " + (roles.empty() ? string("NULL") : Lit(roles));
}

void RequireCatalog(const unique_ptr<CatalogBackend> &catalog, const char *what) {
	if (!catalog) {
		throw BinderException("%s requires a policy catalog - run acl_use_db() first", what);
	}
}

} // namespace

// --- spec 116: one spelling per name --------------------------------------------------------------

string CatalogBackend::Spell(const string &key, const vector<string> &names, bool creating, const char *what) {
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(key, path, error)) {
		return key;
	}
	vector<NamePath> stored;
	for (auto &name : names) {
		NamePath parsed;
		if (NamePath::TryFromKey(name, parsed, error)) {
			stored.push_back(std::move(parsed));
		}
	}
	auto parts = path.Parts();
	for (idx_t i = 0; i < parts.size(); i++) {
		std::set<string> spellings;
		for (auto &name : stored) {
			if (name.Size() <= i) {
				continue;
			}
			bool same = true;
			for (idx_t j = 0; j <= i && same; j++) {
				same = StringUtil::CIEquals(name.Parts()[j], parts[j]);
			}
			if (same) {
				spellings.insert(name.Parts()[i]);
			}
		}
		if (spellings.size() > 1) {
			vector<string> listed(spellings.begin(), spellings.end());
			throw BinderException("acl admin: the policy spells \"%s\" several ways (%s) - names compare "
			                      "case-insensitively (spec 116); drop or rename all but one first",
			                      parts[i], StringUtil::Join(listed, ", "));
		}
		if (spellings.empty()) {
			break; // nothing stored below this part: the rest is new, as written
		}
		auto &spelled = *spellings.begin();
		if (creating && i + 1 == parts.size() && spelled != parts[i]) {
			auto existing = parts; // the last part, as the policy spells it
			existing.back() = spelled;
			throw BinderException("acl admin: %s \"%s\" differs only by case from the existing \"%s\" - names "
			                      "compare case-insensitively, as duckdb's catalog does (spec 116)",
			                      what, key, NamePath(std::move(existing)).ToKey());
		}
		parts[i] = spelled;
	}
	return NamePath(std::move(parts)).ToKey();
}

namespace {

vector<string> FirstColumn(QueryResult &result) {
	vector<string> out;
	ResultRows rows(result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto value = rows.GetValue(0, row);
		if (!value.IsNull()) {
			out.push_back(value.ToString());
		}
	}
	return out;
}

//! Whether a row holds the name exactly: compared here, a store may compare in a collation of its own
bool HoldsAsWritten(CatalogBackend &catalog, const string &sql, const string &name) {
	auto held = FirstColumn(*catalog.Query(sql));
	return std::find(held.begin(), held.end(), name) != held.end();
}

} // namespace

string CatalogBackend::StoredCatalog(const string &vcat, bool creating) {
	if (vcat.empty() || function_mode) {
		return vcat;
	}
	// spec 234: as written first - a fold is no filter a scanner sends, so the search reads every name. Two spellings
	// of one name are refused where written, and by the migration that brought the rule (spec 116)
	if (HoldsAsWritten(*this, "SELECT \"vcat\" FROM " + Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat), vcat)) {
		return vcat;
	}
	vector<string> sources;
	for (auto table : {"catalogs", "role_catalogs", "relations", "functions", "schemas"}) {
		sources.push_back("SELECT \"vcat\" AS n FROM " + Tbl(table) + " WHERE " + KeyEqSql("\"vcat\"", Lit(vcat)));
	}
	auto result = Query("SELECT DISTINCT n FROM (" + StringUtil::Join(sources, " UNION ALL ") + ")");
	return Spell(vcat, FirstColumn(*result), creating, "catalog");
}

string CatalogBackend::StoredName(const string &vcat, const string &key, bool creating) {
	if (key.empty() || function_mode) {
		return key;
	}
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(key, path, error)) {
		return key;
	}
	if (HoldsAsWritten(*this,
	                   "SELECT \"vname\" FROM " + Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	                       " AND \"vname\" = " + Lit(key),
	                   key)) {
		return key;
	}
	return Spell(key, NamesUnder(vcat, NamePath::QuotePart(path.Head())), creating, "name");
}

vector<string> CatalogBackend::NamesUnder(const string &vcat, const string &first_key) {
	// every stored name under one first part: the parent schemas and the objects themselves
	auto first = Lit(first_key);
	vector<std::pair<const char *, const char *>> columns = {{"relations", "vname"},
	                                                         {"functions", "vname"},
	                                                         {"schemas", "path"},
	                                                         {"role_object_caps", "vname"},
	                                                         {"role_schemas", "schema_path"}};
	vector<string> sources;
	for (auto &column : columns) {
		auto name = string("\"") + column.second + "\"";
		sources.push_back("SELECT " + name + " AS n FROM " + Tbl(column.first) + " WHERE \"vcat\" = " + Lit(vcat) +
		                  " AND (" + KeyEqSql(name, first) + " OR " + KeyPrefixSql(name, first) + ")");
	}
	auto result = Query("SELECT DISTINCT n FROM (" + StringUtil::Join(sources, " UNION ALL ") + ")");
	return FirstColumn(*result);
}

bool CatalogBackend::CaseSibling(const string &key, const vector<string> &names) {
	try {
		Spell(key, names, true, "name");
		return false;
	} catch (BinderException &) {
		return true; // differs only by case from a stored name, or the policy spells a part several ways
	}
}

string CatalogBackend::StoredReference(const string &vcat, const string &name, bool creating) {
	if (name.empty() || function_mode) {
		return name;
	}
	auto result = Query("SELECT DISTINCT \"name\" FROM " + Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
	                    " AND " + KeyEqSql("\"name\"", Lit(name)));
	return Spell(name, FirstColumn(*result), creating, "reference");
}

void ThrowAmbiguousPhysical(const string &name) {
	throw BinderException("acl: the physical name \"%s\" names two objects - a database and a schema of the node's "
	                      "default database; write it whole, as <database>.<schema>.<object>",
	                      name);
}

vector<vector<string>> PhysicalObjectReadings(DatabaseInstance &db, const vector<string> &parts, bool *unknown) {
	vector<vector<string>> readings;
	if (parts.size() != 2) {
		return readings;
	}
	Connection con(db);
	auto &context = *con.context;
	vector<string> as_database, as_schema;
	try {
		context.RunFunctionInTransaction([&]() {
			auto &manager = DatabaseManager::Get(context);
			// `a` an attached database (a hidden one too - duckdb's binder finds it): the object as duckdb finds it in
			// that catalog - the search path's schema for it, else its default - by the names the catalog gives
			// (MySQL answers `main` with its own database). An object not there yet: the default schema's real name.
			// The system and temp catalogs are read through the search path, never stored by their default
			auto attached = manager.GetDatabase(context, Identifier(parts[0]));
			if (attached && !attached->IsSystem() && !attached->IsTemporary()) {
				auto catalog_name = attached->GetName();
				EntryLookupInfo lookup(CatalogType::TABLE_ENTRY,
				                       QualifiedName(catalog_name, Identifier(), Identifier(parts[1])));
				auto entry = Catalog::GetEntry(context, lookup, OnEntryNotFound::RETURN_NULL);
				if (entry) {
					// the whole schema path (a search path may name a nested schema - review 138)
					as_database.push_back(entry->ParentCatalog().GetName().GetIdentifierName());
					for (auto &part : entry->ParentSchema().GetSchemaPath()) {
						as_database.push_back(part.GetIdentifierName());
					}
					as_database.push_back(entry->name.GetIdentifierName());
				} else {
					auto &catalog = attached->GetCatalog();
					auto default_schema = catalog.GetDefaultSchema();
					if (default_schema) {
						EntryLookupInfo schema_lookup(CatalogType::SCHEMA_ENTRY, QualifiedName(*default_schema));
						auto schema = catalog.GetSchema(context, schema_lookup, OnEntryNotFound::RETURN_NULL);
						if (schema) {
							as_database = {catalog_name.GetIdentifierName(), schema->name.GetIdentifierName(),
							               parts[1]};
						}
					}
				}
			}
			// `a` a schema of the node's default database: only for the refusal - duckdb refuses `a.b` as ambiguous
			// when `a` is a database too. A name read in the default database is that node's own, never stored for a
			// policy other nodes share (review 137)
			auto default_name = DatabaseManager::TryGetDefaultDatabase(context);
			optional_ptr<AttachedDatabase> home;
			if (!default_name.empty()) {
				home = manager.GetDatabase(context, default_name);
			}
			if (home) {
				EntryLookupInfo lookup(CatalogType::SCHEMA_ENTRY, QualifiedName(Identifier(parts[0])));
				auto schema = home->GetCatalog().GetSchema(context, lookup, OnEntryNotFound::RETURN_NULL);
				if (schema) {
					as_schema = {home->GetName().GetIdentifierName(), schema->name.GetIdentifierName(), parts[1]};
				}
			}
		});
	} catch (std::exception &) { // NOLINT: a source that cannot say answers nothing - the name stays as written
		if (unknown) {
			*unknown = true; // ...and a gate refuses it
		}
		return readings;
	}
	if (!as_database.empty()) {
		readings.push_back(std::move(as_database));
		if (!as_schema.empty()) {
			readings.push_back(std::move(as_schema));
		}
	}
	return readings;
}

namespace {

//! A physical name looked up in duckdb's catalog, part by part (spec 147 fix 3): duckdb_tables() / duckdb_views()
//! enumerate every table of every attached database before their WHERE, so a relation's write over 10,000 physical
//! tables cost 50 ms. Answers the parts as the catalog spells them, as far as they are found - a part not found, and
//! the ones after it, stay as written; `found` = the whole name names an entry (a table or a view). A source that
//! cannot say answers nothing: the name as written.
vector<string> LookupPhysical(DatabaseInstance &db, vector<string> parts, bool &found) {
	found = false;
	if (parts.empty()) {
		return parts;
	}
	Connection con(db);
	auto &context = *con.context;
	try {
		context.RunFunctionInTransaction([&]() {
			auto attached = DatabaseManager::Get(context).GetDatabase(context, Identifier(parts[0]));
			if (!attached) {
				return;
			}
			parts[0] = attached->GetName().GetIdentifierName();
			if (parts.size() < 2) {
				found = true;
				return;
			}
			EntryLookupInfo schema_lookup(CatalogType::SCHEMA_ENTRY, QualifiedName(Identifier(parts[1])));
			auto schema = attached->GetCatalog().GetSchema(context, schema_lookup, OnEntryNotFound::RETURN_NULL);
			if (!schema) {
				return;
			}
			parts[1] = schema->name.GetIdentifierName();
			if (parts.size() < 3) {
				found = true;
				return;
			}
			if (parts.size() > 3) {
				return;
			}
			EntryLookupInfo lookup(CatalogType::TABLE_ENTRY,
			                       QualifiedName(attached->GetName(), schema->name, Identifier(parts[2])));
			auto entry = Catalog::GetEntry(context, lookup, OnEntryNotFound::RETURN_NULL);
			if (!entry) {
				return;
			}
			parts[2] = entry->name.GetIdentifierName();
			found = true;
		});
	} catch (std::exception &) { // NOLINT: a source that cannot say answers nothing - the name stays as written
		found = false;
	}
	return parts;
}

} // namespace

string PolicyStore::SpellRelationPhysical(const string &key) {
	NamePath path;
	string error;
	auto db = instance.lock();
	// the memory store lists nothing, and keeps a name as written (review 137)
	if (!catalog || !db || !NamePath::TryFromKey(key, path, error) || path.Parts().size() != 2) {
		return SpellPhysical(key);
	}
	// read from the parts as written, then spelled once: spelling `a.b` first reads `b` as a schema
	auto readings = PhysicalObjectReadings(*db, path.Parts());
	if (readings.size() > 1) {
		ThrowAmbiguousPhysical(key);
	}
	// one reading: stored whole; none (`a` no database here - yet, or a schema of the default database, which is
	// that node's own): as written
	return SpellPhysical(readings.empty() ? key : NamePath(readings[0]).ToKey());
}

string PolicyStore::SpellPhysical(const string &key) {
	NamePath path;
	string error;
	auto db = instance.lock();
	if (key.empty() || !db || !NamePath::TryFromKey(key, path, error)) {
		return key;
	}
	// the spelling the catalog answers for each part, under the parts already spelled (a database, its schema, its
	// object) - looked up, never listed (spec 147)
	bool found = false;
	auto parts = LookupPhysical(*db, path.Parts(), found);
	return NamePath(std::move(parts)).ToKey();
}

void PolicyStore::ReadTogether(const std::function<void()> &body) {
	if (!catalog || catalog->FunctionMode()) {
		body();
		return;
	}
	catalog->ReadTogether(body);
}

string PolicyStore::SpellCatalog(const string &vcat, bool creating) {
	return catalog ? catalog->StoredCatalog(vcat, creating) : vcat;
}

string PolicyStore::SpellName(const string &vcat, const string &key, bool creating) {
	return catalog ? catalog->StoredName(vcat, key, creating) : key;
}

string PolicyStore::SpellReference(const string &vcat, const string &name, bool creating) {
	return catalog ? catalog->StoredReference(vcat, name, creating) : name;
}

void PolicyStore::CatalogCreate(const string &vcat, const string &comment) {
	RequireCatalog(catalog, "acl_create_catalog");
	if (IsPlatformCatalog(vcat)) {
		// spec 117: the system catalog is synthesized, never stored - its name is no virtual catalog's
		throw BinderException("acl_create_catalog: \"%s\" is the reserved system catalog of administration - pick "
		                      "another name",
		                      vcat);
	}
	vector<string> rows = {"DELETE FROM " + catalog->Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat),
	                       "INSERT INTO " + catalog->Tbl("catalogs") + " VALUES (" + Lit(vcat) + ", " + Lit(comment) +
	                           ")"};
	// spec 220: the catalog's own row - the names index and the listings; nobody holds a grant on it by this write
	vector<CatalogBackend::PolicyChange> changes {{vcat, string(), "catalog"}};
	catalog->WriteWithReads([&](const std::function<unique_ptr<QueryResult>(const string &)> &,
	                            vector<string> &statements) { statements = rows; },
	                        nullptr, &changes);
}

namespace {

//! spec 172: an object's ON INSERT / ON UPDATE items judged against the definition they are written over - a writable
//! (alias) object, each column one of the object's and not set twice, `new.<x>` one of its columns (the client's value
//! of it), each expression binding over the object's row (markers a NULL, as in every probe)
void RequireWriteValues(CatalogBackend &catalog, const string &vname, const string &form, const string &phys,
                        const vector<std::pair<string, string>> &columns, const string &verb,
                        const vector<std::pair<string, string>> &items) {
	if (items.empty()) {
		return;
	}
	auto clause = verb == "insert" ? "ON INSERT" : "ON UPDATE";
	if (form != "alias") {
		throw InvalidInputException("acl: \"%s\" is read-only (a view, a computed list or an RLS of its own), so it "
		                            "sets nothing on a write - %s needs an object a write reaches",
		                            vname, clause);
	}
	case_insensitive_set_t known;
	for (auto &column : columns) {
		known.insert(column.first);
	}
	auto source = NamePath::KeyToSql(phys);
	auto instance = catalog.Db();
	ProbeConnection con(*instance);
	bool binds = !phys.empty() && !con.Query("SELECT * FROM " + source + " WHERE false")->HasError();
	if (known.empty() && binds) {
		auto probe = con.Query("SELECT * FROM " + source + " WHERE false"); // kept: GetNames is the result's
		for (auto &name : probe->GetNames()) {
			known.insert(name.GetIdentifierName());
		}
	}
	for (auto &item : items) {
		if (!known.empty() && !known.count(item.first)) {
			throw InvalidInputException("acl: %s of \"%s\" sets \"%s\", which is not one of its columns", clause, vname,
			                            item.first);
		}
		auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(item.second);
		std::function<void(const ParsedExpression &, const case_insensitive_set_t &)> walk =
		    [&](const ParsedExpression &expr, const case_insensitive_set_t &params) {
			    if (expr.GetExpressionClass() == ExpressionClass::LAMBDA) {
				    auto &lambda = expr.Cast<LambdaExpression>();
				    auto inner = params;
				    if (lambda.Left().GetExpressionClass() == ExpressionClass::COLUMN_REF) {
					    inner.insert(lambda.Left().Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
				    }
				    ParsedExpressionIterator::EnumerateChildren(lambda.Left(), [&](const ParsedExpression &child) {
					    if (child.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
						    inner.insert(child.Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
					    }
				    });
				    walk(lambda.Right(), inner);
				    return;
			    }
			    if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				    auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
				    if (params.count(names[0].GetIdentifierName())) {
					    return; // a lambda's parameter
				    }
				    auto name = names.back().GetIdentifierName();
				    if (names.size() == 1 && IsSqlValueKeyword(name) && !known.count(name)) {
					    return; // `current_timestamp`: the value, no column of that name
				    }
				    // `new.<x>` is what the client's write gives x - a computed one's own too
				    // (`email = lower(new.email)`), never another item's result
				    if (!known.empty() && !known.count(name)) {
					    throw InvalidInputException("acl: %s of \"%s\" reads \"%s\", which is not one of its columns",
					                                clause, vname, name);
				    }
				    return;
			    }
			    ParsedExpressionIterator::EnumerateChildren(
			        expr, [&](const ParsedExpression &child) { walk(child, params); });
		    };
		for (auto &expr : parsed) {
			walk(*expr, case_insensitive_set_t());
		}
		if (!binds) {
			continue; // judged where the source binds
		}
		// the object's row as the write gives it: `new` its columns (and a bare one, ON UPDATE, the row's current)
		auto row = acl_detail::ObjectListSelect(columns, " FROM " + source);
		string probe;
		try {
			probe = BakeTemplateForProbe("SELECT (" + item.second + ") AS \"__acl_value\" FROM (" + row +
			                                 " WHERE false) AS \"new\"",
			                             ParserOptions::Builtin(), false, {});
		} catch (std::exception &ex) {
			throw InvalidInputException("acl: %s of \"%s\": \"%s\" cannot be read: %s", clause, vname, item.first,
			                            ErrorData(ex).RawMessage());
		}
		auto result = con.Query(probe);
		if (result->HasError()) {
			throw InvalidInputException("acl: %s of \"%s\": the value of \"%s\" does not bind over it: %s", clause,
			                            vname, item.first, result->GetError());
		}
	}
}

//! The statements that (re)write one relation - shared by ADD and the transactional ALTER
//! The declared shape of spec 048 rides the same write: `pk` is the csv of key columns (empty =
//! none), `nullable_marks` the explicit per-column declarations (absent = undeclared). Both are
//! validated here, where the admin writes them, against whatever column names the write itself
//! establishes - and never enforced anywhere.
vector<string> RelationStatements(CatalogBackend &catalog, const string &vcat, const string &vname, const string &form,
                                  const string &phys, const string &view_sql, const string &rls,
                                  const vector<std::pair<string, string>> &columns, const string &comment,
                                  const string &returns, const string &origin = string(), const string &pk = string(),
                                  const case_insensitive_map_t<int8_t> &nullable_marks_p = {}, bool pk_carried = false,
                                  const string &alias_types = string(), const string &enum_types = string(),
                                  optional_ptr<const string> query = nullptr,
                                  optional_ptr<const string> on_insert = nullptr,
                                  optional_ptr<const string> on_update = nullptr) {
	vector<string> statements;
	auto nullable_marks = nullable_marks_p; // spec 194: a declared result's NOT NULL columns join them below
	// spec 172: what a write sets by itself, as written (given) or as stored (kept) - judged against this definition
	for (auto verb : {"insert", "update"}) {
		auto given = string(verb) == "insert" ? on_insert : on_update;
		string text;
		if (given) {
			text = *given;
		} else if (!catalog.FunctionMode()) {
			auto stored = catalog.Query("SELECT \"column\", \"expr\" FROM " + catalog.Tbl("relation_write_values") +
			                            " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
			                            " AND \"verb\" = " + Lit(verb) + " ORDER BY \"pos\"");
			text = WriteValuesText(acl_detail::DeclaredListFrom(*stored));
		}
		auto items =
		    ReadWriteValues(text, string(verb) == "insert" ? "ON INSERT" : "ON UPDATE", string(verb) == "update");
		if (!given && (on_insert || on_update)) {
			continue; // kept as stored: a change of the other verb's is not a change of what this one reads
		}
		RequireWriteValues(catalog, vname, form, phys, columns, verb, items);
		if (!given) {
			continue; // kept as stored, judged against the definition this write gives it
		}
		statements.push_back("DELETE FROM " + catalog.Tbl("relation_write_values") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"vname\" = " + Lit(vname) + " AND \"verb\" = " + Lit(verb));
		idx_t pos = 0;
		for (auto &item : items) {
			statements.push_back("INSERT INTO " + catalog.Tbl("relation_write_values") + " VALUES (" + Lit(vcat) +
			                     ", " + Lit(vname) + ", " + Lit(verb) + ", " + std::to_string(pos++) + ", " +
			                     Lit(item.first) + ", " + Lit(item.second) + ")");
		}
	}
	auto created_by =
	    CreatedByLit(catalog, "relations", " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
	// spec 169: a principal's view keeps its query (what its readers read) across a write that leaves its SQL as it is
	// - a comment, its types, an operator's re-declaration of the same text - and loses it when its SQL changes (an
	// operator's ALTER ... SET AS other text: the view is then the operator's); a principal's own CREATE gives it
	string query_lit = "NULL";
	if (query) {
		query_lit = query->empty() ? string("NULL") : Lit(*query);
	} else if (!catalog.FunctionMode() && form == "view") {
		auto kept = catalog.Query("SELECT \"query\", \"view_sql\" FROM " + catalog.Tbl("relations") +
		                          " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		if (kept->RowCount() > 0) {
			auto stored = kept->Collection().GetValue(0, 0);
			auto stored_sql = kept->Collection().GetValue(1, 0);
			if (!stored.IsNull() && !stored_sql.IsNull() && stored_sql.ToString() == view_sql) {
				query_lit = Lit(stored.ToString());
			}
		}
	}
	statements.push_back("DELETE FROM " + catalog.Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	                     " AND \"vname\" = " + Lit(vname));
	statements.push_back("DELETE FROM " + catalog.Tbl("relation_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	                     " AND \"vname\" = " + Lit(vname));
	// a predicate is checked where it is written, not where it is used (spec 021): a predicate that
	// cannot bind against its own object is a mistake, and it only ever surfaced for whoever queried
	bool checked = false;
	if (!rls.empty()) {
		auto source = form == "view" ? "(" + view_sql + ")" : NamePath::KeyToSql(phys);
		auto error = catalog.PredicateError(source, rls, &checked);
		if (!error.empty()) {
			throw InvalidInputException("acl: the predicate of \"%s\" does not bind against it: %s", vname, error);
		}
	}
	// the comment is read by the caller BEFORE the delete above and carried through: a definition
	// change is not a reason to lose an operator's documentation
	statements.push_back(
	    "INSERT INTO " + catalog.Tbl("relations") +
	    "(\"vcat\", \"vname\", \"form\", \"phys\", \"view_sql\", \"rls\", \"comment\", \"origin\","
	    " \"rls_checked\", \"alias_types\", \"enum_types\", \"created_by\", \"created_roles\", \"query\")"
	    " VALUES (" +
	    Lit(vcat) + ", " + Lit(vname) + ", " + Lit(form) + ", " + Lit(phys) + ", " + Lit(view_sql) + ", " + Lit(rls) +
	    ", " + (comment.empty() ? string("NULL") : Lit(comment)) + ", " +
	    (origin.empty() ? string("NULL") : Lit(origin)) + ", " + (rls.empty() ? "NULL" : (checked ? "true" : "false")) +
	    ", " + (alias_types.empty() ? string("NULL") : Lit(alias_types)) + ", " +
	    (enum_types.empty() ? string("NULL") : Lit(enum_types)) + ", " + created_by + ", " + query_lit + ")");
	// spec 099: the source's types, probed here so the read can cast them without looking
	for (auto &statement : catalog.TypeFactStatements(vcat, vname, form, phys, view_sql)) {
		statements.push_back(statement);
	}
	// spec 194: a declared result, read before its NOT NULL marks are used - refused here when it does not read
	vector<std::pair<string, string>> declared;
	if (!returns.empty()) {
		declared = CatalogBackend::DeclaredResult(returns, &nullable_marks);
	}
	idx_t pos = 0;
	for (auto &column : columns) {
		auto mark = nullable_marks.find(column.first);
		string nullable = mark == nullable_marks.end() ? "NULL" : (mark->second ? "true" : "false");
		// spec 158 stage 2: the star item has no name
		statements.push_back("INSERT INTO " + catalog.Tbl("relation_columns") +
		                     "(\"vcat\", \"vname\", \"pos\", \"name\", \"expr\", \"nullable\") VALUES (" + Lit(vcat) +
		                     ", " + Lit(vname) + ", " + std::to_string(pos++) + ", " +
		                     (acl_detail::IsStarItem(column) ? string("NULL") : Lit(column.first)) + ", " +
		                     Lit(column.second) + ", " + nullable + ")");
	}
	// the object's column schema (spec 010): a view has no physical row and no declared projection,
	// so bind its SQL once, here on the write path; anything else keeps the projected names
	vector<std::pair<string, string>> schema;
	bool derived = false;
	if (!returns.empty()) {
		schema = std::move(declared); // declared: never probed
	} else if (form == "view") {
		derived = catalog.ProbeSchema(view_sql, false, {}, schema);
	} else if ((form == "subquery" || form == "alias") && !phys.empty() && !columns.empty()) {
		// A projection is what the role sees, and a computed or masked column (`total = amount * 2`,
		// `ssn = NULL`) has no physical column to read a type from - so bind the projection once, here
		// on the write path, exactly as a view's SQL is bound (spec 010). Without this the column is
		// readable but typeless, and metadata cannot describe it (spec 010 part 3).
		// spec 148: a stored list (re-read by an ALTER of another field) is pasted only when each is one expression
		auto source = NamePath::KeyToSql(phys);
		derived = acl_detail::StoredListOk(*catalog.Db(), columns) &&
		          catalog.ProbeSchema(acl_detail::ObjectListSelect(columns, " FROM " + source), false, {}, schema);
		if (!derived) {
			schema.clear();
			for (auto &column : columns) {
				if (!acl_detail::IsStarItem(column)) {
					schema.emplace_back(column.first, string()); // the probe could not bind: names only
				}
			}
			// spec 158 stage 2: a star's columns are known only from a probe - the names kept are re-derived at the
			// next ANALYZE and compared by the check, as a probed schema is
			derived = acl_detail::HoldsStar(columns);
		}
	} else {
		for (auto &column : columns) {
			schema.emplace_back(column.first, string()); // type filled from the physical catalog on read
		}
	}
	for (auto &statement : catalog.ColumnSchemaStatements(vcat, vname, "relation", schema, derived, nullable_marks)) {
		statements.push_back(statement);
	}
	// the declared key (spec 048): validated against the names this very write establishes - the
	// projection, the declared/probed schema, or (for a bare alias) the source probed here for the
	// validation alone, storing nothing. A source that does not bind stays uncheckable, and the key
	// is then accepted the way an uncheckable predicate is.
	vector<string> known;
	for (auto &column : columns) {
		if (!acl_detail::IsStarItem(column)) {
			known.push_back(StringUtil::Lower(column.first));
		}
	}
	for (auto &entry : schema) {
		known.push_back(StringUtil::Lower(entry.first));
	}
	if (known.empty() && !pk.empty() && !phys.empty()) {
		vector<std::pair<string, string>> probed;
		if (catalog.ProbeSchema("SELECT * FROM " + NamePath::KeyToSql(phys), false, {}, probed)) {
			for (auto &entry : probed) {
				known.push_back(StringUtil::Lower(entry.first));
			}
		}
	}
	// spec 158 stage 2: a column a star's REPLACE computes is a computed column to a key, as a named expression is
	auto key_columns = columns;
	for (auto &column : columns) {
		if (acl_detail::IsStarItem(column)) {
			for (auto &replaced : ReadStarParts(column.second).replaced) {
				key_columns.push_back(replaced);
			}
		}
	}
	for (auto &statement :
	     catalog.KeyStatements(vcat, vname, "relation", pk, known, nullable_marks, &key_columns, pk_carried)) {
		statements.push_back(statement);
	}
	return statements;
}

using ReadFn = std::function<unique_ptr<QueryResult>(const string &)>;

namespace {

//! spec 220: the roles holding rows a statement's WHERE names in one grant table, read inside the write
void RolesIn(CatalogBackend &catalog, const ReadFn &read, const char *table, const string &where,
             vector<CatalogBackend::PolicyChange> &changes, const string &vcat) {
	auto roles = read("SELECT DISTINCT \"role\" FROM " + catalog.Tbl(table) + where);
	ResultRows rows(*roles);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto role = rows.GetValue(0, row).ToString();
		bool listed = false;
		for (auto &change : changes) {
			listed = listed || (change.kind == "role" && change.vname == role);
		}
		if (!listed) {
			changes.push_back({vcat, role, "role"});
		}
	}
}

} // namespace

//! The physical name a live schema alias gives `vname` (the longest alias path that holds it, its physical path and the
//! rest of the name), '' when no alias reaches it
string AliasPhysAt(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname) {
	auto alias = read("SELECT s.\"path\", s.\"phys_path\" FROM " + catalog.Tbl("schemas") +
	                  " s WHERE s.\"vcat\" = " + Lit(vcat) + " AND s.\"phys_path\" IS NOT NULL AND " +
	                  KeyPrefixSql(Lit(vname), "s.\"path\"") + " ORDER BY length(s.\"path\") DESC LIMIT 1");
	if (alias->RowCount() == 0) {
		return string();
	}
	ResultRows row(*alias);
	auto path = row.GetValue(0, 0).ToString();
	return NamePath::JoinKeys(row.GetValue(1, 0).ToString(), vname.substr(path.size() + 1));
}

//! spec 170: the physical object a live schema alias reaches under `vname`, '' when none does or it does not bind
string AliasObjectAt(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname) {
	auto phys = AliasPhysAt(catalog, read, vcat, vname);
	if (phys.empty()) {
		return phys;
	}
	auto instance = catalog.Db();
	ProbeConnection con(*instance);
	return con.Query("SELECT * FROM " + NamePath::KeyToSql(phys) + " WHERE false")->HasError() ? string() : phys;
}

//! Whether a relation's grant rows (keyed by name) are a function's too - the row cannot tell them apart, so they stay
bool SameNamedFunction(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname) {
	return read("SELECT 1 FROM " + catalog.Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
	            " AND \"vname\" = " + Lit(vname) + " LIMIT 1")
	           ->RowCount() > 0;
}

//! spec 170: the roles whose object grants on `vname` a live schema alias's object of that name would take over once
//! the relation goes. A grant row is keyed by name and cannot say which of the two it was written for: kept, it hands
//! the relation's caps, versions and columns to the alias's object; deleted, it takes the alias's object's COLUMNS and
//! MASK away. Neither is for a drop to decide
vector<string> GrantsAnAliasTakesOver(CatalogBackend &catalog, const ReadFn &read, const string &vcat,
                                      const string &vname) {
	vector<string> roles;
	auto alias = read("SELECT 1 FROM " + catalog.Tbl("schemas") + " s WHERE s.\"vcat\" = " + Lit(vcat) +
	                  " AND s.\"phys_path\" IS NOT NULL AND " + KeyPrefixSql(Lit(vname), "s.\"path\"") + " LIMIT 1");
	if (alias->RowCount() == 0) {
		return roles;
	}
	auto grants = read("SELECT DISTINCT \"role\" FROM " + catalog.Tbl("role_object_caps") +
	                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " ORDER BY 1");
	ResultRows rows(*grants);
	for (idx_t i = 0; i < rows.Count(); i++) {
		roles.push_back(rows.GetValue(0, i).ToString());
	}
	return roles;
}

void RequireNoGrantTakenOver(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname) {
	auto roles = GrantsAnAliasTakesOver(catalog, read, vcat, vname);
	if (!roles.empty()) {
		throw BinderException("acl admin: \"%s.%s\" holds object grants (role %s) that the live schema alias's "
		                      "object of that name would take over once it goes - revoke them first "
		                      "(REVOKE TABLE %s FROM ROLE <role>), drop it, then grant the alias's object "
		                      "what it should read",
		                      vcat, vname, StringUtil::Join(roles, ", "),
		                      NamePath::KeyToGrammar(NamePath::JoinKeys(vcat, vname)));
	}
}

//! spec 158 stage 2: where a list holding a star is written over a source that binds here, it must bind over it and
//! read no name twice (the read refuses both: a duplicate is suffixed in a subquery, `ssn_1`, where a grant's test and
//! masks name only the first)
void RequireStarListReads(CatalogBackend &catalog, const string &vname, const string &phys,
                          const vector<std::pair<string, string>> &columns) {
	if (!acl_detail::HoldsStar(columns) || phys.empty()) {
		return;
	}
	string error;
	auto twice = catalog.DuplicateName(NamePath::KeyToSql(phys), columns, &error);
	if (!twice.empty()) {
		throw InvalidInputException("acl: the column list of \"%s\" reads \"%s\" twice - EXCLUDE it from the star or "
		                            "name the other column otherwise",
		                            vname, twice);
	}
	if (!error.empty()) {
		throw InvalidInputException("acl: the column list of \"%s\" does not bind over \"%s\": %s", vname, phys, error);
	}
}

//! An object's own list as stored, in its order (read by `DeclaredListFrom`)
string DeclaredListSql(CatalogBackend &catalog, const string &vcat, const string &vname) {
	return "SELECT \"name\", \"expr\" FROM " + catalog.Tbl("relation_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	       " AND \"vname\" = " + Lit(vname) + " ORDER BY \"pos\"";
}

//! The relation a grant is on, read once for every check of the grant (spec 234)
struct GrantedRelation {
	bool exists = false;
	string form;
	string source;                     // what a probe reads: the physical name, or the view's query in parentheses
	acl_detail::DeclaredList declared; // its own list
	bool binds = false;                // a check has bound the source already: the next one does not ask again
};

GrantedRelation ReadGrantedRelation(CatalogBackend &catalog, const ReadFn &read, const string &vcat,
                                    const string &vname) {
	GrantedRelation relation;
	auto shape = read("SELECT \"form\", \"phys\", \"view_sql\" FROM " + catalog.Tbl("relations") +
	                  " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
	if (shape->RowCount() == 0) {
		return relation;
	}
	auto text = [&](idx_t column) {
		auto value = shape->Collection().GetValue(column, 0);
		return value.IsNull() ? string() : value.ToString();
	};
	relation.exists = true;
	relation.form = text(0);
	relation.source = relation.form == "view" ? "(" + text(2) + ")" : NamePath::KeyToSql(text(1));
	relation.declared = acl_detail::DeclaredListFrom(*read(DeclaredListSql(catalog, vcat, vname)));
	return relation;
}

//! The types of the columns an object exposes (what a grant's mask is cast to, spec 158): its declared projection,
//! or the source's own columns. Empty when it does not bind here - the read path decides then.
vector<std::pair<string, LogicalType>> ExposedTypes(CatalogBackend &catalog, const string &source,
                                                    const acl_detail::DeclaredList &declared) {
	vector<std::pair<string, LogicalType>> types;
	if (!acl_detail::StoredListOk(*catalog.Db(), declared)) {
		return types; // spec 148: not pasted - unknown here, the read refuses it
	}
	catalog.ProbeTypes(acl_detail::ObjectListSelect(declared, " FROM " + source), types);
	return types;
}

//! An object grant's COLUMNS and MASK as its row stores them (spec 158)
struct NormalisedGrant {
	string columns;
	string masks;
};

//! A grant hides and masks; naming, computing and ordering belong to the virtual catalog (spec 037, 158). So a grant's
//! COLUMNS may only name columns the object exposes - in the object's spelling and order, whatever it was written in -
//! and a MASK only a column it shows, its expression cast to that column's type (a mask never changes what a column
//! is). An object this cannot be judged against (not written yet, or a source that does not bind here) keeps the
//! grant as written; the read path still refuses what does not apply.
NormalisedGrant NormaliseObjectGrant(CatalogBackend &catalog, const ReadFn &read, const string &vcat,
                                     const string &vname, GrantedRelation &relation, const string &columns,
                                     const string &masks) {
	auto test = ReadColumnTest(columns);
	auto mask_items = ReadMasks(masks);
	NormalisedGrant out;
	auto stored = [&]() {
		out.columns = ColumnTestText(test);
		out.masks = MasksText(mask_items);
		return out;
	};
	if (test.All() && mask_items.empty()) {
		return stored();
	}
	// the object's columns and their types: a relation's (its list, else its source's), a table function's declared or
	// probed result, or - a table under a live schema alias - its physical table's; `probe` is the object's read, a
	// grant over which must bind (a relation's is probed with its projection below, CheckGrantProjection)
	vector<string> exposed;
	vector<std::pair<string, LogicalType>> types;
	vector<string> type_texts; // a table function's declared result types, as written (`types` then names only)
	string probe;
	if (relation.exists) {
		auto &source = relation.source;
		auto &declared = relation.declared;
		if (source.empty()) {
			return stored();
		}
		if (!declared.empty() && relation.form != "view") {
			// spec 158 review: over an object's own list a mask reads those columns by name (it is substituted onto
			// the object's expressions; a subquery, a star or a field path would read the physical row)
			for (auto &mask : mask_items) {
				string why;
				if (!acl_detail::MaskReadsColumnsPlainly(mask.second, why)) {
					throw InvalidInputException("acl: the grant on \"%s\" masks \"%s\": %s", vname, mask.first, why);
				}
			}
		}
		if (!mask_items.empty()) {
			types = ExposedTypes(catalog, source, declared);
			relation.binds = relation.binds || !types.empty();
		}
		if (!types.empty() && (declared.empty() || acl_detail::HoldsStar(declared))) {
			for (auto &type : types) {
				exposed.push_back(type.first); // the types' probe answers the names too
			}
		} else if (!catalog.ExposedColumns(source, declared, exposed)) {
			return stored();
		}
	} else {
		auto function =
		    read("SELECT \"name\", \"type\" FROM " + catalog.Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
		         " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'table' ORDER BY \"pos\"");
		ResultRows function_rows(*function);
		if (function_rows.Count() > 0) {
			vector<string> items;
			for (idx_t i = 0; i < function_rows.Count(); i++) {
				auto name = function_rows.GetValue(0, i).ToString();
				auto type_text = function_rows.GetValue(1, i);
				if (type_text.IsNull()) {
					return stored(); // a result not typed here: the read decides
				}
				exposed.push_back(name);
				types.emplace_back(name, LogicalType::VARCHAR);
				type_texts.push_back(type_text.ToString());
				items.push_back("NULL::" + type_text.ToString() + " AS " + acl_detail::Ident(name));
			}
			probe = "SELECT " + StringUtil::Join(items, ", ");
		} else {
			// a table under a live schema alias: the longest alias path the name continues
			auto alias = read("SELECT \"path\", \"phys_path\" FROM " + catalog.Tbl("schemas") + " WHERE \"vcat\" = " +
			                  Lit(vcat) + " AND \"phys_path\" IS NOT NULL AND substr(" + Lit(vname) +
			                  ", 1, length(\"path\") + 1) = \"path\" || '.' ORDER BY length(\"path\") DESC LIMIT 1");
			ResultRows alias_rows(*alias);
			if (alias_rows.Count() == 0) {
				return stored();
			}
			auto path = alias_rows.GetValue(0, 0).ToString();
			auto source = NamePath::KeyToSql(
			    NamePath::JoinKeys(alias_rows.GetValue(1, 0).ToString(), vname.substr(path.size() + 1)));
			if (!catalog.ExposedColumns(source, {}, exposed)) {
				return stored();
			}
			catalog.ProbeTypes("SELECT * FROM " + source, types);
			probe = "SELECT * FROM " + source;
		}
	}
	auto spelled = [&](const string &name) {
		for (auto &column : exposed) {
			if (StringUtil::CIEquals(column, name)) {
				return column; // the object's spelling: one column, whatever case the grant wrote
			}
		}
		throw InvalidInputException(
		    "acl: the grant on \"%s\" lists \"%s\", which the object does not have - a grant may hide or mask a "
		    "column, but naming, computing and ordering belong to the virtual catalog (spec 037)",
		    vname, name);
	};
	vector<string> names;
	for (auto &column : exposed) {
		if (test.Names(column)) {
			names.push_back(column); // in the object's order
		}
	}
	for (auto &name : test.names) {
		spelled(name);
	}
	test.names = names;
	if (!mask_items.empty()) {
		for (auto &mask : mask_items) {
			mask.first = spelled(mask.first);
			if (!test.Admits(mask.first)) {
				throw InvalidInputException("acl: the grant on \"%s\" masks \"%s\", which its COLUMNS do not show",
				                            vname, mask.first);
			}
			for (auto &type : types) {
				if (!StringUtil::CIEquals(type.first, mask.first)) {
					continue;
				}
				// cast to the column's type, once (a stored mask written again keeps its cast)
				auto at = NumericCast<idx_t>(&type - &types[0]);
				auto cast_to = type_texts.empty() ? type.second.ToString() : type_texts[at];
				auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(mask.second);
				// the type as duckdb prints a parsed one (`DECIMAL(18, 3)`), both sides alike - a re-grant, an ANALYZE
				// or a repair writes the stored mask back unchanged
				auto printed = [](const string &type) {
					auto cast = Parser(ParserOptions::Builtin()).ParseExpressionList("CAST(NULL AS " + type + ")");
					return cast.size() == 1 && cast[0]->GetExpressionClass() == ExpressionClass::CAST
					           ? cast[0]->Cast<CastExpression>().TargetType().ToString()
					           : type;
				};
				bool cast = parsed.size() == 1 && parsed[0]->GetExpressionClass() == ExpressionClass::CAST &&
				            parsed[0]->Cast<CastExpression>().TargetType().ToString() == printed(cast_to);
				if (!cast) {
					mask.second = "CAST(" + mask.second + " AS " + cast_to + ")"; // one expression as duckdb prints it
				}
				break;
			}
		}
	}
	if (!probe.empty()) {
		// spec 158: the grant over the object's read binds - a mask that does not is refused where it is written
		acl_detail::RoleColumns granted;
		granted.test = test;
		granted.masks = mask_items;
		auto instance = catalog.Db();
		ProbeConnection con(*instance);
		auto bound = con.Query("SELECT * FROM (" + GrantOverSql(granted, probe) + ") WHERE false");
		if (bound->HasError()) {
			throw InvalidInputException("acl: the projection of the grant on \"%s\" does not bind against it: %s",
			                            vname, bound->GetError());
		}
	}
	return stored();
}

//! Whether a grant's projection binds over its object (spec 026, 158): refused on the write path (`strict`), only a
//! fact not true yet for `acl_refresh_schema` (spec 027); nothing is stored per grant
void CheckGrantProjection(CatalogBackend &catalog, const string &vname, const GrantedRelation &relation,
                          const string &columns, const string &masks, bool strict,
                          vector<std::pair<string, string>> *probed_out = nullptr) {
	if (columns.empty() && masks.empty()) {
		return;
	}
	if (!relation.exists || relation.source.empty()) {
		return;
	}
	// What the role actually gets is the two levels folded together, the way the resolver folds them:
	// a grant's *expression* is evaluated over the physical row, while a bare name in it refers to the
	// object's own column - which a rename may have moved.
	auto own = relation.form == "view" ? acl_detail::DeclaredList() : relation.declared;
	vector<std::pair<string, string>> derived;
	bool probed = false;
	acl_detail::RoleColumns granted;
	granted.test = ReadColumnTest(columns);
	granted.masks = ReadMasks(masks);
	auto error = catalog.ProjectionSchema(relation.source, granted, own, derived, &probed, relation.binds);
	if (!error.empty() || !probed) {
		if (!strict) {
			return; // the object still cannot judge it; leave what an earlier probe found in place
		}
		if (!probed) {
			return; // accepted unprobed, exactly as spec 026 wrote it
		}
		if (StringUtil::Contains(error, "resulted in an empty set of columns")) {
			// spec 170: said in the grant's words, not as the COLUMNS selector duckdb was handed
			throw InvalidInputException("acl: the grant's COLUMNS leaves no column of \"%s\" - a grant shows at least "
			                            "one (REVOKE it to take the object away)",
			                            vname);
		}
		throw InvalidInputException("acl: the projection of the grant on \"%s\" does not bind against it: %s", vname,
		                            error);
	}
	if (probed_out) {
		*probed_out = derived; // spec 122: what the role would read, for a check
	}
	// spec 158: a grant names and types no column of its own (a mask keeps its column's type) - what the role reads is
	// the object's columns its test admits, which the listings read from the object; nothing is kept per grant
}

} // namespace

namespace {

//! A virtual object may not take a metadata surface's name: the surface wins when the name is
//! written, so the object would be listed and unreachable (spec 010 part 3).
void RequireNotReserved(const string &vname) {
	if (MetadataSurfaceOf(vname)) {
		throw BinderException("acl admin: \"%s\" is a metadata surface, so it cannot name a virtual object - a "
		                      "principal's query resolves that name to the catalog listing",
		                      vname);
	}
}

//! The policy catalog's own tables - what no definition may read or write (spec 117 review)
const char *const POLICY_TABLES[] = {"meta",
                                     "catalogs",
                                     "relations",
                                     "relation_columns",
                                     "relation_write_values",
                                     "relation_types",
                                     "functions",
                                     "roles",
                                     "role_claims",
                                     "role_catalogs",
                                     "role_object_caps",
                                     "function_categories",
                                     "function_category_members",
                                     "function_grants",
                                     "issuers",
                                     "clients",
                                     "admins",
                                     "platform_grants",
                                     "role_mappings",
                                     "object_columns",
                                     "schemas",
                                     "role_schemas",
                                     "schema_dropped",
                                     "references",
                                     "reference_columns",
                                     "keys",
                                     "resource_groups",
                                     "role_resource_groups",
                                     "role_act_for",
                                     "role_doors",
                                     "cluster_items",
                                     "cluster_deps",
                                     "column_comments",
                                     "policy_changes",
                                     "policy_sets",
                                     "policy_set_items",
                                     "source_cache_reset"};

bool IsPolicyTable(const string &name) {
	for (auto table : POLICY_TABLES) {
		if (StringUtil::CIEquals(name, table)) {
			return true;
		}
	}
	return false;
}

//! The node's default database and schema, where a short name lands
void DefaultPath(CatalogBackend &catalog, string &database, string &schema) {
	database = "memory";
	schema = "main";
	try {
		auto instance = catalog.Db();
		Connection con(*instance);
		auto result = con.Query("SELECT current_database(), current_schema()");
		if (!result->HasError() && result->RowCount() == 1) {
			database = result->Collection().GetValue(0, 0).ToString();
			schema = result->Collection().GetValue(1, 0).ToString();
		}
	} catch (std::exception &) { // NOLINT: the defaults stand
	}
}

//! A physical name (parts) that IS the policy store - its schema (a schema alias's target) or one of its
//! tables - under ANY reading the binder may give it (spec 117 review D3: `store.admins` is the policy's
//! admins when the policy lives in `store.main`): `<db>.<schema>.<t>`, `<db>.<t>` (the database's default
//! schema `main`), `<schema>.<t>` (in the default database), `<t>` (in the default database and schema).
//! Over-reading refuses a definition, never admits one.
bool NamesPolicyStore(CatalogBackend &catalog, const string &policy_db, const string &policy_schema,
                      const vector<string> &parts, bool schema_path) {
	string default_db, default_schema;
	DefaultPath(catalog, default_db, default_schema);
	auto is = [](const string &a, const string &b) {
		return StringUtil::CIEquals(a, b);
	};
	bool db_main = is(policy_schema, "main");
	if (schema_path) {
		// a schema alias / expansion reaches everything below its target: refuse a target that is the policy
		// store's schema, anything below it, or the database that holds it (spec 117 verification - an
		// alias to the whole database reached `<db>.<schema>.<table>` through a nested path)
		// <db> (whatever schema the policy is in) | <db>.<schema>[.…] | <schema>[.…] (in the default db)
		if (parts.empty()) {
			return false;
		}
		if (is(parts[0], policy_db) && (parts.size() == 1 || is(parts[1], policy_schema))) {
			return true;
		}
		return is(parts[0], policy_schema) && is(default_db, policy_db);
	}
	if (parts.empty() || !IsPolicyTable(parts.back())) {
		return false;
	}
	if (parts.size() >= 3) {
		return is(parts[parts.size() - 3], policy_db) && is(parts[parts.size() - 2], policy_schema);
	}
	if (parts.size() == 2) {
		return (is(parts[0], policy_db) && db_main) || (is(parts[0], policy_schema) && is(default_db, policy_db));
	}
	return is(default_db, policy_db) && is(default_schema, policy_schema);
}

//! The database a load, a check or an export keeps its copy of the policy in (spec 234)
bool InWorkingCopy(CatalogBackend &catalog, const string &database) {
	auto instance = catalog.Db();
	auto store = instance ? PolicyStore::Of(*instance) : nullptr;
	return store && store->IsWorkingCopy(database);
}

//! This store - and, on a load's copy (spec 234), the store it is a copy of
bool NamesPolicyStore(CatalogBackend &catalog, const vector<string> &parts, bool schema_path) {
	if (!parts.empty() && InWorkingCopy(catalog, parts[0])) {
		return true; // spec 264: what a load holds of the policy is the policy
	}
	return NamesPolicyStore(catalog, catalog.db_name, catalog.schema, parts, schema_path) ||
	       (!catalog.origin_db_name.empty() &&
	        NamesPolicyStore(catalog, catalog.origin_db_name, catalog.origin_schema, parts, schema_path));
}

bool TextNamesPolicyStore(const CatalogBackend &catalog, const string &text, const string &qualifier);

//! The text names a table of the policy store: `<schema>.<table>` with a policy table, any quoting, any
//! spacing - the fallback where a body cannot be bound, and the check of an expression (a mask, an RLS)
bool TextNamesPolicyStore(const CatalogBackend &catalog, const string &text) {
	// `<schema>.<table>`, and `<db>.<table>` where the policy lives in the database's main schema
	auto names = [&](const string &policy_db, const string &policy_schema) {
		return TextNamesPolicyStore(catalog, text, policy_schema) ||
		       (StringUtil::CIEquals(policy_schema, "main") && TextNamesPolicyStore(catalog, text, policy_db));
	};
	return names(catalog.db_name, catalog.schema) ||
	       (!catalog.origin_db_name.empty() && names(catalog.origin_db_name, catalog.origin_schema));
}

bool TextNamesPolicyStore(const CatalogBackend &catalog, const string &text, const string &qualifier) {
	auto folded = StringUtil::Lower(text);
	auto schema = StringUtil::Lower(qualifier);
	for (idx_t at = folded.find(schema); at != string::npos; at = folded.find(schema, at + 1)) {
		if (at > 0 && (IsWordChar(folded[at - 1]))) {
			continue;
		}
		idx_t pos = at + schema.size();
		if (pos < folded.size() && folded[pos] == '"') {
			pos++;
		}
		while (pos < folded.size() && StringUtil::CharacterIsSpace(folded[pos])) {
			pos++;
		}
		if (pos >= folded.size() || folded[pos] != '.') {
			continue;
		}
		pos++;
		while (pos < folded.size() && (StringUtil::CharacterIsSpace(folded[pos]) || folded[pos] == '"')) {
			pos++;
		}
		auto start = pos;
		while (pos < folded.size() && IsWordChar(folded[pos])) {
			pos++;
		}
		if (IsPolicyTable(folded.substr(start, pos - start))) {
			return true;
		}
	}
	return false;
}

//! spec 194: a table reference as duckdb prints it (`"a"."b" AS x`, what GetTableNames answers) read back by duckdb's
//! parser - its name's parts; none when it is not one table reference
vector<string> PrintedTableParts(const string &printed) {
	vector<string> parts;
	Parser parser(ParserOptions::Builtin());
	try {
		parser.ParseQuery("SELECT * FROM " + printed);
	} catch (std::exception &) {
		return parts;
	}
	if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
		return parts;
	}
	auto &node = parser.statements[0]->Cast<SelectStatement>().node;
	if (!node || node->type != QueryNodeType::SELECT_NODE) {
		return parts;
	}
	auto &from = node->Cast<SelectNode>().from_table;
	if (!from || from->type != TableReferenceType::BASE_TABLE) {
		return parts;
	}
	for (auto &part : from->Cast<BaseTableRef>().GetQualifiedName().Path()) {
		parts.push_back(part.GetIdentifierName());
	}
	return parts;
}

[[noreturn]] void RefusePolicyStore(const char *what) {
	throw BinderException("acl admin: %s reads the policy store itself - a definition never names the policy "
	                      "catalog's own tables (its administration would be anyone's who reads or writes the "
	                      "object)",
	                      what);
}

//! spec 117 review: no definition reads or writes the policy store - a virtual table over `admins` let a
//! policy (or a catalog's manage) holder insert itself a passthrough row. A physical name is judged by its
//! parts; a SQL body by the tables it binds to (query_table included), or by its text where it does not bind.
void RequireNotPolicyStore(CatalogBackend &catalog, const char *what, const string &phys_key, bool schema_path,
                           const string &body = string(), bool expression = false,
                           const vector<string> &param_types = {}) {
	if (!phys_key.empty()) {
		NamePath path;
		string error;
		auto parts = NamePath::TryFromKey(phys_key, path, error) ? path.Parts() : vector<string> {phys_key};
		if (NamesPolicyStore(catalog, parts, schema_path)) {
			RefusePolicyStore(what);
		}
	}
	if (body.empty()) {
		return;
	}
	if (TextNamesPolicyStore(catalog, body)) {
		RefusePolicyStore(what);
	}
	try {
		auto options = ParserOptions::Builtin();
		auto baked = BakeTemplateForProbe(body, options, expression, param_types);
		auto probe = expression ? "SELECT (" + baked + ") AS \"value\"" : baked;
		auto instance = catalog.Db();
		ProbeConnection con(*instance);
		for (auto &written : con.GetTableNames(probe, true)) {
			// the binder answers a reference as duckdb prints it (`store.acl.admins AS a`): read back by its parser
			// (spec 194), so a quoted part holding ` as ` or a dot is the part it is
			if (NamesPolicyStore(catalog, PrintedTableParts(written), false)) {
				RefusePolicyStore(what);
			}
		}
	} catch (BinderException &ex) {
		if (StringUtil::Contains(ex.what(), "reads the policy store itself")) {
			throw;
		}
	} catch (std::exception &) { // NOLINT: a body that does not bind is judged by its text (above)
	}
	// spec 138: each name the body writes, by the entry it resolves to - whatever the policy's schema (the two-part
	// branch above reads `main` only: a policy catalog in Postgres' `public` is reached by `<db>.admins`)
	vector<vector<string>> references;
	try {
		BodyReferences(body, expression, references);
	} catch (std::exception &) { // NOLINT: a body that does not parse is judged by its text (above)
	}
	for (auto &reference : references) {
		vector<string> entry;
		try {
			entry = ResolvedReference(*catalog.Db(), reference);
		} catch (std::exception &) { // NOLINT: an ambiguous name binds to nothing - the read fails
			continue;
		}
		if (entry.size() == 3 &&
		    ((StringUtil::CIEquals(entry[0], catalog.db_name) && StringUtil::CIEquals(entry[1], catalog.schema)) ||
		     InWorkingCopy(catalog, entry[0]))) {
			RefusePolicyStore(what);
		}
	}
}

//! An RLS predicate and a column list (masks, computed columns) of a definition or a grant
void RequirePolicyFreeExpressions(CatalogBackend &catalog, const char *what, const string &rls,
                                  const vector<std::pair<string, string>> &columns) {
	RequireOneExpression(what, rls);
	for (auto &column : columns) {
		RequireOneExpression(what, column.second);
	}
	if (!rls.empty()) {
		RequireNotPolicyStore(catalog, what, string(), false, rls, true);
	}
	for (auto &column : columns) {
		if (!column.second.empty()) {
			RequireNotPolicyStore(catalog, what, string(), false, column.second, true);
		}
	}
}

} // namespace

void PolicyStore::CatalogAddRelation(const string &vcat, const string &vname, const string &form_p, const string &phys,
                                     const string &view_sql, const string &rls,
                                     const vector<std::pair<string, string>> &columns_p, const string &returns,
                                     const string &pk, const case_insensitive_map_t<int8_t> &nullable_marks,
                                     optional_ptr<const string> on_insert, optional_ptr<const string> on_update) {
	RequireCatalog(catalog, "acl_add_relation");
	RequireNotReserved(vname);
	RequireNotPolicyStore(*catalog, "the relation", phys, false, view_sql);
	RequirePolicyFreeExpressions(*catalog, "the relation's RLS or column list", rls, columns_p);
	auto columns = columns_p;
	auto form = form_p;
	bool existed = false;
	// spec 220: the object's own rows only (RelationStatements: relations, its columns, types, keys, write values)
	vector<CatalogBackend::PolicyChange> changes {{vcat, vname}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto existing = read("SELECT \"comment\", \"alias_types\", \"enum_types\" FROM " + catalog->Tbl("relations") +
		                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		existed = existing->RowCount() > 0;
		// the comment and the type policy (spec 099) are the operator's, kept across a redeclaration
		string comment, alias_types, enum_types;
		if (existing->RowCount() > 0) {
			ResultRows kept(*existing);
			comment = kept.GetValue(0, 0).IsNull() ? string() : kept.GetValue(0, 0).ToString();
			alias_types = kept.GetValue(1, 0).IsNull() ? string() : kept.GetValue(1, 0).ToString();
			enum_types = kept.GetValue(2, 0).IsNull() ? string() : kept.GetValue(2, 0).ToString();
		}
		// a replace that states no key keeps the one declared before, exactly as the comment is kept: a
		// redeclaration is not a reason to lose it. It lapses only when the new shape no longer supports
		// it; removing one on purpose is ALTER ... DROP PRIMARY KEY (spec 048).
		string kept_pk = pk;
		bool pk_carried = false;
		if (pk.empty()) {
			auto keyed = read("SELECT \"column\" FROM " + catalog->Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'relation' ORDER BY \"pos\"");
			ResultRows keyed_rows(*keyed);
			vector<string> parts;
			for (idx_t row = 0; row < keyed->RowCount(); row++) {
				parts.push_back(keyed_rows.GetValue(0, row).ToString());
			}
			kept_pk = NameListText(parts);
			pk_carried = !kept_pk.empty();
		}
		RequireStarListReads(*catalog, vname, phys, columns);
		statements = RelationStatements(*catalog, vcat, vname, form, phys, view_sql, rls, columns, comment, returns,
		                                string(), kept_pk, nullable_marks, pk_carried, alias_types, enum_types, nullptr,
		                                on_insert, on_update);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	NoteDefinitionLineage(vcat, vname, existed ? "ALTER" : "CREATE");
}

namespace {

//! spec 107 §4: what each role holding `vcat` sees of `vcat.vname`, as OpenLineage tags - the
//! capabilities on the dataset, `visible` / `masked` per field path, `.rls` when a predicate applies.
//! A field the role does not see has no tag of that role. Resolved through the same policy a read
//! uses, one role at a time; nothing is bound and no claim is needed (the predicate is only present).
vector<AuditLineageTag> RoleTags(PolicyStore &store, CatalogBackend &catalog, const string &vcat, const string &vname,
                                 const vector<string> &fields, const case_insensitive_set_t &source_columns) {
	vector<AuditLineageTag> tags;
	vector<string> roles;
	try {
		auto rows = catalog.Query("SELECT DISTINCT \"role\" FROM " + catalog.Tbl("role_catalogs") +
		                          " WHERE \"vcat\" = " + Lit(vcat) + " UNION SELECT \"role\" FROM " +
		                          catalog.Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) +
		                          " AND \"vname\" = " + Lit(vname) + " ORDER BY 1");
		ResultRows role_rows(*rows);
		for (idx_t i = 0; i < rows->RowCount(); i++) {
			roles.push_back(role_rows.GetValue(0, i).ToString());
		}
	} catch (std::exception &) {
		return tags;
	}
	for (auto &role : roles) {
		Principal principal;
		principal.roles = {role};
		TablePolicy policy;
		try {
			if (!store.ResolveTableOwnPolicy(principal, vcat + "." + vname, policy) || policy.caps.empty()) {
				continue;
			}
		} catch (std::exception &) {
			continue; // a grant that no longer resolves (a mask over a vanished column, spec 038): no tags
		}
		auto key = "acl.role." + role;
		vector<string> caps(policy.caps.begin(), policy.caps.end());
		std::sort(caps.begin(), caps.end());
		tags.push_back(AuditLineageTag {key, StringUtil::Join(caps, ","), string()});
		if (!policy.rls.empty()) {
			tags.push_back(AuditLineageTag {key + ".rls", "true", string()});
		}
		auto field_tags = [&](const string &column, bool masked) {
			tags.push_back(AuditLineageTag {key, masked ? "masked" : "visible", column});
		};
		if (!policy.caps.count("select")) {
			continue; // spec 145: a role that may not read reads no field - no visible or masked tag
		}
		if (policy.exposes_nothing) {
			continue; // spec 156: the role's grants leave no column - no field tag (an empty list here read as all)
		}
		if (policy.projection.empty()) {
			// a writable object a grant narrows keeps its shape: what the role reads is the grant's
			// visible columns (all of them when it names none), a masked one carried as an injection
			case_insensitive_set_t injected;
			for (auto &entry : policy.injections) {
				injected.insert(entry.first);
			}
			for (auto &field : fields) {
				if (!policy.visible_columns.empty() && !policy.visible_columns.count(field)) {
					continue;
				}
				if (policy.columns_excluded && policy.excluded_columns.count(field)) {
					continue; // spec 158: `* EXCLUDE (…)` over an object read live - the excluded ones are no field
				}
				field_tags(field, injected.count(field) > 0);
			}
		} else {
			for (auto &item : policy.projection) { // spec 194: the item's name and whether it is the column itself
				field_tags(item.name, !item.bare && source_columns.count(item.name));
			}
		}
	}
	return tags;
}

} // namespace

void PolicyStore::NoteDefinitionLineage(const string &vcat, const string &vname, const string &lifecycle) {
	auto db = instance.lock();
	if (!db || !audit || !catalog || !lineage_worker || !LineageOn(*db)) {
		return;
	}
	EnqueueLineageTask(*lineage_worker, [vcat, vname, lifecycle](PolicyStore &store) {
		store.EmitDefinitionLineageNow(vcat, vname, lifecycle);
	});
}

void PolicyStore::NoteGrantLineage(const string &vcat, const string &vname) {
	auto db = instance.lock();
	if (!db || !audit || !catalog || !lineage_worker || !LineageOn(*db)) {
		return;
	}
	EnqueueLineageTask(*lineage_worker, [vcat, vname](PolicyStore &store) { store.EmitGrantLineageNow(vcat, vname); });
}

void PolicyStore::EmitDefinitionLineageNow(const string &vcat, const string &vname, const string &lifecycle) {
	auto db = instance.lock();
	if (!db || !audit || !catalog) {
		return;
	}
	auto settings = LineageSettings::Read(*db);
	if (!settings.on) {
		return;
	}
	if (lifecycle == "DROP") {
		EmitDefinitionLineage(*audit, *db, vcat, vname, "TABLE", lifecycle, nullptr);
		return;
	}
	// the definition as it now stands - read back after the commit, so every writer (add, alter,
	// repair) reports the same thing: what a read of the object is made of
	LineageWalk walk;
	string dataset_type;
	case_insensitive_set_t source_columns;
	bool walked = false;
	if (!RelationDefinitionWalk(vcat, vname, settings.max_edges, walk, dataset_type, walked, &source_columns)) {
		if (dataset_type.empty()) {
			return; // no such object (any more)
		}
		EmitDefinitionLineage(*audit, *db, vcat, vname, "TABLE", lifecycle, nullptr);
		return;
	}
	vector<string> fields;
	for (auto &output : walk.outputs) {
		fields.push_back(output.name);
	}
	vector<AuditLineageTag> tags;
	try {
		tags = RoleTags(*this, *catalog, vcat, vname, fields, source_columns);
	} catch (std::exception &) {
		tags.clear(); // the tags could not be made: the definition still goes out
	}
	EmitDefinitionLineage(*audit, *db, vcat, vname, dataset_type, lifecycle, walked ? &walk : nullptr, tags);
}

bool PolicyStore::RelationDefinitionWalk(const string &vcat, const string &vname, idx_t max_edges, LineageWalk &walk,
                                         string &dataset_type, bool &walked,
                                         case_insensitive_set_t *source_columns_out) {
	dataset_type.clear();
	walked = false;
	auto db = instance.lock();
	if (!db || !catalog) {
		return false;
	}
	string form, phys, view_sql, rls;
	acl_detail::DeclaredList declared;
	vector<string> stored_expressions; // spec 148: planned only when each is one expression
	case_insensitive_set_t masks;      // `c = expr` over a column the source has: a mask, not a computed column
	case_insensitive_set_t source_columns;
	try {
		auto relation =
		    catalog->Query("SELECT \"form\", \"phys\", \"view_sql\", \"rls\" FROM " + catalog->Tbl("relations") +
		                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		if (relation->RowCount() == 0) {
			return false;
		}
		ResultRows row(*relation);
		auto text = [&](idx_t col) {
			return row.GetValue(col, 0).IsNull() ? string() : row.GetValue(col, 0).ToString();
		};
		form = text(0);
		phys = text(1);
		view_sql = text(2);
		rls = text(3);
		dataset_type = form == "view" ? "VIEW" : "TABLE";
		auto columns =
		    catalog->Query("SELECT \"name\", \"expr\" FROM " + catalog->Tbl("relation_columns") +
		                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " ORDER BY \"pos\"");
		ResultRows column_rows(*columns);
		if (form != "view" && !phys.empty()) {
			vector<std::pair<string, string>> probed;
			if (catalog->ProbeSchema("SELECT * FROM " + NamePath::KeyToSql(phys), false, {}, probed)) {
				for (auto &entry : probed) {
					source_columns.insert(entry.first);
				}
			}
		}
		declared = acl_detail::DeclaredListFrom(*columns);
		for (auto &item : declared) {
			if (acl_detail::IsStarItem(item)) {
				// spec 158 stage 2: judged with the list (StoredListOk below); a REPLACE of a source column masks it
				for (auto &replaced : ReadStarParts(item.second).replaced) {
					if (source_columns.count(replaced.first)) {
						masks.insert(replaced.first);
					}
				}
				continue;
			}
			stored_expressions.push_back(item.second);
			if (!item.second.empty() && source_columns.count(item.first)) {
				masks.insert(item.first);
			}
		}
	} catch (std::exception &) {
		if (dataset_type.empty()) {
			dataset_type = "TABLE"; // it may exist: the caller says what it could not read (approximate)
		}
		return false;
	}
	string sql;
	stored_expressions.push_back(rls);
	if (!StoredExpressionsOk(*catalog->Db(), stored_expressions) ||
	    !acl_detail::StoredListOk(*catalog->Db(), declared)) {
		// spec 148: a stored text that is not one expression is never planned - the dataset without its edges
	} else if (form == "view") {
		sql = view_sql;
	} else if (!phys.empty()) {
		sql = acl_detail::ObjectListSelect(declared, " FROM " + NamePath::KeyToSql(phys) +
		                                                 (rls.empty() ? string() : " WHERE " + rls));
	}
	if (!sql.empty()) {
		try {
			// markers (acl_claim, acl_arg) baked the way a probe bakes them: the plan's shape, no value
			walked =
			    WalkDefinition(*db, BakeTemplateForProbe(sql, ParserOptions::Builtin(), false, {}), max_edges, walk);
		} catch (std::exception &) {
			walked = false;
		}
	}
	for (auto &output : walk.outputs) {
		if (masks.count(output.name)) {
			for (auto &source : output.sources) {
				if (source.type == "DIRECT") {
					source.masking = true;
				}
				source.functions.clear(); // spec 262: which function hides it is the policy's to know
			}
		}
	}
	if (source_columns_out) {
		*source_columns_out = std::move(source_columns);
	}
	return true;
}

void PolicyStore::NoteFunctionLineage(const string &vcat, const string &vname, const string &lifecycle) {
	auto db = instance.lock();
	if (!db || !audit || !catalog || !lineage_worker || !LineageOn(*db)) {
		return;
	}
	EnqueueLineageTask(*lineage_worker, [vcat, vname, lifecycle](PolicyStore &store) {
		store.EmitFunctionLineageNow(vcat, vname, lifecycle);
	});
}

void PolicyStore::EmitFunctionLineageNow(const string &vcat, const string &vname, const string &lifecycle) {
	auto db = instance.lock();
	if (!db || !audit || !catalog) {
		return;
	}
	auto settings = LineageSettings::Read(*db);
	if (!settings.on) {
		return;
	}
	if (lifecycle == "DROP") {
		EmitDefinitionLineage(*audit, *db, vcat, vname, "TABLE_FUNCTION", lifecycle, nullptr);
		return;
	}
	string form, template_sql, params;
	vector<string> declared;
	try {
		auto row = catalog->Query("SELECT \"form\", \"template\", \"params\" FROM " + catalog->Tbl("functions") +
		                          " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
		                          " AND \"kind\" = 'table'");
		if (row->RowCount() == 0) {
			return;
		}
		ResultRows rows(*row);
		auto text = [&](idx_t col) {
			return rows.GetValue(col, 0).IsNull() ? string() : rows.GetValue(col, 0).ToString();
		};
		form = text(0);
		template_sql = text(1);
		params = text(2);
		auto columns =
		    catalog->Query("SELECT \"name\" FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
		                   " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'table' ORDER BY \"pos\"");
		ResultRows column_rows(*columns);
		for (idx_t i = 0; i < columns->RowCount(); i++) {
			declared.push_back(column_rows.GetValue(0, i).ToString());
		}
	} catch (std::exception &) {
		EmitDefinitionLineage(*audit, *db, vcat, vname, "TABLE_FUNCTION", lifecycle, nullptr);
		return;
	}
	LineageWalk walk;
	bool walked = false;
	if (form == "macro" && !template_sql.empty()) {
		try {
			// the arguments are NULLs of their declared types: the body's shape, never a value
			walked = WalkDefinition(*db,
			                        BakeTemplateForProbe(template_sql, ParserOptions::Builtin(), false,
			                                             CatalogBackend::DeclaredTypes(params)),
			                        settings.max_edges, walk);
		} catch (std::exception &) {
			walked = false;
		}
	}
	if (!walked) {
		// an alias of a physical function, or a body that does not bind: the declared result, no edges
		walk = LineageWalk();
		for (auto &name : declared) {
			LineageOutput output;
			output.name = name;
			walk.outputs.push_back(std::move(output));
		}
		walk.approximate = true;
	}
	EmitDefinitionLineage(*audit, *db, vcat, vname, "TABLE_FUNCTION", lifecycle, &walk);
}

void PolicyStore::EmitGrantLineageNow(const string &vcat, const string &vname) {
	auto db = instance.lock();
	if (!db || !audit || !catalog || !LineageSettings::Read(*db).on) {
		return;
	}
	vector<string> objects;
	if (!vname.empty()) {
		objects.push_back(vname);
	} else {
		try {
			auto rows = catalog->Query("SELECT \"vname\" FROM " + catalog->Tbl("relations") +
			                           " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY 1");
			ResultRows object_rows(*rows);
			for (idx_t i = 0; i < rows->RowCount(); i++) {
				objects.push_back(object_rows.GetValue(0, i).ToString());
			}
		} catch (std::exception &) {
			return;
		}
	}
	for (auto &object : objects) {
		// the definition again, with the tags as they now stand; a grant is not a lifecycle change.
		// One object that does not resolve (a source that drifted) costs its own event, not the rest's.
		try {
			EmitDefinitionLineageNow(vcat, object, string());
		} catch (std::exception &) {
		}
	}
	if (!vname.empty()) {
		return;
	}
	// the catalog's table functions: their definitions (a function's grant narrows nothing per field)
	vector<string> functions;
	try {
		auto rows = catalog->Query("SELECT \"vname\" FROM " + catalog->Tbl("functions") +
		                           " WHERE \"vcat\" = " + Lit(vcat) + " AND \"kind\" = 'table' ORDER BY 1");
		ResultRows function_rows(*rows);
		for (idx_t i = 0; i < rows->RowCount(); i++) {
			functions.push_back(function_rows.GetValue(0, i).ToString());
		}
	} catch (std::exception &) {
		return;
	}
	for (auto &function : functions) {
		try {
			EmitFunctionLineageNow(vcat, function, string());
		} catch (std::exception &) {
		}
	}
}

void PolicyStore::CatalogAddReference(const string &vcat, const string &name, const string &from_vname,
                                      const string &to_vname, const string &to_kind, const string &args,
                                      const string &pairs, const string &expr, const string &cardinality, bool optional,
                                      const string &join_method, const string &comment) {
	RequireCatalog(catalog, "acl_add_reference");
	RequireNotReserved(name);
	static const case_insensitive_set_t CARDINALITIES = {"many_to_one", "one_to_many", "one_to_one", "many_to_many"};
	if (!cardinality.empty() && !CARDINALITIES.count(cardinality)) {
		throw InvalidInputException("acl: reference \"%s\": unknown cardinality \"%s\" (expected many_to_one, "
		                            "one_to_many, one_to_one or many_to_many)",
		                            name, cardinality);
	}
	static const case_insensitive_set_t METHODS = {"asof", "positional"};
	if (!join_method.empty() && !METHODS.count(join_method)) {
		throw InvalidInputException("acl: reference \"%s\": unknown join method \"%s\" (expected asof or "
		                            "positional)",
		                            name, join_method);
	}
	if (!pairs.empty() && !expr.empty()) {
		throw InvalidInputException("acl: reference \"%s\" joins either by column pairs or by an expression, not "
		                            "both",
		                            name);
	}
	RequireOneExpression("the reference's join expression", expr); // spec 148
	bool to_function = StringUtil::CIEquals(to_kind, "function");
	if (pairs.empty() && expr.empty() && args.empty()) {
		// a condition may be left out only when the arguments are the whole relationship: the function
		// is called with the row's values and its result is what the row relates to
		throw InvalidInputException("acl: reference \"%s\" states neither a join condition nor arguments", name);
	}
	if (!args.empty() && !to_function) {
		throw InvalidInputException("acl: reference \"%s\" substitutes arguments, which only a table function end "
		                            "takes",
		                            name);
	}
	catalog->WriteWithReads([&](const ReadFn &read, vector<string> &statements) {
		// a reference between objects that do not exist describes nothing
		auto require_relation = [&](const string &end) {
			auto found = read("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND \"vname\" = " + Lit(end));
			if (found->RowCount() == 0) {
				throw InvalidInputException("acl: reference \"%s\": \"%s\" is not an object of \"%s\"", name, end,
				                            vcat);
			}
		};
		require_relation(from_vname);
		// The declared parameters of a table function end. Read, never bound: a template carries
		// acl_arg(n) markers and its result depends on the arguments, so binding it would prove
		// nothing the declaration does not already say (spec 010).
		vector<string> parameters;
		if (to_function) {
			auto found = read("SELECT \"params\" FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND \"vname\" = " + Lit(to_vname) + " AND \"kind\" = 'table'");
			if (found->RowCount() == 0) {
				throw InvalidInputException("acl: reference \"%s\": \"%s\" is not a table function of \"%s\"", name,
				                            to_vname, vcat);
			}
			if (!found->Collection().GetValue(0, 0).IsNull()) {
				for (auto &parameter : StoredParameters(found->Collection().GetValue(0, 0).ToString())) {
					parameters.push_back(parameter.name);
				}
			}
		} else {
			require_relation(to_vname);
		}
		// pos, side, column, parameter ("" unless the column is substituted into an argument)
		vector<std::tuple<idx_t, string, string, string>> columns;
		idx_t pos = 0;
		// An argument substitution names a column of the source row, so it is a `from` column for
		// every purpose - existence, visibility - and carries the parameter it feeds alongside.
		// spec 194: read by duckdb's parser as a call's named arguments
		for (auto &argument : ReadNamedArguments(args, "the reference's arguments")) {
			columns.emplace_back(pos++, "from", argument.second, argument.first);
		}
		// the join condition: column pairs read from -> to, or a qualified expression
		if (!pairs.empty()) {
			for (auto &pair : ReadColumnPairs(pairs, "the reference's column pairs")) { // spec 194: duckdb's parser
				columns.emplace_back(pos, "from", pair.first, string());
				columns.emplace_back(pos, "to", pair.second, string());
				pos++;
			}
		} else if (!expr.empty()) {
			auto options = ParserOptions::Builtin();
			// the ends' own names, as the expression qualifies a column by them (raw last parts, spec 116)
			string parent, from_tail, to_tail;
			NamePath::SplitLeaf(from_vname, parent, from_tail);
			NamePath::SplitLeaf(to_vname, parent, to_tail);
			for (auto &ref : QualifiedColumnRefs(expr, options)) {
				string side;
				if (StringUtil::CIEquals(ref.first, from_tail)) {
					side = "from";
				} else if (StringUtil::CIEquals(ref.first, to_tail)) {
					side = "to";
				} else {
					throw InvalidInputException("acl: reference \"%s\": \"%s\" names neither end (expected \"%s\" "
					                            "or \"%s\")",
					                            name, ref.first, from_tail, to_tail);
				}
				columns.emplace_back(pos++, side, ref.second, string());
			}
		}
		if (columns.empty()) {
			throw InvalidInputException("acl: reference \"%s\" names no columns", name);
		}
		// A name the end does not have is a mistake, and it would make the reference invisible to
		// everyone once visibility is checked. The names are the *virtual* ones - what a role sees -
		// so they are looked for where the catalog keeps those: a declared projection first (which is
		// also where a rename lives), then a probed schema, and finally the physical table itself for
		// a plain alias, whose columns the catalog does not store. If none of the three can answer -
		// the source is not attached - the reference is accepted, as spec 021 does for a predicate.
		for (auto &column : columns) {
			bool from_side = std::get<1>(column) == "from";
			auto &end = from_side ? from_vname : to_vname;
			auto &column_name = std::get<2>(column);
			auto &parameter = std::get<3>(column);
			if (!parameter.empty()) {
				// the parameter side of an argument: the declared signature is the whole truth, and a
				// function that declares none cannot be judged at all
				if (!parameters.empty()) {
					bool declared = false;
					for (auto &candidate : parameters) {
						if (StringUtil::CIEquals(candidate, parameter)) {
							declared = true;
							break;
						}
					}
					if (!declared) {
						throw InvalidInputException("acl: reference \"%s\": \"%s\" has no parameter \"%s\" "
						                            "(declared: %s)",
						                            name, to_vname, parameter, StringUtil::Join(parameters, ", "));
					}
				}
			}
			auto missing = [&]() {
				throw InvalidInputException("acl: reference \"%s\": \"%s\" has no column \"%s\"", name, end,
				                            column_name);
			};
			if (!from_side && to_function) {
				// the far side of the condition names columns of the function's *result*, which the
				// catalog stores whether they were declared or probed
				auto known = read("SELECT count(*) FILTER (WHERE \"name\" = " + Lit(column_name) + "), count(*) FROM " +
				                  catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
				                  " AND \"kind\" = 'table' AND \"vname\" = " + Lit(to_vname));
				if (known->Collection().GetValue(1, 0).GetValue<int64_t>() > 0 &&
				    known->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
					missing();
				}
				continue;
			}
			// spec 158 stage 2: a list with a star names its columns in the stored schema (below), not in the list
			auto declared =
			    read("SELECT count(*) FILTER (WHERE \"name\" = " + Lit(column_name) + "), count(*) FROM " +
			         catalog->Tbl("relation_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
			         " AND \"vname\" = " + Lit(end) + " HAVING count(*) FILTER (WHERE \"name\" IS NULL) = 0");
			if (declared->RowCount() > 0 && declared->Collection().GetValue(1, 0).GetValue<int64_t>() > 0) {
				if (declared->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
					missing();
				}
				continue;
			}
			auto probed = read("SELECT count(*) FILTER (WHERE \"name\" = " + Lit(column_name) + "), count(*) FROM " +
			                   catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
			                   " AND \"kind\" = 'relation' AND \"vname\" = " + Lit(end));
			if (probed->Collection().GetValue(1, 0).GetValue<int64_t>() > 0) {
				if (probed->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
					missing();
				}
				continue;
			}
			auto phys = read("SELECT \"phys\" FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
			                 " AND \"vname\" = " + Lit(end));
			if (phys->RowCount() == 0 || phys->Collection().GetValue(0, 0).IsNull()) {
				continue;
			}
			auto source = NamePath::KeyToSql(phys->Collection().GetValue(0, 0).ToString());
			if (!catalog->ColumnBinds(source, column_name)) {
				missing();
			}
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("reference_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"name\" = " + Lit(name));
		auto created_by =
		    CreatedByLit(*catalog, "references", " WHERE \"vcat\" = " + Lit(vcat) + " AND \"name\" = " + Lit(name));
		statements.push_back("DELETE FROM " + catalog->Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"name\" = " + Lit(name));
		statements.push_back(
		    "INSERT INTO " + catalog->Tbl("references") + " VALUES (" + Lit(vcat) + ", " + Lit(name) + ", " +
		    Lit(from_vname) + ", " + Lit(to_vname) + ", " + Lit(to_function ? "function" : "relation") + ", " +
		    (expr.empty() ? string("NULL") : Lit(expr)) + ", " +
		    (cardinality.empty() ? string("NULL") : Lit(cardinality)) + ", " + (optional ? "true" : "false") + ", " +
		    (join_method.empty() ? string("NULL") : Lit(join_method)) + ", " +
		    (comment.empty() ? string("NULL") : Lit(comment)) + ", " + created_by + ")");
		for (auto &column : columns) {
			statements.push_back("INSERT INTO " + catalog->Tbl("reference_columns") + " VALUES (" + Lit(vcat) + ", " +
			                     Lit(name) + ", " + std::to_string(std::get<0>(column)) + ", " +
			                     Lit(std::get<1>(column)) + ", " + Lit(std::get<2>(column)) + ", " +
			                     (std::get<3>(column).empty() ? string("NULL") : Lit(std::get<3>(column))) + ")");
		}
	});
}

void PolicyStore::CatalogDropReference(const string &vcat, const string &name) {
	RequireCatalog(catalog, "acl_drop_reference");
	catalog->Write({"DELETE FROM " + catalog->Tbl("reference_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	                    " AND \"name\" = " + Lit(name),
	                "DELETE FROM " + catalog->Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
	                    " AND \"name\" = " + Lit(name)});
}

void PolicyStore::CatalogAddSchemaAlias(const string &vcat, const string &alias_path, const string &phys_path,
                                        const string &origin) {
	RequireCatalog(catalog, "acl_add_schema_alias");
	RequireNotPolicyStore(*catalog, "the schema alias", phys_path, true);
	// a schema is one row either way (spec 014): with a physical path it is a live alias, without one
	// it is a schema whose content is the catalog's own records. The comment survives a redefinition.
	// spec 220: a schema - anything in its catalog (a live alias reads names nobody lists, its functions too)
	vector<CatalogBackend::PolicyChange> changes {{vcat, string(), "catalog"}, {vcat, string(), "function"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"path\" = " + Lit(alias_path);
		auto current = read("SELECT \"comment\" FROM " + catalog->Tbl("schemas") + where);
		string comment = "NULL";
		if (current->RowCount() > 0 && !current->Collection().GetValue(0, 0).IsNull()) {
			comment = Lit(current->Collection().GetValue(0, 0).ToString());
		}
		auto created_by = CreatedByLit(*catalog, "schemas", where);
		statements.push_back("DELETE FROM " + catalog->Tbl("schemas") + where);
		statements.push_back(
		    "INSERT INTO " + catalog->Tbl("schemas") +
		    "(\"vcat\", \"path\", \"phys_path\", \"comment\", \"origin\", \"created_by\", \"created_roles\") VALUES (" +
		    Lit(vcat) + ", " + Lit(alias_path) + ", " + (phys_path.empty() ? "NULL" : Lit(phys_path)) + ", " + comment +
		    ", " + (origin.empty() ? "NULL" : Lit(origin)) + ", " + created_by + ")");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	// a schema created under a granted parent inherits its capabilities at creation (spec 015)
	CatalogRematerializeSchemaCaps(vcat, alias_path);
}

namespace {

//! `db.schema` (a key) -> the two raw names duckdb's catalog views are keyed by
void SplitPhysSchema(const string &phys_path, string &database, string &schema) {
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(phys_path, path, error) || path.Size() < 2) {
		throw BinderException("acl admin: \"%s\" must be written as <database>.<schema>", phys_path);
	}
	database = path.Head();
	schema = path.Size() == 2 ? path.Leaf() : path.Rest().ToKey();
}

//! What the source holds right now. Read on the write path only - a principal's query never triggers
//! it - the same way the schema probe of spec 010 reads the physical catalog.
vector<string> PhysicalObjects(acl_detail::CatalogBackend &catalog, const string &phys_path) {
	string database, schema;
	SplitPhysSchema(phys_path, database, schema);
	// an empty result is ambiguous - an empty schema, or one that is not there (or a database nobody
	// attached). Expanding a source that does not exist would leave a schema that can never resolve
	// anything, so ask first and fail closed with the reason.
	auto known = catalog.Query("SELECT 1 FROM duckdb_schemas() WHERE database_name = " + Lit(database) +
	                           " AND schema_name = " + Lit(schema));
	if (known->RowCount() == 0) {
		throw BinderException("acl admin: physical schema \"%s\" does not exist (is its database attached?)",
		                      phys_path);
	}
	auto listing =
	    catalog.Query("SELECT table_name AS name FROM duckdb_tables() WHERE database_name = " + Lit(database) +
	                  " AND schema_name = " + Lit(schema) +
	                  " UNION SELECT view_name FROM duckdb_views() WHERE database_name = " + Lit(database) +
	                  " AND schema_name = " + Lit(schema) + " AND NOT internal ORDER BY 1");
	ResultRows listing_rows(*listing);
	vector<string> names;
	for (idx_t row = 0; row < listing->RowCount(); row++) {
		names.push_back(listing_rows.GetValue(0, row).ToString());
	}
	return names;
}

} // namespace

bool PolicyStore::PhysicalObjectExists(const string &phys) {
	RequireCatalog(catalog, "acl catalog");
	string parent, name;
	NamePath::SplitLeaf(phys, parent, name);
	if (parent.empty()) {
		return false;
	}
	string database, schema;
	SplitPhysSchema(parent, database, schema);
	auto db = instance.lock();
	if (!db) {
		return false;
	}
	// looked up, never listed (spec 147); the name exactly as the catalog spells it, as the listing compared it
	vector<string> written {database, schema, name};
	bool found = false;
	return LookupPhysical(*db, written, found) == written && found;
}

namespace {

//! spec 154: where one relation name's rows live - the tables a record writes and CatalogDropRelation clears, each with
//! its filter - in the order a drop deletes them: a reference's columns are found through the reference, so they go
//! first (the tables have no foreign keys - an insert goes in any order). `grants`: the two whose rows a function of
//! the same name shares (DropGrantRowsFor); `mark`: schema_dropped's, which a drop sets and a record clears; `own`: the
//! facts a write of the record probes from its source (a commit's probes on another node fill them; an object that
//! never committed leaves them as its write found it) - not the operator's declarations (keys, a column list).
struct RelationRowSource {
	const char *table;
	string where;
	bool grants = false;
	bool mark = false;
	bool own = false;
};

vector<RelationRowSource> RelationRowSources(CatalogBackend &catalog, const string &vcat, const string &vname) {
	auto in = " WHERE \"vcat\" = " + Lit(vcat) + " AND ";
	auto named = in + "\"vname\" = " + Lit(vname);
	// a reference's end at a table function of the same name is the function's, not the relation's
	auto ends = "(\"from_vname\" = " + Lit(vname) + " OR (\"to_vname\" = " + Lit(vname) +
	            " AND upper(coalesce(\"to_kind\", '')) <> 'FUNCTION'))";
	string parent, leaf;
	NamePath::SplitLeaf(vname, parent, leaf);
	return {
	    {"relations", named},
	    {"object_columns", named + " AND \"kind\" = 'relation'", false, false, true},
	    {"relation_columns", named},
	    {"relation_write_values", named}, // spec 172
	    {"relation_types", named, false, false, true},
	    {"column_comments", named},
	    {"keys", named + " AND \"kind\" = 'relation'"},
	    {"role_object_caps", named, true},
	    {"reference_columns", in + "\"name\" IN (SELECT \"name\" FROM " + catalog.Tbl("references") + in + ends + ")"},
	    {"references", in + ends},
	    {"schema_dropped", in + "\"path\" = " + Lit(parent) + " AND \"name\" = " + Lit(leaf), false, true},
	};
}

//! The name's rows, as `read` sees them inside a write's transaction
PolicyStore::RelationRows ReadRelationRows(const ReadFn &read, CatalogBackend &catalog, const string &vcat,
                                           const string &vname) {
	PolicyStore::RelationRows rows;
	for (auto &source : RelationRowSources(catalog, vcat, vname)) {
		auto result = read("SELECT * FROM " + catalog.Tbl(source.table) + source.where);
		ResultRows values(*result);
		PolicyStore::RelationRows::Table table;
		for (idx_t column = 0; column < result->ColumnCount(); column++) {
			table.columns.push_back(result->ColumnName(column).GetIdentifierName());
		}
		for (idx_t row = 0; row < result->RowCount(); row++) {
			string text;
			for (idx_t column = 0; column < result->ColumnCount(); column++) {
				// a bare NULL: a typed one names the store's type, which another engine may not read back
				auto value = values.GetValue(column, row);
				text += (column ? ", " : "") + (value.IsNull() ? string("NULL") : value.ToSQLString());
			}
			table.rows.push_back(std::move(text));
		}
		std::sort(table.rows.begin(), table.rows.end());
		rows.tables.push_back(std::move(table));
	}
	// spec 169: a principal's view's query is part of what the record is
	auto record = read("SELECT \"form\", \"phys\", \"view_sql\", \"query\" FROM " + catalog.Tbl("relations") +
	                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
	if (record->RowCount() > 0) {
		ResultRows values(*record);
		for (idx_t column = 0; column < 4; column++) {
			auto value = values.GetValue(column, 0);
			rows.record += (column ? "\x1f" : "") + (value.IsNull() ? string("NULL") : value.ToSQLString());
		}
	}
	return rows;
}

//! A write's before-images of `names`, read where its body starts - when the write is asked for
void CaptureBefore(const ReadFn &read, CatalogBackend &catalog, optional_ptr<PolicyStore::RecordWrite> write,
                   const string &vcat, const vector<string> &names) {
	if (!write) {
		return;
	}
	write->store = catalog.Tbl("relations");
	write->names.clear();
	for (auto &name : names) {
		PolicyStore::RelationChange change;
		change.before = ReadRelationRows(read, catalog, vcat, name);
		write->names.emplace_back(name, std::move(change));
	}
}

//! ... and their after-images, read once its statements ran in the same transaction
std::function<void(const ReadFn &)> CaptureAfter(CatalogBackend &catalog, optional_ptr<PolicyStore::RecordWrite> write,
                                                 const string &vcat) {
	if (!write) {
		return nullptr;
	}
	return [&catalog, write, vcat](const ReadFn &read) mutable {
		for (auto &name : write->names) {
			name.second.after = ReadRelationRows(read, catalog, vcat, name.first);
		}
	};
}

//! The INSERTs that put an image's rows of one table back
void InsertRows(CatalogBackend &catalog, const RelationRowSource &source, const PolicyStore::RelationRows::Table &image,
                vector<string> &statements) {
	vector<string> columns;
	for (auto &column : image.columns) {
		columns.push_back(acl_detail::Ident(column));
	}
	for (auto &row : image.rows) {
		statements.push_back("INSERT INTO " + catalog.Tbl(source.table) + " (" + StringUtil::Join(columns, ", ") +
		                     ") VALUES (" + row + ")");
	}
}

//! A table the change wrote: its rows before differ from its rows after
bool Changed(const PolicyStore::RelationChange &change, idx_t table) {
	return change.before.tables[table].rows != change.after.tables[table].rows;
}

//! Thrown inside an undo's transaction when it must write nothing
struct UndoRefused {
	PolicyStore::RecordUndoOutcome outcome;
};

} // namespace

void PolicyStore::CatalogRegisterView(const string &vcat, const string &vname, const string &body, const string &query,
                                      optional_ptr<RecordWrite> write) {
	RequireCatalog(catalog, "acl_register_view");
	RequireNotReserved(vname);
	// fixed shape, like the record of a created table: a body and nothing else to choose. Spec 213 C: an object's
	// own rows - the version changed this name alone
	vector<CatalogBackend::PolicyChange> changes {{vcat, vname}};
	auto version = catalog->WriteWithReads(
	    [&](const ReadFn &read, vector<string> &statements) {
		    // spec 170: a principal's view never shadows an object its live alias's source holds - its record would
		    // take that object's grants (COLUMNS, MASK) with it when it goes; a CREATE TABLE of the name fails natively
		    auto shadowed = AliasObjectAt(*catalog, read, vcat, vname);
		    if (!shadowed.empty()) {
			    throw BinderException("acl: \"%s\" is already an object of its live schema alias - a view takes "
			                          "another name",
			                          vname); // never the physical name: a principal reads this
		    }
		    CaptureBefore(read, *catalog, write, vcat, {vname});
		    // spec 169: `body` is the author's resolution - the view's shape, what the probes bind; `query` what a
		    // reader reads, rewritten under the reader's grants
		    statements = RelationStatements(*catalog, vcat, vname, "view", "", body, "", {}, "", "", string(), string(),
		                                    {}, false, string(), string(), &query);
	    },
	    CaptureAfter(*catalog, write, vcat), &changes);
	if (write) {
		write->version = version;
	}
}

void PolicyStore::CatalogRegisterCreated(const string &vcat, const string &vname, const string &phys,
                                         const string &origin, optional_ptr<RecordWrite> write) {
	RequireCatalog(catalog, "acl_register_created");
	// fixed shape: an alias-form record of the object just created, stamped with the schema's origin
	// so REFRESH and PRUNE own it like the rest of the expansion. Spec 213 C: an object's own rows and its name's
	// dropped mark - the version changed this name alone
	vector<CatalogBackend::PolicyChange> changes {{vcat, vname}};
	auto version = catalog->WriteWithReads(
	    [&](const ReadFn &read, vector<string> &statements) {
		    CaptureBefore(read, *catalog, write, vcat, {vname});
		    statements = RelationStatements(*catalog, vcat, vname, "alias", phys, "", "", {}, "", "", origin);
		    // creating a name that was dropped on purpose earlier makes it current again
		    string parent, leaf;
		    NamePath::SplitLeaf(vname, parent, leaf);
		    if (!parent.empty()) {
			    statements.push_back("DELETE FROM " + catalog->Tbl("schema_dropped") + " WHERE \"vcat\" = " +
			                         Lit(vcat) + " AND \"path\" = " + Lit(parent) + " AND \"name\" = " + Lit(leaf));
		    }
	    },
	    CaptureAfter(*catalog, write, vcat), &changes);
	if (write) {
		write->version = version;
	}
}

bool PolicyStore::CatalogHasWriteValues(const string &vcat, const string &vname) {
	if (!catalog || catalog->FunctionMode()) {
		return false;
	}
	return catalog
	           ->Query("SELECT 1 FROM " + catalog->Tbl("relation_write_values") + " WHERE \"vcat\" = " + Lit(vcat) +
	                   " AND \"vname\" = " + Lit(vname) + " LIMIT 1")
	           ->RowCount() > 0;
}

vector<string> PolicyStore::DeclaredRelationKey(const string &canonical) {
	vector<string> key;
	if (!catalog || catalog->FunctionMode() || canonical.empty()) {
		return key; // a driver's source and the memory store declare no key
	}
	string vcat, vname;
	if (!NamePath::SplitHeadKey(canonical, vcat, vname)) {
		return key;
	}
	auto rows =
	    catalog->Query("SELECT \"column\" FROM " + catalog->Tbl("keys") + " WHERE " + KeyEqSql("\"vcat\"", Lit(vcat)) +
	                   " AND " + KeyEqSql("\"vname\"", Lit(vname)) + " AND \"kind\" = 'relation' ORDER BY \"pos\"");
	ResultRows read(*rows);
	for (idx_t row = 0; row < read.Count(); row++) {
		key.push_back(read.GetValue(0, row).ToString());
	}
	return key;
}

void PolicyStore::NoteSourceChanged(const string &database, const string &schema, const string &table, bool own) {
	NoteSourceTargets({{database, schema, table}}, own);
}

void PolicyStore::NoteSourceTargets(const vector<SourceTarget> &targets, bool own) {
	if (!catalog || catalog->FunctionMode() || targets.empty() || catalog->compat_read_only) {
		// one node on a function driver or in memory: no other node to tell; a node inside the schema window serves
		// and never writes (spec 094) - the others see the change at their source's TTL
		return;
	}
	vector<acl_detail::CatalogBackend::PolicyChange> rows;
	for (auto &target : targets) {
		acl_detail::CatalogBackend::PolicyChange row;
		row.kind = "source";
		row.vcat = target.database;
		if (!target.schema.empty()) {
			row.vname = target.table.empty() ? NamePath::QuotePart(target.schema)
			                                 : NamePath::ChildKey(NamePath::QuotePart(target.schema), target.table);
		}
		rows.push_back(std::move(row));
	}
	catalog->WriteSourceChanges(rows, own);
}

vector<PolicyStore::SourceTarget> PolicyStore::SourceTargets(optional_ptr<const Principal> principal,
                                                             const string &name) {
	vector<SourceTarget> targets;
	if (!catalog) {
		return targets;
	}
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(name, path, error) || path.Size() == 0) {
		return targets;
	}
	auto split = [](const string &phys) {
		NamePath physical;
		string why;
		vector<string> parts;
		if (NamePath::TryFromKey(phys, physical, why)) {
			parts = physical.Parts();
		}
		return parts;
	};
	auto catalog_key = NamePath::QuotePart(path.Head()); // compared with keys, a key
	if (path.Size() == 1) {                              // a virtual catalog: every source it stands on, whole
		for (auto &database : CatalogSourceDatabases(principal, catalog_key)) {
			targets.push_back({database, string(), string()});
		}
		return targets;
	}
	if (principal) {
		bool held = false;
		for (auto &granted : PrincipalCatalogsWithCap(*principal, "select")) {
			held = held || KeyFold(granted) == KeyFold(catalog_key); // keys with keys
		}
		if (!held) {
			return targets;
		}
	}
	// an object: its physical table - a principal's as it reads it, the operator's as the record names it
	string object_phys;
	TablePolicy policy;
	if (principal) {
		if (ResolveTable(*principal, name, policy, "select") && policy.caps.count("select")) {
			object_phys = policy.phys; // read as the rewriter reads it: found, and select held
		}
	} else {
		auto record = catalog->Query("SELECT \"phys\" FROM " + catalog->Tbl("relations") + " WHERE " +
		                             KeyEqSql("\"vcat\"", Lit(catalog_key)) + " AND " +
		                             KeyEqSql("\"vname\"", Lit(path.Rest().ToKey())) + " AND \"phys\" IS NOT NULL");
		ResultRows found(*record);
		if (found.Count() > 0) {
			object_phys = found.GetValue(0, 0).ToString();
		}
	}
	if (!object_phys.empty()) {
		auto parts = split(object_phys);
		if (parts.size() == 3) {
			targets.push_back({parts[0], parts[1], parts[2]});
		} else if (parts.size() == 2) {
			targets.push_back({parts[0], "main", parts[1]});
		}
		if (!targets.empty()) {
			return targets;
		}
	}
	// a live schema alias: its physical schema - for a principal only one its grants reach (a name under it reads)
	auto rest = path.Rest().ToKey();
	if (principal) {
		TablePolicy under;
		if (!ResolveTable(*principal, NamePath::JoinKeys(name, "acl_refresh_probe"), under, "select") ||
		    !under.from_schema_alias || !under.caps.count("select")) {
			return targets;
		}
	}
	auto alias = catalog->Query("SELECT \"phys_path\" FROM " + catalog->Tbl("schemas") + " WHERE " +
	                            KeyEqSql("\"vcat\"", Lit(catalog_key)) + " AND " + KeyEqSql("\"path\"", Lit(rest)) +
	                            " AND \"phys_path\" IS NOT NULL");
	ResultRows rows(*alias);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto parts = split(rows.GetValue(0, row).ToString());
		if (parts.size() == 2) {
			targets.push_back({parts[0], parts[1], string()});
		}
	}
	return targets;
}

void PolicyStore::CatalogSetSourceCacheReset(const string &database, const string &level, const string &sql) {
	RequireCatalog(catalog, "acl_set_source_cache_reset");
	auto upper = StringUtil::Upper(level);
	if (upper != "TABLE" && upper != "SCHEMA" && upper != "SOURCE") {
		throw BinderException("acl admin: a cache reset's level is TABLE, SCHEMA or SOURCE, not \"%s\"", level);
	}
	auto text = sql;
	StringUtil::Trim(text);
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) {
		auto where = " WHERE " + KeyEqSql("\"database\"", Lit(database)) + " AND \"level\" = " + Lit(upper);
		statements.push_back("DELETE FROM " + catalog->Tbl("source_cache_reset") + where);
		statements.push_back("INSERT INTO " + catalog->Tbl("source_cache_reset") +
		                     " (\"database\", \"level\", \"sql\") VALUES (" + Lit(database) + ", " + Lit(upper) + ", " +
		                     Lit(text.empty() ? string("NONE") : text) + ")");
	});
}

void PolicyStore::CatalogDropSourceCacheReset(const string &database, const string &level) {
	RequireCatalog(catalog, "acl_drop_source_cache_reset");
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) {
		auto where = " WHERE " + KeyEqSql("\"database\"", Lit(database));
		if (!level.empty()) {
			where += " AND \"level\" = " + Lit(StringUtil::Upper(level));
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("source_cache_reset") + where);
	});
}

vector<string> PolicyStore::CatalogSourceDatabases(optional_ptr<const Principal> principal, const string &vcat) {
	vector<string> databases;
	if (!catalog || catalog->FunctionMode()) {
		return databases; // a driver states no physical names (spec 008): no source behind a catalog
	}
	if (principal) {
		bool held = false;
		// the catalogs it may read (either source of the policy - spec 114)
		for (auto &granted : PrincipalCatalogsWithCap(*principal, "select")) {
			held = held || KeyFold(granted) == KeyFold(vcat);
		}
		if (!held) {
			return databases; // a catalog it holds no grant on is none of its business: nothing is attached for it
		}
	}
	auto of_catalog = " WHERE " + KeyEqSql("\"vcat\"", Lit(vcat));
	auto result = catalog->Query("SELECT \"phys\" FROM " + catalog->Tbl("relations") + of_catalog +
	                             " AND \"phys\" IS NOT NULL UNION SELECT \"phys_path\" FROM " +
	                             catalog->Tbl("schemas") + of_catalog + " AND \"phys_path\" IS NOT NULL");
	case_insensitive_set_t seen;
	ResultRows rows(*result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(rows.GetValue(0, row).ToString(), path, error) || path.Size() < 2) {
			continue; // a name of one part is no database's
		}
		if (seen.insert(path.Head()).second) {
			databases.push_back(path.Head());
		}
	}
	return databases;
}

bool PolicyStore::CatalogRelationDeclared(const string &vcat, const string &vname) {
	if (!catalog) {
		return false;
	}
	auto is = [&](const char *table, const string &extra) {
		return catalog
		           ->Query("SELECT 1 FROM " + catalog->Tbl(table) + " WHERE \"vcat\" = " + Lit(vcat) + " AND " + extra +
		                   " LIMIT 1")
		           ->RowCount() > 0;
	};
	auto named = KeyEqSql("\"vname\"", Lit(vname)); // spec 268: as names compare, not as they are spelled
	return is("relations", named + " AND coalesce(\"rls\", '') <> ''") || is("relation_columns", named) ||
	       is("relation_write_values", named) || // spec 172: the operator's values on a write
	       is("keys", named) || is("role_object_caps", named) ||
	       is("references",
	          "(" + KeyEqSql("\"from_vname\"", Lit(vname)) + " OR " + KeyEqSql("\"to_vname\"", Lit(vname)) + ")");
}

bool PolicyStore::CatalogRelationShaped(const string &vcat, const string &vname) {
	auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND " + KeyEqSql("\"vname\"", Lit(vname));
	return catalog && catalog->Query("SELECT 1 FROM " + catalog->Tbl("relations") + where +
	                                 " AND coalesce(\"rls\", '') <> '' UNION ALL SELECT 1 FROM " +
	                                 catalog->Tbl("relation_columns") + where + " LIMIT 1")
	                          ->RowCount() > 0;
}

bool PolicyStore::CatalogRelationIsView(const string &vcat, const string &vname) {
	return catalog && catalog->Query("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	                                 " AND " + KeyEqSql("\"vname\"", Lit(vname)) + " AND \"form\" = 'view' LIMIT 1")
	                          ->RowCount() > 0;
}

bool PolicyStore::LiveAliasHolds(const string &vcat, const string &vname, optional_ptr<ClientContext> context) {
	if (!catalog) {
		return false;
	}
	auto read = [&](const string &sql) {
		return catalog->Query(sql);
	};
	if (!context || !context->transaction.HasActiveTransaction() || context->transaction.IsAutoCommit()) {
		return !AliasObjectAt(*catalog, read, vcat, vname).empty();
	}
	// a client's own transaction (dbt swaps a model in one): what it renamed and dropped so far is seen in it alone
	auto phys = AliasPhysAt(*catalog, read, vcat, vname);
	return !phys.empty() &&
	       Catalog::GetEntry(*context, EntryLookupInfo(CatalogType::TABLE_ENTRY, NamePath::KeyToQualified(phys)),
	                         OnEntryNotFound::RETURN_NULL) != nullptr;
}

bool PolicyStore::RelationCovers(const string &vcat, const string &vname, const string &home_object,
                                 optional_ptr<ClientContext> context) {
	if (LiveAliasHolds(vcat, vname, context)) {
		return true;
	}
	auto phys = home_object;
	if (phys.empty() && catalog) {
		phys = AliasPhysAt(
		    *catalog, [&](const string &sql) { return catalog->Query(sql); }, vcat, vname);
	}
	if (phys.empty()) {
		return false;
	}
	// looked up, never read: a remote table the client's transaction dropped is locked for a reader
	bool held = true; // what cannot be told is held
	try {
		ProbeConnection con(*catalog->Db());
		con.context->RunFunctionInTransaction([&]() {
			held = Catalog::GetEntry(*con.context,
			                         EntryLookupInfo(CatalogType::TABLE_ENTRY, NamePath::KeyToQualified(phys)),
			                         OnEntryNotFound::RETURN_NULL) != nullptr;
		});
	} catch (std::exception &) {
		held = true;
	}
	return held;
}

bool PolicyStore::CatalogRenameRelation(const string &vcat, const string &vname, const string &new_vname,
                                        const string &new_phys, optional_ptr<RecordWrite> write) {
	RequireCatalog(catalog, "acl_rename_relation");
	RequireNotReserved(new_vname);
	bool had_record = false;
	vector<CatalogBackend::PolicyChange> changes; // spec 213 C: the record's own rows - the old name and the new
	auto body = [&](const ReadFn &read, vector<string> &statements) {
		CaptureBefore(read, *catalog, write, vcat, {vname, new_vname});
		auto where = [&](const string &name) {
			return " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(name);
		};
		had_record = read("SELECT 1 FROM " + catalog->Tbl("relations") + where(vname))->RowCount() > 0;
		if (!had_record) {
			return; // a live alias's object: nothing recorded, the physical rename is the whole of it
		}
		changes = {{vcat, vname}, {vcat, new_vname}};
		statements.push_back("UPDATE " + catalog->Tbl("relations") + " SET \"vname\" = " + Lit(new_vname) +
		                     (new_phys.empty() ? string() : ", \"phys\" = " + Lit(new_phys)) + where(vname));
		for (auto table : {"relation_types", "object_columns", "column_comments", "relation_write_values"}) {
			statements.push_back("UPDATE " + string(catalog->Tbl(table)) + " SET \"vname\" = " + Lit(new_vname) +
			                     where(vname));
		}
		// the new name is current; the old one is gone on purpose and must not come back by REFRESH
		string parent, leaf;
		NamePath::SplitLeaf(new_vname, parent, leaf);
		if (!parent.empty()) {
			statements.push_back("DELETE FROM " + catalog->Tbl("schema_dropped") + " WHERE \"vcat\" = " + Lit(vcat) +
			                     " AND \"path\" = " + Lit(parent) + " AND \"name\" = " + Lit(leaf));
		}
	};
	auto version = catalog->WriteWithReads(body, CaptureAfter(*catalog, write, vcat), &changes);
	if (write) {
		write->version = version;
	}
	// lineage (spec 107/113): the old name ends, the new one begins - the backend follows a swap. The
	// rename itself is also a run (the worker's), from the old name to the new, field by field
	NoteDefinitionLineage(vcat, vname, "DROP");
	if (had_record) {
		NoteDefinitionLineage(vcat, new_vname, "CREATE");
	}
	return had_record;
}

namespace {

//! spec 234: the comment a grant row keeps - as written ('' takes it off), else what the row stored
string GrantCommentSql(const ReadFn &read, const string &table, const string &where,
                       optional_ptr<const string> comment) {
	if (comment) {
		return comment->empty() ? string("NULL") : Lit(*comment);
	}
	auto stored = read("SELECT \"comment\" FROM " + table + " WHERE " + where);
	if (stored->RowCount() == 0) {
		return "NULL";
	}
	auto held = stored->Collection().GetValue(0, 0);
	return held.IsNull() ? string("NULL") : Lit(held.ToString());
}

} // namespace

void PolicyStore::CatalogGrantSchema(const string &role, const string &vcat, const string &path,
                                     const string &caps_json, optional_ptr<const string> comment, const string &into,
                                     bool virtual_only, bool ensure_grant) {
	RequireCatalog(catalog, "acl_grant_schema");
	if (acl_detail::ParseCaps(caps_json, true).count("manage")) {
		throw BinderException("acl admin: `manage` is granted per catalog, not per schema - administering the ACL is "
		                      "catalog-scoped (spec 009)");
	}
	if (!CatalogObjectExists(vcat, path, "schema")) {
		throw BinderException("acl admin: schema \"%s.%s\" does not exist", vcat, path);
	}
	if (!into.empty()) {
		// spec 117 verification: a CREATE OR REPLACE in this home would replace a policy table
		RequireNotPolicyStore(*catalog, "the grant's INTO schema", into, true);
		// a target checked when granted, not when a CREATE first lands on it (spec 016)
		string database, schema;
		SplitPhysSchema(into, database, schema);
		if (catalog
		        ->Query("SELECT 1 FROM duckdb_schemas() WHERE database_name = " + Lit(database) +
		                " AND schema_name = " + Lit(schema))
		        ->RowCount() == 0) {
			throw BinderException("acl admin: physical schema \"%s\" does not exist (is its database attached?)", into);
		}
	}
	if (virtual_only && !into.empty()) {
		throw BinderException("acl admin: INTO and VIRTUAL ONLY are opposites - one names where the role creates, "
		                      "the other says it never does");
	}
	auto where = "\"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat) + " AND \"schema_path\" = " + Lit(path);
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (ensure_grant) {
			statements.push_back(EnsureGrantSql(role, vcat, false));
		}
		auto said = GrantCommentSql(read, catalog->Tbl("role_schemas"), where, comment);
		statements.push_back("DELETE FROM " + catalog->Tbl("role_schemas") + " WHERE " + where);
		statements.push_back("INSERT INTO " + catalog->Tbl("role_schemas") +
		                     "(\"role\", \"vcat\", \"schema_path\", \"caps\", \"inherited\", \"comment\", \"into\","
		                     " \"virtual_only\") VALUES (" +
		                     Lit(role) + ", " + Lit(vcat) + ", " + Lit(path) + ", " + Lit(caps_json) + ", false, " +
		                     said + ", " + (into.empty() ? "NULL" : Lit(into)) + ", " +
		                     (virtual_only ? "true" : "false") + ")");
	};
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}}; // spec 220: the role's grants
	catalog->WriteWithReads(write, nullptr, &changes);
	CatalogRematerializeSchemaCaps(vcat, path);
}

void PolicyStore::CatalogRevokeSchema(const string &role, const string &vcat, const string &path) {
	RequireCatalog(catalog, "acl_revoke_schema");
	auto where =
	    " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat) + " AND \"schema_path\" = " + Lit(path);
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}}; // spec 220: the role's grants
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		// a row inherited from a parent schema's grant is that grant's - the rematerialization below puts it back
		if (read("SELECT 1 FROM " + catalog->Tbl("role_schemas") + where + " AND NOT \"inherited\"")->RowCount() == 0) {
			bool inherits = read("SELECT 1 FROM " + catalog->Tbl("role_schemas") + where)->RowCount() > 0;
			ThrowNothingToRevoke(role,
			                     "grant on schema \"" + vcat + "." + path + "\"" +
			                         (inherits ? string(" (it inherits a parent schema's - revoke that one)") : ""));
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("role_schemas") + where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	// the subtree now inherits from whatever ancestor still states capabilities - or from nothing
	CatalogRematerializeSchemaCaps(vcat, path);
}

void PolicyStore::CatalogRematerializeSchemaCaps(const string &vcat, const string &path) {
	RequireCatalog(catalog, "acl_rematerialize_schema_caps");
	// One idempotent operation, many callers: granting, revoking, schema DDL and drift repair all
	// reduce to "rebuild this subtree from the nearest ancestor that states capabilities" (spec 015).
	// spec 220: the roles whose inherited rows go (read before) and the roles given new ones
	vector<CatalogBackend::PolicyChange> changes;
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		// (spec 116: a prefix in SQL is measured in SQL - a C++ byte count is no character count)
		auto in_subtree = [&](const string &column) {
			return path.empty() ? string("true")
			                    : "(" + column + " = " + Lit(path) + " OR " + KeyPrefixSql(column, Lit(path)) + ")";
		};
		auto schemas = read("SELECT \"path\" FROM " + catalog->Tbl("schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
		                    " AND " + in_subtree("\"path\"") + " ORDER BY length(\"path\")");
		ResultRows schemas_rows(*schemas);
		// every explicit grant of the catalog, per role, longest path first: the first ancestor in
		// that order is the nearest one, which is also what makes an explicit row stop the cascade
		auto rows = read("SELECT \"role\", \"schema_path\", \"caps\", \"into\", \"virtual_only\" FROM " +
		                 catalog->Tbl("role_schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
		                 " AND NOT \"inherited\""
		                 " ORDER BY \"role\", length(\"schema_path\") DESC");
		ResultRows rows_rows(*rows);
		struct SchemaGrant {
			string path;
			string caps;
			string into;
			bool virtual_only;
		};
		vector<string> roles;
		std::map<string, vector<SchemaGrant>> granted; // by the role exactly: `Analyst` is not `analyst`
		for (idx_t row = 0; row < rows->RowCount(); row++) {
			auto role = rows_rows.GetValue(0, row).ToString();
			auto caps = rows_rows.GetValue(2, row);
			auto into = rows_rows.GetValue(3, row);
			auto only = rows_rows.GetValue(4, row);
			if (!granted.count(role)) {
				roles.push_back(role);
			}
			granted[role].push_back({rows_rows.GetValue(1, row).ToString(), caps.IsNull() ? string() : caps.ToString(),
			                         into.IsNull() ? string() : into.ToString(),
			                         !only.IsNull() && only.GetValue<bool>()});
		}
		RolesIn(*catalog, read, "role_schemas",
		        " WHERE \"vcat\" = " + Lit(vcat) + " AND \"inherited\" AND " + in_subtree("\"schema_path\""), changes,
		        vcat);
		auto none_inherited = changes.empty();
		// drop what was inherited inside the subtree: it is about to be recomputed
		statements.push_back("DELETE FROM " + catalog->Tbl("role_schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"inherited\" AND " + in_subtree("\"schema_path\""));
		for (idx_t row = 0; row < schemas->RowCount(); row++) {
			auto schema_path = schemas_rows.GetValue(0, row).ToString();
			for (auto &role : roles) {
				for (auto &grant : granted[role]) {
					if (grant.path == schema_path) {
						break; // the schema states its own capabilities for this role
					}
					auto ancestor = grant.path + ".";
					if (schema_path.size() <= ancestor.size() ||
					    schema_path.compare(0, ancestor.size(), ancestor) != 0) {
						continue; // not an ancestor of this schema
					}
					statements.push_back("INSERT INTO " + catalog->Tbl("role_schemas") +
					                     "(\"role\", \"vcat\", \"schema_path\", \"caps\", \"inherited\","
					                     " \"into\", \"virtual_only\") VALUES (" +
					                     Lit(role) + ", " + Lit(vcat) + ", " + Lit(schema_path) + ", " +
					                     (grant.caps.empty() ? "NULL" : Lit(grant.caps)) + ", true, " +
					                     (grant.into.empty() ? "NULL" : Lit(grant.into)) + ", " +
					                     (grant.virtual_only ? "true" : "false") + ")");
					bool listed = false;
					for (auto &change : changes) {
						listed = listed || change.vname == role;
					}
					if (!listed) {
						changes.push_back({vcat, role, "role"});
					}
					break; // nearest ancestor found for this role; the next role is independent
				}
			}
		}
		if (none_inherited && changes.empty()) {
			statements.clear(); // spec 220: no row inherited before or after - no write, no version (spec 213 A)
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogExpandSchema(const string &vcat, const string &path, const string &phys_path) {
	RequireCatalog(catalog, "acl_expand_schema");
	RequireNotPolicyStore(*catalog, "the expansion", phys_path, true);
	auto names = PhysicalObjects(*catalog, phys_path);
	// the schema itself carries no physical path: what is visible inside it are the records below,
	// each of which can then be altered, dropped or granted on its own
	CatalogAddSchemaAlias(vcat, path, "", phys_path);
	// spec 220: a schema's records - anything in its catalog, its functions too
	vector<CatalogBackend::PolicyChange> changes {{vcat, string(), "catalog"}, {vcat, string(), "function"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		// spec 116: a source object whose name differs only by case from one the catalog holds (a record, a
		// schema, a grant) is not recorded - two objects for one name would make every read of it
		// ambiguous. acl_check_catalog reports it (`case_sibling`).
		auto stored = catalog->NamesUnder(vcat, NamePath::QuotePart(NamePath::FromKey(path).Head()));
		for (auto &name : names) {
			auto vname = NamePath::ChildKey(path, name);
			if (acl_detail::CatalogBackend::CaseSibling(vname, stored)) {
				continue;
			}
			auto exists = read("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
			                   " AND \"vname\" = " + Lit(vname));
			if (exists->RowCount() > 0) {
				continue; // an admin already registered this name: an expansion never overwrites
			}
			for (auto &statement :
			     RelationStatements(*catalog, vcat, vname, "alias", NamePath::ChildKey(phys_path, name), "", "", {}, "",
			                        "", phys_path)) {
				statements.push_back(statement);
			}
			stored.push_back(vname); // a case-sensitive source's second spelling is a sibling of this one
		}
		// re-expanding forgets earlier deliberate drops: the admin asked for the source as it is now
		statements.push_back("DELETE FROM " + catalog->Tbl("schema_dropped") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"path\" = " + Lit(path));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	CatalogRematerializeSchemaCaps(vcat, path);
}

int64_t PolicyStore::CatalogRefreshSchemaObjects(const string &vcat, const string &path, bool prune) {
	RequireCatalog(catalog, "acl_refresh_schema_objects");
	auto source = catalog->Query("SELECT \"origin\" FROM " + catalog->Tbl("schemas") +
	                             " WHERE \"vcat\" = " + Lit(vcat) + " AND \"path\" = " + Lit(path));
	if (source->RowCount() == 0) {
		throw BinderException("acl admin: schema \"%s.%s\" does not exist", vcat, path);
	}
	auto origin_value = source->Collection().GetValue(0, 0);
	if (origin_value.IsNull()) {
		throw BinderException("acl admin: schema \"%s.%s\" is a live alias, so it has nothing to refresh - it "
		                      "already shows what the source holds",
		                      vcat, path);
	}
	auto origin = origin_value.ToString();
	auto names = PhysicalObjects(*catalog, origin);
	int64_t changed = 0;
	// spec 220: a schema's records - anything in its catalog, its functions too
	vector<CatalogBackend::PolicyChange> changes {{vcat, string(), "catalog"}, {vcat, string(), "function"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		changed = 0;
		auto stored = catalog->NamesUnder(vcat, NamePath::QuotePart(NamePath::FromKey(path).Head()));
		for (auto &name : names) {
			auto vname = NamePath::ChildKey(path, name);
			if (acl_detail::CatalogBackend::CaseSibling(vname, stored)) {
				continue; // spec 116: never a second spelling of a held name (see CatalogExpandSchema)
			}
			auto known = read("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND \"vname\" = " + Lit(vname) + " UNION ALL SELECT 1 FROM " +
			                  catalog->Tbl("schema_dropped") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND \"path\" = " + Lit(path) + " AND \"name\" = " + Lit(name));
			if (known->RowCount() > 0) {
				continue; // already registered, or dropped on purpose and not to be resurrected
			}
			for (auto &statement : RelationStatements(*catalog, vcat, vname, "alias", NamePath::ChildKey(origin, name),
			                                          "", "", {}, "", "", origin)) {
				statements.push_back(statement);
			}
			stored.push_back(vname); // a case-sensitive source's second spelling is a sibling of this one
			changed++;
		}
		if (!prune) {
			return;
		}
		// only records this expansion produced are pruned: what an admin registered by hand is theirs
		auto stale = read("SELECT \"vname\" FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
		                  " AND \"origin\" = " + Lit(origin) + " AND " + KeyPrefixSql("\"vname\"", Lit(path)));
		ResultRows stale_rows(*stale);
		for (idx_t row = 0; row < stale->RowCount(); row++) {
			auto vname = stale_rows.GetValue(0, row).ToString();
			auto same_named_function = SameNamedFunction(*catalog, read, vcat, vname);
			string parent, name;
			NamePath::SplitLeaf(vname, parent, name);
			if (parent != path || std::find(names.begin(), names.end(), name) != names.end()) {
				continue;
			}
			for (auto table : {"relations", "relation_columns", "relation_types", "column_comments", "role_object_caps",
			                   "relation_write_values"}) {
				if (same_named_function && string(table) == "role_object_caps") {
					continue; // spec 268: the function's too - the row cannot tell them apart
				}
				statements.push_back("DELETE FROM " + catalog->Tbl(table) + " WHERE \"vcat\" = " + Lit(vcat) +
				                     " AND \"vname\" = " + Lit(vname));
			}
			// a vanished relation takes only its own key: a same-named table function keeps its rows
			statements.push_back("DELETE FROM " + catalog->Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
			                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'relation'");
			statements.push_back("DELETE FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
			                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'relation'");
			changed++;
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	return changed;
}

//! The stored key of one object, as the csv the writers take - what an ALTER carries through so a
//! redefinition does not silently drop a declaration (spec 048).
string PolicyStore::ExistingKeyCsv(const string &vcat, const string &vname, const string &kind) {
	auto rows = catalog->Query("SELECT \"column\" FROM " + catalog->Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
	                           " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind) + " ORDER BY \"pos\"");
	ResultRows rows_rows(*rows);
	vector<string> columns;
	for (idx_t row = 0; row < rows->RowCount(); row++) {
		columns.push_back(rows_rows.GetValue(0, row).ToString());
	}
	return NameListText(columns); // spec 194: read back by ReadNameList
}

void PolicyStore::CatalogSetKey(const string &vcat, const string &vname, const string &kind, const string &pk) {
	RequireCatalog(catalog, "acl_set_key");
	// the target must exist: silently keying a name that is not there is a typo kept forever
	if (StringUtil::CIEquals(kind, "relation")) {
		auto exists = catalog->Query("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
		                             " AND \"vname\" = " + Lit(vname));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: relation \"%s.%s\" does not exist", vcat, vname);
		}
	} else {
		auto exists = catalog->Query("SELECT 1 FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
		                             " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: %s function \"%s.%s\" does not exist", kind, vcat, vname);
		}
	}
	// validate against the stored schema when there is one; none stored = nothing checkable
	vector<string> known;
	auto rows =
	    catalog->Query("SELECT \"name\" FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	                   " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
	ResultRows rows_rows(*rows);
	for (idx_t row = 0; row < rows->RowCount(); row++) {
		known.push_back(StringUtil::Lower(rows_rows.GetValue(0, row).ToString()));
	}
	// the declared marks and the projection's expressions: an explicitly nullable or a masked column
	// is refused as a key here exactly as it is where the object is declared (spec 048)
	case_insensitive_map_t<int8_t> marks;
	auto marked = catalog->Query("SELECT \"name\", \"nullable\" FROM " + catalog->Tbl("object_columns") +
	                             " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
	                             " AND \"kind\" = " + Lit(kind) + " AND \"nullable\" IS NOT NULL");
	ResultRows marked_rows(*marked);
	for (idx_t row = 0; row < marked->RowCount(); row++) {
		marks[marked_rows.GetValue(0, row).ToString()] = marked_rows.GetValue(1, row).GetValue<bool>() ? 1 : 0;
	}
	vector<std::pair<string, string>> masked;
	if (StringUtil::CIEquals(kind, "relation")) {
		auto declared =
		    catalog->Query("SELECT \"name\", \"expr\", \"nullable\" FROM " + catalog->Tbl("relation_columns") +
		                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " ORDER BY \"pos\"");
		ResultRows declared_rows(*declared);
		vector<string> projected;
		for (idx_t row = 0; row < declared->RowCount(); row++) {
			if (declared_rows.GetValue(0, row).IsNull()) {
				// spec 158 stage 2: the star - its columns are the stored schema's (known), its REPLACEs computed
				auto star = declared_rows.GetValue(1, row);
				for (auto &replaced : ReadStarParts(star.IsNull() ? string() : star.ToString()).replaced) {
					masked.push_back(replaced);
				}
				continue;
			}
			auto name = declared_rows.GetValue(0, row).ToString();
			auto expr = declared_rows.GetValue(1, row);
			masked.emplace_back(name, expr.IsNull() ? string() : expr.ToString());
			auto nullable = declared_rows.GetValue(2, row);
			if (!nullable.IsNull()) {
				marks[name] = nullable.GetValue<bool>() ? 1 : 0;
			}
			projected.push_back(StringUtil::Lower(name));
		}
		if (known.empty()) {
			known = projected;
		}
	}
	// a bare alias declares nothing, but its source may bind here: probe it for the validation alone,
	// storing nothing - a source that does not bind leaves the key uncheckable-accepted (spec 048)
	if (known.empty() && StringUtil::CIEquals(kind, "relation")) {
		auto phys_row = catalog->Query("SELECT \"phys\" FROM " + catalog->Tbl("relations") +
		                               " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		if (phys_row->RowCount() > 0 && !phys_row->Collection().GetValue(0, 0).IsNull()) {
			auto phys = phys_row->Collection().GetValue(0, 0).ToString();
			vector<std::pair<string, string>> probed;
			if (!phys.empty() && catalog->ProbeSchema("SELECT * FROM " + NamePath::KeyToSql(phys), false, {}, probed)) {
				for (auto &entry : probed) {
					known.push_back(StringUtil::Lower(entry.first));
				}
			}
		}
	}
	auto key_rows = catalog->KeyStatements(vcat, vname, kind, pk, known, marks, &masked);
	// spec 220: a relation's key is its own rows (keys, object_columns); a function's is the function model's -
	// anything
	vector<CatalogBackend::PolicyChange> changes;
	if (StringUtil::CIEquals(kind, "relation")) {
		changes.push_back({vcat, vname});
	} else {
		changes.push_back({vcat, vname, "function"}); // a function's key: its own rows
	}
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) { statements = key_rows; }, nullptr,
	                        &changes);
}

void PolicyStore::CatalogAddFunction(const string &vcat, const string &vname, const string &kind, const string &form,
                                     const string &target, const string &template_sql, const string &params,
                                     const string &returns, const string &pk,
                                     const case_insensitive_map_t<int8_t> &nullable_marks_p, bool pk_carried) {
	RequireCatalog(catalog, "acl_add_function");
	RequireNotReserved(vname);
	// spec 194: the declaration is read by duckdb's parser where it is written - a parameter list as a macro's, a
	// table's result as a CREATE TABLE's columns (its NOT NULL ones marked), a scalar's as one type
	ReadDeclaredParameters(params, "the parameter list");
	auto nullable_marks = nullable_marks_p;
	if (form == "macro") {
		if (kind == "scalar") {
			RequireOneExpression("the scalar function's template", template_sql); // spec 148
		}
		RequireNotPolicyStore(*catalog, "the function's template", string(), false, template_sql, kind == "scalar",
		                      CatalogBackend::DeclaredTypes(params));
	}
	auto created_by = CreatedByLit(*catalog, "functions",
	                               " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
	                                   " AND \"kind\" = " + Lit(kind));
	vector<string> statements = {"DELETE FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
	                                 " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind),
	                             "DELETE FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
	                                 " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind),
	                             "INSERT INTO " + catalog->Tbl("functions") + " VALUES (" + Lit(vcat) + ", " +
	                                 Lit(vname) + ", " + Lit(kind) + ", " + Lit(form) + ", " + Lit(target) + ", " +
	                                 Lit(template_sql) + ", NULL, " + Lit(params) + ", " + created_by + ")"};
	// A declared result is the truth and needs no probe: an argument-dependent template cannot be
	// typed from NULLs anyway, and binding admin SQL at write time touches the sources.
	vector<std::pair<string, string>> schema;
	bool derived = false;
	if (!returns.empty()) {
		if (kind == "scalar") {
			schema.emplace_back("value", ReadDeclaredType(returns, "the declared return type")); // its type only
		} else {
			schema = CatalogBackend::DeclaredResult(returns, &nullable_marks);
		}
	} else if (form == "macro") {
		derived = catalog->ProbeSchema(template_sql, kind == "scalar", CatalogBackend::DeclaredTypes(params), schema);
	}
	for (auto &statement : catalog->ColumnSchemaStatements(vcat, vname, kind, schema, derived, nullable_marks)) {
		statements.push_back(statement);
	}
	vector<string> known;
	for (auto &entry : schema) {
		known.push_back(StringUtil::Lower(entry.first));
	}
	for (auto &statement : catalog->KeyStatements(vcat, vname, kind, pk, known, nullable_marks, nullptr, pk_carried)) {
		statements.push_back(statement);
	}
	// spec 220: the function's own rows (functions, object_columns, keys)
	vector<CatalogBackend::PolicyChange> changes {{vcat, vname, "function"}};
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &out) { out = statements; }, nullptr, &changes);
	if (kind == "table") {
		NoteFunctionLineage(vcat, vname, "CREATE");
	}
}

string PolicyStore::NormalizeGrantVersions(const string &written) {
	RequireCatalog(catalog, "acl grant");
	return NormalizeVersions(written, [&](const string &sql) {
		auto result = catalog->Query("SELECT CAST((" + sql + ") AS VARCHAR)");
		auto value = result->Collection().GetValue(0, 0);
		return value.IsNull() ? string() : value.ToString();
	});
}

namespace {

//! spec 167: the versions a grant row keeps - `versions` normalized where written, else what the row stored (a
//! rewrite of its other parts: ALTER GRANT, a repair), read in the write's own transaction
string GrantVersionsSql(const ReadFn &read, const string &table, const string &where,
                        optional_ptr<const string> normalized) {
	if (normalized) {
		return normalized->empty() ? string("NULL") : Lit(*normalized);
	}
	auto stored = read("SELECT \"versions\" FROM " + table + " WHERE " + where);
	if (stored->RowCount() == 0 || stored->Collection().GetValue(0, 0).IsNull()) {
		return "NULL";
	}
	return Lit(stored->Collection().GetValue(0, 0).ToString());
}

} // namespace

void PolicyStore::CatalogGrant(const string &role, const string &vcat, const string &caps_json, bool is_main,
                               const string &rls, const string &written_columns, bool judge_columns, bool judge_caps,
                               optional_ptr<const string> versions, optional_ptr<const string> comment) {
	RequireCatalog(catalog, "acl_grant_catalog");
	// spec 158: a catalog grant states no columns - which columns a role sees, and masked how, is the object grant's;
	// a row rebuilt from a stored one keeps what it has (the read refuses it)
	auto columns = written_columns;
	StringUtil::Trim(columns);
	if (judge_columns && !columns.empty()) {
		throw BinderException("acl admin: a catalog grant takes no column list - which columns a role sees, and "
		                      "masked how, is said on the object's grant (GRANT TABLE <catalog>.<name> TO ROLE <role> "
		                      "COLUMNS (…) MASK (…), spec 158)");
	}
	string normalized;
	if (versions) {
		normalized = NormalizeGrantVersions(*versions);
	}
	RequirePolicyFreeExpressions(*catalog, "the grant's RLS", rls, {});
	if (vcat.empty()) {
		throw BinderException("acl admin: a grant needs a catalog name");
	}
	acl_detail::ParseCaps(caps_json, judge_caps); // validate before persisting
	// the verdict is read on the connection that writes it (spec 027), so what it judges the predicate
	// against is the catalog this grant commits into
	// spec 220: the role's grants only - its chunk, its being known, its role sets' resolutions
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto checked = catalog->CatalogPredicateChecked(read, vcat, rls);
		auto where = "\"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat);
		auto kept = GrantVersionsSql(read, catalog->Tbl("role_catalogs"), where,
		                             versions ? optional_ptr<const string>(&normalized) : nullptr);
		auto said = GrantCommentSql(read, catalog->Tbl("role_catalogs"), where, comment);
		statements.push_back("DELETE FROM " + catalog->Tbl("role_catalogs") + " WHERE " + where);
		statements.push_back(
		    "INSERT INTO " + catalog->Tbl("role_catalogs") +
		    "(\"role\", \"vcat\", \"is_main\", \"caps\", \"rls\", \"columns\", \"rls_checked\", \"versions\","
		    " \"comment\") VALUES (" +
		    Lit(role) + ", " + Lit(vcat) + ", " + (is_main ? "true" : "false") + ", " + Lit(caps_json) + ", " +
		    Lit(rls) + ", " + Lit(columns) + ", " + (rls.empty() ? "NULL" : (checked ? "true" : "false")) + ", " +
		    kept + ", " + said + ")");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	NoteGrantLineage(vcat); // spec 107: what the role sees changed
}

void ThrowNothingToRevoke(const string &role, const string &what) {
	// spec 150 4a: a revoke of nothing is refused - a name that only looks like the role's (another script's letter,
	// another spelling) would answer success and leave the grant in place
	throw BinderException("acl admin: %s holds no %s - nothing to revoke",
	                      role.empty() ? string("ALL ROLES") : "role \"" + role + "\"", what);
}

void PolicyStore::CatalogRevoke(const string &role, const string &vcat) {
	RequireCatalog(catalog, "acl_revoke_catalog");
	auto held = [&](const char *table) {
		return catalog
		           ->Query("SELECT 1 FROM " + catalog->Tbl(table) + " WHERE \"role\" = " + Lit(role) +
		                   " AND \"vcat\" = " + Lit(vcat) + " LIMIT 1")
		           ->RowCount() > 0;
	};
	if (!held("role_catalogs") && !held("role_object_caps") && !held("role_schemas")) {
		ThrowNothingToRevoke(role, "grant on catalog \"" + vcat + "\"");
	}
	vector<string> rows = {"DELETE FROM " + catalog->Tbl("role_catalogs") + " WHERE \"role\" = " + Lit(role) +
	                           " AND \"vcat\" = " + Lit(vcat),
	                       "DELETE FROM " + catalog->Tbl("role_object_caps") + " WHERE \"role\" = " + Lit(role) +
	                           " AND \"vcat\" = " + Lit(vcat),
	                       // spec 268: its schema grants too - left, the next grant in the catalog woke them
	                       "DELETE FROM " + catalog->Tbl("role_schemas") + " WHERE \"role\" = " + Lit(role) +
	                           " AND \"vcat\" = " + Lit(vcat)};
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}}; // spec 220: the role's grants only
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) { statements = rows; }, nullptr, &changes);
	NoteGrantLineage(vcat); // spec 107
}

namespace {

//! Builds the name test for a given column, so one call covers a single object (`"vname" = 'x'`) and a
//! whole schema prefix alike.
using NamePred = std::function<string(const char *)>;

NamePred ExactName(const string &vname) {
	return [vname](const char *column) {
		return "\"" + string(column) + "\" = " + Lit(vname);
	};
}

NamePred PrefixName(const string &path) {
	return [path](const char *column) {
		return KeyPrefixSql("\"" + string(column) + "\"", Lit(path));
	};
}

//! A reference is a declared join path between two objects (spec 022). When either end goes the path
//! is not a hint any more, it is a lie - so it goes with the end, and so do the columns it recorded.
//! Nothing is refused: a reference grants nothing, so it must never stand in the way of a drop.
void DropReferencesNaming(CatalogBackend &catalog, const string &vcat, const NamePred &pred,
                          vector<string> &statements) {
	auto in_cat = " WHERE \"vcat\" = " + Lit(vcat) + " AND ";
	auto ends = "(" + pred("from_vname") + " OR " + pred("to_vname") + ")";
	// the columns first: their rows are found through the references they belong to
	statements.push_back("DELETE FROM " + catalog.Tbl("reference_columns") + in_cat +
	                     "\"name\" IN (SELECT \"name\" FROM " + catalog.Tbl("references") + in_cat + ends + ")");
	statements.push_back("DELETE FROM " + catalog.Tbl("references") + in_cat + ends);
}

//! What a grant recorded about one name: the grant itself and the projection probed for it (spec 026).
//! `role_object_caps` is keyed by name alone, so a name shared by a relation and a function has one
//! row for both - which is why this is only called once nothing of that name is left.
void DropGrantRowsFor(CatalogBackend &catalog, const string &vcat, const NamePred &pred, vector<string> &statements) {
	auto in_cat = " WHERE \"vcat\" = " + Lit(vcat) + " AND ";
	statements.push_back("DELETE FROM " + catalog.Tbl("role_object_caps") + in_cat + pred("vname"));
}

} // namespace

void PolicyStore::CatalogDropRelation(const string &vcat, const string &vname, optional_ptr<RecordWrite> write,
                                      bool record) {
	RequireCatalog(catalog, "acl_drop_relation");
	// dropping something that is not there is an error, not a silent success (spec 010) - the other
	// kinds already said so; the relation drop was the one that stayed quiet. DROP … IF EXISTS is
	// how a re-runnable script asks for the silent version (spec 013).
	if (!CatalogObjectExists(vcat, vname, "relation")) {
		throw BinderException("acl admin: relation \"%s.%s\" does not exist", vcat, vname);
	}
	// One transaction for the reads that decide and every row that goes (the 2026-09-03 review): a
	// drop that read outside and wrote twice could leave the object's grants live after its record
	// was gone - access the admin believed revoked. The other writers already use this shape.
	vector<CatalogBackend::PolicyChange> changes;
	auto version = catalog->WriteWithReads(
	    [&](const ReadFn &read, vector<string> &statements) {
		    CaptureBefore(read, *catalog, write, vcat, {vname});
		    // a function of the same name keeps the grant, because the grant row cannot tell them apart
		    auto same_named_function = SameNamedFunction(*catalog, read, vcat, vname);
		    if (!record && !same_named_function) {
			    RequireNoGrantTakenOver(*catalog, read, vcat, vname);
		    }
		    // spec 154: the same tables a record's undo reads, so neither can miss one the other has
		    auto sources = RelationRowSources(*catalog, vcat, vname);
		    // spec 213 C: an object's own rows - and (spec 220) the roles whose grants on it go with it; a reference
		    // going with it is anything, the full flush
		    bool references_go = false;
		    std::set<string> roles_go;
		    for (auto &source : sources) {
			    if (source.grants && !same_named_function) {
				    auto roles = read("SELECT DISTINCT \"role\" FROM " + catalog->Tbl(source.table) + source.where);
				    ResultRows role_rows(*roles);
				    for (idx_t row = 0; row < role_rows.Count(); row++) {
					    roles_go.insert(role_rows.GetValue(0, row).ToString());
				    }
			    } else if (StringUtil::StartsWith(source.table, "reference") &&
			               read("SELECT 1 FROM " + catalog->Tbl(source.table) + source.where + " LIMIT 1")->RowCount() >
			                   0) {
				    references_go = true;
			    }
		    }
		    if (!references_go && roles_go.size() < DECLARED_CHANGES_MAX) {
			    changes = {{vcat, vname}};
			    for (auto &role : roles_go) {
				    changes.push_back({vcat, role, "role"});
			    }
		    }
		    for (auto &source : sources) {
			    if (!source.mark && !(source.grants && same_named_function)) {
				    statements.push_back("DELETE FROM " + catalog->Tbl(source.table) + source.where);
			    }
		    }
		    // a record an expansion produced is remembered as dropped, so the next REFRESH does not
		    // bring it back: excluding one object is the whole reason to expand a schema instead of
		    // aliasing it
		    auto origin = read("SELECT \"origin\" FROM " + catalog->Tbl("relations") +
		                       " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		    if (origin->RowCount() > 0 && !origin->Collection().GetValue(0, 0).IsNull()) {
			    string parent, leaf;
			    NamePath::SplitLeaf(vname, parent, leaf);
			    if (!parent.empty()) {
				    statements.push_back("INSERT OR IGNORE INTO " + catalog->Tbl("schema_dropped") +
				                         " (\"vcat\", \"path\", \"name\") VALUES (" + Lit(vcat) + ", " + Lit(parent) +
				                         ", " + Lit(leaf) + ")");
			    }
		    }
	    },
	    CaptureAfter(*catalog, write, vcat), &changes);
	if (write) {
		write->version = version;
	}
	NoteDefinitionLineage(vcat, vname, "DROP");
}

namespace {

//! The record `now` is still the one an image shows: its form, physical name and body, and its own facts - what
//! somebody who wrote the record again (the operator, another node after its commit's probes) would not leave equal
bool SameRecord(const vector<RelationRowSource> &sources, const PolicyStore::RelationRows &now,
                const PolicyStore::RelationRows &image) {
	if (now.record.empty() || now.record != image.record) {
		return false;
	}
	for (idx_t table = 0; table < sources.size(); table++) {
		if (sources[table].own && now.tables[table].rows != image.tables[table].rows) {
			return false;
		}
	}
	return true;
}

//! A name's rows taken as a drop takes them (a same-named function keeps the grant rows it shares), then the tables
//! the change wrote put back as it found them (its mark) - never a row it did not write, which the drop of something
//! else since may have meant to end
void TakeName(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname,
              const PolicyStore::RelationChange &change, vector<string> &statements) {
	bool same_named_function = SameNamedFunction(catalog, read, vcat, vname);
	bool aliased = !AliasPhysAt(catalog, read, vcat, vname).empty();
	auto sources = RelationRowSources(catalog, vcat, vname);
	for (idx_t table = 0; table < sources.size(); table++) {
		// spec 268: a grant the change found on a live alias's object is that object's, not its to take
		bool found = aliased && !Changed(change, table) && !change.before.tables[table].rows.empty();
		if (!(sources[table].grants && same_named_function) && !found) {
			statements.push_back("DELETE FROM " + catalog.Tbl(sources[table].table) + sources[table].where);
			if (Changed(change, table)) {
				InsertRows(catalog, sources[table], change.before.tables[table], statements);
			}
		}
	}
}

//! A name's tables the change wrote put back as they were before it
void PutBack(CatalogBackend &catalog, const string &vcat, const string &vname,
             const PolicyStore::RelationChange &change, vector<string> &statements) {
	auto sources = RelationRowSources(catalog, vcat, vname);
	for (idx_t table = 0; table < sources.size(); table++) {
		if (Changed(change, table)) {
			statements.push_back("DELETE FROM " + catalog.Tbl(sources[table].table) + sources[table].where);
			InsertRows(catalog, sources[table], change.before.tables[table], statements);
		}
	}
}

//! The undo of one record write, judged inside its own transaction (`read`): its statements, or UndoRefused
void UndoStatements(CatalogBackend &catalog, const ReadFn &read, const string &vcat,
                    const PolicyStore::RecordWrite &write, const vector<int64_t> &own, bool takes_created,
                    vector<string> &statements) {
	using Outcome = PolicyStore::RecordUndoOutcome;
	auto sources = RelationRowSources(catalog, vcat, write.names[0].first);
	vector<PolicyStore::RelationRows> now;
	for (auto &name : write.names) {
		now.push_back(ReadRelationRows(read, catalog, vcat, name.first));
	}
	auto &first = write.names[0].second;
	if (write.names.size() == 1 && first.before.record.empty() && !first.after.record.empty()) {
		// a record the write created goes as a drop takes it - what was written on it meanwhile too: an object that
		// never committed holds nothing - but not marked dropped: the rows the write found come back (its mark).
		// Only while it is still that record: one written again since is not ours
		if (!SameRecord(sources, now[0], first.after)) {
			throw UndoRefused {Outcome::CHANGED_SINCE};
		}
		TakeName(catalog, read, vcat, write.names[0].first, first, statements);
		return;
	}
	if (takes_created && write.names.size() == 2) {
		// a rename of a record this transaction created is taken where it is, the same way - else a touched swap
		// would leave a record of nothing - and goes back to its old name while that is free (the create's own undo
		// then takes it there; a name somebody took since is theirs)
		auto &moved = write.names[1];
		if (!SameRecord(sources, now[1], moved.second.after)) {
			throw UndoRefused {Outcome::CHANGED_SINCE};
		}
		TakeName(catalog, read, vcat, moved.first, moved.second, statements);
		if (now[0].record.empty()) {
			PutBack(catalog, vcat, write.names[0].first, first, statements);
		}
		return;
	}
	if (write.names.size() == 1 && !first.before.record.empty() && first.after.record.empty()) {
		// a record the write dropped comes back into a store only this transaction wrote since: a cascade elsewhere
		// (a role, a schema, a catalog dropped; a catalog grant revoked) never touches the name's rows, which the drop
		// already took, so the comparison below cannot see it - the store's version does
		// spec 219: this write took the version row first - the row holds its own bump, the store's version is one less
		auto current = read("SELECT CAST(\"value\" AS BIGINT) - 1 FROM " + catalog.Tbl("meta") +
		                    " WHERE \"key\" = 'policy_version'");
		auto at = ResultRows(*current).GetValue(0, 0).GetValue<int64_t>();
		int64_t ours = 0;
		for (auto mine : own) {
			ours += mine > write.version && mine <= at ? 1 : 0;
		}
		if (at - write.version != ours) {
			throw UndoRefused {Outcome::WRITTEN_SINCE};
		}
	}
	// anything else - a drop that may come back, a replaced view, a rename - while every name's rows are what the
	// write left: an operator's write, another session's, is never undone over
	for (idx_t index = 0; index < write.names.size(); index++) {
		for (idx_t table = 0; table < sources.size(); table++) {
			if (now[index].tables[table].rows != write.names[index].second.after.tables[table].rows) {
				throw UndoRefused {Outcome::CHANGED_SINCE};
			}
		}
	}
	for (auto &name : write.names) {
		PutBack(catalog, vcat, name.first, name.second, statements);
	}
}

} // namespace

PolicyStore::RecordUndoOutcome PolicyStore::CatalogUndoRecordWrite(const string &vcat, const RecordWrite &write,
                                                                   vector<int64_t> &own, bool takes_created) {
	if (!catalog || catalog->Tbl("relations") != write.store) {
		return RecordUndoOutcome::OTHER_STORE; // acl_use_db moved the store since: the write was another store's
	}
	auto sources = RelationRowSources(*catalog, vcat, write.names.empty() ? string() : write.names[0].first);
	bool any = false;
	for (auto &name : write.names) {
		if (name.second.before.tables.size() != sources.size() || name.second.after.tables.size() != sources.size()) {
			return RecordUndoOutcome::CHANGED_SINCE;
		}
		for (idx_t table = 0; table < sources.size(); table++) {
			any = any || Changed(name.second, table);
		}
	}
	if (!any) {
		return RecordUndoOutcome::UNDONE; // the write changed nothing
	}
	int64_t version = 0;
	try {
		version = catalog->WriteWithReads(
		    [&](const ReadFn &read, vector<string> &statements) {
			    UndoStatements(*catalog, read, vcat, write, own, takes_created, statements);
		    },
		    "policy_version", nullptr);
	} catch (const UndoRefused &refused) {
		return refused.outcome;
	}
	own.push_back(version);
	return RecordUndoOutcome::UNDONE;
}

void PolicyStore::NoteDefinitionLineageIfChanged(const string &vcat, const string &vname, bool announced,
                                                 const string &store) {
	auto db = instance.lock();
	if (!db || !audit || !catalog || !lineage_worker || !LineageOn(*db) || catalog->Tbl("relations") != store) {
		return;
	}
	bool exists = catalog
	                  ->Query("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	                          " AND \"vname\" = " + Lit(vname))
	                  ->RowCount() > 0;
	if (exists != announced) {
		NoteDefinitionLineage(vcat, vname, exists ? "CREATE" : "DROP");
	}
}

void PolicyStore::CatalogSetComment(const string &vcat, const string &vname, const string &kind, const string &column,
                                    const string &comment) {
	RequireCatalog(catalog, "acl_comment");
	// spec 220: a relation's comment (or its column's) is its own rows; anything else's - a schema, a function, a
	// catalog - is anything
	vector<CatalogBackend::PolicyChange> changes;
	if (kind == "relation") {
		changes.push_back({vcat, vname});
	} else if (kind == "schema") {
		changes.push_back({vcat, string(), "catalog"}); // a schema's: anything in its catalog
	} else if (kind == "table" || kind == "scalar" || kind == "function") {
		changes.push_back({vcat, vname, "function"});
	}
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto value = comment.empty() ? string("NULL") : Lit(comment);
		if (!column.empty()) {
			// spec 143: clearing a comment kept beside a relation needs no source - one whose column the source
			// dropped, or one a relation stopped showing when it declared its columns (the check's
			// comment_column_missing) - so it comes first, whatever the relation is now
			if (comment.empty() && kind == "relation") {
				auto kept = read("SELECT \"column_name\" FROM " + catalog->Tbl("column_comments") +
				                 " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
				ResultRows kept_rows(*kept);
				for (idx_t i = 0; i < kept_rows.Count(); i++) {
					auto name = kept_rows.GetValue(0, i).ToString();
					if (StringUtil::CIEquals(name, column)) {
						statements.push_back("DELETE FROM " + catalog->Tbl("column_comments") +
						                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
						                     " AND \"column_name\" = " + Lit(name));
						return;
					}
				}
			}
			// a column as the catalog compares names (one ASCII fold), kept in its stored spelling
			auto exists =
			    read("SELECT \"name\" FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
			         " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind) + " AND " +
			         KeyFoldSql("\"name\"") + " = " + KeyFoldSql(Lit(column)));
			if (exists->RowCount() == 0 && kind == "relation") {
				// spec 143: a relation over a source that declares no column list (an alias, an RLS-only one) reads
				// its source's columns live; a column's virtual comment is kept beside it, the column as the source
				// spells it. A relation that declares its columns keeps theirs in object_columns - and never takes a
				// comment for a source column its list does not read
				auto alias = read("SELECT r.\"phys\" FROM " + catalog->Tbl("relations") +
				                  " r WHERE r.\"vcat\" = " + Lit(vcat) + " AND r.\"vname\" = " + Lit(vname) +
				                  " AND r.\"form\" IN ('alias', 'subquery') AND coalesce(r.\"phys\", '') <> ''"
				                  " AND NOT EXISTS (SELECT 1 FROM " +
				                  catalog->Tbl("relation_columns") +
				                  " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\")");
				if (alias->RowCount() == 1) {
					auto phys = ResultRows(*alias).GetValue(0, 0).ToString();
					vector<std::pair<string, string>> probed;
					string spelled;
					if (catalog->ProbeSchema("SELECT * FROM " + NamePath::KeyToSql(phys), false, {}, probed)) {
						for (auto &c : probed) {
							if (StringUtil::CIEquals(c.first, column)) {
								spelled = c.first;
							}
						}
					}
					if (spelled.empty()) {
						throw BinderException("acl admin: \"%s.%s\" has no column \"%s\" - its source \"%s\" has none "
						                      "of that name",
						                      vcat, vname, column, phys);
					}
					auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
					             " AND \"column_name\" = " + Lit(spelled);
					statements.push_back("DELETE FROM " + catalog->Tbl("column_comments") + where);
					if (!comment.empty()) {
						statements.push_back("INSERT INTO " + catalog->Tbl("column_comments") + " VALUES (" +
						                     Lit(vcat) + ", " + Lit(vname) + ", " + Lit(spelled) + ", " + Lit(comment) +
						                     ")");
					}
					return;
				}
			}
			if (exists->RowCount() != 1) {
				throw BinderException("acl admin: \"%s.%s\" has no column \"%s\" (its schema may be unknown - "
				                      "run acl_refresh_schema)",
				                      vcat, vname, column);
			}
			auto stored = ResultRows(*exists).GetValue(0, 0).ToString();
			statements.push_back("UPDATE " + catalog->Tbl("object_columns") + " SET \"comment\" = " + value +
			                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
			                     " AND \"kind\" = " + Lit(kind) + " AND \"name\" = " + Lit(stored));
			return;
		}
		if (kind == "schema") {
			auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"path\" = " + Lit(vname);
			auto exists = read("SELECT 1 FROM " + catalog->Tbl("schemas") + where);
			if (exists->RowCount() == 0) {
				throw BinderException("acl admin: schema \"%s.%s\" does not exist", vcat, vname);
			}
			statements.push_back("UPDATE " + catalog->Tbl("schemas") + " SET \"comment\" = " + value + where);
			return;
		}
		auto table = kind == "relation" ? "relations" : "functions";
		auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
		             (kind == "relation" ? string() : " AND \"kind\" = " + Lit(kind));
		auto exists = read("SELECT 1 FROM " + catalog->Tbl(table) + where);
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: \"%s.%s\" does not exist", vcat, vname);
		}
		statements.push_back("UPDATE " + catalog->Tbl(table) + " SET \"comment\" = " + value + where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

idx_t PolicyStore::CatalogRefreshSchema(const string &vcat, const string &vname) {
	RequireCatalog(catalog, "acl_refresh_schema");
	idx_t refreshed = 0;
	// spec 220: the object's facts (all of the catalog's: anything in it) and the roles whose grant rows it re-judged
	vector<CatalogBackend::PolicyChange> changes;
	if (vname.empty()) {
		changes.push_back({vcat, string(), "catalog"});
	} else {
		changes.push_back({vcat, vname});
	}
	auto role_changed = [&](const string &role) {
		for (auto &change : changes) {
			if (change.kind == "role" && change.vname == role) {
				return;
			}
		}
		changes.push_back({vcat, role, "role"});
	};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		string name_filter = vname.empty() ? string() : " AND \"vname\" = " + Lit(vname);
		// a declared schema is never re-derived: it is the admin's statement of fact
		auto declared = read("SELECT \"vname\", \"kind\" FROM " + catalog->Tbl("object_columns") +
		                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"derived\" = false" + name_filter);
		ResultRows declared_rows(*declared);
		case_insensitive_set_t declared_keys;
		for (idx_t row = 0; row < declared->RowCount(); row++) {
			declared_keys.insert(declared_rows.GetValue(0, row).ToString() + "\x1f" +
			                     declared_rows.GetValue(1, row).ToString());
		}
		// What a re-derivation must not lose: the declared nullability marks (spec 048) and the
		// column comments (spec 010) ride in object_columns beside the derived schema, and the schema
		// statements rewrite the rows - so both are read first and written back after (spec 039
		// review: ANALYZE used to drop them).
		auto rederive = [&](const string &object, const string &kind, const vector<std::pair<string, string>> &schema,
		                    bool derived, case_insensitive_map_t<int8_t> marks) {
			auto kept = read("SELECT \"name\", \"nullable\", \"comment\" FROM " + catalog->Tbl("object_columns") +
			                 " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(object) + " AND \"kind\" = " +
			                 Lit(kind) + " AND (\"nullable\" IS NOT NULL OR \"comment\" IS NOT NULL)");
			ResultRows kept_rows(*kept);
			vector<std::pair<string, string>> comments;
			for (idx_t i = 0; i < kept->RowCount(); i++) {
				auto name = kept_rows.GetValue(0, i).ToString();
				auto nullable = kept_rows.GetValue(1, i);
				if (!nullable.IsNull() && marks.find(name) == marks.end()) {
					marks[name] = nullable.GetValue<bool>() ? 1 : 0;
				}
				auto comment = kept_rows.GetValue(2, i);
				if (!comment.IsNull()) {
					comments.emplace_back(name, comment.ToString());
				}
			}
			for (auto &statement : catalog->ColumnSchemaStatements(vcat, object, kind, schema, derived, marks)) {
				statements.push_back(statement);
			}
			for (auto &comment : comments) {
				statements.push_back("UPDATE " + catalog->Tbl("object_columns") +
				                     " SET \"comment\" = " + Lit(comment.second) + " WHERE \"vcat\" = " + Lit(vcat) +
				                     " AND \"vname\" = " + Lit(object) + " AND \"kind\" = " + Lit(kind) +
				                     " AND \"name\" = " + Lit(comment.first));
			}
			refreshed++;
		};
		// only query-defined objects have a derived schema; an alias reads the physical catalog live
		auto views = read("SELECT \"vname\", \"view_sql\" FROM " + catalog->Tbl("relations") +
		                  " WHERE \"vcat\" = " + Lit(vcat) + " AND \"form\" = 'view'" + name_filter);
		ResultRows views_rows(*views);
		for (idx_t row = 0; row < views->RowCount(); row++) {
			auto object = views_rows.GetValue(0, row).ToString();
			if (declared_keys.count(object + "\x1frelation")) {
				continue;
			}
			auto sql = views_rows.GetValue(1, row);
			vector<std::pair<string, string>> schema;
			bool derived = !sql.IsNull() && catalog->ProbeSchema(sql.ToString(), false, {}, schema);
			rederive(object, "relation", schema, derived, {});
		}
		// spec 039: a declared-list table's projection schema is derived at write exactly as a view's
		// (RelationStatements binds `expr AS name` over the source once) and drifts exactly as a
		// view's - a retyped source column - so ANALYZE re-derives it the same way. The declared
		// marks on the list itself are carried too.
		auto projections = read(
		    "SELECT r.\"vname\", r.\"phys\" FROM " + catalog->Tbl("relations") + " r WHERE r.\"vcat\" = " + Lit(vcat) +
		    " AND r.\"form\" IN ('alias', 'subquery')" + " AND r.\"phys\" IS NOT NULL AND EXISTS (SELECT 1 FROM " +
		    catalog->Tbl("relation_columns") + " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\")" +
		    (vname.empty() ? string() : " AND r.\"vname\" = " + Lit(vname)));
		ResultRows projections_rows(*projections);
		for (idx_t row = 0; row < projections->RowCount(); row++) {
			auto object = projections_rows.GetValue(0, row).ToString();
			if (declared_keys.count(object + "\x1frelation")) {
				continue;
			}
			auto phys = projections_rows.GetValue(1, row).ToString();
			auto columns =
			    read("SELECT \"name\", \"expr\", \"nullable\" FROM " + catalog->Tbl("relation_columns") +
			         " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(object) + " ORDER BY \"pos\"");
			ResultRows columns_rows(*columns);
			auto list = acl_detail::DeclaredListFrom(*columns);
			vector<std::pair<string, string>> names_only;
			case_insensitive_map_t<int8_t> marks;
			for (idx_t i = 0; i < columns->RowCount(); i++) {
				if (columns_rows.GetValue(0, i).IsNull()) {
					continue; // spec 158 stage 2: the star - its columns are known only from the probe
				}
				auto name = columns_rows.GetValue(0, i).ToString();
				names_only.emplace_back(name, string());
				auto nullable = columns_rows.GetValue(2, i);
				if (!nullable.IsNull()) {
					marks[name] = nullable.GetValue<bool>() ? 1 : 0;
				}
			}
			if (!catalog->DuplicateName(NamePath::KeyToSql(phys), list).empty()) {
				continue; // spec 158 stage 2: every read refuses it - the snapshot stays; the check's column_duplicate
			}
			vector<std::pair<string, string>> schema;
			bool derived = acl_detail::StoredListOk(*catalog->Db(), list) && // spec 148
			               catalog->ProbeSchema(acl_detail::ObjectListSelect(list, " FROM " + NamePath::KeyToSql(phys)),
			                                    false, {}, schema);
			rederive(object, "relation", derived ? schema : names_only, derived, marks);
		}
		auto macros = read("SELECT \"vname\", \"kind\", \"template\", \"params\" FROM " + catalog->Tbl("functions") +
		                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"form\" = 'macro'" + name_filter);
		ResultRows macros_rows(*macros);
		for (idx_t row = 0; row < macros->RowCount(); row++) {
			auto object = macros_rows.GetValue(0, row).ToString();
			auto kind = macros_rows.GetValue(1, row).ToString();
			if (declared_keys.count(object + "\x1f" + kind)) {
				continue;
			}
			auto sql = macros_rows.GetValue(2, row);
			auto params = macros_rows.GetValue(3, row);
			vector<std::pair<string, string>> schema;
			bool derived = !sql.IsNull() &&
			               catalog->ProbeSchema(
			                   sql.ToString(), kind == "scalar",
			                   CatalogBackend::DeclaredTypes(params.IsNull() ? string() : params.ToString()), schema);
			rederive(object, kind, schema, derived, {});
		}
		// spec 027: the verdicts, not only the schemas. A predicate written while its object could not
		// be bound was accepted unchecked (spec 021), and a grant's projection was left unprobed for
		// the same reason (spec 026) - both are facts about the physical world, and this is the moment
		// the physical world is looked at again.
		auto shapes = read("SELECT \"vname\", \"form\", \"phys\", \"view_sql\", \"rls\" FROM " +
		                   catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) + name_filter);
		ResultRows shapes_rows(*shapes);
		case_insensitive_map_t<string> sources;
		for (idx_t row = 0; row < shapes->RowCount(); row++) {
			auto text = [&](idx_t column) {
				auto value = shapes_rows.GetValue(column, row);
				return value.IsNull() ? string() : value.ToString();
			};
			auto object = text(0);
			auto source = text(1) == "view" ? "(" + text(3) + ")" : NamePath::KeyToSql(text(2));
			sources[object] = source;
			// spec 099: the source's types are a fact about the physical world too
			for (auto &statement : catalog->TypeFactStatements(vcat, object, text(1), text(2), text(3))) {
				statements.push_back(statement);
			}
			auto rls = text(4);
			if (rls.empty()) {
				continue;
			}
			bool checked = false;
			auto error = catalog->PredicateError(source, rls, &checked);
			// a predicate that now binds and fails is broken, and every read of the object already
			// says so - recording the verdict is what an operator can act on, aborting the refresh of
			// a whole catalog is not
			statements.push_back("UPDATE " + catalog->Tbl("relations") +
			                     " SET \"rls_checked\" = " + (checked && error.empty() ? "true" : "false") +
			                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(object));
			refreshed++;
		}
		auto grants = read("SELECT \"role\", \"vname\", \"rls\", \"columns\", \"masks\" FROM " +
		                   catalog->Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) + name_filter);
		ResultRows grants_rows(*grants);
		for (idx_t row = 0; row < grants->RowCount(); row++) {
			auto text = [&](idx_t column) {
				auto value = grants_rows.GetValue(column, row);
				return value.IsNull() ? string() : value.ToString();
			};
			auto role = text(0);
			auto object = text(1);
			auto rls = text(2);
			auto columns = text(3);
			auto source = sources.find(object);
			if (source == sources.end()) {
				continue; // the grant names something that is not a relation; nothing to bind against
			}
			if (!rls.empty()) {
				bool checked = false;
				auto error = catalog->PredicateError(source->second, rls, &checked);
				role_changed(role);
				statements.push_back("UPDATE " + catalog->Tbl("role_object_caps") + " SET \"rls_checked\" = " +
				                     (checked && error.empty() ? "true" : "false") + " WHERE \"role\" = " + Lit(role) +
				                     " AND \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(object));
			}
			auto masks = text(4);
			if (!columns.empty() || !masks.empty()) {
				try {
					auto relation = ReadGrantedRelation(*catalog, read, vcat, object);
					CheckGrantProjection(*catalog, object, relation, columns, masks, false);
					// spec 158: a mask written while its object could not be judged is cast to its column's type now
					auto normalised = NormaliseObjectGrant(*catalog, read, vcat, object, relation, columns, masks);
					if (normalised.masks != masks) {
						role_changed(role);
						statements.push_back("UPDATE " + catalog->Tbl("role_object_caps") + " SET \"masks\" = " +
						                     Lit(normalised.masks) + " WHERE \"role\" = " + Lit(role) +
						                     " AND \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(object));
					}
				} catch (std::exception &) {
					// spec 158: a stored grant that does not read stays as it is - the check names it
				}
			}
			if (!rls.empty() || !columns.empty() || !masks.empty()) {
				refreshed++;
			}
		}
		// the catalog level of the chain has no single object to bind against, so it is judged against
		// all of them - which is exactly what a refresh has just made current
		if (vname.empty()) {
			auto catalog_grants = read("SELECT \"role\", \"rls\" FROM " + catalog->Tbl("role_catalogs") +
			                           " WHERE \"vcat\" = " + Lit(vcat) + " AND \"rls\" IS NOT NULL AND \"rls\" <> ''");
			ResultRows catalog_grants_rows(*catalog_grants);
			for (idx_t row = 0; row < catalog_grants->RowCount(); row++) {
				auto role = catalog_grants_rows.GetValue(0, row).ToString();
				auto rls = catalog_grants_rows.GetValue(1, row).ToString();
				role_changed(role);
				statements.push_back("UPDATE " + catalog->Tbl("role_catalogs") + " SET \"rls_checked\" = " +
				                     (catalog->CatalogPredicateChecked(read, vcat, rls) ? "true" : "false") +
				                     " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat));
				refreshed++;
			}
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	return refreshed;
}

namespace {

//! spec 220: what a dropped catalog changed, read before its rows go - anything in it (its names, schemas, aliases:
//! the catalog's generation), its functions when it holds one, and the roles holding a grant on it (CASCADE); none
//! (anything) when it holds a reference (as a relation's drop: spec 213), or past DECLARED_CHANGES_MAX roles
vector<CatalogBackend::PolicyChange> DroppedCatalogChanges(CatalogBackend &catalog, const ReadFn &read,
                                                           const string &vcat, bool cascade) {
	vector<CatalogBackend::PolicyChange> changes;
	auto in = " WHERE \"vcat\" = " + Lit(vcat);
	if (read("SELECT 1 FROM " + catalog.Tbl("references") + in + " LIMIT 1")->RowCount() > 0) {
		return changes;
	}
	changes.push_back({vcat, string(), "catalog"});
	if (read("SELECT 1 FROM " + catalog.Tbl("functions") + in + " LIMIT 1")->RowCount() > 0) {
		changes.push_back({vcat, string(), "function"});
	}
	if (cascade) {
		RolesIn(catalog, read, "role_catalogs", in, changes, vcat);
		RolesIn(catalog, read, "role_object_caps", in, changes, vcat);
		RolesIn(catalog, read, "role_schemas", in, changes, vcat);
	}
	if (changes.size() > DECLARED_CHANGES_MAX) {
		changes.clear();
	}
	return changes;
}

} // namespace

void PolicyStore::CatalogDropCatalog(const string &vcat, bool cascade) {
	RequireCatalog(catalog, "acl_drop_catalog");
	vector<CatalogBackend::PolicyChange> changes;
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: catalog \"%s\" does not exist", vcat);
		}
		auto holders = read("SELECT \"role\" FROM " + catalog->Tbl("role_catalogs") + " WHERE \"vcat\" = " + Lit(vcat) +
		                    " ORDER BY \"role\"");
		ResultRows holders_rows(*holders);
		if (holders->RowCount() > 0 && !cascade) {
			vector<string> roles;
			for (idx_t row = 0; row < holders->RowCount(); row++) {
				roles.push_back(holders_rows.GetValue(0, row).ToString());
			}
			throw BinderException("acl admin: catalog \"%s\" is still granted to %s - repeat with CASCADE to "
			                      "drop those grants too",
			                      vcat, StringUtil::Join(roles, ", "));
		}
		for (auto table : {"relations", "relation_columns", "relation_types", "schemas", "functions", "object_columns",
		                   "column_comments", "references", "reference_columns", "schema_dropped", "keys",
		                   "relation_write_values"}) {
			statements.push_back("DELETE FROM " + catalog->Tbl(table) + " WHERE \"vcat\" = " + Lit(vcat));
		}
		if (cascade) {
			for (auto table : {"role_catalogs", "role_object_caps", "role_schemas"}) {
				statements.push_back("DELETE FROM " + catalog->Tbl(table) + " WHERE \"vcat\" = " + Lit(vcat));
			}
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat));
		// spec 220: a catalog of tables and views only - its objects' names, the roles whose grants go with it and its
		// own row; a function, a schema (an alias reads names nobody lists here) or too many names: anything
		changes = DroppedCatalogChanges(*catalog, read, vcat, cascade);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogDropSchemaAlias(const string &vcat, const string &alias_path, bool cascade) {
	RequireCatalog(catalog, "acl_drop_schema_alias");
	// spec 220: anything in the catalog, the roles whose schema or object grants go with it, its functions; a
	// reference: anything
	vector<CatalogBackend::PolicyChange> changes;
	bool referenced = false;
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"path\" = " + Lit(alias_path);
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("schemas") + where);
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: schema \"%s.%s\" does not exist", vcat, alias_path);
		}
		// an expansion's records are relations of the catalog in their own right, so they go only with
		// CASCADE - the rule DROP VIRTUAL CATALOG already follows for grants (spec 010)
		auto prefix = " AND " + KeyPrefixSql("\"vname\"", Lit(alias_path));
		auto records = read("SELECT (SELECT count(*) FROM " + catalog->Tbl("relations") +
		                    " WHERE \"vcat\" = " + Lit(vcat) + prefix + ") + (SELECT count(*) FROM " +
		                    catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) + prefix + ")");
		auto count = records->Collection().GetValue(0, 0).GetValue<int64_t>();
		if (count > 0 && !cascade) {
			throw BinderException("acl admin: schema \"%s.%s\" still holds %lld object(s) - repeat with CASCADE to "
			                      "drop them too",
			                      vcat, alias_path, count);
		}
		// spec 268: an object grant under the path outlives neither the schema nor what it was written on. Those under
		// a nested schema that stays (no CASCADE) are that schema's; those an outer live alias would take over once
		// this one goes are the operator's to revoke
		auto in_catalog = " WHERE \"vcat\" = " + Lit(vcat);
		auto granted =
		    read("SELECT DISTINCT \"role\" FROM " + catalog->Tbl("role_object_caps") + " oc" + in_catalog + prefix +
		         (cascade ? string()
		                  : " AND NOT EXISTS (SELECT 1 FROM " + catalog->Tbl("schemas") +
		                        " s WHERE s.\"vcat\" = oc.\"vcat\" AND " + KeyPrefixSql("s.\"path\"", Lit(alias_path)) +
		                        " AND " + KeyPrefixSql("oc.\"vname\"", "s.\"path\"") + ")") +
		         " ORDER BY 1");
		if (granted->RowCount() > 0) {
			vector<string> roles;
			ResultRows role_rows(*granted);
			for (idx_t row = 0; row < role_rows.Count(); row++) {
				roles.push_back(role_rows.GetValue(0, row).ToString());
			}
			if (!AliasPhysAt(*catalog, read, vcat, alias_path).empty()) {
				throw BinderException("acl admin: schema \"%s.%s\" holds object grants (role %s) that the live schema "
				                      "alias above it would take over once it goes - revoke them first",
				                      vcat, alias_path, StringUtil::Join(roles, ", "));
			}
			if (!cascade) {
				throw BinderException("acl admin: schema \"%s.%s\" still holds object grants (role %s) - repeat with "
				                      "CASCADE to drop them too",
				                      vcat, alias_path, StringUtil::Join(roles, ", "));
			}
		}
		if (cascade) {
			// the schemas under it go with it, and their grants: left, a nested live alias would show its objects
			// without the grants that narrowed them
			for (auto nested :
			     {std::make_pair("schemas", "\"path\""), std::make_pair("role_schemas", "\"schema_path\""),
			      std::make_pair("schema_dropped", "\"path\"")}) {
				auto below = in_catalog + " AND " + KeyPrefixSql(nested.second, Lit(alias_path));
				if (string(nested.first) == "role_schemas") {
					RolesIn(*catalog, read, nested.first, below, changes, vcat);
				}
				statements.push_back("DELETE FROM " + catalog->Tbl(nested.first) + below);
			}
			for (auto table : {"relations", "relation_columns", "relation_types", "object_columns", "functions", "keys",
			                   "relation_write_values", "column_comments"}) {
				statements.push_back("DELETE FROM " + catalog->Tbl(table) + " WHERE \"vcat\" = " + Lit(vcat) + prefix);
			}
			auto under = PrefixName(alias_path);
			RolesIn(*catalog, read, "role_object_caps", " WHERE \"vcat\" = " + Lit(vcat) + " AND " + under("vname"),
			        changes, vcat);
			referenced = read("SELECT 1 FROM " + catalog->Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
			                  " AND (" + under("from_vname") + " OR " + under("to_vname") + ") LIMIT 1")
			                 ->RowCount() > 0;
			DropGrantRowsFor(*catalog, vcat, under, statements);
			DropReferencesNaming(*catalog, vcat, under, statements);
			statements.push_back("DELETE FROM " + catalog->Tbl("schema_dropped") + " WHERE \"vcat\" = " + Lit(vcat) +
			                     " AND \"path\" = " + Lit(alias_path));
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("schemas") + where);
		// the schema is gone, and so are the grants that named it - inherited or not
		RolesIn(*catalog, read, "role_schemas",
		        " WHERE \"vcat\" = " + Lit(vcat) + " AND \"schema_path\" = " + Lit(alias_path), changes, vcat);
		statements.push_back("DELETE FROM " + catalog->Tbl("role_schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"schema_path\" = " + Lit(alias_path));
		changes.push_back({vcat, string(), "catalog"});
		changes.push_back({vcat, string(), "function"}); // its functions (CASCADE), an alias's reach
		if (referenced) {
			changes.clear();
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	// spec 268: a nested schema that stays inherits from what is above it now, not from the grant that went
	CatalogRematerializeSchemaCaps(vcat, alias_path);
}

void PolicyStore::CatalogDropFunction(const string &vcat, const string &vname, const string &kind) {
	RequireCatalog(catalog, "acl_drop_function");
	// spec 220: the function's rows and the roles whose grants on its name go with it; a reference: anything
	vector<CatalogBackend::PolicyChange> changes;
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
		                   " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: %s function \"%s.%s\" does not exist", kind, vcat, vname);
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
		statements.push_back("DELETE FROM " + catalog->Tbl("object_columns") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
		statements.push_back("DELETE FROM " + catalog->Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
		                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind));
		auto pred = ExactName(vname);
		// the grant rows name the object, not its kind: they go only once nothing of that name is left
		auto others =
		    read("SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
		         " AND \"vname\" = " + Lit(vname) + " UNION ALL SELECT 1 FROM " + catalog->Tbl("functions") +
		         " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " AND \"kind\" <> " + Lit(kind));
		auto referenced = read("SELECT 1 FROM " + catalog->Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
		                       " AND (" + pred("from_vname") + " OR " + pred("to_vname") + ") LIMIT 1");
		if (referenced->RowCount() == 0) {
			changes.push_back({vcat, vname, "function"});
		}
		if (others->RowCount() == 0) {
			RequireNoGrantTakenOver(*catalog, read, vcat, vname); // spec 268: as a relation's drop
			if (referenced->RowCount() == 0) {
				RolesIn(*catalog, read, "role_object_caps",
				        " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname), changes, vcat);
			}
			DropGrantRowsFor(*catalog, vcat, pred, statements);
		}
		DropReferencesNaming(*catalog, vcat, pred, statements);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	if (kind == "table") {
		NoteFunctionLineage(vcat, vname, "DROP");
	}
}

void PolicyStore::CatalogDropRole(const string &role) {
	RequireCatalog(catalog, "acl_drop_role");
	// spec 220: everything of the role's goes with it - its grants, bundles, claims, group bindings: the role's; a
	// mapping to it is the identity model's (every node's) - anything
	vector<CatalogBackend::PolicyChange> changes;
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: role \"%s\" does not exist", role);
		}
		auto mapped =
		    read("SELECT 1 FROM " + catalog->Tbl("role_mappings") + " WHERE \"role\" = " + Lit(role) + " LIMIT 1");
		if (mapped->RowCount() == 0) {
			changes.push_back({string(), role, "role"});
			if (read("SELECT 1 FROM " + catalog->Tbl("function_grants") + " WHERE \"role\" = " + Lit(role) + " LIMIT 1")
			        ->RowCount() > 0) {
				changes.push_back({string(), role, "function_grants"});
			}
		}
		// everything that points at a role goes with it - nothing may dangle, and a role made later under the name
		// begins with nothing (spec 239: its rights on `platform` and to functions stayed)
		for (auto table :
		     {"role_claims", "role_catalogs", "role_object_caps", "role_schemas", "admins", "platform_grants",
		      "function_grants", "role_mappings", "role_resource_groups", "role_act_for", "role_doors"}) {
			statements.push_back("DELETE FROM " + catalog->Tbl(table) + " WHERE \"role\" = " + Lit(role));
		}
		// spec 223: a pool's right to act for the role goes too - each such pool's role is a change (none declared when
		// a mapping names the role: that is the full flush already)
		if (!changes.empty()) {
			auto acting = read("SELECT DISTINCT \"role\" FROM " + catalog->Tbl("role_act_for") +
			                   " WHERE \"target\" = " + Lit(role));
			ResultRows pools(*acting);
			for (idx_t row = 0; row < pools.Count(); row++) {
				changes.push_back({string(), pools.GetValue(0, row).ToString(), "role"});
			}
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("role_act_for") + " WHERE \"target\" = " + Lit(role));
		statements.push_back("DELETE FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogDefineRole(const string &role, const case_insensitive_map_t<string> &claims) {
	RequireCatalog(catalog, "acl_define_role");
	// spec 220: the role's own rows (roles, role_claims) - whether it is known, its claims; nobody else's
	vector<CatalogBackend::PolicyChange> changes {{string(), role, "role"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		// spec 120: a re-define (ALTER ROLE … SET CLAIMS) keeps the role's comment
		// spec 181 / 212: and its session and user context scripts
		auto was = read("SELECT \"comment\", \"session_script\", \"session_on_error\", \"call_script\", "
		                "\"call_on_error\" FROM " +
		                catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
		ResultRows was_rows(*was);
		string comment;
		vector<string> kept = {"NULL", "NULL", "NULL", "NULL"};
		if (was_rows.Count() > 0) {
			if (!was_rows.GetValue(0, 0).IsNull()) {
				comment = was_rows.GetValue(0, 0).ToString();
			}
			for (idx_t column = 1; column <= kept.size(); column++) {
				if (!was_rows.GetValue(column, 0).IsNull()) {
					kept[column - 1] = Lit(was_rows.GetValue(column, 0).ToString());
				}
			}
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
		statements.push_back("INSERT INTO " + catalog->Tbl("roles") +
		                     " (\"role\", \"comment\", \"session_script\", \"session_on_error\", \"call_script\", "
		                     "\"call_on_error\") VALUES (" +
		                     Lit(role) + ", " + Lit(comment) + ", " + StringUtil::Join(kept, ", ") + ")");
		statements.push_back("DELETE FROM " + catalog->Tbl("role_claims") + " WHERE \"role\" = " + Lit(role));
		for (auto &claim : claims) {
			statements.push_back("INSERT INTO " + catalog->Tbl("role_claims") + " VALUES (" + Lit(role) + ", " +
			                     Lit(claim.first) + ", " + Lit(claim.second) + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

// spec 072: the function categories' writers. A key is stored lowercased throughout - function,
// schema and catalog names compare case-insensitively in duckdb, and the table's primary key does not,
// so `SYSTEM.main.x` and `system.main.x` must be one row.
namespace {

string KeyWhere(const FunctionKey &key) {
	return " \"database\" = " + Lit(StringUtil::Lower(key.database)) +
	       " AND \"schema\" = " + Lit(StringUtil::Lower(key.schema)) +
	       " AND \"name\" = " + Lit(StringUtil::Lower(key.name)) + " AND \"kind\" = " + Lit(FunctionKindName(key.kind));
}

string KeyValues(const FunctionKey &key) {
	return Lit(StringUtil::Lower(key.database)) + ", " + Lit(StringUtil::Lower(key.schema)) + ", " +
	       Lit(StringUtil::Lower(key.name)) + ", " + Lit(FunctionKindName(key.kind));
}

} // namespace

void PolicyStore::CatalogCreateFunctionCategory(const string &name, const string &comment) {
	RequireCatalog(catalog, "acl_create_function_category");
	// spec 220: the function model - read again, every role's decisions
	vector<CatalogBackend::PolicyChange> changes {{string(), string(), "function_grants"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists =
		    read("SELECT 1 FROM " + catalog->Tbl("function_categories") + " WHERE \"category\" = " + Lit(name));
		if (exists->RowCount() > 0) {
			// the comment is the one thing a re-create may change; the members and grants stay
			statements.push_back("UPDATE " + catalog->Tbl("function_categories") +
			                     " SET \"comment\" = " + Lit(comment) + " WHERE \"category\" = " + Lit(name));
			return;
		}
		statements.push_back("INSERT INTO " + catalog->Tbl("function_categories") + " VALUES (" + Lit(name) + ", " +
		                     Lit(comment) + ", false)");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogDropFunctionCategory(const string &name, bool if_exists) {
	RequireCatalog(catalog, "acl_drop_function_category");
	// spec 220: the function model - read again, every role's decisions
	vector<CatalogBackend::PolicyChange> changes {{string(), string(), "function_grants"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists =
		    read("SELECT 1 FROM " + catalog->Tbl("function_categories") + " WHERE \"category\" = " + Lit(name));
		if (exists->RowCount() == 0) {
			if (if_exists) {
				return; // IF EXISTS: nothing to drop is not an error
			}
			throw BinderException("acl admin: function category \"%s\" does not exist", name);
		}
		// its members and every grant on it go with it: a grant on a category that is gone would be a
		// row nothing reads, and a member of it a key nobody could reach through it
		statements.push_back("DELETE FROM " + catalog->Tbl("function_grants") + " WHERE \"category\" = " + Lit(name));
		statements.push_back("DELETE FROM " + catalog->Tbl("function_category_members") +
		                     " WHERE \"category\" = " + Lit(name));
		statements.push_back("DELETE FROM " + catalog->Tbl("function_categories") +
		                     " WHERE \"category\" = " + Lit(name));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogFunctionCategoryMembers(const string &name, const vector<FunctionKey> &keys, bool add) {
	RequireCatalog(catalog, add ? "acl_function_category_add" : "acl_function_category_remove");
	// spec 220: the function model - read again, every role's decisions
	vector<CatalogBackend::PolicyChange> changes {{string(), string(), "function_grants"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists =
		    read("SELECT 1 FROM " + catalog->Tbl("function_categories") + " WHERE \"category\" = " + Lit(name));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: function category \"%s\" does not exist", name);
		}
		for (auto &key : keys) {
			statements.push_back("DELETE FROM " + catalog->Tbl("function_category_members") +
			                     " WHERE \"category\" = " + Lit(name) + " AND" + KeyWhere(key));
			if (add) {
				statements.push_back("INSERT INTO " + catalog->Tbl("function_category_members") + " VALUES (" +
				                     Lit(name) + ", " + KeyValues(key) + ")");
			}
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

//! spec 096: at most one group is the default - marking a second one is refused, naming the current
static void RequireNoOtherDefault(CatalogBackend &catalog, const ReadFn &read, const string &name) {
	auto current = read("SELECT \"group\" FROM " + catalog.Tbl("resource_groups") +
	                    " WHERE \"is_default\" = true AND \"group\" <> " + Lit(name));
	if (current->RowCount() > 0) {
		auto other = current->Collection().GetValue(0, 0).ToString();
		throw BinderException("acl admin: resource group \"%s\" is already the default - ALTER RESOURCE GROUP %s DROP "
		                      "DEFAULT first (moving every principal without a group is a change made on purpose)",
		                      other, NamePath(vector<string> {other}).ToGrammar());
	}
}

void PolicyStore::CatalogCreateResourceGroup(const string &name, const case_insensitive_map_t<int64_t> &limits,
                                             const string &comment, const string &is_default) {
	RequireCatalog(catalog, "acl_create_resource_group");
	// spec 231: the group's own row - nothing a role or an object shaped goes
	vector<CatalogBackend::PolicyChange> changes {{string(), name, "group"}};
	vector<string> values {Lit(name)};
	for (auto limit : RESOURCE_LIMIT_NAMES) {
		auto it = limits.find(limit);
		values.push_back(it == limits.end() ? string("NULL") : std::to_string(it->second));
	}
	values.push_back(Lit(comment));
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		// a re-create replaces the limits and the comment; the roles bound to it stay bound, and it stays
		// the default (or not) unless the statement says DEFAULT (spec 096)
		string marked = is_default;
		if (marked.empty()) {
			auto was = read("SELECT \"is_default\" FROM " + catalog->Tbl("resource_groups") +
			                " WHERE \"group\" = " + Lit(name) + " AND \"is_default\" = true");
			marked = was->RowCount() > 0 ? "true" : "false";
		}
		if (marked == "true") {
			RequireNoOtherDefault(*catalog, read, name);
		}
		values.push_back(marked == "true" ? "true" : "NULL");
		// spec 181 / 212: a re-create keeps the group's scripts - they are set and dropped by ALTER alone
		auto kept = read("SELECT \"session_script\", \"session_on_error\", \"call_script\", \"call_on_error\" FROM " +
		                 catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(name));
		ResultRows kept_rows(*kept);
		for (idx_t column = 0; column < 4; column++) {
			auto value = kept_rows.Count() > 0 ? kept_rows.GetValue(column, 0) : Value();
			values.push_back(value.IsNull() ? string("NULL") : Lit(value.ToString()));
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(name));
		statements.push_back("INSERT INTO " + catalog->Tbl("resource_groups") +
		                     " (\"group\", \"window_start\", \"window_max\", \"batch_bytes\", \"max_result_rows\", "
		                     "\"queue_priority\", \"max_sessions\", \"comment\", \"is_default\", \"session_script\", "
		                     "\"session_on_error\", \"call_script\", \"call_on_error\") VALUES (" +
		                     StringUtil::Join(values, ", ") + ")");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogSetDefaultResourceGroup(const string &name, bool is_default) {
	RequireCatalog(catalog, "acl_alter_resource_group");
	// spec 231: the group's own row - nothing a role or an object shaped goes
	vector<CatalogBackend::PolicyChange> changes {{string(), name, "group"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(name));
		if (exists->RowCount() == 0) {
			throw BinderException("acl admin: resource group \"%s\" does not exist", name);
		}
		if (is_default) {
			RequireNoOtherDefault(*catalog, read, name);
		}
		statements.push_back("UPDATE " + catalog->Tbl("resource_groups") + " SET \"is_default\" = " +
		                     (is_default ? "true" : "NULL") + " WHERE \"group\" = " + Lit(name));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogDropResourceGroup(const string &name, bool if_exists) {
	RequireCatalog(catalog, "acl_drop_resource_group");
	// spec 231: the group's own row - nothing a role or an object shaped goes
	vector<CatalogBackend::PolicyChange> changes {{string(), name, "group"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto exists = read("SELECT 1 FROM " + catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(name));
		if (exists->RowCount() == 0) {
			if (if_exists) {
				return;
			}
			throw BinderException("acl admin: resource group \"%s\" does not exist", name);
		}
		// spec 096: its part of the cluster profile is its nodes' bootstrap - removed first, on purpose,
		// never orphaned (a scope nothing can write to again, revived by a group of the same name)
		// a group's source set (hugr-node spec 035) reads as what removes it
		auto items =
		    read("SELECT CASE \"kind\" WHEN 'sources' THEN 'source set (RESET SOURCES)' ELSE \"kind\" || ' ' || "
		         "\"name\" END FROM " +
		         catalog->Tbl("cluster_items") + " WHERE \"scope\" = " + Lit(name) + " ORDER BY 1");
		ResultRows item_rows(*items);
		if (item_rows.Count() > 0) {
			vector<string> named;
			for (idx_t i = 0; i < item_rows.Count(); i++) {
				named.push_back(item_rows.GetValue(0, i).ToString());
			}
			throw BinderException("acl admin: resource group \"%s\" has cluster profile items (%s) - remove them "
			                      "(ACL CLUSTER … IN GROUP %s) first",
			                      name, StringUtil::Join(named, ", "), name);
		}
		// its bindings go with it: a role bound to a group that is gone would be a row nothing reads
		statements.push_back("DELETE FROM " + catalog->Tbl("role_resource_groups") + " WHERE \"group\" = " + Lit(name));
		statements.push_back("DELETE FROM " + catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(name));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogSetActFor(const string &role, const vector<string> &targets, bool remove) {
	auto fn = remove ? "acl_drop_act_for" : "acl_set_act_for";
	RequireCatalog(catalog, fn);
	// spec 223: the roles a pool's role may act for - the pool's role is what changes (spec 220)
	vector<CatalogBackend::PolicyChange> changes {{string(), role, "role"}};
	vector<string> wanted = targets;
	std::sort(wanted.begin(), wanted.end()); // roles compare exactly (spec 152)
	wanted.erase(std::unique(wanted.begin(), wanted.end()), wanted.end());
	if (!remove && wanted.empty()) {
		throw InvalidInputException("%s: name at least one role (DROP ACT FOR takes the right away)", fn);
	}
	for (auto &target : wanted) {
		if (target.empty()) {
			throw InvalidInputException("%s: a role's name is empty", fn);
		}
		// a role that administers never crosses a pool: its rights are no user's to lend (spec 223)
		if (RolePrivileged(target)) {
			throw InvalidInputException("%s: role \"%s\" holds administration - no pool acts for it", fn, target);
		}
	}
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto role_exists = read("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
		if (role_exists->RowCount() == 0) {
			throw BinderException("acl admin: role \"%s\" does not exist", role);
		}
		auto held = read("SELECT 1 FROM " + catalog->Tbl("role_act_for") + " WHERE \"role\" = " + Lit(role));
		if (remove && held->RowCount() == 0) {
			ThrowNothingToRevoke(role, "the right to act for roles");
		}
		for (auto &target : wanted) {
			auto exists = read("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(target));
			if (exists->RowCount() == 0) {
				throw BinderException("acl admin: role \"%s\" does not exist", target);
			}
		}
		// the set as written replaces the one held
		statements.push_back("DELETE FROM " + catalog->Tbl("role_act_for") + " WHERE \"role\" = " + Lit(role));
		for (auto &target : wanted) {
			statements.push_back("INSERT INTO " + catalog->Tbl("role_act_for") + " (\"role\", \"target\") VALUES (" +
			                     Lit(role) + ", " + Lit(target) + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogSetDoors(const string &role, const vector<string> &doors, bool remove) {
	auto fn = remove ? "acl_drop_doors" : "acl_set_doors";
	RequireCatalog(catalog, fn);
	// spec 251: the doors a role may come through - the role is what changes (spec 220)
	vector<CatalogBackend::PolicyChange> changes {{string(), role, "role"}};
	auto wanted = CanonicalDoors(doors, fn);
	if (wanted.empty()) {
		wanted.emplace_back(); // SET DOORS (): the row that says "none", where no row says nothing
	}
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto role_exists = read("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
		if (role_exists->RowCount() == 0) {
			throw BinderException("acl admin: role \"%s\" does not exist", role);
		}
		if (remove) {
			auto held = read("SELECT 1 FROM " + catalog->Tbl("role_doors") + " WHERE \"role\" = " + Lit(role));
			if (held->RowCount() == 0) {
				ThrowNothingToRevoke(role, "doors of its own");
			}
		}
		// the set as written replaces the one held
		statements.push_back("DELETE FROM " + catalog->Tbl("role_doors") + " WHERE \"role\" = " + Lit(role));
		if (remove) {
			return;
		}
		for (auto &door : wanted) {
			statements.push_back("INSERT INTO " + catalog->Tbl("role_doors") + " (\"role\", \"door\") VALUES (" +
			                     Lit(role) + ", " + Lit(door) + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogBindResourceGroup(const string &role, const string &group, bool remove) {
	RequireCatalog(catalog, remove ? "acl_revoke_resource_group" : "acl_grant_resource_group");
	// spec 220: the role's binding to a group - its role sets' scripts (placement reads the store at every open)
	vector<CatalogBackend::PolicyChange> changes {{group, role, "role"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (!remove) {
			auto group_exists =
			    read("SELECT 1 FROM " + catalog->Tbl("resource_groups") + " WHERE \"group\" = " + Lit(group));
			if (group_exists->RowCount() == 0) {
				throw BinderException("acl admin: resource group \"%s\" does not exist", group);
			}
			auto role_exists = read("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role));
			if (role_exists->RowCount() == 0) {
				throw BinderException("acl admin: role \"%s\" does not exist", role);
			}
		}
		auto where = " WHERE \"role\" = " + Lit(role) + " AND \"group\" = " + Lit(group);
		auto bound = read("SELECT 1 FROM " + catalog->Tbl("role_resource_groups") + where)->RowCount() > 0;
		if (remove && !bound) {
			ThrowNothingToRevoke(role, "resource group \"" + group + "\"");
		}
		if (remove) {
			// spec 181: the grant's session script goes with the grant
			statements.push_back("DELETE FROM " + catalog->Tbl("role_resource_groups") + where);
		} else if (!bound) {
			// a grant made again keeps what hangs on it (its session script, spec 181)
			statements.push_back("INSERT INTO " + catalog->Tbl("role_resource_groups") +
			                     " (\"role\", \"group\") VALUES (" + Lit(role) + ", " + Lit(group) + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogWriteFunctionGrant(const string &role, const string &category,
                                            optional_ptr<const FunctionKey> key, bool allowed, bool remove,
                                            bool user_context) {
	RequireCatalog(catalog, "acl_grant_function");
	string where = " WHERE \"role\" = " + Lit(role) + " AND \"category\" = " + Lit(category) + " AND";
	string values = Lit(role) + ", " + Lit(category) + ", ";
	if (key) {
		where += KeyWhere(*key);
		values += KeyValues(*key);
	} else {
		where += " \"database\" = '' AND \"schema\" = '' AND \"name\" = '' AND \"kind\" = ''";
		values += "'', '', '', ''";
	}
	// spec 220: the function model - read again; the role's decisions (or, to every role, everybody's)
	vector<CatalogBackend::PolicyChange> changes {{string(), role, "function_grants"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (!category.empty() && !remove) {
			auto exists =
			    read("SELECT 1 FROM " + catalog->Tbl("function_categories") + " WHERE \"category\" = " + Lit(category));
			if (exists->RowCount() == 0) {
				throw BinderException("acl admin: function category \"%s\" does not exist", category);
			}
		}
		if (remove && read("SELECT 1 FROM " + catalog->Tbl("function_grants") + where)->RowCount() == 0) {
			ThrowNothingToRevoke(role, key ? StringUtil::Format("grant of %s function \"%s\"",
			                                                    FunctionKindName(key->kind), key->ToString())
			                               : "grant of function category \"" + category + "\"");
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("function_grants") + where);
		if (!remove) {
			statements.push_back("INSERT INTO " + catalog->Tbl("function_grants") +
			                     " (\"role\", \"category\", \"database\", \"schema\", \"name\", \"kind\", "
			                     "\"allowed\", \"context\") VALUES (" +
			                     values + ", " + (allowed ? "true" : "false") + ", " +
			                     (allowed && user_context ? "'user'" : "NULL") + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

namespace {

//! ALTER targets must exist: read the single row, or fail with a specific message
unique_ptr<QueryResult> RequireRow(CatalogBackend &catalog, const string &sql, const string &what) {
	auto result = catalog.Query(sql);
	if (result->RowCount() == 0) {
		throw BinderException("acl admin: %s does not exist", what);
	}
	return result;
}

} // namespace

void PolicyStore::CatalogAlterRelation(const string &vcat, const string &vname, const string &field,
                                       const string &value, const vector<std::pair<string, string>> &columns,
                                       const case_insensitive_map_t<int8_t> &nullable_marks) {
	RequireCatalog(catalog, "acl_alter_relation");
	if (field == "phys") {
		RequireNotPolicyStore(*catalog, "the relation", value, false);
	} else if (field == "view") {
		RequireNotPolicyStore(*catalog, "the view", string(), false, value);
	}
	RequirePolicyFreeExpressions(*catalog, "the relation's RLS or column list", field == "rls" ? value : string(),
	                             columns);
	// spec 220: the object's own rows only (RelationStatements)
	vector<CatalogBackend::PolicyChange> changes {{vcat, vname}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto current = read("SELECT \"form\", \"phys\", \"view_sql\", \"rls\" FROM " + catalog->Tbl("relations") +
		                    " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		if (current->RowCount() == 0) {
			throw BinderException("acl admin: relation \"%s.%s\" does not exist", vcat, vname);
		}
		auto form = current->Collection().GetValue(0, 0).ToString();
		// the statement kind must match what the object is: silently turning a masked/RLS table into
		// a view (or vice versa) would drop enforcement while the catalog still shows it
		bool target_is_view = form == "view";
		if (field != "types" && (field == "view") != target_is_view) {
			throw BinderException("acl admin: \"%s.%s\" is %s - use ALTER VIRTUAL %s", vcat, vname,
			                      target_is_view ? "a view" : "a table", target_is_view ? "VIEW" : "TABLE");
		}
		auto phys = current->Collection().GetValue(1, 0);
		auto view_sql = current->Collection().GetValue(2, 0);
		auto rls = current->Collection().GetValue(3, 0);
		string new_phys = phys.IsNull() ? string() : phys.ToString();
		string new_view = view_sql.IsNull() ? string() : view_sql.ToString();
		string new_rls = rls.IsNull() ? string() : rls.ToString();
		vector<std::pair<string, string>> new_columns;
		case_insensitive_map_t<int8_t> kept_marks = nullable_marks;
		if (field == "columns") {
			new_columns = columns;
		} else { // keep the current projection - and its nullability marks - when another property is set
			auto rows = read("SELECT \"name\", \"expr\", \"nullable\" FROM " + catalog->Tbl("relation_columns") +
			                 " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " ORDER BY \"pos\"");
			ResultRows rows_rows(*rows);
			for (idx_t row = 0; row < rows->RowCount(); row++) {
				auto expr = rows_rows.GetValue(1, row);
				auto name = rows_rows.GetValue(0, row).IsNull() ? string() : rows_rows.GetValue(0, row).ToString();
				new_columns.emplace_back(name, expr.IsNull() ? string() : expr.ToString());
				auto nullable = rows_rows.GetValue(2, row);
				if (!nullable.IsNull()) {
					kept_marks[name] = nullable.GetValue<bool>() ? 1 : 0;
				}
			}
			// a view or a declared result keeps its marks in object_columns - carry those too, the
			// projection's own (when both state a name) winning
			auto declared = read("SELECT \"name\", \"nullable\" FROM " + catalog->Tbl("object_columns") +
			                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
			                     " AND \"kind\" = 'relation' AND \"nullable\" IS NOT NULL");
			ResultRows declared_rows(*declared);
			for (idx_t row = 0; row < declared->RowCount(); row++) {
				auto name = declared_rows.GetValue(0, row).ToString();
				if (kept_marks.find(name) == kept_marks.end()) {
					kept_marks[name] = declared_rows.GetValue(1, row).GetValue<bool>() ? 1 : 0;
				}
			}
		}
		if (field == "phys") {
			new_phys = value;
		} else if (field == "rls") {
			new_rls = value;
		} else if (field == "view") {
			new_view = value;
		} else if (field != "columns" && field != "types" && field != "on_insert" && field != "on_update") {
			throw BinderException("acl admin: unknown relation property \"%s\"", field);
		}
		// the form follows the content, exactly as it does for ADD - through the same rule, so the same
		// list cannot give a writable relation one way and a read-only one the other
		string new_form =
		    !new_view.empty()
		        ? "view"
		        : (new_rls.empty() && (new_columns.empty() || RenameOnlyColumns(new_columns)) ? "alias" : "subquery");
		auto stored =
		    read("SELECT \"comment\", \"origin\", \"alias_types\", \"enum_types\" FROM " + catalog->Tbl("relations") +
		         " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
		string comment, origin, alias_types, enum_types;
		if (stored->RowCount() > 0) {
			ResultRows kept(*stored);
			alias_types = kept.GetValue(2, 0).IsNull() ? string() : kept.GetValue(2, 0).ToString();
			enum_types = kept.GetValue(3, 0).IsNull() ? string() : kept.GetValue(3, 0).ToString();
			if (!kept.GetValue(0, 0).IsNull()) {
				comment = kept.GetValue(0, 0).ToString();
			}
			// editing a record an expansion produced does not take it out of the expansion: REFRESH
			// still leaves it alone (it never rewrites), and PRUNE still removes it if its source is
			// gone - which is right, because it would then point at nothing
			if (!kept.GetValue(1, 0).IsNull()) {
				origin = kept.GetValue(1, 0).ToString();
			}
		}
		if (field == "types") {
			// spec 099: SET TYPES (aliases = base|keep|default, enums = varchar|keep|default) - a key not
			// written keeps its value, `default` hands it back to the node's setting. The rewrite below
			// probes the source again, so this is also how the type facts are refreshed.
			// spec 194: read by duckdb's parser as a SET list
			for (auto &item : ReadWordSettings(value, "SET TYPES")) {
				auto &key = item.first;
				auto &setting = item.second;
				if (key == "aliases" && (setting == "base" || setting == "keep" || setting == "default")) {
					alias_types = setting == "default" ? string() : setting;
				} else if (key == "enums" && (setting == "varchar" || setting == "keep" || setting == "default")) {
					enum_types = setting == "default" ? string() : setting;
				} else {
					throw BinderException("acl admin: SET TYPES takes aliases = base|keep|default and enums = "
					                      "varchar|keep|default, got \"%s = %s\"",
					                      key, setting);
				}
			}
		}
		// ALTER keeps the stored schema policy: a declared result is re-declared explicitly, not here
		// spec 048: a redefinition must not silently drop the declared key - read and carry it
		string kept_pk;
		{
			auto key_rows = read("SELECT \"column\" FROM " + catalog->Tbl("keys") + " WHERE \"vcat\" = " + Lit(vcat) +
			                     " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = 'relation' ORDER BY \"pos\"");
			ResultRows key_rows_rows(*key_rows);
			vector<string> parts;
			for (idx_t key_row = 0; key_row < key_rows->RowCount(); key_row++) {
				parts.push_back(key_rows_rows.GetValue(0, key_row).ToString());
			}
			kept_pk = NameListText(parts);
		}
		if (field == "columns" || field == "phys") {
			RequireStarListReads(*catalog, vname, new_phys,
			                     new_columns); // only where the list or its source is written
		}
		// spec 172: SET | DROP ON INSERT / ON UPDATE writes that verb's items; any other change keeps (and re-judges)
		// them
		optional_ptr<const string> on_insert = field == "on_insert" ? &value : nullptr;
		optional_ptr<const string> on_update = field == "on_update" ? &value : nullptr;
		statements = RelationStatements(*catalog, vcat, vname, new_form, new_phys, new_view, new_rls, new_columns,
		                                comment, string(), origin, kept_pk, kept_marks, true, alias_types, enum_types,
		                                nullptr, on_insert, on_update);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	NoteDefinitionLineage(vcat, vname, "ALTER");
}

void PolicyStore::CatalogAlterSchemaAlias(const string &vcat, const string &alias_path, const string &phys_path) {
	RequireCatalog(catalog, "acl_alter_schema_alias");
	RequireRow(*catalog,
	           "SELECT 1 FROM " + catalog->Tbl("schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
	               " AND \"path\" = " + Lit(alias_path),
	           "schema \"" + vcat + "." + alias_path + "\"");
	CatalogAddSchemaAlias(vcat, alias_path, phys_path);
}

void PolicyStore::CatalogAlterFunction(const string &vcat, const string &vname, const string &kind, const string &form,
                                       const string &definition) {
	RequireCatalog(catalog, "acl_alter_function");
	RequireRow(*catalog,
	           "SELECT 1 FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
	               " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind),
	           kind + " function \"" + vcat + "." + vname + "\"");
	bool is_alias = form == "alias";
	// redefining the body must not silently drop the declared shape (spec 048): the key and the
	// nullability marks are read and carried; the key lapses only if the new result loses its column
	string pk = ExistingKeyCsv(vcat, vname, kind);
	case_insensitive_map_t<int8_t> marks;
	auto declared = catalog->Query("SELECT \"name\", \"nullable\" FROM " + catalog->Tbl("object_columns") +
	                               " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
	                               " AND \"kind\" = " + Lit(kind) + " AND \"nullable\" IS NOT NULL");
	ResultRows declared_rows(*declared);
	for (idx_t row = 0; row < declared->RowCount(); row++) {
		marks[declared_rows.GetValue(0, row).ToString()] = declared_rows.GetValue(1, row).GetValue<bool>() ? 1 : 0;
	}
	CatalogAddFunction(vcat, vname, kind, form, is_alias ? definition : "", is_alias ? "" : definition, "", "", pk,
	                   marks, true);
}

void PolicyStore::CatalogAlterCatalog(const string &vcat, const string &comment) {
	RequireCatalog(catalog, "acl_alter_catalog");
	RequireRow(*catalog, "SELECT 1 FROM " + catalog->Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat),
	           "catalog \"" + vcat + "\"");
	CatalogCreate(vcat, comment);
}

void PolicyStore::CatalogAlterRole(const string &role, const case_insensitive_map_t<string> &claims) {
	RequireCatalog(catalog, "acl_alter_role");
	RequireRow(*catalog, "SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role),
	           "role \"" + role + "\"");
	CatalogDefineRole(role, claims);
}

namespace {

//! spec 120: the target's existence is checked inside the write's own transaction - a concurrent DROP is a
//! refusal, never a silent no-op
void RequireExisting(const ReadFn &read, const string &sql, const string &what) {
	if (read(sql)->RowCount() == 0) {
		throw BinderException("acl admin: %s does not exist", what);
	}
}

} // namespace

void PolicyStore::CatalogCommentRole(const string &role, const string &comment) {
	RequireCatalog(catalog, "acl_comment_role");
	vector<CatalogBackend::PolicyChange> changes {{string(), role, "role"}}; // spec 220: the role's row only
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		RequireExisting(read, "SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(role),
		                "role \"" + role + "\"");
		statements.push_back("UPDATE " + catalog->Tbl("roles") + " SET \"comment\" = " + Lit(comment) +
		                     " WHERE \"role\" = " + Lit(role));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogCommentFunctionCategory(const string &category, const string &comment) {
	RequireCatalog(catalog, "acl_comment_function_category");
	auto where = " WHERE \"category\" = " + Lit(StringUtil::Lower(category));
	// spec 220: the function model - read again, every role's decisions
	vector<CatalogBackend::PolicyChange> changes {{string(), string(), "function_grants"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		RequireExisting(read, "SELECT 1 FROM " + catalog->Tbl("function_categories") + where,
		                "function category \"" + category + "\"");
		statements.push_back("UPDATE " + catalog->Tbl("function_categories") + " SET \"comment\" = " + Lit(comment) +
		                     where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogRevokeObject(const string &role, const string &vcat, const string &vname) {
	RequireCatalog(catalog, "acl_revoke_object");
	auto where = " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname);
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}}; // spec 220: the role's grants only
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		RequireExisting(read, "SELECT 1 FROM " + catalog->Tbl("role_object_caps") + where,
		                "grant of \"" + vcat + "." + vname + "\" to role \"" + role + "\"");
		// the object's own grant and its columns - the catalog's (or a schema's) grant stays and decides again
		statements.push_back("DELETE FROM " + catalog->Tbl("role_object_caps") + where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	NoteGrantLineage(vcat); // spec 107
}

void PolicyStore::CatalogAlterReference(const string &vcat, const string &name, const string &field,
                                        const string &value) {
	RequireCatalog(catalog, "acl_alter_reference");
	auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"name\" = " + Lit(name);
	string assignment;
	auto f = StringUtil::Lower(field);
	if (f == "comment") {
		assignment = "\"comment\" = " + Lit(value);
	} else if (f == "cardinality") {
		static const case_insensitive_set_t CARDINALITIES = {"many_to_one", "one_to_many", "one_to_one",
		                                                     "many_to_many"};
		if (!value.empty() && !CARDINALITIES.count(value)) {
			throw InvalidInputException("acl: reference \"%s\": unknown cardinality \"%s\" (expected many_to_one, "
			                            "one_to_many, one_to_one or many_to_many)",
			                            name, value);
		}
		assignment = "\"cardinality\" = " + (value.empty() ? string("NULL") : Lit(StringUtil::Lower(value)));
	} else if (f == "optional") {
		auto v = StringUtil::Lower(value);
		if (v != "true" && v != "false") {
			throw InvalidInputException("acl: reference \"%s\": OPTIONAL is true or false, not \"%s\"", name, value);
		}
		assignment = "\"optional\" = " + v;
	} else {
		throw InvalidInputException(
		    "acl_alter_reference: the property is comment, cardinality or optional - got \"%s\"", field);
	}
	catalog->WriteWithReads([&](const ReadFn &read, vector<string> &statements) {
		RequireExisting(read, "SELECT 1 FROM " + catalog->Tbl("references") + where,
		                "reference \"" + vcat + "." + name + "\"");
		statements.push_back("UPDATE " + catalog->Tbl("references") + " SET " + assignment + where);
	});
}

namespace {

//! spec 181: where a session script hangs - the group's row, the role's row, or the role's grant of the group - and
//! that it exists: the writer's check, and the trial's (spec 183), the same words
struct ScriptOwner {
	const char *table;
	string where;
	string owner;
};

ScriptOwner RequireScriptOwner(CatalogBackend &catalog, const ReadFn &read, const string &group, const string &role,
                               const char *fn) {
	if (group.empty() && role.empty()) {
		throw InvalidInputException("%s: name a resource group, a role, or both (a role's grant of the group)", fn);
	}
	ScriptOwner out;
	if (!group.empty() && !role.empty()) {
		out.table = "role_resource_groups";
		out.where = " WHERE \"role\" = " + Lit(role) + " AND \"group\" = " + Lit(group);
		out.owner = "grant of resource group \"" + group + "\" to role \"" + role + "\"";
		// a grant's script needs the grant: the group and the role named first, so the refusal says which is missing
		if (read("SELECT 1 FROM " + catalog.Tbl("resource_groups") + " WHERE \"group\" = " + Lit(group))->RowCount() ==
		    0) {
			throw BinderException("acl admin: resource group \"%s\" does not exist", group);
		}
		if (read("SELECT 1 FROM " + catalog.Tbl("roles") + " WHERE \"role\" = " + Lit(role))->RowCount() == 0) {
			throw BinderException("acl admin: role \"%s\" does not exist", role);
		}
		if (read("SELECT 1 FROM " + catalog.Tbl(out.table) + out.where)->RowCount() == 0) {
			throw BinderException("acl admin: role \"%s\" is not in resource group \"%s\" - GRANT RESOURCE GROUP "
			                      "%s TO ROLE %s first: a grant's session script hangs on the grant",
			                      role, group, NamePath(vector<string> {group}).ToGrammar(),
			                      NamePath(vector<string> {role}).ToGrammar());
		}
		return out;
	}
	if (!group.empty()) {
		out.table = "resource_groups";
		out.where = " WHERE \"group\" = " + Lit(group);
		out.owner = "resource group \"" + group + "\"";
	} else {
		out.table = "roles";
		out.where = " WHERE \"role\" = " + Lit(role);
		out.owner = "role \"" + role + "\"";
	}
	RequireExisting(read, "SELECT 1 FROM " + catalog.Tbl(out.table) + out.where, out.owner);
	return out;
}

} // namespace

void PolicyStore::CatalogSessionScript(const string &group, const string &role, const string &sql,
                                       const string &on_error, bool remove, bool call) {
	auto fn = remove ? "acl_drop_session_script" : "acl_set_session_script";
	// spec 212: a user context script sits beside the session's, in the same three places
	string script = call ? "\"call_script\"" : "\"session_script\"";
	string on_error_column = call ? "\"call_on_error\"" : "\"session_on_error\"";
	string what = call ? "user context script" : "session script";
	RequireCatalog(catalog, fn);
	if (group.empty() && role.empty()) {
		throw InvalidInputException("%s: name a resource group, a role, or both (a role's grant of the group)", fn);
	}
	if (!remove && sql.empty()) {
		throw InvalidInputException("%s: the script is empty - DROP SESSION SCRIPT removes one", fn);
	}
	// spec 220: a role's script or a role's grant of a group - that role's (its role sets' scripts); a group's own
	// script is the group's (spec 231)
	vector<CatalogBackend::PolicyChange> changes;
	if (role.empty()) {
		changes.push_back({string(), group, "group"});
	} else {
		changes.push_back({group, role, "role"});
	}
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto at = RequireScriptOwner(*catalog, read, group, role, fn);
		if (remove) {
			auto set = read("SELECT 1 FROM " + catalog->Tbl(at.table) + at.where + " AND " + script + " IS NOT NULL");
			if (set->RowCount() == 0) {
				throw BinderException("acl admin: the %s has no %s", at.owner, what);
			}
			statements.push_back("UPDATE " + catalog->Tbl(at.table) + " SET " + script + " = NULL, " + on_error_column +
			                     " = NULL" + at.where);
			return;
		}
		statements.push_back("UPDATE " + catalog->Tbl(at.table) + " SET " + script + " = " + Lit(sql) + ", " +
		                     on_error_column + " = " + (on_error == "continue" ? string("'continue'") : "NULL") +
		                     at.where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogRequireScriptOwner(const string &group, const string &role, const char *fn) {
	RequireCatalog(catalog, fn);
	ReadFn read = [&](const string &sql) {
		return catalog->Query(sql);
	};
	RequireScriptOwner(*catalog, read, group, role, fn);
}

void PolicyStore::CatalogAlterResourceGroup(const string &name, const case_insensitive_map_t<int64_t> &limits) {
	RequireCatalog(catalog, "acl_alter_resource_group");
	// spec 231: the group's own row - nothing a role or an object shaped goes
	vector<CatalogBackend::PolicyChange> changes {{string(), name, "group"}};
	if (limits.empty()) {
		throw InvalidInputException("acl_alter_resource_group: name at least one limit");
	}
	auto where = " WHERE \"group\" = " + Lit(name);
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		auto current = read("SELECT \"window_start\", \"window_max\" FROM " + catalog->Tbl("resource_groups") + where);
		if (current->RowCount() == 0) {
			throw BinderException("acl admin: resource group \"%s\" does not exist", name);
		}
		// review 120: the limits after the change are judged as CREATE judges them - window_start <= window_max
		auto merged = [&](const char *limit, idx_t column) -> int64_t {
			auto named = limits.find(limit);
			if (named != limits.end()) {
				return named->second;
			}
			auto stored = current->Collection().GetValue(column, 0);
			return stored.IsNull() ? -1 : stored.GetValue<int64_t>();
		};
		auto start = merged("window_start", 0);
		auto max = merged("window_max", 1);
		if (start >= 0 && max > 0 && start > max) {
			throw BinderException("acl_alter_resource_group: window_start (%lld) is above window_max (%lld)",
			                      static_cast<long long>(start), static_cast<long long>(max));
		}
		// only the limits named change; the others, the comment, the default and the bound roles stay
		vector<string> sets;
		for (auto &limit : limits) {
			sets.push_back("\"" + StringUtil::Lower(limit.first) + "\" = " + std::to_string(limit.second));
		}
		statements.push_back("UPDATE " + catalog->Tbl("resource_groups") + " SET " + StringUtil::Join(sets, ", ") +
		                     where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogCommentResourceGroup(const string &name, const string &comment) {
	RequireCatalog(catalog, "acl_alter_resource_group");
	// spec 231: the group's own row - nothing a role or an object shaped goes
	vector<CatalogBackend::PolicyChange> changes {{string(), name, "group"}};
	auto where = " WHERE \"group\" = " + Lit(name);
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		RequireExisting(read, "SELECT 1 FROM " + catalog->Tbl("resource_groups") + where,
		                "resource group \"" + name + "\"");
		statements.push_back("UPDATE " + catalog->Tbl("resource_groups") + " SET \"comment\" = " + Lit(comment) +
		                     where);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogAlterGrant(const string &role, const string &vcat, const string &field, const string &value) {
	RequireCatalog(catalog, "acl_alter_grant");
	auto current =
	    RequireRow(*catalog,
	               "SELECT \"is_main\", \"caps\", \"rls\", \"columns\" FROM " + catalog->Tbl("role_catalogs") +
	                   " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat),
	               "grant of catalog \"" + vcat + "\" to role \"" + role + "\"");
	auto is_main_value = current->Collection().GetValue(0, 0);
	bool is_main = !is_main_value.IsNull() && is_main_value.GetValue<bool>();
	auto text = [&](idx_t column) {
		auto stored = current->Collection().GetValue(column, 0);
		return stored.IsNull() ? string() : stored.ToString();
	};
	string caps = text(1); // NULL stays unspecified rather than becoming an explicit "{}"
	string rls = text(2);
	string columns = text(3);
	if (field == "caps") {
		caps = value;
	} else if (field == "rls") {
		rls = value;
	} else if (field == "columns") {
		columns = value;
	} else if (field == "main") {
		if (!StringUtil::CIEquals(value, "true") && !StringUtil::CIEquals(value, "false")) {
			throw BinderException("acl admin: MAIN expects true or false, got \"%s\"", value);
		}
		is_main = StringUtil::CIEquals(value, "true");
	} else {
		throw BinderException("acl admin: unknown grant property \"%s\"", field);
	}
	CatalogGrant(role, vcat, caps, is_main, rls, columns, field == "columns", field == "caps");
}

void PolicyStore::WriteForRole(const string &role, const vector<string> &rows) {
	// spec 220: rows of one role's - declared as the role's change (a role named, or anything)
	vector<CatalogBackend::PolicyChange> changes;
	if (!role.empty()) {
		changes.push_back({string(), role, "role"});
	}
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) { statements = rows; }, nullptr, &changes);
}

void PolicyStore::CatalogGrantAdmin(const string &role, const string &scope) {
	RequireCatalog(catalog, "acl_grant_admin");
	// spec 117: a role holds several bundles - the row is (role, scope, vcat), so a grant adds its bundle
	// and keeps the others
	vector<string> rows = {"DELETE FROM " + catalog->Tbl("admins") + " WHERE \"role\" = " + Lit(role) +
	                           " AND \"scope\" = " + Lit(scope) + " AND \"vcat\" = ''",
	                       "INSERT INTO " + catalog->Tbl("admins") + " VALUES (" + Lit(role) + ", " + Lit(scope) +
	                           ", '')"};
	WriteForRole(role, rows); // spec 220: the role's bundles - its rights
}

void PolicyStore::CatalogWritePlatformGrant(const string &role, const string &kind, const string &object, bool allowed,
                                            bool remove) {
	RequireCatalog(catalog, remove ? "acl_revoke_platform" : "acl_grant_platform");
	// the object and the kind in any case, as the rights read them (a source as written - `PHYS` admits `phys`)
	auto where = " WHERE \"role\" = " + Lit(role) + " AND " + KeyFoldSql("\"object\"") + " = " +
	             KeyFoldSql(Lit(object)) + " AND " + KeyFoldSql("\"kind\"") + " = " + KeyFoldSql(Lit(kind));
	// spec 220: the role's point grants on `platform` - its rights; a grant to every role ('') is anything
	vector<CatalogBackend::PolicyChange> changes;
	if (!role.empty()) {
		changes.push_back({string(), role, "role"});
	}
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (remove && read("SELECT 1 FROM " + catalog->Tbl("platform_grants") + where)->RowCount() == 0) {
			ThrowNothingToRevoke(role, "grant on " + kind + " \"" + object + "\"");
		}
		statements.push_back("DELETE FROM " + catalog->Tbl("platform_grants") + where);
		if (!remove) {
			statements.push_back("INSERT INTO " + catalog->Tbl("platform_grants") + " VALUES (" + Lit(role) + ", " +
			                     Lit(object) + ", " + Lit(kind) + ", " + (allowed ? "true" : "false") + ")");
		}
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogRevokeAdmin(const string &role, const string &scope) {
	RequireCatalog(catalog, "acl_revoke_admin");
	if (!scope.empty()) {
		// spec 117: one bundle - the others the role holds, its catalogs' manage and its point grants stay.
		// A bundle another row implies (manage = policy + observe, operate ⊇ observe, passthrough = everything) cannot
		// be taken alone: the revoke would answer true and change nothing
		auto held = catalog->Query("SELECT \"scope\" FROM " + catalog->Tbl("admins") +
		                           " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = ''");
		ResultRows held_rows(*held);
		bool holds_it = false;
		for (idx_t row = 0; row < held_rows.Count(); row++) {
			holds_it = holds_it || StringUtil::CIEquals(held_rows.GetValue(0, row).ToString(), scope);
		}
		for (idx_t row = 0; row < held_rows.Count(); row++) {
			auto holds = StringUtil::Lower(held_rows.GetValue(0, row).ToString());
			bool implies = (holds == "manage" && (scope == "policy" || scope == "observe")) ||
			               (holds == "operate" && scope == "observe") ||
			               (holds == "cluster" && (scope == "operate" || scope == "observe")) ||
			               (holds == "passthrough" && scope != "passthrough");
			if (implies) {
				throw BinderException("acl admin: role \"%s\" holds %s, which carries %s - revoke %s (and grant what "
				                      "should stay)",
				                      role, holds, scope, holds);
			}
		}
		if (!holds_it) {
			throw BinderException("acl admin: role \"%s\" does not hold %s - nothing to revoke", role, scope);
		}
		WriteForRole(role, {"DELETE FROM " + catalog->Tbl("admins") + " WHERE \"role\" = " + Lit(role) +
		                    " AND \"scope\" = " + Lit(scope) + " AND \"vcat\" = ''"}); // spec 220
		return;
	}
	// de-privileging a role must remove ALL of its administration: the global bundles, the per-catalog
	// manage capabilities, which live in the catalog grants, and (spec 117) its point grants on platform
	auto grants = catalog->Query("SELECT \"vcat\", \"caps\" FROM " + catalog->Tbl("role_catalogs") +
	                             " WHERE \"role\" = " + Lit(role));
	ResultRows grants_rows(*grants);
	vector<string> statements = {"DELETE FROM " + catalog->Tbl("admins") + " WHERE \"role\" = " + Lit(role),
	                             "DELETE FROM " + catalog->Tbl("platform_grants") + " WHERE \"role\" = " + Lit(role)};
	auto holds_row = [&](const char *table) {
		return catalog->Query("SELECT 1 FROM " + catalog->Tbl(table) + " WHERE \"role\" = " + Lit(role) + " LIMIT 1")
		           ->RowCount() > 0;
	};
	bool holds = holds_row("admins") || holds_row("platform_grants");
	for (idx_t row = 0; row < grants->RowCount(); row++) {
		auto caps_value = grants_rows.GetValue(1, row);
		auto caps = acl_detail::ParseCaps(caps_value.IsNull() ? string() : caps_value.ToString());
		if (!caps.erase("manage")) {
			continue;
		}
		holds = true;
		vector<string> kept;
		for (auto &cap : caps) {
			kept.push_back(JsonQuote(cap) + ": true"); // the name as JSON - pasted, `\u006danage` read as manage
		}
		statements.push_back("UPDATE " + catalog->Tbl("role_catalogs") + " SET \"caps\" = " +
		                     Lit("{" + StringUtil::Join(kept, ", ") + "}") + " WHERE \"role\" = " + Lit(role) +
		                     " AND \"vcat\" = " + Lit(grants_rows.GetValue(0, row).ToString()));
	}
	if (!holds) {
		ThrowNothingToRevoke(role, "administration");
	}
	WriteForRole(role, statements); // spec 220: the role's bundles, point grants and catalog grants' manage
}

void PolicyStore::CatalogAdminRights(const Principal &principal, std::set<string> &catalogs,
                                     vector<std::pair<string, string>> &scopes,
                                     vector<std::pair<string, bool>> &platform) {
	acl_detail::CatalogBackend::RightsRows rows;
	catalog->LoadRights(principal, rows);
	catalogs = std::move(rows.catalogs);
	scopes = std::move(rows.scopes);
	platform = std::move(rows.platform);
}

bool PolicyStore::CatalogAnonymousAdminAllowed() {
	return catalog->SettingBool("acl_allow_anonymous_admin", false);
}

namespace {

string LitOrNull(const string &value) {
	return value.empty() ? string("NULL") : Lit(value);
}

string IssuerValues(const IdentityIssuer &issuer) {
	return "(" + Lit(issuer.name) + ", " + LitOrNull(issuer.url) + ", " + LitOrNull(issuer.secret_service) + ", " +
	       LitOrNull(issuer.secret) + ", " + (issuer.kubernetes ? "true" : "NULL") + ")";
}

string ClientValues(const IdentityClient &client) {
	return "(" + Lit(client.name) + ", " + Lit(client.issuer) + ", " + LitOrNull(StoredList(client.audiences)) + ", " +
	       LitOrNull(StoredList(client.azp)) + ", " + LitOrNull(StoredConditions(client.conditions)) + ", " +
	       LitOrNull(StoredList(client.roles_from)) + ", " + LitOrNull(StoredList(client.roles_constant)) + ", " +
	       Lit(client.unmapped_as_role ? "as_role" : "ignore") + ", " + LitOrNull(StoredAttributes(client.attributes)) +
	       ", " + LitOrNull(StoredList(client.subject)) + ", " + LitOrNull(client.token_type) + ", " +
	       LitOrNull(client.client_id) + ", " + LitOrNull(StoredList(client.flows)) + ", " +
	       LitOrNull(client.secret_service) + ", " + LitOrNull(client.secret) + ", " +
	       (client.implicit ? "true" : "false") + ")";
}

string MappingValues(const IdentityMapping &mapping) {
	return "(" + Lit(mapping.scope_kind) + ", " + Lit(mapping.scope_name) + ", " + Lit(mapping.source) + ", " +
	       Lit(mapping.external_value) + ", " + Lit(mapping.role) + ")";
}

//! One table's difference as statements: a row that is gone is deleted by its key, a row that is new
//! (or changed) is inserted - a changed row is both
void DiffRows(CatalogBackend &catalog, const char *table, const vector<std::pair<string, string>> &old_rows,
              const vector<std::pair<string, string>> &new_rows, vector<string> &deletes, vector<string> &inserts) {
	std::multiset<string> had, kept;
	for (auto &row : old_rows) {
		had.insert(row.second);
	}
	for (auto &row : new_rows) {
		kept.insert(row.second);
	}
	for (auto &row : old_rows) {
		if (!kept.count(row.second)) {
			deletes.push_back("DELETE FROM " + catalog.Tbl(table) + " WHERE " + row.first);
		}
	}
	for (auto &row : new_rows) {
		if (!had.count(row.second)) {
			inserts.push_back("INSERT INTO " + catalog.Tbl(table) + " VALUES " + row.second);
		}
	}
}

} // namespace

void PolicyStore::CatalogEditIdentity(const std::function<void(IdentityModel &)> &apply) {
	RequireCatalog(catalog, "acl identity");
	if (catalog->FunctionMode()) {
		throw BinderException("acl catalog: the function-driver policy source is read-only");
	}
	catalog->WriteWithReads([&](const ReadFn &read, vector<string> &statements) {
		// read inside the write's transaction, so what is validated is what the write replaces
		auto issuers = read("SELECT \"name\", \"url\", \"secret_service\", \"secret\", \"kubernetes\" FROM " +
		                    catalog->Tbl("issuers") + " ORDER BY \"name\"");
		auto clients = read("SELECT \"name\", \"issuer\", \"audiences\", \"azp\", \"requires\", \"roles_from\","
		                    " \"roles_constant\", \"unmapped\", \"attributes\", \"subject\", \"token_type\","
		                    " \"client_id\", \"flows\", \"secret_service\", \"secret\", \"implicit\" FROM " +
		                    catalog->Tbl("clients") + " ORDER BY \"issuer\", \"name\"");
		auto mappings = read("SELECT \"scope_kind\", \"scope_name\", \"source\", \"external_value\", \"role\" FROM " +
		                     catalog->Tbl("role_mappings"));
		auto before = CatalogBackend::IdentityFromRows(issuers.get(), clients.get(), mappings.get());
		auto after = before;
		apply(after);
		vector<std::pair<string, string>> old_issuers, new_issuers, old_clients, new_clients, old_maps, new_maps;
		for (auto &issuer : before.issuers) {
			old_issuers.emplace_back("\"name\" = " + Lit(issuer.name), IssuerValues(issuer));
		}
		for (auto &issuer : after.issuers) {
			new_issuers.emplace_back("\"name\" = " + Lit(issuer.name), IssuerValues(issuer));
		}
		for (auto &client : before.clients) {
			old_clients.emplace_back("\"name\" = " + Lit(client.name), ClientValues(client));
		}
		for (auto &client : after.clients) {
			new_clients.emplace_back("\"name\" = " + Lit(client.name), ClientValues(client));
		}
		auto mapping_key = [](const IdentityMapping &mapping) {
			return "\"scope_kind\" = " + Lit(mapping.scope_kind) + " AND \"scope_name\" = " + Lit(mapping.scope_name) +
			       " AND \"source\" = " + Lit(mapping.source) +
			       " AND \"external_value\" = " + Lit(mapping.external_value) + " AND \"role\" = " + Lit(mapping.role);
		};
		for (auto &mapping : before.mappings) {
			old_maps.emplace_back(mapping_key(mapping), MappingValues(mapping));
		}
		for (auto &mapping : after.mappings) {
			new_maps.emplace_back(mapping_key(mapping), MappingValues(mapping));
		}
		// every delete before any insert, so a changed row never meets its own old primary key
		vector<string> deletes, inserts;
		DiffRows(*catalog, "role_mappings", old_maps, new_maps, deletes, inserts);
		DiffRows(*catalog, "clients", old_clients, new_clients, deletes, inserts);
		DiffRows(*catalog, "issuers", old_issuers, new_issuers, deletes, inserts);
		statements.insert(statements.end(), deletes.begin(), deletes.end());
		statements.insert(statements.end(), inserts.begin(), inserts.end());
	});
}

//! What a written object grant is, before it is written (spec 122): the steps the write runs, in its order, shared
//! by the write and by platform.check_grant so the two cannot disagree. The caps half judges what the capabilities
//! name; the plan half runs on the write's own reads (a check: on the store's connection, nothing written).
void PolicyStore::CatalogCheckObjectCaps(const string &vcat, const string &vname, const string &caps_json,
                                         bool strict) {
	// spec 032: a capability that cannot apply to what it names is a misunderstanding, not a no-op, and
	// the refusal belongs here rather than in the pre-check - the legacy wrappers write a grant without
	// passing through that one.
	auto caps = acl_detail::ParseCaps(caps_json, strict);
	if (caps.count("manage")) {
		throw BinderException("acl admin: `manage` is granted per catalog, not per object - administering the ACL is "
		                      "catalog-scoped (spec 009)");
	}
	string written_verb;
	for (auto verb : {"insert", "update", "delete", "merge"}) {
		if (written_verb.empty() && caps.count(verb)) {
			written_verb = verb;
		}
	}
	if (!written_verb.empty() && !CatalogObjectExists(vcat, vname, "relation")) {
		// a function is called rather than written, so a write verb on one would never be consulted
		for (auto kind : {"table", "scalar"}) {
			if (CatalogObjectExists(vcat, vname, kind)) {
				throw BinderException("acl admin: \"%s.%s\" is a function, which is called rather than written - "
				                      "`%s` on it would never be consulted (grant `select`)",
				                      vcat, vname, written_verb);
			}
		}
	}
}

namespace {

//! The in-transaction half of an object grant's write (spec 122: and of its check)
struct ObjectGrantPlan {
	bool checked = false;                     // the predicate was bound against the object
	string listed;                            // the column list as it is stored
	string masks;                             // spec 158: the masks as they are stored
	vector<std::pair<string, string>> probed; // what the role reads: name, exposed type (a listed grant only)
};

ObjectGrantPlan PlanObjectGrant(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname,
                                const string &rls, const string &columns, const string &masks) {
	ObjectGrantPlan plan;
	if (rls.empty() && columns.empty() && masks.empty()) {
		return plan; // capabilities alone: nothing of the object to check
	}
	auto relation = ReadGrantedRelation(catalog, read, vcat, vname);
	// the grant's predicate is checked against the object it filters, here rather than at query
	// time (spec 021) - a predicate that cannot bind is a mistake, whoever eventually runs into it
	if (!rls.empty() && relation.exists) {
		auto error = catalog.PredicateError(relation.source, rls, &plan.checked);
		relation.binds = plan.checked;
		if (!error.empty()) {
			throw InvalidInputException("acl: the predicate of the grant on \"%s\" does not bind against it: %s", vname,
			                            error);
		}
	}
	// spec 037 / 158: what the grant may say at all, and in whose order it is kept; its projection must bind over the
	// object (CheckGrantProjection below) - nothing of it is stored
	auto normalised = NormaliseObjectGrant(catalog, read, vcat, vname, relation, columns, masks);
	plan.listed = normalised.columns;
	plan.masks = normalised.masks;
	CheckGrantProjection(catalog, vname, relation, plan.listed, plan.masks, true, &plan.probed);
	return plan;
}

} // namespace

namespace {

//! spec 122: every column the object exposes (its declared list, else its source's), as a COLUMNS list - what a
//! grant without a list lets the role read; empty when the object cannot be judged here
string ExposedColumnList(CatalogBackend &catalog, const ReadFn &read, const string &vcat, const string &vname) {
	auto relation = ReadGrantedRelation(catalog, read, vcat, vname);
	vector<string> exposed;
	if (relation.source.empty() || !catalog.ExposedColumns(relation.source, relation.declared, exposed)) {
		return string();
	}
	vector<string> items;
	for (auto &name : exposed) {
		items.push_back(SQLQuotedIdentifier::ToString(name));
	}
	return StringUtil::Join(items, ", ");
}

} // namespace

void PolicyStore::CatalogSetObjectCaps(const string &role, const string &vcat, const string &vname,
                                       const string &caps_json, const string &rls, const string &columns,
                                       bool judge_caps, bool ensure_grant, bool written_list,
                                       optional_ptr<const string> versions, optional_ptr<const string> masks,
                                       optional_ptr<const string> comment) {
	RequireCatalog(catalog, "acl catalog");
	string normalized;
	if (versions) {
		normalized = NormalizeGrantVersions(*versions);
		if (!normalized.empty()) {
			// a view reads what its body reads (the constructor's, spec 138) and a function what its template does:
			// only a table has versions of its own
			auto other = catalog->Query("SELECT 1 FROM " + catalog->Tbl("relations") +
			                            " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
			                            " AND \"form\" = 'view' UNION ALL SELECT 1 FROM " + catalog->Tbl("functions") +
			                            " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
			if (other->RowCount() > 0) {
				throw BinderException("acl admin: VERSIONS names the versions of a table - \"%s.%s\" is a view or a "
				                      "function, which reads what its definition reads",
				                      vcat, vname);
			}
		}
	}
	(void)written_list; // spec 158: every list is read by duckdb's parser, stored or written
	auto where = "\"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname);
	// spec 158: MASK as given replaces the grant's masks; none given (ALTER GRANT, a repair) keeps the stored ones
	string mask_text;
	if (masks) {
		mask_text = *masks;
	} else {
		auto stored = catalog->Query("SELECT \"masks\" FROM " + catalog->Tbl("role_object_caps") + " WHERE " + where);
		if (stored->RowCount() > 0 && !stored->Collection().GetValue(0, 0).IsNull()) {
			mask_text = stored->Collection().GetValue(0, 0).ToString();
		}
	}
	RequirePolicyFreeExpressions(*catalog, "the grant's RLS or MASK", rls, ReadMasks(mask_text));
	CatalogCheckObjectCaps(vcat, vname, caps_json, judge_caps);
	// spec 220: the role's grants only - its object grant (and, ensured, its catalog grant)
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}};
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (ensure_grant) {
			statements.push_back(EnsureGrantSql(role, vcat, false));
		}
		auto plan = PlanObjectGrant(*catalog, read, vcat, vname, rls, columns, mask_text);
		auto kept = GrantVersionsSql(read, catalog->Tbl("role_object_caps"), where,
		                             versions ? optional_ptr<const string>(&normalized) : nullptr);
		auto said = GrantCommentSql(read, catalog->Tbl("role_object_caps"), where, comment);
		statements.push_back("DELETE FROM " + catalog->Tbl("role_object_caps") + " WHERE " + where);
		statements.push_back("INSERT INTO " + catalog->Tbl("role_object_caps") +
		                     "(\"role\", \"vcat\", \"vname\", \"caps\", \"rls\", \"columns\", \"rls_checked\", "
		                     "\"versions\", \"masks\", \"comment\") VALUES (" +
		                     Lit(role) + ", " + Lit(vcat) + ", " + Lit(vname) + ", " + Lit(caps_json) + ", " +
		                     Lit(rls) + ", " + Lit(plan.listed) + ", " +
		                     (rls.empty() ? "NULL" : (plan.checked ? "true" : "false")) + ", " + kept + ", " +
		                     (plan.masks.empty() ? string("NULL") : Lit(plan.masks)) + ", " + said + ")");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
	NoteGrantLineage(vcat, vname); // spec 107
}

vector<PolicyStore::GrantCheckRow> PolicyStore::CatalogCheckGrant(const string &role, const string &vcat,
                                                                  const string &vname, const string &rls,
                                                                  const string &columns, const string &caps_json,
                                                                  bool has_caps, const string &masks) {
	RequireCatalog(catalog, "acl_check_grant");
	vector<GrantCheckRow> out;
	auto refused = [&](const string &item, const std::exception &error) {
		out.push_back({item, string(), string(), "refused", ErrorData(error).RawMessage()});
	};
	// the steps the write runs, in its order; the first refusal ends the answer, as it would end the write
	auto step = [&](const string &item, const std::function<void()> &run) {
		try {
			run();
			return true;
		} catch (std::exception &error) {
			refused(item, error);
			return false;
		}
	};
	auto object = !vname.empty();
	if (object && !step("object", [&]() {
		    CatalogRequireGrantTarget(vcat, vname, !rls.empty() || !columns.empty() || !masks.empty(), caps_json);
	    })) {
		return out;
	}
	if (!object && (!columns.empty() || !masks.empty())) {
		out.push_back({"columns", columns, string(), "refused",
		               "a catalog grant takes no column list or masks - the object's grant does (spec 158)"});
		return out;
	}
	if (!step(rls.empty() ? "columns" : "rls", [&]() {
		    RequirePolicyFreeExpressions(*catalog, "the grant's RLS or MASK", rls, ReadMasks(masks));
		    ReadColumnTest(columns);
	    })) {
		return out;
	}
	if (has_caps && !step("caps", [&]() {
		    if (object) {
			    CatalogCheckObjectCaps(vcat, vname, caps_json);
		    } else {
			    acl_detail::ParseCaps(caps_json, true);
		    }
	    })) {
		return out;
	}
	if (has_caps) {
		out.push_back({"caps", caps_json, string(), "ok", string()});
	}
	ReadFn read = [&](const string &sql) {
		return catalog->Query(sql);
	};
	if (!object) {
		// a catalog grant: the write judges its predicate per object it can (CatalogPredicateChecked) and never
		// probes its column list - "a catalog-level column list is not probed"
		if (!rls.empty()) {
			bool checked = false;
			if (!step("rls", [&]() { checked = catalog->CatalogPredicateChecked(read, vcat, rls); })) {
				return out;
			}
			out.push_back({"rls", rls, string(), checked ? "ok" : "unchecked", string()});
		}
		return out;
	}
	ObjectGrantPlan plan;
	try {
		plan = PlanObjectGrant(*catalog, read, vcat, vname, rls, columns, masks);
	} catch (std::exception &error) {
		// the plan binds the predicate first, then the columns: its refusal names which
		refused(StringUtil::Contains(ErrorData(error).RawMessage(), "the predicate of the grant") ? "rls" : "columns",
		        error);
		return out;
	}
	if (!rls.empty()) {
		out.push_back({"rls", rls, string(), plan.checked ? "ok" : "unchecked",
		               plan.checked ? string() : "the source could not be probed here"});
	}
	if (columns.empty() && masks.empty()) {
		// no list: the role reads every column the object exposes - answered, so a tool can show them (spec 122)
		auto all = ExposedColumnList(*catalog, read, vcat, vname);
		if (!all.empty()) {
			try {
				auto whole = PlanObjectGrant(*catalog, read, vcat, vname, string(), all, string());
				for (auto &column : whole.probed) {
					out.push_back({"column", column.first, column.second, "ok", string()});
				}
			} catch (std::exception &) {
				// the object cannot be probed here: nothing to show, nothing the write would refuse either
			}
		}
		return out;
	}
	{
		out.push_back({"columns", plan.listed, string(), "ok", string()});
		if (!plan.masks.empty()) {
			out.push_back({"masks", plan.masks, string(), "ok", string()});
		}
		auto mask_items = ReadMasks(plan.masks);
		for (auto &column : plan.probed) {
			auto mask = acl_detail::MaskOf(mask_items, column.first);
			out.push_back({"column", column.first, column.second, "ok", mask ? *mask : string()});
		}
	}
	return out;
}

bool PolicyStore::CatalogObjectExists(const string &vcat, const string &vname, const string &kind) {
	RequireCatalog(catalog, "acl catalog");
	string sql;
	if (kind == "catalog") {
		sql = "SELECT 1 FROM " + catalog->Tbl("catalogs") + " WHERE \"vcat\" = " + Lit(vcat);
	} else if (kind == "role") {
		sql = "SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + Lit(vname);
	} else if (kind == "issuer" || kind == "client") {
		// spec 095: an identity object - the model is the same in every mode, so the store answers
		auto model = Identity();
		return kind == "issuer" ? model->Issuer(vname) != nullptr : model->Client(vname) != nullptr;
	} else if (kind == "schema") {
		sql = "SELECT 1 FROM " + catalog->Tbl("schemas") + " WHERE \"vcat\" = " + Lit(vcat) +
		      " AND \"path\" = " + Lit(vname);
	} else if (kind == "relation") {
		sql = "SELECT 1 FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
		      " AND \"vname\" = " + Lit(vname);
	} else if (kind == "reference") {
		sql = "SELECT 1 FROM " + catalog->Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) +
		      " AND \"name\" = " + Lit(vname);
	} else {
		// a function's kind is part of its identity: a table function and a scalar may share a name
		sql = "SELECT 1 FROM " + catalog->Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
		      " AND \"vname\" = " + Lit(vname) + " AND \"kind\" = " + Lit(kind);
	}
	return catalog->Query(sql)->RowCount() > 0;
}

void PolicyStore::CatalogRequireGrantTarget(const string &vcat, const string &vname, bool with_policy,
                                            const string &caps_json) {
	RequireCatalog(catalog, "acl_grant_object");
	if (HoldsAsWritten(*catalog,
	                   "SELECT \"vname\" FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	                       " AND \"vname\" = " + Lit(vname),
	                   vname)) {
		return; // a relation of the catalog's own: rows to narrow, whatever else holds the name
	}
	// what the name is, in the terms resolution uses: a relation, a table reached through a schema
	// alias, a function - or the bare alias path, which resolution never looks up by itself
	auto result = catalog->Query(
	    "SELECT 'relation' AS kind FROM " + catalog->Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	    " AND \"vname\" = " + Lit(vname) + " UNION ALL SELECT \"kind\" FROM " + catalog->Tbl("functions") +
	    " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
	    " UNION ALL SELECT CASE WHEN \"path\" = " + Lit(vname) + " THEN 'alias' ELSE 'relation' END FROM " +
	    catalog->Tbl("schemas") + " WHERE \"vcat\" = " + Lit(vcat) + " AND (\"path\" = " + Lit(vname) + " OR substr(" +
	    Lit(vname) + ", 1, length(\"path\") + 1) = \"path\" || '.')");
	ResultRows result_rows(*result);
	if (result->RowCount() == 0) {
		throw BinderException("acl admin: object \"%s.%s\" does not exist", vcat, vname);
	}
	case_insensitive_set_t kinds;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		kinds.insert(result_rows.GetValue(0, row).ToString());
	}
	if (kinds.count("relation") || kinds.count("table")) {
		return; // rows to narrow, and capabilities that resolution will find
	}
	if (kinds.count("alias")) {
		// a schema alias is a prefix, never a relation of its own: resolution looks up the written
		// path, so a grant on the bare alias would never be found
		throw BinderException("acl admin: \"%s.%s\" is a schema alias, so a grant on it would never apply - "
		                      "grant the table inside it (\"%s.<table>\")",
		                      vcat, vname, vname);
	}
	if (with_policy) {
		// a scalar function returns a value, not rows: an RLS predicate or a column list on one would
		// silently do nothing, so the grant is refused instead
		throw BinderException("acl admin: scalar function \"%s.%s\" has no rows or columns to narrow", vcat, vname);
	}
}

string PolicyStore::EnsureGrantSql(const string &role, const string &vcat, bool is_main) {
	RequireCatalog(catalog, "acl catalog");
	return "INSERT INTO " + catalog->Tbl("role_catalogs") + "(\"role\", \"vcat\", \"is_main\", \"caps\") SELECT " +
	       Lit(role) + ", " + Lit(vcat) + ", " + (is_main ? "true" : "false") +
	       ", '{}' WHERE NOT EXISTS (SELECT 1 FROM " + catalog->Tbl("role_catalogs") +
	       " WHERE \"role\" = " + Lit(role) + " AND \"vcat\" = " + Lit(vcat) + ")";
}

void PolicyStore::CatalogEnsureGrant(const string &role, const string &vcat, bool is_main) {
	vector<string> rows = {EnsureGrantSql(role, vcat, is_main)};
	vector<CatalogBackend::PolicyChange> changes {{vcat, role, "role"}}; // spec 220: the role's grants only
	catalog->WriteWithReads([&](const ReadFn &, vector<string> &statements) { statements = rows; }, nullptr, &changes);
}

} // namespace acl
} // namespace duckdb
