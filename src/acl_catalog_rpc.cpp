#include "acl_catalog_rpc.hpp"

#include "acl_name_path.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/exception.hpp"

namespace duckdb {
namespace acl {

namespace {

//! `$1`, `$2`, ... - the door's own placeholders, numbered as they are appended.
//! A filter value as a quoted literal (spec 119): the door composes this SQL itself, and the rewriter's
//! listing narrowing reads constants - a `$n` it cannot see, so a filtered RPC read every source
string Bind(CatalogQuery &, Value value) {
	auto text = value.ToString();
	if (text.find('\0') != string::npos) {
		throw InvalidInputException("acl: a catalog filter holds a NUL byte");
	}
	return "'" + StringUtil::Replace(text, "'", "''") + "'";
}

//! The virtual path of an object as the store keys it: bare in `main`, `schema.name` elsewhere.
//! Composed in SQL rather than in C++ so it is built from the listing's own columns.
//!
//! This is the store's own spelling, not a convention of the door's: a relation's key *is* this path
//! (`relations.vname`, and `from_vname`/`to_vname` on a reference). Since spec 116 a key quotes a part
//! that holds a `.` or a `"`, and a listing shows each name unquoted (a schema holding a `.` as its
//! key), so the path is rebuilt from the shown columns with the key rules: a table named "foo.bar" in
//! main is the key `"foo.bar"`, never the key `foo.bar` of table `bar` in schema `foo`.
string PathExpr(const string &schema_column, const string &name_column) {
	return "CASE WHEN " + schema_column + " = 'main' THEN " + KeyQuotePartSql(name_column) + " ELSE " +
	       KeyFromDisplaySql(schema_column) + " || '.' || " + KeyQuotePartSql(name_column) + " END";
}

void AppendCatalogFilter(CatalogQuery &query, vector<string> &conditions, const CatalogFilter &filter,
                         const string &catalog_column) {
	if (filter.has_catalog) {
		conditions.push_back(catalog_column + " = " + Bind(query, Value(filter.catalog)));
	}
}

//! The tables listing reduced to (catalog, schema, name, path), which is what a reference's ends are
//! matched against. Splitting `schema.name` back apart with `split_part` would be wrong for a name
//! that contains a dot; joining against the listing recovers both halves exactly, and drops an end
//! that is not a table this role sees.
string TablePathsCte() {
	return "acl_table_paths AS (SELECT table_catalog, table_schema, table_name, " +
	       PathExpr("table_schema", "table_name") + " AS path FROM information_schema.tables)";
}

void AppendTableRef(CatalogQuery &query, vector<string> &conditions, const CatalogTableRef &table,
                    const string &alias) {
	if (table.has_catalog) {
		// the catalog is the row's own `vcat` - `alias` is a VARCHAR path column, and `<path>.vcat`
		// binds as a struct extraction and fails. Found by review: JDBC/ADBC clients pass the
		// catalog routinely, and neither test did. The alias's qualifier names the row variable.
		auto row_variable = alias.substr(0, alias.find('.'));
		conditions.push_back(row_variable + ".vcat = " + Bind(query, Value(table.catalog)));
	}
	auto schema = table.schema.empty() ? string("main") : table.schema;
	auto path = schema == "main" ? NamePath::QuotePart(table.table)
	                             : NamePath::ChildKey(NamePath::FromDisplay(schema), table.table);
	conditions.push_back(alias + " = " + Bind(query, Value(path)));
}

string Where(const vector<string> &conditions) {
	if (conditions.empty()) {
		return "";
	}
	return " WHERE " + StringUtil::Join(conditions, " AND ");
}

} // namespace

CatalogQuery BuildCatalogListing(CatalogListing listing, const CatalogFilter &filter) {
	CatalogQuery query;
	vector<string> conditions;

	switch (listing) {
	case CatalogListing::CATALOGS:
		// One column, and the protocol wants it non-null - which it is, since a schema always has a
		// catalog. No filters: `GetCatalogs` carries none.
		query.sql = "SELECT DISTINCT catalog_name FROM information_schema.schemata ORDER BY 1";
		return query;

	case CatalogListing::TABLE_TYPES:
		// Derived from the listing rather than answered with the constants: the protocol says the
		// values a client may pass to `GetTables(table_types=...)` are the ones this returned, so the
		// two have to come from the same rows or a client can filter itself into an empty answer.
		query.sql = "SELECT DISTINCT table_type FROM information_schema.tables ORDER BY 1";
		return query;

	case CatalogListing::DB_SCHEMAS:
		AppendCatalogFilter(query, conditions, filter, "catalog_name");
		if (filter.has_db_schema_pattern) {
			conditions.push_back("schema_name LIKE " + Bind(query, Value(filter.db_schema_pattern)) + " ESCAPE '\\'");
		}
		query.sql = "SELECT catalog_name, schema_name AS db_schema_name FROM information_schema.schemata" +
		            Where(conditions) + " ORDER BY 1, 2";
		return query;

	case CatalogListing::TABLES:
	case CatalogListing::DESCRIBED_TABLES:
		AppendCatalogFilter(query, conditions, filter, "table_catalog");
		if (filter.has_db_schema_pattern) {
			conditions.push_back("table_schema LIKE " + Bind(query, Value(filter.db_schema_pattern)) + " ESCAPE '\\'");
		}
		if (filter.has_table_pattern) {
			conditions.push_back("table_name LIKE " + Bind(query, Value(filter.table_pattern)) + " ESCAPE '\\'");
		}
		if (!filter.table_types.empty()) {
			vector<string> placeholders;
			for (auto &type : filter.table_types) {
				placeholders.push_back(Bind(query, Value(type)));
			}
			conditions.push_back("table_type IN (" + StringUtil::Join(placeholders, ", ") + ")");
		}
		// spec 143: `include_schema`'s rows carry the object's comment after the protocol's columns, for the
		// schema's metadata (spec 136's unread mark rides in it)
		query.sql = string("SELECT table_catalog AS catalog_name, table_schema AS db_schema_name, table_name,"
		                   " table_type") +
		            (listing == CatalogListing::DESCRIBED_TABLES ? ", \"TABLE_COMMENT\" AS table_comment" : "") +
		            " FROM information_schema.tables" + Where(conditions) + " ORDER BY 1, 2, 3";
		return query;

	case CatalogListing::COLUMNS:
		// What `include_schema` is built from: every column of every table the same filters select, in
		// one statement. The `table_types` filter is deliberately *not* applied - this listing has no
		// `table_type`, and a superset is harmless because the rows are matched back to the tables
		// listing by (catalog, schema, name).
		AppendCatalogFilter(query, conditions, filter, "database_name");
		if (filter.has_db_schema_pattern) {
			conditions.push_back("schema_name LIKE " + Bind(query, Value(filter.db_schema_pattern)) + " ESCAPE '\\'");
		}
		if (filter.has_table_pattern) {
			conditions.push_back("table_name LIKE " + Bind(query, Value(filter.table_pattern)) + " ESCAPE '\\'");
		}
		// is_nullable rides along for the promised Arrow schema (spec 048): duckdb's converter
		// cannot say non-nullable, so the door clears the flag itself from this very column. Since spec 143 the
		// columns are duckdb_columns' - the same rows as information_schema.columns, with the comment a field's
		// REMARKS carries and the tags (information_schema has none)
		query.sql = "SELECT database_name, schema_name, table_name, column_name, data_type, is_nullable, comment, tags"
		            " FROM duckdb_columns()" +
		            Where(conditions) + " ORDER BY 1, 2, 3, column_index";
		return query;
	}
	throw InternalException("acl: unknown catalog listing");
}

//! GetPrimaryKeys (spec 048): the declared key of one table, from the same acl_keys() surface a
//! principal reads - the door holds a mapping, not a policy. `key_name` is `<object>_pk`: the
//! protocol wants a name and the declaration has none of its own.
CatalogQuery BuildPrimaryKeyListing(const CatalogTableRef &table) {
	CatalogQuery query;
	vector<string> conditions;
	AppendTableRef(query, conditions, table, "k.object");
	conditions.push_back("k.kind = 'relation'"); // a table function's declared key is not the table's
	query.sql = "WITH " + TablePathsCte() +
	            " SELECT p.table_catalog AS catalog_name, p.table_schema AS db_schema_name,"
	            " p.table_name, k.\"column\" AS column_name, k.key_sequence::INTEGER AS key_sequence,"
	            " k.object || '_pk' AS key_name"
	            " FROM acl_keys() k"
	            " JOIN acl_table_paths p ON p.table_catalog = k.vcat AND p.path = k.object" +
	            Where(conditions) + " ORDER BY key_sequence";
	return query;
}

CatalogQuery BuildKeyListing(KeyListing listing, const CatalogTableRef &table, const CatalogTableRef &second) {
	CatalogQuery query;
	vector<string> conditions;

	// Spec 022 already decides visibility: a reference is listed only when both ends and every column
	// it names are visible. What is filtered here is only what cannot be a *key*: a lateral call to a
	// table function is not a foreign key, and a reference declared with ON EXPRESSION has no column
	// pairs to number.
	conditions.push_back("r.to_kind <> 'function'");
	// A reference declared with ON EXPRESSION still *names* columns - spec 022 records them so their
	// visibility can be checked - so an empty column list is not what tells the two apart. The
	// expression is: where there is one, the relationship is not column equality and its columns
	// cannot be numbered into key pairs. Found by running the statement rather than reading it.
	conditions.push_back("r.expression IS NULL");
	conditions.push_back("r.from_column_list IS NOT NULL AND r.to_column_list IS NOT NULL");
	conditions.push_back("len(r.from_column_list) = len(r.to_column_list)");
	conditions.push_back("len(r.from_column_list) > 0");

	switch (listing) {
	case KeyListing::IMPORTED:
		AppendTableRef(query, conditions, table, "r.from_object");
		break;
	case KeyListing::EXPORTED:
		AppendTableRef(query, conditions, table, "r.to_object");
		break;
	case KeyListing::CROSS:
		AppendTableRef(query, conditions, table, "r.to_object");
		AppendTableRef(query, conditions, second, "r.from_object");
		break;
	}

	// One row per column pair, aligned by position: duckdb expands several `unnest`es in one select
	// list side by side, and `generate_subscripts` numbers them. `key_sequence` is 1-based, as the
	// protocol has it.
	query.sql = "WITH " + TablePathsCte() +
	            ", pairs AS (SELECT r.vcat, r.name, r.from_object, r.to_object,"
	            " unnest(r.from_column_list) AS fk_column, unnest(r.to_column_list) AS pk_column,"
	            " generate_subscripts(r.from_column_list, 1) AS key_sequence"
	            " FROM acl_references() r" +
	            Where(conditions) +
	            ")"
	            " SELECT pk.table_catalog AS pk_catalog_name, pk.table_schema AS pk_db_schema_name,"
	            " pk.table_name AS pk_table_name, pairs.pk_column AS pk_column_name,"
	            " fk.table_catalog AS fk_catalog_name, fk.table_schema AS fk_db_schema_name,"
	            " fk.table_name AS fk_table_name, pairs.fk_column AS fk_column_name,"
	            " pairs.key_sequence::INTEGER AS key_sequence,"
	            " pairs.name AS fk_key_name, pairs.name AS pk_key_name,"
	            // A reference is a declaration and enforces nothing, so "no action" (3) is the only
	            // honest answer for rules the protocol insists are non-null.
	            " 3::UTINYINT AS update_rule, 3::UTINYINT AS delete_rule"
	            " FROM pairs"
	            " JOIN acl_table_paths pk ON pk.table_catalog = pairs.vcat AND pk.path = pairs.to_object"
	            " JOIN acl_table_paths fk ON fk.table_catalog = pairs.vcat AND fk.path = pairs.from_object" +
	            // The proto fixes the ordering per listing, and they differ: exported keys group by the
	            // *referencing* table (a driver folds consecutive rows into per-table key sets), the
	            // other two by the referenced one. One ORDER BY for all three passed a one-reference
	            // test and was wrong for exported keys the moment a parent had two children.
	            (listing == KeyListing::EXPORTED
	                 ? string(" ORDER BY fk_catalog_name, fk_db_schema_name, fk_table_name, fk_key_name, key_sequence")
	                 : string(" ORDER BY pk_catalog_name, pk_db_schema_name, pk_table_name, pk_key_name,"
	                          " key_sequence"));
	return query;
}

namespace {

//! spec 201: a table as a native connection names one - a database, a schema (main when the client names none), a table
void AppendNativeTableRef(CatalogQuery &query, vector<string> &conditions, const CatalogTableRef &table,
                          const string &database, const string &schema, const string &name) {
	if (table.has_catalog) {
		conditions.push_back(database + " = " + Bind(query, Value(table.catalog)));
	}
	conditions.push_back(schema + " = " + Bind(query, Value(table.schema.empty() ? string("main") : table.schema)));
	conditions.push_back(name + " = " + Bind(query, Value(table.table)));
}

} // namespace

CatalogQuery BuildNativePrimaryKeyListing(const CatalogTableRef &table) {
	CatalogQuery query;
	vector<string> conditions {"constraint_type = 'PRIMARY KEY'"};
	AppendNativeTableRef(query, conditions, table, "database_name", "schema_name", "table_name");
	// one row per key column, numbered from 1 - unnest and generate_subscripts side by side
	query.sql = "SELECT database_name AS catalog_name, schema_name AS db_schema_name, table_name,"
	            " unnest(constraint_column_names) AS column_name,"
	            " generate_subscripts(constraint_column_names, 1)::INTEGER AS key_sequence, constraint_name AS key_name"
	            " FROM duckdb_constraints()" +
	            Where(conditions) + " ORDER BY key_sequence";
	return query;
}

CatalogQuery BuildNativeKeyListing(KeyListing listing, const CatalogTableRef &table, const CatalogTableRef &second) {
	CatalogQuery query;
	vector<string> conditions;
	// a foreign key is a row of its referencing table (duckdb_constraints()), naming the referenced table in the
	// same database and schema
	switch (listing) {
	case KeyListing::IMPORTED:
		AppendNativeTableRef(query, conditions, table, "fk.database_name", "fk.schema_name", "fk.table_name");
		break;
	case KeyListing::EXPORTED:
		AppendNativeTableRef(query, conditions, table, "fk.database_name", "fk.schema_name", "fk.referenced_table");
		break;
	case KeyListing::CROSS:
		AppendNativeTableRef(query, conditions, table, "fk.database_name", "fk.schema_name", "fk.referenced_table");
		AppendNativeTableRef(query, conditions, second, "fk.database_name", "fk.schema_name", "fk.table_name");
		break;
	}
	query.sql = "WITH fk AS (SELECT database_name, schema_name, table_name, referenced_table, constraint_name,"
	            " unnest(constraint_column_names) AS fk_column, unnest(referenced_column_names) AS pk_column,"
	            " generate_subscripts(constraint_column_names, 1) AS key_sequence"
	            " FROM duckdb_constraints() WHERE constraint_type = 'FOREIGN KEY')"
	            " SELECT fk.database_name AS pk_catalog_name, fk.schema_name AS pk_db_schema_name,"
	            " fk.referenced_table AS pk_table_name, fk.pk_column AS pk_column_name,"
	            " fk.database_name AS fk_catalog_name, fk.schema_name AS fk_db_schema_name,"
	            " fk.table_name AS fk_table_name, fk.fk_column AS fk_column_name,"
	            " fk.key_sequence::INTEGER AS key_sequence, fk.constraint_name AS fk_key_name,"
	            " (SELECT pk.constraint_name FROM duckdb_constraints() pk WHERE pk.constraint_type = 'PRIMARY KEY'"
	            " AND pk.database_name = fk.database_name AND pk.schema_name = fk.schema_name"
	            " AND pk.table_name = fk.referenced_table) AS pk_key_name,"
	            // duckdb enforces a foreign key with no action (it has no CASCADE / SET NULL)
	            " 3::UTINYINT AS update_rule, 3::UTINYINT AS delete_rule"
	            " FROM fk" +
	            Where(conditions) +
	            (listing == KeyListing::EXPORTED
	                 ? string(" ORDER BY fk_catalog_name, fk_db_schema_name, fk_table_name, fk_key_name, key_sequence")
	                 : string(" ORDER BY pk_catalog_name, pk_db_schema_name, pk_table_name, pk_key_name,"
	                          " key_sequence"));
	return query;
}

} // namespace acl
} // namespace duckdb
