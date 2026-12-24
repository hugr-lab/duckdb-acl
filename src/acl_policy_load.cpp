// spec 234: many objects, roles and grants written as one policy version - over a copy, by the writers there are.

#include "acl_policy_load.hpp"

#include "acl_admin_sql.hpp"
#include "acl_grammar_util.hpp"
#include "acl_name_path.hpp"
#include "acl_platform.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_profile.hpp"
#include "acl_result_rows.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_table_function_info.hpp"
#include "duckdb/parser/parser.hpp"
#include "yyjson.hpp"

#include <algorithm>
#include <atomic>
#include <functional>

namespace duckdb {
namespace acl {

using acl_detail::CatalogBackend;
using acl_detail::Ident;
using acl_detail::Lit;

shared_ptr<WorkingCopyState> WorkingCopyState::Of(ClientContext &context) {
	return context.registered_state->Get<WorkingCopyState>(KEY);
}

namespace {

using namespace duckdb_yyjson; // NOLINT: the JSON reader's names

//===--------------------------------------------------------------------===//
// What a load answers
//===--------------------------------------------------------------------===//

struct LoadRow {
	optional_idx entry; // 1-based, as the document holds them
	string kind;
	string name;
	string role;
	string outcome; // refused | written | would write | unchanged
	string message;
};

//===--------------------------------------------------------------------===//
// The document: entries, and the management statements each stands for
//===--------------------------------------------------------------------===//

//! One JSON object read field by field. What nobody asked for is refused (Finish): a misspelt `masks` would open a
//! column. A null field is one left out - `read_json` over files of several shapes fills them in
class Fields {
public:
	Fields(yyjson_val *value, string what_p) : what(std::move(what_p)) {
		if (!yyjson_is_obj(value)) {
			throw InvalidInputException("%s is not a JSON object", what);
		}
		yyjson_obj_iter iter;
		yyjson_obj_iter_init(value, &iter);
		while (auto key = yyjson_obj_iter_next(&iter)) {
			string name(yyjson_get_str(key), yyjson_get_len(key));
			auto field = yyjson_obj_iter_get_val(key);
			if (fields.count(name)) {
				throw InvalidInputException("%s holds \"%s\" twice", what, name);
			}
			fields[name] = yyjson_is_null(field) ? nullptr : field;
		}
	}

	yyjson_val *Take(const string &name) {
		auto field = fields.find(name);
		if (field == fields.end()) {
			return nullptr;
		}
		taken.insert(name);
		return field->second;
	}
	//! `out` is left as it was when the field is not there
	bool Text(const string &name, string &out) {
		auto value = Take(name);
		if (!value) {
			return false;
		}
		out = TextOf(value, what + "'s \"" + name + "\"");
		return true;
	}
	string Required(const string &name) {
		string out;
		if (!Text(name, out) || out.empty()) {
			throw InvalidInputException("%s needs \"%s\"", what, name);
		}
		return out;
	}
	bool Flag(const string &name) {
		auto value = Take(name);
		if (!value) {
			return false;
		}
		if (!yyjson_is_bool(value)) {
			throw InvalidInputException("%s's \"%s\" is true or false", what, name);
		}
		return yyjson_get_bool(value);
	}
	//! A list of texts; false when the field is not there
	bool Texts(const string &name, vector<string> &out) {
		auto value = Take(name);
		if (!value) {
			return false;
		}
		if (!yyjson_is_arr(value)) {
			throw InvalidInputException("%s's \"%s\" is a list", what, name);
		}
		for (auto item : Items(value)) {
			out.push_back(TextOf(item, what + "'s \"" + name + "\" item"));
		}
		return true;
	}
	//! An object of texts, in the order written; false when the field is not there
	bool Pairs(const string &name, vector<std::pair<string, string>> &out) {
		auto value = Take(name);
		if (!value) {
			return false;
		}
		if (!yyjson_is_obj(value)) {
			throw InvalidInputException("%s's \"%s\" is an object", what, name);
		}
		yyjson_obj_iter iter;
		yyjson_obj_iter_init(value, &iter);
		while (auto key = yyjson_obj_iter_next(&iter)) {
			auto item = yyjson_obj_iter_get_val(key);
			if (!yyjson_is_null(item)) {
				string item_name(yyjson_get_str(key), yyjson_get_len(key));
				out.emplace_back(item_name, TextOf(item, what + "'s \"" + name + "\" item \"" + item_name + "\""));
			}
		}
		return true;
	}
	void Finish() const {
		for (auto &field : fields) {
			if (field.second && !taken.count(field.first)) {
				throw InvalidInputException("%s has no field \"%s\"", what, field.first);
			}
		}
	}

	static vector<yyjson_val *> Items(yyjson_val *array) {
		vector<yyjson_val *> out;
		yyjson_arr_iter iter;
		yyjson_arr_iter_init(array, &iter);
		while (auto item = yyjson_arr_iter_next(&iter)) {
			out.push_back(item);
		}
		return out;
	}

	const string what;

private:
	static string TextOf(yyjson_val *value, const string &name) {
		if (!yyjson_is_str(value)) {
			throw InvalidInputException("%s is a text", name);
		}
		string out(yyjson_get_str(value), yyjson_get_len(value));
		if (out.find('\0') != string::npos) {
			throw InvalidInputException("%s holds a zero character", name);
		}
		return out;
	}

	std::map<string, yyjson_val *> fields;
	std::set<string> taken;
};

//! The order the entries run in: one may name what an earlier step makes
enum class Step : uint8_t { ROLE, CATALOG, SCHEMA, TABLE, VIEW, GRANT_CATALOG, GRANT_SCHEMA, GRANT_OBJECT };

//! One thing the load writes, as the statements that write it
struct Item {
	idx_t entry = 0;
	Step step = Step::ROLE;
	string kind;
	string name;
	string role;
	vector<string> statements;
	//! an entry of a role: refused when the role administers
	bool defines_role = false;
	//! an earlier entry writes it: refused, never run
	bool repeated = false;
	//! what makes two of them one thing
	string Key() const {
		auto kind_key = step == Step::VIEW ? Step::TABLE : step; // one namespace
		return std::to_string(static_cast<int>(kind_key)) + "\x1f" + StringUtil::Lower(name) + "\x1f" + role;
	}
};

string SqlName(const string &key, const string &what) {
	return NamePath::FromKey(key, what.c_str()).ToSql();
}

//! An expression of the document as one item of a list: it reads as one expression by itself, and stands on lines of
//! its own - a comment in it ends with its line
string OneItem(const string &expression, const string &what) {
	vector<unique_ptr<ParsedExpression>> parsed;
	try {
		AclParseGuard guard;
		parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(expression);
	} catch (std::exception &ex) {
		throw InvalidInputException("%s does not read: %s", what, ErrorData(ex).RawMessage());
	}
	if (parsed.size() != 1) {
		throw InvalidInputException("%s is one expression", what);
	}
	if (!parsed[0]->GetAlias().empty()) {
		throw InvalidInputException("%s holds a name of its own - the name is a field beside it", what);
	}
	return expression + "\n";
}

string NameList(const vector<string> &names) {
	vector<string> quoted;
	for (auto &name : names) {
		quoted.push_back(Ident(name));
	}
	return StringUtil::Join(quoted, ", ");
}

//! ` CAPS '{"select": true}'`; a grant that states none has no clause (spec 012)
string CapsClause(Fields &grant) {
	vector<string> caps;
	if (!grant.Texts("caps", caps)) {
		return string();
	}
	string json;
	for (auto &cap : caps) {
		for (auto c : cap) {
			if (!StringUtil::CharacterIsAlpha(c) && c != '_') {
				throw InvalidInputException("%s names a capability \"%s\" there is none of", grant.what, cap);
			}
		}
		json += (json.empty() ? "" : ", ") + string("\"") + cap + "\": true";
	}
	return " CAPS " + Lit("{" + json + "}");
}

class DocumentReader {
public:
	explicit DocumentReader(vector<Item> &items_p, vector<LoadRow> &refused_p) : items(items_p), refused(refused_p) {
	}

	//! A document: an entry, or a list of them (a list in a list is read through - files put together)
	void Read(const string &text) {
		yyjson_read_err error;
		std::unique_ptr<yyjson_doc, void (*)(yyjson_doc *)> doc(
		    yyjson_read_opts(const_cast<char *>(text.c_str()), text.size(), YYJSON_READ_NOFLAG, nullptr, // NOLINT
		                     &error),
		    yyjson_doc_free);
		if (!doc) {
			throw InvalidInputException("the policy document is no JSON: %s at byte %s", error.msg,
			                            std::to_string(error.pos));
		}
		ReadValue(yyjson_doc_get_root(doc.get()), 0);
	}

	idx_t Entries() const {
		return entries;
	}

private:
	void ReadValue(yyjson_val *value, idx_t depth) {
		if (yyjson_is_arr(value) && depth < 4) {
			for (auto item : Fields::Items(value)) {
				ReadValue(item, depth + 1);
			}
			return;
		}
		entries++;
		kind.clear();
		shown.clear();
		auto first = items.size();
		try {
			ReadEntry(value);
		} catch (std::exception &ex) {
			items.resize(first); // an entry is read whole or not at all
			LoadRow row;
			row.entry = entries;
			row.kind = kind;
			row.name = shown;
			row.outcome = "refused";
			row.message = ErrorData(ex).RawMessage();
			refused.push_back(std::move(row));
		}
	}

	Item &Add(Step step, const string &item_kind, const string &name, const string &role = string()) {
		Item item;
		item.entry = entries;
		item.step = step;
		item.kind = item_kind;
		item.name = name;
		item.role = role;
		items.push_back(std::move(item));
		return items.back();
	}

	void ReadEntry(yyjson_val *value) {
		Fields entry(value, "the entry");
		kind = entry.Required("kind");
		entry.Take("note"); // the file's own: why, a ticket - not stored
		if (kind == "role") {
			ReadRole(entry);
		} else if (kind == "catalog") {
			ReadCatalog(entry);
		} else if (kind == "schema") {
			ReadSchema(entry);
		} else if (kind == "table") {
			ReadTable(entry);
		} else if (kind == "view") {
			ReadView(entry);
		} else if (kind == "grant") {
			ReadGrant(entry, string(), string(), string());
			return; // it finishes its own fields
		} else {
			throw InvalidInputException("there is no kind \"%s\" - role, catalog, schema, table, view, grant", kind);
		}
		entry.Finish();
	}

	//! `grants` of an entry: each narrowed to what the entry is
	void ReadGrants(Fields &entry, const string &role, const string &catalog, const string &object) {
		auto grants = entry.Take("grants");
		if (!grants) {
			return;
		}
		if (!yyjson_is_arr(grants)) {
			throw InvalidInputException("%s's \"grants\" is a list", entry.what);
		}
		idx_t number = 0;
		for (auto value : Fields::Items(grants)) {
			Fields grant(value, "grant " + std::to_string(++number));
			grant.Take("note");
			ReadGrant(grant, role, catalog, object);
		}
	}

	//! One grant: of a catalog, of a schema of it (`schema`), or of an object (`name`). What the entry around it says
	//! is not said again
	void ReadGrant(Fields &grant, string role, string catalog, string object) {
		string schema;
		bool of_schema = false;
		if (role.empty()) {
			role = grant.Required("role");
		}
		if (catalog.empty()) {
			catalog = grant.Required("catalog");
			of_schema = grant.Text("schema", schema);
			bool of_object = grant.Text("name", object);
			if (of_schema && of_object) {
				throw InvalidInputException("%s names a \"schema\" or an object's \"name\", not both", grant.what);
			}
			if ((of_schema && schema.empty()) || (of_object && object.empty())) {
				throw InvalidInputException("%s names an empty %s", grant.what, of_schema ? "\"schema\"" : "\"name\"");
			}
		}
		auto to = " TO ROLE " + Ident(role);
		if (of_schema) {
			auto key = NamePath::JoinKeys(catalog, schema);
			auto sql = "GRANT SCHEMA " + SqlName(key, "a schema") + to + CapsClause(grant);
			string into;
			bool stated = grant.Text("into", into);
			bool virtual_only = grant.Flag("virtual_only");
			if (stated && virtual_only) {
				throw InvalidInputException("%s is \"into\" a schema or \"virtual_only\", not both", grant.what);
			}
			if (stated) {
				sql += " INTO " + SqlName(into, "a physical schema");
			} else if (virtual_only) {
				sql += " VIRTUAL ONLY";
			}
			string comment;
			if (grant.Text("comment", comment)) {
				sql += " COMMENT " + Lit(comment);
			}
			grant.Finish();
			Add(Step::GRANT_SCHEMA, "grant", key, role).statements.push_back(std::move(sql));
			return;
		}
		string sql;
		string rls, versions;
		if (object.empty()) {
			sql = "GRANT CATALOG " + SqlName(catalog, "a catalog") + to + CapsClause(grant);
			if (grant.Flag("main")) {
				sql += " MAIN";
			}
		} else {
			sql = "GRANT OBJECT " + SqlName(NamePath::JoinKeys(catalog, object), "an object") + to + CapsClause(grant);
			vector<string> columns, exclude;
			bool listed = grant.Texts("columns", columns);
			bool excluded = grant.Texts("exclude", exclude);
			if (listed && excluded) {
				throw InvalidInputException("%s holds \"columns\" or \"exclude\", not both", grant.what);
			}
			if ((listed && columns.empty()) || (excluded && exclude.empty())) {
				throw InvalidInputException("%s holds an empty list of columns", grant.what);
			}
			if (listed) {
				sql += " COLUMNS " + Lit(NameList(columns));
			} else if (excluded) {
				sql += " COLUMNS " + Lit("* EXCLUDE (" + NameList(exclude) + ")");
			}
			vector<std::pair<string, string>> masks;
			if (grant.Pairs("masks", masks) && !masks.empty()) {
				vector<string> parts;
				for (auto &mask : masks) {
					parts.push_back(Ident(mask.first) + " AS " +
					                OneItem(mask.second, grant.what + "'s mask of \"" + mask.first + "\""));
				}
				sql += " MASK " + Lit(StringUtil::Join(parts, ", "));
			}
		}
		if (grant.Text("rls", rls) && !rls.empty()) {
			sql += " RLS " + Lit(rls);
		}
		if (grant.Text("versions", versions)) {
			sql += " VERSIONS " + Lit(versions);
		}
		grant.Finish();
		auto name = object.empty() ? catalog : NamePath::JoinKeys(catalog, object);
		Add(object.empty() ? Step::GRANT_CATALOG : Step::GRANT_OBJECT, "grant", name, role)
		    .statements.push_back(std::move(sql));
	}

	void ReadRole(Fields &entry) {
		auto role = entry.Required("name");
		shown = role;
		auto sql = "CREATE OR REPLACE ROLE " + Ident(role);
		vector<std::pair<string, string>> claims;
		if (entry.Pairs("claims", claims) && !claims.empty()) {
			vector<string> parts;
			for (auto &claim : claims) {
				parts.push_back(Ident(claim.first) + " = " + Lit(claim.second));
			}
			sql += " CLAIMS (" + StringUtil::Join(parts, ", ") + ")";
		}
		auto &item = Add(Step::ROLE, kind, role);
		item.defines_role = true;
		item.statements.push_back(std::move(sql));
		string comment;
		if (entry.Text("comment", comment)) {
			item.statements.push_back("ALTER ROLE " + Ident(role) + " SET COMMENT " + Lit(comment));
		}
		ReadGrants(entry, role, string(), string());
	}

	void ReadCatalog(Fields &entry) {
		auto catalog = entry.Required("name");
		shown = catalog;
		auto name = SqlName(catalog, "a catalog");
		auto &item = Add(Step::CATALOG, kind, catalog);
		item.statements.push_back("CREATE VIRTUAL CATALOG IF NOT EXISTS " + name);
		string comment;
		if (entry.Text("comment", comment)) {
			item.statements.push_back("ALTER VIRTUAL CATALOG " + name + " SET COMMENT " + Lit(comment));
		}
	}

	void ReadSchema(Fields &entry) {
		auto catalog = entry.Required("catalog");
		auto key = NamePath::JoinKeys(catalog, entry.Required("name"));
		shown = key;
		auto name = SqlName(key, "a schema");
		string source;
		if (!entry.Text("source", source)) {
			throw InvalidInputException("a schema's entry needs its \"source\", the physical schema it shows live - a "
			                            "schema that only holds objects needs no entry");
		}
		auto &item = Add(Step::SCHEMA, kind, key);
		item.statements.push_back("CREATE OR REPLACE VIRTUAL SCHEMA " + name + " AS " +
		                          SqlName(source, "a physical schema"));
		string comment;
		if (entry.Text("comment", comment)) {
			item.statements.push_back("COMMENT ON VIRTUAL SCHEMA " + name + " IS " + Lit(comment));
		}
	}

	//! A table's own list as duckdb's SELECT list, and the comments of its columns
	string DeclaredColumns(yyjson_val *columns, vector<std::pair<string, string>> &comments) {
		vector<string> parts;
		idx_t number = 0;
		for (auto value : Fields::Items(columns)) {
			Fields column(value, "column " + std::to_string(++number));
			string name, expression, comment;
			bool named = column.Text("name", name);
			bool computed = column.Text("expr", expression);
			if (computed && StringUtil::CIEquals(expression, "*") && !named) {
				string star = "*";
				vector<string> exclude;
				vector<std::pair<string, string>> replace, rename;
				if (column.Texts("exclude", exclude) && !exclude.empty()) {
					star += " EXCLUDE (" + NameList(exclude) + ")";
				}
				if (column.Pairs("replace", replace) && !replace.empty()) {
					vector<string> items_text;
					for (auto &item : replace) {
						items_text.push_back(OneItem(item.second, column.what + "'s \"" + item.first + "\"") + " AS " +
						                     Ident(item.first));
					}
					star += " REPLACE (" + StringUtil::Join(items_text, ", ") + ")";
				}
				if (column.Pairs("rename", rename) && !rename.empty()) {
					vector<string> items_text;
					for (auto &item : rename) {
						items_text.push_back(Ident(item.first) + " AS " + Ident(item.second));
					}
					star += " RENAME (" + StringUtil::Join(items_text, ", ") + ")";
				}
				column.Finish();
				parts.push_back(std::move(star));
				continue;
			}
			if (!named || name.empty()) {
				throw InvalidInputException("%s needs \"name\"", column.what);
			}
			parts.push_back(computed ? OneItem(expression, column.what + "'s \"expr\"") + " AS " + Ident(name)
			                         : Ident(name));
			if (column.Text("comment", comment)) {
				comments.emplace_back(name, comment);
			}
			column.Finish();
		}
		return StringUtil::Join(parts, ", ");
	}

	//! ` PRIMARY KEY '…'`
	static string KeyClause(Fields &entry) {
		vector<string> key;
		return entry.Texts("primary_key", key) && !key.empty() ? " PRIMARY KEY " + Lit(NameList(key)) : string();
	}

	static string WriteValues(Fields &entry, const string &field, const char *verb) {
		vector<std::pair<string, string>> values;
		if (!entry.Pairs(field, values) || values.empty()) {
			return string();
		}
		vector<string> parts;
		for (auto &value : values) {
			parts.push_back(Ident(value.first) + " = " +
			                OneItem(value.second, "\"" + field + "\" of \"" + value.first + "\""));
		}
		return string(" ON ") + verb + " SET " + Lit(StringUtil::Join(parts, ", "));
	}

	void ObjectComments(Fields &entry, Item &item, const char *object_kind, const string &name,
	                    const vector<std::pair<string, string>> &comments) {
		string comment;
		if (entry.Text("comment", comment)) {
			item.statements.push_back(string("COMMENT ON VIRTUAL ") + object_kind + " " + name + " IS " + Lit(comment));
		}
		for (auto &column : comments) {
			item.statements.push_back(string("COMMENT ON VIRTUAL ") + object_kind + " " + name + " COLUMN " +
			                          Ident(column.first) + " IS " + Lit(column.second));
		}
	}

	void ReadTable(Fields &entry) {
		auto catalog = entry.Required("catalog");
		auto object = entry.Required("name");
		auto key = NamePath::JoinKeys(catalog, object);
		shown = key;
		auto name = SqlName(key, "a table");
		auto sql =
		    "CREATE OR REPLACE VIRTUAL TABLE " + name + " AS " + SqlName(entry.Required("source"), "a physical table");
		vector<std::pair<string, string>> comments;
		if (auto columns = entry.Take("columns")) {
			if (!yyjson_is_arr(columns) || yyjson_arr_size(columns) == 0) {
				throw InvalidInputException("\"columns\" is a list of one column or more");
			}
			sql += " COLUMNS " + Lit(DeclaredColumns(columns, comments));
		}
		string rls;
		if (entry.Text("rls", rls) && !rls.empty()) {
			sql += " RLS " + Lit(rls);
		}
		sql += KeyClause(entry) + WriteValues(entry, "on_insert", "INSERT") + WriteValues(entry, "on_update", "UPDATE");
		auto &item = Add(Step::TABLE, kind, key);
		item.statements.push_back(std::move(sql));
		ObjectComments(entry, item, "TABLE", name, comments);
		ReadGrants(entry, string(), catalog, object);
	}

	void ReadView(Fields &entry) {
		auto catalog = entry.Required("catalog");
		auto object = entry.Required("name");
		auto key = NamePath::JoinKeys(catalog, object);
		shown = key;
		auto name = SqlName(key, "a view");
		auto sql = "CREATE OR REPLACE VIRTUAL VIEW " + name;
		vector<std::pair<string, string>> comments;
		if (auto columns = entry.Take("columns")) {
			if (!yyjson_is_arr(columns) || yyjson_arr_size(columns) == 0) {
				throw InvalidInputException("\"columns\" is a list of one column or more");
			}
			vector<string> parts;
			idx_t number = 0;
			for (auto value : Fields::Items(columns)) {
				Fields column(value, "column " + std::to_string(++number));
				auto column_name = column.Required("name");
				auto part = Ident(column_name) + " " + column.Required("type");
				if (auto nullable = column.Take("nullable")) {
					if (!yyjson_is_bool(nullable)) {
						throw InvalidInputException("%s's \"nullable\" is true or false", column.what);
					}
					part += yyjson_get_bool(nullable) ? " NULL" : " NOT NULL";
				}
				string comment;
				if (column.Text("comment", comment)) {
					comments.emplace_back(column_name, comment);
				}
				column.Finish();
				parts.push_back(std::move(part));
			}
			sql += " (" + StringUtil::Join(parts, ", ") + ")";
		}
		sql += KeyClause(entry) + " AS " + entry.Required("query");
		auto &item = Add(Step::VIEW, kind, key);
		item.statements.push_back(std::move(sql));
		ObjectComments(entry, item, "VIEW", name, comments);
		ReadGrants(entry, string(), catalog, object);
	}

	vector<Item> &items;
	vector<LoadRow> &refused;
	idx_t entries = 0;
	//! the entry being read, for its refusal
	string kind;
	string shown;
};

//===--------------------------------------------------------------------===//
// The copy
//===--------------------------------------------------------------------===//

//! Another write moved the policy while the load was judged: judged again
struct PolicyMoved : std::runtime_error {
	PolicyMoved() : std::runtime_error("the policy changed") {
	}
};

//! The policy in a database of this node's memory: `before`, as it was read, and the store the load writes to. Gone
//! with this object, whatever way the load ends
class PolicyWorkingCopy {
public:
	PolicyWorkingCopy(DatabaseInstance &db_p, PolicyStore &store_p) : db(db_p), store(store_p) {
		static std::atomic<uint64_t> next {1};
		database = "acl_load_" + std::to_string(next.fetch_add(1));
		Run(*Open(), "ATTACH ':memory:' AS " + Ident(database));
		try {
			Fill();
		} catch (...) {
			Drop();
			throw;
		}
	}
	~PolicyWorkingCopy() {
		Drop();
	}
	PolicyWorkingCopy(const PolicyWorkingCopy &) = delete;
	PolicyWorkingCopy &operator=(const PolicyWorkingCopy &) = delete;

	PolicyStore &Copy() {
		return *copy;
	}
	shared_ptr<PolicyStore> Shared() {
		return copy;
	}

	//! What differs, table by table, kept in the copy's database; answers whether anything does
	bool Compare();
	//! What the difference changes, as the version's log names it - empty with `everything` for more than it can name
	vector<CatalogBackend::PolicyChange> Changes(bool &everything);
	//! The objects whose grants differ: {catalog, name}
	vector<std::pair<string, string>> Granted();
	//! The difference into the real store: one transaction, one version. Throws PolicyMoved when another write got in
	int64_t Write(const vector<CatalogBackend::PolicyChange> &changes);

private:
	struct Table {
		string name;
		vector<string> columns;
		vector<string> key;
		bool differs = false;
	};

	unique_ptr<Connection> Open() {
		return make_uniq<Connection>(db);
	}
	static unique_ptr<QueryResult> Run(Connection &con, const string &sql) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			result->ThrowError("acl: the load's copy of the policy: ");
		}
		return result;
	}
	string At(const char *schema, const string &table) const {
		return Ident(database) + "." + Ident(schema) + "." + Ident(table);
	}
	void Fill();
	void Drop() {
		copy.reset(); // its store holds nothing of the database but its name
		try {
			auto con = Open();
			con->Query("DETACH DATABASE IF EXISTS " + Ident(database));
		} catch (std::exception &) { // NOLINT: the instance is going
		}
	}

	DatabaseInstance &db;
	PolicyStore &store;
	string database;
	shared_ptr<PolicyStore> copy;
	vector<Table> tables;
	int64_t version = -1;
};

constexpr const char *COPY_SCHEMA = "acl_policy_copy";
constexpr const char *BEFORE = "before";
constexpr const char *REMOVED = "removed";
constexpr const char *ADDED = "added";

//! What a table's rows shape, as the table's own writers declare it (spec 220): the kind, the catalog and the name of
//! a change. The tables a load may change are these - and those without a name, whose change is the whole policy's. A
//! difference anywhere else (administration, identity, the cluster's) is a fault of ours, and nothing is written
const case_insensitive_map_t<vector<string>> &LoadedTables() {
	static const case_insensitive_map_t<vector<string>> TABLES = {
	    {"catalogs", {"'catalog', vcat, ''"}},
	    {"schemas", {"'catalog', vcat, ''", "'function', vcat, ''"}},
	    {"relations", {"'object', vcat, vname"}},
	    {"relation_columns", {"'object', vcat, vname"}},
	    {"relation_types", {"'object', vcat, vname"}},
	    {"relation_write_values", {"'object', vcat, vname"}},
	    {"column_comments", {"'object', vcat, vname"}},
	    {"object_columns", {"CASE WHEN kind = 'relation' THEN 'object' ELSE 'function' END, vcat, vname"}},
	    {"keys", {"CASE WHEN kind = 'relation' THEN 'object' ELSE 'function' END, vcat, vname"}},
	    {"roles", {"'role', '', role"}},
	    {"role_claims", {"'role', '', role"}},
	    {"role_catalogs", {"'role', vcat, role"}},
	    {"role_schemas", {"'role', vcat, role"}},
	    {"role_object_caps", {"'role', vcat, role"}},
	    {"references", {}},
	    {"reference_columns", {}},
	    {"schema_dropped", {}},
	};
	return TABLES;
}

void PolicyWorkingCopy::Fill() {
	copy = make_shared_ptr<PolicyStore>();
	copy->instance = store.instance;
	copy->EnableCatalog(db, database, COPY_SCHEMA, true);
	copy->catalog->origin_db_name = store.catalog->db_name;
	copy->catalog->origin_schema = store.catalog->schema;
	// a lazy source is attached for a probe as for any policy write; nothing else of the node's reaches the copy
	copy->node_traits.lazy_sources = store.node_traits.lazy_sources;
	copy->node_traits.attach_on_demand = store.node_traits.attach_on_demand;

	auto con = Open();
	auto listed =
	    Run(*con, "SELECT table_name, list(column_name ORDER BY column_index) FROM duckdb_columns() WHERE "
	              "database_name = " +
	                  Lit(database) + " AND schema_name = " + Lit(COPY_SCHEMA) + " GROUP BY ALL ORDER BY ALL");
	ResultRows rows(*listed);
	for (idx_t row = 0; row < rows.Count(); row++) {
		Table table;
		table.name = rows.GetValue(0, row).ToString();
		auto columns = rows.GetValue(1, row);
		for (auto &column : ListValue::GetChildren(columns)) {
			table.columns.push_back(column.ToString());
		}
		tables.push_back(std::move(table));
	}
	auto keys = Run(
	    *con, "SELECT table_name, constraint_column_names FROM duckdb_constraints() WHERE database_name = " +
	              Lit(database) + " AND schema_name = " + Lit(COPY_SCHEMA) + " AND constraint_type = 'PRIMARY KEY'");
	ResultRows key_rows(*keys);
	for (idx_t row = 0; row < key_rows.Count(); row++) {
		for (auto &table : tables) {
			if (table.name == key_rows.GetValue(0, row).ToString()) {
				auto columns = key_rows.GetValue(1, row);
				for (auto &column : ListValue::GetChildren(columns)) {
					table.key.push_back(column.ToString());
				}
			}
		}
	}
	for (auto schema : {BEFORE, REMOVED, ADDED}) {
		Run(*con, "CREATE SCHEMA " + Ident(database) + "." + Ident(schema));
	}
	// one transaction: the version and every row as of it (what a source reads outside a snapshot is caught where the
	// load writes - the version is checked again there)
	Run(*con, "BEGIN TRANSACTION");
	auto stored = Run(*con, "SELECT CAST(\"value\" AS BIGINT) FROM " + store.catalog->Tbl("meta") +
	                            " WHERE \"key\" = 'policy_version'");
	if (stored->RowCount() != 1) {
		throw BinderException("acl catalog: the store holds no policy_version");
	}
	version = ResultRows(*stored).GetValue(0, 0).GetValue<int64_t>();
	for (auto &table : tables) {
		if (table.name == "policy_changes") {
			continue;
		}
		vector<string> columns;
		for (auto &column : table.columns) {
			columns.push_back(Ident(column));
		}
		auto list = StringUtil::Join(columns, ", ");
		auto filled = At(COPY_SCHEMA, table.name);
		Run(*con, "DELETE FROM " + filled); // the seed the fresh schema wrote
		Run(*con, "INSERT INTO " + filled + " (" + list + ") SELECT " + list + " FROM " +
		              store.catalog->Tbl(table.name.c_str()));
		Run(*con, "CREATE TABLE " + At(BEFORE, table.name) + " AS SELECT " + list + " FROM " + filled);
	}
	Run(*con, "COMMIT");
	copy->catalog->EnsureFresh();
}

bool PolicyWorkingCopy::Compare() {
	bool any = false;
	auto con = Open();
	for (auto &table : tables) {
		if (table.name == "policy_changes" || table.name == "meta") {
			continue; // the copy's own versions
		}
		auto before = At(BEFORE, table.name);
		auto after = At(COPY_SCHEMA, table.name);
		Run(*con, "CREATE TABLE " + At(REMOVED, table.name) + " AS FROM " + before + " EXCEPT FROM " + after);
		Run(*con, "CREATE TABLE " + At(ADDED, table.name) + " AS FROM " + after + " EXCEPT FROM " + before);
		auto counted = Run(*con, "SELECT (SELECT count(*) FROM " + At(REMOVED, table.name) +
		                             ") + (SELECT count(*) FROM " + At(ADDED, table.name) + ")");
		table.differs = ResultRows(*counted).GetValue(0, 0).GetValue<int64_t>() > 0;
		if (table.differs && (!LoadedTables().count(table.name) || table.key.empty())) {
			throw InternalException("acl: a policy load changed \"%s\"", table.name);
		}
		any = any || table.differs;
	}
	return any;
}

vector<CatalogBackend::PolicyChange> PolicyWorkingCopy::Changes(bool &everything) {
	everything = false;
	vector<string> parts;
	for (auto &table : tables) {
		if (!table.differs) {
			continue;
		}
		auto &named = LoadedTables().at(table.name);
		if (named.empty()) {
			everything = true;
			return {};
		}
		for (auto &select : named) {
			parts.push_back("SELECT " + select + " FROM " + At(REMOVED, table.name));
			parts.push_back("SELECT " + select + " FROM " + At(ADDED, table.name));
		}
	}
	vector<CatalogBackend::PolicyChange> changes;
	auto con = Open();
	auto result = Run(*con, StringUtil::Join(parts, " UNION "));
	ResultRows rows(*result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		changes.push_back(
		    {rows.GetValue(1, row).ToString(), rows.GetValue(2, row).ToString(), rows.GetValue(0, row).ToString()});
	}
	return changes;
}

vector<std::pair<string, string>> PolicyWorkingCopy::Granted() {
	vector<std::pair<string, string>> objects;
	auto con = Open();
	auto result = Run(*con, "SELECT vcat, vname FROM " + At(REMOVED, "role_object_caps") +
	                            " UNION SELECT vcat, vname FROM " + At(ADDED, "role_object_caps"));
	ResultRows rows(*result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		objects.emplace_back(rows.GetValue(0, row).ToString(), rows.GetValue(1, row).ToString());
	}
	return objects;
}

int64_t PolicyWorkingCopy::Write(const vector<CatalogBackend::PolicyChange> &changes) {
	auto &real = *store.catalog;
	return real.WriteWithReads(
	    [&](const std::function<unique_ptr<QueryResult>(const string &)> &read, vector<string> &statements) {
		    // this transaction holds the version row: what it reads now is what stands when it commits. A version that
		    // only says a source changed touches no row of the policy
		    auto moved =
		        read("SELECT CAST(m.\"value\" AS BIGINT) - 1 - " + std::to_string(version) +
		             ", (SELECT count(DISTINCT c.\"version\") FROM " + real.Tbl("policy_changes") +
		             " c WHERE c.\"version\" > " + std::to_string(version) +
		             " AND c.\"kind\" = 'source'), (SELECT count(*) FROM " + real.Tbl("policy_changes") +
		             " c WHERE c.\"version\" > " + std::to_string(version) + " AND c.\"kind\" <> 'source') FROM " +
		             real.Tbl("meta") + " m WHERE m.\"key\" = 'policy_version'");
		    ResultRows rows(*moved);
		    auto versions = rows.GetValue(0, 0).GetValue<int64_t>();
		    if (versions != 0 &&
		        (rows.GetValue(1, 0).GetValue<int64_t>() != versions || rows.GetValue(2, 0).GetValue<int64_t>() != 0)) {
			    throw PolicyMoved();
		    }
		    for (auto &table : tables) {
			    if (!table.differs) {
				    continue;
			    }
			    vector<string> columns, matched;
			    for (auto &column : table.columns) {
				    columns.push_back(Ident(column));
			    }
			    for (auto &column : table.key) {
				    matched.push_back("d." + Ident(column) + " = t." + Ident(column));
			    }
			    auto list = StringUtil::Join(columns, ", ");
			    auto target = real.Tbl(table.name.c_str());
			    statements.push_back("DELETE FROM " + target + " t USING " + At(REMOVED, table.name) + " d WHERE " +
			                         StringUtil::Join(matched, " AND "));
			    statements.push_back("INSERT INTO " + target + " (" + list + ") SELECT " + list + " FROM " +
			                         At(ADDED, table.name));
		    }
	    },
	    nullptr, &changes);
}

//===--------------------------------------------------------------------===//
// The load
//===--------------------------------------------------------------------===//

class PolicyLoad {
public:
	PolicyLoad(ClientContext &context_p, shared_ptr<PolicyStore> store_p, bool judged_p, bool check_p)
	    : context(context_p), db(DatabaseInstance::GetDatabase(context_p)), store(std::move(store_p)), check(check_p) {
		has_principal = StatementPrincipal(context_p, principal);
		if (judged_p && !has_principal) {
			throw BinderException("acl admin: the policy load lost the principal it runs for");
		}
		if (has_principal) {
			rights = store->AdminRightsOf(principal);
		} else {
			rights.passthrough = true; // the operator's own connection, or the anonymous administrator
			rights.unrestricted_manage = true;
		}
	}

	vector<LoadRow> Run(const string &document, const string &query) {
		if (!store->catalog || store->catalog->FunctionMode()) {
			throw BinderException("acl admin: LOAD POLICY needs a policy catalog - run acl_use_db() first");
		}
		DocumentReader reader(items, refused);
		if (query.empty()) {
			reader.Read(document);
		} else {
			ReadQuery(reader, query);
		}
		RefuseRepeated();
		// the refusals of the document itself stand whatever the policy holds; the rest is judged beside them
		auto unread = refused.size();
		for (idx_t attempt = 1;; attempt++) {
			refused.resize(unread);
			try {
				return Attempt();
			} catch (PolicyMoved &) {
				if (attempt == ATTEMPTS) {
					throw TransactionException("acl admin: other writes changed the policy each of the %s times the "
					                           "load was judged - nothing is written, load it again",
					                           std::to_string(ATTEMPTS));
				}
			}
		}
	}

private:
	static constexpr idx_t ATTEMPTS = 5;
	static constexpr idx_t SHOWN = 10;

	//! The query's rows as entries: a row of one JSON or text column is a document, any other row an entry whose
	//! fields are the columns
	void ReadQuery(DocumentReader &reader, const string &query) {
		Connection con(db);
		auto described = con.Query("DESCRIBE (" + query + "\n)");
		if (described->HasError()) {
			described->ThrowError("acl admin: LOAD POLICY's query: ");
		}
		ResultRows columns(*described);
		bool texts = columns.Count() == 1 &&
		             (columns.GetValue(1, 0).ToString() == "JSON" || columns.GetValue(1, 0).ToString() == "VARCHAR");
		auto name = Ident(columns.Count() ? columns.GetValue(0, 0).ToString() : string("entry"));
		auto result = con.Query("SELECT CAST(" + string(texts ? "q." + name : "to_json(q)") + " AS VARCHAR) FROM (" +
		                        query + "\n) AS q");
		if (result->HasError()) {
			result->ThrowError("acl admin: LOAD POLICY's query: ");
		}
		ResultRows rows(*result);
		for (idx_t row = 0; row < rows.Count(); row++) {
			auto text = rows.GetValue(0, row);
			if (!text.IsNull()) {
				reader.Read(text.ToString());
			}
		}
	}

	void RefuseRepeated() {
		std::stable_sort(items.begin(), items.end(), [](const Item &a, const Item &b) { return a.step < b.step; });
		std::map<string, idx_t> seen;
		for (auto &item : items) {
			auto at = seen.emplace(item.Key(), item.entry);
			if (!at.second) {
				item.repeated = true;
				Refuse(item, "entry " + std::to_string(at.first->second) + " writes it too");
			}
		}
	}

	void Refuse(const Item &item, const string &why) {
		LoadRow row;
		row.entry = item.entry;
		row.kind = item.kind;
		row.name = item.name;
		row.role = item.role;
		row.outcome = "refused";
		row.message = why;
		refused.push_back(std::move(row));
	}

	//! One statement as the parser override runs a principal's: read by the management rules, judged, run
	void Execute(Connection &con, PolicyStore &copy, const string &sql) {
		vector<unique_ptr<SQLStatement>> statements;
		{
			AclParseGuard guard;
			statements = ParseMgmtBatch(sql, string(), *store->grammar, ParserOptions::Builtin());
		}
		if (statements.size() != 1) {
			throw InvalidInputException("it reads as %s statements, not one", std::to_string(statements.size()));
		}
		// administration as the node's policy holds it: nothing a load writes says who may load
		AuthorizeMgmt(statements, rights);
		AuthorizeRoleTargets(statements, rights, copy);
		WakeLazySourcesForCalls(statements, copy);
		QualifyBodies(statements, copy);
		AuthorizeBodies(statements, rights, copy, principal);
		AuthorizeSources(statements, rights, copy);
		auto result = con.Query(std::move(statements[0]));
		if (result->HasError()) {
			result->ThrowError();
		}
	}

	vector<LoadRow> Attempt() {
		PolicyWorkingCopy working(db, *store);
		{
			Connection con(db);
			auto state = make_shared_ptr<WorkingCopyState>();
			state->store = working.Shared();
			state->has_principal = has_principal;
			state->principal = principal;
			con.context->registered_state->Insert(WorkingCopyState::KEY, state);
			for (auto &item : items) {
				if (item.repeated) {
					continue;
				}
				if (context.IsInterrupted()) {
					throw InterruptException(); // minutes for a big document: a cancelled load stops here
				}
				try {
					if (item.defines_role && working.Copy().RolePrivileged(item.name)) {
						throw BinderException(
						    "the role holds administration, and who administers is not a file's to say");
					}
					for (auto &sql : item.statements) {
						Execute(con, working.Copy(), sql);
					}
				} catch (std::exception &ex) {
					Refuse(item, ErrorData(ex).RawMessage());
				}
			}
			con.context->registered_state->Remove(WorkingCopyState::KEY);
		}
		if (!refused.empty()) {
			return Refused();
		}
		LoadRow row;
		if (!working.Compare()) {
			row.outcome = "unchanged";
			row.message = "the policy holds all of it";
			return {row};
		}
		bool everything;
		auto changes = working.Changes(everything);
		row.message = Counted(changes, everything);
		if (check) {
			row.outcome = "would write";
			return {row};
		}
		if (changes.size() > acl_detail::DECLARED_CHANGES_MAX) {
			everything = true;
		}
		auto version = working.Write(everything ? vector<CatalogBackend::PolicyChange>() : changes);
		for (auto &change : changes) {
			if (change.kind == "object") {
				store->NoteDefinitionLineage(change.vcat, change.vname, "CREATE");
			}
		}
		for (auto &object : working.Granted()) {
			store->NoteGrantLineage(object.first, object.second); // spec 107
		}
		row.outcome = "written";
		row.message += ", policy version " + std::to_string(version);
		return {row};
	}

	//! A check answers every refusal; a load that wrote nothing is an error, never an answer nobody reads
	vector<LoadRow> Refused() {
		std::stable_sort(refused.begin(), refused.end(),
		                 [](const LoadRow &a, const LoadRow &b) { return a.entry.GetIndex() < b.entry.GetIndex(); });
		if (check) {
			return refused;
		}
		string text;
		for (idx_t i = 0; i < refused.size() && i < SHOWN; i++) {
			auto &row = refused[i];
			text += "\n  entry " + std::to_string(row.entry.GetIndex()) + (row.kind.empty() ? "" : ", " + row.kind) +
			        (row.name.empty() ? "" : " " + row.name) + (row.role.empty() ? "" : " to role " + row.role) + ": " +
			        row.message;
		}
		throw InvalidInputException("acl admin: nothing is written, %s refused%s%s", std::to_string(refused.size()),
		                            text, refused.size() > SHOWN ? "\n  … CHECK POLICY LOAD answers them all" : "");
	}

	static string Counted(const vector<CatalogBackend::PolicyChange> &changes, bool everything) {
		if (everything) {
			return "changes of the policy";
		}
		std::map<string, std::set<string>> names;
		for (auto &change : changes) {
			if (change.kind != "function" || !change.vname.empty()) {
				names[change.kind].insert(change.kind == "role" ? change.vname : change.vcat + "\x1f" + change.vname);
			}
		}
		vector<string> parts;
		for (auto &kind : names) {
			parts.push_back(std::to_string(kind.second.size()) + " " + kind.first +
			                (kind.second.size() == 1 ? "" : "s"));
		}
		return StringUtil::Join(parts, ", ");
	}

	ClientContext &context;
	DatabaseInstance &db;
	shared_ptr<PolicyStore> store;
	bool check;
	bool has_principal = false;
	Principal principal;
	PolicyStore::AdminRights rights;
	vector<Item> items;
	vector<LoadRow> refused;
};

//===--------------------------------------------------------------------===//
// acl_load_policy / acl_check_policy_load
//===--------------------------------------------------------------------===//

struct LoadInfo : TableFunctionInfo {
	LoadInfo(shared_ptr<PolicyStore> store_p, bool check_p) : store(std::move(store_p)), check(check_p) {
	}
	shared_ptr<PolicyStore> store;
	bool check;
};

struct LoadBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
	bool check = false;
	string document;
	string query;
	bool judged = false;
};

struct LoadState : GlobalTableFunctionState {
	vector<LoadRow> rows;
	idx_t next = 0;
};

unique_ptr<FunctionData> LoadBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                  vector<Identifier> &names) {
	names = {Identifier("outcome"), Identifier("entry"), Identifier("kind"),
	         Identifier("name"),    Identifier("role"),  Identifier("message")};
	types = {LogicalType::VARCHAR, LogicalType::BIGINT,  LogicalType::VARCHAR,
	         LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	auto &info = input.info->Cast<LoadInfo>();
	auto bind = make_uniq<LoadBindData>();
	bind->store = info.store;
	bind->check = info.check;
	auto text = [&](idx_t index) {
		return index < input.inputs.size() && !input.inputs[index].IsNull() ? input.inputs[index].ToString() : string();
	};
	bind->document = text(0);
	bind->query = text(1);
	bind->judged = input.inputs.size() > 2 && !input.inputs[2].IsNull() && input.inputs[2].GetValue<bool>();
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> LoadInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<LoadBindData>();
	auto state = make_uniq<LoadState>();
	state->rows = PolicyLoad(context, bind.store, bind.judged, bind.check).Run(bind.document, bind.query);
	return std::move(state);
}

void LoadScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<LoadState>();
	idx_t count = 0;
	auto text = [](const string &value) {
		return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
	};
	while (state.next < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.rows[state.next++];
		output.data[0].SetValue(count, Value(row.outcome));
		output.data[1].SetValue(count, row.entry.IsValid() ? Value::BIGINT(NumericCast<int64_t>(row.entry.GetIndex()))
		                                                   : Value(LogicalType::BIGINT));
		output.data[2].SetValue(count, text(row.kind));
		output.data[3].SetValue(count, text(row.name));
		output.data[4].SetValue(count, text(row.role));
		output.data[5].SetValue(count, text(row.message));
		count++;
	}
	output.SetChildCardinality(count);
}

} // namespace

void RegisterAclPolicyLoad(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	const LogicalType &v = LogicalType::VARCHAR;
	for (bool check : {false, true}) {
		Identifier name(check ? "acl_check_policy_load" : "acl_load_policy");
		TableFunctionSet set(name);
		for (auto &arguments :
		     {vector<LogicalType> {v}, vector<LogicalType> {v, v}, vector<LogicalType> {v, v, LogicalType::BOOLEAN}}) {
			TableFunction function(name, arguments, LoadScan, LoadBind, LoadInit);
			function.function_info = make_shared_ptr<LoadInfo>(store, check);
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	}
}

} // namespace acl
} // namespace duckdb
