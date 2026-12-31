// spec 234: many objects, roles and grants written as one policy version - over a copy, by the writers there are.

#include "acl_policy_load.hpp"

#include "acl_admin_sql.hpp"
#include "acl_door_common.hpp"
#include "acl_grammar_util.hpp"
#include "acl_name_path.hpp"
#include "acl_platform.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_policy_backup.hpp"
#include "acl_policy_export.hpp"
#include "acl_policy_sets.hpp"
#include "acl_policy_things.hpp"
#include "acl_profile.hpp"
#include "acl_result_rows.hpp"

#include "duckdb/common/sql_identifier.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/uuid.hpp"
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
	idx_t line = 0; // of the entry's file
	string set;
};

//! A line of a set's plan (spec 239)
struct PlanRow {
	string set;    // the set the line is of: shown where several are planned at once
	string action; // create | change | adopt | remove | release | refused; the last row: plan | synced | unchanged
	string kind;
	string catalog;
	string name;
	string role;
	string before;
	string after;
	string note;
};

//! What a set is asked for
struct SetRequest {
	string set;
	//! several sets: each entry says its own
	bool several = false;
	string repository;
	string plan;
	bool empty = false;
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
	//! An object under a name; nullptr when it is not there
	unique_ptr<Fields> Object(const string &name) {
		auto value = Take(name);
		return value ? make_uniq<Fields>(value, what + "'s \"" + name + "\"") : nullptr;
	}
	//! A list of objects; false when the field is not there
	bool Objects(const string &name, const string &item_name, vector<Fields> &out) {
		auto value = Take(name);
		if (!value) {
			return false;
		}
		if (!yyjson_is_arr(value)) {
			throw InvalidInputException("%s's \"%s\" is a list", what, name);
		}
		for (auto item : Items(value)) {
			out.emplace_back(item, item_name + " " + std::to_string(out.size() + 1));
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

using Step = PolicyStep;

//! Rows of the copy, as an entry asks for them: an expression over a policy table's rows
struct CopyRows {
	string select;
	string table;
	string where;
};
//! ... and their values, NULL as no value
using ReadCopy = std::function<vector<string>(const CopyRows &)>;
//! Statements made when the item runs
using BuildStatements = std::function<vector<string>(const ReadCopy &)>;

//! One thing the load writes, as the statements that write it
struct Item {
	Item() = default;
	Item(Item &&) = default;
	Item &operator=(Item &&) = default;

	idx_t entry = 0;
	//! the policy set it is of, where a document holds several's
	string set;
	Step step = Step::ROLE;
	string kind;
	string name;
	string role;
	vector<string> statements;
	//! ... as the management rules read them: compiled once, run at each attempt
	vector<unique_ptr<SQLStatement>> compiled;
	//! a file's statement: where it stands (`roles/analyst.sql:12`), said with its refusal
	string place;
	idx_t line = 0;
	//! what the entry says of the thing beside `statements` (PolicyThing::facet)
	vector<string> facets;
	//! what goes before `statements` run: a category's members, whole
	BuildStatements before;
	//! the statements that depend on what the policy holds by then: run after `statements`
	BuildStatements later;
	//! what a re-create would drop, read before the item's statements and said again after them
	BuildStatements keep;
	//! an entry of a role: refused when the role administers
	bool defines_role = false;
	//! refused before anything ran: it does not read, or an earlier entry writes the same thing
	bool refused = false;
	//! the thing it speaks of, and which parts of it ('' - the thing itself)
	PolicyThing thing;
	std::set<string> said;
	//! The entry states the thing, not a part of one alone
	bool States() const {
		return said.count(string()) && !compiled.empty();
	}
	//! ... or that there is none (`"act_for": []`)
	bool StatesNone() const {
		return said.count(string()) && compiled.empty();
	}
};

BuildStatements Both(const BuildStatements &first, const BuildStatements &second) {
	if (!first) {
		return second;
	}
	return [first, second](const ReadCopy &read) {
		auto out = first(read);
		for (auto &sql : second(read)) {
			out.push_back(sql);
		}
		return out;
	};
}

void Keep(Item &item, const BuildStatements &build) {
	item.keep = Both(item.keep, build);
}
void Later(Item &item, const BuildStatements &build) {
	item.later = Both(item.later, build);
}

//! The comment a re-create would drop, said again: `set` and the text
void KeepHeldComment(Item &item, const string &set, const string &table, const string &where) {
	CopyRows held {"\"comment\"", table, where + " AND \"comment\" <> ''"};
	Keep(item, [held, set](const ReadCopy &read) {
		vector<string> out;
		for (auto &text : read(held)) {
			out.push_back(set + Lit(text));
		}
		return out;
	});
}

//! ... and those of a table function's columns, on the ones its result still has; `said` are the entry's own
void KeepHeldColumnComments(Item &item, const string &set, const string &where, const std::set<string> &said) {
	auto held = make_shared_ptr<vector<string>>();
	CopyRows commented {"\"name\" || chr(31) || \"comment\"", "object_columns", where + " AND \"comment\" <> ''"};
	Keep(item, [held, commented](const ReadCopy &read) {
		*held = read(commented);
		return vector<string>();
	});
	CopyRows names {"\"name\"", "object_columns", where};
	Later(item, [held, names, said, set](const ReadCopy &read) {
		vector<string> out;
		auto columns = read(names);
		for (auto &row : *held) {
			auto column = row.substr(0, row.find('\x1f'));
			if (!said.count(StringUtil::Lower(column)) &&
			    std::find(columns.begin(), columns.end(), column) != columns.end()) {
				out.push_back(set + Ident(column) + " IS " + Lit(row.substr(column.size() + 1)));
			}
		}
		return out;
	});
}

//! The members a category holds, taken off: what states its members states all of them
vector<string> DropMembers(const ReadCopy &read, const string &category) {
	vector<string> gone;
	for (auto &key : read({"\"database\" || chr(31) || \"schema\" || chr(31) || \"name\" || chr(31) || \"kind\"",
	                       "function_category_members", "\"category\" = " + Lit(category)})) {
		auto parts = StringUtil::Split(key, '\x1f');
		gone.push_back(Ident(parts[0]) + "." + Ident(parts[1]) + "." + Ident(parts[2]) +
		               (StringUtil::CIEquals(parts[3], "table") ? " TABLE" : " SCALAR"));
	}
	if (gone.empty()) {
		return {};
	}
	return {"ALTER FUNCTION CATEGORY " + Ident(category) + " DROP (" + StringUtil::Join(gone, ", ") + ")"};
}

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

//! A file of management SQL, as an entry carries it: read by the grammar, whole
struct SqlFile {
	idx_t entry = 0;
	string set;
	string file;
	string sql;
};

class DocumentReader {
public:
	//! `sets_p`: each entry says the policy set it is of
	DocumentReader(vector<Item> &items_p, vector<SqlFile> &files_p, vector<LoadRow> &refused_p, bool sets_p)
	    : items(items_p), files(files_p), refused(refused_p), sets(sets_p) {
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
		set.clear();
		shown.clear();
		auto first = items.size();
		try {
			ReadEntry(value);
		} catch (std::exception &ex) {
			items.resize(first); // an entry is read whole or not at all
			LoadRow row;
			row.entry = entries;
			row.set = set;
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
		item.set = set;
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
		set = sets ? entry.Required("set") : string();
		entry.Take("note"); // the file's own: why, a ticket - not stored
		if (kind == "sql") {
			SqlFile file;
			file.entry = entries;
			file.set = set;
			entry.Text("file", file.file);
			shown = file.file;
			file.sql = entry.Required("sql");
			entry.Finish();
			files.push_back(std::move(file));
			return;
		}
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
		} else if (kind == "function_category") {
			ReadCategory(entry);
		} else if (kind == "resource_group") {
			ReadGroup(entry);
		} else if (kind == "table_function" || kind == "scalar_function") {
			ReadFunction(entry, kind == "scalar_function");
		} else if (kind == "reference") {
			ReadReference(entry);
		} else if (kind == "everyone") {
			shown = "every role";
			ReadFunctionGrants(entry, string());
		} else if (kind == "grant") {
			ReadGrant(entry, string(), string(), string());
			return; // it finishes its own fields
		} else {
			throw InvalidInputException("there is no kind \"%s\" - role, catalog, schema, table, view, table_function, "
			                            "scalar_function, reference, "
			                            "grant, everyone, function_category, resource_group, sql",
			                            kind);
		}
		entry.Finish();
	}

	//! `grants` of an entry: each narrowed to what the entry is
	void ReadGrants(Fields &entry, const string &role, const string &catalog, const string &object,
	                bool of_schema = false) {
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
			ReadGrant(grant, role, catalog, object, of_schema);
		}
	}

	//! One grant: of a catalog, of a schema of it (`schema`), or of an object (`name`). What the entry around it says
	//! is not said again
	void ReadGrant(Fields &grant, string role, string catalog, string object, bool of_schema = false) {
		string schema = of_schema ? object : string();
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
			sql += CommentClause(grant);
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
		sql += CommentClause(grant);
		grant.Finish();
		auto name = object.empty() ? catalog : NamePath::JoinKeys(catalog, object);
		Add(object.empty() ? Step::GRANT_CATALOG : Step::GRANT_OBJECT, "grant", name, role)
		    .statements.push_back(std::move(sql));
	}

	static string CommentClause(Fields &grant) {
		string comment;
		return grant.Text("comment", comment) ? " COMMENT " + Lit(comment) : string();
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
		ReadScripts(entry, string(), role, "ALTER ROLE " + Ident(role), "roles", "\"role\" = " + Lit(role));
		ReadGrants(entry, role, string(), string());
		ReadLinks(entry, role);
	}

	//! `session_script` and `user_context_script` of a role, a group, or a role's grant of a group: {sql, on_error}.
	//! Left out, a script stays; `{}` takes it off. Each is a thing of its own
	void ReadScripts(Fields &entry, const string &group, const string &role, const string &alter, const string &table,
	                 const string &where) {
		struct Kind {
			const char *field;
			bool call;
			const char *words;
			const char *column;
			const char *fails;
			const char *fail_words;
		};
		static constexpr Kind KINDS[] = {
		    {"session_script", false, "SESSION SCRIPT", "session_script", "fail_session", "FAIL SESSION"},
		    {"user_context_script", true, "USER CONTEXT SCRIPT", "call_script", "fail_call", "FAIL CALL"}};
		for (auto &kind_of : KINDS) {
			auto script = entry.Object(kind_of.field);
			if (!script) {
				continue;
			}
			string sql, on_error;
			script->Text("sql", sql);
			bool stated = script->Text("on_error", on_error);
			script->Finish();
			auto &item = Add(Step::SCRIPT, kind_of.field, group, role);
			item.defines_role = !role.empty();
			item.thing = ScriptThing(kind_of.call, group, role);
			if (sql.empty()) {
				if (stated) {
					throw InvalidInputException("%s has \"on_error\" and no \"sql\"", script->what);
				}
				item.facets.emplace_back();
				auto drop = alter + " DROP " + kind_of.words;
				CopyRows held {"'held'", table, where + " AND \"" + kind_of.column + "\" IS NOT NULL"};
				Later(item, [drop, held](const ReadCopy &read) {
					return read(held).empty() ? vector<string>() : vector<string> {drop};
				});
				continue;
			}
			auto set = alter + " SET " + kind_of.words + " " + Lit(sql);
			if (stated && on_error != "continue" && on_error != kind_of.fails) {
				throw InvalidInputException("%s's \"on_error\" is %s or continue", script->what, kind_of.fails);
			}
			if (stated) {
				set += string(" ON ERROR ") + (on_error == "continue" ? "CONTINUE" : kind_of.fail_words);
			}
			item.statements.push_back(std::move(set));
		}
	}

	//! One function as a statement names it: `"db"."schema"."name" TABLE`
	static string FunctionSpec(const string &name, Fields &from) {
		auto spec = SqlName(name, "a function");
		if (auto table = from.Take("table")) {
			if (!yyjson_is_bool(table)) {
				throw InvalidInputException("%s's \"table\" is true or false", from.what);
			}
			spec += yyjson_get_bool(table) ? " TABLE" : " SCALAR";
		}
		return spec;
	}

	//! `functions` of a role, or of every role (`role` empty): {category | function, table, deny, as_user}
	void ReadFunctionGrants(Fields &entry, const string &role) {
		vector<Fields> grants;
		entry.Objects("functions", "function grant", grants);
		for (auto &grant : grants) {
			grant.Take("note");
			string category, function;
			bool of_category = grant.Text("category", category);
			if (of_category == grant.Text("function", function)) {
				throw InvalidInputException("%s names a \"category\" or a \"function\"", grant.what);
			}
			auto what = of_category ? "CATEGORY " + Ident(category) : FunctionSpec(function, grant);
			auto sql = string(grant.Flag("deny") ? "DENY" : "GRANT") + " FUNCTION " + what +
			           (role.empty() ? " TO ALL ROLES" : " TO ROLE " + Ident(role));
			if (grant.Flag("as_user")) {
				sql += " AS USER";
			}
			grant.Finish();
			AddLink("function " + what, role).statements.push_back(std::move(sql));
		}
	}

	//! What a role is bound to: each adds, as its GRANT does - but `act_for` and `doors`, one set each
	void ReadLinks(Fields &entry, const string &role) {
		auto to_role = " TO ROLE " + Ident(role);
		vector<Fields> groups;
		entry.Objects("resource_groups", "resource group", groups);
		for (auto &group : groups) {
			group.Take("note");
			auto name = group.Required("group");
			auto &item = AddLink("resource group " + name, role);
			item.statements.push_back("GRANT RESOURCE GROUP " + Ident(name) + to_role);
			ReadScripts(group, name, role, "ALTER RESOURCE GROUP " + Ident(name) + " FOR ROLE " + Ident(role),
			            "role_resource_groups", "\"role\" = " + Lit(role) + " AND \"group\" = " + Lit(name));
			group.Finish();
		}
		ReadFunctionGrants(entry, role);
		vector<string> sources;
		entry.Texts("sources", sources);
		for (auto &source : sources) {
			AddLink("source " + source, role)
			    .statements.push_back("GRANT SOURCE " + SqlName(source, "a source") + to_role);
		}
		vector<Fields> mappings;
		entry.Objects("mapped_from", "mapping", mappings);
		for (auto &mapping : mappings) {
			mapping.Take("note");
			string group, claim, client, issuer;
			bool of_group = mapping.Text("group", group);
			if (of_group == mapping.Text("claim", claim)) {
				throw InvalidInputException("%s names a \"group\" or a \"claim\"", mapping.what);
			}
			bool of_client = mapping.Text("client", client);
			if (of_client == mapping.Text("issuer", issuer)) {
				throw InvalidInputException("%s names its \"client\" or its \"issuer\"", mapping.what);
			}
			mapping.Finish();
			auto from = string(of_group ? "GROUP " : "CLAIM ") + Lit(of_group ? group : claim) + " FROM " +
			            (of_client ? "CLIENT " : "ISSUER ") + Ident(of_client ? client : issuer);
			AddLink("mapping of " + from, role).statements.push_back("MAP " + from + to_role);
		}
		vector<string> targets;
		if (entry.Texts("act_for", targets)) {
			auto &item = AddLink("act for", role);
			if (targets.empty()) {
				item.facets.emplace_back();
				auto drop = "ALTER ROLE " + Ident(role) + " DROP ACT FOR";
				CopyRows held {"'held'", "role_act_for", "\"role\" = " + Lit(role)};
				Later(item, [drop, held](const ReadCopy &read) {
					return read(held).empty() ? vector<string>() : vector<string> {drop};
				});
			} else {
				item.statements.push_back("ALTER ROLE " + Ident(role) + " SET ACT FOR ROLES (" + NameList(targets) +
				                          ")");
			}
		}
		// spec 251: the set as written - `[]` is a role no door serves, as SET DOORS () is
		vector<string> doors;
		if (entry.Texts("doors", doors)) {
			AddLink("doors", role)
			    .statements.push_back("ALTER ROLE " + Ident(role) + " SET DOORS (" + NameList(doors) + ")");
		}
	}

	Item &AddLink(const string &name, const string &role) {
		auto &item = Add(Step::LINK, kind, name, role);
		item.defines_role = !role.empty();
		return item;
	}

	//! A re-create of these drops the comment: the one the entry states, else the one that stands
	static void KeepComment(Item &item, Fields &entry, const string &set, const string &table, const string &where) {
		string comment;
		if (entry.Text("comment", comment)) {
			item.statements.push_back(set + Lit(comment));
			return;
		}
		KeepHeldComment(item, set, table, where);
	}

	//! A category and its members, whole
	void ReadCategory(Fields &entry) {
		auto name = entry.Required("name");
		shown = name;
		auto &item = Add(Step::CATEGORY, kind, name);
		auto category = Ident(name);
		item.statements.push_back("CREATE OR REPLACE FUNCTION CATEGORY " + category);
		KeepComment(item, entry, "ALTER FUNCTION CATEGORY " + category + " SET COMMENT ", "function_categories",
		            "\"category\" = " + Lit(name));
		vector<Fields> functions;
		if (!entry.Objects("functions", "function", functions)) {
			return;
		}
		vector<string> members;
		for (auto &function : functions) {
			auto member = function.Required("name");
			members.push_back(FunctionSpec(member, function));
			function.Finish();
		}
		item.facets.emplace_back("members");
		Later(item, [name, category, members](const ReadCopy &read) {
			auto out = DropMembers(read, name);
			if (!members.empty()) {
				out.push_back("ALTER FUNCTION CATEGORY " + category + " ADD (" + StringUtil::Join(members, ", ") + ")");
			}
			return out;
		});
	}

	void ReadGroup(Fields &entry) {
		auto name = entry.Required("name");
		shown = name;
		auto group = Ident(name);
		vector<string> limits;
		for (auto limit : RESOURCE_LIMIT_NAMES) {
			auto value = entry.Take(limit);
			if (!value) {
				continue;
			}
			if (yyjson_is_int(value)) {
				limits.push_back(string(limit) + " " + std::to_string(yyjson_get_sint(value)));
			} else if (yyjson_is_str(value)) {
				limits.push_back(string(limit) + " " + Lit(yyjson_get_str(value)));
			} else {
				throw InvalidInputException("the entry's \"%s\" is a whole number or a text ('32MiB')", limit);
			}
		}
		auto &item = Add(Step::GROUP, kind, name);
		item.statements.push_back("CREATE OR REPLACE RESOURCE GROUP " + group +
		                          (limits.empty() ? string() : " (" + StringUtil::Join(limits, ", ") + ")"));
		KeepComment(item, entry, "ALTER RESOURCE GROUP " + group + " SET COMMENT ", "resource_groups",
		            "\"group\" = " + Lit(name));
		if (auto marked = entry.Take("default")) {
			if (!yyjson_is_bool(marked)) {
				throw InvalidInputException("the entry's \"default\" is true or false");
			}
			item.statements.push_back("ALTER RESOURCE GROUP " + group +
			                          (yyjson_get_bool(marked) ? " SET DEFAULT" : " DROP DEFAULT"));
		}
		ReadScripts(entry, name, string(), "ALTER RESOURCE GROUP " + group, "resource_groups",
		            "\"group\" = " + Lit(name));
	}

	void ReadFunction(Fields &entry, bool scalar) {
		auto catalog = entry.Required("catalog");
		auto object = entry.Required("name");
		auto key = NamePath::JoinKeys(catalog, object);
		shown = key;
		auto name = SqlName(key, "a function");
		auto words = scalar ? string("SCALAR ") : string("TABLE FUNCTION ");
		auto sql = "CREATE OR REPLACE VIRTUAL " + words + name;
		string macro, source;
		bool of_macro = entry.Text("macro", macro);
		if (of_macro == entry.Text("source", source)) {
			throw InvalidInputException("the entry has a \"macro\" or a \"source\", the physical function");
		}
		vector<Fields> params;
		bool stated = entry.Objects("params", "parameter", params);
		vector<string> parts;
		for (auto &param : params) {
			string type;
			auto part = SQLIdentifier::ToString(param.Required("name")); // stored as written
			if (param.Text("type", type)) {
				part += " " + type;
			}
			param.Finish();
			parts.push_back(std::move(part));
		}
		if (!parts.empty()) {
			sql += " (" + StringUtil::Join(parts, ", ") + ")";
		}
		vector<std::pair<string, string>> comments;
		if (scalar) {
			string returns;
			if (entry.Text("returns", returns)) {
				stated = true;
				sql += " RETURNS " + returns;
			}
		} else if (auto returns = entry.Take("returns")) {
			stated = true;
			sql += " RETURNS TABLE (" + TypedColumns(returns, "returns", comments) + ")";
		}
		if (!scalar) {
			ReadColumnComments(entry, "returns", comments);
		}
		if (!of_macro && stated) {
			throw InvalidInputException("a function with a \"source\" has that function's own parameters and result");
		}
		if (!scalar) {
			vector<string> primary_key;
			if (entry.Texts("primary_key", primary_key) && !primary_key.empty()) {
				sql += " PRIMARY KEY (" + NameList(primary_key) + ")";
			}
		}
		sql += of_macro ? " AS " + macro : " ALIAS OF " + SqlName(source, "a physical function");
		auto &item = Add(scalar ? Step::SCALAR_FUNCTION : Step::TABLE_FUNCTION, kind, key);
		item.statements.push_back(std::move(sql));
		auto where = "\"vcat\" = " + Lit(catalog) + " AND \"vname\" = " + Lit(object) +
		             " AND \"kind\" = " + (scalar ? "'scalar'" : "'table'");
		KeepComment(item, entry, "COMMENT ON VIRTUAL " + words + name + " IS ", "functions", where);
		if (!scalar) {
			std::set<string> said;
			for (auto &column : comments) {
				said.insert(StringUtil::Lower(column.first));
				item.statements.push_back("COMMENT ON VIRTUAL " + words + name + " COLUMN " + Ident(column.first) +
				                          " IS " + Lit(column.second));
			}
			KeepHeldColumnComments(item, "COMMENT ON VIRTUAL " + words + name + " COLUMN ", where, said);
		}
		ReadGrants(entry, string(), catalog, object);
	}

	void ReadReference(Fields &entry) {
		auto catalog = entry.Required("catalog");
		auto reference = entry.Required("name");
		auto key = NamePath::JoinKeys(catalog, reference);
		shown = key;
		auto name = SqlName(key, "a reference");
		auto pairs = [&](const string &field, const char *joined, string &out) {
			vector<std::pair<string, string>> written;
			if (!entry.Pairs(field, written) || written.empty()) {
				return false;
			}
			vector<string> parts;
			for (auto &pair : written) {
				parts.push_back(Ident(pair.first) + joined + Ident(pair.second));
			}
			out = StringUtil::Join(parts, ", ");
			return true;
		};
		auto sql =
		    "CREATE OR REPLACE VIRTUAL REFERENCE " + name + " FROM " + SqlName(entry.Required("from"), "an object");
		string to, function, text;
		bool to_object = entry.Text("to", to);
		if (to_object == entry.Text("to_function", function)) {
			throw InvalidInputException("the entry has a \"to\" or a \"to_function\"");
		}
		sql += to_object ? " TO " + SqlName(to, "an object") : " TO FUNCTION " + SqlName(function, "a function");
		if (pairs("args", " => ", text)) {
			if (to_object) {
				throw InvalidInputException("\"args\" are a \"to_function\"'s");
			}
			sql += " (" + text + ")";
		}
		string expression;
		if (pairs("on", " = ", text)) {
			sql += " ON (" + text + ")";
		}
		if (entry.Text("expression", expression)) {
			sql += " ON EXPRESSION " + Lit(expression);
		}
		for (auto field : {"cardinality", "join"}) {
			string word;
			if (entry.Text(field, word)) {
				for (auto c : word) {
					if (!StringUtil::CharacterIsAlpha(c) && c != '_') {
						throw InvalidInputException("the entry's \"%s\" is one word", field);
					}
				}
				sql += string(" ") + StringUtil::Upper(field) + " " + word;
			}
		}
		if (entry.Flag("optional")) {
			sql += " OPTIONAL";
		}
		auto &item = Add(Step::REFERENCE, kind, key);
		item.statements.push_back(std::move(sql));
		KeepComment(item, entry, "COMMENT ON VIRTUAL REFERENCE " + name + " IS ", "references",
		            "\"vcat\" = " + Lit(catalog) + " AND \"name\" = " + Lit(reference));
	}

	//! `types`: how a table's or a view's columns are exposed (spec 099)
	static void ReadTypes(Fields &entry, Item &item, const char *object_kind, const string &name) {
		vector<std::pair<string, string>> types;
		if (!entry.Pairs("types", types) || types.empty()) {
			return;
		}
		vector<string> parts;
		for (auto &type : types) {
			parts.push_back(Ident(type.first) + " = " + (type.second == "default" ? "DEFAULT" : Ident(type.second)));
		}
		item.statements.push_back(string("ALTER VIRTUAL ") + object_kind + " " + name + " SET TYPES (" +
		                          StringUtil::Join(parts, ", ") + ")");
	}

	//! `{name, type, nullable, comment}` items as a CREATE TABLE's columns
	static string TypedColumns(yyjson_val *columns, const char *field, vector<std::pair<string, string>> &comments) {
		if (!yyjson_is_arr(columns) || yyjson_arr_size(columns) == 0) {
			throw InvalidInputException("\"%s\" is a list of one column or more", field);
		}
		vector<string> parts;
		for (auto value : Fields::Items(columns)) {
			Fields column(value, "column " + std::to_string(parts.size() + 1));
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
		return StringUtil::Join(parts, ", ");
	}

	//! `column_comments` of what states no result of its own: the columns are its body's
	static void ReadColumnComments(Fields &entry, const char *field, vector<std::pair<string, string>> &comments) {
		vector<std::pair<string, string>> said;
		if (!entry.Pairs("column_comments", said) || said.empty()) {
			return;
		}
		if (entry.Take(field)) {
			throw InvalidInputException("\"column_comments\" are of an entry without \"%s\" - an item of the list has "
			                            "its own \"comment\"",
			                            field);
		}
		comments = std::move(said);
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
		auto schema = entry.Required("name");
		auto key = NamePath::JoinKeys(catalog, schema);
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
		ReadGrants(entry, string(), catalog, schema, true);
	}

	//! A table's own list as duckdb's SELECT list, and the comments of its columns
	string DeclaredColumns(yyjson_val *columns, vector<std::pair<string, string>> &comments, bool &starred) {
		vector<string> parts;
		idx_t number = 0;
		for (auto value : Fields::Items(columns)) {
			Fields column(value, "column " + std::to_string(++number));
			string name, expression, comment;
			bool named = column.Text("name", name);
			bool computed = column.Text("expr", expression);
			if (computed && StringUtil::CIEquals(expression, "*") && !named) {
				starred = true;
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
		bool listed = false, starred = false;
		if (auto columns = entry.Take("columns")) {
			if (!yyjson_is_arr(columns) || yyjson_arr_size(columns) == 0) {
				throw InvalidInputException("\"columns\" is a list of one column or more");
			}
			listed = true;
			sql += " COLUMNS " + Lit(DeclaredColumns(columns, comments, starred));
		}
		string rls;
		if (entry.Text("rls", rls) && !rls.empty()) {
			sql += " RLS " + Lit(rls);
		}
		sql += KeyClause(entry) + WriteValues(entry, "on_insert", "INSERT") + WriteValues(entry, "on_update", "UPDATE");
		auto &item = Add(Step::TABLE, kind, key);
		item.statements.push_back(std::move(sql));
		ReadTypes(entry, item, "TABLE", name);
		if (entry.Pairs("column_comments", comments) && listed && !starred) {
			throw InvalidInputException(
			    "\"column_comments\" are of a table without \"columns\", or with a star in them - an item of the "
			    "list has its own \"comment\"");
		}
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
			sql += " (" + TypedColumns(columns, "columns", comments) + ")";
		}
		ReadColumnComments(entry, "columns", comments);
		sql += KeyClause(entry) + " AS " + entry.Required("query");
		auto &item = Add(Step::VIEW, kind, key);
		item.statements.push_back(std::move(sql));
		ReadTypes(entry, item, "VIEW", name);
		ObjectComments(entry, item, "VIEW", name, comments);
		ReadGrants(entry, string(), catalog, object);
	}

	vector<Item> &items;
	vector<SqlFile> &files;
	vector<LoadRow> &refused;
	bool sets;
	string set;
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

//! What a load of grants on objects alone read of the policy and writes, its names folded: a write that touched none of
//! it leaves the load's judgement as it is
struct LoadFootprint {
	//! every entry is a grant on an object; false - the load is judged again whatever the other write was
	bool known = false;
	std::set<string> objects;
	std::set<string> catalogs;
	//! the roles granted to, and those the caller loads by
	std::set<string> roles;

	bool Holds(const CatalogBackend::PolicyChange &change) const {
		if (change.kind == "source") {
			return false; // a source's own change: no row of the policy
		}
		if (!known) {
			return true;
		}
		if (change.kind == "object") {
			return objects.count(KeyFold(NamePath::JoinKeys(change.vcat, change.vname))) > 0;
		}
		if (change.kind == "catalog" || change.kind == "function") {
			return catalogs.count(KeyFold(change.vcat)) > 0;
		}
		if (change.kind == "role") {
			return roles.count(KeyFold(change.vname)) > 0;
		}
		return true;
	}
};

//! The sets a plan is of, by name; the things their files state, by key, each with its set
using PolicySets = std::map<string, PolicySet>;
using NamedThings = std::map<string, string>;

//! A thing of a set that its files do not state
struct UnnamedThing {
	string set;
	string key;
	string id;
	HeldThing thing;
};

//! The policy in a database of this node's memory: `before`, as it was read, and the store the load writes to. Gone
//! with this object, whatever way the load ends
class PolicyWorkingCopy {
public:
	PolicyWorkingCopy(DatabaseInstance &db_p, PolicyStore &store_p) : db(db_p), store(store_p) {
		// a name nobody can write a definition over beforehand (spec 264)
		database = "acl_load_" + StringUtil::Replace(UUID::ToString(UUID::GenerateRandomUUID()), "-", "");
		store.NoteWorkingCopy(database, true);
		try {
			Run(*Open(), "ATTACH ':memory:' AS " + Ident(database));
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

	//! What an entry asks of the copy (ReadCopy)
	vector<string> Read(const CopyRows &rows);
	//! The role holds administration no file speaks of: a bundle, a grant on the platform catalog (its sources and a
	//! catalog's `manage` are grants a file does hold)
	bool Administers(const string &role);
	//! What differs, table by table, kept in the copy's database; answers whether anything does
	bool Compare();
	//! What the difference changes, as the version's log names it - empty with `everything` for more than it can name
	vector<CatalogBackend::PolicyChange> Changes(bool &everything);
	//! The objects whose grants differ: {catalog, name}
	vector<std::pair<string, string>> Granted();
	//! The difference into the real store: one transaction, one version. Throws PolicyMoved when another write got in
	//! and touched what the load stands on
	int64_t Write(const vector<CatalogBackend::PolicyChange> &changes, const LoadFootprint &footprint);
	//! hugr-node spec 074: the items of the cluster profile the load writes anew or changes
	vector<PolicyStore::ClusterItem> ProfileItems();

	//! spec 239: the set as the policy holds it; false when there is none of that name
	bool ReadSet(const string &name, PolicySet &set);
	//! What the policy says of each thing, before the load ran or as the copy stands now (PolicyFactsSql)
	void TakeFacts(bool after);
	//! The sets' things that stand and `named` does not hold, those that need others first
	vector<UnnamedThing> Unnamed(const PolicySets &sets, const NamedThings &named);
	//! The plan's lines: `named` are the things the files state, `removed` those taken away
	vector<PlanRow> PlanOf(const PolicySets &sets, const NamedThings &named, const std::set<string> &removed);
	//! The things the policy holds that `set` may hold (after TakeFacts), but those of another set
	vector<HeldThing> Holdings(const PolicySet &set);
	//! The rows of a policy table as they were read
	unique_ptr<QueryResult> Rows(const string &table, const string &order);
	//! The policy's rows as the lines of a backup
	vector<string> Backup();
	//! A backup's rows on the copy, beside the first administrator's. Answers {table, how many}
	vector<std::pair<string, idx_t>> Restore(const PolicyBackup &backup);
	//! What the sets wrote, as of now, and their repository
	void KeepSets(const PolicySets &sets, const NamedThings &named, const string &repository);
	//! One value of a query on the copy
	string Ask(const string &sql) {
		auto result = Run(*Open(), sql);
		return ResultRows(*result).GetValue(0, 0).ToString();
	}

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
	bool ProfileDiffers() const {
		for (auto &table : tables) {
			if (table.differs && StringUtil::StartsWith(table.name, "cluster_")) {
				return true;
			}
		}
		return false;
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
		store.NoteWorkingCopy(database, false);
	}

	DatabaseInstance &db;
	PolicyStore &store;
	string database;
	shared_ptr<PolicyStore> copy;
	vector<Table> tables;
	int64_t version = -1;
	int64_t config_version = -1;
	//! a restore: any table may differ, and the change is the whole policy's
	bool restored = false;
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
	    {"functions", {"'function', vcat, vname"}},
	    {"function_categories", {"'function_grants', '', ''"}},
	    {"function_category_members", {"'function_grants', '', ''"}},
	    {"function_grants", {"'function_grants', '', role"}},
	    {"resource_groups", {"'group', '', \"group\""}},
	    {"role_resource_groups", {"'role', \"group\", role"}},
	    {"role_act_for", {"'role', '', role"}},
	    {"role_doors", {"'role', '', role"}},
	    {"platform_grants", {"'role', '', role"}},
	    {"role_mappings", {}},
	    {"references", {}},
	    {"reference_columns", {}},
	    {"schema_dropped", {}},
	    {"policy_sets", {"'set', '', ''"}}, // spec 239: no right is read from them
	    {"policy_set_items", {"'set', '', ''"}},
	    {"cluster_items", {"'set', '', ''"}}, // hugr-node spec 074: the profile has a version of its own (Write)
	    {"cluster_deps", {"'set', '', ''"}},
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
	auto configured = Run(*con, "SELECT CAST(\"value\" AS BIGINT) FROM " + store.catalog->Tbl("meta") +
	                                " WHERE \"key\" = 'config_version'");
	if (configured->RowCount() == 1) {
		config_version = ResultRows(*configured).GetValue(0, 0).GetValue<int64_t>();
	}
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

vector<string> PolicyWorkingCopy::Read(const CopyRows &rows) {
	auto con = Open();
	auto result = Run(*con, "SELECT " + rows.select + " FROM " + At(COPY_SCHEMA, rows.table) + " WHERE " + rows.where +
	                            " ORDER BY 1");
	ResultRows values(*result);
	vector<string> out;
	for (idx_t row = 0; row < values.Count(); row++) {
		auto value = values.GetValue(0, row);
		if (!value.IsNull()) {
			out.push_back(value.ToString());
		}
	}
	return out;
}

bool PolicyWorkingCopy::Administers(const string &role) {
	auto held = "\"role\" = " + Lit(role);
	return !Read({"'held'", "admins", held}).empty() ||
	       !Read({"'held'", "platform_grants", held + " AND \"kind\" <> 'source'"}).empty();
}

bool PolicyWorkingCopy::Compare() {
	bool any = false;
	auto con = Open();
	// an item of the profile carries the version that wrote it: one stated as it stood was not written, and the others
	// are the next version's, however many statements wrote the copy
	auto items = At(COPY_SCHEMA, "cluster_items"), stood = At(BEFORE, "cluster_items");
	const string same = "i.\"scope\" = b.\"scope\" AND i.\"kind\" = b.\"kind\" AND i.\"name\" = b.\"name\" AND "
	                    "i.\"spec\" IS NOT DISTINCT FROM b.\"spec\" AND coalesce(i.\"comment\", '') = "
	                    "coalesce(b.\"comment\", '')";
	Run(*con, "UPDATE " + items + " i SET \"version\" = " + std::to_string(config_version + 1) +
	              " WHERE NOT EXISTS (SELECT 1 FROM " + stood + " b WHERE " + same + ")");
	Run(*con, "UPDATE " + items +
	              " i SET \"version\" = b.\"version\", \"class\" = b.\"class\", \"pos\" = b.\"pos\", \"comment\" = "
	              "b.\"comment\" FROM " +
	              stood + " b WHERE " + same);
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
		if (table.differs && !restored && (!LoadedTables().count(table.name) || table.key.empty())) {
			throw InternalException("acl: a policy load changed \"%s\"", table.name);
		}
		if (table.differs && !restored && table.name == "platform_grants") {
			// a role's sources are a file's to say; the rest of the table is administration
			auto other = Run(*con, "SELECT 1 FROM (FROM " + At(REMOVED, table.name) + " UNION ALL FROM " +
			                           At(ADDED, table.name) + ") WHERE \"kind\" <> 'source' LIMIT 1");
			if (other->RowCount() > 0) {
				throw InternalException("acl: a policy load changed the grants on platform");
			}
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

vector<PolicyStore::ClusterItem> PolicyWorkingCopy::ProfileItems() {
	vector<PolicyStore::ClusterItem> items;
	if (!ProfileDiffers()) {
		return items;
	}
	auto con = Open();
	auto result = Run(*con, "SELECT \"scope\", \"kind\", \"name\", \"spec\" FROM " + At(ADDED, "cluster_items") +
	                            " ORDER BY \"pos\"");
	ResultRows rows(*result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		PolicyStore::ClusterItem item;
		item.scope = rows.GetValue(0, row).ToString();
		item.kind = rows.GetValue(1, row).ToString();
		item.name = rows.GetValue(2, row).ToString();
		item.spec = rows.GetValue(3, row).ToString();
		items.push_back(std::move(item));
	}
	return items;
}

int64_t PolicyWorkingCopy::Write(const vector<CatalogBackend::PolicyChange> &changes, const LoadFootprint &footprint) {
	auto &real = *store.catalog;
	return real.WriteWithReads(
	    [&](const std::function<unique_ptr<QueryResult>(const string &)> &read, vector<string> &statements) {
		    // this transaction holds the version row: what it reads now is what stands when it commits. Every version
		    // since the copy was filled says what it changed, or the load is judged again
		    auto stands = read("SELECT CAST(\"value\" AS BIGINT) - 1 FROM " + real.Tbl("meta") +
		                       " WHERE \"key\" = 'policy_version'");
		    auto moved = ResultRows(*stands).GetValue(0, 0).GetValue<int64_t>() - version;
		    if (moved != 0) {
			    auto since = read("SELECT \"version\", \"kind\", \"vcat\", \"name\" FROM " +
			                      real.Tbl("policy_changes") + " WHERE \"version\" > " + std::to_string(version));
			    ResultRows rows(*since);
			    std::set<int64_t> said;
			    for (idx_t row = 0; row < rows.Count(); row++) {
				    CatalogBackend::PolicyChange change {rows.GetValue(2, row).ToString(),
				                                         rows.GetValue(3, row).ToString(),
				                                         rows.GetValue(1, row).ToString()};
				    if (footprint.Holds(change)) {
					    throw PolicyMoved();
				    }
				    said.insert(rows.GetValue(0, row).GetValue<int64_t>());
			    }
			    if (NumericCast<int64_t>(said.size()) != moved) {
				    throw PolicyMoved();
			    }
		    }
		    if (ProfileDiffers()) {
			    // the profile's own version, in this transaction: its row is held as the policy's is
			    read("UPDATE " + real.Tbl("meta") +
			         " SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) "
			         "WHERE \"key\" = 'config_version'");
			    auto now = read("SELECT CAST(\"value\" AS BIGINT) - 1 FROM " + real.Tbl("meta") +
			                    " WHERE \"key\" = 'config_version'");
			    if (ResultRows(*now).GetValue(0, 0).GetValue<int64_t>() != config_version) {
				    throw PolicyMoved();
			    }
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
// A set's plan (spec 239), asked of the copy
//===--------------------------------------------------------------------===//

constexpr const char *FACTS = "facts";

bool PolicyWorkingCopy::ReadSet(const string &name, PolicySet &set) {
	auto con = Open();
	auto result = Run(*con, "SELECT \"parts\", coalesce(\"within\", ''), coalesce(\"repository\", ''), \"set\" FROM " +
	                            At(BEFORE, "policy_sets") + " WHERE " + SetNamedSql(name));
	ResultRows rows(*result);
	if (rows.Count() == 0) {
		return false;
	}
	set.name = rows.GetValue(3, 0).ToString();
	set.parts = ReadSetParts(rows.GetValue(0, 0).ToString());
	set.within = ReadSetPlaces(rows.GetValue(1, 0).ToString());
	set.repository = rows.GetValue(2, 0).ToString();
	return true;
}

void PolicyWorkingCopy::TakeFacts(bool after) {
	auto con = Open();
	string suffix = after ? "_after" : "_before";
	auto facts = PolicyFactsSql(
	    [&](const string &name) {
		    for (auto &table : tables) {
			    if (table.name == name) {
				    return table.columns;
			    }
		    }
		    throw InternalException("acl: the policy has no table \"%s\"", name);
	    },
	    [&](const string &name) { return At(after ? COPY_SCHEMA : BEFORE, name); });
	Run(*con, "CREATE SCHEMA IF NOT EXISTS " + Ident(database) + "." + Ident(FACTS));
	Run(*con, "CREATE TABLE " + At(FACTS, "facts" + suffix) + " AS " + facts);
	// `bare`: a catalog's grant of nothing, made for a grant on something in it (EnsureGrantSql). One whose caps are
	// not stated grants every data capability (spec 012): no fact says them, and it is none of those (spec 264)
	Run(*con,
	    "CREATE TABLE " + At(FACTS, "things" + suffix) +
	        " AS SELECT \"key\", any_value(\"space\") AS \"space\", any_value(\"id\") AS \"id\", "
	        "any_value(\"vcat\") AS \"vcat\", any_value(\"vname\") AS \"vname\", any_value(\"role\") AS "
	        "\"role\", any_value(\"pieces\") AS \"pieces\", coalesce(bool_or(\"label\" = 'form' AND \"value\" = "
	        "'view'), false) AS \"is_view\", md5(coalesce(string_agg(\"label\" || '=' || \"value\", chr(10) ORDER "
	        "BY \"label\", \"value\") FILTER (NOT \"probed\"), '')) AS \"state\", any_value(\"space\") = "
	        "'catalog_grant' AND bool_or(\"label\" = 'caps') AND bool_and(\"label\" = '' OR \"label\" = 'caps' AND "
	        "\"value\" = '{}' OR "
	        "\"label\" = 'is_main' AND \"value\" = 'false') AS \"bare\", coalesce(max(\"value\") FILTER "
	        "(\"space\" = 'catalog_grant' AND \"label\" = 'caps'), '') AS \"caps\" FROM " +
	        At(FACTS, "facts" + suffix) + " GROUP BY \"key\"");
}

namespace {

//! ("key", "set") of the things named
string KeyTable(const NamedThings &named) {
	vector<string> values;
	for (auto &thing : named) {
		values.push_back("(" + Lit(thing.first) + ", " + Lit(thing.second) + ")");
	}
	return values.empty() ? "(SELECT '' AS \"key\", '' AS \"set\" WHERE false)"
	                      : "(SELECT * FROM (VALUES " + StringUtil::Join(values, ", ") + ") v(\"key\", \"set\"))";
}

string SetList(const PolicySets &sets) {
	vector<string> names;
	for (auto &set : sets) {
		names.push_back(Lit(set.first));
	}
	return "(" + StringUtil::Join(names, ", ") + ")";
}

//! A catalog's grant of more than the catalog's data: it administers the catalog (`manage`) or the node's secrets
//! (`secrets`, spec 264), or holds a capability this list does not know
bool HandsOutMore(const string &caps) {
	static const case_insensitive_set_t DATA = {"select", "insert", "update", "delete",  "merge",   "create",
	                                            "drop",   "ingest", "temp",   "explain", "lineage", "trace"};
	if (caps.empty()) {
		return false;
	}
	for (auto &cap : acl_detail::ParseCaps(caps)) {
		if (!DATA.count(cap)) {
			return true;
		}
	}
	return false;
}

//! The line's set, or any of the plan's when it is of none, is written by a right to it
bool ByRight(const PolicySets &sets, optional_ptr<const PolicySet> judge) {
	if (judge) {
		return judge->by_right;
	}
	for (auto &set : sets) {
		if (set.second.by_right) {
			return true;
		}
	}
	return false;
}

//! hugr-node spec 074: when the nodes take a line of the profile, by the item's class
string ProfileNote(const string &kind, const string &action) {
	if (kind == "node_setting" || kind == "node_script" || (kind == "extension" && action != "create")) {
		return "each node takes it at its restart";
	}
	if (kind == "source" && action != "create") {
		return "a node that has it in use takes it once drained";
	}
	return "each node takes it at its next tick";
}

bool AnyHolds(const PolicySets &sets, const string &space, const string &id, const string &role) {
	string why;
	for (auto &set : sets) {
		if (set.second.Holds(space, id, role, why)) {
			return true;
		}
	}
	return false;
}

const char *const ITEM_KEY = "\"kind\" || chr(31) || \"id\" || chr(31) || \"role\"";

} // namespace

vector<UnnamedThing> PolicyWorkingCopy::Unnamed(const PolicySets &sets, const NamedThings &named) {
	auto con = Open();
	auto result =
	    Run(*con, "SELECT t.\"key\", t.\"space\", t.\"vcat\", t.\"vname\", t.\"role\", t.\"pieces\", "
	              "t.\"id\", o.\"set\" FROM " +
	                  At(FACTS, "things_before") + " t JOIN (SELECT " + ITEM_KEY + " AS \"key\", \"set\" FROM " +
	                  At(BEFORE, "policy_set_items") + " WHERE \"set\" IN " + SetList(sets) +
	                  ") o ON o.\"key\" = t.\"key\" WHERE t.\"key\" NOT IN (SELECT \"key\" FROM " + KeyTable(named) +
	                  ") ORDER BY t.\"key\" DESC");
	ResultRows rows(*result);
	vector<UnnamedThing> out;
	for (idx_t row = 0; row < rows.Count(); row++) {
		UnnamedThing found;
		found.key = rows.GetValue(0, row).ToString();
		found.id = rows.GetValue(6, row).ToString();
		found.set = rows.GetValue(7, row).ToString();
		auto &thing = found.thing;
		thing.space = rows.GetValue(1, row).ToString();
		thing.vcat = rows.GetValue(2, row).ToString();
		thing.vname = rows.GetValue(3, row).ToString();
		thing.role = rows.GetValue(4, row).ToString();
		thing.pieces = rows.GetValue(5, row).ToString();
		out.push_back(std::move(found));
	}
	std::stable_sort(out.begin(), out.end(), [](const UnnamedThing &a, const UnnamedThing &b) {
		return SpaceOrder(a.thing.space) > SpaceOrder(b.thing.space);
	});
	return out;
}

unique_ptr<QueryResult> PolicyWorkingCopy::Rows(const string &table, const string &order) {
	return Run(*Open(), "SELECT * FROM " + At(BEFORE, table) + (order.empty() ? "" : " ORDER BY " + order));
}

//! No rows of the policy: the copy's versions, and the log a node reads its changes from
static bool IsBookkeeping(const string &table) {
	return table == "meta" || table == "policy_changes";
}

vector<string> PolicyWorkingCopy::Backup() {
	auto con = Open();
	vector<string> lines;
	for (auto &table : tables) {
		if (IsBookkeeping(table.name)) {
			continue;
		}
		auto result = Rows(table.name, "ALL");
		ResultRows rows(*result);
		for (idx_t at = 0; at < rows.Count(); at++) {
			BackupRow row;
			for (idx_t column = 0; column < table.columns.size(); column++) {
				auto value = rows.GetValue(column, at);
				if (!value.IsNull()) {
					row[table.columns[column]] = value.ToString();
				}
			}
			lines.push_back(BackupLine(table.name, row));
		}
	}
	auto schema = Ask("SELECT \"value\" FROM " + At(COPY_SCHEMA, "meta") + " WHERE \"key\" = 'schema_version'");
	lines.insert(lines.begin(), BackupHead(schema, lines.size()));
	return lines;
}

vector<std::pair<string, idx_t>> PolicyWorkingCopy::Restore(const PolicyBackup &backup) {
	constexpr const char *RESTORED = "restored";
	// what a platform's first administrator is made of (hugr-node spec 015): it may stand, and it stays
	static const std::set<string> FIRST = {"roles",          "role_claims",     "admins",
	                                       "issuers",        "clients",         "role_mappings",
	                                       "role_act_for",   "resource_groups", "role_resource_groups",
	                                       "platform_grants"};
	auto schema = Ask("SELECT \"value\" FROM " + At(COPY_SCHEMA, "meta") + " WHERE \"key\" = 'schema_version'");
	if (backup.schema_version != schema) {
		throw BinderException("acl admin: the backup is of a policy of schema version %s, and this one is %s - restore "
		                      "it with a node of that version, and open the policy with this one",
		                      backup.schema_version, schema);
	}
	auto con = Open();
	vector<string> standing;
	for (auto &table : tables) {
		if (IsBookkeeping(table.name) || FIRST.count(table.name)) {
			continue;
		}
		// the categories a new policy is seeded with, and their grants to everyone, are replaced by the backup's
		string own = table.name == "function_categories" ? " WHERE \"builtin\" IS NOT TRUE"
		             : table.name == "function_grants"   ? " WHERE \"role\" <> ''"
		             : table.name == "function_category_members"
		                 ? " WHERE \"category\" IN (SELECT \"category\" FROM " + At(BEFORE, "function_categories") +
		                       " WHERE \"builtin\" IS NOT TRUE)"
		                 : string();
		auto held = Ask("SELECT count(*) FROM " + At(BEFORE, table.name) + own);
		if (held != "0") {
			standing.push_back(table.name + " (" + held + ")");
		}
	}
	if (!standing.empty()) {
		throw BinderException("acl admin: a backup is restored into a new policy, and this one holds rows of its own: "
		                      "%s - nothing is restored",
		                      StringUtil::Join(standing, ", "));
	}
	for (auto &rows : backup.tables) {
		bool known = false;
		for (auto &table : tables) {
			known = known || (table.name == rows.first && !IsBookkeeping(table.name));
		}
		if (!known) {
			throw InvalidInputException("acl admin: the backup holds rows of \"%s\", which is no table of the policy",
			                            rows.first);
		}
	}
	Run(*con, "CREATE SCHEMA " + Ident(database) + "." + RESTORED);
	vector<std::pair<string, idx_t>> out;
	for (auto &table : tables) {
		if (IsBookkeeping(table.name)) {
			continue;
		}
		auto target = At(COPY_SCHEMA, table.name), read = At(RESTORED, table.name);
		if (!FIRST.count(table.name)) {
			Run(*con, "DELETE FROM " + target); // a new policy's seed
		}
		auto rows = backup.tables.find(table.name);
		if (rows == backup.tables.end()) {
			continue;
		}
		Run(*con, "CREATE TABLE " + read + " AS SELECT * FROM " + target + " LIMIT 0");
		auto described = Run(*con, "SELECT * FROM " + read);
		{
			Appender appender(*con, Identifier(database), Identifier(RESTORED), Identifier(table.name));
			for (auto &row : rows->second) {
				idx_t taken = 0;
				appender.BeginRow();
				for (idx_t column = 0; column < described->ColumnCount(); column++) {
					auto cell = row.find(described->ColumnName(column).GetIdentifierName());
					taken += cell != row.end();
					appender.Append(cell == row.end()
					                    ? Value(described->GetTypes()[column])
					                    : Value(cell->second).DefaultCastAs(described->GetTypes()[column]));
				}
				appender.EndRow();
				if (taken != row.size()) {
					throw InvalidInputException(
					    "acl admin: a row of the backup's \"%s\" has a column the policy's has not", table.name);
				}
			}
			appender.Close();
		}
		if (table.name == "resource_groups") {
			Run(*con, "UPDATE " + target + " SET \"is_default\" = false WHERE EXISTS (SELECT 1 FROM " + read +
			              " WHERE \"is_default\")"); // there is one, and the backup says which
		}
		if (FIRST.count(table.name)) {
			// a row of the same name is the backup's
			vector<string> same;
			for (auto &column : table.key) {
				same.push_back(KeyFoldSql("r." + Ident(column)) + " = " + KeyFoldSql("t." + Ident(column)));
			}
			Run(*con, "DELETE FROM " + target + " t USING " + read + " r WHERE " + StringUtil::Join(same, " AND "));
		}
		Run(*con, "INSERT INTO " + target + " SELECT * FROM " + read);
		out.emplace_back(table.name, rows->second.size());
	}
	auto twice = Run(*con, "SELECT string_agg(\"name\", ', ' ORDER BY \"name\") FROM " + At(COPY_SCHEMA, "issuers") +
	                           " GROUP BY \"url\" HAVING count(*) > 1");
	if (twice->RowCount() > 0) {
		throw BinderException("acl admin: the policy's issuer and the backup's are one address under two names (%s): a "
		                      "token would be of either - drop the policy's own first",
		                      ResultRows(*twice).GetValue(0, 0).ToString());
	}
	restored = true;
	return out;
}

vector<HeldThing> PolicyWorkingCopy::Holdings(const PolicySet &set) {
	auto con = Open();
	auto result =
	    Run(*con, "SELECT t.\"space\", t.\"id\", t.\"vcat\", t.\"vname\", t.\"role\", t.\"pieces\", "
	              "coalesce(o.\"set\", ''), t.\"bare\" AND EXISTS (SELECT 1 FROM " +
	                  At(FACTS, "things_before") +
	                  " g WHERE g.\"role\" = t.\"role\" AND g.\"vcat\" = t.\"vcat\" AND g.\"space\" IN "
	                  "('schema_grant', 'object_grant')) FROM " +
	                  At(FACTS, "things_before") + " t LEFT JOIN (SELECT " + ITEM_KEY + " AS \"key\", \"set\" FROM " +
	                  At(BEFORE, "policy_set_items") + ") o ON o.\"key\" = t.\"key\" ORDER BY t.\"key\"");
	ResultRows rows(*result);
	vector<HeldThing> out;
	string why;
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto cell = [&](idx_t column) {
			return rows.GetValue(column, row).ToString();
		};
		auto owner = cell(6);
		if ((!set.name.empty() && !owner.empty() && owner != set.name) || !set.Holds(cell(0), cell(1), cell(4), why) ||
		    rows.GetValue(7, row).GetValue<bool>()) {
			continue; // the last: a catalog's grant of nothing comes with the grant it was made for
		}
		HeldThing thing;
		thing.space = cell(0);
		thing.vcat = cell(2);
		thing.vname = cell(3);
		thing.role = cell(4);
		thing.pieces = cell(5);
		out.push_back(std::move(thing));
	}
	std::stable_sort(out.begin(), out.end(),
	                 [](const HeldThing &a, const HeldThing &b) { return SpaceOrder(a.space) < SpaceOrder(b.space); });
	return out;
}

vector<PlanRow> PolicyWorkingCopy::PlanOf(const PolicySets &sets, const NamedThings &named,
                                          const std::set<string> &removed) {
	auto text = [](const char *side) {
		string value = string("d.\"") + side + "\"";
		// a position is padded in its label, for the order alone
		return "string_agg(regexp_replace(d.\"label\", '^(column|result|primary key|on( [a-z]+)?) 0+([0-9]+ )', "
		       "'\\1 \\3') || CASE " +
		       value + " WHEN '' THEN '' ELSE ': ' || " + value +
		       " END, chr(10) ORDER BY d.\"label\", d.\"ord\") FILTER (" + value +
		       " IS NOT NULL AND d.\"label\" <> '')";
	};
	auto con = Open();
	auto result = Run(
	    *con,
	    "WITH d AS (SELECT coalesce(b.\"key\", a.\"key\") AS \"key\", coalesce(b.\"label\", a.\"label\") AS "
	    "\"label\", coalesce(b.\"ord\", a.\"ord\") AS \"ord\", b.\"value\" AS \"before\", a.\"value\" AS \"after\" "
	    "FROM " +
	        At(FACTS, "facts_before") + " b FULL JOIN " + At(FACTS, "facts_after") +
	        " a ON b.\"key\" = a.\"key\" AND b.\"label\" = a.\"label\" WHERE b.\"value\" IS DISTINCT FROM "
	        "a.\"value\"), changed AS (SELECT d.\"key\", " +
	        text("before") + " AS \"before\", " + text("after") +
	        " AS \"after\" FROM d GROUP BY d.\"key\"), named AS " + KeyTable(named) + ", owned AS (SELECT " + ITEM_KEY +
	        " AS \"key\", * FROM " + At(BEFORE, "policy_set_items") +
	        "), every AS (SELECT \"key\" FROM changed UNION SELECT \"key\" FROM named UNION SELECT \"key\" FROM owned "
	        "WHERE \"set\" IN " +
	        SetList(sets) +
	        ") SELECT e.\"key\", coalesce(a.\"space\", b.\"space\"), coalesce(a.\"vcat\", b.\"vcat\"), "
	        "coalesce(a.\"vname\", b.\"vname\"), coalesce(a.\"role\", b.\"role\"), coalesce(a.\"is_view\", "
	        "b.\"is_view\"), b.\"key\" IS NOT NULL, a.\"key\" IS NOT NULL, c.\"key\" IS NOT NULL, "
	        "coalesce(c.\"before\", ''), coalesce(c.\"after\", ''), coalesce(o.\"set\", ''), coalesce(o.\"state\" <> "
	        "b.\"state\", false), coalesce(a.\"bare\", b.\"bare\"), coalesce(b.\"caps\", ''), coalesce(a.\"caps\", "
	        "''), coalesce(a.\"space\", b.\"space\"), coalesce(a.\"id\", b.\"id\"), coalesce(contains(a.\"space\", "
	        "'_grant') "
	        "AND a.\"role\" <> '' AND a.\"role\" NOT IN (SELECT \"id\" FROM " +
	        At(FACTS, "things_after") + " WHERE \"space\" = 'role'), false) FROM every e LEFT JOIN " +
	        At(FACTS, "things_before") + " b ON b.\"key\" = e.\"key\" LEFT JOIN " + At(FACTS, "things_after") +
	        " a ON a.\"key\" = e.\"key\" LEFT JOIN changed c ON c.\"key\" = e.\"key\" LEFT JOIN owned o ON o.\"key\" = "
	        "e.\"key\" WHERE a.\"key\" IS NOT NULL OR b.\"key\" IS NOT NULL ORDER BY e.\"key\"");
	ResultRows rows(*result);
	vector<std::pair<idx_t, PlanRow>> plan;
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto cell = [&](idx_t column) {
			return rows.GetValue(column, row).ToString();
		};
		auto flag = [&](idx_t column) {
			return rows.GetValue(column, row).GetValue<bool>();
		};
		auto key = cell(0);
		bool stood = flag(6), stands = flag(7), changed = flag(8), by_hand = flag(12), bare = flag(13);
		auto owner = cell(11);
		bool ours = sets.count(owner) > 0;
		PlanRow line;
		line.set = owner;
		line.kind = cell(1);
		auto order = SpaceOrder(line.kind);
		if (line.kind == "relation") {
			line.kind = flag(5) ? "view" : "table";
		}
		line.catalog = cell(2);
		line.name = cell(3);
		line.role = cell(4);
		line.before = cell(9);
		line.after = cell(10);
		auto stated = named.find(key);
		//! the set the line is judged by: whose files state the thing, else whose it is
		optional_ptr<const PolicySet> judge;
		if (stated != named.end()) {
			line.set = stated->second;
			judge = &sets.at(stated->second);
			bool moves = ours && owner != line.set;
			if (!owner.empty() && !ours) {
				line.action = "refused";
				line.before = line.after = string();
				line.note = "it is of the policy set \"" + owner + "\"";
			} else if (!stands) {
				line.action = "refused";
				line.note = "the files hold it, and not what it is on: that goes with this sync";
			} else if (!stood) {
				line.action = "create";
				line.note = ours ? "it was removed by hand since the last sync" : "";
			} else if (moves) {
				line.action = "adopt";
				line.note = "it was of the policy set \"" + owner + "\"";
			} else if (!ours) {
				line.action = "adopt";
				line.note = changed ? "it stands, of no set, and is changed to what the files say" : "";
			} else if (changed) {
				line.action = "change";
				line.note = by_hand ? "it was changed by hand since the last sync" : "";
			} else {
				continue;
			}
		} else if (removed.count(key)) {
			judge = ours ? &sets.at(owner) : nullptr;
			line.action = "remove";
			line.note = by_hand ? "it was changed by hand since the last sync" : "";
		} else if (ours && stands) {
			line.action = "release";
			line.note = "outside what the set may hold now: it stays, of no set";
		} else if (!stood) {
			if (bare) {
				continue; // a grant on something in the catalog makes it; it opens nothing
			}
			line.action = "create";
			line.note = "it comes with another line";
		} else if (!stands) {
			if (bare) {
				continue;
			}
			line.action = "refused";
			line.note = "it goes with what the files no longer hold, and is " +
			            (owner.empty() ? string("of no set") : "of the policy set \"" + owner + "\"");
		} else {
			line.action = "change";
			line.note = "it comes with another line";
		}
		if (line.action == "create" || line.action == "change" || line.action == "adopt" || line.action == "remove") {
			// spec 239: under a right to a set the difference itself is judged, whatever statement made it
			string why;
			if (HandsOutMore(cell(14)) || HandsOutMore(cell(15))) {
				if (ByRight(sets, judge)) {
					why = "it is of a role that administers the catalog or the node's secrets: that needs the policy "
					      "bundle, not a right to the set";
				}
			} else if (!judge && ByRight(sets, judge) && !AnyHolds(sets, cell(16), cell(17), cell(4))) {
				why = "it comes with another line, and no set of this plan may hold it";
			}
			if (!why.empty()) {
				line.action = "refused";
				line.before = line.after = string();
				line.note = why;
			} else if (flag(18)) {
				line.note += (line.note.empty() ? "" : "; ") + string("no role is defined by this name");
			} else if (IsProfileSpace(line.kind) && (line.action != "adopt" || changed)) {
				line.note += (line.note.empty() ? "" : "; ") + ProfileNote(line.kind, line.action);
			}
		}
		plan.emplace_back(order, std::move(line));
	}
	std::stable_sort(
	    plan.begin(), plan.end(),
	    [](const std::pair<idx_t, PlanRow> &a, const std::pair<idx_t, PlanRow> &b) { return a.first < b.first; });
	vector<PlanRow> out;
	for (auto &line : plan) {
		out.push_back(std::move(line.second));
	}
	return out;
}

void PolicyWorkingCopy::KeepSets(const PolicySets &sets, const NamedThings &named, const string &repository) {
	auto con = Open();
	auto items = At(COPY_SCHEMA, "policy_set_items");
	Run(*con, "DELETE FROM " + items + " WHERE \"set\" IN " + SetList(sets));
	Run(*con, "INSERT INTO " + items +
	              " (\"kind\", \"id\", \"role\", \"set\", \"vcat\", \"vname\", \"state\") SELECT t.\"space\", "
	              "t.\"id\", t.\"role\", n.\"set\", t.\"vcat\", t.\"vname\", t.\"state\" FROM " +
	              At(FACTS, "things_after") + " t JOIN " + KeyTable(named) + " n ON n.\"key\" = t.\"key\"");
	if (!repository.empty()) {
		Run(*con, "UPDATE " + At(COPY_SCHEMA, "policy_sets") + " SET \"repository\" = " + Lit(repository) +
		              " WHERE coalesce(\"repository\", '') = '' AND \"set\" IN " + SetList(sets));
	}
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
	}

	vector<LoadRow> Run(const string &document, const string &query) {
		Read(document, query, false);
		vector<LoadRow> out;
		Judge([&] { out = Attempt(); });
		return out;
	}

	//! spec 239: the files of a set - `check` answers the plan, a sync writes it
	vector<PlanRow> RunSet(const string &document, const string &query, const SetRequest &request) {
		if (request.set.empty() && !request.several) {
			throw InvalidInputException("acl admin: name the policy set");
		}
		if (request.empty) {
			if (!document.empty() || !query.empty()) {
				throw InvalidInputException("acl admin: EMPTY says the set has no files, and there are some");
			}
			NeedCatalog();
		} else {
			Read(document, query, request.several);
			if (items.empty() && refused.empty()) { // files of comments alone state nothing either
				throw InvalidInputException(
				    "acl admin: there are no files - a set is emptied by PLAN POLICY SET … EMPTY, "
				    "never by a build that found none");
			}
		}
		vector<PlanRow> out;
		Judge([&] { out = SetAttempt(request); });
		return out;
	}

	//! spec 239: what the policy holds, as the entries that would state it; `sql` - as management statements
	vector<ExportEntry> RunExport(const string &set_name, const string &catalog, bool sql) {
		NeedCatalog();
		PolicyWorkingCopy working(db, *store);
		ReadRights();
		PolicySet scope;
		if (!set_name.empty()) {
			if (!working.ReadSet(set_name, scope)) {
				throw BinderException("acl admin: there is no policy set \"%s\"", set_name);
			}
			if (!rights.Policy()) {
				if (!rights.PolicySetRight(scope.name, false)) {
					throw BinderException("acl admin: EXPORT POLICY SET %s needs the policy bundle, or PLAN on the set",
					                      scope.name);
				}
				if (!rights.PolicySetRight(scope.name, true)) {
					scope.parts.erase("scripts"); // as in a plan: a script's text is shown to who may sync the set
				}
			}
		} else if (!catalog.empty()) {
			if (!rights.Policy() && !Manages(catalog)) {
				throw BinderException("acl admin: EXPORT POLICY CATALOG %s needs manage on the catalog", catalog);
			}
			scope.parts = {"objects", "grants"};
			scope.within = {KeyFold(catalog)};
		} else {
			if (!rights.Policy()) {
				throw BinderException("acl admin: EXPORT POLICY needs the policy bundle - EXPORT POLICY CATALOG "
				                      "<catalog> needs manage on it, EXPORT POLICY SET <set> PLAN on the set");
			}
			scope.parts = ReadSetParts("[\"all\", \"scripts\", \"bootstrap\"]");
		}
		if (!rights.cluster && !rights.passthrough) {
			scope.parts.erase("bootstrap"); // the profile is the cluster bundle's to read
		}
		working.TakeFacts(false);
		auto out = ExportEntries(
		    working.Holdings(scope),
		    [&](const string &table, const string &order) { return working.Rows(table, order); },
		    store->node_traits.profile_sql);
		vector<ExportEntry> said;
		for (auto &entry : out) {
			auto role = entry.kind == "role" ? entry.name : string();
			if (!role.empty() && working.Administers(role)) {
				entry.json = entry.sql = string();
				entry.note = "left out: the role holds administration, and who administers is not a file's to say";
			}
			if (!entry.json.empty() && (sql || !entry.unstated.empty())) {
				entry.sql = StatementsOf(entry);
			}
			if (!sql && !entry.sql.empty()) {
				entry.json = "{\"kind\": \"sql\", \"sql\": " + JsonQuote(entry.sql) + "}";
			}
			if (entry.unstated.empty() || !entry.sql.empty() || !entry.note.empty()) {
				said.push_back(std::move(entry)); // the rest had only what the export does not state
			}
		}
		return said;
	}

	//! spec 239: the policy's rows, a line each
	vector<string> RunBackup() {
		NeedCatalog();
		ReadRights();
		NeedPassthrough("BACKUP POLICY");
		return PolicyWorkingCopy(db, *store).Backup();
	}

	//! ... written into a new policy, as one version: {table, how many rows}
	vector<std::pair<string, idx_t>> RunRestore(const string &document, const string &query) {
		NeedCatalog();
		ReadRights();
		NeedPassthrough("RESTORE POLICY");
		PolicyBackup backup;
		if (query.empty()) {
			backup.Read(document);
		} else {
			Texts(query, "RESTORE POLICY", [&](const string &text) { backup.Read(text); });
		}
		backup.Finish();
		vector<std::pair<string, idx_t>> out;
		Judge([&] {
			PolicyWorkingCopy working(db, *store);
			ReadRights();
			NeedPassthrough("RESTORE POLICY");
			out = working.Restore(backup);
			if (working.Compare()) {
				WriteDifference(working, {}, true);
			}
		});
		return out;
	}

private:
	void NeedPassthrough(const char *what) const {
		if (!rights.passthrough) {
			throw BinderException("acl admin: %s needs passthrough: administration and identity are in it", what);
		}
	}

	bool Manages(const string &catalog) const {
		for (auto &managed : rights.catalogs) {
			if (NamePath::KeyEquals(managed, catalog)) {
				return true;
			}
		}
		return false;
	}

	//! An entry's statements, as the load that reads it runs them on a policy that holds nothing
	static string StatementsOf(const ExportEntry &entry) {
		vector<Item> made;
		vector<SqlFile> none;
		vector<LoadRow> unread;
		DocumentReader reader(made, none, unread, false);
		reader.Read(entry.json);
		if (!unread.empty()) {
			throw InternalException("acl: the export of %s \"%s\" does not read: %s", entry.kind, entry.name,
			                        unread[0].message);
		}
		string out;
		auto add = [&](const vector<string> &statements) {
			for (auto &statement : statements) {
				out += (out.empty() ? "" : "\n") + statement + ";";
			}
		};
		ReadCopy nothing = [](const CopyRows &) {
			return vector<string>();
		};
		for (auto &item : made) {
			if (entry.unstated.count(item.step)) {
				continue;
			}
			add(item.statements);
			add(item.later ? item.later(nothing) : vector<string>());
		}
		return out;
	}

	void NeedCatalog() const {
		if (!store->catalog || store->catalog->FunctionMode()) {
			throw BinderException("acl admin: a policy is loaded into a policy catalog - run acl_use_db() first");
		}
	}

	void Read(const string &document, const string &query, bool sets) {
		NeedCatalog();
		DocumentReader reader(items, files, refused, sets);
		if (query.empty()) {
			reader.Read(document);
		} else {
			ReadQuery(reader, query);
		}
		Compile();
	}

	void Judge(const std::function<void()> &attempt_it) {
		// the refusals of the document itself stand whatever the policy holds; the rest is judged beside them
		auto unread = refused.size();
		for (idx_t attempt = 1;; attempt++) {
			refused.resize(unread);
			try {
				attempt_it();
				return;
			} catch (PolicyMoved &) {
				if (attempt == ATTEMPTS) {
					throw TransactionException("acl admin: other writes changed the policy each of the %s times the "
					                           "load was judged - nothing is written, load it again",
					                           std::to_string(ATTEMPTS));
				}
			}
		}
	}

	static constexpr idx_t ATTEMPTS = 5;
	static constexpr idx_t SHOWN = 10;

	//! The query's rows as entries: a row of one JSON or text column is a document, any other row an entry whose
	//! fields are the columns
	void ReadQuery(DocumentReader &reader, const string &query) {
		Texts(query, "LOAD POLICY", [&](const string &text) { reader.Read(text); });
	}
	void Texts(const string &query, const string &what, const std::function<void(const string &)> &read) {
		Connection con(db);
		auto described = con.Query("DESCRIBE (" + query + "\n)");
		if (described->HasError()) {
			described->ThrowError("acl admin: " + what + "'s query: ");
		}
		ResultRows columns(*described);
		bool texts = columns.Count() == 1 &&
		             (columns.GetValue(1, 0).ToString() == "JSON" || columns.GetValue(1, 0).ToString() == "VARCHAR");
		auto name = Ident(columns.Count() ? columns.GetValue(0, 0).ToString() : string("entry"));
		auto result = con.Query("SELECT CAST(" + string(texts ? "q." + name : "to_json(q)") + " AS VARCHAR) FROM (" +
		                        query + "\n) AS q");
		if (result->HasError()) {
			result->ThrowError("acl admin: " + what + "'s query: ");
		}
		ResultRows rows(*result);
		for (idx_t row = 0; row < rows.Count(); row++) {
			auto text = rows.GetValue(0, row);
			if (!text.IsNull()) {
				read(text.ToString());
			}
		}
	}

	//! Statements as the management rules read them; `places` - where each starts
	vector<unique_ptr<SQLStatement>> ReadStatements(const string &sql, optional_ptr<BatchPlaces> places = nullptr) {
		AclParseGuard guard;
		return ParseMgmtBatch(sql, string(), *store->grammar, ParserOptions::Builtin(), places);
	}
	unique_ptr<SQLStatement> ReadOne(const string &sql) {
		auto statements = ReadStatements(sql);
		if (statements.size() != 1) {
			throw InvalidInputException("it reads as %s statements, not one", std::to_string(statements.size()));
		}
		return std::move(statements[0]);
	}

	//! Every entry's and every file's statements read and put in their order; two that say one thing are refused
	void Compile() {
		//! per item, what it says: the thing's key and the part of it
		struct Said {
			Item item;
			vector<string> keys;
			bool part = false; // of a thing another statement makes
		};
		vector<Said> all;
		for (auto &item : items) {
			Said said;
			said.item = std::move(item);
			auto &own = said.item;
			if (own.thing.space.empty()) {
				own.thing = NamedThing(own.step, own.name, own.role);
			}
			try {
				for (auto &sql : own.statements) {
					own.compiled.push_back(ReadOne(sql));
					auto described = DescribeFileStatement(*own.compiled.back());
					said.keys.push_back(described.Key() + "\x1f" + described.facet);
					own.said.insert(described.facet);
					own.thing = std::move(described);
				}
				for (auto &facet : own.facets) {
					said.keys.push_back(own.thing.Key() + "\x1f" + facet);
					own.said.insert(facet);
				}
			} catch (std::exception &ex) {
				own.refused = true;
				Refuse(own, ErrorData(ex).RawMessage());
			}
			all.push_back(std::move(said));
		}
		for (auto &file : files) {
			ReadFile(file, [&](Item item, vector<string> keys, bool part) {
				Said said;
				said.item = std::move(item);
				said.keys = std::move(keys);
				said.part = part;
				all.push_back(std::move(said));
			});
		}
		std::stable_sort(all.begin(), all.end(), [](const Said &a, const Said &b) {
			return a.item.step != b.item.step ? a.item.step < b.item.step : a.part < b.part;
		});
		items.clear();
		std::map<string, idx_t> seen;
		for (auto &said : all) {
			auto &item = said.item;
			for (auto &key : said.keys) {
				auto at = seen.emplace(key, item.entry);
				// a file may add a category's members in more statements than one
				bool members = at.first->second == item.entry && !item.place.empty() &&
				               StringUtil::EndsWith(key, "\x1f"
				                                         "members");
				if (!at.second && !members && !item.refused) {
					item.refused = true;
					Refuse(item, at.first->second == item.entry && !item.place.empty()
					                 ? string("the file writes it twice")
					                 : "entry " + std::to_string(at.first->second) + " writes it too");
				}
			}
			items.push_back(std::move(item));
		}
	}

	//! A file of SQL: an item per statement, each with its line
	void ReadFile(const SqlFile &file, const std::function<void(Item, vector<string>, bool)> &add) {
		idx_t counted = 0, lines = 1; // the statements come in the file's order: its lines are counted once
		auto place = [&](const optional_idx &offset) {
			if (!offset.IsValid()) {
				return file.file;
			}
			for (; counted < offset.GetIndex() && counted < file.sql.size(); counted++) {
				lines += file.sql[counted] == '\n' ? 1 : 0;
			}
			return (file.file.empty() ? "line " : file.file + ":") + std::to_string(lines);
		};
		auto refuse = [&](Item &item, const optional_idx &offset, std::exception &ex) {
			item.entry = file.entry;
			item.set = file.set;
			item.kind = item.kind.empty() ? "sql" : item.kind;
			item.place = place(offset);
			item.line = lines;
			Refuse(item, ErrorData(ex).RawMessage());
		};
		BatchPlaces places;
		vector<unique_ptr<SQLStatement>> statements;
		try {
			statements = ReadStatements(file.sql, places);
		} catch (std::exception &ex) {
			Item item;
			refuse(item, places.refused, ex);
			return;
		}
		std::set<string> categories;
		for (idx_t i = 0; i < statements.size(); i++) {
			Item item;
			try {
				auto thing = DescribeFileStatement(*statements[i]);
				item.entry = file.entry;
				item.set = file.set;
				item.step = thing.step;
				item.kind = thing.kind;
				item.name = thing.name;
				item.role = thing.role;
				item.place = place(places.starts[i]);
				item.line = lines;
				item.defines_role = thing.step == Step::ROLE || thing.DefinesRole();
				item.thing = thing;
				item.said.insert(thing.facet);
				vector<string> keys {thing.Key() + "\x1f" + thing.facet};
				if (thing.step == Step::CATEGORY && thing.facet == "members" && categories.insert(thing.name).second) {
					auto category = thing.name;
					item.before = [category](const ReadCopy &read) {
						return DropMembers(read, category);
					};
				}
				if (thing.facet.empty()) {
					Recreated(item, *statements[i], keys);
				}
				item.compiled.insert(item.compiled.begin(), std::move(statements[i]));
				add(std::move(item), std::move(keys), !thing.facet.empty());
			} catch (std::exception &ex) {
				refuse(item, places.starts[i], ex);
			}
		}
	}

	//! A CREATE of a file that says no comment keeps the one that stands, as a JSON entry's does (spec 234)
	void Recreated(Item &item, SQLStatement &statement, vector<string> &keys) {
		auto comment = StatedComment(statement);
		auto set = [&](const string &words) {
			return "COMMENT ON VIRTUAL " + words + SqlName(item.name, "an object");
		};
		string catalog, object;
		if (item.step > Step::CATALOG && item.step <= Step::REFERENCE) {
			NamePath::SplitHeadKey(item.name, catalog, object);
		}
		auto of_object = "\"vcat\" = " + Lit(catalog) + " AND \"vname\" = " + Lit(object);
		if (!comment.empty()) {
			if (item.step == Step::CATALOG) { // the CREATE does nothing to one that stands
				item.compiled.push_back(ReadOne("ALTER VIRTUAL CATALOG " + SqlName(item.name, "a catalog") +
				                                " SET COMMENT " + Lit(comment)));
				keys.push_back(item.thing.Key() + "\x1f" + "comment");
			}
		} else if (item.step == Step::CATEGORY) {
			KeepHeldComment(item, "ALTER FUNCTION CATEGORY " + Ident(item.name) + " SET COMMENT ",
			                "function_categories", "\"category\" = " + Lit(item.name));
		} else if (item.step == Step::GROUP) {
			KeepHeldComment(item, "ALTER RESOURCE GROUP " + Ident(item.name) + " SET COMMENT ", "resource_groups",
			                "\"group\" = " + Lit(item.name));
		} else if (item.step == Step::REFERENCE) {
			KeepHeldComment(item, set("REFERENCE ") + " IS ", "references",
			                "\"vcat\" = " + Lit(catalog) + " AND \"name\" = " + Lit(object));
		} else if (item.step == Step::SCALAR_FUNCTION) {
			KeepHeldComment(item, set("SCALAR ") + " IS ", "functions", of_object + " AND \"kind\" = 'scalar'");
		} else if (item.step == Step::TABLE_FUNCTION) {
			KeepHeldComment(item, set("TABLE FUNCTION ") + " IS ", "functions", of_object + " AND \"kind\" = 'table'");
		}
		if (item.step == Step::TABLE_FUNCTION) {
			KeepHeldColumnComments(item, set("TABLE FUNCTION ") + " COLUMN ", of_object + " AND \"kind\" = 'table'",
			                       {});
		}
	}

	void Refuse(const Item &item, const string &why) {
		LoadRow row;
		row.entry = item.entry;
		row.set = item.set;
		row.kind = item.kind;
		row.name = item.name;
		row.role = item.role;
		row.outcome = "refused";
		row.line = item.line;
		row.message = item.place.empty() ? why : item.place + ": " + why;
		refused.push_back(std::move(row));
	}

	//! One statement as the parser override runs a principal's: judged, run. `set`: the one whose files it is of
	void Execute(Connection &con, PolicyStore &copy, unique_ptr<SQLStatement> statement,
	             optional_ptr<const PolicySet> set) {
		vector<unique_ptr<SQLStatement>> statements;
		statements.push_back(std::move(statement));
		// administration as the node's policy holds it: nothing a load writes says who may load
		if (set && set->by_right) {
			AuthorizeSetCall(*statements[0], rights, set->parts.count("scripts") > 0);
		} else {
			AuthorizeMgmt(statements, rights);
		}
		AuthorizeRoleTargets(statements, rights, copy);
		WakeLazySourcesForCalls(statements, copy);
		QualifyBodies(statements, copy);
		// spec 264: what the author may call is the node's policy, never what the same document grants - but to who may
		// grant it by a statement of its own
		AuthorizeBodies(statements, rights, rights.Policy() ? copy : *store, principal);
		AuthorizeSources(statements, rights, copy);
		auto result = con.Query(std::move(statements[0]));
		if (result->HasError()) {
			result->ThrowError();
		}
	}

	//! At each attempt: the write that had the load judged again may have taken them away
	void ReadRights() {
		if (has_principal) {
			rights = store->AdminRightsOf(principal);
		} else {
			rights.passthrough = true; // the operator's own connection, or the anonymous administrator
			rights.unrestricted_manage = true;
		}
	}

	//! The entries run on the copy, one by one; `skip` those a set may not hold. `then` runs beside them, last
	void RunItems(PolicyWorkingCopy &working, const PolicySets &sets, const std::set<idx_t> &skip,
	              const std::function<void(Connection &)> &then) {
		Connection con(db);
		auto state = make_shared_ptr<WorkingCopyState>();
		state->store = working.Shared();
		state->has_principal = has_principal;
		state->principal = principal;
		con.context->registered_state->Insert(WorkingCopyState::KEY, state);
		ReadCopy read = [&](const CopyRows &rows) {
			return working.Read(rows);
		};
		auto run_item = [&](Item &item) {
			if (context.IsInterrupted()) {
				throw InterruptException(); // minutes for a big document: a cancelled load stops here
			}
			auto of = sets.find(item.set);
			optional_ptr<const PolicySet> set;
			if (of != sets.end()) {
				set = &of->second;
			}
			try {
				bool of_role = item.defines_role;
				auto refuse_administering = [&]() {
					if (of_role && working.Administers(item.role.empty() ? item.name : item.role)) {
						throw BinderException("the role holds administration, and who administers is not a file's to "
						                      "say");
					}
				};
				bool told = rights.Policy() || (set && set->by_right);
				if (told) {
					refuse_administering();
				}
				auto run = [&](const vector<string> &made) {
					for (auto &sql : made) {
						Execute(con, working.Copy(), ReadOne(sql), set);
					}
				};
				auto kept = item.keep ? item.keep(read) : vector<string>();
				run(item.before ? item.before(read) : vector<string>());
				for (auto &statement : item.compiled) {
					Execute(con, working.Copy(), statement->Copy(), set); // judging rewrites it, and it may run again
				}
				run(kept);
				run(item.later ? item.later(read) : vector<string>());
				if (!told) {
					refuse_administering(); // spec 264: said to who may write the role, after its statements are judged
				}
			} catch (std::exception &ex) {
				return ErrorData(ex).RawMessage();
			}
			return string();
		};
		// a source may load through one a later line states: held, and run again while any of them goes
		vector<std::pair<idx_t, string>> held;
		auto run_held = [&]() {
			for (bool moved = true; moved && !held.empty();) {
				vector<std::pair<idx_t, string>> still;
				for (auto &source : held) {
					auto why = run_item(items[source.first]);
					if (!why.empty()) {
						still.emplace_back(source.first, std::move(why));
					}
				}
				moved = still.size() < held.size();
				held = std::move(still);
			}
			for (auto &source : held) {
				Refuse(items[source.first], source.second);
			}
			held.clear();
		};
		for (idx_t at = 0; at < items.size(); at++) {
			auto &item = items[at];
			if (item.refused || skip.count(at)) {
				continue;
			}
			bool source = item.thing.space == "source";
			if (!source) {
				run_held();
			}
			auto why = run_item(item);
			if (why.empty()) {
				continue;
			}
			if (source) {
				held.emplace_back(at, std::move(why));
			} else {
				Refuse(item, why);
			}
		}
		run_held();
		if (then) {
			then(con);
		}
		con.context->registered_state->Remove(WorkingCopyState::KEY);
	}

	//! The objects a sync takes away: true - a relation, false - a function
	using Dropped = std::map<std::pair<string, string>, bool>;

	//! The difference into the policy: one version
	int64_t WriteDifference(PolicyWorkingCopy &working, const vector<CatalogBackend::PolicyChange> &changes,
	                        bool everything, const Dropped &dropped = {}, const LoadFootprint &footprint = {}) {
		if (changes.size() > acl_detail::DECLARED_CHANGES_MAX) {
			everything = true;
		}
		auto profile = working.ProfileItems();
		if (!profile.empty() && store->node_traits.profile_prepare) {
			store->node_traits.profile_prepare(profile);
		}
		auto version = working.Write(everything ? vector<CatalogBackend::PolicyChange>() : changes, footprint);
		for (auto &change : changes) {
			if (change.kind == "object" && !dropped.count({change.vcat, change.vname})) {
				store->NoteDefinitionLineage(change.vcat, change.vname, "CREATE");
			}
		}
		for (auto &gone : dropped) {
			if (gone.second) {
				store->NoteDefinitionLineage(gone.first.first, gone.first.second, "DROP");
			} else {
				store->NoteFunctionLineage(gone.first.first, gone.first.second, "DROP");
			}
		}
		for (auto &object : working.Granted()) {
			if (!dropped.count(object)) {
				store->NoteGrantLineage(object.first, object.second); // spec 107
			}
		}
		return version;
	}

	//! A grant on an object reads that object, its catalog's schemas and functions, and the role's own rows; its
	//! expressions are bound against the source. Anything else may read any of the policy
	LoadFootprint Footprint() const {
		LoadFootprint out;
		for (auto &role : principal.roles) {
			out.roles.insert(KeyFold(role));
		}
		for (auto &item : items) {
			if (item.step != Step::GRANT_OBJECT) {
				return {};
			}
			string catalog, object;
			NamePath::SplitHeadKey(item.thing.name, catalog, object);
			out.catalogs.insert(KeyFold(catalog));
			out.objects.insert(KeyFold(item.thing.name));
			out.roles.insert(KeyFold(item.thing.role));
		}
		out.known = true;
		return out;
	}

	vector<LoadRow> Attempt() {
		PolicyWorkingCopy working(db, *store);
		ReadRights();
		RunItems(working, {}, {}, nullptr);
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
			row.message += Uncommented(working);
			return {row};
		}
		auto version = WriteDifference(working, changes, everything, {}, Footprint());
		row.outcome = "written";
		row.message += ", policy version " + std::to_string(version);
		return {row};
	}

	//! The sets asked for, as the policy holds them, and how the caller may write them; an entry's `set` as it is
	//! spelled
	PolicySets RequestedSets(PolicyWorkingCopy &working, const SetRequest &request) {
		std::set<string> asked;
		if (request.several) {
			for (auto &item : items) {
				asked.insert(item.set);
			}
		} else {
			asked.insert(request.set);
		}
		PolicySets sets;
		std::map<string, string> spelled;
		for (auto &name : asked) {
			PolicySet set;
			if (!working.ReadSet(name, set)) {
				throw BinderException("acl admin: policy set \"%s\" does not exist - CREATE POLICY SET says what its "
				                      "files may hold",
				                      name);
			}
			// spec 264: a set is read by the policy bundle, by a right to it, and by who administers a catalog
			if (!rights.Policy() && !rights.PolicySetRight(set.name, false) && rights.catalogs.empty()) {
				throw BinderException(
				    "acl admin: the policy set \"%s\" is planned and synced by the policy bundle, by a "
				    "right to it, or by an administrator of a catalog",
				    set.name);
			}
			if (!check && !Keeps(set)) {
				// spec 280: what a set wrote is its own, and the next sync of who keeps it would find more there
				throw BinderException(
				    "acl admin: the policy set \"%s\" is synced by the policy bundle or by a right to "
				    "SYNC it - an administrator of a catalog may plan it",
				    set.name);
			}
			if (!set.repository.empty() && !request.repository.empty() && set.repository != request.repository) {
				throw BinderException(
				    "acl admin: policy set \"%s\" is kept in the repository \"%s\", not \"%s\" - ALTER "
				    "POLICY SET … SET REPOSITORY moves it",
				    set.name, set.repository, request.repository);
			}
			// the policy bundle needs no right to a set; without one, each statement needs its own
			set.by_right = !rights.Policy() && rights.PolicySetRight(set.name, !check);
			spelled[name] = set.name;
			sets.emplace(set.name, std::move(set));
		}
		for (auto &item : items) {
			item.set = request.several ? spelled[item.set] : sets.begin()->first;
		}
		return sets;
	}

	bool AdministersCatalog(const string &vcat) const {
		for (auto &catalog : rights.catalogs) {
			if (NamePath::KeyEquals(catalog, vcat)) {
				return true;
			}
		}
		return false;
	}

	//! The caller may say what the set is of: its repository, what it holds no more (a plan writes neither)
	bool Keeps(const PolicySet &set) const {
		return rights.Policy() || rights.PolicySetRight(set.name, !check);
	}

	//! What a set wrote and its files no longer state, taken away on the copy
	void RemoveUnnamed(PolicyWorkingCopy &working, Connection &con, const PolicySets &sets, const NamedThings &named,
	                   std::set<string> &removed, Dropped &dropped) {
		std::set<string> none;
		for (auto &item : items) {
			if (item.StatesNone()) {
				none.insert(item.thing.Key()); // the entry took it away itself
			}
		}
		// a source another loads through is held until that one is gone: again, while any of them goes
		auto rest = working.Unnamed(sets, named);
		while (!rest.empty()) {
			vector<UnnamedThing> held;
			vector<LoadRow> why_held;
			for (auto &gone : rest) {
				auto why = RemoveOne(working, con, sets.at(gone.set), gone, none.count(gone.key) > 0, removed, dropped);
				if (why.empty()) {
					continue;
				}
				LoadRow row;
				row.kind = gone.thing.space;
				row.name =
				    gone.thing.vcat.empty() ? gone.thing.vname : NamePath::JoinKeys(gone.thing.vcat, gone.thing.vname);
				row.role = gone.thing.role;
				if (!Keeps(sets.at(gone.set)) && !AdministersCatalog(gone.thing.vcat)) {
					// spec 264: not the caller's - an object of another catalog is named, whose grant or role it is not
					row.role = string();
					row.name = gone.thing.vcat.empty() ? string() : row.name;
				}
				row.set = gone.set;
				row.message = "the files no longer hold it, and it is not removed: " + why;
				if (gone.thing.space == "source") {
					held.push_back(gone);
					why_held.push_back(std::move(row));
				} else {
					refused.push_back(std::move(row));
				}
			}
			if (held.size() == rest.size()) {
				for (auto &row : why_held) {
					refused.push_back(std::move(row));
				}
				return;
			}
			rest = std::move(held);
		}
	}

	//! One of them; '' when it is gone, or released. `none`: an entry took it away itself
	string RemoveOne(PolicyWorkingCopy &working, Connection &con, const PolicySet &set, const UnnamedThing &gone,
	                 bool none, std::set<string> &removed, Dropped &dropped) {
		auto &thing = gone.thing;
		string why;
		if (!set.Holds(thing.space, gone.id, thing.role, why)) {
			// released (PlanOf) - by who keeps the set (spec 264)
			return Keeps(set) ? string()
			                  : "it is outside what the set may hold now, and the set is not the caller's to "
			                    "release it from";
		}
		try {
			auto role = thing.space == "role" ? thing.vname : thing.role;
			auto refuse_administering = [&]() {
				if (thing.space.find("grant") == string::npos && !role.empty() && working.Administers(role)) {
					throw BinderException("the role holds administration, and who administers is not a file's to say");
				}
			};
			if (Keeps(set)) {
				refuse_administering();
			}
			if (!none) {
				Execute(con, working.Copy(), ReadOne(RemovalOf(thing)), set);
			}
			if (!Keeps(set)) {
				refuse_administering(); // spec 264: after the removal itself is judged
			}
		} catch (std::exception &ex) {
			return ErrorData(ex).RawMessage();
		}
		removed.insert(gone.key);
		if (thing.space == "relation" || StringUtil::EndsWith(thing.space, "_function")) {
			dropped[{thing.vcat, thing.vname}] = thing.space == "relation";
		}
		return string();
	}

	//! spec 239: the files of a set, or of several. What they state is written, what the sets wrote and they no longer
	//! state is taken away, and nothing else changes: a line of the plan for each thing
	vector<PlanRow> SetAttempt(const SetRequest &request) {
		PolicyWorkingCopy working(db, *store);
		ReadRights();
		auto sets = RequestedSets(working, request);
		NamedThings named;
		for (auto &item : items) {
			if (!item.refused && item.States()) {
				named[item.thing.Key()] = item.set;
			}
		}
		std::set<idx_t> skip;
		for (idx_t at = 0; at < items.size(); at++) {
			auto why = items[at].refused ? string() : NotTheSets(sets.at(items[at].set), items[at], named);
			if (!why.empty()) {
				Refuse(items[at], why);
				skip.insert(at);
			}
		}
		working.TakeFacts(false);
		std::set<string> removed;
		Dropped dropped;
		RunItems(working, sets, skip, [&](Connection &con) {
			if (refused.empty()) { // else what the files hold is not known: nothing is found gone by them
				RemoveUnnamed(working, con, sets, named, removed, dropped);
			}
		});
		vector<PlanRow> plan;
		if (refused.empty()) {
			working.TakeFacts(true);
			plan = working.PlanOf(sets, named, removed);
		}
		std::map<string, idx_t> actions;
		for (auto &line : plan) {
			actions[line.action]++;
		}
		if (!refused.empty() || actions.count("refused")) {
			return RefusedPlan(plan);
		}
		working.KeepSets(sets, named, request.repository);
		PlanRow last;
		if (plan.empty()) {
			last.action = "unchanged";
			last.note = "the policy holds what the files say";
			if (check || !working.Compare()) {
				return {last};
			}
		} else {
			vector<string> counts;
			for (auto action : {"create", "change", "adopt", "remove", "release"}) {
				if (actions.count(action)) {
					counts.push_back(std::to_string(actions[action]) + " to " + action);
				}
			}
			last.note = StringUtil::Join(counts, ", ");
			auto id = PlanId(working, sets, request.several, plan);
			if (check) {
				HideScripts(sets, plan);
				last.action = "plan";
				last.name = id;
				plan.push_back(std::move(last));
				return plan;
			}
			auto words = request.several ? "PLAN POLICY SETS" : "PLAN POLICY SET";
			if (!request.plan.empty() && request.plan != id) {
				throw InvalidInputException(
				    "acl admin: nothing is written - the plan \"%s\" is not what the sync would do "
				    "now (%s): the files or the policy changed. %s shows it, its id "
				    "is %s",
				    request.plan, last.note, words, id);
			}
			if (request.plan.empty() && actions.count("remove")) {
				throw InvalidInputException(
				    "acl admin: nothing is written - the sync would remove %s of the policy: see "
				    "it with %s, and sync with PLAN '%s'",
				    std::to_string(actions["remove"]), words, id);
			}
			if (!working.Compare()) {
				throw InternalException("acl: a policy set's plan has lines and no difference");
			}
		}
		bool everything;
		auto changes = working.Changes(everything);
		auto version = WriteDifference(working, changes, everything, dropped);
		last.action = plan.empty() ? "unchanged" : "synced";
		last.name = plan.empty() ? "" : "policy version " + std::to_string(version);
		plan.push_back(std::move(last));
		return plan;
	}

	//! A script may name what the node reaches: its text is the policy bundle's to read, and who syncs the set wrote it
	void HideScripts(const PolicySets &sets, vector<PlanRow> &plan) const {
		for (auto &line : plan) {
			if (rights.Policy() || !StringUtil::EndsWith(line.kind, "_script") ||
			    rights.PolicySetRight(line.set, true)) {
				continue;
			}
			line.before = line.before.empty() ? "" : "(a script)";
			line.after = line.after.empty() ? "" : "(a script)";
		}
	}

	//! Why the set may not hold an entry, '' when it may
	static string NotTheSets(const PolicySet &set, const Item &item, const NamedThings &named) {
		string why;
		if (!set.Holds(item.thing.space, item.thing.id, item.thing.role, why)) {
			return why;
		}
		if (!item.States() && !named.count(item.thing.Key()) && !item.compiled.empty()) {
			return "the files say a part of it, and not the thing itself";
		}
		return string();
	}

	//! What was seen, in one short text: the sync of a plan does the same, or nothing
	static string PlanId(PolicyWorkingCopy &working, const PolicySets &sets, bool several,
	                     const vector<PlanRow> &plan) {
		string text = "1";
		for (auto &set : sets) {
			text += "\x1e" + set.first;
		}
		for (auto &line : plan) {
			text += several ? "\x1f" + line.set : string();
			for (auto part :
			     {&line.action, &line.kind, &line.catalog, &line.name, &line.role, &line.before, &line.after}) {
				text += "\x1f" + *part;
			}
			text += "\x1e";
		}
		return working.Ask("SELECT substr(sha256(" + Lit(text) + "), 1, 16)");
	}

	//! A plan answers its refusals alone; a sync that wrote nothing is an error
	vector<PlanRow> RefusedPlan(const vector<PlanRow> &plan) {
		for (auto &line : plan) {
			if (line.action == "refused") {
				LoadRow row;
				row.kind = line.kind;
				row.name = line.catalog.empty() ? line.name
				           : line.name.empty()  ? line.catalog
				                                : NamePath::JoinKeys(line.catalog, line.name);
				row.role = line.role;
				row.message = line.note;
				row.set = line.set;
				refused.push_back(std::move(row));
			}
		}
		vector<PlanRow> out;
		for (auto &row : Refused()) {
			PlanRow line;
			line.action = "refused";
			line.set = row.set;
			line.kind = row.kind;
			line.name = row.name;
			line.role = row.role;
			line.note = row.message;
			out.push_back(std::move(line));
		}
		return out;
	}

	//! A check answers every refusal; a load that wrote nothing is an error, never an answer nobody reads
	vector<LoadRow> Refused() {
		auto place = [](const LoadRow &row) {
			return std::make_pair(row.entry.IsValid() ? row.entry.GetIndex() : NumericLimits<idx_t>::Maximum(),
			                      row.line);
		};
		std::stable_sort(refused.begin(), refused.end(),
		                 [&](const LoadRow &a, const LoadRow &b) { return place(a) < place(b); });
		if (check) {
			return refused;
		}
		string text;
		for (idx_t i = 0; i < refused.size() && i < SHOWN; i++) {
			auto &row = refused[i];
			text += "\n  " + (row.entry.IsValid() ? "entry " + std::to_string(row.entry.GetIndex()) + ", " : string()) +
			        row.kind + (row.name.empty() ? "" : " " + row.name) +
			        (row.role.empty() ? "" : " to role " + row.role) + ": " + row.message;
		}
		throw InvalidInputException(
		    "acl admin: nothing is written, %s refused%s%s", std::to_string(refused.size()), text,
		    refused.size() > SHOWN ? "\n  … CHECK POLICY LOAD, or PLAN POLICY SET, answers them all" : "");
	}

	//! How many of the document's objects and of their columns the policy describes none of (spec 234): a note of a
	//! check. By the policy's own rows - a source's comment is not asked for, its columns no less
	string Uncommented(PolicyWorkingCopy &working) {
		vector<string> names;
		for (auto &item : items) {
			if (item.step == Step::TABLE || item.step == Step::VIEW || item.step == Step::TABLE_FUNCTION ||
			    item.step == Step::SCALAR_FUNCTION) {
				names.push_back(Lit(KeyFold(item.name)));
			}
		}
		if (names.empty()) {
			return string();
		}
		auto named = KeyFoldSql("\"vcat\" || '.' || \"vname\"") + " IN (" + StringUtil::Join(names, ", ") + ")";
		auto without = named + " AND coalesce(\"comment\", '') = ''";
		auto objects = working.Read({"\"vname\"", "relations", without}).size() +
		               working.Read({"\"vname\"", "functions", without}).size();
		auto columns = working.Read({"\"name\"", "object_columns", without}).size();
		if (objects + columns == 0) {
			return string();
		}
		return "; without a comment in the policy: " + std::to_string(objects) + " of its objects, " +
		       std::to_string(columns) + " of their listed columns";
	}

	static string Counted(const vector<CatalogBackend::PolicyChange> &changes, bool everything) {
		if (everything) {
			return "changes of the policy";
		}
		std::map<string, std::set<string>> names;
		for (auto &change : changes) {
			if (change.kind == "set") {
				continue;
			}
			if (change.kind == "function_grants") {
				// a role's grants of functions are the role's; the categories have no name of their own in the log
				names[change.vname.empty() ? "set of function categories" : "role"].insert(change.vname);
			} else if (change.kind != "function" || !change.vname.empty()) {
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
	vector<SqlFile> files;
	vector<LoadRow> refused;
};

//===--------------------------------------------------------------------===//
// acl_load_policy / acl_check_policy_load
//===--------------------------------------------------------------------===//

struct LoadInfo : TableFunctionInfo {
	LoadInfo(shared_ptr<PolicyStore> store_p, bool check_p, bool several_p = false)
	    : store(std::move(store_p)), check(check_p), several(several_p) {
	}
	shared_ptr<PolicyStore> store;
	bool check;
	//! of several policy sets
	bool several;
};

struct LoadBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
	bool check = false;
	string document;
	string query;
	bool judged = false;
	SetRequest request;
	bool of_set = false;
};

struct LoadState : GlobalTableFunctionState {
	vector<LoadRow> rows;
	vector<PlanRow> plan;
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
	bind->judged = input.inputs.size() > 2 && input.inputs[2].type() == LogicalType::BOOLEAN &&
	               !input.inputs[2].IsNull() && input.inputs[2].GetValue<bool>();
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> LoadInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<LoadBindData>();
	auto state = make_uniq<LoadState>();
	PolicyLoad load(context, bind.store, bind.judged, bind.check);
	if (bind.of_set) {
		state->plan = load.RunSet(bind.document, bind.query, bind.request);
	} else {
		state->rows = load.Run(bind.document, bind.query);
	}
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

//! acl_plan_policy_set / acl_sync_policy_set(document, query, set[, repository[, plan[, empty[, judged]]]]), and
//! acl_plan_policy_sets / acl_sync_policy_sets(document[, query[, repository[, plan[, judged]]]]): an entry says its
//! set
unique_ptr<FunctionData> SetBind(ClientContext &context, TableFunctionBindInput &input, vector<LogicalType> &types,
                                 vector<Identifier> &names) {
	auto result = LoadBind(context, input, types, names);
	auto &bind = result->Cast<LoadBindData>();
	names.clear();
	bool several = input.info->Cast<LoadInfo>().several;
	if (several) {
		names.emplace_back("set");
	}
	for (auto name : {"action", "kind", "catalog", "name", "role", "before", "after", "note"}) {
		names.emplace_back(name);
	}
	types = vector<LogicalType>(names.size(), LogicalType::VARCHAR);
	auto text = [&](idx_t index) {
		return index < input.inputs.size() && !input.inputs[index].IsNull() ? input.inputs[index].ToString() : string();
	};
	bind.of_set = true;
	bind.request.several = several;
	bind.request.set = several ? string() : text(2);
	bind.request.repository = text(several ? 2 : 3);
	bind.request.plan = text(several ? 3 : 4);
	bind.request.empty = !several && text(5) == "true";
	bind.judged = text(several ? 4 : 6) == "true";
	return result;
}

void SetScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<LoadState>();
	bool several = data.bind_data->Cast<LoadBindData>().request.several;
	idx_t count = 0;
	while (state.next < state.plan.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.plan[state.next++];
		idx_t column = 0;
		if (several) {
			output.data[column++].SetValue(count, row.set.empty() ? Value(LogicalType::VARCHAR) : Value(row.set));
		}
		for (auto part :
		     {&row.action, &row.kind, &row.catalog, &row.name, &row.role, &row.before, &row.after, &row.note}) {
			output.data[column++].SetValue(count, part->empty() ? Value(LogicalType::VARCHAR) : Value(*part));
		}
		count++;
	}
	output.SetChildCardinality(count);
}

//===--------------------------------------------------------------------===//
// acl_export_policy
//===--------------------------------------------------------------------===//

struct ExportBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
	string set;
	string catalog;
	bool sql = false;
	bool judged = false;
};

struct ExportState : GlobalTableFunctionState {
	vector<ExportEntry> rows;
	idx_t next = 0;
	bool sql = false;
};

//! acl_export_policy([set[, catalog[, form[, judged]]]]): `form` is json (or '') or sql
unique_ptr<FunctionData> ExportBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                    vector<Identifier> &names) {
	for (auto name : {"file", "kind", "catalog", "name", "role", "entry", "note"}) {
		names.emplace_back(name);
	}
	types = vector<LogicalType>(names.size(), LogicalType::VARCHAR);
	auto text = [&](idx_t index) {
		return index < input.inputs.size() && !input.inputs[index].IsNull() ? input.inputs[index].ToString() : string();
	};
	auto bind = make_uniq<ExportBindData>();
	bind->store = input.info->Cast<LoadInfo>().store;
	bind->set = text(0);
	bind->catalog = text(1);
	auto form = StringUtil::Lower(text(2));
	if (!form.empty() && form != "json" && form != "sql") {
		throw InvalidInputException("acl admin: a policy is exported as json or sql, not \"%s\"", form);
	}
	if (!bind->set.empty() && !bind->catalog.empty()) {
		throw InvalidInputException("acl admin: a policy is exported by a set or by a catalog, not both");
	}
	bind->sql = form == "sql";
	bind->judged = text(3) == "true";
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> ExportInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<ExportBindData>();
	auto state = make_uniq<ExportState>();
	state->sql = bind.sql;
	state->rows = PolicyLoad(context, bind.store, bind.judged, true).RunExport(bind.set, bind.catalog, bind.sql);
	return std::move(state);
}

void ExportScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<ExportState>();
	idx_t count = 0;
	while (state.next < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.rows[state.next++];
		auto file = row.file + (state.sql ? ".sql" : ".json");
		idx_t column = 0;
		for (auto part :
		     {&file, &row.kind, &row.catalog, &row.name, &row.role, state.sql ? &row.sql : &row.json, &row.note}) {
			output.data[column++].SetValue(count, part->empty() ? Value(LogicalType::VARCHAR) : Value(*part));
		}
		count++;
	}
	output.SetChildCardinality(count);
}

//===--------------------------------------------------------------------===//
// acl_backup_policy, acl_restore_policy
//===--------------------------------------------------------------------===//

struct BackupBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
	string document;
	string query;
};

struct BackupState : GlobalTableFunctionState {
	vector<string> lines;
	vector<std::pair<string, idx_t>> tables;
	idx_t next = 0;
};

//! acl_backup_policy(): the lines
unique_ptr<FunctionData> BackupBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                    vector<Identifier> &names) {
	names.emplace_back("entry");
	types = {LogicalType::VARCHAR};
	auto bind = make_uniq<BackupBindData>();
	bind->store = input.info->Cast<LoadInfo>().store;
	return std::move(bind);
}

//! acl_restore_policy(document[, query]): how many rows of each table
unique_ptr<FunctionData> RestoreBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                     vector<Identifier> &names) {
	names.emplace_back("table");
	names.emplace_back("rows");
	types = {LogicalType::VARCHAR, LogicalType::BIGINT};
	auto bind = make_uniq<BackupBindData>();
	bind->store = input.info->Cast<LoadInfo>().store;
	bind->document = input.inputs[0].IsNull() ? string() : input.inputs[0].ToString();
	bind->query = input.inputs.size() < 2 || input.inputs[1].IsNull() ? string() : input.inputs[1].ToString();
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> BackupInit(ClientContext &context, TableFunctionInitInput &input) {
	auto state = make_uniq<BackupState>();
	state->lines = PolicyLoad(context, input.bind_data->Cast<BackupBindData>().store, false, true).RunBackup();
	return std::move(state);
}

unique_ptr<GlobalTableFunctionState> RestoreInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<BackupBindData>();
	auto state = make_uniq<BackupState>();
	state->tables = PolicyLoad(context, bind.store, false, false).RunRestore(bind.document, bind.query);
	return std::move(state);
}

void BackupScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<BackupState>();
	idx_t count = 0;
	while (state.next < state.lines.size() && count < STANDARD_VECTOR_SIZE) {
		output.data[0].SetValue(count++, Value(state.lines[state.next++]));
	}
	output.SetChildCardinality(count);
}

void RestoreScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<BackupState>();
	idx_t count = 0;
	while (state.next < state.tables.size() && count < STANDARD_VECTOR_SIZE) {
		auto &table = state.tables[state.next++];
		output.data[0].SetValue(count, Value(table.first));
		output.data[1].SetValue(count++, Value::BIGINT(NumericCast<int64_t>(table.second)));
	}
	output.SetChildCardinality(count);
}

} // namespace

void RegisterAclPolicyLoad(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	const LogicalType &v = LogicalType::VARCHAR;
	TableFunction backup(Identifier("acl_backup_policy"), {}, BackupScan, BackupBind, BackupInit);
	backup.function_info = make_shared_ptr<LoadInfo>(store, true);
	loader.RegisterFunction(backup);
	TableFunctionSet restores(Identifier("acl_restore_policy"));
	for (idx_t count = 1; count <= 2; count++) {
		TableFunction function(Identifier("acl_restore_policy"), vector<LogicalType>(count, v), RestoreScan,
		                       RestoreBind, RestoreInit);
		function.function_info = make_shared_ptr<LoadInfo>(store, false);
		restores.AddFunction(function);
	}
	loader.RegisterFunction(restores);
	TableFunctionSet exports(Identifier("acl_export_policy"));
	for (idx_t count = 0; count <= 4; count++) {
		vector<LogicalType> arguments(count, v);
		if (count == 4) {
			arguments[3] = LogicalType::BOOLEAN;
		}
		TableFunction function(Identifier("acl_export_policy"), arguments, ExportScan, ExportBind, ExportInit);
		function.function_info = make_shared_ptr<LoadInfo>(store, true);
		exports.AddFunction(function);
	}
	loader.RegisterFunction(exports);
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

		Identifier of_set(check ? "acl_plan_policy_set" : "acl_sync_policy_set");
		TableFunctionSet sets(of_set);
		for (idx_t count = 3; count <= 7; count++) {
			vector<LogicalType> arguments(count, v);
			if (count == 7) {
				arguments[6] = LogicalType::BOOLEAN;
			}
			TableFunction function(of_set, arguments, SetScan, SetBind, LoadInit);
			function.function_info = make_shared_ptr<LoadInfo>(store, check);
			sets.AddFunction(function);
		}
		loader.RegisterFunction(sets);

		Identifier of_several(check ? "acl_plan_policy_sets" : "acl_sync_policy_sets");
		TableFunctionSet many(of_several);
		for (idx_t count = 1; count <= 5; count++) {
			vector<LogicalType> arguments(count, v);
			if (count == 5) {
				arguments[4] = LogicalType::BOOLEAN;
			}
			TableFunction function(of_several, arguments, SetScan, SetBind, LoadInit);
			function.function_info = make_shared_ptr<LoadInfo>(store, check, true);
			many.AddFunction(function);
		}
		loader.RegisterFunction(many);
	}
}

} // namespace acl
} // namespace duckdb
