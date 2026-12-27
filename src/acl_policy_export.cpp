// spec 239 stage 3: what the policy holds, as the entries a load reads.

#include "acl_policy_export.hpp"

#include "acl_door_common.hpp"
#include "acl_grammar_util.hpp"
#include "acl_list_items.hpp"
#include "acl_name_path.hpp"
#include "acl_policy_catalog.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/parser.hpp"

#include <algorithm>

namespace duckdb {
namespace acl {

namespace {

//! A JSON object, its fields in the order they are said
class Json {
public:
	Json &Raw(const string &name, const string &value) {
		text += (text.empty() ? "" : ", ") + JsonQuote(name) + ": " + value;
		return *this;
	}
	Json &Text(const string &name, const string &value) {
		return Raw(name, JsonQuote(value));
	}
	//! ... unless it says nothing
	Json &Said(const string &name, const string &value) {
		return value.empty() ? *this : Text(name, value);
	}
	Json &Flag(const string &name, bool value) {
		return value ? Raw(name, "true") : *this;
	}
	Json &List(const string &name, const vector<string> &items) {
		return items.empty() ? *this : Raw(name, "[" + StringUtil::Join(items, ", ") + "]");
	}
	Json &Object(const string &name, const Json &object) {
		return object.Empty() ? *this : Raw(name, object.Done());
	}
	bool Empty() const {
		return text.empty();
	}
	string Done() const {
		return "{" + text + "}";
	}

private:
	string text;
};

string Texts(const vector<string> &items) {
	vector<string> quoted;
	for (auto &item : items) {
		quoted.push_back(JsonQuote(item));
	}
	return "[" + StringUtil::Join(quoted, ", ") + "]";
}

Json Pairs(const vector<std::pair<string, string>> &pairs) {
	Json out;
	for (auto &pair : pairs) {
		out.Text(pair.first, pair.second);
	}
	return out;
}

struct Row {
	std::map<string, string> cells; // a NULL has none
	string operator[](const string &column) const {
		auto cell = cells.find(column);
		return cell == cells.end() ? string() : cell->second;
	}
	bool True(const string &column) const {
		return (*this)[column] == "true";
	}
	bool False(const string &column) const {
		return (*this)[column] == "false";
	}
};

string Joined(const vector<string> &parts) {
	return StringUtil::Join(parts, "\x1f");
}

//! The policy's tables, each read once and looked up by what its rows are of
class Tables {
public:
	explicit Tables(const ReadPolicyRows &read_p) : read(read_p) {
	}
	const vector<Row> &Of(const string &table, const vector<string> &columns, const vector<string> &values,
	                      const string &order = string()) {
		auto found = indexed.find(table);
		if (found == indexed.end()) {
			found = indexed.emplace(table, Index(table, columns, order)).first;
		}
		static const vector<Row> NONE;
		auto rows = found->second.find(Joined(values));
		return rows == found->second.end() ? NONE : rows->second;
	}
	//! ... the one row there is
	Row One(const string &table, const vector<string> &columns, const vector<string> &values) {
		auto &rows = Of(table, columns, values);
		return rows.empty() ? Row() : rows[0];
	}

private:
	std::map<string, vector<Row>> Index(const string &table, const vector<string> &columns, const string &order) {
		auto result = read(table, order);
		ResultRows rows(*result);
		std::map<string, vector<Row>> out;
		for (idx_t at = 0; at < rows.Count(); at++) {
			Row row;
			for (idx_t column = 0; column < result->ColumnCount(); column++) {
				auto value = rows.GetValue(column, at);
				if (!value.IsNull()) {
					row.cells[result->ColumnName(column).GetIdentifierName()] = value.ToString();
				}
			}
			vector<string> key;
			for (auto &column : columns) {
				key.push_back(row[column]);
			}
			out[Joined(key)].push_back(std::move(row));
		}
		return out;
	}

	const ReadPolicyRows &read;
	std::map<string, std::map<string, vector<Row>>> indexed;
};

//! A file's name out of a policy's: a part that would leave its directory or not be a name there is written with `_`
string FilePart(const string &name) {
	string out;
	for (auto c : name) {
		bool plain = StringUtil::CharacterIsAlphaNumeric(c) || c == '_' || c == '-' || c == '.' ||
		             static_cast<unsigned char>(c) >= 0x80;
		out += plain ? c : '_';
	}
	return out.empty() || out[0] == '.' ? "_" + out : out;
}
string FileOf(const string &directory, const string &key) {
	auto out = directory;
	for (auto &part : NamePath::FromKey(key).Parts()) {
		out += (out.empty() ? "" : "/") + FilePart(part);
	}
	return out;
}

class Exporter {
public:
	Exporter(const vector<HeldThing> &things_p, const ReadPolicyRows &read, const ProfileSql &profile_p)
	    : things(things_p), tables(read), profile(profile_p) {
	}

	vector<ExportEntry> Run() {
		std::set<string> of_role, of_group;
		for (auto &thing : things) {
			held.insert(thing.space + "\x1f" + thing.vname + "\x1f" + thing.role);
			if (IsRoles(thing)) {
				links[thing.role].push_back(thing);
			}
		}
		for (auto &thing : things) {
			auto &space = thing.space;
			if (IsRoles(thing)) {
				// a role's links and scripts are its own entry's
				if (of_role.insert(thing.role).second) {
					Role(thing.role);
				}
			} else if (space == "role") {
				if (of_role.insert(thing.vname).second) {
					Role(thing.vname);
				}
			} else if (space == "resource_group" || space == "session_script" || space == "user_context_script") {
				if (of_group.insert(thing.vname).second) {
					Group(thing.vname);
				}
			} else if (IsProfileSpace(space)) {
				Profile(thing);
			} else {
				Thing(thing);
			}
		}
		return std::move(out);
	}

private:
	//! It is of a role, and no grant on an object: said in the role's entry. '' is every role
	static bool IsRoles(const HeldThing &thing) {
		auto &space = thing.space;
		return space == "group_grant" || space == "category_grant" || space == "function_grant" ||
		       space == "source_grant" || space == "act_for" || space == "doors" || space == "mapping" ||
		       (!thing.role.empty() && (space == "session_script" || space == "user_context_script"));
	}
	bool Held(const string &space, const string &name, const string &role) const {
		return held.count(space + "\x1f" + name + "\x1f" + role) > 0;
	}

	ExportEntry &Add(const string &file, const string &kind, const string &name) {
		ExportEntry entry;
		entry.file = file;
		entry.kind = kind;
		entry.name = name;
		out.push_back(std::move(entry));
		return out.back();
	}

	//! `session_script` and `user_context_script` of `row`, those the export holds
	void Scripts(Json &json, const Row &row, const string &group, const string &role) {
		for (bool call : {false, true}) {
			string column = call ? "call" : "session";
			string field = call ? "user_context_script" : "session_script";
			if (row[column + "_script"].empty() || !Held(field, group, role)) {
				continue;
			}
			json.Object(field, Json().Text("sql", row[column + "_script"]).Said("on_error", row[column + "_on_error"]));
		}
	}

	static string FunctionName(const string &database, const string &schema, const string &name) {
		vector<string> parts;
		for (auto &part : {database, schema, name}) {
			if (!part.empty()) {
				parts.push_back(NamePath::QuotePart(part));
			}
		}
		return StringUtil::Join(parts, ".");
	}

	void Role(const string &role) {
		bool everyone = role.empty();
		bool stated = !everyone && Held("role", role, "");
		auto &entry =
		    Add(everyone ? "roles/everyone" : "roles/" + FilePart(role), everyone ? "everyone" : "role", role);
		Json json;
		json.Text("kind", entry.kind);
		if (!everyone) {
			json.Text("name", role);
			entry.name = role;
		}
		if (stated) {
			vector<std::pair<string, string>> claims;
			for (auto &claim : tables.Of("role_claims", {"role"}, {role}, "\"claim\"")) {
				claims.emplace_back(claim["claim"], claim["value"]);
			}
			json.Object("claims", Pairs(claims));
			json.Said("comment", tables.One("roles", {"role"}, {role})["comment"]);
		}
		Scripts(json, tables.One("roles", {"role"}, {role}), string(), role);
		vector<string> functions, sources, mappings, targets, doors;
		bool doors_stated = false;
		std::map<string, Json> groups;
		for (auto &link : links[role]) {
			auto pieces = StringUtil::Split(link.pieces, '\x1f');
			if (link.space == "category_grant" || link.space == "function_grant") {
				functions.push_back(FunctionGrant(link));
			} else if (link.space == "source_grant") {
				sources.push_back(link.vname);
			} else if (link.space == "mapping" && pieces.size() == 4) {
				mappings.push_back(Json().Text(pieces[0], pieces[1]).Text(pieces[2], pieces[3]).Done());
			} else if (link.space == "group_grant" ||
			           ((link.space == "session_script" || link.space == "user_context_script") &&
			            !link.vname.empty())) {
				if (!groups.count(link.vname)) {
					auto &group = groups[link.vname];
					group.Text("group", link.vname);
					Scripts(group, tables.One("role_resource_groups", {"role", "group"}, {role, link.vname}),
					        link.vname, role);
				}
			} else if (link.space == "act_for") {
				for (auto &row : tables.Of("role_act_for", {"role"}, {role}, "\"target\"")) {
					targets.push_back(row["target"]);
				}
			} else if (link.space == "doors") {
				doors_stated = true;
				for (auto &row : tables.Of("role_doors", {"role"}, {role}, "\"door\"")) {
					if (!row["door"].empty()) { // '' is a role with none: `[]`
						doors.push_back(row["door"]);
					}
				}
			}
		}
		// ... and `apart`, a script of the role in a group whose grant is not the export's
		vector<string> group_list, apart;
		for (auto &group : groups) {
			(Held("group_grant", group.first, role) ? group_list : apart).push_back(group.second.Done());
		}
		json.List("resource_groups", group_list).List("functions", functions);
		if (!sources.empty()) {
			json.Raw("sources", Texts(sources));
		}
		json.List("mapped_from", mappings);
		if (!targets.empty()) {
			json.Raw("act_for", Texts(targets));
		}
		if (doors_stated) {
			json.Raw("doors", Texts(doors));
		}
		entry.json = json.Done();
		if (!everyone && !stated) {
			entry.unstated.insert(PolicyStep::ROLE);
		}
		if (apart.empty()) {
			return;
		}
		auto &scripts = Add("roles/" + FilePart(role), "role", role);
		scripts.json = Json().Text("kind", "role").Text("name", role).List("resource_groups", apart).Done();
		scripts.unstated = {PolicyStep::ROLE, PolicyStep::LINK};
	}

	string FunctionGrant(const HeldThing &link) {
		Json json;
		Row row;
		if (link.space == "category_grant") {
			for (auto &grant : tables.Of("function_grants", {"role"}, {link.role})) {
				if (grant["category"] == link.vname) {
					row = grant;
				}
			}
			json.Text("category", link.vname);
		} else {
			auto pieces = StringUtil::Split(link.pieces, '\x1f');
			if (pieces.size() != 4) {
				throw InternalException("acl: a function grant of %s parts", std::to_string(pieces.size()));
			}
			for (auto &grant : tables.Of("function_grants", {"role"}, {link.role})) {
				if (grant["category"].empty() && grant["database"] == pieces[0] && grant["schema"] == pieces[1] &&
				    grant["name"] == pieces[2] && grant["kind"] == pieces[3]) {
					row = grant;
				}
			}
			json.Text("function", FunctionName(pieces[0], pieces[1], pieces[2]));
			json.Raw("table", pieces[3] == "table" ? "true" : "false");
		}
		return json.Flag("deny", row.False("allowed")).Flag("as_user", row["context"] == "user").Done();
	}

	void Group(const string &name) {
		auto &entry = Add("resource_groups/" + FilePart(name), "resource_group", name);
		auto row = tables.One("resource_groups", {"group"}, {name});
		Json json;
		json.Text("kind", entry.kind).Text("name", name);
		if (Held("resource_group", name, "")) {
			for (auto limit : RESOURCE_LIMIT_NAMES) {
				if (!row[limit].empty()) {
					json.Raw(limit, row[limit]);
				}
			}
			json.Said("comment", row["comment"]).Flag("default", row.True("is_default"));
		} else {
			entry.unstated.insert(PolicyStep::GROUP);
		}
		Scripts(json, row, name, string());
		entry.json = json.Done();
	}

	void Profile(const HeldThing &thing) {
		string kind = thing.space == "node_setting"  ? "setting"
		              : thing.space == "node_script" ? "script"
		              : thing.space == "source_set"  ? "sources"
		                                             : thing.space;
		for (auto &row : tables.Of("cluster_items", {"kind"}, {kind})) {
			auto group = row["scope"];
			if (row["name"] + (group.empty() ? "" : " in group " + group) != thing.vname) {
				continue;
			}
			auto &entry =
			    Add("nodes/" + (group.empty() ? string("_cluster") : FilePart(group)), thing.space, thing.vname);
			PolicyStore::ClusterItem item;
			item.scope = group;
			item.kind = kind;
			item.name = row["name"];
			item.spec = row["spec"];
			item.comment = row["comment"];
			if (kind == "source") {
				for (auto &on : tables.Of("cluster_deps", {"scope", "name"}, {group, item.name}, "\"depends_on\"")) {
					item.depends_on.push_back(on["depends_on"]);
				}
			}
			entry.sql = profile ? profile(item) : string();
			if (entry.sql.empty()) {
				entry.note = "left out: this node does not write the statement of an item of the cluster profile";
			} else {
				entry.sql += ";"; // as every statement of a file
			}
			return;
		}
	}

	void Thing(const HeldThing &thing) {
		auto &space = thing.space;
		if (space == "function_category") {
			Category(thing.vname);
		} else if (space == "catalog") {
			auto &entry = Add(FileOf("", thing.vcat) + "/_catalog", space, string());
			entry.catalog = thing.vcat;
			entry.json = Json()
			                 .Text("kind", space)
			                 .Text("name", thing.vcat)
			                 .Said("comment", tables.One("catalogs", {"vcat"}, {thing.vcat})["comment"])
			                 .Done();
		} else if (space == "schema") {
			auto row = tables.One("schemas", {"vcat", "path"}, {thing.vcat, thing.vname});
			auto &entry = Object(thing, space, "/_schema");
			if (row["phys_path"].empty()) {
				entry.note = "left out: an expansion of a schema is a moment's copy of its source - its tables follow";
				return;
			}
			entry.json = Begin(entry).Text("source", row["phys_path"]).Said("comment", row["comment"]).Done();
		} else if (space == "relation") {
			Relation(thing);
		} else if (space == "table_function" || space == "scalar_function") {
			Function(thing);
		} else if (space == "reference") {
			Reference(thing);
		} else if (StringUtil::EndsWith(space, "_grant")) {
			Grant(thing);
		} else {
			throw InternalException("acl: a \"%s\" has no export", space);
		}
	}

	ExportEntry &Object(const HeldThing &thing, const string &kind, const string &tail = string()) {
		auto &entry = Add(FileOf(FileOf("", thing.vcat), thing.vname) + tail, kind, thing.vname);
		entry.catalog = thing.vcat;
		return entry;
	}
	static Json Begin(const ExportEntry &entry) {
		return Json().Text("kind", entry.kind).Text("catalog", entry.catalog).Text("name", entry.name);
	}

	void Category(const string &name) {
		auto row = tables.One("function_categories", {"category"}, {name});
		if (row.True("builtin")) {
			return; // the build's: every policy has them
		}
		auto &entry = Add("functions/" + FilePart(name), "function_category", name);
		Json json;
		json.Text("kind", entry.kind).Text("name", name).Said("comment", row["comment"]);
		vector<string> members;
		for (auto &member : tables.Of("function_category_members", {"category"}, {name}, "ALL")) {
			members.push_back(Json()
			                      .Text("name", FunctionName(member["database"], member["schema"], member["name"]))
			                      .Raw("table", member["kind"] == "table" ? "true" : "false")
			                      .Done());
		}
		entry.json = json.List("functions", members).Done();
	}

	//! The comments the policy holds of an object's columns, by the column
	vector<std::pair<string, string>> ColumnComments(const HeldThing &thing, const string &kind) {
		vector<std::pair<string, string>> comments;
		if (kind == "relation") {
			for (auto &row : tables.Of("column_comments", {"vcat", "vname"}, {thing.vcat, thing.vname}, "ALL")) {
				if (!row["comment"].empty()) {
					comments.emplace_back(row["column_name"], row["comment"]);
				}
			}
		}
		for (auto &row : Columns(thing, kind)) {
			if (!row["comment"].empty()) {
				comments.emplace_back(row["name"], row["comment"]);
			}
		}
		return comments;
	}
	const vector<Row> &Columns(const HeldThing &thing, const string &kind) {
		return tables.Of("object_columns", {"vcat", "vname", "kind"}, {thing.vcat, thing.vname, kind}, "\"pos\"");
	}

	void Key(Json &json, const HeldThing &thing, const string &kind) {
		vector<string> key;
		for (auto &row : tables.Of("keys", {"vcat", "vname", "kind"}, {thing.vcat, thing.vname, kind}, "\"pos\"")) {
			key.push_back(row["column"]);
		}
		if (!key.empty()) {
			json.Raw("primary_key", Texts(key));
		}
	}

	//! A declared result; empty when it was read from the body
	vector<string> Declared(const HeldThing &thing, const string &kind) {
		vector<string> columns;
		for (auto &row : Columns(thing, kind)) {
			if (row.True("derived")) {
				return {};
			}
			Json column;
			column.Text("name", row["name"]).Text("type", row["type"]);
			if (row.False("nullable")) {
				column.Raw("nullable", "false");
			}
			columns.push_back(column.Said("comment", row["comment"]).Done());
		}
		return columns;
	}

	//! A stored star as the entry's fields: `* EXCLUDE (…) REPLACE (…) RENAME (…)`
	static bool Star(const string &text, Json &json) {
		vector<unique_ptr<ParsedExpression>> parsed;
		{
			AclParseGuard guard;
			parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(text);
		}
		if (parsed.size() != 1 || parsed[0]->GetExpressionClass() != ExpressionClass::STAR) {
			return false;
		}
		auto &star = parsed[0]->Cast<StarExpression>();
		vector<string> excluded;
		for (auto &name : star.ExcludeList()) {
			excluded.push_back(name.column.GetIdentifierName());
		}
		std::sort(excluded.begin(), excluded.end());
		auto parts = ReadStarParts(text);
		vector<std::pair<string, string>> renamed;
		for (auto &pair : parts.renamed) {
			renamed.emplace_back(pair.second, pair.first);
		}
		json.Text("expr", "*");
		if (!excluded.empty()) {
			json.Raw("exclude", Texts(excluded));
		}
		json.Object("replace", Pairs(parts.replaced)).Object("rename", Pairs(renamed));
		return true;
	}

	void Relation(const HeldThing &thing) {
		auto row = tables.One("relations", {"vcat", "vname"}, {thing.vcat, thing.vname});
		bool view = row["form"] == "view";
		auto &entry = Object(thing, view ? "view" : "table");
		// spec 169: a principal's own CREATE VIEW reads under each reader's grants, and a file's view under none.
		// `created_by` alone says nothing: whatever is defined with a token has it, by an administrator or a sync too
		if (!row["query"].empty()) {
			entry.note = "left out: a user made this view, and it reads what each of its readers may";
			return;
		}
		auto json = Begin(entry);
		json.Said("comment", row["comment"]);
		auto comments = ColumnComments(thing, "relation");
		if (view) {
			auto declared = Declared(thing, "relation");
			json.List("columns", declared);
			if (!declared.empty()) {
				comments.clear();
			}
			Key(json, thing, "relation");
			json.Text("query", row["view_sql"]);
		} else {
			json.Text("source", row["phys"]);
			vector<string> columns;
			bool star = false;
			for (auto &column :
			     tables.Of("relation_columns", {"vcat", "vname"}, {thing.vcat, thing.vname}, "\"pos\"")) {
				Json item;
				if (column["name"].empty()) {
					star = Star(column["expr"], item);
					if (!star) {
						entry.note = "left out: its list of columns holds " + column["expr"];
						return;
					}
				} else {
					item.Text("name", column["name"]).Said("expr", column["expr"]);
					for (auto comment = comments.begin(); comment != comments.end(); ++comment) {
						if (NamePath::KeyEquals(NamePath::QuotePart(comment->first),
						                        NamePath::QuotePart(column["name"]))) {
							item.Text("comment", comment->second);
							comments.erase(comment);
							break;
						}
					}
				}
				columns.push_back(item.Done());
			}
			json.List("columns", columns).Said("rls", row["rls"]);
			Key(json, thing, "relation");
			for (auto verb : {"insert", "update"}) {
				vector<std::pair<string, string>> values;
				for (auto &value : tables.Of("relation_write_values", {"vcat", "vname", "verb"},
				                             {thing.vcat, thing.vname, verb}, "\"pos\"")) {
					values.emplace_back(value["column"], value["expr"]);
				}
				json.Object(string("on_") + verb, Pairs(values));
			}
		}
		json.Object("types", Json().Said("aliases", row["alias_types"]).Said("enums", row["enum_types"]));
		json.Object("column_comments", Pairs(comments));
		entry.json = json.Done();
	}

	void Function(const HeldThing &thing) {
		bool scalar = thing.space == "scalar_function";
		string kind = scalar ? "scalar" : "table";
		auto row = tables.One("functions", {"vcat", "vname", "kind"}, {thing.vcat, thing.vname, kind});
		auto &entry = Object(thing, thing.space);
		auto json = Begin(entry);
		json.Said("comment", row["comment"]);
		if (row["form"] == "alias") {
			entry.json = json.Text("source", row["target"]).Done();
			return;
		}
		vector<string> params;
		for (auto &param : StoredParameters(row["params"])) {
			params.push_back(Json().Text("name", param.name).Said("type", param.type).Done());
		}
		json.List("params", params);
		if (scalar) {
			for (auto &column : Columns(thing, kind)) {
				if (!column.True("derived")) {
					json.Text("returns", column["type"]);
				}
			}
		} else {
			auto declared = Declared(thing, kind);
			json.List("returns", declared);
			Key(json, thing, kind);
			if (declared.empty()) {
				json.Object("column_comments", Pairs(ColumnComments(thing, kind)));
			}
		}
		entry.json = json.Text("macro", row["template"]).Done();
	}

	void Reference(const HeldThing &thing) {
		auto row = tables.One("references", {"vcat", "name"}, {thing.vcat, thing.vname});
		auto &entry = Object(thing, thing.space);
		bool function = row["to_kind"] != "relation";
		auto json = Begin(entry);
		json.Said("comment", row["comment"]).Text("from", NamePath::JoinKeys(thing.vcat, row["from_vname"]));
		json.Text(function ? "to_function" : "to", NamePath::JoinKeys(thing.vcat, row["to_vname"]));
		std::map<string, std::pair<string, string>> on; // by the position, padded
		vector<std::pair<string, string>> args, pairs;
		for (auto &column : tables.Of("reference_columns", {"vcat", "name"}, {thing.vcat, thing.vname}, "\"pos\"")) {
			if (!column["param"].empty()) {
				args.emplace_back(column["param"], column["column"]);
				continue;
			}
			auto &pair = on[StringUtil::Format("%08d", std::stoi(column["pos"]))];
			(column["side"] == "from" ? pair.first : pair.second) = column["column"];
		}
		for (auto &pair : on) {
			pairs.push_back(pair.second);
		}
		json.Object("args", Pairs(args)).Object("on", Pairs(pairs)).Said("expression", row["expr"]);
		json.Said("cardinality", row["cardinality"]).Said("join", row["join_method"]);
		entry.json = json.Flag("optional", row.True("optional")).Done();
	}

	//! The capabilities given, in the order they were written
	static vector<string> Caps(const string &json) {
		auto given = acl_detail::ParseCaps(json); // it reads, or this throws
		vector<string> caps;
		for (auto &token : SqlTokens(json)) {
			auto word = token.text;
			if (word.size() > 2 && word.front() == '"') {
				word = word.substr(1, word.size() - 2);
			}
			if (given.erase(word)) {
				caps.push_back(StringUtil::Lower(word));
			}
		}
		return caps;
	}

	void Grant(const HeldThing &thing) {
		bool schema = thing.space == "schema_grant", catalog = thing.space == "catalog_grant";
		auto &entry = Add("grants/" + FileOf("", thing.vcat) + "/" + FilePart(thing.role), "grant", thing.vname);
		entry.catalog = thing.vcat;
		entry.role = thing.role;
		Json json;
		json.Text("kind", "grant").Text("role", thing.role).Text("catalog", thing.vcat);
		if (!catalog) {
			json.Text(schema ? "schema" : "name", thing.vname);
		}
		auto row =
		    catalog ? tables.One("role_catalogs", {"role", "vcat"}, {thing.role, thing.vcat})
		    : schema
		        ? tables.One("role_schemas", {"role", "vcat", "schema_path"}, {thing.role, thing.vcat, thing.vname})
		        : tables.One("role_object_caps", {"role", "vcat", "vname"}, {thing.role, thing.vcat, thing.vname});
		if (!row["caps"].empty()) {
			json.Raw("caps", Texts(Caps(row["caps"])));
		}
		json.Flag("main", row.True("is_main"));
		if (schema) {
			json.Said("into", row["into"]).Flag("virtual_only", row.True("virtual_only"));
		} else {
			if (!catalog) {
				auto test = ReadColumnTest(row["columns"]);
				if (!test.All()) {
					json.Raw(test.kind == acl_detail::ColumnTest::Kind::ONLY ? "columns" : "exclude",
					         Texts(test.names));
				}
				vector<std::pair<string, string>> masks;
				if (!row["masks"].empty()) {
					for (auto &mask : ReadMasks(row["masks"])) {
						masks.emplace_back(mask.first, mask.second);
					}
				}
				json.Object("masks", Pairs(masks));
			}
			json.Said("rls", row["rls"]).Said("versions", row["versions"]);
		}
		entry.json = json.Said("comment", row["comment"]).Done();
	}

	const vector<HeldThing> &things;
	Tables tables;
	const ProfileSql &profile;
	std::set<string> held;
	std::map<string, vector<HeldThing>> links;
	vector<ExportEntry> out;
};

} // namespace

vector<ExportEntry> ExportEntries(const vector<HeldThing> &things, const ReadPolicyRows &read,
                                  const ProfileSql &profile) {
	return Exporter(things, read, profile).Run();
}

} // namespace acl
} // namespace duckdb
