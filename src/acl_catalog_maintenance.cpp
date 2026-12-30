// Spec 039: catalog maintenance. The source changes under the virtual catalog and nothing on the
// query path may look (spec 065: no probing, anywhere). What is left is the administrator, off the
// query path: acl_check_catalog([vcat]) probes every stored fact of a catalog against the source and
// answers what no longer holds - one row per finding, with the repair it wants - and
// acl_repair_relation(vcat, vname, action[, spec]) mends a declared COLUMNS list on purpose, never
// dropping a mask silently (spec 038's rule, applied to the repair).

#include "acl_result_rows.hpp"
#include "acl_maintenance.hpp"
#include "acl_platform.hpp"

#include "acl_door_common.hpp"
#include "acl_probe.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_types.hpp"
#include "acl_rewriter.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/keyword_helper.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"

#include <algorithm>

namespace duckdb {
namespace acl {

using acl_detail::CatalogBackend;
using acl_detail::ColumnTest;
using acl_detail::GrantMasks;
using acl_detail::Ident;
using acl_detail::Lit;
using acl_detail::RoleColumns;

namespace {

using Finding = PolicyStore::CatalogFinding;
using Columns = vector<std::pair<string, string>>;

string Text(const Value &value) {
	return value.IsNull() ? string() : value.ToString();
}

//! the first line of a duckdb error - the sentence, not the envelope
string FirstLine(const string &error) {
	auto newline = error.find('\n');
	return newline == string::npos ? error : error.substr(0, newline);
}

//! Does `sql` bind on a fresh connection? The error's first line when not. A probe on the admin's
//! call, exactly as acl_refresh_schema probes - never on a principal's query.
bool Binds(CatalogBackend &catalog, const string &sql, string &error) {
	auto instance = catalog.Db();
	ProbeConnection con(*instance);
	auto result = con.Query(sql);
	if (result->HasError()) {
		error = FirstLine(result->GetError());
		return false;
	}
	error.clear();
	return true;
}

bool SourceBinds(CatalogBackend &catalog, const string &source, string &error) {
	return Binds(catalog, "SELECT * FROM " + source + " WHERE false", error);
}

//! A declared entry's expression over its source, written exactly as the read path writes it: the
//! expression verbatim, a bare name quoted.
string EntryItem(const std::pair<string, string> &entry) {
	return entry.second.empty() ? Ident(entry.first) : entry.second;
}

bool ItemBinds(CatalogBackend &catalog, const string &source, const string &item, string &error) {
	string problem;
	if (!acl_detail::OneExpression(item, problem)) { // spec 148: never spliced into the probe
		error = "the expression is " + problem + " (spec 148: one expression)";
		return false;
	}
	// the markers a read bakes (acl_claim, acl_has_role, acl_arg) are NULLs here, as every probe has them
	string baked;
	try {
		baked = BakeTemplateForProbe(item, ParserOptions::Builtin(), true, {});
	} catch (std::exception &) {
		baked = item;
	}
	return Binds(catalog, "SELECT " + baked + " AS __acl_probe FROM " + source + " WHERE false", error);
}

//! spec 158 stage 2: an entry of an object's list binds over `source` - the star as one item of its own
bool EntryBinds(CatalogBackend &catalog, const string &source, const std::pair<string, string> &entry, string &error) {
	if (!acl_detail::IsStarItem(entry)) {
		return ItemBinds(catalog, source, EntryItem(entry), error);
	}
	if (!acl_detail::StoredListOk(*catalog.Db(), {entry})) {
		error = "the star does not read back as stored (spec 148)";
		return false;
	}
	auto sql = "SELECT " + entry.second + " FROM " + source + " WHERE false";
	try {
		sql = BakeTemplateForProbe(sql, ParserOptions::Builtin(), false, {}); // markers NULL, as in every probe
	} catch (std::exception &) {
	}
	return Binds(catalog, sql, error);
}

//! What the object's stored schema says (spec 010), and whether it was derived by a probe or declared
//! by the admin - a declared schema is the admin's word and is never compared against the source.
Columns StoredSchema(CatalogBackend &catalog, const string &vcat, const string &vname, const string &kind,
                     bool &derived) {
	Columns stored;
	derived = false;
	auto rows = catalog.Query("SELECT \"name\", \"type\", \"derived\" FROM " + catalog.Tbl("object_columns") +
	                          " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) +
	                          " AND \"kind\" = " + Lit(kind) + " ORDER BY \"pos\"");
	ResultRows rows_rows(*rows);
	for (idx_t row = 0; row < rows->RowCount(); row++) {
		stored.emplace_back(rows_rows.GetValue(0, row).ToString(), Text(rows_rows.GetValue(1, row)));
		auto flag = rows_rows.GetValue(2, row);
		derived = derived || (!flag.IsNull() && flag.GetValue<bool>());
	}
	return stored;
}

//! How two schemas differ, as a sentence; "" when they agree (names case-insensitively, types as text)
string SchemaDiff(const Columns &stored, const Columns &probed) {
	case_insensitive_map_t<string> was, now;
	for (auto &column : stored) {
		was[column.first] = column.second;
	}
	for (auto &column : probed) {
		now[column.first] = column.second;
	}
	vector<string> added, removed, retyped;
	for (auto &column : probed) {
		auto old = was.find(column.first);
		if (old == was.end()) {
			added.push_back(column.first + " " + column.second);
		} else if (!old->second.empty() && !StringUtil::CIEquals(old->second, column.second)) {
			retyped.push_back(column.first + " " + old->second + " -> " + column.second);
		}
	}
	for (auto &column : stored) {
		if (now.find(column.first) == now.end()) {
			removed.push_back(column.first);
		}
	}
	vector<string> parts;
	if (!added.empty()) {
		parts.push_back("added: " + StringUtil::Join(added, ", "));
	}
	if (!removed.empty()) {
		parts.push_back("removed: " + StringUtil::Join(removed, ", "));
	}
	if (!retyped.empty()) {
		parts.push_back("retyped: " + StringUtil::Join(retyped, ", "));
	}
	return StringUtil::Join(parts, "; ");
}

//! A relation as the check reads it, kept for the grants and references that name it
struct Relation {
	string vname, form, phys, view_sql;
	Columns declared;                   // the COLUMNS list (name -> expression), empty for a bare alias
	case_insensitive_map_t<string> own; // the same, for ProjectionSchema
	vector<string> known;               // the column names the catalog knows for it (declared, else stored)
	bool dead = false;                  // its source does not bind: nothing below it can be judged
	string Source() const {
		return form == "view" ? "(" + view_sql + ")" : NamePath::KeyToSql(phys);
	}
};

//! One catalog's check: every stored fact against the source, one finding per thing that no longer
//! holds. Reads through the backend's own query path; probes on fresh connections.
class CatalogChecker {
public:
	CatalogChecker(CatalogBackend &catalog_p, string vcat_p, vector<Finding> &out_p,
	               optional_ptr<const vector<string>> granted_p)
	    : catalog(catalog_p), vcat(std::move(vcat_p)), out(out_p), granted(granted_p) {
	}

	void Run() {
		CheckRelations();
		CheckFunctions();
		CheckGrants();
		CheckGrantsLeaveColumns();
		CheckSchemas();
		CheckReferences();
		CheckBodies();
	}

private:
	void Add(const string &kind, const string &object, const string &role, const string &problem, const string &detail,
	         const string &repair) {
		out.push_back(Finding {vcat, kind, object, role, problem, detail, repair});
	}
	//! The object's name as a repair statement writes it - each part quoted when it must be (spec 116)
	string Named(const string &vname) const {
		return NamePath::KeyToGrammar(NamePath::JoinKeys(vcat, vname));
	}
	unique_ptr<QueryResult> Read(const string &sql) {
		return catalog.Query(sql);
	}

	void CheckRelations() {
		auto rows = Read("SELECT \"vname\", \"form\", \"phys\", \"view_sql\", \"rls\", \"rls_checked\", "
		                 "\"enum_types\", \"alias_types\" FROM " +
		                 catalog.Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\"");
		ResultRows rows_rows(*rows);
		for (idx_t row = 0; row < rows->RowCount(); row++) {
			Relation relation;
			relation.vname = rows_rows.GetValue(0, row).ToString();
			relation.form = Text(rows_rows.GetValue(1, row));
			relation.phys = Text(rows_rows.GetValue(2, row));
			relation.view_sql = Text(rows_rows.GetValue(3, row));
			auto rls = Text(rows_rows.GetValue(4, row));
			auto rls_checked = rows_rows.GetValue(5, row);
			auto declared = Read("SELECT \"name\", \"expr\" FROM " + catalog.Tbl("relation_columns") +
			                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(relation.vname) +
			                     " ORDER BY \"pos\"");
			ResultRows declared_rows(*declared);
			for (idx_t i = 0; i < declared->RowCount(); i++) {
				auto name = Text(declared_rows.GetValue(0, i)); // spec 158 stage 2: the star has no name
				auto expr = Text(declared_rows.GetValue(1, i));
				relation.declared.emplace_back(name, expr);
				if (!name.empty()) {
					relation.own[name] = expr;
					relation.known.push_back(name);
				}
			}
			if (acl_detail::HoldsStar(relation.declared)) {
				relation.known.clear(); // the star's columns are the stored schema's (below)
			}
			bool is_view = relation.form == "view";
			auto kind = is_view ? "view" : "table";
			bool stored_derived = false;
			auto stored = StoredSchema(catalog, vcat, relation.vname, "relation", stored_derived);
			if (relation.known.empty()) {
				for (auto &column : stored) {
					relation.known.push_back(column.first);
				}
			}
			string error;
			if (is_view && LegacyPrincipalView(relation.view_sql) &&
			    Read("SELECT 1 FROM " + catalog.Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
			         " AND \"vname\" = " + Lit(relation.vname) + " AND \"query\" IS NULL")
			            ->RowCount() > 0) {
				// spec 169: a principal's view stored by an earlier build (spec 162 / 165's CTEs in its body) holds
				// its author's policy - refused where read; its author creates it again
				Add(kind, relation.vname, "", "view_recreate",
				    "a principal's view of an earlier build: its body holds its author's policy and is refused where "
				    "read",
				    "its author: CREATE OR REPLACE VIEW " + Named(relation.vname) + " AS <its query>");
			}
			if (is_view) {
				Columns probed;
				if (!catalog.ProbeSchema(relation.view_sql, false, {}, probed)) {
					SourceBinds(catalog, relation.Source(), error);
					Add(kind, relation.vname, "", "definition_broken", "the view's SQL does not bind: " + error,
					    "CREATE OR REPLACE VIRTUAL VIEW " + Named(relation.vname) + " AS '<sql>'");
					relation.dead = true;
				} else if (stored_derived || stored.empty()) {
					auto diff = SchemaDiff(stored, probed);
					if (!diff.empty()) {
						Add(kind, relation.vname, "", "schema_stale",
						    "the stored schema no longer matches what the SQL binds to (" + diff + ")",
						    "ANALYZE VIRTUAL VIEW " + Named(relation.vname));
					}
				}
			} else if (!SourceBinds(catalog, relation.Source(), error)) {
				Add(kind, relation.vname, "", "source_missing",
				    "the source \"" + relation.phys + "\" does not bind: " + error,
				    "ALTER VIRTUAL TABLE " + Named(relation.vname) + " SET PHYS <path>  -- or DROP VIRTUAL TABLE " +
				        Named(relation.vname));
				relation.dead = true;
			} else if (!relation.declared.empty()) {
				bool any_missing = false;
				for (auto &entry : relation.declared) {
					if (EntryBinds(catalog, relation.Source(), entry, error)) {
						continue;
					}
					any_missing = true;
					if (acl_detail::IsStarItem(entry)) {
						Add(kind, relation.vname, "", "column_missing",
						    "the star " + entry.second + " no longer binds over \"" + relation.phys + "\": " + error,
						    "ALTER VIRTUAL TABLE " + Named(relation.vname) + " SET COLUMNS (<list>)");
						continue;
					}
					Add(kind, relation.vname, "", "column_missing",
					    "declared column \"" + entry.first + "\" reads " +
					        (entry.second.empty() ? "a source column of that name" : "\"" + entry.second + "\"") +
					        ", which \"" + relation.phys + "\" no longer has: " + error,
					    "REPAIR VIRTUAL TABLE " + Named(relation.vname) + " REMAP (<column> AS " +
					        KeywordHelper::WriteOptionallyQuoted(entry.first) + ")  -- or DROP MISSING COLUMNS");
				}
				auto twice = any_missing ? string()
				                         : catalog.DuplicateName(NamePath::KeyToSql(relation.phys), relation.declared);
				if (!twice.empty()) {
					// spec 158 stage 2: every read refuses it (a subquery would suffix the second, `x_1`)
					any_missing = true;
					Add(kind, relation.vname, "", "column_duplicate",
					    "the column list reads \"" + twice +
					        "\" twice - its star and another column share the name, "
					        "and every read refuses",
					    "ALTER VIRTUAL TABLE " + Named(relation.vname) +
					        " SET COLUMNS (<the list, the name EXCLUDEd from the star or the other column renamed>)");
				}
				if (!any_missing && stored_derived) {
					Columns probed;
					if (catalog.ProbeSchema(acl_detail::ObjectListSelect(relation.declared,
					                                                     " FROM " + NamePath::KeyToSql(relation.phys)),
					                        false, {}, probed)) {
						auto diff = SchemaDiff(stored, probed);
						if (!diff.empty()) {
							Add(kind, relation.vname, "", "schema_stale",
							    "the stored schema no longer matches what the projection binds to (" + diff + ")",
							    "ANALYZE VIRTUAL TABLE " + Named(relation.vname));
						}
					}
				}
			}
			if (!relation.dead && !is_view) {
				JudgeWholeName(kind, relation);
				JudgeWriteValues(kind, relation);
			}
			if (!relation.dead && !is_view) {
				JudgeColumnComments(relation);
			}
			if (!relation.dead) {
				JudgeTypes(kind, relation, rls, rows_rows.GetValue(7, row), rows_rows.GetValue(6, row));
			}
			if (!relation.dead && !rls.empty()) {
				JudgePredicate(kind, relation, "", rls, rls_checked,
				               "ALTER VIRTUAL " + string(is_view ? "VIEW " : "TABLE ") + Named(relation.vname) +
				                   " SET RLS '<predicate>'");
			}
			relations[relation.vname] = std::move(relation);
		}
	}

	//! spec 172: each value a write sets by itself must bind over the object's row as it stands - else every INSERT /
	//! UPDATE of it refuses at bind (fail closed); the repair writes it again
	void JudgeWriteValues(const string &kind, const Relation &relation) {
		auto rows = Read("SELECT \"verb\", \"column\", \"expr\" FROM " + catalog.Tbl("relation_write_values") +
		                 " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(relation.vname) +
		                 " ORDER BY \"verb\", \"pos\"");
		ResultRows read(*rows);
		if (read.Count() == 0 || !acl_detail::StoredListOk(*catalog.Db(), relation.declared)) {
			return;
		}
		auto row = acl_detail::ObjectListSelect(relation.declared, " FROM " + relation.Source());
		for (idx_t i = 0; i < read.Count(); i++) {
			auto verb = StringUtil::Upper(read.GetValue(0, i).ToString());
			auto column = read.GetValue(1, i).ToString();
			string error;
			string probe;
			try {
				probe = BakeTemplateForProbe("SELECT (" + Text(read.GetValue(2, i)) + ") AS \"__acl_value\" FROM (" +
				                                 row + " WHERE false) AS \"new\"",
				                             ParserOptions::Builtin(), false, {});
			} catch (std::exception &ex) {
				error = ErrorData(ex).RawMessage();
			}
			if (error.empty() && Binds(catalog, probe, error)) {
				continue;
			}
			Add(kind, relation.vname, "", "write_value_broken",
			    "ON " + verb + " sets \"" + column + "\" to an expression that no longer binds over the object: " +
			        FirstLine(error) + " - every " + verb + " of it refuses",
			    "ALTER VIRTUAL TABLE " + Named(relation.vname) + " SET ON " + verb + " (<items>)  -- or DROP ON " +
			        verb);
		}
	}

	//! spec 137: a physical name stored in two parts (before the write expanded it) is read, but no listing joins it
	//! to its source - the repair writes it whole, as duckdb binds it; never rewritten by itself
	void JudgeWholeName(const string &kind, const Relation &relation) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(relation.phys, path, error) || path.Parts().size() != 2) {
			return;
		}
		auto readings = PhysicalObjectReadings(*catalog.Db(), path.Parts());
		if (readings.size() != 1) {
			return; // it binds to nothing, or reads two ways - a source that does not bind has its own finding
		}
		auto whole = NamePath(readings[0]).ToKey();
		Add(kind, relation.vname, "", "phys_incomplete",
		    "the physical name \"" + relation.phys +
		        "\" has two parts: it is read, but the listings join an object to "
		        "its source by three, so it is not listed - it binds to \"" +
		        whole + "\"",
		    "ALTER VIRTUAL TABLE " + Named(relation.vname) + " SET PHYS " + NamePath::KeyToGrammar(whole));
	}

	//! spec 143: a column comment kept beside a relation (it declared no column list) that no listing shows - its
	//! column left the source, or the relation declares its columns now - kept, never dropped by itself; the repair
	//! clears it
	void JudgeColumnComments(const Relation &relation) {
		auto commented =
		    Read("SELECT \"column_name\" FROM " + catalog.Tbl("column_comments") + " WHERE \"vcat\" = " + Lit(vcat) +
		         " AND \"vname\" = " + Lit(relation.vname) + " ORDER BY 1");
		ResultRows rows(*commented);
		if (rows.Count() == 0) {
			return;
		}
		if (!relation.declared.empty()) {
			for (idx_t i = 0; i < rows.Count(); i++) {
				auto column = rows.GetValue(0, i).ToString();
				Add("table", relation.vname, "", "comment_column_missing",
				    "a comment is kept for its source's column \"" + column +
				        "\", which no listing shows: the object declares its columns, each with its own comment",
				    "COMMENT ON VIRTUAL TABLE " + Named(relation.vname) + " COLUMN " + Ident(column) + " IS ''");
			}
			return;
		}
		Columns probed;
		if (!catalog.ProbeSchema("SELECT * FROM " + NamePath::KeyToSql(relation.phys), false, {}, probed)) {
			return; // a source that does not bind has its own finding
		}
		for (idx_t i = 0; i < rows.Count(); i++) {
			auto column = rows.GetValue(0, i).ToString();
			bool present = false;
			for (auto &c : probed) {
				present = present || StringUtil::CIEquals(c.first, column);
			}
			if (!present) {
				Add("table", relation.vname, "", "comment_column_missing",
				    "a comment is kept for column \"" + column + "\", which \"" + relation.phys + "\" no longer has",
				    "COMMENT ON VIRTUAL TABLE " + Named(relation.vname) + " COLUMN " + Ident(column) + " IS ''");
			}
		}
	}

	//! spec 099: the type facts against the source now (`types_stale`), and an ENUM whose labels every
	//! reader sees while some predicate narrows the rows (`enum_domain_exposed`)
	void JudgeTypes(const string &kind, const Relation &relation, const string &rls, const Value &alias_types,
	                const Value &enum_types) {
		auto stored = Read("SELECT " + KeyFoldSql("\"column\"") +
		                   ", coalesce(\"as_base\", ''), coalesce(\"as_varchar\", ''),"
		                   " coalesce(\"as_both\", '') FROM " +
		                   catalog.Tbl("relation_types") + " WHERE \"vcat\" = " + Lit(vcat) +
		                   " AND \"vname\" = " + Lit(relation.vname));
		ResultRows stored_rows(*stored);
		std::set<string> was, now;
		for (idx_t i = 0; i < stored->RowCount(); i++) {
			was.insert(stored_rows.GetValue(0, i).ToString() + "\x1f" + stored_rows.GetValue(1, i).ToString() + "\x1f" +
			           stored_rows.GetValue(2, i).ToString() + "\x1f" + stored_rows.GetValue(3, i).ToString());
		}
		vector<CatalogBackend::TypeFact> facts;
		if (!catalog.ProbeTypeFacts(relation.form, relation.phys, relation.view_sql, facts)) {
			return; // a source that does not bind has its own finding
		}
		for (auto &fact : facts) {
			now.insert(StringUtil::Lower(fact.column) + "\x1f" + fact.as_base + "\x1f" + fact.as_varchar + "\x1f" +
			           fact.as_both);
		}
		if (was != now) {
			Add(kind, relation.vname, "", "types_stale",
			    "the stored type facts no longer match the source's column types - the read casts what the facts "
			    "say, while the listing describes what the source has",
			    string("ANALYZE VIRTUAL ") + (relation.form == "view" ? "VIEW " : "TABLE ") + Named(relation.vname));
		}
		auto instance = catalog.Db();
		bool strip_alias = alias_types.IsNull() ? NodeStripsAliases(*instance) : Text(alias_types) == "base";
		bool enums_to_varchar = enum_types.IsNull() ? NodeEnumsToVarchar(*instance) : Text(enum_types) == "varchar";
		// the columns the object exposes: a declared list shows only what its entries read by name
		// spec 158 stage 2: a star passes the source columns it names as it is (not those it leaves out or computes)
		case_insensitive_set_t star_passes;
		for (auto &entry : relation.declared) {
			if (!acl_detail::IsStarItem(entry)) {
				continue;
			}
			auto parts = ReadStarParts(entry.second);
			vector<std::pair<string, string>> probed;
			string star_read;
			try {
				star_read = BakeTemplateForProbe("SELECT " + entry.second + " FROM " + relation.Source(),
				                                 ParserOptions::Builtin(), false, {});
			} catch (std::exception &) {
			}
			if (!star_read.empty() && catalog.ProbeSchema(star_read, false, {}, probed)) {
				for (auto &column : probed) {
					star_passes.insert(column.first);
				}
			}
			for (auto &replaced : parts.replaced) {
				star_passes.erase(replaced.first);
			}
			for (auto &renamed : parts.renamed) {
				star_passes.erase(renamed.first);
				star_passes.insert(renamed.second);
			}
		}
		auto exposed = [&](const string &column) {
			if (relation.declared.empty() || star_passes.count(column)) {
				return true;
			}
			for (auto &entry : relation.declared) {
				auto reads = entry.second.empty() ? entry.first : entry.second;
				if (StringUtil::CIEquals(reads, column) || StringUtil::CIEquals(reads, Ident(column))) {
					return true;
				}
			}
			return false;
		};
		bool has_enum = false;
		bool casts_aliases = false; // what the casts in force are made of: the repair names only that
		bool casts_enums = false;
		vector<std::pair<string, string>> casts;
		for (auto &fact : facts) {
			has_enum = has_enum || (!fact.as_varchar.empty() && exposed(fact.column));
			casts_aliases = casts_aliases || (strip_alias && !fact.as_base.empty());
			casts_enums = casts_enums || (enums_to_varchar && !fact.as_varchar.empty());
			string spelled;
			if (strip_alias && enums_to_varchar) {
				spelled = fact.as_both;
			} else if (strip_alias) {
				spelled = fact.as_base;
			} else if (enums_to_varchar) {
				spelled = fact.as_varchar;
			}
			if (!spelled.empty()) {
				casts.emplace_back(fact.column, spelled);
			}
		}
		if (!casts.empty()) {
			JudgeUnderCasts(kind, relation, casts, strip_alias, enums_to_varchar, casts_aliases, casts_enums);
		}
		if (!has_enum || enums_to_varchar) {
			return;
		}
		auto narrowed =
		    Read("SELECT 1 FROM " + catalog.Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) +
		         " AND \"vname\" = " + Lit(relation.vname) +
		         " AND trim(coalesce(\"rls\", '')) <> '' UNION ALL SELECT 1 FROM " + catalog.Tbl("role_catalogs") +
		         " WHERE \"vcat\" = " + Lit(vcat) + " AND trim(coalesce(\"rls\", '')) <> '' LIMIT 1");
		if (rls.empty() && narrowed->RowCount() == 0) {
			return;
		}
		Add(kind, relation.vname, "", "enum_domain_exposed",
		    "an ENUM column's type carries every label, whatever the predicate leaves visible - a reader of the "
		    "column sees the whole domain",
		    string("ALTER VIRTUAL ") + (relation.form == "view" ? "VIEW " : "TABLE ") + Named(relation.vname) +
		        " SET TYPES (enums = varchar)");
	}

	//! spec 099: what the casts in force do to the expressions over the source. A declared entry or a
	//! grant's mask reads the exposed values: one that binds over the source and not over the cast
	//! (an ENUM-only function, `enum_code(tier)`) refuses every read (`types_incompatible`); a declared
	//! entry that binds to another type than the listing describes (it makes an ENUM of its own) would
	//! hand a quack client data its description does not match (`types_mismatch`).
	void JudgeUnderCasts(const string &kind, const Relation &relation, const vector<std::pair<string, string>> &casts,
	                     bool strip_alias, bool enums_to_varchar, bool casts_aliases, bool casts_enums) {
		auto typed = "(SELECT " + TablePolicy::CastItems(casts) + " FROM " + relation.Source() + ") AS __acl_typed";
		auto repair_types = string("ALTER VIRTUAL ") + (relation.form == "view" ? "VIEW " : "TABLE ") +
		                    Named(relation.vname) + " SET TYPES (" + (casts_aliases ? "aliases = keep" : "") +
		                    (casts_aliases && casts_enums ? ", " : "") + (casts_enums ? "enums = keep" : "") +
		                    ")  -- or rewrite the expression for the exposed type";
		string error;
		bool stored_derived = false;
		auto stored = StoredSchema(catalog, vcat, relation.vname, "relation", stored_derived);
		for (auto &entry : relation.declared) {
			if (acl_detail::IsStarItem(entry)) {
				// its REPLACE expressions read the exposed types too (spec 099)
				if (EntryBinds(catalog, relation.Source(), entry, error) && !EntryBinds(catalog, typed, entry, error)) {
					Add(kind, relation.vname, "", "types_incompatible",
					    "the star " + entry.second + " does not bind once the source's types are exposed: " + error,
					    repair_types);
				}
				continue;
			}
			auto item = EntryItem(entry);
			if (!ItemBinds(catalog, relation.Source(), item, error)) {
				continue; // column_missing says it
			}
			if (!ItemBinds(catalog, typed, item, error)) {
				Add(kind, relation.vname, "", "types_incompatible",
				    "declared column \"" + entry.first +
				        "\" does not bind once the source's types are exposed: " + error,
				    repair_types);
				continue;
			}
			Columns probed;
			if (!catalog.ProbeSchema("SELECT " + item + " AS " + Ident(entry.first) + " FROM " + typed, false, {},
			                         probed) ||
			    probed.empty()) {
				continue;
			}
			for (auto &column : stored) {
				if (!StringUtil::CIEquals(column.first, entry.first) || column.second.empty()) {
					continue;
				}
				auto described =
				    Read("SELECT acl_exposed_type(" + Lit(column.second) + ", " + (strip_alias ? "true" : "false") +
				         ", " + (enums_to_varchar ? "true" : "false") + ")");
				ResultRows described_rows(*described);
				auto said = described_rows.Count() ? Text(described_rows.GetValue(0, 0)) : string();
				if (!said.empty() && !StringUtil::CIEquals(said, probed[0].second)) {
					Add(kind, relation.vname, "", "types_mismatch",
					    "declared column \"" + entry.first + "\" is described as " + said + " and reads as " +
					        probed[0].second + " - an expression that makes a type of its own is not cast",
					    "REPAIR VIRTUAL TABLE " + Named(relation.vname) + " REMAP (CAST(" + item + " AS " + said +
					        ") AS " + KeywordHelper::WriteOptionallyQuoted(entry.first) + ")");
				}
			}
		}
		// the masks of the grants that reach this object read the exposed values like the projection
		auto grants = Read("SELECT \"role\", \"masks\" FROM " + catalog.Tbl("role_object_caps") +
		                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(relation.vname));
		ResultRows grant_rows(*grants);
		for (idx_t row = 0; row < grant_rows.Count(); row++) {
			auto role = grant_rows.GetValue(0, row).ToString();
			GrantMasks masks;
			try {
				masks = ReadMasks(Text(grant_rows.GetValue(1, row)));
			} catch (std::exception &) {
				continue; // columns_unreadable says it
			}
			for (auto &mask : masks) {
				if (!ItemBinds(catalog, relation.Source(), mask.second, error)) {
					continue;
				}
				if (!ItemBinds(catalog, typed, mask.second, error)) {
					Add("grant", relation.vname, role, "types_incompatible",
					    "the mask of \"" + mask.first +
					        "\" does not bind once the source's types are exposed: " + error,
					    repair_types);
				}
			}
		}
	}

	//! spec 027's verdict, taken again: a predicate that fails to bind, or one nobody ever judged
	void JudgePredicate(const string &kind, const Relation &relation, const string &role, const string &rls,
	                    const Value &rls_checked, const string &repair) {
		bool checked = false;
		auto error = catalog.PredicateError(relation.Source(), rls, &checked);
		string who = role.empty() ? string() : " of role \"" + role + "\"";
		if (!error.empty()) {
			Add(kind, relation.vname, role, "rls_broken",
			    "the predicate" + who + " does not bind against \"" + Named(relation.vname) + "\": " + FirstLine(error),
			    repair);
		} else if (checked && !rls_checked.IsNull() && !rls_checked.GetValue<bool>()) {
			Add(kind, relation.vname, role, "rls_unchecked",
			    "the predicate" + who + " was accepted unchecked when it was written (spec 027) and binds now",
			    "ANALYZE VIRTUAL CATALOG " + NamePath::KeyToGrammar(vcat));
		}
	}

	//! spec 117 review D1: a body stored before its author's function gate judged it - one that calls a
	//! function of the never set (acl_*, query*, a scanner's *_query ...) runs as the node when read, and is
	//! refused where it is written now. Judged by the never set (the author is not recorded).
	void CheckBody(const string &kind, const string &object, const string &role, const string &what, const string &text,
	               BodyShape shape) {
		if (text.empty()) {
			return;
		}
		vector<string> denied;
		try {
			WalkBodyCalls(text, shape, [&](const QualifiedName &name, FunctionKind kind) {
				auto &path = name.Path();
				auto database = path.size() >= 3 ? path[0].GetIdentifierName() : string();
				if (FunctionNeverCallable(StringUtil::Lower(name.Name().GetIdentifierName()),
				                          StringUtil::Lower(database), kind)) {
					denied.push_back(name.Name().GetIdentifierName());
				}
			});
		} catch (std::exception &) {
			return; // a body that does not parse is definition_broken's finding, where it applies
		}
		if (!denied.empty()) {
			Add(kind, object, role, "body_function_denied",
			    what + " calls " + StringUtil::Join(denied, ", ") +
			        " - a function no principal may call, which a stored body runs as the node",
			    "redefine it without the call (the write refuses it since spec 117), or drop it");
		}
		if (shape == BodyShape::FUNCTION_NAME) {
			return;
		}
		// spec 160: a table it names without its database reads whatever a principal's CTE or temp table of that name
		// holds - a body stored before the write qualified it, or by the operator's own call
		vector<string> unwritable;
		auto qualified = QualifiedBodyTables(*catalog.Db(), text, shape == BodyShape::SELECT,
		                                     BodyItemExpressions(text, shape), &unwritable);
		if (!unwritable.empty()) {
			Add(kind, object, role, "body_table_unqualified",
			    what + " names " + StringUtil::Join(unwritable, ", ") +
			        " in a form not written whole, so a principal's CTE or temp table of that name stands in for it",
			    "redefine it with the tables written whole (<db>.<schema>.<table>)");
		} else if (qualified != text) {
			Add(kind, object, role, "body_table_unqualified",
			    what +
			        " names a table without its database, so a principal's CTE or temp table of that name stands in "
			        "for it; written whole it reads: " +
			        qualified,
			    "redefine it with its tables written whole (a write through the grammar qualifies them since spec "
			    "160)");
		}
	}

	void CheckBodies() {
		auto relations = Read("SELECT \"vname\", \"form\", \"view_sql\", \"rls\" FROM " + catalog.Tbl("relations") +
		                      " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\"");
		ResultRows relation_rows(*relations);
		for (idx_t row = 0; row < relation_rows.Count(); row++) {
			auto vname = relation_rows.GetValue(0, row).ToString();
			auto is_view = Text(relation_rows.GetValue(1, row)) == "view";
			CheckBody(is_view ? "view" : "table", vname, "", "the view's SQL", Text(relation_rows.GetValue(2, row)),
			          BodyShape::SELECT);
			CheckBody(is_view ? "view" : "table", vname, "", "the RLS", Text(relation_rows.GetValue(3, row)),
			          BodyShape::EXPRESSION);
		}
		auto columns = Read("SELECT \"vname\", \"expr\" FROM " + catalog.Tbl("relation_columns") +
		                    " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\", \"pos\"");
		ResultRows column_rows(*columns);
		for (idx_t row = 0; row < column_rows.Count(); row++) {
			CheckBody("table", column_rows.GetValue(0, row).ToString(), "", "a declared column",
			          Text(column_rows.GetValue(1, row)), BodyShape::EXPRESSION);
		}
		// spec 172: what a write sets by itself - a stored body like a computed column
		auto values =
		    Read("SELECT \"vname\", \"verb\", \"column\", \"expr\" FROM " + catalog.Tbl("relation_write_values") +
		         " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\", \"verb\", \"pos\"");
		ResultRows value_rows(*values);
		for (idx_t row = 0; row < value_rows.Count(); row++) {
			CheckBody("table", value_rows.GetValue(0, row).ToString(), "",
			          "ON " + StringUtil::Upper(value_rows.GetValue(1, row).ToString()) + " of \"" +
			              value_rows.GetValue(2, row).ToString() + "\"",
			          Text(value_rows.GetValue(3, row)), BodyShape::EXPRESSION);
		}
		auto functions = Read("SELECT \"vname\", \"kind\", \"form\", \"target\", \"template\" FROM " +
		                      catalog.Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\"");
		ResultRows function_rows(*functions);
		for (idx_t row = 0; row < function_rows.Count(); row++) {
			auto vname = function_rows.GetValue(0, row).ToString();
			auto kind = Text(function_rows.GetValue(1, row));
			if (Text(function_rows.GetValue(2, row)) == "alias") {
				CheckBody("function", vname, "", "the alias", Text(function_rows.GetValue(3, row)),
				          BodyShape::FUNCTION_NAME);
			} else {
				CheckBody("function", vname, "", "the template", Text(function_rows.GetValue(4, row)),
				          kind == "table" ? BodyShape::SELECT : BodyShape::EXPRESSION);
			}
		}
		auto grants =
		    Read("SELECT \"role\", '' AS vname, \"rls\", NULL AS masks FROM " + catalog.Tbl("role_catalogs") +
		         " WHERE \"vcat\" = " + Lit(vcat) + " UNION ALL SELECT \"role\", \"vname\", \"rls\", \"masks\" FROM " +
		         catalog.Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY 1, 2");
		ResultRows grant_rows(*grants);
		for (idx_t row = 0; row < grant_rows.Count(); row++) {
			auto role = grant_rows.GetValue(0, row).ToString();
			auto object = grant_rows.GetValue(1, row).ToString();
			CheckBody("grant", object, role, "the grant's RLS", Text(grant_rows.GetValue(2, row)),
			          BodyShape::EXPRESSION);
			CheckBody("grant", object, role, "the grant's MASK", Text(grant_rows.GetValue(3, row)), BodyShape::COLUMNS);
		}
	}

	void CheckFunctions() {
		auto rows = Read("SELECT \"vname\", \"kind\", \"form\", \"target\", \"template\", \"params\" FROM " +
		                 catalog.Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"vname\", \"kind\"");
		ResultRows rows_rows(*rows);
		for (idx_t row = 0; row < rows->RowCount(); row++) {
			auto vname = rows_rows.GetValue(0, row).ToString();
			auto kind = Text(rows_rows.GetValue(1, row));
			auto form = Text(rows_rows.GetValue(2, row));
			auto target = Text(rows_rows.GetValue(3, row));
			auto sql = Text(rows_rows.GetValue(4, row));
			auto params = Text(rows_rows.GetValue(5, row));
			bool scalar = kind == "scalar";
			if (form == "alias") {
				// the target is a function of this instance: gone with its extension, or renamed
				string parent, name;
				NamePath::SplitLeaf(target, parent, name);
				auto found = Read("SELECT 1 FROM duckdb_functions() WHERE " + KeyFoldSql("function_name") + " = " +
				                  Lit(StringUtil::Lower(name)) + " LIMIT 1");
				if (found->RowCount() == 0) {
					Add("function", vname, "", "definition_broken",
					    "the target function \"" + target +
					        "\" is not defined in this instance (is its extension loaded?)",
					    "acl_alter_function(" + Lit(vcat) + ", " + Lit(vname) + ", " + Lit(kind) +
					        ", 'alias', '<target>')");
				}
				continue;
			}
			Columns probed;
			if (!catalog.ProbeSchema(sql, scalar, CatalogBackend::DeclaredTypes(params), probed)) {
				Add("function", vname, "", "definition_broken",
				    string("the ") + kind + " macro's template does not bind with its declared parameters",
				    "acl_alter_function(" + Lit(vcat) + ", " + Lit(vname) + ", " + Lit(kind) +
				        ", 'macro', '<definition>')");
				continue;
			}
			bool stored_derived = false;
			auto stored = StoredSchema(catalog, vcat, vname, kind, stored_derived);
			if (!stored_derived && !stored.empty()) {
				continue; // declared by the admin: their word, not the probe's
			}
			auto diff = SchemaDiff(stored, probed);
			if (!diff.empty()) {
				Add("function", vname, "", "schema_stale",
				    "the stored schema no longer matches what the template binds to (" + diff + ")",
				    string("ANALYZE VIRTUAL ") + (scalar ? "SCALAR " : "TABLE FUNCTION ") + Named(vname));
			}
		}
	}

	//! The columns a relation exposes right now: its declared names (the contract), else what its
	//! source binds to NOW - not the stored schema, which is exactly what may be stale
	bool Exposed(const Relation &relation, case_insensitive_set_t &out) {
		vector<string> names;
		if (!catalog.ExposedColumns(relation.Source(), relation.declared, names)) {
			return false;
		}
		for (auto &name : names) {
			out.insert(name);
		}
		return true;
	}

	//! spec 158: an object grant's COLUMNS and MASK against the object: a listed name the object no longer has (the
	//! role reads less than the grant says, or - EXCEPT - the exclusion names nothing), a mask of a column the object
	//! does not expose or whose expression does not bind (every read of it by this role refuses). `repair` builds the
	//! re-grant without one column's item.
	void JudgeObjectGrant(const Relation &relation, const string &role, const ColumnTest &test, const GrantMasks &masks,
	                      const std::function<string(const string &)> &repair) {
		case_insensitive_set_t exposed;
		if (!Exposed(relation, exposed)) {
			return;
		}
		for (auto &name : test.names) {
			if (!exposed.count(name)) {
				Add("grant", relation.vname, role, "grant_column_missing",
				    "the COLUMNS item \"" + name + "\" matches no column of \"" + Named(relation.vname) +
				        "\" - the role reads less than the grant says",
				    repair(name));
			}
		}
		if (!masks.empty()) {
			// a mask is judged over the object's read: when that read does not bind, the object's own finding
			// (column_missing, definition_broken) says it, and no mask is to blame
			if (!acl_detail::StoredListOk(*catalog.Db(), relation.declared)) {
				return;
			}
			auto instance = catalog.Db();
			ProbeConnection con(*instance);
			auto object =
			    acl_detail::ObjectListSelect(relation.declared, " FROM " + relation.Source()) + " WHERE false";
			if (con.Query(object)->HasError()) {
				return;
			}
		}
		for (auto &mask : masks) {
			if (!exposed.count(mask.first)) {
				Add("grant", relation.vname, role, "mask_broken",
				    "the mask of \"" + mask.first + "\" names a column \"" + Named(relation.vname) +
				        "\" does not expose - every read of it by this role refuses (spec 038)",
				    repair(mask.first));
				continue;
			}
			RoleColumns one;
			one.masks.push_back(mask);
			Columns derived;
			bool probed = false;
			auto error = catalog.ProjectionSchema(relation.Source(), one, relation.declared, derived, &probed);
			if (!error.empty()) {
				Add("grant", relation.vname, role, "mask_broken",
				    "the mask of \"" + mask.first + "\" does not bind over \"" + Named(relation.vname) +
				        "\": " + FirstLine(error),
				    repair(mask.first));
			}
		}
	}

	void CheckGrants() {
		auto objects =
		    Read("SELECT \"role\", \"vname\", \"caps\", \"rls\", \"columns\", \"rls_checked\", \"masks\", "
		         "\"versions\" FROM " +
		         catalog.Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"role\", \"vname\"");
		ResultRows objects_rows(*objects);
		for (idx_t row = 0; row < objects->RowCount(); row++) {
			auto role = objects_rows.GetValue(0, row).ToString();
			auto vname = objects_rows.GetValue(1, row).ToString();
			auto caps = Text(objects_rows.GetValue(2, row));
			auto rls = Text(objects_rows.GetValue(3, row));
			auto columns = Text(objects_rows.GetValue(4, row));
			auto masks = Text(objects_rows.GetValue(6, row));
			auto versions = Text(objects_rows.GetValue(7, row));
			auto found = relations.find(vname);
			if (found == relations.end() || found->second.dead) {
				continue; // a function's grant, or an object whose own finding says it all
			}
			auto &relation = found->second;
			// the re-grant that keeps everything but the item: an object grant has no ALTER form for it
			auto regrant = [&](const string &columns_text, const string &masks_text) {
				return "SELECT acl_grant_object(" + Lit(role) + ", " + Lit(vcat) + ", " + Lit(vname) + ", " +
				       Lit(caps) + ", " + Lit(rls) + ", " + Lit(columns_text) + ", " + Lit(versions) + ", " +
				       Lit(masks_text) + ")";
			};
			if (!rls.empty()) {
				JudgePredicate("grant", relation, role, rls, objects_rows.GetValue(5, row),
				               regrant(columns, masks) + "  -- with a predicate that binds");
			}
			if (columns.empty() && masks.empty()) {
				continue;
			}
			ColumnTest test;
			GrantMasks mask_items;
			try {
				test = ReadColumnTest(columns);
				mask_items = ReadMasks(masks);
			} catch (std::exception &ex) {
				Add("grant", vname, role, "columns_unreadable",
				    "the stored COLUMNS or MASK does not read (spec 158) - every read of the object by this role "
				    "refuses: " +
				        FirstLine(ErrorData(ex).RawMessage()),
				    regrant("<columns>", "<masks>"));
				continue;
			}
			JudgeObjectGrant(relation, role, test, mask_items, [&](const string &name) {
				auto rest = test;
				rest.names.clear();
				for (auto &kept : test.names) {
					if (!StringUtil::CIEquals(kept, name)) {
						rest.names.push_back(kept);
					}
				}
				if (rest.kind == ColumnTest::Kind::EXCEPT && rest.names.empty()) {
					rest.kind = ColumnTest::Kind::ALL;
				}
				GrantMasks other;
				for (auto &mask : mask_items) {
					if (!StringUtil::CIEquals(mask.first, name)) {
						other.push_back(mask);
					}
				}
				auto rest_text = ColumnTestText(rest);
				if (rest.kind == ColumnTest::Kind::ONLY && rest.names.empty()) {
					rest_text = "<columns>"; // spec 156: no item left is every column - the operator names them
				}
				return regrant(rest_text, MasksText(other)) +
				       (rest_text == "<columns>" ? "  -- name what the role reads; an empty list reads every column"
				                                 : string());
			});
		}
		// spec 158: a catalog grant states no columns - one stored (an older build's) refuses every read under it
		auto catalogs = Read("SELECT \"role\", \"rls\", \"columns\", \"rls_checked\" FROM " +
		                     catalog.Tbl("role_catalogs") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"role\"");
		ResultRows catalogs_rows(*catalogs);
		for (idx_t row = 0; row < catalogs->RowCount(); row++) {
			auto role = catalogs_rows.GetValue(0, row).ToString();
			auto rls = Text(catalogs_rows.GetValue(1, row));
			auto columns = Text(catalogs_rows.GetValue(2, row));
			auto rls_checked = catalogs_rows.GetValue(3, row);
			auto grantee = NamePath(vector<string> {role}).ToGrammar();
			if (!columns.empty()) {
				Add("grant", "*", role, "catalog_columns",
				    "the catalog grant states COLUMNS (\"" + columns +
				        "\"), which only an object grant states since spec 158 - every read under this grant refuses",
				    "SELECT acl_alter_grant(" + Lit(role) + ", " + Lit(vcat) +
				        ", 'columns', '')  -- then GRANT TABLE <object> TO ROLE " + grantee + " COLUMNS (…)");
			}
			if (rls.empty()) {
				continue;
			}
			for (auto &entry : relations) {
				auto &relation = entry.second;
				if (relation.dead) {
					continue;
				}
				// the catalog level has no single object to bind against, so it is judged against every one (spec
				// 027): a predicate that fails on an object fails that object's reads
				JudgePredicate("grant", relation, role, rls, rls_checked,
				               "ALTER GRANT CATALOG " + NamePath::KeyToGrammar(vcat) + " TO ROLE " + grantee +
				                   " SET RLS '<predicate>'");
			}
		}
	}

	//! spec 157: a role whose OBJECT grant lists columns and whose grants leave none of that object's - the levels'
	//! intersection, the object's list changed under the grant (`SET COLUMNS`) or, for an object without a declared
	//! list, the source as it binds now - reads, deletes and merges of it refuse (specs 156, 157). Judged per role by
	//! the resolver itself. A catalog-wide list that names nothing of some object is spec 038's design: not a finding.
	void CheckGrantsLeaveColumns() {
		auto objects = Read("SELECT \"role\", \"vname\", \"caps\", \"rls\" FROM " + catalog.Tbl("role_object_caps") +
		                    " WHERE \"vcat\" = " + Lit(vcat) +
		                    " AND \"columns\" IS NOT NULL AND \"columns\" <> '' ORDER BY \"role\", \"vname\"");
		ResultRows objects_rows(*objects);
		for (idx_t o = 0; o < objects->RowCount(); o++) {
			auto role = objects_rows.GetValue(0, o).ToString();
			auto vname = objects_rows.GetValue(1, o).ToString();
			auto found = relations.find(vname);
			if (found == relations.end() || found->second.dead) {
				continue;
			}
			auto &relation = found->second;
			Principal principal;
			principal.roles = {role};
			// the policy of a capability the role holds (spec 145 unites only the rows holding it): select, else a verb
			TablePolicy policy;
			bool resolved = false;
			string capability = "select";
			for (idx_t attempt = 0; attempt < 2; attempt++) {
				try {
					policy = TablePolicy();
					resolved = catalog.ResolveTable(principal, NamePath::JoinKeys(vcat, vname), policy, capability);
				} catch (std::exception &) {
					TakeDenyReason(); // a read that refuses for another reason: that finding says it
					resolved = false;
					break;
				}
				if (!resolved || policy.caps.count(capability)) {
					break;
				}
				capability.clear();
				for (auto verb : {"delete", "update", "merge", "insert"}) {
					if (policy.caps.count(verb)) {
						capability = verb;
						break;
					}
				}
				if (capability.empty()) {
					resolved = false;
					break;
				}
			}
			if (!resolved || capability.empty() || !policy.caps.count(capability)) {
				continue;
			}
			bool nothing = policy.exposes_nothing;
			if (!nothing && relation.declared.empty() && relation.form != "view" && !policy.query.empty() &&
			    !policy.visible_columns.empty()) {
				// an object without a list: the names the grants keep, against the source as it binds now
				case_insensitive_set_t exposed;
				if (!Exposed(relation, exposed)) {
					continue;
				}
				nothing = true;
				for (auto &name : policy.visible_columns) {
					if (exposed.count(name)) {
						nothing = false;
						break;
					}
				}
			}
			if (!nothing) {
				continue;
			}
			// the stronger finding replaces the item-by-item ones for this grant: the role reads nothing, not less
			out.erase(std::remove_if(out.begin(), out.end(),
			                         [&](const Finding &finding) {
				                         return finding.vcat == vcat && finding.kind == "grant" &&
				                                finding.object == vname && finding.role == role &&
				                                finding.problem == "grant_column_missing";
			                         }),
			          out.end());
			Add("grant", vname, role, "grant_exposes_nothing",
			    "the grants leave this role no column of \"" + Named(vname) +
			        "\" - every read, DELETE and MERGE of it by the role refuses (specs 156, 157)",
			    "SELECT acl_grant_object(" + Lit(role) + ", " + Lit(vcat) + ", " + Lit(vname) + ", " +
			        Lit(Text(objects_rows.GetValue(2, o))) + ", " + Lit(Text(objects_rows.GetValue(3, o))) +
			        ", '<columns>')  -- name the columns of the object the role reads");
		}
	}

	//! `database.schema` of a physical schema path - the same split the schema writers make
	static void SplitSchema(const string &phys_path, string &database, string &schema) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(phys_path, path, error)) {
			database = phys_path;
			schema.clear();
			return;
		}
		database = path.Head();
		schema = path.Size() == 2 ? path.Leaf() : (path.Size() > 2 ? path.Rest().ToKey() : string());
	}

	void CheckSchemas() {
		// a live alias keeps its path in phys_path; an expansion keeps the source it was read from
		// in origin (spec 014) - either way, that is the physical schema the check asks about
		auto rows = Read("SELECT \"path\", \"phys_path\", \"origin\" FROM " + catalog.Tbl("schemas") +
		                 " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"path\"");
		ResultRows rows_rows(*rows);
		for (idx_t row = 0; row < rows->RowCount(); row++) {
			auto path = rows_rows.GetValue(0, row).ToString();
			auto origin = Text(rows_rows.GetValue(2, row));
			auto phys_path = Text(rows_rows.GetValue(1, row));
			if (phys_path.empty()) {
				phys_path = origin;
			}
			if (phys_path.empty()) {
				continue; // a schema that is only a name (a granted home, spec 016): nothing physical to ask
			}
			string database, schema;
			SplitSchema(phys_path, database, schema);
			auto known = Read("SELECT 1 FROM duckdb_schemas() WHERE database_name = " + Lit(database) +
			                  " AND schema_name = " + Lit(schema));
			if (known->RowCount() == 0) {
				Add("schema", path, "", "schema_missing",
				    "the physical schema \"" + phys_path + "\" does not exist (is its database attached?)",
				    "ALTER VIRTUAL SCHEMA " + Named(path) + " SET PHYS <path>  -- or DROP VIRTUAL SCHEMA " +
				        Named(path));
				continue;
			}
			if (origin.empty()) {
				continue; // a live alias shows what the source holds, by definition
			}
			// an expansion is a snapshot plus edits (spec 014): what the source gained since, and what
			// it lost, is what REFRESH [PRUNE] would change
			auto listing =
			    Read("SELECT table_name AS name FROM duckdb_tables() WHERE database_name = " + Lit(database) +
			         " AND schema_name = " + Lit(schema) +
			         " UNION SELECT view_name FROM duckdb_views() WHERE database_name = " + Lit(database) +
			         " AND schema_name = " + Lit(schema) + " AND NOT internal ORDER BY 1");
			ResultRows listing_rows(*listing);
			std::set<string> source_names; // exact: a case-sensitive source may hold two spellings
			vector<string> unrecorded, gone;
			auto recorded = Read("SELECT \"vname\" FROM " + catalog.Tbl("relations") +
			                     " WHERE \"vcat\" = " + Lit(vcat) + " AND \"origin\" = " + Lit(origin) + " AND " +
			                     KeyPrefixSql("\"vname\"", Lit(path)) + " ORDER BY 1");
			ResultRows recorded_rows(*recorded);
			auto dropped = Read("SELECT \"name\" FROM " + catalog.Tbl("schema_dropped") +
			                    " WHERE \"vcat\" = " + Lit(vcat) + " AND \"path\" = " + Lit(path));
			ResultRows dropped_rows(*dropped);
			std::set<string> recorded_names, dropped_names;
			for (idx_t i = 0; i < recorded->RowCount(); i++) {
				// spec 116: a record's leaf as the source names it (raw), compared with the source's listing
				string parent, leaf;
				NamePath::SplitLeaf(recorded_rows.GetValue(0, i).ToString(), parent, leaf);
				if (parent == path) {
					recorded_names.insert(leaf);
				}
			}
			for (idx_t i = 0; i < dropped->RowCount(); i++) {
				dropped_names.insert(dropped_rows.GetValue(0, i).ToString());
			}
			auto shown = !granted || SourceGranted(*granted, NamePath::FromKey(phys_path).Parts(), true);
			auto stored = catalog.NamesUnder(vcat, NamePath::QuotePart(NamePath::FromKey(path).Head()));
			for (idx_t i = 0; i < listing->RowCount(); i++) {
				auto name = listing_rows.GetValue(0, i).ToString();
				source_names.insert(name);
				if (!recorded_names.count(name) && !dropped_names.count(name)) {
					auto vname = NamePath::ChildKey(path, name);
					if (shown && CatalogBackend::CaseSibling(vname, stored)) {
						// spec 116: REFRESH never records a second spelling of a held name - the source's
						// object stays out until it is renamed (or the catalog's is)
						// the repair drops the catalog's record of the other spelling, so REFRESH records the
						// source's object; a schema or a grant holding the name has no such one-line repair
						auto held =
						    Read("SELECT \"vname\", \"form\" FROM " + catalog.Tbl("relations") +
						         " WHERE \"vcat\" = " + Lit(vcat) + " AND " + KeyEqSql("\"vname\"", Lit(vname)));
						ResultRows held_rows(*held);
						auto refresh = "ALTER VIRTUAL SCHEMA " + Named(path) + " REFRESH";
						auto repair =
						    held->RowCount() == 1
						        ? string(held_rows.GetValue(1, 0).ToString() == "view" ? "DROP VIRTUAL VIEW "
						                                                               : "DROP VIRTUAL TABLE ") +
						              Named(held_rows.GetValue(0, 0).ToString()) + "; " + refresh +
						              "  -- or rename the source object"
						        : refresh + "  -- after the source object is renamed: a schema or a grant of the "
						                    "catalog holds that name";
						Add("schema", path, "", "case_sibling",
						    "the source object \"" + name +
						        "\" differs only by case from a name the catalog holds - it is not recorded",
						    repair);
						continue;
					}
					unrecorded.push_back(name);
				}
			}
			for (auto &name : recorded_names) {
				if (!source_names.count(name)) {
					gone.push_back(name);
				}
			}
			std::sort(gone.begin(), gone.end());
			if (unrecorded.empty() && gone.empty()) {
				continue;
			}
			vector<string> parts;
			if (!unrecorded.empty()) {
				parts.push_back(
				    std::to_string(unrecorded.size()) + " source object(s) not recorded (" +
				    (shown ? StringUtil::Join(unrecorded, ", ") : string("named to whom the source is granted")) + ")");
			}
			if (!gone.empty()) {
				parts.push_back(std::to_string(gone.size()) + " recorded object(s) whose source is gone (" +
				                StringUtil::Join(gone, ", ") + ")");
			}
			Add("schema", path, "", "expansion_stale", StringUtil::Join(parts, "; "),
			    "ALTER VIRTUAL SCHEMA " + Named(path) + " REFRESH" + (gone.empty() ? "" : " PRUNE"));
		}
	}

	void CheckReferences() {
		auto rows = Read("SELECT \"name\", \"from_vname\", \"to_vname\", \"to_kind\" FROM " +
		                 catalog.Tbl("references") + " WHERE \"vcat\" = " + Lit(vcat) + " ORDER BY \"name\"");
		ResultRows rows_rows(*rows);
		for (idx_t row = 0; row < rows->RowCount(); row++) {
			auto name = rows_rows.GetValue(0, row).ToString();
			auto from = Text(rows_rows.GetValue(1, row));
			auto to = Text(rows_rows.GetValue(2, row));
			auto to_kind = Text(rows_rows.GetValue(3, row));
			auto repair = "DROP VIRTUAL REFERENCE " + Named(name);
			vector<string> problems;
			if (relations.find(from) == relations.end()) {
				problems.push_back("its FROM end \"" + from + "\" is not an object of the catalog");
			}
			bool to_function = StringUtil::CIEquals(to_kind, "function");
			if (to_function) {
				auto found = Read("SELECT 1 FROM " + catalog.Tbl("functions") + " WHERE \"vcat\" = " + Lit(vcat) +
				                  " AND \"vname\" = " + Lit(to) + " AND \"kind\" = 'table'");
				if (found->RowCount() == 0) {
					problems.push_back("its TO end \"" + to + "\" is not a table function of the catalog");
				}
			} else if (relations.find(to) == relations.end()) {
				problems.push_back("its TO end \"" + to + "\" is not an object of the catalog");
			}
			// the columns it names, against what the catalog knows of each end (a bare alias with no
			// stored schema is unknown here - not probed, as spec 022's visibility rule is not either)
			auto columns =
			    Read("SELECT \"side\", \"column\" FROM " + catalog.Tbl("reference_columns") +
			         " WHERE \"vcat\" = " + Lit(vcat) + " AND \"name\" = " + Lit(name) + " ORDER BY \"pos\"");
			ResultRows columns_rows(*columns);
			for (idx_t i = 0; i < columns->RowCount(); i++) {
				auto side = columns_rows.GetValue(0, i).ToString();
				auto column = Text(columns_rows.GetValue(1, i));
				bool from_side = StringUtil::CIEquals(side, "from");
				auto end = from_side ? from : to;
				if (!from_side && to_function) {
					continue;
				}
				auto found = relations.find(end);
				if (found == relations.end() || found->second.known.empty()) {
					continue;
				}
				bool has = false;
				for (auto &known : found->second.known) {
					has = has || StringUtil::CIEquals(known, column);
				}
				if (!has) {
					problems.push_back("it names column \"" + column + "\" of \"" + end +
					                   "\", which the object no longer has");
				}
			}
			if (!problems.empty()) {
				Add("reference", name, "", "reference_dangling", StringUtil::Join(problems, "; "), repair);
			}
		}
	}

	CatalogBackend &catalog;
	string vcat;
	vector<Finding> &out;
	//! spec 264: the sources whose objects the caller is shown by name; none given - every one
	optional_ptr<const vector<string>> granted;
	case_insensitive_map_t<Relation> relations;
};

} // namespace

vector<PolicyStore::CatalogFinding> PolicyStore::CatalogCheck(const string &only,
                                                              optional_ptr<const vector<string>> granted) {
	if (!catalog) {
		throw BinderException("acl_check_catalog requires a policy catalog - run acl_use_db() first");
	}
	vector<CatalogFinding> out;
	auto catalogs = catalog->Query("SELECT \"vcat\" FROM " + catalog->Tbl("catalogs") +
	                               (only.empty() ? string() : " WHERE \"vcat\" = " + Lit(only)) + " ORDER BY 1");
	ResultRows catalogs_rows(*catalogs);
	if (!only.empty() && catalogs->RowCount() == 0) {
		throw BinderException("acl admin: catalog \"%s\" does not exist", only);
	}
	for (idx_t row = 0; row < catalogs->RowCount(); row++) {
		CatalogChecker checker(*catalog, catalogs_rows.GetValue(0, row).ToString(), out, granted);
		checker.Run();
		SourcesNotGranted(catalogs_rows.GetValue(0, row).ToString(), out);
	}
	return out;
}

//! spec 120.5: an object an administrator below policy defined (created_roles: the roles the source gate bound when it
//! was written) that reads a physical source its roles are no longer granted - the GRANT SOURCE to run. Showing only:
//! nothing built is taken back (spec 118.3); the object goes on working.
void PolicyStore::SourcesNotGranted(const string &vcat, vector<CatalogFinding> &out) {
	struct Defined {
		string kind, name, roles, created_by;
		vector<std::pair<vector<string>, bool>> reads; // a physical name's parts; true = a schema path
	};
	vector<Defined> defined;
	auto split_key = [](const string &key, vector<string> &parts) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(key, path, error)) {
			return false;
		}
		parts = path.Parts();
		return true;
	};
	// spec 138: each name a body writes, by the entry duckdb binds it to - the gate's own judgment; what a view or a
	// function it names reads inside is not judged (the owner: the virtual catalog is a facade)
	auto instance = catalog->Db();
	auto body_reads = [&](const string &body, bool expression, Defined &into) {
		vector<vector<string>> references;
		try {
			BodyReferences(body, expression, references);
		} catch (std::exception &) {
			return; // a body that does not parse is definition_broken's - judged there
		}
		for (auto &reference : references) {
			vector<string> entry;
			try {
				entry = ResolvedReference(*instance, reference);
			} catch (std::exception &) { // NOLINT: ambiguous - the read fails, definition_broken's
				continue;
			}
			if (!entry.empty()) {
				into.reads.emplace_back(entry, false);
			}
		}
	};
	auto where = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"created_roles\" IS NOT NULL";
	// an alias of a function names a source only when its first part is an attached database (AuthorizeSources' rule)
	case_insensitive_set_t databases;
	{
		auto attached = catalog->Query("SELECT database_name FROM duckdb_databases()");
		ResultRows attached_rows(*attached);
		for (idx_t i = 0; i < attached_rows.Count(); i++) {
			databases.insert(attached_rows.GetValue(0, i).ToString());
		}
	}
	auto relations =
	    catalog->Query("SELECT \"vname\", \"form\", \"phys\", \"view_sql\", \"created_roles\", "
	                   "\"created_by\", \"rls\", (SELECT list(c.\"expr\") FROM " +
	                   catalog->Tbl("relation_columns") +
	                   " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\" AND c.\"expr\" IS NOT NULL"
	                   " AND trim(c.\"expr\") <> '' AND c.\"name\" IS NOT NULL) FROM " + // a star reads no table
	                   catalog->Tbl("relations") +
	                   " r" + where + " ORDER BY 1");
	ResultRows relation_rows(*relations);
	for (idx_t i = 0; i < relation_rows.Count(); i++) {
		Defined entry {Text(relation_rows.GetValue(1, i)) == "view" ? "view" : "table",
		               relation_rows.GetValue(0, i).ToString(),
		               Text(relation_rows.GetValue(4, i)),
		               Text(relation_rows.GetValue(5, i)),
		               {}};
		vector<string> parts;
		if (!Text(relation_rows.GetValue(2, i)).empty() && split_key(Text(relation_rows.GetValue(2, i)), parts)) {
			entry.reads.emplace_back(parts, false);
		}
		if (!Text(relation_rows.GetValue(3, i)).empty()) {
			body_reads(Text(relation_rows.GetValue(3, i)), false, entry);
		}
		if (!Text(relation_rows.GetValue(6, i)).empty()) {
			body_reads(Text(relation_rows.GetValue(6, i)), true, entry); // the relation's own RLS
		}
		auto expressions = relation_rows.GetValue(7, i);
		if (!expressions.IsNull()) {
			for (auto &expression : ListValue::GetChildren(expressions)) {
				body_reads(expression.ToString(), true, entry); // a computed or remapped column
			}
		}
		defined.push_back(std::move(entry));
	}
	auto schemas = catalog->Query("SELECT \"path\", \"phys_path\", \"created_roles\", \"created_by\" FROM " +
	                              catalog->Tbl("schemas") + where + " ORDER BY 1");
	ResultRows schema_rows(*schemas);
	for (idx_t i = 0; i < schema_rows.Count(); i++) {
		Defined entry {"schema",
		               schema_rows.GetValue(0, i).ToString(),
		               Text(schema_rows.GetValue(2, i)),
		               Text(schema_rows.GetValue(3, i)),
		               {}};
		vector<string> parts;
		if (!Text(schema_rows.GetValue(1, i)).empty() && split_key(Text(schema_rows.GetValue(1, i)), parts)) {
			entry.reads.emplace_back(parts, true);
		}
		defined.push_back(std::move(entry));
	}
	auto functions = catalog->Query("SELECT \"vname\", \"kind\", \"target\", \"template\", \"created_roles\", "
	                                "\"created_by\" FROM " +
	                                catalog->Tbl("functions") + where + " ORDER BY 1");
	ResultRows function_rows(*functions);
	for (idx_t i = 0; i < function_rows.Count(); i++) {
		Defined entry {"function",
		               function_rows.GetValue(0, i).ToString(),
		               Text(function_rows.GetValue(4, i)),
		               Text(function_rows.GetValue(5, i)),
		               {}};
		vector<string> parts;
		if (!Text(function_rows.GetValue(2, i)).empty() && split_key(Text(function_rows.GetValue(2, i)), parts) &&
		    parts.size() >= 2 && databases.count(parts[0])) {
			entry.reads.emplace_back(parts, false);
		}
		if (!Text(function_rows.GetValue(3, i)).empty()) {
			body_reads(Text(function_rows.GetValue(3, i)), Text(function_rows.GetValue(1, i)) == "scalar", entry);
		}
		defined.push_back(std::move(entry));
	}
	auto references = catalog->Query("SELECT \"name\", \"expr\", \"created_roles\", \"created_by\" FROM " +
	                                 catalog->Tbl("references") + where + " AND \"expr\" IS NOT NULL ORDER BY 1");
	ResultRows reference_rows(*references);
	for (idx_t i = 0; i < reference_rows.Count(); i++) {
		Defined entry {"reference",
		               reference_rows.GetValue(0, i).ToString(),
		               Text(reference_rows.GetValue(2, i)),
		               Text(reference_rows.GetValue(3, i)),
		               {}};
		body_reads(Text(reference_rows.GetValue(1, i)), true, entry); // ON EXPRESSION
		defined.push_back(std::move(entry));
	}
	for (auto &entry : defined) {
		Principal author;
		author.roles = StringUtil::Split(entry.roles, "\x1f");
		auto rights = AdminRightsOf(author);
		if (rights.Policy()) {
			continue; // its roles build over every source now
		}
		// the role the repair names: one that still administers (a token's roles may hold a broad data role too)
		string grantee;
		bool any_role = false;
		for (auto &role : author.roles) {
			any_role = any_role || RoleDefined(role);
			Principal one;
			one.roles = {role};
			if (grantee.empty() && AdminRightsOf(one).MayAdminister()) {
				grantee = role;
			}
		}
		auto granted = GrantedSources(rights);
		vector<string> missing;
		for (auto &read : entry.reads) {
			// a two-part object as the write's gate reads it: the schema duckdb finds it in (spec 137), none where the
			// database is not attached here (spec 264)
			auto parts = read.first;
			if (!read.second && parts.size() == 2) {
				auto readings = PhysicalObjectReadings(*catalog->Db(), parts);
				parts = readings.size() == 1 ? readings[0] : vector<string> {parts[0]};
			}
			bool schema_path = read.second || parts.size() == 1;
			if (SourceGranted(granted, parts, schema_path)) {
				continue;
			}
			// what to grant: the database and the schema it reads in, the database where that is not known
			auto source = NamePath::QuotePart(parts[0]);
			if (parts.size() >= (schema_path ? 2 : 3)) {
				source = NamePath::JoinKeys(source, NamePath::QuotePart(parts[1]));
			}
			if (std::find(missing.begin(), missing.end(), source) == missing.end()) {
				missing.push_back(source);
			}
		}
		auto shown_roles = StringUtil::Join(author.roles, ", ");
		for (auto &source : missing) {
			if (!any_role || grantee.empty()) {
				// the roles are gone (or administer nothing now): granting them a source would hand it to whoever
				// takes the name next - the object is the operator's to redefine or drop
				out.push_back(CatalogFinding {
				    vcat, entry.kind, entry.name, author.roles.empty() ? string() : author.roles[0],
				    "source_not_granted",
				    "defined by " + (entry.created_by.empty() ? string("(unknown)") : entry.created_by) + " as " +
				        shown_roles + ", it reads " + NamePath::Display(source) + " - and " +
				        (any_role ? "those roles administer nothing now" : "those roles no longer exist"),
				    "redefine or drop the object"});
				continue;
			}
			out.push_back(CatalogFinding {
			    vcat, entry.kind, entry.name, grantee, "source_not_granted",
			    "defined by " + (entry.created_by.empty() ? string("(unknown)") : entry.created_by) + " as " +
			        shown_roles + ", it reads " + NamePath::Display(source) +
			        ", outside the sources granted to those roles now - it goes on working; grant the source, or "
			        "redefine the object",
			    "GRANT SOURCE " + NamePath::KeyToGrammar(source) + " TO ROLE " +
			        NamePath::KeyToGrammar(NamePath::QuotePart(grantee))});
		}
	}
}

int64_t PolicyStore::CatalogRepairRelation(const string &vcat, const string &vname, const string &action_p,
                                           const string &spec) {
	if (!catalog) {
		throw BinderException("acl_repair_relation requires a policy catalog - run acl_use_db() first");
	}
	auto action = StringUtil::Lower(action_p);
	auto shape = catalog->Query("SELECT \"form\", \"phys\" FROM " + catalog->Tbl("relations") +
	                            " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname));
	if (shape->RowCount() == 0) {
		throw BinderException("acl admin: relation \"%s.%s\" does not exist", vcat, vname);
	}
	if (Text(shape->Collection().GetValue(0, 0)) == "view") {
		throw BinderException("acl admin: \"%s.%s\" is a view - ANALYZE VIRTUAL VIEW re-derives its schema, CREATE OR "
		                      "REPLACE VIRTUAL VIEW redefines it",
		                      vcat, vname);
	}
	auto phys = Text(shape->Collection().GetValue(1, 0));
	auto rows =
	    catalog->Query("SELECT \"name\", \"expr\", \"nullable\" FROM " + catalog->Tbl("relation_columns") +
	                   " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" = " + Lit(vname) + " ORDER BY \"pos\"");
	ResultRows rows_rows(*rows);
	if (rows->RowCount() == 0) {
		throw BinderException("acl admin: \"%s.%s\" declares no COLUMNS list - a bare alias reads the source live and "
		                      "has nothing to repair (declare COLUMNS to give it a shape)",
		                      vcat, vname);
	}
	Columns columns;
	case_insensitive_map_t<int8_t> marks;
	for (idx_t row = 0; row < rows->RowCount(); row++) {
		auto name = Text(rows_rows.GetValue(0, row)); // spec 158 stage 2: the star has no name, and is kept as it is
		columns.emplace_back(name, Text(rows_rows.GetValue(1, row)));
		auto nullable = rows_rows.GetValue(2, row);
		if (!nullable.IsNull()) {
			marks[name] = nullable.GetValue<bool>() ? 1 : 0;
		}
	}
	int64_t changed = 0;
	string error;
	if (action == "remap") {
		if (spec.empty()) {
			throw BinderException("acl admin: REMAP needs a list: name = expression, ...");
		}
		for (auto &column : SplitDeclaredColumns(spec, "the REMAP list")) {
			if (column.nullable >= 0) {
				// a mark is the declaration's (spec 048); in a REMAP `x NOT NULL` would be taken off the expression
				throw BinderException("acl admin: REMAP item \"%s\" carries a NULL mark - REMAP changes an expression; "
				                      "SET COLUMNS declares nullability",
				                      column.name);
			}
			std::pair<string, string> item {column.name, column.expr};
			if (item.second.empty()) {
				throw BinderException("acl admin: REMAP item \"%s\" states no expression (expected name = expression)",
				                      item.first);
			}
			auto entry = std::find_if(columns.begin(), columns.end(), [&](const std::pair<string, string> &column) {
				return StringUtil::CIEquals(column.first, item.first);
			});
			if (entry == columns.end()) {
				throw BinderException("acl admin: \"%s.%s\" declares no column \"%s\"", vcat, vname, item.first);
			}
			// probed to bind before anything is written: a remap to a name that is not there either
			// would trade one dead object for another
			if (!ItemBinds(*catalog, NamePath::KeyToSql(phys), item.second, error)) {
				throw BinderException("acl admin: \"%s.%s\": \"%s = %s\" does not bind against \"%s\": %s", vcat, vname,
				                      item.first, item.second, phys, error);
			}
			entry->second = item.second;
			changed++;
		}
	} else if (action == "drop_missing" || action == "drop_missing_and_masks") {
		bool and_masks = action == "drop_missing_and_masks";
		case_insensitive_set_t missing;
		for (auto &column : columns) {
			if (!acl_detail::IsStarItem(column) &&
			    !ItemBinds(*catalog, NamePath::KeyToSql(phys), EntryItem(column), error)) {
				missing.insert(column.first);
			}
		}
		if (missing.empty()) {
			return 0;
		}
		// The masks that would be orphaned: the object grants on this object. A catalog grant's mask
		// is not touched either way - it protects the column on every other object, and spec 038
		// refuses this object's reads for it, which the check reports as mask_broken.
		auto grants = catalog->Query("SELECT \"role\", \"caps\", \"rls\", \"columns\", \"masks\" FROM " +
		                             catalog->Tbl("role_object_caps") + " WHERE \"vcat\" = " + Lit(vcat) +
		                             " AND \"vname\" = " + Lit(vname) + " ORDER BY \"role\"");
		ResultRows grants_rows(*grants);
		struct Affected {
			string role, caps, rls;
			ColumnTest test;
			GrantMasks masks;
		};
		vector<Affected> affected;
		vector<string> orphaned;
		for (idx_t row = 0; row < grants->RowCount(); row++) {
			Affected grant {grants_rows.GetValue(0, row).ToString(), Text(grants_rows.GetValue(1, row)),
			                Text(grants_rows.GetValue(2, row)), ReadColumnTest(Text(grants_rows.GetValue(3, row))),
			                ReadMasks(Text(grants_rows.GetValue(4, row)))};
			bool touched = false;
			for (auto &mask : grant.masks) {
				if (missing.count(mask.first)) {
					orphaned.push_back("\"" + mask.first + "\" (role \"" + grant.role + "\")");
					touched = true;
				}
			}
			for (auto &name : grant.test.names) {
				touched = touched || missing.count(name) > 0; // its COLUMNS lose the name too (re-review)
			}
			if (touched) {
				affected.push_back(std::move(grant));
			}
		}
		if (!orphaned.empty() && !and_masks) {
			throw BinderException(
			    "acl admin: \"%s.%s\": dropping the missing column(s) would orphan the mask(s) on %s - "
			    "REMAP the column, alter those grants, or DROP MISSING COLUMNS AND MASKS",
			    vcat, vname, StringUtil::Join(orphaned, ", "));
		}
		// Not one transaction (each writer is its own, spec 034's version bump included), so the order is what keeps a
		// failure midway harmless (below). spec 156: an emptied list is no list - every column - so the object's may
		// not be emptied here
		Columns kept;
		for (auto &column : columns) {
			if (!missing.count(column.first)) {
				kept.push_back(column);
			}
		}
		if (kept.empty()) {
			throw BinderException("acl admin: \"%s.%s\": every declared column is missing - an object without a "
			                      "list reads every column of its source; SET COLUMNS to what it exposes, or drop it",
			                      vcat, vname);
		}
		// the grants without the vanished columns, judged before anything is written
		vector<std::pair<string, string>> rewrites; // the COLUMNS and MASK of each affected grant
		for (auto &grant : affected) {
			GrantMasks other;
			int64_t dropped = 0;
			for (auto &mask : grant.masks) {
				if (missing.count(mask.first)) {
					dropped++;
					continue;
				}
				other.push_back(mask);
			}
			auto test = grant.test;
			vector<string> names;
			for (auto &name : test.names) {
				if (!missing.count(name)) {
					names.push_back(name);
				}
			}
			if (test.kind == ColumnTest::Kind::ONLY && names.empty()) {
				// an empty list reads every column: the grant is left as it is - it names only vanished columns and
				// reads nothing (spec 156 refuses its reads; the check says grant_exposes_nothing) - alter or revoke it
				rewrites.emplace_back(string("\x01"), string());
				continue;
			}
			changed += dropped;
			test.names = names;
			if (test.kind == ColumnTest::Kind::EXCEPT && names.empty()) {
				test.kind = ColumnTest::Kind::ALL; // nothing left to leave out
			}
			rewrites.emplace_back(ColumnTestText(test), MasksText(other));
		}
		// the object's list is cut first: a grant still masking a vanished column refuses its reads meanwhile (a mask
		// that cannot be applied), so nothing widens; the grants are then written over the mended object
		columns = std::move(kept);
		changed += NumericCast<int64_t>(missing.size());
		CatalogAlterRelation(vcat, vname, "columns", "", columns, marks);
		for (idx_t i = 0; i < affected.size(); i++) {
			auto &grant = affected[i];
			if (rewrites[i].first == "\x01") {
				continue; // left as it is (above)
			}
			CatalogSetObjectCaps(grant.role, vcat, vname, grant.caps, grant.rls, rewrites[i].first, false, false, false,
			                     nullptr, &rewrites[i].second);
		}
		CatalogRefreshSchema(vcat, vname);
		return changed;
	} else {
		throw BinderException("acl admin: unknown repair action \"%s\" (remap, drop_missing, drop_missing_and_masks)",
		                      action_p);
	}
	CatalogAlterRelation(vcat, vname, "columns", "", columns, marks);
	CatalogRefreshSchema(vcat, vname); // the grants' projections and verdicts, over the mended object
	return changed;
}

namespace {

//! Carried on the table function: the store the check runs against
struct MaintenanceInfo : TableFunctionInfo {
	explicit MaintenanceInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

struct CheckBindData : FunctionData {
	string vcat;
	bool judged = false; // spec 264: `granted` holds the caller's sources
	vector<string> granted;
	shared_ptr<PolicyStore> store;
	unique_ptr<FunctionData> Copy() const override {
		auto copy = make_uniq<CheckBindData>();
		copy->vcat = vcat;
		copy->judged = judged;
		copy->granted = granted;
		copy->store = store;
		return std::move(copy);
	}
	bool Equals(const FunctionData &other_p) const override {
		auto &other = other_p.Cast<CheckBindData>();
		return vcat == other.vcat && judged == other.judged && granted == other.granted;
	}
};

struct CheckState : GlobalTableFunctionState {
	vector<Finding> rows;
	idx_t next = 0;
};

unique_ptr<FunctionData> CheckBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                   vector<Identifier> &names) {
	for (auto name : {"vcat", "kind", "object", "role", "problem", "detail", "repair"}) {
		names.push_back(Identifier(name));
		return_types.push_back(LogicalType::VARCHAR);
	}
	auto bind = make_uniq<CheckBindData>();
	bind->store = input.info->Cast<MaintenanceInfo>().store;
	if (!input.inputs.empty() && !input.inputs[0].IsNull()) {
		bind->vcat = bind->store->SpellCatalog(CatalogKey(input.inputs[0].ToString(), "acl_check_catalog", "catalog"));
	}
	if (input.inputs.size() > 1) {
		bind->judged = true;
		bind->granted = StringUtil::Split(input.inputs[1].IsNull() ? string() : input.inputs[1].ToString(), "\x1f");
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> CheckInit(ClientContext &, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<CheckBindData>();
	auto state = make_uniq<CheckState>();
	WakeLazySources(*bind.store); // spec 177: the check reads every source - the operator's own call too
	state->rows = bind.store->CatalogCheck(bind.vcat, bind.judged ? optional_ptr<const vector<string>>(&bind.granted)
	                                                              : nullptr); // the probes run here, once per scan
	return std::move(state);
}

void CheckScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<CheckState>();
	idx_t count = 0;
	while (state.next < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.rows[state.next++];
		output.data[0].SetValue(count, Value(row.vcat));
		output.data[1].SetValue(count, Value(row.kind));
		output.data[2].SetValue(count, Value(row.object));
		output.data[3].SetValue(count, row.role.empty() ? Value(LogicalType::VARCHAR) : Value(row.role));
		output.data[4].SetValue(count, Value(row.problem));
		output.data[5].SetValue(count, Value(row.detail));
		output.data[6].SetValue(count, Value(row.repair));
		count++;
	}
	output.SetChildCardinality(count);
}

//! acl_repair_relation(vcat, vname, action[, spec]) -> entries changed
void RepairRelationFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: the definition's writer
	vector<Value> counts;
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_repair_relation", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_repair_relation", "name"));
		auto action = RequiredArg(args, 2, row, "acl_repair_relation", "action");
		auto spec = OptionalArg(args, 3, row, "");
		counts.push_back(Value::BIGINT(StoreOf(state).CatalogRepairRelation(vcat, vname, action, spec)));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, counts[row]);
	}
}

} // namespace

void RegisterAclMaintenance(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	auto info = make_shared_ptr<MaintenanceInfo>(store);
	TableFunctionSet check(Identifier("acl_check_catalog"));
	// the third is AuthorizeSources': the catalog and the sources its caller is granted
	for (auto &arguments : {vector<LogicalType> {}, vector<LogicalType> {LogicalType::VARCHAR},
	                        vector<LogicalType> {LogicalType::VARCHAR, LogicalType::VARCHAR}}) {
		TableFunction function(Identifier("acl_check_catalog"), arguments, CheckScan, CheckBind, CheckInit);
		function.function_info = info;
		check.AddFunction(function);
	}
	loader.RegisterFunction(check);
	ScalarFunctionSet repair((Identifier("acl_repair_relation")));
	const LogicalType &v = LogicalType::VARCHAR;
	for (auto &arguments : {vector<LogicalType> {v, v, v}, vector<LogicalType> {v, v, v, v}}) {
		ScalarFunction function(Identifier("acl_repair_relation"), arguments, LogicalType::BIGINT, RepairRelationFunc);
		MarkAclScalar(function, store);
		repair.AddFunction(function);
	}
	loader.RegisterFunction(repair);
}

} // namespace acl
} // namespace duckdb
