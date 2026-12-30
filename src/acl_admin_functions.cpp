#include "acl_admin_functions.hpp"
#include "duckdb/parser/peg/compiled_grammar.hpp"
#include "duckdb/parser/peg/tokenizer/parser_tokenizer.hpp"
#include "acl_binding.hpp"
#include "acl_profile.hpp"
#include "acl_mgmt_answer.hpp"
#include "acl_platform.hpp"
#include "acl_door_common.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_connection.hpp"
#include "acl_node_load.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/scalar_function_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/keyword_helper.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/function_binder.hpp"
#include "duckdb/function/pragma_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "yyjson.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <set>
#include <thread>

namespace duckdb {
namespace acl {
namespace {

DatabaseInstance &DbOf(ExpressionState &state) {
	return *state.GetContext().db;
}

//! Top-level split: a comma inside quotes or parentheses belongs to an expression, not to the list
vector<string> SplitCsv(const string &csv) {
	vector<string> out;
	for (auto &part : SplitTopLevel(csv, ',')) {
		if (!part.empty()) {
			out.push_back(part);
		}
	}
	return out;
}

//! An object's declared column list (spec 150 4f: `SplitDeclaredColumns`, on duckdb's tokens): (name, expr) pairs, an
//! empty expr the source's column as it is; a nullability mark (spec 048) into `marks` by name
vector<std::pair<string, string>> ParseColumns(const string &csv, case_insensitive_map_t<int8_t> *marks = nullptr,
                                               const char *what = "the relation's column list",
                                               bool allow_star = false) {
	vector<std::pair<string, string>> columns;
	for (auto &column : SplitDeclaredColumns(csv, what, allow_star)) {
		if (marks && column.nullable >= 0) {
			(*marks)[column.name] = column.nullable;
		}
		columns.emplace_back(std::move(column.name), std::move(column.expr));
	}
	return columns;
}

//! The old grant functions carry caps as a csv list; the catalog stores a JSON object - each name once, as JSON
string CapsCsvToJson(const vector<string> &caps) {
	vector<string> items;
	case_insensitive_set_t named;
	for (auto &cap : caps) {
		if (named.insert(cap).second) {
			items.push_back(JsonQuote(StringUtil::Lower(cap)) + ": true");
		}
	}
	return "{" + StringUtil::Join(items, ", ") + "}";
}

//===--------------------------------------------------------------------===//
// Catalog backend control + catalog-model admin functions (spec 006)
//===--------------------------------------------------------------------===//

//! acl_use_db(db_name [, schema [, init]]): switch the store to the catalog backend reading policy
//! from the ATTACHed database; init=true creates/migrates the managed schema first.
void AclUseDbFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto db_name = RequiredArg(args, 0, row, "acl_use_db", "database name");
		auto schema = OptionalArg(args, 1, row, "acl");
		bool init = false;
		if (args.ColumnCount() > 2) {
			auto value = args.GetValue(2, row);
			init = !value.IsNull() && value.GetValue<bool>();
		}
		StoreOf(state).EnableCatalog(DbOf(state), db_name, schema, init);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_use_functions(slot_map_json): switch the store to the function-driver policy source - the
//! contract slots name registered table functions; arguments carry the selection keys (spec 008)
void AclUseFunctionsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto map_json = RequiredArg(args, 0, row, "acl_use_functions", "slot map");
		StoreOf(state).EnableFunctions(DbOf(state), map_json);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! What the written statement promised about existence. The legacy `ADD` forms promise nothing and
//! keep upserting; `CREATE` refuses to overwrite, `OR REPLACE` overwrites, `IF NOT EXISTS` skips.
//! Returns false when the write must be skipped (spec 013).
bool AllowWrite(PolicyStore &store, const string &vcat, const string &vname, const string &kind, const string &mode) {
	if (mode.empty() || mode == "upsert" || mode == "replace") {
		return true;
	}
	if (mode != "create" && mode != "skip") {
		throw BinderException("acl admin: unknown write mode \"%s\"", mode);
	}
	if (!store.CatalogObjectExists(vcat, vname, kind)) {
		return true;
	}
	if (mode == "skip") {
		return false;
	}
	// what is named: a catalog and a role by themselves, anything else inside its catalog
	auto named = kind == "catalog" ? "virtual catalog \"" + vname + "\""
	             : kind == "role"  ? "role \"" + vname + "\""
	                               : "\"" + vcat + "." + vname + "\"";
	throw BinderException("acl admin: %s already exists - use CREATE OR REPLACE to overwrite it, or "
	                      "CREATE ... IF NOT EXISTS to keep the existing one",
	                      named);
}

//! acl_add_reference(vcat, name, from, to [, to_kind, args, pairs, expr, cardinality, optional,
//! join_method, comment, mode]): declare a join path between two objects of the virtual catalog
//! (spec 022). A hint, never enforced. `to_kind` is "relation" (default) or "function"; `args` is the
//! argument substitution of a function end ("param => column, …") and `pairs`/`expr` the join
//! condition, which for a function end names columns of its result.
void AclAddReferenceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_add_reference", "catalog"));
		auto name = StoreOf(state).SpellReference(vcat, KeyArg(args, 1, row, "acl_add_reference", "name"),
		                                          OptionalArg(args, 12, row, "") != "skip");
		auto from_vname = StoreOf(state).SpellName(vcat, KeyArg(args, 2, row, "acl_add_reference", "from"));
		auto to_vname = StoreOf(state).SpellName(vcat, KeyArg(args, 3, row, "acl_add_reference", "to"));
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, name, "reference", OptionalArg(args, 12, row, ""))) {
			continue;
		}
		auto optional_text = OptionalArg(args, 9, row, "");
		store.CatalogAddReference(vcat, name, from_vname, to_vname, OptionalArg(args, 4, row, ""),
		                          OptionalArg(args, 5, row, ""), OptionalArg(args, 6, row, ""),
		                          OptionalArg(args, 7, row, ""), OptionalArg(args, 8, row, ""),
		                          StringUtil::CIEquals(optional_text, "true"), OptionalArg(args, 10, row, ""),
		                          OptionalArg(args, 11, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_reference(vcat, name [, mode]): remove a declared join path
void AclDropReferenceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_drop_reference", "catalog"));
		auto name = StoreOf(state).SpellReference(vcat, KeyArg(args, 1, row, "acl_drop_reference", "name"));
		auto &store = StoreOf(state);
		auto mode = OptionalArg(args, 2, row, "");
		if (mode == "skip" && !store.CatalogObjectExists(vcat, name, "reference")) {
			continue;
		}
		if (mode != "skip" && !store.CatalogObjectExists(vcat, name, "reference")) {
			throw BinderException("acl admin: reference \"%s.%s\" does not exist", vcat, name);
		}
		store.CatalogDropReference(vcat, name);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_create_catalog(vcat [, comment]): register a virtual catalog (a shared tree of virtual names)
void AclCreateCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_create_catalog", "catalog"),
		                                        OptionalArg(args, 2, row, "") != "skip");
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, vcat, "catalog", OptionalArg(args, 2, row, ""))) {
			continue;
		}
		store.CatalogCreate(vcat, OptionalArg(args, 1, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! `DROP … IF EXISTS`: nothing to drop is not an error. Any other mode leaves the drop to report a
//! missing target itself, which is what makes a typo visible (spec 010).
bool AllowDrop(PolicyStore &store, const string &vcat, const string &vname, const string &kind, const string &mode) {
	return mode != "skip" || store.CatalogObjectExists(vcat, vname, kind);
}

//! A comment written inline with the object (`… COMMENT '…'`). It is a second write rather than a
//! column of the add: the object's identity is what the add stores, and the comment path (spec 010)
//! already knows where a comment lives for each kind.
void SetInlineComment(PolicyStore &store, const string &vcat, const string &vname, const string &kind,
                      const string &comment) {
	if (comment.empty()) {
		return;
	}
	store.CatalogSetComment(vcat, vname, kind, "", comment);
}

//! acl_add_relation(vcat, vname, phys, cols_csv, rls[, comment, mode]): define a relation inside a
//! virtual catalog; no columns and no RLS -> a writable alias (RENAME), otherwise a read-only subquery
void AclAddRelationFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_add_relation", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_add_relation", "name"),
		                                      OptionalArg(args, 6, row, "") != "skip");
		auto phys_key = KeyArg(args, 2, row, "acl_add_relation", "phys");
		case_insensitive_map_t<int8_t> marks;
		auto columns = ParseColumns(OptionalArg(args, 3, row, ""), &marks, "the relation's column list", true);
		auto rls = OptionalArg(args, 4, row, "");
		auto pk = OptionalArg(args, 7, row, "");
		// renaming is not restricting: a pure rename list keeps the relation writable
		auto form = rls.empty() && (columns.empty() || RenameOnlyColumns(columns)) ? "alias" : "subquery";
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, vname, "relation", OptionalArg(args, 6, row, ""))) {
			continue; // IF NOT EXISTS over an existing object: its name is not even read (review 137)
		}
		auto phys = store.SpellRelationPhysical(phys_key);
		// spec 172: ON INSERT / ON UPDATE as written (the grammar always passes both); a shorter call keeps the stored
		string on_insert = OptionalArg(args, 8, row, ""), on_update = OptionalArg(args, 9, row, "");
		bool stated = args.ColumnCount() > 8;
		store.CatalogAddRelation(vcat, vname, form, phys, "", rls, columns, "", pk, marks,
		                         stated ? &on_insert : nullptr, stated ? &on_update : nullptr);
		SetInlineComment(store, vcat, vname, "relation", OptionalArg(args, 5, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_add_view(vcat, vname, select_sql): a virtual view (full SQL definition, read-only)
void AclAddViewFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_add_view", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_add_view", "name"),
		                                      OptionalArg(args, 5, row, "") != "skip");
		auto sql = RequiredArg(args, 2, row, "acl_add_view", "SQL");
		// a declared column list (the CREATE VIEW shape) is stored as-is instead of being probed
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, vname, "relation", OptionalArg(args, 5, row, ""))) {
			continue;
		}
		store.CatalogAddRelation(vcat, vname, "view", "", sql, "", {}, OptionalArg(args, 3, row, ""),
		                         OptionalArg(args, 6, row, ""), {});
		SetInlineComment(store, vcat, vname, "relation", OptionalArg(args, 4, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_add_schema_alias(vcat, alias_path, phys_path): expose a whole physical schema under a virtual
//! prefix; any name below it RENAMEs in place, existence is the binder's business
void AclAddSchemaAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_add_schema_alias", "catalog"));
		auto alias = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_add_schema_alias", "alias path"),
		                                      OptionalArg(args, 4, row, "") != "skip");
		auto phys = StoreOf(state).SpellPhysical(KeyArg(args, 2, row, "acl_add_schema_alias", "phys path"));
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, alias, "schema", OptionalArg(args, 4, row, ""))) {
			continue;
		}
		store.CatalogAddSchemaAlias(vcat, alias, phys);
		SetInlineComment(store, vcat, alias, "schema", OptionalArg(args, 3, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! spec 113 / 154: a record is written on the store's own connection, so it does not ride the client's transaction -
//! dbt swaps inside one. Each record write of the transaction keeps what it did (`RecordWrite`: the names' rows before
//! and after, read in its own transaction) and a ROLLBACK takes them back newest first (CatalogUndoRecordWrite): a
//! record created goes, a record dropped comes back only into a store nobody else wrote since, a replaced view or a
//! rename is put back while its rows are what the write left. A step not undone stays as the write left it, with a
//! `policy` event `record_not_undone` - an operator's write meanwhile is never undone over. A COMMIT keeps them. Only
//! a record: an operator's own acl_* call commits at once, like every management write. The physical DDL was the
//! client's, and rolls back with it.
struct RecordUndo : ClientContextState {
	struct Step {
		string vcat;
		PolicyStore::RecordWrite write;
		bool rename = false;        // a rename's names: the old, then the new
		bool takes_created = false; // a rename of a record this transaction created
	};
	weak_ptr<PolicyStore> store;
	vector<Step> steps;
	vector<int64_t> own;                         // the policy versions this transaction's record writes committed
	std::set<std::pair<string, string>> created; // the names whose record this transaction created, where it is now

	explicit RecordUndo(weak_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	void Wrote(const string &vcat, PolicyStore::RecordWrite write, bool rename) {
		own.push_back(write.version);
		if (write.names.empty()) {
			return;
		}
		Step step;
		step.vcat = vcat;
		step.rename = rename;
		auto &first = write.names[0];
		auto at = std::make_pair(vcat, first.first);
		if (rename && write.names.size() == 2) {
			step.takes_created = created.erase(at) > 0;
			if (step.takes_created && !write.names[1].second.after.record.empty()) {
				created.insert(std::make_pair(vcat, write.names[1].first));
			}
		} else if (first.second.before.record.empty() && !first.second.after.record.empty()) {
			created.insert(at);
		} else if (first.second.after.record.empty()) {
			created.erase(at);
		}
		step.write = std::move(write);
		steps.push_back(std::move(step));
	}
	void Clear() {
		steps.clear();
		own.clear();
		created.clear();
	}
	void TransactionBegin(MetaTransaction &, ClientContext &) override {
		Clear(); // a step belongs to the transaction that wrote it, whatever ended the last one
	}
	void TransactionCommit(MetaTransaction &, ClientContext &) override {
		Clear();
	}
	void TransactionRollback(MetaTransaction &, ClientContext &, optional_ptr<ErrorData>) override {
		auto locked = store.lock();
		auto undo = std::move(steps);
		auto versions = std::move(own);
		Clear();
		if (!locked) {
			return;
		}
		// spec 107: what lineage was told, per name - before the transaction what its first step found, then each
		// drop's DROP and each rename's DROP of the old name and CREATE of the new; a register tells nothing
		std::map<std::pair<string, string>, bool> announced;
		for (auto &step : undo) {
			for (auto &name : step.write.names) {
				announced.emplace(std::make_pair(step.vcat, name.first), !name.second.before.record.empty());
			}
			auto &first = step.write.names[0];
			if (step.rename) {
				if (!first.second.before.record.empty()) { // a live alias's object moved no record and told nothing
					announced[std::make_pair(step.vcat, first.first)] = false;
					announced[std::make_pair(step.vcat, step.write.names[1].first)] = true;
				}
			} else if (!first.second.before.record.empty() && first.second.after.record.empty()) {
				announced[std::make_pair(step.vcat, first.first)] = false;
			}
		}
		for (auto it = undo.rbegin(); it != undo.rend(); ++it) {
			Undo(*locked, *it, versions);
		}
		auto store_in_use = undo.empty() ? string() : undo.back().write.store;
		for (auto &name : announced) {
			try {
				locked->NoteDefinitionLineageIfChanged(name.first.first, name.first.second, name.second, store_in_use);
			} catch (...) {
				// lineage never fails what the store did
			}
		}
	}

private:
	static void Undo(PolicyStore &store, const Step &step, vector<int64_t> &versions) {
		auto &names = step.write.names;
		auto object = step.vcat + "." + names.back().first; // keys joined by '.' are a key
		const char *reason = "refused";
		const char *why = "the policy store refused the undo - the record stays as it was written";
		try {
			// spec 116: a name the rows go back to may have been taken meanwhile under another case - then the
			// step is skipped, never a second spelling
			for (auto &name : names) {
				if (!name.second.before.record.empty() && name.second.after.record.empty()) {
					store.SpellName(step.vcat, name.first, true);
				}
			}
		} catch (...) {
			store.AuditRecordNotUndone(object, "name_taken",
			                           "its name is taken in another case since - the record stays as it was written");
			return;
		}
		// a write of the store meanwhile (every write moves its version) conflicts with the undo's: try again
		for (idx_t attempt = 0; attempt < 5; attempt++) {
			try {
				switch (store.CatalogUndoRecordWrite(step.vcat, step.write, versions, step.takes_created)) {
				case PolicyStore::RecordUndoOutcome::UNDONE:
					return;
				case PolicyStore::RecordUndoOutcome::CHANGED_SINCE:
					reason = "changed_since";
					why = "another write changed it since - it stays as that write left it";
					break;
				case PolicyStore::RecordUndoOutcome::WRITTEN_SINCE:
					reason = "written_since";
					why = "the policy store was written since its DROP - the drop stands: add the record and its "
					      "grants again";
					break;
				case PolicyStore::RecordUndoOutcome::OTHER_STORE:
					reason = "other_store";
					why = "the policy store was switched since - nothing was written to either";
					break;
				}
				break;
			} catch (std::exception &ex) {
				// duckdb's conflicts, a REPEATABLE READ store's serialization failures, a deadlock
				string text = ex.what();
				bool transient = StringUtil::Contains(text, "onflict") || StringUtil::Contains(text, "serializ") ||
				                 StringUtil::Contains(text, "eadlock");
				if (transient && attempt + 1 < 5) {
					std::this_thread::sleep_for(std::chrono::milliseconds(20 * (attempt + 1)));
					continue;
				}
				break;
			} catch (...) {
				break;
			}
		}
		store.AuditRecordNotUndone(object, reason, why);
	}
};

//! spec 154: set while RunRecord runs a record's scalar - nothing else's write is undone at a ROLLBACK
thread_local bool running_record = false;

//! The undo a record write inside a client's transaction joins - none for any other caller, none in autocommit (the
//! DDL committed before its record ran)
optional_ptr<RecordUndo> UndoOf(ExpressionState &state) {
	auto &context = state.GetContext();
	if (!running_record || !context.transaction.HasActiveTransaction() || context.transaction.IsAutoCommit()) {
		return nullptr;
	}
	return context.registered_state
	    ->GetOrCreate<RecordUndo>("acl_record_undo", weak_ptr<PolicyStore>(SharedStoreOf(state)))
	    .get();
}

//! Runs one record write and queues what it did for the transaction's ROLLBACK - also when something after its commit
//! threw (its lineage note): the write is in the store either way
template <class RUN>
void RecordWriteStep(ExpressionState &state, const string &vcat, bool rename, RUN &&run) {
	auto undo = UndoOf(state);
	PolicyStore::RecordWrite write;
	try {
		run(undo ? &write : nullptr);
	} catch (...) {
		if (undo && write.version != 0) {
			undo->Wrote(vcat, std::move(write), rename);
		}
		throw;
	}
	if (undo) {
		undo->Wrote(vcat, std::move(write), rename);
	}
}

//! spec 151: what a principal's DDL recorded inside a client's transaction, probed again once it committed - the
//! record's probes (type facts, spec 099; a view's columns, spec 010) run on a connection of the store's, which cannot
//! see a table made in that transaction. Each record's name is queued; a rename queues its new one (dbt's
//! `CREATE m__tmp; RENAME m__tmp TO m`). A refresh that fails leaves `types_stale` / `schema_stale` to
//! acl_check_catalog.
struct RefreshAtCommit : ClientContextState {
	weak_ptr<PolicyStore> store;
	vector<std::pair<string, string>> relations;

	explicit RefreshAtCommit(weak_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	void TransactionCommit(MetaTransaction &, ClientContext &) override {
		auto locked = store.lock();
		auto pending = std::move(relations);
		relations.clear();
		if (!locked) {
			return;
		}
		for (auto &relation : pending) {
			try {
				locked->CatalogRefreshSchema(relation.first, relation.second);
			} catch (...) {
				// the record stands; the check reports what it lacks
			}
		}
	}
	void TransactionRollback(MetaTransaction &, ClientContext &, optional_ptr<ErrorData>) override {
		relations.clear();
	}
};

void RefreshRecordAtCommit(ExpressionState &state, const string &vcat, const string &vname) {
	auto &context = state.GetContext();
	if (!context.transaction.HasActiveTransaction() || context.transaction.IsAutoCommit()) {
		return; // in autocommit the DDL committed before its record ran: the record's own probes saw it
	}
	auto later = context.registered_state->GetOrCreate<RefreshAtCommit>("acl_record_refresh_at_commit",
	                                                                    weak_ptr<PolicyStore>(SharedStoreOf(state)));
	later->relations.emplace_back(vcat, vname);
}

//! acl_register_created(vcat, vname, phys, origin): the one write a principal's own DDL performs
//! (spec 016). Deliberately narrow - it can only add an alias-form record for an object that was just
//! created, with no form, projection or policy to choose - and it is unreachable from a principal's
//! query, where every acl_* name is denied (spec 009).
void AclRegisterCreatedFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		AuthorScope author(OptionalArg(args, 4, row, "")); // spec 120.5: the rewriter names the author
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_register_created", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_register_created", "name"), true);
		auto phys = StoreOf(state).SpellRelationPhysical(KeyArg(args, 2, row, "acl_register_created", "phys"));
		RecordWriteStep(state, vcat, false, [&](optional_ptr<PolicyStore::RecordWrite> write) {
			StoreOf(state).CatalogRegisterCreated(vcat, vname, phys, OptionalArg(args, 3, row, ""), write);
		});
		RefreshRecordAtCommit(state, vcat, vname);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_register_view(vcat, vname, body[, author[, query]]): the write a role's own CREATE VIEW performs (spec 018) -
//! `body` its author's resolution (the view's shape, spec 169) and `query` the view as written, its relations
//! qualified: what each reader reads, under the reader's grants. Without `query` the view reads `body` (an
//! operator's form) - only the rewriter composes this record
void AclRegisterViewFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		AuthorScope author(OptionalArg(args, 3, row, "")); // spec 120.5: the rewriter names the author
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_register_view", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_register_view", "name"), true);
		auto body = RequiredArg(args, 2, row, "acl_register_view", "body");
		auto query = OptionalArg(args, 4, row, "");
		RecordWriteStep(state, vcat, false, [&](optional_ptr<PolicyStore::RecordWrite> write) {
			StoreOf(state).CatalogRegisterView(vcat, vname, body, query, write);
		});
		RefreshRecordAtCommit(state, vcat, vname);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_rename_relation(vcat, vname, new_vname[, new_phys]): the write a principal's own RENAME performs
//! (spec 113), composed by the rewriter after its checks - unreachable from a principal's query
void AclRenameRelationFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_rename_relation", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_rename_relation", "name"));
		auto new_vname = StoreOf(state).SpellName(vcat, KeyArg(args, 2, row, "acl_rename_relation", "new name"), true);
		// a live alias's object moves no record: its step writes nothing back
		RecordWriteStep(state, vcat, true, [&](optional_ptr<PolicyStore::RecordWrite> write) {
			StoreOf(state).CatalogRenameRelation(vcat, vname, new_vname, OptionalArg(args, 3, row, ""), write);
		});
		RefreshRecordAtCommit(state, vcat, new_vname);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_register_existing(vcat, vname, phys, origin): the VIRTUAL ONLY form of the above - it records
//! an object that must already exist physically, and refuses if it does not (spec 016)
void AclRegisterExistingFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		AuthorScope author(OptionalArg(args, 4, row, "")); // spec 120.5: the rewriter names the author
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_register_existing", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_register_existing", "name"), true);
		auto phys = StoreOf(state).SpellRelationPhysical(KeyArg(args, 2, row, "acl_register_existing", "phys"));
		auto &store = StoreOf(state);
		if (!store.PhysicalObjectExists(phys)) {
			throw BinderException("acl: \"%s\" does not exist - this role may register objects, not create them "
			                      "(VIRTUAL ONLY)",
			                      phys);
		}
		RecordWriteStep(state, vcat, false, [&](optional_ptr<PolicyStore::RecordWrite> write) {
			store.CatalogRegisterCreated(vcat, vname, phys, OptionalArg(args, 3, row, ""), write);
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! A grant's comment argument (spec 234): false when the call gives none, or NULL - the grant keeps the one it has.
//! The grant functions see their NULLs for that; any other is refused, where duckdb would answer NULL and grant nothing
bool WrittenComment(DataChunk &args, idx_t col, idx_t row, const char *function, string &comment) {
	for (idx_t arg = 0; arg < args.ColumnCount(); arg++) {
		if (arg != col && args.GetValue(arg, row).IsNull()) {
			throw BinderException("%s: argument %s is NULL", function, std::to_string(arg + 1));
		}
	}
	if (col >= args.ColumnCount() || args.GetValue(col, row).IsNull()) {
		return false;
	}
	comment = args.GetValue(col, row).ToString();
	return true;
}

//! acl_grant_schema(role, vcat, path, caps_json[, comment]) / acl_revoke_schema(role, vcat, path):
//! the middle level of the grant chain (spec 015) - capabilities only, materialised down the subtree
void AclGrantSchemaFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_schema");
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 1, row, "acl_grant_schema", "catalog"));
		auto path = StoreOf(state).SpellName(vcat, KeyArg(args, 2, row, "acl_grant_schema", "schema path"));
		auto &store = StoreOf(state);
		bool virtual_only = false;
		if (args.ColumnCount() > 6) {
			auto value = args.GetValue(6, row);
			virtual_only = !value.IsNull() && value.GetValue<bool>();
		}
		// the role's catalog grant is ensured in the schema grant's own write: a refused grant leaves none behind
		string comment;
		auto said = WrittenComment(args, 4, row, "acl_grant_schema", comment);
		store.CatalogGrantSchema(
		    role, vcat, path, OptionalArg(args, 3, row, ""), said ? optional_ptr<const string>(&comment) : nullptr,
		    store.SpellPhysical(NameKey(OptionalArg(args, 5, row, ""), "acl_grant_schema", "into")), virtual_only,
		    true);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclRevokeSchemaFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_revoke_schema");
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 1, row, "acl_revoke_schema", "catalog"));
		auto path = StoreOf(state).SpellName(vcat, KeyArg(args, 2, row, "acl_revoke_schema", "schema path"));
		StoreOf(state).CatalogRevokeSchema(role, vcat, path);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_rematerialize_schema_caps(vcat[, path]): rebuild a subtree's inherited grants - the repair
//! call for a materialisation that drifted (spec 015)
void AclRematerializeSchemaCapsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_rematerialize_schema_caps", "catalog"));
		StoreOf(state).CatalogRematerializeSchemaCaps(
		    vcat, NameKey(OptionalArg(args, 1, row, ""), "acl_rematerialize_schema_caps", "schema path"));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_expand_schema(vcat, path, phys_path[, comment, mode]): register one virtual record per object
//! the physical schema holds right now (spec 014)
void AclExpandSchemaFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_expand_schema", "catalog"));
		auto path = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_expand_schema", "schema path"),
		                                     OptionalArg(args, 4, row, "") != "skip");
		auto phys = StoreOf(state).SpellPhysical(KeyArg(args, 2, row, "acl_expand_schema", "phys path"));
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, path, "schema", OptionalArg(args, 4, row, ""))) {
			continue;
		}
		store.CatalogExpandSchema(vcat, path, phys);
		SetInlineComment(store, vcat, path, "schema", OptionalArg(args, 3, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_refresh_schema_objects(vcat, path[, prune]): re-read an expansion's source; returns how many
//! records were added (and, with prune, removed)
void AclRefreshSchemaObjectsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: created_by
	vector<Value> counts;
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_refresh_schema_objects", "catalog"));
		auto path = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_refresh_schema_objects", "schema path"));
		bool prune = false;
		if (args.ColumnCount() > 2) {
			auto value = args.GetValue(2, row);
			prune = !value.IsNull() && value.GetValue<bool>();
		}
		counts.push_back(Value::BIGINT(StoreOf(state).CatalogRefreshSchemaObjects(vcat, path, prune)));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, counts[row]);
	}
}

void AddFunction(DataChunk &args, ExpressionState &state, Vector &result, const char *what, const char *kind,
                 const char *form) {
	AuthorScope author(state); // spec 120.5: created_by
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, what, "catalog"));
		auto vname =
		    StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, what, "name"), OptionalArg(args, 6, row, "") != "skip");
		bool is_alias = string(form) == "alias";
		auto definition =
		    is_alias ? KeyArg(args, 2, row, what, "target") : RequiredArg(args, 2, row, what, "definition");
		// the declared signature and result (the CREATE MACRO shape): the signature types the probe's
		// NULLs, and a declared result replaces the probe entirely
		auto &store = StoreOf(state);
		if (!AllowWrite(store, vcat, vname, kind, OptionalArg(args, 6, row, ""))) {
			continue;
		}
		store.CatalogAddFunction(vcat, vname, kind, form, is_alias ? definition : "", is_alias ? "" : definition,
		                         OptionalArg(args, 3, row, ""), OptionalArg(args, 4, row, ""),
		                         OptionalArg(args, 7, row, ""), {});
		SetInlineComment(store, vcat, vname, kind, OptionalArg(args, 5, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_set_key(vcat, vname, kind, pk_csv): the declared primary key of an existing object; an
//! empty csv drops it (spec 048)
void AclSetKeyFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_set_key", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_set_key", "name"));
		auto kind = RequiredArg(args, 2, row, "acl_set_key", "kind");
		StoreOf(state).CatalogSetKey(vcat, vname, kind, OptionalArg(args, 3, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_add_table_function(vcat, vname, sql_template) / _alias(vcat, vname, target)
void AclAddTableFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AddFunction(args, state, result, "acl_add_table_function", "table", "macro");
}
void AclAddTableFunctionAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AddFunction(args, state, result, "acl_add_table_function_alias", "table", "alias");
}
//! acl_add_scalar(vcat, vname, expr_template) / _alias(vcat, vname, target)
void AclAddScalarCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AddFunction(args, state, result, "acl_add_scalar", "scalar", "macro");
}
void AclAddScalarAliasCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AddFunction(args, state, result, "acl_add_scalar_alias", "scalar", "alias");
}

//! acl_grant_catalog(role, vcat, caps_json, is_main[, rls, columns[, versions[, comment]]]): grant a virtual catalog to
//! a role. rls/columns are the grant's own policy (spec 011): they narrow every object of the catalog for this role -
//! the predicate is AND-ed onto the objects', the column list intersects theirs; versions (spec 167) the versions of a
//! time-travel table it reads ('' = not stated: the current version, spec 168).
void AclGrantCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_catalog");
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 1, row, "acl_grant_catalog", "catalog"));
		// an omitted caps argument is "unspecified", which the resolver reads as the read-only
		// default; an explicit '{}' is "no capabilities" (spec 012)
		auto caps = OptionalArg(args, 2, row, "");
		bool is_main = false;
		if (args.ColumnCount() > 3) {
			auto value = args.GetValue(3, row);
			is_main = !value.IsNull() && value.GetValue<bool>();
		}
		auto versions = OptionalArg(args, 6, row, "");
		string comment;
		auto said = WrittenComment(args, 7, row, "acl_grant_catalog", comment);
		StoreOf(state).CatalogGrant(role, vcat, caps, is_main, OptionalArg(args, 4, row, ""),
		                            OptionalArg(args, 5, row, ""), true, true, &versions,
		                            said ? optional_ptr<const string>(&comment) : nullptr);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_object(role, vcat, vname, caps_json[, rls, columns[, versions[, masks[, comment]]]]): grant one object of
//! a catalog, with the capabilities and the policy this role gets on it (spec 011); versions (spec 167) '' = the
//! catalog grant's; columns (spec 158) `name, …` / `*` / `* EXCLUDE (name, …)`, masks `<column> AS <expression>, …`
void AclGrantObjectFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_object");
		auto caps = OptionalArg(args, 3, row, "");
		auto rls = OptionalArg(args, 4, row, "");
		auto columns = OptionalArg(args, 5, row, "");
		auto versions = OptionalArg(args, 6, row, "");
		auto masks = OptionalArg(args, 7, row, "");
		auto &store = StoreOf(state);
		string vcat, vname;
		store.ReadTogether([&]() {
			vcat = store.SpellCatalog(CatalogArg(args, 1, row, "acl_grant_object", "catalog"));
			vname = store.SpellName(vcat, KeyArg(args, 2, row, "acl_grant_object", "name"));
			// a grant on an object nobody defined is a policy that never applies: refuse it now
			store.CatalogRequireGrantTarget(vcat, vname, !rls.empty() || !columns.empty() || !masks.empty(), caps);
		});
		// the role's catalog grant is ensured in the object grant's own write: a refused grant leaves none behind
		string comment;
		auto said = WrittenComment(args, 8, row, "acl_grant_object", comment);
		store.CatalogSetObjectCaps(role, vcat, vname, caps, rls, columns, true, true, true, &versions, &masks,
		                           said ? optional_ptr<const string>(&comment) : nullptr);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclRevokeCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_revoke_catalog");
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 1, row, "acl_revoke_catalog", "catalog"));
		StoreOf(state).CatalogRevoke(role, vcat);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDropRelationFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_drop_relation", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_drop_relation", "name"));
		auto &store = StoreOf(state);
		if (AllowDrop(store, vcat, vname, "relation", OptionalArg(args, 2, row, ""))) {
			RecordWriteStep(state, vcat, false, [&](optional_ptr<PolicyStore::RecordWrite> write) {
				store.CatalogDropRelation(vcat, vname, write, running_record);
			});
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//===--------------------------------------------------------------------===//
// Original admin functions; with a catalog enabled they become compatibility wrappers writing the
// same content into the implicit virtual catalog 'default' (per-object caps preserved, spec 006)
//===--------------------------------------------------------------------===//

//! acl_grant_table(role, vname, phys, cols_csv, rls, caps_csv): register a virtual-table policy.
//! cols_csv is a SELECT list (spec 158: `name`, `<expr> AS name`); denied columns are simply omitted. caps_csv is a
//! comma list of {select,insert,update,delete,merge}.
void AclGrantTableFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_table");
		auto vname = StoreOf(state).SpellName("default", KeyArg(args, 1, row, "acl_grant_table", "name"));
		auto phys = StoreOf(state).SpellRelationPhysical(KeyArg(args, 2, row, "acl_grant_table", "phys"));
		auto columns = ParseColumns(OptionalArg(args, 3, row, ""));
		auto rls = OptionalArg(args, 4, row, "");
		auto cap_list = SplitCsv(OptionalArg(args, 5, row, "select"));
		if (cap_list.empty()) {
			cap_list.push_back("select");
		}
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			auto form = columns.empty() && rls.empty() ? "alias" : "subquery";
			acl_detail::ParseCaps(CapsCsvToJson(cap_list), true); // judged before anything is written
			store.CatalogEnsureGrant(role, "default", true);
			store.CatalogAddRelation("default", vname, form, phys, "", rls, columns);
			static const string no_masks;
			store.CatalogSetObjectCaps(role, "default", vname, CapsCsvToJson(cap_list), "", "", true, false, true,
			                           nullptr, &no_masks);
			continue;
		}
		// spec 148: the memory store pastes this text at read too - each name as duckdb writes an identifier (the
		// reader, duckdb's parser, gives the name itself, spec 158)
		acl_detail::RequireOneExpression("the grant's RLS", rls);
		vector<string> names;
		for (idx_t i = 0; i < columns.size(); i++) {
			auto &column = columns[i];
			names.push_back(column.first);
			column.first = KeywordHelper::WriteOptionallyQuoted(column.first, '"', true);
			acl_detail::RequireColumnName("the grant's column list", column.first);
			acl_detail::RequireOneExpression("the grant's column list", column.second);
		}
		TablePolicy policy;
		policy.phys = phys;
		for (idx_t i = 0; i < columns.size(); i++) {
			auto &column = columns[i];
			policy.projection.push_back({names[i],
			                             column.second.empty() ? column.first : column.second + " AS " + column.first,
			                             column.second.empty()});
		}
		policy.rls = rls;
		// no projection and no RLS: expose the physical table as-is via RENAME (writable); otherwise a
		// read-only SUBQUERY (masking / computed columns / RLS need a wrapping subquery)
		policy.subquery_form = !policy.projection.empty() || !policy.rls.empty();
		policy.writable = !policy.subquery_form;
		for (auto &cap : cap_list) {
			policy.caps.insert(StringUtil::Lower(cap));
		}
		lock_guard<mutex> guard(store.lock);
		store.tables[role][vname] = std::move(policy);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_view(role, vname, select_sql): map a virtual name to a view (its SQL is the definition).
//! The SQL may contain acl_claim('<name>') markers; they are baked to constants at rewrite time.
void AclGrantViewFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_view");
		auto vname = StoreOf(state).SpellName("default", KeyArg(args, 1, row, "acl_grant_view", "name"));
		auto sql = RequiredArg(args, 2, row, "acl_grant_view", "SQL");
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogEnsureGrant(role, "default", true);
			store.CatalogAddRelation("default", vname, "view", "", sql, "", {});
			static const string no_masks;
			store.CatalogSetObjectCaps(role, "default", vname, "{\"select\": true}", "", "", true, false, true, nullptr,
			                           &no_masks);
			continue;
		}
		TablePolicy policy;
		policy.subquery_form = true; // a view is always a read-only SUBQUERY
		policy.query = sql;
		policy.caps.insert("select");
		lock_guard<mutex> guard(store.lock);
		store.tables[role][vname] = std::move(policy);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void GrantFunctionWrapper(DataChunk &args, ExpressionState &state, Vector &result, const char *what, const char *kind,
                          bool is_alias,
                          case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> PolicyStore::*space) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, what);
		auto vname = StoreOf(state).SpellName("default", KeyArg(args, 1, row, what, "name"));
		auto definition =
		    is_alias ? KeyArg(args, 2, row, what, "target") : RequiredArg(args, 2, row, what, "definition");
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogEnsureGrant(role, "default", true);
			store.CatalogAddFunction("default", vname, kind, is_alias ? "alias" : "macro", is_alias ? definition : "",
			                         is_alias ? "" : definition);
			continue;
		}
		if (!is_alias && string(kind) == "scalar") {
			acl_detail::RequireOneExpression("the scalar function's template", definition); // spec 148
		}
		TablePolicy policy;
		policy.subquery_form = !is_alias;
		// calling a virtual function is a read, so it carries the select capability in either form
		// (spec 012); an alias is a rename of a physical function, not a lesser grant
		policy.caps.insert("select");
		if (is_alias) {
			policy.phys = definition;
		} else {
			policy.query = definition;
		}
		lock_guard<mutex> guard(store.lock);
		(store.*space)[role][vname] = std::move(policy);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_table_function(role, vname, sql_template): a virtual table function whose SQL is expanded
//! as a read-only subquery; arguments via acl_arg(n), RLS via acl_claim('<name>').
void AclGrantTableFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	GrantFunctionWrapper(args, state, result, "acl_grant_table_function", "table", false,
	                     &PolicyStore::table_functions);
}

//! acl_grant_table_function_alias(role, vname, phys_function): retarget the call in place
void AclGrantTableFunctionAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	GrantFunctionWrapper(args, state, result, "acl_grant_table_function_alias", "table", true,
	                     &PolicyStore::table_functions);
}

//! acl_grant_scalar(role, vname, expr_template): a virtual scalar replaced by an expression macro
void AclGrantScalarFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	GrantFunctionWrapper(args, state, result, "acl_grant_scalar", "scalar", false, &PolicyStore::scalar_functions);
}

//! acl_grant_scalar_alias(role, vname, phys_function): retarget the call in place
void AclGrantScalarAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	GrantFunctionWrapper(args, state, result, "acl_grant_scalar_alias", "scalar", true, &PolicyStore::scalar_functions);
}

//===--------------------------------------------------------------------===//
// spec 072: the function categories' admin functions - what the management SQL compiles into and
// what an operator calls by hand from the native context. With a catalog each writes rows and
// bumps the policy version; in memory each swaps a new model in.
//===--------------------------------------------------------------------===//

//! A member or grant target as written: `name`, `db.schema.name`, a double-quoted name with spaces
//! (`"IS DISTINCT FROM"`), each optionally followed by TABLE (default scalar; SCALAR is accepted).
//! A bare name is system.main. Refused when it names something in the never set.
//! A spec as parsed: the key, and whether the kind was written - which is how a fleet catalog records
//! a function of an extension the writing node does not carry (the existence check stands down)
struct FunctionSpec {
	FunctionKey key;
	bool kind_explicit = false;
};

FunctionSpec ParseFunctionSpec(const string &spec_p, const char *fn, bool removes = false) {
	auto spec = spec_p;
	StringUtil::Trim(spec);
	if (spec.empty()) {
		throw BinderException("%s: a function name is required", fn);
	}
	FunctionSpec out;
	auto &key = out.key;
	key.kind = FunctionKind::SCALAR;
	// the kind: a last word after a space outside double quotes (`"read_csv TABLE"` is a name)
	bool quoted = false;
	optional_idx space;
	for (idx_t i = 0; i < spec.size(); i++) {
		if (spec[i] == '"') {
			quoted = !quoted; // a doubled quote toggles twice
		} else if (!quoted && StringUtil::CharacterIsSpace(spec[i])) {
			space = i;
		} else if (!quoted && (spec[i] == '\'' || spec[i] == '(' || spec[i] == ')' ||
		                       static_cast<unsigned char>(spec[i]) < 0x20)) {
			// a word holds none (no function has one): an apostrophe or a parenthesis ended the csv split of the
			// members (`it's, lower` read as one), and `lower()` / `'lower'` named nothing a call resolves to
			throw BinderException("%s: \"%s\" - an unquoted part of a function's name holds no apostrophe, parenthesis "
			                      "or control character",
			                      fn, spec_p);
		}
	}
	if (space.IsValid() && ParseFunctionKind(spec.substr(space.GetIndex() + 1), key.kind)) {
		out.kind_explicit = true;
		spec = spec.substr(0, space.GetIndex());
		StringUtil::Trim(spec);
	}
	// inside an unquoted name a space only (`IS DISTINCT FROM`): a tab or a line break there named nothing a call
	// resolves to
	quoted = false;
	for (auto c : spec) {
		if (c == '"') {
			quoted = !quoted;
		} else if (!quoted && ((StringUtil::CharacterIsSpace(c) && c != ' ') || c == 0x7f)) {
			throw BinderException("%s: \"%s\" - an unquoted part of a function's name holds no apostrophe, "
			                      "parenthesis or control character",
			                      fn, spec_p);
		}
	}
	// the name: up to three parts, each a word or a double-quoted name with `""` for a quote - read as duckdb reads a
	// qualified name (spec 150 stage 3f's reviews: a quote kept in a part, a part's edge space trimmed, a trailing dot
	// dropped each named another function than written)
	vector<Identifier> parts;
	string error;
	if (!spec.empty() && spec.back() != '.') {
		try {
			parts = QualifiedName::ParseComponents(spec);
		} catch (std::exception &ex) {
			error = ErrorData(ex).RawMessage();
		}
	}
	if (parts.empty() || !error.empty()) {
		throw BinderException("%s: \"%s\" is no function name - up to three parts, each a word or a double-quoted name "
		                      "(\"IS DISTINCT FROM\"), optionally followed by TABLE or SCALAR%s",
		                      fn, spec_p, error.empty() ? "" : " (" + error + ")");
	}
	for (auto &part : parts) {
		auto text = part.GetIdentifierName();
		auto trimmed = text;
		StringUtil::Trim(trimmed);
		if (text.empty() || trimmed.size() != text.size()) {
			throw BinderException("%s: \"%s\" - a part of a function's name is never empty nor starts or ends with a "
			                      "space",
			                      fn, spec_p);
		}
	}
	if (parts.size() == 1) {
		key.database = "system";
		key.schema = "main";
		key.name = parts[0].GetIdentifierName();
	} else if (parts.size() == 2) {
		key.database = "system";
		key.schema = parts[0].GetIdentifierName();
		key.name = parts[1].GetIdentifierName();
	} else if (parts.size() == 3) {
		key.database = parts[0].GetIdentifierName();
		key.schema = parts[1].GetIdentifierName();
		key.name = parts[2].GetIdentifierName();
	} else {
		throw BinderException("%s: a function is written as name, schema.name or database.schema.name, "
		                      "optionally followed by TABLE: \"%s\"",
		                      fn, spec_p);
	}
	if (key.name.empty()) {
		throw BinderException("%s: a function name is required", fn);
	}
	key.name = StringUtil::Lower(key.name);
	key.database = StringUtil::Lower(key.database);
	key.schema = StringUtil::Lower(key.schema);
	if (IsPlatformCatalog(key.database) || (key.database == "system" && IsPlatformCatalog(key.schema))) {
		// spec 117: the platform catalog's functions are granted on platform (GRANT FUNCTION platform.<f>),
		// never through a category or a function grant - a category could hand them to every role
		throw BinderException("%s: \"%s\" names the platform catalog, whose functions are granted on platform "
		                      "itself (acl_grant_platform / GRANT FUNCTION platform.<f> TO ROLE r)",
		                      fn, spec_p);
	}
	if (!removes && FunctionNeverCallable(key.name, key.database, key.kind)) {
		throw BinderException("%s: \"%s\" is never callable under a principal - it runs SQL past the rewriter or "
		                      "reads memory by pointer - and only ACL NATIVE may run it; no category or grant "
		                      "can hold it",
		                      fn, key.name);
	}
	return out;
}

#define FOLD_SQL(column) "system.main.acl_key_fold(" column ")"

//! spec 072: a member or an admitting grant names a function this node has, unless its kind was
//! written explicitly. Read off duckdb_functions() on a connection of its own, at write time only -
//! the query path never looks. A typo, or a table function written without TABLE, is refused here
//! rather than recorded as a key nothing will ever resolve to.
void RequireFunctionOnNode(ClientContext &context, const FunctionSpec &spec, const char *fn) {
	if (spec.kind_explicit) {
		return;
	}
	auto &key = spec.key;
	// the calls are qualified: an admin's macro named `lower` in the default catalog would answer
	// this query too (the shadowing the gate protects a principal from, spec 072 §"known residual")
	Connection con(DatabaseInstance::GetDatabase(context));
	auto prepared =
	    // (spec 116: the ASCII fold the key was lowered with - SQL's lower() folds Unicode)
	    con.Prepare("SELECT 1 FROM duckdb_functions() WHERE " FOLD_SQL("function_name") " = $1 AND " FOLD_SQL(
	        "database_name") " = $2 AND " FOLD_SQL("schema_name") " = $3 AND (CASE WHEN "
	                                                              "function_type IN ('table', 'table_macro') THEN "
	                                                              "'table' WHEN function_type = 'pragma' THEN "
	                                                              "'pragma' ELSE 'scalar' END) = $4 LIMIT 1");
	if (prepared->HasError()) {
		throw BinderException("%s: cannot read the node's functions: %s", fn, prepared->GetError());
	}
	auto result =
	    prepared->Execute(Value(key.name), Value(key.database), Value(key.schema), Value(FunctionKindName(key.kind)));
	if (result->HasError()) {
		throw BinderException("%s: cannot read the node's functions: %s", fn, result->GetError());
	}
	auto chunk = result->Fetch();
	if (!chunk || chunk->size() == 0) {
		throw BinderException("%s: this node has no %s function %s - a table function is written with TABLE after "
		                      "its name, and a function this node does not carry is recorded by naming its kind "
		                      "explicitly (\"%s %s\")",
		                      fn, FunctionKindName(key.kind), key.ToString(), key.name,
		                      key.kind == FunctionKind::TABLE ? "TABLE" : "SCALAR");
	}
}

//! The members argument: a list of specs, or one VARCHAR holding a comma-separated list
vector<FunctionSpec> ParseFunctionSpecs(DataChunk &args, idx_t col, idx_t row, const char *fn, bool removes) {
	vector<FunctionSpec> keys;
	auto value = args.GetValue(col, row);
	if (value.IsNull()) {
		throw BinderException("%s: the members are required", fn);
	}
	vector<string> specs;
	if (value.type().id() == LogicalTypeId::LIST) {
		for (auto &child : ListValue::GetChildren(value)) {
			if (!child.IsNull()) {
				specs.push_back(child.ToString());
			}
		}
	} else {
		specs = SplitTopLevel(value.ToString(), ',');
	}
	for (auto &spec : specs) {
		auto trimmed = spec;
		StringUtil::Trim(trimmed);
		if (trimmed.empty()) {
			continue;
		}
		keys.push_back(ParseFunctionSpec(trimmed, fn, removes));
	}
	if (keys.empty()) {
		throw BinderException("%s: the members are required", fn);
	}
	return keys;
}

//! acl_create_function_category(name[, comment])
void AclCreateFunctionCategoryFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_create_function_category", "category");
		auto comment = OptionalArg(args, 1, row, "");
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogCreateFunctionCategory(name, comment);
			continue;
		}
		store.EditMemoryFunctions([&](FunctionCategoryModel &model) { model.AddCategory(name, comment, false); });
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_function_category(name[, mode]): the category, its members and every grant on it; mode
//! 'skip' (IF EXISTS) makes a missing one a no-op rather than an error
void AclDropFunctionCategoryFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_drop_function_category", "category");
		bool if_exists = StringUtil::CIEquals(OptionalArg(args, 1, row, ""), "skip");
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogDropFunctionCategory(name, if_exists);
			continue;
		}
		bool found = false;
		store.EditMemoryFunctions([&](FunctionCategoryModel &model) { found = model.RemoveCategory(name); });
		if (!found && !if_exists) {
			throw BinderException("acl admin: function category \"%s\" does not exist", name);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_function_category_add(category, members) / acl_function_category_remove(category, members)
void FunctionCategoryMembers(DataChunk &args, ExpressionState &state, Vector &result, const char *fn, bool add) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, fn, "category");
		auto specs = ParseFunctionSpecs(args, 1, row, fn, !add);
		vector<FunctionKey> keys;
		for (auto &spec : specs) {
			if (add) {
				RequireFunctionOnNode(state.GetContext(), spec, fn);
			}
			keys.push_back(spec.key);
		}
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogFunctionCategoryMembers(name, keys, add);
			continue;
		}
		bool known = true;
		store.EditMemoryFunctions([&](FunctionCategoryModel &model) {
			if (!model.HasCategory(name)) {
				known = false;
				return;
			}
			for (auto &key : keys) {
				if (add) {
					model.AddMember(name, key);
				} else {
					model.RemoveMember(name, key);
				}
			}
		});
		if (!known) {
			throw BinderException("acl admin: function category \"%s\" does not exist", name);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclFunctionCategoryAddFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionCategoryMembers(args, state, result, "acl_function_category_add", true);
}

void AclFunctionCategoryRemoveFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionCategoryMembers(args, state, result, "acl_function_category_remove", false);
}

//! spec 207: a grant's context argument - '' (the node's, as before) or 'user'; a deny has none
bool GrantContextArg(DataChunk &args, idx_t column, idx_t row, const char *fn, bool admitting) {
	if (column >= args.ColumnCount()) {
		return false;
	}
	auto context = OptionalArg(args, column, row, "");
	if (context.empty() || StringUtil::CIEquals(context, "node")) {
		return false;
	}
	if (!StringUtil::CIEquals(context, "user")) {
		throw InvalidInputException("%s: context is 'user' or '' - not '%s'", fn, context);
	}
	if (!admitting) {
		throw InvalidInputException("%s: a deny takes no context - it refuses the call in every context", fn);
	}
	return true;
}

//! acl_grant_function_category(role, category[, allowed[, context]]) / acl_revoke_function_category(role, category):
//! role '' is every role; allowed = false is a deny, which wins over any grant; context 'user' (spec 207) admits in
//! the user's context
void FunctionCategoryGrant(DataChunk &args, ExpressionState &state, Vector &result, const char *fn, bool remove) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = OptionalArg(args, 0, row, "");
		auto category = RequiredArg(args, 1, row, fn, "category");
		auto allowed = OptionalArg(args, 2, row, "true");
		bool verdict = !StringUtil::CIEquals(allowed, "false");
		bool user_context = GrantContextArg(args, 3, row, fn, verdict);
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogWriteFunctionGrant(role, category, nullptr, verdict, remove, user_context);
			continue;
		}
		bool known = true;
		bool removed = false;
		store.EditMemoryFunctions([&](FunctionCategoryModel &model) {
			if (remove) {
				removed = model.RemoveCategoryGrant(role, category);
				return;
			}
			if (!model.HasCategory(category)) {
				known = false;
				return;
			}
			model.AddCategoryGrant(role, category, verdict, user_context);
		});
		if (!known) {
			throw BinderException("acl admin: function category \"%s\" does not exist", category);
		}
		if (remove && !removed) {
			ThrowNothingToRevoke(role, "grant of function category \"" + category + "\"");
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclGrantFunctionCategoryFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionCategoryGrant(args, state, result, "acl_grant_function_category", false);
}

void AclRevokeFunctionCategoryFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionCategoryGrant(args, state, result, "acl_revoke_function_category", true);
}

//! acl_grant_function(role, spec[, allowed[, context]]) / acl_revoke_function(role, spec): a grant by name -
//! admits the key whatever its categories, or with allowed = false denies it whatever they grant; context 'user' (spec
//! 207) admits it in the user's context
void FunctionNameGrant(DataChunk &args, ExpressionState &state, Vector &result, const char *fn, bool remove) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = OptionalArg(args, 0, row, "");
		auto spec = ParseFunctionSpec(RequiredArg(args, 1, row, fn, "function"), fn, remove);
		auto allowed = OptionalArg(args, 2, row, "true");
		bool verdict = !StringUtil::CIEquals(allowed, "false");
		bool user_context = GrantContextArg(args, 3, row, fn, verdict);
		if (!remove && verdict) {
			// an admitting grant names something callable; a deny or a revoke may name anything
			RequireFunctionOnNode(state.GetContext(), spec, fn);
		}
		auto &key = spec.key;
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			store.CatalogWriteFunctionGrant(role, string(), &key, verdict, remove, user_context);
			continue;
		}
		bool removed = false;
		store.EditMemoryFunctions([&](FunctionCategoryModel &model) {
			if (remove) {
				removed = model.RemoveNameGrant(role, key);
			} else {
				model.AddNameGrant(role, key, verdict, user_context);
			}
		});
		if (remove && !removed) {
			ThrowNothingToRevoke(
			    role, StringUtil::Format("grant of %s function \"%s\"", FunctionKindName(key.kind), key.ToString()));
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclGrantFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionNameGrant(args, state, result, "acl_grant_function", false);
}

void AclRevokeFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	FunctionNameGrant(args, state, result, "acl_revoke_function", true);
}

//===--------------------------------------------------------------------===//
// Resource groups (spec 085)
//===--------------------------------------------------------------------===//

//! `{"window_max": 64, "batch_bytes": "32MiB", ...}` -> the limits a group states. Every name must be
//! one a group carries - unlike a capability, a limit written wrong would silently limit nothing - and
//! every value a non-negative integer (a priority may be negative); `batch_bytes` also takes a size.
//! A memory size in bytes. duckdb's `DBConfig::ParseMemoryLimit` answers an idx_t at our pin and an
//! optional_idx (none = unlimited) on the 2.0 branch's head; a limit is a size either way
int64_t MemoryLimitBytes(idx_t bytes, const char *fn, const string &text) {
	// a size past int64 is refused here: duckdb's parser takes it up to 2^64, and a checked cast throws an internal
	// error, which invalidates the database (spec 150 4b's review)
	if (bytes > idx_t(NumericLimits<int64_t>::Maximum())) {
		throw BinderException("%s: batch_bytes is out of range, got \"%s\"", fn, text);
	}
	return int64_t(bytes);
}

int64_t MemoryLimitBytes(optional_idx bytes, const char *fn, const string &text) {
	if (!bytes.IsValid()) {
		throw BinderException("%s: batch_bytes is a size, got \"%s\"", fn, text);
	}
	return MemoryLimitBytes(bytes.GetIndex(), fn, text);
}

case_insensitive_map_t<int64_t> ParseResourceLimits(const string &json, const char *fn) {
	using namespace duckdb_yyjson; // NOLINT
	case_insensitive_map_t<int64_t> limits;
	auto doc = yyjson_read(json.c_str(), json.size(), 0);
	if (!doc) {
		throw BinderException("%s: the limits are a JSON object, got \"%s\"", fn, json);
	}
	auto root = yyjson_doc_get_root(doc);
	try {
		if (!yyjson_is_obj(root)) {
			throw BinderException("%s: the limits are a JSON object", fn);
		}
		yyjson_val *key, *val;
		yyjson_obj_iter iter = yyjson_obj_iter_with(root);
		while ((key = yyjson_obj_iter_next(&iter))) {
			val = yyjson_obj_iter_get_val(key);
			auto name = StringUtil::Lower(yyjson_get_str(key));
			bool known = false;
			for (auto limit : RESOURCE_LIMIT_NAMES) {
				known = known || name == limit;
			}
			if (!known) {
				throw BinderException("%s: \"%s\" is not a limit a resource group carries (%s)", fn, name,
				                      "window_start, window_max, batch_bytes, max_result_rows, queue_priority, "
				                      "max_sessions");
			}
			if (yyjson_is_null(val)) {
				continue; // unset: the node's setting applies
			}
			int64_t value = 0;
			if (yyjson_is_uint(val) && yyjson_get_uint(val) > uint64_t(NumericLimits<int64_t>::Maximum())) {
				throw BinderException("%s: %s is out of range", fn, name); // a JSON integer past int64 wraps
			} else if (yyjson_is_int(val)) {
				value = yyjson_get_sint(val);
			} else if (yyjson_is_str(val)) {
				string text = yyjson_get_str(val);
				StringUtil::Trim(text);
				bool digits = !text.empty() && text != "-";
				for (idx_t i = 0; i < text.size(); i++) {
					digits = digits && (StringUtil::CharacterIsDigit(text[i]) || (i == 0 && text[i] == '-'));
				}
				if (digits) {
					try {
						value = std::stoll(text);
					} catch (std::out_of_range &) {
						throw BinderException("%s: %s is out of range, got \"%s\"", fn, name, text);
					}
				} else if (name == "batch_bytes") {
					value = MemoryLimitBytes(DBConfig::ParseMemoryLimit(text), fn, text);
				} else {
					throw BinderException("%s: %s is a number, got \"%s\"", fn, name, text);
				}
			} else {
				throw BinderException("%s: %s is a number", fn, name);
			}
			if (value < 0 && name != "queue_priority") {
				throw BinderException("%s: %s cannot be negative", fn, name);
			}
			if (value == 0 && name == "batch_bytes") {
				throw BinderException("%s: batch_bytes must be at least 1", fn);
			}
			limits[name] = value;
		}
	} catch (...) {
		yyjson_doc_free(doc);
		throw;
	}
	yyjson_doc_free(doc);
	auto start = limits.find("window_start");
	auto max = limits.find("window_max");
	if (start != limits.end() && max != limits.end() && max->second > 0 && start->second > max->second) {
		throw BinderException("%s: window_start (%lld) is above window_max (%lld)", fn, start->second, max->second);
	}
	return limits;
}

//! spec 094: acl_migrate_catalog(database[, schema]) - take an older policy catalog to this build's schema
//! version with the steps the build carries, in one transaction. Denied to a principal (acl_*): the
//! orchestrator's step, or an operator's on the node's own connection.
void AclMigrateCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto database = RequiredArg(args, 0, row, "acl_migrate_catalog", "database");
		auto schema = OptionalArg(args, 1, row, "acl");
		auto &db = DatabaseInstance::GetDatabase(state.GetContext());
		result.SetValue(row, Value(StoreOf(state).CatalogMigrate(db, database, schema)));
	}
}

//! spec 213: acl_prune_policy_changes([keep]) - the change log's rows more than `keep` versions behind the current one
//! go (default 1000: a node further behind than that takes the full flush and reads none of them). Nothing else
//! changes: no version, no node drops a cache. The platform calls it when acl_policy_changes_kept is 0
void AclPrunePolicyChangesFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		int64_t keep = 1000;
		if (args.ColumnCount() > 0) {
			auto value = args.data[0].GetValue(row);
			if (value.IsNull()) {
				throw BinderException("acl_prune_policy_changes: keep is a number of versions, not NULL");
			}
			keep = value.GetValue<int64_t>();
		}
		result.SetValue(row, Value::BIGINT(StoreOf(state).PrunePolicyChanges(keep)));
	}
}

//! spec 094: acl_catalog_schema() - this build's schema version and window, the catalog's, and the mode
void AclCatalogSchemaFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.Reference(StoreOf(state).CatalogSchemaState(), count_t(args.size()));
}

//! acl_create_resource_group(name, limits_json[, comment[, is_default]]): a re-create replaces the limits;
//! is_default 'true' marks it the default group (spec 096), omitted keeps what it was
void AclCreateResourceGroupFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_create_resource_group", "group");
		auto limits = ParseResourceLimits(OptionalArg(args, 1, row, "{}"), "acl_create_resource_group");
		auto is_default = StringUtil::Lower(OptionalArg(args, 3, row, ""));
		if (!is_default.empty() && is_default != "true" && is_default != "false") {
			throw BinderException("acl_create_resource_group: is_default is true or false, got \"%s\"", is_default);
		}
		StoreOf(state).CatalogCreateResourceGroup(name, limits, OptionalArg(args, 2, row, ""), is_default);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_resource_group(name, field, value) (spec 096): field 'default', value true | false
void AclAlterResourceGroupFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_alter_resource_group", "group");
		auto field = StringUtil::Lower(RequiredArg(args, 1, row, "acl_alter_resource_group", "property"));
		auto written = OptionalArg(args, 2, row, "");
		if (field == "limits") { // spec 120: only the limits named change
			StoreOf(state).CatalogAlterResourceGroup(name, ParseResourceLimits(written, "acl_alter_resource_group"));
			continue;
		}
		if (field == "comment") {
			StoreOf(state).CatalogCommentResourceGroup(name, written);
			continue;
		}
		auto value = StringUtil::Lower(written);
		if (field != "default" || (value != "true" && value != "false")) {
			throw BinderException(
			    "acl_alter_resource_group: the property is default (true | false), limits or comment - "
			    "got %s = %s",
			    field, value);
		}
		StoreOf(state).CatalogSetDefaultResourceGroup(name, value == "true");
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_resource_group(name[, mode]): mode 'skip' (IF EXISTS) makes a missing one a no-op
void AclDropResourceGroupFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_drop_resource_group", "group");
		StoreOf(state).CatalogDropResourceGroup(name, StringUtil::CIEquals(OptionalArg(args, 1, row, ""), "skip"));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_create_policy_set(name, parts_json[, within_json[, comment[, mode]]]) (spec 239)
void AclCreatePolicySetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogCreatePolicySet(RequiredArg(args, 0, row, "acl_create_policy_set", "set"),
		                                      RequiredArg(args, 1, row, "acl_create_policy_set", "parts"),
		                                      OptionalArg(args, 2, row, ""), OptionalArg(args, 3, row, ""),
		                                      StringUtil::CIEquals(OptionalArg(args, 4, row, ""), "skip"));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_policy_set(name, property, value[, within_json]): contains | repository | comment
void AclAlterPolicySetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogAlterPolicySet(
		    RequiredArg(args, 0, row, "acl_alter_policy_set", "set"),
		    StringUtil::Lower(RequiredArg(args, 1, row, "acl_alter_policy_set", "property")),
		    OptionalArg(args, 2, row, ""), OptionalArg(args, 3, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_policy_set(role, 'plan' | 'sync', set) / acl_revoke_policy_set(...)
void PolicySetRightFunc(DataChunk &args, ExpressionState &state, Vector &result, bool remove) {
	auto fn = remove ? "acl_revoke_policy_set" : "acl_grant_policy_set";
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = OptionalArg(args, 0, row, "");
		if (role.empty()) {
			throw BinderException("%s: a policy set is planned and synced by one role - never by every role ('')", fn);
		}
		StoreOf(state).CatalogPolicySetRight(role, StringUtil::Lower(RequiredArg(args, 1, row, fn, "right")),
		                                     RequiredArg(args, 2, row, fn, "set"), remove);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}
void AclGrantPolicySetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	PolicySetRightFunc(args, state, result, false);
}
void AclRevokePolicySetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	PolicySetRightFunc(args, state, result, true);
}

//! acl_drop_policy_set(name[, mode])
void AclDropPolicySetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogDropPolicySet(RequiredArg(args, 0, row, "acl_drop_policy_set", "set"),
		                                    StringUtil::CIEquals(OptionalArg(args, 1, row, ""), "skip"));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void BindResourceGroup(DataChunk &args, ExpressionState &state, Vector &result, const char *fn, bool remove) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, fn);
		auto group = RequiredArg(args, 1, row, fn, "group");
		StoreOf(state).CatalogBindResourceGroup(role, group, remove);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_resource_group(role, group) / acl_revoke_resource_group(role, group)
void AclGrantResourceGroupFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	BindResourceGroup(args, state, result, "acl_grant_resource_group", false);
}
void AclRevokeResourceGroupFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	BindResourceGroup(args, state, result, "acl_revoke_resource_group", true);
}

//! spec 181: acl_set_session_script(group, role, sql[, on_error[, kind]]) / acl_drop_session_script(group, role[,
//! kind]) - a resource group's (role ''), a role's (group '') or a role's grant of the group (both): the SQL a session
//! runs as the node when it opens, stored as written; on_error 'fail' (the default) or 'continue'. Spec 212: kind
//! 'call' is a user context script - run on a call's connection in the user's context
void SessionScriptFunc(DataChunk &args, ExpressionState &state, Vector &result, bool remove) {
	auto fn = remove ? "acl_drop_session_script" : "acl_set_session_script";
	for (idx_t row = 0; row < args.size(); row++) {
		auto group = OptionalArg(args, 0, row, "");
		auto role = OptionalArg(args, 1, row, "");
		string sql;
		string on_error = "fail";
		if (!remove) {
			sql = RequiredArg(args, 2, row, fn, "script");
			on_error = StringUtil::Lower(OptionalArg(args, 3, row, "fail"));
			if (on_error != "fail" && on_error != "continue") {
				throw InvalidInputException("%s: on_error is fail or continue, got \"%s\"", fn, on_error);
			}
		}
		// spec 212: the kind - 'session' (the default) or 'call', a user context script
		auto kind = StringUtil::Lower(OptionalArg(args, remove ? 2 : 4, row, "session"));
		if (kind != "session" && kind != "call") {
			throw InvalidInputException("%s: kind is session or call, got \"%s\"", fn, kind);
		}
		StoreOf(state).CatalogSessionScript(group, role, sql, on_error, remove, kind == "call");
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}
void AclSetSessionScriptFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SessionScriptFunc(args, state, result, false);
}
void AclDropSessionScriptFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SessionScriptFunc(args, state, result, true);
}

//! spec 223: acl_set_act_for(role, roles) / acl_drop_act_for(role) - the roles a pool's role may act for: `roles` a
//! JSON array of role names (ALTER ROLE r SET ACT FOR ROLES (a, b) compiles to '["a","b"]'), the set as written
//! replacing the one held
vector<string> NamesArg(const string &json, const char *fn, const char *expected) {
	using namespace duckdb_yyjson; // NOLINT: yyjson_arr_foreach names the library's own
	auto fail = [&]() {
		throw InvalidInputException("%s: %s", fn, expected);
	};
	auto doc = yyjson_read(json.c_str(), json.size(), 0);
	if (!doc) {
		fail();
	}
	vector<string> out;
	auto root = yyjson_doc_get_root(doc);
	bool ok = yyjson_is_arr(root);
	if (ok) {
		size_t i, n;
		yyjson_val *role;
		yyjson_arr_foreach(root, i, n, role) {
			if (!yyjson_is_str(role) || !*yyjson_get_str(role)) {
				ok = false;
				break;
			}
			out.emplace_back(yyjson_get_str(role));
		}
	}
	yyjson_doc_free(doc);
	if (!ok) {
		fail();
	}
	return out;
}
void AclSetActForFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RequiredArg(args, 0, row, "acl_set_act_for", "role");
		auto roles = NamesArg(RequiredArg(args, 1, row, "acl_set_act_for", "roles"), "acl_set_act_for",
		                      "roles is a JSON array of role names, e.g. '[\"analyst\"]'");
		StoreOf(state).CatalogSetActFor(role, roles, false);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}
void AclDropActForFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogSetActFor(RequiredArg(args, 0, row, "acl_drop_act_for", "role"), {}, true);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! spec 251: acl_set_doors(role, doors) / acl_drop_doors(role) - the doors a role may come through, a JSON array of
//! 'flight' / 'quack' / 'tds' ('[]': none), the set as written replacing the one held
void AclSetDoorsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RequiredArg(args, 0, row, "acl_set_doors", "role");
		auto doors = NamesArg(RequiredArg(args, 1, row, "acl_set_doors", "doors"), "acl_set_doors",
		                      "doors is a JSON array of doors, e.g. '[\"flight\", \"tds\"]' ('[]' for none)");
		StoreOf(state).CatalogSetDoors(role, doors, false);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}
void AclDropDoorsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogSetDoors(RequiredArg(args, 0, row, "acl_drop_doors", "role"), {}, true);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_deny_function(fname) / acl_allow_function(fname) - the legacy pair, kept as wrappers: a grant
//! by name to every role, denied or allowed, for both kinds (the old gate never knew the kind)
void SetFunctionGate(DataChunk &args, ExpressionState &state, Vector &result, const char *what, bool allowed) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto spec = RequiredArg(args, 0, row, what, "name");
		auto &store = StoreOf(state);
		for (auto kind : {FunctionKind::SCALAR, FunctionKind::TABLE}) {
			auto key = ParseFunctionSpec(spec, what).key;
			key.kind = kind;
			if (store.CatalogEnabled()) {
				store.CatalogWriteFunctionGrant(string(), string(), &key, allowed, false);
				continue;
			}
			store.EditMemoryFunctions(
			    [&](FunctionCategoryModel &model) { model.AddNameGrant(string(), key, allowed); });
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDenyFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SetFunctionGate(args, state, result, "acl_deny_function", false);
}

void AclAllowFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SetFunctionGate(args, state, result, "acl_allow_function", true);
}

//===--------------------------------------------------------------------===//
// ALTER: partial change of an EXISTING object (spec 009). Unlike the ADD/GRANT upserts, a missing
// target is an error, and every property not named keeps its current value.
//===--------------------------------------------------------------------===//

//! acl_alter_relation(vcat, vname, field, value): field is phys | columns | rls | view
void AclAlterRelationFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: the definition's writer
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_alter_relation", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_alter_relation", "name"));
		auto field = StringUtil::Lower(RequiredArg(args, 2, row, "acl_alter_relation", "property"));
		auto value = OptionalArg(args, 3, row, "");
		if (field == "phys") {
			value = StoreOf(state).SpellRelationPhysical(NameKey(value, "acl_alter_relation", "phys"));
		}
		case_insensitive_map_t<int8_t> marks;
		auto columns = field == "columns" ? ParseColumns(value, &marks, "the relation's column list", true)
		                                  : vector<std::pair<string, string>>();
		StoreOf(state).CatalogAlterRelation(vcat, vname, field, value, columns, marks);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_schema_alias(vcat, alias_path, phys_path): retarget an existing schema alias
void AclAlterSchemaAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: the definition's writer
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_alter_schema_alias", "catalog"));
		auto alias = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_alter_schema_alias", "alias path"));
		auto phys = StoreOf(state).SpellPhysical(KeyArg(args, 2, row, "acl_alter_schema_alias", "phys path"));
		StoreOf(state).CatalogAlterSchemaAlias(vcat, alias, phys);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_function(vcat, vname, kind, form, definition): redefine an existing virtual function
void AclAlterFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: the definition's writer
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_alter_function", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_alter_function", "name"));
		auto kind = StringUtil::Lower(RequiredArg(args, 2, row, "acl_alter_function", "kind"));
		auto form = StringUtil::Lower(RequiredArg(args, 3, row, "acl_alter_function", "form"));
		auto definition = RequiredArg(args, 4, row, "acl_alter_function", "definition");
		if (form == "alias") {
			definition = NameKey(definition, "acl_alter_function", "target");
		}
		StoreOf(state).CatalogAlterFunction(vcat, vname, kind, form, definition);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_catalog(vcat, comment) / acl_alter_role(role, claims_csv)
void AclAlterCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_alter_catalog", "catalog"));
		StoreOf(state).CatalogAlterCatalog(vcat, OptionalArg(args, 1, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclAlterRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_alter_role");
		StoreOf(state).CatalogAlterRole(role, ReadClaims(OptionalArg(args, 1, row, "")));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_comment_role(role, comment) (spec 120): a role's comment - what the console shows of it
void AclCommentRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogCommentRole(RoleArg(args, 0, row, "acl_comment_role"), OptionalArg(args, 1, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_comment_function_category(category, comment) (spec 120): its comment - the category must exist
void AclCommentFunctionCategoryFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogCommentFunctionCategory(
		    RequiredArg(args, 0, row, "acl_comment_function_category", "category"), OptionalArg(args, 1, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_revoke_object(role, vcat, vname) (spec 120): one object's own grant - its caps, policy and columns; the
//! catalog's (or a schema's) grant stays and decides again
void AclRevokeObjectFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto &store = StoreOf(state);
		auto role = RoleArg(args, 0, row, "acl_revoke_object");
		auto vcat = store.SpellCatalog(CatalogArg(args, 1, row, "acl_revoke_object", "catalog"));
		auto vname = store.SpellName(vcat, KeyArg(args, 2, row, "acl_revoke_object", "name"));
		store.CatalogRevokeObject(role, vcat, vname);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_reference(vcat, name, field, value) (spec 120): a reference's comment, cardinality or optional - the
//! hints an agent reads; its ends and condition change only by a re-create
void AclAlterReferenceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AuthorScope author(state); // spec 120.5: the definition's writer
	for (idx_t row = 0; row < args.size(); row++) {
		auto &store = StoreOf(state);
		auto vcat = store.SpellCatalog(CatalogArg(args, 0, row, "acl_alter_reference", "catalog"));
		auto name = store.SpellReference(vcat, KeyArg(args, 1, row, "acl_alter_reference", "name"));
		store.CatalogAlterReference(vcat, name, RequiredArg(args, 2, row, "acl_alter_reference", "property"),
		                            OptionalArg(args, 3, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_grant(role, vcat, field, value): field is caps | main
void AclAlterGrantFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_alter_grant");
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 1, row, "acl_alter_grant", "catalog"));
		auto field = StringUtil::Lower(RequiredArg(args, 2, row, "acl_alter_grant", "property"));
		auto value = OptionalArg(args, 3, row, "");
		StoreOf(state).CatalogAlterGrant(role, vcat, field, value);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_comment(vcat, vname, kind, column, comment): document a virtual object or one of its columns
void AclCommentFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_comment", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_comment", "name"));
		auto kind = StringUtil::Lower(OptionalArg(args, 2, row, "relation"));
		auto column = OptionalArg(args, 3, row, "");
		auto comment = OptionalArg(args, 4, row, "");
		StoreOf(state).CatalogSetComment(vcat, vname, kind, column, comment);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_refresh_schema(vcat [, vname]): re-derive the stored schema of query-defined objects after the
//! physical schema moved under them; returns how many objects were re-probed
void AclRefreshSchemaFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	vector<Value> counts;
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_refresh_schema", "catalog"));
		counts.push_back(Value::BIGINT(NumericCast<int64_t>(StoreOf(state).CatalogRefreshSchema(
		    vcat, NameKey(OptionalArg(args, 1, row, ""), "acl_refresh_schema", "name")))));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, counts[row]);
	}
}

//! spec 210: the operator's own `attach_lazy_sources('<catalog>')` - every lazy source the catalog's objects are over,
//! attached now; a principal's call is answered by the rewrite, which reaches only a catalog the principal holds
void AttachLazySourcesFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &store = StoreOf(state);
	vector<Value> answers;
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = store.SpellCatalog(CatalogArg(args, 0, row, "attach_lazy_sources", "catalog"));
		auto lazy = store.LazySources();
		case_insensitive_set_t keeps_lazy(lazy.begin(), lazy.end());
		idx_t attached = 0;
		for (auto &database : store.CatalogSourceDatabases(nullptr, vcat)) {
			if (keeps_lazy.count(database)) {
				store.node_traits.attach_on_demand(database);
				attached++;
			}
		}
		answers.push_back(Value(std::to_string(attached) + " lazy source(s) attached"));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, answers[row]);
	}
}

//! spec 214: the source rows a client's transaction made, written at its COMMIT - a row written before the DDL
//! committed in the source would send the other nodes to reload what they cannot see yet; a ROLLBACK drops them
struct SourceChangesAtCommit : ClientContextState {
	weak_ptr<PolicyStore> store;
	vector<PolicyStore::SourceTarget> targets;

	explicit SourceChangesAtCommit(weak_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	void TransactionCommit(MetaTransaction &, ClientContext &) override {
		auto locked = store.lock();
		auto pending = std::move(targets);
		targets.clear();
		if (!locked || pending.empty()) {
			return;
		}
		try {
			locked->NoteSourceTargets(pending, true);
		} catch (...) {
			// the DDL stands; the other nodes see it at their source's TTL, or by refresh_source
		}
	}
	void TransactionRollback(MetaTransaction &, ClientContext &, optional_ptr<ErrorData>) override {
		targets.clear();
	}
};

//! spec 214: acl_source_changed(database, schema, table) - the record a principal's physical DDL writes after it: a
//! 'source' row, so every other node resets that attached catalog's cache for the table (this node's extension did as
//! the DDL passed). In a client's transaction at its COMMIT; after an autocommit, now
void AclSourceChangedFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	for (idx_t row = 0; row < args.size(); row++) {
		// database, schema, then the tables (a rename names two) - one version for all of them
		vector<PolicyStore::SourceTarget> targets;
		auto database = RequiredArg(args, 0, row, "acl_source_changed", "database");
		auto schema = args.ColumnCount() > 1 ? OptionalArg(args, 1, row, "") : string();
		for (idx_t column = 2; column < args.ColumnCount(); column++) {
			targets.push_back({database, schema, OptionalArg(args, column, row, "")});
		}
		if (targets.empty()) {
			targets.push_back({database, schema, string()});
		}
		if (context.transaction.HasActiveTransaction() && !context.transaction.IsAutoCommit()) {
			auto later = context.registered_state->GetOrCreate<SourceChangesAtCommit>(
			    "acl_source_changes_at_commit", weak_ptr<PolicyStore>(SharedStoreOf(state)));
			later->targets.insert(later->targets.end(), targets.begin(), targets.end());
			continue;
		}
		try {
			StoreOf(state).NoteSourceTargets(targets, true);
		} catch (...) {
			// after an autocommit the DDL committed in the source already: a row that could not be written is no
			// error of the statement's - the other nodes see the change at their source's TTL, or by refresh_source
			StoreOf(state).CountSourceReset(targets.front().database, "row", "unwritten");
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! spec 214: acl_refresh_source_rows(database, schema, table, ...) - a principal's refresh_source, resolved in its
//! rewrite under its grants, written here as the statement's record: once per execution, after it (acl's own call:
//! never a principal's text)
void AclRefreshSourceRowsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	vector<Value> answers;
	for (idx_t row = 0; row < args.size(); row++) {
		vector<PolicyStore::SourceTarget> targets;
		for (idx_t column = 0; column + 2 < args.ColumnCount(); column += 3) {
			targets.push_back({OptionalArg(args, column, row, ""), OptionalArg(args, column + 1, row, ""),
			                   OptionalArg(args, column + 2, row, "")});
		}
		StoreOf(state).NoteSourceTargets(targets, false);
		answers.push_back(Value(std::to_string(targets.size()) + " source(s) refreshed"));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, answers[row]);
	}
}

//! spec 214: acl_refresh_source(database[, schema[, table]]) - a change outside acl (an ETL tool, a migration, an ACL
//! NATIVE DDL): every node resets the attached catalog's cache, this one too. The orchestrator's and the operator's
void AclRefreshSourceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto database = RequiredArg(args, 0, row, "acl_refresh_source", "database");
		auto schema = args.ColumnCount() > 1 ? OptionalArg(args, 1, row, "") : string();
		auto table = args.ColumnCount() > 2 ? OptionalArg(args, 2, row, "") : string();
		if (schema.empty() && !table.empty()) {
			throw BinderException("acl_refresh_source: a table is named with its schema");
		}
		StoreOf(state).NoteSourceChanged(database, schema, table, false);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! spec 214: refresh_source('<catalog>[.<schema>[.<table>]]') - the same by a virtual name: what it stands on
//! physically. A function granted by name (the node category); a principal's call is answered by the rewrite
void RefreshSourceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &store = StoreOf(state);
	vector<Value> answers;
	// one version per name in a chunk, not per row: `SELECT refresh_source('c') FROM range(n)` writes once a chunk
	std::map<string, string> done;
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "refresh_source", "name");
		auto known = done.find(name);
		if (known == done.end()) {
			auto targets = store.SourceTargets(nullptr, name);
			store.NoteSourceTargets(targets, false);
			known = done.emplace(name, std::to_string(targets.size()) + " source(s) refreshed").first;
		}
		answers.push_back(Value(known->second));
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, answers[row]);
	}
}

//! spec 214: acl_set_source_cache_reset(database, level, sql) / acl_drop_source_cache_reset(database[, level]) - a
//! physical catalog's own reset script, in place of its extension type's default ('' = NONE: nothing at that level)
void AclSetSourceCacheResetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogSetSourceCacheReset(RequiredArg(args, 0, row, "acl_set_source_cache_reset", "database"),
		                                          RequiredArg(args, 1, row, "acl_set_source_cache_reset", "level"),
		                                          OptionalArg(args, 2, row, ""));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDropSourceCacheResetFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).CatalogDropSourceCacheReset(RequiredArg(args, 0, row, "acl_drop_source_cache_reset", "database"),
		                                           args.ColumnCount() > 1 ? OptionalArg(args, 1, row, "") : string());
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//===--------------------------------------------------------------------===//
// DROP of virtual-catalog elements (spec 010): cleanup, not access control - REVOKE takes access
// away, ADD overwrites definitions; these remove what was created so nothing dangles.
//===--------------------------------------------------------------------===//

//! acl_drop_catalog(vcat [, cascade]): definitions always; the role grants need cascade
void AclDropCatalogFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_drop_catalog", "catalog"));
		bool cascade = false;
		if (args.ColumnCount() > 1) {
			auto value = args.GetValue(1, row);
			cascade = !value.IsNull() && value.GetValue<bool>();
		}
		auto &store = StoreOf(state);
		if (AllowDrop(store, vcat, vcat, "catalog", OptionalArg(args, 2, row, ""))) {
			store.CatalogDropCatalog(vcat, cascade);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDropSchemaAliasFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_drop_schema_alias", "catalog"));
		auto alias = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_drop_schema_alias", "alias path"));
		auto &store = StoreOf(state);
		bool cascade = false;
		if (args.ColumnCount() > 3) {
			auto value = args.GetValue(3, row);
			cascade = !value.IsNull() && value.GetValue<bool>();
		}
		if (AllowDrop(store, vcat, alias, "schema", OptionalArg(args, 2, row, ""))) {
			store.CatalogDropSchemaAlias(vcat, alias, cascade);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDropFunctionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto vcat = StoreOf(state).SpellCatalog(CatalogArg(args, 0, row, "acl_drop_function", "catalog"));
		auto vname = StoreOf(state).SpellName(vcat, KeyArg(args, 1, row, "acl_drop_function", "name"));
		auto kind = StringUtil::Lower(RequiredArg(args, 2, row, "acl_drop_function", "kind"));
		auto &store = StoreOf(state);
		if (AllowDrop(store, vcat, vname, kind, OptionalArg(args, 3, row, ""))) {
			store.CatalogDropFunction(vcat, vname, kind);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void AclDropRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_drop_role");
		auto &store = StoreOf(state);
		if (AllowDrop(store, "", role, "role", OptionalArg(args, 1, row, ""))) {
			store.CatalogDropRole(role);
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_grant_admin(role, scope): a GLOBAL administration bundle (spec 009 / 117) - 'observe' (the node
//! views, the load report and /metrics, spec 097), 'operate' (observe + the node's runtime, spec 118), 'policy' (the
//! policy views and every policy function but the admin grants), 'manage' (spec 009's name: policy + observe) or
//! 'passthrough' (anything, including native SQL - the break-glass). A role holds several: a grant adds its bundle.
//! Managing ONE catalog is not granted here: it is a capability of the catalog grant, `acl_grant_catalog(role, vcat,
//! '{"manage": true}')`.
void AclGrantAdminFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_grant_admin");
		auto scope = RequiredArg(args, 1, row, "acl_grant_admin", "scope");
		StoreOf(state).GrantAdmin(role, ParseAdminScope(scope));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_revoke_admin(role[, scope]): one bundle, or (no scope) every administration of the role - its
//! bundles, its catalogs' manage and its point grants on platform
void AclRevokeAdminFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto scope = OptionalArg(args, 1, row, "");
		if (!scope.empty()) {
			ParseAdminScope(scope); // a bundle this build does not know is refused by name
		}
		StoreOf(state).RevokeAdmin(RoleArg(args, 0, row, "acl_revoke_admin"), StringUtil::Lower(scope));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! The kind and the object of a point grant on platform (spec 117), checked: a view or a function the
//! system catalog has, never one passthrough keeps for itself (the admin grants, the cluster profile)
void PlatformGrantTarget(DataChunk &args, idx_t row, const char *fn, string &role, string &kind, string &object) {
	role = OptionalArg(args, 0, row, "");
	if (role.empty()) {
		throw BinderException("%s: a grant on the platform catalog names one role - never every role ('')", fn);
	}
	kind = StringUtil::Lower(RequiredArg(args, 1, row, fn, "kind"));
	object = StringUtil::Lower(RequiredArg(args, 2, row, fn, "object"));
	if (kind == "view") {
		if (!FindPlatformView(object)) {
			throw BinderException("%s: the platform catalog has no view \"%s\"", fn, object);
		}
		return;
	}
	if (kind != "function") {
		throw BinderException("%s: the kind is view or function, got \"%s\"", fn, kind);
	}
	auto function = FindPlatformFunction(object);
	if (!function) {
		throw BinderException("%s: the platform catalog has no function \"%s\"", fn, object);
	}
	if (function->right == PlatformRight::ESCALATES || function->right == PlatformRight::INFRASTRUCTURE ||
	    function->right == PlatformRight::OPEN) {
		throw BinderException("%s: platform.%s is %s - it is never granted by name", fn, object,
		                      function->right == PlatformRight::OPEN             ? "every holder's"
		                      : function->right == PlatformRight::INFRASTRUCTURE ? "the cluster bundle's alone"
		                                                                         : "the passthrough scope's alone");
	}
}

//! acl_grant_platform(role, kind, object[, allowed]): a point grant (or, allowed 'false', a deny) on one
//! view or function of the platform catalog (spec 117)
void AclGrantPlatformFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		string role, kind, object;
		PlatformGrantTarget(args, row, "acl_grant_platform", role, kind, object);
		auto allowed = StringUtil::Lower(OptionalArg(args, 3, row, "true"));
		if (allowed != "true" && allowed != "false") {
			throw BinderException("acl_grant_platform: allowed is true or false, got \"%s\"", allowed);
		}
		auto function = kind == "function" ? FindPlatformFunction(object) : nullptr;
		if (allowed == "true" && function && PolicyBundleOnly(function->target)) {
			// spec 120.3 / 181: the policy bundle's - view-as, and the session scripts, which run as the node (a grant
			// by name would hand out the node's power). A DENY still works, a REVOKE still removes a row written before
			throw BinderException("acl_grant_platform: platform.%s is the policy bundle's - it is never granted by "
			                      "name (a DENY still is)",
			                      object);
		}
		StoreOf(state).GrantPlatform(role, kind, object, allowed == "true");
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_revoke_platform(role, kind, object): the point grant or deny goes
void AclRevokePlatformFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		string role, kind, object;
		PlatformGrantTarget(args, row, "acl_revoke_platform", role, kind, object);
		StoreOf(state).RevokePlatform(role, kind, object);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! What CREATE promises about an object that exists (spec 013): create refuses, replace overwrites,
//! skip keeps it
void IdentityMode(const string &mode, bool exists, const char *kind, const string &name, bool &write) {
	write = true;
	if (!exists) {
		return;
	}
	if (mode == "skip") {
		write = false;
		return;
	}
	if (mode != "replace") {
		throw BinderException("acl admin: %s \"%s\" already exists - CREATE OR REPLACE to overwrite it, or ALTER it",
		                      kind, name);
	}
}

//! The implicit client of an issuer's short form (spec 095 §6): named after the issuer, unmapped
//! values that name a role are that role, and - unless FLOWS says otherwise - a public client id runs
//! the drivers' flows (authcode, device) and a confidential one the door's password grant. Defaults
//! apply when the client is created, never on a later ALTER: an operator's `FLOWS ()` stays empty.
void ApplyImplicitClient(PolicyStore &store, IdentityModel &model, const IdentityIssuer &issuer,
                         const string &client_spec) {
	IdentityClient *client = nullptr;
	for (auto &existing : model.clients) {
		if (StringUtil::CIEquals(existing.issuer, issuer.name) && existing.implicit) {
			client = &existing;
		}
	}
	bool fresh = client == nullptr;
	if (fresh) {
		IdentityClient created;
		created.name = issuer.name;
		created.issuer = issuer.name;
		created.implicit = true;
		created.unmapped_as_role = true;
		created.roles_from = {"roles"};
		model.clients.push_back(std::move(created));
		client = &model.clients.back();
	}
	case_insensitive_set_t written;
	ApplyClientSpec(*client, client_spec, &written);
	if (!fresh || written.count("flows")) {
		return;
	}
	string client_id = client->client_id;
	bool confidential = false;
	if (!client->secret.empty()) {
		case_insensitive_map_t<string> fields;
		if (store.ReadIdentitySecret(client->secret_service.empty() ? store.SecretService("") : client->secret_service,
		                             client->secret, "oidc_client", fields)) {
			auto id = fields.find("client_id");
			if (id != fields.end() && !id->second.empty()) {
				client_id = id->second;
			}
			auto secret = fields.find("client_secret");
			confidential = secret != fields.end() && !secret->second.empty();
		}
	}
	if (!client_id.empty()) {
		client->flows = confidential ? vector<string> {"password"} : vector<string> {"authcode", "device"};
	}
}

//! acl_define_issuer(name, spec_json[, mode]) (spec 095): an issuer - {"url", "secret", "service"} -
//! and, when the spec carries "client", its implicit client (the short form). mode: create (refuse an
//! existing one) | replace | skip.
void AclDefineIssuerFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_define_issuer", "issuer");
		auto spec = OptionalArg(args, 1, row, "");
		auto mode = OptionalArg(args, 2, row, "replace");
		auto &store = StoreOf(state);
		store.EditIdentity("acl_define_issuer", [&](IdentityModel &model) {
			bool write = true;
			IdentityMode(mode, model.Issuer(name) != nullptr, "issuer", name, write);
			if (!write) {
				return;
			}
			// a replaced issuer starts over, like a dropped one: its implicit client and the mappings scoped
			// to the issuer or to that client go (explicit clients stay, with theirs) - a replace may point
			// the name at another IdP, where the old values mean nothing
			model.mappings.erase(std::remove_if(model.mappings.begin(), model.mappings.end(),
			                                    [&](const IdentityMapping &m) {
				                                    return StringUtil::CIEquals(m.scope_name, name) &&
				                                           (m.scope_kind == "issuer" ||
				                                            (m.scope_kind == "client" && model.Client(name) &&
				                                             model.Client(name)->implicit));
			                                    }),
			                     model.mappings.end());
			model.issuers.erase(
			    std::remove_if(model.issuers.begin(), model.issuers.end(),
			                   [&](const IdentityIssuer &i) { return StringUtil::CIEquals(i.name, name); }),
			    model.issuers.end());
			model.clients.erase(std::remove_if(model.clients.begin(), model.clients.end(),
			                                   [&](const IdentityClient &c) {
				                                   return c.implicit && StringUtil::CIEquals(c.issuer, name);
			                                   }),
			                    model.clients.end());
			IdentityIssuer issuer;
			issuer.name = name;
			string client_spec;
			ApplyIssuerSpec(issuer, spec, client_spec);
			model.issuers.push_back(issuer);
			if (!client_spec.empty()) {
				ApplyImplicitClient(store, model, issuer, client_spec);
			}
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_issuer(name, spec_json): change an existing issuer - the keys present set, a null
//! clears; "client" changes (or starts) its implicit client
void AclAlterIssuerFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_alter_issuer", "issuer");
		auto spec = RequiredArg(args, 1, row, "acl_alter_issuer", "spec");
		auto &store = StoreOf(state);
		store.EditIdentity("acl_alter_issuer", [&](IdentityModel &model) {
			IdentityIssuer *issuer = nullptr;
			for (auto &existing : model.issuers) {
				if (StringUtil::CIEquals(existing.name, name)) {
					issuer = &existing;
				}
			}
			if (!issuer) {
				throw BinderException("acl admin: issuer \"%s\" does not exist", name);
			}
			string client_spec;
			ApplyIssuerSpec(*issuer, spec, client_spec);
			if (!client_spec.empty()) {
				ApplyImplicitClient(store, model, *issuer, client_spec);
			}
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_issuer(name[, mode]): the issuer, its implicit client and the mappings scoped to either;
//! refused while an explicit client names it
void AclDropIssuerFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_drop_issuer", "issuer");
		auto mode = OptionalArg(args, 1, row, "");
		StoreOf(state).EditIdentity("acl_drop_issuer", [&](IdentityModel &model) {
			if (!model.Issuer(name)) {
				if (mode == "skip") {
					return;
				}
				throw BinderException("acl admin: issuer \"%s\" does not exist", name);
			}
			case_insensitive_set_t gone_clients;
			for (auto &client : model.clients) {
				if (!StringUtil::CIEquals(client.issuer, name)) {
					continue;
				}
				if (!client.implicit) {
					throw BinderException("acl admin: issuer \"%s\" still has client \"%s\" - drop the client first",
					                      name, client.name);
				}
				gone_clients.insert(client.name);
			}
			model.mappings.erase(
			    std::remove_if(model.mappings.begin(), model.mappings.end(),
			                   [&](const IdentityMapping &m) {
				                   return (m.scope_kind == "issuer" && StringUtil::CIEquals(m.scope_name, name)) ||
				                          (m.scope_kind == "client" && gone_clients.count(m.scope_name));
			                   }),
			    model.mappings.end());
			model.clients.erase(std::remove_if(model.clients.begin(), model.clients.end(),
			                                   [&](const IdentityClient &c) { return gone_clients.count(c.name) > 0; }),
			                    model.clients.end());
			model.issuers.erase(
			    std::remove_if(model.issuers.begin(), model.issuers.end(),
			                   [&](const IdentityIssuer &i) { return StringUtil::CIEquals(i.name, name); }),
			    model.issuers.end());
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_define_client(name, issuer, spec_json[, mode]) (spec 095): which tokens of the issuer count and
//! what they become. An explicit client keeps unmapped values out (UNMAPPED IGNORE) unless it says so.
void AclDefineClientFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_define_client", "client");
		auto issuer = RequiredArg(args, 1, row, "acl_define_client", "issuer");
		auto spec = OptionalArg(args, 2, row, "");
		auto mode = OptionalArg(args, 3, row, "replace");
		StoreOf(state).EditIdentity("acl_define_client", [&](IdentityModel &model) {
			auto existing = model.Client(name);
			if (existing && existing->implicit) {
				throw BinderException("acl admin: \"%s\" is the client of issuer \"%s\"'s short form - ALTER ISSUER "
				                      "changes it",
				                      name, existing->issuer);
			}
			bool write = true;
			IdentityMode(mode, existing != nullptr, "client", name, write);
			if (!write) {
				return;
			}
			if (existing && !StringUtil::CIEquals(existing->issuer, issuer)) {
				// a client moved to another issuer starts without mappings: a group id or a claim value
				// means something only at the IdP it came from
				model.mappings.erase(std::remove_if(model.mappings.begin(), model.mappings.end(),
				                                    [&](const IdentityMapping &m) {
					                                    return m.scope_kind == "client" &&
					                                           StringUtil::CIEquals(m.scope_name, name);
				                                    }),
				                     model.mappings.end());
			}
			model.clients.erase(
			    std::remove_if(model.clients.begin(), model.clients.end(),
			                   [&](const IdentityClient &c) { return StringUtil::CIEquals(c.name, name); }),
			    model.clients.end());
			auto anchor = model.Issuer(issuer);
			if (!anchor) {
				throw BinderException("acl admin: issuer \"%s\" does not exist", issuer);
			}
			IdentityClient client;
			client.name = name;
			client.issuer = anchor->name;
			ApplyClientSpec(client, spec);
			model.clients.push_back(std::move(client));
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_alter_client(name, spec_json): change an existing explicit client
void AclAlterClientFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_alter_client", "client");
		auto spec = RequiredArg(args, 1, row, "acl_alter_client", "spec");
		StoreOf(state).EditIdentity("acl_alter_client", [&](IdentityModel &model) {
			for (auto &client : model.clients) {
				if (!StringUtil::CIEquals(client.name, name)) {
					continue;
				}
				if (client.implicit) {
					throw BinderException("acl admin: \"%s\" is the client of issuer \"%s\"'s short form - ALTER "
					                      "ISSUER changes it",
					                      name, client.issuer);
				}
				ApplyClientSpec(client, spec);
				return;
			}
			throw BinderException("acl admin: client \"%s\" does not exist", name);
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_client(name[, mode]): an explicit client and the mappings scoped to it
void AclDropClientFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto name = RequiredArg(args, 0, row, "acl_drop_client", "client");
		auto mode = OptionalArg(args, 1, row, "");
		StoreOf(state).EditIdentity("acl_drop_client", [&](IdentityModel &model) {
			auto existing = model.Client(name);
			if (!existing) {
				if (mode == "skip") {
					return;
				}
				throw BinderException("acl admin: client \"%s\" does not exist", name);
			}
			if (existing->implicit) {
				throw BinderException("acl admin: \"%s\" is the client of issuer \"%s\"'s short form - DROP ISSUER "
				                      "removes it",
				                      name, existing->issuer);
			}
			model.mappings.erase(std::remove_if(model.mappings.begin(), model.mappings.end(),
			                                    [&](const IdentityMapping &m) {
				                                    return m.scope_kind == "client" &&
				                                           StringUtil::CIEquals(m.scope_name, name);
			                                    }),
			                     model.mappings.end());
			model.clients.erase(
			    std::remove_if(model.clients.begin(), model.clients.end(),
			                   [&](const IdentityClient &c) { return StringUtil::CIEquals(c.name, name); }),
			    model.clients.end());
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! The scope a mapping is written under, normalised: client | issuer, and the object's own name
void MappingScope(const IdentityModel &model, const string &kind_in, const string &name_in, string &kind,
                  string &name) {
	kind = StringUtil::Lower(kind_in);
	if (kind == "client") {
		auto client = model.Client(name_in);
		if (!client) {
			throw BinderException("acl admin: client \"%s\" does not exist", name_in);
		}
		name = client->name;
	} else if (kind == "issuer") {
		auto issuer = model.Issuer(name_in);
		if (!issuer) {
			throw BinderException("acl admin: issuer \"%s\" does not exist", name_in);
		}
		name = issuer->name;
	} else {
		throw BinderException("acl admin: a mapping is scoped to a client or an issuer, not \"%s\"", kind_in);
	}
}

//! acl_map_role(scope_kind, scope_name, source, external_value, role) (spec 095): map a claim value or
//! a group id to a role, for one client or every client of one issuer; one value may map to several
void AclMapRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto kind = RequiredArg(args, 0, row, "acl_map_role", "scope kind");
		auto scope = RequiredArg(args, 1, row, "acl_map_role", "scope");
		auto source = RequiredArg(args, 2, row, "acl_map_role", "source");
		auto external = RequiredArg(args, 3, row, "acl_map_role", "external value");
		auto role = RoleArg(args, 4, row, "acl_map_role");
		StoreOf(state).EditIdentity("acl_map_role", [&](IdentityModel &model) {
			IdentityMapping mapping;
			MappingScope(model, kind, scope, mapping.scope_kind, mapping.scope_name);
			mapping.source = source;
			mapping.external_value = external;
			mapping.role = role;
			for (auto &existing : model.mappings) {
				if (existing.scope_kind == mapping.scope_kind &&
				    StringUtil::CIEquals(existing.scope_name, mapping.scope_name) && existing.source == source &&
				    existing.external_value == external && StringUtil::CIEquals(existing.role, role)) {
					return; // already mapped
				}
			}
			model.mappings.push_back(std::move(mapping));
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_role_mapping(scope_kind, scope_name, source, external_value, role)
void AclDropRoleMappingFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto kind = RequiredArg(args, 0, row, "acl_drop_role_mapping", "scope kind");
		auto scope = RequiredArg(args, 1, row, "acl_drop_role_mapping", "scope");
		auto source = RequiredArg(args, 2, row, "acl_drop_role_mapping", "source");
		auto external = RequiredArg(args, 3, row, "acl_drop_role_mapping", "external value");
		auto role = RoleArg(args, 4, row, "acl_drop_role_mapping");
		StoreOf(state).EditIdentity("acl_drop_role_mapping", [&](IdentityModel &model) {
			string scope_kind, scope_name;
			MappingScope(model, kind, scope, scope_kind, scope_name);
			auto before = model.mappings.size();
			model.mappings.erase(std::remove_if(model.mappings.begin(), model.mappings.end(),
			                                    [&](const IdentityMapping &m) {
				                                    return m.scope_kind == scope_kind &&
				                                           StringUtil::CIEquals(m.scope_name, scope_name) &&
				                                           m.source == source && m.external_value == external &&
				                                           StringUtil::CIEquals(m.role, role);
			                                    }),
			                     model.mappings.end());
			if (model.mappings.size() == before) {
				throw BinderException("acl admin: no mapping of %s \"%s\" from %s \"%s\" to role \"%s\"", source,
				                      external, scope_kind, scope_name, role);
			}
		});
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_session_open(token): verify a token once and mint an opaque handle for it (spec 040). NULL
//! when it does not verify - a door refuses rather than learning why.
void AclSessionOpenFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto token = RequiredArg(args, 0, row, "acl_session_open", "token");
		auto handle = StoreOf(state).SessionOpen(token);
		if (handle.empty()) {
			result.SetValue(row, Value());
			continue;
		}
		result.SetValue(row, Value(handle));
	}
}

//! spec 200 stage 4b: a text duckdb's tokenizer refuses (an unclosed literal, comment or quoted name, `""`) is refused
//! before it is composed, its error drawn against the caller's text: behind the prefix, duckdb refuses the whole text
//! before any statement of it is read and draws the error under it - the session handle included
void RequireTokenizes(const string &sql) {
	try {
		ParserTokenizerBehavior behavior(sql);
		CompiledGrammar::DefaultGrammar()->GetTokenizer().TokenizeInput(behavior);
	} catch (ParserException &ex) {
		ErrorData error(ex);
		error.AddErrorLocation(sql);
		throw ParserException(error.ExtraInfo(), error.RawMessage());
	}
}

//! acl_session_sql(handle, sql): the statement to run, with the session's prefix in front of it.
//! NULL when the session is not usable, which is the whole of a door's decision.
void AclSessionSqlFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto handle = RequiredArg(args, 0, row, "acl_session_sql", "handle");
		auto sql = RequiredArg(args, 1, row, "acl_session_sql", "sql");
		RequireTokenizes(sql);
		// SessionSql, not SessionPrincipal: the latter erases a dead session on read, which would
		// leave the follow-up acl_session_reason nothing to report but "unknown" (spec 054). SessionSql
		// composes for a live session (bumping it) and returns "" for a dead one without erasing it.
		// the trace rides from the caller's own settings (spec 069): a gateway sets them per request
		string correlation_id, traceparent;
		TraceFromContext(state.GetContext(), correlation_id, traceparent);
		auto composed = StoreOf(state).SessionSql(handle, sql, correlation_id, traceparent);
		result.SetValue(row, composed.empty() ? Value() : Value(composed));
	}
}

//! acl_session_reason(handle): why a handle is not usable (spec 054) - "live", "expired", "idle" or
//! "unknown". A client that got NULL from acl_session_sql calls this to tell "get a fresh token"
//! (expired) from "reopen with the same one" (idle/unknown). Read-only, so the reason survives the
//! NULL that prompted the call. The door's, not a principal's - denied like the rest of this surface.
void AclSessionReasonFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto handle = RequiredArg(args, 0, row, "acl_session_reason", "handle");
		result.SetValue(row, Value(StoreOf(state).SessionReason(handle)));
	}
}

//! acl_session_sweep(): drop every session that has expired or gone idle, and say how many went
//! (spec 044). The same pass SessionOpen runs by itself; here it is an operator's tool, and what makes
//! sweeping observable to a test rather than inferred from behaviour.
void AclSessionSweepFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto swept = Value::BIGINT(NumericCast<int64_t>(StoreOf(state).SessionSweep()));
	result.Reference(swept, count_t(args.size()));
}

//! acl_session_count(): how many sessions are live. Denied to a principal like the rest of this
//! surface - a client may not learn how many others there are. A session of the calling call alone is no session
//! of the node's (spec 066's addendum): platform.drain reads this.
void AclSessionCountFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto live = Value::BIGINT(
	    NumericCast<int64_t>(StoreOf(state).SessionTallyBesides(CallingSession(state.GetContext())).live));
	result.Reference(live, count_t(args.size()));
}

//! acl_drain(): stop seating new clients (spec 066) - every establishment path refuses while the
//! flag is set, established sessions keep working. Sweeps before counting: the automatic sweep rode
//! SessionOpen (spec 044, "the operation that grows the map pays to clean it"), and drain turns
//! that operation off - so the drain surface pays instead, and the count it returns is what really
//! remains, not residue. Idempotent, which makes repeating it the operator's watch loop. Denied to
//! a principal like the rest of this surface.
void AclDrainFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &store = StoreOf(state);
	store.SetDraining(true);
	store.SessionSweep();
	// what remains to be drained: a session of this one call (a console's DRAIN NODE, spec 066's addendum) ends with
	// it, so it is not among them - the watch loop reaches 0 from a console too. Counted and left out at one look.
	auto live = NumericCast<int64_t>(store.SessionTallyBesides(CallingSession(state.GetContext())).live);
	result.Reference(Value::BIGINT(live), count_t(args.size()));
}

//! acl_resume(): leave drain; true when the node was draining, false when it already served.
void AclResumeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto was_draining = Value::BOOLEAN(StoreOf(state).SetDraining(false));
	result.Reference(was_draining, count_t(args.size()));
}

//! acl_drain_status(): 'draining' | 'serving' - what an ops probe reads.
void AclDrainStatusFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto status = Value(StoreOf(state).Draining() ? "draining" : "serving");
	result.Reference(status, count_t(args.size()));
}

//! acl_sessions(): the live sessions on this node, as a JSON array - the admin/front ops surface
//! (spec 050). Never the handle (a bearer credential): each session shows its non-secret ops id, its
//! principal (subject + roles), how long it has been idle, and its token exp. Denied to a principal
//! like the rest of this surface - a client may not learn who else is connected.
//!
//! Also the door that opened it and the audit level in force with where it came from (spec 069
//! addendum): "turn logging on for that connection, and tell me why this other one is already
//! verbose" is one question, and it is answered here rather than in an extension - a consumer of
//! the audit contract cannot see the sessions at all (the contract carries events, counters and
//! gauges), and asking it to guess the level from its own rules would be a number that is wrong
//! whenever an operator has overridden one.
void AclSessionsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto sessions = StoreOf(state).SessionList();
	string json = "[";
	for (idx_t i = 0; i < sessions.size(); i++) {
		auto &session = sessions[i];
		string roles = "[";
		for (idx_t r = 0; r < session.roles.size(); r++) {
			roles += (r ? "," : "") + JsonQuote(session.roles[r]);
		}
		string groups;
		for (idx_t g = 0; g < session.groups.size(); g++) {
			groups += (g ? "," : "") + JsonQuote(session.groups[g]);
		}
		roles += "]";
		json += (i ? "," : "");
		// JsonQuote (acl_door_common), not a local escaper: a subject or role comes from a token, and
		// a control byte in it emitted raw made this an invalid document (the 2026-09-03 review)
		json +=
		    "{\"id\":" + JsonQuote(session.id) + ",\"subject\":" + JsonQuote(session.subject) + ",\"roles\":" + roles +
		    ",\"idle_seconds\":" + std::to_string(session.idle_seconds) +
		    ",\"expires_at\":" + std::to_string(session.expires_at) + ",\"door\":" + JsonQuote(session.door) +
		    ",\"level\":" + JsonQuote(session.level) + ",\"level_source\":" + JsonQuote(session.level_source) +
		    ",\"profile_level\":" + JsonQuote(session.profile_level) +
		    ",\"profile_source\":" + JsonQuote(session.profile_source) + ",\"groups\":[" + groups +
		    "],\"charged_group\":" +
		    (session.charged_group.empty() ? string("null") : JsonQuote(session.charged_group)) +
		    ",\"trace_until_us\":" + (session.trace_until_us > 0 ? std::to_string(session.trace_until_us) : "null") +
		    ",\"actor_session\":" +
		    (session.actor_session.empty() ? string("null") : JsonQuote(session.actor_session)) + "}";
	}
	json += "]";
	result.Reference(Value(json), count_t(args.size()));
}

//! acl_session_kill(id): end the session with this ops id (from acl_sessions()), true if one was
//! found. The operator's hand on a stuck connection; over SessionClose, and by the non-secret id, so
//! nothing here handles a credential. Denied to a principal.
void AclSessionKillFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = RequiredArg(args, 0, row, "acl_session_kill", "session id");
		result.SetValue(row, Value::BOOLEAN(StoreOf(state).SessionKill(id)));
	}
}

//! acl_session_use(id, vcat, schema): what a principal's `USE` performs (spec 114), composed by the
//! rewriter after its checks, by the session's non-secret ops id - unreachable from a principal's query
void AclSessionUseFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = RequiredArg(args, 0, row, "acl_session_use", "session id");
		result.SetValue(row, Value::BOOLEAN(StoreOf(state).SessionUse(id, OptionalArg(args, 1, row, ""),
		                                                              OptionalArg(args, 2, row, ""))));
	}
}

//! spec 151: the record a principal's DDL / USE writes, as the rewriter emits it - `PRAGMA <record>(…)` runs the
//! system catalog's scalar of that name once and answers `Success` with no row. The scalar is looked up in `system`,
//! never by the search path, so a macro of that name elsewhere is not what runs. A record that wrote nothing (a USE
//! for a session gone since) is an error: no answer carries the scalar's false.
void RunRecord(ClientContext &context, const FunctionParameters &parameters, const char *name,
               const char *nothing_written) {
	auto guards = parameters.named_parameters.find(Identifier("guards"));
	if (guards != parameters.named_parameters.end() && !guards->second.IsNull()) {
		// spec 200: the statement's guards, carried by its record - bound alone before anything is written
		auto keys = StringUtil::Split(guards->second.ToString(), ",");
		BindGuardReads(context, PolicyStore::Of(DatabaseInstance::GetDatabase(context)).get(), keys);
	}
	auto &entry = Catalog::GetEntry<ScalarFunctionCatalogEntry>(
	    context, QualifiedName(Identifier::SystemCatalog(), Identifier::DefaultSchema(), Identifier(name)));
	vector<unique_ptr<Expression>> children;
	for (auto &value : parameters.values) {
		children.push_back(make_uniq<BoundConstantExpression>(value));
	}
	ErrorData error;
	auto call = FunctionBinder(context).BindScalarFunction(entry, std::move(children), error);
	if (!call) {
		error.Throw();
	}
	struct Recording {
		bool was = running_record;
		Recording() {
			running_record = true;
		}
		~Recording() {
			running_record = was;
		}
	} recording;
	auto written = ExpressionExecutor::EvaluateScalar(context, *call, true);
	if (nothing_written && !written.IsNull() && !written.GetValue<bool>()) {
		throw InvalidInputException("acl: %s", nothing_written);
	}
}

void RegisterCreatedRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_register_created", nullptr);
}
void RegisterExistingRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_register_existing", nullptr);
}
void RegisterViewRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_register_view", nullptr);
}
void RenameRelationRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_rename_relation", nullptr);
}
void DropRelationRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_drop_relation", nullptr);
}
void SourceChangedRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_source_changed", nullptr);
}
void RefreshSourceRowsRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_refresh_source_rows", nullptr);
}
void SessionUseRecord(ClientContext &context, const FunctionParameters &parameters) {
	RunRecord(context, parameters, "acl_session_use", "USE: the session is no longer open - nothing was recorded");
}

const std::pair<const char *, pragma_function_t> RECORD_PRAGMAS[] = {
    {"acl_register_created", RegisterCreatedRecord},
    {"acl_register_existing", RegisterExistingRecord},
    {"acl_register_view", RegisterViewRecord},
    {"acl_rename_relation", RenameRelationRecord},
    {"acl_drop_relation", DropRelationRecord},
    {"acl_session_use", SessionUseRecord},
    {"acl_source_changed", SourceChangedRecord}, // spec 214
    {"acl_refresh_source_rows", RefreshSourceRowsRecord},
};

//! acl_session_view_as(role) (spec 120.3): the session the statement runs under (its AclConnection - the caller's
//! own, never one named by an argument) is from now on rewritten as `role`, metadata only; '' leaves the mode.
//! Compiled from `SET SESSION VIEW AS ROLE` / `RESET SESSION VIEW AS`, judged by the authorizer (POLICY)
void AclSessionViewAsFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AclSessionView current;
	string why;
	auto connection = AclConnection::Reach(state.GetContext(), why);
	if (!connection || !connection->Current(current) || current.session_id.empty()) {
		throw InvalidInputException("acl_session_view_as: a view-as mode is a session's - run it under the "
		                            "session of the client's own (a door's ACL SESSION)");
	}
	auto &store = StoreOf(state);
	if (store.SessionDeclaredViewAs(current.session_id)) {
		throw InvalidInputException("acl_session_view_as: this connection declares its view-as mode on every call "
		                            "(x-acl-view-as) - open another connection to change it");
	}
	if (store.SessionPerCall(current.session_id)) {
		// 120.3 addendum: the mode would end with this call and the next one would be the viewer's own
		throw InvalidInputException("acl_session_view_as: this call's session ends with it - send the door's session "
		                            "cookie (a client has one from its second call on), or declare the mode on every "
		                            "call (x-acl-view-as)");
	}
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = OptionalArg(args, 0, row, "");
		if (!role.empty() && !store.RoleDefined(role)) {
			throw InvalidInputException("acl_session_view_as: role \"%s\" does not exist", role);
		}
		if (!store.SessionViewAs(current.session_id, role)) {
			throw InvalidInputException("acl_session_view_as: the session is gone");
		}
		result.SetValue(row, Value::BOOLEAN(true));
	}
}

//! acl_session_close(handle): end it. Idempotent, so a door may retry a disconnect.
void AclSessionCloseFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		StoreOf(state).SessionClose(RequiredArg(args, 0, row, "acl_session_close", "handle"));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! spec 200: a claim's value a binding carries - a string, a number or a boolean as written; never NULL nor nested
string BindClaimValue(const string &name, const Value &value) {
	if (value.IsNull()) {
		throw InvalidInputException("acl_bind_role: the claim \"%s\" is NULL - leave it out instead", name);
	}
	if (value.type().IsNested()) {
		throw InvalidInputException("acl_bind_role: the claim \"%s\" is a %s - a claim is a string, a number or a "
		                            "boolean",
		                            name, value.type().ToString());
	}
	return value.ToString();
}

//! spec 200: the claims a binding carries, from a constant STRUCT (`{'tenant': 'a'}`) or MAP - each named once
case_insensitive_map_t<string> BindClaims(const Value &claims) {
	case_insensitive_map_t<string> result;
	if (claims.IsNull()) {
		return result;
	}
	auto add = [&](const string &name, const Value &value) {
		if (name.empty()) {
			throw InvalidInputException("acl_bind_role: a claim needs a name");
		}
		if (!result.emplace(name, BindClaimValue(name, value)).second) {
			throw InvalidInputException("acl_bind_role: the claim \"%s\" is named twice", name);
		}
	};
	auto &type = claims.type();
	if (type.id() == LogicalTypeId::STRUCT) {
		auto &children = StructValue::GetChildren(claims);
		for (idx_t i = 0; i < children.size(); i++) {
			add(StructType::GetChildName(type, i).GetIdentifierName(), children[i]);
		}
		return result;
	}
	if (type.id() == LogicalTypeId::MAP) {
		for (auto &entry : MapValue::GetChildren(claims)) {
			auto &pair = StructValue::GetChildren(entry);
			if (pair[0].IsNull()) {
				throw InvalidInputException("acl_bind_role: a claim needs a name");
			}
			add(pair[0].ToString(), pair[1]);
		}
		return result;
	}
	throw InvalidInputException("acl_bind_role: the claims are a STRUCT ({'name': value, ...}) or a MAP, not a %s",
	                            type.ToString());
}

//! spec 200: acl_bind_role(role[, claims]) - binds the caller's own connection to the role: every statement on it is
//! then that role's, as `ACL ROLE` would make it, batches included. A trusted gateway's or an embedding's - never under
//! a prefix (a principal cannot reach acl_*; ACL ADMIN / ACL NATIVE would bind a connection the gateway shares), never
//! twice, and nothing unbinds: a new user is a new connection.
void AclBindRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_bind_role");
		auto claims =
		    args.ColumnCount() > 1 ? BindClaims(args.data[1].GetValue(row)) : case_insensitive_map_t<string>();
		if (StatementDecided(context)) {
			throw InvalidInputException("acl_bind_role binds the gateway's own connection - it is refused under an ACL "
			                            "prefix");
		}
		Principal principal;
		if (!StoreOf(state).RoleKnown(role) || !StoreOf(state).VerifyPrincipal(false, role, principal)) {
			// a gateway's typo would bind a connection that reads nothing: said where it is made
			throw InvalidInputException("acl_bind_role: the role \"%s\" is not known to the policy", role);
		}
		BindRole(context, role, std::move(claims));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_define_token(token, role, claims_csv): bind a non-JWT token to a principal - the dev stub
//! (a JWT-shaped token always takes the real verification path, spec 007).
void AclDefineTokenFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto token = RequiredArg(args, 0, row, "acl_define_token", "token");
		auto role = RoleArg(args, 1, row, "acl_define_token");
		Principal principal;
		principal.roles = {role};
		principal.claims = ReadClaims(OptionalArg(args, 2, row, ""));
		auto &store = StoreOf(state);
		lock_guard<mutex> guard(store.lock);
		store.tokens[token] = std::move(principal);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_define_role(role, claims_csv): default claims carried by the bare ROLE form
void AclDefineRoleFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = RoleArg(args, 0, row, "acl_define_role");
		auto claims = ReadClaims(OptionalArg(args, 1, row, ""));
		auto &store = StoreOf(state);
		if (store.CatalogEnabled()) {
			if (!AllowWrite(store, "", role, "role", OptionalArg(args, 2, row, ""))) {
				continue;
			}
			store.CatalogDefineRole(role, claims);
			continue;
		}
		lock_guard<mutex> guard(store.lock);
		store.role_claims[role] = std::move(claims);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

} // namespace

FunctionKey FunctionKeyOf(const string &spec, const char *fn) {
	return ParseFunctionSpec(spec, fn).key;
}

void RunRecordCall(ClientContext &context, const RecordCall &record) {
	FunctionParameters parameters;
	parameters.values = record.args;
	auto nothing_written =
	    record.function == "acl_session_use" ? "USE: the session is no longer open - nothing was recorded" : nullptr;
	RunRecord(context, parameters, record.function.c_str(), nothing_written);
}

bool IsAclRecordPragma(const string &name) {
	for (auto &record : RECORD_PRAGMAS) {
		if (StringUtil::CIEquals(name, record.first)) {
			return true;
		}
	}
	return false;
}

void RegisterAclAdminFunctions(ExtensionLoader &loader, shared_ptr<PolicyStore> store) {
	// register an admin setup function, attaching the shared store via its function_info
	auto register_admin = [&](const string &name, vector<LogicalType> arguments, const scalar_function_t &fn) {
		ScalarFunction function(Identifier(name), std::move(arguments), LogicalType::BOOLEAN, fn);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};

	// overloaded admin functions register as one set under the shared store
	auto register_admin_set = [&](const string &name, vector<vector<LogicalType>> signatures,
	                              const scalar_function_t &fn, bool sees_nulls = false) {
		ScalarFunctionSet set((Identifier(name)));
		for (auto &arguments : signatures) {
			ScalarFunction function(Identifier(name), std::move(arguments), LogicalType::BOOLEAN, fn);
			MarkAclScalar(function, store);
			if (sees_nulls) {
				function.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
			}
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	};

	const LogicalType &v = LogicalType::VARCHAR;
	const LogicalType &b = LogicalType::BOOLEAN;
	// catalog backend control + catalog-model admin (spec 006)
	register_admin_set("acl_use_db", {{v}, {v, v}, {v, v, b}}, AclUseDbFunc);
	register_admin("acl_use_functions", {v}, AclUseFunctionsFunc);
	// the trailing argument of the object writers is the write mode of spec 013 (create/replace/skip);
	// omitted, it is the legacy upsert every ADD form promises
	register_admin_set("acl_create_catalog", {{v}, {v, v}, {v, v, v}}, AclCreateCatalogFunc);
	register_admin_set("acl_set_key", {{v, v, v}, {v, v, v, v}}, AclSetKeyFunc);
	register_admin_set("acl_add_relation",
	                   {{v, v, v, v, v},
	                    {v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v, v}},
	                   AclAddRelationFunc);
	register_admin_set("acl_add_view",
	                   {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}, {v, v, v, v, v, v}, {v, v, v, v, v, v, v}},
	                   AclAddViewFunc);
	register_admin_set("acl_add_schema_alias", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclAddSchemaAliasFunc);
	register_admin_set("acl_expand_schema", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclExpandSchemaFunc);
	register_admin_set("acl_grant_schema", {{v, v, v, v}, {v, v, v, v, v}, {v, v, v, v, v, v, b}}, AclGrantSchemaFunc,
	                   true);
	register_admin_set("acl_register_created", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclRegisterCreatedFunc);
	register_admin_set("acl_register_existing", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclRegisterExistingFunc);
	register_admin_set("acl_rename_relation", {{v, v, v}, {v, v, v, v}}, AclRenameRelationFunc);
	register_admin_set("acl_register_view", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclRegisterViewFunc);
	register_admin("acl_revoke_schema", {v, v, v}, AclRevokeSchemaFunc);
	register_admin_set("acl_rematerialize_schema_caps", {{v}, {v, v}}, AclRematerializeSchemaCapsFunc);
	register_admin_set(
	    "acl_add_table_function",
	    {{v, v, v}, {v, v, v, v, v}, {v, v, v, v, v, v}, {v, v, v, v, v, v, v}, {v, v, v, v, v, v, v, v}},
	    AclAddTableFunctionFunc);
	register_admin_set("acl_add_table_function_alias", {{v, v, v}, {v, v, v, v, v, v}, {v, v, v, v, v, v, v}},
	                   AclAddTableFunctionAliasFunc);
	register_admin_set("acl_add_scalar", {{v, v, v}, {v, v, v, v, v}, {v, v, v, v, v, v}, {v, v, v, v, v, v, v}},
	                   AclAddScalarCatalogFunc);
	register_admin_set("acl_add_scalar_alias", {{v, v, v}, {v, v, v, v, v, v}, {v, v, v, v, v, v, v}},
	                   AclAddScalarAliasCatalogFunc);
	register_admin_set("acl_grant_catalog",
	                   {{v, v, v}, {v, v, v, b}, {v, v, v, b, v, v}, {v, v, v, b, v, v, v}, {v, v, v, b, v, v, v, v}},
	                   AclGrantCatalogFunc, true);
	register_admin_set("acl_grant_object",
	                   {{v, v, v, v},
	                    {v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v}},
	                   AclGrantObjectFunc, true);
	register_admin("acl_revoke_catalog", {v, v}, AclRevokeCatalogFunc);
	register_admin_set("acl_drop_relation", {{v, v}, {v, v, v}}, AclDropRelationFunc);
	// metadata (spec 010)
	register_admin_set("acl_comment", {{v, v, v, v, v}}, AclCommentFunc);
	// DROP of the remaining elements (spec 010)
	register_admin_set("acl_drop_catalog", {{v}, {v, b}, {v, b, v}}, AclDropCatalogFunc);
	register_admin_set("acl_drop_schema_alias", {{v, v}, {v, v, v}, {v, v, v, b}}, AclDropSchemaAliasFunc);
	register_admin_set("acl_drop_function", {{v, v, v}, {v, v, v, v}}, AclDropFunctionFunc);
	register_admin_set("acl_drop_role", {{v}, {v, v}}, AclDropRoleFunc);
	register_admin_set("acl_drop_issuer", {{v}, {v, v}}, AclDropIssuerFunc);
	register_admin("acl_drop_role_mapping", {v, v, v, v, v}, AclDropRoleMappingFunc);
	// spec 022: declared join paths
	register_admin_set("acl_add_reference",
	                   {{v, v, v, v},
	                    {v, v, v, v, v},
	                    {v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v, v, v, v},
	                    {v, v, v, v, v, v, v, v, v, v, v, v, v}},
	                   AclAddReferenceFunc);
	register_admin_set("acl_drop_reference", {{v, v}, {v, v, v}}, AclDropReferenceFunc);
	// re-derive stored schemas; returns the number of objects re-probed
	auto register_refresh = [&](vector<LogicalType> arguments) {
		ScalarFunction function(Identifier("acl_refresh_schema"), std::move(arguments), LogicalType::BIGINT,
		                        AclRefreshSchemaFunc);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};
	register_refresh({v});
	register_refresh({v, v});
	// re-read an expansion's source (spec 014); returns how many records were added or removed
	auto register_refresh_objects = [&](vector<LogicalType> arguments) {
		ScalarFunction function(Identifier("acl_refresh_schema_objects"), std::move(arguments), LogicalType::BIGINT,
		                        AclRefreshSchemaObjectsFunc);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};
	register_refresh_objects({v, v});
	register_refresh_objects({v, v, b});
	{
		// spec 210: a client wakes the lazy sources behind a catalog - a function granted by name, no acl_* name (those
		// are never a principal's); a principal's call is answered by the rewrite
		ScalarFunction function(Identifier("attach_lazy_sources"), {v}, LogicalType::VARCHAR, AttachLazySourcesFunc);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	}
	{
		// spec 214: a source's metadata cache reset on every node - the DDL's record, the commands, the bindings
		ScalarFunctionSet changed((Identifier("acl_source_changed")));
		for (auto &arguments : {vector<LogicalType> {v}, vector<LogicalType> {v, v}, vector<LogicalType> {v, v, v},
		                        vector<LogicalType> {v, v, v, v}}) {
			ScalarFunction function(Identifier("acl_source_changed"), arguments, LogicalType::BOOLEAN,
			                        AclSourceChangedFunc);
			MarkAclScalar(function, store);
			changed.AddFunction(function);
		}
		loader.RegisterFunction(changed);
		ScalarFunctionSet refresh((Identifier("acl_refresh_source")));
		for (auto &arguments : {vector<LogicalType> {v}, vector<LogicalType> {v, v}, vector<LogicalType> {v, v, v}}) {
			ScalarFunction function(Identifier("acl_refresh_source"), arguments, LogicalType::BOOLEAN,
			                        AclRefreshSourceFunc);
			MarkAclScalar(function, store);
			refresh.AddFunction(function);
		}
		loader.RegisterFunction(refresh);
		// three VARCHARs per target, as many targets as the name stood for
		ScalarFunction rows(Identifier("acl_refresh_source_rows"), {v, v, v}, LogicalType::VARCHAR,
		                    AclRefreshSourceRowsFunc, nullptr, nullptr, nullptr, v);
		MarkAclScalar(rows, store);
		loader.RegisterFunction(rows);
		ScalarFunction by_name(Identifier("refresh_source"), {v}, LogicalType::VARCHAR, RefreshSourceFunc);
		MarkAclScalar(by_name, store);
		loader.RegisterFunction(by_name);
		ScalarFunction set_reset(Identifier("acl_set_source_cache_reset"), {v, v, v}, LogicalType::BOOLEAN,
		                         AclSetSourceCacheResetFunc);
		MarkAclScalar(set_reset, store);
		loader.RegisterFunction(set_reset);
		ScalarFunctionSet drop_reset((Identifier("acl_drop_source_cache_reset")));
		for (auto &arguments : {vector<LogicalType> {v}, vector<LogicalType> {v, v}}) {
			ScalarFunction function(Identifier("acl_drop_source_cache_reset"), arguments, LogicalType::BOOLEAN,
			                        AclDropSourceCacheResetFunc);
			MarkAclScalar(function, store);
			drop_reset.AddFunction(function);
		}
		loader.RegisterFunction(drop_reset);
	}
	// original stubs / compatibility wrappers
	register_admin("acl_grant_table", {v, v, v, v, v, v}, AclGrantTableFunc);
	register_admin("acl_grant_view", {v, v, v}, AclGrantViewFunc);
	register_admin("acl_grant_table_function", {v, v, v}, AclGrantTableFunctionFunc);
	register_admin("acl_grant_table_function_alias", {v, v, v}, AclGrantTableFunctionAliasFunc);
	register_admin("acl_grant_scalar", {v, v, v}, AclGrantScalarFunc);
	register_admin("acl_grant_scalar_alias", {v, v, v}, AclGrantScalarAliasFunc);
	register_admin("acl_deny_function", {v}, AclDenyFunctionFunc);
	register_admin("acl_allow_function", {v}, AclAllowFunctionFunc);
	// the function categories (spec 072): the compile targets of the category management SQL
	const LogicalType list_v = LogicalType::LIST(LogicalType::VARCHAR);
	register_admin_set("acl_create_function_category", {{v}, {v, v}}, AclCreateFunctionCategoryFunc);
	register_admin_set("acl_drop_function_category", {{v}, {v, v}}, AclDropFunctionCategoryFunc);
	register_admin_set("acl_function_category_add", {{v, v}, {v, list_v}}, AclFunctionCategoryAddFunc);
	register_admin_set("acl_function_category_remove", {{v, v}, {v, list_v}}, AclFunctionCategoryRemoveFunc);
	register_admin_set("acl_grant_function_category", {{v, v}, {v, v, v}, {v, v, v, v}}, AclGrantFunctionCategoryFunc);
	register_admin("acl_revoke_function_category", {v, v}, AclRevokeFunctionCategoryFunc);
	register_admin_set("acl_grant_function", {{v, v}, {v, v, v}, {v, v, v, v}}, AclGrantFunctionFunc);
	register_admin("acl_revoke_function", {v, v}, AclRevokeFunctionFunc);
	// resource groups (spec 085): the compile targets of CREATE / DROP / GRANT / REVOKE RESOURCE GROUP
	register_admin_set("acl_create_resource_group", {{v, v}, {v, v, v}, {v, v, v, v}}, AclCreateResourceGroupFunc);
	register_admin("acl_alter_resource_group", {v, v, v}, AclAlterResourceGroupFunc);
	register_admin_set("acl_drop_resource_group", {{v}, {v, v}}, AclDropResourceGroupFunc);
	register_admin_set("acl_create_policy_set", {{v, v}, {v, v, v}, {v, v, v, v}, {v, v, v, v, v}},
	                   AclCreatePolicySetFunc);
	register_admin_set("acl_alter_policy_set", {{v, v, v}, {v, v, v, v}}, AclAlterPolicySetFunc);
	register_admin_set("acl_drop_policy_set", {{v}, {v, v}}, AclDropPolicySetFunc);
	register_admin_set("acl_grant_policy_set", {{v, v, v}}, AclGrantPolicySetFunc);
	register_admin_set("acl_revoke_policy_set", {{v, v, v}}, AclRevokePolicySetFunc);
	register_admin("acl_grant_resource_group", {v, v}, AclGrantResourceGroupFunc);
	register_admin("acl_revoke_resource_group", {v, v}, AclRevokeResourceGroupFunc);
	// spec 181; spec 212: a kind last - 'session' (the default) or 'call'
	register_admin_set("acl_set_session_script", {{v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclSetSessionScriptFunc);
	register_admin_set("acl_drop_session_script", {{v, v}, {v, v, v}}, AclDropSessionScriptFunc);
	// spec 223: the roles a pool's role may act for
	register_admin("acl_set_act_for", {v, v}, AclSetActForFunc);
	register_admin("acl_drop_act_for", {v}, AclDropActForFunc);
	// spec 251: the doors a role may come through
	register_admin("acl_set_doors", {v, v}, AclSetDoorsFunc);
	register_admin("acl_drop_doors", {v}, AclDropDoorsFunc);
	// the session contract both doors stand on (spec 040): open once, prefix every statement, close
	auto register_session_text = [&](const string &name, vector<LogicalType> arguments, const scalar_function_t &fn) {
		ScalarFunction function(Identifier(name), std::move(arguments), LogicalType::VARCHAR, fn);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};
	// the quack door's own four (serve/stop and quack's two callbacks) are registered by
	// src/quack_embed/acl_quack_door.cpp, beside the server they drive
	{
		ScalarFunctionSet prune((Identifier("acl_prune_policy_changes")));
		for (auto &arguments : {vector<LogicalType> {}, vector<LogicalType> {LogicalType::BIGINT}}) {
			ScalarFunction function(Identifier("acl_prune_policy_changes"), arguments, LogicalType::BIGINT,
			                        AclPrunePolicyChangesFunc);
			MarkAclScalar(function, store);
			prune.AddFunction(function);
		}
		loader.RegisterFunction(prune);
		ScalarFunctionSet migrate((Identifier("acl_migrate_catalog")));
		for (auto &arguments : {vector<LogicalType> {v}, vector<LogicalType> {v, v}}) {
			ScalarFunction function(Identifier("acl_migrate_catalog"), arguments, LogicalType::VARCHAR,
			                        AclMigrateCatalogFunc);
			MarkAclScalar(function, store);
			migrate.AddFunction(function);
		}
		loader.RegisterFunction(migrate);
		child_list_t<LogicalType> shape {{"build", LogicalType::BIGINT},
		                                 {"build_min_reader", LogicalType::BIGINT},
		                                 {"catalog", LogicalType::BIGINT},
		                                 {"min_reader", LogicalType::BIGINT},
		                                 {"mode", LogicalType::VARCHAR}};
		ScalarFunction schema_state(Identifier("acl_catalog_schema"), {}, LogicalType::STRUCT(std::move(shape)),
		                            AclCatalogSchemaFunc);
		MarkAclScalar(schema_state, store);
		loader.RegisterFunction(schema_state);
	}
	register_session_text("acl_session_open", {v}, AclSessionOpenFunc);
	register_session_text("acl_sessions", {}, AclSessionsFunc); // the ops listing (spec 050), never the handle
	register_session_text("acl_session_sql", {v, v}, AclSessionSqlFunc);
	register_session_text("acl_session_reason", {v}, AclSessionReasonFunc); // spec 054: why a NULL
	register_admin("acl_session_close", {v}, AclSessionCloseFunc);
	{
		// spec 200: a gateway's / an embedding's connection bound to a role, with or without the claims it carries
		ScalarFunctionSet bind((Identifier("acl_bind_role")));
		ScalarFunction bare(Identifier("acl_bind_role"), {v}, LogicalType::BOOLEAN, AclBindRoleFunc);
		MarkAclScalar(bare, store);
		bind.AddFunction(bare);
		ScalarFunction with_claims(Identifier("acl_bind_role"), {v, LogicalType::ANY}, LogicalType::BOOLEAN,
		                           AclBindRoleFunc);
		MarkAclScalar(with_claims, store);
		bind.AddFunction(with_claims);
		loader.RegisterFunction(bind);
	}
	// the bound on all of the above (spec 044): sweeping and counting, both the door's, never a client's
	auto register_session_bigint = [&](const string &name, const scalar_function_t &fn) {
		ScalarFunction function(Identifier(name), {}, LogicalType::BIGINT, fn);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};
	register_session_bigint("acl_session_sweep", AclSessionSweepFunc);
	register_session_bigint("acl_session_count", AclSessionCountFunc);
	// drain (spec 066): the operator's graceful-stop surface, denied to a principal like the rest
	register_session_bigint("acl_drain", AclDrainFunc);
	register_admin("acl_resume", {}, AclResumeFunc);
	RegisterAclAnswer(loader, store); // spec 179: what a management statement answers
	register_session_text("acl_drain_status", {}, AclDrainStatusFunc);
	{
		ScalarFunction view_as(Identifier("acl_session_view_as"), {v}, LogicalType::BOOLEAN, AclSessionViewAsFunc);
		MarkAclScalar(view_as, store);
		loader.RegisterFunction(view_as);
	}
	{
		ScalarFunction use(Identifier("acl_session_use"), {v, v, v}, LogicalType::BOOLEAN, AclSessionUseFunc);
		MarkAclScalar(use, store);
		loader.RegisterFunction(use);
	}
	// spec 151: the records the rewriter emits after a principal's DDL / USE - each the scalar above of its name
	// (its arity checked there), run as a PRAGMA
	for (auto &record : RECORD_PRAGMAS) {
		// spec 200: `guards := '<keys>'` - the reads a record's author's statement must bind alone before it writes
		loader.RegisterFunction(PragmaFunction::PragmaCall(
		    Identifier(record.first), record.second,
		    FunctionSignature().AddArgs(Identifier("arguments"), v).AddKeywordOnly(Identifier("guards"), v, Value(v))));
	}
	{
		ScalarFunction kill(Identifier("acl_session_kill"), {v}, LogicalType::BOOLEAN, AclSessionKillFunc);
		MarkAclScalar(kill, store);
		loader.RegisterFunction(kill);
	}
	register_admin("acl_define_token", {v, v, v}, AclDefineTokenFunc);
	register_admin("acl_comment_role", {v, v}, AclCommentRoleFunc);                          // spec 120
	register_admin("acl_comment_function_category", {v, v}, AclCommentFunctionCategoryFunc); // spec 120
	register_admin("acl_revoke_object", {v, v, v}, AclRevokeObjectFunc);                     // spec 120
	register_admin("acl_alter_reference", {v, v, v, v}, AclAlterReferenceFunc);              // spec 120
	register_admin_set("acl_define_role", {{v, v}, {v, v, v}}, AclDefineRoleFunc);
	// offline JWT verification (spec 007)
	// issuers, clients and scoped role mappings (spec 095)
	register_admin_set("acl_define_issuer", {{v}, {v, v}, {v, v, v}}, AclDefineIssuerFunc);
	register_admin_set("acl_define_client", {{v, v}, {v, v, v}, {v, v, v, v}}, AclDefineClientFunc);
	register_admin("acl_alter_client", {v, v}, AclAlterClientFunc);
	register_admin_set("acl_drop_client", {{v}, {v, v}}, AclDropClientFunc);
	register_admin("acl_map_role", {v, v, v, v, v}, AclMapRoleFunc);
	// ALTER of existing objects (spec 009)
	register_admin("acl_alter_relation", {v, v, v, v}, AclAlterRelationFunc);
	register_admin("acl_alter_schema_alias", {v, v, v}, AclAlterSchemaAliasFunc);
	register_admin("acl_alter_function", {v, v, v, v, v}, AclAlterFunctionFunc);
	register_admin("acl_alter_catalog", {v, v}, AclAlterCatalogFunc);
	register_admin("acl_alter_role", {v, v}, AclAlterRoleFunc);
	register_admin("acl_alter_grant", {v, v, v, v}, AclAlterGrantFunc);
	register_admin("acl_alter_issuer", {v, v}, AclAlterIssuerFunc);
	// ACL administration scopes (spec 009)
	register_admin("acl_grant_admin", {v, v}, AclGrantAdminFunc);
	register_admin_set("acl_revoke_admin", {{v}, {v, v}}, AclRevokeAdminFunc);
	// spec 117: the point grants on the platform catalog
	register_admin_set("acl_grant_platform", {{v, v, v}, {v, v, v, v}}, AclGrantPlatformFunc);
	register_admin("acl_revoke_platform", {v, v, v}, AclRevokePlatformFunc);
}

} // namespace acl
} // namespace duckdb
