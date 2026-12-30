// spec 107: the runtime lineage of a decided statement - its job, the worker, the scratch mirror.
//
// A statement the override decided under a principal names VIRTUAL objects, and its lineage must too
// (the owner's principle: how a virtual object is built from physical ones is already in the catalog,
// from the static events). So the worker does not look at the rewritten plan. It mirrors what the
// principal reads into a scratch database: for every relation the statement names, the worker
// rewrites and binds `SELECT * FROM <name>` under the same principal on the node (what the role sees,
// names and types), and creates an EMPTY table of that shape under the same catalog, schema and name
// in a scratch in-memory DuckDB. The statement as written is then bound there - never executed - and
// walked: its tables ARE the virtual datasets, its DML target a real operator the walker knows.
//
// The scratch database has no external access and no extension autoloading, holds no data, and lives
// for one job; nothing the principal wrote is executed anywhere. All of it runs on the worker's
// thread, after the statement's own execution ended: the statement never waits on lineage.
#include "acl_lineage.hpp"
#include "acl_attach_lineage.hpp"
#include "acl_lineage_functions.hpp"

#include "acl_audit_pipeline.hpp"
#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_profile.hpp"
#include "acl_rewriter.hpp"

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/expression/parameter_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/statement/alter_statement.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/common_table_expression_info.hpp"
#include "duckdb/parser/query_node/list.hpp"
#include "duckdb/parser/statement/list.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_limit.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/planner/operator/logical_prepare.hpp"
#include "duckdb/planner/planner.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/catalog/catalog.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/catalog/catalog_search_path.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/parser/parsed_data/alter_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/planner/operator/logical_alter.hpp"
#include "duckdb/planner/operator/logical_attach.hpp"
#include "duckdb/planner/operator/logical_detach.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/parser/parsed_data/detach_info.hpp"
#include "duckdb/planner/operator/logical_create.hpp"
#include "duckdb/planner/operator/logical_create_table.hpp"
#include "duckdb/planner/operator/logical_drop.hpp"
#include "duckdb/planner/parsed_data/bound_create_table_info.hpp"

#include <condition_variable>
#include <deque>
#include <thread>

namespace duckdb {
namespace acl {

class LineageWorker : public std::enable_shared_from_this<LineageWorker> {
public:
	LineageWorker(weak_ptr<PolicyStore> store_p, shared_ptr<AuditPipeline> pipeline_p, weak_ptr<DatabaseInstance> db_p)
	    : store(std::move(store_p)), pipeline(std::move(pipeline_p)), db(std::move(db_p)) {
		if (auto instance = db.lock()) {
			pool.Attach(*instance); // spec 190
		}
	}

	//! One unit of work: a statement's run (job + outcome) or a static event's task.
	struct Item {
		shared_ptr<LineageJob> job;
		LineageOutcome outcome = LineageOutcome::COMPLETE;
		std::function<void(PolicyStore &)> task;
		idx_t bytes = 0; // spec 190: its weight in the pool while queued
	};

	void Enqueue(shared_ptr<LineageJob> job, LineageOutcome outcome) {
		Item item;
		item.job = std::move(job);
		item.outcome = outcome;
		Push(std::move(item));
	}

	bool EnqueueTask(std::function<void(PolicyStore &)> task) {
		Item item;
		item.task = std::move(task);
		return Push(std::move(item));
	}

	void CountDropped() {
		pipeline->Hooks().Counters().Add("acl.lineage.dropped", {});
	}

	bool Push(Item item) {
		// spec 190: a run's weight is its statement's AST (some times its text), a task's a closure over names;
		// reserved in the pool on the pushing thread (inside the instance) - no room drops it, counted
		item.bytes = item.job ? LineageJobBytes(*item.job) : 1024;
		{
			auto instance = db.lock();
			if (!instance) {
				pool.Add(item.bytes);
			} else if (!pool.Reserve(*instance, item.bytes)) {
				pipeline->Hooks().Counters().Add("acl.lineage.dropped", {});
				return false;
			}
		}
		{
			std::lock_guard<std::mutex> guard(lock);
			if (stopping) {
				pool.Release(item.bytes);
				return false;
			}
			if (queue.size() >= LINEAGE_QUEUE_CAPACITY || queue_bytes + item.bytes > LINEAGE_QUEUE_BYTES) {
				pool.Release(item.bytes);
				pipeline->Hooks().Counters().Add("acl.lineage.dropped", {});
				return false;
			}
			auto bytes = item.bytes;
			queue.push_back(std::move(item));
			queue_bytes += bytes;
			enqueued++;
			if (!thread.joinable()) {
				auto self = shared_from_this();
				try {
					thread = std::thread([self]() { self->Run(); });
				} catch (std::exception &) {
					queue.pop_back();
					queue_bytes -= bytes;
					pool.Release(bytes);
					enqueued--;
					return false;
				}
			}
		}
		cv.notify_one();
		return true;
	}

	void Stop() {
		{
			std::lock_guard<std::mutex> guard(lock);
			stopping = true;
			queue.clear();
			pool.Release(queue_bytes);
			queue_bytes = 0;
		}
		cv.notify_all();
		drained.notify_all();
		if (thread.joinable()) {
			if (thread.get_id() == std::this_thread::get_id()) {
				thread.detach(); // the instance's teardown ran on this very thread: the loop ends by itself
			} else {
				thread.join();
			}
		}
	}

	bool Flush(int64_t timeout_ms) {
		std::unique_lock<std::mutex> guard(lock);
		auto target = enqueued;
		return drained.wait_for(guard, std::chrono::milliseconds(timeout_ms),
		                        [&]() { return handled >= target || stopping; });
	}

private:
	void Run() {
		for (;;) {
			Item next;
			{
				std::unique_lock<std::mutex> guard(lock);
				cv.wait(guard, [&]() { return stopping || !queue.empty(); });
				if (stopping) {
					return;
				}
				next = std::move(queue.front());
				queue.pop_front();
				queue_bytes -= next.bytes;
			}
			try {
				if (next.task) {
					RunTask(next.task);
				} else if (next.job) {
					Process(*next.job, next.outcome);
				}
			} catch (...) {
				pipeline->Hooks().Counters().Add("acl.lineage.errors", {});
			}
			pool.Release(next.bytes); // handled: the pool's again (the job itself may live on in its note)
			{
				std::lock_guard<std::mutex> guard(lock);
				handled++;
			}
			drained.notify_all();
		}
	}

	void Process(LineageJob &job, LineageOutcome outcome);

	void RunTask(const std::function<void(PolicyStore &)> &task) {
		auto locked_store = store.lock();
		auto locked_db = db.lock(); // what the task reads goes through the instance: held for the task
		if (!locked_store || !locked_db) {
			return;
		}
		task(*locked_store);
	}

	weak_ptr<PolicyStore> store;
	shared_ptr<AuditPipeline> pipeline;
	weak_ptr<DatabaseInstance> db;
	std::mutex lock;
	std::condition_variable cv;
	std::condition_variable drained;
	std::deque<Item> queue;
	//! spec 190: bounded by count and by the queued items' weights, which the pool counts (`pool`)
	idx_t queue_bytes = 0;
	PoolHeld pool;
	int64_t enqueued = 0;
	int64_t handled = 0;
	bool stopping = false;
	std::thread thread;
};

namespace {

//! A relation the statement names, as written.
struct NamedRelation {
	vector<string> parts; // [catalog,] [schema,] name - as written
	string Key() const {
		return StringUtil::Lower(StringUtil::Join(parts, "."));
	}
};

string Quoted(const vector<string> &parts) {
	vector<string> quoted;
	for (auto &part : parts) {
		quoted.push_back(acl_detail::Ident(part));
	}
	return StringUtil::Join(quoted, ".");
}

NamedRelation FromQualified(const QualifiedName &name) {
	NamedRelation relation;
	if (!name.Catalog().GetIdentifierName().empty()) {
		relation.parts.push_back(name.Catalog().GetIdentifierName());
	}
	if (!name.Schema().GetIdentifierName().empty()) {
		relation.parts.push_back(name.Schema().GetIdentifierName());
	}
	relation.parts.push_back(name.Name().GetIdentifierName());
	return relation;
}

//! Every base table the statement names, and every CTE name it defines (those are not relations).
class RelationCollector {
public:
	vector<NamedRelation> relations;
	case_insensitive_set_t ctes;
	//! spec 112 §5: the table functions it calls in FROM, by the name written (the surfaces among them)
	vector<string> functions;
	//! a DESCRIBE / SHOW / SUMMARIZE: a description, whatever it describes
	bool show = false;

	void Node(QueryNode &node) {
		Targets(node);
		ParsedExpressionIterator::EnumerateQueryNodeChildren(
		    node, [&](unique_ptr<ParsedExpression> &child) { Expression(*child); }, [&](TableRef &ref) { Ref(ref); });
	}

private:
	//! What the node says itself: the names of its CTEs, the tables they insert into
	void Targets(QueryNode &node) {
		for (auto &entry : node.cte_map.map) {
			ctes.insert(entry.first.GetIdentifierName());
			// an INSERT's target is a name, not a FROM, and duckdb's iterator does not hand it over:
			// a CTE that inserts (`WITH w AS (INSERT …)`) names its target here
			auto &cte = entry.second;
			if (cte && cte->query_node && cte->query_node->type == QueryNodeType::INSERT_QUERY_NODE) {
				auto &insert = cte->query_node->Cast<InsertQueryNode>();
				if (!insert.table_ref) {
					Add(FromQualified(insert.qualified_name));
				}
			}
		}
	}

	void Expression(ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>();
			if (subquery.Subquery() && subquery.Subquery()->node) {
				Node(*subquery.SubqueryMutable()->node);
			}
		}
		ParsedExpressionIterator::EnumerateChildren(expr, [&](ParsedExpression &child) { Expression(child); });
	}
	void Ref(TableRef &ref) {
		if (ref.type == TableReferenceType::SHOW_REF) {
			auto &shown = ref.Cast<ShowRef>();
			if (shown.show_type != ShowType::SUMMARY) {
				show = true; // a description - SUMMARIZE reads every row, and is a read like any other
			} else if (shown.query) {
				Targets(*shown.query); // duckdb's iterator goes on into the query itself (spec 267)
			} else if (!shown.GetTableName().empty()) {
				Add(FromQualified(shown.qualified_name));
			}
			return;
		}
		if (ref.type == TableReferenceType::TABLE_FUNCTION) {
			auto &call = ref.Cast<TableFunctionRef>().function;
			if (call && call->GetExpressionClass() == ExpressionClass::FUNCTION) {
				functions.push_back(call->Cast<FunctionExpression>().FunctionName().GetIdentifierName());
			} else {
				functions.emplace_back();
			}
			return;
		}
		if (ref.type != TableReferenceType::BASE_TABLE) {
			return;
		}
		Add(FromQualified(ref.Cast<BaseTableRef>().GetQualifiedName()));
	}
	void Add(NamedRelation relation) {
		if (relation.parts.size() == 1 && ctes.count(relation.parts[0])) {
			return;
		}
		for (auto &known : relations) {
			if (known.Key() == relation.Key()) {
				return;
			}
		}
		relations.push_back(std::move(relation));
	}
};

//! spec 112 §5: a declared read that reads nothing is no run - only the node's metadata surfaces
//! (a client's catalog refresh, `duckdb_tables()`, `information_schema`), or nothing at all.
bool MetadataName(vector<string> parts) {
	// spelled qualified too: `system.information_schema.tables`, `main.duckdb_tables`
	while (parts.size() > 1 && (StringUtil::CIEquals(parts[0], "system") || StringUtil::CIEquals(parts[0], "main"))) {
		parts.erase(parts.begin());
	}
	auto name = StringUtil::Join(parts, ".");
	return MetadataSurfaceOf(name) || (parts.size() == 1 && StringUtil::StartsWith(StringUtil::Lower(name), "duckdb_"));
}

bool ReadsOnlyMetadata(const RelationCollector &collector) {
	// a DESCRIBE's relation is described, not read (the collector does not enter it): what else the
	// statement names still counts
	for (auto &relation : collector.relations) {
		if (!MetadataName(relation.parts)) {
			return false;
		}
	}
	for (auto &function : collector.functions) {
		if (function.empty() || !MetadataName({function})) {
			return false;
		}
	}
	return true;
}

//! spec 112 §5: the optimized plan of a read cannot return a row - a WHERE folded to false (a
//! client's schema probe, `WHERE 1=0`), `LIMIT 0` - judged down the plan's single-child spine
bool YieldsNoRows(LogicalOperator &plan) {
	optional_ptr<LogicalOperator> op = &plan;
	while (op) {
		if (op->type == LogicalOperatorType::LOGICAL_EMPTY_RESULT) {
			return true;
		}
		if (op->type == LogicalOperatorType::LOGICAL_LIMIT) {
			auto &limit = op->Cast<LogicalLimit>();
			if (limit.limit_val.Type() == LimitNodeType::CONSTANT_VALUE && limit.limit_val.GetConstantValue() == 0) {
				return true;
			}
		}
		if (op->children.size() != 1) {
			return false;
		}
		op = op->children[0].get();
	}
	return false;
}

//! The root query node of a statement in scope, or null.
optional_ptr<QueryNode> RootNode(SQLStatement &statement) {
	switch (statement.type) {
	case StatementType::SELECT_STATEMENT:
		return statement.Cast<SelectStatement>().node.get();
	case StatementType::INSERT_STATEMENT:
		return statement.Cast<InsertStatement>().node.get();
	case StatementType::UPDATE_STATEMENT:
		return statement.Cast<UpdateStatement>().node.get();
	case StatementType::DELETE_STATEMENT:
		return statement.Cast<DeleteStatement>().node.get();
	case StatementType::MERGE_INTO_STATEMENT:
		return statement.Cast<MergeIntoStatement>().node.get();
	case StatementType::CREATE_STATEMENT: {
		auto &info = statement.Cast<CreateStatement>().info;
		if (info && info->type == CatalogType::TABLE_ENTRY) {
			auto &table = info->Cast<CreateTableInfo>();
			if (table.query && table.query->node) {
				return table.query->node.get();
			}
		}
		return nullptr;
	}
	default:
		return nullptr;
	}
}

//! What the principal sees of one relation: its canonical virtual name and its columns.
struct Mirror {
	string vcat;  // the virtual catalog
	string vname; // the object's name inside it (`schema.name` or `name`)
	vector<std::pair<string, LogicalType>> columns;
};

//! Rewrite + bind `SELECT * FROM <relation>` under the principal, on the node, without executing it.
bool Resolve(PolicyStore &store, DatabaseInstance &db, const Principal &principal, const NamedRelation &relation,
             Mirror &out) {
	try {
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery("SELECT * FROM " + Quoted(relation.parts));
		AuditTrail trail;
		// the name comes qualified as the decision read it (spec 114): the session's USE of now is not
		// what this job ran under
		auto plain = principal;
		plain.session.clear();
		plain.session_connection = false;
		RewriteStatements(parser.statements, plain, ParserOptions::Builtin(), store, &trail);
		// the object the name resolves to for this principal - what the rewrite above also resolved
		TablePolicy policy;
		if (!store.ResolveTable(principal, NamePath(relation.parts).ToKey(), policy)) {
			return false;
		}
		if (!NamePath::SplitHeadKey(policy.canonical, out.vcat, out.vname) || parser.statements.empty()) {
			return false;
		}
		Connection con(db);
		bool bound = false;
		con.context->RunFunctionInTransaction([&]() {
			Planner planner(*con.context);
			planner.CreatePlan(std::move(parser.statements[0]));
			for (idx_t i = 0; i < planner.names.size() && i < planner.types.size(); i++) {
				out.columns.emplace_back(planner.names[i].GetIdentifierName(), planner.types[i]);
			}
			bound = true;
		});
		return bound;
	} catch (std::exception &) {
		return false;
	}
}

//! A DML target the principal may write but not read (an insert-only sink grant): `SELECT *` under
//! the principal refuses, so its shape is the physical relation's under the names the principal writes
//! (spec 042's write order, spec 010's renames). Never for a relation the principal holds no write on.
bool ResolveTarget(PolicyStore &store, DatabaseInstance &db, const Principal &principal, const NamedRelation &relation,
                   Mirror &out) {
	try {
		TablePolicy policy;
		// spec 145: the policy it writes under - a read it may not make would describe the source whole
		if (!store.ResolveTableOwnPolicy(principal, NamePath(relation.parts).ToKey(), policy) || policy.phys.empty()) {
			return false;
		}
		if (!policy.caps.count("insert") && !policy.caps.count("update") && !policy.caps.count("delete") &&
		    !policy.caps.count("merge")) {
			return false;
		}
		if (!NamePath::SplitHeadKey(policy.canonical, out.vcat, out.vname)) {
			return false;
		}
		case_insensitive_map_t<LogicalType> physical;
		vector<string> physical_order;
		Connection con(db);
		con.context->RunFunctionInTransaction([&]() {
			Parser parser(ParserOptions::Builtin());
			parser.ParseQuery("SELECT * FROM " + NamePath::KeyToSql(policy.phys));
			Planner planner(*con.context);
			planner.CreatePlan(std::move(parser.statements[0]));
			for (idx_t i = 0; i < planner.names.size() && i < planner.types.size(); i++) {
				physical[planner.names[i].GetIdentifierName()] = planner.types[i];
				physical_order.push_back(planner.names[i].GetIdentifierName());
			}
		});
		case_insensitive_map_t<string> to_physical;
		case_insensitive_map_t<string> to_virtual;
		for (auto &rename : policy.renames) {
			to_physical[rename.first] = rename.second;
			to_virtual[rename.second] = rename.first;
		}
		auto type_of = [&](const string &name) {
			auto entry = physical.find(name);
			return entry == physical.end() ? LogicalType(LogicalType::VARCHAR) : entry->second;
		};
		if (!policy.write_order.empty()) {
			for (auto &name : policy.write_order) {
				auto renamed = to_physical.find(name);
				out.columns.emplace_back(name, type_of(renamed == to_physical.end() ? name : renamed->second));
			}
		} else {
			for (auto &name : physical_order) {
				auto renamed = to_virtual.find(name);
				out.columns.emplace_back(renamed == to_virtual.end() ? name : renamed->second, type_of(name));
			}
		}
		return !out.columns.empty();
	} catch (std::exception &) {
		return false;
	}
}

//! Where a relation lives in the scratch database: under the name AS WRITTEN (a schema alias, a
//! two-part name bind there as they did on the node), the virtual catalog standing in for a missing one.
//! A two-part name is `catalog.name` when it names the virtual catalog the node resolved it in, else
//! `schema.name` (both at once would be ambiguous to the binder).
vector<vector<string>> ScratchPlacements(const NamedRelation &relation, const string &vcat) {
	auto &parts = relation.parts;
	if (parts.size() >= 3) {
		return {{parts[parts.size() - 3], parts[parts.size() - 2], parts.back()}};
	}
	if (parts.size() == 2) {
		if (StringUtil::CIEquals(parts[0], vcat)) {
			return {{vcat, "main", parts[1]}};
		}
		return {{vcat, parts[0], parts[1]}};
	}
	return {{vcat, "main", parts.back()}};
}

//! The scratch database's statements that mirror one relation: an empty table of its shape.
void MirrorInto(Connection &scratch, case_insensitive_set_t &attached, const Mirror &mirror,
                const vector<string> &name_parts) {
	if (!attached.count(name_parts[0])) {
		scratch.Query("ATTACH ':memory:' AS " + acl_detail::Ident(name_parts[0]));
		attached.insert(name_parts[0]);
	}
	if (!StringUtil::CIEquals(name_parts[1], "main")) {
		scratch.Query("CREATE SCHEMA IF NOT EXISTS " + Quoted({name_parts[0], name_parts[1]}));
	}
	vector<string> columns;
	for (auto &column : mirror.columns) {
		columns.push_back(acl_detail::Ident(column.first) + " " + column.second.ToString());
	}
	auto created = scratch.Query("CREATE TABLE IF NOT EXISTS " + Quoted(name_parts) + " (" +
	                             StringUtil::Join(columns, ", ") + ")");
	if (created->HasError()) {
		// a type the scratch database does not know (an extension's): the names still carry the edges
		columns.clear();
		for (auto &column : mirror.columns) {
			columns.push_back(acl_detail::Ident(column.first) + " VARCHAR");
		}
		scratch.Query("CREATE TABLE IF NOT EXISTS " + Quoted(name_parts) + " (" + StringUtil::Join(columns, ", ") +
		              ")");
	}
}

//! The dataset key of a virtual object (spec 116: both keys - the catalog's, the name inside it)
LineageDatasetKey VirtualKeyOf(const string &vcat, const string &vname) {
	LineageDatasetKey key;
	key.kind = "virtual";
	key.catalog = vcat;
	key.name = vname;
	return key;
}

//! The canonical dataset key of a scratch table (its raw names): its catalog is the virtual catalog,
//! `main` is no schema
LineageDatasetKey VirtualKey(const string &catalog, const string &schema, const string &name) {
	return VirtualKeyOf(NamePath::QuotePart(catalog), StringUtil::CIEquals(schema, "main") || schema.empty()
	                                                      ? NamePath::QuotePart(name)
	                                                      : NamePath::ChildKey(NamePath::QuotePart(schema), name));
}

//! Every constant of the statement replaced by `?` - the SQL facet and the default job name never
//! carry a value.
void NormalizeConstants(QueryNode &node);

void NormalizeExpression(unique_ptr<ParsedExpression> &expr) {
	if (expr->GetExpressionClass() == ExpressionClass::CONSTANT) {
		auto placeholder = make_uniq<ParameterExpression>();
		placeholder->IdentifierMutable() = Identifier("?");
		placeholder->SetAlias(expr->GetAlias());
		expr = std::move(placeholder);
		return;
	}
	if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
		auto &subquery = expr->Cast<SubqueryExpression>();
		if (subquery.Subquery() && subquery.Subquery()->node) {
			NormalizeConstants(*subquery.SubqueryMutable()->node);
		}
	}
	ParsedExpressionIterator::EnumerateChildren(
	    *expr, [&](unique_ptr<ParsedExpression> &child) { NormalizeExpression(child); });
}

//! A PIVOT's values are no expressions (`IN ('a', 'b')` is a vector of values), and its pivot and
//! UNPIVOT expressions are not visited by the iterator: each is blanked here.
void NormalizePivot(TableRef &ref) {
	if (ref.type != TableReferenceType::PIVOT) {
		return;
	}
	for (auto &column : ref.Cast<PivotRef>().pivots) {
		for (auto &expr : column.pivot_expressions) {
			NormalizeExpression(expr);
		}
		for (auto &entry : column.entries) {
			for (auto &value : entry.values) {
				value = Value("?");
			}
			if (entry.expr) {
				NormalizeExpression(entry.expr);
			}
		}
		if (column.subquery) {
			NormalizeConstants(*column.subquery);
		}
	}
}

void NormalizeConstants(QueryNode &node) {
	ParsedExpressionIterator::EnumerateQueryNodeChildren(
	    node, [&](unique_ptr<ParsedExpression> &child) { NormalizeExpression(child); }, NormalizePivot);
	ParsedExpressionIterator::EnumerateQueryNodeModifiers(
	    node, [&](unique_ptr<ParsedExpression> &child) { NormalizeExpression(child); });
}

string NormalizedText(const SQLStatement &statement) {
	auto copy = statement.Copy();
	auto root = RootNode(*copy);
	if (root) {
		NormalizeConstants(*root);
	}
	auto text = copy->ToString();
	// `$?` is how a placeholder prints; the facet says `?`
	return StringUtil::Replace(text, "$?", "?");
}

string Hex(uint64_t value) {
	static const char *digits = "0123456789abcdef";
	string out(16, '0');
	for (int i = 15; i >= 0; i--) {
		out[idx_t(i)] = digits[value & 0xF];
		value >>= 4;
	}
	return out;
}

} // namespace

void LineageWorker::Process(LineageJob &job, LineageOutcome outcome) {
	auto locked_store = store.lock();
	auto locked_db = db.lock();
	if (!locked_store || !locked_db || !job.statement) {
		return;
	}
	auto settings = LineageSettings::Read(*locked_db);
	if (!settings.on) {
		return;
	}
	auto statement = job.statement->Copy();
	auto statement_copy = job.statement->Copy(); // the planner consumes `statement`
	// spec 114: a name as the session read it when the statement was decided - AclRewriter::Key's rule
	vector<string> held;
	bool held_loaded = false;
	auto session_name = [&](NamedRelation relation) {
		auto &parts = relation.parts;
		if (job.use_catalog.empty() || parts.empty() || MetadataName(parts) ||
		    (parts.size() >= 2 && StringUtil::CIEquals(parts[0], "temp"))) {
			return relation;
		}
		if (!held_loaded) {
			held = locked_store->PrincipalCatalogs(job.principal);
			held_loaded = true;
		}
		if (parts.size() >= 2) {
			for (auto &catalog : held) {
				if (NamePath::KeyEquals(catalog, NamePath::QuotePart(parts[0]))) {
					return relation; // a held catalog in front: as written
				}
			}
		}
		// (the session's catalog and schema are keys; a relation's parts are raw names)
		vector<string> qualified {NamePath::Unquote(job.use_catalog)};
		if (parts.size() == 1 && !job.use_schema.empty()) {
			auto schema = NamePath::FromKey(job.use_schema); // kept: the loop reads its parts
			for (auto &part : schema.Parts()) {
				qualified.push_back(part);
			}
		}
		qualified.insert(qualified.end(), parts.begin(), parts.end());
		parts = std::move(qualified);
		return relation;
	};
	auto root = RootNode(*statement);
	LineageWalk walk;
	bool walked = false;
	// scratch table (catalog.schema.name, lower) -> the virtual object it stands for, and its columns
	case_insensitive_map_t<LineageDatasetKey> mirrored;
	case_insensitive_map_t<vector<std::pair<string, LogicalType>>> mirrored_columns;
	auto Canonical = [&](const string &catalog, const string &schema, const string &name) {
		auto found = mirrored.find(NamePath({catalog, schema, name}).Fold());
		return found != mirrored.end() ? found->second : VirtualKey(catalog, schema, name);
	};
	bool reads_nothing = false;
	vector<LineageDatasetKey> read; // spec 261: named by a run whose statement does not bind here
	if (root) {
		RelationCollector collector;
		collector.Node(*root);
		if (job.declared_read && ReadsOnlyMetadata(collector)) {
			return; // a catalog refresh under a declared parent is no step of the job
		}
		auto reads = collector.relations.size(); // what follows them is the INSERT's target
		if (statement->type == StatementType::INSERT_STATEMENT) {
			auto &insert = statement->Cast<InsertStatement>();
			if (insert.node && !insert.node->table_ref) {
				collector.relations.push_back(FromQualified(insert.node->qualified_name));
			}
		}
		for (auto &relation : collector.relations) {
			relation = session_name(relation);
		}
		// the scratch database: what the principal reads, as empty tables under the same names. No
		// extension is loaded but the function sets a statement binds against - acl itself never: a
		// second override, store and worker per job is what a scratch must not be
		DBConfig config;
		config.options.load_extensions = false;
		config.SetOptionByName("enable_external_access", Value::BOOLEAN(false));
		config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
		config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
		config.SetOptionByName("threads", Value::BIGINT(1));
		config.SetOptionByName("memory_limit", Value("64MB"));
		// the mirror's tables are empty: their statistics would fold every filter to false and make each
		// filtered read look like a probe (spec 112 §5 judges the statement's own constants, not the data)
		config.options.disabled_optimizers.insert(OptimizerType::STATISTICS_PROPAGATION);
		DuckDB scratch_db(nullptr, &config);
		CopyFunctionsForLineage(*locked_db, *scratch_db.instance);
		Connection scratch(scratch_db);
		case_insensitive_set_t attached;
		// the session's USE is the scratch's default too (spec 114), so its short names bind as they did
		string default_catalog = NamePath::Unquote(job.use_catalog); // a raw name here: the scratch's catalog
		bool all_resolved = true;
		for (idx_t i = 0; i < collector.relations.size(); i++) {
			auto &relation = collector.relations[i];
			Mirror mirror;
			bool readable = Resolve(*locked_store, *locked_db, job.principal, relation, mirror);
			if (!readable && !ResolveTarget(*locked_store, *locked_db, job.principal, relation, mirror)) {
				all_resolved = false; // a CTAS target, a name the role cannot read: no mirror, maybe no bind
				continue;
			}
			auto vcat = NamePath::Unquote(mirror.vcat);
			if (relation.parts.size() < 3 && default_catalog.empty()) {
				default_catalog = vcat;
			}
			auto vname = NamePath::FromKey(mirror.vname);
			auto key = VirtualKeyOf(mirror.vcat, vname.Size() > 1 && StringUtil::CIEquals(vname.Head(), "main")
			                                         ? vname.Rest().ToKey()
			                                         : mirror.vname);
			if (readable && i < reads) {
				read.push_back(key);
			}
			for (auto &placement : ScratchPlacements(relation, vcat)) {
				MirrorInto(scratch, attached, mirror, placement);
				mirrored[NamePath(placement).Fold()] = key;
				mirrored_columns[NamePath(placement).Fold()] = mirror.columns;
			}
		}
		if (statement->type == StatementType::CREATE_STATEMENT) {
			// a CREATE TABLE AS writes into a granted schema: the schema must exist where it binds
			auto &info = statement->Cast<CreateStatement>().info->Cast<CreateTableInfo>();
			auto &qualified = info.GetQualifiedName();
			// spec 112 §3: `CREATE TABLE home.model AS …` names no catalog - the schema (a schema alias,
			// where dbt writes) is the default catalog's, the virtual catalog the statement resolved in
			auto catalog = qualified.Catalog().GetIdentifierName();
			if (catalog.empty()) {
				catalog = default_catalog;
			}
			if (!catalog.empty() && !qualified.Schema().GetIdentifierName().empty()) {
				if (!attached.count(catalog)) {
					scratch.Query("ATTACH ':memory:' AS " + acl_detail::Ident(catalog));
					attached.insert(catalog);
				}
				scratch.Query("CREATE SCHEMA IF NOT EXISTS " +
				              Quoted({catalog, qualified.Schema().GetIdentifierName()}));
			}
		}
		if (!default_catalog.empty()) {
			if (!attached.count(default_catalog)) {
				scratch.Query("ATTACH ':memory:' AS " + acl_detail::Ident(default_catalog));
				attached.insert(default_catalog);
			}
			if (!job.use_schema.empty()) {
				auto schema = NamePath({default_catalog}).Join(NamePath::FromKey(job.use_schema)).Parts();
				scratch.Query("CREATE SCHEMA IF NOT EXISTS " + Quoted(schema));
				scratch.Query("USE " + Quoted(schema));
			} else {
				scratch.Query("USE " + acl_detail::Ident(default_catalog));
			}
		}
		LineageWalkOptions options;
		options.max_edges = settings.max_edges;
		options.db = scratch_db.instance.get();
		options.classify = [&](LogicalGet &get, LineageDatasetKey &key) {
			auto table = get.GetTable();
			if (!table) {
				return false; // a table function in the statement: a function dataset, approximate
			}
			key = Canonical(table->ParentCatalog().GetName().GetIdentifierName(),
			                table->ParentSchema().name.GetIdentifierName(), table->name.GetIdentifierName());
			return true;
		};
		try {
			scratch.context->RunFunctionInTransaction([&]() {
				Planner planner(*scratch.context);
				planner.CreatePlan(std::move(statement));
				for (auto &name : planner.names) {
					options.output_names.push_back(name.GetIdentifierName());
				}
				walk = WalkLineage(*planner.plan, options);
				walked = true;
				if (job.declared_read) {
					// the walk stands whatever the optimizer makes of the empty mirror
					try {
						Optimizer optimizer(*planner.binder, *scratch.context);
						auto optimized = optimizer.Optimize(std::move(planner.plan));
						reads_nothing = optimized && YieldsNoRows(*optimized);
					} catch (std::exception &) {
						reads_nothing = false;
					}
				}
			});
		} catch (std::exception &) {
			walk = LineageWalk();
			walked = false;
		}
		auto bound = walked;
		if (walked && walk.has_target) {
			walk.target = Canonical(walk.target.catalog, walk.target.schema, walk.target.name);
		}
		if (!walked && statement_copy && statement_copy->type == StatementType::INSERT_STATEMENT) {
			// an INSERT whose source does not bind here - a door's ingest reads the client's stream
			// (arrow_scan, a quack drain) - still wrote its target: its fields, sources the client's
			auto &insert = statement_copy->Cast<InsertStatement>();
			auto target = session_name(FromQualified(insert.node->qualified_name));
			auto placement_key = NamePath(ScratchPlacements(target, default_catalog)[0]).Fold();
			auto found = mirrored.find(placement_key);
			if (found != mirrored.end()) {
				walk = LineageWalk();
				walk.has_target = true;
				walk.target = found->second;
				walk.target_operation = "INSERT";
				vector<string> names;
				for (auto &column : insert.node->columns) {
					names.push_back(column.GetIdentifierName());
				}
				if (names.empty()) {
					for (auto &column : mirrored_columns[placement_key]) {
						names.push_back(column.first);
					}
				}
				case_insensitive_map_t<LogicalType> types; // what the principal reads of the target
				for (auto &column : mirrored_columns[placement_key]) {
					types[column.first] = column.second;
				}
				for (auto &name : names) {
					LineageOutput output;
					output.name = name;
					auto type = types.find(name);
					if (type != types.end()) {
						output.type = type->second;
					}
					walk.outputs.push_back(std::move(output));
				}
				walk.approximate = true;
				walked = true;
			}
		}
		if (!walked && statement_copy && statement_copy->type == StatementType::CREATE_STATEMENT) {
			// spec 112 §4: a door's ingest that creates its target (`CREATE TABLE t AS SELECT * FROM
			// arrow_scan()`) - the source is the client's stream; the target exists now, and its fields
			// are what the principal reads of it
			auto &info = statement_copy->Cast<CreateStatement>().info->Cast<CreateTableInfo>();
			Mirror created;
			if (Resolve(*locked_store, *locked_db, job.principal, session_name(FromQualified(info.GetQualifiedName())),
			            created)) {
				walk = LineageWalk();
				walk.has_target = true;
				walk.target = VirtualKeyOf(created.vcat, created.vname);
				walk.target_operation = "CREATE_TABLE_AS";
				for (auto &column : created.columns) {
					LineageOutput output;
					output.name = column.first;
					output.type = column.second;
					walk.outputs.push_back(std::move(output));
				}
				walk.approximate = true;
				walked = true;
			}
		}
		if (!bound && (walked || job.declared_read)) {
			for (auto &key : read) {
				walk.DatasetIndex(key); // no edge, but the run says what it read
			}
		}
		if (!all_resolved) {
			walk.approximate = true;
		}
	}
	if (!walked && statement_copy && statement_copy->type == StatementType::ALTER_STATEMENT) {
		// spec 113: a RENAME (dbt's swap) is a run from the old name to the new - each field as it is -
		// so the chain CTAS -> `m__dbt_tmp` -> RENAME -> `m` holds in the graph, a live alias's object
		// (which has no record, so no DATASET event) included
		auto &info = *statement_copy->Cast<AlterStatement>().info;
		Identifier renamed_to;
		if (info.type == AlterType::ALTER_TABLE &&
		    info.Cast<AlterTableInfo>().alter_table_type == AlterTableType::RENAME_TABLE) {
			renamed_to = info.Cast<RenameTableInfo>().new_table_name;
		} else if (info.type == AlterType::ALTER_VIEW &&
		           info.Cast<AlterViewInfo>().alter_view_type == AlterViewType::RENAME_VIEW) {
			renamed_to = info.Cast<RenameViewInfo>().new_view_name;
		}
		auto old_relation = session_name(FromQualified(info.GetQualifiedName()));
		auto new_relation = old_relation;
		new_relation.parts.back() = renamed_to.GetIdentifierName();
		// the record (if any) moves in the statement right after this one, so the new name is found the
		// way the DDL found it - its home - and its fields on the physical object itself; a view record
		// (nothing physical) by the name, once its record has moved
		Mirror renamed;
		DdlTarget home;
		bool found = false;
		if (!renamed_to.GetIdentifierName().empty() &&
		    locked_store->ResolveDdlTarget(job.principal, NamePath(new_relation.parts).ToKey(), "create", home)) {
			try {
				Connection con(*locked_db);
				con.context->RunFunctionInTransaction([&]() {
					Parser parser(ParserOptions::Builtin());
					parser.ParseQuery("SELECT * FROM " + NamePath::KeyToSql(NamePath::ChildKey(
					                                         home.phys_schema, renamed_to.GetIdentifierName())));
					Planner planner(*con.context);
					planner.CreatePlan(std::move(parser.statements[0]));
					for (idx_t i = 0; i < planner.names.size() && i < planner.types.size(); i++) {
						renamed.columns.emplace_back(planner.names[i].GetIdentifierName(), planner.types[i]);
					}
				});
				renamed.vcat = home.vcat;
				renamed.vname = home.vname;
				found = true;
			} catch (std::exception &) {
				found = false;
			}
		}
		if (!found && !renamed_to.GetIdentifierName().empty()) {
			found = Resolve(*locked_store, *locked_db, job.principal, new_relation, renamed);
		}
		if (found) {
			string parent, leaf;
			NamePath::SplitLeaf(renamed.vname, parent, leaf);
			auto old_vname = NamePath::ChildKey(parent, old_relation.parts.back());
			walk = LineageWalk();
			auto source = walk.DatasetIndex(VirtualKeyOf(renamed.vcat, old_vname));
			walk.has_target = true;
			walk.target = VirtualKeyOf(renamed.vcat, renamed.vname);
			walk.target_operation = "RENAME";
			for (auto &column : renamed.columns) {
				LineageOutput output;
				output.name = column.first;
				output.type = column.second;
				LineageContribution item;
				item.dataset = source;
				item.field = column.first;
				item.type = "DIRECT";
				item.subtype = "IDENTITY";
				output.sources.push_back(std::move(item));
				walk.outputs.push_back(std::move(output));
			}
			walked = true;
		}
	}
	if (reads_nothing) {
		return; // a probe (`WHERE 1=0`, `LIMIT 0`): it reads no row, so it is no step either
	}
	if (!walked) {
		walk.approximate = true; // no target; a declared read that did not bind has what it read
	}
	if (job.declared_read) {
		// a read under a declared parent: what it read, no target and no edges
		walk.has_target = false;
		walk.outputs.clear();
		walk.whole_target.clear();
		if (walk.datasets.empty()) {
			// spec 112 §5: a read that names no dataset is no step - nothing known to have been read
			return;
		}
	}
	auto lineage = LineageFromWalk(walk, settings);
	lineage->event_type = LineageRunEventType(outcome);
	lineage->run_id = LineageRunId();
	auto client = job.door.empty() ? string("gateway") : job.door;
	lineage->job_ns = settings.ns + "/client/" + client;
	auto normalized = NormalizedText(*job.statement);
	lineage->job_name =
	    job.context.job.empty() ? "sql:" + Hex(std::hash<string> {}(normalized)) : ValidUtf8(job.context.job);
	lineage->parent = ParseLineageRunRef(ValidUtf8(job.context.parent));
	lineage->root_parent = ParseLineageRunRef(ValidUtf8(job.context.root_parent));
	if (settings.sql) {
		lineage->sql = normalized;
		lineage->dialect = "duckdb";
	}
	if (settings.identity != "none") {
		lineage->client = client; // the door it came through: flight, quack, session, the gateway
		lineage->issuer = job.principal.issuer;
		lineage->roles = job.principal.roles;
		Value group;
		if (locked_db->TryGetCurrentSetting("acl_node_group", group) && !group.IsNull()) {
			lineage->node_group = group.ToString();
		}
		if (settings.identity == "subject") {
			lineage->subject = job.principal.subject;
		}
	}
	AuditEvent event;
	event.kind = "lineage";
	event.door = job.door;
	event.level = AuditLevel::ALL;
	event.recorded = true;
	event.decision_seq = job.decision_seq;
	event.lineage = std::move(lineage);
	pipeline->Emit(std::move(event));
}

namespace {

struct LineageOptimizerInfo : OptimizerExtensionInfo {
	explicit LineageOptimizerInfo(weak_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	weak_ptr<PolicyStore> store;
};

//! A physical object's key, its catalog filled in from the connection's default when the SQL left it out.
LineageDatasetKey PhysicalKey(ClientContext &context, const QualifiedName &name) {
	LineageDatasetKey key;
	key.kind = "physical";
	key.catalog = name.Catalog().GetIdentifierName();
	if (key.catalog.empty()) {
		key.catalog = DatabaseManager::GetDefaultDatabase(context).GetIdentifierName();
	}
	key.schema = name.Schema().GetIdentifierName().empty() ? string("main") : name.Schema().GetIdentifierName();
	key.name = name.Name().GetIdentifierName();
	return key;
}

//! The node's own bookkeeping is nobody's lineage: the policy catalog, a load's copy of it, the system and temp
//! catalogs.
bool Bookkeeping(PolicyStore &store, const string &catalog) {
	if (StringUtil::CIEquals(catalog, "system") || StringUtil::CIEquals(catalog, "temp")) {
		return true;
	}
	return (store.catalog && StringUtil::CIEquals(catalog, store.catalog->db_name)) || store.IsWorkingCopy(catalog);
}

LineageWalkOptions PhysicalOptions(DatabaseInstance &db, idx_t max_edges) {
	LineageWalkOptions options;
	options.max_edges = max_edges;
	options.db = db;
	options.classify = [](LogicalGet &get, LineageDatasetKey &key) {
		auto table = get.GetTable();
		if (!table) {
			return false;
		}
		key.kind = "physical";
		key.catalog = table->ParentCatalog().GetName().GetIdentifierName();
		key.schema = table->ParentSchema().name.GetIdentifierName();
		key.name = table->name.GetIdentifierName();
		return true;
	};
	return options;
}

//! The DML / CTAS operator under a plan's root (a RETURNING puts a projection above it), or null.
optional_ptr<LogicalOperator> WriteOperator(LogicalOperator &plan) {
	reference<LogicalOperator> current(plan);
	for (;;) {
		switch (current.get().type) {
		case LogicalOperatorType::LOGICAL_INSERT:
		case LogicalOperatorType::LOGICAL_UPDATE:
		case LogicalOperatorType::LOGICAL_DELETE:
		case LogicalOperatorType::LOGICAL_MERGE_INTO:
			return &current.get();
		case LogicalOperatorType::LOGICAL_CREATE_TABLE:
			return current.get().children.empty() ? nullptr : &current.get();
		case LogicalOperatorType::LOGICAL_PROJECTION:
			if (current.get().children.size() != 1) {
				return nullptr;
			}
			current = *current.get().children[0];
			continue;
		default:
			return nullptr;
		}
	}
}

//! Whether the hook captures a statement of this shape at all - the cheap test, before any setting.
bool CapturedShape(LogicalOperator &plan) {
	switch (plan.type) {
	case LogicalOperatorType::LOGICAL_CREATE_TABLE:
	case LogicalOperatorType::LOGICAL_CREATE_VIEW:
	case LogicalOperatorType::LOGICAL_DROP:
	case LogicalOperatorType::LOGICAL_ALTER:
	case LogicalOperatorType::LOGICAL_ATTACH:
	case LogicalOperatorType::LOGICAL_DETACH:
		return true;
	default:
		return WriteOperator(plan) != nullptr;
	}
}

void CapturePhysical(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan);

void LineagePreOptimize(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (!plan || !input.info) {
		return;
	}
	if (plan->type == LogicalOperatorType::LOGICAL_PREPARE) {
		// a PREPARE is no execution: QueryEnd must not count it as one. A physical statement it prepares
		// is bound again by each execution - as duckdb does itself for one that reads a database - so the
		// hook sees every execution's plan (one without parameters is otherwise never optimized again)
		MarkPreparing(input.context);
		if (plan->children.empty() || !CapturedShape(*plan->children[0])) {
			return;
		}
		try {
			auto &info = static_cast<LineageOptimizerInfo &>(*input.info);
			Principal principal;
			string door;
			if (!info.store.lock() || StatementDecidedVirtual(input.context, principal, door) ||
			    !LineageOn(*input.context.db)) {
				return;
			}
			plan->Cast<LogicalPrepare>().prepared->properties.always_require_rebind = true;
		} catch (...) {
		}
		return;
	}
	if (plan->type == LogicalOperatorType::LOGICAL_EXECUTE) {
		// SQL `EXECUTE p`: the rebound plan of the prepared statement is its child (none when duckdb
		// kept the prepared plan - then nothing was planned again and nothing is captured)
		if (!plan->children.empty()) {
			CapturePhysical(input, plan->children[0]);
		}
		return;
	}
	CapturePhysical(input, plan);
}

void CapturePhysical(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	// first and cheapest: a read (the overwhelming case) leaves here, before any setting is read
	if (!CapturedShape(*plan)) {
		return;
	}
	try {
		auto &info = static_cast<LineageOptimizerInfo &>(*input.info);
		auto store = info.store.lock();
		if (!store) {
			return;
		}
		// a statement decided under a principal's virtual catalog is the worker's, in its own names
		Principal principal;
		string door;
		if (StatementDecidedVirtual(input.context, principal, door)) {
			return;
		}
		auto &db = *input.context.db;
		auto settings = LineageSettings::Read(db);
		if (!settings.on) {
			return;
		}
		auto captured = make_shared_ptr<PhysicalLineage>();
		captured->principal = principal;
		captured->door = door;
		if (auto write = WriteOperator(*plan)) {
			captured->walk = WalkLineage(*plan, PhysicalOptions(*input.context.db, settings.max_edges));
			if (!captured->walk.has_target || Bookkeeping(*store, captured->walk.target.catalog)) {
				return;
			}
			(void)write;
			SetPhysicalLineage(input.context, std::move(captured));
			return;
		}
		switch (plan->type) {
		case LogicalOperatorType::LOGICAL_CREATE_TABLE: {
			auto &create = plan->Cast<LogicalCreateTable>();
			auto &base = create.info->Base();
			captured->object =
			    PhysicalKey(input.context, QualifiedName(base.GetQualifiedName().Catalog(),
			                                             base.GetQualifiedName().Schema(), base.GetTableName()));
			for (auto &column : base.columns.Logical()) {
				LineageOutput output;
				output.name = column.Name().GetIdentifierName();
				output.type = column.Type();
				captured->walk.outputs.push_back(std::move(output));
			}
			captured->dataset_type = "TABLE";
			captured->lifecycle = "CREATE";
			break;
		}
		case LogicalOperatorType::LOGICAL_CREATE_VIEW: {
			auto &view = plan->Cast<LogicalCreate>().info->Cast<CreateViewInfo>();
			captured->object = PhysicalKey(input.context, view.GetQualifiedName());
			bool walked = false;
			if (view.query) {
				// bound right here, in the statement's own transaction: what the view reads may have
				// been created by this very transaction
				// duckdb strips the view's own catalog from its body (BindCreateViewInfo), so the body
				// binds against the view's catalog and schema - as duckdb binds it - then the path is back
				auto &search = *ClientData::Get(input.context).catalog_search_path;
				auto saved = search.GetSetPaths();
				auto view_catalog = view.GetQualifiedName().Catalog().GetIdentifierName().empty()
				                        ? DatabaseManager::GetDefaultDatabase(input.context)
				                        : view.GetQualifiedName().Catalog();
				auto view_schema = view.GetQualifiedName().Schema().GetIdentifierName().empty()
				                       ? Identifier("main")
				                       : view.GetQualifiedName().Schema();
				try {
					search.Set(CatalogSearchEntry(view_catalog, view_schema), CatalogSetPathType::SET_SCHEMA);
					Planner planner(input.context);
					planner.CreatePlan(view.query->Copy());
					auto options = PhysicalOptions(*input.context.db, settings.max_edges);
					for (auto &name : planner.names) {
						options.output_names.push_back(name.GetIdentifierName());
					}
					captured->walk = WalkLineage(*planner.plan, options);
					walked = true;
				} catch (std::exception &) {
					walked = false;
				}
				try {
					search.Set(saved, CatalogSetPathType::SET_SCHEMAS);
				} catch (std::exception &) {
					// a path that no longer sets (a schema the statement dropped): the default, never ours
					try {
						search.Reset();
					} catch (std::exception &) {
					}
				}
			}
			if (!walked) {
				captured->walk = LineageWalk();
				captured->walk.approximate = true;
			}
			captured->dataset_type = "VIEW";
			captured->lifecycle = "CREATE";
			break;
		}
		case LogicalOperatorType::LOGICAL_DROP: {
			auto &drop = *plan->Cast<LogicalDrop>().info;
			if (drop.type != CatalogType::TABLE_ENTRY && drop.type != CatalogType::VIEW_ENTRY) {
				return;
			}
			captured->object = PhysicalKey(input.context, drop.GetQualifiedName());
			captured->dataset_type = drop.type == CatalogType::VIEW_ENTRY ? "VIEW" : "TABLE";
			captured->lifecycle = "DROP";
			break;
		}
		case LogicalOperatorType::LOGICAL_ALTER: {
			auto &alter = *plan->Cast<LogicalAlter>().info;
			if (alter.type != AlterType::ALTER_TABLE && alter.type != AlterType::ALTER_VIEW) {
				return;
			}
			captured->object = PhysicalKey(input.context, alter.GetQualifiedName());
			captured->dataset_type = alter.type == AlterType::ALTER_VIEW ? "VIEW" : "TABLE";
			captured->lifecycle = "ALTER";
			break;
		}
		case LogicalOperatorType::LOGICAL_ATTACH: {
			auto &attach = *plan->Cast<LogicalAttach>().info;
			captured->object.kind = "physical";
			captured->object.catalog = attach.name.GetIdentifierName();
			string type;
			for (auto &option : attach.options) {
				if (StringUtil::CIEquals(option.first, "type") && !option.second.IsNull()) {
					type = option.second.ToString();
				}
			}
			if (type.empty()) {
				// a scanner's prefix names the source; anything else - a file, s3://, https:// - is a
				// database file wherever it lives
				type = "duckdb";
				auto colon = attach.path.find(':');
				if (colon != string::npos && colon > 1) {
					auto prefix = StringUtil::Lower(attach.path.substr(0, colon));
					for (auto known : {"postgres", "postgresql", "mysql", "sqlite", "ducklake", "quack", "mssql", "md",
					                   "motherduck"}) {
						if (prefix == known) {
							type = prefix;
						}
					}
				}
			}
			captured->source_type = StringUtil::Lower(type);
			captured->declared_identity = AttachLineageIdentity(input.context.GetCurrentQuery());
			captured->namespace_event = true;
			captured->lifecycle = "CREATE";
			break;
		}
		case LogicalOperatorType::LOGICAL_DETACH: {
			auto &detach = *plan->Cast<LogicalDetach>().info;
			captured->object.kind = "physical";
			captured->object.catalog = detach.name.GetIdentifierName();
			// still attached while the plan is made: its type is the catalog's own
			auto attached = DatabaseManager::Get(input.context).GetDatabase(input.context, detach.name);
			if (attached) {
				captured->source_type = StringUtil::Lower(attached->GetCatalog().GetCatalogType());
				// named as it was while attached: after the DETACH nothing knows the identity any more
				string ns, name;
				if (LineageSourceNameFor(*input.context.db, captured->object.catalog, string(), string(), ns, name)) {
					captured->resolved_ns = ns;
				}
			}
			captured->namespace_event = true;
			captured->lifecycle = "DROP";
			break;
		}
		default:
			return;
		}
		if (captured->object.catalog.empty() || Bookkeeping(*store, captured->object.catalog)) {
			return;
		}
		captured->definition = true;
		SetPhysicalLineage(input.context, std::move(captured));
	} catch (...) {
		// the hook is never worth the statement
	}
}

} // namespace

void RegisterLineageOptimizer(DatabaseInstance &db, const shared_ptr<PolicyStore> &store) {
	OptimizerExtension extension;
	extension.pre_optimize_function = LineagePreOptimize;
	extension.optimizer_info = make_shared_ptr<LineageOptimizerInfo>(store);
	OptimizerExtension::Register(DBConfig::GetConfig(db), extension);
}

void EmitPhysicalLineage(const PhysicalLineage &captured, AuditPipeline &pipeline, DatabaseInstance &db,
                         LineageOutcome outcome) {
	auto settings = LineageSettings::Read(db);
	if (!settings.on) {
		return;
	}
	if (captured.definition && outcome != LineageOutcome::COMPLETE) {
		return; // a definition that did not happen (failed, or rolled back) defines nothing
	}
	if (captured.namespace_event) {
		// a source's namespace (spec 107 §3): nothing finer is derived - the operator relates it to the
		// real address in the catalog itself
		auto lineage = make_shared_ptr<AuditLineage>();
		lineage->event_type = "NAMESPACE";
		AuditLineageDataset source;
		source.ns = settings.ns + "/source/" + captured.object.catalog;
		source.name = captured.object.catalog; // the alias - a transport's name for it, whatever the namespace
		string identity_ns, identity_name;
		if (!captured.resolved_ns.empty()) {
			source.ns = captured.resolved_ns;
		} else if (LineageSourceNameFor(db, captured.object.catalog, string(), string(), identity_ns, identity_name,
		                                captured.declared_identity)) {
			source.ns = identity_ns; // spec 112 §9: the source's own name, from its provider or its operator
		}
		source.dataset_type = StringUtil::Upper(captured.source_type.empty() ? string("source") : captured.source_type);
		source.physical = true;
		source.lifecycle = captured.lifecycle;
		lineage->datasets.push_back(std::move(source));
		lineage->outputs.push_back(0);
		if (!settings.physical) {
			return;
		}
		AuditEvent event;
		event.kind = "lineage";
		event.door = captured.door;
		event.level = AuditLevel::ALL;
		event.recorded = true;
		event.lineage = std::move(lineage);
		pipeline.Emit(std::move(event));
		return;
	}
	LineageWalk walk = captured.walk;
	if (captured.definition) {
		walk.has_target = true;
		walk.target = captured.object;
		walk.target_operation = captured.lifecycle;
	}
	auto lineage = LineageFromWalk(walk, settings);
	if (captured.definition) {
		lineage->event_type = "DATASET";
		for (auto &dataset : lineage->datasets) {
			auto expected = LineageDatasetFor(captured.object, settings);
			if (dataset.ns == expected.ns && dataset.name == expected.name) {
				dataset.lifecycle = captured.lifecycle;
				dataset.dataset_type = captured.dataset_type;
				for (auto &output : captured.walk.outputs) {
					dataset.schema.push_back(LineageFieldOf(output.name, output.type));
				}
			}
		}
	} else {
		lineage->event_type = LineageRunEventType(outcome);
		lineage->run_id = LineageRunId();
		lineage->job_ns = settings.ns + "/client/" + (captured.door.empty() ? string("operator") : captured.door);
		lineage->job_name = "physical:" + walk.target_operation;
	}
	if (settings.identity != "none" && !captured.principal.roles.empty()) {
		lineage->issuer = captured.principal.issuer;
		lineage->roles = captured.principal.roles;
		if (settings.identity == "subject") {
			lineage->subject = captured.principal.subject;
		}
	}
	AuditEvent event;
	event.kind = "lineage";
	event.door = captured.door;
	event.level = AuditLevel::ALL;
	event.recorded = true;
	event.lineage = std::move(lineage);
	pipeline.Emit(std::move(event));
}

shared_ptr<LineageJob> CaptureLineageJob(PolicyStore &store, const SQLStatement &statement, const Principal &principal,
                                         const string &door, const LineageContext &context) {
	if (!store.lineage_worker) {
		return nullptr;
	}
	bool write = false;
	bool read = false;
	switch (statement.type) {
	case StatementType::INSERT_STATEMENT:
	case StatementType::UPDATE_STATEMENT:
	case StatementType::DELETE_STATEMENT:
	case StatementType::MERGE_INTO_STATEMENT:
		write = true;
		break;
	case StatementType::CREATE_STATEMENT: {
		auto &info = statement.Cast<CreateStatement>().info;
		write = info && info->type == CatalogType::TABLE_ENTRY && info->Cast<CreateTableInfo>().query;
		break;
	}
	case StatementType::ALTER_STATEMENT: {
		// spec 113: a RENAME inside a granted home moves a dataset to a new name
		auto &info = statement.Cast<AlterStatement>().info;
		write = info && ((info->type == AlterType::ALTER_TABLE &&
		                  info->Cast<AlterTableInfo>().alter_table_type == AlterTableType::RENAME_TABLE) ||
		                 (info->type == AlterType::ALTER_VIEW &&
		                  info->Cast<AlterViewInfo>().alter_view_type == AlterViewType::RENAME_VIEW));
		break;
	}
	case StatementType::SELECT_STATEMENT: {
		// a SELECT whose CTE writes (`WITH w AS (INSERT … RETURNING …) SELECT …`) is a write
		auto &node = statement.Cast<SelectStatement>().node;
		if (node) {
			for (auto &entry : node->cte_map.map) {
				auto &cte = entry.second;
				auto kind = cte && cte->query_node ? cte->query_node->type : QueryNodeType::SELECT_NODE;
				if (kind == QueryNodeType::INSERT_QUERY_NODE || kind == QueryNodeType::UPDATE_QUERY_NODE ||
				    kind == QueryNodeType::DELETE_QUERY_NODE || kind == QueryNodeType::MERGE_QUERY_NODE) {
					write = true;
				}
			}
		}
		read = !write && !context.parent.empty();
		break;
	}
	default:
		break;
	}
	if (!write && !read) {
		return nullptr; // a read - the overwhelming case - leaves before any setting is read
	}
	auto db = store.instance.lock();
	if (!db || !LineageOn(*db)) {
		return nullptr;
	}
	auto job = make_shared_ptr<LineageJob>();
	job->statement = statement.Copy();
	// the claims ride along in memory: the worker's rewrite under the principal bakes them again, and
	// no event ever carries one
	job->principal = principal;
	job->context = context;
	job->door = door;
	job->declared_read = read;
	job->worker = store.lineage_worker;
	return job;
}

void CountLineageDropped(const LineageJob &job) {
	auto worker = job.worker.lock();
	if (worker) {
		worker->CountDropped();
	}
}

void EnqueueLineageRun(const shared_ptr<LineageJob> &job, LineageOutcome outcome) {
	if (!job) {
		return;
	}
	auto worker = job->worker.lock();
	if (worker) {
		worker->Enqueue(job, outcome);
	}
}

shared_ptr<LineageWorker> StartLineageWorker(const shared_ptr<PolicyStore> &store,
                                             const shared_ptr<AuditPipeline> &pipeline, DatabaseInstance &db) {
	return make_shared_ptr<LineageWorker>(store, pipeline, db.shared_from_this());
}

void StopLineageWorker(LineageWorker &worker) {
	worker.Stop();
}

bool EnqueueLineageTask(LineageWorker &worker, std::function<void(PolicyStore &)> task) {
	return worker.EnqueueTask(std::move(task));
}

bool FlushLineageWorker(LineageWorker &worker, int64_t timeout_ms) {
	return worker.Flush(timeout_ms);
}

} // namespace acl
} // namespace duckdb
