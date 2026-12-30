// spec 107: the edges of a bound logical plan - see acl_lineage_walker.hpp.
#include "acl_lineage_walker.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/types.hpp"
#include "duckdb/function/lambda_functions.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/function/window_function.hpp"
#include "duckdb/planner/column_binding_map.hpp"
#include "duckdb/planner/expression/list.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/operator/list.hpp"
#include "duckdb/planner/parsed_data/bound_create_table_info.hpp"

namespace duckdb {
namespace acl {

idx_t LineageWalk::EdgeCount() const {
	idx_t count = whole_target.size();
	for (auto &output : outputs) {
		count += output.sources.size();
	}
	return count;
}

idx_t LineageWalk::DatasetIndex(const LineageDatasetKey &key) {
	for (idx_t i = 0; i < datasets.size(); i++) {
		if (datasets[i] == key) {
			return i;
		}
	}
	datasets.push_back(key);
	return datasets.size() - 1;
}

void LineageContribution::AddFunction(const LineageFunction &function) {
	for (auto &known : functions) {
		if (known.name == function.name && known.extension == function.extension) {
			return;
		}
	}
	functions.push_back(function);
}

namespace {

constexpr const char *DIRECT = "DIRECT";
constexpr const char *INDIRECT = "INDIRECT";

//! What one binding (or one expression) is made of.
struct BindingLineage {
	vector<LineageContribution> direct;   // DIRECT contributions of the value itself
	vector<LineageContribution> indirect; // INDIRECT contributions decided at the field (CASE conditions)
};

void AddUnique(vector<LineageContribution> &into, const LineageContribution &item) {
	for (auto &existing : into) {
		if (existing == item) {
			for (auto &function : item.functions) {
				existing.AddFunction(function);
			}
			return;
		}
	}
	into.push_back(item);
}

//! What one binding (or one expression) reads, as many entries
idx_t SizeOf(const BindingLineage &lineage) {
	return lineage.direct.size() + lineage.indirect.size();
}

//! An expression over a value: an IDENTITY becomes a TRANSFORMATION; an AGGREGATION stays one.
BindingLineage Transformed(BindingLineage lineage) {
	for (auto &item : lineage.direct) {
		if (item.subtype == "IDENTITY") {
			item.subtype = "TRANSFORMATION";
		}
	}
	return lineage;
}

//! Everything a key expression reads, as INDIRECT contributions of one subtype.
vector<LineageContribution> AsIndirect(const BindingLineage &lineage, const string &subtype) {
	vector<LineageContribution> out;
	for (auto items : {&lineage.direct, &lineage.indirect}) {
		for (auto item : *items) {
			item.type = INDIRECT;
			item.subtype = subtype;
			item.masking = false;
			item.functions.clear(); // a key's, not the value's: a filter may be a policy's
			AddUnique(out, item);
		}
	}
	return out;
}

string LowerName(const string &name) {
	return StringUtil::Lower(name);
}

//! The field name a struct_extract / struct_extract_at reads, or "" when the key is not a constant.
string StructKey(BoundFunctionExpression &function) {
	if (function.GetChildren().size() < 2 ||
	    function.GetChildren()[1]->GetExpressionClass() != ExpressionClass::BOUND_CONSTANT) {
		return string();
	}
	auto &key = function.GetChildren()[1]->Cast<BoundConstantExpression>().GetValue();
	if (key.IsNull()) {
		return string();
	}
	auto name = LowerName(function.Function().GetName().GetIdentifierName());
	if (name == "struct_extract" && key.type().id() == LogicalTypeId::VARCHAR) {
		return key.GetValue<string>();
	}
	auto &struct_type = function.GetChildren()[0]->GetReturnType();
	if (struct_type.id() != LogicalTypeId::STRUCT) {
		return string();
	}
	if (name == "struct_extract_at" || (name == "struct_extract" && key.type().IsIntegral())) {
		auto position = key.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
		auto &children = StructType::GetChildTypes(struct_type);
		if (position >= 1 && idx_t(position) <= children.size()) {
			return children[idx_t(position) - 1].first.GetIdentifierName();
		}
	}
	return string();
}

bool IsStructExtract(const string &name) {
	return name == "struct_extract" || name == "struct_extract_at";
}

bool IsListElement(const string &name) {
	return name == "list_extract" || name == "array_extract" || name == "list_element";
}

//! Whether an expression's value is a column's value or a part of it, so a field read from it extends
//! the column's path: a column, a cast of one, a field or an element of one. A struct built here
//! (struct_pack, a row) has no path of its own - `struct_pack(a := x).a` is x, not `x.a`.
bool PathPreserving(const Expression &expr) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_COLUMN_REF:
		return true;
	case ExpressionClass::BOUND_FUNCTION: {
		auto &function = expr.Cast<BoundFunctionExpression>();
		if (BoundCastExpression::IsCast(expr)) {
			return PathPreserving(BoundCastExpression::Child(function));
		}
		auto name = LowerName(function.Function().GetName().GetIdentifierName());
		return (IsStructExtract(name) || IsListElement(name)) && !function.GetChildren().empty() &&
		       PathPreserving(*function.GetChildren()[0]);
	}
	default:
		return false;
	}
}

//! Every DIRECT field of a lineage extended by a suffix (`.a`, `[]`).
void ExtendFields(BindingLineage &lineage, const string &suffix) {
	for (auto &item : lineage.direct) {
		if (!item.field.empty()) {
			item.field += suffix;
		}
	}
}

//! For a lambda body `x.a.b` over the lambda's first parameter: ".a.b"; "" when it is anything else.
string LambdaFieldSuffix(Expression &body, const LogicalType &element) {
	vector<string> keys;
	reference<Expression> current(body);
	while (current.get().GetExpressionClass() == ExpressionClass::BOUND_FUNCTION) {
		auto &function = current.get().Cast<BoundFunctionExpression>();
		if (!IsStructExtract(LowerName(function.Function().GetName().GetIdentifierName()))) {
			return string();
		}
		auto key = StructKey(function);
		if (key.empty()) {
			return string();
		}
		keys.push_back(key);
		current = *function.GetChildren()[0];
	}
	// the parameter: a lambda ref while bound, a reference into the lambda's input once moved into the
	// function's bind data - recognised by being of the list's element type
	auto parameter_class = current.get().GetExpressionClass();
	if (keys.empty() ||
	    (parameter_class != ExpressionClass::BOUND_LAMBDA_REF && parameter_class != ExpressionClass::BOUND_REF) ||
	    current.get().GetReturnType() != element) {
		return string();
	}
	string suffix;
	for (auto it = keys.rbegin(); it != keys.rend(); ++it) {
		suffix += "." + *it;
	}
	return suffix;
}

class Walker {
public:
	Walker(LineageWalk &walk_p, const LineageWalkOptions &options_p) : walk(walk_p), options(options_p) {
	}

	void Visit(LogicalOperator &op);
	void FinishRoot(LogicalOperator &root);

private:
	LineageWalk &walk;
	const LineageWalkOptions &options;
	column_binding_map_t<BindingLineage> bindings;
	//! The entries the walk may read for each edge it may report: a plan's own operators each read their child's
	static constexpr idx_t READS_PER_EDGE = 32;
	idx_t read = 0;
	unordered_map<idx_t, vector<ColumnBinding>> ctes; // a CTE's table index -> its definition's bindings
	vector<vector<BindingLineage>> delim_columns;     // the enclosing delim joins' eliminated columns

	//! A join's conditions, INDIRECT/JOIN on the whole target; a MARK join's mark is what they read.
	void Joined(LogicalOperator &op) {
		auto &join = op.Cast<LogicalComparisonJoin>();
		BindingLineage condition_reads;
		for (auto &condition : join.conditions) {
			if (condition.IsComparison()) {
				Merge(condition_reads, Resolve(condition.GetLHS()));
				Merge(condition_reads, Resolve(condition.GetRHS()));
			} else {
				Merge(condition_reads, Resolve(condition.GetJoinExpression()));
			}
		}
		AddWhole(condition_reads, "JOIN");
		if (join.join_type == JoinType::MARK) {
			Set(ColumnBinding(join.mark_index, ProjectionIndex(0)), Transformed(condition_reads));
		}
	}

	BindingLineage Lookup(const ColumnBinding &binding) {
		auto entry = bindings.find(binding);
		if (entry == bindings.end()) {
			walk.approximate = true;
			return BindingLineage();
		}
		// spec 267: a column that reads a thousand others, read by a thousand more: what is copied here is compared and
		// kept again by whoever reads it, so the work of the whole walk is bounded, not only the edges it reports
		if (!Afford(SizeOf(entry->second))) {
			return BindingLineage();
		}
		return entry->second;
	}
	void Merge(BindingLineage &into, const BindingLineage &from) {
		if (!Afford(SizeOf(from))) {
			return;
		}
		for (auto &item : from.direct) {
			AddUnique(into.direct, item);
		}
		for (auto &item : from.indirect) {
			AddUnique(into.indirect, item);
		}
	}
	bool Afford(idx_t entries) {
		read += entries;
		if (read > MaxValue(options.max_edges, LineageWalkOptions().max_edges) * READS_PER_EDGE) {
			walk.truncated = true;
			return false;
		}
		return true;
	}
	void Set(const ColumnBinding &binding, BindingLineage lineage) {
		for (auto items : {&lineage.direct, &lineage.indirect}) {
			if (items->size() > options.max_edges) {
				walk.truncated = true;
				items->resize(options.max_edges);
			}
		}
		bindings[binding] = std::move(lineage);
	}
	void AddWhole(const BindingLineage &lineage, const string &subtype) {
		for (auto &item : AsIndirect(lineage, subtype)) {
			if (walk.EdgeCount() >= options.max_edges) {
				walk.truncated = true;
				return;
			}
			AddUnique(walk.whole_target, item);
		}
	}
	void AddOutput(const string &name, const BindingLineage &lineage, const LogicalType &type = LogicalType::INVALID) {
		LineageOutput output;
		output.name = name;
		output.type = type;
		for (auto items : {&lineage.direct, &lineage.indirect}) {
			for (auto &item : *items) {
				if (walk.EdgeCount() + output.sources.size() >= options.max_edges) {
					walk.truncated = true;
					break;
				}
				AddUnique(output.sources, item);
			}
		}
		walk.outputs.push_back(std::move(output));
	}

	//! The function by its name in the catalog, for the sources of the value it makes
	LineageFunction Named(const QualifiedName &function, CatalogType type);
	static void Through(BindingLineage &lineage, const LineageFunction &function) {
		if (StringUtil::StartsWith(function.name, "__")) {
			return; // the engine's own spelling (a cast is `__cast`), nothing a statement calls
		}
		for (auto &item : lineage.direct) {
			item.AddFunction(function);
		}
	}
	BindingLineage Resolve(Expression &expr);
	BindingLineage ResolveFunction(BoundFunctionExpression &function);
	void VisitGet(LogicalGet &get);
	void VisitInsert(LogicalInsert &insert);
	void VisitUpdate(LogicalUpdate &update);
	void VisitMerge(LogicalMergeInto &merge);
	void SetTarget(TableCatalogEntry &table, const string &operation);
	string TableColumnName(TableCatalogEntry &table, idx_t physical);
	LogicalType TableColumnType(TableCatalogEntry &table, idx_t physical);
};

LineageFunction Walker::Named(const QualifiedName &function, CatalogType type) {
	LineageFunction out;
	out.name = LowerName(function.Name().GetIdentifierName());
	if (!options.db) {
		return out;
	}
	auto instance = options.db;
	auto &db = *instance;
	auto transaction = CatalogTransaction::GetSystemTransaction(db);
	auto schema_name = function.Schema().empty() ? Identifier::DefaultSchema() : function.Schema();
	auto schema = Catalog::GetSystemCatalog(db).GetSchema(transaction, schema_name, OnEntryNotFound::RETURN_NULL);
	auto entry = schema ? schema->GetEntry(transaction, type, function.Name()) : nullptr;
	if (entry && entry->extension_name != "core_functions") {
		out.extension = entry->extension_name.GetIdentifierName();
	}
	return out;
}

BindingLineage Walker::ResolveFunction(BoundFunctionExpression &function) {
	auto name = LowerName(function.Function().GetName().GetIdentifierName());
	if (IsStructExtract(name)) {
		auto key = StructKey(function);
		if (!key.empty()) {
			auto lineage = Resolve(*function.GetChildren()[0]);
			if (PathPreserving(*function.GetChildren()[0])) {
				ExtendFields(lineage, "." + key);
				return lineage;
			}
			lineage = Transformed(std::move(lineage));
			Through(lineage, Named(function.Function().GetQualifiedName(), CatalogType::SCALAR_FUNCTION_ENTRY));
			return lineage;
		}
	}
	if (IsListElement(name) && function.GetChildren().size() == 2 &&
	    function.GetChildren()[0]->GetReturnType().id() == LogicalTypeId::LIST &&
	    PathPreserving(*function.GetChildren()[0])) {
		// `items[1]`: an element of the list - the path says which list, the index which rows of it
		auto lineage = Resolve(*function.GetChildren()[0]);
		ExtendFields(lineage, "[]");
		for (auto &item : AsIndirect(Resolve(*function.GetChildren()[1]), "CONDITIONAL")) {
			AddUnique(lineage.indirect, item);
		}
		return lineage;
	}
	if (name == "list_transform" && !function.GetChildren().empty() &&
	    function.GetChildren()[0]->GetReturnType().id() == LogicalTypeId::LIST) {
		auto &element = ListType::GetChildType(function.GetChildren()[0]->GetReturnType());
		optional_ptr<Expression> body;
		if (function.GetChildren().size() == 2 &&
		    function.GetChildren()[1]->GetExpressionClass() == ExpressionClass::BOUND_LAMBDA) {
			body = function.GetChildren()[1]->Cast<BoundLambdaExpression>().LambdaExpr().get();
		} else if (function.BindInfo()) {
			body = function.BindInfo()->Cast<ListLambdaBindData>().lambda_expr.get();
		}
		auto suffix = body ? LambdaFieldSuffix(*body, element) : string();
		if (!suffix.empty() && PathPreserving(*function.GetChildren()[0])) {
			auto lineage = Resolve(*function.GetChildren()[0]);
			ExtendFields(lineage, "[]" + suffix);
			return lineage;
		}
	}
	BindingLineage lineage;
	for (auto &child : function.GetChildren()) {
		if (child->GetExpressionClass() == ExpressionClass::BOUND_LAMBDA) {
			// a lambda's body reads its parameters (the list's elements) and its captures
			auto &lambda = child->Cast<BoundLambdaExpression>();
			for (auto &capture : lambda.Captures()) {
				Merge(lineage, Resolve(*capture));
			}
			continue;
		}
		Merge(lineage, Resolve(*child));
	}
	Through(lineage, Named(function.Function().GetQualifiedName(), CatalogType::SCALAR_FUNCTION_ENTRY));
	return Transformed(std::move(lineage));
}

BindingLineage Walker::Resolve(Expression &expr) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_COLUMN_REF:
		return Lookup(expr.Cast<BoundColumnRefExpression>().Binding());
	case ExpressionClass::BOUND_CONSTANT:
	case ExpressionClass::BOUND_PARAMETER:
	case ExpressionClass::BOUND_DEFAULT:
	case ExpressionClass::BOUND_LAMBDA_REF:
		return BindingLineage();
	case ExpressionClass::BOUND_FUNCTION:
		return ResolveFunction(expr.Cast<BoundFunctionExpression>());
	case ExpressionClass::BOUND_CASE: {
		auto &bound_case = expr.Cast<BoundCaseExpression>();
		BindingLineage lineage;
		for (auto &check : bound_case.CaseChecks()) {
			for (auto &item : AsIndirect(Resolve(*check.when_expr), "CONDITIONAL")) {
				AddUnique(lineage.indirect, item);
			}
			Merge(lineage, Transformed(Resolve(*check.then_expr)));
		}
		if (bound_case.ElseExpression()) {
			Merge(lineage, Transformed(Resolve(*bound_case.ElseExpression())));
		}
		return lineage;
	}
	case ExpressionClass::BOUND_AGGREGATE: {
		auto &aggregate = expr.Cast<BoundAggregateExpression>();
		BindingLineage lineage;
		for (auto &child : aggregate.GetChildren()) {
			Merge(lineage, Resolve(*child));
		}
		for (auto &item : lineage.direct) {
			item.subtype = "AGGREGATION";
		}
		Through(lineage, Named(aggregate.Function().GetQualifiedName(), CatalogType::AGGREGATE_FUNCTION_ENTRY));
		if (aggregate.GetFilter()) {
			for (auto &item : AsIndirect(Resolve(*aggregate.GetFilter()), "FILTER")) {
				AddUnique(lineage.indirect, item);
			}
		}
		return lineage;
	}
	case ExpressionClass::BOUND_WINDOW: {
		auto &window = expr.Cast<BoundWindowExpression>();
		BindingLineage lineage;
		for (auto &child : window.GetChildren()) {
			Merge(lineage, Resolve(*child));
		}
		for (auto &item : lineage.direct) {
			item.subtype = "AGGREGATION";
		}
		LineageFunction function;
		if (window.AggregateFunction()) {
			function = Named(window.AggregateFunction()->GetQualifiedName(), CatalogType::AGGREGATE_FUNCTION_ENTRY);
		} else if (window.WindowFunction()) {
			function = Named(window.WindowFunction()->GetQualifiedName(), CatalogType::WINDOW_FUNCTION_ENTRY);
		}
		Through(lineage, function);
		BindingLineage keys;
		for (auto &partition : window.Partitions()) {
			Merge(keys, Resolve(*partition));
		}
		for (auto &order : window.OrderBy()) {
			Merge(keys, Resolve(*order.expression));
		}
		for (auto &item : AsIndirect(keys, "WINDOW")) {
			if (!function.name.empty()) {
				item.AddFunction(function);
			}
			AddUnique(lineage.indirect, item);
		}
		if (window.Filter()) {
			for (auto &item : AsIndirect(Resolve(*window.Filter()), "FILTER")) {
				AddUnique(lineage.indirect, item);
			}
		}
		return lineage;
	}
	case ExpressionClass::BOUND_SUBQUERY:
		// planned subqueries are joins by now; one left as an expression is not followed
		walk.approximate = true;
		return BindingLineage();
	default: {
		BindingLineage lineage;
		ExpressionIterator::EnumerateChildren(expr, [&](Expression &child) { Merge(lineage, Resolve(child)); });
		return Transformed(std::move(lineage));
	}
	}
}

void Walker::VisitGet(LogicalGet &get) {
	LineageDatasetKey key;
	if (!options.classify || !options.classify(get, key)) {
		key.kind = "function";
		key.name = get.function.GetName().GetIdentifierName();
		walk.approximate = true;
	}
	auto dataset = walk.DatasetIndex(key);
	auto &column_ids = get.GetColumnIds();
	for (idx_t i = 0; i < column_ids.size(); i++) {
		auto &column = column_ids[i];
		BindingLineage lineage;
		if (!column.IsRowIdColumn() && !column.IsVirtualColumn() && column.GetPrimaryIndex() < get.names.size()) {
			LineageContribution item;
			item.dataset = dataset;
			item.field = get.names[column.GetPrimaryIndex()].GetIdentifierName();
			item.type = DIRECT;
			item.subtype = "IDENTITY";
			lineage.direct.push_back(std::move(item));
		}
		Set(ColumnBinding(get.table_index, ProjectionIndex(i)), std::move(lineage));
	}
}

LogicalType Walker::TableColumnType(TableCatalogEntry &table, idx_t physical) {
	return table.GetColumns().GetColumn(PhysicalIndex(physical)).Type();
}

string Walker::TableColumnName(TableCatalogEntry &table, idx_t physical) {
	return table.GetColumns().GetColumn(PhysicalIndex(physical)).Name().GetIdentifierName();
}

void Walker::SetTarget(TableCatalogEntry &table, const string &operation) {
	walk.has_target = true;
	walk.target.kind = "physical";
	walk.target.catalog = table.ParentCatalog().GetName().GetIdentifierName();
	walk.target.schema = table.ParentSchema().name.GetIdentifierName();
	walk.target.name = table.name.GetIdentifierName();
	walk.target_operation = operation;
}

void Walker::VisitInsert(LogicalInsert &insert) {
	SetTarget(insert.table, "INSERT");
	if (insert.children.empty()) {
		// VALUES bound into the operator: constants, no sources - the columns are still written
		for (auto &column : insert.table.GetColumns().Physical()) {
			AddOutput(column.Name().GetIdentifierName(), BindingLineage(), column.Type());
		}
		return;
	}
	auto child_bindings = insert.children[0]->GetColumnBindings();
	auto column_count = insert.table.GetColumns().PhysicalColumnCount();
	for (idx_t physical = 0; physical < column_count; physical++) {
		BindingLineage lineage;
		// an empty map is the identity: the source's columns are in the table's order
		auto source = insert.column_index_map.empty()             ? physical
		              : physical < insert.column_index_map.size() ? insert.column_index_map[PhysicalIndex(physical)]
		                                                          : DConstants::INVALID_INDEX;
		if (source != DConstants::INVALID_INDEX && source < child_bindings.size()) {
			lineage = Lookup(child_bindings[source]);
		}
		AddOutput(TableColumnName(insert.table, physical), lineage, TableColumnType(insert.table, physical));
	}
}

void Walker::VisitUpdate(LogicalUpdate &update) {
	SetTarget(update.table, "UPDATE");
	for (idx_t i = 0; i < update.columns.size() && i < update.expressions.size(); i++) {
		AddOutput(TableColumnName(update.table, update.columns[i].index), Resolve(*update.expressions[i]),
		          TableColumnType(update.table, update.columns[i].index));
	}
}

void Walker::VisitMerge(LogicalMergeInto &merge) {
	SetTarget(merge.table, "MERGE");
	for (auto &entry : merge.actions) {
		for (auto &action : entry.second) {
			if (action->condition) {
				AddWhole(Resolve(*action->condition), "CONDITIONAL");
			}
			if (action->action_type == MergeActionType::MERGE_UPDATE) {
				for (idx_t i = 0; i < action->columns.size() && i < action->expressions.size(); i++) {
					AddOutput(TableColumnName(merge.table, action->columns[i].index), Resolve(*action->expressions[i]),
					          TableColumnType(merge.table, action->columns[i].index));
				}
			} else if (action->action_type == MergeActionType::MERGE_INSERT) {
				auto column_count = merge.table.GetColumns().PhysicalColumnCount();
				for (idx_t physical = 0; physical < column_count; physical++) {
					// the binder keeps the map to itself and leaves one expression per physical column:
					// an empty map is the identity
					auto source = action->column_index_map.empty() ? physical
					              : physical < action->column_index_map.size()
					                  ? action->column_index_map[PhysicalIndex(physical)]
					                  : DConstants::INVALID_INDEX;
					if (source != DConstants::INVALID_INDEX && source < action->expressions.size()) {
						AddOutput(TableColumnName(merge.table, physical), Resolve(*action->expressions[source]),
						          TableColumnType(merge.table, physical));
					}
				}
			}
		}
	}
}

void Walker::Visit(LogicalOperator &op) {
	switch (op.type) {
	case LogicalOperatorType::LOGICAL_MATERIALIZED_CTE: {
		auto &cte = op.Cast<LogicalCTE>();
		Visit(*op.children[0]);
		ctes[cte.table_index.index] = op.children[0]->GetColumnBindings();
		for (idx_t i = 1; i < op.children.size(); i++) {
			Visit(*op.children[i]);
		}
		return;
	}
	case LogicalOperatorType::LOGICAL_RECURSIVE_CTE: {
		auto &cte = op.Cast<LogicalCTE>();
		Visit(*op.children[0]);
		auto base = op.children[0]->GetColumnBindings();
		ctes[cte.table_index.index] = base;
		Visit(*op.children[1]);
		auto recursive = op.children[1]->GetColumnBindings();
		for (idx_t i = 0; i < cte.column_count; i++) {
			BindingLineage lineage;
			if (i < base.size()) {
				Merge(lineage, Lookup(base[i]));
			}
			if (i < recursive.size()) {
				Merge(lineage, Lookup(recursive[i]));
			}
			Set(ColumnBinding(cte.table_index, ProjectionIndex(i)), std::move(lineage));
		}
		return;
	}
	case LogicalOperatorType::LOGICAL_DELIM_JOIN: {
		// the duplicate-eliminated side first: its columns are what the other side's DELIM_GET reads
		auto &join = op.Cast<LogicalComparisonJoin>();
		idx_t eliminated = join.delim_flipped ? 1 : 0;
		if (op.children.size() == 2) {
			Visit(*op.children[eliminated]);
			vector<BindingLineage> columns;
			for (auto &column : join.duplicate_eliminated_columns) {
				columns.push_back(Resolve(*column));
			}
			delim_columns.push_back(std::move(columns));
			Visit(*op.children[1 - eliminated]);
			delim_columns.pop_back();
			Joined(op);
			return;
		}
		break;
	}
	default:
		break;
	}
	for (auto &child : op.children) {
		Visit(*child);
	}
	switch (op.type) {
	case LogicalOperatorType::LOGICAL_GET:
		VisitGet(op.Cast<LogicalGet>());
		break;
	case LogicalOperatorType::LOGICAL_PROJECTION: {
		auto &projection = op.Cast<LogicalProjection>();
		for (idx_t i = 0; i < projection.expressions.size(); i++) {
			Set(ColumnBinding(projection.table_index, ProjectionIndex(i)), Resolve(*projection.expressions[i]));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY: {
		auto &aggregate = op.Cast<LogicalAggregate>();
		for (idx_t i = 0; i < aggregate.groups.size(); i++) {
			auto lineage = Resolve(*aggregate.groups[i]);
			AddWhole(lineage, "GROUP_BY");
			Set(ColumnBinding(aggregate.group_index, ProjectionIndex(i)), std::move(lineage));
		}
		for (idx_t i = 0; i < aggregate.expressions.size(); i++) {
			Set(ColumnBinding(aggregate.aggregate_index, ProjectionIndex(i)), Resolve(*aggregate.expressions[i]));
		}
		// GROUPING(): which grouping set a row belongs to - no value of the source
		for (idx_t i = 0; i < aggregate.grouping_functions.size(); i++) {
			Set(ColumnBinding(aggregate.groupings_index, ProjectionIndex(i)), BindingLineage());
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_WINDOW: {
		auto &window = op.Cast<LogicalWindow>();
		for (idx_t i = 0; i < window.expressions.size(); i++) {
			Set(ColumnBinding(window.window_index, ProjectionIndex(i)), Resolve(*window.expressions[i]));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_FILTER:
		for (auto &expression : op.expressions) {
			AddWhole(Resolve(*expression), "FILTER");
		}
		break;
	case LogicalOperatorType::LOGICAL_COMPARISON_JOIN:
	case LogicalOperatorType::LOGICAL_DELIM_JOIN:
	case LogicalOperatorType::LOGICAL_ASOF_JOIN:
		Joined(op);
		break;
	case LogicalOperatorType::LOGICAL_EXPRESSION_GET: {
		// VALUES: each column is what its rows' expressions read - constants read nothing
		auto &get = op.Cast<LogicalExpressionGet>();
		for (idx_t i = 0; i < get.expr_types.size(); i++) {
			BindingLineage lineage;
			for (auto &row : get.expressions) {
				if (i < row.size()) {
					Merge(lineage, Resolve(*row[i]));
				}
			}
			Set(ColumnBinding(get.table_index, ProjectionIndex(i)), std::move(lineage));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_DELIM_GET: {
		auto &get = op.Cast<LogicalDelimGet>();
		for (idx_t i = 0; i < get.chunk_types.size(); i++) {
			BindingLineage lineage;
			if (!delim_columns.empty() && i < delim_columns.back().size()) {
				lineage = delim_columns.back()[i];
			} else {
				walk.approximate = true;
			}
			Set(ColumnBinding(get.table_index, ProjectionIndex(i)), std::move(lineage));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_PIVOT: {
		// the groups pass through; every pivoted column is an aggregate of the rest
		auto &pivot = op.Cast<LogicalPivot>();
		auto child = op.children.empty() ? vector<ColumnBinding>() : op.children[0]->GetColumnBindings();
		BindingLineage aggregated;
		for (idx_t c = pivot.bound_pivot.group_count; c < child.size(); c++) {
			Merge(aggregated, Lookup(child[c]));
		}
		for (idx_t i = 0; i < pivot.bound_pivot.types.size(); i++) {
			Set(ColumnBinding(pivot.pivot_index, ProjectionIndex(i)),
			    i < pivot.bound_pivot.group_count && i < child.size() ? Lookup(child[i]) : aggregated);
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_ANY_JOIN: {
		auto &join = op.Cast<LogicalAnyJoin>();
		if (join.condition) {
			AddWhole(Resolve(*join.condition), "JOIN");
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_ORDER_BY:
		for (auto &order : op.Cast<LogicalOrder>().orders) {
			AddWhole(Resolve(*order.expression), "SORT");
		}
		break;
	case LogicalOperatorType::LOGICAL_TOP_N:
		for (auto &order : op.Cast<LogicalTopN>().orders) {
			AddWhole(Resolve(*order.expression), "SORT");
		}
		break;
	case LogicalOperatorType::LOGICAL_UNION:
	case LogicalOperatorType::LOGICAL_EXCEPT:
	case LogicalOperatorType::LOGICAL_INTERSECT: {
		auto &set_operation = op.Cast<LogicalSetOperation>();
		vector<vector<ColumnBinding>> children;
		for (auto &child : op.children) {
			children.push_back(child->GetColumnBindings());
		}
		for (idx_t i = 0; i < set_operation.column_count; i++) {
			BindingLineage lineage;
			for (idx_t c = 0; c < children.size(); c++) {
				if (i >= children[c].size()) {
					continue;
				}
				if (c > 0 && op.type != LogicalOperatorType::LOGICAL_UNION) {
					// EXCEPT / INTERSECT: the right side decides which rows stay, its values are not output
					AddWhole(Lookup(children[c][i]), "FILTER");
					continue;
				}
				Merge(lineage, Lookup(children[c][i]));
			}
			Set(ColumnBinding(set_operation.table_index, ProjectionIndex(i)), std::move(lineage));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_UNNEST: {
		auto &unnest = op.Cast<LogicalUnnest>();
		for (idx_t i = 0; i < unnest.expressions.size(); i++) {
			// an element of the list: `items[]`, and `.price` read from it after is `items[].price`
			auto &expr = *unnest.expressions[i];
			auto lineage = Resolve(expr);
			bool element = expr.GetExpressionClass() == ExpressionClass::BOUND_UNNEST &&
			               PathPreserving(*expr.Cast<BoundUnnestExpression>().Child());
			if (element) {
				ExtendFields(lineage, "[]");
			} else {
				lineage = Transformed(std::move(lineage));
			}
			Set(ColumnBinding(unnest.unnest_index, ProjectionIndex(i)), std::move(lineage));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_CTE_REF: {
		auto &ref = op.Cast<LogicalCTERef>();
		auto definition = ctes.find(ref.cte_index.index);
		auto bound = ref.GetColumnBindings();
		for (idx_t i = 0; i < bound.size(); i++) {
			BindingLineage lineage;
			if (definition != ctes.end() && i < definition->second.size()) {
				lineage = Lookup(definition->second[i]);
			} else {
				walk.approximate = true;
			}
			Set(bound[i], std::move(lineage));
		}
		break;
	}
	case LogicalOperatorType::LOGICAL_INSERT:
		VisitInsert(op.Cast<LogicalInsert>());
		break;
	case LogicalOperatorType::LOGICAL_UPDATE:
		VisitUpdate(op.Cast<LogicalUpdate>());
		break;
	case LogicalOperatorType::LOGICAL_DELETE:
		SetTarget(op.Cast<LogicalDelete>().table, "DELETE");
		break;
	case LogicalOperatorType::LOGICAL_MERGE_INTO:
		VisitMerge(op.Cast<LogicalMergeInto>());
		break;
	case LogicalOperatorType::LOGICAL_CREATE_TABLE: {
		auto &create = op.Cast<LogicalCreateTable>();
		auto &base = create.info->Base();
		walk.has_target = true;
		walk.target.kind = "physical";
		auto &qualified = base.GetQualifiedName();
		walk.target.catalog = qualified.Catalog().GetIdentifierName();
		walk.target.schema = qualified.Schema().GetIdentifierName();
		walk.target.name = base.GetTableName().GetIdentifierName();
		walk.target_operation = "CREATE_TABLE_AS";
		if (!op.children.empty()) {
			auto child_bindings = op.children[0]->GetColumnBindings();
			idx_t i = 0;
			for (auto &column : base.columns.Logical()) {
				AddOutput(column.Name().GetIdentifierName(),
				          i < child_bindings.size() ? Lookup(child_bindings[i]) : BindingLineage(), column.Type());
				i++;
			}
		}
		break;
	}
	default: {
		// an operator that passes its child's bindings through needs nothing; one that makes new
		// bindings we do not know leaves them unresolved, and Lookup marks the walk approximate
		break;
	}
	}
}

void Walker::FinishRoot(LogicalOperator &root) {
	if (walk.has_target) {
		return;
	}
	if (root.types.empty()) {
		try {
			root.ResolveOperatorTypes(); // spec 112 §7: the fields' types
		} catch (std::exception &) {
		}
	}
	auto root_bindings = root.GetColumnBindings();
	for (idx_t i = 0; i < root_bindings.size(); i++) {
		string name;
		if (i < options.output_names.size()) {
			name = options.output_names[i];
		} else if (root.type == LogicalOperatorType::LOGICAL_PROJECTION && i < root.expressions.size() &&
		           !root.expressions[i]->GetAlias().empty()) {
			name = root.expressions[i]->GetAlias().GetIdentifierName();
		} else {
			name = "col" + std::to_string(i);
		}
		AddOutput(name, Lookup(root_bindings[i]), i < root.types.size() ? root.types[i] : LogicalType::INVALID);
	}
}

} // namespace

LineageWalk WalkLineage(LogicalOperator &root, const LineageWalkOptions &options) {
	LineageWalk walk;
	Walker walker(walk, options);
	walker.Visit(root);
	walker.FinishRoot(root);
	return walk;
}

} // namespace acl
} // namespace duckdb
