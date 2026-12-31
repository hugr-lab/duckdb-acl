//===----------------------------------------------------------------------===//
// acl_statement_depth.cpp — see acl_statement_depth.hpp (spec 267)
//===----------------------------------------------------------------------===//

#include "acl_statement_depth.hpp"

#include "acl_body_walk.hpp"
#include "acl_rewriter.hpp"

#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/parser/parsed_data/copy_info.hpp"
#include "duckdb/parser/parsed_data/create_index_info.hpp"
#include "duckdb/parser/parsed_data/create_secret_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_type_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/parser_options.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/statement/alter_statement.hpp"
#include "duckdb/parser/statement/attach_statement.hpp"
#include "duckdb/parser/statement/call_statement.hpp"
#include "duckdb/parser/statement/copy_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/execute_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/statement/prepare_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"

namespace duckdb {
namespace acl {

namespace {

//! Goes over a statement's tree with a stack of its own: a chain of any length takes none of the thread's
class DepthWalk {
public:
	//! The deepest path seen, in what duckdb's binder counts: expressions, table references, set operations
	idx_t deepest = 0;
	idx_t visited = 0;

	//! Where the walk ends: a path past `max_depth`, or more nodes than `max_nodes`
	idx_t max_depth = NumericLimits<idx_t>::Maximum();
	idx_t max_nodes = NumericLimits<idx_t>::Maximum();
	//! Each owner of a query or a table reference, an outer one before those inside it; only where asked
	bool collect = false;
	struct Owner {
		optional_ptr<unique_ptr<QueryNode>> node;
		optional_ptr<unique_ptr<TableRef>> ref;
	};
	vector<Owner> owners;

	void Statement(SQLStatement &statement) {
		vector<reference<SQLStatement>> statements {statement};
		while (!statements.empty()) {
			auto &current = statements.back().get();
			statements.pop_back();
			Inside(current, statements);
			Run();
		}
	}
	//! Frees what the owners hold, the last found first: it holds nothing of the others by then
	void TakeApart() {
		for (auto owner = owners.rbegin(); owner != owners.rend(); ++owner) {
			if (owner->node) {
				owner->node->reset();
			} else {
				owner->ref->reset();
			}
		}
		owners.clear();
	}
	void Expression(ParsedExpression &expr) {
		stack.emplace_back(expr, 1);
		Run();
	}

private:
	struct Step {
		Step(ParsedExpression &expr, idx_t depth) : expr(&expr), depth(depth) {
		}
		Step(TableRef &ref, idx_t depth) : ref(&ref), depth(depth) {
		}
		Step(QueryNode &node, idx_t depth) : node(&node), depth(depth) {
		}
		optional_ptr<ParsedExpression> expr;
		optional_ptr<TableRef> ref;
		optional_ptr<QueryNode> node;
		idx_t depth;
	};
	vector<Step> stack;

	void Push(unique_ptr<ParsedExpression> &expr, idx_t depth) {
		if (expr) {
			stack.emplace_back(*expr, depth + 1);
		}
	}
	void Push(unique_ptr<TableRef> &ref, idx_t depth) {
		if (ref) {
			if (collect) {
				owners.push_back({nullptr, &ref});
			}
			stack.emplace_back(*ref, depth + 1);
		}
	}
	void Push(unique_ptr<QueryNode> &node, idx_t depth) {
		if (node) {
			if (collect) {
				owners.push_back({&node, nullptr});
			}
			// a query adds no level itself: what holds it does (a subquery), and a set operation does
			stack.emplace_back(*node, node->type == QueryNodeType::SET_OPERATION_NODE ? depth + 1 : depth);
		}
	}
	void Push(unique_ptr<SelectStatement> &select, idx_t depth) {
		if (select) {
			Push(select->node, depth);
		}
	}
	void Push(vector<unique_ptr<ParsedExpression>> &exprs, idx_t depth) {
		for (auto &expr : exprs) {
			Push(expr, depth);
		}
	}
	template <class MAP>
	void PushOptions(MAP &options) {
		for (auto &option : options) {
			Push(option.second, 0);
		}
	}
	//! An expression that is only shown (a column's DEFAULT): the parser bounds its own nesting, so what matters is the
	//! queries it holds
	void Held(const ParsedExpression &expr, idx_t depth) {
		deepest = MaxValue(deepest, depth);
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY && expr.Cast<SubqueryExpression>().Subquery()) {
			Push(expr.Cast<SubqueryExpression>().Subquery()->node, depth);
		}
		ParsedExpressionIterator::EnumerateChildren(expr,
		                                            [&](const ParsedExpression &child) { Held(child, depth + 1); });
	}
	void Push(ColumnDefinition &column) {
		// a generated column's or a CHECK's query duckdb refuses as it parses
		if (!column.Generated() && column.HasDefaultValue()) {
			Held(column.DefaultValue(), 1);
		}
	}
	void Inside(CreateTableInfo &info) {
		Push(info.query, 0);
		for (idx_t i = 0; i < info.columns.LogicalColumnCount(); i++) {
			Push(info.columns.GetColumnMutable(LogicalIndex(i)));
		}
		Push(info.partition_keys, 0);
		Push(info.sort_keys, 0);
		PushOptions(info.options);
	}
	void Inside(AlterInfo &info) {
		if (info.type != AlterType::ALTER_TABLE) {
			return;
		}
		auto &alter = info.Cast<AlterTableInfo>();
		switch (alter.alter_table_type) {
		case AlterTableType::ADD_COLUMN:
			Push(alter.Cast<AddColumnInfo>().new_column);
			break;
		case AlterTableType::ALTER_COLUMN_TYPE:
			Push(alter.Cast<ChangeColumnTypeInfo>().expression, 0);
			break;
		case AlterTableType::SET_DEFAULT:
			Push(alter.Cast<SetDefaultInfo>().expression, 0);
			break;
		case AlterTableType::SET_PARTITIONED_BY:
			Push(alter.Cast<SetPartitionedByInfo>().partition_keys, 0);
			break;
		case AlterTableType::SET_TABLE_OPTIONS:
			PushOptions(alter.Cast<SetTableOptionsInfo>().table_options);
			break;
		default:
			break; // names only
		}
	}
	void Push(unique_ptr<UpdateSetInfo> &set, idx_t depth) {
		if (set) {
			Push(set->condition, depth);
			Push(set->expressions, depth);
		}
	}

	void Run() {
		while (!stack.empty()) {
			auto step = stack.back();
			stack.pop_back();
			deepest = MaxValue(deepest, step.depth);
			visited++;
			if (deepest > max_depth || visited > max_nodes) {
				stack.clear();
				return;
			}
			if (step.expr) {
				Under(*step.expr, step.depth);
			} else if (step.ref) {
				Under(*step.ref, step.depth);
			} else {
				Under(*step.node, step.depth);
			}
		}
	}

	void Under(ParsedExpression &expr, idx_t depth) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			Push(expr.Cast<SubqueryExpression>().SubqueryMutable(), depth);
		}
		ParsedExpressionIterator::EnumerateChildren(expr,
		                                            [&](unique_ptr<ParsedExpression> &child) { Push(child, depth); });
	}

	void Under(TableRef &ref, idx_t depth) {
		VisitRefExpressions(ref, [&](unique_ptr<ParsedExpression> &child) { Push(child, depth); });
		switch (ref.type) {
		case TableReferenceType::JOIN:
			Push(ref.Cast<JoinRef>().left, depth);
			Push(ref.Cast<JoinRef>().right, depth);
			break;
		case TableReferenceType::SUBQUERY:
			Push(ref.Cast<SubqueryRef>().subquery, depth);
			break;
		case TableReferenceType::PIVOT:
			Push(ref.Cast<PivotRef>().source, depth);
			for (auto &column : ref.Cast<PivotRef>().pivots) {
				Push(column.subquery, depth);
			}
			break;
		case TableReferenceType::SHOW_REF:
			Push(ref.Cast<ShowRef>().query, depth);
			break;
		default:
			break; // no query and no reference under it
		}
	}

	void Under(QueryNode &node, idx_t depth) {
		for (auto &entry : node.cte_map.map) {
			if (entry.second) {
				Push(entry.second->query_node, depth + 1);
				Push(entry.second->key_targets, depth);
			}
		}
		ParsedExpressionIterator::EnumerateQueryNodeModifiers(
		    node, [&](unique_ptr<ParsedExpression> &child) { Push(child, depth); });
		switch (node.type) {
		case QueryNodeType::SELECT_NODE: {
			auto &select = node.Cast<SelectNode>();
			Push(select.from_table, depth);
			Push(select.select_list, depth);
			Push(select.groups.group_expressions, depth);
			Push(select.where_clause, depth);
			Push(select.having, depth);
			Push(select.qualify, depth);
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				Push(child, depth);
			}
			break;
		case QueryNodeType::RECURSIVE_CTE_NODE:
			Push(node.Cast<RecursiveCTENode>().left, depth);
			Push(node.Cast<RecursiveCTENode>().right, depth);
			Push(node.Cast<RecursiveCTENode>().key_targets, depth);
			break;
		case QueryNodeType::CTE_NODE:
			Push(node.Cast<CTENode>().query, depth + 1);
			Push(node.Cast<CTENode>().child, depth + 1);
			break;
		case QueryNodeType::INSERT_QUERY_NODE: {
			auto &insert = node.Cast<InsertQueryNode>();
			Push(insert.select_statement, depth);
			Push(insert.table_ref, depth);
			Push(insert.returning_list, depth);
			if (insert.on_conflict_info) {
				Push(insert.on_conflict_info->condition, depth);
				Push(insert.on_conflict_info->set_info, depth);
			}
			break;
		}
		case QueryNodeType::UPDATE_QUERY_NODE: {
			auto &update = node.Cast<UpdateQueryNode>();
			Push(update.table, depth);
			Push(update.from_table, depth);
			Push(update.returning_list, depth);
			Push(update.set_info, depth);
			break;
		}
		case QueryNodeType::DELETE_QUERY_NODE: {
			auto &erase = node.Cast<DeleteQueryNode>();
			Push(erase.condition, depth);
			Push(erase.table, depth);
			for (auto &source : erase.using_clauses) {
				Push(source, depth);
			}
			Push(erase.returning_list, depth);
			break;
		}
		case QueryNodeType::MERGE_QUERY_NODE: {
			auto &merge = node.Cast<MergeQueryNode>();
			Push(merge.target, depth);
			Push(merge.source, depth);
			Push(merge.join_condition, depth);
			Push(merge.returning_list, depth);
			for (auto &entry : merge.actions) {
				for (auto &action : entry.second) {
					Push(action->condition, depth);
					Push(action->update_info, depth);
					Push(action->expressions, depth);
				}
			}
			break;
		}
		default:
			break; // a COPY or a bare statement as a node: the rewriter refuses it
		}
	}

	void Inside(SQLStatement &statement, vector<reference<SQLStatement>> &statements) {
		switch (statement.type) {
		case StatementType::SELECT_STATEMENT:
			Push(statement.Cast<SelectStatement>().node, 0);
			break;
		case StatementType::INSERT_STATEMENT:
			stack.emplace_back(*statement.Cast<InsertStatement>().node, 0);
			break;
		case StatementType::UPDATE_STATEMENT:
			stack.emplace_back(*statement.Cast<UpdateStatement>().node, 0);
			break;
		case StatementType::DELETE_STATEMENT:
			stack.emplace_back(*statement.Cast<DeleteStatement>().node, 0);
			break;
		case StatementType::MERGE_INTO_STATEMENT:
			stack.emplace_back(*statement.Cast<MergeIntoStatement>().node, 0);
			break;
		case StatementType::COPY_STATEMENT:
			Push(statement.Cast<CopyStatement>().info->select_statement, 0);
			Push(statement.Cast<CopyStatement>().info->file_path_expression, 0);
			PushOptions(statement.Cast<CopyStatement>().info->parsed_options);
			break;
		case StatementType::ALTER_STATEMENT:
			Inside(*statement.Cast<AlterStatement>().info);
			break;
		case StatementType::ATTACH_STATEMENT:
			Push(statement.Cast<AttachStatement>().info->parsed_path, 0);
			PushOptions(statement.Cast<AttachStatement>().info->parsed_options);
			break;
		case StatementType::EXECUTE_STATEMENT:
			PushOptions(statement.Cast<ExecuteStatement>().named_values);
			break;
		case StatementType::CALL_STATEMENT:
			Push(statement.Cast<CallStatement>().function, 0);
			break;
		case StatementType::EXPLAIN_STATEMENT:
			statements.push_back(*statement.Cast<ExplainStatement>().stmt);
			break;
		case StatementType::PREPARE_STATEMENT:
			statements.push_back(*statement.Cast<PrepareStatement>().statement);
			break;
		case StatementType::MULTI_STATEMENT:
			for (auto &part : statement.Cast<MultiStatement>().statements) {
				statements.push_back(*part);
			}
			break;
		case StatementType::CREATE_STATEMENT: {
			auto &info = *statement.Cast<CreateStatement>().info;
			if (info.type == CatalogType::TABLE_ENTRY) {
				Inside(info.Cast<CreateTableInfo>());
			} else if (info.type == CatalogType::INDEX_ENTRY) {
				Push(info.Cast<CreateIndexInfo>().expressions, 0);
				Push(info.Cast<CreateIndexInfo>().parsed_expressions, 0);
			} else if (info.type == CatalogType::SECRET_ENTRY) {
				auto &secret = info.Cast<CreateSecretInfo>();
				Push(secret.type, 0);
				Push(secret.provider, 0);
				Push(secret.scope, 0);
				PushOptions(secret.options);
			} else if (info.type == CatalogType::VIEW_ENTRY) {
				Push(info.Cast<CreateViewInfo>().query, 0);
			} else if (info.type == CatalogType::TYPE_ENTRY && info.Cast<CreateTypeInfo>().query) {
				statements.push_back(*info.Cast<CreateTypeInfo>().query);
			}
			break;
		}
		default:
			break; // holds no query, or is refused by its type
		}
	}
};

} // namespace

namespace {

//! `whole` goes over the same tree again, all of it, to find what to free
void RefuseDeep(DepthWalk &whole, idx_t limit) {
	whole.TakeApart();
	NoteDenyReason(Reason::STATEMENT_TYPE);
	throw BinderException("acl_rewrite: the statement nests deeper than max_expression_depth (%llu): each join, set "
	                      "operation and subquery counts, as each expression does",
	                      limit);
}

} // namespace

void RequireStatementDepth(SQLStatement &statement, const ParserOptions &options) {
	DepthWalk walk;
	walk.max_depth = options.max_expression_depth;
	walk.Statement(statement);
	if (walk.deepest > walk.max_depth) {
		DepthWalk whole;
		whole.collect = true;
		whole.Statement(statement);
		RefuseDeep(whole, walk.max_depth);
	}
}

void RequireExpressionDepth(ParsedExpression &expr, const ParserOptions &options) {
	DepthWalk walk;
	walk.max_depth = options.max_expression_depth;
	walk.Expression(expr);
	if (walk.deepest > walk.max_depth) {
		DepthWalk whole;
		whole.collect = true;
		whole.Expression(expr);
		RefuseDeep(whole, walk.max_depth);
	}
}

idx_t CountNodes(ParsedExpression &expr, idx_t limit) {
	DepthWalk walk;
	walk.max_nodes = limit;
	walk.Expression(expr);
	return walk.visited;
}

} // namespace acl
} // namespace duckdb
