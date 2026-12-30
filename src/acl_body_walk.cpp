//===----------------------------------------------------------------------===//
// acl_body_walk.cpp — every place of a query where an expression or a table stands (spec 264)
//===----------------------------------------------------------------------===//

#include "acl_body_walk.hpp"

#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/at_clause.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/expressionlistref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

namespace duckdb {
namespace acl {

void VisitRefExpressions(TableRef &ref, const std::function<void(unique_ptr<ParsedExpression> &)> &expr) {
	auto each = [&](unique_ptr<ParsedExpression> &child) {
		if (child) {
			expr(child);
		}
	};
	switch (ref.type) {
	case TableReferenceType::BASE_TABLE: {
		auto &base = ref.Cast<BaseTableRef>();
		if (base.at_clause) {
			each(base.at_clause->ExpressionMutable());
		}
		break;
	}
	case TableReferenceType::JOIN: {
		auto &join = ref.Cast<JoinRef>();
		each(join.condition);
		each(join.ranking_expression);
		break;
	}
	case TableReferenceType::TABLE_FUNCTION:
		each(ref.Cast<TableFunctionRef>().function);
		break;
	case TableReferenceType::EXPRESSION_LIST:
		for (auto &row : ref.Cast<ExpressionListRef>().values) {
			for (auto &value : row) {
				each(value);
			}
		}
		break;
	case TableReferenceType::PIVOT: {
		auto &pivot = ref.Cast<PivotRef>();
		for (auto &aggregate : pivot.aggregates) {
			each(aggregate);
		}
		for (auto &column : pivot.pivots) {
			for (auto &target : column.pivot_expressions) {
				each(target);
			}
			for (auto &entry : column.entries) {
				each(entry.expr);
			}
		}
		break;
	}
	default:
		break; // holds none itself
	}
}

namespace {

void VisitRef(TableRef &ref, const BodyVisitor &visitor) {
	if (visitor.ref) {
		visitor.ref(ref);
	}
	VisitRefExpressions(ref, visitor.expr);
	switch (ref.type) {
	case TableReferenceType::JOIN:
		VisitRef(*ref.Cast<JoinRef>().left, visitor);
		VisitRef(*ref.Cast<JoinRef>().right, visitor);
		break;
	case TableReferenceType::SUBQUERY:
		VisitBodyNode(*ref.Cast<SubqueryRef>().subquery->node, visitor);
		break;
	case TableReferenceType::PIVOT: {
		auto &pivot = ref.Cast<PivotRef>();
		VisitRef(*pivot.source, visitor);
		for (auto &column : pivot.pivots) {
			if (column.subquery) {
				VisitBodyNode(*column.subquery, visitor);
			}
		}
		break;
	}
	case TableReferenceType::SHOW_REF:
		if (ref.Cast<ShowRef>().query) {
			VisitBodyNode(*ref.Cast<ShowRef>().query, visitor);
		}
		break;
	case TableReferenceType::BASE_TABLE:
	case TableReferenceType::TABLE_FUNCTION:
	case TableReferenceType::EXPRESSION_LIST:
	case TableReferenceType::EMPTY_FROM:
	case TableReferenceType::COLUMN_DATA:
	case TableReferenceType::DELIM_GET:
		break; // nothing under them
	default:
		throw NotImplementedException("acl: a table reference of a kind the walk does not know");
	}
}

} // namespace

void VisitBodyNode(QueryNode &node, const BodyVisitor &visitor) {
	auto each = [&](unique_ptr<ParsedExpression> &child) {
		if (child) {
			visitor.expr(child);
		}
	};
	switch (node.type) {
	case QueryNodeType::SELECT_NODE: {
		auto &select = node.Cast<SelectNode>();
		if (select.from_table) {
			VisitRef(*select.from_table, visitor);
		}
		for (auto &item : select.select_list) {
			each(item);
		}
		for (auto &group : select.groups.group_expressions) {
			each(group);
		}
		each(select.where_clause);
		each(select.having);
		each(select.qualify);
		break;
	}
	case QueryNodeType::SET_OPERATION_NODE:
		for (auto &child : node.Cast<SetOperationNode>().children) {
			VisitBodyNode(*child, visitor);
		}
		break;
	case QueryNodeType::RECURSIVE_CTE_NODE: {
		auto &recursive = node.Cast<RecursiveCTENode>();
		VisitBodyNode(*recursive.left, visitor);
		VisitBodyNode(*recursive.right, visitor);
		for (auto &target : recursive.key_targets) {
			each(target);
		}
		break;
	}
	case QueryNodeType::CTE_NODE: {
		// duckdb's parser gives none today; its iterator throws on one, and a body holding one is still a read
		auto &cte = node.Cast<CTENode>();
		if (cte.query) {
			VisitBodyNode(*cte.query, visitor);
		}
		if (cte.child) {
			VisitBodyNode(*cte.child, visitor);
		}
		break;
	}
	default:
		throw NotImplementedException("acl: a query node of a kind the walk does not know");
	}
	if (!node.modifiers.empty()) {
		ParsedExpressionIterator::EnumerateQueryNodeModifiers(node, each);
	}
	for (auto &entry : node.cte_map.map) {
		for (auto &target : entry.second->key_targets) {
			each(target);
		}
		for (auto &aggregate : entry.second->payload_aggregates) {
			each(aggregate);
		}
		if (entry.second->query_node) {
			VisitBodyNode(*entry.second->query_node, visitor);
		}
	}
}

} // namespace acl
} // namespace duckdb
