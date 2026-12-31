//===----------------------------------------------------------------------===//
// acl_body_walk.hpp — every place of a query where an expression or a table stands (spec 264)
//
// duckdb's ParsedExpressionIterator::EnumerateQueryNodeChildren leaves out what its own binder binds: a PIVOT's FOR
// expressions, its IN entries and its IN (SELECT …), a NEAREST join's ranking expression, an AT clause, USING KEY's
// targets. A check of a stored body that walks by it alone passes what stands there. This walk is the one the checks of
// a body share; a new place of duckdb's grammar is added here (spec 139's sweep at a pin bump).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/query_node.hpp"
#include "duckdb/parser/tableref.hpp"

namespace duckdb {
namespace acl {

struct BodyVisitor {
	//! An expression that stands on its own (a select item, a condition); what is under it is the caller's to walk, a
	//! subquery's node included
	std::function<void(unique_ptr<ParsedExpression> &)> expr;
	//! A table reference, before what is under it; may be empty
	std::function<void(TableRef &)> ref;
	//! A query node, before what is under it; may be empty
	std::function<void(QueryNode &)> node;
};

//! The expressions a table reference holds itself: not those of the references under it
void VisitRefExpressions(TableRef &ref, const std::function<void(unique_ptr<ParsedExpression> &)> &expr);
//! The node and every node under it that is no expression's subquery: a FROM's, a PIVOT's, a CTE's, a set operation's
void VisitBodyNode(QueryNode &node, const BodyVisitor &visitor);

//! A result column keeps the name duckdb would give it as written. The gate qualifies every
//! admitted call (spec 072), and a header of `"system".main.lower(x)` where the principal wrote
//! `lower(x)` is a wrong answer to a client that reads column names - so an item without an alias
//! is given the name it has now, before the rewrite touches it. What duckdb names a column is the
//! item's own GetName(), so this reproduces the header exactly.
void KeepItemNames(vector<unique_ptr<ParsedExpression>> &items);

} // namespace acl
} // namespace duckdb
