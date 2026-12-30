//===----------------------------------------------------------------------===//
// acl_statement_depth.hpp — how deep a statement's tree goes, told without going into it (spec 267)
//
// duckdb's parser counts the nesting of expressions and subqueries against max_expression_depth, and reads a chain of
// joins, set operations or pivots in a loop: such a tree is as deep as its text is long. duckdb's binder refuses it,
// but acl reads, copies and rewrites the tree before anything is bound, and each of these goes down it by recursion.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/parser/parsed_expression.hpp"
#include "duckdb/parser/sql_statement.hpp"

namespace duckdb {

struct ParserOptions;

namespace acl {

//! acl_max_template_nodes as shipped
constexpr int64_t MAX_TEMPLATE_NODES = 100000;

//! Refuses a statement whose tree is deeper than max_expression_depth. The walk keeps its own stack; a refused
//! statement is taken apart here from its leaves up, since its destructor would go down it as well: it holds no query
//! afterwards and is only to be dropped.
void RequireStatementDepth(SQLStatement &statement, const ParserOptions &options);
//! The same of an expression's subqueries (a scalar's template, a filter)
void RequireExpressionDepth(ParsedExpression &expr, const ParserOptions &options);

//! The nodes of an expression, those of its subqueries included, counted no further than `limit`
idx_t CountNodes(ParsedExpression &expr, idx_t limit);

} // namespace acl
} // namespace duckdb
