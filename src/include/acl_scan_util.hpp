//===----------------------------------------------------------------------===//
// acl_scan_util.hpp — the text-scanning helpers (a word, whitespace) of the prefilters that stay: the override's
// one-word ACL gate, the policy-store name check (TextNamesPolicyStore). Nothing here parses SQL; a management
// statement's lists are rules (spec 150 stage 4), a quack drain's stream id is read on the AST (spec 194).
//===----------------------------------------------------------------------===//
#pragma once

#include "duckdb/common/exception/parser_exception.hpp"
#include "duckdb/common/string_util.hpp"

namespace duckdb {
namespace acl {

inline bool IsWordChar(char c) {
	return StringUtil::CharacterIsAlpha(c) || StringUtil::CharacterIsDigit(c) || c == '_';
}

inline string ReadWord(const string &query, idx_t &pos) {
	auto start = pos;
	while (pos < query.size() && IsWordChar(query[pos])) {
		pos++;
	}
	return query.substr(start, pos - start);
}

inline void SkipWhitespace(const string &query, idx_t &pos) {
	while (pos < query.size() && StringUtil::CharacterIsSpace(query[pos])) {
		pos++;
	}
}

} // namespace acl
} // namespace duckdb
