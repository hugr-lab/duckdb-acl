// Spec 150, stage 3: the management statements as rules of duckdb's PEG parser. A management batch (the rest after
// `ACL <prefix> ACL`, or after `ACL ADMIN`) is parsed with a grammar whose Statement is ours: each family that moved
// to rules compiles to the acl_* call it always compiled to (a linked module's statements too, RegisterMgmtRules),
// and a statement no rule reads is refused in its form's words (acl_admin_sql.cpp's RefuseUnreadStatement). Never
// registered: a connection cannot switch it on.

#include "acl_door_common.hpp"
#include "acl_grammar.hpp"
#include "acl_grammar_util.hpp"
#include "acl_mgmt_rules.hpp"
#include "acl_name_path.hpp"
#include "acl_platform.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_statement_depth.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/parser/grammar_change.hpp"
#include "duckdb/parser/grammar_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/parser_extension.hpp"
#include "duckdb/parser/peg/compiled_grammar.hpp"
#include "duckdb/parser/peg/parsed_grammar.hpp"
#include "duckdb/parser/peg/matcher.hpp"
#include "duckdb/parser/peg/passthrough_dialect.hpp"
#include "duckdb/parser/peg/special_string_utils.hpp"
#include "duckdb/parser/peg/tokenizer/parser_tokenizer.hpp"
#include "duckdb/parser/statement/extension_statement.hpp"
#include "duckdb/parser/tableref/at_clause.hpp"

#include <atomic>
#include <mutex>

namespace duckdb {
namespace acl {
namespace {

using grammar::KeywordOf;
using grammar::Start;
using grammar::Strip;
using grammar::TokenIndexAt;
using grammar::ValueOf;
using grammar::WrittenPlainly;

//! A value a rule read that must have been written as one plain quoted literal (checked against the tokens)
struct QuotedValue {
	optional_idx offset;
	string value;
	string what;
};

//! What a management rule yields: the call it compiles to
struct MgmtParseData : ParserExtensionParseData {
	string function;
	vector<Value> args;
	//! the call is a table function, read in FROM (CHECK VIRTUAL CATALOG)
	bool table_call = false;
	bool current_session = false;
	//! the secrets service's call (MgmtParsed::secrets)
	bool secrets = false;
	//! a linked module's statement (spec 150 3g-3): the keyword it must be headed by
	string module_keyword;
	vector<QuotedValue> quoted;
	//! words that must be written bare (a level is a word, never a quoted name)
	vector<QuotedValue> bare;
	//! arguments written as a list or a body: read as text once the batch's tokens are known (a parenthesised list
	//! inside its parentheses, a body its first token to its last) - or, written as a quoted string, its value
	struct Span {
		idx_t arg;
		bool body = false;
		idx_t start = 0;
		idx_t end = 0;
		bool resolved = false;
		string text;
		string what;
		//! a body that is an expression (a scalar's template), not a statement
		bool expression = false;
	};
	vector<Span> spans;
	//! spec 200: read as a statement of duckdb's grammar - what the batch reader makes of it, made at its transform
	//! (where its tokens are), and whether the client's `ACL` marker stood in front of it
	shared_ptr<MgmtParsed> finished;
	bool marked = false;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		return make_uniq<MgmtParseData>(*this);
	}
	string ToString() const override {
		return function;
	}
};

ParserExtensionPlanResult RefuseMgmtPlan(ParserExtensionInfo *, ClientContext &, unique_ptr<ParserExtensionParseData>) {
	throw BinderException("acl: a management statement is compiled only as acl decided it (spec 200)");
}

arena_ptr<TransformResultValue> MgmtResult(PEGTransformer &transformer, unique_ptr<MgmtParseData> data) {
	ParserExtension extension;
	extension.plan_function = RefuseMgmtPlan;
	unique_ptr<SQLStatement> result = make_uniq<ExtensionStatement>(std::move(extension), std::move(data));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

unique_ptr<MgmtParseData> Call(string function) {
	auto data = make_uniq<MgmtParseData>();
	data->function = std::move(function);
	return data;
}

//! Whether a part read through its helper rules is a string or an identifier - what a quoted value is read from
bool IsQuotedPart(ParseResult &result) {
	auto &base = Strip(result);
	return base.Name() == "StringLiteral" || base.Name() == "Identifier";
}

//! WrittenPlainly, or a backtick name (spec 150 4a: duckdb quotes a name with backticks too) written as its value
bool WrittenPlainlyOrBackticked(const string &query, const MatcherToken &token, const string &value) {
	if (token.text.empty() || token.text[0] != '`') {
		return grammar::WrittenPlainly(query, token, value);
	}
	return token.offset + token.length <= query.size() && query.compare(token.offset, token.length, token.text) == 0 &&
	       token.text == "`" + StringUtil::Replace(value, "`", "``") + "`";
}

//! spec 239: a text a person writes at length - a script, a comment, a policy document - may stand between `$$ … $$`
//! (`$tag$ … $tag$`), as it is. A value that names or proves something (a session, a claim, an audience) may not
bool WrittenInDollars(const string &query, const MatcherToken &token, const QuotedValue &quoted) {
	static const case_insensitive_set_t TEXTS = {"comment", "session script", "user context script", "a reset script",
	                                             "a policy document"};
	if (token.text.empty() || token.text[0] != '$' || !TEXTS.count(quoted.what)) {
		return false;
	}
	auto marker = token.text.substr(0, token.text.find('$', 1) + 1);
	return token.offset + token.length <= query.size() && query.compare(token.offset, token.length, token.text) == 0 &&
	       token.text == marker + quoted.value + marker;
}

//! A quoted value, kept for the check against its token
string QuotedOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	QuotedValue entry;
	entry.value = ValueOf(transformer, result, entry.offset);
	entry.what = what;
	data.quoted.push_back(entry);
	return entry.value;
}

//! A quoted value of the rule's part `index`
string Quoted(PEGTransformer &transformer, ListParseResult &list, idx_t index, const char *what, MgmtParseData &data) {
	return QuotedOf(transformer, list.GetChild(index), what, data);
}

//! `AclLevelWord <- 'ON' / 'ALL' / 'OFF' / 'DEFAULT' / Identifier`, lower-cased - written bare
string LevelWord(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &base = Strip(result);
	auto keyword = KeywordOf(base);
	if (!keyword.empty()) {
		return keyword;
	}
	QuotedValue entry;
	entry.offset = base.GetOffset();
	entry.what = what;
	data.bare.push_back(entry);
	return StringUtil::Lower(transformer.Transform<string>(base));
}

// --- the values a management statement holds ---------------------------------------------------------------------

//! A quoted name's text - in double quotes or backticks, as duckdb quotes an identifier, its delimiter doubled inside
string UnquoteName(const string &text) {
	const string delimiter(1, text.front());
	return StringUtil::Replace(text.substr(1, text.size() - 2), delimiter + delimiter, delimiter);
}

//! spec 150 4a: the token is an identifier as duckdb's own `Identifier` rule reads one (IdentifierMatcher): a name in
//! double quotes or backticks, else a token that starts with no digit and with a character duckdb keeps in a word,
//! and - first in a name - no keyword the identifier mask refuses (a reserved word: `select`); after a dot any word
//! (duckdb's qualified names take a reserved word there). Exactly duckdb's: whatever its tokenizer keeps in a word
//! is a bare name (the owner, 2026-11-06).
bool DuckdbIdentifier(const MatcherToken &token, bool after_dot, optional_ptr<const GrammarLiteralTable> literals,
                      const keyword_categories_t &mask) {
	auto &text = token.text;
	if (token.type == TokenType::STRING_LITERAL || text.empty()) {
		return false;
	}
	if (text.size() >= 2 && (text.front() == '"' || text.front() == '`') && text.front() == text.back()) {
		return true;
	}
	if (Tokenizer::CharacterIsInitialNumber(text[0]) || text.back() == '\'' ||
	    !Tokenizer::CharacterIsKeyword(text[0])) {
		return false;
	}
	if (after_dot || !literals) {
		return true;
	}
	auto info = literals->Lookup(text);
	return !info.IsKeyword() || info.HasAnyFlags(mask);
}

//! The words a name follows in the management statements (`ROLE r`, `VIRTUAL TABLE c.t`, `IF NOT EXISTS r`, `ALIAS OF
//! f`)
bool IntroducesName(const string &word) {
	static const case_insensitive_set_t WORDS = {"role",   "catalog", "schema",    "table",    "view",
	                                             "issuer", "client",  "group",     "function", "category",
	                                             "secret", "source",  "reference", "of",       "exists"};
	return WORDS.count(word) > 0;
}

//! spec 150 4a: why a statement no rule reads may hold a name that does not read - the parse stopped, right after a
//! word a name follows, at a keyword duckdb takes as no name (`full`, `select`) or at a number a word touches (`9abc`):
//! said with the quoting that reads it; '' anywhere else (the parse may have stopped there for another reason)
string NameHint(const ErrorData &error, const TokenIterator &tokens, const PEGKeywordHelper &keywords) {
	auto &info = error.ExtraInfo();
	auto entry = info.find("position");
	if (entry == info.end()) {
		return string();
	}
	optional_idx index;
	try {
		index = TokenIndexAt(tokens, std::stoull(entry->second));
	} catch (std::exception &) {
		return string();
	}
	if (!index.IsValid() || index.GetIndex() == 0 || !IntroducesName(tokens.GetToken(index.GetIndex() - 1).text)) {
		return string();
	}
	auto &token = tokens.GetToken(index.GetIndex());
	if (token.type == TokenType::NUMBER_LITERAL) {
		// the word the tokenizer split at its leading digit, up to a dot (`9cat.t`: the name is `9cat`)
		auto written = token.text;
		auto end = token.offset + token.length;
		for (auto next = index.GetIndex() + 1; next < tokens.Size(); next++) {
			auto &part = tokens.GetToken(next);
			if (part.offset != end || part.text.find('.') != string::npos ||
			    (part.type != TokenType::KEYWORD && part.type != TokenType::IDENTIFIER &&
			     part.type != TokenType::NUMBER_LITERAL)) {
				break;
			}
			written += part.text;
			end = part.offset + part.length;
		}
		if (written.size() == token.text.size() || written.find('.') != string::npos) {
			return string();
		}
		return " - as a name, a word that starts with a digit is written in double quotes (\"" + written + "\")";
	}
	if (token.type != TokenType::KEYWORD && token.type != TokenType::IDENTIFIER) {
		return string();
	}
	auto literal = keywords.GetLiteralTable().Lookup(token.text);
	if (!literal.IsKeyword() || literal.HasAnyFlags(keywords.GetIdentifierMask(SuggestionState::SUGGEST_VARIABLE))) {
		return string();
	}
	return " - " + token.text + " is an SQL keyword: as a name it is written in double quotes (\"" + token.text + "\")";
}

//! One token or run of them: a name or a path of names, read as duckdb reads an identifier (DuckdbIdentifier); a
//! value as the old compiler's scanner read it - a word (ASCII letters, digits, `_` - a keyword too), words joined
//! by `.`, a word or a double-quoted one - or, inside a parenthesised list, any token but a parenthesis.
//! The scanner read a value's word whole where duckdb's tokenizer splits it at a leading digit (`9abc` is `9` `abc`,
//! `0x1F` is `0` `x1F`): a word is the run of word tokens with nothing between them. The tokenizer also reads a number
//! through its dots (`v2.0.1` is `v2` `.0.1`, `9.x` is `9.` `x`): a dotted value is the run of tokens of word
//! characters and dots that touch or meet at a dot (`a . b`, `a /* c */ .b` too), then judged whole - every part a word
class AclTokenMatcher final : public AtomicMatcher {
public:
	//! WORD, DOTTED: a value (a scope, a level, a setting's value - the scanner's words); NAME, PATH, NAME_VALUE: a
	//! name, read as duckdb reads an identifier (spec 150 4a); LIST_ITEM: a list's token
	//! WORD_OR_QUOTED: a value's word or a quoted one (a capability: `select`, `create` - keywords, never names)
	//! FUNCTION_PATH: a function's path - one part read as duckdb reads a function's name (`left`, `glob` bare), a
	//! qualified one as a path (its first part a catalog or a schema)
	//! RUN: a value written as touching tokens - a number and its unit (`32MiB`, `.5GB`, `1e-3GB`), a word - as the
	//! text reader took a limit's value, never across a space (spec 150 4b)
	enum class Kind : uint8_t { WORD, WORD_OR_QUOTED, NAME, DOTTED, PATH, FUNCTION_PATH, NAME_VALUE, LIST_ITEM, RUN };

	explicit AclTokenMatcher(Kind kind_p, const PEGKeywordHelper *keywords = nullptr)
	    : AtomicMatcher(MatcherType::CUSTOM), kind(kind_p) {
		if (keywords) {
			literals = &keywords->GetLiteralTable();
			mask = keywords->GetIdentifierMask(SuggestionState::SUGGEST_VARIABLE);
			function_mask = keywords->GetIdentifierMask(SuggestionState::SUGGEST_SCALAR_FUNCTION_NAME);
		}
	}

	MatcherResult MatchAtomic(MatchState &state) const override {
		auto current = state.token_iterator.Current();
		if (!current || !Accepts(*current)) {
			return MatcherResult::Failure();
		}
		if (kind == Kind::DOTTED) {
			return MatchDotted(state);
		}
		if (kind == Kind::RUN) {
			return MatchRun(state);
		}
		if (kind == Kind::PATH || kind == Kind::FUNCTION_PATH || kind == Kind::NAME_VALUE) {
			return MatchIdentifierPath(state);
		}
		if (kind == Kind::NAME) {
			// one identifier, as duckdb takes it: never a run of tokens joined
			state.token_iterator.Advance();
			state.UpdateMaxTokenIndex();
			return state.AllocateParseResult<TokenParseResult>(current->text, current->offset, current->length);
		}
		auto text = current->text;
		auto offset = current->offset;
		auto length = current->length;
		bool joins = kind != Kind::LIST_ITEM && current->type != TokenType::STRING_LITERAL && text[0] != '"';
		state.token_iterator.Advance();
		state.UpdateMaxTokenIndex();
		while (joins) {
			auto next = state.token_iterator.Current();
			if (!next || next->offset != offset + length || next->type == TokenType::STRING_LITERAL ||
			    !IsWord(next->text)) {
				break;
			}
			text += next->text;
			length += next->length;
			state.token_iterator.Advance();
			state.UpdateMaxTokenIndex();
		}
		return state.AllocateParseResult<TokenParseResult>(std::move(text), offset, length);
	}

	SuggestionType AddSuggestionInternal(MatchState &state) const override {
		return SuggestionType::MANDATORY; // a name: nothing to offer
	}

	string ToString() const override {
		return "AclToken";
	}

private:
	static bool IsDottedText(const MatcherToken &token) {
		if (token.type == TokenType::STRING_LITERAL || token.text.empty()) {
			return false;
		}
		for (auto c : token.text) {
			if (!StringUtil::CharacterIsAlpha(c) && !StringUtil::CharacterIsDigit(c) && c != '_' && c != '.') {
				return false;
			}
		}
		return true;
	}

	//! A token a run is made of: a number or an unquoted word
	static bool RunPart(const MatcherToken &token) {
		return !token.text.empty() && (token.type == TokenType::NUMBER_LITERAL ||
		                               ((token.type == TokenType::KEYWORD || token.type == TokenType::IDENTIFIER) &&
		                                token.text[0] != '"' && token.text[0] != '`'));
	}

	MatcherResult MatchRun(MatchState &state) const {
		auto &tokens = state.token_iterator;
		auto first = tokens.Position();
		auto &head = tokens.GetToken(first);
		string text = head.text;
		auto end = head.offset + head.length;
		idx_t count = 1;
		while (first + count < tokens.Size()) {
			auto &next = tokens.GetToken(first + count);
			if (next.offset != end || !RunPart(next)) {
				break;
			}
			text += next.text;
			end = next.offset + next.length;
			count++;
		}
		tokens.Advance(count);
		state.UpdateMaxTokenIndex();
		return state.AllocateParseResult<TokenParseResult>(std::move(text), head.offset, end - head.offset);
	}

	MatcherResult MatchDotted(MatchState &state) const {
		auto &tokens = state.token_iterator;
		auto first = tokens.Position();
		auto &head = tokens.GetToken(first);
		string text = head.text;
		auto end = head.offset + head.length;
		idx_t count = 1;
		while (first + count < tokens.Size()) {
			auto &next = tokens.GetToken(first + count);
			bool touches = next.offset == end;
			if (!IsDottedText(next) || (!touches && text.back() != '.' && next.text[0] != '.')) {
				break;
			}
			text += next.text;
			end = next.offset + next.length;
			count++;
		}
		// every part a word: no dot first, last or twice
		idx_t part_start = 0;
		for (idx_t i = 0; i <= text.size(); i++) {
			if (i == text.size() || text[i] == '.') {
				if (!IsWord(text.substr(part_start, i - part_start))) {
					return MatcherResult::Failure();
				}
				part_start = i + 1;
			}
		}
		tokens.Advance(count);
		state.UpdateMaxTokenIndex();
		return state.AllocateParseResult<TokenParseResult>(std::move(text), head.offset, end - head.offset);
	}

	//! A name of parts joined by `.`, each an identifier as duckdb reads it (the first no reserved word), with any
	//! space or comment around a dot as duckdb allows: a path's canonical key (PATH, spec 116; FUNCTION_PATH, whose
	//! one part may be a keyword duckdb takes as a function's name), or a name that is a value as written, its parts
	//! unquoted words (NAME_VALUE - a quoted one first is the rule's next alternative, one after a dot no name)
	MatcherResult MatchIdentifierPath(MatchState &state) const {
		auto &tokens = state.token_iterator;
		auto first = tokens.Position();
		vector<string> parts;
		string written;
		idx_t index = first;
		idx_t end = 0;
		bool function_name_only = false;
		while (index < tokens.Size()) {
			auto &token = tokens.GetToken(index);
			if (!DuckdbIdentifier(token, !parts.empty(), literals, mask)) {
				// duckdb's `FunctionName` takes what a qualifier does not (`left`, `glob`): then it is the whole name
				if (kind != Kind::FUNCTION_PATH || !parts.empty() ||
				    !DuckdbIdentifier(token, false, literals, function_mask)) {
					break;
				}
				function_name_only = true;
			}
			bool quoted = token.text.front() == '"' || token.text.front() == '`';
			if (kind == Kind::NAME_VALUE && quoted) {
				if (!parts.empty()) {
					return MatcherResult::Failure(); // `a."b"`: words joined by dots, or one quoted name
				}
				break;
			}
			auto part = quoted ? UnquoteName(token.text) : token.text;
			if (part.empty()) {
				return MatcherResult::Failure(); // an empty quoted part
			}
			parts.push_back(std::move(part));
			written += (written.empty() ? "" : ".") + token.text;
			end = token.offset + token.length;
			index++;
			if (index + 1 >= tokens.Size() || tokens.GetToken(index).text != ".") {
				break;
			}
			if (function_name_only) {
				return MatcherResult::Failure(); // `left.f`: a qualifier is an identifier
			}
			index++; // the dot - an identifier must follow it
			if (!DuckdbIdentifier(tokens.GetToken(index), true, literals, mask)) {
				return MatcherResult::Failure(); // a dot last
			}
		}
		if (parts.empty()) {
			return MatcherResult::Failure();
		}
		auto &head = tokens.GetToken(first);
		tokens.Advance(index - first);
		state.UpdateMaxTokenIndex();
		auto text = kind == Kind::NAME_VALUE ? written : NamePath(std::move(parts)).ToKey();
		return state.AllocateParseResult<TokenParseResult>(std::move(text), head.offset, end - head.offset);
	}

	//! A value's word (the scanner's): ASCII letters, digits and `_`
	static bool IsWord(const string &text) {
		if (text.empty()) {
			return false;
		}
		for (auto c : text) {
			if (!StringUtil::CharacterIsAlpha(c) && !StringUtil::CharacterIsDigit(c) && c != '_') {
				return false;
			}
		}
		return true;
	}

	bool Accepts(const MatcherToken &token) const {
		if (token.type == TokenType::TERMINATOR || token.type == TokenType::END_OF_INPUT ||
		    token.type == TokenType::END_OF_INPUT_AUTOCOMPLETE) {
			return false;
		}
		switch (kind) {
		case Kind::WORD:
			return token.type != TokenType::STRING_LITERAL && IsWord(token.text);
		case Kind::WORD_OR_QUOTED:
			return token.type != TokenType::STRING_LITERAL &&
			       (IsWord(token.text) || (token.text.size() >= 2 && token.text.front() == '"'));
		case Kind::NAME:
		case Kind::PATH:
		case Kind::NAME_VALUE:
			return DuckdbIdentifier(token, false, literals, mask);
		case Kind::FUNCTION_PATH:
			return DuckdbIdentifier(token, false, literals, mask) ||
			       DuckdbIdentifier(token, false, literals, function_mask);
		case Kind::DOTTED:
			return IsDottedText(token);
		case Kind::LIST_ITEM:
			return token.text != "(" && token.text != ")";
		case Kind::RUN:
			return RunPart(token);
		}
		return false;
	}

	Kind kind;
	optional_ptr<const GrammarLiteralTable> literals;
	keyword_categories_t mask {};
	keyword_categories_t function_mask {};
};

//! A token's text under a rule part (our token rules have no transform: the token is read here)
const TokenParseResult &TokenOf(ParseResult &result) {
	reference<ParseResult> node = result;
	while (node.get().type != ParseResultType::TOKEN) {
		if (node.get().type == ParseResultType::CHOICE) {
			node = node.get().Cast<ChoiceParseResult>().GetResult();
		} else if (node.get().type == ParseResultType::LIST &&
		           node.get().Cast<ListParseResult>().GetChildren().size() == 1) {
			node = node.get().Cast<ListParseResult>().GetChild(0);
		} else {
			throw ParserException("acl admin: a name's token is not where its rule says");
		}
	}
	return node.get().Cast<TokenParseResult>();
}

//! `AclName <- AclNameToken`: one SQL identifier as the compiler's `Ident` read it - a word, or a double-quoted
//! name with `""` for a quote; never empty
string NameOf(ParseResult &result, const char *what) {
	auto &token = TokenOf(result);
	if (token.text.empty() || (token.text[0] != '"' && token.text[0] != '`')) {
		return token.text;
	}
	auto name = UnquoteName(token.text);
	if (name.empty()) {
		throw BinderException("acl admin: an empty quoted identifier - %s cannot be empty", what);
	}
	return name;
}

//! `AclName` naming a catalog, as its key (one identifier: `"Sales Mart"`, `"a.b"`)
string CatalogKeyOf(ParseResult &result) {
	return NamePath::QuotePart(NameOf(result, "a catalog name"));
}

//! `AclNameValue <- StringLiteral / AclDottedToken / Identifier`: a name that is a value (spec 116 §3) as `NameValue`
//! read it - quoted either way, as written, or words joined by `.`
string NameValueOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclNameValueToken" || node.Name() == "AclDottedToken") {
		// the matcher joined the name's tokens, its dots kept
		return TokenOf(node).text;
	}
	QuotedValue entry;
	entry.value = ValueOf(transformer, node, entry.offset);
	entry.what = what;
	data.quoted.push_back(entry);
	return entry.value;
}

//! Where a repetition of tokens (`AclTailToken+`) stands: its first token's start, its last token's end
void RepeatSpan(ParseResult &result, idx_t &start, idx_t &end, const char *what) {
	vector<reference<ParseResult>> parts;
	grammar::Collect(Strip(result), parts);
	if (parts.empty() || !parts.front().get().GetOffset().IsValid() || !parts.back().get().GetOffset().IsValid() ||
	    !parts.back().get().GetLength().IsValid()) {
		throw ParserException("acl admin: %s has no position", what);
	}
	start = parts.front().get().GetOffset().GetIndex();
	end = parts.back().get().GetOffset().GetIndex() + parts.back().get().GetLength().GetIndex();
}

//! A new argument of the call, its index
idx_t AddArg(MgmtParseData &data, Value value = Value(string())) {
	data.args.push_back(std::move(value));
	return data.args.size() - 1;
}

//! `AclParenList <- '(' AclListItem* ')'` into argument `arg`: its text between the parentheses, read once the
//! batch's tokens are known (no argument: neither read nor stored - an alias form keeps no key). Its writer reads it,
//! with duckdb's parser (spec 202)
void ParensInto(ParseResult &result, optional_idx arg, MgmtParseData &data) {
	auto &list = Strip(result).Cast<ListParseResult>();
	auto &open = list.GetChild(0);
	auto &close = list.GetChild(list.GetChildren().size() - 1);
	if (!open.GetOffset().IsValid() || !close.GetOffset().IsValid()) {
		throw ParserException("acl admin: a list has no position");
	}
	if (!arg.IsValid()) {
		return; // an alias form keeps no key: nothing reads it
	}
	MgmtParseData::Span span;
	span.arg = arg.GetIndex();
	span.start = open.GetOffset().GetIndex() + 1;
	span.end = close.GetOffset().GetIndex();
	data.spans.push_back(std::move(span));
}

//! An optional `AclParenList` into argument `arg` (left '' when absent): a parameter or a column list, as written
void OptionalParensInto(ListParseResult &list, idx_t index, idx_t arg, MgmtParseData &data) {
	auto &part = list.Child<OptionalParseResult>(index);
	if (part.HasResult()) {
		ParensInto(part.GetResult(), arg, data);
	}
}

//! `AclList <- AclParenList / AclQuotedValue` into argument `arg`: a list as written, or the legacy quoted string -
//! both to the writer, which reads it with duckdb's parser (spec 202)
void ListInto(PEGTransformer &transformer, ParseResult &result, optional_idx arg, const char *what,
              MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclParenList") {
		ParensInto(node, arg, data);
		return;
	}
	QuotedValue entry;
	entry.value = ValueOf(transformer, node, entry.offset);
	entry.what = what;
	data.quoted.push_back(entry);
	if (!arg.IsValid()) {
		return;
	}
	MgmtParseData::Span span;
	span.arg = arg.GetIndex();
	span.resolved = true;
	span.text = entry.value;
	data.spans.push_back(std::move(span));
}

//! `AclDeclaredList <- AclDeclaredItems / AclParenList / AclQuotedValue` into argument `arg` (spec 158): an object's
//! own column list (COLUMNS of CREATE VIRTUAL TABLE / ADD TABLE / SET COLUMNS, REMAP) is a SELECT list,
//! `AclDeclaredItems <- '(' TargetList ')'` - duckdb's own rule. The list goes as written to the one reader of an
//! object's list, `SplitDeclaredColumns` (duckdb's parser), which the function forms read it with too; the legacy
//! quoted string goes to it as it stands
void DeclaredColumnsInto(PEGTransformer &transformer, ParseResult &result, optional_idx arg, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclParenList") {
		throw BinderException("acl admin: an object's column list is a SELECT list - `name`, `<expression> AS name` or "
		                      "`name: <expression>`, each name an identifier as duckdb reads one");
	}
	if (node.Name() != "AclDeclaredItems") {
		ListInto(transformer, result, arg, "a column list", data);
		return;
	}
	ParensInto(node, arg, data);
}

string AttrNameOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data);
string ValueTextOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data);
vector<reference<ParseResult>> ListEntries(ParseResult &result);

//! `AclClaims <- AclClaimItems / AclParenList / AclQuotedValue` into argument `arg` (spec 150 4d): the claims as the
//! text the admin functions read (`ReadClaims`, spec 195: duckdb's SET list - the quoted form and the function forms):
//! `AclClaimItems <- '(' AclClaimEntry AclClaimMore* ')'`, each `AclClaimItem <- AclAttrName '=' AclValue` - the name
//! as an attribute's (the claim RLS reads), written quoted; the value a word, words joined by `.`, a signed number or
//! quoted, as written, written as a string literal; an empty item none. The quoted form is that text as it stands
void ClaimsInto(PEGTransformer &transformer, ParseResult &result, idx_t arg, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclParenList") {
		throw BinderException("acl admin: a claims list is name = value items - a name one word or quoted "
		                      "(\"custom:tenant\", \"a.b\"), a value a word, words joined by '.', a signed number or "
		                      "quoted ('eu-west')");
	}
	if (node.Name() != "AclClaimItems") {
		// the quoted list as it stands - `ReadClaims` reads it with duckdb's parser, here and at the call
		QuotedValue entry;
		entry.value = ValueOf(transformer, node, entry.offset);
		entry.what = "claims list";
		data.quoted.push_back(entry);
		MgmtParseData::Span span;
		span.arg = arg;
		span.resolved = true;
		span.text = entry.value;
		data.spans.push_back(std::move(span));
		ReadClaims(entry.value); // refused at parse, the batch whole - not at its call, after the calls before it
		return;
	}
	vector<string> entries;
	for (auto &item : ListEntries(node)) {
		auto &claim = item.get().Cast<ListParseResult>();
		auto name = AttrNameOf(transformer, claim.GetChild(0), "a claim", data);
		auto value = ValueTextOf(transformer, claim.GetChild(2), "a claim's value", data);
		entries.push_back(SQLQuotedIdentifier::ToString(name) + " = " + SQLString::ToString(value));
	}
	auto csv = StringUtil::Join(entries, ", ");
	ReadClaims(csv); // what the call will read: a claim named twice refused here, the batch whole
	data.args[arg] = Value(csv);
}

//! `AclBody <- AclTailToken+` into argument `arg`: a body written either way - inline to the end of the statement
//! (what a human writes) or as one quoted string (what a gateway generates), read once the tokens are known
void BodyInto(ParseResult &result, idx_t arg, const char *what, bool expression, MgmtParseData &data) {
	MgmtParseData::Span span;
	span.arg = arg;
	span.body = true;
	RepeatSpan(result, span.start, span.end, "a body");
	span.what = what;
	span.expression = expression;
	data.spans.push_back(std::move(span));
}

//! `AclPath <- AclPathToken`: the path's canonical key (the matcher read it)
string PathOf(ParseResult &result) {
	return TokenOf(result).text;
}

//! A virtual name `<catalog>.<name>`: the catalog's key and the object's (spec 116)
void SplitVirtualName(const string &key, string &vcat, string &vname) {
	if (!NamePath::SplitHeadKey(key, vcat, vname)) {
		throw BinderException("acl admin: \"%s\" must be written as <catalog>.<name>", key);
	}
}

//! `AclPathName <- StringLiteral / AclPathToken` (or AclFunctionPathToken): a path as SQL writes one, or the legacy
//! single-quoted whole path read with the key rules - its canonical key
string PathNameOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclPathToken" || node.Name() == "AclFunctionPathToken") {
		return TokenOf(node).text;
	}
	QuotedValue entry;
	entry.value = ValueOf(transformer, node, entry.offset);
	entry.what = what;
	data.quoted.push_back(entry);
	return NamePath::FromKey(entry.value, what).ToKey();
}

//! An optional `AclComment <- 'COMMENT' AclQuotedValue` at part `index`, '' when absent
string OptionalComment(PEGTransformer &transformer, ListParseResult &list, idx_t index, MgmtParseData &data) {
	auto &part = list.Child<OptionalParseResult>(index);
	if (!part.HasResult()) {
		return string();
	}
	return Quoted(transformer, Strip(part.GetResult()).Cast<ListParseResult>(), 1, "comment", data);
}

// --- the operations of a node (spec 118) ----------------------------------------------------------------------------

// AclKillSession <- 'KILL' 'SESSION' AclQuotedValue - the id is acl_sessions()' / platform.sessions', never a handle
arena_ptr<TransformResultValue> FinalizeKill(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_kill");
	data->args.emplace_back(Quoted(transformer, list, 2, "a session id", *data));
	return MgmtResult(transformer, std::move(data));
}

// AclSessionAuditLevel <- 'SET' 'SESSION' AclQuotedValue 'AUDIT' 'LEVEL' AclLevelWord (spec 118 over spec 069)
arena_ptr<TransformResultValue> FinalizeAuditLevel(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_audit_level");
	data->args.emplace_back(Quoted(transformer, list, 2, "a session id", *data));
	auto level = LevelWord(transformer, list.GetChild(5), "an audit level", *data);
	data->args.emplace_back(level == "default" ? string() : level);
	return MgmtResult(transformer, std::move(data));
}

// AclProfileSession <- 'PROFILE' 'SESSION' AclSessionRef AclLevelWord (spec 074 slice 3): the operator's profile level
// on a session - the caller's own (CURRENT) or another open one by its ops id; OFF clears it
arena_ptr<TransformResultValue> FinalizeProfile(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_profile");
	auto &session = Strip(list.GetChild(2));
	if (KeywordOf(session) == "current") {
		data->current_session = true;
		data->args.emplace_back(string());
	} else {
		data->args.emplace_back(Quoted(transformer, list, 2, "a session id", *data));
	}
	auto word = LevelWord(transformer, list.GetChild(3), "a profile level", *data);
	string level;
	if (word == "on" || word == "all") {
		level = "all";
	} else if (word == "sampled") {
		level = "sampled";
	} else if (word != "off") {
		throw BinderException("acl admin: PROFILE SESSION expects ON, ALL, SAMPLED or OFF, not \"%s\"", word);
	}
	data->args.emplace_back(level);
	return MgmtResult(transformer, std::move(data));
}

// AclNodeOperation <- AclNodeVerb 'NODE' - DRAIN NODE / RESUME NODE (spec 118 over spec 066): this node
arena_ptr<TransformResultValue> FinalizeNode(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	return MgmtResult(transformer, Call(KeywordOf(list.GetChild(0)) == "drain" ? "acl_drain" : "acl_resume"));
}

// AclMigrateCatalog <- 'MIGRATE' 'POLICY' 'CATALOG' Identifier AclSchemaPart? (spec 118 over spec 094)
arena_ptr<TransformResultValue> FinalizeMigrate(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_migrate_catalog");
	data->args.emplace_back(transformer.Transform<string>(Strip(list.GetChild(3))));
	auto &schema = list.Child<OptionalParseResult>(4);
	if (schema.HasResult()) {
		// AclSchemaPart <- '.' Identifier
		data->args.emplace_back(
		    transformer.Transform<string>(Strip(Strip(schema.GetResult()).Cast<ListParseResult>().GetChild(1))));
	}
	return MgmtResult(transformer, std::move(data));
}

// --- roles, administration, mappings, view-as (specs 009, 095, 117, 120) ---------------------------------------------

//! The keyword a rule's optional part holds, '' when absent
string OptionalKeyword(ListParseResult &list, idx_t index) {
	auto &part = list.Child<OptionalParseResult>(index);
	return part.HasResult() ? KeywordOf(part.GetResult()) : string();
}

//! `AclIfExists?` at part `index`: `IF EXISTS` says nothing-to-drop is not an error (spec 010) - "skip", else ''
string DropMode(ListParseResult &list, idx_t index) {
	return OptionalKeyword(list, index) == "if" ? "skip" : "";
}

//! `'CREATE' AclOrReplace? … AclIfNotExists?`: what the statement promises about an existing object (spec 013) -
//! CREATE refuses to overwrite one, OR REPLACE overwrites, IF NOT EXISTS keeps it
string CreateMode(ListParseResult &list, idx_t or_replace, idx_t if_not_exists) {
	string mode = OptionalKeyword(list, or_replace) == "or" ? "replace" : "create";
	if (OptionalKeyword(list, if_not_exists) == "if" && mode == "create") {
		mode = "skip";
	}
	return mode;
}

// AclCreateRole <- 'CREATE' AclOrReplace? 'ROLE' AclIfNotExists? AclName AclRoleClaims?
arena_ptr<TransformResultValue> FinalizeCreateRole(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_define_role");
	auto mode = CreateMode(list, 1, 3);
	data->args.emplace_back(NameOf(list.GetChild(4), "a role name"));
	data->args.emplace_back(string());
	auto &claims = list.Child<OptionalParseResult>(5);
	if (claims.HasResult()) {
		// AclRoleClaims <- 'CLAIMS' AclClaims
		ClaimsInto(transformer, Strip(claims.GetResult()).Cast<ListParseResult>().GetChild(1), 1, *data);
	}
	data->args.emplace_back(mode);
	return MgmtResult(transformer, std::move(data));
}

// AclAlterRoleComment <- 'ALTER' 'ROLE' AclName 'SET' 'COMMENT' AclQuotedValue (spec 120)
arena_ptr<TransformResultValue> FinalizeAlterRoleComment(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_comment_role");
	data->args.emplace_back(NameOf(list.GetChild(2), "a role name"));
	data->args.emplace_back(Quoted(transformer, list, 5, "comment", *data));
	return MgmtResult(transformer, std::move(data));
}

// AclAlterRoleClaims <- 'ALTER' 'ROLE' AclName 'SET' 'CLAIMS' AclClaims
arena_ptr<TransformResultValue> FinalizeAlterRoleClaims(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_role");
	data->args.emplace_back(NameOf(list.GetChild(2), "a role name"));
	data->args.emplace_back(string());
	ClaimsInto(transformer, list.GetChild(5), 1, *data);
	return MgmtResult(transformer, std::move(data));
}

// AclDropRole <- 'DROP' 'ROLE' AclIfExists? AclName - `IF EXISTS` says nothing-to-drop is not an error (spec 010)
arena_ptr<TransformResultValue> FinalizeDropRole(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_role");
	data->args.emplace_back(NameOf(list.GetChild(3), "a role name"));
	data->args.emplace_back(DropMode(list, 2));
	return MgmtResult(transformer, std::move(data));
}

// AclGrantAdmin <- 'GRANT' 'ADMIN' AclWordToken 'TO' 'ROLE' AclName - the GLOBAL scope (a catalog's manage is a
// catalog grant's capability)
arena_ptr<TransformResultValue> FinalizeGrantAdmin(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_grant_admin");
	data->args.emplace_back(NameOf(list.GetChild(5), "a role name"));
	data->args.emplace_back(TokenOf(list.GetChild(2)).text);
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeAdmin <- 'REVOKE' 'ADMIN' 'FROM' 'ROLE' AclName: every administration of the role
arena_ptr<TransformResultValue> FinalizeRevokeAdmin(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_revoke_admin");
	data->args.emplace_back(NameOf(list.GetChild(4), "a role name"));
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeAdminScope <- 'REVOKE' 'ADMIN' AclWordToken 'FROM' 'ROLE' AclName: one bundle (spec 117)
arena_ptr<TransformResultValue> FinalizeRevokeAdminScope(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_revoke_admin");
	data->args.emplace_back(NameOf(list.GetChild(5), "a role name"));
	data->args.emplace_back(TokenOf(list.GetChild(2)).text);
	return MgmtResult(transformer, std::move(data));
}

//! AclMapping <- AclMapKind AclQuotedValue 'FROM' AclMapScope AclNameValue 'TO' 'ROLE' AclName (spec 095)
void MappingInto(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto &list = Strip(result).Cast<ListParseResult>();
	auto is_group = KeywordOf(list.GetChild(0)) == "group";
	auto external = Quoted(transformer, list, 1, "external value", data);
	auto kind = KeywordOf(list.GetChild(3));
	auto scope =
	    NameValueOf(transformer, list.GetChild(4), kind == "client" ? "a client name" : "an issuer name", data);
	auto role = NameOf(list.GetChild(7), "a role name");
	data.args = {Value(kind), Value(scope), Value(is_group ? "group" : "claim-value"), Value(external), Value(role)};
}

// AclMapRole <- 'MAP' AclMapping
arena_ptr<TransformResultValue> FinalizeMapRole(PEGTransformer &transformer, ParseResult &parse_result) {
	auto data = Call("acl_map_role");
	MappingInto(transformer, parse_result.Cast<ListParseResult>().GetChild(1), *data);
	return MgmtResult(transformer, std::move(data));
}

// AclDropMap <- 'DROP' 'MAP' AclMapping
arena_ptr<TransformResultValue> FinalizeDropMap(PEGTransformer &transformer, ParseResult &parse_result) {
	auto data = Call("acl_drop_role_mapping");
	MappingInto(transformer, parse_result.Cast<ListParseResult>().GetChild(2), *data);
	return MgmtResult(transformer, std::move(data));
}

// AclViewAs <- 'SET' 'SESSION' 'VIEW' 'AS' 'ROLE' AclNameValue (spec 120.3): this session, as role r, metadata only
arena_ptr<TransformResultValue> FinalizeViewAs(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_view_as");
	data->args.emplace_back(NameValueOf(transformer, list.GetChild(5), "a role", *data));
	return MgmtResult(transformer, std::move(data));
}

// AclResetViewAs <- 'RESET' 'SESSION' 'VIEW' 'AS': back to the session's own principal
arena_ptr<TransformResultValue> FinalizeResetViewAs(PEGTransformer &transformer, ParseResult &parse_result) {
	auto data = Call("acl_session_view_as");
	data->args.emplace_back(string());
	return MgmtResult(transformer, std::move(data));
}

//! spec 222: `AclTraceTarget <- 'TRACE' / AclQuotedValue 'TRACE'` - the caller's own session (CURRENT), or another open
//! one by its ops id
void TraceTargetInto(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto &target = Strip(result);
	if (target.type != ParseResultType::LIST) { // the keyword alone: `'<id>' TRACE` is a list of two

		data.current_session = true;
		data.args.emplace_back(string());
		return;
	}
	data.args.emplace_back(Quoted(transformer, target.Cast<ListParseResult>(), 0, "a session id", data));
}

// AclSessionTrace <- 'SET' 'SESSION' AclTraceTarget AclTraceFor? (spec 222): a session traced - its statements recorded
// for its principal to read - for FOR <n> MINUTES, the node's default without; AclTraceFor <- 'FOR' AclSignedNumber
// ('MINUTES' / 'MINUTE')
arena_ptr<TransformResultValue> FinalizeSessionTrace(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_trace");
	TraceTargetInto(transformer, list.GetChild(2), *data);
	int64_t minutes = -1; // the node's default
	auto &length = list.Child<OptionalParseResult>(3);
	if (length.HasResult()) {
		auto &clause = Strip(length.GetResult()).Cast<ListParseResult>();
		auto text = ValueTextOf(transformer, clause.GetChild(1), "a number of minutes", *data);
		minutes = 0;
		bool digits = !text.empty() && text.size() <= 9;
		for (auto c : text) {
			digits = digits && c >= '0' && c <= '9';
		}
		if (digits) {
			minutes = std::stoll(text);
		}
		if (!digits || minutes <= 0) {
			throw BinderException("acl admin: SET SESSION TRACE FOR <n> MINUTES takes a whole number of minutes above "
			                      "zero, not \"%s\"",
			                      text);
		}
	}
	data->args.emplace_back(Value::BIGINT(minutes));
	return MgmtResult(transformer, std::move(data));
}

// AclResetSessionTrace <- 'RESET' 'SESSION' AclTraceTarget (spec 222): the session no longer traced; what it recorded
// stays readable
arena_ptr<TransformResultValue> FinalizeResetSessionTrace(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_session_trace");
	TraceTargetInto(transformer, list.GetChild(2), *data);
	data->args.emplace_back(Value::BIGINT(0));
	return MgmtResult(transformer, std::move(data));
}

// --- the virtual catalog's objects (specs 008, 010, 013, 022, 048) -------------------------------------------------

//! The clauses of a repetition at part `index`, each the clause's own result (its keyword says which)
vector<reference<ParseResult>> Clauses(ListParseResult &list, idx_t index) {
	vector<reference<ParseResult>> clauses;
	grammar::Collect(list.GetChild(index), clauses);
	return clauses;
}

//! A clause kind written once: a repeated one (`RLS (tenant = 'x') … RLS ()`) would leave a reader of the statement
//! the first while the last took effect - refused
void ClauseOnce(case_insensitive_set_t &seen, const string &kind, const string &shown = string()) {
	if (!seen.insert(kind).second) {
		auto words = !shown.empty()      ? shown
		             : kind == "primary" ? string("PRIMARY KEY")
		             : kind == "caps"    ? string("CAPS / WITH")
		                                 : StringUtil::Upper(kind);
		throw BinderException("acl admin: %s is written twice - write each clause once", words);
	}
}

//! A clause `'<KEYWORD>' … <value>`'s list (its value the last part)
ListParseResult &ClauseList(ParseResult &clause) {
	return Strip(clause).Cast<ListParseResult>();
}

// AclCreateCatalog <- 'CREATE' AclOrReplace? 'VIRTUAL' 'CATALOG' AclIfNotExists? AclName AclComment?
arena_ptr<TransformResultValue> FinalizeCreateCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_create_catalog");
	data->args.emplace_back(CatalogKeyOf(list.GetChild(5)));
	data->args.emplace_back(OptionalComment(transformer, list, 6, *data));
	data->args.emplace_back(CreateMode(list, 1, 4));
	return MgmtResult(transformer, std::move(data));
}

// AclCreateReference <- 'CREATE' AclOrReplace? 'VIRTUAL' 'REFERENCE' AclIfNotExists? AclPath 'FROM' AclPath 'TO'
//     AclRefTarget AclRefOn? AclRefClause* (spec 022): a declared join path between two objects. An endpoint may be
// written with or without the reference's own catalog in front; TO FUNCTION f(param => col, …) - the parenthesis is
// the argument substitution and ON, when present, the join condition on the function's result
arena_ptr<TransformResultValue> FinalizeCreateReference(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_reference");
	string vcat, name;
	SplitVirtualName(PathOf(list.GetChild(5)), vcat, name);
	auto endpoint = [&vcat](const string &written) {
		return NamePath::KeyUnder(written, vcat) ? written.substr(vcat.size() + 1) : written;
	};
	data->args = {Value(vcat), Value(name), Value(endpoint(PathOf(list.GetChild(7))))};
	auto &target = Strip(list.GetChild(9));
	bool to_function = target.Name() == "AclRefFunction";
	auto to = AddArg(*data);
	AddArg(*data, Value(to_function ? "function" : "relation"));
	auto call_args = AddArg(*data);
	if (to_function) {
		// AclRefFunction <- 'FUNCTION' AclPath AclParenList?
		auto &function = target.Cast<ListParseResult>();
		data->args[to] = Value(endpoint(PathOf(function.GetChild(1))));
		OptionalParensInto(function, 2, call_args, *data);
	} else {
		data->args[to] = Value(endpoint(PathOf(target)));
	}
	auto pairs = AddArg(*data);
	auto expr = AddArg(*data);
	auto &on = list.Child<OptionalParseResult>(10);
	if (on.HasResult()) {
		// AclRefOn <- 'ON' AclRefCondition; AclRefCondition <- AclRefExpression / AclList - a bare list is a list of
		// column pairs, SQL is spelled out, so neither is mistaken for the other
		auto &condition = Strip(Strip(on.GetResult()).Cast<ListParseResult>().GetChild(1));
		if (condition.Name() == "AclRefExpression") {
			data->args[expr] =
			    Value(Quoted(transformer, condition.Cast<ListParseResult>(), 1, "a join expression", *data));
		} else {
			ListInto(transformer, condition, pairs, "column pairs", *data);
		}
	} else if (!to_function) {
		throw BinderException("acl admin: a reference between objects needs an ON condition");
	}
	string cardinality, join_method, comment;
	bool optional = false;
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 11)) {
		auto keyword = KeywordOf(clause);
		ClauseOnce(seen, keyword);
		if (keyword == "optional") {
			optional = true;
		} else if (keyword == "comment") {
			comment = Quoted(transformer, ClauseList(clause), 1, "comment", *data);
		} else if (keyword == "cardinality") {
			cardinality = TokenOf(ClauseList(clause).GetChild(1)).text;
		} else {
			join_method = TokenOf(ClauseList(clause).GetChild(1)).text;
		}
	}
	data->args.emplace_back(cardinality);
	data->args.emplace_back(optional ? "true" : "false");
	data->args.emplace_back(join_method);
	data->args.emplace_back(comment);
	data->args.emplace_back(CreateMode(list, 1, 4));
	return MgmtResult(transformer, std::move(data));
}

// AclCreateSchema <- 'CREATE' AclOrReplace? 'VIRTUAL' 'SCHEMA' AclIfNotExists? AclPath AclSchemaSource AclPathName
//     AclComment? - AS <phys>: the live alias, resolved through; FROM <phys>: the expansion, one record per object now
arena_ptr<TransformResultValue> FinalizeCreateSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool expand = KeywordOf(list.GetChild(6)) == "from";
	auto data = Call(expand ? "acl_expand_schema" : "acl_add_schema_alias");
	string vcat, path;
	SplitVirtualName(PathOf(list.GetChild(5)), vcat, path);
	data->args = {Value(vcat), Value(path),
	              Value(PathNameOf(transformer, list.GetChild(7), "a physical schema path", *data))};
	data->args.emplace_back(OptionalComment(transformer, list, 8, *data));
	data->args.emplace_back(CreateMode(list, 1, 4));
	return MgmtResult(transformer, std::move(data));
}

// AclCreateView <- 'CREATE' AclOrReplace? 'VIRTUAL' 'VIEW' AclIfNotExists? AclPath AclParenList? AclViewClause* 'AS'
//     AclBody - a declared column list is the truth and spares the write-time probe; a body runs to the end of the
// statement, so a clause comes before AS
arena_ptr<TransformResultValue> FinalizeCreateView(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_view");
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(5)), vcat, vname);
	data->args = {Value(vcat), Value(vname)};
	BodyInto(list.GetChild(9), AddArg(*data), "view SQL", false, *data);
	OptionalParensInto(list, 6, AddArg(*data), *data);
	auto comment = AddArg(*data);
	data->args.emplace_back(CreateMode(list, 1, 4));
	auto pk = AddArg(*data);
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 7)) {
		ClauseOnce(seen, KeywordOf(clause));
		if (KeywordOf(clause) == "comment") {
			data->args[comment] = Value(Quoted(transformer, ClauseList(clause), 1, "comment", *data));
		} else {
			// AclPrimaryKey <- 'PRIMARY' 'KEY' AclList
			ListInto(transformer, ClauseList(clause).GetChild(2), pk, "key columns", *data);
		}
	}
	return MgmtResult(transformer, std::move(data));
}

//! `AclReturns <- 'RETURNS' AclReturnType` (AclReturnType <- AclReturnsTable / AclWordToken) into argument `arg`: a
//! scalar's one type word, a table function's column list (TABLE before it optional) - judged also where it is not
//! kept (no argument: an alias)
void ReturnsInto(ListParseResult &list, idx_t index, bool scalar, optional_idx arg, MgmtParseData &data) {
	auto &part = list.Child<OptionalParseResult>(index);
	if (!part.HasResult()) {
		return;
	}
	auto &type = Strip(Strip(part.GetResult()).Cast<ListParseResult>().GetChild(1));
	bool table = type.Name() == "AclReturnsTable";
	if (scalar) {
		if (table) {
			throw BinderException("acl admin: a scalar RETURNS one type");
		}
		if (arg.IsValid()) {
			data.args[arg.GetIndex()] = Value(TokenOf(type).text);
		}
		return;
	}
	// AclReturnsTable <- 'TABLE'? AclParenList
	vector<reference<ParseResult>> items;
	if (table) {
		grammar::Collect(Strip(type.Cast<ListParseResult>().GetChild(1)).Cast<ListParseResult>().GetChild(1), items);
	}
	if (items.empty()) {
		throw BinderException("acl admin: RETURNS TABLE needs a column list");
	}
	ParensInto(type.Cast<ListParseResult>().GetChild(1), arg, data);
}

// AclCreateFunction <- 'CREATE' AclOrReplace? 'VIRTUAL' AclFunctionKind AclIfNotExists? AclPath AclParenList?
//     AclReturns? AclPrimaryKey? AclComment? AclFunctionDefinition - SCALAR | TABLE FUNCTION, AS <body> or ALIAS OF
// <function> (an alias has no body, so its comment may also come last)
arena_ptr<TransformResultValue> FinalizeCreateFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool scalar = KeywordOf(list.GetChild(3)) == "scalar";
	auto data = make_uniq<MgmtParseData>();
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(5)), vcat, vname);
	auto &pk = list.Child<OptionalParseResult>(8);
	if (scalar && pk.HasResult()) {
		throw BinderException("acl admin: a scalar has no PRIMARY KEY - its result is one value");
	}
	auto comment = OptionalComment(transformer, list, 9, *data);
	auto &definition = Strip(list.GetChild(10)).Cast<ListParseResult>();
	auto mode = CreateMode(list, 1, 4);
	if (KeywordOf(definition.GetChild(0)) == "alias") {
		// AclAliasOf <- 'ALIAS' 'OF' AclFunctionPathName AclComment? - an alias keeps no parameters, result or key, so
		// what is written for them is neither read nor stored (spec 202's follow-up)
		ReturnsInto(list, 7, scalar, optional_idx(), *data);
		if (pk.HasResult()) {
			ListInto(transformer, Strip(pk.GetResult()).Cast<ListParseResult>().GetChild(2), optional_idx(),
			         "key columns", *data);
		}
		data->function = scalar ? "acl_add_scalar_alias" : "acl_add_table_function_alias";
		auto target = PathNameOf(transformer, definition.GetChild(2), "a target function", *data);
		if (definition.Child<OptionalParseResult>(3).HasResult()) {
			comment = OptionalComment(transformer, definition, 3, *data);
		}
		data->args = {Value(vcat), Value(vname), Value(target), Value(""), Value(""), Value(comment), Value(mode)};
		return MgmtResult(transformer, std::move(data));
	}
	// AclAsBody <- 'AS' AclBody
	data->function = scalar ? "acl_add_scalar" : "acl_add_table_function";
	data->args = {Value(vcat), Value(vname)};
	BodyInto(definition.GetChild(1), AddArg(*data), scalar ? "expression template" : "SQL template", scalar, *data);
	OptionalParensInto(list, 6, AddArg(*data), *data);
	ReturnsInto(list, 7, scalar, AddArg(*data), *data);
	data->args.emplace_back(comment);
	data->args.emplace_back(mode);
	if (!scalar) {
		// a key describes the result (spec 048); a scalar result has no key to declare
		auto key = AddArg(*data);
		if (pk.HasResult()) {
			ListInto(transformer, Strip(pk.GetResult()).Cast<ListParseResult>().GetChild(2), key, "key columns", *data);
		}
	}
	return MgmtResult(transformer, std::move(data));
}

// AclCreateTable <- 'CREATE' AclOrReplace? 'VIRTUAL' 'TABLE' AclIfNotExists? AclPath 'AS' AclPathName
//     AclTableClause* - COLUMNS, RLS, PRIMARY KEY (declared, never enforced: spec 048), COMMENT, in any order
arena_ptr<TransformResultValue> FinalizeCreateTable(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_relation");
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(5)), vcat, vname);
	data->args = {Value(vcat), Value(vname),
	              Value(PathNameOf(transformer, list.GetChild(7), "a physical table path", *data))};
	auto columns = AddArg(*data);
	auto rls = AddArg(*data);
	auto comment = AddArg(*data);
	data->args.emplace_back(CreateMode(list, 1, 4));
	auto pk = AddArg(*data);
	// spec 172: both always passed ('' = none), so a CREATE OR REPLACE states what the object computes
	auto on_insert = AddArg(*data);
	auto on_update = AddArg(*data);
	data->args[on_insert] = Value("");
	data->args[on_update] = Value("");
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 8)) {
		auto keyword = KeywordOf(clause);
		auto &value = ClauseList(clause);
		if (keyword == "on") {
			// AclOnWriteClause <- 'ON' AclWriteVerb 'SET' AclList
			auto verb = KeywordOf(value.GetChild(1));
			ClauseOnce(seen, "on " + verb);
			ListInto(transformer, value.GetChild(3), verb == "insert" ? on_insert : on_update,
			         verb == "insert" ? "ON INSERT" : "ON UPDATE", *data);
			continue;
		}
		ClauseOnce(seen, keyword);
		if (keyword == "columns") {
			DeclaredColumnsInto(transformer, value.GetChild(1), columns, *data);
		} else if (keyword == "rls") {
			ListInto(transformer, value.GetChild(1), rls, "RLS predicate", *data);
		} else if (keyword == "primary") {
			ListInto(transformer, value.GetChild(2), pk, "key columns", *data);
		} else {
			data->args[comment] = Value(Quoted(transformer, value, 1, "comment", *data));
		}
	}
	return MgmtResult(transformer, std::move(data));
}

// AclAddView <- 'ADD' 'VIEW' AclPath AclParenList? 'AS' AclBody - the spec-008 spelling of CREATE VIRTUAL VIEW, kept
// (a gateway generates the ADD forms, and every existing script uses them)
arena_ptr<TransformResultValue> FinalizeAddView(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_view");
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, vname);
	data->args = {Value(vcat), Value(vname)};
	BodyInto(list.GetChild(5), AddArg(*data), "view SQL", false, *data);
	OptionalParensInto(list, 3, AddArg(*data), *data);
	return MgmtResult(transformer, std::move(data));
}

// AclAddSchema <- 'ADD' 'SCHEMA' AclPath 'AS' AclPath - the physical schema first, the alias after AS
arena_ptr<TransformResultValue> FinalizeAddSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_schema_alias");
	string vcat, alias;
	SplitVirtualName(PathOf(list.GetChild(4)), vcat, alias);
	data->args = {Value(vcat), Value(alias),
	              Value(PathNameOf(transformer, list.GetChild(2), "a physical schema path", *data))};
	return MgmtResult(transformer, std::move(data));
}

// AclAddFunction <- 'ADD' AclFunctionKind AclPath AclParenList? AclReturns? AclAddDefinition - MACRO <body> or
// ALIAS [OF] <function> (the older ALIAS <fn> and ALIAS OF <fn> are the same thing)
arena_ptr<TransformResultValue> FinalizeAddFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool scalar = KeywordOf(list.GetChild(1)) == "scalar";
	auto data = make_uniq<MgmtParseData>();
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, vname);
	data->args = {Value(vcat), Value(vname)};
	auto &definition = Strip(list.GetChild(5)).Cast<ListParseResult>();
	if (KeywordOf(definition.GetChild(0)) == "alias") {
		// AclAddAlias <- 'ALIAS' 'OF'? AclFunctionPathName - the result is judged, not kept
		ReturnsInto(list, 4, scalar, optional_idx(), *data);
		data->function = scalar ? "acl_add_scalar_alias" : "acl_add_table_function_alias";
		data->args.emplace_back(PathNameOf(transformer, definition.GetChild(2), "a target function", *data));
		return MgmtResult(transformer, std::move(data));
	}
	// AclAddMacro <- 'MACRO' AclBody
	data->function = scalar ? "acl_add_scalar" : "acl_add_table_function";
	BodyInto(definition.GetChild(1), AddArg(*data), scalar ? "expression template" : "SQL template", scalar, *data);
	OptionalParensInto(list, 3, AddArg(*data), *data);
	ReturnsInto(list, 4, scalar, AddArg(*data), *data);
	return MgmtResult(transformer, std::move(data));
}

// AclAddTable <- 'ADD' 'TABLE' AclPath 'AS' AclPath AclColumnsClause? AclRlsClause? - the physical table first
arena_ptr<TransformResultValue> FinalizeAddTable(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_add_relation");
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(4)), vcat, vname);
	data->args = {Value(vcat), Value(vname),
	              Value(PathNameOf(transformer, list.GetChild(2), "a physical table path", *data))};
	auto columns = AddArg(*data);
	auto rls = AddArg(*data);
	auto &columns_part = list.Child<OptionalParseResult>(5);
	if (columns_part.HasResult()) {
		DeclaredColumnsInto(transformer, ClauseList(columns_part.GetResult()).GetChild(1), columns, *data);
	}
	auto &rls_part = list.Child<OptionalParseResult>(6);
	if (rls_part.HasResult()) {
		ListInto(transformer, ClauseList(rls_part.GetResult()).GetChild(1), rls, "RLS predicate", *data);
	}
	return MgmtResult(transformer, std::move(data));
}

// --- the objects changed and dropped (specs 010, 039, 048, 099, 120) -----------------------------------------------

//! A virtual name `<catalog>.<name>` at part `index` of a rule, into the call's first two arguments
void VirtualNameArgs(ListParseResult &list, idx_t index, MgmtParseData &data) {
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(index)), vcat, vname);
	data.args = {Value(vcat), Value(vname)};
}

// AclAlterReference <- 'ALTER' 'VIRTUAL' 'REFERENCE' AclPath 'SET' AclReferenceSet (spec 120) - AclReferenceSet <-
//     AclComment / AclRefCardinality / AclRefOptionalSet: one property, the rest kept
arena_ptr<TransformResultValue> FinalizeAlterReference(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_reference");
	VirtualNameArgs(list, 3, *data);
	auto &change = ClauseList(list.GetChild(5));
	auto field = KeywordOf(change);
	data->args.emplace_back(field);
	data->args.emplace_back(field == "comment" ? Quoted(transformer, change, 1, "comment", *data)
	                                           : TokenOf(change.GetChild(1)).text);
	return MgmtResult(transformer, std::move(data));
}

// AclAlterCatalog <- 'ALTER' 'VIRTUAL' 'CATALOG' AclName 'SET' AclComment
arena_ptr<TransformResultValue> FinalizeAlterCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_catalog");
	data->args.emplace_back(CatalogKeyOf(list.GetChild(3)));
	data->args.emplace_back(Quoted(transformer, ClauseList(list.GetChild(5)), 1, "comment", *data));
	return MgmtResult(transformer, std::move(data));
}

//! An object's change (`AclDropKey`, `AclSetKey`, `AclSetTypes`, `AclSetColumns`, `AclSetRls`, `AclSetPhys`,
//! `AclSetBody`, `AclSetMacro`, `AclSetAlias`) into the call it compiles to; `key_kind` is what a key is declared on
//! ("relation" or "table" - a table function's result), '' where none may be
void ObjectChangeInto(PEGTransformer &transformer, ParseResult &result, const char *key_kind, const char *function_kind,
                      MgmtParseData &data) {
	auto &change = Strip(result);
	auto name = change.Name();
	auto &parts = change.Cast<ListParseResult>();
	if (name == "AclDropKey" || name == "AclSetKey") {
		// spec 048: declared, never enforced; a scalar's result is one value
		if (!*key_kind) {
			throw BinderException("acl admin: a scalar has no PRIMARY KEY - its result is one value");
		}
		data.function = "acl_set_key";
		data.args.emplace_back(key_kind);
		auto key = AddArg(data);
		if (name == "AclSetKey") {
			// AclSetKey <- 'SET' AclPrimaryKey; AclPrimaryKey <- 'PRIMARY' 'KEY' AclList
			ListInto(transformer, ClauseList(parts.GetChild(1)).GetChild(2), key, "key columns", data);
		}
		return;
	}
	if (name == "AclSetMacro" || name == "AclSetAlias") {
		// AclSetMacro <- 'SET' 'MACRO' AclBody; AclSetAlias <- 'SET' 'ALIAS' 'OF'? AclFunctionPathName
		data.function = "acl_alter_function";
		data.args.emplace_back(function_kind);
		bool macro = name == "AclSetMacro";
		data.args.emplace_back(macro ? "macro" : "alias");
		if (macro) {
			BodyInto(parts.GetChild(2), AddArg(data), "definition", StringUtil::CIEquals(function_kind, "scalar"),
			         data);
		} else {
			data.args.emplace_back(PathNameOf(transformer, parts.GetChild(3), "a target function", data));
		}
		return;
	}
	data.function = "acl_alter_relation";
	if (name == "AclSetBody") {
		// AclSetBody <- 'SET' 'AS' AclBody
		data.args.emplace_back("view");
		BodyInto(parts.GetChild(2), AddArg(data), "view SQL", false, data);
	} else if (name == "AclSetPhys") {
		// AclSetPhys <- 'SET' 'PHYS' AclPathName
		data.args.emplace_back("phys");
		data.args.emplace_back(PathNameOf(transformer, parts.GetChild(2), "a physical table path", data));
	} else if (name == "AclSetTypes") {
		// AclSetTypes <- 'SET' 'TYPES' AclList (spec 099: aliases = base|keep|default, enums = ...)
		data.args.emplace_back("types");
		ListInto(transformer, parts.GetChild(2), AddArg(data), "types list", data);
	} else if (name == "AclSetColumns") {
		// AclSetColumns <- 'SET' AclColumnsClause
		data.args.emplace_back("columns");
		DeclaredColumnsInto(transformer, ClauseList(parts.GetChild(1)).GetChild(1), AddArg(data), data);
	} else if (name == "AclSetRls") {
		// AclSetRls <- 'SET' AclRlsClause
		data.args.emplace_back("rls");
		ListInto(transformer, ClauseList(parts.GetChild(1)).GetChild(1), AddArg(data), "RLS predicate", data);
	} else if (name == "AclSetOnWrite") {
		// AclSetOnWrite <- 'SET' 'ON' AclWriteVerb AclList (spec 172)
		auto verb = KeywordOf(parts.GetChild(2));
		data.args.emplace_back("on_" + verb);
		ListInto(transformer, parts.GetChild(3), AddArg(data), verb == "insert" ? "ON INSERT" : "ON UPDATE", data);
	} else if (name == "AclDropOnWrite") {
		// AclDropOnWrite <- 'DROP' 'ON' AclWriteVerb
		data.args.emplace_back("on_" + KeywordOf(parts.GetChild(2)));
		data.args.emplace_back("");
	} else {
		throw ParserException("acl admin: an object change no rule names");
	}
}

// AclAlterView <- 'ALTER' 'VIRTUAL' 'VIEW' AclPath AclViewChange - SET AS <sql> | SET|DROP PRIMARY KEY | SET TYPES;
// AclAlterTable <- 'ALTER' 'VIRTUAL' 'TABLE' AclPath AclTableChange - SET PHYS | COLUMNS | RLS | TYPES, SET|DROP
// PRIMARY KEY
arena_ptr<TransformResultValue> FinalizeAlterRelation(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = make_uniq<MgmtParseData>();
	VirtualNameArgs(list, 3, *data);
	ObjectChangeInto(transformer, list.GetChild(4), "relation", "", *data);
	return MgmtResult(transformer, std::move(data));
}

// AclAlterFunction <- 'ALTER' 'VIRTUAL' AclFunctionKind AclPath AclFunctionChange - SET MACRO <body> | SET ALIAS
// [OF] <function>, a table function's SET|DROP PRIMARY KEY
arena_ptr<TransformResultValue> FinalizeAlterFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool scalar = KeywordOf(list.GetChild(2)) == "scalar";
	auto data = make_uniq<MgmtParseData>();
	VirtualNameArgs(list, 3, *data);
	ObjectChangeInto(transformer, list.GetChild(4), scalar ? "" : "table", scalar ? "scalar" : "table", *data);
	return MgmtResult(transformer, std::move(data));
}

// AclAlterSchema <- 'ALTER' 'VIRTUAL' 'SCHEMA' AclPath AclSchemaChange - REFRESH [PRUNE] (re-expand from the
// source) | SET PHYS <path> (re-point the live alias)
arena_ptr<TransformResultValue> FinalizeAlterSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = make_uniq<MgmtParseData>();
	VirtualNameArgs(list, 3, *data);
	auto &change = Strip(list.GetChild(4));
	if (change.Name() == "AclSetSchemaPhys") {
		// AclSetSchemaPhys <- 'SET' 'PHYS' AclPathName
		data->function = "acl_alter_schema_alias";
		data->args.emplace_back(
		    PathNameOf(transformer, change.Cast<ListParseResult>().GetChild(2), "a physical schema path", *data));
	} else {
		// AclRefresh <- 'REFRESH' AclPrune?
		data->function = "acl_refresh_schema_objects";
		data->args.emplace_back(Value::BOOLEAN(OptionalKeyword(change.Cast<ListParseResult>(), 1) == "prune"));
	}
	return MgmtResult(transformer, std::move(data));
}

// AclCommentReference <- 'COMMENT' 'ON' 'VIRTUAL' 'REFERENCE' AclPath 'IS' AclQuotedValue (spec 120)
arena_ptr<TransformResultValue> FinalizeCommentReference(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_reference");
	VirtualNameArgs(list, 4, *data);
	data->args.emplace_back("comment");
	data->args.emplace_back(Quoted(transformer, list, 6, "comment", *data));
	return MgmtResult(transformer, std::move(data));
}

// AclCommentObject <- 'COMMENT' 'ON' 'VIRTUAL' AclCommentKind AclPath AclCommentColumn? 'IS' AclQuotedValue -
// an object's comment, or one of its columns' (AclCommentColumn <- 'COLUMN' AclName)
arena_ptr<TransformResultValue> FinalizeCommentObject(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_comment");
	VirtualNameArgs(list, 4, *data);
	auto &kind = Strip(list.GetChild(3));
	auto keyword = KeywordOf(kind);
	data->args.emplace_back(kind.Name() == "AclTableFunctionKind"
	                            ? "table"
	                            : (keyword == "schema" || keyword == "scalar" ? keyword : string("relation")));
	auto &column = list.Child<OptionalParseResult>(5);
	data->args.emplace_back(column.HasResult() ? NameOf(ClauseList(column.GetResult()).GetChild(1), "a column name")
	                                           : string());
	data->args.emplace_back(Quoted(transformer, list, 7, "comment", *data));
	return MgmtResult(transformer, std::move(data));
}

// AclCheckCatalog <- 'CHECK' 'VIRTUAL' 'CATALOG' AclName (spec 039): what no longer holds against the source, one row
// each - a table function, read in FROM
arena_ptr<TransformResultValue> FinalizeCheckCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_check_catalog");
	data->table_call = true;
	data->args.emplace_back(CatalogKeyOf(list.GetChild(3)));
	return MgmtResult(transformer, std::move(data));
}

// AclLoadPolicy <- 'LOAD' 'POLICY' AclLoadSource / AclCheckLoad <- 'CHECK' 'POLICY' 'LOAD' AclLoadSource (spec 234),
// where AclLoadSource <- AclLoadQuery / AclQuotedValue and AclLoadQuery <- 'FROM' AclParenList: the document itself, or
// the query that answers its entries - arguments (document, query) of a table function
void LoadSourceInto(PEGTransformer &transformer, ParseResult &source, MgmtParseData &data) {
	auto &node = Strip(source);
	if (node.Name() == "AclLoadQuery") {
		ParensInto(node.Cast<ListParseResult>().GetChild(1), 1, data);
	} else {
		data.args[0] = Value(QuotedOf(transformer, node, "a policy document", data));
	}
}

arena_ptr<TransformResultValue> LoadPolicyCall(PEGTransformer &transformer, ParseResult &source, const char *function) {
	auto data = Call(function);
	data->table_call = true;
	data->args = {Value(""), Value("")};
	LoadSourceInto(transformer, source, *data);
	return MgmtResult(transformer, std::move(data));
}

arena_ptr<TransformResultValue> FinalizeLoadPolicy(PEGTransformer &transformer, ParseResult &parse_result) {
	return LoadPolicyCall(transformer, parse_result.Cast<ListParseResult>().GetChild(2), "acl_load_policy");
}

// AclRestorePolicy <- 'RESTORE' 'POLICY' AclLoadSource (spec 239): a backup's lines
arena_ptr<TransformResultValue> FinalizeRestorePolicy(PEGTransformer &transformer, ParseResult &parse_result) {
	return LoadPolicyCall(transformer, parse_result.Cast<ListParseResult>().GetChild(2), "acl_restore_policy");
}

// AclBackupPolicy <- 'BACKUP' 'POLICY'
arena_ptr<TransformResultValue> FinalizeBackupPolicy(PEGTransformer &transformer, ParseResult &) {
	auto data = Call("acl_backup_policy");
	data->table_call = true;
	return MgmtResult(transformer, std::move(data));
}

arena_ptr<TransformResultValue> FinalizeCheckLoad(PEGTransformer &transformer, ParseResult &parse_result) {
	return LoadPolicyCall(transformer, parse_result.Cast<ListParseResult>().GetChild(3), "acl_check_policy_load");
}

// --- policy as code (spec 239): the sets of files
// ---------------------------------------------------------------------

//! `AclSetParts <- 'CONTAINS' AclCapsList` and `AclSetWithin <- 'IN' '(' AclSetPlace AclSetPlaceMore* ')'` (AclSetPlace
//! <- ('CATALOG' / 'SCHEMA') AclPath) as JSON arrays: the parts a set may hold, the catalogs and schemas it lies in
string SetPartsJson(ParseResult &result) {
	string out;
	for (auto &part : ListEntries(Strip(result).Cast<ListParseResult>().GetChild(1))) {
		out += (out.empty() ? "" : ",") + JsonQuote(StringUtil::Lower(NameOf(part, "a part of a policy")));
	}
	return "[" + out + "]";
}
string SetWithinJson(ListParseResult &list, idx_t index) {
	auto &within = list.Child<OptionalParseResult>(index);
	if (!within.HasResult()) {
		return string();
	}
	auto &part = Strip(within.GetResult()).Cast<ListParseResult>();
	vector<reference<ParseResult>> places {part.GetChild(2)};
	vector<reference<ParseResult>> more;
	grammar::Collect(part.GetChild(3), more);
	for (auto &next : more) {
		places.push_back(next.get().Cast<ListParseResult>().GetChild(1));
	}
	string out;
	for (auto &place : places) {
		auto &named = Strip(place.get()).Cast<ListParseResult>();
		bool schema = KeywordOf(named.GetChild(0)) == "schema";
		auto path = PathOf(named.GetChild(1));
		string catalog, rest;
		if (schema != NamePath::SplitHeadKey(path, catalog, rest)) {
			throw BinderException(
			    "acl admin: a policy set lies IN (CATALOG <catalog>, SCHEMA <catalog>.<schema>, ...)");
		}
		out += (out.empty() ? "" : ",") + JsonQuote(path);
	}
	return "[" + out + "]";
}

// AclCreatePolicySet <- 'CREATE' 'POLICY' 'SET' AclIfNotExists? AclName AclSetParts AclSetWithin? AclComment?
arena_ptr<TransformResultValue> FinalizeCreatePolicySet(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_create_policy_set");
	data->args = {Value(NameOf(list.GetChild(4), "a set's name")), Value(SetPartsJson(list.GetChild(5))),
	              Value(SetWithinJson(list, 6)), Value(OptionalComment(transformer, list, 7, *data)),
	              Value(DropMode(list, 3))};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterPolicySet <- 'ALTER' 'POLICY' 'SET' AclName AclSetChange; AclSetChange <- AclSetSetParts /
// AclSetSetRepository / AclSetDropRepository / AclSetSetComment
arena_ptr<TransformResultValue> FinalizeAlterPolicySet(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_policy_set");
	auto &change = Strip(list.GetChild(4));
	auto &parts = change.Cast<ListParseResult>();
	data->args = {Value(NameOf(list.GetChild(3), "a set's name")), Value("repository"), Value(string()),
	              Value(string())};
	if (change.Name() == "AclSetSetParts") {
		data->args[1] = Value("contains");
		data->args[2] = Value(SetPartsJson(parts.GetChild(1)));
		data->args[3] = Value(SetWithinJson(parts, 2));
	} else if (change.Name() == "AclSetSetRepository") {
		data->args[2] = Value(Quoted(transformer, parts, 2, "a repository's name", *data));
	} else if (change.Name() == "AclSetSetComment") {
		data->args[1] = Value("comment");
		data->args[2] =
		    Value(Quoted(transformer, Strip(parts.GetChild(1)).Cast<ListParseResult>(), 1, "comment", *data));
	}
	return MgmtResult(transformer, std::move(data));
}

// AclDropPolicySet <- 'DROP' 'POLICY' 'SET' AclIfExists? AclName - forgets the set, keeps what it wrote
arena_ptr<TransformResultValue> FinalizeDropPolicySet(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_policy_set");
	data->args = {Value(NameOf(list.GetChild(4), "a set's name")), Value(DropMode(list, 3))};
	return MgmtResult(transformer, std::move(data));
}

// AclPlanPolicySet <- 'PLAN' 'POLICY' 'SET' AclName AclSetSource AclSetRepository? / AclSyncPolicySet <- 'SYNC'
// 'POLICY' 'SET' AclName AclSetSource AclSetRepository? AclSetPlan?, where AclSetSource <- AclSetEmpty / AclLoadSource:
// the files, or that there are none - (document, query, set, repository, plan, empty) of a table function
arena_ptr<TransformResultValue> FinalizeSyncPolicySet(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool sync = KeywordOf(list.GetChild(0)) == "sync";
	auto &source = Strip(list.GetChild(4));
	bool empty = source.Name() == "AclSetEmpty" || source.type == ParseResultType::KEYWORD;
	auto name = NameOf(list.GetChild(3), "a set's name");
	auto data = Call(sync ? "acl_sync_policy_set" : "acl_plan_policy_set");
	data->table_call = true;
	data->args = {Value(""), Value(""), Value(name), Value(""), Value(""), Value(empty ? "true" : "")};
	if (!empty) {
		LoadSourceInto(transformer, source, *data);
	}
	auto option = [&](idx_t index, idx_t at, const char *what) {
		auto &part = list.Child<OptionalParseResult>(index);
		if (part.HasResult()) {
			data->args[at] =
			    Value(Quoted(transformer, Strip(part.GetResult()).Cast<ListParseResult>(), 1, what, *data));
		}
	};
	option(5, 3, "a repository's name");
	if (sync) {
		option(6, 4, "a plan's id");
	}
	return MgmtResult(transformer, std::move(data));
}

// AclPlanPolicySets <- 'PLAN' 'POLICY' 'SETS' AclLoadSource AclSetRepository? / AclSyncPolicySets <- 'SYNC' 'POLICY'
// 'SETS' AclLoadSource AclSetRepository? AclSetPlan?: each entry says its set - (document, query, repository, plan)
arena_ptr<TransformResultValue> FinalizeSyncPolicySets(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool sync = KeywordOf(list.GetChild(0)) == "sync";
	auto data = Call(sync ? "acl_sync_policy_sets" : "acl_plan_policy_sets");
	data->table_call = true;
	data->args = {Value(""), Value(""), Value(""), Value("")};
	LoadSourceInto(transformer, Strip(list.GetChild(3)), *data);
	for (idx_t option = 0; option < (sync ? 2 : 1); option++) {
		auto &part = list.Child<OptionalParseResult>(4 + option);
		if (part.HasResult()) {
			data->args[2 + option] = Value(Quoted(transformer, Strip(part.GetResult()).Cast<ListParseResult>(), 1,
			                                      option ? "a plan's id" : "a repository's name", *data));
		}
	}
	return MgmtResult(transformer, std::move(data));
}

// AclExportPolicy <- 'EXPORT' 'POLICY' AclExportOf? AclExportAsSql?, where AclExportOf <- ('SET' / 'CATALOG') AclName:
// (set, catalog, form) of a table function
arena_ptr<TransformResultValue> FinalizeExportPolicy(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_export_policy");
	data->table_call = true;
	data->args = {Value(""), Value(""), Value(list.Child<OptionalParseResult>(3).HasResult() ? "sql" : "json")};
	auto &of = list.Child<OptionalParseResult>(2);
	if (of.HasResult()) {
		auto &part = Strip(of.GetResult()).Cast<ListParseResult>();
		bool set = KeywordOf(part.GetChild(0)) == "set";
		data->args[set ? 0 : 1] =
		    Value(set ? NameOf(part.GetChild(1), "a set's name") : CatalogKeyOf(part.GetChild(1)));
	}
	return MgmtResult(transformer, std::move(data));
}

// AclGrantPolicySet <- 'GRANT' AclSetRight 'ON' 'POLICY' 'SET' AclName 'TO' 'ROLE' AclName / AclRevokePolicySet <-
// 'REVOKE' AclSetRight 'ON' 'POLICY' 'SET' AclName 'FROM' 'ROLE' AclName; AclSetRight <- 'PLAN' / 'SYNC'
arena_ptr<TransformResultValue> FinalizePolicySetRight(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call(KeywordOf(list.GetChild(0)) == "grant" ? "acl_grant_policy_set" : "acl_revoke_policy_set");
	data->args = {Value(NameOf(list.GetChild(8), "a role name")), Value(KeywordOf(list.GetChild(1))),
	              Value(NameOf(list.GetChild(5), "a set's name"))};
	return MgmtResult(transformer, std::move(data));
}

// AclRepairTable <- 'REPAIR' 'VIRTUAL' 'TABLE' AclPath AclRepairAction (spec 039) - REMAP (v = expr, ...) | DROP
// MISSING COLUMNS [AND MASKS]
arena_ptr<TransformResultValue> FinalizeRepairTable(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_repair_relation");
	VirtualNameArgs(list, 3, *data);
	auto &action = Strip(list.GetChild(4)).Cast<ListParseResult>();
	if (KeywordOf(action) == "remap") {
		// AclRemap <- 'REMAP' AclDeclaredList
		data->args.emplace_back("remap");
		DeclaredColumnsInto(transformer, action.GetChild(1), AddArg(*data), *data);
	} else {
		// AclDropMissing <- 'DROP' 'MISSING' 'COLUMNS' AclAndMasks?
		data->args.emplace_back(action.Child<OptionalParseResult>(3).HasResult() ? "drop_missing_and_masks"
		                                                                         : "drop_missing");
	}
	return MgmtResult(transformer, std::move(data));
}

// AclAnalyzeCatalog <- 'ANALYZE' 'VIRTUAL' 'CATALOG' AclName - re-derive every stored schema of the catalog
arena_ptr<TransformResultValue> FinalizeAnalyzeCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_refresh_schema");
	data->args = {Value(CatalogKeyOf(list.GetChild(3))), Value("")};
	return MgmtResult(transformer, std::move(data));
}

// AclAnalyzeObject <- 'ANALYZE' 'VIRTUAL' AclAnalyzeTarget - one object's (AclAnalyzeTarget <- AclAnalyzeFunctionTarget
// / AclAnalyzeKindTarget / AclPath: the path last, a kind before it or none)
arena_ptr<TransformResultValue> FinalizeAnalyzeObject(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_refresh_schema");
	auto &target = Strip(list.GetChild(2));
	auto &path = target.type == ParseResultType::LIST ? target.Cast<ListParseResult>().GetChild(1) : target;
	string vcat, vname;
	SplitVirtualName(PathOf(path), vcat, vname);
	data->args = {Value(vcat), Value(vname)};
	return MgmtResult(transformer, std::move(data));
}

// AclDropRelation <- 'DROP' 'RELATION' AclIfExists? AclPath (the spec-008 spelling, kept)
arena_ptr<TransformResultValue> FinalizeDropRelation(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_relation");
	VirtualNameArgs(list, 3, *data);
	data->args.emplace_back(DropMode(list, 2));
	return MgmtResult(transformer, std::move(data));
}

// AclDropReference <- 'DROP' 'VIRTUAL'? 'REFERENCE' AclIfExists? AclPath
arena_ptr<TransformResultValue> FinalizeDropReference(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_reference");
	VirtualNameArgs(list, 4, *data);
	data->args.emplace_back(DropMode(list, 3));
	return MgmtResult(transformer, std::move(data));
}

// AclDropCatalog <- 'DROP' 'VIRTUAL' 'CATALOG' AclIfExists? AclName AclCascade?
arena_ptr<TransformResultValue> FinalizeDropCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_catalog");
	data->args = {Value(CatalogKeyOf(list.GetChild(4))), Value::BOOLEAN(list.Child<OptionalParseResult>(5).HasResult()),
	              Value(DropMode(list, 3))};
	return MgmtResult(transformer, std::move(data));
}

// AclDropSchema <- 'DROP' 'VIRTUAL' 'SCHEMA' AclIfExists? AclPath AclCascade?
arena_ptr<TransformResultValue> FinalizeDropSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_schema_alias");
	VirtualNameArgs(list, 4, *data);
	data->args.emplace_back(DropMode(list, 3));
	data->args.emplace_back(Value::BOOLEAN(list.Child<OptionalParseResult>(5).HasResult()));
	return MgmtResult(transformer, std::move(data));
}

// AclDropFunction <- 'DROP' 'VIRTUAL' AclFunctionKind AclIfExists? AclPath
arena_ptr<TransformResultValue> FinalizeDropFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_function");
	VirtualNameArgs(list, 4, *data);
	data->args.emplace_back(KeywordOf(list.GetChild(2)) == "scalar" ? "scalar" : "table");
	data->args.emplace_back(DropMode(list, 3));
	return MgmtResult(transformer, std::move(data));
}

// AclDropObject <- 'DROP' 'VIRTUAL' AclDropObjectKind AclIfExists? AclPath - a table or a view
arena_ptr<TransformResultValue> FinalizeDropObject(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_relation");
	VirtualNameArgs(list, 4, *data);
	data->args.emplace_back(DropMode(list, 3));
	return MgmtResult(transformer, std::move(data));
}

// --- grants (specs 011, 012, 015, 120) ------------------------------------------------------------------------------

//! A grant's policy clauses, in any order, each once: `WITH (select, insert)` (the list form of
//! CAPS), `CAPS '<json>'`, `RLS <list>`, `COLUMNS <list>`, `MASK <list>` (spec 180: the items or one literal),
//! `VERSIONS <clause>` (or one literal), and - a catalog grant's - `MAIN`
struct GrantClauses {
	optional_idx caps;
	optional_idx rls;
	optional_idx columns;
	optional_idx versions;
	optional_idx masks;
	bool main = false;
	//! a clause that is present and not empty (a schema grant carries capabilities only)
	bool rls_written = false;
	bool columns_written = false;
	bool versions_written = false;
	bool masks_written = false;
};

//! spec 167: `AclVersionsSpec <- AclVersionsBetween / AtClause / AclVersionsWord / AclQuotedValue` as the clause the
//! grant functions read - `CURRENT` / `ANY`, duckdb's AT clause as duckdb prints it, `BETWEEN <a> AND <b>` with
//! duckdb's BETWEEN operands (`OtherOperatorExpression`, so the AND is the window's); spec 180: or the clause as one
//! plain literal, normalized by the writer
string VersionsText(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AtClause") {
		return transformer.Transform<unique_ptr<AtClause>>(node)->ToString();
	}
	if (node.Name() == "AclVersionsBetween") {
		auto &list = node.Cast<ListParseResult>();
		return "BETWEEN " + transformer.Transform<unique_ptr<ParsedExpression>>(list.GetChild(1))->ToString() +
		       " AND " + transformer.Transform<unique_ptr<ParsedExpression>>(list.GetChild(3))->ToString();
	}
	auto word = StringUtil::Lower(KeywordOf(node));
	if (word == "current" || word == "any") {
		return StringUtil::Upper(word);
	}
	// spec 180: `VERSIONS '<clause>'` - the clause as one plain literal (as every quoted value: no string joined
	// across a line break, no E'…' or $$…$$), normalized by the writer as any other (ReadVersions); an empty one is
	// refused - on an object grant no clause inherits the catalog grant's, which `''` would not say
	auto text = QuotedOf(transformer, node, "a VERSIONS clause", data);
	auto trimmed = text;
	StringUtil::Trim(trimmed);
	if (trimmed.empty()) {
		throw BinderException("acl admin: VERSIONS '' says nothing - write CURRENT or ANY, or leave VERSIONS out");
	}
	return text;
}

//! Whether a list clause's value (`AclList`) is empty as written - `()` or `''`
bool ListIsEmpty(PEGTransformer &transformer, ParseResult &result) {
	auto &node = Strip(result);
	if (node.Name() == "AclParenList") {
		// separators only read as no item (the compiler's reader drops empty items)
		vector<reference<ParseResult>> items;
		grammar::Collect(node.Cast<ListParseResult>().GetChild(1), items);
		for (auto &item : items) {
			auto &token = Strip(item.get());
			if (token.type != ParseResultType::TOKEN || token.Cast<TokenParseResult>().text != ",") {
				return false;
			}
		}
		return true;
	}
	optional_idx offset;
	auto value = ValueOf(transformer, node, offset);
	for (auto c : value) {
		if (c != ',' && !StringUtil::CharacterIsSpace(c)) {
			return false;
		}
	}
	return true;
}

//! `AclValue <- AclDottedToken / AclNameValue / AclSignedNumber`: a name that is a value (NameValueOf), or a signed
//! number as written (its sign in front)
string ValueTextOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() != "AclSignedNumber") {
		return NameValueOf(transformer, node, what, data);
	}
	// AclSignedNumber <- AclMinus? NumberLiteral: the number's token as written
	auto &list = node.Cast<ListParseResult>();
	reference<ParseResult> number = list.GetChild(1);
	while (number.get().type != ParseResultType::NUMBER) {
		if (number.get().type == ParseResultType::CHOICE) {
			number = number.get().Cast<ChoiceParseResult>().GetResult();
		} else if (number.get().type == ParseResultType::LIST &&
		           number.get().Cast<ListParseResult>().GetChildren().size() == 1) {
			number = number.get().Cast<ListParseResult>().GetChild(0);
		} else {
			throw BinderException("acl admin: %s is read where no number is (a module's rule)", what);
		}
	}
	auto sign = list.Child<OptionalParseResult>(0).HasResult() ? "-" : "";
	return sign + number.get().Cast<NumberParseResult>().number;
}

//! A list rule's items - `'(' <Entry> <More>* ')'`, each Entry `<Item>?`, each More `',' <Entry>` (spec 150 4b / 4c):
//! the items written, an empty one (`(a, , b)`, `()`) none
vector<reference<ParseResult>> ListEntries(ParseResult &result) {
	vector<reference<ParseResult>> items;
	auto &list = Strip(result).Cast<ListParseResult>();
	auto collect = [&items](ParseResult &entry) {
		auto &part = Strip(entry);
		if (part.type != ParseResultType::OPTIONAL) {
			items.push_back(part);
		}
	};
	collect(list.GetChild(1));
	vector<reference<ParseResult>> more;
	grammar::Collect(list.GetChild(2), more);
	for (auto &next : more) {
		collect(next.get().Cast<ListParseResult>().GetChild(1));
	}
	return items;
}

//! `AclLimits <- '(' AclLimitEntry AclLimitMore* ')'` (AclLimitEntry <- AclLimitItem?, AclLimitItem <- AclWordToken
//! '='? AclLimitValue; spec 150 4b - a value a run of touching tokens, a signed number or a quoted one): a resource
//! group's limits `(window_max 64, batch_bytes '32MiB', …)` as the JSON the admin functions take (spec 085; ALTER
//! RESOURCE GROUP … SET (…), spec 120) - each name once in any case, lower-cased, its value as written (a quoted one
//! unquoted); the functions judge both
string LimitsJson(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto items = ListEntries(result);
	vector<string> entries;
	case_insensitive_set_t named;
	for (auto &item : items) {
		auto &parts = item.get().Cast<ListParseResult>();
		auto name = TokenOf(parts.GetChild(0)).text;
		if (!named.insert(name).second) {
			throw BinderException("acl admin: limit \"%s\" is written twice - write each limit once", name);
		}
		auto &value_node = Strip(parts.GetChild(2));
		auto value = value_node.Name() == "AclLimitRunToken"
		                 ? TokenOf(value_node).text
		                 : ValueTextOf(transformer, value_node, "a limit's value", data);
		entries.push_back(JsonQuote(StringUtil::Lower(name)) + ": " + JsonQuote(value));
	}
	return "{" + StringUtil::Join(entries, ", ") + "}";
}

//! `AclCapsList <- '(' AclCapsEntry AclCapsMore* ')'` (AclCapsEntry <- AclWordOrQuotedToken?): the capabilities named,
//! as the stored JSON - the list form is what a person writes, JSON the storage format and the admin functions' input.
//! Each a word or a double-quoted name, lower-cased, quoted as JSON (the compiler pasted the text between the commas
//! into the JSON, so `\u006danage` stored manage). An unknown capability is kept as written rather than refused - the
//! vocabulary grows, and a grant authored against a newer version must not fail - but enforces nothing until some
//! spec reads it (design 004)
string CapsListJson(ParseResult &result) {
	vector<reference<ParseResult>> names;
	auto &list = Strip(result).Cast<ListParseResult>();
	auto collect = [&names](ParseResult &entry) {
		auto &part = Strip(entry);
		if (part.type != ParseResultType::OPTIONAL) {
			names.push_back(part);
		}
	};
	collect(list.GetChild(1));
	vector<reference<ParseResult>> more;
	grammar::Collect(list.GetChild(2), more);
	for (auto &next : more) {
		collect(next.get().Cast<ListParseResult>().GetChild(1));
	}
	vector<string> entries;
	case_insensitive_set_t named;
	for (auto &name : names) {
		auto capability = StringUtil::Lower(NameOf(name, "a capability"));
		if (named.insert(capability).second) { // the same capability twice is one
			entries.push_back(JsonQuote(capability) + ": true");
		}
	}
	return "{" + StringUtil::Join(entries, ", ") + "}";
}

//! `AclGrantColumnList <- AclGrantColumnItems / AclParenList / AclQuotedValue` into argument `arg` (spec 158): a
//! grant's column list is a SELECT list, `AclGrantColumnItems <- '(' TargetList ')'` - duckdb's own rule; it goes as
//! written to the writer, which reads it with duckdb's parser (`ReadSelectList`) and stores it as duckdb prints it. The
//! legacy quoted string goes there too
void GrantColumnsInto(PEGTransformer &transformer, ParseResult &result, optional_idx arg, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclParenList" && !ListIsEmpty(transformer, result)) {
		throw BinderException("acl admin: a grant's COLUMNS is `name, …`, `*` or `* EXCLUDE (name, …)` - each name an "
		                      "identifier as duckdb reads one (a mask is MASK (<column> AS <expression>))");
	}
	if (node.Name() == "AclParenList" || node.Name() == "AclGrantColumnItems") {
		ParensInto(node, arg, data);
		return;
	}
	ListInto(transformer, result, arg, "a column list", data);
}

//! Whether a grant's column list (`AclGrantColumnList`) is empty as written - `()`, separators only or `''`
bool GrantColumnsAreEmpty(PEGTransformer &transformer, ParseResult &result) {
	auto &node = Strip(result);
	if (node.Name() == "AclGrantColumnItems") {
		return false;
	}
	return ListIsEmpty(transformer, result);
}

//! The clauses of a repetition at part `index` into the call's arguments `clauses` names
void GrantClausesInto(PEGTransformer &transformer, ListParseResult &list, idx_t index, GrantClauses &clauses,
                      MgmtParseData &data) {
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, index)) {
		auto keyword = KeywordOf(clause);
		ClauseOnce(seen, keyword == "with" ? "caps" : keyword); // WITH is the list form of CAPS
		if (keyword == "main") {
			clauses.main = true;
			continue;
		}
		auto &parts = ClauseList(clause);
		if (keyword == "versions") {
			clauses.versions_written = true;
			if (clauses.versions.IsValid()) {
				data.args[clauses.versions.GetIndex()] = Value(VersionsText(transformer, parts.GetChild(1), data));
			}
			continue;
		}
		if (keyword == "mask") {
			// spec 158: `MASK (<column> AS <expression>, …)` - read by the writer (`ReadMasks`); spec 180: or the
			// same items as one literal, `MASK '<items>'`, read by the same writer
			clauses.masks_written = !ListIsEmpty(transformer, parts.GetChild(1));
			ListInto(transformer, parts.GetChild(1), clauses.masks, "a MASK list", data);
			continue;
		}
		if (keyword == "with") {
			data.args[clauses.caps.GetIndex()] = Value(CapsListJson(parts.GetChild(1)));
		} else if (keyword == "caps") {
			data.args[clauses.caps.GetIndex()] = Value(Quoted(transformer, parts, 1, "caps JSON", data));
		} else if (keyword == "rls") {
			clauses.rls_written = !ListIsEmpty(transformer, parts.GetChild(1));
			ListInto(transformer, parts.GetChild(1), clauses.rls, "an RLS predicate", data);
		} else {
			clauses.columns_written = !GrantColumnsAreEmpty(transformer, parts.GetChild(1));
			GrantColumnsInto(transformer, parts.GetChild(1), clauses.columns, data);
		}
	}
}

//! `AclRoleTarget <- AclAllRoles / AclOneRole`: `ROLE r` names the role, `ALL ROLES` is the role '' - every role's
//! (a function grant's alone; the other calls refuse it)
string RoleTargetOf(ParseResult &result) {
	auto &target = Strip(result).Cast<ListParseResult>();
	if (target.Name() == "AclAllRoles") {
		return string();
	}
	return NameOf(target.GetChild(1), "a role name"); // AclOneRole <- 'ROLE' AclName
}

//! A point grant on the platform catalog (spec 117) - `GRANT | DENY | REVOKE VIEW | FUNCTION platform.<x>`: the
//! call, or null when the path is no object of platform's (then a view's grant is an object grant, which refuses the
//! reserved catalog in its own words). `verb` grant / deny / revoke, `role` '' for ALL ROLES (which the call refuses)
unique_ptr<MgmtParseData> PlatformGrantCall(const char *kind, const string &path_key, const string &verb,
                                            const string &role) {
	string leaf;
	if (!PlatformObjectName(NamePath::FromKey(path_key).Parts(), leaf)) {
		return nullptr;
	}
	if (role.empty()) {
		// refused where read, so a batch holding it runs nothing (the call refuses it too)
		throw BinderException("acl admin: a grant on the platform catalog names one role - never every role (ALL "
		                      "ROLES)");
	}
	if (verb == "revoke") {
		auto data = Call("acl_revoke_platform");
		data->args = {Value(role), Value(kind), Value(leaf)};
		return data;
	}
	auto data = Call("acl_grant_platform");
	data->args = {Value(role), Value(kind), Value(leaf), Value(verb == "deny" ? "false" : "true")};
	return data;
}

//! `GRANT | REVOKE VIEW platform.<v> TO | FROM ROLE r` through the object grant's rule: platform's point grant, which
//! takes no clause of an object grant
unique_ptr<MgmtParseData> PlatformViewGrant(ListParseResult &list, const string &verb, optional_idx clauses) {
	if (KeywordOf(list.GetChild(1)) != "view") {
		return nullptr;
	}
	auto data = PlatformGrantCall("view", PathOf(list.GetChild(2)), verb, RoleTargetOf(list.GetChild(4)));
	if (data && clauses.IsValid() && list.Child<OptionalParseResult>(clauses.GetIndex()).HasResult()) {
		throw BinderException("acl admin: a grant on a view of the platform catalog takes no WITH, CAPS, RLS, "
		                      "COLUMNS, MASK or VERSIONS - it is the view, granted or denied");
	}
	return data;
}

//! A grant's `AclComment?` at part `index`: the argument stays NULL when absent - the grant keeps the one it has
//! (an untyped NULL: a typed one prints as a cast, and what judges a call reads its constants)
void GrantCommentInto(PEGTransformer &transformer, ListParseResult &list, idx_t index, idx_t arg, MgmtParseData &data) {
	if (list.Child<OptionalParseResult>(index).HasResult()) {
		data.args[arg] = Value(OptionalComment(transformer, list, index, data));
	}
}

// AclGrantCatalog <- 'GRANT' 'CATALOG' AclName 'TO' 'ROLE' AclName AclGrantClause* AclComment? - the catalog level
// (spec 011): no capability clause = unspecified, which resolves to every data capability; `WITH ()` / `CAPS '{}'` none
arena_ptr<TransformResultValue> FinalizeGrantCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_grant_catalog");
	data->args = {Value(NameOf(list.GetChild(5), "a role name")), Value(CatalogKeyOf(list.GetChild(2)))};
	GrantClauses clauses;
	clauses.caps = AddArg(*data);
	auto main = AddArg(*data);
	clauses.rls = AddArg(*data);
	clauses.columns = AddArg(*data);
	clauses.versions = AddArg(*data);
	auto comment = AddArg(*data, Value());
	GrantClausesInto(transformer, list, 6, clauses, *data);
	GrantCommentInto(transformer, list, 7, comment, *data);
	if (clauses.columns_written || clauses.masks_written) {
		throw BinderException("acl admin: a catalog grant takes no COLUMNS or MASK - which columns a role sees, and "
		                      "masked how, is said on the object's grant (GRANT TABLE <catalog>.<name> TO ROLE <role> "
		                      "COLUMNS (…) MASK (…), spec 158)");
	}
	data->args[main] = Value::BOOLEAN(clauses.main);
	return MgmtResult(transformer, std::move(data));
}

// AclGrantSchema <- 'GRANT' 'SCHEMA' AclPath 'TO' 'ROLE' AclName AclObjectClause* AclSchemaHome? AclComment? - the
// middle level (spec 015): capabilities only; INTO <phys> is where this role creates, VIRTUAL ONLY nowhere
arena_ptr<TransformResultValue> FinalizeGrantSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_grant_schema");
	string vcat, path;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, path);
	data->args = {Value(NameOf(list.GetChild(5), "a role name")), Value(vcat), Value(path)};
	// RLS and COLUMNS are judged, not kept: present and not empty, they are refused
	GrantClauses clauses;
	clauses.caps = AddArg(*data);
	auto comment = AddArg(*data, Value());
	auto into = AddArg(*data);
	auto virtual_only = AddArg(*data, Value::BOOLEAN(false));
	GrantClausesInto(transformer, list, 6, clauses, *data);
	if (clauses.rls_written || clauses.columns_written || clauses.versions_written || clauses.masks_written) {
		throw BinderException("acl admin: a schema grant carries capabilities only - RLS, COLUMNS, MASK and VERSIONS "
		                      "belong to the catalog or to the object (spec 015)");
	}
	auto &home = list.Child<OptionalParseResult>(7);
	if (home.HasResult()) {
		auto &where = Strip(home.GetResult()).Cast<ListParseResult>();
		if (KeywordOf(where) == "into") {
			// AclInto <- 'INTO' AclPathName
			data->args[into] = Value(PathNameOf(transformer, where.GetChild(1), "a physical schema path", *data));
		} else {
			data->args[virtual_only] = Value::BOOLEAN(true); // AclVirtualOnly <- 'VIRTUAL' 'ONLY'
		}
	}
	GrantCommentInto(transformer, list, 8, comment, *data);
	return MgmtResult(transformer, std::move(data));
}

//! An object grant's role (`AclRoleTarget`): one role - ALL ROLES is a function grant's and platform's (which refuses
//! it), refused where read so a batch holding it runs nothing
void ObjectGrantRole(ParseResult &target) {
	if (RoleTargetOf(target).empty()) {
		throw BinderException("acl admin: an object grant names one role - TO | FROM ROLE <role>, never ALL ROLES");
	}
}

// AclGrantObject <- 'GRANT' AclObjectKind AclPath 'TO' AclRoleTarget AclObjectClause* AclComment? - the object's own
// grant (spec 011): it narrows the object for this role, it never widens it
arena_ptr<TransformResultValue> FinalizeGrantObject(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	if (auto platform = PlatformViewGrant(list, "grant", 5)) {
		if (list.Child<OptionalParseResult>(6).HasResult()) {
			throw BinderException("acl admin: a grant on a view of the platform catalog takes no COMMENT");
		}
		return MgmtResult(transformer, std::move(platform));
	}
	auto data = Call("acl_grant_object");
	ObjectGrantRole(list.GetChild(4));
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, vname);
	data->args = {Value(RoleTargetOf(list.GetChild(4))), Value(vcat), Value(vname)};
	GrantClauses clauses;
	clauses.caps = AddArg(*data);
	clauses.rls = AddArg(*data);
	clauses.columns = AddArg(*data);
	clauses.versions = AddArg(*data);
	clauses.masks = AddArg(*data);
	auto comment = AddArg(*data, Value());
	GrantClausesInto(transformer, list, 5, clauses, *data);
	GrantCommentInto(transformer, list, 6, comment, *data);
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeCatalog <- 'REVOKE' 'CATALOG' AclName 'FROM' 'ROLE' AclName
arena_ptr<TransformResultValue> FinalizeRevokeCatalog(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_revoke_catalog");
	data->args = {Value(NameOf(list.GetChild(5), "a role name")), Value(CatalogKeyOf(list.GetChild(2)))};
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeSchema <- 'REVOKE' 'SCHEMA' AclPath 'FROM' 'ROLE' AclName
arena_ptr<TransformResultValue> FinalizeRevokeSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_revoke_schema");
	string vcat, path;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, path);
	data->args = {Value(NameOf(list.GetChild(5), "a role name")), Value(vcat), Value(path)};
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeObject <- 'REVOKE' AclObjectKind AclPath 'FROM' AclRoleTarget (spec 120): the object's own grant - the
// catalog's stays
arena_ptr<TransformResultValue> FinalizeRevokeObject(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	if (auto platform = PlatformViewGrant(list, "revoke", optional_idx())) {
		return MgmtResult(transformer, std::move(platform));
	}
	auto data = Call("acl_revoke_object");
	ObjectGrantRole(list.GetChild(4));
	string vcat, vname;
	SplitVirtualName(PathOf(list.GetChild(2)), vcat, vname);
	data->args = {Value(RoleTargetOf(list.GetChild(4))), Value(vcat), Value(vname)};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterGrant <- 'ALTER' 'GRANT' 'CATALOG' AclName 'TO' 'ROLE' AclName 'SET' AclGrantSet - one property of a
// catalog grant, the rest kept; its values are quoted strings (AclGrantSet <- AclCapsClause / AclSetRlsValue /
// AclSetColumnsValue / AclSetMainValue)
arena_ptr<TransformResultValue> FinalizeAlterGrant(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_grant");
	data->args = {Value(NameOf(list.GetChild(6), "a role name")), Value(CatalogKeyOf(list.GetChild(3)))};
	auto &change = ClauseList(list.GetChild(8));
	auto field = KeywordOf(change);
	data->args.emplace_back(field);
	if (field == "main") {
		data->args.emplace_back(TokenOf(change.GetChild(1)).text);
	} else if (field == "columns") {
		MgmtParseData::Span span;
		span.arg = AddArg(*data);
		span.resolved = true;
		span.text = Quoted(transformer, change, 1, "a column list", *data);
		data->spans.push_back(std::move(span));
	} else {
		data->args.emplace_back(
		    Quoted(transformer, change, 1, field == "caps" ? "caps JSON" : "an RLS predicate", *data));
	}
	return MgmtResult(transformer, std::move(data));
}

// --- issuers and clients (spec 095) --------------------------------------------------------------------------------

//! A JSON list of a legacy csv's items (`'a,b'`): split at the commas, each trimmed, the empty ones left out
string CsvItemsJson(const string &csv) {
	vector<string> items;
	for (auto &item : StringUtil::Split(csv, ',')) {
		StringUtil::Trim(item);
		if (!item.empty()) {
			items.push_back(JsonQuote(item));
		}
	}
	return "[" + StringUtil::Join(items, ",") + "]";
}

//! `AclItems <- '(' AclItemEntry AclItemMore* ')'` (AclItemEntry <- AclValue?; spec 150 4c): the values written - each
//! a word, a dotted word, a signed number or a quoted value; an empty item and an empty quoted value none, as the text
//! reader took them
vector<string> ItemValues(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data,
                          bool trim = true) {
	vector<string> values;
	for (auto &item : ListEntries(result)) {
		auto value = ValueTextOf(transformer, item, what, data);
		if (trim) {
			StringUtil::Trim(value); // a list's value trimmed inside its quotes, as the text reader took it (`' r '`)
		}
		if (!value.empty()) {
			values.push_back(std::move(value));
		}
	}
	return values;
}

string JsonStrings(const vector<string> &values) {
	vector<string> quoted;
	for (auto &value : values) {
		quoted.push_back(JsonQuote(value));
	}
	return "[" + StringUtil::Join(quoted, ",") + "]";
}

//! A list that did not read as its rule (`AclParenList`, the fallback alternative): refused in its own words
[[noreturn]] void RefuseList(const char *what) {
	throw BinderException("acl admin: %s - each value a word, a number or a quoted string (anything else quoted: "
	                      "'acme-prod', 'custom:tenant')",
	                      what);
}

//! `AclItemList <- AclItems / AclParenList / AclQuotedValue` inside a JSON spec: a list of values, or the legacy csv
string ItemsJson(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &node = Strip(result);
	if (node.Name() == "AclItems") {
		return JsonStrings(ItemValues(transformer, node, what, data));
	}
	if (node.Name() == "AclParenList") {
		RefuseList((string(what) + " are a list of values").c_str());
	}
	QuotedValue entry;
	entry.value = ValueOf(transformer, node, entry.offset);
	entry.what = what;
	data.quoted.push_back(entry);
	return CsvItemsJson(entry.value);
}

//! `FROM SECRET <name> [IN <service>]`'s entries: the secret's name at `name`, AclSecretIn? after it
void SecretEntries(PEGTransformer &transformer, ListParseResult &clause, idx_t name, vector<string> &entries,
                   MgmtParseData &data) {
	entries.push_back("\"secret\":" +
	                  JsonQuote(NameValueOf(transformer, clause.GetChild(name), "a secret name", data)));
	auto &in = clause.Child<OptionalParseResult>(name + 1);
	if (in.HasResult()) {
		// AclSecretIn <- 'IN' AclName
		entries.push_back("\"service\":" +
		                  JsonQuote(NameOf(ClauseList(in.GetResult()).GetChild(1), "a secrets service")));
	}
}

//! `AclClaimPath <- AclDottedToken / AclNameValue`: a claim's path - words joined by `.` (`realm_access.roles`), a name
//! in any script, or a quoted path (`'https://acme/roles'`)
string ClaimPathOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	return NameValueOf(transformer, Strip(result), what, data);
}

//! `AclRequireList <- '(' AclRequireEntry AclRequireMore* ')'` (spec 150 4c): the conditions as the spec's JSON -
//! `'v' IN path` (the claim, a list, contains the value), `path IN (v, …)`, `path LIKE 'p'`, `path = v` (a bare
//! `true` / `false` lower-cased, as the claim reads)
string RequireJson(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	vector<string> conditions;
	for (auto &item : ListEntries(result)) {
		auto &condition = item.get().Cast<ListParseResult>();
		auto form = condition.Name();
		string path, op;
		vector<string> values;
		if (form == "AclRequireContains") {
			values.push_back(QuotedOf(transformer, condition.GetChild(0), "a value", data));
			path = ClaimPathOf(transformer, condition.GetChild(2), "a claim path", data);
			op = "contains";
		} else {
			path = ClaimPathOf(transformer, condition.GetChild(0), "a claim path", data);
			if (form == "AclRequireIn") {
				op = "in";
				values = ItemValues(transformer, condition.GetChild(2), "a value", data, false); // compared as written
			} else if (form == "AclRequireLike") {
				op = "like";
				values.push_back(QuotedOf(transformer, condition.GetChild(2), "a pattern", data));
			} else {
				op = "eq";
				auto &value = Strip(condition.GetChild(2));
				auto text = ValueTextOf(transformer, value, "a value", data);
				auto lowered = StringUtil::Lower(text);
				values.push_back(value.Name() == "AclDottedToken" && (lowered == "true" || lowered == "false") ? lowered
				                                                                                               : text);
			}
		}
		conditions.push_back("{\"path\":" + JsonQuote(path) + ",\"op\":" + JsonQuote(op) +
		                     ",\"values\":" + JsonStrings(values) + "}");
	}
	return "[" + StringUtil::Join(conditions, ",") + "]";
}

//! `AclAttrName <- AclWordToken / AclNameValueToken / AclQuotedValue`: the name of a claim RLS reads (an attribute's,
//! a role's claim) - one word, a name in any script, or quoted; a dotted bare one (`a.b`, `größe.x`) is refused as the
//! word refuses it, a blank quoted one too
string AttrNameOf(PEGTransformer &transformer, ParseResult &result, const char *what, MgmtParseData &data) {
	auto &node = Strip(result);
	auto name = node.Name() == "AclWordToken" || node.Name() == "AclNameValueToken"
	                ? TokenOf(node).text
	                : QuotedOf(transformer, node, (string(what) + "'s name").c_str(), data);
	auto trimmed = name;
	StringUtil::Trim(trimmed);
	if (trimmed.empty() || (node.Name() == "AclNameValueToken" && StringUtil::Contains(name, "."))) {
		throw BinderException("acl admin: %s's name is one word or a quoted name, got \"%s\"", what, name);
	}
	return name;
}

//! `AclAttributeList <- '(' AclAttributeEntry AclAttributeMore* ')'` (spec 150 4c): `name = path`, `name = (path, …)`,
//! `name = CONSTANT 'v'` as the spec's JSON - the claims RLS reads
string AttributesJson(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	vector<string> attributes;
	for (auto &item : ListEntries(result)) {
		auto &attribute = item.get().Cast<ListParseResult>();
		auto name = AttrNameOf(transformer, attribute.GetChild(0), "an attribute", data);
		auto &value = Strip(attribute.GetChild(2));
		if (value.Name() == "AclAttrConstant") {
			attributes.push_back(
			    "{\"name\":" + JsonQuote(name) + ",\"constant\":" +
			    JsonQuote(QuotedOf(transformer, value.Cast<ListParseResult>().GetChild(1), "a constant", data)) + "}");
			continue;
		}
		vector<string> paths;
		if (value.Name() == "AclClaimPaths") {
			for (auto &path : ListEntries(value)) {
				paths.push_back(ClaimPathOf(transformer, path, "a claim path", data));
			}
		} else {
			if (value.Name() == "AclDottedToken" && StringUtil::CIEquals(TokenOf(value).text, "constant")) {
				// `name = CONSTANT` with its value missing is no path: the constant would come from the token
				throw BinderException("acl admin: attribute \"%s\" = CONSTANT takes its value, quoted - a claim named "
				                      "so is written \"%s\"",
				                      name, TokenOf(value).text);
			}
			paths.push_back(ClaimPathOf(transformer, value, "a claim path", data));
		}
		attributes.push_back("{\"name\":" + JsonQuote(name) + ",\"paths\":" + JsonStrings(paths) + "}");
	}
	return "[" + StringUtil::Join(attributes, ",") + "]";
}

//! `AclClaimMapList <- '(' AclClaimMapEntry AclClaimMapMore* ')'` (the short form's legacy attributes; spec 150 4c):
//! `<jwt path> => <claim>` as the JSON object the spec keeps as a string
string ClaimMapJson(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	vector<string> entries;
	for (auto &item : ListEntries(result)) {
		auto &mapping = item.get().Cast<ListParseResult>();
		entries.push_back(JsonQuote(ClaimPathOf(transformer, mapping.GetChild(0), "a jwt path", data)) + ": " +
		                  JsonQuote(ClaimPathOf(transformer, mapping.GetChild(2), "a claim name", data)));
	}
	return "{" + StringUtil::Join(entries, ", ") + "}";
}

//! One clause of a client (spec 095 §2) into its spec entries: each clause once. `issuer` collects what is the
//! issuer's in the short form (URL, its own FROM SECRET); null when the clause belongs to a client alone
void ClientClauseInto(PEGTransformer &transformer, ParseResult &result, idx_t arg, vector<string> &entries,
                      optional_ptr<vector<string>> issuer, case_insensitive_set_t &seen, MgmtParseData &data) {
	auto &clause = Strip(result);
	if (clause.Name() == "AclKeysClause") {
		// AclKeysClause <- AclKeysWord AclList? (AclKeysWord <- 'KEYS' / 'ALGS')
		throw BinderException(
		    "acl admin: an issuer's keys and algorithms are never written into the policy - the "
		    "issuer's OIDC discovery supplies them, or KEYS / KEYS_FROM / ALGS in an oidc_issuer secret "
		    "named with FROM SECRET");
	}
	if (clause.type == ParseResultType::KEYWORD) {
		// AclKubernetes <- 'KUBERNETES', the one clause that is a word - an issuer's (spec 225)
		ClauseOnce(seen, "AclKubernetes", "KUBERNETES");
		issuer->push_back("\"kubernetes\":true");
		return;
	}
	auto name = clause.Name();
	auto &parts = clause.Cast<ListParseResult>();
	// each clause once, by what it writes (a repeated one wrote its key twice into the spec, the last taking effect):
	// ROLE CLAIM and ROLES FROM both name the role sources, ATTRIBUTES and CLAIM MAP both the attributes
	if (name == "AclRoleClaim" || name == "AclRolesFrom") {
		ClauseOnce(seen, "roles_from", "ROLE CLAIM / ROLES FROM");
	} else if (name == "AclAttributes" || name == "AclClaimMap") {
		ClauseOnce(seen, "attributes", "ATTRIBUTES / CLAIM MAP");
	} else {
		vector<string> words; // shown as its leading words
		for (auto &child : parts.GetChildren()) {
			if (child.get().type != ParseResultType::KEYWORD) {
				break;
			}
			words.push_back(KeywordOf(child.get()));
		}
		ClauseOnce(seen, name, StringUtil::Upper(StringUtil::Join(words, " ")));
	}
	if (name == "AclUrlClause") {
		// AclUrlClause <- 'URL' AclQuotedValue - empty = none (ALTER ISSUER … SET URL '')
		auto url = Quoted(transformer, parts, 1, "URL", data);
		issuer->push_back("\"url\":" + (url.empty() ? string("null") : JsonQuote(url)));
	} else if (name == "AclFromSecret") {
		// AclFromSecret <- 'FROM' 'SECRET' AclNameValue AclSecretIn? - an issuer's clause names the issuer's keys, a
		// client's its own
		SecretEntries(transformer, parts, 2, issuer ? *issuer : entries, data);
	} else if (name == "AclClientSecret") {
		// AclClientSecret <- 'CLIENT' 'FROM' 'SECRET' AclNameValue AclSecretIn? - the short form's client
		SecretEntries(transformer, parts, 3, entries, data);
	} else if (name == "AclAudiences" || name == "AclAzp" || name == "AclFlows" || name == "AclRolesFrom" ||
	           name == "AclRolesConstant") {
		auto key = name == "AclAudiences"   ? "audiences"
		           : name == "AclAzp"       ? "azp"
		           : name == "AclFlows"     ? "flows"
		           : name == "AclRolesFrom" ? "roles_from"
		                                    : "roles_constant";
		auto what = name == "AclRolesFrom" ? "claim paths" : name == "AclRolesConstant" ? "roles" : key;
		entries.push_back(string("\"") + key +
		                  "\":" + ItemsJson(transformer, parts.GetChild(parts.GetChildren().size() - 1), what, data));
	} else if (name == "AclRequire" || name == "AclAttributes") {
		// AclRequire <- 'REQUIRE' AclRequireArg / AclAttributes <- 'ATTRIBUTES' AclAttributesArg - a list in
		// parentheses only
		bool require = name == "AclRequire";
		auto &list = Strip(parts.GetChild(1));
		if (list.Name() == "AclParenList") {
			RefuseList(require ? "a REQUIRE condition is path = value, path IN (value, ...), 'value' IN path or path "
			                     "LIKE 'pattern'"
			                   : "an attribute is name = path, name = (path, ...) or name = CONSTANT 'value'");
		}
		if (list.Name() != "AclRequireList" && list.Name() != "AclAttributeList") {
			throw BinderException(require ? "acl admin: REQUIRE takes its conditions in parentheses"
			                              : "acl admin: ATTRIBUTES takes its list in parentheses");
		}
		entries.push_back(string(require ? "\"require\":" : "\"attributes\":") +
		                  (require ? RequireJson(transformer, list, data) : AttributesJson(transformer, list, data)));
	} else if (name == "AclClaimMap") {
		// AclClaimMap <- 'CLAIM' 'MAP' AclClaimMapArg - the map kept as a JSON string, which the spec parses
		auto &map = Strip(parts.GetChild(2));
		if (map.Name() == "AclParenList") {
			RefuseList("a claim mapping is <jwt path> => <claim>");
		}
		entries.push_back("\"claim_map\":" + (map.Name() == "AclClaimMapList"
		                                          ? JsonQuote(ClaimMapJson(transformer, map, data))
		                                          : JsonQuote(Quoted(transformer, parts, 2, "claim map", data))));
	} else if (name == "AclRoleClaim") {
		// AclRoleClaim <- 'ROLE' 'CLAIM' AclQuotedValue - the short form's one source
		entries.push_back("\"roles_from\":[" + JsonQuote(Quoted(transformer, parts, 2, "role claim path", data)) + "]");
	} else if (name == "AclUnmapped") {
		// AclUnmapped <- 'UNMAPPED' AclUnmappedAs
		entries.push_back(string("\"unmapped\":") +
		                  (KeywordOf(parts.GetChild(1)) == "ignore" ? "\"ignore\"" : "\"as_role\""));
	} else if (name == "AclSubject") {
		// AclSubject <- 'SUBJECT' AclItemList - paths in parentheses, or one quoted path
		auto &paths = Strip(parts.GetChild(1));
		if (paths.Name() == "AclParenList") {
			RefuseList("subject paths are a list of values");
		}
		entries.push_back("\"subject\":" +
		                  (paths.Name() == "AclItems"
		                       ? JsonStrings(ItemValues(transformer, paths, "subject paths", data))
		                       : "[" + JsonQuote(Quoted(transformer, parts, 1, "subject path", data)) + "]"));
	} else if (name == "AclTokenType") {
		// AclTokenType <- 'TOKEN' 'TYPE' AclQuotedValue
		entries.push_back("\"token_type\":" + JsonQuote(Quoted(transformer, parts, 2, "token type", data)));
	} else if (name == "AclClientId") {
		// AclClientId <- 'CLIENT' 'ID' AclQuotedValue
		entries.push_back("\"client_id\":" + JsonQuote(Quoted(transformer, parts, 2, "client id", data)));
	} else if (name == "AclClientSecretValue") {
		throw BinderException("acl admin: a client secret is never written into the policy - keep it as "
		                      "CLIENT_SECRET in an oidc_client secret of the secrets service and name that secret (%s)",
		                      issuer ? "CLIENT FROM SECRET s" : "FROM SECRET s");
	} else {
		throw ParserException("acl admin: a client clause no rule names");
	}
}

string SpecObject(const vector<string> &entries) {
	return "{" + StringUtil::Join(entries, ",") + "}";
}

// AclCreateIssuer <- 'CREATE' AclOrReplace? 'ISSUER' AclIfNotExists? AclIssuerName AclIssuerClause* - any client
// clause makes it the short form, with an implicit client; a quoted name is the short form's URL unless URL says one
arena_ptr<TransformResultValue> FinalizeCreateIssuer(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_define_issuer");
	// AclIssuerName <- StringLiteral / AclNameToken: '…' or "…" is a quoted name (the compiler's Quoted), else a word
	auto &name_node = Strip(list.GetChild(4));
	string name;
	bool quoted =
	    name_node.Name() != "AclNameToken" || TokenOf(name_node).text[0] == '"' || TokenOf(name_node).text[0] == '`';
	if (name_node.Name() == "AclNameToken") {
		name = NameOf(name_node, "an issuer name");
	} else {
		name = Quoted(transformer, list, 4, "issuer", *data);
	}
	data->args = {Value(name), Value(string()), Value(CreateMode(list, 1, 3))};
	vector<string> issuer_entries, client_entries;
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 5)) {
		ClientClauseInto(transformer, clause, 1, client_entries, &issuer_entries, seen, *data);
	}
	bool has_url = seen.count("AclUrlClause");
	if (!has_url && quoted) {
		issuer_entries.push_back("\"url\":" + JsonQuote(name)); // the short form's name IS its URL
	} else if (!has_url && !seen.count("AclFromSecret")) {
		throw BinderException("acl admin: issuer \"%s\" needs its URL - URL '<url>', or the URL as its quoted name, "
		                      "or an oidc_issuer secret carrying it (FROM SECRET s)",
		                      name);
	}
	if (!client_entries.empty()) {
		issuer_entries.push_back("\"client\":" + SpecObject(client_entries));
	}
	data->args[1] = Value(SpecObject(issuer_entries));
	return MgmtResult(transformer, std::move(data));
}

// AclCreateClient <- 'CREATE' AclOrReplace? 'CLIENT' AclIfNotExists? AclNameValue 'ISSUER' AclNameValue
//     AclClientClause*
arena_ptr<TransformResultValue> FinalizeCreateClient(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_define_client");
	data->args = {Value(NameValueOf(transformer, list.GetChild(4), "a client name", *data)),
	              Value(NameValueOf(transformer, list.GetChild(6), "an issuer name", *data)), Value(string()),
	              Value(CreateMode(list, 1, 3))};
	vector<string> entries;
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 7)) {
		ClientClauseInto(transformer, clause, 2, entries, nullptr, seen, *data);
	}
	data->args[2] = Value(SpecObject(entries));
	return MgmtResult(transformer, std::move(data));
}

// AclAlterIssuer <- 'ALTER' 'ISSUER' AclNameValue AclIssuerChange - SET (URL | [CLIENT] FROM SECRET | a client clause)
// … | KUBERNETES | DROP [CLIENT] FROM SECRET | DROP KUBERNETES (AclIssuerChange <- AclIssuerDropSecret /
// AclIssuerDropKubernetes / AclIssuerSet)
arena_ptr<TransformResultValue> FinalizeAlterIssuer(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_issuer");
	auto name = NameValueOf(transformer, list.GetChild(2), "an issuer name", *data);
	data->args = {Value(name), Value(string())};
	vector<string> issuer_entries, client_entries;
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclIssuerDropSecret") {
		// AclIssuerDropSecret <- 'DROP' 'CLIENT'? 'FROM' 'SECRET'
		(change.Child<OptionalParseResult>(1).HasResult() ? client_entries : issuer_entries)
		    .push_back("\"secret\":null");
	} else if (change.Name() == "AclIssuerDropKubernetes") {
		issuer_entries.push_back("\"kubernetes\":false"); // AclIssuerDropKubernetes <- 'DROP' 'KUBERNETES'
	} else {
		// AclIssuerSet <- 'SET' AclIssuerClause+
		case_insensitive_set_t seen;
		vector<reference<ParseResult>> clauses;
		grammar::Collect(change.GetChild(1), clauses);
		for (auto &clause : clauses) {
			ClientClauseInto(transformer, clause, 1, client_entries, &issuer_entries, seen, *data);
		}
	}
	if (!client_entries.empty()) {
		issuer_entries.push_back("\"client\":" + SpecObject(client_entries));
	}
	data->args[1] = Value(SpecObject(issuer_entries));
	return MgmtResult(transformer, std::move(data));
}

// AclAlterClient <- 'ALTER' 'CLIENT' AclNameValue AclClientChange - SET (FROM SECRET | a client clause) … |
// DROP FROM SECRET
arena_ptr<TransformResultValue> FinalizeAlterClient(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_client");
	data->args = {Value(NameValueOf(transformer, list.GetChild(2), "a client name", *data)), Value(string())};
	vector<string> entries;
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclClientDropSecret") {
		entries.push_back("\"secret\":null"); // AclClientDropSecret <- 'DROP' 'FROM' 'SECRET'
	} else {
		// AclClientSet <- 'SET' AclClientClause+
		case_insensitive_set_t seen;
		vector<reference<ParseResult>> clauses;
		grammar::Collect(change.GetChild(1), clauses);
		for (auto &clause : clauses) {
			ClientClauseInto(transformer, clause, 1, entries, nullptr, seen, *data);
		}
	}
	data->args[1] = Value(SpecObject(entries));
	return MgmtResult(transformer, std::move(data));
}

// AclDropIdentity <- 'DROP' AclIdentityKind AclIfExists? AclNameValue (AclIdentityKind <- 'ISSUER' / 'CLIENT')
arena_ptr<TransformResultValue> FinalizeDropIdentity(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool issuer = KeywordOf(list.GetChild(1)) == "issuer";
	auto data = Call(issuer ? "acl_drop_issuer" : "acl_drop_client");
	data->args = {Value(NameValueOf(transformer, list.GetChild(3), issuer ? "an issuer name" : "a client name", *data)),
	              Value(DropMode(list, 2))};
	return MgmtResult(transformer, std::move(data));
}

// --- function grants and categories (spec 072), platform's point grants (spec 117), sources (spec 118.3), resource
// groups (spec 085) ---------------------------------------------------------------------------------------------

//! `AclFunctionSpec <- AclFunctionPath AclGrantFunctionKind?` as the spec the admin functions parse
//! (ParseFunctionSpec): each part of the path double-quoted (`""` a quote) - the reader takes a quoted part as written
//! and a kind only outside quotes - then the kind written; `key` the path's key. `member`: a category's member, where
//! a function named category is that function
string FunctionSpecOf(ParseResult &result, string &key, bool &kind_written, bool member = false) {
	auto &spec = Strip(result).Cast<ListParseResult>();
	key = PathOf(spec.GetChild(0));
	auto parts = NamePath::FromKey(key).Parts();
	if (!member && parts.size() == 1 && StringUtil::CIEquals(parts[0], "category")) {
		throw BinderException("acl admin: FUNCTION CATEGORY names a category - write FUNCTION CATEGORY <name>, or a "
		                      "function named category as system.main.category");
	}
	vector<string> quoted;
	for (auto &part : parts) {
		quoted.push_back("\"" + StringUtil::Replace(part, "\"", "\"\"") + "\"");
	}
	auto text = StringUtil::Join(quoted, ".");
	auto &kind = spec.Child<OptionalParseResult>(1);
	kind_written = kind.HasResult();
	if (kind_written) {
		text += KeywordOf(kind.GetResult()) == "table" ? " TABLE" : " SCALAR";
	}
	return text;
}

//! spec 207: `AS USER` after a function grant - the call is admitted in the user's context; a deny takes none
bool GrantedAsUser(ListParseResult &list, idx_t index, const string &verb) {
	auto &part = list.Child<OptionalParseResult>(index);
	if (!part.HasResult()) {
		return false;
	}
	if (verb == "deny") {
		throw BinderException("acl admin: a deny takes no AS USER - it refuses the call in every context");
	}
	return true;
}

// AclGrantFunctionCategory <- AclFunctionGrantVerb 'FUNCTION' 'CATEGORY' AclName 'TO' AclRoleTarget AclAsUser? - a
// deny wins over every grant (spec 072); AS USER admits in the user's context (spec 207)
arena_ptr<TransformResultValue> FinalizeGrantFunctionCategory(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto verb = KeywordOf(list.GetChild(0));
	auto data = Call("acl_grant_function_category");
	data->args = {Value(RoleTargetOf(list.GetChild(5))), Value(NameOf(list.GetChild(3), "a category name")),
	              Value(verb == "deny" ? "false" : "true")};
	if (GrantedAsUser(list, 6, verb)) {
		data->args.emplace_back("user");
	}
	return MgmtResult(transformer, std::move(data));
}

// AclRevokeFunctionCategory <- 'REVOKE' 'FUNCTION' 'CATEGORY' AclName 'FROM' AclRoleTarget: the row goes, grant or
// deny alike
arena_ptr<TransformResultValue> FinalizeRevokeFunctionCategory(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_revoke_function_category");
	data->args = {Value(RoleTargetOf(list.GetChild(5))), Value(NameOf(list.GetChild(3), "a category name"))};
	return MgmtResult(transformer, std::move(data));
}

//! A function grant by name (`acl_grant_function` / `acl_revoke_function`) or, for `platform.<f>`, platform's point
//! grant (spec 117) - which names no kind
arena_ptr<TransformResultValue> FunctionGrant(PEGTransformer &transformer, ParseResult &spec_part, const string &verb,
                                              const string &role, bool as_user = false) {
	string key;
	bool kind_written = false;
	auto spec = FunctionSpecOf(spec_part, key, kind_written);
	if (auto platform = PlatformGrantCall("function", key, verb, role)) {
		if (kind_written) {
			throw BinderException("acl admin: a function of the platform catalog is named without TABLE or SCALAR");
		}
		if (as_user) {
			throw BinderException("acl admin: a function of the platform catalog takes no AS USER");
		}
		return MgmtResult(transformer, std::move(platform));
	}
	auto data = Call(verb == "revoke" ? "acl_revoke_function" : "acl_grant_function");
	data->args = {Value(role), Value(spec)};
	if (verb != "revoke") {
		data->args.emplace_back(verb == "deny" ? "false" : "true");
	}
	if (as_user) {
		data->args.emplace_back("user");
	}
	return MgmtResult(transformer, std::move(data));
}

// AclGrantFunction <- AclFunctionGrantVerb 'FUNCTION' AclFunctionSpec 'TO' AclRoleTarget AclAsUser? - a grant by name
// admits the key whatever its categories; AS USER in the user's context (spec 207)
arena_ptr<TransformResultValue> FinalizeGrantFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto verb = KeywordOf(list.GetChild(0));
	return FunctionGrant(transformer, list.GetChild(2), verb, RoleTargetOf(list.GetChild(4)),
	                     GrantedAsUser(list, 5, verb));
}

// AclRevokeFunction <- 'REVOKE' 'FUNCTION' AclFunctionSpec 'FROM' AclRoleTarget
arena_ptr<TransformResultValue> FinalizeRevokeFunction(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	return FunctionGrant(transformer, list.GetChild(2), "revoke", RoleTargetOf(list.GetChild(4)));
}

// AclDenyView <- 'DENY' 'VIEW' AclPath 'TO' AclRoleTarget - a view of the platform catalog (spec 117); a virtual
// catalog's view is narrowed by its grant, never denied
arena_ptr<TransformResultValue> FinalizeDenyView(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = PlatformGrantCall("view", PathOf(list.GetChild(2)), "deny", RoleTargetOf(list.GetChild(4)));
	if (!data) {
		throw BinderException("acl admin: DENY VIEW names a view of the platform catalog (platform.<view>)");
	}
	return MgmtResult(transformer, std::move(data));
}

// AclCreateFunctionCategory <- 'CREATE' AclOrReplace? 'FUNCTION' 'CATEGORY' AclName AclComment? - the operator's own
// category; a re-create keeps the members and grants and takes the new comment
arena_ptr<TransformResultValue> FinalizeCreateFunctionCategory(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_create_function_category");
	auto name = NameOf(list.GetChild(4), "a category name");
	data->args = {Value(name), Value(OptionalComment(transformer, list, 5, *data))};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterFunctionCategory <- 'ALTER' 'FUNCTION' 'CATEGORY' AclName AclCategoryChange - SET COMMENT '…' (it must
// exist; its members stay) | ADD (…) | DROP (…): the members as written, which the admin function parses
arena_ptr<TransformResultValue> FinalizeAlterFunctionCategory(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto category = NameOf(list.GetChild(3), "a category name");
	auto &change = Strip(list.GetChild(4)).Cast<ListParseResult>();
	if (change.Name() == "AclCategoryComment") {
		// AclCategoryComment <- 'SET' AclComment
		auto data = Call("acl_comment_function_category");
		data->args = {Value(category), Value(Quoted(transformer, ClauseList(change.GetChild(1)), 1, "comment", *data))};
		return MgmtResult(transformer, std::move(data));
	}
	// AclCategoryMembers <- AclCategoryVerb AclCategoryMemberList (AclCategoryVerb <- 'ADD' / 'DROP');
	// AclCategoryMemberList <- '(' AclCategoryMemberItems? ')', AclCategoryMemberItems <- AclFunctionSpec
	// AclCategoryMemberMore*, AclCategoryMemberMore <- ',' AclFunctionSpec - each member the rule's (spec 194), the
	// list a LIST of specs, never a csv the function splits
	bool add = KeywordOf(change.GetChild(0)) == "add";
	auto &members = Strip(change.GetChild(1)).Cast<ListParseResult>();
	auto &items = members.Child<OptionalParseResult>(1);
	if (!items.HasResult()) {
		throw BinderException("acl admin: ALTER FUNCTION CATEGORY %s the members in parentheses",
		                      add ? "ADD takes" : "DROP takes");
	}
	auto &item_list = Strip(items.GetResult()).Cast<ListParseResult>();
	vector<Value> specs;
	auto member = [&](ParseResult &result) {
		string key;
		bool kind_written = false;
		specs.emplace_back(FunctionSpecOf(result, key, kind_written, true));
	};
	member(item_list.GetChild(0));
	vector<reference<ParseResult>> more;
	grammar::Collect(item_list.GetChild(1), more);
	for (auto &next : more) {
		member(next.get().Cast<ListParseResult>().GetChild(1));
	}
	auto data = Call(add ? "acl_function_category_add" : "acl_function_category_remove");
	data->args = {Value(category), Value::LIST(LogicalType::VARCHAR, std::move(specs))};
	return MgmtResult(transformer, std::move(data));
}

// AclDropFunctionCategory <- 'DROP' 'FUNCTION' 'CATEGORY' AclIfExists? AclName - the members and every grant on it go
// too
arena_ptr<TransformResultValue> FinalizeDropFunctionCategory(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_function_category");
	data->args = {Value(NameOf(list.GetChild(4), "a category name")), Value(DropMode(list, 3))};
	return MgmtResult(transformer, std::move(data));
}

// AclGrantSource <- 'GRANT' 'SOURCE' AclPath 'TO' 'ROLE' AclName / AclRevokeSource <- 'REVOKE' 'SOURCE' AclPath
// 'FROM' 'ROLE' AclName (spec 118.3): `<database>[.<schema>]`, the physical tree a catalog admin sees under
// platform.attached and the only sources it builds over; a revoke leaves what the role declared over it working
arena_ptr<TransformResultValue> FinalizeSourceGrant(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call(KeywordOf(list.GetChild(0)) == "grant" ? "acl_grant_source" : "acl_revoke_source");
	data->args = {Value(NameOf(list.GetChild(5), "a role name")), Value(PathOf(list.GetChild(2)))};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterSource <- 'ALTER' 'SOURCE' AclName AclSourceChange (spec 218): an attached physical catalog's own cache reset
// script at one level (spec 214) - AclSetCacheReset <- 'SET' 'CACHE' 'RESET' AclCacheResetLevel AclQuotedValue ('' =
// nothing at that level), AclDropCacheReset <- 'DROP' 'CACHE' 'RESET' AclCacheResetLevel? (every level, or one: back
// to the extension's default); AclCacheResetLevel <- 'TABLE' / 'SCHEMA' / 'SOURCE'
arena_ptr<TransformResultValue> FinalizeAlterSource(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto database = NameOf(list.GetChild(2), "a database name");
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclSetCacheReset") {
		auto data = Call("acl_set_source_cache_reset");
		auto level = StringUtil::Upper(KeywordOf(change.GetChild(3)));
		data->args = {Value(database), Value(level), Value(Quoted(transformer, change, 4, "a reset script", *data))};
		return MgmtResult(transformer, std::move(data));
	}
	auto data = Call("acl_drop_source_cache_reset");
	data->args = {Value(database)};
	auto &level = change.Child<OptionalParseResult>(3);
	if (level.HasResult()) {
		data->args.emplace_back(StringUtil::Upper(KeywordOf(level.GetResult())));
	}
	return MgmtResult(transformer, std::move(data));
}

// AclRefreshSource <- 'REFRESH' 'SOURCE' AclPath (spec 218): reset an attached physical catalog's metadata cache on
// every node (spec 214) - `<database>`, `<database>.<schema>` or `<database>.<schema>.<table>`, each part as written
arena_ptr<TransformResultValue> FinalizeRefreshSource(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto key = PathOf(list.GetChild(2));
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(key, path, error) || path.Size() == 0 || path.Size() > 3) {
		throw BinderException("acl admin: REFRESH SOURCE names a database, a schema of it, or a table of that - "
		                      "<database>[.<schema>[.<table>]]");
	}
	auto data = Call("acl_refresh_source");
	for (auto &part : path.Parts()) {
		data->args.emplace_back(part);
	}
	return MgmtResult(transformer, std::move(data));
}

// AclCreateResourceGroup <- 'CREATE' AclOrReplace? 'RESOURCE' 'GROUP' AclName 'WITH'? AclLimits? AclGroupClause*
// (spec 085) - a re-create replaces the limits, the roles bound to it stay; DEFAULT (spec 096: the principals bound to
// no group are its members) and COMMENT in any order, each once
arena_ptr<TransformResultValue> FinalizeCreateResourceGroup(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_create_resource_group");
	data->args = {Value(NameOf(list.GetChild(4), "a group name")), Value("{}"), Value(string()), Value(string())};
	auto &limits = list.Child<OptionalParseResult>(6);
	if (limits.HasResult()) {
		data->args[1] = Value(LimitsJson(transformer, limits.GetResult(), *data));
	}
	case_insensitive_set_t seen;
	for (auto &clause : Clauses(list, 7)) {
		auto &part = Strip(clause.get());
		if (part.Name() == "AclComment") {
			ClauseOnce(seen, "comment");
			data->args[2] = Value(Quoted(transformer, part.Cast<ListParseResult>(), 1, "comment", *data));
		} else {
			ClauseOnce(seen, "default"); // AclGroupDefault <- 'DEFAULT'
			data->args[3] = Value("true");
		}
	}
	return MgmtResult(transformer, std::move(data));
}

// AclAlterResourceGroup <- 'ALTER' 'RESOURCE' 'GROUP' AclName AclGroupChange (spec 096 / 120) - SET (limits): only the
// named limits change | SET COMMENT '…' | SET DEFAULT | DROP DEFAULT
arena_ptr<TransformResultValue> FinalizeAlterResourceGroup(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_alter_resource_group");
	data->args = {Value(NameOf(list.GetChild(3), "a group name")), Value(string()), Value(string())};
	auto &change = Strip(list.GetChild(4)).Cast<ListParseResult>();
	auto name = change.Name();
	if (name == "AclGroupSetLimits") {
		data->args[1] = Value("limits"); // AclGroupSetLimits <- 'SET' AclLimits
		data->args[2] = Value(LimitsJson(transformer, change.GetChild(1), *data));
	} else if (name == "AclGroupSetComment") {
		data->args[1] = Value("comment"); // AclGroupSetComment <- 'SET' AclComment
		data->args[2] = Value(Quoted(transformer, ClauseList(change.GetChild(1)), 1, "comment", *data));
	} else {
		// AclGroupSetDefault <- 'SET' 'DEFAULT' / AclGroupDropDefault <- 'DROP' 'DEFAULT'
		data->args[1] = Value("default");
		data->args[2] = Value(name == "AclGroupSetDefault" ? "true" : "false");
	}
	return MgmtResult(transformer, std::move(data));
}

// --- a session's scripts (spec 181) ------------------------------------------------------------------------------

//! `AclSessionScriptChange <- AclSetSessionScript / AclDropSessionScript / AclSetCallScript / AclDropCallScript` for
//! the script of `group` / `role` (a grant's when both): SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE],
//! or (spec 212) SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE] - the SQL one literal, stored as
//! written; the kind the writers' last argument
arena_ptr<TransformResultValue> SessionScriptCall(PEGTransformer &transformer, ParseResult &change_result,
                                                  const string &group, const string &role) {
	auto &change = Strip(change_result).Cast<ListParseResult>();
	auto name = change.Name();
	bool call = name == "AclSetCallScript" || name == "AclDropCallScript";
	Value kind(call ? "call" : "session");
	if (name == "AclDropSessionScript" || name == "AclDropCallScript") {
		// AclDropSessionScript <- 'DROP' 'SESSION' 'SCRIPT'; AclDropCallScript <- 'DROP' 'USER' 'CONTEXT' 'SCRIPT'
		auto data = Call("acl_drop_session_script");
		data->args = {Value(group), Value(role), kind};
		return MgmtResult(transformer, std::move(data));
	}
	// AclSetSessionScript <- 'SET' 'SESSION' 'SCRIPT' AclQuotedValue AclScriptOnError?
	// AclSetCallScript <- 'SET' 'USER' 'CONTEXT' 'SCRIPT' AclQuotedValue AclCallOnError?
	auto data = Call("acl_set_session_script");
	idx_t at = call ? 4 : 3;
	auto sql = Quoted(transformer, change, at, call ? "user context script" : "session script", *data);
	string on_error = "fail";
	auto &clause = change.Child<OptionalParseResult>(at + 1);
	if (clause.HasResult()) {
		// AclScriptOnError <- 'ON' 'ERROR' AclScriptAction; AclScriptAction <- AclScriptFail / AclScriptContinue
		// (AclCallAction <- AclCallFail / AclScriptContinue the same: a rule of one keyword reads as that keyword -
		// CONTINUE, else FAIL SESSION / FAIL CALL)
		auto &action = Strip(clause.GetResult()).Cast<ListParseResult>().GetChild(2);
		on_error = KeywordOf(action) == "continue" ? "continue" : "fail";
	}
	data->args = {Value(group), Value(role), Value(sql), Value(on_error), kind};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterRoleScript <- 'ALTER' 'ROLE' AclName AclSessionScriptChange
arena_ptr<TransformResultValue> FinalizeAlterRoleScript(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	return SessionScriptCall(transformer, list.GetChild(3), string(), NameOf(list.GetChild(2), "a role name"));
}

// AclAlterGroupScript <- 'ALTER' 'RESOURCE' 'GROUP' AclName AclGroupForRole? AclSessionScriptChange - FOR ROLE r is
// the role's grant of the group (AclGroupForRole <- 'FOR' 'ROLE' AclName)
arena_ptr<TransformResultValue> FinalizeAlterGroupScript(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto group = NameOf(list.GetChild(3), "a group name");
	string role;
	auto &for_role = list.Child<OptionalParseResult>(4);
	if (for_role.HasResult()) {
		role = NameOf(Strip(for_role.GetResult()).Cast<ListParseResult>().GetChild(2), "a role name");
	}
	return SessionScriptCall(transformer, list.GetChild(5), group, role);
}

// --- native users (spec 192) ---------------------------------------------------------------------------------------

//! `AclUserSecret <- AclUserPassword / AclUserVerifier` (each `'PASSWORD' | 'VERIFIER' AclQuotedValue`) as the spec's
//! field: `"password": …` or `"verifier": …`
string UserSecretField(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto &node = Strip(result);
	bool verifier = node.Name() == "AclUserVerifier";
	auto value = Quoted(transformer, node.Cast<ListParseResult>(), 1, verifier ? "a verifier" : "a password", data);
	return JsonQuote(verifier ? "verifier" : "password") + ":" + JsonQuote(value);
}

//! `AclNameList <- '(' AclName AclNameListMore* ')'` of `ROLES (r, …)` as a JSON array: each a role's name, read as
//! CREATE ROLE reads one (duckdb's identifier)
string UserRolesJson(ParseResult &result) {
	string out;
	for (auto &role : ListEntries(result)) {
		out += (out.empty() ? "" : ",") + JsonQuote(NameOf(role, "a role name"));
	}
	return "[" + out + "]";
}

//! `AclClaimItems` of `CLAIMS (name = value, …)` as a JSON object: the claims read as a role's are (ClaimsInto)
string UserClaimsJson(PEGTransformer &transformer, ParseResult &result, MgmtParseData &data) {
	auto slot = data.args.size();
	data.args.emplace_back();
	ClaimsInto(transformer, result, slot, data);
	auto csv = data.args[slot].IsNull() ? string() : data.args[slot].ToString();
	data.args.pop_back();
	string out;
	for (auto &claim : ReadClaims(csv)) {
		out += (out.empty() ? "" : ",") + JsonQuote(claim.first) + ":" + JsonQuote(claim.second);
	}
	return "{" + out + "}";
}

// AclCreateUser <- 'CREATE' 'USER' AclNameValue AclUserSecret AclUserRoles? AclUserClaims? AclComment? AclUserIn?
arena_ptr<TransformResultValue> FinalizeCreateUser(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_create_user");
	auto login = NameValueOf(transformer, list.GetChild(2), "a login", *data);
	auto spec = "{" + UserSecretField(transformer, list.GetChild(3), *data);
	auto &roles = list.Child<OptionalParseResult>(4);
	if (roles.HasResult()) {
		spec += ",\"roles\":" + UserRolesJson(ClauseList(roles.GetResult()).GetChild(1));
	}
	auto &claims = list.Child<OptionalParseResult>(5);
	if (claims.HasResult()) {
		spec += ",\"claims\":" + UserClaimsJson(transformer, ClauseList(claims.GetResult()).GetChild(1), *data);
	}
	auto &comment = list.Child<OptionalParseResult>(6);
	if (comment.HasResult()) {
		spec += ",\"comment\":" + JsonQuote(Quoted(transformer, ClauseList(comment.GetResult()), 1, "comment", *data));
	}
	auto &service = list.Child<OptionalParseResult>(7);
	if (service.HasResult()) {
		// AclUserIn <- 'IN' AclSecretServiceName (StringLiteral / AclName)
		auto &clause = ClauseList(service.GetResult());
		auto &value = Strip(clause.GetChild(1));
		auto named = value.Name() == "AclName" || value.Name() == "AclNameToken"
		                 ? NameOf(value, "a secrets service")
		                 : Quoted(transformer, clause, 1, "secrets service", *data);
		if (named.empty()) {
			throw BinderException("acl admin: IN names a secrets service - '' names none (leave it out for the one "
			                      "attached)");
		}
		spec += ",\"service\":" + JsonQuote(named);
	}
	data->args = {Value(login), Value(spec + "}")};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterUser <- 'ALTER' 'USER' AclNameValue AclUserChange - SET ROLES / CLAIMS / COMMENT change the user and keep
// their tickets (acl_alter_user); SET PASSWORD / VERIFIER is a new password and a new key (acl_reset_user_password)
arena_ptr<TransformResultValue> FinalizeAlterUser(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclAlterUserSecret") {
		// AclAlterUserSecret <- 'SET' AclUserSecret
		auto data = Call("acl_reset_user_password");
		auto login = NameValueOf(transformer, list.GetChild(2), "a login", *data);
		auto &secret = Strip(change.GetChild(1));
		bool verifier = secret.Name() == "AclUserVerifier";
		auto value =
		    Quoted(transformer, secret.Cast<ListParseResult>(), 1, verifier ? "a verifier" : "a password", *data);
		data->args = {Value(login), Value(value), Value::BOOLEAN(verifier)};
		return MgmtResult(transformer, std::move(data));
	}
	auto data = Call("acl_alter_user");
	auto login = NameValueOf(transformer, list.GetChild(2), "a login", *data);
	string spec;
	if (change.Name() == "AclAlterUserRoles") {
		// AclAlterUserRoles <- 'SET' 'ROLES' AclNameList
		spec = "{\"roles\":" + UserRolesJson(change.GetChild(2)) + "}";
	} else if (change.Name() == "AclAlterUserClaims") {
		// AclAlterUserClaims <- 'SET' 'CLAIMS' AclClaimItems
		spec = "{\"claims\":" + UserClaimsJson(transformer, change.GetChild(2), *data) + "}";
	} else {
		// AclAlterUserComment <- 'SET' AclComment (AclComment <- 'COMMENT' AclQuotedValue)
		spec = "{\"comment\":" +
		       JsonQuote(Quoted(transformer, Strip(change.GetChild(1)).Cast<ListParseResult>(), 1, "comment", *data)) +
		       "}";
	}
	data->args = {Value(login), Value(spec)};
	return MgmtResult(transformer, std::move(data));
}

// AclDropUser <- 'DROP' 'USER' AclIfExists? AclNameValue
arena_ptr<TransformResultValue> FinalizeDropUser(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_user");
	data->args = {Value(NameValueOf(transformer, list.GetChild(3), "a login", *data)), Value(DropMode(list, 2))};
	return MgmtResult(transformer, std::move(data));
}

// AclDropResourceGroup <- 'DROP' 'RESOURCE' 'GROUP' AclIfExists? AclName - its role bindings go too
// --- a pool acts for its users (spec 223) --------------------------------------------------------------------------

// AclAlterRoleActFor <- 'ALTER' 'ROLE' AclName AclActForChange; AclActForChange <- AclSetActFor / AclDropActFor;
// AclSetActFor <- 'SET' 'ACT' 'FOR' 'ROLES' AclNameList; AclDropActFor <- 'DROP' 'ACT' 'FOR'
arena_ptr<TransformResultValue> FinalizeAlterRoleActFor(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto role = NameOf(list.GetChild(2), "a role name");
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclDropActFor") {
		auto data = Call("acl_drop_act_for");
		data->args = {Value(role)};
		return MgmtResult(transformer, std::move(data));
	}
	auto data = Call("acl_set_act_for");
	data->args = {Value(role), Value(UserRolesJson(change.GetChild(4)))};
	return MgmtResult(transformer, std::move(data));
}

// AclAlterRoleDoors <- 'ALTER' 'ROLE' AclName AclDoorsChange; AclDoorsChange <- AclSetDoors / AclDropDoors;
// AclSetDoors <- 'SET' 'DOORS' AclDoorSet; AclDoorSet <- AclNameList / AclNoDoors; AclDropDoors <- 'DROP' 'DOORS'
arena_ptr<TransformResultValue> FinalizeAlterRoleDoors(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto role = NameOf(list.GetChild(2), "a role name");
	auto &change = Strip(list.GetChild(3)).Cast<ListParseResult>();
	if (change.Name() == "AclDropDoors") {
		auto data = Call("acl_drop_doors");
		data->args = {Value(role)};
		return MgmtResult(transformer, std::move(data));
	}
	auto &doors = Strip(change.GetChild(2));
	auto data = Call("acl_set_doors");
	data->args = {Value(role), Value(doors.Name() == "AclNoDoors" ? string("[]") : UserRolesJson(doors))};
	return MgmtResult(transformer, std::move(data));
}

arena_ptr<TransformResultValue> FinalizeDropResourceGroup(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = Call("acl_drop_resource_group");
	data->args = {Value(NameOf(list.GetChild(4), "a group name")), Value(DropMode(list, 3))};
	return MgmtResult(transformer, std::move(data));
}

// AclGrantResourceGroup <- 'GRANT' 'RESOURCE' 'GROUP' AclName 'TO' 'ROLE' AclName / AclRevokeResourceGroup <- 'REVOKE'
// 'RESOURCE' 'GROUP' AclName 'FROM' 'ROLE' AclName
arena_ptr<TransformResultValue> FinalizeResourceGroupGrant(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto grant = KeywordOf(list.GetChild(0)) == "grant";
	auto data = Call(grant ? "acl_grant_resource_group" : "acl_revoke_resource_group");
	data->args = {Value(NameOf(list.GetChild(6), "a role name")), Value(NameOf(list.GetChild(3), "a group name"))};
	return MgmtResult(transformer, std::move(data));
}

// --- the node's secrets service (spec 082) ----------------------------------------------------------------------

// AclGrantSecret <- 'GRANT' 'SECRET' AclNameValue 'TO' AclSecretPrincipal AclSecretService? / AclRevokeSecret <-
// 'REVOKE' 'SECRET' AclNameValue 'FROM' AclSecretPrincipal AclSecretService? - the service's own grant (tresor spec
// 009): to a ROLE or a GROUP, never to one user; the service the statement names (FROM | IN c) or the one attached
arena_ptr<TransformResultValue> FinalizeSecretGrant(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	bool grant = KeywordOf(list.GetChild(0)) == "grant";
	auto data = Call(grant ? "grant_secret" : "revoke_secret");
	data->secrets = true;
	auto name = NameValueOf(transformer, list.GetChild(2), "a secret name", *data);
	// AclSecretPrincipal <- AclSecretPrincipalKind AclNameValue (AclSecretPrincipalKind <- 'ROLE' / 'GROUP')
	auto &principal = Strip(list.GetChild(4)).Cast<ListParseResult>();
	auto kind = KeywordOf(principal.GetChild(0));
	auto who = NameValueOf(transformer, principal.GetChild(1), "a role or group", *data);
	string named;
	auto &service = list.Child<OptionalParseResult>(5);
	if (service.HasResult()) {
		// AclSecretService <- AclSecretServiceWord AclSecretServiceName (AclSecretServiceWord <- 'FROM' / 'IN';
		// AclSecretServiceName <- StringLiteral / AclName): one catalog's name, as an issuer's IN names it
		auto &clause = ClauseList(service.GetResult());
		auto &value = Strip(clause.GetChild(1));
		named = value.Name() == "AclName" || value.Name() == "AclNameToken"
		            ? NameOf(value, "a secrets service")
		            : Quoted(transformer, clause, 1, "secrets service", *data);
		if (named.empty()) {
			throw BinderException("acl admin: FROM | IN names a secrets service - '' names none (leave it out for "
			                      "the one attached)");
		}
	}
	if (name.empty() || who.empty()) {
		throw BinderException("acl admin: a secret and the role or group it goes to are named - '' names none");
	}
	data->args = {Value(name), Value(kind + ":" + who), Value(named)};
	return MgmtResult(transformer, std::move(data));
}

// --- a linked module's statements (spec 150 3g-3: RegisterMgmtRules) ------------------------------------------------

struct MgmtRulesEntry {
	string keyword;
	vector<MgmtStatementForm> forms;
	vector<GrammarChange> changes;
	string usage;
};

mutex &MgmtRulesLock() {
	static mutex lock;
	return lock;
}

vector<MgmtRulesEntry> &MgmtRulesRegistry() {
	static vector<MgmtRulesEntry> entries;
	return entries;
}

//! Whether an instance compiled its management grammar: a module registered after it would be read by no grammar
std::atomic<bool> &MgmtGrammarCompiledFlag() {
	static std::atomic<bool> compiled {false};
	return compiled;
}

//! The keyword of the module whose statement rule `rule` is ('' for acl's own)
string ModuleKeywordOf(const string &rule) {
	lock_guard<mutex> guard(MgmtRulesLock());
	for (auto &entry : MgmtRulesRegistry()) {
		for (auto &form : entry.forms) {
			if (form.statement == rule) {
				return entry.keyword;
			}
		}
	}
	return string();
}

//! A statement's management data - nullptr when the statement is not one a management rule answered
optional_ptr<MgmtParseData> MgmtDataOf(SQLStatement &statement) {
	if (statement.type != StatementType::EXTENSION_STATEMENT) {
		return nullptr;
	}
	auto &extension = statement.Cast<ExtensionStatement>();
	if (extension.extension.plan_function != RefuseMgmtPlan || !extension.parse_data) {
		return nullptr;
	}
	return &extension.parse_data->Cast<MgmtParseData>();
}

// Statement <- AclMgmtStatement: the alternative taken, transformed by its own rule
unique_ptr<SQLStatement> MgmtStatementOf(PEGTransformer &transformer, ParseResult &parse_result) {
	// through Statement's one part and AclMgmtStatement's choice - never into the rule taken, which has its transform
	reference<ParseResult> node = parse_result;
	while (true) {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
			continue;
		}
		if (current.type == ParseResultType::LIST &&
		    (current.Name() == "Statement" || current.Name() == "AclMgmtStatement") &&
		    current.Cast<ListParseResult>().GetChildren().size() == 1) {
			node = current.Cast<ListParseResult>().GetChild(0);
			continue;
		}
		break;
	}
	auto keyword = ModuleKeywordOf(node.get().Name());
	unique_ptr<SQLStatement> statement;
	if (keyword.empty()) {
		statement = transformer.Transform<unique_ptr<SQLStatement>>(node.get());
	} else {
		try {
			statement = transformer.Transform<unique_ptr<SQLStatement>>(node.get());
		} catch (ParserException &ex) {
			// a module's transform refuses in its own words - a ParserException here is no "the rules did not read"
			throw BinderException("acl admin: %s", ErrorData(ex).RawMessage());
		}
	}
	if (!keyword.empty()) {
		auto data = statement ? MgmtDataOf(*statement) : nullptr;
		if (!data) {
			throw BinderException("acl admin: the \"%s\" module's rule answered no management call", keyword);
		}
		data->module_keyword = keyword;
	}
	return statement;
}

arena_ptr<TransformResultValue> FinalizeStatement(PEGTransformer &transformer, ParseResult &parse_result) {
	return transformer.MakeResult<unique_ptr<SQLStatement>>(MgmtStatementOf(transformer, parse_result));
}

//! spec 200 stage 4: `USE SCHEMA <path>` / `USE <catalog>.<schema path>` as statements of the bound grammar
void AddUseStatementRules(vector<GrammarChange> &changes);

//! spec 200: `AclMgmtStatement` as a choice of duckdb's `Statement` - the rule taken, finished on the statement's
//! tokens
arena_ptr<TransformResultValue> FinalizeMgmtInStatement(PEGTransformer &transformer, ParseResult &parse_result);
//! spec 200: `ACL <management statement>` - the client's marker in front of it
arena_ptr<TransformResultValue> FinalizeMarkedMgmt(PEGTransformer &transformer, ParseResult &parse_result);

class AclMgmtGrammar final : public GrammarExtension {
public:
	//! `candidate`: a module's registration compiled beside the registered ones, before it is registered
	explicit AclMgmtGrammar(vector<MgmtRulesEntry> candidate_p = {}, bool in_statement_p = false)
	    : GrammarExtension(in_statement_p ? "acl_management_statements" : "acl_management",
	                       "acl: the management statements (spec 150)"),
	      candidate(std::move(candidate_p)), in_statement(in_statement_p) {
	}

	vector<GrammarChange> GetChanges() const override {
		vector<GrammarChange> changes;
		// a quoted value is '…' or "…" (checked against its token: one literal written plainly)
		changes.push_back(GrammarChange::AddRule("AclQuotedValue <- StringLiteral / Identifier"));
		changes.push_back(GrammarChange::AddRule("AclLevelWord <- 'ON' / 'ALL' / 'OFF' / 'DEFAULT' / Identifier"));
		// the operations of a node
		changes.push_back(
		    GrammarChange::AddRule("AclKillSession <- 'KILL' 'SESSION' AclQuotedValue", Start<FinalizeKill>));
		changes.push_back(GrammarChange::AddRule(
		    "AclSessionAuditLevel <- 'SET' 'SESSION' AclQuotedValue 'AUDIT' 'LEVEL' AclLevelWord",
		    Start<FinalizeAuditLevel>));
		changes.push_back(GrammarChange::AddRule("AclSessionRef <- 'CURRENT' / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclProfileSession <- 'PROFILE' 'SESSION' AclSessionRef AclLevelWord",
		                                         Start<FinalizeProfile>));
		changes.push_back(GrammarChange::AddRule("AclNodeVerb <- 'DRAIN' / 'RESUME'"));
		changes.push_back(GrammarChange::AddRule("AclNodeOperation <- AclNodeVerb 'NODE'", Start<FinalizeNode>));
		changes.push_back(GrammarChange::AddRule("AclSchemaPart <- '.' Identifier"));
		changes.push_back(GrammarChange::AddRule(
		    "AclMigrateCatalog <- 'MIGRATE' 'POLICY' 'CATALOG' Identifier AclSchemaPart?", Start<FinalizeMigrate>));
		// the values the compiler's scanner read, on duckdb's tokens: a word, a double-quoted name, either; a list's
		// items
		changes.push_back(GrammarChange::AddRule("AclWordToken <- Identifier"));
		changes.push_back(
		    GrammarChange::AddTerminalRuleOverride("AclWordToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::WORD);
		    }));
		// spec 150 4a: a name is read as duckdb's Identifier reads one - the keyword helper says which words are
		// reserved
		changes.push_back(GrammarChange::AddRule("AclNameToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclNameToken", [](const PEGKeywordHelper &keywords) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::NAME, &keywords);
		    }));
		changes.push_back(GrammarChange::AddRule("AclWordOrQuotedToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclWordOrQuotedToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::WORD_OR_QUOTED);
		    }));
		changes.push_back(GrammarChange::AddRule("AclNameValueToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclNameValueToken", [](const PEGKeywordHelper &keywords) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::NAME_VALUE, &keywords);
		    }));
		changes.push_back(GrammarChange::AddRule("AclDottedToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclDottedToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::DOTTED);
		    }));
		changes.push_back(GrammarChange::AddRule("AclPathToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclPathToken", [](const PEGKeywordHelper &keywords) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::PATH, &keywords);
		    }));
		// a function's path: its one part read as duckdb reads a function's name (`left`), a qualified one as a path
		changes.push_back(GrammarChange::AddRule("AclFunctionPathToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclFunctionPathToken", [](const PEGKeywordHelper &keywords) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::FUNCTION_PATH, &keywords);
		    }));
		changes.push_back(GrammarChange::AddRule("AclListToken <- Identifier"));
		changes.push_back(
		    GrammarChange::AddTerminalRuleOverride("AclListToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::LIST_ITEM);
		    }));
		changes.push_back(GrammarChange::AddRule("AclName <- AclNameToken"));
		changes.push_back(GrammarChange::AddRule("AclNameValue <- StringLiteral / AclNameValueToken / Identifier"));
		changes.push_back(GrammarChange::AddRule("AclListItem <- AclParenList / AclListToken"));
		changes.push_back(GrammarChange::AddRule("AclParenList <- '(' AclListItem* ')'"));
		changes.push_back(GrammarChange::AddRule("AclOrReplace <- 'OR' 'REPLACE'"));
		changes.push_back(GrammarChange::AddRule("AclIfNotExists <- 'IF' 'NOT' 'EXISTS'"));
		changes.push_back(GrammarChange::AddRule("AclIfExists <- 'IF' 'EXISTS'"));
		// roles, administration, mappings, view-as
		changes.push_back(GrammarChange::AddRule("AclRoleClaims <- 'CLAIMS' AclClaims"));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateRole <- 'CREATE' AclOrReplace? 'ROLE' AclIfNotExists? AclName AclRoleClaims?",
		    Start<FinalizeCreateRole>));
		changes.push_back(
		    GrammarChange::AddRule("AclAlterRoleComment <- 'ALTER' 'ROLE' AclName 'SET' 'COMMENT' AclQuotedValue",
		                           Start<FinalizeAlterRoleComment>));
		changes.push_back(GrammarChange::AddRule(
		    "AclAlterRoleClaims <- 'ALTER' 'ROLE' AclName 'SET' 'CLAIMS' AclClaims", Start<FinalizeAlterRoleClaims>));
		changes.push_back(
		    GrammarChange::AddRule("AclDropRole <- 'DROP' 'ROLE' AclIfExists? AclName", Start<FinalizeDropRole>));
		changes.push_back(GrammarChange::AddRule("AclGrantAdmin <- 'GRANT' 'ADMIN' AclWordToken 'TO' 'ROLE' AclName",
		                                         Start<FinalizeGrantAdmin>));
		changes.push_back(GrammarChange::AddRule("AclRevokeAdmin <- 'REVOKE' 'ADMIN' 'FROM' 'ROLE' AclName",
		                                         Start<FinalizeRevokeAdmin>));
		changes.push_back(
		    GrammarChange::AddRule("AclRevokeAdminScope <- 'REVOKE' 'ADMIN' AclWordToken 'FROM' 'ROLE' AclName",
		                           Start<FinalizeRevokeAdminScope>));
		changes.push_back(GrammarChange::AddRule("AclMapKind <- 'GROUP' / 'CLAIM'"));
		changes.push_back(GrammarChange::AddRule("AclMapScope <- 'CLIENT' / 'ISSUER'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclMapping <- AclMapKind AclQuotedValue 'FROM' AclMapScope AclNameValue 'TO' 'ROLE' AclName"));
		changes.push_back(GrammarChange::AddRule("AclMapRole <- 'MAP' AclMapping", Start<FinalizeMapRole>));
		changes.push_back(GrammarChange::AddRule("AclDropMap <- 'DROP' 'MAP' AclMapping", Start<FinalizeDropMap>));
		changes.push_back(GrammarChange::AddRule("AclViewAs <- 'SET' 'SESSION' 'VIEW' 'AS' 'ROLE' AclNameValue",
		                                         Start<FinalizeViewAs>));
		changes.push_back(
		    GrammarChange::AddRule("AclResetViewAs <- 'RESET' 'SESSION' 'VIEW' 'AS'", Start<FinalizeResetViewAs>));
		// spec 222: a session traced - its own (TRACE) or another's ('<id>' TRACE); `TRACE` is the prefix's marker
		// word, so it never heads a statement
		changes.push_back(GrammarChange::AddRule("AclTraceTarget <- 'TRACE' / AclQuotedValue 'TRACE'"));
		changes.push_back(GrammarChange::AddRule("AclTraceFor <- 'FOR' AclSignedNumber ('MINUTES' / 'MINUTE')"));
		changes.push_back(GrammarChange::AddRule("AclSessionTrace <- 'SET' 'SESSION' AclTraceTarget AclTraceFor?",
		                                         Start<FinalizeSessionTrace>));
		changes.push_back(GrammarChange::AddRule("AclResetSessionTrace <- 'RESET' 'SESSION' AclTraceTarget",
		                                         Start<FinalizeResetSessionTrace>));
		// the virtual catalog's objects: paths, lists and bodies as the compiler's Path / List / Body read them
		changes.push_back(GrammarChange::AddRule("AclPath <- AclPathToken"));
		changes.push_back(GrammarChange::AddRule("AclPathName <- StringLiteral / AclPathToken"));
		changes.push_back(GrammarChange::AddRule("AclFunctionPath <- AclFunctionPathToken"));
		changes.push_back(GrammarChange::AddRule("AclFunctionPathName <- StringLiteral / AclFunctionPathToken"));
		changes.push_back(GrammarChange::AddRule("AclList <- AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclBody <- AclTailToken+"));
		changes.push_back(GrammarChange::AddRule("AclComment <- 'COMMENT' AclQuotedValue"));
		// a value a module's statement reads (acl_mgmt_rules.hpp): a name that is a value, or a signed number
		changes.push_back(GrammarChange::AddRule("AclMinus <- '-'"));
		changes.push_back(GrammarChange::AddRule("AclSignedNumber <- AclMinus? NumberLiteral"));
		// a value: a word of the scanner's first (`true`, `v1.0`, `4` - an ordered choice keeps the first that reads,
		// and a name would take `v1` of `v1.0`), else a name (quoted, or in any script), else a signed number
		changes.push_back(GrammarChange::AddRule("AclValue <- AclDottedToken / AclNameValue / AclSignedNumber"));
		changes.push_back(GrammarChange::AddRule("AclPrimaryKey <- 'PRIMARY' 'KEY' AclList"));
		changes.push_back(GrammarChange::AddRule("AclColumnsClause <- 'COLUMNS' AclDeclaredList"));
		changes.push_back(GrammarChange::AddRule("AclRlsClause <- 'RLS' AclList"));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateCatalog <- 'CREATE' AclOrReplace? 'VIRTUAL' 'CATALOG' AclIfNotExists? AclName AclComment?",
		    Start<FinalizeCreateCatalog>));
		changes.push_back(GrammarChange::AddRule("AclRefFunction <- 'FUNCTION' AclPath AclParenList?"));
		changes.push_back(GrammarChange::AddRule("AclRefTarget <- AclRefFunction / AclPath"));
		changes.push_back(GrammarChange::AddRule("AclRefExpression <- 'EXPRESSION' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclRefCondition <- AclRefExpression / AclList"));
		changes.push_back(GrammarChange::AddRule("AclRefOn <- 'ON' AclRefCondition"));
		changes.push_back(GrammarChange::AddRule("AclRefCardinality <- 'CARDINALITY' AclWordToken"));
		changes.push_back(GrammarChange::AddRule("AclRefOptional <- 'OPTIONAL'"));
		changes.push_back(GrammarChange::AddRule("AclRefJoin <- 'JOIN' AclWordToken"));
		changes.push_back(
		    GrammarChange::AddRule("AclRefClause <- AclRefCardinality / AclRefOptional / AclRefJoin / AclComment"));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateReference <- 'CREATE' AclOrReplace? 'VIRTUAL' 'REFERENCE' AclIfNotExists? AclPath 'FROM' "
		    "AclPath 'TO' AclRefTarget AclRefOn? AclRefClause*",
		    Start<FinalizeCreateReference>));
		changes.push_back(GrammarChange::AddRule("AclSchemaSource <- 'FROM' / 'AS'"));
		changes.push_back(GrammarChange::AddRule("AclCreateSchema <- 'CREATE' AclOrReplace? 'VIRTUAL' 'SCHEMA' "
		                                         "AclIfNotExists? AclPath AclSchemaSource AclPathName AclComment?",
		                                         Start<FinalizeCreateSchema>));
		changes.push_back(GrammarChange::AddRule("AclViewClause <- AclPrimaryKey / AclComment"));
		changes.push_back(GrammarChange::AddRule("AclCreateView <- 'CREATE' AclOrReplace? 'VIRTUAL' 'VIEW' "
		                                         "AclIfNotExists? AclPath AclParenList? AclViewClause* 'AS' AclBody",
		                                         Start<FinalizeCreateView>));
		changes.push_back(GrammarChange::AddRule("AclScalarKind <- 'SCALAR'"));
		changes.push_back(GrammarChange::AddRule("AclTableFunctionKind <- 'TABLE' 'FUNCTION'"));
		changes.push_back(GrammarChange::AddRule("AclFunctionKind <- AclScalarKind / AclTableFunctionKind"));
		changes.push_back(GrammarChange::AddRule("AclReturnsTable <- 'TABLE'? AclParenList"));
		changes.push_back(GrammarChange::AddRule("AclReturnType <- AclReturnsTable / AclWordToken"));
		changes.push_back(GrammarChange::AddRule("AclReturns <- 'RETURNS' AclReturnType"));
		changes.push_back(GrammarChange::AddRule("AclAliasOf <- 'ALIAS' 'OF' AclFunctionPathName AclComment?"));
		changes.push_back(GrammarChange::AddRule("AclAsBody <- 'AS' AclBody"));
		changes.push_back(GrammarChange::AddRule("AclFunctionDefinition <- AclAliasOf / AclAsBody"));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateFunction <- 'CREATE' AclOrReplace? 'VIRTUAL' AclFunctionKind AclIfNotExists? AclPath "
		    "AclParenList? AclReturns? AclPrimaryKey? AclComment? AclFunctionDefinition",
		    Start<FinalizeCreateFunction>));
		changes.push_back(GrammarChange::AddRule("AclWriteVerb <- 'INSERT' / 'UPDATE'"));
		// spec 172: ON INSERT SET (<column> = <expression>, …) / ON UPDATE SET (…), read as duckdb's SET list
		changes.push_back(GrammarChange::AddRule("AclOnWriteClause <- 'ON' AclWriteVerb 'SET' AclList"));
		changes.push_back(GrammarChange::AddRule(
		    "AclTableClause <- AclColumnsClause / AclRlsClause / AclPrimaryKey / AclComment / AclOnWriteClause"));
		changes.push_back(GrammarChange::AddRule("AclCreateTable <- 'CREATE' AclOrReplace? 'VIRTUAL' 'TABLE' "
		                                         "AclIfNotExists? AclPath 'AS' AclPathName AclTableClause*",
		                                         Start<FinalizeCreateTable>));
		changes.push_back(GrammarChange::AddRule("AclAddView <- 'ADD' 'VIEW' AclPath AclParenList? 'AS' AclBody",
		                                         Start<FinalizeAddView>));
		changes.push_back(GrammarChange::AddRule("AclAddSchema <- 'ADD' 'SCHEMA' AclPathName 'AS' AclPath",
		                                         Start<FinalizeAddSchema>));
		changes.push_back(GrammarChange::AddRule("AclAddMacro <- 'MACRO' AclBody"));
		changes.push_back(GrammarChange::AddRule("AclAddAlias <- 'ALIAS' 'OF'? AclFunctionPathName"));
		changes.push_back(GrammarChange::AddRule("AclAddDefinition <- AclAddMacro / AclAddAlias"));
		changes.push_back(GrammarChange::AddRule(
		    "AclAddFunction <- 'ADD' AclFunctionKind AclPath AclParenList? AclReturns? AclAddDefinition",
		    Start<FinalizeAddFunction>));
		changes.push_back(GrammarChange::AddRule(
		    "AclAddTable <- 'ADD' 'TABLE' AclPathName 'AS' AclPath AclColumnsClause? AclRlsClause?",
		    Start<FinalizeAddTable>));
		// the objects changed and dropped
		changes.push_back(GrammarChange::AddRule("AclRefOptionalSet <- 'OPTIONAL' AclWordToken"));
		changes.push_back(
		    GrammarChange::AddRule("AclReferenceSet <- AclComment / AclRefCardinality / AclRefOptionalSet"));
		changes.push_back(
		    GrammarChange::AddRule("AclAlterReference <- 'ALTER' 'VIRTUAL' 'REFERENCE' AclPath 'SET' AclReferenceSet",
		                           Start<FinalizeAlterReference>));
		changes.push_back(GrammarChange::AddRule(
		    "AclAlterCatalog <- 'ALTER' 'VIRTUAL' 'CATALOG' AclName 'SET' AclComment", Start<FinalizeAlterCatalog>));
		changes.push_back(GrammarChange::AddRule("AclDropKey <- 'DROP' 'PRIMARY' 'KEY'"));
		changes.push_back(GrammarChange::AddRule("AclSetKey <- 'SET' AclPrimaryKey"));
		changes.push_back(GrammarChange::AddRule("AclSetTypes <- 'SET' 'TYPES' AclList"));
		changes.push_back(GrammarChange::AddRule("AclSetBody <- 'SET' 'AS' AclBody"));
		changes.push_back(GrammarChange::AddRule("AclSetPhys <- 'SET' 'PHYS' AclPathName"));
		changes.push_back(GrammarChange::AddRule("AclSetColumns <- 'SET' AclColumnsClause"));
		changes.push_back(GrammarChange::AddRule("AclSetRls <- 'SET' AclRlsClause"));
		changes.push_back(GrammarChange::AddRule("AclSetMacro <- 'SET' 'MACRO' AclBody"));
		changes.push_back(GrammarChange::AddRule("AclSetAlias <- 'SET' 'ALIAS' 'OF'? AclFunctionPathName"));
		changes.push_back(GrammarChange::AddRule("AclViewChange <- AclDropKey / AclSetKey / AclSetTypes / AclSetBody"));
		changes.push_back(GrammarChange::AddRule("AclAlterView <- 'ALTER' 'VIRTUAL' 'VIEW' AclPath AclViewChange",
		                                         Start<FinalizeAlterRelation>));
		changes.push_back(
		    GrammarChange::AddRule("AclFunctionChange <- AclDropKey / AclSetKey / AclSetMacro / AclSetAlias"));
		changes.push_back(
		    GrammarChange::AddRule("AclAlterFunction <- 'ALTER' 'VIRTUAL' AclFunctionKind AclPath AclFunctionChange",
		                           Start<FinalizeAlterFunction>));
		changes.push_back(GrammarChange::AddRule("AclSetOnWrite <- 'SET' 'ON' AclWriteVerb AclList"));
		changes.push_back(GrammarChange::AddRule("AclDropOnWrite <- 'DROP' 'ON' AclWriteVerb"));
		changes.push_back(
		    GrammarChange::AddRule("AclTableChange <- AclDropKey / AclSetKey / AclSetPhys / AclSetTypes / "
		                           "AclSetColumns / AclSetRls / AclSetOnWrite / AclDropOnWrite"));
		changes.push_back(GrammarChange::AddRule("AclAlterTable <- 'ALTER' 'VIRTUAL' 'TABLE' AclPath AclTableChange",
		                                         Start<FinalizeAlterRelation>));
		changes.push_back(GrammarChange::AddRule("AclPrune <- 'PRUNE'"));
		changes.push_back(GrammarChange::AddRule("AclRefresh <- 'REFRESH' AclPrune?"));
		changes.push_back(GrammarChange::AddRule("AclSetSchemaPhys <- 'SET' 'PHYS' AclPathName"));
		changes.push_back(GrammarChange::AddRule("AclSchemaChange <- AclRefresh / AclSetSchemaPhys"));
		changes.push_back(GrammarChange::AddRule("AclAlterSchema <- 'ALTER' 'VIRTUAL' 'SCHEMA' AclPath AclSchemaChange",
		                                         Start<FinalizeAlterSchema>));
		changes.push_back(
		    GrammarChange::AddRule("AclCommentReference <- 'COMMENT' 'ON' 'VIRTUAL' 'REFERENCE' AclPath 'IS' "
		                           "AclQuotedValue",
		                           Start<FinalizeCommentReference>));
		changes.push_back(GrammarChange::AddRule("AclCommentKind <- 'SCHEMA' / 'SCALAR' / 'TABLE' / 'VIEW'"));
		changes.push_back(GrammarChange::AddRule("AclCommentColumn <- 'COLUMN' AclName"));
		// a table function's form is a rule of its own: `TABLE function.t` is a table named in catalog `function`
		changes.push_back(GrammarChange::AddRule("AclCommentFunction <- 'COMMENT' 'ON' 'VIRTUAL' AclTableFunctionKind "
		                                         "AclPath AclCommentColumn? 'IS' AclQuotedValue",
		                                         Start<FinalizeCommentObject>));
		changes.push_back(GrammarChange::AddRule("AclCommentObject <- 'COMMENT' 'ON' 'VIRTUAL' AclCommentKind AclPath "
		                                         "AclCommentColumn? 'IS' AclQuotedValue",
		                                         Start<FinalizeCommentObject>));
		changes.push_back(GrammarChange::AddRule("AclCheckCatalog <- 'CHECK' 'VIRTUAL' 'CATALOG' AclName",
		                                         Start<FinalizeCheckCatalog>));
		changes.push_back(GrammarChange::AddRule("AclLoadQuery <- 'FROM' AclParenList"));
		changes.push_back(GrammarChange::AddRule("AclLoadSource <- AclLoadQuery / AclQuotedValue"));
		changes.push_back(
		    GrammarChange::AddRule("AclLoadPolicy <- 'LOAD' 'POLICY' AclLoadSource", Start<FinalizeLoadPolicy>));
		changes.push_back(
		    GrammarChange::AddRule("AclCheckLoad <- 'CHECK' 'POLICY' 'LOAD' AclLoadSource", Start<FinalizeCheckLoad>));
		// spec 239: the sets of files
		changes.push_back(GrammarChange::AddRule("AclSetParts <- 'CONTAINS' AclCapsList"));
		changes.push_back(GrammarChange::AddRule("AclSetPlaceKind <- 'CATALOG' / 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclSetPlace <- AclSetPlaceKind AclPath"));
		changes.push_back(GrammarChange::AddRule("AclSetPlaceMore <- ',' AclSetPlace"));
		changes.push_back(GrammarChange::AddRule("AclSetWithin <- 'IN' '(' AclSetPlace AclSetPlaceMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclCreatePolicySet <- 'CREATE' 'POLICY' 'SET' AclIfNotExists? "
		                                         "AclName AclSetParts AclSetWithin? AclComment?",
		                                         Start<FinalizeCreatePolicySet>));
		changes.push_back(GrammarChange::AddRule("AclSetSetParts <- 'SET' AclSetParts AclSetWithin?"));
		changes.push_back(GrammarChange::AddRule("AclSetSetRepository <- 'SET' 'REPOSITORY' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclSetDropRepository <- 'DROP' 'REPOSITORY'"));
		changes.push_back(GrammarChange::AddRule("AclSetSetComment <- 'SET' AclComment"));
		changes.push_back(GrammarChange::AddRule(
		    "AclSetChange <- AclSetSetParts / AclSetSetRepository / AclSetDropRepository / AclSetSetComment"));
		changes.push_back(GrammarChange::AddRule("AclAlterPolicySet <- 'ALTER' 'POLICY' 'SET' AclName AclSetChange",
		                                         Start<FinalizeAlterPolicySet>));
		changes.push_back(GrammarChange::AddRule("AclDropPolicySet <- 'DROP' 'POLICY' 'SET' AclIfExists? AclName",
		                                         Start<FinalizeDropPolicySet>));
		changes.push_back(GrammarChange::AddRule("AclSetEmpty <- 'EMPTY'"));
		changes.push_back(GrammarChange::AddRule("AclSetSource <- AclSetEmpty / AclLoadSource"));
		changes.push_back(GrammarChange::AddRule("AclSetRepository <- 'REPOSITORY' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclSetPlan <- 'PLAN' AclQuotedValue"));
		changes.push_back(
		    GrammarChange::AddRule("AclPlanPolicySet <- 'PLAN' 'POLICY' 'SET' AclName AclSetSource AclSetRepository?",
		                           Start<FinalizeSyncPolicySet>));
		changes.push_back(GrammarChange::AddRule(
		    "AclSyncPolicySet <- 'SYNC' 'POLICY' 'SET' AclName AclSetSource AclSetRepository? AclSetPlan?",
		    Start<FinalizeSyncPolicySet>));
		changes.push_back(
		    GrammarChange::AddRule("AclPlanPolicySets <- 'PLAN' 'POLICY' 'SETS' AclLoadSource AclSetRepository?",
		                           Start<FinalizeSyncPolicySets>));
		changes.push_back(GrammarChange::AddRule(
		    "AclSyncPolicySets <- 'SYNC' 'POLICY' 'SETS' AclLoadSource AclSetRepository? AclSetPlan?",
		    Start<FinalizeSyncPolicySets>));
		changes.push_back(GrammarChange::AddRule("AclExportKind <- 'SET' / 'CATALOG'"));
		changes.push_back(GrammarChange::AddRule("AclExportOf <- AclExportKind AclName"));
		changes.push_back(GrammarChange::AddRule("AclExportAsSql <- 'AS' 'SQL'"));
		changes.push_back(GrammarChange::AddRule("AclExportPolicy <- 'EXPORT' 'POLICY' AclExportOf? AclExportAsSql?",
		                                         Start<FinalizeExportPolicy>));
		changes.push_back(GrammarChange::AddRule("AclBackupPolicy <- 'BACKUP' 'POLICY'", Start<FinalizeBackupPolicy>));
		changes.push_back(GrammarChange::AddRule("AclRestorePolicy <- 'RESTORE' 'POLICY' AclLoadSource",
		                                         Start<FinalizeRestorePolicy>));
		changes.push_back(GrammarChange::AddRule("AclSetRight <- 'PLAN' / 'SYNC'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantPolicySet <- 'GRANT' AclSetRight 'ON' 'POLICY' 'SET' AclName 'TO' 'ROLE' AclName",
		    Start<FinalizePolicySetRight>));
		changes.push_back(GrammarChange::AddRule(
		    "AclRevokePolicySet <- 'REVOKE' AclSetRight 'ON' 'POLICY' 'SET' AclName 'FROM' 'ROLE' AclName",
		    Start<FinalizePolicySetRight>));
		changes.push_back(GrammarChange::AddRule("AclRemap <- 'REMAP' AclDeclaredList"));
		changes.push_back(GrammarChange::AddRule("AclAndMasks <- 'AND' 'MASKS'"));
		changes.push_back(GrammarChange::AddRule("AclDropMissing <- 'DROP' 'MISSING' 'COLUMNS' AclAndMasks?"));
		changes.push_back(GrammarChange::AddRule("AclRepairAction <- AclRemap / AclDropMissing"));
		changes.push_back(GrammarChange::AddRule("AclRepairTable <- 'REPAIR' 'VIRTUAL' 'TABLE' AclPath AclRepairAction",
		                                         Start<FinalizeRepairTable>));
		changes.push_back(GrammarChange::AddRule("AclAnalyzeCatalog <- 'ANALYZE' 'VIRTUAL' 'CATALOG' AclName",
		                                         Start<FinalizeAnalyzeCatalog>));
		// the kind is read only before a path: `ANALYZE VIRTUAL table.t` names catalog `table`
		changes.push_back(GrammarChange::AddRule("AclAnalyzeKind <- 'SCALAR' / 'VIEW' / 'TABLE'"));
		changes.push_back(GrammarChange::AddRule("AclAnalyzeFunctionTarget <- AclTableFunctionKind AclPath"));
		changes.push_back(GrammarChange::AddRule("AclAnalyzeKindTarget <- AclAnalyzeKind AclPath"));
		changes.push_back(
		    GrammarChange::AddRule("AclAnalyzeTarget <- AclAnalyzeFunctionTarget / AclAnalyzeKindTarget / AclPath"));
		changes.push_back(GrammarChange::AddRule("AclAnalyzeObject <- 'ANALYZE' 'VIRTUAL' AclAnalyzeTarget",
		                                         Start<FinalizeAnalyzeObject>));
		changes.push_back(GrammarChange::AddRule("AclCascade <- 'CASCADE'"));
		changes.push_back(GrammarChange::AddRule("AclDropRelation <- 'DROP' 'RELATION' AclIfExists? AclPath",
		                                         Start<FinalizeDropRelation>));
		changes.push_back(GrammarChange::AddRule(
		    "AclDropReference <- 'DROP' 'VIRTUAL'? 'REFERENCE' AclIfExists? AclPath", Start<FinalizeDropReference>));
		changes.push_back(
		    GrammarChange::AddRule("AclDropCatalog <- 'DROP' 'VIRTUAL' 'CATALOG' AclIfExists? AclName AclCascade?",
		                           Start<FinalizeDropCatalog>));
		changes.push_back(GrammarChange::AddRule(
		    "AclDropSchema <- 'DROP' 'VIRTUAL' 'SCHEMA' AclIfExists? AclPath AclCascade?", Start<FinalizeDropSchema>));
		changes.push_back(GrammarChange::AddRule(
		    "AclDropFunction <- 'DROP' 'VIRTUAL' AclFunctionKind AclIfExists? AclPath", Start<FinalizeDropFunction>));
		changes.push_back(GrammarChange::AddRule("AclDropObjectKind <- 'TABLE' / 'VIEW'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclDropObject <- 'DROP' 'VIRTUAL' AclDropObjectKind AclIfExists? AclPath", Start<FinalizeDropObject>));
		// grants
		// a capability is a value (`select`, `create` - keywords), never a name: the scanner's word or a quoted one
		changes.push_back(GrammarChange::AddRule("AclCapsEntry <- AclWordOrQuotedToken?"));
		changes.push_back(GrammarChange::AddRule("AclCapsMore <- ',' AclCapsEntry"));
		changes.push_back(GrammarChange::AddRule("AclCapsList <- '(' AclCapsEntry AclCapsMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclWithCaps <- 'WITH' AclCapsList"));
		changes.push_back(GrammarChange::AddRule("AclCapsClause <- 'CAPS' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclMainClause <- 'MAIN'"));
		// spec 158: a column list - a grant's and an object's own - is duckdb's SELECT list
		changes.push_back(GrammarChange::AddRule("AclGrantColumnItems <- '(' TargetList ')'"));
		changes.push_back(
		    GrammarChange::AddRule("AclGrantColumnList <- AclGrantColumnItems / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclGrantColumnsClause <- 'COLUMNS' AclGrantColumnList"));
		changes.push_back(GrammarChange::AddRule("AclDeclaredItems <- '(' TargetList ')'"));
		changes.push_back(
		    GrammarChange::AddRule("AclDeclaredList <- AclDeclaredItems / AclParenList / AclQuotedValue"));
		// spec 167: the versions of a time-travel table - duckdb's AT clause, its BETWEEN operands
		changes.push_back(GrammarChange::AddRule("AclVersionsWord <- 'CURRENT' / 'ANY'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclVersionsBetween <- 'BETWEEN' OtherOperatorExpression 'AND' OtherOperatorExpression"));
		changes.push_back(GrammarChange::AddRule(
		    "AclVersionsSpec <- AclVersionsBetween / AtClause / AclVersionsWord / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclVersionsClause <- 'VERSIONS' AclVersionsSpec"));
		changes.push_back(GrammarChange::AddRule("AclMaskClause <- 'MASK' AclList"));
		changes.push_back(GrammarChange::AddRule("AclObjectClause <- AclWithCaps / AclCapsClause / AclRlsClause / "
		                                         "AclGrantColumnsClause / AclVersionsClause / AclMaskClause"));
		changes.push_back(GrammarChange::AddRule("AclGrantClause <- AclObjectClause / AclMainClause"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantCatalog <- 'GRANT' 'CATALOG' AclName 'TO' 'ROLE' AclName AclGrantClause* AclComment?",
		    Start<FinalizeGrantCatalog>));
		changes.push_back(GrammarChange::AddRule("AclInto <- 'INTO' AclPathName"));
		changes.push_back(GrammarChange::AddRule("AclVirtualOnly <- 'VIRTUAL' 'ONLY'"));
		changes.push_back(GrammarChange::AddRule("AclSchemaHome <- AclInto / AclVirtualOnly"));
		changes.push_back(GrammarChange::AddRule("AclGrantSchema <- 'GRANT' 'SCHEMA' AclPath 'TO' 'ROLE' AclName "
		                                         "AclObjectClause* AclSchemaHome? AclComment?",
		                                         Start<FinalizeGrantSchema>));
		changes.push_back(GrammarChange::AddRule("AclObjectKind <- 'TABLE' / 'VIEW' / 'OBJECT'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantObject <- 'GRANT' AclObjectKind AclPath 'TO' AclRoleTarget AclObjectClause* AclComment?",
		    Start<FinalizeGrantObject>));
		changes.push_back(GrammarChange::AddRule("AclRevokeCatalog <- 'REVOKE' 'CATALOG' AclName 'FROM' 'ROLE' AclName",
		                                         Start<FinalizeRevokeCatalog>));
		changes.push_back(GrammarChange::AddRule("AclRevokeSchema <- 'REVOKE' 'SCHEMA' AclPath 'FROM' 'ROLE' AclName",
		                                         Start<FinalizeRevokeSchema>));
		changes.push_back(GrammarChange::AddRule(
		    "AclRevokeObject <- 'REVOKE' AclObjectKind AclPath 'FROM' AclRoleTarget", Start<FinalizeRevokeObject>));
		changes.push_back(GrammarChange::AddRule("AclSetRlsValue <- 'RLS' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclSetColumnsValue <- 'COLUMNS' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclSetMainValue <- 'MAIN' AclWordToken"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantSet <- AclCapsClause / AclSetRlsValue / AclSetColumnsValue / AclSetMainValue"));
		changes.push_back(GrammarChange::AddRule(
		    "AclAlterGrant <- 'ALTER' 'GRANT' 'CATALOG' AclName 'TO' 'ROLE' AclName 'SET' AclGrantSet",
		    Start<FinalizeAlterGrant>));
		// issuers and clients (spec 095)
		changes.push_back(GrammarChange::AddRule("AclSecretIn <- 'IN' AclName"));
		changes.push_back(GrammarChange::AddRule("AclUrlClause <- 'URL' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclFromSecret <- 'FROM' 'SECRET' AclNameValue AclSecretIn?"));
		changes.push_back(
		    GrammarChange::AddRule("AclClientSecret <- 'CLIENT' 'FROM' 'SECRET' AclNameValue AclSecretIn?"));
		// spec 150 4c: a client's lists as rules - a value a word, a dotted word, a signed number or a quoted one; a
		// claim path words joined by `.`, a name, or quoted; a list that does not read so is its own refusal
		// (AclParenList, the last alternative but the legacy quoted form)
		changes.push_back(GrammarChange::AddRule("AclItemEntry <- AclValue?"));
		changes.push_back(GrammarChange::AddRule("AclItemMore <- ',' AclItemEntry"));
		changes.push_back(GrammarChange::AddRule("AclItems <- '(' AclItemEntry AclItemMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclItemList <- AclItems / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclClaimPath <- AclDottedToken / AclNameValue"));
		changes.push_back(GrammarChange::AddRule("AclRequireContains <- StringLiteral 'IN' AclClaimPath"));
		// a condition's own path is never a single-quoted string: `'v' …` is the contains form, as the text reader took
		// it (`'admin' IN (groups)` would read as the path admin) - a quoted path is double-quoted or backticked
		changes.push_back(GrammarChange::AddRule("AclRequirePath <- AclDottedToken / AclNameValueToken / Identifier"));
		changes.push_back(GrammarChange::AddRule("AclRequireIn <- AclRequirePath 'IN' AclItems"));
		changes.push_back(GrammarChange::AddRule("AclRequireLike <- AclRequirePath 'LIKE' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclRequireEq <- AclRequirePath '=' AclValue"));
		changes.push_back(GrammarChange::AddRule(
		    "AclRequireCondition <- AclRequireContains / AclRequireIn / AclRequireLike / AclRequireEq"));
		changes.push_back(GrammarChange::AddRule("AclRequireEntry <- AclRequireCondition?"));
		changes.push_back(GrammarChange::AddRule("AclRequireMore <- ',' AclRequireEntry"));
		changes.push_back(GrammarChange::AddRule("AclRequireList <- '(' AclRequireEntry AclRequireMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclClaimPathEntry <- AclClaimPath?"));
		changes.push_back(GrammarChange::AddRule("AclClaimPathMore <- ',' AclClaimPathEntry"));
		changes.push_back(GrammarChange::AddRule("AclClaimPaths <- '(' AclClaimPathEntry AclClaimPathMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclAttrConstant <- 'CONSTANT' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclAttrValue <- AclAttrConstant / AclClaimPaths / AclClaimPath"));
		changes.push_back(GrammarChange::AddRule("AclAttrName <- AclWordToken / AclNameValueToken / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclAttribute <- AclAttrName '=' AclAttrValue"));
		// spec 150 4d: a role's claims - named as an attribute is, each value a value
		changes.push_back(GrammarChange::AddRule("AclClaimItem <- AclAttrName '=' AclValue"));
		changes.push_back(GrammarChange::AddRule("AclClaimEntry <- AclClaimItem?"));
		changes.push_back(GrammarChange::AddRule("AclClaimMore <- ',' AclClaimEntry"));
		changes.push_back(GrammarChange::AddRule("AclClaimItems <- '(' AclClaimEntry AclClaimMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclClaims <- AclClaimItems / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclAttributeEntry <- AclAttribute?"));
		changes.push_back(GrammarChange::AddRule("AclAttributeMore <- ',' AclAttributeEntry"));
		changes.push_back(GrammarChange::AddRule("AclAttributeList <- '(' AclAttributeEntry AclAttributeMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclClaimMapping <- AclClaimPath '=>' AclClaimPath"));
		changes.push_back(GrammarChange::AddRule("AclClaimMapEntry <- AclClaimMapping?"));
		changes.push_back(GrammarChange::AddRule("AclClaimMapMore <- ',' AclClaimMapEntry"));
		changes.push_back(GrammarChange::AddRule("AclClaimMapList <- '(' AclClaimMapEntry AclClaimMapMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclAudiences <- 'AUDIENCES' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclAzp <- 'AZP' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclRequireArg <- AclRequireList / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclRequire <- 'REQUIRE' AclRequireArg"));
		changes.push_back(GrammarChange::AddRule("AclRolesFrom <- 'ROLES' 'FROM' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclRolesConstant <- 'ROLES' 'CONSTANT' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclRoleClaim <- 'ROLE' 'CLAIM' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclUnmappedAs <- 'IGNORE' / AclAsRole"));
		changes.push_back(GrammarChange::AddRule("AclAsRole <- 'AS' 'ROLE'"));
		changes.push_back(GrammarChange::AddRule("AclUnmapped <- 'UNMAPPED' AclUnmappedAs"));
		changes.push_back(
		    GrammarChange::AddRule("AclAttributesArg <- AclAttributeList / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclAttributes <- 'ATTRIBUTES' AclAttributesArg"));
		changes.push_back(GrammarChange::AddRule("AclClaimMapArg <- AclClaimMapList / AclParenList / AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclClaimMap <- 'CLAIM' 'MAP' AclClaimMapArg"));
		changes.push_back(GrammarChange::AddRule("AclSubject <- 'SUBJECT' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclTokenType <- 'TOKEN' 'TYPE' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclFlows <- 'FLOWS' AclItemList"));
		changes.push_back(GrammarChange::AddRule("AclClientId <- 'CLIENT' 'ID' AclQuotedValue"));
		// what is never written into the policy - read with its value, so the refusal says where it goes
		changes.push_back(GrammarChange::AddRule("AclClientSecretValue <- 'CLIENT' 'SECRET' AclList?"));
		changes.push_back(GrammarChange::AddRule("AclKeysWord <- 'KEYS' / 'ALGS'"));
		changes.push_back(GrammarChange::AddRule("AclKeysClause <- AclKeysWord AclList?"));
		changes.push_back(GrammarChange::AddRule(
		    "AclClientCommon <- AclAudiences / AclAzp / AclRequire / AclRolesFrom / AclRolesConstant / AclRoleClaim / "
		    "AclUnmapped / AclAttributes / AclClaimMap / AclSubject / AclTokenType / AclFlows / AclClientId / "
		    "AclClientSecretValue / AclKeysClause"));
		changes.push_back(GrammarChange::AddRule("AclKubernetes <- 'KUBERNETES'"));
		// the issuer's own clauses - its URL, its secret, KUBERNETES (spec 225) -, the implicit client's CLIENT FROM
		// SECRET
		changes.push_back(GrammarChange::AddRule(
		    "AclIssuerClause <- AclUrlClause / AclFromSecret / AclKubernetes / AclClientSecret / AclClientCommon"));
		// a client's own: its FROM SECRET
		changes.push_back(GrammarChange::AddRule("AclClientClause <- AclFromSecret / AclClientCommon"));
		changes.push_back(GrammarChange::AddRule("AclIssuerName <- StringLiteral / AclNameToken"));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateIssuer <- 'CREATE' AclOrReplace? 'ISSUER' AclIfNotExists? AclIssuerName AclIssuerClause*",
		    Start<FinalizeCreateIssuer>));
		changes.push_back(GrammarChange::AddRule("AclCreateClient <- 'CREATE' AclOrReplace? 'CLIENT' AclIfNotExists? "
		                                         "AclNameValue 'ISSUER' AclNameValue AclClientClause*",
		                                         Start<FinalizeCreateClient>));
		changes.push_back(GrammarChange::AddRule("AclIssuerDropSecret <- 'DROP' 'CLIENT'? 'FROM' 'SECRET'"));
		changes.push_back(GrammarChange::AddRule("AclIssuerSet <- 'SET' AclIssuerClause+"));
		changes.push_back(GrammarChange::AddRule("AclIssuerDropKubernetes <- 'DROP' 'KUBERNETES'"));
		changes.push_back(
		    GrammarChange::AddRule("AclIssuerChange <- AclIssuerDropSecret / AclIssuerDropKubernetes / AclIssuerSet"));
		changes.push_back(GrammarChange::AddRule("AclAlterIssuer <- 'ALTER' 'ISSUER' AclNameValue AclIssuerChange",
		                                         Start<FinalizeAlterIssuer>));
		changes.push_back(GrammarChange::AddRule("AclClientDropSecret <- 'DROP' 'FROM' 'SECRET'"));
		changes.push_back(GrammarChange::AddRule("AclClientSet <- 'SET' AclClientClause+"));
		changes.push_back(GrammarChange::AddRule("AclClientChange <- AclClientDropSecret / AclClientSet"));
		changes.push_back(GrammarChange::AddRule("AclAlterClient <- 'ALTER' 'CLIENT' AclNameValue AclClientChange",
		                                         Start<FinalizeAlterClient>));
		changes.push_back(GrammarChange::AddRule("AclIdentityKind <- 'ISSUER' / 'CLIENT'"));
		changes.push_back(GrammarChange::AddRule("AclDropIdentity <- 'DROP' AclIdentityKind AclIfExists? AclNameValue",
		                                         Start<FinalizeDropIdentity>));
		// function grants and categories (spec 072), platform's point grants (spec 117), sources (spec 118.3),
		// resource groups (spec 085)
		changes.push_back(GrammarChange::AddRule("AclAllRoles <- 'ALL' 'ROLES'"));
		changes.push_back(GrammarChange::AddRule("AclOneRole <- 'ROLE' AclName"));
		changes.push_back(GrammarChange::AddRule("AclRoleTarget <- AclAllRoles / AclOneRole"));
		changes.push_back(GrammarChange::AddRule("AclGrantFunctionKind <- 'TABLE' / 'SCALAR'"));
		changes.push_back(GrammarChange::AddRule("AclFunctionSpec <- AclFunctionPath AclGrantFunctionKind?"));
		changes.push_back(GrammarChange::AddRule("AclFunctionGrantVerb <- 'GRANT' / 'DENY'"));
		changes.push_back(GrammarChange::AddRule("AclAsUser <- 'AS' 'USER'")); // spec 207
		changes.push_back(
		    GrammarChange::AddRule("AclGrantFunctionCategory <- AclFunctionGrantVerb 'FUNCTION' 'CATEGORY' "
		                           "AclName 'TO' AclRoleTarget AclAsUser?",
		                           Start<FinalizeGrantFunctionCategory>));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantFunction <- AclFunctionGrantVerb 'FUNCTION' AclFunctionSpec 'TO' AclRoleTarget AclAsUser?",
		    Start<FinalizeGrantFunction>));
		changes.push_back(GrammarChange::AddRule(
		    "AclRevokeFunctionCategory <- 'REVOKE' 'FUNCTION' 'CATEGORY' AclName 'FROM' AclRoleTarget",
		    Start<FinalizeRevokeFunctionCategory>));
		changes.push_back(
		    GrammarChange::AddRule("AclRevokeFunction <- 'REVOKE' 'FUNCTION' AclFunctionSpec 'FROM' AclRoleTarget",
		                           Start<FinalizeRevokeFunction>));
		changes.push_back(
		    GrammarChange::AddRule("AclDenyView <- 'DENY' 'VIEW' AclPath 'TO' AclRoleTarget", Start<FinalizeDenyView>));
		changes.push_back(GrammarChange::AddRule(
		    "AclCreateFunctionCategory <- 'CREATE' AclOrReplace? 'FUNCTION' 'CATEGORY' AclName AclComment?",
		    Start<FinalizeCreateFunctionCategory>));
		changes.push_back(GrammarChange::AddRule("AclCategoryComment <- 'SET' AclComment"));
		changes.push_back(GrammarChange::AddRule("AclCategoryVerb <- 'ADD' / 'DROP'"));
		changes.push_back(GrammarChange::AddRule("AclCategoryMemberMore <- ',' AclFunctionSpec"));
		changes.push_back(GrammarChange::AddRule("AclCategoryMemberItems <- AclFunctionSpec AclCategoryMemberMore*"));
		changes.push_back(GrammarChange::AddRule("AclCategoryMemberList <- '(' AclCategoryMemberItems? ')'"));
		changes.push_back(GrammarChange::AddRule("AclCategoryMembers <- AclCategoryVerb AclCategoryMemberList"));
		changes.push_back(GrammarChange::AddRule("AclCategoryChange <- AclCategoryComment / AclCategoryMembers"));
		changes.push_back(GrammarChange::AddRule(
		    "AclAlterFunctionCategory <- 'ALTER' 'FUNCTION' 'CATEGORY' AclName AclCategoryChange",
		    Start<FinalizeAlterFunctionCategory>));
		changes.push_back(
		    GrammarChange::AddRule("AclDropFunctionCategory <- 'DROP' 'FUNCTION' 'CATEGORY' AclIfExists? AclName",
		                           Start<FinalizeDropFunctionCategory>));
		changes.push_back(GrammarChange::AddRule("AclGrantSource <- 'GRANT' 'SOURCE' AclPath 'TO' 'ROLE' AclName",
		                                         Start<FinalizeSourceGrant>));
		changes.push_back(GrammarChange::AddRule("AclRevokeSource <- 'REVOKE' 'SOURCE' AclPath 'FROM' 'ROLE' AclName",
		                                         Start<FinalizeSourceGrant>));
		// spec 218: a source's cache reset scripts (spec 214) and its refresh
		changes.push_back(GrammarChange::AddRule("AclCacheResetLevel <- 'TABLE' / 'SCHEMA' / 'SOURCE'"));
		changes.push_back(
		    GrammarChange::AddRule("AclSetCacheReset <- 'SET' 'CACHE' 'RESET' AclCacheResetLevel AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclDropCacheReset <- 'DROP' 'CACHE' 'RESET' AclCacheResetLevel?"));
		changes.push_back(GrammarChange::AddRule("AclSourceChange <- AclSetCacheReset / AclDropCacheReset"));
		changes.push_back(GrammarChange::AddRule("AclAlterSource <- 'ALTER' 'SOURCE' AclName AclSourceChange",
		                                         Start<FinalizeAlterSource>));
		changes.push_back(
		    GrammarChange::AddRule("AclRefreshSource <- 'REFRESH' 'SOURCE' AclPath", Start<FinalizeRefreshSource>));
		// spec 150 4b: a group's limits as a rule - a word, `=` or not, a value (a quoted one, a word, a signed number)
		changes.push_back(GrammarChange::AddRule("AclLimitRunToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclLimitRunToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::RUN);
		    }));
		changes.push_back(GrammarChange::AddRule("AclLimitValue <- AclLimitRunToken / AclSignedNumber / AclNameValue"));
		changes.push_back(GrammarChange::AddRule("AclLimitItem <- AclWordToken '='? AclLimitValue"));
		changes.push_back(GrammarChange::AddRule("AclLimitEntry <- AclLimitItem?"));
		changes.push_back(GrammarChange::AddRule("AclLimitMore <- ',' AclLimitEntry"));
		changes.push_back(GrammarChange::AddRule("AclLimits <- '(' AclLimitEntry AclLimitMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclGroupDefault <- 'DEFAULT'"));
		changes.push_back(GrammarChange::AddRule("AclGroupClause <- AclGroupDefault / AclComment"));
		changes.push_back(GrammarChange::AddRule("AclCreateResourceGroup <- 'CREATE' AclOrReplace? 'RESOURCE' 'GROUP' "
		                                         "AclName 'WITH'? AclLimits? AclGroupClause*",
		                                         Start<FinalizeCreateResourceGroup>));
		changes.push_back(GrammarChange::AddRule("AclGroupSetLimits <- 'SET' AclLimits"));
		changes.push_back(GrammarChange::AddRule("AclGroupSetComment <- 'SET' AclComment"));
		changes.push_back(GrammarChange::AddRule("AclGroupSetDefault <- 'SET' 'DEFAULT'"));
		changes.push_back(GrammarChange::AddRule("AclGroupDropDefault <- 'DROP' 'DEFAULT'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGroupChange <- AclGroupSetLimits / AclGroupSetComment / AclGroupSetDefault / AclGroupDropDefault"));
		changes.push_back(
		    GrammarChange::AddRule("AclAlterResourceGroup <- 'ALTER' 'RESOURCE' 'GROUP' AclName AclGroupChange",
		                           Start<FinalizeAlterResourceGroup>));
		// spec 181: a session's scripts - a group's, a role's, a role's grant of the group
		changes.push_back(GrammarChange::AddRule("AclScriptFail <- 'FAIL' 'SESSION'"));
		changes.push_back(GrammarChange::AddRule("AclScriptContinue <- 'CONTINUE'"));
		changes.push_back(GrammarChange::AddRule("AclScriptAction <- AclScriptFail / AclScriptContinue"));
		changes.push_back(GrammarChange::AddRule("AclScriptOnError <- 'ON' 'ERROR' AclScriptAction"));
		changes.push_back(
		    GrammarChange::AddRule("AclSetSessionScript <- 'SET' 'SESSION' 'SCRIPT' AclQuotedValue AclScriptOnError?"));
		changes.push_back(GrammarChange::AddRule("AclDropSessionScript <- 'DROP' 'SESSION' 'SCRIPT'"));
		// spec 212: a user context script - run on each call in the user's context, beside the session's
		changes.push_back(GrammarChange::AddRule("AclCallFail <- 'FAIL' 'CALL'"));
		changes.push_back(GrammarChange::AddRule("AclCallAction <- AclCallFail / AclScriptContinue"));
		changes.push_back(GrammarChange::AddRule("AclCallOnError <- 'ON' 'ERROR' AclCallAction"));
		changes.push_back(GrammarChange::AddRule(
		    "AclSetCallScript <- 'SET' 'USER' 'CONTEXT' 'SCRIPT' AclQuotedValue AclCallOnError?"));
		changes.push_back(GrammarChange::AddRule("AclDropCallScript <- 'DROP' 'USER' 'CONTEXT' 'SCRIPT'"));
		changes.push_back(GrammarChange::AddRule("AclSessionScriptChange <- AclSetSessionScript / AclDropSessionScript "
		                                         "/ AclSetCallScript / AclDropCallScript"));
		changes.push_back(GrammarChange::AddRule("AclGroupForRole <- 'FOR' 'ROLE' AclName"));
		changes.push_back(GrammarChange::AddRule(
		    "AclAlterGroupScript <- 'ALTER' 'RESOURCE' 'GROUP' AclName AclGroupForRole? AclSessionScriptChange",
		    Start<FinalizeAlterGroupScript>));
		changes.push_back(GrammarChange::AddRule("AclAlterRoleScript <- 'ALTER' 'ROLE' AclName AclSessionScriptChange",
		                                         Start<FinalizeAlterRoleScript>));
		changes.push_back(
		    GrammarChange::AddRule("AclDropResourceGroup <- 'DROP' 'RESOURCE' 'GROUP' AclIfExists? AclName",
		                           Start<FinalizeDropResourceGroup>));
		changes.push_back(
		    GrammarChange::AddRule("AclGrantResourceGroup <- 'GRANT' 'RESOURCE' 'GROUP' AclName 'TO' 'ROLE' AclName",
		                           Start<FinalizeResourceGroupGrant>));
		changes.push_back(GrammarChange::AddRule(
		    "AclRevokeResourceGroup <- 'REVOKE' 'RESOURCE' 'GROUP' AclName 'FROM' 'ROLE' AclName",
		    Start<FinalizeResourceGroupGrant>));
		// spec 192: native users
		changes.push_back(GrammarChange::AddRule("AclUserPassword <- 'PASSWORD' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclUserVerifier <- 'VERIFIER' AclQuotedValue"));
		changes.push_back(GrammarChange::AddRule("AclUserSecret <- AclUserPassword / AclUserVerifier"));
		changes.push_back(GrammarChange::AddRule("AclNameListMore <- ',' AclName"));
		changes.push_back(GrammarChange::AddRule("AclNameList <- '(' AclName AclNameListMore* ')'"));
		changes.push_back(GrammarChange::AddRule("AclUserRoles <- 'ROLES' AclNameList"));
		changes.push_back(GrammarChange::AddRule("AclUserClaims <- 'CLAIMS' AclClaimItems"));
		changes.push_back(GrammarChange::AddRule("AclUserIn <- 'IN' AclSecretServiceName"));
		changes.push_back(GrammarChange::AddRule("AclCreateUser <- 'CREATE' 'USER' AclNameValue AclUserSecret "
		                                         "AclUserRoles? AclUserClaims? AclComment? AclUserIn?",
		                                         Start<FinalizeCreateUser>));
		changes.push_back(GrammarChange::AddRule("AclAlterUserRoles <- 'SET' 'ROLES' AclNameList"));
		// spec 223: the roles a pool's role may act for
		changes.push_back(GrammarChange::AddRule("AclSetActFor <- 'SET' 'ACT' 'FOR' 'ROLES' AclNameList"));
		changes.push_back(GrammarChange::AddRule("AclDropActFor <- 'DROP' 'ACT' 'FOR'"));
		changes.push_back(GrammarChange::AddRule("AclActForChange <- AclSetActFor / AclDropActFor"));
		changes.push_back(GrammarChange::AddRule("AclAlterRoleActFor <- 'ALTER' 'ROLE' AclName AclActForChange",
		                                         Start<FinalizeAlterRoleActFor>));
		// spec 251: the doors a role may come through
		changes.push_back(GrammarChange::AddRule("AclNoDoors <- '(' ')'"));
		changes.push_back(GrammarChange::AddRule("AclDoorSet <- AclNameList / AclNoDoors"));
		changes.push_back(GrammarChange::AddRule("AclSetDoors <- 'SET' 'DOORS' AclDoorSet"));
		changes.push_back(GrammarChange::AddRule("AclDropDoors <- 'DROP' 'DOORS'"));
		changes.push_back(GrammarChange::AddRule("AclDoorsChange <- AclSetDoors / AclDropDoors"));
		changes.push_back(GrammarChange::AddRule("AclAlterRoleDoors <- 'ALTER' 'ROLE' AclName AclDoorsChange",
		                                         Start<FinalizeAlterRoleDoors>));
		changes.push_back(GrammarChange::AddRule("AclAlterUserClaims <- 'SET' 'CLAIMS' AclClaimItems"));
		changes.push_back(GrammarChange::AddRule("AclAlterUserComment <- 'SET' AclComment"));
		changes.push_back(GrammarChange::AddRule("AclAlterUserSecret <- 'SET' AclUserSecret"));
		changes.push_back(GrammarChange::AddRule(
		    "AclUserChange <- AclAlterUserRoles / AclAlterUserClaims / AclAlterUserComment / AclAlterUserSecret"));
		changes.push_back(GrammarChange::AddRule("AclAlterUser <- 'ALTER' 'USER' AclNameValue AclUserChange",
		                                         Start<FinalizeAlterUser>));
		changes.push_back(
		    GrammarChange::AddRule("AclDropUser <- 'DROP' 'USER' AclIfExists? AclNameValue", Start<FinalizeDropUser>));
		// the node's secrets service (spec 082)
		changes.push_back(GrammarChange::AddRule("AclSecretPrincipalKind <- 'ROLE' / 'GROUP'"));
		changes.push_back(GrammarChange::AddRule("AclSecretPrincipal <- AclSecretPrincipalKind AclNameValue"));
		changes.push_back(GrammarChange::AddRule("AclSecretServiceWord <- 'FROM' / 'IN'"));
		changes.push_back(GrammarChange::AddRule("AclSecretServiceName <- StringLiteral / AclName"));
		changes.push_back(GrammarChange::AddRule("AclSecretService <- AclSecretServiceWord AclSecretServiceName"));
		changes.push_back(GrammarChange::AddRule(
		    "AclGrantSecret <- 'GRANT' 'SECRET' AclNameValue 'TO' AclSecretPrincipal AclSecretService?",
		    Start<FinalizeSecretGrant>));
		changes.push_back(GrammarChange::AddRule(
		    "AclRevokeSecret <- 'REVOKE' 'SECRET' AclNameValue 'FROM' AclSecretPrincipal AclSecretService?",
		    Start<FinalizeSecretGrant>));
		// any token up to the statement's end - what AclBody reads
		changes.push_back(GrammarChange::AddRule("AclTailToken <- Identifier"));
		changes.push_back(
		    GrammarChange::AddTerminalRuleOverride("AclTailToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<PassthroughTokenMatcher>();
		    }));
		// a linked module's statements, read like ours (their shared rules are the ones above)
		string modules;
		{
			lock_guard<mutex> guard(MgmtRulesLock());
			auto entries = MgmtRulesRegistry();
			entries.insert(entries.end(), candidate.begin(), candidate.end());
			for (auto &entry : entries) {
				for (auto &change : entry.changes) {
					changes.push_back(change);
				}
				for (auto &form : entry.forms) {
					modules += form.statement + " / ";
				}
			}
		}
		changes.push_back(GrammarChange::AddRule(
		    "AclMgmtStatement <- AclKillSession / AclSessionAuditLevel / AclProfileSession / AclNodeOperation / "
		    "AclMigrateCatalog / AclCreateRole / AclAlterRoleComment / AclAlterRoleClaims / AclAlterRoleScript / "
		    "AclAlterRoleActFor / AclAlterRoleDoors / "
		    "AclDropRole / "
		    "AclGrantAdmin / AclRevokeAdmin / AclRevokeAdminScope / AclMapRole / AclDropMap / AclViewAs / "
		    "AclResetViewAs / AclSessionTrace / AclResetSessionTrace / AclCreateCatalog / AclCreateReference / "
		    "AclCreateSchema / AclCreateView / "
		    "AclCreateFunction / AclCreateTable / AclAddView / AclAddSchema / AclAddFunction / AclAddTable / "
		    "AclAlterReference / AclAlterCatalog / AclAlterView / AclAlterFunction / AclAlterTable / AclAlterSchema / "
		    "AclCommentReference / AclCommentFunction / AclCommentObject / AclCheckCatalog / AclLoadPolicy / "
		    "AclCheckLoad / AclCreatePolicySet / AclAlterPolicySet / AclDropPolicySet / AclPlanPolicySet / "
		    "AclSyncPolicySet / AclPlanPolicySets / AclSyncPolicySets / AclExportPolicy / AclBackupPolicy / "
		    "AclRestorePolicy / "
		    "AclGrantPolicySet / "
		    "AclRevokePolicySet / "
		    "AclRepairTable / "
		    "AclAnalyzeCatalog / "
		    "AclAnalyzeObject / AclDropRelation / AclDropReference / AclDropCatalog / AclDropSchema / "
		    "AclDropFunction / AclDropObject / AclGrantCatalog / AclGrantSchema / AclGrantObject / AclRevokeCatalog / "
		    "AclRevokeSchema / AclRevokeObject / AclAlterGrant / AclCreateIssuer / AclCreateClient / AclAlterIssuer / "
		    "AclAlterClient / AclDropIdentity / AclGrantFunctionCategory / AclGrantFunction / "
		    "AclRevokeFunctionCategory / AclRevokeFunction / AclDenyView / AclCreateFunctionCategory / "
		    "AclAlterFunctionCategory / AclDropFunctionCategory / AclGrantSource / AclRevokeSource / AclAlterSource / "
		    "AclRefreshSource / "
		    "AclCreateResourceGroup / AclAlterResourceGroup / AclAlterGroupScript / AclDropResourceGroup / "
		    "AclGrantResourceGroup / "
		    "AclRevokeResourceGroup / AclGrantSecret / AclRevokeSecret / AclCreateUser / AclAlterUser / AclDropUser" +
		        (modules.empty() ? string() : " / " + modules.substr(0, modules.size() - 3)),
		    in_statement ? grammar_transform_process_function_t(Start<FinalizeMgmtInStatement>) : nullptr));
		if (in_statement) {
			// spec 200: statements of their own, read where the bound grammar reads a statement (AclBoundStatement),
			// bare or after the client's `ACL` marker - and the forms of USE duckdb's grammar lacks (spec 114)
			changes.push_back(
			    GrammarChange::AddRule("AclMarkedMgmtStatement <- 'ACL' AclMgmtStatement", Start<FinalizeMarkedMgmt>));
			AddUseStatementRules(changes);
			return changes;
		}
		// the batch holds management statements only: duckdb's own are not ours to read here
		changes.push_back(GrammarChange::ReplaceRule("Statement <- AclMgmtStatement", Start<FinalizeStatement>));
		return changes;
	}

private:
	vector<MgmtRulesEntry> candidate;
	bool in_statement;
};

const char *const TILING_REFUSAL = "acl admin: a list or a body does not read as written - its tokens do not tile it";

//! Whether duckdb's parser reads `next` as the continuation of the string `previous` - its StringLiteralMatcher's
//! rule: a quoted string (any prefix) then a plain `'…'` on a new line with no block comment between
bool JoinsStrings(const MatcherToken &previous, const MatcherToken &next) {
	auto quoted = [](const MatcherToken &token, const SpecialStringInfo &info) {
		return token.type == TokenType::STRING_LITERAL && info.prefix_len > 0 &&
		       token.text.size() >= info.prefix_len + 1 && token.text[info.prefix_len - 1] == '\'' &&
		       token.text.back() == '\'';
	};
	if (!next.preceded_by_newline || next.preceded_by_block_comment) {
		return false;
	}
	auto next_info = GetSpecialStringInfo(next.text);
	return next_info.type == SpecialStringCharacter::STANDARD && quoted(next, next_info) &&
	       quoted(previous, GetSpecialStringInfo(previous.text));
}

//! The text of the tokens in [start, end) - a list between its parentheses or a body - refused unless the tokens
//! tile it as written (only whitespace and comments between them: after a lone `$` duckdb's tokenizer places the next
//! token at the `$`). A gap that holds a comment is, when `comments_as_space`, a space - a line break where duckdb
//! would join the strings on its two sides (`'a' -- c⏎'b'` is `'ab'`), when the text's reader joins them as duckdb
//! does (`joins`) - else as written
string TokensText(const string &text, const TokenIterator &tokens, idx_t start, idx_t end, bool comments_as_space,
                  bool joins, const string &refusal) {
	auto refuse = [&refusal]() {
		throw BinderException(refusal);
	};
	string inside;
	optional_idx previous_end;
	optional_ptr<const MatcherToken> previous;
	for (idx_t index = grammar::FirstTokenFrom(tokens, start); index < tokens.Size(); index++) {
		auto &token = tokens.GetToken(index);
		if (token.offset >= end || token.type == TokenType::END_OF_INPUT) {
			break;
		}
		if (previous_end.IsValid()) {
			auto gap_start = previous_end.GetIndex();
			if (token.offset < gap_start) {
				refuse();
			}
			auto gap = text.substr(gap_start, token.offset - gap_start);
			auto blank = gap;
			StringUtil::Trim(blank);
			if (blank.empty() || !comments_as_space) {
				if (!blank.empty() && !StringUtil::StartsWith(blank, "--") && !StringUtil::StartsWith(blank, "/*")) {
					refuse();
				}
				inside += gap;
			} else if (StringUtil::StartsWith(blank, "--") || StringUtil::StartsWith(blank, "/*")) {
				inside += joins && previous && JoinsStrings(*previous, token) ? "\n" : " ";
			} else {
				refuse();
			}
		}
		if (token.offset + token.length > end) {
			refuse();
		}
		inside += text.substr(token.offset, token.length);
		previous_end = token.offset + token.length;
		previous = &token;
	}
	return inside;
}

//! Whether [start, end) is a list's inside: a parenthesis right before it and after it (one placed at another token's
//! offset is not)
bool BetweenParentheses(const string &text, idx_t start, idx_t end) {
	return start > 0 && text[start - 1] == '(' && end < text.size() && text[end] == ')';
}

//! A parenthesised list's text between its parentheses, as written with each comment a space (a comment would
//! otherwise be read as part of the list: `(a = 1 -- note⏎)` left an open comment in an RLS predicate). Its writer
//! reads it with duckdb's parser (specs 158, 194, 195), so any literal duckdb reads is one item (spec 202)
string ListText(const string &text, const TokenIterator &tokens, idx_t start, idx_t end) {
	if (!BetweenParentheses(text, start, end)) {
		throw BinderException(TILING_REFUSAL);
	}
	return TokensText(text, tokens, start, end, true, true, TILING_REFUSAL);
}

//! A body's text, its first token to its last as written (the comments inside it are the body's own; one before its
//! first token or after its last is not part of it) - or, written as a quoted string, that string's value: the whole
//! body, as the compiler's `Body` read it (a clause written after it - `AS 'SELECT 1' COMMENT 'x'` - is refused, never
//! stored as the body)
string BodyText(const string &text, const TokenIterator &tokens, idx_t start, idx_t end, const string &what) {
	auto first = TokenIndexAt(tokens, start);
	if (first.IsValid()) {
		auto &token = tokens.GetToken(first.GetIndex());
		bool quoted = !token.text.empty() && (token.text[0] == '\'' || token.text[0] == '"');
		if (quoted && token.offset + token.length != end) {
			throw BinderException("acl admin: %s written quoted is the whole body - nothing may follow it (write it "
			                      "inline, or a clause before AS)",
			                      what);
		}
		if (quoted) {
			auto quote = token.text[0];
			auto value = token.text.size() >= 2 ? token.text.substr(1, token.text.size() - 2) : string();
			value = StringUtil::Replace(value, string(2, quote), string(1, quote));
			if (!WrittenPlainly(text, token, value)) {
				throw BinderException("acl admin: expected %s, quoted ('...' or \"...\") as one plain literal", what);
			}
			return value;
		}
	}
	return TokensText(text, tokens, start, end, false, true, TILING_REFUSAL);
}

//! A body read as what it is - one statement (a view's SQL, a table function's template) or one expression list (a
//! scalar's template, spec 148 judges the rest where it is written) - before anything of the batch runs: a `;` ends a
//! statement wherever it stands outside a literal, so a body cut by one (`AS SELECT [1; …`, `CASE … ; … END`) does
//! not parse, and a broken body is never stored
void JudgeBody(const string &body, const string &what, bool expression, const ParserOptions &options) {
	ParserOptions inner = options;
	inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
	Parser parser(inner);
	// the body is judged, never decided: on a bound connection the connection's grammar would decide it as the
	// principal's own statement (spec 200)
	AclParseGuard own;
	idx_t statements = 1;
	try {
		if (expression) {
			for (auto &expr : parser.ParseExpressionList(body)) {
				RequireExpressionDepth(*expr, inner);
			}
		} else {
			parser.ParseQuery(body);
			for (auto &statement : parser.statements) {
				RequireStatementDepth(*statement, inner);
			}
			statements = parser.statements.size();
		}
	} catch (ParserException &error) {
		throw BinderException("acl admin: %s does not parse - %s", what, ErrorData(error).RawMessage());
	}
	if (statements != 1) {
		throw BinderException("acl admin: %s is one statement, not %llu", what, statements);
	}
}

} // namespace

namespace {

//! duckdb's tokenizer as the parser runs it, refusing nothing: an empty quoted name is a token, and the text ending
//! inside a comment, a string or a quoted name is noted (the parser's behavior throws for those)
class SplitTokenizerBehavior final : public TokenizerBehavior {
public:
	explicit SplitTokenizerBehavior(const string &sql) : TokenizerBehavior(sql) {
	}

	void PushToken(idx_t start, idx_t end, TokenType type, bool unterminated) override {
		if (type == TokenType::COMMENT && unterminated) {
			open = "unterminated /* comment";
		}
		TokenizerBehavior::PushToken(start, end, type, unterminated);
	}
	void OnStatementEnd(idx_t pos) override {
		tokens.emplace_back(";", pos, TokenType::TERMINATOR);
	}
	void OnLastToken(const Tokenizer &tokenizer, TokenizeState state, string last_word, idx_t last_pos) override {
		if (state == TokenizeState::STRING_LITERAL) {
			open = "unterminated string literal";
		} else if (state == TokenizeState::QUOTED_IDENTIFIER) {
			open = "unterminated quoted identifier";
		}
		TokenizerBehavior::OnLastToken(tokenizer, state, std::move(last_word), last_pos);
	}

	//! what the text ends inside, in the tokenizer's words ('' when nothing)
	string open;
};

} // namespace

vector<vector<HeadToken>> ReadStatementHeads(const string &text, idx_t count, bool *open_out, idx_t tail) {
	vector<MatcherToken> tokens;
	SplitTokenizerBehavior behavior(text);
	CompiledGrammar::DefaultGrammar()->GetTokenizer().TokenizeInput(behavior);
	tokens = std::move(behavior.tokens); // duckdb 2.0.1: the behavior owns its tokens
	if (open_out) {
		*open_out = !behavior.open.empty();
		for (auto &token : tokens) {
			*open_out = *open_out || token.unterminated;
		}
	}
	auto read = [](const MatcherToken &token, idx_t index) {
		HeadToken entry;
		entry.offset = token.offset;
		entry.index = index;
		entry.text = token.text;
		entry.unterminated = token.unterminated;
		auto &text_of = token.text;
		if (!text_of.empty() && (text_of[0] == '"' || text_of[0] == '`')) {
			entry.kind = HeadToken::Kind::QUOTED_NAME;
		} else if (token.type == TokenType::NUMBER_LITERAL && !text_of.empty() &&
		           StringUtil::CharacterIsDigit(text_of[0])) {
			entry.kind = HeadToken::Kind::NUMBER; // a `.` is a number token too (`ANALYZE virtual.t` stays duckdb's)
		} else if (token.type == TokenType::STRING_LITERAL && text_of[0] == '\'') {
			entry.kind = HeadToken::Kind::STRING; // a plain '…' (an E'…' or a $$…$$ is no session id)
		} else if ((token.type == TokenType::KEYWORD || token.type == TokenType::IDENTIFIER) && !text_of.empty()) {
			entry.kind = HeadToken::Kind::WORD;
			entry.word = StringUtil::Lower(text_of);
		}
		return entry;
	};
	vector<vector<HeadToken>> heads;
	// past its head, the statement's last `tail` tokens so far: where each is in `tokens`, and in the statement
	vector<pair<idx_t, idx_t>> last;
	idx_t index = 0;
	bool open = false;
	auto end_statement = [&]() {
		for (auto &entry : last) {
			heads.back().push_back(read(tokens[entry.first], entry.second));
		}
		last.clear();
		open = false;
	};
	for (idx_t at = 0; at < tokens.size(); at++) {
		auto &token = tokens[at];
		if (token.type == TokenType::TERMINATOR) {
			if (open) {
				end_statement();
			}
			continue;
		}
		if (token.type == TokenType::END_OF_INPUT) {
			continue; // comments never reach the tokens
		}
		if (!open) {
			heads.emplace_back();
			open = true;
			index = 0;
		}
		if (index < count) {
			heads.back().push_back(read(token, index));
		} else if (tail > 0) {
			if (last.size() == tail) {
				last.erase(last.begin());
			}
			last.emplace_back(at, index);
		}
		index++;
	}
	if (open) {
		end_statement();
	}
	return heads;
}

vector<string> SplitMgmtStatements(shared_ptr<CompiledGrammar> compiled, const string &text) {
	vector<MatcherToken> tokens;
	SplitTokenizerBehavior behavior(text);
	compiled->GetTokenizer().TokenizeInput(behavior);
	tokens = std::move(behavior.tokens); // duckdb 2.0.1: the behavior owns its tokens
	auto open = behavior.open;
	for (auto &token : tokens) {
		if (open.empty() && token.unterminated) {
			open = "unterminated quoted string";
		}
	}
	if (!open.empty()) {
		throw ParserException("acl admin: %s - the batch ends inside it, and what that hides is never run without it",
		                      open);
	}
	vector<string> statements;
	optional_idx start;
	idx_t end = 0;
	auto flush = [&]() {
		if (start.IsValid()) {
			statements.push_back(text.substr(start.GetIndex(), end - start.GetIndex()));
		}
		start = optional_idx();
		end = 0;
	};
	for (auto &token : tokens) {
		if (token.type == TokenType::TERMINATOR) {
			flush();
		} else if (token.type != TokenType::END_OF_INPUT && token.type != TokenType::END_OF_INPUT_AUTOCOMPLETE) {
			start = start.IsValid() ? MinValue(start.GetIndex(), token.offset) : token.offset;
			end = MaxValue(end, token.offset + token.length);
		}
	}
	flush();
	return statements;
}

namespace {

//! The words a module's keyword may not be: what heads acl's own statements and prefix, and duckdb's statements
bool ReservedMgmtKeyword(const string &word) {
	static const case_insensitive_set_t reserved {
	    // acl's management heads (IsMgmtHead) and its prefix's words
	    "add", "grant", "revoke", "map", "deny", "check", "repair", "profile", "kill", "drain", "resume", "migrate",
	    "set", "reset", "analyze", "comment", "create", "drop", "alter", "use", "acl", "admin", "native", "role",
	    "token", "session", "ingest", "trace", "parent", "lineage", "refresh",
	    // duckdb's statements
	    "select", "with", "from", "values", "table", "insert", "update", "delete", "merge", "upsert", "copy", "attach",
	    "detach", "pragma", "call", "describe", "desc", "show", "summarize", "explain", "begin", "start", "commit",
	    "end", "rollback", "abort", "checkpoint", "force", "vacuum", "load", "install", "export", "import", "prepare",
	    "execute", "deallocate", "pivot", "unpivot", "pivot_wider", "pivot_longer", "truncate", "connect", "disconnect",
	    "analyse", "register", "destroy",
	    // the prefix's marker parts
	    "root", "job"};
	return reserved.count(word) > 0;
}

} // namespace

void NoteMgmtGrammarCompiled() {
	MgmtGrammarCompiledFlag() = true;
}

void RegisterMgmtRules(const string &keyword_p, vector<MgmtStatementForm> forms, vector<GrammarChange> changes,
                       const string &usage) {
	auto keyword = StringUtil::Lower(keyword_p);
	auto refuse = [&](const string &why) {
		throw InvalidInputException("acl: RegisterMgmtRules(\"%s\"): %s", keyword_p, why);
	};
	bool plain = !keyword.empty();
	for (auto c : keyword) {
		plain = plain && c >= 'a' && c <= 'z';
	}
	if (!plain) {
		refuse("the keyword is one plain word of letters");
	}
	if (ReservedMgmtKeyword(keyword)) {
		refuse("the keyword heads acl's or duckdb's own statements - a module's are its own");
	}
	// only rules of its own, in its own names: acl's and duckdb's rules stay as they are
	auto prefix = "Acl" + string(1, StringUtil::CharacterToUpper(keyword[0])) + keyword.substr(1);
	case_insensitive_map_t<string> added; // a rule's name -> its definition
	for (auto &change : changes) {
		if (change.Type() == GrammarChangeType::ADD_RULE) {
			if (!StringUtil::StartsWith(StringUtil::Lower(change.RuleName()), StringUtil::Lower(prefix))) {
				refuse("its rules are named " + prefix + "… (not \"" + change.RuleName() + "\")");
			}
			added[change.RuleName()] = change.Definition();
		}
	}
	for (auto &change : changes) {
		if (change.Type() == GrammarChangeType::ADD_RULE ||
		    (change.Type() == GrammarChangeType::ADD_TERMINAL_RULE_OVERRIDE && added.count(change.RuleName()))) {
			continue;
		}
		refuse(
		    "a module adds rules (AddRule, a terminal override of one of them) - acl's and duckdb's stay as they are");
	}
	if (forms.empty()) {
		refuse("it reads at least one statement form");
	}
	for (auto &change : changes) {
		for (auto &form : forms) {
			if (change.Type() == GrammarChangeType::ADD_TERMINAL_RULE_OVERRIDE &&
			    StringUtil::CIEquals(change.RuleName(), form.statement)) {
				refuse("a form's rule is read by its rules, never by a matcher of its own");
			}
		}
	}
	case_insensitive_set_t verbs;
	for (auto &form : forms) {
		auto rule = added.find(form.statement);
		if (rule == added.end()) {
			refuse("a form's statement is one of the rules it adds (not \"" + form.statement + "\")");
		}
		// a form reads a statement headed by the keyword - never one of acl's, duckdb's or another module's: its rule,
		// as duckdb parses it, is the keyword's literal first (a sequence's first part, or the literal alone)
		bool headed = false;
		try {
			ParsedGrammar parsed;
			parsed.AddRule(rule->second);
			auto recipe = parsed.GetRule(form.statement);
			if (recipe) {
				auto &expression = recipe->recipe.expression;
				auto &first = expression.type == PEGExpression::Type::SEQUENCE && !expression.children.empty()
				                  ? expression.children[0]
				                  : expression;
				headed =
				    first.type == PEGExpression::Type::LITERAL && StringUtil::CIEquals(first.text.GetString(), keyword);
			}
		} catch (std::exception &) {
			headed = false;
		}
		if (!headed) {
			refuse("a form's rule begins with its keyword ('" + StringUtil::Upper(keyword) + "' ...): \"" +
			       form.statement + "\" does not");
		}
		for (auto &verb : form.verbs) {
			verb = StringUtil::Lower(verb);
			if (!verbs.insert(verb).second) {
				refuse("the verb \"" + verb + "\" is two forms'");
			}
		}
	}
	auto same_forms = [&](const vector<MgmtStatementForm> &other) {
		if (other.size() != forms.size()) {
			return false;
		}
		for (idx_t i = 0; i < forms.size(); i++) {
			if (other[i].statement != forms[i].statement) {
				return false;
			}
		}
		return true;
	};
	// one registration at a time - judged, compiled and registered as one (the grammars read the registry under its
	// own lock, which a registration takes only to read and to write)
	static mutex registration;
	lock_guard<mutex> one_at_a_time(registration);
	{
		lock_guard<mutex> guard(MgmtRulesLock());
		for (auto &entry : MgmtRulesRegistry()) {
			if (entry.keyword == keyword) {
				if (same_forms(entry.forms)) {
					return; // the module's load again (another instance)
				}
				refuse("the keyword is registered already, with other forms");
			}
		}
		if (MgmtGrammarCompiledFlag()) {
			refuse("registered after the first management statement was read - a module registers at load");
		}
	}
	MgmtRulesEntry entry {keyword, std::move(forms), std::move(changes), usage};
	// compiled now, at load and before it is registered: a rule that collides with one acl (or another module)
	// defines, or does not read, is refused here - never at the first statement, where it would fail every one
	try {
		auto grammar = make_shared_ptr<AclMgmtGrammar>(vector<MgmtRulesEntry> {entry});
		vector<reference<GrammarExtension>> extensions {*grammar};
		CompiledGrammar::Create(extensions);
	} catch (std::exception &ex) {
		refuse("its rules do not compile into the management grammar: " + ErrorData(ex).RawMessage());
	}
	lock_guard<mutex> guard(MgmtRulesLock());
	if (MgmtGrammarCompiledFlag()) {
		refuse("registered after the first management statement was read - a module registers at load");
	}
	MgmtRulesRegistry().push_back(std::move(entry));
}

vector<string> MgmtRulesKeywords() {
	lock_guard<mutex> guard(MgmtRulesLock());
	vector<string> keywords;
	for (auto &entry : MgmtRulesRegistry()) {
		keywords.push_back(entry.keyword);
	}
	return keywords;
}

bool MgmtRulesKeyword(const string &word, string *usage, const string &verb) {
	lock_guard<mutex> guard(MgmtRulesLock());
	for (auto &entry : MgmtRulesRegistry()) {
		if (StringUtil::CIEquals(entry.keyword, word)) {
			if (usage) {
				*usage = entry.usage;
				auto lowered = StringUtil::Lower(verb);
				for (auto &form : entry.forms) {
					if (std::find(form.verbs.begin(), form.verbs.end(), lowered) != form.verbs.end()) {
						*usage = form.usage;
					}
				}
			}
			return true;
		}
	}
	return false;
}

struct MgmtCall::Impl {
	PEGTransformer &transformer;
	unique_ptr<MgmtParseData> data;
};

MgmtCall::MgmtCall(PEGTransformer &transformer, string function)
    : impl(make_uniq<Impl>(Impl {transformer, Call(std::move(function))})) {
}

MgmtCall::~MgmtCall() {
}

string MgmtCall::Quoted(ParseResult &result, const char *what) {
	if (!IsQuotedPart(result)) {
		throw BinderException("acl admin: %s is read where no quoted value is (a module's rule)", what);
	}
	return QuotedOf(impl->transformer, result, what, *impl->data);
}

string MgmtCall::NameValue(ParseResult &result, const char *what) {
	auto name = Strip(result).Name();
	if (name != "AclNameValueToken" && name != "AclDottedToken" && !IsQuotedPart(result)) {
		throw BinderException("acl admin: %s is read where no name is (a module's rule)", what);
	}
	return NameValueOf(impl->transformer, result, what, *impl->data);
}

string MgmtCall::Name(ParseResult &result, const char *what) {
	auto &node = Strip(result);
	if (node.Name() != "AclName" && node.Name() != "AclNameToken") {
		throw BinderException("acl admin: %s is read where no name is (a module's rule)", what);
	}
	return NameOf(node, what);
}

string MgmtCall::Word(ParseResult &result) {
	auto &node = Strip(result);
	if (node.Name() != "AclWordToken") {
		throw BinderException("acl admin: a word is read where no word is (a module's rule)");
	}
	return TokenOf(node).text;
}

string MgmtCall::Keyword(ParseResult &result) {
	return KeywordOf(Strip(result));
}

string MgmtCall::Text(ParseResult &result, const char *what) {
	auto name = Strip(result).Name();
	if (name != "AclSignedNumber" && name != "AclNameValueToken" && name != "AclDottedToken" && !IsQuotedPart(result)) {
		throw BinderException("acl admin: %s is read where no value is (a module's rule)", what);
	}
	return ValueTextOf(impl->transformer, result, what, *impl->data);
}

ParseResult &MgmtCall::Part(ParseResult &result) {
	return Strip(result);
}

//! Through the choices and one-part helper rules around an optional or a repetition, down to it
ParseResult &Unwrapped(ParseResult &result) {
	reference<ParseResult> node = result;
	while (true) {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
		} else if (current.type == ParseResultType::LIST && StringUtil::StartsWith(current.Name(), "Acl") &&
		           current.Cast<ListParseResult>().GetChildren().size() == 1) {
			node = current.Cast<ListParseResult>().GetChild(0);
		} else {
			return current;
		}
	}
}

optional_ptr<ParseResult> MgmtCall::Optional(ParseResult &result) {
	auto &node = Unwrapped(result);
	if (node.type == ParseResultType::OPTIONAL) {
		auto &optional = node.Cast<OptionalParseResult>();
		return optional.HasResult() ? &Strip(optional.GetResult()) : nullptr;
	}
	return &Strip(node);
}

vector<reference<ParseResult>> MgmtCall::Each(ParseResult &result) {
	auto &node = Unwrapped(result);
	vector<reference<ParseResult>> parts;
	if (node.type == ParseResultType::OPTIONAL) {
		auto &optional = node.Cast<OptionalParseResult>();
		if (optional.HasResult()) {
			auto &inner = Unwrapped(optional.GetResult());
			grammar::Collect(inner, parts);
		}
		return parts;
	}
	grammar::Collect(node, parts);
	return parts;
}

void MgmtCall::Arg(Value value) {
	impl->data->args.push_back(std::move(value));
}

arena_ptr<TransformResultValue> MgmtCall::Result() {
	if (!impl->data) {
		throw InternalException("acl admin: a management call answered twice");
	}
	return MgmtResult(impl->transformer, std::move(impl->data));
}

// --- spec 193: the batch's routing, on rules -----------------------------------------------------------------------

//! What the routing rule read of one statement
struct RouteParseData : ParserExtensionParseData {
	StatementRoute route;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		return make_uniq<RouteParseData>(*this);
	}
	string ToString() const override {
		return "route";
	}
};

ParserExtensionPlanResult RefuseRoutePlan(ParserExtensionInfo *, ClientContext &,
                                          unique_ptr<ParserExtensionParseData>) {
	throw InternalException("acl: a routing rule's statement is never planned");
}

//! Where a part's first token is, through the rules it is made of
optional_idx FirstOffset(ParseResult &result) {
	reference<ParseResult> node = result;
	while (true) {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
		} else if (current.type == ParseResultType::OPTIONAL) {
			auto &optional = current.Cast<OptionalParseResult>();
			if (!optional.HasResult()) {
				return optional_idx();
			}
			node = optional.GetResult();
		} else if (current.type == ParseResultType::LIST && !current.Cast<ListParseResult>().GetChildren().empty()) {
			node = current.Cast<ListParseResult>().GetChild(0);
		} else if (current.type == ParseResultType::REPEAT) {
			vector<reference<ParseResult>> items;
			grammar::Collect(current, items);
			if (items.empty()) {
				return optional_idx();
			}
			node = items[0];
		} else {
			return current.GetOffset();
		}
	}
}

string NounOf(ParseResult &form);

// Statement <- AclRoute; AclRoute <- AclMarker* AclMode? AclRouteKind? AclTailToken* - a client's markers, its mode
// marker, then the statement's kind by its head (AclRouteKind <- AclRouteSecrets / AclRouteMgmt / AclRouteOther)
arena_ptr<TransformResultValue> FinalizeRoute(PEGTransformer &transformer, ParseResult &parse_result) {
	reference<ParseResult> node = parse_result;
	while (node.get().Name() != "AclRoute") {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
		} else if (current.type == ParseResultType::LIST && current.Cast<ListParseResult>().GetChildren().size() == 1) {
			node = current.Cast<ListParseResult>().GetChild(0);
		} else {
			throw InternalException("acl: the routing rule did not read a statement");
		}
	}
	auto &route = node.get().Cast<ListParseResult>();
	auto data = make_uniq<RouteParseData>();
	auto &out = data->route;
	vector<reference<ParseResult>> markers;
	grammar::Collect(route.GetChild(0), markers);
	out.marked = !markers.empty();
	auto &mode = route.Child<OptionalParseResult>(1);
	if (mode.HasResult()) {
		// AclMode <- 'ACL' AclNative?
		out.mode = true;
		out.native = Strip(mode.GetResult()).Cast<ListParseResult>().Child<OptionalParseResult>(1).HasResult();
	}
	auto &kind = route.Child<OptionalParseResult>(2);
	out.kind = StatementRoute::Kind::NONE;
	if (kind.HasResult()) {
		// through AclRouteKind's rule and its choice to the alternative taken
		reference<ParseResult> taken = kind.GetResult();
		while (!StringUtil::StartsWith(taken.get().Name(), "AclRoute") || taken.get().Name() == "AclRouteKind") {
			auto &current = taken.get();
			if (current.type == ParseResultType::CHOICE) {
				taken = current.Cast<ChoiceParseResult>().GetResult();
			} else if (current.type == ParseResultType::LIST &&
			           current.Cast<ListParseResult>().GetChildren().size() == 1) {
				taken = current.Cast<ListParseResult>().GetChild(0);
			} else {
				break;
			}
		}
		auto name = taken.get().Name();
		if (name == "AclRouteSecretsGrant") {
			out.kind = StatementRoute::Kind::SECRETS_GRANT;
		} else if (name == "AclRouteSecretsRevoke") {
			out.kind = StatementRoute::Kind::SECRETS_REVOKE;
		} else if (name == "AclRouteMgmt") {
			out.kind = StatementRoute::Kind::MGMT;
		} else if (name == "AclRouteUse" || name == "AclRouteUseSchema" || name == "AclRouteUseLong") {
			out.kind = StatementRoute::Kind::USE;
			if (name != "AclRouteUse") {
				// `USE [SCHEMA] <path>`: the path the matcher read, its last part
				out.use_schema = name == "AclRouteUseSchema";
				out.use_path = NounOf(taken.get());
			}
		} else {
			out.kind = StatementRoute::Kind::OTHER;
		}
		out.rest = FirstOffset(kind.GetResult());
	}
	if (!out.rest.IsValid()) {
		out.rest = FirstOffset(route.GetChild(3));
	}
	unique_ptr<SQLStatement> result = make_uniq<ExtensionStatement>(
	    [] {
		    ParserExtension extension;
		    extension.plan_function = RefuseRoutePlan;
		    return extension;
	    }(),
	    std::move(data));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

//! spec 193: one token the routing rules take by what it is - a terminal, since duckdb's PEG reads `!` as no predicate
//! at all (`!X` is `X`), so an exclusion cannot be a rule
class AclRouteTokenMatcher final : public AtomicMatcher {
public:
	AclRouteTokenMatcher(std::function<bool(const MatcherToken &)> accepts_p, string name_p)
	    : AtomicMatcher(MatcherType::CUSTOM), accepts(std::move(accepts_p)), name(std::move(name_p)) {
	}

	MatcherResult MatchAtomic(MatchState &state) const override {
		auto current = state.token_iterator.Current();
		if (!current || current->type == TokenType::TERMINATOR || current->type == TokenType::END_OF_INPUT ||
		    current->type == TokenType::END_OF_INPUT_AUTOCOMPLETE || current->text.empty() || !accepts(*current)) {
			return MatcherResult::Failure();
		}
		auto text = current->text;
		auto offset = current->offset;
		auto length = current->length;
		state.token_iterator.Advance();
		state.UpdateMaxTokenIndex();
		return state.AllocateParseResult<TokenParseResult>(std::move(text), offset, length);
	}

	SuggestionType AddSuggestionInternal(MatchState &state) const override {
		return SuggestionType::MANDATORY;
	}

	string ToString() const override {
		return name;
	}

private:
	std::function<bool(const MatcherToken &)> accepts;
	string name;
};

//! A name after `DROP FUNCTION CATEGORY`: a word, a quoted name or a number - never duckdb's CASCADE / RESTRICT (`DROP
//! FUNCTION category CASCADE` drops duckdb's macro named category)
bool RouteDropName(const MatcherToken &token) {
	auto first = token.text[0];
	return token.type != TokenType::STRING_LITERAL && !StringUtil::CIEquals(token.text, "cascade") &&
	       !StringUtil::CIEquals(token.text, "restrict") &&
	       (first == '"' || first == '`' || first == '_' || StringUtil::CharacterIsAlpha(first) ||
	        StringUtil::CharacterIsDigit(first));
}

//! A marker's value, as a client's marker is read: a quoted name ('…' is StringLiteral beside it) - never a bare word
bool RouteQuotedName(const MatcherToken &token) {
	return token.type != TokenType::STRING_LITERAL && (token.text[0] == '"' || token.text[0] == '`');
}

//! What the forms' rule read of one statement
struct FormParseData : ParserExtensionParseData {
	StatementForm form;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		return make_uniq<FormParseData>(*this);
	}
	string ToString() const override {
		return "form";
	}
};

//! The word after a form's verb (`<verb> AclFormNoun?`): its last part when that is a token, lower-cased ('' when the
//! form has none) - a terminal's result carries no rule name to look it up by
string NounOf(ParseResult &form) {
	reference<ParseResult> node = form;
	while (node.get().type == ParseResultType::CHOICE) {
		node = node.get().Cast<ChoiceParseResult>().GetResult();
	}
	if (node.get().type != ParseResultType::LIST) {
		return string();
	}
	auto children = node.get().Cast<ListParseResult>().GetChildren();
	if (children.size() < 2) {
		return string();
	}
	reference<ParseResult> last = children[children.size() - 1].get();
	if (last.get().type == ParseResultType::OPTIONAL) {
		auto &optional = last.get().Cast<OptionalParseResult>();
		if (!optional.HasResult()) {
			return string();
		}
		last = optional.GetResult();
	}
	return last.get().type == ParseResultType::TOKEN ? StringUtil::Lower(last.get().Cast<TokenParseResult>().text)
	                                                 : string();
}

// Statement <- AclFormStatement; AclFormStatement <- AclForm AclTailToken* - the form a statement is written in: the
// alternative of AclForm taken, and the word after a verb (AclFormNoun)
arena_ptr<TransformResultValue> FinalizeForm(PEGTransformer &transformer, ParseResult &parse_result) {
	reference<ParseResult> node = parse_result;
	while (!StringUtil::StartsWith(node.get().Name(), "AclForm") || node.get().Name() == "AclFormStatement" ||
	       node.get().Name() == "AclForm") {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
		} else if (current.type == ParseResultType::LIST && !current.Cast<ListParseResult>().GetChildren().empty()) {
			node = current.Cast<ListParseResult>().GetChild(0);
		} else {
			throw InternalException("acl: the forms' rule did not read a statement");
		}
	}
	auto data = make_uniq<FormParseData>();
	data->form.form = node.get().Name();
	data->form.noun = NounOf(node.get());
	unique_ptr<SQLStatement> result = make_uniq<ExtensionStatement>(
	    [] {
		    ParserExtension extension;
		    extension.plan_function = RefuseRoutePlan;
		    return extension;
	    }(),
	    std::move(data));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

//! spec 114 / 193: a USE's path - every token to the statement's end, as parts joined by dots: a double-quoted name as
//! written, or a word, or the tokens a digit-led word is read as written together (duckdb's tokenizer reads `2024_01`
//! as a number then a word, and a `.` beside digits into the number: `raw.2024` is `raw`, `.2024` - such a token is
//! split at its dots). `min_parts`: a path of fewer is no match (`USE a.b` stays duckdb's). The text: the path as
//! written, parts joined by dots
class AclUsePathMatcher final : public AtomicMatcher {
public:
	explicit AclUsePathMatcher(idx_t min_parts_p) : AtomicMatcher(MatcherType::CUSTOM), min_parts(min_parts_p) {
	}

	MatcherResult MatchAtomic(MatchState &state) const override {
		auto &tokens = state.token_iterator;
		auto first = tokens.Position();
		// the statement's tokens to its end, a number holding a dot split at it
		struct Piece {
			string text;
			idx_t offset;
			bool quoted;
			bool plain; // a word, or digits (`1e5` too - never a signed `1e-5`)
			bool dot;
		};
		vector<Piece> pieces;
		idx_t index = first;
		for (; index < tokens.Size(); index++) {
			auto &token = tokens.GetToken(index);
			if (token.type == TokenType::TERMINATOR || token.type == TokenType::END_OF_INPUT ||
			    token.type == TokenType::END_OF_INPUT_AUTOCOMPLETE) {
				break;
			}
			auto &text = token.text;
			bool number = token.type == TokenType::NUMBER_LITERAL;
			if (number && StringUtil::Contains(text, ".") && text.find_first_not_of("0123456789._eE") == string::npos) {
				idx_t start = 0;
				for (idx_t i = 0; i <= text.size(); i++) {
					if (i < text.size() && text[i] != '.') {
						continue;
					}
					if (i > start) {
						pieces.push_back({text.substr(start, i - start), token.offset + start, false, true, false});
					}
					if (i < text.size()) {
						pieces.push_back({".", token.offset + i, false, false, true});
					}
					start = i + 1;
				}
				continue;
			}
			bool quoted = !text.empty() && text[0] == '"';
			// a backtick name is duckdb's to read: no part of ours
			bool word = (token.type == TokenType::KEYWORD || token.type == TokenType::IDENTIFIER) && !text.empty() &&
			            text[0] != '`' && text[0] != '"';
			bool digits = number && !text.empty() && StringUtil::CharacterIsDigit(text[0]) &&
			              text.find_first_not_of("0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") ==
			                  string::npos;
			pieces.push_back({text, token.offset, quoted, !quoted && (word || digits), text == "."});
		}
		string name;
		idx_t parts = 0;
		idx_t at = 0;
		while (at < pieces.size()) {
			string part;
			if (pieces[at].quoted) {
				part = pieces[at].text;
				at++;
			} else if (pieces[at].plain) {
				part = pieces[at].text;
				for (at++; at < pieces.size() && pieces[at].plain &&
				           pieces[at].offset == pieces[at - 1].offset + pieces[at - 1].text.size();
				     at++) {
					part += pieces[at].text;
				}
			} else {
				return MatcherResult::Failure();
			}
			name += (name.empty() ? "" : ".") + part;
			parts++;
			if (at < pieces.size() && pieces[at].dot) {
				at++;
				if (at == pieces.size()) {
					return MatcherResult::Failure(); // a trailing dot
				}
				continue;
			}
			break;
		}
		if (name.empty() || at != pieces.size() || parts < min_parts) {
			return MatcherResult::Failure();
		}
		auto &head = tokens.GetToken(first);
		auto &last = tokens.GetToken(index - 1);
		tokens.Advance(index - first);
		state.UpdateMaxTokenIndex();
		return state.AllocateParseResult<TokenParseResult>(std::move(name), head.offset,
		                                                   last.offset + last.length - head.offset);
	}

	SuggestionType AddSuggestionInternal(MatchState &state) const override {
		return SuggestionType::MANDATORY;
	}

	string ToString() const override {
		return "AclUsePath";
	}

private:
	idx_t min_parts;
};

namespace {

//! spec 114 / 200: what a USE form duckdb's grammar lacks is - the SET the session's schema is read by
unique_ptr<SQLStatement> UseAsSet(const string &setting, const string &path) {
	Parser parser(ParserOptions::Builtin());
	parser.ParseQuery("SET " + setting + " = '" + StringUtil::Replace(path, "'", "''") + "'");
	return std::move(parser.statements[0]);
}

// AclUseSchemaStatement <- 'USE' 'SCHEMA' AclBoundUsePathAny
arena_ptr<TransformResultValue> FinalizeUseSchema(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto &path = Strip(list.GetChild(2)).Cast<TokenParseResult>();
	return transformer.MakeResult<unique_ptr<SQLStatement>>(UseAsSet("acl_use_schema", path.text));
}

// AclUseLongStatement <- 'USE' AclBoundUsePathLong
arena_ptr<TransformResultValue> FinalizeUseLong(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto &path = Strip(list.GetChild(1)).Cast<TokenParseResult>();
	return transformer.MakeResult<unique_ptr<SQLStatement>>(UseAsSet("schema", path.text));
}

void AddUseStatementRules(vector<GrammarChange> &changes) {
	changes.push_back(GrammarChange::AddRule("AclBoundUsePathAny <- Identifier"));
	changes.push_back(GrammarChange::AddTerminalRuleOverride(
	    "AclBoundUsePathAny",
	    [](const PEGKeywordHelper &) -> unique_ptr<Matcher> { return make_uniq<AclUsePathMatcher>(1); }));
	changes.push_back(GrammarChange::AddRule("AclBoundUsePathLong <- Identifier"));
	changes.push_back(GrammarChange::AddTerminalRuleOverride(
	    "AclBoundUsePathLong",
	    [](const PEGKeywordHelper &) -> unique_ptr<Matcher> { return make_uniq<AclUsePathMatcher>(3); }));
	changes.push_back(
	    GrammarChange::AddRule("AclUseSchemaStatement <- 'USE' 'SCHEMA' AclBoundUsePathAny", Start<FinalizeUseSchema>));
	changes.push_back(
	    GrammarChange::AddRule("AclUseLongStatement <- 'USE' AclBoundUsePathLong", Start<FinalizeUseLong>));
}

} // namespace

//! The routing rules: which statements are the management grammar's, by their heads (spec 150 3g-1's table of words,
//! as rules). duckdb has no statement for most of the words; its own verbs are ours only with the marker or the noun
//! that is ours alone - a VIRTUAL target, a ROLE / ISSUER / CLIENT / RESOURCE GROUP / USER, a FUNCTION CATEGORY and its
//! name (never duckdb's macro named category: `CREATE FUNCTION category(x)`, `DROP FUNCTION category CASCADE`)
class AclRouteGrammar final : public GrammarExtension {
public:
	//! `forms`: the statement read as the form it is written in (`Statement <- AclFormStatement`) - what a statement no
	//! rule reads is refused in; else the routing (`Statement <- AclRoute`)
	explicit AclRouteGrammar(bool forms_p)
	    : GrammarExtension(forms_p ? "acl_forms" : "acl_route", "acl: which statements are acl's (spec 193)"),
	      forms(forms_p) {
	}

	vector<GrammarChange> GetChanges() const override {
		vector<GrammarChange> changes;
		// a marker's value: a string or a quoted name (the prefix's reader judges it one plain literal; here a bare
		// word is no value, so `TRACE x …` is no marker - as the head table read it)
		changes.push_back(GrammarChange::AddRule("AclRouteQuotedName <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclRouteQuotedName", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclRouteTokenMatcher>(RouteQuotedName, "AclRouteQuotedName");
		    }));
		changes.push_back(GrammarChange::AddRule("AclQuotedValue <- StringLiteral / AclRouteQuotedName"));
		AddPrefixMarkerRules(changes);
		changes.push_back(GrammarChange::AddRule("AclTailToken <- Identifier"));
		changes.push_back(
		    GrammarChange::AddTerminalRuleOverride("AclTailToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<PassthroughTokenMatcher>();
		    }));
		// a name after the words: a word, a quoted name or a number - never a parenthesis or an operator
		changes.push_back(GrammarChange::AddRule("AclRouteNamedToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclRouteNamedToken", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::WORD_OR_QUOTED);
		    }));
		changes.push_back(GrammarChange::AddRule("AclRouteNameToken <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclRouteNameToken", [](const PEGKeywordHelper &keywords) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::NAME, &keywords);
		    }));
		changes.push_back(GrammarChange::AddRule("AclRouteNamed <- AclRouteNamedToken / AclRouteNameToken / "
		                                         "NumberLiteral"));
		changes.push_back(GrammarChange::AddRule("AclRouteCategory <- 'FUNCTION' 'CATEGORY' AclRouteNamed"));
		changes.push_back(GrammarChange::AddRule("AclRouteDropName <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclRouteDropName", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclRouteTokenMatcher>(RouteDropName, "AclRouteDropName");
		    }));
		changes.push_back(GrammarChange::AddRule("AclRouteDropCategory <- 'FUNCTION' 'CATEGORY' AclRouteDropName"));
		changes.push_back(
		    GrammarChange::AddRule("AclRouteNoun <- 'VIRTUAL' / 'ROLE' / 'ISSUER' / 'CLIENT' / 'RESOURCE' / 'USER'"));
		changes.push_back(GrammarChange::AddRule("AclRouteOrReplace <- 'OR' 'REPLACE'?"));
		changes.push_back(
		    GrammarChange::AddRule("AclRouteCreate <- 'CREATE' AclRouteOrReplace? (AclRouteNoun / AclRouteCategory)"));
		changes.push_back(
		    GrammarChange::AddRule("AclRouteAlter <- 'ALTER' (AclRouteNoun / 'GRANT' / 'SOURCE' / AclRouteCategory)"));
		changes.push_back(GrammarChange::AddRule(
		    "AclRouteDrop <- 'DROP' (AclRouteNoun / 'RELATION' / 'MAP' / 'REFERENCE' / AclRouteDropCategory)"));
		// SET SESSION '<id>' AUDIT LEVEL (spec 118: duckdb's SET SESSION names a setting, never a string), SET / RESET
		// SESSION VIEW AS (spec 120.3), SET / RESET SESSION [ '<id>' ] TRACE (spec 222: duckdb has no setting by that
		// name); ANALYZE VIRTUAL <name> (duckdb's ANALYZE of a table named virtual has none);
		// COMMENT [ON] VIRTUAL (duckdb owns COMMENT ON <object>)
		changes.push_back(GrammarChange::AddRule(
		    "AclRouteWords <- 'ADD' / 'GRANT' / 'REVOKE' / 'MAP' / 'DENY' ('FUNCTION' / 'VIEW') / ('CHECK' / "
		    "'REPAIR') 'VIRTUAL' / 'LOAD' 'POLICY' / 'EXPORT' 'POLICY' / 'BACKUP' 'POLICY' / 'RESTORE' 'POLICY' / "
		    "'CHECK' 'POLICY' 'LOAD' / ('CREATE' / 'ALTER' "
		    "/ 'DROP' / "
		    "'PLAN' / 'SYNC') 'POLICY' ('SET' / 'SETS') / ('PROFILE' / 'KILL') 'SESSION' / "
		    "('DRAIN' / 'RESUME') 'NODE' / 'MIGRATE' 'POLICY' "
		    "/ 'SET' 'SESSION' (StringLiteral / 'VIEW' 'AS' / 'TRACE') / 'RESET' 'SESSION' ('VIEW' 'AS' / 'TRACE' / "
		    "StringLiteral 'TRACE') / 'ANALYZE' 'VIRTUAL' "
		    "AclRouteNamed / 'COMMENT' 'ON'? 'VIRTUAL' / 'REFRESH' 'SOURCE'"));
		// a linked module's statements are headed by its keyword (hugr-node's CLUSTER - duckdb has no such statement)
		string modules;
		for (auto &keyword : MgmtRulesKeywords()) {
			modules += (modules.empty() ? "" : " / ") + string("'") + StringUtil::Upper(keyword) + "'";
		}
		if (!modules.empty()) {
			changes.push_back(GrammarChange::AddRule("AclRouteModule <- " + modules));
		}
		changes.push_back(GrammarChange::AddRule("AclRouteMgmt <- AclRouteWords / AclRouteCreate / AclRouteAlter / "
		                                         "AclRouteDrop" +
		                                         string(modules.empty() ? "" : " / AclRouteModule")));
		changes.push_back(GrammarChange::AddRule("AclRouteSecretsGrant <- 'GRANT' 'SECRET'"));
		changes.push_back(GrammarChange::AddRule("AclRouteSecretsRevoke <- 'REVOKE' 'SECRET'"));
		// spec 114: `USE SCHEMA <path>` and `USE <path of three parts or more>` - forms duckdb's grammar lacks, read
		// here to the statement's end; any other USE is duckdb's
		changes.push_back(GrammarChange::AddRule("AclUsePathAny <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclUsePathAny",
		    [](const PEGKeywordHelper &) -> unique_ptr<Matcher> { return make_uniq<AclUsePathMatcher>(1); }));
		changes.push_back(GrammarChange::AddRule("AclUsePathLong <- Identifier"));
		changes.push_back(GrammarChange::AddTerminalRuleOverride(
		    "AclUsePathLong",
		    [](const PEGKeywordHelper &) -> unique_ptr<Matcher> { return make_uniq<AclUsePathMatcher>(3); }));
		changes.push_back(GrammarChange::AddRule("AclRouteUseSchema <- 'USE' 'SCHEMA' AclUsePathAny"));
		changes.push_back(GrammarChange::AddRule("AclRouteUseLong <- 'USE' AclUsePathLong"));
		changes.push_back(GrammarChange::AddRule("AclRouteUse <- 'USE'"));
		changes.push_back(GrammarChange::AddRule("AclRouteOther <- AclTailToken"));
		changes.push_back(GrammarChange::AddRule("AclRouteKind <- AclRouteSecretsGrant / AclRouteSecretsRevoke / "
		                                         "AclRouteMgmt / AclRouteUseSchema / AclRouteUseLong / AclRouteUse / "
		                                         "AclRouteOther"));
		changes.push_back(GrammarChange::AddRule("AclRoute <- AclMarker* AclMode? AclRouteKind? AclTailToken*"));
		if (!forms) {
			changes.push_back(GrammarChange::ReplaceRule("Statement <- AclRoute", Start<FinalizeRoute>));
			return changes;
		}
		// the forms a statement no rule reads is refused in (spec 150 3g-3c's head table, as rules): the most specific
		// first - a PEG choice takes the first that reads; a word after a verb that is none of ours is that verb's
		// `Other`, and anything else is unknown
		changes.push_back(GrammarChange::AddRule("AclFormNoun <- Identifier"));
		changes.push_back(
		    GrammarChange::AddTerminalRuleOverride("AclFormNoun", [](const PEGKeywordHelper &) -> unique_ptr<Matcher> {
			    return make_uniq<AclTokenMatcher>(AclTokenMatcher::Kind::WORD);
		    }));
		changes.push_back(GrammarChange::AddRule("AclFormCreate <- 'CREATE' AclRouteOrReplace?"));
		changes.push_back(GrammarChange::AddRule("AclFormProfile <- 'PROFILE'"));
		changes.push_back(GrammarChange::AddRule("AclFormKill <- 'KILL'"));
		changes.push_back(GrammarChange::AddRule("AclFormSet <- 'SET'"));
		changes.push_back(GrammarChange::AddRule("AclFormReset <- 'RESET'"));
		changes.push_back(GrammarChange::AddRule("AclFormNode <- 'DRAIN' / 'RESUME'"));
		changes.push_back(GrammarChange::AddRule("AclFormMigrate <- 'MIGRATE'"));
		changes.push_back(GrammarChange::AddRule("AclFormDeny <- 'DENY'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateVirtualCatalog <- AclFormCreate 'VIRTUAL' 'CATALOG'"));
		changes.push_back(
		    GrammarChange::AddRule("AclFormCreateVirtualReference <- AclFormCreate 'VIRTUAL' 'REFERENCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateVirtualSchema <- AclFormCreate 'VIRTUAL' 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateVirtualView <- AclFormCreate 'VIRTUAL' 'VIEW'"));
		changes.push_back(GrammarChange::AddRule(
		    "AclFormCreateVirtualFunction <- AclFormCreate 'VIRTUAL' ('SCALAR' / 'TABLE' 'FUNCTION')"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateVirtualTable <- AclFormCreate 'VIRTUAL' 'TABLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateVirtual <- AclFormCreate 'VIRTUAL'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateRole <- AclFormCreate 'ROLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateUser <- AclFormCreate 'USER'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateResource <- AclFormCreate 'RESOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateCategory <- AclFormCreate 'FUNCTION' 'CATEGORY'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateClient <- AclFormCreate 'CLIENT'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateIssuer <- AclFormCreate 'ISSUER'"));
		changes.push_back(GrammarChange::AddRule("AclFormCreateOther <- AclFormCreate AclFormNoun?"));
		changes.push_back(GrammarChange::AddRule("AclFormAddView <- 'ADD' 'VIEW'"));
		changes.push_back(GrammarChange::AddRule("AclFormAddSchema <- 'ADD' 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclFormAddFunction <- 'ADD' ('SCALAR' / 'TABLE' 'FUNCTION')"));
		changes.push_back(GrammarChange::AddRule("AclFormAddTable <- 'ADD' 'TABLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAdd <- 'ADD'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantSet <- ('GRANT' / 'REVOKE') ('PLAN' / 'SYNC')"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantSecret <- 'GRANT' 'SECRET'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantSource <- 'GRANT' 'SOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantResource <- 'GRANT' 'RESOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantAdmin <- 'GRANT' 'ADMIN'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantFunction <- 'GRANT' 'FUNCTION'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantCatalog <- 'GRANT' 'CATALOG'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantSchema <- 'GRANT' 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclFormGrantObject <- 'GRANT' ('TABLE' / 'VIEW' / 'OBJECT')"));
		changes.push_back(GrammarChange::AddRule("AclFormGrant <- 'GRANT'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeSecret <- 'REVOKE' 'SECRET'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeSource <- 'REVOKE' 'SOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeAdmin <- 'REVOKE' 'ADMIN'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeResource <- 'REVOKE' 'RESOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeFunction <- 'REVOKE' 'FUNCTION'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeCatalog <- 'REVOKE' 'CATALOG'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeSchema <- 'REVOKE' 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclFormRevokeObject <- 'REVOKE' ('TABLE' / 'VIEW' / 'OBJECT')"));
		changes.push_back(GrammarChange::AddRule("AclFormRevoke <- 'REVOKE'"));
		changes.push_back(GrammarChange::AddRule("AclFormMap <- 'MAP'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterCategory <- 'ALTER' 'FUNCTION' 'CATEGORY'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterResource <- 'ALTER' 'RESOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterRole <- 'ALTER' 'ROLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterUser <- 'ALTER' 'USER'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterIssuer <- 'ALTER' 'ISSUER'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterClient <- 'ALTER' 'CLIENT'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterGrant <- 'ALTER' 'GRANT'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterSource <- 'ALTER' 'SOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormRefreshSource <- 'REFRESH' 'SOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtualReference <- 'ALTER' 'VIRTUAL' 'REFERENCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtualCatalog <- 'ALTER' 'VIRTUAL' 'CATALOG'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtualView <- 'ALTER' 'VIRTUAL' 'VIEW'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtualSchema <- 'ALTER' 'VIRTUAL' 'SCHEMA'"));
		changes.push_back(
		    GrammarChange::AddRule("AclFormAlterVirtualFunction <- 'ALTER' 'VIRTUAL' ('SCALAR' / 'TABLE' 'FUNCTION')"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtualTable <- 'ALTER' 'VIRTUAL' 'TABLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterVirtual <- 'ALTER' 'VIRTUAL'"));
		changes.push_back(GrammarChange::AddRule("AclFormAlterOther <- 'ALTER' AclFormNoun?"));
		changes.push_back(GrammarChange::AddRule("AclFormComment <- 'COMMENT'"));
		changes.push_back(GrammarChange::AddRule("AclFormLoad <- 'LOAD' / 'CHECK' 'POLICY'"));
		changes.push_back(GrammarChange::AddRule("AclFormPolicySet <- ('CREATE' / 'ALTER' / 'DROP') 'POLICY'"));
		changes.push_back(GrammarChange::AddRule("AclFormSync <- 'PLAN' / 'SYNC'"));
		changes.push_back(GrammarChange::AddRule("AclFormExport <- 'EXPORT'"));
		changes.push_back(GrammarChange::AddRule("AclFormBackup <- 'BACKUP'"));
		changes.push_back(GrammarChange::AddRule("AclFormRestore <- 'RESTORE'"));
		changes.push_back(GrammarChange::AddRule("AclFormCheck <- 'CHECK'"));
		changes.push_back(GrammarChange::AddRule("AclFormRepair <- 'REPAIR'"));
		changes.push_back(GrammarChange::AddRule("AclFormAnalyze <- 'ANALYZE'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropRelation <- 'DROP' 'RELATION'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropResource <- 'DROP' 'RESOURCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropCategory <- 'DROP' 'FUNCTION' 'CATEGORY'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropReference <- 'DROP' 'REFERENCE'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropRole <- 'DROP' 'ROLE'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropUser <- 'DROP' 'USER'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropIdentity <- 'DROP' ('ISSUER' / 'CLIENT')"));
		changes.push_back(GrammarChange::AddRule("AclFormDropMap <- 'DROP' 'MAP'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropVirtualCatalog <- 'DROP' 'VIRTUAL' 'CATALOG'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropVirtualSchema <- 'DROP' 'VIRTUAL' 'SCHEMA'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropVirtual <- 'DROP' 'VIRTUAL'"));
		changes.push_back(GrammarChange::AddRule("AclFormDropOther <- 'DROP' AclFormNoun?"));
		if (!modules.empty()) {
			changes.push_back(GrammarChange::AddRule("AclFormModule <- AclRouteModule AclFormNoun?"));
		}
		changes.push_back(GrammarChange::AddRule("AclFormUnknown <- AclFormNoun / AclTailToken"));
		changes.push_back(GrammarChange::AddRule(
		    "AclForm <- AclFormPolicySet / AclFormProfile / AclFormKill / AclFormSet / AclFormReset / AclFormNode / "
		    "AclFormMigrate / "
		    "AclFormDeny / AclFormCreateVirtualCatalog / AclFormCreateVirtualReference / AclFormCreateVirtualSchema / "
		    "AclFormCreateVirtualView / AclFormCreateVirtualFunction / AclFormCreateVirtualTable / "
		    "AclFormCreateVirtual / AclFormCreateRole / AclFormCreateUser / AclFormCreateResource / "
		    "AclFormCreateCategory / AclFormCreateClient / AclFormCreateIssuer / AclFormCreateOther / AclFormAddView / "
		    "AclFormAddSchema / AclFormAddFunction / AclFormAddTable / AclFormAdd / AclFormGrantSet / "
		    "AclFormGrantSecret / "
		    "AclFormGrantSource / AclFormGrantResource / AclFormGrantAdmin / AclFormGrantFunction / "
		    "AclFormGrantCatalog / AclFormGrantSchema / AclFormGrantObject / AclFormGrant / AclFormRevokeSecret / "
		    "AclFormRevokeSource / AclFormRevokeAdmin / AclFormRevokeResource / AclFormRevokeFunction / "
		    "AclFormRevokeCatalog / AclFormRevokeSchema / AclFormRevokeObject / AclFormRevoke / AclFormMap / "
		    "AclFormAlterCategory / AclFormAlterResource / AclFormAlterRole / AclFormAlterUser / AclFormAlterIssuer / "
		    "AclFormAlterClient / AclFormAlterGrant / AclFormAlterSource / AclFormRefreshSource / "
		    "AclFormAlterVirtualReference / AclFormAlterVirtualCatalog / "
		    "AclFormAlterVirtualView / AclFormAlterVirtualSchema / AclFormAlterVirtualFunction / "
		    "AclFormAlterVirtualTable / AclFormAlterVirtual / AclFormAlterOther / AclFormComment / AclFormLoad / "
		    "AclFormSync / AclFormExport / AclFormBackup / AclFormRestore / "
		    "AclFormCheck / "
		    "AclFormRepair / AclFormAnalyze / AclFormDropRelation / AclFormDropResource / AclFormDropCategory / "
		    "AclFormDropReference / AclFormDropRole / AclFormDropUser / AclFormDropIdentity / AclFormDropMap / "
		    "AclFormDropVirtualCatalog / AclFormDropVirtualSchema / AclFormDropVirtual / AclFormDropOther" +
		    string(modules.empty() ? "" : " / AclFormModule") + " / AclFormUnknown"));
		changes.push_back(GrammarChange::AddRule("AclFormStatement <- AclForm AclTailToken*"));
		changes.push_back(GrammarChange::ReplaceRule("Statement <- AclFormStatement", Start<FinalizeForm>));
		return changes;
	}

private:
	bool forms;
};

shared_ptr<GrammarExtension> MakeMgmtGrammar() {
	return make_shared_ptr<AclMgmtGrammar>();
}

case_insensitive_map_t<string> ClaimItemsOf(PEGTransformer &transformer, ParseResult &result) {
	auto data = Call("claims");
	data->args.emplace_back();
	ClaimsInto(transformer, result, 0, *data);
	return ReadClaims(data->args[0].IsNull() ? string() : data->args[0].ToString());
}

shared_ptr<GrammarExtension> MakeMgmtStatementsGrammar() {
	return make_shared_ptr<AclMgmtGrammar>(vector<MgmtRulesEntry>(), true);
}

shared_ptr<GrammarExtension> MakeRouteGrammar(bool forms) {
	return make_shared_ptr<AclRouteGrammar>(forms);
}

StatementForm ReadStatementForm(shared_ptr<CompiledGrammar> compiled, const string &text) {
	SplitTokenizerBehavior behavior(text);
	compiled->GetTokenizer().TokenizeInput(behavior);
	auto owned = make_uniq<vector<MatcherToken>>();
	idx_t end = 0;
	for (auto &token : behavior.tokens) {
		if (token.type == TokenType::TERMINATOR || token.type == TokenType::END_OF_INPUT) {
			if (owned->empty()) {
				continue;
			}
			break;
		}
		if (owned->size() < 8) {
			owned->push_back(token);
			end = token.offset + token.length;
		}
	}
	StatementForm form;
	if (owned->empty()) {
		return form;
	}
	form.verb = StringUtil::Lower((*owned)[0].text);
	owned->emplace_back(";", end, TokenType::TERMINATOR);
	ParserOptions options = ParserOptions::Builtin();
	options.compiled_grammar = compiled;
	Parser parser(options);
	try {
		TokenIterator cursor(std::move(owned));
		auto statement = parser.ParseTopLevelStatement(cursor);
		if (statement && statement->type == StatementType::EXTENSION_STATEMENT) {
			auto &extension = statement->Cast<ExtensionStatement>();
			if (extension.parse_data) {
				auto verb = form.verb;
				form = extension.parse_data->Cast<FormParseData>().form;
				form.verb = verb;
			}
		}
	} catch (ParserException &) {
		form.form.clear(); // the forms read any token: none is the unknown form
	}
	return form;
}

vector<StatementRoute> RouteMgmtStatements(shared_ptr<CompiledGrammar> compiled, const string &text, idx_t tokens,
                                           bool *open) {
	// the batch on duckdb's tokens, as its tokenizer ends the statements (never throwing); each statement's first
	// `tokens` read by the rules - what decides whose it is, whatever follows
	SplitTokenizerBehavior behavior(text);
	compiled->GetTokenizer().TokenizeInput(behavior);
	auto all = std::move(behavior.tokens);
	if (open) {
		*open = !behavior.open.empty();
		for (auto &token : all) {
			*open = *open || token.unterminated;
		}
	}
	ParserOptions options = ParserOptions::Builtin();
	options.compiled_grammar = compiled;
	Parser parser(options);
	vector<StatementRoute> routes;
	idx_t at = 0;
	while (at < all.size()) {
		while (at < all.size() && (all[at].type == TokenType::TERMINATOR || all[at].type == TokenType::END_OF_INPUT)) {
			at++;
		}
		if (at >= all.size()) {
			break;
		}
		auto owned = make_uniq<vector<MatcherToken>>();
		auto start = all[at].offset;
		idx_t end = start;
		bool truncated = false;
		while (at < all.size() && all[at].type != TokenType::TERMINATOR && all[at].type != TokenType::END_OF_INPUT) {
			if (owned->size() < tokens) {
				owned->push_back(all[at]);
				end = all[at].offset + all[at].length;
			} else {
				truncated = true;
			}
			at++;
		}
		owned->emplace_back(";", end, TokenType::TERMINATOR); // the statement ends where its read tokens do
		StatementRoute route;
		route.start = start;
		route.truncated = truncated;
		try {
			TokenIterator cursor(std::move(owned));
			auto statement = parser.ParseTopLevelStatement(cursor);
			if (statement && statement->type == StatementType::EXTENSION_STATEMENT) {
				auto &extension = statement->Cast<ExtensionStatement>();
				if (extension.parse_data) {
					route = extension.parse_data->Cast<RouteParseData>().route;
					route.start = start;
					route.truncated = truncated;
				}
			}
		} catch (ParserException &) {
			// the rules read any token: a statement they refuse is none of ours to route
			route.kind = StatementRoute::Kind::OTHER;
		}
		routes.push_back(route);
	}
	return routes;
}

namespace {

//! What a rule left to the statement's own tokens, done on them (spec 150 stage 3): a module reads only the statements
//! headed by its keyword, and one; values written plainly, words bare, lists and bodies as text. `start` is the
//! statement's first token, `end` past its terminators
MgmtParsed FinishMgmtStatement(const string &text, const TokenIterator &tokens, idx_t start, idx_t end,
                               MgmtParseData &data, const ParserOptions &options,
                               shared_ptr<CompiledGrammar> compiled) {
	if (!data.module_keyword.empty()) {
		// a module reads only the statements headed by its keyword - never one of acl's or duckdb's
		auto head = start;
		while (head < tokens.Size() && tokens.GetToken(head).type == TokenType::TERMINATOR) {
			head++;
		}
		if (head >= tokens.Size() || !StringUtil::CIEquals(tokens.GetToken(head).text, data.module_keyword)) {
			throw BinderException("acl admin: the \"%s\" module reads only statements headed by %s",
			                      data.module_keyword, StringUtil::Upper(data.module_keyword));
		}
		// ... and only one: its rules never read past a `;` (a terminal override of its own could)
		auto tail = end;
		while (tail > head && (tokens.GetToken(tail - 1).type == TokenType::TERMINATOR ||
		                       tokens.GetToken(tail - 1).type == TokenType::END_OF_INPUT)) {
			tail--;
		}
		for (auto index = head; index < tail; index++) {
			if (tokens.GetToken(index).type == TokenType::TERMINATOR) {
				throw BinderException("acl admin: the \"%s\" module's statement reads past a ';' - its rules read "
				                      "one statement",
				                      data.module_keyword);
			}
		}
	}
	for (auto &quoted : data.quoted) {
		auto index = quoted.offset.IsValid() ? TokenIndexAt(tokens, quoted.offset.GetIndex()) : optional_idx();
		if (!index.IsValid() || (!WrittenPlainlyOrBackticked(text, tokens.GetToken(index.GetIndex()), quoted.value) &&
		                         !WrittenInDollars(text, tokens.GetToken(index.GetIndex()), quoted))) {
			throw BinderException("acl admin: expected %s, quoted ('...', \"...\" or `...`) as one plain literal",
			                      quoted.what);
		}
	}
	for (auto &bare : data.bare) {
		auto index = bare.offset.IsValid() ? TokenIndexAt(tokens, bare.offset.GetIndex()) : optional_idx();
		auto written = index.IsValid() ? tokens.GetToken(index.GetIndex()).text : string();
		if (written.empty() || written[0] == '"' || written[0] == '`') {
			throw BinderException("acl admin: expected %s written as a word, not a quoted name", bare.what);
		}
	}
	MgmtParsed parsed;
	{ // a rule's call
		parsed.function = data.function;
		parsed.args = data.args;
		parsed.table_call = data.table_call;
		parsed.current_session = data.current_session;
		parsed.secrets = data.secrets;
		for (auto &span : data.spans) {
			string value;
			if (span.resolved) {
				value = span.text;
			} else if (span.body) {
				value = BodyText(text, tokens, span.start, span.end, span.what);
				JudgeBody(value, span.what, span.expression, options);
			} else {
				value = ListText(text, tokens, span.start, span.end);
			}
			parsed.texts.push_back(MgmtParsed::TextArg {span.arg, std::move(value)});
		}
	}
	return parsed;
}

arena_ptr<TransformResultValue> FinalizeMgmtInStatement(PEGTransformer &transformer, ParseResult &parse_result) {
	auto statement = MgmtStatementOf(transformer, parse_result);
	auto data = statement ? MgmtDataOf(*statement) : nullptr;
	if (!data) {
		throw BinderException("acl admin: a management rule answered no management call");
	}
	// the statement's own tokens: the transform runs once its statement and its `;` are read
	auto &tokens = transformer.token_iterator;
	auto source = tokens.Source();
	auto offset = parse_result.GetOffset();
	if (!source || !offset.IsValid()) {
		throw BinderException("acl admin: a management statement read with no position");
	}
	auto start = grammar::FirstTokenFrom(tokens, offset.GetIndex());
	auto end = tokens.Position();
	for (auto index = start; index < end && index < tokens.Size(); index++) {
		// as the batch reader refuses it: a dollar-quoted string nobody closed takes what follows into the statement
		if (tokens.GetToken(index).unterminated) {
			throw BinderException("acl admin: an unterminated quoted string - the batch is refused");
		}
	}
	data->finished = make_shared_ptr<MgmtParsed>(FinishMgmtStatement(
	    *source, tokens, start, end, *data, transformer.options, CompiledGrammar::DefaultGrammar()));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
}

// AclMarkedMgmtStatement <- 'ACL' AclMgmtStatement
arena_ptr<TransformResultValue> FinalizeMarkedMgmt(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto statement = transformer.Transform<unique_ptr<SQLStatement>>(list.GetChild(1));
	auto data = statement ? MgmtDataOf(*statement) : nullptr;
	if (!data) {
		throw BinderException("acl admin: a management rule answered no management call");
	}
	data->marked = true;
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
}

} // namespace

bool MarkedManagementStatement(SQLStatement &statement) {
	auto data = MgmtDataOf(statement);
	return data && data->marked;
}

optional_ptr<const MgmtParsed> ManagementStatementOf(SQLStatement &statement) {
	auto data = MgmtDataOf(statement);
	if (!data || !data->finished) {
		return nullptr;
	}
	return data->finished.get();
}

vector<MgmtParsed> ReadMgmtStatements(shared_ptr<CompiledGrammar> compiled, const string &text,
                                      const ParserOptions &options, optional_ptr<optional_idx> at) {
	ParserOptions inner = options;
	inner.compiled_grammar = compiled;
	auto owned = make_uniq<vector<MatcherToken>>();
	ParserTokenizerBehavior behavior(text);
	compiled->GetTokenizer().TokenizeInput(behavior);
	*owned = std::move(behavior.tokens); // duckdb 2.0.1: the behavior owns its tokens
	TokenIterator tokens(std::move(owned));
	for (idx_t index = 0; index < tokens.Size(); index++) {
		// the tokenizer keeps a dollar-quoted string nobody closed as one literal to the end of the text: it would
		// take every statement after it into the one it starts (`AS SELECT $x$; REVOKE …` stored the REVOKE as SQL)
		if (tokens.GetToken(index).unterminated) {
			if (at) {
				*at = tokens.GetToken(index).offset;
			}
			throw BinderException("acl admin: an unterminated quoted string - the batch is refused");
		}
	}
	TokenIterator cursor(tokens);
	Parser parser(inner);
	vector<MgmtParsed> result;
	while (cursor.Current()) {
		auto start = cursor.Position();
		auto offset = tokens.GetToken(start).offset;
		if (at) {
			*at = offset;
		}
		unique_ptr<SQLStatement> statement;
		try {
			statement = parser.ParseTopLevelStatement(cursor);
		} catch (ParserException &refusal) {
			// a statement no rule reads - or a form a rule began with more following it before its `;` (PEG keeps the
			// rule that matched): its tokens up to its `;`, refused in its form's words
			auto end = start;
			while (end < tokens.Size() && tokens.GetToken(end).type != TokenType::TERMINATOR &&
			       tokens.GetToken(end).type != TokenType::END_OF_INPUT) {
				end++;
			}
			if (end == start) {
				throw;
			}
			auto &last = tokens.GetToken(end - 1);
			MgmtParsed parsed;
			parsed.unread = true;
			parsed.offset = offset;
			parsed.hint = NameHint(ErrorData(refusal), tokens, compiled->GetKeywordHelper());
			parsed.text =
			    text.substr(tokens.GetToken(start).offset, last.offset + last.length - tokens.GetToken(start).offset);
			result.push_back(std::move(parsed));
			// the batch is refused at it: reading on would cost a failed match per statement after it (duckdb renders
			// the batch's tokens for each)
			break;
		}
		if (!statement) {
			continue; // a separator
		}
		auto data_ptr = MgmtDataOf(*statement);
		if (!data_ptr) {
			throw BinderException("acl admin: a management rule answered no management call");
		}
		result.push_back(FinishMgmtStatement(text, tokens, start, cursor.Position(), *data_ptr, options, compiled));
		result.back().offset = offset;
	}
	return result;
}

} // namespace acl
} // namespace duckdb
