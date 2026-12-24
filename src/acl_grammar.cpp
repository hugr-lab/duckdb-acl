#include "acl_grammar.hpp"
#include "acl_grammar_util.hpp"
#include "acl_binding.hpp"
#include "acl_parser_override.hpp"
#include "acl_admin_sql.hpp"
#include "acl_lineage.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/operator/cast_operators.hpp"
#include "duckdb/common/sql_identifier.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/parser/grammar_change.hpp"
#include "duckdb/parser/grammar_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/parser_extension.hpp"
#include "duckdb/parser/peg/compiled_grammar.hpp"
#include "duckdb/parser/peg/passthrough_dialect.hpp"
#include "duckdb/parser/peg/tokenizer/parser_tokenizer.hpp"
#include "duckdb/parser/peg/transformer/peg_transformer.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/attach_statement.hpp"
#include "duckdb/parser/statement/extension_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/token_iterator.hpp"

#include <atomic>
#include <mutex>

namespace duckdb {
namespace acl {
namespace {

using grammar::Collect;
using grammar::KeywordOf;
using grammar::Strip;
using grammar::TokenIndexAt;
using grammar::ValueOf;
using grammar::WrittenPlainly;

//! What the prefix rule yields: an ExtensionStatement of ours carrying what the head says. It never
//! leaves the override - and one that reached the binder (the registered rules switched on, the
//! override off) is refused by the plan function.
struct PrefixParseData : ParserExtensionParseData {
	string kind;
	string value;
	optional_idx value_offset;
	struct Marker {
		GrammarPrefix::MarkerKind kind;
		string value;
		optional_idx offset;
	};
	vector<Marker> markers;
	idx_t lineage_written = 0;
	bool mode_written = false;
	bool native = false;
	//! where the rest passed through as tokens starts (none when the head is all there is)
	optional_idx tail_offset;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		return make_uniq<PrefixParseData>(*this);
	}
	string ToString() const override {
		return "ACL " + StringUtil::Upper(kind); // never the value: a token or a session handle
	}
};

ParserExtensionPlanResult RefusePrefixPlan(ParserExtensionInfo *, ClientContext &,
                                           unique_ptr<ParserExtensionParseData>) {
	throw BinderException("acl: a prefixed statement is planned only as acl decided it (spec 200)");
}

ParserExtension PrefixExtension() {
	ParserExtension extension;
	extension.plan_function = RefusePrefixPlan;
	return extension;
}

bool IsPrefixStatement(const SQLStatement &statement) {
	return statement.type == StatementType::EXTENSION_STATEMENT &&
	       statement.Cast<ExtensionStatement>().extension.plan_function == RefusePrefixPlan;
}

//! The head's principal and markers (`AclPrincipal AclMarker*`) as the rules read them
void ReadHeadParts(PEGTransformer &transformer, ParseResult &principal_result, ParseResult &markers_result,
                   PrefixParseData &head) {
	auto data = &head;
	// AclPrincipal <- AclPrincipalClaims / AclPrincipalWord AclQuotedValue / AclPrincipalWord / 'ADMIN'
	auto &principal = Strip(principal_result);
	data->kind = KeywordOf(principal);
	if (principal.Name() == "AclPrincipalClaims") {
		// AclPrincipalClaims <- 'CLAIMS' AclClaimItems 'ROLE' AclQuotedValue
		data->kind = "role";
		data->value = ValueOf(transformer, principal.Cast<ListParseResult>().GetChild(3), data->value_offset);
	} else if (principal.type == ParseResultType::LIST) {
		data->value = ValueOf(transformer, principal.Cast<ListParseResult>().GetChild(1), data->value_offset);
	}
	vector<reference<ParseResult>> markers;
	Collect(markers_result, markers);
	for (auto &marker_result : markers) {
		auto &marker = Strip(marker_result.get()).Cast<ListParseResult>();
		if (KeywordOf(marker) == "lineage") {
			// AclLineageMarker <- 'LINEAGE' AclLineagePart+, AclLineagePart <- AclLineageWord AclQuotedValue
			data->lineage_written++;
			vector<reference<ParseResult>> parts;
			Collect(marker.GetChild(1), parts);
			for (auto &part_result : parts) {
				auto &part = Strip(part_result.get()).Cast<ListParseResult>();
				PrefixParseData::Marker entry;
				auto word = KeywordOf(part.GetChild(0));
				entry.kind = word == "parent" ? GrammarPrefix::MarkerKind::LINEAGE_PARENT
				             : word == "root" ? GrammarPrefix::MarkerKind::LINEAGE_ROOT
				                              : GrammarPrefix::MarkerKind::LINEAGE_JOB;
				entry.value = ValueOf(transformer, part.GetChild(1), entry.offset);
				data->markers.push_back(std::move(entry));
			}
			continue;
		}
		// AclTraceMarker <- AclTraceWord AclQuotedValue
		PrefixParseData::Marker entry;
		entry.kind = KeywordOf(marker.GetChild(0)) == "trace" ? GrammarPrefix::MarkerKind::TRACE
		                                                      : GrammarPrefix::MarkerKind::PARENT;
		entry.value = ValueOf(transformer, marker.GetChild(1), entry.offset);
		data->markers.push_back(std::move(entry));
	}
}

// AclPrefixedStatement <- 'ACL' AclPrincipal AclMarker* AclMode? AclTail?
arena_ptr<TransformResultValue> FinalizePrefix(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto data = make_uniq<PrefixParseData>();
	ReadHeadParts(transformer, list.GetChild(1), list.GetChild(2), *data);
	// AclMode <- 'ACL' AclNative?
	auto &mode = list.Child<OptionalParseResult>(3);
	if (mode.HasResult()) {
		data->mode_written = true;
		auto &mode_list = Strip(mode.GetResult()).Cast<ListParseResult>();
		data->native = mode_list.GetChildren().size() > 1 && mode_list.Child<OptionalParseResult>(1).HasResult();
	}
	auto &tail = list.Child<OptionalParseResult>(4);
	if (tail.HasResult()) {
		data->tail_offset = tail.GetResult().GetOffset();
		if (!data->tail_offset.IsValid()) {
			// the rest is cut from here: without its position the head would be read as part of it
			throw ParserException("acl_rewrite: the ACL prefix's rest has no position");
		}
	}
	unique_ptr<SQLStatement> result = make_uniq<ExtensionStatement>(PrefixExtension(), std::move(data));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

//! spec 200: `ACL NATIVE <statement>` read as a statement of duckdb's grammar - the statement inside and its text
struct NativeParseData : ParserExtensionParseData {
	unique_ptr<SQLStatement> statement;
	string text;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		auto copy = make_uniq<NativeParseData>();
		copy->statement = statement ? statement->Copy() : nullptr;
		copy->text = text;
		return std::move(copy);
	}
	string ToString() const override {
		return "ACL NATIVE " + (statement ? statement->ToString() : string());
	}
};

ParserExtensionPlanResult RefuseNativePlan(ParserExtensionInfo *, ClientContext &,
                                           unique_ptr<ParserExtensionParseData>) {
	throw BinderException("acl: ACL NATIVE is planned only as acl decided it (spec 200)");
}

ParseResult &Chosen(ParseResult &result);

// AclNativeStatement <- 'ACL' 'NATIVE' AclNativeInner
arena_ptr<TransformResultValue> FinalizeNative(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto &inner = Chosen(list.GetChild(2)); // AclNativeInner <- AclAttachLineage / Statement
	auto data = make_uniq<NativeParseData>();
	data->statement = transformer.Transform<unique_ptr<SQLStatement>>(inner);
	// its text: from its first token to where duckdb ends the statement - its `;` and what follows up to the next one
	auto &tokens = transformer.token_iterator;
	auto source = tokens.Source();
	auto offset = inner.GetOffset();
	if (!source || !offset.IsValid() || !data->statement) {
		throw ParserException("acl_rewrite: ACL NATIVE's statement has no position");
	}
	auto end = tokens.AtEnd() ? source->size() : tokens.ConsumedEndOffset();
	data->text = source->substr(offset.GetIndex(), end - offset.GetIndex());
	ParserExtension extension;
	extension.plan_function = RefuseNativePlan;
	unique_ptr<SQLStatement> result = make_uniq<ExtensionStatement>(std::move(extension), std::move(data));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

//! spec 200 stage 4: the text duckdb gives the statement it is reading (ParseIterator / Parser::ParseQuery): from where
//! the statement before it ended to past its own terminators, the last to the end of the text
string StatementSlice(const TokenIterator &tokens, optional_idx offset, idx_t *start_out = nullptr) {
	auto source = tokens.Source();
	if (!source || !offset.IsValid()) {
		throw InternalException("acl: a statement read with no text");
	}
	auto first = grammar::FirstTokenFrom(tokens, offset.GetIndex());
	idx_t start = 0;
	if (first > 0) {
		auto &before = tokens.GetToken(first - 1);
		start = before.offset + before.length;
	}
	idx_t end = tokens.AtEnd() ? source->size() : tokens.ConsumedEndOffset();
	if (start_out) {
		*start_out = start;
	}
	return source->substr(start, end - start);
}

// AclBoundStatement <- AclPrefixedStatement / AclNativeStatement / … / Statement
arena_ptr<TransformResultValue> FinalizeBoundStatement(PEGTransformer &transformer, ParseResult &parse_result) {
	reference<ParseResult> node = parse_result;
	while (true) {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
			continue;
		}
		if (current.type == ParseResultType::LIST && current.Name() == "AclBoundStatement" &&
		    current.Cast<ListParseResult>().GetChildren().size() == 1) {
			node = current.Cast<ListParseResult>().GetChild(0);
			continue;
		}
		break;
	}
	auto statement = transformer.Transform<unique_ptr<SQLStatement>>(node.get());
	if (!transformer.pivot_entries.empty()) {
		// an implicit PIVOT's ENUM steps are decided with it, never added after the decision (they read its source)
		statement = transformer.CreatePivotStatement(std::move(statement));
		transformer.pivot_entries.clear();
	}
	if (!transformer.named_parameter_map.empty()) {
		statement->named_param_map = transformer.named_parameter_map;
	}
	auto text = StatementSlice(transformer.token_iterator, parse_result.GetOffset());
	statement = DecideBoundStatement(transformer.options, std::move(statement), text);
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
}

bool TryKindOf(const string &word, GrammarPrefix::Kind &kind);

//! spec 200 stage 4b: where a statement ends - its `;` or the end of the text - matched without taking it
class AclStatementEndMatcher : public AtomicMatcher {
public:
	static constexpr MatcherType TYPE = MatcherType::CUSTOM;

	AclStatementEndMatcher() : AtomicMatcher(TYPE) {
	}

	MatcherResult MatchAtomic(MatchState &state) const override {
		auto current = state.token_iterator.Current();
		if (current && current->type != TokenType::TERMINATOR && current->type != TokenType::END_OF_INPUT &&
		    current->type != TokenType::END_OF_INPUT_AUTOCOMPLETE) {
			return MatcherResult::Failure();
		}
		return state.AllocateParseResult<EndOfInputParseResult>();
	}

	SuggestionType AddSuggestionInternal(MatchState &) const override {
		return SuggestionType::OPTIONAL;
	}

	string ToString() const override {
		return "AclStatementEnd";
	}
};

//! The alternative a choice rule of ours took (`AclTopStatement`, `AclPrefixInner`, `AclPrefixBody`, `AclNativeInner`):
//! through its choice and the list of one part the rule makes of it - never into a rule with a transform of its own
ParseResult &Chosen(ParseResult &result) {
	reference<ParseResult> node = result;
	while (true) {
		auto &current = node.get();
		if (current.type == ParseResultType::CHOICE) {
			node = current.Cast<ChoiceParseResult>().GetResult();
			continue;
		}
		auto name = current.Name();
		if (current.type == ParseResultType::LIST && current.Cast<ListParseResult>().GetChildren().size() == 1 &&
		    (name == "AclTopStatement" || name == "AclPrefixInner" || name == "AclPrefixBody" ||
		     name == "AclNativeInner")) {
			node = current.Cast<ListParseResult>().GetChild(0);
			continue;
		}
		return current;
	}
}

//! The statement a choice rule of ours took, transformed
unique_ptr<SQLStatement> TransformChosen(PEGTransformer &transformer, ParseResult &result) {
	auto &node = Chosen(result);
	auto statement = transformer.Transform<unique_ptr<SQLStatement>>(node);
	if (!transformer.pivot_entries.empty()) {
		// an implicit PIVOT's ENUM steps are decided with it, never added after the decision (they read its source)
		statement = transformer.CreatePivotStatement(std::move(statement));
		transformer.pivot_entries.clear();
	}
	if (!transformer.named_parameter_map.empty()) {
		statement->named_param_map = transformer.named_parameter_map;
	}
	return statement;
}

// AclAttachLineage <- AttachStatement 'LINEAGE' StringLiteral (spec 112 §9): the ATTACH, then the identity declared
// for its alias - one query, so the declaration is made only when the ATTACH was. The identity is judged here, before
// anything runs; the ATTACH keeps the marker in its text, where the lineage hook reads it back (its NAMESPACE event
// names the source as itself)
arena_ptr<TransformResultValue> FinalizeAttachLineage(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto attach = transformer.Transform<unique_ptr<SQLStatement>>(list.GetChild(0));
	auto &tokens = transformer.token_iterator;
	auto source = tokens.Source();
	auto &literal = list.GetChild(2);
	auto offset = literal.GetOffset();
	auto index = offset.IsValid() ? TokenIndexAt(tokens, offset.GetIndex()) : optional_idx();
	auto identity = transformer.Transform<string>(literal);
	if (!source || !index.IsValid() || !WrittenPlainly(*source, tokens.GetToken(index.GetIndex()), identity) ||
	    tokens.GetToken(index.GetIndex()).text[0] != '\'') {
		throw BinderException("ATTACH … LINEAGE: the identity is one plain '…' literal");
	}
	if (!attach || attach->type != StatementType::ATTACH_STATEMENT) {
		throw BinderException("LINEAGE '<identity>' ends an ATTACH statement");
	}
	if (transformer.options.context) {
		auto &config = ClientConfig::GetConfig(*transformer.options.context);
		if (config.connected_grammar || config.current_dialect) {
			throw BinderException("ATTACH … LINEAGE is read by duckdb's own grammar - DISCONNECT, or RESET "
			                      "current_dialect");
		}
	}
	auto alias = attach->Cast<AttachStatement>().info->name.GetIdentifierName();
	if (alias.empty()) {
		throw BinderException("ATTACH … LINEAGE names the source it describes: write AS <alias>");
	}
	StringUtil::Trim(identity);
	if (identity.empty()) {
		throw BinderException("ATTACH … LINEAGE: the identity is empty - leave LINEAGE out instead");
	}
	auto refusal = LineageIdentityRefusal(identity);
	if (!refusal.empty()) {
		throw BinderException("ATTACH … LINEAGE: %s", refusal);
	}
	attach->query = StatementSlice(tokens, parse_result.GetOffset());
	auto multi = make_uniq<MultiStatement>();
	multi->statements.push_back(std::move(attach));
	auto call = MakeAdminCall("acl_lineage_source", {Value(alias), Value(identity)});
	call->query = call->ToString();
	multi->statements.push_back(std::move(call));
	unique_ptr<SQLStatement> result = std::move(multi);
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(result));
}

//! spec 200 stage 4b: the head of a prefixed statement, held to the prefix's rules where they are the rules' - a value
//! one plain quoted literal (a token joined across a line break, an escape string or a bare name never stands for it),
//! never empty
GrammarPrefix HeadOf(PEGTransformer &transformer, ListParseResult &list) {
	PrefixParseData data;
	ReadHeadParts(transformer, list.GetChild(1), list.GetChild(2), data);
	auto &tokens = transformer.token_iterator;
	auto source = tokens.Source();
	GrammarPrefix out;
	if (!source || !TryKindOf(data.kind, out.kind)) {
		throw ParserException("acl_rewrite: the ACL prefix does not parse");
	}
	auto require_plain = [&](const optional_idx &offset, const string &value, const string &what) {
		auto index = offset.IsValid() ? TokenIndexAt(tokens, offset.GetIndex()) : optional_idx();
		if (!index.IsValid() || !WrittenPlainly(*source, tokens.GetToken(index.GetIndex()), value)) {
			throw ParserException("acl_rewrite: ACL %s requires a quoted value, written as one plain literal", what);
		}
	};
	if (out.kind != GrammarPrefix::Kind::ADMIN) {
		// a principal's value is a quoted token - said in the words a client knows
		auto index = data.value_offset.IsValid() ? TokenIndexAt(tokens, data.value_offset.GetIndex()) : optional_idx();
		auto &written = index.IsValid() ? tokens.GetToken(index.GetIndex()).text : data.value;
		if (written.empty() || (written[0] != '\'' && written[0] != '"')) {
			if (out.kind == GrammarPrefix::Kind::INGEST) {
				throw ParserException("acl_rewrite: ACL INGEST requires a quoted session handle");
			}
			throw ParserException("acl_rewrite: ACL %s requires a quoted value", StringUtil::Upper(data.kind));
		}
		require_plain(data.value_offset, data.value, StringUtil::Upper(data.kind));
		if (data.value.empty()) {
			throw ParserException("acl_rewrite: ACL %s requires a value", StringUtil::Upper(data.kind));
		}
		out.value = data.value;
	}
	auto &principal = Strip(list.GetChild(1));
	if (principal.Name() == "AclPrincipalClaims") {
		// AclPrincipalClaims <- 'CLAIMS' AclClaimItems 'ROLE' AclQuotedValue
		out.claims = ClaimItemsOf(transformer, principal.Cast<ListParseResult>().GetChild(1));
	}
	for (auto &marker : data.markers) {
		require_plain(marker.offset, marker.value, MarkerWords(marker.kind));
		out.markers.push_back(GrammarPrefix::Marker {marker.kind, marker.value});
	}
	out.lineage_written = data.lineage_written;
	return out;
}

// AclPrefixedTop <- 'ACL' AclPrincipal AclMarker* AclPrefixBody
//   AclPrefixBody <- AclPrefixRead / AclPrefixUnread, AclPrefixRead <- AclPrefixInner AclStatementEnd,
//   AclPrefixUnread <- AclTailToken* (a statement no rule reads: refused in its own words, never another parser's)
arena_ptr<TransformResultValue> FinalizePrefixedTop(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	auto &tokens = transformer.token_iterator;
	auto source = tokens.Source();
	idx_t slice_start = 0;
	auto text = StatementSlice(tokens, parse_result.GetOffset(), &slice_start);
	PrefixedRead read;
	read.text = text;
	// one prefix covers one statement - the last of its text: a statement after it would run as whoever runs the
	// text, so a prefixed text is refused whole before anything of it is decided
	read.more_statements = tokens.HasMoreStatements();
	try {
		read.head = HeadOf(transformer, list);
	} catch (std::exception &ex) {
		// a head that does not read is a refusal too, audited as one where the statement is decided
		read.head_refusal = ErrorData(ex).RawMessage();
	}
	reference<ParseResult> body = Chosen(list.GetChild(3));
	// what follows the head starts past its last token and the whitespace after it - a comment there is the client's
	auto rest_from = [&](idx_t first_offset) {
		auto first = grammar::FirstTokenFrom(tokens, first_offset);
		idx_t at = first_offset;
		if (first > 0 && source) {
			auto &last = tokens.GetToken(first - 1);
			at = last.offset + last.length;
			while (at < first_offset && StringUtil::CharacterIsSpace((*source)[at])) {
				at++;
			}
		}
		return at - slice_start;
	};
	if (body.get().Name() == "AclPrefixRead") {
		auto &inner = Chosen(body.get().Cast<ListParseResult>().GetChild(0));
		if (inner.GetOffset().IsValid()) {
			read.rest_offset = rest_from(inner.GetOffset().GetIndex());
		}
		if (!read.more_statements) {
			read.statement = TransformChosen(transformer, inner);
		}
	} else {
		vector<reference<ParseResult>> rest;
		reference<ParseResult> unread = body;
		if (unread.get().type == ParseResultType::LIST &&
		    unread.get().Cast<ListParseResult>().GetChildren().size() == 1) {
			unread = unread.get().Cast<ListParseResult>().GetChild(0); // AclPrefixUnread <- AclTailToken*
		}
		Collect(unread.get(), rest);
		if (!rest.empty() && source && rest.front().get().GetOffset().IsValid() &&
		    rest.back().get().GetOffset().IsValid() && rest.back().get().GetLength().IsValid()) {
			auto start = rest.front().get().GetOffset().GetIndex();
			auto end = rest.back().get().GetOffset().GetIndex() + rest.back().get().GetLength().GetIndex();
			read.rest = source->substr(start, end - start);
			read.rest_offset = rest_from(start);
		} else {
			read.rest_offset = text.size();
		}
	}
	auto statement = DecidePrefixedStatement(transformer.options, std::move(read));
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
}

// AclTopStatement <- AclPrefixedTop / AclAttachLineage / Statement
arena_ptr<TransformResultValue> FinalizeTopStatement(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &node = Chosen(parse_result);
	auto name = node.Name();
	auto statement = transformer.Transform<unique_ptr<SQLStatement>>(node);
	if (name == "AclPrefixedTop" || name == "AclAttachLineage") {
		return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
	}
	// duckdb's own statement: the one thing done to it is a quack server's drain while a door is open (spec 043)
	auto text = StatementSlice(transformer.token_iterator, parse_result.GetOffset());
	statement = DecideTopStatement(transformer.options, std::move(statement), text);
	return transformer.MakeResult<unique_ptr<SQLStatement>>(std::move(statement));
}

//! The rules. The override's variant passes the rest through as tokens - it is parsed as its own text
//! afterwards, by whatever reads that mode - the registered one (completion only) offers a statement, and a bound
//! connection's (spec 200) reads the prefix as a statement - which it refuses by its type - beside `ACL NATIVE
//! <statement>` (the management statements are MakeMgmtStatementsGrammar's)
class AclPrefixGrammar final : public GrammarExtension {
public:
	enum class Mode : uint8_t { BOUND, ORDINARY };
	AclPrefixGrammar(string name, Mode mode_p)
	    : GrammarExtension(std::move(name), "acl: the ACL prefix (spec 150)"), mode(mode_p) {
	}

	vector<GrammarChange> GetChanges() const override {
		vector<GrammarChange> changes;
		changes.push_back(GrammarChange::AddRule(
		    "AclPrefixedStatement <- 'ACL' AclPrincipal AclMarker* AclMode? AclTail?", grammar::Start<FinalizePrefix>));
		// spec 200: `ACL CLAIMS (k = v, …) ROLE "r"` - the gateway's role and the claims it chose, BEFORE the role:
		// what follows the head is the client's text behind a gateway's `ACL ROLE "r" `, so claims there would be the
		// client's
		changes.push_back(GrammarChange::AddRule(
		    mode == Mode::ORDINARY
		        ? "AclPrincipal <- AclPrincipalClaims / AclPrincipalWord AclQuotedValue / AclPrincipalWord / 'ADMIN'"
		        : "AclPrincipal <- AclPrincipalWord AclQuotedValue / 'ADMIN'"));
		changes.push_back(GrammarChange::AddRule("AclPrincipalWord <- 'ROLE' / 'TOKEN' / 'SESSION' / 'INGEST'"));
		AddPrefixMarkerRules(changes);
		if (mode == Mode::BOUND) {
			// spec 200 stage 4: every top-level statement of a bound connection is read through our rule, decided
			// when duckdb reaches it; a statement nested in another (EXPLAIN's, PREPARE's) is that statement's
			changes.push_back(GrammarChange::AddRule("AclTail <- Statement"));
			AddNativeRules(changes);
			changes.push_back(GrammarChange::AddRule(
			    "AclBoundStatement <- AclPrefixedStatement / AclNativeStatement / AclMarkedMgmtStatement / "
			    "AclMgmtStatement / AclUseSchemaStatement / AclUseLongStatement / Statement",
			    grammar::Start<FinalizeBoundStatement>));
			changes.push_back(
			    GrammarChange::ReplaceRule("TopLevelStatement <- AclBoundStatement? (';'+ / EndOfInput)"));
			return changes;
		}
		if (mode == Mode::ORDINARY) {
			// spec 200 stage 4b: each top-level statement of an ordinary connection is read through our rule: a prefix
			// covers one statement - a top-level one, never one inside EXPLAIN / PREPARE / CREATE TABLE AS - decided
			// when duckdb reaches it; any other statement is duckdb's own
			changes.push_back(
			    GrammarChange::AddRule("AclPrincipalClaims <- 'CLAIMS' AclClaimItems 'ROLE' AclQuotedValue"));
			changes.push_back(GrammarChange::AddRule("AclTail <- Statement"));
			AddNativeRules(changes);
			changes.push_back(GrammarChange::AddRule(
			    "AclPrefixInner <- AclNativeStatement / AclMarkedMgmtStatement / AclMgmtStatement / "
			    "AclUseSchemaStatement / AclUseLongStatement / AclAttachLineage / Statement"));
			changes.push_back(GrammarChange::AddRule("AclStatementEnd <- Identifier"));
			changes.push_back(GrammarChange::AddTerminalRuleOverride(
			    "AclStatementEnd",
			    [](const PEGKeywordHelper &) -> unique_ptr<Matcher> { return make_uniq<AclStatementEndMatcher>(); }));
			changes.push_back(GrammarChange::AddRule("AclPrefixRead <- AclPrefixInner AclStatementEnd"));
			changes.push_back(GrammarChange::AddRule("AclPrefixUnread <- AclTailToken*"));
			changes.push_back(GrammarChange::AddRule("AclPrefixBody <- AclPrefixRead / AclPrefixUnread"));
			changes.push_back(GrammarChange::AddRule("AclPrefixedTop <- 'ACL' AclPrincipal AclMarker* AclPrefixBody",
			                                         grammar::Start<FinalizePrefixedTop>));
			changes.push_back(GrammarChange::AddRule("AclTopStatement <- AclPrefixedTop / AclAttachLineage / Statement",
			                                         grammar::Start<FinalizeTopStatement>));
			changes.push_back(GrammarChange::ReplaceRule("TopLevelStatement <- AclTopStatement? (';'+ / EndOfInput)"));
		}
		return changes;
	}

private:
	//! `ACL NATIVE <statement>` - duckdb's, or an ATTACH naming its source's lineage identity (spec 112 §9)
	static void AddNativeRules(vector<GrammarChange> &changes) {
		changes.push_back(GrammarChange::AddRule("AclNativeStatement <- 'ACL' 'NATIVE' AclNativeInner",
		                                         grammar::Start<FinalizeNative>));
		changes.push_back(GrammarChange::AddRule("AclNativeInner <- AclAttachLineage / Statement"));
		changes.push_back(GrammarChange::AddRule("AclAttachLineage <- AttachStatement 'LINEAGE' StringLiteral",
		                                         grammar::Start<FinalizeAttachLineage>));
	}

	Mode mode;
};

//! spec 200 stage 4: the grammar a bound connection parses with (AclBinding::GRAMMAR) - the prefix rule (refused by its
//! type), ACL NATIVE, the management statements and USE's forms around each top-level statement of duckdb's
class AclBoundGrammar final : public GrammarExtension {
public:
	AclBoundGrammar()
	    : GrammarExtension(AclBinding::GRAMMAR, "acl: a connection bound to a principal (spec 200)"),
	      prefix("acl_bound_prefix", AclPrefixGrammar::Mode::BOUND), management(MakeMgmtStatementsGrammar()) {
	}

	vector<GrammarChange> GetChanges() const override {
		NoteMgmtGrammarCompiled(); // the modules' rules are in it: a registration after this is refused
		auto changes = management->GetChanges();
		for (auto &change : prefix.GetChanges()) {
			changes.push_back(change);
		}
		return changes;
	}

private:
	AclPrefixGrammar prefix;
	shared_ptr<GrammarExtension> management;
};

//! spec 200 stage 4b: the grammar every ordinary connection parses with (`acl`, switched on when it opens) - a prefix
//! covering one top-level statement, the management statements under it, ATTACH … LINEAGE; duckdb's statements as they
//! are
class AclOrdinaryGrammar final : public GrammarExtension {
public:
	AclOrdinaryGrammar()
	    : GrammarExtension("acl", "acl: the ACL prefix, one statement each (spec 200)"),
	      prefix("acl_ordinary_prefix", AclPrefixGrammar::Mode::ORDINARY), management(MakeMgmtStatementsGrammar()) {
	}

	vector<GrammarChange> GetChanges() const override {
		NoteMgmtGrammarCompiled();
		auto changes = management->GetChanges();
		for (auto &change : prefix.GetChanges()) {
			changes.push_back(change);
		}
		return changes;
	}

private:
	AclPrefixGrammar prefix;
	shared_ptr<GrammarExtension> management;
};

} // namespace

void AddPrefixMarkerRules(vector<GrammarChange> &changes) {
	changes.push_back(GrammarChange::AddRule("AclMarker <- AclLineageMarker / AclTraceMarker"));
	changes.push_back(GrammarChange::AddRule("AclTraceMarker <- AclTraceWord AclQuotedValue"));
	changes.push_back(GrammarChange::AddRule("AclTraceWord <- 'TRACE' / 'PARENT'"));
	changes.push_back(GrammarChange::AddRule("AclLineageMarker <- 'LINEAGE' AclLineagePart+"));
	changes.push_back(GrammarChange::AddRule("AclLineagePart <- AclLineageWord AclQuotedValue"));
	changes.push_back(GrammarChange::AddRule("AclLineageWord <- 'PARENT' / 'ROOT' / 'JOB'"));
	changes.push_back(GrammarChange::AddRule("AclMode <- 'ACL' AclNative?"));
	changes.push_back(GrammarChange::AddRule("AclNative <- 'NATIVE'"));
}

namespace {

//! The kinds, as the rule's `AclPrincipalWord` and `'ADMIN'` spell them
bool TryKindOf(const string &word, GrammarPrefix::Kind &kind) {
	static constexpr struct {
		const char *word;
		GrammarPrefix::Kind kind;
	} KINDS[] = {{"role", GrammarPrefix::Kind::ROLE},
	             {"token", GrammarPrefix::Kind::TOKEN},
	             {"session", GrammarPrefix::Kind::SESSION},
	             {"ingest", GrammarPrefix::Kind::INGEST},
	             {"admin", GrammarPrefix::Kind::ADMIN}};
	for (auto &entry : KINDS) {
		if (StringUtil::CIEquals(word, entry.word)) {
			kind = entry.kind;
			return true;
		}
	}
	return false;
}

//! `ACL <kind>`: the text's first two tokens - anything else is not a prefix of ours
bool StartsWithPrefix(const TokenIterator &tokens) {
	GrammarPrefix::Kind kind;
	return tokens.Size() >= 2 && StringUtil::CIEquals(tokens.GetToken(0).text, "acl") &&
	       TryKindOf(tokens.GetToken(1).text, kind);
}

} // namespace

const char *MarkerWords(GrammarPrefix::MarkerKind kind) {
	switch (kind) {
	case GrammarPrefix::MarkerKind::TRACE:
		return "TRACE";
	case GrammarPrefix::MarkerKind::PARENT:
		return "PARENT";
	case GrammarPrefix::MarkerKind::LINEAGE_PARENT:
		return "LINEAGE PARENT";
	case GrammarPrefix::MarkerKind::LINEAGE_ROOT:
		return "LINEAGE ROOT";
	case GrammarPrefix::MarkerKind::LINEAGE_JOB:
		return "LINEAGE JOB";
	}
	return "";
}

struct AclGrammarCache::Impl {
	//! spec 200 stage 4b: every ordinary connection's grammar (`acl`)
	shared_ptr<GrammarExtension> registered = make_shared_ptr<AclOrdinaryGrammar>();
	//! spec 200: a bound connection's statements - the prefix (refused by its type), ACL NATIVE, the management
	//! statements - beside duckdb's own, compiled per set of the connection's grammar extensions
	shared_ptr<GrammarExtension> bound = make_shared_ptr<AclBoundGrammar>();
	//! spec 150, stage 3: the management statements' grammar - duckdb's own rules for what a statement holds,
	//! ours for the statements, compiled once
	shared_ptr<GrammarExtension> management = MakeMgmtGrammar();
	shared_ptr<CompiledGrammar> management_compiled;
	//! spec 193: the routing rules - which statements are whose - compiled once
	shared_ptr<GrammarExtension> routing = MakeRouteGrammar(false);
	shared_ptr<CompiledGrammar> routing_compiled;
	//! the forms a statement no rule reads is refused in - compiled when one first is
	shared_ptr<GrammarExtension> forms = MakeRouteGrammar(true);
	shared_ptr<CompiledGrammar> forms_compiled;
	std::atomic<bool> loaded {false};
	std::mutex lock;
};

AclGrammarCache::AclGrammarCache() : impl(make_uniq<Impl>()) {
}

AclGrammarCache::~AclGrammarCache() {
}

shared_ptr<GrammarExtension> AclGrammarCache::Extension() const {
	return impl->registered;
}

shared_ptr<GrammarExtension> AclGrammarCache::BoundExtension() const {
	return impl->bound;
}

void AclGrammarCache::FinishLoad() {
	CompiledGrammar::Create({*impl->registered});
	CompiledGrammar::Create({*impl->bound});
	impl->loaded = true;
}

bool AclGrammarCache::Loaded() const {
	return impl->loaded;
}

bool IsPrincipalPrefixStatement(const SQLStatement &statement) {
	return IsPrefixStatement(statement);
}

bool IsNativeStatement(const SQLStatement &statement) {
	if (statement.type != StatementType::EXTENSION_STATEMENT) {
		return false;
	}
	auto &extension = statement.Cast<ExtensionStatement>();
	return extension.extension.plan_function == RefuseNativePlan && extension.parse_data;
}

unique_ptr<SQLStatement> TakeNativeStatement(SQLStatement &statement) {
	if (statement.type != StatementType::EXTENSION_STATEMENT) {
		return nullptr;
	}
	auto &extension = statement.Cast<ExtensionStatement>();
	if (extension.extension.plan_function != RefuseNativePlan || !extension.parse_data) {
		return nullptr;
	}
	auto &data = extension.parse_data->Cast<NativeParseData>();
	auto inner = std::move(data.statement);
	// the statement's own text, as duckdb gives a statement it reads
	inner->query = data.text;
	inner->stmt_location = QueryLocation(0, inner->query.size());
	if (inner->type == StatementType::CREATE_STATEMENT) {
		inner->Cast<CreateStatement>().info->sql = inner->query;
	}
	return inner;
}

unique_ptr<SQLStatement> MakeNativeStatement(unique_ptr<SQLStatement> statement, string text) {
	auto data = make_uniq<NativeParseData>();
	data->statement = std::move(statement);
	data->text = std::move(text);
	ParserExtension extension;
	extension.plan_function = RefuseNativePlan;
	return make_uniq<ExtensionStatement>(std::move(extension), std::move(data));
}

shared_ptr<CompiledGrammar> AclGrammarCache::ManagementGrammar() {
	std::lock_guard<std::mutex> guard(impl->lock);
	if (!impl->management_compiled) {
		NoteMgmtGrammarCompiled();
		vector<reference<GrammarExtension>> extensions {*impl->management};
		impl->management_compiled = CompiledGrammar::Create(extensions);
	}
	return impl->management_compiled;
}

vector<MgmtParsed> AclGrammarCache::ReadManagement(const string &text, const ParserOptions &options,
                                                   optional_ptr<optional_idx> at) {
	return ReadMgmtStatements(ManagementGrammar(), text, options, at);
}

vector<string> AclGrammarCache::SplitManagement(const string &text) {
	return SplitMgmtStatements(ManagementGrammar(), text);
}

shared_ptr<CompiledGrammar> AclGrammarCache::RoutingGrammar() {
	std::lock_guard<std::mutex> guard(impl->lock);
	if (!impl->routing_compiled) {
		vector<reference<GrammarExtension>> extensions {*impl->routing};
		impl->routing_compiled = CompiledGrammar::Create(extensions);
	}
	return impl->routing_compiled;
}

vector<StatementRoute> AclGrammarCache::RouteStatements(const string &text, idx_t tokens, bool *open) {
	return RouteMgmtStatements(RoutingGrammar(), text, tokens, open);
}

shared_ptr<CompiledGrammar> AclGrammarCache::FormsGrammar() {
	std::lock_guard<std::mutex> guard(impl->lock);
	if (!impl->forms_compiled) {
		vector<reference<GrammarExtension>> extensions {*impl->forms};
		impl->forms_compiled = CompiledGrammar::Create(extensions);
	}
	return impl->forms_compiled;
}

StatementForm AclGrammarCache::FormOf(const string &text) {
	return ReadStatementForm(FormsGrammar(), text);
}

} // namespace acl
} // namespace duckdb
