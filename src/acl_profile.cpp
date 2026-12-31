//===----------------------------------------------------------------------===//
// acl_profile.cpp - spec 074: the execution profile
//===----------------------------------------------------------------------===//
#include "acl_profile.hpp"
#include "acl_binding.hpp"
#include "acl_grammar.hpp"
#include "acl_admin_functions.hpp"
#include "duckdb/main/valid_checker.hpp"
#include "duckdb/main/connection.hpp"
#include "mbedtls/sha256.h"
#include "acl_lineage.hpp"
#include "acl_session_hooks.hpp"

#include "acl_audit_pipeline.hpp"
#include "acl_list_items.hpp"
#include "acl_memory_guard.hpp"
#include "acl_policy.hpp"
#include "acl_policy_load.hpp"

#include "duckdb/common/enums/physical_operator_type.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/tree_renderer.hpp"
#include "duckdb/common/tree_renderer/base_tree_renderer.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/main/profiler/profiling_node.hpp"
#include "duckdb/main/profiler/profiling_utils.hpp"
#include "duckdb/main/query_profiler.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/logical_operator_visitor.hpp"
#include "duckdb/parser/expression/conjunction_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/statement/copy_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_type_info.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/planner/operator_extension.hpp"

#include <algorithm>
#include <chrono>
#include <deque>
#include <unordered_map>

namespace duckdb {
namespace acl {

namespace {

//! The limits of what one event carries (spec 074): past them `truncated` is set and the tail of
//! the plan is dropped; the rollup is always over the whole tree.
constexpr idx_t MAX_PLAN_NODES = 256;
constexpr idx_t MAX_PLAN_DEPTH = 32;
constexpr idx_t MAX_TEXT = 128;

constexpr const char *STATE_KEY = "acl_profile";

int64_t NowMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! The notes of the statements the override decided on this thread, in the order their executions
//! come (a batch executes its statements in order, on the thread that parsed it).
//!
//! A POINTER, never the deque itself (spec 088): a thread_local with a non-trivial destructor is
//! destroyed at thread exit, and on MinGW (winpthreads' emulated TLS) that destructor ran on freed
//! storage - a worker thread joined by ~DatabaseInstance crashed in ~deque, about one run in thirty.
//! The deque lives only while notes are pending and is freed when they are taken, so a thread ends
//! holding nothing to destroy; one that ends with notes still pending leaks them, a few hundred bytes.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
thread_local std::deque<ProfileNote> *pending_notes = nullptr;

std::deque<ProfileNote> &PendingNotes() {
	if (!pending_notes) {
		pending_notes = new std::deque<ProfileNote>(); // NOLINT(cppcoreguidelines-owning-memory): see above
	}
	return *pending_notes;
}

void DropPendingNotes() {
	delete pending_notes; // NOLINT(cppcoreguidelines-owning-memory)
	pending_notes = nullptr;
}

string Bounded(const string &text) {
	return text.size() <= MAX_TEXT ? text : text.substr(0, MAX_TEXT);
}

//! The number of items of a scanner's list (`Filters`: conjuncts joined by ` AND `; `Projections`:
//! names, one per line or comma-separated) at bracket depth zero. Counted, never quoted: the text
//! carries literals a policy wrote.
int64_t CountItems(const string &text, const string &separator) {
	if (text.empty()) {
		return 0;
	}
	int64_t items = 1;
	int depth = 0;
	for (idx_t i = 0; i < text.size(); i++) {
		auto c = text[i];
		if (c == '(' || c == '[') {
			depth++;
		} else if (c == ')' || c == ']') {
			depth = depth > 0 ? depth - 1 : 0;
		} else if (depth == 0 && text.compare(i, separator.size(), separator) == 0) {
			items++;
			i += separator.size() - 1;
		}
	}
	return items;
}

int64_t CountConjuncts(const string &filters) {
	return CountItems(filters, " AND ");
}

int64_t CountProjections(const string &projections) {
	// duckdb joins the names with newlines; a scanner's own rendering may use commas
	auto lines = CountItems(projections, "\n");
	return lines > 1 ? lines : CountItems(projections, ",");
}

//! Whether a scan's `Table` (extra_info) is the physical name `key`: the name itself, its leaf, or its tail after a dot
bool ScanReads(const string &key, const string &table, NamePath &phys) {
	// spec 116: a physical name is a stored key - its parts, whatever they hold
	string error;
	if (!NamePath::TryFromKey(key, phys, error)) {
		return false;
	}
	auto joined = StringUtil::Join(phys.Parts(), ".");
	return StringUtil::CIEquals(joined, table) || StringUtil::CIEquals(phys.Leaf(), table) ||
	       (joined.size() > table.size() + 1 && joined[joined.size() - table.size() - 1] == '.' &&
	        StringUtil::CIEquals(joined.substr(joined.size() - table.size()), table));
}

//! `Table` from a scan's extra_info against the physical names the rewrite resolved: the database
//! of the first that is the table or ends in `.<table>`; a fully qualified duckdb name
//! (`memory.main.t`) names its own database when nothing resolved to it.
string SourceOf(const string &table, const vector<string> &physical) {
	auto database_of = [](const string &qualified) {
		auto dot = qualified.find('.');
		return dot == string::npos ? string() : qualified.substr(0, dot);
	};
	for (auto &key : physical) {
		NamePath phys;
		if (ScanReads(key, table, phys)) {
			return phys.Size() > 1 ? phys.Head() : string();
		}
	}
	if (std::count(table.begin(), table.end(), '.') == 2) {
		return database_of(table);
	}
	return string();
}

//! The tree, walked once: the plan in preorder within its limits, the rollup over all of it.
struct ProfileWalk {
	explicit ProfileWalk(const vector<string> &physical) : physical(physical) {
	}
	const vector<string> &physical;
	vector<AuditPlanNode> plan;
	vector<AuditSource> sources;
	int64_t cpu_us = 0;
	int64_t rows_scanned = 0;
	int64_t rows_out = -1;
	bool truncated = false;
	int64_t next_id = 0;

	AuditSource &SourceFor(const string &source, const string &kind) {
		for (auto &entry : sources) {
			if (entry.source == source && entry.kind == kind) {
				return entry;
			}
		}
		sources.emplace_back();
		sources.back().source = source;
		sources.back().kind = kind;
		return sources.back();
	}

	void Visit(const ProfilingNode &node, int64_t parent) {
		auto &metrics = node.GetOperatorMetrics();
		AuditPlanNode entry;
		entry.id = next_id++;
		entry.parent = parent;
		entry.depth = NumericCast<int64_t>(node.depth);
		entry.type = Bounded(PhysicalOperatorToString(metrics.operator_type));
		entry.rows = NumericCast<int64_t>(metrics.elements_returned);
		entry.rows_scanned = NumericCast<int64_t>(metrics.rows_scanned);
		entry.timing_us = static_cast<int64_t>(metrics.time * 1e6);
		entry.bytes = NumericCast<int64_t>(metrics.intermediate_size_bytes);
		entry.peak_memory_observed = NumericCast<int64_t>(metrics.system_peak_buffer_manager_memory);
		cpu_us += entry.timing_us;
		if (rows_out < 0 && metrics.operator_type != PhysicalOperatorType::RESULT_COLLECTOR &&
		    metrics.operator_type != PhysicalOperatorType::EXECUTE) {
			rows_out = entry.rows; // the top operator's: the collector and an EXECUTE wrapper return nothing
		}
		if (metrics.operator_type == PhysicalOperatorType::TABLE_SCAN) {
			auto &info = metrics.GetExtraInfo();
			auto lookup = [&](const char *key) -> string {
				auto it = info.find(key);
				return it == info.end() ? string() : it->second;
			};
			// the scanner is the operator's own name (SEQ_SCAN, PARQUET_SCAN, POSTGRES_SCAN, ...)
			entry.kind = Bounded(StringUtil::Lower(metrics.name.substr(0, metrics.name.find(' '))));
			auto table = lookup("Table");
			entry.source = table.empty() ? string() : Bounded(SourceOf(table, physical));
			entry.filters = CountConjuncts(lookup("Filters"));
			entry.projections = CountProjections(lookup("Projections"));
			entry.dynamic_filters = info.find("Dynamic Filters") != info.end();
			int64_t scans = 1;
			auto files = lookup("Total Files Read");
			if (!files.empty()) {
				try {
					scans = std::stoll(files);
				} catch (...) {
				}
			}
			auto &source = SourceFor(entry.source, entry.kind);
			source.scans += scans;
			source.rows += entry.rows;
			source.rows_scanned += entry.rows_scanned;
			source.timing_us += entry.timing_us;
			source.bytes += entry.bytes;
			source.filters += entry.filters;
			source.projections += entry.projections;
			source.dynamic_filters = source.dynamic_filters || entry.dynamic_filters;
			rows_scanned += entry.rows_scanned;
		}
		auto id = entry.id;
		if (plan.size() < MAX_PLAN_NODES && node.depth <= MAX_PLAN_DEPTH) {
			plan.push_back(std::move(entry));
		} else {
			truncated = true;
		}
		for (auto &child : node.children) {
			if (child) {
				Visit(*child, id);
			}
		}
	}
};

//! spec 222: a traced statement's tree in virtual names - each scan named by the virtual object whose physical name it
//! reads, `policy` when it reads one the client did not name (a row policy's lookup, a guard's read); the limits and
//! the counts are spec 074's, never a text of the plan's
struct TraceWalk {
	explicit TraceWalk(const vector<std::pair<string, string>> &physical_virtual) : physical_virtual(physical_virtual) {
	}
	const vector<std::pair<string, string>> &physical_virtual;
	vector<TracePlanNode> plan;
	vector<TraceObjectProfile> objects;
	bool truncated = false;
	int64_t next_id = 0;

	string ObjectOf(const string &table) {
		if (table.empty()) {
			return "policy";
		}
		for (auto &pair : physical_virtual) {
			NamePath phys;
			if (ScanReads(pair.first, table, phys)) {
				return pair.second;
			}
		}
		return "policy";
	}

	void Visit(const ProfilingNode &node, int64_t parent) {
		auto &metrics = node.GetOperatorMetrics();
		TracePlanNode entry;
		entry.id = next_id++;
		entry.parent = parent;
		entry.depth = NumericCast<int64_t>(node.depth);
		entry.type = Bounded(PhysicalOperatorToString(metrics.operator_type));
		entry.rows = NumericCast<int64_t>(metrics.elements_returned);
		entry.rows_scanned = NumericCast<int64_t>(metrics.rows_scanned);
		entry.timing_us = static_cast<int64_t>(metrics.time * 1e6);
		if (metrics.operator_type == PhysicalOperatorType::TABLE_SCAN) {
			auto &info = metrics.GetExtraInfo();
			auto lookup = [&](const char *key) -> string {
				auto it = info.find(key);
				return it == info.end() ? string() : it->second;
			};
			entry.object = ObjectOf(lookup("Table"));
			entry.filters = CountConjuncts(lookup("Filters"));
			entry.projections = CountProjections(lookup("Projections"));
			entry.dynamic_filters = info.find("Dynamic Filters") != info.end();
			TraceObjectProfile *rollup = nullptr;
			for (auto &object : objects) {
				if (object.object == entry.object) {
					rollup = &object;
				}
			}
			if (!rollup) {
				objects.emplace_back();
				objects.back().object = entry.object;
				rollup = &objects.back();
			}
			rollup->scans++;
			rollup->rows += entry.rows;
			rollup->rows_scanned += entry.rows_scanned;
			rollup->timing_us += entry.timing_us;
			rollup->filters += entry.filters;
			rollup->projections += entry.projections;
			rollup->dynamic_filters = rollup->dynamic_filters || entry.dynamic_filters;
		}
		auto id = entry.id;
		if (plan.size() < MAX_PLAN_NODES && node.depth <= MAX_PLAN_DEPTH) {
			plan.push_back(std::move(entry));
		} else {
			truncated = true;
		}
		for (auto &child : node.children) {
			if (child) {
				Visit(*child, id);
			}
		}
	}
};

//! The one way to the profiler's tree: `RenderProfilingNodeTree` hands the root to a renderer.
struct RootCollector : TreeRenderer {
	optional_ptr<const ProfilingNode> root;
	void Render(const ProfilingNode &op, BaseTreeRenderer &) override {
		root = &op;
	}
	void ToStreamInternal(RenderTree &, BaseTreeRenderer &) override {
	}
};

struct NullSink : BaseTreeRenderer {
	void Render(const string &, TreeRenderType) override {
	}
};

//! spec 155: whether the client's own text names `name` - an identifier or keyword token of it, never a string
//! constant or a comment, compared in duckdb's ASCII fold; spec 195: duckdb's tokens, a quoted one (`"…"`, a backtick
//! name) without its quotes
bool ClientWrote(const string &query, const string &name) {
	if (name.empty() || query.empty()) {
		return false;
	}
	auto want = StringUtil::Lower(name);
	for (auto &token : SqlTokens(query)) {
		if (token.type != TokenType::IDENTIFIER && token.type != TokenType::KEYWORD) {
			continue;
		}
		auto &text = token.text;
		auto written = text;
		for (auto quote : {'"', '`'}) {
			if (text.size() >= 2 && text.front() == quote && text.back() == quote) {
				auto doubled = string(2, quote);
				written = StringUtil::Replace(text.substr(1, text.size() - 2), doubled, string(1, quote));
			}
		}
		if (StringUtil::Lower(written) == want) {
			return true;
		}
	}
	return false;
}

//! spec 155: a part of a virtual object the statement names - what a catalog error may say back; with `as_relation`
//! also the name a CREATE / DROP offers (an entry of a table or a view: the object asked for)
bool ObjectPart(const PrincipalText &info, const string &name, bool as_relation = false) {
	auto want = StringUtil::Lower(name);
	if (want.empty()) {
		return false;
	}
	auto in = [&](const vector<string> &names) {
		return std::find(names.begin(), names.end(), want) != names.end();
	};
	return in(info.object_parts) || (as_relation && in(info.target_leaves));
}

//! spec 155: every name an error writes in double quotes ("a", "a.b") is, part by part, one of the statement's own
bool QuotedNamesWritten(const string &text, const PrincipalText &info) {
	for (auto open = text.find('"'); open != string::npos;) {
		auto close = text.find('"', open + 1);
		if (close == string::npos) {
			return false;
		}
		for (auto &part : StringUtil::Split(text.substr(open + 1, close - open - 1), '.')) {
			if (!part.empty() && !ObjectPart(info, part, true)) {
				return false;
			}
		}
		open = text.find('"', close + 1);
	}
	return true;
}

//! spec 155: `from` replaced by `to` in `text`, matched in duckdb's ASCII fold
string ReplaceFolded(const string &text, const string &from, const string &to) {
	auto lowered = StringUtil::Lower(text);
	auto want = StringUtil::Lower(from);
	string out;
	idx_t at = 0;
	for (auto found = lowered.find(want); !want.empty() && found != string::npos; found = lowered.find(want, at)) {
		out += text.substr(at, found - at) + to;
		at = found + want.size();
	}
	return out + text.substr(at);
}

//! spec 155: a substituted physical leaf read as the virtual name it stands for - only in the sentences where duckdb
//! names the entry it looked for or wrote (an entry missing or existing, the table a write's columns are judged
//! against): anywhere else the name is one the client wrote, and a rewritten echo would confirm a guess
string ReadAsVirtual(string text, const string &phys, const string &virt, bool relation_entry) {
	// a catalog entry's sentence only for a relation (a table, a view): another kind of entry of that name (a
	// sequence a principal names by string) is one the rewrite never put in, and its echo would confirm a guess
	if (relation_entry) {
		for (auto shape : {"with name %s ", "with name %s!", "with name \"%s\""}) {
			text = ReplaceFolded(text, StringUtil::Format(shape, phys), StringUtil::Format(shape, virt));
		}
	}
	for (auto shape : {"Table \"%s\" does not have", "table \"%s\" has "}) {
		text = ReplaceFolded(text, StringUtil::Format(shape, phys), StringUtil::Format(shape, virt));
	}
	return text;
}

//! spec 155: the kind of constraint a constraint error names - what a principal is told instead of its table, its
//! columns and its expression (which may read a column the role never saw)
string ConstraintKind(const string &text) {
	auto lowered = StringUtil::Lower(text);
	for (auto kind : {"not null", "check", "primary key", "unique", "foreign key"}) {
		if (StringUtil::Contains(lowered, kind)) {
			return StringUtil::Upper(kind) + " ";
		}
	}
	return string();
}

//! spec 155: what a principal's error may not say - a name it was not shown. duckdb answers a missing catalog entry
//! with the closest names it finds in the lookup's own schemas and in every attached database ("Did you mean
//! "aclcat.acl.relations"?" - the policy store's table; a table an expansion does not show), lists a binding's
//! columns as candidates (inside a rewritten read: the physical ones), names the physical object or column it looked
//! for, and a write's errors name the physical table it wrote and a constraint's columns and expression. So:
//! - every "Did you mean" / "Candidate bindings" / "Candidate tables" line goes;
//! - each physical leaf the rewrite substituted for a virtual name of another spelling (`renamed`) reads as that name;
//! - a constraint error says only the kind of constraint; a star that expanded to nothing, not what it expanded;
//! - a catalog error and a column not found keep their sentence only when the client wrote the names they carry
//!   (an entry's name; every quoted name of another catalog error), else they become a sentence that names nothing.
//! The location duckdb appended ("LINE 1: ...") is the client's own text and stays; under errors_as_json the JSON is
//! read and written again. Answers whether it changed anything.
//! spec 200 stage 4b: the lines of `text` a prefix naming a token or a session handle stands on (`ACL TOKEN '…'`,
//! `ACL SESSION '…'` - the value's last line), 0 when the text has no such prefix. Read on duckdb's tokens, from the
//! head only: the value is the third token
idx_t SecretHeadLines(const string &text) {
	idx_t pos = 0;
	while (pos < text.size() && StringUtil::CharacterIsSpace(text[pos])) {
		pos++;
	}
	bool comment = text.compare(pos, 2, "/*") == 0 || text.compare(pos, 2, "--") == 0;
	if (!comment && (text.size() < pos + 3 || !StringUtil::CIEquals(text.substr(pos, 3), "acl"))) {
		return 0;
	}
	static constexpr idx_t HEAD_BYTES = 65536;
	auto head = text.size() > HEAD_BYTES ? text.substr(0, HEAD_BYTES) : text;
	auto heads = ReadStatementHeads(head, 3);
	if (heads.empty() || heads[0].size() < 2 || !heads[0][0].IsWord("acl") ||
	    !(heads[0][1].IsWord("token") || heads[0][1].IsWord("session"))) {
		return 0;
	}
	idx_t end = heads[0].size() > 2 ? heads[0][2].offset + heads[0][2].text.size() : head.size();
	if (heads[0].size() > 2 && heads[0][2].unterminated) {
		end = text.size();
	}
	idx_t lines = 1;
	for (idx_t i = 0; i < end && i < text.size(); i++) {
		lines += text[i] == '\n' ? 1 : 0;
	}
	return lines;
}

//! spec 200 stage 4b: the location duckdb appended to an error ("LINE n: …" and its caret) cut when it is on one of the
//! first `lines` lines; JSON is left alone (its position is a number)
void CutLocationOnLines(ErrorData &error, idx_t lines) {
	auto text = error.RawMessage();
	auto at = text.rfind("\n\nLINE "); // the last: a name or a value of the text may hold one
	if (at == string::npos) {
		return;
	}
	idx_t line = 0;
	auto digits = at + 7;
	while (digits < text.size() && StringUtil::CharacterIsDigit(text[digits])) {
		line = line * 10 + idx_t(text[digits] - '0');
		digits++;
	}
	if (line == 0 || line > lines) {
		return;
	}
	ErrorData rebuilt(Exception(error.ExtraInfo(), error.Type(), text.substr(0, at)));
	rebuilt.FinalizeError();
	error = std::move(rebuilt);
}

//! spec 237: duckdb's subtype of "this column is not there", and what a principal's error says in its place while
//! duckdb asks the extensions whether to plan the statement again; the client reads duckdb's
constexpr const char *COLUMN_NOT_FOUND = "COLUMN_NOT_FOUND";
constexpr const char *PRINCIPAL_COLUMN_NOT_FOUND = "ACL_COLUMN_NOT_FOUND";

//! spec 274: the location duckdb drew under the statement ("\n\nLINE n: <a line of it>\n   ^"), taken off the error's
//! text. A name or a value of the text may look like one: it is the last, it ends the text, and its line is the
//! client's
string TakeLocation(string &text, const string &query) {
	auto at = text.rfind("\n\nLINE ");
	if (at == string::npos) {
		return string();
	}
	auto begin = text.find(": ", at);
	auto end = begin == string::npos ? string::npos : text.find('\n', begin);
	if (end == string::npos || text.find_first_not_of(" ^", end + 1) != string::npos) {
		return string();
	}
	auto line = text.substr(begin + 2, end - begin - 2);
	if (StringUtil::StartsWith(line, "...")) {
		line = line.substr(3);
	}
	if (StringUtil::EndsWith(line, "...")) {
		line = line.substr(0, line.size() - 3);
	}
	auto location = text.substr(at);
	text = text.substr(0, at);
	return StringUtil::Contains(query, line) ? location : string();
}

//! spec 274: what the source behind a name says when it fails - a file's path, a host, a key's columns - in words that
//! name none of it. A path the client wrote itself is said back. False: the text is not the source's
bool SourceErrorText(ExceptionType type, const string &query, string &text) {
	if (!OwnRefusal(text).empty()) {
		return false;
	}
	auto written = [&](const char *before, char after) {
		auto at = text.find(before);
		if (at == string::npos) {
			return false;
		}
		at += strlen(before);
		auto end = text.find(after, at);
		return end != string::npos && end > at && StringUtil::Contains(query, text.substr(at, end - at));
	};
	switch (type) {
	case ExceptionType::IO:
	case ExceptionType::HTTP:
	case ExceptionType::NETWORK:
	case ExceptionType::CONNECTION:
	case ExceptionType::PERMISSION:
		if ((StringUtil::StartsWith(text, "No files found that match the pattern \"") && written("pattern \"", '"')) ||
		    (StringUtil::StartsWith(text, "Cannot open file \"") && written("file \"", '"'))) {
			return false;
		}
		if (type == ExceptionType::PERMISSION && StringUtil::Contains(text, "- connect again")) {
			// a secrets service whose grant for this session has ended: what the client has to do is said, and clients
			// look for these two words
			text = "acl: a source of this statement no longer accepts this session - connect again";
			return true;
		}
		text = "acl: a source of this statement failed (" + Exception::ExceptionTypeToString(type) + ")";
		return true;
	case ExceptionType::FATAL:
		text = "acl: the database of this node failed - it has to be started again";
		return true;
	case ExceptionType::TRANSACTION: {
		auto lowered = StringUtil::Lower(text);
		if (StringUtil::Contains(lowered, "conflict")) {
			text = "acl: the transaction conflicts with another one - run it again";
		} else if (StringUtil::Contains(lowered, "constraint") || StringUtil::Contains(lowered, "duplicate key")) {
			text = "acl: the transaction did not commit - it breaks a " + ConstraintKind(text) +
			       "constraint of a table it writes";
		} else if (StringUtil::StartsWith(lowered, "failed to commit")) {
			text = "acl: the transaction did not commit - a source of it failed";
		} else if (StringUtil::Contains(lowered, "single attached database")) {
			text = "acl: a transaction writes to one physical database, and this statement writes to another";
		} else if (StringUtil::Contains(text, "\"")) {
			text = "acl: the transaction refused this statement";
		} else {
			return false; // "Current transaction is aborted (please ROLLBACK)"
		}
		return true;
	}
	case ExceptionType::CONVERSION:
	case ExceptionType::INVALID_INPUT:
		// a file reader's: the path, the line, a column the role does not see
		if ((StringUtil::StartsWith(text, "CSV Error") && !written("file = ", '\n')) ||
		    (StringUtil::StartsWith(text, "Error when sniffing file") && !written("file \"", '"'))) {
			text = "acl: a file behind this statement does not read as it is declared";
			return true;
		}
		return false;
	default:
		return false;
	}
}

bool ScrubPrincipalError(ErrorData &error, const string &query, const PrincipalText &info, bool as_json) {
	auto working =
	    as_json && !error.RawMessage().empty() && error.RawMessage()[0] == '{' ? ErrorData(error.RawMessage()) : error;
	auto store_refusal = PolicyStoreRefusal(working); // spec 211: the store's own words are the operator's
	if (!store_refusal.empty()) {
		ErrorData rebuilt(ExceptionType::BINDER, store_refusal);
		rebuilt.FinalizeError();
		if (as_json) {
			rebuilt.ConvertErrorToJSON();
		}
		error = std::move(rebuilt);
		return true;
	}
	auto type = working.Type();
	auto extra = working.ExtraInfo();
	auto marked = extra.find("error_subtype");
	if (marked != extra.end() && marked->second == PRINCIPAL_COLUMN_NOT_FOUND) {
		marked->second = COLUMN_NOT_FOUND;
	}
	auto text = working.RawMessage();
	auto location = TakeLocation(text, query);
	for (auto line : {"\nDid you mean", "\nCandidate bindings", "\nCandidate tables"}) {
		for (auto at = text.find(line); at != string::npos; at = text.find(line, at)) {
			auto end = text.find('\n', at + 1);
			text.erase(at, end == string::npos ? string::npos : end - at);
		}
	}
	auto subtype = extra.count("error_subtype") ? extra["error_subtype"] : string();
	auto name = extra.count("name") ? extra["name"] : string();
	auto entry_type = extra.count("type") ? extra["type"] : string();
	bool relation_entry = (subtype == "MISSING_ENTRY" || subtype == "ENTRY_ALREADY_EXISTS") &&
	                      (StringUtil::CIEquals(entry_type, "Table") || StringUtil::CIEquals(entry_type, "View"));
	for (auto &pair : info.renamed) {
		text = ReadAsVirtual(text, pair.first, pair.second, relation_entry);
		if (relation_entry && StringUtil::CIEquals(name, pair.first)) {
			name = pair.second;
			extra["name"] = name;
		}
	}
	// an entry's name is said back when it is part of an object the statement names; a column's when the client's
	// text holds it (a column is no object of the trail)
	bool named = subtype == COLUMN_NOT_FOUND ? ClientWrote(query, name) : ObjectPart(info, name, relation_entry);
	if (type == ExceptionType::CONSTRAINT) {
		text = "acl: the write breaks a " + ConstraintKind(text) + "constraint of the table it writes";
	} else if (SourceErrorText(type, query, text)) {
		// said in words that name nothing. An HTTP error brings the answer with it, body and headers: its status alone
		// is told, by which 401 differs from 404
		auto status = extra.count("status_code") ? extra["status_code"] : string();
		extra.clear();
		if (type == ExceptionType::HTTP && status.size() == 3 &&
		    std::all_of(status.begin(), status.end(), StringUtil::CharacterIsDigit)) {
			text = "acl: a source of this statement failed (HTTP " + status + ")";
			extra["status_code"] = status;
		}
	} else if (type == ExceptionType::CATALOG &&
	           ((subtype == "MISSING_ENTRY" || subtype == "ENTRY_ALREADY_EXISTS") ? !named
	                                                                              : !QuotedNamesWritten(text, info))) {
		if (subtype == "MISSING_ENTRY" && extra.count("type")) {
			text = "acl: the " + StringUtil::Lower(extra["type"]) + " this statement names does not exist";
		} else if (StringUtil::Contains(text, "does not exist")) {
			text = "acl: an object this statement names does not exist";
		} else {
			text = "acl: the catalog refused this statement";
		}
	} else if (type == ExceptionType::BINDER && subtype == COLUMN_NOT_FOUND && !named) {
		text = "acl: a column this statement reads does not exist in its source";
	} else if (type == ExceptionType::BINDER && StringUtil::StartsWith(text, "Catalog ") &&
	           text.find(" does not exist") != string::npos) {
		// a physical path deeper than duckdb's three parts names its catalog this way, unquoted
		auto catalog = text.substr(8, text.find(" does not exist") - 8);
		if (catalog.size() >= 2 && catalog.front() == '"' && catalog.back() == '"') {
			catalog = catalog.substr(1, catalog.size() - 2);
		}
		if (!ObjectPart(info, catalog)) {
			text = "acl: an object this statement names does not exist";
		}
	} else if (type == ExceptionType::BINDER && StringUtil::StartsWith(text, "Star expression \"")) {
		// duckdb renders the star it expanded - a rewritten one lists the source's every column (spec 065's B)
		text = "acl: a star in this statement selects no column it may read";
	}
	if (!named) {
		extra.erase("name");
	}
	extra.erase("candidates");
	text += location;
	if (text == working.RawMessage() && extra == working.ExtraInfo()) {
		return false;
	}
	ErrorData rebuilt(Exception(extra, type, text));
	rebuilt.FinalizeError();
	if (as_json) {
		rebuilt.ConvertErrorToJSON();
	}
	error = std::move(rebuilt);
	return true;
}

//! Per connection (spec 074): the note of the statement executing, the profiler's ownership, and
//! the QueryEnd that turns duckdb's tree into the event.
class AclProfileState : public ClientContextState {
public:
	AclProfileState(DatabaseInstance &db, weak_ptr<AuditPipeline> pipeline_p) : pipeline(std::move(pipeline_p)) {
		held_pool.Attach(db);
	}
	~AclProfileState() override {
		NotRunning();
	}

	weak_ptr<AuditPipeline> pipeline;
	//! The notes of the batch this connection is executing: the thread's queue, taken whole at the
	//! first QueryBegin after the parse (the batch's first statement begins before anything it runs
	//! on another connection of the same thread can), and popped one per statement after that.
	std::deque<ProfileNote> batch;
	//! The statement's note; kept past its statement for the executions of the same text - a
	//! PREPARE's (whose own tree is skipped) and each EXECUTE of the prepared statement carry the
	//! text that was prepared - and dropped by the next parse on the thread or a text that differs.
	bool has_note = false;
	ProfileNote note;
	//! spec 271: a door gave the note back for the executions of a statement it prepared here, and its text was not
	//! read undecided since
	bool note_given = false;
	//! Whether this module switched the profiler on for this connection - the only case it may
	//! switch it off again - and the format and coverage it found, given back then.
	bool we_enabled = false;
	string their_format;
	ProfilingCoverage their_coverage = ProfilingCoverage::SELECT;
	int64_t began_us = 0;
	//! spec 078: this state put a session on the connection's AclConnection for the running statement
	bool published_session = false;
	//! spec 204: and the statement's trace (a session or not) - a trace another scope published (acl's own work on
	//! this connection) is not this state's to take
	bool published_trace = false;
	//! spec 155: the texts this connection ran for a principal (not NATIVE, not the anonymous operator), by hash, with
	//! the physical names their rewrite substituted - an execution of one is a principal's statement whether or not
	//! its note is still here (a gateway's prepared statement executed after other work on the connection). Bounded,
	//! the oldest forgotten first.
	//! The running statement is a principal's (the instance's PrincipalTextRegistry knows its text, or its note says
	//! so): its text (QueryEnd may run when duckdb holds no active query) and what its error may say
	bool principal_statement = false;
	string query_text;
	//! spec 157 / 159: the keys of the reads the running statement binds first (WriteGuardKeys of its text)
	PrincipalText query_info;
	weak_ptr<PolicyStore> store_ref;
	//! spec 123: the running statement's autocommit transaction rolled back with no error - a result
	//! closed before anything ended it (duckdb aborts it since 664aafa), and duckdb resets the profiler
	//! at that rollback before any hook: its profile has its outcome and wall time, not the tree
	bool aborted = false;
	//! spec 107: a physical statement's lineage, captured by the pre-optimize hook, emitted at QueryEnd
	shared_ptr<PhysicalLineage> physical_lineage;
	//! spec 107: the running statement is a PREPARE (the hook saw LOGICAL_PREPARE): not an execution
	bool preparing = false;
	//! spec 112: a door's Connection::Prepare is running - its QueryEnd is no execution (duckdb plans
	//! it as a PREPARE whose own plan the optimizer hook never sees, so `preparing` cannot say so)
	idx_t door_preparing = 0;
	//! spec 112 §2: a door's batch scope - the run its executions count towards, and whether any failed
	bool batch_open = false;
	shared_ptr<LineageJob> batch_job;
	uint64_t batch_text = 0; // the batch's statement, by its text: a rebind parses it again (a new job)
	bool batch_failed = false;
	//! spec 112 §6: the runs of a client's explicit transaction, waiting for its end - commit hands
	//! them on as they are, rollback as RUN_ABORT. A definition (physical DDL) waits the same way.
	vector<shared_ptr<LineageJob>> held_runs;
	PoolHeld held_pool; // spec 274: their weight, bounded and counted as the worker's queue is
	vector<shared_ptr<PhysicalLineage>> held_physical;

	//! spec 275: the running statement among those the guard of a node short of memory may end (no store: it is not
	//! there), and whether it was ended
	uint64_t running_number = 0;
	shared_ptr<PolicyStore> running_store;
	shared_ptr<std::atomic<bool>> ended_for_memory;

	//! A principal's statement counts from here. One that a door's hook is asked about counts from there instead: it
	//! may wait in the line for memory first, and has a text of its own for its client
	void Running(ClientContext &context) {
		NotRunning();
		ended_for_memory.reset();
		if (!principal_statement || ClientConfig::GetConfig(context).get_result_collector) {
			return;
		}
		auto store = store_ref.lock();
		if (!store) {
			return;
		}
		MemoryPlaces::Statement statement;
		statement.writes = !has_note || note.statement != "select"; // not known to be a read: with the writes, last
		auto ended = make_shared_ptr<std::atomic<bool>>(false);
		weak_ptr<ClientContext> running = context.shared_from_this();
		statement.end = [running, ended]() -> shared_ptr<void> {
			auto client = running.lock();
			if (client) {
				*ended = true;
				client->Interrupt();
			}
			return client;
		};
		ended_for_memory = std::move(ended);
		running_number = store->memory_places.Add(std::move(statement));
		running_store = std::move(store);
	}

	void NotRunning() {
		if (running_store) {
			running_store->memory_places.Remove(running_number);
			running_store.reset();
		}
	}

	//! spec 200: a query runs on the connection - what duckdb parses now is its own (a type, a column list, a pragma's
	//! expansion), never a statement of the client's
	std::atomic<bool> query_active {false};

	//! spec 212: a user context script runs on a call's connection as the node - undecided, so no note publishes its
	//! session. It is there to prepare what the call does as the user, so its statements see the session as the user's:
	//! the binding's own, with `user_context` (a secrets service acting for sessions answers with the user's secrets)
	void PublishCallScriptSession(ClientContext &context) {
		auto binding = AclBinding::Get(context);
		if (!binding || !binding->user_call || !binding->Internal()) {
			return;
		}
		auto store = store_ref.lock();
		if (!store) {
			store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
			store_ref = store;
		}
		PolicyStore::SessionRef ref;
		if (!store || !store->SessionRefOf(binding->value, ref)) {
			return;
		}
		// the client statement's trace, carried onto the call's connection (spec 212 A), links the script's statements
		// to it - the session's own where the client set none
		string correlation_id, traceparent;
		TraceFromContext(context, correlation_id, traceparent);
		AclSessionView view;
		view.session_id = ref.id;
		view.principal = ref.principal;
		view.door = ref.door;
		view.opened_at = ref.opened_at;
		view.expires_at = ref.expires_at;
		view.correlation_id = correlation_id.empty() ? ref.correlation_id : correlation_id;
		view.traceparent = traceparent.empty() ? ref.traceparent : traceparent;
		view.user_context = true;
		view.statement = binding->user_call_statement; // spec 023: the caller's statement the call is part of
		if (!view.correlation_id.empty() || WellFormedTraceparent(view.traceparent)) {
			AclStatementTrace trace;
			trace.traceparent = WellFormedTraceparent(view.traceparent) ? view.traceparent : string();
			trace.correlation_id = view.correlation_id;
			published_trace = PublishStatementTrace(context, std::move(trace));
		}
		published_session = PublishStatementSession(context, std::move(view));
	}

	void QueryBegin(ClientContext &context) override {
		query_active = true;
		aborted = false;
		if (pending_notes && !pending_notes->empty()) {
			// a new parse on this thread, and this statement is its first: what an earlier batch
			// left, and the note kept for re-executions, are over
			batch = std::move(*pending_notes);
			DropPendingNotes();
			has_note = false;
		}
		// the note is the execution's only when the text is: a follow-up the rewrite appended, a
		// statement nobody decided (native, a door's own) or another connection's takes none, and a
		// note kept past its statement serves the executions of that very text alone
		auto &query = context.GetCurrentQuery();
		auto current = StatementTextHash(query);
		if (!batch.empty() && batch.front().text_hash == current) {
			note = std::move(batch.front());
			batch.pop_front();
			has_note = true;
			note_given = false; // another note than the one a door gave
		} else if (has_note && note.text_hash != current) {
			has_note = false;
		}
		// spec 200 stage 3: the records this execution writes at its end - the note's, each time its text runs
		statement_records = has_note ? note.records : vector<RecordCall>();
		if (!has_note) {
			auto kept = prepared_records.find(current); // spec 268: a prepared DDL, run after other statements
			if (kept != prepared_records.end()) {
				statement_records = kept->second;
			}
		}
		secret_lines = SecretHeadLines(query);
		// spec 155: a principal's statement - decided now, or a text the instance decided for a principal before (a
		// gateway's prepared statement, a statement parsed on another connection) - has its error judged on its own
		// text, which QueryEnd cannot read. Only a note that says NATIVE or the operator makes it the operator's.
		principal_statement = false;
		query_info = PrincipalText();
		bool decided_principal = has_note && note.statement != "native" && note.proto.detail != "anonymous";
		if (decided_principal || !has_note) {
			auto store = store_ref.lock();
			if (!store) {
				store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
				store_ref = store;
			}
			if (store && store->principal_texts.Find(current, query_info)) {
				principal_statement = true;
			} else if (decided_principal) {
				principal_statement = true;
				query_info.renamed = note.renamed;
				query_info.lazy_sources = note.lazy_sources;
			} else {
				// spec 274: a principal's connection, and what was known of the text is forgotten
				auto binding = AclBinding::Get(context);
				principal_statement = binding && !binding->Internal() && !binding->Call().native;
			}
		}
		query_text = principal_statement ? query : string();
		Running(context);
		if (principal_statement && !query_info.lazy_sources.empty()) {
			// spec 177: a lazy source the statement reads may have gone idle since it was decided (a prepared
			// statement, a later statement of its batch): attached again before it binds. A failure is the bind's
			// to report - the statement names a database that is not there
			auto store = store_ref.lock();
			if (store && store->node_traits.attach_on_demand) {
				for (auto &alias : query_info.lazy_sources) {
					try {
						store->node_traits.attach_on_demand(alias);
					} catch (std::exception &) { // NOLINT: the bind refuses the statement
					}
				}
			}
		}
		began_us = NowMicros();
		preparing = false;
		physical_lineage.reset();
		// spec 078: a statement under a session shows it on its connection while it runs, and nothing
		// else does - on a gateway's shared connection the next statement may be another principal's.
		// spec 204: and every decided statement shows its trace there, with or without a session
		if (published_session || published_trace) {
			WithdrawStatementSession(context); // the session and the trace both come off
			published_session = false;
			published_trace = false;
		}
		if (has_note && (!note.proto.traceparent.empty() || !note.proto.correlation_id.empty())) {
			AclStatementTrace trace;
			trace.traceparent = WellFormedTraceparent(note.proto.traceparent) ? note.proto.traceparent : string();
			trace.correlation_id = note.proto.correlation_id;
			trace.minted = note.proto.trace_minted;
			published_trace = PublishStatementTrace(context, std::move(trace));
		}
		if (has_note && !note.proto.session.empty()) {
			AclSessionView view;
			view.session_id = note.proto.session;
			view.principal = note.proto.principal;
			view.door = note.proto.door;
			view.opened_at = note.session_opened_at;
			view.expires_at = note.session_expires_at;
			view.correlation_id = note.proto.correlation_id;
			view.traceparent = note.proto.traceparent;
			// spec 207: whose secrets read it - the user's only on acl's call connection
			view.user_context = IsUserCallConnection(context);
			// duckdb-ext-common spec 023: the statement - on a call's connection the caller's it is part of
			auto binding = view.user_context ? AclBinding::Get(context) : nullptr;
			view.statement =
			    binding && binding->user_call_statement > 0 ? binding->user_call_statement : note.statement_id;
			published_session = PublishStatementSession(context, std::move(view));
		}
		if (!has_note) {
			PublishCallScriptSession(context);
			return; // nobody's statement: the profiler stays as the last decided one left it
		}
		auto locked = pipeline.lock();
		if (!locked) {
			return;
		}
		if (note.proto.door == "flight" || note.proto.door == "quack") {
			return; // a door decided for this statement before running it (ProfileConnectionFor)
		}
		// spec 222: a gateway's `ACL SESSION` statement (a session acl_session_open opened: door `session`) and the
		// anonymous `ACL ADMIN` run on the gateway's connection too - no door switched anything for them
		// the gateway path: the profiler starts at plan, after this, so the level decides here -
		// per statement, from the note's own trace when the level samples
		auto level =
		    ProfileLevelFor(context, *locked, note.proto.principal, note.proto.door, note.session_profile_override);
		bool wanted =
		    level == ProfileLevel::ALL || (level == ProfileLevel::SAMPLED && TraceSampled(note.proto.traceparent));
		// spec 222: a traced session's statement is profiled for its record, whatever the level (the level alone
		// decides the profile event)
		wanted = wanted || (!note.proto.session.empty() && note.trace_until_us > NowMicros());
		if (wanted) {
			Enable(context);
		} else {
			Disable(context);
		}
	}

	void QueryEnd(ClientContext &context, optional_ptr<ErrorData> error) override {
		query_active = false;
		NotRunning();
		if (error && error->HasError() && ended_for_memory && *ended_for_memory) {
			// spec 275: what its client reads, whatever its interrupt became on the way (a scanner's own error)
			*error = ErrorData(ExceptionType::OUT_OF_MEMORY, NODE_SHORT_OF_MEMORY);
		}
		bool was_preparing = preparing || door_preparing > 0; // spec 222: a PREPARE is no execution to record
		// spec 200 stage 4b: an ordinary connection reads the ACL prefix with our grammar whatever its owner set (a
		// RESET of active_grammar_extensions clears every extension) - switched on again for its next statement
		try {
			ActivateAclGrammar(context);
		} catch (...) {
		}
		if (published_session || published_trace) {
			// spec 078: whatever ended the statement - done, failed, interrupted - its session comes off, and
			// its trace with it (spec 204)
			WithdrawStatementSession(context);
			published_session = false;
			published_trace = false;
		}
		try {
			Emit(context, error);
		} catch (...) {
			// a profile is never worth the statement; the decision event is already out
		}
		try {
			EndLineage(context, error);
		} catch (...) {
			// lineage is never worth the statement
		}
		if (error) {
			batch.clear(); // an error ends the batch: the statements after it never run
			if (secret_lines > 0 && error->HasError()) {
				// spec 200 stage 4b: duckdb drew the error under the statement's text, its prefix's head included - a
				// token or a session handle is never shown back
				try {
					CutLocationOnLines(*error, secret_lines);
				} catch (...) {
					*error = ErrorData(error->Type(), "acl: the statement failed");
				}
			}
			// spec 155: a principal's statement (not NATIVE, not the anonymous operator) reads no name it was not
			// shown in its error - this is the result's own error, the one the client reads (a Prepare's too: it
			// runs as a PREPARE statement and throws its result's error)
			if (principal_statement && error->HasError()) {
				try {
					ScrubPrincipalError(*error, query_text, query_info, Settings::Get<ErrorsAsJSONSetting>(context));
				} catch (...) {
					// fails closed: a sentence that names nothing, of the error's own type
					*error = ErrorData(error->Type(), "acl: the statement failed");
				}
			}
		}
		try {
			RecordTrace(context, error, was_preparing); // spec 222: after the scrub - the error the client reads
		} catch (...) {                                 // NOLINT: a record is never worth the statement
		}
		principal_statement = false;
		query_text = string(); // a big statement's text is not held between statements
		query_info = PrincipalText();
	}

	//! spec 107: one run per execution, handed to the worker with its outcome - never waited on; a
	//! PREPARE is no execution (the hook marked it: its executions are the runs).
	void EndLineage(ClientContext &context, optional_ptr<ErrorData> error) {
		bool was_preparing = preparing;
		preparing = false;
		auto captured = std::move(physical_lineage);
		physical_lineage.reset();
		if (was_preparing || door_preparing > 0) {
			return;
		}
		if (has_note && note.lineage) {
			if (batch_open && (!batch_job || batch_text == note.text_hash)) {
				if (!batch_job) {
					batch_job = note.lineage; // one run for the batch, however many rows it executes
					batch_text = note.text_hash;
				}
				batch_failed = batch_failed || error;
			} else {
				SettleRun(context, note.lineage, bool(error));
			}
		}
		if (captured) {
			if (!error && InExplicitTransaction(context)) {
				held_physical.push_back(std::move(captured));
			} else {
				EmitPhysical(context, *captured, error ? LineageOutcome::FAIL : LineageOutcome::COMPLETE);
			}
		}
	}

	//! A finished run: a failure is final at once; a success inside a client's transaction waits for it
	void SettleRun(ClientContext &context, const shared_ptr<LineageJob> &job, bool failed) {
		if (!failed && InExplicitTransaction(context)) {
			auto bytes = LineageJobBytes(*job);
			if (held_runs.size() >= LINEAGE_QUEUE_CAPACITY || idx_t(held_pool.Held()) + bytes > LINEAGE_QUEUE_BYTES ||
			    !held_pool.Reserve(*context.db, bytes)) {
				CountLineageDropped(*job);
				return;
			}
			held_runs.push_back(job);
			return;
		}
		EnqueueLineageRun(job, failed ? LineageOutcome::FAIL : LineageOutcome::COMPLETE);
	}

	void BatchBegin() {
		batch_open = true;
		batch_job.reset();
		batch_text = 0;
		batch_failed = false;
	}

	void BatchEnd(ClientContext &context) {
		batch_open = false;
		auto job = std::move(batch_job);
		batch_job.reset();
		if (job) {
			SettleRun(context, job, batch_failed);
		}
	}

	static bool InExplicitTransaction(ClientContext &context) {
		// at QueryEnd an autocommit statement's transaction has already ended (committed or not)
		return context.transaction.HasActiveTransaction() && !context.transaction.IsAutoCommit();
	}

	void EmitPhysical(ClientContext &context, const PhysicalLineage &captured, LineageOutcome outcome) {
		auto locked = pipeline.lock();
		if (locked) {
			EmitPhysicalLineage(captured, *locked, *context.db, outcome);
		}
	}

	void ReleaseHeld(ClientContext &context, LineageOutcome outcome) {
		auto runs = std::move(held_runs);
		held_runs.clear();
		held_pool.Release(idx_t(held_pool.Held()));
		auto physical = std::move(held_physical);
		held_physical.clear();
		try {
			for (auto &job : runs) {
				EnqueueLineageRun(job, outcome);
			}
			for (auto &captured : physical) {
				EmitPhysical(context, *captured, outcome);
			}
		} catch (...) {
			// lineage is never worth the transaction
		}
	}

	//! spec 200 stage 3: the catalog records the running statement writes at its end (its note's), and those its
	//! autocommit writes after the commit
	vector<RecordCall> statement_records;
	//! spec 268: the records of the DDL texts this connection prepared, by the text's hash - an execution writes them
	static constexpr idx_t PREPARED_RECORDS_MAX = 1024;
	std::unordered_map<uint64_t, vector<RecordCall>> prepared_records;
	//! spec 200 stage 4b: the lines of the statement's text its prefix's secret (a token, a session handle) is on
	idx_t secret_lines = 0;
	vector<RecordCall> commit_records;

	//! spec 200 stage 4: what runs on a bound connection is what acl decided on it - a text decided there and not read
	//! undecided since (spec 271), or a statement the door that bound it prepared. The note alone says nothing: it may
	//! wait for a text read again since, or be another connection's. Anything else - a text another extension's parser
	//! took after ours refused it, a statement parsed before the binding - is refused before it is planned
	void StatementBegin(ClientContext &context) override {
		auto binding = AclBinding::Get(context);
		if (binding && binding->user_call && binding->Internal() && !published_session) {
			// spec 270: a user context script whose session has just ended - with none published its secrets would be
			// the node's
			throw BinderException("acl: the session ended");
		}
		if (!binding || binding->Internal()) {
			return;
		}
		// spec 273: in the view-as mode it was decided in, and with the right to it still held
		auto store = binding->kind == AclBinding::Kind::SESSION ? PolicyStore::Of(*context.db) : nullptr;
		auto mode = store ? BoundViewAs(*store, *binding) : string();
		if ((has_note && note_given && StringUtil::CIEquals(note.view_as, mode)) ||
		    binding->Decided(StatementTextHash(context.GetCurrentQuery()), mode)) {
			Principal viewer;
			string reason;
			if (!mode.empty() && (!store->SessionPrincipal(binding->value, viewer, reason) ||
			                      !store->ViewAsRefusal(store->AdminRightsOf(viewer), mode).empty())) {
				throw BinderException("acl: the view-as mode can no longer be kept - connect again");
			}
			return;
		}
		throw BinderException(
		    "acl: this connection is bound to its principal - a statement acl did not decide is refused (one prepared "
		    "before the session's view-as mode changed is prepared again)");
	}

	void StatementEnd(ClientContext &context, optional_ptr<ErrorData> error) override {
		if (statement_records.empty() || !context.ActiveQueryIsLastStatement()) {
			return;
		}
		auto records = std::move(statement_records);
		statement_records.clear();
		if (error) {
			return; // the statement failed: it made nothing to record
		}
		if (preparing || door_preparing > 0) {
			// spec 268: a PREPARE made nothing yet - each execution of its text writes the records
			if (prepared_records.size() >= PREPARED_RECORDS_MAX) {
				prepared_records.clear(); // a bound on what a connection keeps: REFRESH records what an old one makes
			}
			prepared_records[StatementTextHash(context.GetCurrentQuery())] = std::move(records);
			return;
		}
		if (context.transaction.IsAutoCommit()) {
			// after the commit, where the store's connection sees what the statement made (TransactionCommit)
			commit_records = std::move(records);
			return;
		}
		// a client's transaction: written now, inside it, as the record statement after it was (spec 154's undo and
		// the probe at COMMIT read it there); a failure aborts the transaction - its COMMIT refuses with the reason
		try {
			for (auto &record : records) {
				RunRecordCall(context, record);
			}
		} catch (std::exception &ex) {
			ErrorData failure(ex);
			ValidChecker::Invalidate(context.ActiveTransaction(),
			                         "acl: the statement's catalog record was not written - " + failure.RawMessage());
		}
	}

	void TransactionCommit(MetaTransaction &, ClientContext &context) override {
		ReleaseHeld(context, LineageOutcome::COMPLETE);
		if (commit_records.empty()) {
			return;
		}
		auto records = std::move(commit_records);
		commit_records.clear();
		// the caller's connection holds no transaction here any more: the records run on one of their own. A failure
		// is the statement's error - what it made committed, as when the record was the statement after it
		Connection con(*context.db);
		con.context->RunFunctionInTransaction([&]() {
			for (auto &record : records) {
				RunRecordCall(*con.context, record);
			}
		});
	}

	void TransactionRollback(MetaTransaction &, ClientContext &context, optional_ptr<ErrorData> error) override {
		commit_records.clear();
		if (!error && context.transaction.IsAutoCommit()) {
			aborted = true; // a statement's own transaction, ended undecided (a client's ROLLBACK is not autocommit)
		}
		ReleaseHeld(context, LineageOutcome::ABORT);
	}

	//! Switch the profiler on for what this connection runs next, unless somebody else did.
	void Enable(ClientContext &context) {
		auto &config = ClientConfig::GetConfig(context);
		if (config.enable_profiler) {
			return; // theirs: the format and the coverage are theirs too
		}
		their_format = config.profiler_print_format;
		their_coverage = config.profiling_coverage;
		config.enable_profiler = true;
		config.profiler_print_format = "no_output";
		config.profiling_coverage = ProfilingCoverage::ALL;
		we_enabled = true;
	}

	void Disable(ClientContext &context) {
		if (!we_enabled) {
			return;
		}
		auto &config = ClientConfig::GetConfig(context);
		config.enable_profiler = false;
		config.profiler_print_format = their_format;
		config.profiling_coverage = their_coverage;
		we_enabled = false;
	}

private:
	//! spec 222: a traced session's execution leaves its record - what the client wrote, what came of it, how long it
	//! took; with `explain` its tree in virtual names. A PREPARE is not an execution: its executions are
	void RecordTrace(ClientContext &context, optional_ptr<ErrorData> error, bool was_preparing) {
		if (!has_note || note.proto.session.empty() || note.trace_until_us <= 0 || was_preparing) {
			return;
		}
		auto now = NowMicros();
		if (note.trace_until_us <= began_us) {
			return; // traced is what began while the trace ran - one that ends after it too
		}
		for (auto &object : note.objects) {
			if (object.name == "platform.main.traces") {
				return; // the read of the records is none of them
			}
		}
		auto store = store_ref.lock();
		if (!store) {
			store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
			store_ref = store;
		}
		if (!store) {
			return;
		}
		auto &profiler = QueryProfiler::Get(context);
		RootCollector collector;
		bool measured = profiler.IsEnabled() && profiler.HasRoot();
		if (measured) {
			NullSink sink;
			profiler.RenderProfilingNodeTree(collector, sink);
			if (collector.root && collector.root->GetOperatorMetrics().operator_type == PhysicalOperatorType::PREPARE) {
				return;
			}
		}
		bool failed = error && error->HasError();
		TraceRecord record;
		record.ts_us = now;
		record.identity = TraceIdentity(note.proto.principal);
		record.session = note.proto.session;
		record.door = note.proto.door;
		record.subject = note.proto.principal.subject;
		record.roles = note.proto.principal.roles;
		record.statement = note.statement;
		record.outcome = failed ? "error" : "ok";
		if (failed) {
			record.error = error->RawMessage();
			record.error_class = Exception::ExceptionTypeToString(error->Type());
		}
		record.text = note.client_text;
		record.objects = note.objects;
		record.decide_us = note.rewrite_us;
		record.exec_us = now - began_us;
		record.params = note.params;
		record.explained = store->PrincipalMainCap(note.proto.principal, "explain");
		if (collector.root) {
			ProfileWalk totals(note.physical);
			totals.Visit(*collector.root, -1);
			record.rows_out = totals.rows_out;
			if (record.explained) {
				auto &query = profiler.GetQueryMetrics();
				record.rows_scanned = totals.rows_scanned;
				record.bytes_read = NumericCast<int64_t>(query.bytes_read.load());
				record.peak_memory = NumericCast<int64_t>(query.system_peak_buffer_memory);
				TraceWalk walk(note.physical_virtual);
				walk.Visit(*collector.root, -1);
				record.plan = std::move(walk.plan);
				record.objects_profile = std::move(walk.objects);
				record.plan_truncated = walk.truncated;
			}
		}
		store->RecordTrace(std::move(record), note.trace_until_us);
	}

	void Emit(ClientContext &context, optional_ptr<ErrorData> error) {
		if (!has_note) {
			return; // a statement nobody decided is nobody's profile (spec 074)
		}
		auto locked = pipeline.lock();
		if (!locked) {
			return;
		}
		auto &profiler = QueryProfiler::Get(context);
		bool failed = error != nullptr;
		bool measured = profiler.IsEnabled() && profiler.HasRoot();
		if (!failed && !measured && !aborted) {
			return; // nobody profiles this connection, or nothing ran yet: the note waits
		}
		RootCollector collector;
		if (measured) {
			NullSink sink;
			profiler.RenderProfilingNodeTree(collector, sink);
			if (collector.root && !failed &&
			    collector.root->GetOperatorMetrics().operator_type == PhysicalOperatorType::PREPARE) {
				return; // a Prepare: the note is the execution's, which follows on this connection
			}
		}
		auto level =
		    ProfileLevelFor(context, *locked, note.proto.principal, note.proto.door, note.session_profile_override);
		if (level == ProfileLevel::OFF) {
			return;
		}
		AuditEvent event = note.proto;
		event.statement = note.statement;
		event.objects = note.objects;
		event.decision_seq = note.decision_seq;
		if (event.traceparent.empty() || event.correlation_id.empty()) {
			string correlation_id, traceparent;
			TraceFromContext(context, correlation_id, traceparent);
			if (event.correlation_id.empty()) {
				event.correlation_id = correlation_id;
			}
			if (event.traceparent.empty()) {
				event.traceparent = traceparent;
			}
		}
		if (level == ProfileLevel::SAMPLED && !TraceSampled(event.traceparent)) {
			return;
		}
		event.kind = "profile";
		event.level = AuditLevel::DECISIONS;
		event.recorded = true; // the profile level decided; the audit level is another knob
		event.error = failed;
		event.allowed = !failed;
		event.reason_code = string();
		event.reason = string();
		event.rewrite_us = -1;
		// a failure's class, never its text (spec 069): a bind error names a column, an execution
		// error a value
		// an aborted statement keeps its tree since duckdb v2.0.1 (spec 185): it is labelled whether measured or not
		event.detail = failed ? Exception::ExceptionTypeToString(error->Type()) : aborted ? "aborted" : string();
		event.exec_us = NowMicros() - began_us;
		if (measured) {
			auto &query = profiler.GetQueryMetrics();
			event.peak_memory = NumericCast<int64_t>(query.system_peak_buffer_memory);
			event.memory_allocated = NumericCast<int64_t>(query.total_memory_allocated.load());
			event.bytes_read = NumericCast<int64_t>(query.bytes_read.load());
			event.bytes_written = NumericCast<int64_t>(query.bytes_written.load());
			event.blocked_us = static_cast<int64_t>(query.blocked_thread_time * 1e6);
		}
		if (collector.root) {
			ProfileWalk walk(note.physical);
			walk.Visit(*collector.root, -1);
			event.cpu_us = walk.cpu_us;
			event.rows_scanned = walk.rows_scanned;
			event.rows_out = walk.rows_out;
			event.truncated = walk.truncated;
			event.sources = std::move(walk.sources);
			event.plan = std::move(walk.plan);
		}
		locked->Emit(std::move(event)); // the note stays: a prepared statement executes again
	}
};

shared_ptr<AclProfileState> StateOf(ClientContext &context, weak_ptr<AuditPipeline> pipeline) {
	return context.registered_state->GetOrCreate<AclProfileState>(STATE_KEY, *context.db, std::move(pipeline));
}

//! spec 237: a scanner takes any "column not found" for a stale cache of its own: postgres_scanner clears every
//! PostgreSQL attachment of the node and has the statement planned again. duckdb calls an operator extension's Bind
//! when a statement did not bind, before it asks the scanners: a principal's error leaves here under a subtype of acl's
class PrincipalErrorExtension : public OperatorExtension {
public:
	PrincipalErrorExtension() {
		Bind = BindFailed;
	}
	string GetName() override {
		return "acl_principal_error";
	}
	unique_ptr<LogicalExtensionOperator> Deserialize(Deserializer &) override {
		throw InternalException("acl_principal_error has no operator");
	}

private:
	static BoundStatement BindFailed(ClientContext &context, Binder &, OperatorExtensionInfo *,
	                                 SQLStatement &statement) {
		auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
		auto failure = std::current_exception();
		if (!state || !failure) {
			return BoundStatement();
		}
		if (!state->principal_statement) {
			OnlyDescribed(context, *state, statement, failure);
			return BoundStatement();
		}
		try {
			std::rethrow_exception(failure);
		} catch (std::exception &ex) {
			ErrorData error(ex);
			auto extra = error.ExtraInfo();
			auto subtype = extra.find("error_subtype");
			if (error.Type() == ExceptionType::BINDER && subtype != extra.end() &&
			    subtype->second == COLUMN_NOT_FOUND) {
				subtype->second = PRINCIPAL_COLUMN_NOT_FOUND;
				throw Exception(extra, error.Type(), error.RawMessage());
			}
		}
		return BoundStatement();
	}

	//! spec 274: a statement bound to be described (the TDS door's sp_describe_*) begins no query, so no QueryEnd
	//! judges its error: judged here, where a principal's text is known by its decision
	static void OnlyDescribed(ClientContext &context, AclProfileState &state, SQLStatement &statement,
	                          const std::exception_ptr &failure) {
		auto binding = AclBinding::Get(context);
		if (state.query_active || !binding || binding->Internal() || binding->Call().native) {
			return;
		}
		try {
			std::rethrow_exception(failure);
		} catch (std::exception &ex) {
			ErrorData error(ex);
			PrincipalText info;
			auto store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
			if (store) {
				store->principal_texts.Find(StatementTextHash(statement.query), info);
			}
			ScrubPrincipalError(error, statement.query, info, false);
			error.Throw();
		}
	}
};

//! Every connection of the instance gets its state as it opens (and, at registration, every one
//! already open). The profiler stays off until a decided statement wants it: duckdb starts it at
//! plan, after QueryBegin, so the first such statement profiles too.
struct AclProfileCallback : ExtensionCallback {
	explicit AclProfileCallback(weak_ptr<AuditPipeline> pipeline_p) : pipeline(std::move(pipeline_p)) {
	}
	weak_ptr<AuditPipeline> pipeline;

	void OnConnectionOpened(ClientContext &context) override {
		try {
			StateOf(context, pipeline);
		} catch (...) {
		}
		// spec 200 stage 4b: every connection reads the ACL prefix with our grammar - a failure leaves it reading
		// none, so a prefixed text is a syntax error there (fail closed)
		try {
			ActivateAclGrammar(context);
		} catch (...) {
		}
	}
};

} // namespace

static constexpr idx_t WRITE_GUARD_KEY = 32;

string WriteGuardKey(const GuardRead &read) {
	// spec 196: the kind and the object are part of what the read is - the same text of two kinds is two entries
	auto what = std::to_string(static_cast<int>(read.kind)) + '\x1f' + read.object + '\x1f' + read.sql;
	unsigned char hash[32];
	mbedtls_sha256(reinterpret_cast<const unsigned char *>(what.data()), what.size(), hash, 0);
	static constexpr const char *HEX = "0123456789abcdef";
	string key;
	for (idx_t i = 0; i < WRITE_GUARD_KEY / 2; i++) {
		key += HEX[hash[i] >> 4];
		key += HEX[hash[i] & 0xF];
	}
	return key;
}

//! spec 200: the guards' marker - `system.main.acl_guard('<keys>')`, constants only, so it names nothing and correlates
//! with nothing; the pre-optimize hook finds it in the bound plan and puts TRUE in its place
static constexpr const char *GUARD_MARKER = "acl_guard";

unique_ptr<ParsedExpression> GuardMarker(const string &keys) {
	vector<unique_ptr<ParsedExpression>> children;
	children.push_back(ConstantExpression::FromValue(Value(keys)));
	auto marker = make_uniq<FunctionExpression>(Identifier(GUARD_MARKER), std::move(children));
	marker->SetQualifiedName(Identifier::SystemCatalog(), Identifier::DefaultSchema(), Identifier(GUARD_MARKER));
	return std::move(marker);
}

namespace {

void AndMarker(unique_ptr<ParsedExpression> &condition, const string &keys) {
	if (!condition) {
		condition = GuardMarker(keys);
		return;
	}
	condition =
	    make_uniq<ConjunctionExpression>(ExpressionType::CONJUNCTION_AND, std::move(condition), GuardMarker(keys));
}

//! where a node filters what it reads - planned with it whatever else the statement does
bool AttachToNode(QueryNode &node, const string &keys) {
	switch (node.type) {
	case QueryNodeType::SELECT_NODE:
		AndMarker(node.Cast<SelectNode>().where_clause, keys);
		return true;
	case QueryNodeType::SET_OPERATION_NODE: {
		auto &children = node.Cast<SetOperationNode>().children;
		return !children.empty() && AttachToNode(*children[0], keys);
	}
	case QueryNodeType::RECURSIVE_CTE_NODE:
		return AttachToNode(*node.Cast<RecursiveCTENode>().left, keys);
	case QueryNodeType::CTE_NODE:
		return AttachToNode(*node.Cast<CTENode>().child, keys);
	case QueryNodeType::UPDATE_QUERY_NODE: {
		auto &update = node.Cast<UpdateQueryNode>();
		if (!update.set_info) {
			return false;
		}
		AndMarker(update.set_info->condition, keys);
		return true;
	}
	case QueryNodeType::DELETE_QUERY_NODE:
		AndMarker(node.Cast<DeleteQueryNode>().condition, keys);
		return true;
	case QueryNodeType::INSERT_QUERY_NODE: {
		auto &insert = node.Cast<InsertQueryNode>();
		return insert.select_statement && insert.select_statement->node &&
		       AttachToNode(*insert.select_statement->node, keys);
	}
	case QueryNodeType::MERGE_QUERY_NODE:
		AndMarker(node.Cast<MergeQueryNode>().join_condition, keys);
		return true;
	default:
		return false;
	}
}

} // namespace

bool AttachGuardMarker(SQLStatement &statement, const string &keys) {
	switch (statement.type) {
	case StatementType::SELECT_STATEMENT: {
		auto &select = statement.Cast<SelectStatement>();
		return select.node && AttachToNode(*select.node, keys);
	}
	case StatementType::INSERT_STATEMENT: {
		auto &insert = statement.Cast<InsertStatement>();
		return insert.node && AttachToNode(*insert.node, keys);
	}
	case StatementType::UPDATE_STATEMENT: {
		auto &update = statement.Cast<UpdateStatement>();
		return update.node && AttachToNode(*update.node, keys);
	}
	case StatementType::DELETE_STATEMENT: {
		auto &del = statement.Cast<DeleteStatement>();
		return del.node && AttachToNode(*del.node, keys);
	}
	case StatementType::MERGE_INTO_STATEMENT: {
		auto &merge = statement.Cast<MergeIntoStatement>();
		return merge.node && AttachToNode(*merge.node, keys);
	}
	case StatementType::CREATE_STATEMENT: {
		auto &info = *statement.Cast<CreateStatement>().info;
		if (info.type == CatalogType::TYPE_ENTRY) {
			// an implicit PIVOT's ENUM, made from a query that reads the policy
			auto &type = info.Cast<CreateTypeInfo>();
			return type.query && AttachGuardMarker(*type.query, keys);
		}
		if (info.type != CatalogType::TABLE_ENTRY) {
			return false; // a view's SQL is stored: its guards ride on its record, never in it
		}
		auto &table = info.Cast<CreateTableInfo>();
		return table.query && table.query->node && AttachToNode(*table.query->node, keys);
	}
	case StatementType::COPY_STATEMENT: {
		auto &copy = statement.Cast<CopyStatement>();
		return copy.info && copy.info->select_statement && AttachToNode(*copy.info->select_statement, keys);
	}
	case StatementType::EXPLAIN_STATEMENT:
		return AttachGuardMarker(*statement.Cast<ExplainStatement>().stmt, keys);
	case StatementType::MULTI_STATEMENT: {
		// an implicit PIVOT: duckdb runs the parts, each planned on its own - each carries the keys, as each part's
		// text did
		bool placed = true;
		for (auto &part : statement.Cast<MultiStatement>().statements) {
			placed = AttachGuardMarker(*part, keys) && placed;
		}
		return placed;
	}
	default:
		return false;
	}
}

uint64_t StatementTextHash(const string &text) {
	// spec 272: what may run on a bound connection is known by this, so no client may compute it: keyed by a secret of
	// the process (code's, no state of an instance: it keeps nothing about one)
	static const string secret = MintRandomHex(32);
	unsigned char digest[32];
	mbedtls_sha256_context sha;
	mbedtls_sha256_init(&sha);
	mbedtls_sha256_starts(&sha, 0);
	mbedtls_sha256_update(&sha, reinterpret_cast<const unsigned char *>(secret.data()), secret.size());
	mbedtls_sha256_update(&sha, reinterpret_cast<const unsigned char *>(text.data()), text.size());
	mbedtls_sha256_finish(&sha, digest);
	mbedtls_sha256_free(&sha);
	uint64_t hash;
	memcpy(&hash, digest, sizeof(hash));
	return hash;
}

namespace {

struct WriteGuardInfo : public OptimizerExtensionInfo {
	explicit WriteGuardInfo(const shared_ptr<PolicyStore> &store_p) : store(store_p) {
	}
	weak_ptr<PolicyStore> store;
};

//! spec 164: an error that a name did not resolve - a column, a table, a REPLACE / EXCLUDE item
bool NameNotFound(const ErrorData &error) {
	if (error.Type() == ExceptionType::CATALOG) {
		return true;
	}
	auto subtype = error.ExtraInfo().find("error_subtype");
	if (subtype != error.ExtraInfo().end() &&
	    (subtype->second == COLUMN_NOT_FOUND || subtype->second == PRINCIPAL_COLUMN_NOT_FOUND)) {
		return true;
	}
	// a qualified name's refusal has a text of its own (`Table "t" does not have a column named "x"`)
	return error.Type() == ExceptionType::BINDER &&
	       (StringUtil::Contains(error.RawMessage(), "not found") ||
	        StringUtil::Contains(error.RawMessage(), "does not have a column named"));
}

//! spec 200: the guards' markers in a bound plan - each one's keys taken, TRUE in its place
struct GuardMarkerVisitor : public LogicalOperatorVisitor {
	vector<string> keys;
	bool malformed = false;

	unique_ptr<Expression> VisitReplace(BoundFunctionExpression &expr, unique_ptr<Expression> *expr_ptr) override {
		if (expr.Function().GetName().GetIdentifierName() != GUARD_MARKER) {
			return nullptr;
		}
		auto &children = expr.GetChildren();
		if (children.size() != 1 || children[0]->GetExpressionClass() != ExpressionClass::BOUND_CONSTANT) {
			malformed = true;
			return nullptr;
		}
		auto &value = children[0]->Cast<BoundConstantExpression>().GetValue();
		if (value.IsNull()) {
			malformed = true;
			return nullptr;
		}
		for (auto &key : StringUtil::Split(value.ToString(), ",")) {
			if (std::find(keys.begin(), keys.end(), key) == keys.end()) {
				keys.push_back(key);
			}
		}
		return make_uniq<BoundConstantExpression>(Value::BOOLEAN(true));
	}
};

void WriteGuardPreOptimize(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (!plan || !input.info) {
		return;
	}
	GuardMarkerVisitor visitor;
	visitor.VisitOperator(*plan);
	if (visitor.malformed) {
		throw BinderException("acl: a guard marker that is not the rewriter's - refused");
	}
	if (visitor.keys.empty()) {
		return; // a statement no decision marked
	}
	auto store = static_cast<WriteGuardInfo &>(*input.info).store.lock();
	BindGuardReads(input.context, store.get(), visitor.keys);
}

//! spec 200: a marker the pre-optimize hook did not take - it reached execution: the statement refuses
void GuardUnchecked(DataChunk &, ExpressionState &, Vector &) {
	throw InvalidInputException("acl: a statement's guards were not checked before it ran - refused");
}

} // namespace

void BindGuardReads(ClientContext &context, optional_ptr<PolicyStore> store, const vector<string> &keys) {
	vector<GuardRead> reads;
	for (auto &key : keys) {
		GuardRead read;
		if (!store || !store->write_guards.Find(key, read)) {
			throw BinderException("acl: this statement's decision is no longer known - run it again");
		}
		reads.push_back(std::move(read));
	}
	for (auto &read : reads) {
		// spec 164: a call's probe (its caller's arguments NULL) refuses only a name it cannot resolve - an untyped
		// NULL may leave an overload or an UNNEST without a type, which says nothing about scope
		bool names_only = read.kind == GuardRead::Kind::NAMES_ONLY;
		bool distinct = read.kind == GuardRead::Kind::DISTINCT; // spec 158 stage 2: its object reads no name twice
		// a statement of its own: no name of the write is in scope to bind a name the source lost to
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(read.sql);
		bool absent = read.kind == GuardRead::Kind::NO_COLUMN; // spec 265: the name is no column of a write's target
		bool found = false;
		try {
			auto binder = Binder::CreateBinder(context);
			binder->Bind(*parser.statements[0]);
			found = true;
		} catch (std::exception &ex) {
			ErrorData error(ex);
			if (absent && NameNotFound(error)) {
				continue;
			}
			if (read.kind == GuardRead::Kind::HAS_COLUMN && NameNotFound(error)) {
				throw BinderException("acl_rewrite: %s", read.object);
			}
			if (names_only && !NameNotFound(error)) {
				continue;
			}
			if (distinct && StringUtil::Contains(error.RawMessage(), "duplicate names")) {
				throw BinderException("acl: the object %s reads a column name twice - its list's star and another "
				                      "column share it (acl_check_catalog names it)",
				                      read.object);
			}
			auto info = error.ExtraInfo();
			info.erase("position"); // an offset into the read, not into the client's text
			info.erase("location");
			throw Exception(info, error.Type(), error.RawMessage());
		}
		if (absent && found) {
			throw BinderException("acl_rewrite: %s", read.object);
		}
	}
}

void RegisterWriteGuardOptimizer(DatabaseInstance &db, const shared_ptr<PolicyStore> &store) {
	OptimizerExtension extension;
	extension.pre_optimize_function = WriteGuardPreOptimize;
	extension.optimizer_info = make_shared_ptr<WriteGuardInfo>(store);
	OptimizerExtension::Register(DBConfig::GetConfig(db), extension);
}

bool StatementDecidedVirtual(ClientContext &context, Principal &principal, string &door) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (!state || !state->has_note) {
		return false;
	}
	if (state->note.statement != "native") {
		return true;
	}
	principal = state->note.proto.principal;
	door = state->note.proto.door;
	return false;
}

bool QueryActive(ClientContext &context) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	return state && state->query_active;
}

bool StatementDecided(ClientContext &context) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	return state && state->has_note;
}

bool StatementPrincipal(ClientContext &context, Principal &out) {
	if (auto copy = WorkingCopyState::Of(context)) { // spec 234: a load's statements are its principal's
		out = copy->principal;
		return copy->has_principal;
	}
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (!state || !state->has_note || state->note.proto.detail == "anonymous") {
		return false;
	}
	out = state->note.proto.principal;
	return !out.roles.empty() || !out.subject.empty();
}

string StatementAuthor(ClientContext &context) {
	if (auto copy = WorkingCopyState::Of(context)) {
		return copy->has_principal ? AuthorOf(copy->principal) : string();
	}
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (!state || !state->has_note || state->note.proto.detail == "anonymous") {
		return string();
	}
	return AuthorOf(state->note.proto.principal);
}

void SetPhysicalLineage(ClientContext &context, shared_ptr<PhysicalLineage> lineage) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state) {
		state->physical_lineage = std::move(lineage);
	}
}

LineagePrepareScope::LineagePrepareScope(ClientContext &context_p) : context(context_p) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state) {
		state->door_preparing++;
	}
}

LineagePrepareScope::~LineagePrepareScope() {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state && state->door_preparing > 0) {
		state->door_preparing--;
	}
}

void LineageBatchBegin(ClientContext &context) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state) {
		state->BatchBegin();
	}
}

void LineageBatchEnd(ClientContext &context) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state) {
		try {
			state->BatchEnd(context);
		} catch (...) {
			// lineage is never worth the statement
		}
	}
}

void MarkPreparing(ClientContext &context) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state) {
		state->preparing = true;
	}
}

void PushProfileNote(ProfileNote note) {
	auto &notes = PendingNotes();
	// a boundary here was pushed by a parse nested in this batch's own decision (a body probed on another
	// connection of the thread, spec 118.3) - the batch's StatementAudit cleared the queue when the decision began,
	// so it ends nothing of ours; left in front, it made the batch's first statement miss its note (spec 120.5)
	while (!notes.empty() && notes.back().text_hash == 0) {
		notes.pop_back();
	}
	notes.push_back(std::move(note));
}

void ClearProfileNotes() {
	DropPendingNotes();
}

void PushProfileBoundary() {
	auto &notes = PendingNotes();
	notes.clear();
	notes.emplace_back(); // text hash 0: taken by no execution, ends what was kept
}

bool TakeConnectionProfileNote(ClientContext &context, ProfileNote &out) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (!state || !state->has_note) {
		return false;
	}
	out = std::move(state->note);
	state->has_note = false;
	state->note_given = false;
	return true;
}

void SetConnectionProfileNote(ClientContext &context, ProfileNote note) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (!state) {
		return;
	}
	state->note = std::move(note);
	state->has_note = true;
	state->note_given = true;
}

void DistrustGivenNote(ClientContext &context, uint64_t text_hash) {
	auto state = context.registered_state->Get<AclProfileState>(STATE_KEY);
	if (state && state->note.text_hash == text_hash) {
		state->note_given = false;
	}
}

bool TraceSampled(const string &traceparent) {
	// 00-<32 hex>-<16 hex>-<2 hex>; the flags are the last field
	auto dash = traceparent.rfind('-');
	if (dash == string::npos || traceparent.size() - dash - 1 != 2) {
		return false;
	}
	auto flags = traceparent.substr(dash + 1);
	try {
		return (std::stoi(flags, nullptr, 16) & 1) != 0;
	} catch (...) {
		return false;
	}
}

ProfileLevel ProfileLevelFor(ClientContext &context, AuditPipeline &pipeline, const Principal &principal,
                             const string &door, int8_t session_override) {
	if (session_override >= 0) {
		return static_cast<ProfileLevel>(session_override);
	}
	ProfileLevel level;
	if (pipeline.ProfileForSession(principal, door, level)) {
		return level;
	}
	// the connection's own value first (a SET SESSION by an operator on the connection it runs),
	// then the instance's GLOBAL - what duckdb answers for the connection
	Value value;
	if (context.TryGetCurrentSetting(Identifier("acl_profile_level"), value) && !value.IsNull() &&
	    ParseProfileLevel(value.ToString(), level)) {
		return level;
	}
	return pipeline.InstanceProfileLevel();
}

void ProfileConnectionFor(ClientContext &context, const shared_ptr<AuditPipeline> &pipeline, const Principal &principal,
                          const string &door, const string &traceparent, int8_t session_override, bool traced) {
	if (!pipeline) {
		return;
	}
	auto level = ProfileLevelFor(context, *pipeline, principal, door, session_override);
	bool wanted = level == ProfileLevel::ALL || (level == ProfileLevel::SAMPLED && TraceSampled(traceparent));
	wanted = wanted || traced; // spec 222: a traced session's statements are profiled for their records
	auto state = context.registered_state->GetOrCreate<AclProfileState>(STATE_KEY, *context.db,
	                                                                    weak_ptr<AuditPipeline>(pipeline));
	if (state->pipeline.expired()) {
		// a connection opened before this module registered still profiles, through the pipeline
		// the door reached
		state->pipeline = pipeline;
	}
	if (wanted) {
		state->Enable(context);
	} else {
		state->Disable(context);
	}
}

void RegisterAclProfile(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	auto &db = loader.GetDatabaseInstance();
	OperatorExtension::Register(DBConfig::GetConfig(db), make_shared_ptr<PrincipalErrorExtension>());
	// spec 200: the guards' marker. CONSISTENT and FALLIBLE: never folded before the hook takes it (a MERGE folded a
	// non-fallible one while binding), never VOLATILE (a correlated subquery holding it decorrelates otherwise)
	ScalarFunction marker(Identifier(GUARD_MARKER), {LogicalType::VARCHAR}, LogicalType::BOOLEAN, GuardUnchecked);
	marker.SetFallible();
	marker.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING); // a NULL is no marker of ours: kept, and refused
	loader.RegisterFunction(marker);
	auto callback = make_shared_ptr<AclProfileCallback>(weak_ptr<AuditPipeline>(store->audit));
	DBConfig::GetConfig(db).GetCallbackManager().Register(callback);
	// the connections open before the load - the one loading, a gateway's pool - get theirs now
	for (auto &context : db.GetConnectionManager().GetConnectionList()) {
		callback->OnConnectionOpened(*context);
	}
}

} // namespace acl
} // namespace duckdb
