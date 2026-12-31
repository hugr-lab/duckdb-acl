#include "acl_trace.hpp"

#include "acl_door_common.hpp"
#include "acl_list_items.hpp"
#include "acl_node_load.hpp"
#include "acl_policy.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/peg/token_type.hpp"

#include <chrono>

namespace duckdb {
namespace acl {

namespace {

int64_t NowMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

idx_t StringsBytes(const vector<string> &values) {
	idx_t bytes = 0;
	for (auto &value : values) {
		bytes += sizeof(string) + value.capacity();
	}
	return bytes;
}

} // namespace

idx_t TraceRecord::Bytes() const {
	idx_t total = sizeof(TraceRecord) + identity.capacity() + session.capacity() + door.capacity() +
	              subject.capacity() + statement.capacity() + outcome.capacity() + error.capacity() +
	              error_class.capacity() + text.capacity() + StringsBytes(roles);
	for (auto &object : objects) {
		total += sizeof(AuditObject) + object.name.capacity() + object.capability.capacity();
	}
	for (auto &object : objects_profile) {
		total += sizeof(TraceObjectProfile) + object.object.capacity();
	}
	for (auto &node : plan) {
		total += sizeof(TracePlanNode) + node.type.capacity() + node.object.capacity();
	}
	return total;
}

void TraceRegistry::DropFront() {
	auto &front = records.front();
	auto weight = front->Bytes();
	auto entry = per_session.find(front->session);
	if (entry != per_session.end() && --entry->second <= 0) {
		per_session.erase(entry);
	}
	bytes -= MinValue(bytes, weight);
	pool.Release(weight);
	records.pop_front();
}

void TraceRegistry::Purge(int64_t now_us) {
	// the records are in the order they were made; each expires at its trace's end + the keep - a later trace's may
	// outlive an earlier one's, so every record is judged, the kept ones in their order
	if (records.empty() || now_us < earliest_expiry) {
		return; // nothing has expired yet: no pass over the records
	}
	std::deque<shared_ptr<TraceRecord>> kept;
	earliest_expiry = NumericLimits<int64_t>::Maximum();
	for (auto &record : records) {
		if (record->expires_us > now_us) {
			earliest_expiry = MinValue(earliest_expiry, record->expires_us);
			kept.push_back(record);
			continue;
		}
		auto weight = record->Bytes();
		auto entry = per_session.find(record->session);
		if (entry != per_session.end() && --entry->second <= 0) {
			per_session.erase(entry);
		}
		bytes -= MinValue(bytes, weight);
		pool.Release(weight);
	}
	records = std::move(kept);
}

void TraceRegistry::Add(TraceRecord record, int64_t max_records, int64_t max_bytes) {
	if (CarriesCredential(record.text)) {
		record.text = RedactCredentials(record.text); // even for the client's own read: the registry outlives the call
	}
	record.text = ValidUtf8(std::move(record.text));
	if (record.text.size() > TRACE_MAX_TEXT) {
		record.text = TruncateUtf8(record.text, TRACE_MAX_TEXT);
		record.text_truncated = true;
	}
	auto shared = make_shared_ptr<TraceRecord>(std::move(record));
	auto weight = shared->Bytes();
	lock_guard<mutex> guard(lock);
	Purge(shared->ts_us);
	shared->seq = ++next_seq;
	auto &count = per_session[shared->session];
	if (max_records > 0 && count >= max_records) {
		// the session's oldest go - as many as the limit asks for (it may have been lowered meanwhile), the oldest
		// first: kept in their order, one pass
		auto excess = count - max_records + 1;
		std::deque<shared_ptr<TraceRecord>> kept;
		for (auto &record : records) {
			if (excess > 0 && record->session == shared->session) {
				auto old = record->Bytes();
				bytes -= MinValue(bytes, old);
				pool.Release(old);
				count--;
				excess--;
				dropped++;
				continue;
			}
			kept.push_back(std::move(record));
		}
		records = std::move(kept);
	}
	count++;
	bytes += weight;
	pool.Add(weight);
	earliest_expiry = MinValue(earliest_expiry, shared->expires_us);
	records.push_back(std::move(shared));
	recorded++;
	while (max_bytes > 0 && bytes > idx_t(max_bytes) && records.size() > 1) {
		DropFront();
		dropped++;
	}
}

vector<TraceRecord> TraceRegistry::Read(const TraceReadScope &scope) {
	vector<TraceRecord> out;
	{
		lock_guard<mutex> guard(lock);
		Purge(NowMicros());
		for (auto it = records.rbegin(); it != records.rend(); ++it) {
			auto &record = **it;
			if (!scope.all) {
				if (!scope.identity.empty()
				        ? record.identity != scope.identity
				        : scope.session.empty() || !record.identity.empty() || record.session != scope.session) {
					continue;
				}
			}
			out.push_back(record);
		}
	}
	if (scope.redact) {
		for (auto &record : out) {
			record.text = RedactLiterals(record.text);
			record.error = record.error_class;
		}
	}
	return out;
}

string TraceRegistry::NoteScope(TraceReadScope scope) {
	auto key = MintRandomHex(16);
	lock_guard<mutex> guard(lock);
	scopes[key] = std::move(scope);
	scope_order.push_back(key);
	while (scope_order.size() > TRACE_MAX_SCOPES) {
		scopes.erase(scope_order.front());
		scope_order.pop_front();
	}
	return key;
}

bool TraceRegistry::ScopeOf(const string &key, TraceReadScope &out) {
	lock_guard<mutex> guard(lock);
	auto entry = scopes.find(key);
	if (entry == scopes.end()) {
		return false;
	}
	out = entry->second;
	return true;
}

int64_t TraceRegistry::CountOf(const string &session) {
	lock_guard<mutex> guard(lock);
	auto entry = per_session.find(session);
	return entry == per_session.end() ? 0 : entry->second;
}

int64_t TraceRegistry::HeldBytes() {
	lock_guard<mutex> guard(lock);
	return NumericCast<int64_t>(bytes);
}

int64_t TraceRegistry::HeldRecords() {
	lock_guard<mutex> guard(lock);
	return NumericCast<int64_t>(records.size());
}

string TraceIdentity(const Principal &principal) {
	if (principal.subject.empty()) {
		return string();
	}
	return principal.issuer + "|" + principal.subject;
}

namespace {

//! A word of a statement as it is compared: in lower case, a name in quotes without them; '' for a value
string WordOf(const vector<MatcherToken> &tokens, idx_t i) {
	if (i >= tokens.size() || tokens[i].type == TokenType::STRING_LITERAL ||
	    tokens[i].type == TokenType::NUMBER_LITERAL) {
		return string();
	}
	auto text = StringUtil::Lower(tokens[i].text);
	bool quoted = text.size() >= 2 && text.front() == text.back() && (text.front() == '"' || text.front() == '`');
	return quoted ? text.substr(1, text.size() - 2) : text;
}

bool IsPunctuation(const MatcherToken &token) {
	if (token.type == TokenType::STRING_LITERAL || token.type == TokenType::NUMBER_LITERAL || token.text.empty()) {
		return false;
	}
	auto c = token.text[0];
	return !StringUtil::CharacterIsAlphaNumeric(c) && c != '_' && c != '"' && c != '`' && c != '$' &&
	       static_cast<unsigned char>(c) < 0x80;
}

//! The statements of a text that carry a credential, and what is kept of each: its head with the object's name. No
//! value is looked for behind it - duckdb takes one as a word, a name in quotes or a nested list too (spec 281)
class CredentialStatements {
public:
	struct Cut {
		idx_t from;  // the first token that is not kept
		idx_t end;   // ... and the statement's end
		string name; // what is said behind the cut: the name an ATTACH gives
	};

	explicit CredentialStatements(const vector<MatcherToken> &tokens_p) : tokens(tokens_p) {
		idx_t begin = 0;
		for (idx_t i = 0; i <= tokens.size(); i++) {
			if (i == tokens.size() || tokens[i].type == TokenType::TERMINATOR) {
				Statement(begin, i);
				begin = i + 1;
			}
		}
	}

	const vector<Cut> &Cuts() const {
		return cuts;
	}

private:
	void Statement(idx_t begin, idx_t end) {
		for (idx_t i = begin; i < end; i++) {
			auto word = WordOf(tokens, i);
			// a call that may take a credential: the platform's by name, acl's own functions all (a token of a door, of
			// a session) - no principal may call one, but a refused text is recorded too
			if ((word == "create_user" || word == "reset_user_password" || StringUtil::StartsWith(word, "acl_")) &&
			    WordOf(tokens, i + 1) == "(") {
				return Keep(i + 1, end);
			}
			if (word == "create" || word == "alter") {
				auto next = Skip(i + 1, {"or", "replace", "persistent", "temporary", "temp"});
				auto kind = WordOf(tokens, next);
				if (kind == "secret" || kind == "user") {
					next = Skip(next + 1, {"if", "not", "exists"});
					return Keep(IsName(next, end) ? next + 1 : next, end);
				}
			}
			if (!Begins(begin, i)) {
				continue;
			}
			if (word == "attach") {
				return Keep(i + 1, end, AttachedAs(i + 1, end));
			}
			if ((word == "set" || word == "reset") && NamesCredential(i + 1, end)) {
				return Keep(Skip(i + 1, {"global", "session", "local", "variable"}) + 1, end);
			}
		}
	}

	void Keep(idx_t from, idx_t end, string name = string()) {
		if (from < end) {
			cuts.push_back(Cut {from, end, std::move(name)});
		}
	}

	idx_t Skip(idx_t i, const case_insensitive_set_t &words) const {
		while (words.count(WordOf(tokens, i))) {
			i++;
		}
		return i;
	}

	bool IsName(idx_t i, idx_t end) const {
		return i < end && !WordOf(tokens, i).empty() && !IsPunctuation(tokens[i]);
	}

	//! Whether a statement may begin at `i`: at the text's, behind `ACL [NATIVE | ADMIN]`, `EXPLAIN [ANALYZE] [(…)]` or
	//! `PREPARE … AS`
	bool Begins(idx_t begin, idx_t i) const {
		if (i == begin) {
			return true;
		}
		auto before = WordOf(tokens, i - 1);
		return before == "acl" || before == "native" || before == "admin" || before == "explain" ||
		       before == "analyze" || before == "as" || before == ")";
	}

	//! ` AS <name>` of an ATTACH, before its options
	string AttachedAs(idx_t from, idx_t end) const {
		for (idx_t i = from; i < end && WordOf(tokens, i) != "("; i++) {
			if (WordOf(tokens, i) == "as" && IsName(i + 1, end)) {
				return " AS " + tokens[i + 1].text;
			}
		}
		return string();
	}

	//! a setting that holds a credential (`s3_secret_access_key`, a token, a password) - by its name
	bool NamesCredential(idx_t from, idx_t end) const {
		for (idx_t i = from; i < end; i++) {
			auto word = WordOf(tokens, i);
			for (auto marker : {"secret", "password", "token", "key", "credential"}) {
				if (word.find(marker) != string::npos) {
					return true;
				}
			}
		}
		return false;
	}

	const vector<MatcherToken> &tokens;
	vector<Cut> cuts;
};

//! `credential`: a statement that carries one is kept up to its object's name
string Redacted(const string &text, bool credential) {
	bool open = false;
	vector<MatcherToken> tokens;
	try {
		tokens = SqlTokens(text, &open);
	} catch (...) {
		return "?";
	}
	CredentialStatements statements(tokens);
	idx_t cut = 0;
	string out;
	idx_t end = 0;
	for (idx_t i = 0; i < tokens.size(); i++) {
		if (credential && cut < statements.Cuts().size() && statements.Cuts()[cut].from == i) {
			auto &kept = statements.Cuts()[cut++];
			out += " (redacted)" + kept.name;
			if (kept.end == tokens.size()) {
				return out;
			}
			i = kept.end;
			end = tokens[i].offset;
		}
		auto &token = tokens[i];
		if (token.offset < end || token.offset > text.size()) {
			return out + "?";
		}
		// what lies between two tokens is space or a comment: a comment's text may hold what a literal would, so a
		// gap that is not only space is one space
		auto gap = text.substr(end, token.offset - end);
		bool blank = true;
		for (auto c : gap) {
			blank = blank && StringUtil::CharacterIsSpace(c);
		}
		out += blank ? gap : string(" ");
		if (token.unterminated) {
			return out + "?";
		}
		if (token.type == TokenType::STRING_LITERAL || token.type == TokenType::NUMBER_LITERAL) {
			out += "?";
		} else {
			out += text.substr(token.offset, token.length);
		}
		end = token.offset + token.length;
	}
	if (open) {
		return out + " ?";
	}
	return out;
}

} // namespace

string RedactLiterals(const string &text) {
	return Redacted(text, false);
}

string RedactCredentials(const string &text) {
	return Redacted(text, true);
}

bool CarriesCredential(const string &text) {
	try {
		auto tokens = SqlTokens(text);
		return !CredentialStatements(tokens).Cuts().empty();
	} catch (...) {
		return true; // a text the tokenizer cannot read is redacted whole
	}
}

namespace {

string TimestampText(int64_t us) {
	return Timestamp::ToString(timestamp_t(us)) + "Z";
}

//! acl_session_trace(session, minutes): the session traced for `minutes` (-1 the default, capped by
//! acl_trace_max_minutes) or no longer (0). '' is the calling session (a session script's, the caller's own). Only a
//! session whose principal holds the trace capability is traced - the right is the role's, whoever switches it
void SessionTraceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &store = StoreOf(state);
	auto &context = state.GetContext();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = args.data[0].GetValue(row).IsNull() ? string() : args.data[0].GetValue(row).ToString();
		auto minutes_value = args.data[1].GetValue(row);
		int64_t minutes = minutes_value.IsNull() ? -1 : minutes_value.GetValue<int64_t>();
		if (id.empty()) {
			id = CallingSession(context);
			if (id.empty()) {
				throw InvalidInputException("acl_session_trace: the statement runs under no session - name one");
			}
		}
		Principal principal;
		string door;
		int64_t until_us = 0;
		if (!store.SessionTraceOf(id, principal, door, until_us)) {
			throw InvalidInputException("acl_session_trace: no session \"%s\" on this node", id);
		}
		auto now = NowMicros();
		if (minutes == 0) {
			bool was = until_us > now;
			store.SetSessionTrace(id, 0);
			if (was) {
				store.AuditSessionTrace(principal, door, id, "trace_off");
			}
			auto count = store.traces.CountOf(id);
			result.SetValue(row, Value(was ? StringUtil::Format("the session is no longer traced - %lld statement(s) "
			                                                    "recorded",
			                                                    count)
			                               : string("the session was not traced")));
			continue;
		}
		if (!store.PrincipalMainCap(principal, "trace")) {
			throw InvalidInputException("acl_session_trace: tracing needs the trace capability - the session's "
			                            "principal holds none (granted by name on its MAIN catalog grant)");
		}
		auto cap = MaxValue<int64_t>(1, store.InstanceInt64("acl_trace_max_minutes", TRACE_MAX_MINUTES));
		if (minutes < 0) {
			minutes = MinValue<int64_t>(TRACE_DEFAULT_MINUTES, cap);
		}
		bool capped = minutes > cap;
		minutes = MinValue(minutes, cap);
		auto until = now + minutes * 60LL * 1000000LL;
		store.SetSessionTrace(id, until);
		store.AuditSessionTrace(principal, door, id, "trace_on");
		result.SetValue(row, Value(StringUtil::Format("the session is traced until %s%s", TimestampText(until),
		                                              capped ? " (acl_trace_max_minutes)" : "")));
	}
}

struct TracesBindData : TableFunctionData {
	bool keyed = false;
	string key;
};

struct TracesState : GlobalTableFunctionState {
	vector<TraceRecord> records;
	idx_t emitted = 0;
};

unique_ptr<FunctionData> TracesBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                    vector<Identifier> &names) {
	auto data = make_uniq<TracesBindData>();
	if (!input.inputs.empty()) {
		data->keyed = true;
		data->key = input.inputs[0].IsNull() ? string() : input.inputs[0].ToString();
	}
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		return_types.push_back(type);
	};
	column("ts", LogicalType::TIMESTAMP_TZ);
	column("seq", LogicalType::BIGINT);
	column("session", LogicalType::VARCHAR);
	column("door", LogicalType::VARCHAR);
	column("subject", LogicalType::VARCHAR);
	column("roles", LogicalType::LIST(LogicalType::VARCHAR));
	column("statement", LogicalType::VARCHAR);
	column("outcome", LogicalType::VARCHAR);
	column("error", LogicalType::VARCHAR);
	column("text", LogicalType::VARCHAR);
	column("text_truncated", LogicalType::BOOLEAN);
	column("objects", LogicalType::LIST(
	                      LogicalType::STRUCT({{"name", LogicalType::VARCHAR}, {"capability", LogicalType::VARCHAR}})));
	column("decide_us", LogicalType::BIGINT);
	column("exec_us", LogicalType::BIGINT);
	column("rows_out", LogicalType::BIGINT);
	column("params", LogicalType::BIGINT);
	column("explained", LogicalType::BOOLEAN);
	column("rows_scanned", LogicalType::BIGINT);
	column("bytes_read", LogicalType::BIGINT);
	column("peak_memory", LogicalType::BIGINT);
	column("objects_profile", LogicalType::VARCHAR);
	column("plan", LogicalType::VARCHAR);
	column("plan_truncated", LogicalType::BOOLEAN);
	return std::move(data);
}

unique_ptr<GlobalTableFunctionState> TracesInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &data = input.bind_data->Cast<TracesBindData>();
	auto state = make_uniq<TracesState>();
	auto store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
	if (!store) {
		return std::move(state);
	}
	TraceReadScope scope;
	if (!data.keyed) {
		scope.all = true; // the operator's own call (acl_* is never a principal's)
	} else if (!store->traces.ScopeOf(data.key, scope)) {
		return std::move(state); // a scope no longer kept reads nothing
	}
	state->records = store->traces.Read(scope);
	return std::move(state);
}

Value NullableBigint(int64_t value) {
	return value < 0 ? Value(LogicalType::BIGINT) : Value::BIGINT(value);
}

Value NullableVarchar(const string &value) {
	return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
}

string ObjectsProfileJson(const TraceRecord &record) {
	if (!record.explained) {
		return string();
	}
	string json = "[";
	for (idx_t i = 0; i < record.objects_profile.size(); i++) {
		auto &object = record.objects_profile[i];
		json += (i ? "," : "") + StringUtil::Format("{\"object\":%s,\"scans\":%lld,\"rows\":%lld,\"rows_scanned\":%lld,"
		                                            "\"timing_us\":%lld,\"filters\":%lld,\"projections\":%lld,"
		                                            "\"dynamic_filters\":%s}",
		                                            JsonQuote(object.object), object.scans, object.rows,
		                                            object.rows_scanned, object.timing_us, object.filters,
		                                            object.projections, object.dynamic_filters ? "true" : "false");
	}
	return json + "]";
}

string PlanJson(const TraceRecord &record) {
	if (!record.explained) {
		return string();
	}
	string json = "[";
	for (idx_t i = 0; i < record.plan.size(); i++) {
		auto &node = record.plan[i];
		json += (i ? "," : "") +
		        StringUtil::Format(
		            "{\"id\":%lld,\"parent\":%lld,\"depth\":%lld,\"type\":%s,\"object\":%s,\"rows\":%lld,"
		            "\"rows_scanned\":%lld,\"timing_us\":%lld,\"filters\":%lld,\"projections\":%lld,"
		            "\"dynamic_filters\":%s}",
		            node.id, node.parent, node.depth, JsonQuote(node.type),
		            node.object.empty() ? string("null") : JsonQuote(node.object), node.rows, node.rows_scanned,
		            node.timing_us, node.filters, node.projections, node.dynamic_filters ? "true" : "false");
	}
	return json + "]";
}

void TracesScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<TracesState>();
	auto object_type = LogicalType::STRUCT({{"name", LogicalType::VARCHAR}, {"capability", LogicalType::VARCHAR}});
	idx_t count = 0;
	while (state.emitted < state.records.size() && count < STANDARD_VECTOR_SIZE) {
		auto &record = state.records[state.emitted++];
		idx_t col = 0;
		output.data[col++].SetValue(count, Value::TIMESTAMPTZ(timestamp_tz_t(record.ts_us)));
		output.data[col++].SetValue(count, Value::BIGINT(record.seq));
		output.data[col++].SetValue(count, NullableVarchar(record.session));
		output.data[col++].SetValue(count, NullableVarchar(record.door));
		output.data[col++].SetValue(count, NullableVarchar(record.subject));
		vector<Value> roles;
		for (auto &role : record.roles) {
			roles.emplace_back(role);
		}
		output.data[col++].SetValue(count, Value::LIST(LogicalType::VARCHAR, std::move(roles)));
		output.data[col++].SetValue(count, NullableVarchar(record.statement));
		output.data[col++].SetValue(count, Value(record.outcome));
		output.data[col++].SetValue(count, NullableVarchar(record.error));
		output.data[col++].SetValue(count, Value(record.text));
		output.data[col++].SetValue(count, Value::BOOLEAN(record.text_truncated));
		vector<Value> objects;
		for (auto &object : record.objects) {
			child_list_t<Value> fields;
			fields.emplace_back("name", Value(object.name));
			fields.emplace_back("capability", Value(object.capability));
			objects.push_back(Value::STRUCT(std::move(fields)));
		}
		output.data[col++].SetValue(count, Value::LIST(object_type, std::move(objects)));
		output.data[col++].SetValue(count, NullableBigint(record.decide_us));
		output.data[col++].SetValue(count, NullableBigint(record.exec_us));
		output.data[col++].SetValue(count, NullableBigint(record.rows_out));
		output.data[col++].SetValue(count, NullableBigint(record.params));
		output.data[col++].SetValue(count, Value::BOOLEAN(record.explained));
		output.data[col++].SetValue(count, record.explained ? NullableBigint(record.rows_scanned)
		                                                    : Value(LogicalType::BIGINT));
		output.data[col++].SetValue(count,
		                            record.explained ? NullableBigint(record.bytes_read) : Value(LogicalType::BIGINT));
		output.data[col++].SetValue(count,
		                            record.explained ? NullableBigint(record.peak_memory) : Value(LogicalType::BIGINT));
		output.data[col++].SetValue(count, NullableVarchar(ObjectsProfileJson(record)));
		output.data[col++].SetValue(count, NullableVarchar(PlanJson(record)));
		output.data[col++].SetValue(count, Value::BOOLEAN(record.plan_truncated));
		count++;
	}
	output.SetCardinality(count);
}

} // namespace

void RegisterAclTrace(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	store->traces.pool.Attach(loader.GetDatabaseInstance());
	{
		ScalarFunction trace(Identifier("acl_session_trace"), {LogicalType::VARCHAR, LogicalType::BIGINT},
		                     LogicalType::VARCHAR, SessionTraceFunc);
		MarkAclScalar(trace, store);
		loader.RegisterFunction(trace);
	}
	// acl_traces(): the operator's, every record as it is; acl_traces('<key>'): a scope `platform.traces` noted for its
	// reader (spec 222) - acl_* is never a principal's to call
	TableFunctionSet traces((Identifier("acl_traces")));
	for (auto &arguments : vector<vector<LogicalType>> {{}, {LogicalType::VARCHAR}}) {
		traces.AddFunction(TableFunction(Identifier("acl_traces"), arguments, TracesScan, TracesBind, TracesInit));
	}
	loader.RegisterFunction(traces);
}

} // namespace acl
} // namespace duckdb
