//===----------------------------------------------------------------------===//
// acl_user_call.cpp - spec 207: a call in the user's context
//
// The call runs on a connection of acl's (UserCallScope), bound to the reader's session and marked the user's
// context: whatever runs there acl decides as the reader's own statement, and the secrets service resolves the
// user's secrets there and the node's everywhere else. A text is sent, never an AST, so the bound connection decides
// it; the call's values are put in place of the text's $n as literals duckdb prints. The table form streams: one pump
// participates in the call's execution as duckdb's own consumer does and queues chunks with batch indexes, the
// caller's threads take them in parallel.
//===----------------------------------------------------------------------===//

#include "acl_interrupt.hpp"
#include "acl_user_call.hpp"

#include "acl_binding.hpp"
#include "acl_connection.hpp"
#include "acl_grammar_util.hpp"
#include "acl_policy.hpp"
#include "acl_session_scripts.hpp"
#include "acl_session_state.hpp"
#include "acl_share.hpp"

#include "duckdb/common/file_system.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/common/open_file_info.hpp"
#include "duckdb/common/memory_mapped_file.hpp"
#include "duckdb/common/opener_file_system.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/execution/partition_info.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/extension_helper.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/parallel/async_result.hpp"
#include "duckdb/parallel/interrupt.hpp"
#include "duckdb/parallel/task_scheduler.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/comparison_expression.hpp"
#include "duckdb/parser/expression/conjunction_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/parameter_expression.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/operator/logical_get.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <thread>

namespace duckdb {
namespace acl {

idx_t UserCallRegistry::Add(const string &session_id, const string &principal, idx_t most) {
	lock_guard<mutex> guard(lock);
	if (most > 0) {
		if (calls.size() >= most) {
			return 0;
		}
		if (InLastQuarter(most, calls.size())) {
			idx_t own = 0;
			for (auto &call : calls) {
				own += call.second.principal == principal ? 1 : 0;
			}
			if (PastOwnShare(most, calls.size(), own)) {
				return 0;
			}
		}
	}
	auto id = next++;
	calls[id] = {session_id, principal, weak_ptr<ClientContext>()};
	return id;
}

void UserCallRegistry::Attach(idx_t id, weak_ptr<ClientContext> context) {
	lock_guard<mutex> guard(lock);
	auto call = calls.find(id);
	if (call != calls.end()) {
		call->second.context = std::move(context);
	}
}

void UserCallRegistry::Remove(idx_t id) {
	lock_guard<mutex> guard(lock);
	calls.erase(id);
}

void UserCallRegistry::InterruptSession(const string &session_id) {
	lock_guard<mutex> guard(lock);
	for (auto &call : calls) {
		if (call.second.session_id != session_id) {
			continue;
		}
		if (auto context = call.second.context.lock()) {
			context->Interrupt(); // a flag, nothing else: safe under the store's lock
		}
	}
}

int64_t UserCallRegistry::Open() const {
	lock_guard<mutex> guard(lock);
	return NumericCast<int64_t>(calls.size());
}

//! The settings a call holds off (HoldNodeSettingsOff) exist once their extension is loaded, and duckdb loads one at
//! the first path it is for: loaded here instead, where the node has it
void UserCallRegistry::LoadCredentialExtensions(DatabaseInstance &db) {
	lock_guard<mutex> guard(load_lock); // a call that comes meanwhile waits for it, or it would hold nothing off
	if (load_tried) {
		return;
	}
	for (auto extension : {"httpfs", "azure"}) {
		ExtensionHelper::TryAutoLoadAvailableExtension(db, extension);
	}
	load_tried = true;
}

namespace {

const char *const CALL_NAME = "acl_user_call";
const char *const RESULT_CHANGED = "what the call reads changed its columns' types since the statement was planned - "
                                   "run it again";

//! What a call's connection holds at a fixed value before anything runs there (a connection's settings take no lock):
//! - the node-wide caches that would answer without the server being asked: httpfs's metadata cache, the parquet
//!   metadata cache (its row counts are read before a file is opened), the file cache with its validation off;
//! - the credentials an extension falls back to when no secret matches, which are the node's. A user's own secret is
//!   looked up first and is not touched
void HoldNodeSettingsOff(ClientContext &context) {
	auto &db_config = DBConfig::GetConfig(context);
	auto set = [&](const char *name, Value value) {
		optional_ptr<const ConfigurationOption> option;
		auto index = db_config.TryGetSettingIndex(Identifier(name), option);
		if (index.IsValid()) {
			context.config.user_settings.SetUserSetting(index.GetIndex(), std::move(value));
		}
	};
	set("enable_http_metadata_cache", Value::BOOLEAN(false));
	set("parquet_metadata_cache", Value::BOOLEAN(false));
	set("validate_external_file_cache", Value("VALIDATE_ALL"));
	for (auto name : {"s3_access_key_id", "s3_secret_access_key", "s3_session_token", "azure_storage_connection_string",
	                  "azure_credential_chain", "azure_account_name"}) {
		set(name, Value(""));
	}
}

//! Whether the settings that `extension`, the one a remote path is for, falls back to are held off on the connection
bool CredentialsHeld(ClientContext &context, const string &extension) {
	optional_ptr<const ConfigurationOption> option;
	auto name = extension == "azure" ? "azure_storage_connection_string" : "s3_secret_access_key";
	auto index = DBConfig::GetConfig(context).TryGetSettingIndex(Identifier(name), option);
	return index.IsValid() && context.config.user_settings.IsSet(index.GetIndex());
}

[[noreturn]] void RefuseNodePath(const string &path) {
	throw InvalidInputException("%s: a call in the user's context reads remote files only - \"%s\" is a path on the "
	                            "node",
	                            CALL_NAME, path);
}

//! spec 228: how a call's connection opens a file - by asking the server with the user's credentials, always. A listing
//! gives each file its size, etag and time; an open that has them sends nothing, and the node's shared file cache then
//! answers with the bytes another reader fetched - to a user who may list the file and not read it. The cache itself
//! stays shared: an open the server allowed is served from it
class UserCallFileSystem : public OpenerFileSystem {
public:
	explicit UserCallFileSystem(ClientContext &context_p) : context(context_p) {
	}
	FileSystem &GetFileSystem() const override {
		return *DBConfig::GetConfig(context).file_system;
	}
	optional_ptr<FileOpener> GetOpener() const override {
		return ClientData::Get(context).file_opener.get();
	}
	std::string GetName() const override {
		return "UserCallFileSystem";
	}
	bool FileExists(const string &filename, optional_ptr<FileOpener> opener) override {
		Judge(filename);
		return OpenerFileSystem::FileExists(filename, opener);
	}
	optional<FileMetadata> GetStatsIfExists(const OpenFileInfo &file, optional_ptr<FileOpener> opener) override {
		Judge(file.path);
		return OpenerFileSystem::GetStatsIfExists(file, opener);
	}
	bool IsPipe(const string &filename, optional_ptr<FileOpener> opener) override {
		Judge(filename);
		return OpenerFileSystem::IsPipe(filename, opener);
	}
	bool DirectoryExists(const string &directory, optional_ptr<FileOpener> opener) override {
		Judge(directory, true);
		return OpenerFileSystem::DirectoryExists(directory, opener);
	}
	bool CreateDirectoryExtended(const string &directory, const CreateDirectoryOptions &options,
	                             optional_ptr<FileOpener> opener) override {
		Judge(directory, true);
		return OpenerFileSystem::CreateDirectoryExtended(directory, options, opener);
	}
	bool RemoveDirectoryExtended(const string &directory, const RemoveDirectoryOptions &options,
	                             optional_ptr<FileOpener> opener) override {
		Judge(directory);
		return OpenerFileSystem::RemoveDirectoryExtended(directory, options, opener);
	}
	void MoveFile(const string &source, const string &target, optional_ptr<FileOpener> opener) override {
		Judge(source);
		Judge(target);
		OpenerFileSystem::MoveFile(source, target, opener);
	}
	void RemoveFile(const string &filename, optional_ptr<FileOpener> opener) override {
		Judge(filename);
		OpenerFileSystem::RemoveFile(filename, opener);
	}
	bool TryRemoveFile(const string &filename, optional_ptr<FileOpener> opener) override {
		Judge(filename);
		return OpenerFileSystem::TryRemoveFile(filename, opener);
	}
	void RemoveFiles(const vector<string> &filenames, optional_ptr<FileOpener> opener) override {
		for (auto &filename : filenames) {
			Judge(filename);
		}
		OpenerFileSystem::RemoveFiles(filenames, opener);
	}
	bool ListFilesExtended(const string &directory, const std::function<void(OpenFileInfo &info)> &callback,
	                       optional_ptr<FileOpener> opener) override {
		Judge(directory);
		return OpenerFileSystem::ListFilesExtended(directory, callback, opener);
	}
	unique_ptr<MultiFileList> GlobFilesExtended(const string &path, const FileGlobInput &input,
	                                            optional_ptr<FileOpener> opener) override {
		Judge(path);
		return OpenerFileSystem::GlobFilesExtended(path, input, opener);
	}
	unique_ptr<MemoryMappedFile> MemoryMapFile(const OpenFileInfo &file, FileOpenFlags flags,
	                                           const MMapOptions &options,
	                                           optional_ptr<FileOpener> opener = nullptr) override {
		Judge(file.path);
		return OpenerFileSystem::MemoryMapFile(file, flags, options, opener);
	}
	vector<OpenFileInfo> Glob(const string &path, FileOpener *opener = nullptr) override {
		Judge(path);
		return OpenerFileSystem::Glob(path, opener);
	}

protected:
	unique_ptr<FileHandle> OpenFileExtended(const OpenFileInfo &file, FileOpenFlags flags,
	                                        optional_ptr<FileOpener> opener = nullptr) override {
		Judge(file.path);
		if (!file.extended_info) {
			return OpenerFileSystem::OpenFileExtended(file, flags, opener);
		}
		auto asked = file;
		asked.extended_info = make_shared_ptr<ExtendedOpenFileInfo>(*file.extended_info);
		for (auto name : {"file_size", "etag", "last_modified", "validate_external_file_cache"}) {
			asked.extended_info->options.erase(name);
		}
		return OpenerFileSystem::OpenFileExtended(asked, flags, opener);
	}

private:
	//! spec 270: what a call may touch, whatever named it - its text, a list a glob gave, a remote table's metadata
	void Judge(const string &path, bool directory = false) {
		string extension;
		if (FileSystem::IsRemoteFile(path, extension)) {
			if (!CredentialsHeld(context, extension)) {
				// the extension comes with this very open, its fallback credentials the node's (httpfs takes them from
				// the environment as it loads) - they are held off before a call's first statement, not under it
				bool loaded = ExtensionHelper::TryAutoLoadExtension(*context.db, extension);
				throw InvalidInputException("%s: the extension %s, which reads this path, %s", CALL_NAME, extension,
				                            loaded ? "was not loaded on this node as the call began - run it again"
				                                   : "is not loaded on this node");
			}
			return;
		}
		auto binding = AclBinding::Get(context);
		if (!binding || !binding->remote_files_only || OfExtensions(path, directory)) {
			return;
		}
		RefuseNodePath(path);
	}
	//! What duckdb reads as a function's extension is loaded on the way: the node's extension directory, nothing else
	bool OfExtensions(const string &path, bool directory) {
		if (path.find("..") != string::npos) {
			return false;
		}
		for (auto &root : ExtensionHelper::GetExtensionDirectoryPath(*context.db, GetFileSystem())) {
			if (Within(path, root) || (directory && Within(root, path))) {
				return true;
			}
		}
		return false;
	}

	static bool Within(const string &path, const string &root) {
		if (root.empty() || !StringUtil::StartsWith(path, root)) {
			return false;
		}
		return path.size() == root.size() || root.back() == '/' || path[root.size()] == '/' ||
		       path[root.size()] == '\\';
	}

	ClientContext &context;
};

//! spec 212: what a call's connection carries from the session's - the connection running the client's statement the
//! call is a part of: its memory budget, the portable settings set on it (spec 135's list: what the client SET, and
//! the trace and lineage ids linking the call to its statement), every variable (what the session scripts set; a
//! principal sets none). Never anything else: acl's grammars, the replacement scans, the session's USE, a credential a
//! script put there. The lineage context is carried on purpose: the client's statement reads a table function, which
//! a lineage run does not name - the call's statement, a read under the same declared parent, is the run that names
//! what the call reads (spec 107)
void CarrySessionState(ClientContext &caller, ClientContext &call, bool acting) {
	call.config.operator_memory_limit = caller.config.operator_memory_limit;
	if (acting) {
		// spec 223: the caller's connection is a pool's - its settings and variables are the pool's, never the user's
		// (the budget is the pool's group's: carried)
		return;
	}
	auto &db_config = DBConfig::GetConfig(call);
	for (auto name : PORTABLE_SETTINGS) {
		Value value;
		auto found = caller.TryGetCurrentSetting(Identifier(name), value);
		if (!found || found.GetScope() != SettingScope::LOCAL) {
			continue;
		}
		optional_ptr<const ConfigurationOption> option;
		auto index = db_config.TryGetSettingIndex(Identifier(name), option);
		if (index.IsValid()) {
			call.config.user_settings.SetUserSetting(index.GetIndex(), std::move(value));
		}
	}
	call.config.user_variables = caller.config.user_variables;
}

//! acl's connection for one call, bound to the reader's session: opened when this is made, interrupted, taken off the
//! registry and destroyed when it goes - whatever ended the call. It never throws on the way out
class UserCallScope {
public:
	explicit UserCallScope(ClientContext &caller) {
		store = PolicyStore::Of(DatabaseInstance::GetDatabase(caller));
		if (!store) {
			throw InvalidInputException("%s: acl is not loaded in this instance", CALL_NAME);
		}
		if (IsUserCallConnection(caller)) {
			// one level: a call's connection opens no call of its own (no recursion, ever) - an object read inside a
			// call's text that is itself defined with a call is refused
			throw InvalidInputException("%s: a call in the user's context reads an object that is itself defined with "
			                            "one - calls do not nest",
			                            CALL_NAME);
		}
		string why;
		auto published = AclConnection::Reach(caller, why);
		AclSessionView view;
		if (!published || !published->Current(view) || view.session_id.empty()) {
			throw InvalidInputException("%s: a call in the user's context needs a session - a gateway's per-statement "
			                            "prefix carries none, so there is no user to act for",
			                            CALL_NAME);
		}
		string handle, door;
		if (!store->SessionHandleForCall(view.session_id, handle, door, why)) {
			throw InvalidInputException("%s: %s", CALL_NAME, why);
		}
		store->user_calls.LoadCredentialExtensions(*caller.db);
		registered = store->user_calls.Add(view.session_id, PrincipalIdentity(view.principal), store->MaxUserCalls());
		if (registered == 0) {
			throw InvalidInputException("%s: too many calls in a user's context are open on this node "
			                            "(acl_max_user_calls)",
			                            CALL_NAME);
		}
		try {
			Open(caller, view, handle, door);
		} catch (...) {
			store->user_calls.Remove(registered);
			throw;
		}
	}
	~UserCallScope() {
		try {
			con->Interrupt();
		} catch (...) { // LCOV_EXCL_LINE - a flag
		}
		store->user_calls.Remove(registered);
		con.reset();
	}
	UserCallScope(const UserCallScope &) = delete;
	UserCallScope &operator=(const UserCallScope &) = delete;

	Connection &Con() {
		return *con;
	}
	shared_ptr<ClientContext> Context() const {
		return con->context;
	}

private:
	void Open(ClientContext &caller, const AclSessionView &view, const string &handle, const string &door) {
		con = make_uniq<Connection>(*caller.db);
		ClientData::Get(*con->context).client_file_system = make_uniq<UserCallFileSystem>(*con->context);
		// spec 212: the session's state first, then the node's settings held off, the binding, the user context
		// scripts - and the hold again, last: nothing carried and nothing a script set turns the node-wide cache or
		// the node's credentials back on
		CarrySessionState(caller, *con->context, !view.principal.actor.Empty());
		HoldNodeSettingsOff(*con->context);
		BindUserCall(*con->context, handle, door, view.statement);
		store->user_calls.Attach(registered, con->context);
		string failed;
		vector<SessionScript> scripts;
		bool prepared = CallScriptsOf(*store, handle, door, scripts, failed);
		if (prepared && !scripts.empty()) {
			// the client's interrupt reaches a script as it reaches the call (a script waiting on a remote source)
			InterruptCarrier carrier(caller, con->context);
			prepared = RunCallScripts(*store, *con, handle, door, scripts, failed);
		}
		if (!prepared) {
			if (failed == "session ended") {
				throw InvalidInputException("%s: the session ended", CALL_NAME);
			}
			// the class only: the script's text and its error's message are the operator's (the audit has them)
			throw InvalidInputException("%s: the call's script failed (%s)", CALL_NAME, failed);
		}
		HoldNodeSettingsOff(*con->context);
	}

	shared_ptr<PolicyStore> store;
	unique_ptr<Connection> con;
	idx_t registered = 0;
};

//! A value duckdb would open as a file carrying its own metadata (`OpenFileInfo::FromValue`: a STRUCT with
//! `filename`): with `file_size`, `etag` and `last_modified` httpfs sends no request at the open, and with
//! `validate_external_file_cache` off the file cache serves what another reader fetched - no check of the user's access
bool CarriesFileMetadata(const Value &value) {
	if (value.IsNull()) {
		return false;
	}
	switch (value.type().id()) {
	case LogicalTypeId::STRUCT: {
		auto &fields = StructType::GetChildTypes(value.type());
		auto &children = StructValue::GetChildren(value);
		bool file = false;
		bool metadata = false;
		for (idx_t i = 0; i < fields.size(); i++) {
			auto &name = fields[i].first; // an Identifier, compared as duckdb compares it: FILENAME is the path too
			if (name == OpenFileInfo::PATH_FIELD) {
				file = true;
			} else if (!children[i].IsNull() && (name == "file_size" || name == "etag" || name == "last_modified" ||
			                                     name == "validate_external_file_cache")) {
				metadata = true;
			}
			if (CarriesFileMetadata(children[i])) {
				return true;
			}
		}
		return file && metadata;
	}
	case LogicalTypeId::LIST:
		for (auto &child : ListValue::GetChildren(value)) {
			if (CarriesFileMetadata(child)) {
				return true;
			}
		}
		return false;
	case LogicalTypeId::ARRAY:
		for (auto &child : ArrayValue::GetChildren(value)) {
			if (CarriesFileMetadata(child)) {
				return true;
			}
		}
		return false;
	case LogicalTypeId::MAP:
		for (auto &child : ListValue::GetChildren(value)) {
			if (CarriesFileMetadata(child)) {
				return true;
			}
		}
		return false;
	case LogicalTypeId::VARIANT:
		return CarriesFileMetadata(VariantValue::GetValue(value));
	default:
		return false;
	}
}

//! spec 207: a call a grant AS USER routed reads only remote files - the node's disk is guarded by no user's secret.
//! The first positional value is the path, as for every reader of files: a string, a list of them, a file struct
void RequireRemotePath(const Value &value) {
	if (value.IsNull()) {
		return;
	}
	switch (value.type().id()) {
	case LogicalTypeId::VARCHAR:
	case LogicalTypeId::ENUM: { // duckdb casts an ENUM to the text a path is
		auto path = value.ToString();
		if (!FileSystem::IsRemoteFile(path)) {
			RefuseNodePath(path);
		}
		return;
	}
	case LogicalTypeId::LIST:
		for (auto &child : ListValue::GetChildren(value)) {
			RequireRemotePath(child);
		}
		return;
	case LogicalTypeId::ARRAY:
		for (auto &child : ArrayValue::GetChildren(value)) {
			RequireRemotePath(child);
		}
		return;
	case LogicalTypeId::STRUCT: {
		auto &fields = StructType::GetChildTypes(value.type());
		auto &children = StructValue::GetChildren(value);
		bool file = false;
		for (idx_t i = 0; i < fields.size(); i++) {
			if (fields[i].first == OpenFileInfo::PATH_FIELD) {
				file = true;
				RequireRemotePath(children[i]);
			}
		}
		if (!file) {
			break;
		}
		return;
	}
	case LogicalTypeId::VARIANT:
		RequireRemotePath(VariantValue::GetValue(value));
		return;
	default:
		if (value.type().IsNumeric() || value.type().IsTemporal() || value.type().id() == LogicalTypeId::BOOLEAN) {
			return; // no path: nothing a file system opens
		}
		break;
	}
	throw InvalidInputException("%s: a call in the user's context takes its file as text, a list of texts or a file "
	                            "struct, not as %s",
	                            CALL_NAME, value.type().ToString());
}

void RefuseFileMetadata(const vector<Value> &values) {
	for (auto &value : values) {
		if (CarriesFileMetadata(value)) {
			throw InvalidInputException("%s: a file given with its own metadata (file_size, etag, last_modified, "
			                            "validate_external_file_cache) is refused in the user's context - the open "
			                            "would not ask the server with the user's credentials",
			                            CALL_NAME);
		}
	}
}

//! The call's text read by duckdb's parser: one SELECT, its positional $n replaced by the call's values
unique_ptr<SelectStatement> CallStatement(const string &text, const vector<Value> &values) {
	vector<unique_ptr<SQLStatement>> statements;
	{
		AclParseGuard guard; // acl's own parse, never a client's statement to decide
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(text);
		statements = std::move(parser.statements);
	}
	if (statements.size() != 1 || statements[0]->type != StatementType::SELECT_STATEMENT) {
		throw InvalidInputException("%s: the call's text must be one SELECT", CALL_NAME);
	}
	auto select = unique_ptr_cast<SQLStatement, SelectStatement>(std::move(statements[0]));
	std::function<void(QueryNode &)> walk_node;
	std::function<void(unique_ptr<ParsedExpression> &)> walk_expr = [&](unique_ptr<ParsedExpression> &expr) {
		if (expr->GetExpressionClass() == ExpressionClass::PARAMETER) {
			auto name = expr->Cast<ParameterExpression>().Identifier().GetIdentifierName();
			idx_t position = 0;
			for (auto c : name) {
				if (c < '0' || c > '9') {
					throw InvalidInputException("%s: the call's text takes positional parameters ($1, $2, ...) only",
					                            CALL_NAME);
				}
				position = position * 10 + idx_t(c - '0');
			}
			if (position == 0 || position > values.size()) {
				throw InvalidInputException("%s: $%s has no value in the call", CALL_NAME, name);
			}
			expr = ConstantExpression::FromValue(values[position - 1]);
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr->Cast<SubqueryExpression>();
			if (subquery.GetChildMutable()) {
				walk_expr(subquery.GetChildMutable());
			}
			walk_node(*subquery.SubqueryMutable()->node);
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(*expr, walk_expr);
	};
	// duckdb's iterator walks the FROM's subqueries and table function calls itself; a subquery inside an expression is
	// walked above
	walk_node = [&](QueryNode &node) {
		ParsedExpressionIterator::EnumerateQueryNodeChildren(node, walk_expr);
	};
	walk_node(*select->node);
	return select;
}

struct UserCallFeed {
	std::mutex lock;
	//! Popped chunks in the call's order, each with its batch index: the caller's order-preserving operators
	//! (a LIMIT without ORDER BY, insertion order) put them back in order whichever thread emits them
	std::deque<std::pair<idx_t, unique_ptr<DataChunk>>> ready;
	idx_t next_batch = 0;
	unique_ptr<InterruptCarrier> carrier; // armed until the first rows
	vector<InterruptState> parked;
	std::condition_variable changed; // for a caller that may not park (synchronous execution)
	bool pumping = false;
	bool finished = false;
	bool closed = false;
	bool failed = false;
	ErrorData error;
	shared_ptr<ClientContext> call; // the call connection's context: what an interrupt reaches
	unique_ptr<QueryResultStream<>> stream;
	optional_ptr<ClientContext> caller;
	std::atomic<bool> types_checked {false};

	//! Ends the call: a LIMIT that stopped reading, or the caller's interrupt. Never an error of its own
	void Close() {
		{
			std::lock_guard<std::mutex> guard(lock);
			if (closed) {
				return;
			}
			closed = true;
		}
		call->Interrupt(); // a pump inside a task of the call leaves at the next check
		{
			std::lock_guard<std::mutex> guard(lock);
			carrier.reset();
		}
		std::lock_guard<std::mutex> stream_guard(stream_lock);
		if (stream) {
			try {
				stream->Close();
			} catch (...) { // LCOV_EXCL_LINE - closing is best effort, the connection goes with the call
			}
		}
		WakeAll();
	}
	~UserCallFeed() {
		Close();
	}

	//! Wakes a parked caller per queued chunk and one more to take the pump over; everyone at the end
	void WakeAll() {
		vector<InterruptState> wake;
		{
			std::lock_guard<std::mutex> guard(lock);
			if (finished || closed || failed) {
				wake.swap(parked);
			} else {
				auto count = MinValue<idx_t>(parked.size(), ready.size() + 1);
				wake.assign(parked.end() - static_cast<std::ptrdiff_t>(count), parked.end());
				parked.resize(parked.size() - count);
			}
		}
		for (auto &state : wake) {
			state.Callback();
		}
		changed.notify_all();
	}

	void Fail(ErrorData failure) {
		std::lock_guard<std::mutex> guard(lock);
		if (!failed && !closed) {
			failed = true;
			error = std::move(failure);
		}
		finished = true;
	}

	//! Participates until it has popped something, or the call ended; then hands the pump on
	void Pump() {
		idx_t popped = 0;
		while (true) {
			{
				std::lock_guard<std::mutex> guard(lock);
				if (closed || finished) {
					break;
				}
			}
			if (caller && caller->IsInterrupted()) {
				break; // the caller's own scan sees it and closes the call
			}
			try {
				std::lock_guard<std::mutex> stream_guard(stream_lock);
				if (!stream) {
					break;
				}
				unique_ptr<DataChunk> chunk;
				auto progress = stream->TryFetch(chunk);
				if (chunk && chunk->size() > 0) {
					std::lock_guard<std::mutex> guard(lock);
					ready.emplace_back(next_batch++, std::move(chunk));
					if (++popped >= MAX_BATCH) {
						break;
					}
					continue;
				}
				if (progress == QueryResultState::FINISHED) {
					std::lock_guard<std::mutex> guard(lock);
					finished = true;
					break;
				}
				if (progress == QueryResultState::EXECUTION_ERROR) {
					Fail(stream->GetErrorObject());
					break;
				}
				if (popped > 0) {
					break; // hand over what there is rather than wait for more
				}
				if (stream->ExecuteTask() == QueryResultState::BLOCKED) {
					stream->WaitForTask();
				}
			} catch (std::exception &ex) {
				Fail(ErrorData(ex));
				break;
			}
		}
		unique_ptr<InterruptCarrier> done;
		{
			std::lock_guard<std::mutex> guard(lock);
			pumping = false;
			if (!ready.empty() || finished || failed || closed) {
				done = std::move(carrier); // rows flow (or the call ended): the standard path from here
			}
		}
		done.reset();
		WakeAll();
	}

	static constexpr idx_t MAX_BATCH = 64;
	//! The stream is one consumer's: pump and close take it in turn
	std::mutex stream_lock;
};

class UserCallPumpTask : public AsyncTask {
public:
	explicit UserCallPumpTask(shared_ptr<UserCallFeed> feed_p) : feed(std::move(feed_p)) {
	}
	void Execute() override {
		feed->Pump();
	}

private:
	shared_ptr<UserCallFeed> feed;
};

//! What the bind learned: the call's statement (its values in place, as duckdb prints it), its shape, and the
//! comparisons of a column with a constant the caller's optimizer pushed (copies: the caller still applies them)
struct UserCallData : public TableFunctionData {
	struct Pushed {
		idx_t column;
		ExpressionType type;
		Value value;
	};
	string text;
	vector<string> names;
	vector<LogicalType> types;
	vector<Pushed> pushed;

	unique_ptr<FunctionData> Copy() const override {
		auto copy = make_uniq<UserCallData>();
		copy->text = text;
		copy->names = names;
		copy->types = types;
		copy->pushed = pushed;
		copy->column_ids = column_ids;
		return std::move(copy);
	}
	bool Equals(const FunctionData &other) const override {
		return text == other.Cast<UserCallData>().text;
	}
};

struct UserCallState : public GlobalTableFunctionState {
	unique_ptr<UserCallScope> scope;
	shared_ptr<UserCallFeed> feed;
	idx_t threads = 1;

	idx_t MaxThreads() const override {
		return threads;
	}
	~UserCallState() override {
		// a LIMIT ends here too: the call is closed, nothing is raised; then its connection goes
		if (feed) {
			feed->Close();
		}
		feed.reset();
		scope.reset();
	}
};

struct UserCallLocal : public LocalTableFunctionState {
	unique_ptr<DataChunk> current; // what this thread's output references until its next call
	idx_t batch = 0;
};

unique_ptr<SelectStatement> ParseOwn(const string &text) {
	AclParseGuard guard;
	Parser parser(ParserOptions::Builtin());
	parser.ParseQuery(text);
	D_ASSERT(parser.statements.size() == 1);
	return unique_ptr_cast<SQLStatement, SelectStatement>(std::move(parser.statements[0]));
}

unique_ptr<FunctionData> UserCallBindAs(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names, bool routed) {
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw InvalidInputException("%s: the call's text is required", CALL_NAME);
	}
	vector<Value> values(input.inputs.begin() + 1, input.inputs.end());
	RefuseFileMetadata(values);
	if (routed && !values.empty()) {
		// routed by a grant AS USER (the rewriter's): the reader's first value is its path
		RequireRemotePath(values[0]);
	}
	auto data = make_uniq<UserCallData>();
	data->text = CallStatement(input.inputs[0].ToString(), values)->ToString();
	// the shape, bound in the user's context (a reader lists and opens its files to know it), on a connection that goes
	// when the bind returns - a prepared statement keeps none
	UserCallScope scope(context);
	unique_ptr<PreparedStatement> prepared;
	{
		InterruptCarrier carrier(context, scope.Context());
		prepared = scope.Con().Prepare(data->text);
	}
	if (context.IsInterrupted()) {
		throw InterruptException();
	}
	if (prepared->HasError()) {
		prepared->GetErrorObject().Throw(); // the call's own error, its type kept
	}
	return_types = prepared->GetTypes();
	for (auto &name : prepared->GetNames()) {
		names.emplace_back(name);
		data->names.push_back(name.GetIdentifierName());
	}
	data->types = return_types;
	return std::move(data);
}

unique_ptr<FunctionData> UserCallBind(ClientContext &context, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	return UserCallBindAs(context, input, return_types, names, false);
}

//! spec 207: the call a grant AS USER routed (the rewriter's `acl_user_call_routed`): its first value is a path, and
//! remote only
unique_ptr<FunctionData> UserCallRoutedBind(ClientContext &context, TableFunctionBindInput &input,
                                            vector<LogicalType> &return_types, vector<Identifier> &names) {
	return UserCallBindAs(context, input, return_types, names, true);
}

void UserCallPushdown(ClientContext &context, LogicalGet &get, FunctionData *bind_data,
                      vector<unique_ptr<Expression>> &filters) {
	auto &data = bind_data->Cast<UserCallData>();
	auto &column_ids = get.GetColumnIds();
	for (auto &filter : filters) {
		if (!BoundComparisonExpression::IsComparison(*filter)) {
			continue;
		}
		auto &comparison = filter->Cast<BoundFunctionExpression>();
		auto &left = BoundComparisonExpression::Left(comparison);
		auto &right = BoundComparisonExpression::Right(comparison);
		if (left.GetExpressionClass() != ExpressionClass::BOUND_COLUMN_REF ||
		    right.GetExpressionClass() != ExpressionClass::BOUND_CONSTANT) {
			continue;
		}
		auto index = left.Cast<BoundColumnRefExpression>().Binding().column_index;
		if (index >= column_ids.size() || column_ids[index].IsVirtualColumn()) {
			continue;
		}
		auto primary = column_ids[index].GetPrimaryIndex();
		if (primary >= data.names.size()) {
			continue;
		}
		switch (filter->GetExpressionType()) {
		case ExpressionType::COMPARE_EQUAL:
		case ExpressionType::COMPARE_LESSTHAN:
		case ExpressionType::COMPARE_GREATERTHAN:
		case ExpressionType::COMPARE_LESSTHANOREQUALTO:
		case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
			data.pushed.push_back(
			    {primary, filter->GetExpressionType(), right.Cast<BoundConstantExpression>().GetValue()});
			break;
		default:
			break;
		}
	}
}

//! The statement an execution runs: the columns the caller reads and the comparisons it pushed, around the call's
unique_ptr<SelectStatement> ExecutionStatement(const UserCallData &data, const vector<column_t> &column_ids) {
	auto node = make_uniq<SelectNode>();
	for (auto id : column_ids) {
		if (id < data.names.size()) {
			node->select_list.push_back(make_uniq<ColumnRefExpression>(Identifier(data.names[id])));
		} else {
			node->select_list.push_back(ConstantExpression::FromValue(Value())); // a row id or the like
		}
	}
	if (node->select_list.empty()) {
		node->select_list.push_back(ConstantExpression::FromValue(Value::INTEGER(1)));
	}
	node->from_table = make_uniq<SubqueryRef>(ParseOwn(data.text), Identifier("__acl_call"));
	for (auto &pushed : data.pushed) {
		auto comparison = make_uniq<ComparisonExpression>(
		    pushed.type, make_uniq<ColumnRefExpression>(Identifier(data.names[pushed.column])),
		    ConstantExpression::FromValue(pushed.value));
		if (!node->where_clause) {
			node->where_clause = std::move(comparison);
		} else {
			node->where_clause = make_uniq<ConjunctionExpression>(ExpressionType::CONJUNCTION_AND,
			                                                      std::move(node->where_clause), std::move(comparison));
		}
	}
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return statement;
}

unique_ptr<GlobalTableFunctionState> UserCallInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &data = input.bind_data->Cast<UserCallData>();
	auto text = ExecutionStatement(data, input.column_ids)->ToString();
	auto state = make_uniq<UserCallState>();
	state->scope = make_uniq<UserCallScope>(context);
	auto result = state->scope->Con().Submit(text);
	if (result->HasError()) {
		result->GetErrorObject().Throw();
	}
	auto feed = make_shared_ptr<UserCallFeed>();
	feed->call = state->scope->Context();
	feed->caller = &context;
	feed->stream = make_uniq<QueryResultStream<>>(std::move(result));
	feed->carrier = make_uniq<InterruptCarrier>(context, state->scope->Context());
	state->feed = std::move(feed);
	state->threads = MaxValue<idx_t>(TaskScheduler::GetScheduler(context).NumberOfThreads(), 1);
	return std::move(state);
}

OperatorPartitionData UserCallPartition(ClientContext &context, TableFunctionGetPartitionInput &input) {
	return OperatorPartitionData(input.local_state->Cast<UserCallLocal>().batch);
}

unique_ptr<LocalTableFunctionState> UserCallLocalInit(ExecutionContext &context, TableFunctionInitInput &input,
                                                      GlobalTableFunctionState *global_state) {
	return make_uniq<UserCallLocal>();
}

//! The call's failure as the caller's: an interrupt of the caller's is an interrupt, anything else the call's error
[[noreturn]] void RaiseFailure(ClientContext &context, UserCallFeed &feed) {
	if (context.IsInterrupted()) {
		throw InterruptException();
	}
	feed.error.Throw();
}

//! spec 270: the execution binds the call's text again, and what it reads may have changed since the bind: a column of
//! another type is refused, never read as the type the caller was planned with. A stream's chunks are of one type
void RequireBoundTypes(UserCallFeed &feed, DataChunk &chunk, DataChunk &output) {
	if (feed.types_checked.load(std::memory_order_relaxed)) {
		return;
	}
	if (chunk.ColumnCount() < output.ColumnCount()) {
		throw InvalidInputException("%s: %s", CALL_NAME, RESULT_CHANGED);
	}
	for (idx_t i = 0; i < output.ColumnCount(); i++) {
		if (chunk.data[i].GetType() != output.data[i].GetType()) {
			throw InvalidInputException("%s: %s", CALL_NAME, RESULT_CHANGED);
		}
	}
	feed.types_checked.store(true, std::memory_order_relaxed);
}

void UserCallScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &feed = *input.global_state->Cast<UserCallState>().feed;
	auto &local = input.local_state->Cast<UserCallLocal>();
	const bool may_park = input.results_execution_mode == AsyncResultsExecutionMode::TASK_EXECUTOR &&
	                      input.interrupt_state && input.interrupt_state->CanCallback();
	while (true) {
		if (context.IsInterrupted()) {
			feed.Close();
			throw InterruptException();
		}
		std::unique_lock<std::mutex> guard(feed.lock);
		if (!feed.ready.empty()) {
			local.batch = feed.ready.front().first;
			local.current = std::move(feed.ready.front().second);
			feed.ready.pop_front();
			guard.unlock();
			RequireBoundTypes(feed, *local.current, output);
			output.Reference(*local.current);
			return;
		}
		if (feed.failed) {
			guard.unlock();
			RaiseFailure(context, feed);
		}
		if (feed.finished || feed.closed) {
			return; // the end
		}
		if (!feed.pumping) {
			feed.pumping = true;
			guard.unlock();
			if (may_park) {
				// the pump runs as an async task of the caller's executor, which wakes this task when it is done
				vector<unique_ptr<AsyncTask>> tasks;
				tasks.push_back(make_uniq<UserCallPumpTask>(input.global_state->Cast<UserCallState>().feed));
				input.async_result = AsyncResult(std::move(tasks));
				return;
			}
			feed.Pump();
			continue;
		}
		if (may_park) {
			feed.parked.push_back(*input.interrupt_state); // woken when the pump hands over
			guard.unlock();
			input.async_result = AsyncResultType::BLOCKED;
			return;
		}
		feed.changed.wait_for(guard, std::chrono::milliseconds(20));
	}
}

//===--------------------------------------------------------------------===//
// The scalar form: acl_user_call_scalar('SELECT <one expression of $1, …>', values…)
//===--------------------------------------------------------------------===//

const char *const SCALAR_NAME = "acl_user_call_scalar";

//! A type a value of which duckdb may open as a file with its own metadata (a STRUCT, or one inside)
bool MayCarryFile(const LogicalType &type) {
	switch (type.id()) {
	case LogicalTypeId::STRUCT:
	case LogicalTypeId::LIST:
	case LogicalTypeId::ARRAY:
	case LogicalTypeId::MAP:
	case LogicalTypeId::VARIANT:
		return true;
	default:
		return false;
	}
}

struct UserCallScalarData : public FunctionData {
	//! the statement each chunk runs: the expression over the rows its values arrive in, one list per value
	string text;
	vector<LogicalType> types;
	unique_ptr<FunctionData> Copy() const override {
		auto copy = make_uniq<UserCallScalarData>();
		copy->text = text;
		copy->types = types;
		return std::move(copy);
	}
	bool Equals(const FunctionData &other) const override {
		return text == other.Cast<UserCallScalarData>().text;
	}
};

//! The scalar call's text read by duckdb's parser - `SELECT <one expression>` with no FROM - and its $n made the
//! columns of a set of rows: `SELECT (<expr>) AS __acl_value FROM (SELECT unnest($1::T1[]) AS p1, …) AS __acl_rows`
string ScalarStatement(const string &text, const vector<LogicalType> &types) {
	vector<unique_ptr<SQLStatement>> statements;
	{
		AclParseGuard guard;
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(text);
		statements = std::move(parser.statements);
	}
	auto one_expression = [&]() {
		if (statements.size() != 1 || statements[0]->type != StatementType::SELECT_STATEMENT) {
			return false;
		}
		auto &node = *statements[0]->Cast<SelectStatement>().node;
		if (node.type != QueryNodeType::SELECT_NODE || !node.modifiers.empty() || !node.cte_map.map.empty()) {
			return false;
		}
		auto &select = node.Cast<SelectNode>();
		return select.select_list.size() == 1 &&
		       (!select.from_table || select.from_table->type == TableReferenceType::EMPTY_FROM) &&
		       !select.where_clause && select.groups.group_expressions.empty() && !select.having && !select.qualify;
	};
	if (!one_expression()) {
		throw InvalidInputException("%s: the call's text must be SELECT <one expression> with no FROM", SCALAR_NAME);
	}
	auto &select = statements[0]->Cast<SelectStatement>().node->Cast<SelectNode>();
	auto expression = std::move(select.select_list[0]);
	std::function<void(unique_ptr<ParsedExpression> &)> walk = [&](unique_ptr<ParsedExpression> &expr) {
		if (expr->GetExpressionClass() == ExpressionClass::PARAMETER) {
			auto name = expr->Cast<ParameterExpression>().Identifier().GetIdentifierName();
			idx_t position = 0;
			for (auto c : name) {
				if (c < '0' || c > '9') {
					throw InvalidInputException("%s: the call's text takes positional parameters ($1, $2, ...) only",
					                            SCALAR_NAME);
				}
				position = position * 10 + idx_t(c - '0');
			}
			if (position == 0 || position > types.size()) {
				throw InvalidInputException("%s: $%s has no value in the call", SCALAR_NAME, name);
			}
			expr = make_uniq<ColumnRefExpression>(Identifier("p" + std::to_string(position)));
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			throw InvalidInputException("%s: the call's expression holds no subquery", SCALAR_NAME);
		}
		ParsedExpressionIterator::EnumerateChildren(*expr, walk);
	};
	walk(expression);
	string rows;
	if (types.empty()) {
		rows = "SELECT range AS p0 FROM range($1)"; // no values: one row per caller's row, its count the parameter
	} else {
		for (idx_t i = 0; i < types.size(); i++) {
			auto position = std::to_string(i + 1);
			rows += string(i ? ", " : "SELECT ") + "unnest($" + position +
			        "::" + LogicalType::LIST(types[i]).ToString() + ") AS p" + position;
		}
	}
	auto statement = "SELECT (" + expression->ToString() + ") AS __acl_value FROM (" + rows + ") AS __acl_rows";
	// read back by the parser: what runs is what duckdb prints of what it read
	return ParseOwn(statement)->ToString();
}

unique_ptr<FunctionData> UserCallScalarBind(BindScalarFunctionInput &input) {
	auto &context = input.GetClientContext();
	auto &arguments = input.GetArguments();
	if (arguments.empty() || !arguments[0]->IsFoldable()) {
		throw BinderException("%s: the call's text must be a constant", SCALAR_NAME);
	}
	auto data = make_uniq<UserCallScalarData>();
	for (idx_t i = 1; i < arguments.size(); i++) {
		auto type = arguments[i]->GetReturnType();
		data->types.push_back(type.id() == LogicalTypeId::SQLNULL ? LogicalType::VARCHAR : type);
	}
	data->text = ScalarStatement(input.GetNonNullConstant(0).ToString(), data->types);
	// the result's type from the call's prepare in the user's context
	UserCallScope scope(context);
	auto prepared = scope.Con().Prepare(data->text);
	if (prepared->HasError()) {
		prepared->GetErrorObject().Throw();
	}
	if (!prepared->MetadataAvailable() || prepared->GetTypes().size() != 1) {
		throw InvalidInputException("%s: the call's expression has no known type", SCALAR_NAME);
	}
	input.GetBoundFunction().SetReturnType(prepared->GetTypes()[0]);
	return std::move(data);
}

//! A thread's call: its connection and the prepared statement, made at its first chunk, gone with the state
struct UserCallScalarLocal : public FunctionLocalState {
	unique_ptr<UserCallScope> scope;
	unique_ptr<PreparedStatement> prepared;
	unique_ptr<InterruptCarrier> carrier; // each chunk runs to its end: the caller's interrupt carried throughout
	~UserCallScalarLocal() override {
		carrier.reset();
		prepared.reset();
		scope.reset();
	}
};

unique_ptr<FunctionLocalState> UserCallScalarInit(ExpressionState &state, const BoundFunctionExpression &expr,
                                                  FunctionData *bind_data) {
	return make_uniq<UserCallScalarLocal>();
}

void UserCallScalarFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &data = state.expr.Cast<BoundFunctionExpression>().BindInfo()->Cast<UserCallScalarData>();
	auto &local = ExecuteFunctionState::GetFunctionState(state)->Cast<UserCallScalarLocal>();
	auto &context = state.GetContext();
	auto count = args.size();
	if (!local.scope) {
		local.scope = make_uniq<UserCallScope>(context);
		local.prepared = local.scope->Con().Prepare(data.text);
		if (local.prepared->HasError()) {
			local.prepared->GetErrorObject().Throw();
		}
		local.carrier = make_uniq<InterruptCarrier>(context, local.scope->Context());
	}
	vector<Value> values;
	if (data.types.empty()) {
		values.push_back(Value::BIGINT(NumericCast<int64_t>(count)));
	}
	for (idx_t i = 0; i < data.types.size(); i++) {
		auto &column = args.data[i + 1];
		vector<Value> items;
		items.reserve(count);
		for (idx_t row = 0; row < count; row++) {
			items.push_back(column.GetValue(row).DefaultCastAs(data.types[i]));
		}
		if (MayCarryFile(data.types[i])) {
			RefuseFileMetadata(items);
		}
		values.push_back(Value::LIST(data.types[i], std::move(items)));
	}
	auto answer = local.prepared->Execute(values);
	if (answer->HasError()) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		answer->GetErrorObject().Throw();
	}
	idx_t offset = 0;
	while (auto chunk = answer->Fetch()) {
		if (chunk->size() == 0) {
			break;
		}
		if (offset + chunk->size() > count) {
			break;
		}
		if (chunk->data[0].GetType() != result.GetType()) { // spec 270: as RequireBoundTypes
			throw InvalidInputException("%s: %s", SCALAR_NAME, RESULT_CHANGED);
		}
		VectorOperations::Copy(chunk->data[0], result, chunk->size(), 0, offset);
		offset += chunk->size();
	}
	if (answer->HasError()) {
		answer->GetErrorObject().Throw();
	}
	if (offset != count) {
		throw InvalidInputException("%s: the call answered %llu values for %llu rows", SCALAR_NAME, offset, count);
	}
}

} // namespace

void RegisterAclUserCall(ExtensionLoader &loader) {
	TableFunction function(Identifier(CALL_NAME), {LogicalType::VARCHAR}, UserCallScan, UserCallBind, UserCallInit,
	                       UserCallLocalInit);
	function.GetSignature().AddArgs("values", LogicalType::ANY); // the values of the text's $1, $2, ...
	function.projection_pushdown = true;
	function.pushdown_complex_filter = UserCallPushdown;
	function.get_partition_data = UserCallPartition;
	loader.RegisterFunction(function);
	// the rewriter's form for a call a grant AS USER admits (spec 207): the same call, its first value a remote path
	TableFunction routed(Identifier("acl_user_call_routed"), {LogicalType::VARCHAR}, UserCallScan, UserCallRoutedBind,
	                     UserCallInit, UserCallLocalInit);
	routed.GetSignature().AddArgs("values", LogicalType::ANY);
	routed.projection_pushdown = true;
	routed.pushdown_complex_filter = UserCallPushdown;
	routed.get_partition_data = UserCallPartition;
	loader.RegisterFunction(routed);
	ScalarFunction scalar(Identifier(SCALAR_NAME), {LogicalType::VARCHAR}, LogicalType::ANY, UserCallScalarFunction,
	                      UserCallScalarBind, nullptr, UserCallScalarInit);
	scalar.GetSignature().AddArgs("values", LogicalType::ANY); // the values of the expression's $1, $2, ...
	scalar.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	scalar.SetVolatile(); // never folded on the caller's connection: each row is the user's call
	scalar.SetFallible();
	loader.RegisterFunction(scalar);
}

} // namespace acl
} // namespace duckdb
