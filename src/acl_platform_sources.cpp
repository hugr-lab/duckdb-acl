//===----------------------------------------------------------------------===//
// acl_platform_sources.cpp — spec 118.3: the physical tree under `platform.attached`
//
// An administrator sees the node's physical sources as METADATA: `platform.attached.<alias>.<schema>`
// schemas holding the source's tables and views (names, column types, comments - never a view's SQL, a
// column default, a row). Who sees what: passthrough, policy and the cluster bundle every source; a
// catalog admin only the sources granted to it (`GRANT SOURCE <alias>[.<schema>] TO ROLE r`, kind
// `source` in platform_grants) - and it may build only over those (AuthorizeSources, acl_platform.cpp).
// One attached catalog is read at a time, through its own schema set - never duckdb_tables() /
// duckdb_columns(), which walk every database.
//===----------------------------------------------------------------------===//

#include "acl_platform.hpp"
#include "acl_door_common.hpp"
#include "acl_interrupt.hpp"
#include "acl_listing_run.hpp"
#include "acl_name_path.hpp"
#include "acl_policy_catalog.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/view_catalog_entry.hpp"
#include "duckdb/catalog/entry_lookup_info.hpp"
#include "duckdb/parser/constraints/not_null_constraint.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/types/column/column_data_collection.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/catalog/catalog_entry_retriever.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <map>
#include <mutex>
#include <set>

namespace duckdb {
namespace acl {

unique_ptr<ReadyListing> ListingPool::Take(DatabaseInstance &db, const string &sql) {
	{
		std::lock_guard<std::mutex> guard(lock);
		for (auto it = ready.begin(); it != ready.end(); ++it) {
			if ((*it)->sql == sql) {
				auto found = std::move(*it);
				ready.erase(it);
				return found;
			}
		}
	}
	auto made = make_uniq<ReadyListing>();
	made->sql = sql;
	made->con = make_uniq<Connection>(db);
	made->run = made->con->context->registered_state->GetOrCreate<ListingRun>(ListingRun::KEY);
	made->statement = made->con->Prepare(sql);
	if (made->statement->HasError()) {
		made->statement->GetErrorObject().Throw();
	}
	return made;
}

void ListingPool::Give(unique_ptr<ReadyListing> listing, idx_t most, int64_t idle_ms) {
	std::list<unique_ptr<ReadyListing>> closed; // outside the lock
	std::lock_guard<std::mutex> guard(lock);
	auto now = SteadyMs();
	listing->used_ms = now;
	ready.push_front(std::move(listing));
	while (ready.size() > most || (!ready.empty() && idle_ms > 0 && now - ready.back()->used_ms > idle_ms)) {
		closed.splice(closed.begin(), ready, std::prev(ready.end()));
	}
}

void ListingPool::Shape(DatabaseInstance &db, const string &surface, const std::function<string()> &sql,
                        vector<Identifier> &names, vector<LogicalType> &types) {
	{
		std::lock_guard<std::mutex> guard(lock);
		auto found = shapes.find(surface);
		if (found != shapes.end()) {
			names = found->second.first;
			types = found->second.second;
			return;
		}
	}
	auto listing = Take(db, sql());
	names = listing->statement->GetNames();
	types = listing->statement->GetTypes();
	std::lock_guard<std::mutex> guard(lock);
	shapes.emplace(surface, std::make_pair(names, types));
}

shared_ptr<ListingPool> PolicyStore::Listings() {
	std::lock_guard<std::mutex> guard(listings_lock);
	auto pool = listings.lock();
	if (!pool) {
		pool = make_shared_ptr<ListingPool>();
		listings = pool;
	}
	return pool;
}

namespace {

//! The databases whose metadata the tree may show: not the system / temp ones, not the policy store's
//! database, not a secrets service
vector<shared_ptr<AttachedDatabase>> SourceDatabases(ClientContext &context, PolicyStore &store) {
	vector<shared_ptr<AttachedDatabase>> out;
	for (auto &db : DatabaseManager::Get(context).GetDatabases(context)) {
		if (db->IsSystem() || db->IsTemporary() || db->GetVisibility() == AttachVisibility::HIDDEN) {
			continue; // a hidden database is another catalog's internals (ducklake's metadata), never a source
		}
		auto name = db->GetName().GetIdentifierName();
		if (store.catalog && (StringUtil::CIEquals(name, store.catalog->db_name) || store.IsWorkingCopy(name))) {
			continue; // the policy, or what a load holds of it (spec 264)
		}
		if (StringUtil::CIEquals(db->GetCatalog().GetCatalogType(), "tresor")) {
			continue;
		}
		out.push_back(db);
	}
	return out;
}

//! A source key `alias[.schema]` as (alias, schema-or-empty)
std::pair<string, string> SplitSource(const string &key) {
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(key, path, error) || path.Parts().empty() || path.Parts().size() > 2) {
		return {key, string()};
	}
	return {path.Parts()[0], path.Parts().size() > 1 ? path.Parts()[1] : string()};
}

//! Whether (alias, first schema part) is inside one of `sources` (none listed = every source)
bool InSources(const vector<string> *sources, const string &alias, const string &schema) {
	if (!sources) {
		return true;
	}
	for (auto &source : *sources) {
		auto parts = SplitSource(source);
		if (StringUtil::CIEquals(parts.first, alias) &&
		    (parts.second.empty() || StringUtil::CIEquals(parts.second, schema))) {
			return true;
		}
	}
	return false;
}

bool NamesDatabase(const vector<string> &sources, const string &alias) {
	for (auto &source : sources) {
		if (StringUtil::CIEquals(SplitSource(source).first, alias)) {
			return true;
		}
	}
	return false;
}

//! spec 136: the class of a source that is not attached at all (an object over a detached source, or over one attached
//! on another group's nodes only)
constexpr const char *NOT_ATTACHED = "not attached";

//! spec 136: what the physical readers of ONE statement learned of each source, so a source is read once - by
//! whichever reader runs first (acl_physical_tables / _columns / _unread, acl_platform_attached[_columns]) - and a
//! source that is down costs its timeout once, not once per inlined subquery. A failure is kept as its exception's
//! class, never its text. Cleared at each query's start and end: nothing learned outlives the statement.
struct PhysicalReadCache : ClientContextState {
	static constexpr const char *KEY = "acl_physical_read_cache";
	struct Failure {
		string database; // as the node spells it, else as the key does (a database not attached)
		string schema;
		string error_class;
	};
	//! held across a reader's whole init: duckdb initializes a plan's sources in parallel
	std::mutex lock;
	std::map<string, Failure> failed; // `<db>.<schema>` lowered
	//! a database whose first read failed before it answered anything in the statement: a server down, a login
	//! refused, a detached source fail every schema alike - its other schemas are not tried (review 136)
	std::map<string, Failure> failed_database; // `<db>` lowered
	std::set<string> answered;                 // `<db>` lowered: answered a read in the statement
	std::set<string> read;                     // the keys read whole, lowered
	void Clear() {
		std::lock_guard<std::mutex> guard(lock);
		failed.clear();
		failed_database.clear();
		answered.clear();
		read.clear();
	}
	void QueryBegin(ClientContext &) override {
		Clear();
	}
	void QueryEnd(ClientContext &) override {
		Clear();
	}
};

//! spec 249: a prepared listing's readers share what the asking statement's learned of the sources
shared_ptr<PhysicalReadCache> ReadCacheOf(ClientContext &context) {
	auto run = context.registered_state->Get<ListingRun>(ListingRun::KEY);
	if (run && run->reads) {
		return shared_ptr_cast<ClientContextState, PhysicalReadCache>(run->reads);
	}
	return context.registered_state->GetOrCreate<PhysicalReadCache>(PhysicalReadCache::KEY);
}

//! spec 249: a listing's producer bound without roles is a prepared listing's: who it runs for and what is asked about
//! are the run's. Without a run it answers nobody
void OfRun(ClientContext &context, bool of_run, vector<string> &roles, ListingScope &scope) {
	if (!of_run) {
		return;
	}
	auto run = context.registered_state->Get<ListingRun>(ListingRun::KEY);
	if (!run) {
		throw BinderException("acl: a listing's producer names no roles");
	}
	roles = run->roles;
	scope = run->scope;
}

//! A source's failure as a reader keeps it: the exception's class, never its message (a source's text can name a
//! host, a login, a path). False = not a source's failure, the caller rethrows: the statement's own end (an
//! interrupt) or what duckdb ends the instance on (FATAL and the like, INTERNAL)
bool SourceFailureClass(ClientContext &context, const std::exception &ex, string &error_class) {
	auto type = ExceptionType::INVALID;
	try {
		type = ErrorData(ex).Type();
	} catch (std::exception &) { // NOLINT: a message that only looks like serialized error data is no known class
	}
	if (type == ExceptionType::INTERRUPT || type == ExceptionType::INTERNAL || Exception::InvalidatesDatabase(type) ||
	    context.IsInterrupted()) {
		return false;
	}
	error_class = Exception::ExceptionTypeToString(type);
	return true;
}

struct SourcesInfo : TableFunctionInfo {
	explicit SourcesInfo(shared_ptr<PolicyStore> store_p, bool columns_p)
	    : store(std::move(store_p)), columns(columns_p) {
	}
	shared_ptr<PolicyStore> store;
	bool columns;
};

struct SourcesBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	bool columns = false;
	bool all = true;
	vector<string> sources;
};

struct SourcesState : GlobalTableFunctionState {
	vector<vector<Value>> rows;
	shared_ptr<const vector<vector<Value>>> kept; // rows a cache holds (read in place of `rows`)
	idx_t next = 0;
};

//! spec 236: a physical reader's rows - the columns the plan asks for alone, in a collection of duckdb's buffer pool
//! (counted against memory_limit, spilled past it). A listing of 14,000 tables reads 350,000 columns: held as Values,
//! outside the pool, they took gigabytes a statement, and the node's limit ended the node. Since spec 260 a row is
//! written into the chunk's vectors as it is read, no Value made for it.
//! A key's rows count when the key is read whole (Keep): a source that fails midway leaves none of them (Drop)
struct PhysicalState : GlobalTableFunctionState {
	PhysicalState(ClientContext &context_p, vector<column_t> column_ids_p, const vector<LogicalType> &types_p)
	    : context(context_p), column_ids(std::move(column_ids_p)), types(types_p), collection(context_p, types_p) {
		chunk.Initialize(context, types);
	}
	//! the next row of the chunk, its columns all to be written (an earlier row's NULL may be left there)
	idx_t NewRow() {
		if (count == STANDARD_VECTOR_SIZE) {
			Spill();
		}
		return count++;
	}
	void Text(idx_t column, idx_t row, const string &value) {
		auto &vector = chunk.data[column];
		FlatVector::ValidityMutable(vector).SetValid(row);
		FlatVector::GetDataMutable<string_t>(vector)[row] = StringVector::AddString(vector, value);
	}
	template <class T>
	void Number(idx_t column, idx_t row, T value) {
		auto &vector = chunk.data[column];
		FlatVector::ValidityMutable(vector).SetValid(row);
		FlatVector::GetDataMutable<T>(vector)[row] = value;
	}
	void Null(idx_t column, idx_t row) {
		FlatVector::SetNull(chunk.data[column], row, true);
	}
	void Any(idx_t column, idx_t row, const Value &value) {
		auto &vector = chunk.data[column];
		if (!value.IsNull()) {
			FlatVector::ValidityMutable(vector).SetValid(row);
		}
		vector.SetValue(row, value);
	}
	//! a whole row's values, of which the asked ones are written
	void Row(const vector<Value> &whole) {
		auto row = NewRow();
		for (idx_t c = 0; c < column_ids.size(); c++) {
			auto id = column_ids[c];
			Any(c, row, id < whole.size() ? whole[id] : Value(types[c]));
		}
	}
	//! the key is read whole: its rows are the answer's
	void Keep() {
		if (spilled) {
			collection.Combine(*spilled);
			spilled.reset();
		}
		kept = count;
	}
	//! the key's reading failed: its rows are none
	void Drop() {
		spilled.reset();
		count = kept;
	}
	//! after the last key
	void Finish() {
		Keep();
		Append(collection, 0, count);
		collection.InitializeScan(scan);
	}

	//! the rows themselves could not be held (memory_limit): the statement's failure, never the source's - left to be
	//! one, the source was "not read" and its listing silently empty
	bool Failed() const {
		return failed;
	}

	ColumnDataCollection &Collection() {
		return collection;
	}
	ColumnDataScanState scan;

private:
	//! a full chunk in the middle of a key: the rows before it are the answer's, the key's own wait aside
	void Spill() {
		failed = true; // until it is through
		Append(collection, 0, kept);
		if (!spilled) {
			spilled = make_uniq<ColumnDataCollection>(context, types);
		}
		Append(*spilled, kept, count);
		chunk.Reset();
		count = 0;
		kept = 0;
		failed = false;
	}
	void Append(ColumnDataCollection &to, idx_t from, idx_t until) {
		if (from == until) {
			return;
		}
		chunk.SetChildCardinality(count);
		if (from == 0 && until == count) {
			to.Append(chunk);
			return;
		}
		SelectionVector rows(until - from);
		for (idx_t row = from; row < until; row++) {
			rows.set_index(row - from, row);
		}
		DataChunk part;
		part.InitializeEmpty(types);
		part.Slice(chunk, rows, until - from);
		to.Append(part);
	}

	ClientContext &context;
	vector<column_t> column_ids;
	vector<LogicalType> types;
	ColumnDataCollection collection;
	unique_ptr<ColumnDataCollection> spilled; // the rows of the key being read that no longer fit the chunk
	DataChunk chunk;
	idx_t count = 0;
	idx_t kept = 0; // of the chunk's rows, those of the keys read whole
	bool failed = false;
};

unique_ptr<FunctionData> SourcesBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                       vector<Identifier> &names) {
	auto &info = input.info->Cast<SourcesInfo>();
	auto bind = make_uniq<SourcesBind>();
	bind->store = info.store;
	bind->columns = info.columns;
	if (!input.inputs.empty() && !input.inputs[0].IsNull()) {
		bind->all = false;
		for (auto &value : ListValue::GetChildren(input.inputs[0])) {
			if (!value.IsNull()) {
				bind->sources.push_back(value.ToString());
			}
		}
	}
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		types.push_back(type);
	};
	column("path", LogicalType::VARCHAR); // the schema's key under platform: attached.<alias>.<schema…>
	if (info.columns) {
		column("vname", LogicalType::VARCHAR);
		column("pos", LogicalType::BIGINT);
		column("name", LogicalType::VARCHAR);
		column("type", LogicalType::VARCHAR);
	} else {
		column("vname", LogicalType::VARCHAR); // NULL: the schema itself (an empty schema is a node too)
		column("comment", LogicalType::VARCHAR);
		column("type", LogicalType::VARCHAR);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> SourcesInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<SourcesBind>();
	auto state = make_uniq<SourcesState>();
	auto *only = bind.all ? nullptr : &bind.sources;
	auto cache = ReadCacheOf(context);
	std::lock_guard<std::mutex> guard(cache->lock);
	// spec 136: the source stays a node of the tree, and says why it is empty - the class only
	auto unread_node = [&](const string &alias, const string &error_class) {
		if (!bind.columns) {
			state->rows.push_back({Value(NamePath({"attached", alias}).ToKey()), Value(LogicalType::VARCHAR),
			                       Value(UnreadSourceMark(alias, error_class)), Value("SCHEMA")});
		}
	};
	for (auto &db : SourceDatabases(context, *bind.store)) {
		auto alias = db->GetName().GetIdentifierName();
		if (only && !NamesDatabase(*only, alias)) {
			continue; // no grant names this database: its catalog is not even read
		}
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		auto db_key = StringUtil::Lower(alias);
		auto known = cache->failed_database.find(db_key);
		if (known != cache->failed_database.end()) {
			unread_node(alias, known->second.error_class); // this statement met its failure already
			continue;
		}
		// one source that cannot answer (a postgres down, a ducklake whose metadata went away) drops out of
		// the tree - its rows are rolled back - never the whole listing every admin's console reads
		auto mark = state->rows.size();
		try {
			for (auto &schema_ref : db->GetCatalog().GetSchemas(context)) {
				auto &schema = schema_ref.get();
				vector<string> parts {"attached", alias};
				for (auto &part : schema.GetSchemaPath()) {
					parts.push_back(part.GetIdentifierName());
				}
				if (parts.size() < 3 || !InSources(only, alias, parts[2])) {
					continue;
				}
				auto path = NamePath(parts).ToKey();
				if (!bind.columns) {
					state->rows.push_back(
					    {Value(path), Value(LogicalType::VARCHAR), Value(LogicalType::VARCHAR), Value("SCHEMA")});
				}
				schema.Scan(context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
					auto name = Value(entry.name.GetIdentifierName());
					auto comment =
					    entry.comment.IsNull() ? Value(LogicalType::VARCHAR) : Value(entry.comment.ToString());
					if (entry.type == CatalogType::TABLE_ENTRY) {
						auto &table = entry.Cast<TableCatalogEntry>();
						if (!bind.columns) {
							state->rows.push_back({Value(path), name, comment, Value("BASE TABLE")});
							return;
						}
						int64_t pos = 0;
						for (auto &col : table.GetColumns().Logical()) {
							state->rows.push_back({Value(path), name, Value::BIGINT(++pos),
							                       Value(col.Name().GetIdentifierName()),
							                       Value(col.Type().ToString())});
						}
					} else if (entry.type == CatalogType::VIEW_ENTRY) {
						auto &view = entry.Cast<ViewCatalogEntry>();
						if (!bind.columns) {
							state->rows.push_back({Value(path), name, comment, Value("VIEW")});
							return;
						}
						try {
							view.BindView(context);
						} catch (std::exception &) { // NOLINT: an unbound view lists no columns
						}
						auto info = view.GetColumnInfo();
						if (!info) {
							return;
						}
						for (idx_t i = 0; i < info->names.size() && i < info->types.size(); i++) {
							state->rows.push_back({Value(path), name, Value::BIGINT(NumericCast<int64_t>(i + 1)),
							                       Value(info->names[i].GetIdentifierName()),
							                       Value(info->types[i].ToString())});
						}
					}
				});
			}
			cache->answered.insert(db_key);
		} catch (std::exception &ex) { // NOLINT: the source is left out, the rest of the tree stands
			string error_class;
			if (!SourceFailureClass(context, ex, error_class)) {
				throw;
			}
			state->rows.resize(mark);
			if (!cache->answered.count(db_key)) {
				cache->failed_database[db_key] = PhysicalReadCache::Failure {alias, string(), error_class};
			}
			bind.store->AuditSourceUnreadable(alias, error_class);
			unread_node(alias, error_class);
		}
	}
	return std::move(state);
}

void SourcesScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<SourcesState>();
	auto &rows = state.kept ? *state.kept : state.rows;
	idx_t count = 0;
	while (state.next < rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = rows[state.next++];
		for (idx_t c = 0; c < row.size(); c++) {
			output.data[c].SetValue(count, row[c]);
		}
		count++;
	}
	output.SetChildCardinality(count);
}

//! spec 224 B: whether the tables listing lists each relation over three physical parts by its physical row - looked up
//! as acl_physical_tables looks such a key up, in the statement's own transaction and through its PhysicalReadCache:
//! the database, the schema and the object found and spelled as stored (the listing joins on the parts exactly); a
//! source that cannot answer, or a database not attached, lists the object (marked unread) and is kept failed for the
//! statement's readers, so they skip it as the probe found it; a hidden database lists nothing
vector<bool> ProbeListedRelations(ClientContext &context, PolicyStore &store,
                                  const vector<std::reference_wrapper<const vector<string>>> &batch) {
	vector<bool> out(batch.size(), false);
	auto &manager = DatabaseManager::Get(context);
	auto cache = ReadCacheOf(context);
	std::lock_guard<std::mutex> guard(cache->lock);
	for (idx_t i = 0; i < batch.size(); i++) {
		auto &parts = batch[i].get();
		if (parts.size() != 3) {
			continue;
		}
		auto group = StringUtil::Lower(NamePath({parts[0], parts[1]}).ToKey());
		auto db_key = StringUtil::Lower(parts[0]);
		if (cache->failed.count(group)) {
			out[i] = true;
			continue;
		}
		auto known = cache->failed_database.find(db_key);
		if (known != cache->failed_database.end()) {
			cache->failed[group] =
			    PhysicalReadCache::Failure {known->second.database, parts[1], known->second.error_class};
			out[i] = true;
			continue;
		}
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		string db_name = parts[0];
		auto fail = [&](const string &error_class) {
			cache->failed[group] = PhysicalReadCache::Failure {db_name, parts[1], error_class};
			if (!cache->answered.count(db_key)) {
				cache->failed_database[db_key] = PhysicalReadCache::Failure {db_name, string(), error_class};
			}
			if (error_class != NOT_ATTACHED) {
				store.AuditSourceUnreadable(db_name, error_class);
			}
			out[i] = true;
		};
		try {
			auto db = manager.GetDatabase(context, Identifier(parts[0]));
			if (!db) {
				fail(NOT_ATTACHED);
				continue;
			}
			if (db->GetVisibility() == AttachVisibility::HIDDEN) {
				continue;
			}
			db_name = db->GetName().GetIdentifierName();
			auto entry = db->GetCatalog().GetEntry(context, CatalogType::TABLE_ENTRY, Identifier(parts[1]),
			                                       Identifier(parts[2]), OnEntryNotFound::RETURN_NULL);
			cache->answered.insert(db_key);
			out[i] = entry && db_name == parts[0] && entry->ParentSchema().name.GetIdentifierName() == parts[1] &&
			         entry->name.GetIdentifierName() == parts[2];
		} catch (std::exception &ex) { // NOLINT: a source that cannot answer is listed by the reader, marked
			string error_class;
			if (!SourceFailureClass(context, ex, error_class)) {
				throw;
			}
			fail(error_class);
		}
	}
	return out;
}

//! spec 224 B: the pages the listings of ONE statement ask for, each walked once - by whichever producer runs first -
//! so every producer of the statement narrows by the same names. Cleared at each query's start and end: a prepared
//! statement's next execution walks again, at the version and in the transaction it runs in
struct ListingPageCache : ClientContextState {
	static constexpr const char *KEY = "acl_listing_page_cache";
	struct Page {
		bool walked = false;
		vector<string> tables;  // the scope's tables: the names lowered, '' for an empty page
		vector<string> schemas; // spec 224 C: the schemas the names sit in, lowered (none for an empty page)
	};
	std::mutex lock;
	std::map<string, Page> pages;
	void QueryBegin(ClientContext &) override {
		std::lock_guard<std::mutex> guard(lock);
		pages.clear();
	}
	void QueryEnd(ClientContext &) override {
		std::lock_guard<std::mutex> guard(lock);
		pages.clear();
	}
};

//! spec 224 B: a producer's scope narrowed to the page its listing asks for (`arg`, ListingPageArg's literal) - the
//! page's names as its tables, the schemas they sit in as its schemas (spec 224 C: a scope that names all three finds
//! its relations by name); a page that cannot be walked (a live alias in its scope, more names than a page holds)
//! narrows nothing more: the catalog and schema, the whole listing's
void ResolveListingPage(ClientContext &context, PolicyStore &store, const Value &arg, ListingScope &scope) {
	ListingPage page;
	vector<string> roles;
	if (!store.catalog || !acl_detail::CatalogBackend::ListingPageFromArg(arg, page, roles)) {
		throw BinderException("acl: a listing's page is (catalog, schema, bound, comparison, prefix, count, roles...)");
	}
	// the request as a key: each item length-prefixed (a value may hold any byte), NULL apart
	string key;
	for (auto &item : ListValue::GetChildren(arg)) {
		key += item.IsNull() ? string("N;") : std::to_string(item.ToString().size()) + ":" + item.ToString() + ";";
	}
	auto cache = context.registered_state->GetOrCreate<ListingPageCache>(ListingPageCache::KEY);
	// held across the walk: the producers of one statement initialize in parallel, and all of them take one walk's
	// names (the probe takes the statement's read cache under it - a reader resolves its page before holding that)
	std::lock_guard<std::mutex> guard(cache->lock);
	auto found = cache->pages.find(key);
	if (found == cache->pages.end()) {
		// the store's version now, as a listing's build reads it (MetadataListingSql, CallableFunctions): a prepared
		// statement runs without a rewrite, and its page is walked where the listing's producers and facts read
		if (!store.catalog->FunctionMode()) {
			store.catalog->Recheck();
		}
		store.catalog->EnsureFresh();
		ListingPageCache::Page resolved;
		vector<string> names, schemas;
		PhysicalProbe probe = [&](const vector<std::reference_wrapper<const vector<string>>> &batch) {
			return ProbeListedRelations(context, store, batch);
		};
		resolved.walked = store.catalog->ListingPageNames(roles, page, probe, names, schemas);
		if (resolved.walked) {
			std::set<string> tables, page_schemas;
			for (auto &name : names) {
				tables.insert(StringUtil::Lower(name));
			}
			if (tables.empty()) {
				tables.insert(string()); // a part is never empty: no relation is named so
			}
			for (auto &schema : schemas) {
				page_schemas.insert(StringUtil::Lower(schema));
			}
			resolved.tables.assign(tables.begin(), tables.end());
			resolved.schemas.assign(page_schemas.begin(), page_schemas.end());
		}
		found = cache->pages.emplace(key, std::move(resolved)).first;
	}
	auto &resolved = found->second;
	if (resolved.walked) {
		scope.tables = resolved.tables;
		if (!resolved.schemas.empty()) {
			scope.schemas = resolved.schemas;
		}
	}
}

//! acl_physical_tables(keys) / acl_physical_columns(keys) (spec 119): duckdb_tables / duckdb_views /
//! duckdb_columns' rows - only of the named physical schemas (`<db>.<schema>`) and objects
//! (`<db>.<schema>.<object>`), each read directly: a listing reads the sources it answers about, never a
//! walk of every attached database. A key that does not resolve answers nothing; a source that fails is
//! left out, never the listing failed - and (spec 136) acl_physical_unread(keys) says which failed.
//! acl_physical_schemas(keys) (spec 143): the named schemas' tags - the schema looked up, its tables never
//! scanned.
enum class PhysicalKind : uint8_t { TABLES, COLUMNS, UNREAD, SCHEMAS };

struct PhysicalBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	vector<string> keys;
	bool columns = false;
	bool unread = false;
	bool schemas = false;
	//! a listing's reader (spec 224 A): its keys are `part` of `scope` for `roles`, resolved when it runs
	bool listing = false;
	vector<string> roles;
	bool of_run = false; // spec 249: a prepared listing's
	Value page;          // spec 224 B: a level statement's page - the keys are its names'
	ListingScope scope;
	string part;
	//! spec 243: the columns of views, or of tables, alone (a part's `/views`, `/tables`)
	enum class Only : uint8_t { ALL, VIEWS, TABLES };
	Only only = Only::ALL;
	vector<LogicalType> types; // spec 236: every column's, whichever the plan reads
};

//! a listing's reader's keys of `part` for `scope` (spec 224 A), of the catalogs `roles` hold (spec 249) and of what
//! they see there (spec 260)
vector<string> ListingPartKeys(PolicyStore &store, const vector<string> &roles, const ListingScope &scope,
                               const string &part) {
	auto keys = store.catalog->ListingSourceKeys(roles, scope);
	if (part == "sources") {
		return keys->sources;
	}
	if (part == "aliases") {
		return keys->aliases;
	}
	if (part == "declared") {
		return keys->declared;
	}
	throw BinderException("acl: a listing's reader part is sources, aliases or declared");
}

struct PhysicalInfo : TableFunctionInfo {
	PhysicalInfo(shared_ptr<PolicyStore> store_p, PhysicalKind kind_p) : store(std::move(store_p)), kind(kind_p) {
	}
	shared_ptr<PolicyStore> store;
	PhysicalKind kind;
};

unique_ptr<FunctionData> PhysicalBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                        vector<Identifier> &names) {
	auto bind = make_uniq<PhysicalBind>();
	auto &info = input.info->Cast<PhysicalInfo>();
	bind->store = info.store;
	bind->columns = info.kind == PhysicalKind::COLUMNS;
	bind->unread = info.kind == PhysicalKind::UNREAD;
	bind->schemas = info.kind == PhysicalKind::SCHEMAS;
	if (input.inputs.size() == 5 || input.inputs.size() == 6) {
		// spec 224 A: a listing's reader names the scope and its part - the keys are the backend's, kept per version
		// and scope, never literals of the listing's SQL
		ListingScope scope;
		auto list = [&](idx_t at, vector<string> &out) {
			if (!input.inputs[at].IsNull()) {
				for (auto &value : ListValue::GetChildren(input.inputs[at])) {
					if (!value.IsNull()) {
						out.push_back(value.ToString());
					}
				}
			}
		};
		list(0, scope.catalogs);
		list(1, scope.schemas);
		list(2, scope.tables);
		auto part = input.inputs[3].IsNull() ? string() : input.inputs[3].ToString();
		auto kind = part.find('/');
		if (kind != string::npos) {
			auto only = part.substr(kind);
			if (!bind->columns || (only != "/views" && only != "/tables")) {
				throw BinderException("acl: a listing's reader kind is /views or /tables, of the columns");
			}
			bind->only = only == "/views" ? PhysicalBind::Only::VIEWS : PhysicalBind::Only::TABLES;
			part.resize(kind);
		}
		if (!info.store->catalog) {
			throw BinderException("acl: a listing's reader needs the policy catalog");
		}
		if (part != "sources" && part != "aliases" && part != "declared") {
			throw BinderException("acl: a listing's reader part is sources, aliases or declared");
		}
		// spec 249: the keys are of the catalogs the roles hold, taken when the reader runs - a prepared statement's
		// next execution is not bound again, and a catalog granted meanwhile is listed
		list(4, bind->roles);
		bind->of_run = input.inputs[4].IsNull();
		bind->listing = true;
		bind->scope = std::move(scope);
		bind->part = part;
		if (input.inputs.size() == 6) {
			bind->page = input.inputs[5]; // spec 224 B: a level statement's page, walked when the reader runs
		}
	} else if (!input.inputs.empty() && !input.inputs[0].IsNull()) {
		for (auto &value : ListValue::GetChildren(input.inputs[0])) {
			if (!value.IsNull()) {
				bind->keys.push_back(value.ToString());
			}
		}
	}
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		types.push_back(type);
	};
	column("database_name", LogicalType::VARCHAR);
	column("schema_name", LogicalType::VARCHAR);
	if (bind->unread) {
		column("error_class", LogicalType::VARCHAR);
		bind->types = types;
		return std::move(bind);
	}
	if (bind->schemas) {
		column("tags", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
		bind->types = types;
		return std::move(bind);
	}
	column("table_name", LogicalType::VARCHAR);
	if (bind->columns) {
		column("column_name", LogicalType::VARCHAR);
		column("column_index", LogicalType::INTEGER);
		column("column_default", LogicalType::VARCHAR);
		column("is_nullable", LogicalType::BOOLEAN);
		column("data_type", LogicalType::VARCHAR);
		column("character_maximum_length", LogicalType::INTEGER);
		column("numeric_precision", LogicalType::INTEGER);
		column("numeric_precision_radix", LogicalType::INTEGER);
		column("numeric_scale", LogicalType::INTEGER);
		column("is_generated", LogicalType::BOOLEAN);
		column("generation_expression", LogicalType::VARCHAR);
		column("comment", LogicalType::VARCHAR);
	} else {
		column("is_view", LogicalType::BOOLEAN);
		column("temporary", LogicalType::BOOLEAN);
		column("comment", LogicalType::VARCHAR);
	}
	// spec 143: the source's tags (a source's extension sets them; duckdb_tables / duckdb_columns list them)
	column("tags", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	bind->types = types;
	return std::move(bind);
}

//! duckdb_columns' numeric facts of a type
void NumericFacts(const LogicalType &type, Value &precision, Value &radix, Value &scale) {
	int32_t bits = 0;
	switch (type.id()) {
	case LogicalTypeId::DECIMAL:
		precision = Value::INTEGER(DecimalType::GetWidth(type));
		scale = Value::INTEGER(DecimalType::GetScale(type));
		radix = Value::INTEGER(10);
		return;
	case LogicalTypeId::HUGEINT:
		bits = 128;
		break;
	case LogicalTypeId::BIGINT:
		bits = 64;
		break;
	case LogicalTypeId::INTEGER:
		bits = 32;
		break;
	case LogicalTypeId::SMALLINT:
		bits = 16;
		break;
	case LogicalTypeId::TINYINT:
		bits = 8;
		break;
	case LogicalTypeId::FLOAT:
		bits = 24;
		break;
	case LogicalTypeId::DOUBLE:
		bits = 53;
		break;
	default:
		precision = Value(LogicalType::INTEGER);
		scale = Value(LogicalType::INTEGER);
		radix = Value(LogicalType::INTEGER);
		return;
	}
	precision = Value::INTEGER(bits);
	scale = Value::INTEGER(0);
	radix = Value::INTEGER(2);
}

//! an object's rows, or its columns' - each row holds the columns the plan asks for (`ids`), in its order: a value
//! nobody reads is never made (spec 243)
void PhysicalRows(ClientContext &context, const PhysicalBind &bind, const vector<column_t> &ids, PhysicalState &state,
                  const string &db_name, const string &schema_name, CatalogEntry &entry) {
	auto text = [](const Value &value) {
		return value.IsNull() ? Value(LogicalType::VARCHAR) : Value(value.ToString());
	};
	bool is_view = entry.type == CatalogType::VIEW_ENTRY;
	auto &table = entry.name.GetIdentifierName();
	if (!bind.columns) {
		state.Row({Value(db_name), Value(schema_name), Value(table), Value::BOOLEAN(is_view),
		           Value::BOOLEAN(entry.temporary), text(entry.comment), Value::MAP(entry.tags)});
		return;
	}
	if (bind.only != PhysicalBind::Only::ALL && is_view != (bind.only == PhysicalBind::Only::VIEWS)) {
		return;
	}
	const auto no_tags = Value::MAP(InsertionOrderPreservingMap<string>());
	auto push = [&](const string &column, int32_t index, const Value &column_default, bool nullable,
	                const LogicalType &type, bool generated, const Value &generation, const Value &column_comment,
	                const InsertionOrderPreservingMap<string> &tags) {
		auto row = state.NewRow();
		for (idx_t c = 0; c < ids.size(); c++) {
			switch (ids[c]) { // the columns as PhysicalBindFn names them
			case 0:
				state.Text(c, row, db_name);
				break;
			case 1:
				state.Text(c, row, schema_name);
				break;
			case 2:
				state.Text(c, row, table);
				break;
			case 3:
				state.Text(c, row, column);
				break;
			case 4:
				state.Number<int32_t>(c, row, index);
				break;
			case 5:
				state.Any(c, row, column_default);
				break;
			case 6:
				state.Number<bool>(c, row, nullable);
				break;
			case 7:
				if (type.id() == LogicalTypeId::INVALID) {
					state.Null(c, row);
				} else {
					state.Text(c, row, type.ToString());
				}
				break;
			case 9:
			case 10:
			case 11: {
				Value precision, radix, scale;
				NumericFacts(type, precision, radix, scale);
				state.Any(c, row, ids[c] == 9 ? precision : ids[c] == 10 ? radix : scale);
				break;
			}
			case 12:
				state.Number<bool>(c, row, generated);
				break;
			case 13:
				state.Any(c, row, generation);
				break;
			case 14:
				state.Any(c, row, text(column_comment));
				break;
			case 15:
				state.Any(c, row, tags.empty() ? no_tags : Value::MAP(tags));
				break;
			default: // the maximum length duckdb never says, or a column nobody reads
				state.Null(c, row);
				break;
			}
		}
	};
	if (!is_view) {
		auto &table_entry = entry.Cast<TableCatalogEntry>();
		std::set<idx_t> not_null;
		for (auto &constraint : table_entry.GetConstraints()) {
			if (constraint->type == ConstraintType::NOT_NULL) {
				not_null.insert(constraint->Cast<NotNullConstraint>().index.index);
			}
		}
		auto &columns = table_entry.GetColumns();
		for (idx_t i = 0; i < columns.LogicalColumnCount(); i++) {
			auto &col = columns.GetColumn(LogicalIndex(i));
			Value column_default(LogicalType::VARCHAR), generation(LogicalType::VARCHAR);
			if (col.Generated()) {
				column_default = Value(col.GeneratedExpression().ToString());
				generation = column_default;
			} else if (col.HasDefaultValue()) {
				column_default = Value(col.DefaultValue().ToString());
			}
			push(col.Name().GetIdentifierName(), NumericCast<int32_t>(i + 1), column_default, !not_null.count(i),
			     col.Type(), col.Generated(), generation, col.Comment(), col.Tags());
		}
		return;
	}
	auto &view = entry.Cast<ViewCatalogEntry>();
	try {
		view.BindView(context);
	} catch (std::exception &) { // NOLINT: an unbound view answers no columns
	}
	auto info = view.GetColumnInfo();
	for (idx_t i = 0; info && i < info->names.size() && i < info->types.size(); i++) {
		push(info->names[i].GetIdentifierName(), NumericCast<int32_t>(i + 1), Value(LogicalType::VARCHAR), true,
		     info->types[i], false, Value(LogicalType::VARCHAR), view.GetColumnComment(i),
		     InsertionOrderPreservingMap<string>());
	}
}

unique_ptr<GlobalTableFunctionState> PhysicalInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PhysicalBind>();
	vector<LogicalType> read;
	for (auto id : input.column_ids) {
		// a statement that reads no column (a count) asks for the row id or for none: a BIGINT nobody reads
		read.push_back(id < bind.types.size() ? bind.types[id] : LogicalType(LogicalType::BIGINT));
	}
	auto state = make_uniq<PhysicalState>(context, input.column_ids, read);
	// spec 224 B: a page's keys, resolved here - before this statement's read cache is held, which the page's probe
	// takes
	vector<string> listing_keys;
	if (bind.listing) {
		auto scope = bind.scope;
		auto roles = bind.roles;
		OfRun(context, bind.of_run, roles, scope);
		if (!bind.page.IsNull()) {
			ResolveListingPage(context, *bind.store, bind.page, scope);
		}
		listing_keys = ListingPartKeys(*bind.store, roles, scope, bind.part);
	}
	auto &keys = bind.listing ? listing_keys : bind.keys;
	auto &manager = DatabaseManager::Get(context);
	auto cache = ReadCacheOf(context);
	std::lock_guard<std::mutex> guard(cache->lock);
	std::set<string> seen;
	// review 119: an object reached by two keys (a relation's table inside an aliased schema) is one row
	std::set<string> emitted;
	auto once = [&](const string &db_name, const string &schema_name, CatalogEntry &entry) {
		return emitted
		    .insert(StringUtil::Lower(NamePath({db_name, schema_name, entry.name.GetIdentifierName()}).ToKey()))
		    .second;
	};
	for (auto &key : keys) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(key, path, error) || path.Parts().size() < 2 || path.Parts().size() > 3 ||
		    (bind.schemas && path.Parts().size() != 2) || !seen.insert(StringUtil::Lower(path.ToKey())).second) {
			continue;
		}
		if (context.IsInterrupted()) {
			throw InterruptException(); // a sibling's cancelled read cached nothing: never read on for it
		}
		auto &parts = path.Parts();
		auto group = StringUtil::Lower(NamePath({parts[0], parts[1]}).ToKey());
		if (cache->failed.count(group)) {
			continue; // this statement met the schema's failure already: never read twice
		}
		auto db_key = StringUtil::Lower(parts[0]);
		auto known = cache->failed_database.find(db_key);
		if (known != cache->failed_database.end()) {
			// its database failed before it answered anything: this schema is not tried either
			cache->failed[group] =
			    PhysicalReadCache::Failure {known->second.database, parts[1], known->second.error_class};
			continue;
		}
		auto lowered = StringUtil::Lower(path.ToKey());
		if (bind.unread && cache->read.count(lowered)) {
			continue;
		}
		string db_name = parts[0];
		auto fail = [&](const string &error_class) {
			cache->failed[group] = PhysicalReadCache::Failure {db_name, parts[1], error_class};
			if (!cache->answered.count(db_key)) {
				cache->failed_database[db_key] = PhysicalReadCache::Failure {db_name, string(), error_class};
			}
			// a database that is not attached is absence, not a failure: a source attached on another group's
			// nodes only, a detach the operator made (acl_check_catalog says source_missing) - marked, not counted
			if (bind.store && error_class != NOT_ATTACHED) {
				bind.store->AuditSourceUnreadable(db_name, error_class);
			}
		};
		try {
			auto db = manager.GetDatabase(context, Identifier(parts[0]));
			if (!db) {
				fail(NOT_ATTACHED); // an object over a detached source is the same case to a reader
				continue;
			}
			if (db->GetVisibility() == AttachVisibility::HIDDEN) {
				continue;
			}
			db_name = db->GetName().GetIdentifierName();
			auto &catalog = db->GetCatalog();
			if (parts.size() == 3) {
				auto entry = catalog.GetEntry(context, CatalogType::TABLE_ENTRY, Identifier(parts[1]),
				                              Identifier(parts[2]), OnEntryNotFound::RETURN_NULL);
				if (entry) {
					auto schema_name = entry->ParentSchema().name.GetIdentifierName(); // as the catalog spells it
					if (once(db_name, schema_name, *entry) && !bind.unread) {
						PhysicalRows(context, bind, input.column_ids, *state, db_name, schema_name, *entry);
					}
				}
				state->Keep();
				cache->answered.insert(db_key);
				cache->read.insert(lowered);
				continue;
			}
			EntryLookupInfo schema_lookup(CatalogType::SCHEMA_ENTRY, QualifiedName(Identifier(parts[1])));
			auto schema = catalog.GetSchema(context, schema_lookup, OnEntryNotFound::RETURN_NULL);
			if (schema && bind.schemas) {
				state->Row({Value(db_name), Value(schema->name.GetIdentifierName()), Value::MAP(schema->tags)});
				state->Keep();
			} else if (schema) {
				auto schema_name = schema->name.GetIdentifierName();
				// (acl_physical_unread only probes: the scan is what makes a catalog load its tables)
				schema->Scan(context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
					if (once(db_name, schema_name, entry) && !bind.unread) {
						PhysicalRows(context, bind, input.column_ids, *state, db_name, schema_name, entry);
					}
				});
			}
			if (bind.schemas) {
				continue; // the schema looked up, its tables never loaded: no reader of this statement may count it
				          // read
			}
			state->Keep();
			cache->answered.insert(db_key);
			cache->read.insert(lowered);
		} catch (std::exception &ex) { // NOLINT: a source that cannot answer is left out, and said (spec 136)
			string error_class;
			if (state->Failed() || !SourceFailureClass(context, ex, error_class)) {
				throw;
			}
			state->Drop();
			fail(error_class);
		}
	}
	if (bind.unread) {
		std::set<string> answered;
		for (auto &key : keys) {
			NamePath path;
			string error;
			if (!NamePath::TryFromKey(key, path, error) || path.Parts().size() < 2 || path.Parts().size() > 3) {
				continue;
			}
			auto group = StringUtil::Lower(NamePath({path.Parts()[0], path.Parts()[1]}).ToKey());
			auto failure = cache->failed.find(group);
			if (failure != cache->failed.end() && answered.insert(group).second) {
				state->Row({Value(failure->second.database), Value(failure->second.schema),
				            Value(failure->second.error_class)});
			}
		}
	}
	state->Finish();
	return std::move(state);
}

void PhysicalScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<PhysicalState>();
	state.Collection().Scan(state.scan, output);
}

//! acl_grant_source(role, source) / acl_revoke_source(role, source): a source granted to a role - a
//! database of this node, or one schema of it; never the policy store's database nor a secrets service
void SourceGrantFunc(DataChunk &args, ExpressionState &state, Vector &result, bool grant) {
	const char *fn = grant ? "acl_grant_source" : "acl_revoke_source";
	auto &store = StoreOf(state);
	auto &context = state.GetContext();
	for (idx_t row = 0; row < args.size(); row++) {
		auto role = OptionalArg(args, 0, row, "");
		if (role.empty()) {
			throw BinderException("%s: a source is granted to one role - never to every role ('')", fn);
		}
		auto source = RequiredArg(args, 1, row, fn, "source");
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(source, path, error) || path.Parts().empty() || path.Parts().size() > 2) {
			throw BinderException("%s: a source is <database> or <database>.<schema>, not \"%s\"", fn, source);
		}
		auto &parts = path.Parts();
		if (grant) {
			shared_ptr<AttachedDatabase> found;
			for (auto &db : SourceDatabases(context, store)) {
				if (StringUtil::CIEquals(db->GetName().GetIdentifierName(), parts[0])) {
					found = db;
				}
			}
			if (!found) {
				throw BinderException("%s: \"%s\" is no source of this node - an attached database (never the "
				                      "policy store's, never a secrets service)",
				                      fn, parts[0]);
			}
			if (parts.size() == 2) {
				bool has = false;
				for (auto &schema : found->GetCatalog().GetSchemas(context)) {
					auto schema_path = schema.get().GetSchemaPath();
					has = has ||
					      (!schema_path.empty() && StringUtil::CIEquals(schema_path[0].GetIdentifierName(), parts[1]));
				}
				if (!has) {
					throw BinderException("%s: source \"%s\" has no schema \"%s\"", fn, parts[0], parts[1]);
				}
			}
		}
		if (grant) {
			store.GrantPlatform(role, "source", path.ToKey(), true);
		} else {
			store.RevokePlatform(role, "source", path.ToKey());
		}
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

void GrantSourceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SourceGrantFunc(args, state, result, true);
}

void RevokeSourceFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	SourceGrantFunc(args, state, result, false);
}

} // namespace

vector<string> GrantedSources(const PolicyStore::AdminRights &rights) {
	vector<string> out;
	for (auto &grant : rights.platform) {
		if (grant.second && StringUtil::StartsWith(grant.first, "source:")) {
			out.push_back(grant.first.substr(7));
		}
	}
	return out;
}

bool SourceGranted(DatabaseInstance &db, const vector<string> &sources, const vector<string> &parts, bool schema_path) {
	if (schema_path || parts.size() != 2) {
		return SourceGranted(sources, parts, schema_path);
	}
	bool unknown = false;
	auto readings = PhysicalObjectReadings(db, parts, &unknown);
	if (unknown) {
		return false; // the source could not say what the name is: never the `main` guess (review 137)
	}
	if (readings.size() > 1) {
		ThrowAmbiguousPhysical(NamePath(parts).ToKey()); // duckdb refuses it at read; neither reading is named
	}
	// a definition's name: as the write stores it (spec 137)
	if (readings.empty()) {
		// spec 264: a database this node has not attached: which schema the name lands in is not known, so only a grant
		// of the whole database reaches it
		return SourceGranted(sources, {parts[0]}, true);
	}
	return SourceGranted(sources, readings[0], false);
}

vector<string> ResolvedReference(DatabaseInstance &db, const vector<string> &parts) {
	vector<string> out;
	if (parts.empty()) {
		return out;
	}
	Connection con(db);
	con.context->RunFunctionInTransaction([&]() { out = ResolvedReference(*con.context, parts); });
	return out;
}

vector<string> ResolvedReference(ClientContext &context, const vector<string> &parts) {
	vector<string> out;
	if (parts.empty()) {
		return out;
	}
	vector<Identifier> path;
	for (auto &part : parts) {
		path.emplace_back(part);
	}
	{
		CatalogEntryRetriever retriever(context);
		// the binder's own reading of a table reference: catalog-or-schema (its ambiguity refusal too), then the lookup
		// through the search path for whatever the name leaves out
		auto bound = Binder::BindTableName(retriever, QualifiedName::FromPath(std::move(path)));
		auto entry = Catalog::GetEntry(retriever, EntryLookupInfo(CatalogType::TABLE_ENTRY, bound),
		                               OnEntryNotFound::RETURN_NULL);
		if (entry) {
			// the whole schema path: a nested schema's leaf alone matched a grant on another schema (review 138)
			out.push_back(entry->ParentCatalog().GetName().GetIdentifierName());
			for (auto &part : entry->ParentSchema().GetSchemaPath()) {
				out.push_back(part.GetIdentifierName());
			}
			out.push_back(entry->name.GetIdentifierName());
		}
	}
	return out;
}

string UnreadSourceMark(const string &database, const string &error_class) {
	return "acl: source " + (database.empty() ? string() : database + " ") + "could not be read (" + error_class + ")";
}

string UnreadSourceMarkSql(const string &database_expr, const string &class_expr) {
	return "('acl: source ' || coalesce(" + database_expr + " || ' ', '') || 'could not be read (' || " + class_expr +
	       " || ')')";
}

bool SeesAllSources(const PolicyStore::AdminRights &rights) {
	return rights.passthrough || rights.unrestricted_manage || rights.cluster;
}

bool SourceGranted(const vector<string> &sources, const vector<string> &parts, bool schema_path) {
	if (parts.empty()) {
		return false;
	}
	for (auto &source : sources) {
		auto granted = SplitSource(source);
		if (!StringUtil::CIEquals(granted.first, parts[0])) {
			continue;
		}
		if (granted.second.empty()) {
			return true; // the whole database
		}
		// a schema grant: the name must reach into that schema - `<db>.<schema>[.…]`, or `<db>.<t>` in main
		if (schema_path ? parts.size() >= 2 && StringUtil::CIEquals(parts[1], granted.second)
		                : (parts.size() >= 3 && StringUtil::CIEquals(parts[1], granted.second)) ||
		                      (parts.size() == 2 && StringUtil::CIEquals(granted.second, "main"))) {
			return true;
		}
	}
	return false;
}

//! acl_principal_objects(roles, catalogs, schemas, tables, version, functions) (spec 205 step 4): what a listing shows
//! of the relations (or the functions) for a principal's roles - written into a listing's SQL by MetadataListingSql,
//! never by a principal (acl_* is the never set): PolicyStore::ListingObjects' rows
struct PrincipalRelationsBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	vector<string> roles;
	bool of_run = false; // spec 249: a prepared listing's
	ListingScope scope;
	int64_t version = -1;
	bool functions = false;
	Value page; // spec 224 B: a level statement's page (ListingPageArg), resolved when it runs
};

struct PrincipalRelationsInfo : TableFunctionInfo {
	explicit PrincipalRelationsInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

unique_ptr<FunctionData> PrincipalRelationsBindFn(ClientContext &, TableFunctionBindInput &input,
                                                  vector<LogicalType> &types, vector<Identifier> &names) {
	auto bind = make_uniq<PrincipalRelationsBind>();
	bind->store = input.info->Cast<PrincipalRelationsInfo>().store;
	auto strings = [&](idx_t at) {
		vector<string> out;
		if (input.inputs.size() > at && !input.inputs[at].IsNull()) {
			for (auto &value : ListValue::GetChildren(input.inputs[at])) {
				if (!value.IsNull()) {
					out.push_back(value.ToString());
				}
			}
		}
		return out;
	};
	bind->roles = strings(0);
	bind->of_run = input.inputs[0].IsNull();
	bind->scope.catalogs = strings(1);
	bind->scope.schemas = strings(2);
	bind->scope.tables = strings(3);
	bind->version = input.inputs.size() > 4 && !input.inputs[4].IsNull() ? input.inputs[4].GetValue<int64_t>() : -1;
	bind->functions = input.inputs.size() > 5 && !input.inputs[5].IsNull() && input.inputs[5].GetValue<bool>();
	if (input.inputs.size() > 6) {
		bind->page = input.inputs[6]; // spec 224 B: a level statement's page - the objects of its names, when it runs
	}
	for (auto &column : vector<std::pair<const char *, LogicalType>> {{"vcat", LogicalType::VARCHAR},
	                                                                  {"vname", LogicalType::VARCHAR},
	                                                                  {"kind", LogicalType::VARCHAR},
	                                                                  {"bare", LogicalType::BOOLEAN},
	                                                                  {"reads", LogicalType::BOOLEAN},
	                                                                  {"inserts", LogicalType::BOOLEAN},
	                                                                  {"cat_columns", LogicalType::VARCHAR},
	                                                                  {"obj_columns", LogicalType::VARCHAR}}) {
		names.push_back(Identifier(column.first));
		types.push_back(column.second);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> PrincipalRelationsInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PrincipalRelationsBind>();
	auto state = make_uniq<SourcesState>();
	auto scope = bind.scope;
	if (bind.page.IsNull()) {
		auto roles = bind.roles;
		OfRun(context, bind.of_run, roles, scope);
		state->kept = bind.store->ListingObjects(roles, scope, bind.version, bind.functions);
		return std::move(state);
	}
	// spec 224 B: the page walked at each execution, in its transaction - a prepared statement is not bound again
	ResolveListingPage(context, *bind.store, bind.page, scope);
	state->kept = bind.store->ListingObjects(bind.roles, scope, bind.version, bind.functions);
	return std::move(state);
}

//! acl_principal_aliases(roles, catalogs, schemas, version) (spec 205 step 4): PolicyStore::ListingAliases' rows
unique_ptr<FunctionData> PrincipalAliasesBindFn(ClientContext &, TableFunctionBindInput &input,
                                                vector<LogicalType> &types, vector<Identifier> &names) {
	auto bind = make_uniq<PrincipalRelationsBind>();
	bind->store = input.info->Cast<PrincipalRelationsInfo>().store;
	auto strings = [&](idx_t at) {
		vector<string> out;
		if (input.inputs.size() > at && !input.inputs[at].IsNull()) {
			for (auto &value : ListValue::GetChildren(input.inputs[at])) {
				if (!value.IsNull()) {
					out.push_back(value.ToString());
				}
			}
		}
		return out;
	};
	bind->roles = strings(0);
	bind->of_run = input.inputs[0].IsNull();
	bind->scope.catalogs = strings(1);
	bind->scope.schemas = strings(2);
	bind->version = input.inputs.size() > 3 && !input.inputs[3].IsNull() ? input.inputs[3].GetValue<int64_t>() : -1;
	for (auto &column : vector<std::pair<const char *, LogicalType>> {{"kind", LogicalType::VARCHAR},
	                                                                  {"vcat", LogicalType::VARCHAR},
	                                                                  {"path", LogicalType::VARCHAR},
	                                                                  {"phys_path", LogicalType::VARCHAR},
	                                                                  {"fvname", LogicalType::VARCHAR},
	                                                                  {"role", LogicalType::VARCHAR},
	                                                                  {"cat_columns", LogicalType::VARCHAR},
	                                                                  {"obj_columns", LogicalType::VARCHAR},
	                                                                  {"shown", LogicalType::BOOLEAN},
	                                                                  {"reads", LogicalType::BOOLEAN},
	                                                                  {"inserts", LogicalType::BOOLEAN}}) {
		names.push_back(Identifier(column.first));
		types.push_back(column.second);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> PrincipalAliasesInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PrincipalRelationsBind>();
	auto state = make_uniq<SourcesState>();
	auto roles = bind.roles;
	auto scope = bind.scope;
	OfRun(context, bind.of_run, roles, scope);
	state->rows = bind.store->ListingAliases(roles, scope, bind.version);
	return std::move(state);
}

//! acl_listing_facts(part, roles, catalogs, schemas, tables, version[, page]) (spec 249): what a listing's SQL reads of
//! the policy's own tables for the objects it shows - the objects' names said in the store's query, so the store sends
//! their rows alone. A join against them is no filter a scanner sends: every listing read the tables whole, whatever
//! the role held. The names are taken when the listing runs (a prepared one follows a later grant), and the parts are
//! read together, once a statement, however many times its SQL names them.
struct ListingFactsPart {
	const char *name;
	const char *table;
	const char *where; // beside the objects' names
	vector<std::pair<const char *, LogicalType>> columns;
};

const vector<vector<ListingFactsPart>> &ListingFactsParts() {
	// what every surface reads, then what the columns surfaces add: each group one read of the store
	static const auto text = LogicalType(LogicalType::VARCHAR), flag = LogicalType(LogicalType::BOOLEAN),
	                  number = LogicalType(LogicalType::INTEGER);
	static const vector<vector<ListingFactsPart>> parts = {
	    {{"relations",
	      "relations",
	      "",
	      {{"vcat", text},
	       {"vname", text},
	       {"form", text},
	       {"phys", text},
	       {"comment", text},
	       {"alias_types", text},
	       {"enum_types", text}}},
	     {"relation_types", "relation_types", "", {{"vcat", text}, {"vname", text}}},
	     {"relation_columns",
	      "relation_columns",
	      "",
	      {{"vcat", text}, {"vname", text}, {"pos", number}, {"name", text}, {"expr", text}, {"nullable", flag}}}},
	    {{"object_columns",
	      "object_columns",
	      " AND \"kind\" = 'relation'",
	      {{"vcat", text},
	       {"vname", text},
	       {"kind", text},
	       {"pos", number},
	       {"name", text},
	       {"type", text},
	       {"comment", text},
	       {"nullable", flag}}},
	     {"column_comments",
	      "column_comments",
	      "",
	      {{"vcat", text}, {"vname", text}, {"column_name", text}, {"comment", text}}},
	     {"relation_write_values",
	      "relation_write_values",
	      " AND \"verb\" = 'insert'",
	      {{"vcat", text}, {"vname", text}, {"verb", text}, {"column", text}, {"expr", text}}},
	     {"keys",
	      "keys",
	      " AND \"kind\" = 'relation'",
	      {{"vcat", text}, {"vname", text}, {"kind", text}, {"column", text}}}},
	    // an alias leg asks whether a relation holds a name under the alias - any relation, seen or not: by catalog
	    {{"under_aliases", "relations", "", {{"vcat", text}, {"vname", text}}}}};
	return parts;
}

vector<acl_detail::CatalogBackend::ListingFactRead> ListingFactsReads(const vector<ListingFactsPart> &parts) {
	vector<acl_detail::CatalogBackend::ListingFactRead> reads;
	for (auto &part : parts) {
		vector<string> columns;
		vector<LogicalType> types;
		for (auto &column : part.columns) {
			columns.push_back("\"" + string(column.first) + "\"");
			types.push_back(column.second);
		}
		reads.push_back({part.table, StringUtil::Join(columns, ", "), std::move(types), part.where});
	}
	return reads;
}

vector<acl_detail::CatalogBackend::ListingFactRead> acl_detail::CatalogBackend::RelationFactReads() {
	return ListingFactsReads(ListingFactsParts()[0]);
}

struct ListingFactsBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	vector<string> roles;
	ListingScope scope;
	int64_t version = -1;
	bool of_run = false; // spec 249: a prepared listing's
	Value page;
	idx_t group = 0, part = 0;
	string key; // the listing's: its roles, scope and page
};

//! One statement's facts, a group of parts at a time. Cleared at each query's start and end, as ListingPageCache
struct ListingFactsCache : ClientContextState {
	static constexpr const char *KEY = "acl_listing_facts_cache";
	std::mutex lock;
	std::map<std::pair<string, idx_t>, shared_ptr<const acl_detail::CatalogBackend::ListingFactRows>> groups;
	void Clear() {
		std::lock_guard<std::mutex> guard(lock);
		groups.clear();
	}
	void QueryBegin(ClientContext &) override {
		Clear();
	}
	void QueryEnd(ClientContext &) override {
		Clear();
	}
};

struct ListingFactsState : GlobalTableFunctionState {
	shared_ptr<const acl_detail::CatalogBackend::ListingFactRows> kept; // none: nothing is listed
	optional_ptr<const ColumnDataCollection> rows;
	vector<std::pair<idx_t, idx_t>> read; // (output column, the chunk's)
	ColumnDataScanState scan;
	DataChunk chunk;
};

unique_ptr<FunctionData> ListingFactsBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                            vector<Identifier> &names) {
	auto bind = make_uniq<ListingFactsBind>();
	bind->store = input.info->Cast<PrincipalRelationsInfo>().store;
	auto name = input.inputs[0].ToString();
	const ListingFactsPart *found = nullptr;
	auto &parts = ListingFactsParts();
	for (idx_t g = 0; g < parts.size(); g++) {
		for (idx_t p = 0; p < parts[g].size(); p++) {
			if (name == parts[g][p].name) {
				found = &parts[g][p];
				bind->group = g;
				bind->part = p;
			}
		}
	}
	if (!found) {
		throw BinderException("acl: a listing reads no facts named \"%s\"", name);
	}
	auto strings = [&](idx_t at) {
		vector<string> out;
		if (!input.inputs[at].IsNull()) {
			for (auto &value : ListValue::GetChildren(input.inputs[at])) {
				if (!value.IsNull()) {
					out.push_back(value.ToString());
				}
			}
		}
		return out;
	};
	bind->roles = strings(1);
	bind->of_run = input.inputs[1].IsNull();
	bind->scope.catalogs = strings(2);
	bind->scope.schemas = strings(3);
	bind->scope.tables = strings(4);
	bind->version = input.inputs[5].IsNull() ? -1 : input.inputs[5].GetValue<int64_t>();
	if (input.inputs.size() > 6) {
		bind->page = input.inputs[6];
	}
	for (idx_t i = 1; i < input.inputs.size(); i++) {
		bind->key += input.inputs[i].ToSQLString() + "\x1f";
	}
	for (auto &column : found->columns) {
		names.push_back(Identifier(column.first));
		types.push_back(column.second);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> ListingFactsInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<ListingFactsBind>();
	auto &parts = ListingFactsParts()[bind.group];
	auto state = make_uniq<ListingFactsState>();
	{
		auto scope = bind.scope;
		auto roles = bind.roles;
		OfRun(context, bind.of_run, roles, scope);
		if (!bind.page.IsNull()) {
			ResolveListingPage(context, *bind.store, bind.page, scope); // before this statement's facts are held
		}
		auto cache = context.registered_state->GetOrCreate<ListingFactsCache>(ListingFactsCache::KEY);
		// held across the read: the sources of one plan initialize in parallel, and take one read's rows
		std::lock_guard<std::mutex> guard(cache->lock);
		auto found = cache->groups.find({bind.key, bind.group});
		if (found == cache->groups.end()) {
			std::set<std::pair<string, string>> objects;
			std::set<string> catalogs;
			if (string(parts[0].name) == "under_aliases") {
				for (auto &row : bind.store->ListingAliases(roles, scope, bind.version)) {
					catalogs.insert(row[1].ToString());
				}
			} else {
				// held while it is walked: the cache may let go of it meanwhile, a range-for holds no temporary's owner
				auto listed = bind.store->ListingObjects(roles, scope, bind.version, false);
				acl_detail::CatalogBackend::ListedObjects names(*listed);
				objects = std::move(names.objects);
				catalogs = std::move(names.catalogs);
			}
			if (objects.empty() && catalogs.empty()) {
				cache->groups[{bind.key, bind.group}] = nullptr; // the store is not asked
				return std::move(state);
			}
			auto rows = bind.store->catalog->ListingFacts(parts[0].name, ListingFactsReads(parts), objects, catalogs);
			found = cache->groups.emplace(std::make_pair(bind.key, bind.group), std::move(rows)).first;
		}
		state->kept = found->second;
	}
	if (!state->kept) {
		return std::move(state);
	}
	state->rows = state->kept->parts[bind.part].get();
	auto &types = state->rows->Types();
	vector<column_t> ids;
	vector<LogicalType> read;
	for (idx_t i = 0; i < input.column_ids.size(); i++) {
		auto id = input.column_ids[i];
		if (id < types.size()) { // else a row id nobody reads (a count)
			state->read.emplace_back(i, ids.size());
			ids.push_back(id);
			read.push_back(types[id]);
		}
	}
	if (ids.empty()) {
		ids.push_back(0);
		read.push_back(types[0]);
	}
	state->chunk.Initialize(context, read);
	state->rows->InitializeScan(state->scan, std::move(ids));
	return std::move(state);
}

void ListingFactsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<ListingFactsState>();
	if (!state.rows) {
		return;
	}
	state.chunk.Reset();
	state.rows->Scan(state.scan, state.chunk);
	for (auto &column : state.read) {
		output.data[column.first].Reference(state.chunk.data[column.second]);
	}
	output.SetChildCardinality(state.chunk.size());
}

//! acl_listing(surface, roles, catalogs, schemas, tables) (spec 249): a metadata listing run on a connection of the
//! pool's, prepared there - written by the rewriter where the statement is in no transaction of its own
struct ListingBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	string surface;
	Principal principal; // its roles alone
	ListingScope scope;
	vector<Identifier> names;
};

struct ListingState : GlobalTableFunctionState {
	~ListingState() override {
		try {
			Close();
		} catch (...) { // NOLINT(bugprone-empty-catch): the connection is not given back, nothing else is lost
		}
	}
	//! the run is over: its connection is the next one's, or - what it was left in unknown - nobody's
	void Close() {
		bool ended = finished;
		interrupts.reset();
		stream.reset();
		if (listing && ended) {
			listing->run->reads.reset();
			pool->Give(std::move(listing), most, idle_ms);
		}
		listing.reset();
	}
	shared_ptr<ListingPool> pool;
	idx_t most = 0;
	int64_t idle_ms = 0;
	unique_ptr<ReadyListing> listing;
	unique_ptr<InterruptCarrier> interrupts;
	unique_ptr<QueryResultStream<>> stream; // of the listing's connection: closed before it
	unique_ptr<DataChunk> chunk;
	bool finished = false;
};

//! A client's connection that listed something keeps the pool; the last of them to close ends it
struct ListingUser : ClientContextState {
	static constexpr const char *KEY = "acl_listing_user";
	shared_ptr<ListingPool> pool;
};

//! The listing's SQL as the policy stands now: a prepared statement's next execution asks again
string SharedListingSql(const ListingBind &bind, const vector<column_t> &ids) {
	vector<string> columns;
	for (auto id : ids) {
		if (id < bind.names.size()) {
			columns.push_back(SQLIdentifier::ToString(bind.names[id].GetIdentifierName()));
		}
	}
	return "SELECT " + (columns.empty() ? string("true") : StringUtil::Join(columns, ", ")) + " FROM (" +
	       bind.store->catalog->MetadataListingSql(bind.principal, bind.surface, string(), string(), bind.scope) + ")";
}

shared_ptr<ListingPool> ListingsOf(ClientContext &context, PolicyStore &store) {
	auto user = context.registered_state->GetOrCreate<ListingUser>(ListingUser::KEY);
	if (!user->pool) {
		user->pool = store.Listings();
	}
	return user->pool;
}

unique_ptr<FunctionData> ListingBindFn(ClientContext &context, TableFunctionBindInput &input,
                                       vector<LogicalType> &types, vector<Identifier> &names) {
	auto bind = make_uniq<ListingBind>();
	bind->store = input.info->Cast<PrincipalRelationsInfo>().store;
	if (!bind->store->catalog) {
		throw BinderException("acl: acl_listing needs a policy catalog");
	}
	bind->surface = input.inputs[0].ToString();
	auto strings = [&](idx_t at) {
		vector<string> out;
		if (!input.inputs[at].IsNull()) {
			for (auto &value : ListValue::GetChildren(input.inputs[at])) {
				if (!value.IsNull()) {
					out.push_back(value.ToString());
				}
			}
		}
		return out;
	};
	bind->principal.roles = strings(1);
	bind->scope.catalogs = strings(2);
	bind->scope.schemas = strings(3);
	bind->scope.tables = strings(4);
	bind->scope.of_run = true;
	ListingsOf(context, *bind->store)
	    ->Shape(
	        *context.db, bind->surface,
	        [&]() {
		        return bind->store->catalog->MetadataListingSql(bind->principal, bind->surface, string(), string(),
		                                                        bind->scope);
	        },
	        names, types);
	bind->names = names;
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> ListingInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<ListingBind>();
	auto &catalog = *bind.store->catalog;
	auto state = make_uniq<ListingState>();
	state->pool = ListingsOf(context, *bind.store);
	state->most = NumericCast<idx_t>(
	    MaxValue<int64_t>(catalog.SettingInt64("acl_listing_connections", acl_detail::LISTING_CONNECTIONS), 0));
	state->idle_ms = catalog.CacheTtlMs();
	state->listing = state->pool->Take(*context.db, SharedListingSql(bind, input.column_ids));
	auto &run = *state->listing->run;
	run.roles = bind.principal.roles;
	run.scope = bind.scope;
	run.reads = ReadCacheOf(context);
	state->interrupts = make_uniq<InterruptCarrier>(context, state->listing->con->context);
	auto result = state->listing->statement->Submit();
	if (result->HasError()) {
		result->GetErrorObject().Throw();
	}
	state->stream = make_uniq<QueryResultStream<>>(std::move(result));
	return std::move(state);
}

void ListingScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<ListingState>();
	if (state.finished) {
		return;
	}
	if (context.IsInterrupted()) {
		throw InterruptException();
	}
	state.chunk = state.stream->Fetch();
	if (state.stream->HasError()) {
		state.stream->GetErrorObject().Throw();
	}
	if (!state.chunk || state.chunk->size() == 0) {
		state.finished = true;
		state.Close();
		return;
	}
	if (state.chunk->ColumnCount() == output.ColumnCount()) {
		for (idx_t i = 0; i < output.ColumnCount(); i++) {
			if (state.chunk->data[i].GetType() == output.data[i].GetType()) { // else a row id nobody reads (a count)
				output.data[i].Reference(state.chunk->data[i]);
			}
		}
	}
	output.SetChildCardinality(state.chunk->size());
}

//! acl_source_cache_resets() (spec 215): one row per (database, level) - every source this node has attached (not the
//! policy store, a secrets service or a hidden database: `SourceDatabases`) and every database with a binding of its
//! own - with the script a reset runs there: the binding (`origin` 'set', '' for a level set to nothing), else the
//! attached extension's default (`origin` 'default', '' where it has none). A database not attached here has no type,
//! so a level it binds nothing at shows ''. The operator's (acl_* is the never set); platform.source_cache_resets reads
//! it for the readers its rights admit
struct SourceResetsInfo : TableFunctionInfo {
	explicit SourceResetsInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

struct SourceResetsBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
};

unique_ptr<FunctionData> SourceResetsBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                            vector<Identifier> &names) {
	auto bind = make_uniq<SourceResetsBind>();
	bind->store = input.info->Cast<SourceResetsInfo>().store;
	for (auto &column : vector<std::pair<const char *, LogicalType>> {{"database", LogicalType::VARCHAR},
	                                                                  {"type", LogicalType::VARCHAR},
	                                                                  {"attached", LogicalType::BOOLEAN},
	                                                                  {"level", LogicalType::VARCHAR},
	                                                                  {"sql", LogicalType::VARCHAR},
	                                                                  {"origin", LogicalType::VARCHAR}}) {
		names.push_back(Identifier(column.first));
		types.push_back(column.second);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> SourceResetsInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &store = *input.bind_data->Cast<SourceResetsBind>().store;
	auto state = make_uniq<SourcesState>();
	struct Database {
		string name;
		Value type;
		bool attached = false;
	};
	std::map<string, Database> databases; // by the folded name, so the order is the name's
	for (auto &db : SourceDatabases(context, store)) {
		auto name = db->GetName().GetIdentifierName();
		databases[KeyFold(name)] = {name, Value(db->GetCatalog().GetCatalogType()), true};
	}
	std::map<string, std::map<string, std::pair<string, string>>> bound;
	if (store.catalog && !store.catalog->FunctionMode()) {
		bound = store.catalog->SourceResetBindings();
	}
	// a database attached here that is no source (the policy store, a secrets service, system / temp / hidden) is never
	// listed, whatever a binding names
	case_insensitive_set_t not_sources;
	for (auto &db : DatabaseManager::Get(context).GetDatabases(context)) {
		auto name = db->GetName().GetIdentifierName();
		if (!databases.count(KeyFold(name))) {
			not_sources.insert(name);
		}
	}
	if (store.catalog) {
		not_sources.insert(store.catalog->db_name);
	}
	for (auto &entry : bound) {
		auto &name = entry.second.begin()->second.first;
		if (!databases.count(entry.first) && !entry.second.empty() && !not_sources.count(name)) {
			databases[entry.first] = {name, Value(LogicalType::VARCHAR), false};
		}
	}
	for (auto &entry : databases) {
		auto own = bound.find(entry.first);
		for (auto level : {"TABLE", "SCHEMA", "SOURCE"}) {
			string sql;
			bool set = own != bound.end() && own->second.count(level);
			if (set) {
				sql = own->second.at(level).second;
				StringUtil::Trim(sql);
				if (StringUtil::CIEquals(sql, "NONE")) {
					sql.clear(); // a level set to nothing: no reset there
				}
			} else if (entry.second.attached) {
				sql = acl_detail::DefaultSourceReset(entry.second.type.ToString(), level);
			}
			state->rows.push_back({Value(entry.second.name), entry.second.type, Value::BOOLEAN(entry.second.attached),
			                       Value(level), Value(sql), Value(set ? "set" : "default")});
		}
	}
	return std::move(state);
}

void RegisterAclPlatformSources(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	for (auto columns : {false, true}) {
		auto name = string(columns ? "acl_platform_attached_columns" : "acl_platform_attached");
		TableFunctionSet set((Identifier(name)));
		for (auto &arguments :
		     {vector<LogicalType> {}, vector<LogicalType> {LogicalType::LIST(LogicalType::VARCHAR)}}) {
			TableFunction function(Identifier(name), arguments, SourcesScan, SourcesBindFn, SourcesInit);
			function.function_info = make_shared_ptr<SourcesInfo>(store, columns);
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	}
	for (auto kind : {PhysicalKind::TABLES, PhysicalKind::COLUMNS, PhysicalKind::UNREAD, PhysicalKind::SCHEMAS}) {
		auto name = kind == PhysicalKind::COLUMNS   ? "acl_physical_columns"
		            : kind == PhysicalKind::UNREAD  ? "acl_physical_unread"
		            : kind == PhysicalKind::SCHEMAS ? "acl_physical_schemas"
		                                            : "acl_physical_tables";
		TableFunctionSet set((Identifier(name)));
		auto list = LogicalType::LIST(LogicalType::VARCHAR);
		TableFunction physical(Identifier(name), {list}, PhysicalScan, PhysicalBindFn, PhysicalInit);
		physical.projection_pushdown = true;
		physical.function_info = make_shared_ptr<PhysicalInfo>(store, kind);
		set.AddFunction(physical);
		// spec 224 A: (catalogs, schemas, tables, part, roles[, page]) - a listing's scope, its keys the backend's
		for (auto with_page : {false, true}) {
			vector<LogicalType> arguments {list, list, list, LogicalType::VARCHAR, list};
			if (with_page) {
				arguments.push_back(list);
			}
			TableFunction scoped(Identifier(name), arguments, PhysicalScan, PhysicalBindFn, PhysicalInit);
			scoped.projection_pushdown = true;
			scoped.function_info = make_shared_ptr<PhysicalInfo>(store, kind);
			set.AddFunction(scoped);
		}
		loader.RegisterFunction(set);
	}
	{
		auto list = LogicalType::LIST(LogicalType::VARCHAR);
		TableFunctionSet relations_set((Identifier("acl_principal_objects")));
		TableFunction relations(Identifier("acl_principal_objects"),
		                        {list, list, list, list, LogicalType::BIGINT, LogicalType::BOOLEAN}, SourcesScan,
		                        PrincipalRelationsBindFn, PrincipalRelationsInit);
		relations.function_info = make_shared_ptr<PrincipalRelationsInfo>(store);
		relations_set.AddFunction(relations);
		// spec 224 B: (…, page) - a level statement's page, walked when it binds
		TableFunction paged(Identifier("acl_principal_objects"),
		                    {list, list, list, list, LogicalType::BIGINT, LogicalType::BOOLEAN, list}, SourcesScan,
		                    PrincipalRelationsBindFn, PrincipalRelationsInit);
		paged.function_info = make_shared_ptr<PrincipalRelationsInfo>(store);
		relations_set.AddFunction(paged);
		loader.RegisterFunction(relations_set);
		TableFunction aliases(Identifier("acl_principal_aliases"), {list, list, list, LogicalType::BIGINT}, SourcesScan,
		                      PrincipalAliasesBindFn, PrincipalAliasesInit);
		aliases.function_info = make_shared_ptr<PrincipalRelationsInfo>(store);
		loader.RegisterFunction(aliases);
		TableFunctionSet facts_set((Identifier("acl_listing_facts")));
		for (auto with_page : {false, true}) {
			vector<LogicalType> arguments {LogicalType::VARCHAR, list, list, list, list, LogicalType::BIGINT};
			if (with_page) {
				arguments.push_back(list);
			}
			TableFunction facts(Identifier("acl_listing_facts"), arguments, ListingFactsScan, ListingFactsBindFn,
			                    ListingFactsInit);
			facts.projection_pushdown = true;
			facts.function_info = make_shared_ptr<PrincipalRelationsInfo>(store);
			facts_set.AddFunction(facts);
		}
		loader.RegisterFunction(facts_set);
		TableFunction listing(Identifier("acl_listing"), {LogicalType::VARCHAR, list, list, list, list}, ListingScan,
		                      ListingBindFn, ListingInit);
		listing.projection_pushdown = true;
		listing.function_info = make_shared_ptr<PrincipalRelationsInfo>(store);
		loader.RegisterFunction(listing);
	}
	{
		TableFunction resets(Identifier("acl_source_cache_resets"), {}, SourcesScan, SourceResetsBindFn,
		                     SourceResetsInit);
		resets.function_info = make_shared_ptr<SourceResetsInfo>(store);
		loader.RegisterFunction(resets);
	}
	for (auto grant : {true, false}) {
		auto name = grant ? "acl_grant_source" : "acl_revoke_source";
		ScalarFunction function(Identifier(name), {LogicalType::VARCHAR, LogicalType::VARCHAR}, LogicalType::BOOLEAN,
		                        grant ? GrantSourceFunc : RevokeSourceFunc);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	}
}

} // namespace acl
} // namespace duckdb
