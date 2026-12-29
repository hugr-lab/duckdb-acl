// Lineage as the artifact people install makes it (spec 261): duckdb without acl linked into it LOADs the built
// acl.duckdb_extension. The extension carries a copy of duckdb of its own, where core_functions, json and icu are not
// linked - the other tests link acl into the duckdb that has them, and cannot see what that changes.

#include "acl_test_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/function/aggregate_function.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/extension_helper.hpp"

#include <atomic>

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

const char *const LOADABLE = "build/release/extension/acl/acl.duckdb_extension";

string Text(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		throw std::runtime_error(sql + ": " + result->GetError());
	}
	auto chunk = result->Fetch();
	return chunk && chunk->size() ? chunk->GetValue(0, 0).ToString() : string();
}

//! An extension's functions: how often its own code ran
std::atomic<idx_t> scalar_binds {0};
std::atomic<idx_t> scalar_runs {0};
std::atomic<idx_t> aggregate_binds {0};
std::atomic<idx_t> table_binds {0};

unique_ptr<FunctionData> CountScalarBind(BindScalarFunctionInput &) {
	scalar_binds++;
	return nullptr;
}

void CountScalarRun(DataChunk &args, ExpressionState &, Vector &result) {
	scalar_runs++;
	result.Reference(args.data[0]);
}

unique_ptr<FunctionData> CountAggregateBind(BindAggregateFunctionInput &) {
	aggregate_binds++;
	return nullptr;
}

struct AddUp {
	template <class STATE>
	static void Initialize(STATE &state) {
		state = 0;
	}
	template <class INPUT, class STATE, class OP>
	static void Operation(STATE &state, const INPUT &input, AggregateUnaryInput &) {
		state += input;
	}
	template <class INPUT, class STATE, class OP>
	static void ConstantOperation(STATE &state, const INPUT &input, AggregateUnaryInput &, idx_t count) {
		state += input * int64_t(count);
	}
	template <class STATE, class OP>
	static void Combine(const STATE &source, STATE &target, AggregateInputData &) {
		target += source;
	}
	template <class T, class STATE>
	static void Finalize(STATE &state, T &target, AggregateFinalizeData &) {
		target = state;
	}
	static bool IgnoreNull() {
		return true;
	}
};

unique_ptr<FunctionData> BindRows(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
                                  vector<Identifier> &names) {
	table_binds++;
	types.push_back(LogicalType::INTEGER);
	names.push_back(Identifier("n"));
	return make_uniq<TableFunctionData>();
}

void NoRows(ClientContext &, TableFunctionInput &, DataChunk &output) {
	output.SetCardinality(0);
}

void RegisterStats(DatabaseInstance &db) {
	ExtensionLoader loader(db, "stats");
	ScalarFunction scalar("stats_shift", {LogicalType::INTEGER}, LogicalType::INTEGER, CountScalarRun, CountScalarBind);
	loader.RegisterFunction(scalar);
	auto aggregate =
	    AggregateFunction::UnaryAggregate<int64_t, int64_t, int64_t, AddUp>(LogicalType::BIGINT, LogicalType::BIGINT);
	aggregate.SetName(Identifier("stats_total"));
	aggregate.SetBindCallback(CountAggregateBind);
	loader.RegisterFunction(aggregate);
	loader.RegisterFunction(TableFunction("stats_rows", {LogicalType::INTEGER}, NoRows, BindRows));
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_lineage_loadable", []() {
		DBConfig config;
		config.options.load_extensions = false; // or acl is there already and LOAD does nothing
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		for (auto name : {"core_functions", "json", "icu"}) {
			if (ExtensionHelper::LoadExtension(db, name) != ExtensionLoadResult::LOADED_EXTENSION) {
				throw std::runtime_error(string(name) + " is not linked into this duckdb");
			}
		}
		Connection con(db);
		Check(Text(con, "SELECT count(*) FROM duckdb_functions() WHERE function_name LIKE 'acl\\_%' ESCAPE '\\'") ==
		          "0",
		      "this duckdb has no acl of its own");
		RegisterStats(*db.instance);
		Exec(con, string("LOAD '") + LOADABLE + "'");
		for (auto sql : {
		         "ATTACH ':memory:' AS store",
		         "SELECT acl_use_db('store', 'acl', true)",
		         "CREATE TABLE orders (id INTEGER, amount INTEGER, note VARCHAR, made TIMESTAMPTZ)",
		         "INSERT INTO orders VALUES (1, 5, '{\"a\": 1}', now())",
		         "CREATE TABLE totals (v VARCHAR)",
		         "SET GLOBAL acl_allow_anonymous_admin = true",
		         "SET GLOBAL acl_lineage_level = 'on'",
		         "SET GLOBAL acl_lineage_namespace = 'acl://test'",
		         "ACL ADMIN CREATE VIRTUAL CATALOG c",
		         "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders",
		         "ACL ADMIN CREATE VIRTUAL TABLE c.totals AS memory.main.totals",
		         "ACL ADMIN CREATE ROLE etl",
		         "ACL ADMIN GRANT CATALOG c TO ROLE etl MAIN",
		         "ACL ADMIN GRANT FUNCTION stats_shift TO ROLE etl",
		         "ACL ADMIN GRANT FUNCTION stats_total TO ROLE etl",
		         "ACL ADMIN GRANT FUNCTION stats_rows TABLE TO ROLE etl",
		         "SELECT acl_lineage_flush()",
		     }) {
			Exec(con, sql);
		}
		// one of each set the scratch binds against, and duckdb's own
		auto run = [&](const string &what, const string &expression, const string &field, const string &functions) {
			Scenario("a write of " + expression + " keeps its source", [&]() {
				auto before = Text(con, "SELECT coalesce(max(seq), 0) FROM acl_lineage_events()");
				Exec(con, "ACL ROLE \"etl\" INSERT INTO totals SELECT " + expression + " FROM orders");
				Exec(con, "SELECT acl_lineage_flush()");
				auto from = " FROM acl_lineage_events() WHERE event_type = 'RUN_COMPLETE' AND seq > " + before;
				Check(Text(con, "SELECT count(*)" + from) == "1", what + ": one run");
				Check(Text(con, "SELECT approximate" + from) == "false", what + ": the statement was bound");
				auto payload = Text(con, "SELECT payload" + from);
				Check(payload.find("\"c.main.orders\"") != string::npos, what + ": the run names what it read");
				Check(payload.find("\"" + field + "\"") != string::npos, what + ": ... and the field: " + payload);
				auto named = Text(con, "SELECT json_extract_string(payload, '$.edges[0].functions')" + from);
				Check(named == functions, what + ": ... and what made it: " + named);
			});
		};
		run("duckdb's own", "max(amount)", "amount", R"([{"name":"max"}])");
		run("core_functions", "sum(amount)", "amount", R"([{"name":"sum"}])");
		run("json", "json_extract(note, '$.a')", "note", R"([{"name":"json_extract","extension":"json"}])");
		run("icu", "strftime(made AT TIME ZONE 'Europe/Berlin', '%Y')", "made",
		    R"([{"name":"timezone"},{"name":"strftime"}])");
		run("a decimal's sum", "sum(amount::DECIMAL(9, 2)) + avg(amount) - median(amount)", "amount",
		    R"([{"name":"sum"},{"name":"avg"},{"name":"+"},{"name":"median"},{"name":"-"}])");
		run("a json column", "json_extract_string(note::JSON, '$.a') || 'x'", "note",
		    R"([{"name":"json_extract_string","extension":"json"},{"name":"||"}])");
		run("a collation of icu's", "max(note COLLATE de)", "note",
		    R"([{"name":"arg_max"},{"name":"collate_de","extension":"icu"}])");
		run("another extension's scalar", "stats_shift(amount)", "amount",
		    R"([{"name":"stats_shift","extension":"stats"}])");
		run("another extension's aggregate", "round(stats_total(amount), 1)", "amount",
		    R"([{"name":"stats_total","extension":"stats"},{"name":"round"}])");
		run("another extension's window", "stats_total(amount) OVER (PARTITION BY note)", "amount",
		    R"([{"name":"stats_total","extension":"stats"}])");

		Scenario("a table function of an extension: what was read is named, without its fields", [&]() {
			auto statement = "INSERT INTO totals SELECT sum(amount + n) FROM orders, stats_rows(1)";
			table_binds = 0;
			Exec(con, string("ACL ADMIN ACL NATIVE ") + statement);
			auto binds = table_binds.exchange(0);
			Exec(con, "SELECT acl_lineage_flush()"); // its own run is not to come after `before`
			auto before = Text(con, "SELECT coalesce(max(seq), 0) FROM acl_lineage_events()");
			Exec(con, string("ACL ROLE \"etl\" ") + statement);
			Exec(con, "SELECT acl_lineage_flush()");
			auto from = " FROM acl_lineage_events() WHERE event_type = 'RUN_COMPLETE' AND seq > " + before;
			Check(Text(con, "SELECT approximate" + from) == "true", "approximate");
			Check(Text(con, "SELECT list_transform(from_json(payload->'inputs', '[\"INTEGER\"]'), lambda i: "
			                "json_extract_string(payload, '$.datasets[' || i || '].name'))" +
			                    from) == "[c.main.orders]",
			      "the table it read is an input, its target is not");
			Check(binds > 0 && table_binds == binds, "the function was not bound a second time");
			before = Text(con, "SELECT coalesce(max(seq), 0) FROM acl_lineage_events()");
			Exec(con, "ACL ROLE \"etl\" LINEAGE PARENT 'airflow/daily/0190f3c2-0000-7000-8000-000000000001' "
			          "SELECT count(*) FROM orders, stats_rows(1)");
			Exec(con, "SELECT acl_lineage_flush()");
			Check(Text(con, "SELECT string_agg(json_extract_string(payload, '$.datasets[0].name')) FROM "
			                "acl_lineage_events() WHERE event_type = 'RUN_COMPLETE' AND seq > " +
			                    before) == "c.main.orders",
			      "a read under a declared parent names it too");
		});

		Scenario("none of an extension's code runs for lineage", [&]() {
			scalar_binds = scalar_runs = aggregate_binds = 0;
			auto statement = "INSERT INTO totals SELECT stats_total(stats_shift(amount) + stats_shift(1)) FROM orders";
			Exec(con, string("ACL ADMIN ACL NATIVE ") + statement);
			auto scalars = scalar_binds.exchange(0);
			auto runs = scalar_runs.exchange(0);
			auto aggregates = aggregate_binds.exchange(0);
			Check(scalars > 0 && runs > 0 && aggregates > 0, "the statement itself binds and runs them");
			Exec(con, string("ACL ROLE \"etl\" ") + statement);
			Exec(con, "SELECT acl_lineage_flush()");
			Check(scalar_binds == scalars && scalar_runs == runs && aggregate_binds == aggregates,
			      "as often under a role, whose lineage is bound beside it: " + std::to_string(scalar_binds) + "/" +
			          std::to_string(scalars) + " " + std::to_string(scalar_runs) + "/" + std::to_string(runs) + " " +
			          std::to_string(aggregate_binds) + "/" + std::to_string(aggregates));
		});
	});
}
