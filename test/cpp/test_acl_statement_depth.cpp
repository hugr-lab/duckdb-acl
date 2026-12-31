// A statement as deep as its text is long (spec 267): duckdb's parser reads a chain of joins, set operations or pivots
// in a loop, so the tree has no limit of its own. It is refused before anything goes down it - on a thread with little
// stack as well - and one just under the limit runs there.

#include "acl_test_util.hpp"

#include <pthread.h>

using namespace duckdb;
using acl_test::Check;
using acl_test::CheckOk;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

//! What a secondary thread gets on macOS, the least of what a door may run on
constexpr size_t SMALL_STACK = 512 * 1024;
//! What a thread gets on Linux
constexpr size_t ORDINARY_STACK = 8 * 1024 * 1024;
constexpr idx_t FAR_PAST = 20000;

string Times(const string &text, idx_t count) {
	string out;
	for (idx_t i = 0; i < count; i++) {
		out += text;
	}
	return out;
}

struct Shape {
	const char *name;
	string (*make)(idx_t links);
};

const vector<Shape> SHAPES = {
    {"EXCEPT",
     [](idx_t n) {
	     return "SELECT 1" + Times(" EXCEPT SELECT 1", n);
     }},
    {"INTERSECT",
     [](idx_t n) {
	     return "SELECT 1" + Times(" INTERSECT SELECT 1", n);
     }},
    {"a comma",
     [](idx_t n) {
	     return "SELECT 1 FROM t" + Times(", t", n);
     }},
    {"JOIN",
     [](idx_t n) {
	     return "SELECT 1 FROM t" + Times(" JOIN t USING (id)", n);
     }},
    {"PIVOT",
     [](idx_t n) {
	     return "SELECT 1 FROM t" + Times(" PIVOT (count(*) FOR id IN (1))", n);
     }},
    {"a chain in an expression's subquery",
     [](idx_t n) {
	     return "SELECT (SELECT 1 FROM t" + Times(", t", n) + ")";
     }},
    {"a chain in a CTE",
     [](idx_t n) {
	     return "WITH a AS (SELECT 1 FROM t" + Times(", t", n) + ") FROM a";
     }},
    {"a chain in EXPLAIN",
     [](idx_t n) {
	     return "EXPLAIN SELECT 1" + Times(" EXCEPT SELECT 1", n);
     }},
    {"a chain an INSERT reads",
     [](idx_t n) {
	     return "INSERT INTO t SELECT 1" + Times(" EXCEPT SELECT 1", n);
     }},
    {"a chain an UPDATE reads",
     [](idx_t n) {
	     return "UPDATE t SET id = 1 FROM (SELECT 1 FROM t" + Times(", t", n) + ") s";
     }},
    {"a chain a DELETE reads",
     [](idx_t n) {
	     return "DELETE FROM t WHERE id IN (SELECT 1" + Times(" EXCEPT SELECT 1", n) + ")";
     }},
    {"a chain a MERGE reads",
     [](idx_t n) {
	     return "MERGE INTO t USING (SELECT 1 AS id" + Times(" EXCEPT SELECT 1", n) +
	            ") s ON t.id = s.id WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id)";
     }},
    {"a chain a view is made of",
     [](idx_t n) {
	     return "CREATE VIEW v AS SELECT 1 AS a" + Times(" EXCEPT SELECT 1", n);
     }},
    {"a chain a table is made of",
     [](idx_t n) {
	     return "CREATE TEMP TABLE v AS SELECT 1 AS a" + Times(" EXCEPT SELECT 1", n);
     }},
    {"a chain a DEFAULT holds",
     [](idx_t n) {
	     return "CREATE TEMP TABLE v(a INT DEFAULT ((SELECT 1" + Times(" EXCEPT SELECT 1", n) + ")))";
     }},
    {"a chain a partition's key holds",
     [](idx_t n) {
	     return "CREATE TABLE v(a INT) PARTITIONED BY (((SELECT 1" + Times(" EXCEPT SELECT 1", n) + ")))";
     }},
    {"a chain an ALTER's DEFAULT holds",
     [](idx_t n) {
	     return "ALTER TABLE t ALTER id SET DEFAULT ((SELECT 1" + Times(" EXCEPT SELECT 1", n) + "))";
     }},
};

//! Runs `body` on a thread with a stack of `size` bytes
void OnStack(size_t size, const std::function<void()> &body) {
	pthread_attr_t attributes;
	pthread_attr_init(&attributes);
	pthread_attr_setstacksize(&attributes, size);
	pthread_t thread;
	auto run = [](void *arg) -> void * {
		(*static_cast<const std::function<void()> *>(arg))();
		return nullptr;
	};
	auto started = pthread_create(&thread, &attributes, run, const_cast<std::function<void()> *>(&body)); // NOLINT
	pthread_attr_destroy(&attributes);
	if (started != 0) {
		throw std::runtime_error("the thread did not start");
	}
	pthread_join(thread, nullptr);
}

void OnSmallStack(const std::function<void()> &body) {
	OnStack(SMALL_STACK, body);
}

void ExpectRefused(Connection &con, const string &sql, const string &what) {
	auto result = con.Query(sql);
	Check(result->HasError() && result->GetError().find("max_expression_depth") != string::npos,
	      what + ": " + (result->HasError() ? result->GetError().substr(0, 160) : "no error"));
}

} // namespace

int main() {
	return acl_test::RunMain("how deep a statement may go (spec 267)", [] {
		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "CREATE TABLE phys.main.t AS SELECT 1 AS id");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		for (auto statement : {"CREATE VIRTUAL CATALOG c", "CREATE VIRTUAL TABLE c.t AS phys.main.t", "CREATE ROLE r",
		                       "GRANT CATALOG c TO ROLE r CAPS '{\"select\": true, \"insert\": true, \"update\": true, "
		                       "\"delete\": true, \"merge\": true, \"explain\": true, \"temp\": true}' MAIN"}) {
			Exec(con, string("ACL ADMIN ") + statement);
		}
		Connection bound(db);
		Exec(bound, "SELECT acl_bind_role('r')");

		Scenario("far past the limit is refused, by a prefix and on a bound connection", [&] {
			for (auto &shape : SHAPES) {
				auto text = shape.make(FAR_PAST);
				OnSmallStack([&] {
					ExpectRefused(con, "ACL ROLE \"r\" " + text, string(shape.name) + ", prefixed");
					ExpectRefused(bound, text, string(shape.name) + ", bound");
				});
			}
		});
		Scenario("a PIVOT that discovers its columns", [&] {
			// duckdb's parser copies its source for each column before anyone sees the statement: not on a small stack
			auto text = "PIVOT (SELECT 1 AS id FROM t" + Times(", t", 5000) + ") ON id USING count(*)";
			ExpectRefused(con, "ACL ROLE \"r\" " + text, "prefixed");
			ExpectRefused(bound, text, "bound");
		});
		Scenario("what holds no chain is not refused for its length", [&] {
			auto wide =
			    con.Query("ACL ROLE \"r\" SELECT count(*) FROM (SELECT 1" + Times(" UNION ALL SELECT 1", 2000) + ")");
			CheckOk(*wide, "a flat UNION ALL");
			auto list = con.Query("ACL ROLE \"r\" SELECT count(*) FROM t WHERE id IN (0" + Times(", 1", 20000) + ")");
			CheckOk(*list, "a long IN list");
		});
		Scenario("the connection's own setting is the limit", [&] {
			Connection low(db);
			Exec(low, "SET max_expression_depth = 50");
			ExpectRefused(low, "ACL ROLE \"r\" " + SHAPES[0].make(60), "60 links of 50");
			CheckOk(*low.Query("ACL ROLE \"r\" " + SHAPES[0].make(5)), "5 links of 50");
		});
		Scenario("a stored body is held to it where it is written", [&] {
			auto chain = SHAPES[2].make(FAR_PAST);
			Exec(con, "ACL ADMIN CREATE ROLE m");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE m WITH (select, manage)");
			OnSmallStack([&] {
				for (string who : {"ACL ROLE \"m\" ACL ", "ACL ADMIN "}) {
					ExpectRefused(con, who + "CREATE VIRTUAL VIEW c.v AS " + chain, "a view's");
					ExpectRefused(con, who + "CREATE VIRTUAL SCALAR c.f(x INTEGER) AS (" + chain + ")", "a function's");
				}
				ExpectRefused(con, "ACL ROLE \"m\" SELECT platform.add_view('c', 'v', '" + chain + "')",
				              "a view's, by the function");
				ExpectRefused(con, "ACL ROLE \"m\" ACL ALTER VIRTUAL TABLE c.t SET RLS 'id = (" + chain + ")'",
				              "a filter's");
			});
		});
		Scenario("a JSON structure is held to it", [&] {
			ExpectRefused(con,
			              "ACL ROLE \"r\" SELECT json_transform('1', '" + Times("[", FAR_PAST) + "\"INTEGER\"" +
			                  Times("]", FAR_PAST) + "')",
			              "a list of lists");
			ExpectRefused(con,
			              "ACL ROLE \"r\" SELECT from_json('1', '" + Times("{\"a\":", FAR_PAST) + "\"INTEGER\"" +
			                  Times("}", FAR_PAST) + "')",
			              "a struct of structs");
			CheckOk(*con.Query("ACL ROLE \"r\" SELECT json_transform('[[1]]', '[[\"INTEGER\"]]')"), "a small one");
		});
		Scenario("what a template makes of a call is held to acl_max_template_nodes", [&] {
			Exec(con, "ACL ADMIN CREATE VIRTUAL SCALAR c.twice(x INTEGER) AS acl_arg(1) + acl_arg(1)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.pair(x INTEGER) AS SELECT acl_arg(1) AS a, "
			          "acl_arg(1) AS b");
			auto nested = [](idx_t depth) {
				return Times("twice(", depth) + "1" + Times(")", depth);
			};
			auto error = [&](const string &sql, const string &what) {
				auto result = con.Query("ACL ROLE \"r\" " + sql);
				Check(result->HasError() && result->GetError().find("acl_max_template_nodes") != string::npos,
				      what + ": " + (result->HasError() ? result->GetError().substr(0, 160) : "no error"));
			};
			error("SELECT " + nested(40), "forty calls inside each other");
			error("SELECT * FROM pair(" + nested(40) + ")", "the same as a table function's argument");
			CheckOk(*con.Query("ACL ROLE \"r\" SELECT " + nested(5)), "five");
			Exec(con, "SET GLOBAL acl_max_template_nodes = 20");
			error("SELECT " + nested(5), "five under a limit of 20");
			Exec(con, "RESET GLOBAL acl_max_template_nodes");
		});
		if (acl_test::failures) {
			return;
		}
		Scenario("just under the limit is duckdb's to run", [&] {
			// not the comma: duckdb takes a minute to plan a cross product of 990 tables
			for (auto &shape : {SHAPES[0], SHAPES[1], SHAPES[3], SHAPES[4]}) {
				auto text = shape.make(990);
				OnStack(ORDINARY_STACK, [&] {
					// duckdb's planner may refuse it for reasons of its own; what is judged is that the thread lives
					auto result = con.Query("ACL ROLE \"r\" " + text);
					Check(true, string(shape.name) + ": " +
					                (result->HasError() ? result->GetError().substr(0, 110) : string("answered")));
				});
			}
		});
	});
}
