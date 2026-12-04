// Specs 150 4e / 195: the list readers on duckdb's tokens and parser. A grant's MASK items (`ReadMasks`: split at the
// top-level commas of duckdb's tokens, each half read by duckdb's parser) are what duckdb reads each expression as -
// a differential over expressions holding every literal and bracket a comma counter misreads (`[ ]`, `{ }`, `$$…$$`,
// `E'…'`, lambdas); `SqlTokens` is duckdb's tokenizer as its parser runs it. src/acl_list_items.cpp is compiled into
// this test. Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_list_items.hpp"
#include "duckdb/parser/parsed_expression.hpp"
#include "duckdb/parser/parser.hpp"

using namespace acl_test;
using duckdb::Parser;
using duckdb::ParserOptions;
using duckdb::acl::ReadMasks;
using duckdb::acl::SplitDeclaredColumns;
using duckdb::acl::SqlTokens;

namespace {

std::string Parsed(const std::string &expression) {
	Parser parser(ParserOptions::Builtin());
	auto list = parser.ParseExpressionList(expression);
	return list.size() == 1 ? list[0]->ToString() : "<" + std::to_string(list.size()) + " expressions>";
}

void MaskDifferential() {
	const std::vector<std::vector<std::string>> cases = {
	    {"a", "b"},
	    {"coalesce(a, b)", "c"},
	    {"['a', 'b']", "{'k': 1, 'j': 2}"},
	    {"[1, [2, 3]][1]", "d"},
	    {"MAP {'a': 1, 'b': 2}", "x"},
	    {"list_transform(l, lambda x: x + 1)", "y"},
	    {"'a,b'", "\"c,d\""},
	    {"x::DECIMAL(10, 2)", "y"},
	    {"struct_pack(a := 1, b := 2)", "c"},
	    {"CASE WHEN a = 1 THEN 'x,y' ELSE 'z' END", "e"},
	    {"(a, b)", "c"},
	    {"{'k': [1, 2], 'j': {'n': (3, 4)}}", "d"},
	    {"'it''s, here'", "f"},
	    {"$$x, y$$", "z"},
	    {"E'a\\', b'", "w"},
	};
	for (auto &items : cases) {
		std::string text;
		for (size_t i = 0; i < items.size(); i++) {
			text += (i ? ", " : "") + std::string("c") + std::to_string(i) + " AS " + items[i];
		}
		auto masks = ReadMasks(text);
		bool same = masks.size() == items.size();
		for (size_t i = 0; same && i < items.size(); i++) {
			same = masks[i].first == "c" + std::to_string(i) && masks[i].second == Parsed(items[i]);
		}
		Check(same, "masks read as duckdb parses each: " + text);
	}
}

bool MasksRefused(const std::string &text) {
	try {
		ReadMasks(text);
	} catch (std::exception &) {
		return true;
	}
	return false;
}

void MaskRefusals() {
	Check(MasksRefused("a AS 1 2"), "two expressions in one item are refused");
	Check(MasksRefused("a AS x(], b AS 1"),
	      "a closer of another bracket leaves the item open: refused, never re-split");
	Check(MasksRefused("a AS 1, a AS 2"), "a column masked twice is refused");
	Check(MasksRefused("a AS 1 -- note"), "a comment is refused");
	Check(MasksRefused("a AS 'open"), "an open literal is refused");
	Check(MasksRefused("a.b AS 1"), "a qualified column is refused");
	Check(ReadMasks("").empty() && ReadMasks(" , ").empty(), "no item, no mask");
}

//! spec 196: each mask's expression where it stands - its offset the split's, never looked for (a quoted column name
//! may hold the expression's text)
void MaskOffsets() {
	std::string text = "\"(SELECT 1)\" AS (SELECT 1), b AS 2";
	duckdb::vector<std::pair<duckdb::idx_t, std::string>> written;
	ReadMasks(text, &written);
	bool placed = written.size() == 2;
	for (auto &item : written) {
		placed = placed && text.compare(item.first, item.second.size(), item.second) == 0;
	}
	Check(placed && written[0].first == text.find(" AS (") + 4 && written[0].second == "(SELECT 1)",
	      "a mask's expression at its own place, not inside the column's quoted name");
	Check(placed && written[1].second == "2" && written[1].first == text.size() - 1, "the second item's expression");
}

void Tokens() {
	bool open = false, comment = false;
	auto tokens = SqlTokens("a, \"b,c\" -- note", &open, &comment);
	Check(tokens.size() == 3 && tokens[2].text == "\"b,c\"" && !open && comment,
	      "a quoted name is one token; a comment is noted");
	SqlTokens("a, 'b", &open, &comment);
	Check(open && !comment, "a text ending inside a literal is open");
	SqlTokens("a /* x", &open, nullptr);
	Check(open, "a text ending inside a comment is open");
	SqlTokens("'--', \"/*\"", nullptr, &comment);
	Check(!comment, "-- inside a literal and /* inside a quoted name are no comment");
	tokens = SqlTokens("main /* c */ . `t`");
	Check(tokens.size() == 3 && tokens[1].text == "." && tokens[2].text == "`t`",
	      "comments are no tokens; a backtick name is one");
}

//! spec 158: an object's declared list is a SELECT list read by duckdb's parser - `name`, `<expr> AS name`,
//! `name: <expr>`, `a.b` a column `b`; the expression as duckdb prints it
std::string Declared(const std::string &list) {
	std::string out;
	for (auto &column : SplitDeclaredColumns(list, "the list")) {
		out += "[" + column.name + "|" + column.expr + "]";
	}
	return out;
}

bool Refused(const std::string &list) {
	try {
		SplitDeclaredColumns(list, "the list");
	} catch (std::exception &) {
		return true;
	}
	return false;
}

void DeclaredColumns() {
	std::vector<std::pair<std::string, std::string>> cases = {
	    {"id, name", "[id|][name|]"},
	    {"upper(ssn) AS u, cast(x AS INT) AS y", "[u|upper(ssn)][y|CAST(x AS INTEGER)]"},
	    {"w: id * 2", "[w|(id * 2)]"},
	    {"\"odd name\", \"a,b\", 1 AS \"x\"\"y\"", "[odd name|][a,b|][x\"y|1]"},
	    {"x AS \"As\", 'a,b' AS s", "[As|x][s|'a,b']"},
	    {"s.x, s . y", "[x|s.x][y|s.y]"},
	    {"['a', 'b'] AS t, MAP {'k': 1} AS m", "[t|list_value('a', 'b')][m|\"map\"(list_value('k'), list_value(1))]"},
	    {"id AS id", "[id|id]"},
	};
	for (auto &entry : cases) {
		auto got = Declared(entry.first);
		Check(got == entry.second, "declared " + entry.first + " -> " + got);
	}
	Check(Refused("id -- note"), "a comment is refused");
	Check(Refused("id, /* x */ y"), "a closed comment is refused");
	Check(Refused("id, 'open"), "an open literal is refused");
	Check(Refused("x AS \"a.b\""), "a name holding . is refused");
	Check(Refused("x AS \"a[1]\""), "a name holding [ is refused");
	Check(Refused("ssn = NULL"), "an expression without a name (the old `name = expr`) is refused");
	Check(Refused("id NOT NULL"), "a NULL mark is refused");
	Check(Refused("*"), "a star is refused");
	Check(Refused("#2 AS b"), "a positional reference is refused");
	Check(Refused("id FROM t"), "a clause after the list is refused");
	Check(Refused("id, upper(id) AS id"), "a name written twice is refused");
}

} // namespace

int main() {
	MaskDifferential();
	MaskRefusals();
	MaskOffsets();
	Tokens();
	DeclaredColumns();
	if (failures) {
		std::cout << failures << " FAILED\n";
		return 1;
	}
	std::cout << "PASS\n";
	return 0;
}
