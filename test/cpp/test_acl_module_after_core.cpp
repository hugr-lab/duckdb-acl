// spec 200 stage 4b: a module that builds acl in (hugr-node) registers its management rules AFTER LoadAclCore, in its
// own load - acl's grammars are compiled when that load ends, so the module's statements are read on every connection,
// the one open before the load included. Compiled at LoadAclCore, the grammar froze the registry and the module's load
// failed ("registered after the first management statement was read"). Build + run via `GEN=ninja make test-cpp`.
#include "acl_test_util.hpp"
#include "acl_extension.hpp"
#include "acl_mgmt_rules.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

// TOYNODE '<id>': compiled to acl_session_kill(id)
arena_ptr<TransformResultValue> FinalizeToyNode(PEGTransformer &transformer, ParseResult &parse_result) {
	acl::MgmtCall call(transformer, "acl_session_kill");
	call.Arg(Value(call.Quoted(parse_result.Cast<ListParseResult>().GetChild(1), "a session id")));
	return call.Result();
}

//! hugr_node's load in small: acl's whole load, then the module's rules
class ToyNodeExtension : public Extension {
public:
	void Load(ExtensionLoader &loader) override {
		LoadAclCore(loader);
		vector<GrammarChange> rules;
		rules.push_back(
		    GrammarChange::AddRule("AclToynodeStatement <- 'TOYNODE' AclQuotedValue", acl::MgmtStart<FinalizeToyNode>));
		acl::RegisterMgmtRules("toynode", {{"AclToynodeStatement", {}, ""}}, std::move(rules),
		                       "TOYNODE expects '<id>'");
	}
	std::string Name() override {
		return "toy_node";
	}
	std::string Version() const override {
		return "";
	}
};

std::string Compiled(Connection &con, const std::string &text) {
	try {
		std::string out;
		for (auto &statement : con.ExtractStatements(text)) {
			out += (out.empty() ? "" : "; ") + statement->ToString();
		}
		return out;
	} catch (std::exception &ex) {
		return std::string("error: ") + ErrorData(ex).Message();
	}
}

bool Has(const std::string &text, const std::string &needle) {
	return text.find(needle) != std::string::npos;
}

} // namespace

int main() {
	DBConfig config;
	config.options.load_extensions = false; // acl is linked in: loaded by the module below, as hugr_node loads it
	DuckDB db(nullptr, &config);
	Connection early(db); // open before the load, as a gateway's pool may be

	Scenario("a module registering its rules after LoadAclCore loads", [&] {
		try {
			db.LoadStaticExtension<ToyNodeExtension>();
			Check(true, "the module's load");
		} catch (std::exception &ex) {
			Check(false, "the module's load: " + ErrorData(ex).Message());
		}
	});

	Scenario("its statements are read on the connections open before the load and after", [&] {
		Exec(early, "SET GLOBAL acl_allow_anonymous_admin=true");
		auto before = Compiled(early, "ACL ADMIN TOYNODE '7'");
		Check(Has(before, "acl_session_kill('7')"), "the connection open before the load: " + before);
		Connection late(db);
		auto after = Compiled(late, "ACL ADMIN TOYNODE '8'");
		Check(Has(after, "acl_session_kill('8')"), "a connection opened after it: " + after);
		auto acl_own = Compiled(late, "ACL ADMIN KILL SESSION '9'");
		Check(Has(acl_own, "acl_session_kill('9')"), "acl's own statements beside it: " + acl_own);
	});

	std::cout << (failures == 0 ? "PASS" : "FAIL") << "\n";
	return failures == 0 ? 0 : 1;
}
