// spec 221: what acl answers while its instance is torn down. The instance goes when its last shared_ptr does; until
// its object cache is reset, the policy store and the audit registry are alive while the instance is not - acl-otel's
// metrics thread reads every gauge in that window. A reading there is a fallback or -1, never a throw: an exception
// on a thread nobody catches on stops the process ("acl catalog: database instance is gone").
#include "acl_test_util.hpp"

#include "acl_audit.hpp"
#include "acl_policy.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <functional>
#include <string>

using namespace duckdb;
using namespace acl_test;

namespace {

//! An entry of the instance's object cache whose destruction runs a probe - while the instance is torn down
struct Probe : public ObjectCacheEntry {
	std::function<void()> run;
	~Probe() override {
		if (run) {
			run();
		}
	}
	string GetObjectType() override {
		return "acl_test_instance_gone_probe";
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // never evicted
	}
};

} // namespace

int main(int argc, char *argv[]) {
	return RunMain("spec 221: a reading while the instance is torn down", [] {
		std::string threw = "the probe did not run";
		int64_t max_sessions = -2;
		size_t readings = 0;
		{
			DBConfig config;
			DuckDB db(nullptr, &config);
			{
				Connection con(db);
				Exec(con, "LOAD acl");
				Exec(con, "ATTACH ':memory:' AS store");
				Exec(con, "SELECT acl_use_db('store','acl',true)");
				Exec(con, "SET GLOBAL acl_max_sessions = 7");
			}
			auto store = acl::PolicyStore::Of(*db.instance);
			if (!Check(store != nullptr && store->hooks != nullptr, "the instance has a policy store and its gauges")) {
				return;
			}
			auto hooks = store->hooks;
			auto probe = make_shared_ptr<Probe>();
			probe->run = [&threw, &max_sessions, &readings, store, hooks]() {
				try {
					// what acl-otel's metrics tick reads, then a setting the store reads through the instance
					readings = hooks->Gauges().Snapshot().size();
					max_sessions = store->MaxSessions();
					threw.clear();
				} catch (std::exception &ex) {
					threw = ex.what();
				}
			};
			db.instance->GetObjectCache().Put("acl_test_instance_gone_probe", probe);
		}
		Check(threw.empty(), "every gauge reads while the instance is torn down, none throws: " + threw);
		Check(readings > 0, "...the gauges answered: " + std::to_string(readings));
		Check(max_sessions == 1000, "...and a setting read then is its fallback (1000), not the instance's 7: " +
		                                std::to_string(max_sessions));
	});
}
