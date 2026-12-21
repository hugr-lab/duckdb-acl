// Spec 227: PrincipalIdentity - the one answer to "is this the same caller" (a session's owner, a ticket's, a moved
// state's, a pool's record). Two principals that differ in the issuer, the subject, a role or a claim are two; the
// order of roles and claims says nothing; and a value that holds what looks like a separator is never read as two
// values. Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_policy.hpp"

using namespace acl_test;
using duckdb::acl::Principal;
using duckdb::acl::PrincipalIdentity;

static Principal Someone() {
	Principal who;
	who.issuer = "https://idp-a.example";
	who.subject = "u-1";
	who.roles = {"analyst", "reader"};
	who.claims["tenant"] = "acme";
	who.claims["region"] = "north";
	return who;
}

int main(int argc, char *argv[]) {
	return RunMain("a principal's identity (spec 227)", [&] {
		const auto base = PrincipalIdentity(Someone());

		Scenario("one principal is one identity, in any order", [&] {
			Check(PrincipalIdentity(Someone()) == base, "the same principal differs from itself");
			auto who = Someone();
			who.roles = {"reader", "analyst"};
			who.claims.clear();
			who.claims["region"] = "north";
			who.claims["tenant"] = "acme";
			Check(PrincipalIdentity(who) == base, "the order of roles or claims made another principal");
		});

		Scenario("each part tells two principals apart", [&] {
			auto issuer = Someone();
			issuer.issuer = "https://idp-b.example";
			Check(PrincipalIdentity(issuer) != base, "another issuer's subject is the same principal");
			auto subject = Someone();
			subject.subject = "u-2";
			Check(PrincipalIdentity(subject) != base, "another subject is the same principal");
			auto role = Someone();
			role.roles.push_back("writer");
			Check(PrincipalIdentity(role) != base, "one more role is the same principal");
			auto claim = Someone();
			claim.claims["tenant"] = "globex";
			Check(PrincipalIdentity(claim) != base, "another claim value is the same principal");
		});

		Scenario("a value with separators inside is one value", [&] {
			for (const char *separator : {"\x1c", "\x1d", "\x1e", "\x1f", ":", ";", ","}) {
				auto one = Someone();
				one.roles = {std::string("a") + separator + "b"};
				auto two = Someone();
				two.roles = {"a", "b"};
				Check(PrincipalIdentity(one) != PrincipalIdentity(two), "one role read as two");
				one = Someone();
				one.issuer = std::string("i") + separator + "s";
				one.subject = "u";
				two = Someone();
				two.issuer = "i";
				two.subject = std::string("s") + separator + "u";
				Check(PrincipalIdentity(one) != PrincipalIdentity(two), "the issuer and the subject run together");
				one = Someone();
				one.claims.clear();
				one.claims["k"] = std::string("v") + separator + "k2" + separator + "v2";
				two = Someone();
				two.claims.clear();
				two.claims["k"] = "v";
				two.claims["k2"] = "v2";
				Check(PrincipalIdentity(one) != PrincipalIdentity(two), "one claim read as two");
			}
			auto forged = Someone();
			forged.roles = {"1:a1:b"};
			auto plain = Someone();
			plain.roles = {"a", "b"};
			Check(PrincipalIdentity(forged) != PrincipalIdentity(plain), "a role that spells lengths read as two");
		});

		Scenario("a role is no claim", [&] {
			Principal role;
			role.roles = {"k", "v"};
			Principal claim;
			claim.claims["k"] = "v";
			Check(PrincipalIdentity(role) != PrincipalIdentity(claim), "roles and claims run together");
		});
	});
}
