// ldap::repository, async and over the blocking facades, against the scripted mock server
// (mock_ldap.hpp) and the threaded one (server_thread.hpp).
#include "jhetz/ldap/client.hpp"
#include "jhetz/ldap/connection.hpp"
#include "jhetz/ldap/extended_operations.hpp"
#include "jhetz/ldap/repository.hpp"
#include "jhetz/ldap/sync_extended_operations.hpp"
#include "jhetz/ldap/sync_repository.hpp"
#include "mock_ldap.hpp"
#include "net_test_support.hpp"
#include "server_thread.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace ldap = jhetz::ldap;
using namespace jhetz::ldap::test;

namespace {

struct person
{
	std::string uid;
	std::optional<std::string> mail;
	std::int64_t uid_number = 0;
	std::chrono::sys_seconds modified{};
};

struct badly_typed
{
	std::int64_t uid = 0;// uid is a DirectoryString: syntax error
};

struct card
{
	std::string cn;
};

template<class R>
concept has_streams = requires(R &r, ldap::filter f) {
	r.search_stream();
	r.search_paged_stream(f, 1);
};

struct posix_card
{
	std::string cn;
	std::int64_t uid_number = 0;
};

struct labelled_card
{
	std::string cn;
	std::optional<std::string> description;
};

struct surnamed
{
	std::string cn;
	std::optional<std::string> surname;
};

struct certified_card
{
	std::string cn;
	std::optional<std::string> english_cn;
	std::vector<ldap::binary> certificates;
};

struct english_certified
{
	std::string cn;
	std::vector<ldap::binary> certificates;
};

struct photo_card
{
	std::string cn;
	std::optional<ldap::binary> photo;
	std::string csn;
};

struct badly_typed_photo
{
	std::int64_t cn = 0;// cn is a DirectoryString: syntax error
	std::optional<ldap::binary> photo;
};

struct large_group
{
	std::string cn;
	std::vector<std::string> members;
	std::string csn;
};

}// namespace

template<>
constexpr auto ldap::mapping<person> = ldap::describe(ldap::object_class("inetOrgPerson"),
  ldap::field<&person::uid>("uid"),
  ldap::field<&person::mail>("mail"),
  ldap::field<&person::uid_number>("uidNumber"),
  ldap::field<&person::modified>("modifyTimestamp", ldap::read_only));

template<>
constexpr auto ldap::mapping<badly_typed> =
  ldap::describe(ldap::object_class("inetOrgPerson"), ldap::field<&badly_typed::uid>("uid"));

template<>
constexpr auto ldap::mapping<card> = ldap::describe(ldap::object_class("person"), ldap::field<&card::cn>("cn"));

template<>
constexpr auto ldap::mapping<posix_card> = ldap::describe(ldap::object_class("person"),
  ldap::auxiliary_class("posixAccount"),
  ldap::field<&posix_card::cn>("cn"),
  ldap::field<&posix_card::uid_number>("uidNumber"));

template<>
constexpr auto ldap::mapping<labelled_card> = ldap::describe(ldap::object_class("person"),
  ldap::field<&labelled_card::cn>("cn"),
  ldap::field<&labelled_card::description>("description"));

template<>
constexpr auto ldap::mapping<surnamed> = ldap::describe(ldap::object_class("person"),
  ldap::field<&surnamed::cn>("cn"),
  ldap::field<&surnamed::surname>("surname"));

template<>
constexpr auto ldap::mapping<certified_card> = ldap::describe(ldap::field<&certified_card::cn>("cn"),
  ldap::field<&certified_card::english_cn>("cn;lang-en"),
  ldap::field<&certified_card::certificates>("userCertificate;binary"));

template<>
constexpr auto ldap::mapping<english_certified> = ldap::describe(ldap::field<&english_certified::cn>("cn"),
  ldap::field<&english_certified::certificates>("userCertificate;lang-en;binary"));

template<>
constexpr auto ldap::mapping<photo_card> = ldap::describe(ldap::field<&photo_card::cn>("cn"),
  ldap::field<&photo_card::photo>("jpegPhoto"),
  ldap::field<&photo_card::csn>("entryCSN", ldap::read_only));

template<>
constexpr auto ldap::mapping<badly_typed_photo> =
  ldap::describe(ldap::field<&badly_typed_photo::cn>("cn"), ldap::field<&badly_typed_photo::photo>("jpegPhoto"));

template<>
constexpr auto ldap::mapping<large_group> = ldap::describe(ldap::object_class("groupOfNames"),
  ldap::field<&large_group::cn>("cn"),
  ldap::field<&large_group::members>("member"),
  ldap::field<&large_group::csn>("entryCSN", ldap::read_only));

static_assert(ldap::directory<ldap::connection>);
static_assert(ldap::directory<ldap::client>);
static_assert(ldap::sync::directory<ldap::sync::connection>);
static_assert(ldap::sync::directory<ldap::sync::client>);
static_assert(ldap::sync::directory<ldap::sync::lease>);
static_assert(ldap::sync::directory<ldap::sync::exclusive_lease>);
static_assert(ldap::extended_directory<ldap::connection>);
static_assert(ldap::extended_directory<ldap::client>);
static_assert(!ldap::sync::directory<ldap::connection>);
static_assert(!ldap::sync::directory<const ldap::sync::connection>);

namespace {

using compared = ldap::result<ldap::compare_result>;
template<class D> using compare_of = decltype(std::declval<D &>().compare(ldap::compare_params{}));

}// namespace

static_assert(std::is_same_v<compare_of<ldap::connection>, boost::capy::task<compared>>);
static_assert(std::is_same_v<decltype(std::declval<ldap::lease &>()->compare(ldap::compare_params{})),
  boost::capy::task<compared>>);
static_assert(std::is_same_v<compare_of<ldap::client>, boost::capy::task<compared>>);
static_assert(std::is_same_v<compare_of<ldap::sync::connection>, compared>);
static_assert(std::is_same_v<compare_of<ldap::sync::lease>, compared>);
static_assert(std::is_same_v<compare_of<ldap::sync::exclusive_lease>, compared>);
static_assert(std::is_same_v<compare_of<ldap::sync::client>, compared>);

namespace {

const ldap::dn people_base{ "ou=people,dc=example,dc=org" };

auto person_entry(std::int32_t id, std::string_view uid, std::string_view number) -> ldap::message
{
	return ldap::message{ id,
		ldap::search_result_entry{ "uid=" + std::string(uid) + ",ou=people,dc=example,dc=org",
		  { { "uid", { uid } }, { "uidNumber", { number } }, { "modifyTimestamp", { "20250101000000Z" } } } } };
}

auto root_dse(std::int32_t id) -> ldap::message
{
	return ldap::message{ id, ldap::search_result_entry{ "", { { "subschemaSubentry", { "cn=Subschema" } } } } };
}

auto subschema(std::int32_t id) -> ldap::message
{
	return ldap::message{ id,
		ldap::search_result_entry{ "cn=Subschema",
		  { { "attributeTypes",
			  { "( 0.9.2342.19200300.100.1.1 NAME 'uid' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )",
				"( 0.9.2342.19200300.100.1.3 NAME 'mail' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
				"( 1.3.6.1.1.1.1.0 NAME 'uidNumber' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )",
				// NOLINTNEXTLINE(bugprone-suspicious-missing-comma): one definition, wrapped at the column limit
				"( 2.5.18.2 NAME 'modifyTimestamp' SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE "
				"NO-USER-MODIFICATION )" } },
			{ "objectClasses", { "( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' STRUCTURAL )" } } } } };
}

// cn with an equality rule, jpegPhoto without one, entryCSN read-only.
auto photo_subschema(std::int32_t id) -> ldap::message
{
	return ldap::message{ id,
		ldap::search_result_entry{ "cn=Subschema",
		  { { "attributeTypes",
			  { "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
				"( 0.9.2342.19200300.100.1.60 NAME 'jpegPhoto' SYNTAX 1.3.6.1.4.1.1466.115.121.1.28 )",
				// NOLINTNEXTLINE(bugprone-suspicious-missing-comma): one definition, wrapped at the column limit
				"( 1.3.6.1.4.1.4203.666.1.7 NAME 'entryCSN' EQUALITY CSNMatch SYNTAX 1.3.6.1.4.1.4203.666.11.2.1 "
				"SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )" } },
			{ "objectClasses", { "( 2.5.6.6 NAME 'person' STRUCTURAL MUST cn )" } } } } };
}

auto ok(std::int32_t id, const auto &response) -> ldap::message
{
	return ldap::message{ id, std::remove_cvref_t<decltype(response)>{ ldap::ldap_result{ 0 } } };
}

}// namespace

TEST_CASE("repository: dn_of escapes the naming value under the base", "[net][repository]")
{
	mock_ldap m;
	const ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	auto d = s.dn_of("a,b+c \xC3\xA9");
	REQUIRE(d.has_value());
	CHECK(d->to_string() == "uid=a\\,b\\+c \xC3\xA9,ou=people,dc=example,dc=org");
	CHECK(d->parent() == people_base);

	auto bad = s.dn_of("j\xC3");
	REQUIRE_FALSE(bad.has_value());
	CHECK(bad.error().code == ldap::client_errc::encode_error);
	CHECK_THAT(std::string(bad.error().context), Catch::Matchers::StartsWith("attribute uid: "));
}

TEST_CASE("repository: get reads one entry with a base-object search", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "jdoe", "1000"), done_msg(1) }),
	  answer({ done_msg(2, 32, "ou=people,dc=example,dc=org", "no such entry") }),
	  answer({ done_msg(3) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto found = m.run(s.get("jdoe"));
	REQUIRE(found.has_value());
	REQUIRE(found->has_value());
	CHECK((*found)->uid == "jdoe");
	CHECK((*found)->uid_number == 1000);

	// noSuchObject, or an entry that is not of T's object classes: nullopt.
	auto missing = m.run(s.get("nobody"));
	REQUIRE(missing.has_value());
	CHECK_FALSE(missing->has_value());
	auto other = m.run(s.get_at(ldap::dn{ "cn=config" }));
	REQUIRE(other.has_value());
	CHECK_FALSE(other->has_value());
	m.check_server();

	REQUIRE(m.log.received.size() == 3);
	const auto &sr = std::get<ldap::search_request>(m.log.received[0].op);
	CHECK(sr.base_object == "uid=jdoe,ou=people,dc=example,dc=org");
	CHECK(sr.scope == ldap::search_scope::base_object);
	CHECK(sr.filter.to_string() == "(&(objectClass=inetOrgPerson)(objectClass=*))");
	CHECK(sr.attributes == ldap::string_list{ "uid", "mail", "uidNumber", "modifyTimestamp" });
	CHECK(std::get<ldap::search_request>(m.log.received[2].op).base_object == "cn=config");
}

TEST_CASE("repository: require fails with no_such_object when get finds nothing", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "jdoe", "1000"), done_msg(1) }),
	  answer({ done_msg(2, 32, "ou=people,dc=example,dc=org", "no such entry") }),
	  answer({ done_msg(3, 50, "", "no access") }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto found = m.run(s.require("jdoe"));
	REQUIRE(found.has_value());
	CHECK(found->uid == "jdoe");
	auto missing = m.run(s.require_at(ldap::dn{ "uid=nobody,ou=people,dc=example,dc=org" }));
	REQUIRE_FALSE(missing.has_value());
	CHECK(missing.error().code == ldap::errc::no_such_object);
	CHECK(std::string(missing.error().context) == "search uid=nobody,ou=people,dc=example,dc=org: no entry");
	auto denied = m.run(s.require("jdoe"));
	REQUIRE_FALSE(denied.has_value());
	CHECK(denied.error().code == ldap::errc::insufficient_access_rights);
	auto bad_key = m.run(s.require("j\xC3"));
	REQUIRE_FALSE(bad_key.has_value());
	CHECK(bad_key.error().code == ldap::client_errc::encode_error);
	m.check_server();
}

TEST_CASE("repository: get returns the other errors and decode failures", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ done_msg(1, 50, "", "no access") }), answer({ person_entry(2, "jdoe", "x"), done_msg(2) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	auto denied = m.run(s.get("jdoe"));
	REQUIRE_FALSE(denied.has_value());
	CHECK(denied.error().code == ldap::errc::insufficient_access_rights);
	auto bad = m.run(s.get("jdoe"));
	REQUIRE_FALSE(bad.has_value());
	CHECK(bad.error().code == ldap::client_errc::conversion_failed);
	CHECK(std::string(bad.error().context)
		  == "search uid=jdoe,ou=people,dc=example,dc=org: entry uid=jdoe,ou=people,dc=example,dc=org: attribute "
			 "uidNumber: not an integer (1-octet value)");
	m.check_server();
}

TEST_CASE("repository: a read fails on an attribute answered for no member", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ ldap::message{ 1,
						 ldap::search_result_entry{
						   "cn=X,ou=people,dc=example,dc=org", { { "cn", { "X" } }, { "sn", { "Y" } } } } },
				done_msg(1) }),
	  answer(
		{ ldap::message{ 2,
			ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org", { { "cn", { "X" } }, { "sn", { "Y" } } } } },
		  done_msg(2) }),
	  answer({ ldap::message{ 3,
				 ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
				   { { "CN", { "X" } }, { "description;lang-fr", { "Bonjour" } } } } },
		done_msg(3) }) });
	ldap::repository aliased(m.conn, people_base, ldap::named_by<&surnamed::cn>);
	auto got = m.run(aliased.get("X"));
	REQUIRE_FALSE(got.has_value());
	CHECK(got.error().code == ldap::client_errc::schema_mismatch);
	CHECK(std::string(got.error().context)
		  == "search cn=X,ou=people,dc=example,dc=org: entry cn=X,ou=people,dc=example,dc=org: attribute sn returned "
			 "for no member");
	auto found = m.run(aliased.search());
	REQUIRE_FALSE(found.has_value());
	CHECK(found.error().code == ldap::client_errc::schema_mismatch);

	ldap::repository labelled(m.conn, people_base, ldap::named_by<&labelled_card::cn>);
	auto tagged = m.run(labelled.get("X"));
	REQUIRE(tagged.has_value());
	REQUIRE(tagged->has_value());
	CHECK_FALSE((*tagged)->description.has_value());
	m.check_server();
}

TEST_CASE("repository: a read accepts a member mapped with options, answered in any case", "[net][repository]")
{
	const auto card = [](std::int32_t id, std::string_view cn, std::string_view english, std::string_view certificate) {
		return ldap::message{ id,
			ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
			  { { cn, { "X" } }, { english, { "Ecks" } }, { certificate, { "der" } } } } };
	};
	mock_ldap m;
	m.serve({ answer({ card(1, "cn", "cn;lang-en", "userCertificate;binary"), done_msg(1) }),
	  answer({ card(2, "CN", "CN;LANG-EN", "USERCERTIFICATE;BINARY"), done_msg(2) }),
	  answer({ ldap::message{ 3,
				 ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
				   { { "cn", { "X" } }, { "cn;lang-en", { "Ecks" } }, { "sn", { "Y" } } } } },
		done_msg(3) }),
	  answer({ card(4, "cn", "cn;lang-en", "userCertificate"), done_msg(4) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&certified_card::cn>);
	const ldap::binary der{ std::byte{ 'd' }, std::byte{ 'e' }, std::byte{ 'r' } };
	for (int i = 0; i < 2; ++i) {
		auto got = m.run(s.get("X"));
		REQUIRE(got.has_value());
		REQUIRE(got->has_value());
		CHECK((*got)->english_cn == "Ecks");
		CHECK((*got)->certificates == std::vector<ldap::binary>{ der });
	}
	auto refused = m.run(s.get("X"));
	REQUIRE_FALSE(refused.has_value());
	CHECK(refused.error().code == ldap::client_errc::schema_mismatch);
	CHECK_THAT(std::string(refused.error().context), Catch::Matchers::EndsWith("attribute sn returned for no member"));
	auto plain = m.run(s.get("X"));
	REQUIRE_FALSE(plain.has_value());
	CHECK(plain.error().code == ldap::client_errc::schema_mismatch);
	CHECK_THAT(std::string(plain.error().context),
	  Catch::Matchers::EndsWith("attribute userCertificate returned for no member"));
	m.check_server();
}

TEST_CASE("repository: a read compares option sets, and refuses an option superset", "[net][repository]")
{
	const auto entry = [](std::int32_t id, std::string_view english, std::string_view certificate) {
		return ldap::message{ id,
			ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
			  { { "cn", { "X" } }, { english, { "Ecks" } }, { certificate, { "der" } } } } };
	};
	mock_ldap m;
	m.serve({ answer({ entry(1, "cn;LANG-EN", "userCertificate;binary"), done_msg(1) }),
	  answer({ entry(2, "cn;lang-en", "userCertificate;binary;lang-en"), done_msg(2) }),
	  answer({ entry(3, "cn;lang-en;x-foo", "userCertificate;binary"), done_msg(3) }),
	  answer({ entry(4, "cn;lang-fr", "userCertificate;binary;range=0-*"), done_msg(4) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&certified_card::cn>);
	auto plain = m.run(s.get("X"));
	REQUIRE(plain.has_value());
	REQUIRE(plain->has_value());
	CHECK((*plain)->english_cn == "Ecks");
	auto superset_certificate = m.run(s.get("X"));
	REQUIRE_FALSE(superset_certificate.has_value());
	CHECK(superset_certificate.error().code == ldap::client_errc::schema_mismatch);
	CHECK_THAT(std::string(superset_certificate.error().context),
	  Catch::Matchers::EndsWith("attribute userCertificate;binary;lang-en returned for no member"));
	auto superset_cn = m.run(s.get("X"));
	REQUIRE_FALSE(superset_cn.has_value());
	CHECK(superset_cn.error().code == ldap::client_errc::schema_mismatch);
	CHECK_THAT(std::string(superset_cn.error().context),
	  Catch::Matchers::EndsWith("attribute cn;lang-en;x-foo returned for no member"));
	auto ranged = m.run(s.get("X"));
	REQUIRE_FALSE(ranged.has_value());
	CHECK(ranged.error().code == ldap::client_errc::incomplete_values);
	m.check_server();
}

TEST_CASE("repository: a read decodes a member mapped with options answered in another order", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ ldap::message{ 1,
						 ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
						   { { "cn", { "X" } }, { "userCertificate;binary;lang-en", { "der" } } } } },
				done_msg(1) }),
	  answer({ ldap::message{ 2,
				 ldap::search_result_entry{ "cn=X,ou=people,dc=example,dc=org",
				   { { "cn", { "X" } }, { "userCertificate;lang-en;binary;x-foo", { "der" } } } } },
		done_msg(2) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&english_certified::cn>);
	auto got = m.run(s.get("X"));
	REQUIRE(got.has_value());
	REQUIRE(got->has_value());
	const ldap::binary der{ std::byte{ 'd' }, std::byte{ 'e' }, std::byte{ 'r' } };
	CHECK((*got)->certificates == std::vector<ldap::binary>{ der });
	auto superset = m.run(s.get("X"));
	REQUIRE_FALSE(superset.has_value());
	CHECK(superset.error().code == ldap::client_errc::schema_mismatch);
	CHECK_THAT(std::string(superset.error().context),
	  Catch::Matchers::EndsWith("attribute userCertificate;lang-en;binary;x-foo returned for no member"));
	m.check_server();
}

TEST_CASE("repository: get fails on a limit code with no entry", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ done_msg(1, 3, "", "time limit") }),
	  answer({ done_msg(2, 11, "", "admin limit") }),
	  answer({ person_entry(3, "jdoe", "1000"), done_msg(3, 3) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	auto timed_out = m.run(s.get("jdoe"));
	REQUIRE_FALSE(timed_out.has_value());
	CHECK(timed_out.error().code == ldap::errc::time_limit_exceeded);
	CHECK(timed_out.error().diagnostic_message == "time limit");
	CHECK(std::string(timed_out.error().context) == "search uid=jdoe,ou=people,dc=example,dc=org");
	auto limited = m.run(s.get("jdoe"));
	REQUIRE_FALSE(limited.has_value());
	CHECK(limited.error().code == ldap::errc::admin_limit_exceeded);
	// The entry came back: it is the result.
	auto found = m.run(s.get("jdoe"));
	REQUIRE(found.has_value());
	REQUIRE(found->has_value());
	CHECK((*found)->uid == "jdoe");
	m.check_server();
}

TEST_CASE("repository: add, modify and remove name the entry from the key", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ ok(1, ldap::add_response{}) }),
	  answer({ ok(2, ldap::modify_response{}) }),
	  answer({ ok(3, ldap::modify_response{}) }),
	  answer({ ok(4, ldap::del_response{}) }),
	  answer({ ok(5, ldap::del_response{}) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	const ldap::dn jdoe{ "uid=jdoe,ou=people,dc=example,dc=org" };

	REQUIRE(m.run(s.add(person{ .uid = "jdoe", .mail = "j@example.org", .uid_number = 1000 })).has_value());
	REQUIRE(m.run(s.modify("jdoe", { ldap::replace<&person::mail>("john@example.org") })).has_value());
	REQUIRE(m.run(s.modify_at(ldap::dn{ "cn=jdoe,ou=other,dc=example,dc=org" }, { ldap::remove<&person::mail>() }))
		.has_value());
	REQUIRE(m.run(s.remove("jdoe")).has_value());
	REQUIRE(m.run(s.remove_at(ldap::dn{ "cn=jdoe,ou=other,dc=example,dc=org" })).has_value());
	m.check_server();

	using op = ldap::modify_operation;
	REQUIRE(m.log.received.size() == 5);
	CHECK(m.log.received[0]
		  == ldap::message{ 1,
			ldap::add_request{ jdoe.to_string(),
			  { { "objectClass", { "inetOrgPerson" } },
				{ "uid", { "jdoe" } },
				{ "mail", { "j@example.org" } },
				{ "uidNumber", { "1000" } } } } });
	CHECK(m.log.received[1]
		  == ldap::message{
			2, ldap::modify_request{ jdoe.to_string(), { { op::replace, { "mail", { "john@example.org" } } } } } });
	CHECK(m.log.received[2]
		  == ldap::message{
			3, ldap::modify_request{ "cn=jdoe,ou=other,dc=example,dc=org", { { op::delete_, { "mail", {} } } } } });
	CHECK(m.log.received[3] == ldap::message{ 4, ldap::del_request{ jdoe.to_string() } });
	CHECK(m.log.received[4] == ldap::message{ 5, ldap::del_request{ "cn=jdoe,ou=other,dc=example,dc=org" } });
}

TEST_CASE("repository: auxiliary classes are added, not searched for", "[net][repository][auxiliary]")
{
	mock_ldap m;
	m.serve({ answer({ ok(1, ldap::add_response{}) }), answer({ done_msg(2) }), answer({ done_msg(3) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&posix_card::cn>);
	REQUIRE(m.run(s.add(posix_card{ .cn = "X", .uid_number = 7 })).has_value());
	REQUIRE(m.run(s.get("X")).has_value());
	REQUIRE(m.run(s.search(ldap::filters::field<&posix_card::uid_number>() == 7)).has_value());
	m.check_server();

	REQUIRE(m.log.received.size() == 3);
	CHECK(m.log.received[0]
		  == ldap::message{ 1,
			ldap::add_request{ "cn=X,ou=people,dc=example,dc=org",
			  { { "objectClass", { "person", "posixAccount" } }, { "cn", { "X" } }, { "uidNumber", { "7" } } } } });
	CHECK(std::get<ldap::search_request>(m.log.received[1].op).filter.to_string()
		  == "(&(objectClass=person)(objectClass=*))");
	CHECK(std::get<ldap::search_request>(m.log.received[2].op).filter.to_string()
		  == "(&(objectClass=person)(uidNumber=7))");
}

TEST_CASE("repository: update sends the members that differ in one modify", "[net][repository][update]")
{
	mock_ldap m;
	m.serve({ answer({ ok(1, ldap::modify_response{}) }), answer({ ok(2, ldap::modify_response{}) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	const person before{ .uid = "jdoe", .mail = "j@example.org", .uid_number = 1000 };
	const ldap::record<person> found{ .dn = ldap::dn{ "cn=John,ou=other,dc=example,dc=org" }, .value = before };

	person after = before;
	after.mail.reset();
	after.uid_number = 1001;
	after.modified = std::chrono::sys_seconds{ std::chrono::seconds{ 5 } };// read_only
	auto r = m.run(s.update(found, after));
	REQUIRE(r.has_value());
	CHECK(r->has_value());
	after.mail = "john@example.org";
	REQUIRE(m.run(s.update(before, after)).has_value());

	// Nothing differs: nothing sent.
	auto same = m.run(s.update(before, before));
	REQUIRE(same.has_value());
	CHECK_FALSE(same->has_value());

	// The naming member: refused, use rename().
	person renamed = before;
	renamed.uid = "john";
	auto refused = m.run(s.update(found, renamed));
	REQUIRE_FALSE(refused.has_value());
	CHECK(refused.error().code == ldap::client_errc::naming_value_changed);
	CHECK(refused.error().code == ldap::cond::invalid_input);
	CHECK(std::string(refused.error().context) == "modify cn=John,ou=other,dc=example,dc=org: uid: use rename()");

	person bad = before;
	bad.mail = "j\xFF";
	auto not_encoded = m.run(s.update(before, bad));
	REQUIRE_FALSE(not_encoded.has_value());
	CHECK(not_encoded.error().code == ldap::client_errc::encode_error);
	CHECK_THAT(std::string(not_encoded.error().context),
	  Catch::Matchers::StartsWith("modify uid=jdoe,ou=people,dc=example,dc=org: attribute mail: "));
	m.check_server();

	using op = ldap::modify_operation;
	REQUIRE(m.log.received.size() == 2);
	CHECK(m.log.received[0]
		  == ldap::message{ 1,
			ldap::modify_request{ "cn=John,ou=other,dc=example,dc=org",
			  { { op::delete_, { "mail", {} } }, { op::replace, { "uidNumber", { "1001" } } } } } });
	CHECK(
	  m.log.received[1]
	  == ldap::message{ 2,
		ldap::modify_request{ "uid=jdoe,ou=people,dc=example,dc=org",
		  { { op::replace, { "mail", { "john@example.org" } } }, { op::replace, { "uidNumber", { "1001" } } } } } });
}

TEST_CASE("repository: update_if carries an Assertion control", "[net][repository][update]")
{
	using op = ldap::modify_operation;
	using ldap::filters::attr;
	const auto assertion_of = [](const ldap::filter &f) {
		auto c = ldap::to_control(ldap::assertion{ .filter = f });
		REQUIRE(c.has_value());
		return *c;
	};
	const person before{ .uid = "jdoe",
		.mail = std::nullopt,
		.uid_number = 1000,
		.modified = std::chrono::sys_seconds{ std::chrono::seconds{ 5 } } };
	const ldap::record<person> found{ .dn = ldap::dn{ "cn=John,ou=other,dc=example,dc=org" }, .value = before };
	person after = before;
	after.uid_number = 1001;
	const ldap::modify_change number{ op::replace, { "uidNumber", { "1001" } } };
	const auto values = attr("uid") == "jdoe" && attr("uidNumber") == "1000";
	const auto version = attr("modifyTimestamp") == "19700101000005Z";
	constexpr auto modified = ldap::versioned_by<&person::modified>;

	SECTION("every mapped value, or the version member")
	{
		mock_ldap m;
		m.serve({ answer({ ok(1, ldap::modify_response{}) }),
		  answer({ ok(2, ldap::modify_response{}) }),
		  answer({ ok(3, ldap::modify_response{}) }),
		  answer({ ok(4, ldap::modify_response{}) }) });
		ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
		auto r = m.run(s.update_if(found, after));
		REQUIRE(r.has_value());
		CHECK(r->has_value());
		REQUIRE(m.run(s.update_if(before, after)).has_value());
		REQUIRE(m.run(s.update_if(found, after, modified)).has_value());
		REQUIRE(m.run(s.update_if(before, after, modified, { ldap::post_read{ .attributes = { "cn" } } })).has_value());
		m.check_server();

		const std::string other = "cn=John,ou=other,dc=example,dc=org";
		const std::string named = "uid=jdoe,ou=people,dc=example,dc=org";
		const auto post_read = ldap::to_control(ldap::post_read{ .attributes = { "cn" } });
		REQUIRE(post_read.has_value());
		REQUIRE(m.log.received.size() == 4);
		CHECK(
		  m.log.received[0] == ldap::message{ 1, ldap::modify_request{ other, { number } }, { assertion_of(values) } });
		CHECK(
		  m.log.received[1] == ldap::message{ 2, ldap::modify_request{ named, { number } }, { assertion_of(values) } });
		CHECK(m.log.received[2]
			  == ldap::message{ 3, ldap::modify_request{ other, { number } }, { assertion_of(version) } });
		CHECK(m.log.received[3]
			  == ldap::message{ 4, ldap::modify_request{ named, { number } }, { *post_read, assertion_of(version) } });
		CHECK(m.log.received[0].controls[0].criticality);
	}

	SECTION("an empty member: no absence clause, and the value is replaced")
	{
		mock_ldap m;
		m.serve({ answer({ ok(1, ldap::modify_response{}) }), answer({ ok(2, ldap::modify_response{}) }) });
		ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
		person filled = before;
		filled.mail = "jdoe@example.org";
		REQUIRE(m.run(s.update(found, filled)).has_value());
		REQUIRE(m.run(s.update_if(found, filled)).has_value());
		m.check_server();
		const ldap::modify_request replaced{ "cn=John,ou=other,dc=example,dc=org",
			{ { op::replace, { "mail", { "jdoe@example.org" } } } } };
		REQUIRE(m.log.received.size() == 2);
		CHECK(m.log.received[0] == ldap::message{ 1, replaced });
		CHECK(m.log.received[1] == ldap::message{ 2, replaced, { assertion_of(values) } });
	}

	SECTION("a concurrent change fails with assertionFailed")
	{
		mock_ldap m;
		m.serve({ answer({ ldap::message{ 1, ldap::modify_response{ ldap::ldap_result{ 122 } } } }) });
		ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
		auto r = m.run(s.update_if(found, after));
		REQUIRE_FALSE(r.has_value());
		CHECK(r.error().code == ldap::errc::assertion_failed);
		m.check_server();
	}

	SECTION("Samba's ExtendedResponse refusing the control fails with unavailableCriticalExtension")
	{
		mock_ldap m;
		m.serve({ answer({ ldap::message{ 1, ldap::extended_response{ ldap::ldap_result{ 12 } } } }),
		  answer({ ok(2, ldap::modify_response{}) }) });
		ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
		auto r = m.run(s.update_if(found, after));
		REQUIRE_FALSE(r.has_value());
		CHECK(r.error().code == ldap::errc::unavailable_critical_extension);
		CHECK(m.conn.is_open());
		REQUIRE(m.run(s.update(found, after)).has_value());
		m.check_server();
	}

	SECTION("refused before anything is sent")
	{
		mock_ldap m;
		m.serve({});
		ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

		auto same = m.run(s.update_if(before, before));
		REQUIRE(same.has_value());
		CHECK_FALSE(same->has_value());

		person renamed = before;
		renamed.uid = "john";
		auto refused = m.run(s.update_if(found, renamed));
		REQUIRE_FALSE(refused.has_value());
		CHECK(refused.error().code == ldap::client_errc::naming_value_changed);

		auto no_version = m.run(s.update_if(found, after, ldap::versioned_by<&person::mail>));
		REQUIRE_FALSE(no_version.has_value());
		CHECK(no_version.error().code == ldap::client_errc::missing_attribute);
		CHECK(std::string(no_version.error().context) == "modify cn=John,ou=other,dc=example,dc=org: attribute mail");

		auto own = m.run(s.update_if(found, after, { ldap::assertion{ .filter = attr("cn") == "x" } }));
		REQUIRE_FALSE(own.has_value());
		CHECK(own.error().code == ldap::client_errc::encode_error);
		CHECK(std::string(own.error().context)
			  == "modify cn=John,ou=other,dc=example,dc=org: assertion: update_if sends its own");
		auto raw = m.run(s.update_if(found, after, { ldap::control(ldap::assertion_oid, true) }));
		REQUIRE_FALSE(raw.has_value());
		CHECK(raw.error().code == ldap::client_errc::encode_error);

		person bad = before;
		bad.uid_number = 1001;
		person bad_original = before;
		bad_original.mail = "j\xFF";
		auto not_encoded = m.run(s.update_if(bad_original, bad));
		REQUIRE_FALSE(not_encoded.has_value());
		CHECK(not_encoded.error().code == ldap::client_errc::encode_error);
		m.check_server();
		CHECK(m.log.received.empty());
	}
}

TEST_CASE("repository: update_if's default filter has a size limit", "[net][repository][update]")
{
	large_group before{ .cn = "big", .members = {}, .csn = "1" };
	for (std::size_t i = 0; i < ldap::max_filter_elements; ++i) {
		before.members.push_back("m" + std::to_string(i));
	}
	large_group after = before;
	after.members.emplace_back("new");

	mock_ldap m;
	m.serve({ answer({ ok(1, ldap::modify_response{}) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&large_group::cn>);
	auto refused = m.run(s.update_if(before, after));
	REQUIRE_FALSE(refused.has_value());
	CHECK(refused.error().code == ldap::client_errc::invalid_filter);
	CHECK(m.log.received.empty());

	REQUIRE(m.run(s.update_if(before, after, ldap::versioned_by<&large_group::csn>)).has_value());
	m.check_server();
	REQUIRE(m.log.received.size() == 1);
	CHECK(m.log.received[0].controls.size() == 1);
}

TEST_CASE("repository: rename and move send a modify DN", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ ok(1, ldap::modify_dn_response{}) }),
	  answer({ ok(2, ldap::modify_dn_response{}) }),
	  answer({ ok(3, ldap::modify_dn_response{}) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	const ldap::dn staff_base{
		"ou=st\xC3\xA4"
		"ff,dc=example,dc=org"
	};
	const ldap::repository staff(m.conn, staff_base, ldap::named_by<&person::uid>);

	REQUIRE(m.run(s.rename("Doe, John+x", "J\xC3\xBCrgen #1")).has_value());
	REQUIRE(m.run(s.move("J\xC3\xBCrgen #1", staff_base)).has_value());
	REQUIRE(m.run(s.move("#a;b", staff)).has_value());
	m.check_server();

	REQUIRE(m.log.received.size() == 3);
	const auto &renamed = std::get<ldap::modify_dn_request>(m.log.received[0].op);
	CHECK(renamed.entry == "uid=Doe\\, John\\+x,ou=people,dc=example,dc=org");
	CHECK(renamed.new_rdn == "uid=J\xC3\xBCrgen #1");
	CHECK(renamed.delete_old_rdn);
	CHECK_FALSE(renamed.new_superior.has_value());
	const auto &moved = std::get<ldap::modify_dn_request>(m.log.received[1].op);
	CHECK(moved.entry == "uid=J\xC3\xBCrgen #1,ou=people,dc=example,dc=org");
	CHECK(moved.new_rdn == "uid=J\xC3\xBCrgen #1");
	REQUIRE(moved.new_superior.has_value());
	CHECK(*moved.new_superior == "ou=st\xC3\xA4" "ff,dc=example,dc=org");
	const auto &to_repository = std::get<ldap::modify_dn_request>(m.log.received[2].op);
	CHECK(to_repository.entry == "uid=\\#a\\;b,ou=people,dc=example,dc=org");
	REQUIRE(to_repository.new_superior.has_value());
	CHECK(*to_repository.new_superior == staff_base.to_string());

	auto bad_from = m.run(s.rename("j\xC3", "x"));
	REQUIRE_FALSE(bad_from.has_value());
	CHECK(bad_from.error().code == ldap::client_errc::encode_error);
	CHECK_THAT(std::string(bad_from.error().context), Catch::Matchers::StartsWith("modify DN: attribute uid: "));
	auto bad_to = m.run(s.rename("x", "j\xC3"));
	REQUIRE_FALSE(bad_to.has_value());
	CHECK_THAT(std::string(bad_to.error().context),
	  Catch::Matchers::StartsWith("modify DN uid=x,ou=people,dc=example,dc=org: attribute uid: "));
	auto bad_move = m.run(s.move("j\xC3", staff_base));
	REQUIRE_FALSE(bad_move.has_value());
	CHECK_THAT(std::string(bad_move.error().context), Catch::Matchers::StartsWith("modify DN: attribute uid: "));
	CHECK(m.log.received.size() == 3);
}

TEST_CASE("repository: a value that does not encode fails before anything is sent", "[net][repository]")
{
	mock_ldap m;
	m.serve({});
	ldap::repository s(
	  m.conn, people_base, ldap::named_by<&person::uid>, { .schema_check = ldap::schema_check::on_first_use });

	auto add_key = m.run(s.add(person{ .uid = "j\xC3", .mail = std::nullopt }));
	REQUIRE_FALSE(add_key.has_value());
	CHECK(add_key.error().code == ldap::client_errc::encode_error);
	CHECK_THAT(std::string(add_key.error().context), Catch::Matchers::StartsWith("add: attribute uid: "));

	auto add_value = m.run(s.add(person{ .uid = "jdoe", .mail = "j\xFF" }));
	REQUIRE_FALSE(add_value.has_value());
	CHECK_THAT(std::string(add_value.error().context),
	  Catch::Matchers::StartsWith("add uid=jdoe,ou=people,dc=example,dc=org: attribute mail: "));

	auto mod = m.run(s.modify("jdoe", { ldap::replace<&person::mail>("j\xFF") }));
	REQUIRE_FALSE(mod.has_value());
	CHECK_THAT(std::string(mod.error().context),
	  Catch::Matchers::StartsWith("modify uid=jdoe,ou=people,dc=example,dc=org: replace mail: "));

	auto found = m.run(s.search(ldap::filters::field<&person::uid>() == std::string("j\xC3")));
	REQUIRE_FALSE(found.has_value());
	CHECK(found.error().code == ldap::client_errc::encode_error);
	CHECK(std::string(found.error().context)
		  == "search ou=people,dc=example,dc=org: filter uid: not valid UTF-8 (ill-formed sequence at offset 1)");

	auto got = m.run(s.get("j\xC3"));
	REQUIRE_FALSE(got.has_value());
	CHECK_THAT(std::string(got.error().context), Catch::Matchers::StartsWith("search: attribute uid: "));
	m.check_server();
	CHECK(m.log.received.empty());
}

TEST_CASE("repository: search returns records under the base, on the limit codes too", "[net][repository]")
{
	mock_ldap m;
	m.serve(
	  { answer({ person_entry(1, "a", "1000"),
		  ldap::message{ 1,
			ldap::search_result_entry{ "cn=b,ou=people,dc=example,dc=org",
			  { { "uid", { "b" } }, { "uidNumber", { "1001" } }, { "modifyTimestamp", { "20250101000000Z" } } } } },
		  done_msg(1, 4, "", "size limit") }),
		answer({ person_entry(2, "c", "x"), done_msg(2) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto r = m.run(s.search(ldap::filters::field<&person::uid_number>() >= 1000));
	REQUIRE(r.has_value());
	CHECK(r->result_code == 4);
	CHECK(r->diagnostic_message == "size limit");
	REQUIRE(r->entries.size() == 2);
	CHECK(r->entries[0].dn == ldap::dn{ "uid=a,ou=people,dc=example,dc=org" });
	CHECK(r->entries[0].value.uid == "a");
	CHECK(r->entries[1].dn == ldap::dn{ "cn=b,ou=people,dc=example,dc=org" });// named otherwise
	CHECK(r->entries[1].value.uid_number == 1001);

	auto bad = m.run(s.search());
	REQUIRE_FALSE(bad.has_value());
	CHECK(bad.error().code == ldap::client_errc::conversion_failed);
	m.check_server();

	REQUIRE(m.log.received.size() == 2);
	const auto &first = std::get<ldap::search_request>(m.log.received[0].op);
	CHECK(first.base_object == "ou=people,dc=example,dc=org");
	CHECK(first.scope == ldap::search_scope::whole_subtree);
	CHECK(first.filter.to_string() == "(&(objectClass=inetOrgPerson)(uidNumber>=1000))");
	CHECK(first.attributes == ldap::string_list{ "uid", "mail", "uidNumber", "modifyTimestamp" });
	CHECK(std::get<ldap::search_request>(m.log.received[1].op).filter.to_string()
		  == "(&(objectClass=inetOrgPerson)(objectClass=*))");
}

namespace {

// A directory whose every search returns `found`.
struct canned_search
{
	ldap::search_result found{};

	auto search(ldap::search_params) -> capy::task<ldap::result<ldap::search_result>> { co_return found; }
	static auto add(ldap::add_params) -> capy::task<ldap::result<ldap::update_result>>
	{
		co_return ldap::update_result{};
	}
	static auto modify(ldap::modify_params) -> capy::task<ldap::result<ldap::update_result>>
	{
		co_return ldap::update_result{};
	}
	static auto del(ldap::del_params) -> capy::task<ldap::result<ldap::update_result>>
	{
		co_return ldap::update_result{};
	}
	static auto modify_dn(ldap::modify_dn_params) -> capy::task<ldap::result<ldap::update_result>>
	{
		co_return ldap::update_result{};
	}
	static auto compare(ldap::compare_params) -> capy::task<ldap::result<ldap::compare_result>>
	{
		co_return ldap::compare_result{};
	}
};

}// namespace

TEST_CASE("repository: search keeps the referral chase's attempts", "[net][repository]")
{
	canned_search d;
	d.found.references = { "ldap://c.example.org/ou=people,dc=example,dc=org" };
	d.found.referral_attempts = { ldap::referral_attempt{ .uri = "ldap://b.example.org/ou=people,dc=example,dc=org",
	  .kind = ldap::reference_kind::continuation_reference,
	  .depth = 1,
	  .outcome = ldap::referral_outcome::refused,
	  .failure = std::nullopt } };
	d.found.unlisted_attempts = 3;
	ldap::repository s(d, people_base, ldap::named_by<&person::uid>);

	corosio::io_context ioc;
	auto r = run_task(ioc, s.search());
	REQUIRE(r.has_value());
	CHECK(r->references == d.found.references);
	CHECK(r->referral_attempts == d.found.referral_attempts);
	CHECK(r->unlisted_attempts == 3);
}

TEST_CASE("repository: search quotes its base sanitized", "[net][repository]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "b", "x"), done_msg(1) }) });
	// 13 bytes: U+2028 and accents; then o up to the cut.
	auto base = ldap::dn::parse("ou=\xE2\x80\xA8p\xC3\xA9pl\xC3\xA9" + std::string(400, 'o') + ",dc=example,dc=org");
	REQUIRE(base.has_value());
	ldap::repository s(m.conn, std::move(*base), ldap::named_by<&person::uid>);
	auto r = m.run(s.search());
	REQUIRE_FALSE(r.has_value());
	CHECK(r.error().code == ldap::client_errc::conversion_failed);
	CHECK(std::string(r.error().context)
		  == "search ou=\xEF\xBF\xBDp\xC3\xA9pl\xC3\xA9" + std::string(256 - 13, 'o')
			   + "...: entry uid=b,ou=people,dc=example,dc=org: attribute uidNumber: not an integer (1-octet value)");
	CHECK(m.conn.is_open());// a mapping error is not a connection error
}

namespace {

auto paged_done(std::int32_t id, std::string_view cookie, std::int32_t code = 0) -> ldap::message
{
	ldap::message m = done_msg(id, code);
	m.controls.push_back(*ldap::encode_paged_results({ 0, cookie }));
	return m;
}

template<class Stream>
auto drain_records(Stream &s) -> boost::capy::task<ldap::result<std::vector<ldap::record<person>>>>
{
	std::vector<ldap::record<person>> out;
	while (true) {
		auto r = co_await s.next();
		if (!r) {
			co_return std::unexpected(std::move(r.error()));
		}
		if (!*r) {
			co_return out;
		}
		out.push_back(std::move(**r));
	}
}

}// namespace

TEST_CASE("repository: search_stream decodes each entry as a record", "[net][repository][stream]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "a", "1000"),
				ref_msg(1, { "ldap://other.example.org/ou=people,dc=example,dc=org" }),
				person_entry(1, "b", "1001"),
				done_msg(1) }),
	  answer({ person_entry(2, "c", "1002"), person_entry(2, "d", "x"), person_entry(2, "e", "1003"), done_msg(2) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto stream = m.run(s.search_stream(ldap::filters::field<&person::uid_number>() >= 1000));
	REQUIRE(stream.has_value());
	auto all = m.run(drain_records(*stream));
	REQUIRE(all.has_value());
	REQUIRE(all->size() == 2);
	CHECK((*all)[0].dn == ldap::dn{ "uid=a,ou=people,dc=example,dc=org" });
	CHECK((*all)[1].value.uid_number == 1001);
	CHECK(stream->done());
	CHECK(stream->stream().references().size() == 1);

	// An entry that does not decode ends the stream with its error.
	auto bad = m.run(s.search_stream());
	REQUIRE(bad.has_value());
	auto first = m.run(bad->next());
	REQUIRE(first.has_value());
	REQUIRE(first->has_value());
	CHECK((*first)->value.uid == "c");
	auto second = m.run(bad->next());
	REQUIRE_FALSE(second.has_value());
	CHECK(second.error().code == ldap::client_errc::conversion_failed);
	CHECK_THAT(std::string(second.error().context),
	  Catch::Matchers::StartsWith("search ou=people,dc=example,dc=org: entry uid=d,ou=people,dc=example,dc=org: "));
	CHECK(bad->done());
	auto again = m.run(bad->next());
	REQUIRE_FALSE(again.has_value());
	CHECK(again.error().code == ldap::client_errc::conversion_failed);
	*bad = {};// abandons the search
	m.check_server();

	REQUIRE(m.log.received.size() == 2);
	const auto &request = std::get<ldap::search_request>(m.log.received[0].op);
	CHECK(request.scope == ldap::search_scope::whole_subtree);
	CHECK(request.filter.to_string() == "(&(objectClass=inetOrgPerson)(uidNumber>=1000))");
	CHECK(request.attributes == ldap::string_list{ "uid", "mail", "uidNumber", "modifyTimestamp" });
}

TEST_CASE("repository: search_paged_stream decodes the entries of every page", "[net][repository][paged]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "a", "1000"), paged_done(1, "next") }),
	  answer({ person_entry(2, "b", "1001"), paged_done(2, "", 4) }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto pages =
	  m.run(s.search_paged_stream(ldap::filters::field<&person::uid>().present(), 1, ldap::search_scope::single_level));
	REQUIRE(pages.has_value());
	auto a = m.run(pages->next());
	REQUIRE(a.has_value());
	REQUIRE(a->has_value());
	CHECK((*a)->value.uid == "a");
	auto b = m.run(pages->next());
	REQUIRE(b.has_value());
	REQUIRE(b->has_value());
	CHECK((*b)->dn == ldap::dn{ "uid=b,ou=people,dc=example,dc=org" });
	auto end = m.run(pages->next());// the last page ended with sizeLimitExceeded
	REQUIRE_FALSE(end.has_value());
	CHECK(end.error().code == ldap::errc::size_limit_exceeded);
	CHECK(pages->stream().page_count() == 2);
	m.check_server();

	REQUIRE(m.log.received.size() == 2);
	CHECK(std::get<ldap::search_request>(m.log.received[0].op).scope == ldap::search_scope::single_level);
	auto cookie = ldap::find_paged(m.log.received[1].controls);
	REQUIRE(cookie.has_value());
	REQUIRE(cookie->has_value());
	CHECK((*cookie)->cookie == "next");
	CHECK((*cookie)->size == 1);

	auto none = m.run(s.search_paged_stream(ldap::filters::field<&person::uid>() == std::string("j\xC3"), 10));
	REQUIRE_FALSE(none.has_value());
	CHECK(none.error().code == ldap::client_errc::encode_error);
	CHECK_THAT(std::string(none.error().context),
	  Catch::Matchers::EndsWith("filter uid: not valid UTF-8 (ill-formed sequence at offset 1)"));
}

TEST_CASE("repository: a record_stream destroyed after next() ends that next()", "[net][repository][stream]")
{
	mock_ldap m;
	m.serve({ step{}, step{} });// reads the search and the abandon, answers nothing
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	auto stream = std::make_optional(m.run(s.search_stream()));
	REQUIRE(stream->has_value());
	auto destroy = [&m, &stream] { run_on(m.ioc, m.conn.executor(), [&stream] { stream.reset(); }); };

	SECTION("before the task starts")
	{
		auto next = (*stream)->next();
		destroy();
		auto r = m.run(std::move(next));
		REQUIRE_FALSE(r.has_value());
		CHECK(r.error().code == capy::cond::canceled);
	}
	SECTION("while it is suspended")
	{
		outcome<ldap::result<std::optional<ldap::record<person>>>> out;
		spawn(m.ioc, (*stream)->next(), out);
		drive_until(m.ioc, [&m] { return !m.log.received.empty(); });
		while (m.ioc.poll() != 0) {}// next() waits for a response
		REQUIRE_FALSE(out.done());
		destroy();
		drive_until(m.ioc, [&out] { return out.done(); });
		REQUIRE_FALSE(out.get().has_value());
		CHECK(out.get().error().code == capy::cond::canceled);
	}
	SECTION("the task never awaited, destroyed last")
	{
		auto next = std::make_optional((*stream)->next());
		destroy();
		next.reset();
	}
	SECTION("the task never awaited, destroyed first")
	{
		{
			auto next = (*stream)->next();
		}
		destroy();
	}
	drive_until(m.ioc, [&m] { return m.log.received.size() == 2; });
	CHECK(m.log.received[1] == ldap::message{ 2, ldap::abandon_request{ 1 } });
	CHECK(m.conn.outstanding_count() == 0);
	CHECK(m.conn.is_open());
}

TEST_CASE("repository: a paged record_stream destroyed after next() ends that next()", "[net][repository][paged]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "a", "1000") }), step{} });// the first page's entry, then reads the abandon
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);
	auto pages = std::make_optional(m.run(s.search_paged_stream(ldap::filters::field<&person::uid>().present(), 1)));
	REQUIRE(pages->has_value());
	auto a = m.run((*pages)->next());
	REQUIRE(a.has_value());
	REQUIRE(a->has_value());
	auto destroy = [&m, &pages] { run_on(m.ioc, m.conn.executor(), [&pages] { pages.reset(); }); };

	SECTION("before the task starts")
	{
		auto next = (*pages)->next();
		destroy();
		auto r = m.run(std::move(next));
		REQUIRE_FALSE(r.has_value());
		CHECK(r.error().code == capy::cond::canceled);
	}
	SECTION("while it is suspended")
	{
		outcome<ldap::result<std::optional<ldap::record<person>>>> out;
		spawn(m.ioc, (*pages)->next(), out);
		while (m.ioc.poll() != 0) {}// next() waits for the rest of the page
		REQUIRE_FALSE(out.done());
		destroy();
		drive_until(m.ioc, [&out] { return out.done(); });
		REQUIRE_FALSE(out.get().has_value());
		CHECK(out.get().error().code == capy::cond::canceled);
	}
	SECTION("the task never awaited, destroyed last")
	{
		auto next = std::make_optional((*pages)->next());
		destroy();
		next.reset();
	}
	SECTION("the task never awaited, destroyed first")
	{
		{
			auto next = (*pages)->next();
		}
		destroy();
	}
	drive_until(m.ioc, [&m] { return m.log.received.size() == 2; });
	CHECK(m.log.received[1] == ldap::message{ 2, ldap::abandon_request{ 1 } });
	CHECK(m.conn.outstanding_count() == 0);
	CHECK(m.conn.is_open());
}

TEST_CASE("repository: next() on an empty record_stream is not_connected", "[net][repository][stream]")
{
	mock_ldap m;
	m.serve({ answer({ done_msg(1) }), answer({ paged_done(2, "") }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	ldap::record_stream<person, ldap::search_stream> empty;
	auto r = m.run(empty.next());
	REQUIRE_FALSE(r.has_value());
	CHECK(r.error().code == ldap::client_errc::not_connected);

	ldap::record_stream<person, ldap::paged_search> empty_pages;
	auto p = m.run(empty_pages.next());
	REQUIRE_FALSE(p.has_value());
	CHECK(p.error().code == ldap::client_errc::not_connected);

	auto stream = m.run(s.search_stream());
	REQUIRE(stream.has_value());
	auto moved = std::move(*stream);
	auto from_moved = m.run(stream->next());// NOLINT(bugprone-use-after-move): checks the moved-from state
	REQUIRE_FALSE(from_moved.has_value());
	CHECK(from_moved.error().code == ldap::client_errc::not_connected);
	auto all = m.run(drain_records(moved));
	REQUIRE(all.has_value());
	CHECK(all->empty());

	auto pages = m.run(s.search_paged_stream(ldap::filters::field<&person::uid>().present(), 1));
	REQUIRE(pages.has_value());
	auto moved_pages = std::move(*pages);
	auto from_moved_pages = m.run(pages->next());// NOLINT(bugprone-use-after-move): checks the moved-from state
	REQUIRE_FALSE(from_moved_pages.has_value());
	CHECK(from_moved_pages.error().code == ldap::client_errc::not_connected);
	auto all_pages = m.run(drain_records(moved_pages));
	REQUIRE(all_pages.has_value());
	CHECK(all_pages->empty());
	m.check_server();
}

TEST_CASE("repository: search_paged collects the entries of every page", "[net][repository][paged]")
{
	mock_ldap m;
	m.serve({ answer({ person_entry(1, "a", "1000"), paged_done(1, "next") }),
	  answer({ person_entry(2, "b", "1001"), paged_done(2, "") }) });
	ldap::repository s(m.conn, people_base, ldap::named_by<&person::uid>);

	auto all = m.run(s.search_paged(ldap::filters::field<&person::uid>().present(), 1));
	REQUIRE(all.has_value());
	CHECK(all->is_success());
	REQUIRE(all->entries.size() == 2);
	CHECK(all->entries[0].value.uid == "a");
	CHECK(all->entries[1].dn == ldap::dn{ "uid=b,ou=people,dc=example,dc=org" });
	m.check_server();
	CHECK(m.log.received.size() == 2);
}

TEST_CASE("repository: schema_check::on_first_use", "[net][repository][schema]")
{
	SECTION("checked once, then every operation runs")
	{
		mock_ldap m;
		m.serve({ answer({ root_dse(1), done_msg(1) }),
		  answer({ subschema(2), done_msg(2) }),
		  answer({ person_entry(3, "a", "1000"), done_msg(3) }),
		  answer({ ok(4, ldap::del_response{}) }) });
		ldap::repository s(
		  m.conn, people_base, ldap::named_by<&person::uid>, { .schema_check = ldap::schema_check::on_first_use });
		CHECK(m.run(s.get("a")).has_value());
		CHECK(m.run(s.remove("a")).has_value());
		m.check_server();
		REQUIRE(m.log.received.size() == 4);
		CHECK(
		  std::get<ldap::search_request>(m.log.received[0].op).attributes == ldap::string_list{ "subschemaSubentry" });
		CHECK(std::get<ldap::search_request>(m.log.received[1].op).base_object == "cn=Subschema");
	}
	SECTION("a mismatch fails every operation, loaded once")
	{
		mock_ldap m;
		m.serve({ answer({ root_dse(1), done_msg(1) }), answer({ subschema(2), done_msg(2) }) });
		ldap::repository s(
		  m.conn, people_base, ldap::named_by<&badly_typed::uid>, { .schema_check = ldap::schema_check::on_first_use });
		for (int i = 0; i < 2; ++i) {
			auto r = m.run(s.add(badly_typed{ .uid = 7 }));
			REQUIRE_FALSE(r.has_value());
			CHECK(r.error().code == ldap::client_errc::schema_mismatch);
			CHECK_THAT(
			  std::string(r.error().context), Catch::Matchers::ContainsSubstring("error: attribute uid: syntax"));
		}
		m.check_server();
		CHECK(m.log.received.size() == 2);
	}
	SECTION("a schema that does not load is tried again")
	{
		mock_ldap m;
		m.serve({ answer({ done_msg(1, 50, "", "no access") }),
		  answer({ root_dse(2), done_msg(2) }),
		  answer({ subschema(3), done_msg(3) }),
		  answer({ ok(4, ldap::del_response{}) }) });
		ldap::repository s(
		  m.conn, people_base, ldap::named_by<&person::uid>, { .schema_check = ldap::schema_check::on_first_use });
		auto first = m.run(s.remove("a"));
		REQUIRE_FALSE(first.has_value());
		CHECK(first.error().code == ldap::errc::insufficient_access_rights);
		CHECK_THAT(std::string(first.error().context), Catch::Matchers::StartsWith("load schema: "));
		CHECK(m.run(s.remove("a")).has_value());
		m.check_server();
		CHECK(m.log.received.size() == 4);
	}
}

TEST_CASE("repository: update_if's default guard on a member without an equality rule",
  "[net][repository][schema][update]")
{
	using op = ldap::modify_operation;
	const ldap::binary photo{ std::byte{ 'p' } };
	const photo_card before{ .cn = "A", .photo = photo, .csn = "20250101000000.000000Z#000000#000#000000" };
	photo_card after = before;
	after.photo = ldap::binary{ std::byte{ 'q' } };
	const ldap::modify_change replaced{ op::replace, { "jpegPhoto", { "q" } } };

	SECTION("refused before sending with the default guard, also on an empty member")
	{
		mock_ldap m;
		m.serve({ answer({ root_dse(1), done_msg(1) }),
		  answer({ photo_subschema(2), done_msg(2) }),
		  answer({ ok(3, ldap::modify_response{}) }),
		  answer({ ok(4, ldap::modify_response{}) }) });
		ldap::repository s(
		  m.conn, people_base, ldap::named_by<&photo_card::cn>, { .schema_check = ldap::schema_check::on_first_use });
		auto refused = m.run(s.update_if(before, after));
		REQUIRE_FALSE(refused.has_value());
		CHECK(refused.error().code == ldap::client_errc::no_equality_rule);
		CHECK(refused.error().code == ldap::cond::invalid_input);
		CHECK(std::string(refused.error().context)
			  == "modify cn=A,ou=people,dc=example,dc=org: attribute jpegPhoto: no equality rule, an assertion on it "
				 "is always Undefined (use ldap::versioned_by)");
		photo_card empty = before;
		empty.photo.reset();
		auto also = m.run(s.update_if(empty, after));
		REQUIRE_FALSE(also.has_value());
		CHECK(also.error().code == ldap::client_errc::no_equality_rule);

		// versioned_by and update are sent.
		REQUIRE(m.run(s.update_if(before, after, ldap::versioned_by<&photo_card::csn>)).has_value());
		REQUIRE(m.run(s.update(before, after)).has_value());
		m.check_server();
		REQUIRE(m.log.received.size() == 4);
		const auto &versioned = std::get<ldap::modify_request>(m.log.received[2].op).changes;
		REQUIRE(versioned.size() == 1);
		CHECK(versioned[0] == replaced);
		CHECK(m.log.received[2].controls.size() == 1);
		CHECK(m.log.received[3]
			  == ldap::message{ 4, ldap::modify_request{ "cn=A,ou=people,dc=example,dc=org", { replaced } } });
	}
	SECTION("a struct that does not fit fails with schema_mismatch first")
	{
		mock_ldap m;
		m.serve({ answer({ root_dse(1), done_msg(1) }), answer({ photo_subschema(2), done_msg(2) }) });
		ldap::repository s(m.conn,
		  people_base,
		  ldap::named_by<&badly_typed_photo::cn>,
		  { .schema_check = ldap::schema_check::on_first_use });
		auto r =
		  m.run(s.update_if(badly_typed_photo{ .cn = 1, .photo = photo }, badly_typed_photo{ .cn = 1, .photo = {} }));
		REQUIRE_FALSE(r.has_value());
		CHECK(r.error().code == ldap::client_errc::schema_mismatch);
		m.check_server();
		CHECK(m.log.received.size() == 2);
	}
	SECTION("schema_check off: sent")
	{
		mock_ldap m;
		m.serve({ answer({ ok(1, ldap::modify_response{}) }) });
		ldap::repository s(m.conn, people_base, ldap::named_by<&photo_card::cn>);
		REQUIRE(m.run(s.update_if(before, after)).has_value());
		m.check_server();
		CHECK(m.log.received.size() == 1);
	}
}

TEST_CASE("sync repository: the same operations, blocking", "[net][repository][sync]")
{
	server_thread srv;
	auto opened = ldap::sync::connect(srv.url(), { .allow_cleartext_passwords = true });
	REQUIRE(opened.has_value());
	auto &c = *opened;
	ldap::repository s(c, people_base, ldap::named_by<&card::cn>);
	static_assert(std::same_as<decltype(s), ldap::repository<&card::cn, ldap::sync::connection>>);
	static_assert(std::same_as<decltype(s.get("X")), ldap::result<std::optional<card>>>);
	static_assert(!has_streams<decltype(s)>);
	static_assert(has_streams<ldap::repository<&card::cn, ldap::connection>>);
	static_assert(std::same_as<ldap::repository<&card::cn, ldap::connection>::returns<ldap::update_result>,
	  boost::capy::task<ldap::result<ldap::update_result>>>);
	static_assert(std::same_as<ldap::repository<&card::cn, ldap::sync::client>::returns<ldap::update_result>,
	  ldap::result<ldap::update_result>>);

	auto all = s.search();
	REQUIRE(all.has_value());
	REQUIRE(all->entries.size() == 2);
	CHECK(all->entries[0].dn == ldap::dn{ "uid=x,ou=people,dc=example,dc=org" });
	CHECK(all->entries[1].value.cn == "Y");
	auto one = s.get("X");
	REQUIRE(one.has_value());
	REQUIRE(one->has_value());
	CHECK((*one)->cn == "X");
	CHECK(s.add(card{ .cn = "Z" }).has_value());
	CHECK(s.modify("Z", { ldap::replace<&card::cn>("Z") }).has_value());
	CHECK(s.remove("Z").has_value());
	CHECK(srv.requests == 5);
	auto paged = s.search_paged(ldap::filters::attr("objectClass").present(), 10);
	REQUIRE(paged.has_value());// the server ignores the control: one page
	REQUIRE(paged->entries.size() == 2);
	CHECK(paged->entries[1].dn == ldap::dn{ "uid=y,ou=people,dc=example,dc=org" });
	CHECK(srv.requests == 6);
	CHECK(s.rename("Z", "W").has_value());
	const ldap::repository others(c, ldap::dn{ "ou=others,dc=example,dc=org" }, ldap::named_by<&card::cn>);
	CHECK(s.move("W", others).has_value());
	CHECK(s.move("W", ldap::dn{ "ou=people,dc=example,dc=org" }).has_value());
	CHECK(srv.requests == 9);

	auto bad = s.add(card{ .cn = "\xC3" });
	REQUIRE_FALSE(bad.has_value());
	CHECK(bad.error().code == ldap::client_errc::encode_error);
	CHECK(srv.requests == 9);

	ldap::repository labelled(c, people_base, ldap::named_by<&labelled_card::cn>);
	const ldap::record<labelled_card> x{ .dn = ldap::dn{ "uid=x,ou=people,dc=example,dc=org" },
		.value = { .cn = "X", .description = std::nullopt } };
	auto same = labelled.update(x, x.value);
	REQUIRE(same.has_value());
	CHECK_FALSE(same->has_value());
	auto described = labelled.update(x, labelled_card{ .cn = "X", .description = "first" });
	REQUIRE(described.has_value());
	CHECK(described->has_value());
	CHECK(labelled.update(x.value, labelled_card{ .cn = "X", .description = "second" }).has_value());
	auto refused = labelled.update(x, labelled_card{ .cn = "Z", .description = std::nullopt });
	REQUIRE_FALSE(refused.has_value());
	CHECK(refused.error().code == ldap::client_errc::naming_value_changed);
	CHECK(srv.requests == 11);

	constexpr auto version = ldap::versioned_by<&labelled_card::description>;
	const labelled_card first{ .cn = "X", .description = "first" };
	const labelled_card second{ .cn = "X", .description = "second" };
	auto no_change = labelled.update_if(x, x.value);
	REQUIRE(no_change.has_value());
	CHECK_FALSE(no_change->has_value());
	auto guarded = labelled.update_if(x, first);
	REQUIRE(guarded.has_value());
	CHECK(guarded->has_value());
	CHECK(labelled.update_if(x.value, first).has_value());
	CHECK(labelled.update_if(ldap::record<labelled_card>{ .dn = x.dn, .value = first }, second, version).has_value());
	CHECK(labelled.update_if(first, second, version).has_value());
	CHECK(srv.requests == 15);
	auto no_version = labelled.update_if(x, first, version);
	REQUIRE_FALSE(no_version.has_value());
	CHECK(no_version.error().code == ldap::client_errc::missing_attribute);
	CHECK(srv.requests == 15);
}
