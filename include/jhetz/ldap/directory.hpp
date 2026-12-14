// The `directory` concept: what repository, load_schema and the other
// layers run on (ldap::connection, ldap::client), and the blocking_facade
// trait.
#pragma once

#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/operations.hpp"
#include "jhetz/ldap/schema.hpp"

#include <boost/capy/task.hpp>

#include <concepts>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace jhetz::ldap {

class client;
class connection;

template<class D>
concept directory =
  requires(D &d, search_params s, add_params a, modify_params m, del_params r, modify_dn_params n, compare_params c) {
	  { d.search(std::move(s)) } -> std::same_as<boost::capy::task<result<search_result>>>;
	  { d.add(std::move(a)) } -> std::same_as<boost::capy::task<result<update_result>>>;
	  { d.modify(std::move(m)) } -> std::same_as<boost::capy::task<result<update_result>>>;
	  { d.del(std::move(r)) } -> std::same_as<boost::capy::task<result<update_result>>>;
	  { d.modify_dn(std::move(n)) } -> std::same_as<boost::capy::task<result<update_result>>>;
	  { d.compare(std::move(c)) } -> std::same_as<boost::capy::task<result<compare_result>>>;
  };

namespace detail {
	// True for a blocking facade, whose run(d, make_task) runs make_task on
	// d's I/O thread and returns the task's result (specialized in sync.hpp).
	template<class D> struct blocking_facade : std::false_type
	{
	};

	inline constexpr std::string_view load_schema_context = "load schema";
	struct subschema_search
	{
		search_params request;
		std::string where;// the DN as the root DSE wrote it
	};
	// The search of the root DSE's subschemaSubentry (cn=Subschema if none).
	[[nodiscard]] auto subschema_request(const result<search_result> &root) -> result<subschema_search>;
	[[nodiscard]] auto subschema_of(result<search_result> sub, std::string_view where) -> result<server_schema>;

	// The error of a search that ended with a limit code.
	[[nodiscard]] auto search_error(const search_result &r, std::string_view context) -> error;

	// client_errc::schema_mismatch with the report.
	[[nodiscard]] auto schema_mismatch(std::string_view type, const schema_report &report) -> error;

	// load_schema's searches, each made with search(params).
	template<class Search> auto load_schema_with(Search search) -> boost::capy::task<result<server_schema>>
	{
		auto sub = subschema_request(co_await search(root_dse({ "subschemaSubentry" })));
		if (!sub) {
			co_return std::unexpected(std::move(sub.error()));
		}
		co_return subschema_of(co_await search(std::move(sub->request)), sub->where);
	}
}// namespace detail

// Reads the server's subschema (RFC 4512 section 4.2). The task holds a
// copy of an ldap::connection; any other `d` must outlive it.
template<directory D> auto load_schema(D &d) -> boost::capy::task<result<server_schema>>
{
	if constexpr (std::same_as<D, connection>) {
		return detail::load_schema_with([c = d](search_params p) mutable { return c.search(std::move(p)); });
	} else {
		return detail::load_schema_with([&d](search_params p) { return d.search(std::move(p)); });
	}
}

// load_schema on one shared lease of a client's pool, retried once after
// cond::connection_lost. `c` must outlive the task.
auto load_schema(client &c) -> boost::capy::task<result<server_schema>>;

}// namespace jhetz::ldap
