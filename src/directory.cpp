#include "jhetz/ldap/directory.hpp"
#include "jhetz/ldap/client.hpp"

#include "client/lease_retry.hpp"
#include "format_util.hpp"

#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace jhetz::ldap {

namespace {

	// `where` is the server's text: quoted sanitized, as a DN in op_context.
	auto quoted(std::string text, std::string_view where) -> std::string
	{
		detail::append_sanitized(text, where, 256);
		return text;
	}

}// namespace

auto detail::subschema_request(const result<search_result> &root) -> result<subschema_search>
{
	const std::string context(load_schema_context);
	if (!root) {
		return std::unexpected(detail::with_context(root.error(), context));
	}
	if (!root->is_success() && root->entries.empty()) {
		return std::unexpected(detail::with_context(search_error(*root, op_context("search", dn{})), context));
	}
	std::string where = "cn=Subschema";
	if (!root->entries.empty()) {
		if (const auto *v = root->entries.front().find("subschemaSubentry"); v != nullptr && !v->empty()) {
			where = std::string(v->front());
		}
	}
	auto base = dn::parse(where);
	if (!base) {
		return fail(
		  client_errc::invalid_dn, quoted(context + ": the root DSE names an invalid subschemaSubentry: ", where));
	}
	return subschema_search{
		.request = { .base = std::move(*base),
		  .scope = search_scope::base_object,
		  .filter = filters::attr("objectClass") == "subschema",
		  .attributes = { "attributeTypes", "objectClasses", "dITContentRules", "matchingRules", "ldapSyntaxes" } },
		.where = std::move(where)
	};
}

auto detail::subschema_of(result<search_result> sub, std::string_view where) -> result<server_schema>
{
	const std::string context(load_schema_context);
	if (!sub) {
		return std::unexpected(detail::with_context(std::move(sub.error()), context));
	}
	if (!sub->is_success() && sub->entries.empty()) {
		return std::unexpected(detail::with_context(search_error(*sub, quoted("search ", where)), context));
	}
	if (sub->entries.empty()) {
		return fail(errc::no_such_object, quoted(context + ": no subschema entry at ", where));
	}
	const auto values = [&e = sub->entries.front()](std::string_view name) -> std::span<const std::pmr::string> {
		if (const auto *v = e.find(name)) {
			return *v;
		}
		return {};
	};
	return server_schema::parse(values("attributeTypes"),
	  values("objectClasses"),
	  values("dITContentRules"),
	  values("matchingRules"),
	  values("ldapSyntaxes"));
}

auto detail::search_error(const search_result &r, std::string_view context) -> error
{
	return ldap_result(r.result_code, r.matched_dn, r.diagnostic_message).to_error(context);
}

auto detail::schema_mismatch(std::string_view type, const schema_report &report) -> error
{
	return make_error(
	  client_errc::schema_mismatch, detail::format("schema check of {}:\n{}", type, report.to_string()));
}

auto load_schema(client &c) -> boost::capy::task<result<server_schema>>
{
	return detail::retry_once_on_lease<server_schema>(
	  c.acquire(),
	  [](const result<server_schema> &r) { return r.error().code == cond::connection_lost; },
	  [](const lease &held) { return load_schema(*held); },
	  std::string(detail::load_schema_context));
}

}// namespace jhetz::ldap
