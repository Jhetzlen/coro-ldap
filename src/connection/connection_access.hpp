// Internal: what ldap::client and the tests reach in ldap::connection's
// state, kept out of the public header.
#pragma once

#include "jhetz/ldap/connection.hpp"

#include <cstdint>
#include <functional>

namespace jhetz::ldap::detail {

struct connection_access
{
	// `hook` runs once on the executor when the connection closes; replaces
	// an earlier hook (ldap::client's pool bookkeeping).
	static void set_close_hook(connection &c, std::move_only_function<void() noexcept> hook) noexcept;
	// Open, and no unbind() under way.
	[[nodiscard]] static auto accepts_requests(const connection &c) noexcept -> bool;
	// Tests: the message id the next request tries first.
	static void set_next_message_id(connection &c, std::int32_t id) noexcept;
};

}// namespace jhetz::ldap::detail
