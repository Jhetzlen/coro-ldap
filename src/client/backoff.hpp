// Internal: ldap::client's reconnection backoff, unit-tested on its own.
#pragma once

#include "jhetz/ldap/client.hpp"

#include <chrono>
#include <cstddef>

namespace jhetz::ldap::detail {

// unit * min(max, initial * multiplier^(failures - 1)), unit in [0, 1].
[[nodiscard]] auto backoff_delay(const backoff_options &options, std::size_t failures, double unit) noexcept
  -> std::chrono::milliseconds;

}// namespace jhetz::ldap::detail
