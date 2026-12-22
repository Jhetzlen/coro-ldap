# Changelog

The version comes from `project(jhetz_ldap VERSION ...)` in `CMakeLists.txt`.
While it is 0.x, a minor version may break the API, and the installed
package matches only the same minor version (`find_package(jhetz_ldap 0.5)`,
`SameMinorVersion`).

## 0.5.0 (2026-12-22)

### Breaking

- A `referral_connector` returns a `connection` instead of a `connection *`; an empty one skips the URI, as null did.
- `client_observer`'s hooks are `noexcept`, so overrides must be too, and its copy and move operations are protected.
- `chase_search`, `chase_compare`, and `ad::change_password` and `ad::reset_password` over a connection take the `connection` by value (another handle to the same session): the task no longer needs the caller's handle to outlive it, and a temporary or moved-from handle is accepted.
- `attribute_type`, `object_class_description` and `dit_content_rule` have new members between the old ones: positional initialization needs updating.

### Added

- `attribute_type` has `desc`, `obsolete`, `ordering`, `substr` and `collective`, `object_class_description` has `desc` and `obsolete`, and `server_schema::ordering_of()` and `substr_of()` give an attribute's ORDERING and SUBSTR rule, inherited through SUP as `equality_of()` does.
- `server_schema` has the server's matching rules and syntaxes (`matching_rule`, `ldap_syntax`, `find_matching_rule()`, `find_syntax()`), which `load_schema` now reads too, and lists every definition: `attributes()`, `object_classes()`, `dit_content_rules()`, `matching_rules()`, `syntaxes()`. `dit_content_rule` has `desc`.

### Fixed

- Destroying a `search_stream` or a repository's `record_stream` while `next()` waited, or before its task ran, used the freed state. A pending `next()` now fails with `canceled`.
- Two referral chases sharing one stock connector could destroy the connection the other was searching on, or race on its pool from separate threads.
- `chase_search` on an empty or moved-from connection fails with `not_connected` instead of crashing.
- `who_am_i`, `password_modify`, `change_password`, `reset_password`, and `load_schema` over a connection no longer refer to the caller's object from their task, which dangled if the object went away before the task ran.
- The bytes a short password leaves behind when its string is moved from are wiped too (simple bind, session setup, SCRAM, NTLM, GSSAPI, `sync`).
- The client's pruning of closed connections no longer allocates, which could end the process when memory ran out.
- What a server sends right before it resets the connection (a Notice of Disconnection, a TLS alert) is read before the reset is reported; an operation waiting for its response could fail with `connection_reset` and lose it (fixed in cppalliance/corosio#478).

### Changed

- Needs newer Capy and Corosio: Capy 098c832e and Corosio cc513727 (2026-12-21), pinned in `CMakeLists.txt` and the vcpkg ports and Conan recipes (`capy/cci.20261221`, `corosio/cci.20261221`). An installed Capy or Corosio found by `find_package` must be at least that recent.

## 0.4.1 (2026-12-09)

### Changed

- Needs newer Capy and Corosio: Capy 607c901 and Corosio 835606d8 (2026-12-08), pinned in `CMakeLists.txt` and the vcpkg ports and Conan recipes (`capy/cci.20261208`, `corosio/cci.20261208`). An installed Capy or Corosio found by `find_package` must be at least that recent. Code that uses them directly may need changes: Capy's `read.hpp` and `write.hpp` moved to `boost/capy/io/`, `async_event::wait()` and `corosio::delay()` are `[[nodiscard]]`, and Capy's stream concepts are stricter (a custom stream given to `transport::wrap`).
- The throwaway TLS handshake that every first `make_tls_setup()` ran on a thread of its own is gone: it worked around a Corosio race on its OpenSSL ex_data slot, which two threads' first handshakes could lose (fixed in cppalliance/corosio#459). A handshake that succeeds without the certificate verify callback still fails closed.

## 0.4.0 (2026-12-01)

### Breaking

- `connect()`, the `connection(ioc, transport, options)` constructor, `ldap::client`, `sync::connect`, `sync::client`, `net::connect` and `transport::wrap` no longer take a `std::pmr::memory_resource *`: a connection's internals use the default resource current when it is made (install a pool as the default resource to pool them). The resource given to `search()`, `search_stream()`, the paged searches and `chase_search()` still holds the entries.
- `ldap::error`'s members are `std::string` / `std::vector<std::string>`, and `error::message()` returns `std::string` and takes no resource.
- `url::parse_servers` and `parse_values_return_filter` take no `memory_resource *`; `url::parse_list` takes any range of strings or a braced list.
- The single-argument constructors of the allocator-aware message types (`ldap_result`, `control`, `partial_attribute`, `bind_response`, `search_result_entry`, `extended_response`, `intermediate_response`, `paged_results`, `sort_result`, `update_controls`, `end_transaction_response`, `sync_info`, `sync_done`) have an `(x, allocator)` overload, so `std::pmr::vector<T>::emplace_back(x)` builds on the vector's resource; `{}` as their second argument is now ambiguous for some of them (write `std::nullopt` or `std::string_view{}`).
- Internal names left the public headers: `detail::set_close_hook`, `detail::accepts_requests`, `detail::backoff_delay`, the GSSAPI layer helpers (`detail::parse_gssapi_layer_offer`, ...), and the SCRAM and NTLM test hooks; `sasl_scram_sha256` and `sasl_ntlm` keep their state behind a private pointer.

### Fixed

- Destroying a `transaction` while one of its updates, `commit()` or `abort()` was suspended, or after the task was made but before it ran, used the freed transaction state. The tasks now keep the state alive; one not started yet fails with `std::errc::invalid_argument` ("the transaction was destroyed").
- The same for a `paged_search` destroyed while `next()` waited: `next()` now fails with `canceled` and the server's paging state is still released.
- The `userPassword` / `unicodePwd` values of an AddRequest are wiped before their memory is freed, as a ModifyRequest's already were.
- `control(type, &resource)` and `sync_done(cookie, &resource)` took the resource pointer as their `bool` (a critical control, or `refresh_deletes`); they now allocate from it.
- Move-assigning a message type into itself keeps its value with libstdc++.
- A SASL bind whose step runs on a thread of its own (GSSAPI, a slow SCRAM) could let `io_context::run()` return between the thread's end and the bind's resumption, leaving the bind suspended (about 1 run in 300 in the tests); the waiting bind now keeps the io_context busy until it resumes.

### Changed

- Fewer allocations per operation and per entry: a compare goes from 26 to 23 heap allocations, an add of 10 attributes from 71 to 47, a search entry of 16 attributes from 133 to 114 (`entry::from` merges attributes without an index, a request with one response queues it in place, add and modify move their attributes instead of copying them). With MSVC 19.44 Release: compare 10% and add 14% faster, paged searches 8%.
- The matching rules' ICU conversions run once instead of twice, and a syncIdSet's UUIDs are reserved once.

### Added

- README badges in a table, with code coverage for Linux (llvm-cov) and Windows (OpenCppCoverage).

## 0.3.2 (2026-11-28)

### Fixed

- A search with more than a few hundred entries no longer overflows the stack in MSVC Debug builds (`STATUS_STACK_OVERFLOW`), with `sync::connection::search`, `sync::run` or `sync::search_paged`, or a loop over `search_stream::next()`. Without optimization MSVC does not turn symmetric transfer into a tail call, so each entry already received added frames; the connection now resumes through a post every 16 such messages (#2).

## 0.3.1 (2026-11-28)

### Fixed

- SASL NTLM without a security layer (every NTLM bind over `ldaps://` or StartTLS) sets NTLMSSP_NEGOTIATE_ALWAYS_SIGN in the NEGOTIATE and AUTHENTICATE messages, as Windows clients do; Active Directory refused these binds with `AcceptSecurityContext error, data 57`.

## 0.3.0 (2026-11-27)

### Breaking

- RFC 4511/4512 names for attributes: `attribute_values` is now `ldap::attribute` (a description with its values; `entry::attributes` is a vector of them), and the name-only `attribute` is now `ldap::attribute_description`. `attribute::name()` is the type without options (`"cn"` for `"cn;lang-de"`); the whole description is `text()`.
- Referrals: `referral_policy` -> `referral_limits`, `max_attempts` -> `max_listed_attempts`, `skipped_policy` -> `refused`, `referral_target()` -> `referred_request()`, `referral_binding` -> `referral_access`, `allowed_host_suffixes` -> `allowed_domains`; search and compare results' `referrals` / `unlisted` -> `referral_attempts` / `unlisted_attempts`.
- `response` (add, modify, delete, modify DN) -> `update_result`.
- `filter::raw()` -> `filter::parse()`.
- `ldap::schema<T>` (the struct mapping) -> `ldap::mapping<T>`.
- `compare_result::value` -> `matched`.
- `object_class_type` -> `object_class_description` (RFC 4512).
- Counts: `connections()` -> `connection_count()`, `outstanding()` -> `outstanding_count()`, `pages()` -> `page_count()`.
- `client_options::idle_check` -> `probe_idle_after`.
- Connection and transport `name()` -> `endpoint()`.

### Added

- ICU and OpenSSL that are not installed are built once with a pinned vcpkg in the build tree, as static libraries (`JHETZ_LDAP_FETCH_DEPS`, on by default; Linux and MSVC), so a FetchContent or CPM build needs nothing installed.
- README: a CPM.cmake snippet.

### Changed

- The vcpkg `gssapi` feature uses vcpkg's `krb5` port on Linux, and the Conan `gssapi` option ConanCenter's `krb5` recipe, instead of the system GSS-API library.
- The vcpkg port and the Conan recipes are in the form microsoft/vcpkg and conan-center-index accept (no local-source hook in the portfile, no system packages, `url` set to conan-center-index); they are not submitted.

- `tls_options::cert_pem` and `key_pem`: the TLS client certificate (then its chain) and its unencrypted key as PEM text, instead of `cert_file` and `key_file`.

### Fixed

- Windows DLLs: `on_strand()` recognises the connection's strand when the caller is in another module, so a stopped bind is no longer sent.
- Referrals: an anonymous chase drops the PEM client certificate too.

## 0.2.0 (2026-11-25)

### Breaking

- Binds and StartTLS (`simple_bind`, `sasl_bind`, `start_tls`) return the connection handle (`task<result<connection>>`; sync: `result<sync::connection>`) instead of `void`.
- `ntlm_message.hpp`, the NTLM internals of `sasl_ntlm.hpp` and `detail::same_policy_plan` are no longer installed headers or API.

### Added

- Shared libraries with `BUILD_SHARED_LIBS=ON` (SONAME `.so.0.2`; DLLs on Windows).
- SASL GSSAPI on Windows through SSPI; `JHETZ_LDAP_WITH_GSSAPI` is on by default there.
- `sasl_gssapi(principal, password, options)`: Kerberos credentials from a password.
- `examples/chain.cpp`: a blocking `and_then` chain of connect, bind and search.
- vcpkg ports declare `supports` (Linux and Windows, not MinGW) and follow the triplet's linkage.
- The Conan recipe accepts `shared=True` and passes it to Capy and Corosio.

### Fixed

- Tests and examples are off when coro-ldap is a subproject (FetchContent, `add_subdirectory`).
- Windows: OpenSSL no longer gets a copy of the ROOT store; CryptoAPI alone decides on the system chain.
- Schema: a reported object class is named by a NAME that finds it.

### Changed

- One `tests/` tree: `tests/unit/`, `tests/fuzz/` and `tests/support/`.
- The benchmarks (`bench/`, `JHETZ_LDAP_BUILD_BENCH`) are removed.

## 0.1.0

First release.
