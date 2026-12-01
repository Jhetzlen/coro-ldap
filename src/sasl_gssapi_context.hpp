// Internal: the client security context behind sasl_gssapi, implemented over
// GSS-API (sasl_gssapi_gss.cpp) or SSPI (sasl_gssapi_sspi.cpp).
#pragma once

#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/sasl_gssapi.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace jhetz::ldap::detail {

// The RFC 4752 security layer negotiation, outside the public header.

// The security layer messages of RFC 4752 section 3.1, unwrapped.
inline constexpr std::uint8_t gssapi_no_layer = 1;
inline constexpr std::uint8_t gssapi_integrity = 2;
inline constexpr std::uint8_t gssapi_confidentiality = 4;

// The server's offer: a layer mask and its largest receivable message.
struct gssapi_layer_offer
{
	std::uint8_t layers = 0;
	std::uint32_t max_size = 0;
	friend auto operator==(const gssapi_layer_offer &, const gssapi_layer_offer &) -> bool = default;
};

// Exactly four octets: the layer mask and the size in network byte order.
[[nodiscard]] auto parse_gssapi_layer_offer(std::string_view message) -> result<gssapi_layer_offer>;

// The layer to select from `offer` for `requested`; with `require_tls`
// and without `tls`, never none.
[[nodiscard]] auto
  gssapi_select_layer(const gssapi_layer_offer &offer, gssapi_security_layer requested, bool tls, bool require_tls)
	-> result<std::uint8_t>;

// The established security context's protection.
struct gssapi_context_flags
{
	bool integrity = false;
	bool confidentiality = false;
	bool sequence = false;
};

// Whether a context with `flags` can carry the selected layer (its
// protection and sequence detection); gssapi_failure otherwise.
[[nodiscard]] auto gssapi_check_context_flags(const gssapi_context_flags &flags, bool confidentiality) -> result<void>;

// The client's reply (to be wrapped): `layer`, `max_size`, `authz_id`.
[[nodiscard]] auto gssapi_layer_reply(std::uint8_t layer, std::uint32_t max_size, std::string_view authz_id)
  -> result<std::string>;

// "tls-server-end-point:" and the hash, or empty for none or no TLS.
[[nodiscard]] auto gssapi_channel_binding_data(const sasl_bind_context &context,
  gssapi_channel_binding binding,
  gssapi_channel_binding_form form) -> result<std::string>;

struct gssapi_request
{
	// "service@host".
	std::string_view target;
	// Empty: the default credentials.
	std::string_view principal;
	// Empty: none (credentials held for `principal`).
	std::string_view password;
	// The channel bindings' application data; empty: none.
	std::string_view bindings;
	// Integrity and confidentiality asked for.
	bool layer = false;
};

class gssapi_context
{
  public:
	gssapi_context();
	~gssapi_context();
	gssapi_context(gssapi_context &&) noexcept;
	auto operator=(gssapi_context &&) noexcept -> gssapi_context &;
	gssapi_context(const gssapi_context &) = delete;
	auto operator=(const gssapi_context &) -> gssapi_context & = delete;

	// Names and credentials for `request`, kept for the following init calls.
	[[nodiscard]] auto acquire(const gssapi_request &request) -> result<void>;
	// One context establishment call with the server's token (none at
	// first): the output token, possibly empty. Fails if the context is
	// established without mutual authentication.
	[[nodiscard]] auto init(std::optional<std::string_view> token) -> result<std::string>;
	[[nodiscard]] auto established() const noexcept -> bool;
	// The established context's protection.
	[[nodiscard]] auto flags() const noexcept -> gssapi_context_flags;
	// Appends the wrap token of `plaintext` to `out`.
	[[nodiscard]] auto wrap(std::span<const std::byte> plaintext,
	  bool confidentiality,
	  std::pmr::vector<std::byte> &out) -> result<void>;
	// Appends the plaintext of `token` to `out`; `confidential` says whether
	// it was encrypted. A replayed or out-of-sequence token fails.
	[[nodiscard]] auto unwrap(std::span<const std::byte> token, std::pmr::vector<std::byte> &out, bool &confidential)
	  -> result<void>;
	// The most plaintext whose wrap token fits in `max_size` octets.
	[[nodiscard]] auto wrap_size_limit(bool confidentiality, std::uint32_t max_size) const -> result<std::size_t>;
	// Releases everything: an empty context again.
	void reset() noexcept;

  private:
	struct handles;
	std::unique_ptr<handles> h_;
};

// Well-formed UTF-8 without control characters (Cc).
[[nodiscard]] auto gssapi_check_text(std::string_view s, std::string_view what) -> result<void>;

// UTF-8 to UTF-16; encode_error naming `what` for ill-formed UTF-8.
[[nodiscard]] auto utf8_to_utf16(std::string_view s, std::string_view what) -> result<std::u16string>;

// The SEC_WINNT_AUTH_IDENTITY_W fields, UTF-16: "user@domain", "DOMAIN\user"
// or "user".
struct sspi_identity
{
	std::u16string user;
	std::u16string domain;
	std::u16string password;
	sspi_identity() = default;
	sspi_identity(const sspi_identity &) = delete;
	auto operator=(const sspi_identity &) -> sspi_identity & = delete;
	sspi_identity(sspi_identity &&) noexcept = default;
	auto operator=(sspi_identity &&) noexcept -> sspi_identity & = default;
	~sspi_identity();
};
[[nodiscard]] auto make_sspi_identity(std::string_view principal, std::string_view password) -> result<sspi_identity>;

// The SSPI target name of a "service@host" target: "service/host".
[[nodiscard]] auto sspi_target_name(std::string_view target) -> result<std::u16string>;

// The gssapi_failure of an SSPI call's status (SSPI backend only).
[[nodiscard]] auto sspi_failure(std::string_view call, std::int32_t status) -> std::unexpected<error>;

}// namespace jhetz::ldap::detail
