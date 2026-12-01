// SASL NTLM (NTLMv2, MS-NLMP) for connection::sasl_bind: "GSS-SPNEGO"
// carrying raw NTLMSSP messages, as Active Directory accepts them
// (docs/API.md, "SASL NTLM").
#pragma once

#include "jhetz/ldap/channel_binding.hpp"
#include "jhetz/ldap/error.hpp"
#include "jhetz/ldap/sasl.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace jhetz::ldap {

namespace detail {
	struct ntlm_access;// src/sasl_ntlm_impl.hpp
}

enum class ntlm_channel_binding : std::uint8_t {
	// MsvAvChannelBindings over "tls-server-end-point:<hash>".
	tls_server_end_point,
	none,// no MsvAvChannelBindings over TLS
};

struct sasl_ntlm_options
{
	// UserDom; empty: from a "DOMAIN\user" username, else none.
	std::string domain{};
	// Workstation; empty: none.
	std::string workstation{};
	// The SPN in MsvAvTargetName; empty: "ldap/<host>".
	std::string target{};
	bool require_tls = true;
	ntlm_channel_binding channel_binding = ntlm_channel_binding::tls_server_end_point;
	// Only over plain ldap://, where it stands in for require_tls.
	sasl_protection security_layer = sasl_protection::none;
	// The largest protected buffer accepted from the server (at least 16).
	std::uint32_t max_receive_size = 0x0100'0000;// 16 MiB
};

class sasl_ntlm final : public sasl_mechanism
{
  public:
	// `username`: "DOMAIN\user", "user@dns.domain" or "user". The `password`
	// parameter is wiped once copied.
	sasl_ntlm(std::string username, std::string password, sasl_ntlm_options options = {});
	~sasl_ntlm() override;

	// Not copyable, not movable: no stray password copies.
	sasl_ntlm(const sasl_ntlm &) = delete;
	auto operator=(const sasl_ntlm &) -> sasl_ntlm & = delete;

	[[nodiscard]] auto name() const noexcept -> std::string_view override { return "GSS-SPNEGO"; }
	void prepare(const sasl_bind_context &context) override;
	// The NEGOTIATE_MESSAGE.
	[[nodiscard]] auto start() -> result<std::optional<std::string>> override;
	// The CHALLENGE_MESSAGE gives the AUTHENTICATE_MESSAGE.
	[[nodiscard]] auto step(std::optional<std::string_view> challenge) -> result<std::optional<std::string>> override;
	// Succeeds once the AUTHENTICATE_MESSAGE was sent.
	[[nodiscard]] auto complete(std::optional<std::string_view> server_creds) -> result<void> override;
	// With a security layer: the layer, once.
	[[nodiscard]] auto take_security_layer() -> std::unique_ptr<sasl_security_layer> override;
	// tls_server_end_point when the exchange carries channel bindings.
	[[nodiscard]] auto channel_binding_used() const noexcept -> std::optional<channel_binding_type> override;

  private:
	friend struct detail::ntlm_access;
	static constexpr std::size_t key_size = 16;
	static constexpr std::size_t challenge_size = 8;

	// detail::ntlm_access: a fixed ClientChallenge.
	sasl_ntlm(std::string username,
	  std::string password,
	  sasl_ntlm_options options,
	  const std::array<unsigned char, challenge_size> &client_challenge);

	enum class state : std::uint8_t { idle, sent_negotiate, sent_authenticate };
	struct impl;// the credentials, the exchange's state and the layer

	void wipe() noexcept;

	std::unique_ptr<impl> impl_;
};

}// namespace jhetz::ldap
