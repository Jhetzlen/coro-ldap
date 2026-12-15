// detail::secret_string and wipe_string: nothing of a moved password is left
// in the moved-from string.
#include "../../src/wipe_util.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace detail = jhetz::ldap::detail;

namespace {

// Whether `needle` occurs in the object representation of `s` (where a
// short string keeps its characters).
auto object_bytes_contain(const std::string &s, std::string_view needle) -> bool
{
	std::array<unsigned char, sizeof(std::string)> bytes{};
	std::memcpy(bytes.data(), static_cast<const void *>(&s), sizeof(std::string));
	return std::ranges::search(bytes, needle, {}, {}, [](char c) { return static_cast<unsigned char>(c); }).begin()
		   != bytes.end();
}

}// namespace

TEST_CASE("secret_string wipes a moved short password", "[wipe][password]")
{
	std::string source = "hunter2";
	REQUIRE(object_bytes_contain(source, "unter2"));
	const detail::secret_string secret{ std::move(source) };
	CHECK(secret.text == "hunter2");
	CHECK(source.empty());// NOLINT(bugprone-use-after-move): checks the moved-from state
	CHECK_FALSE(object_bytes_contain(source, "unter2"));
}

TEST_CASE("secret_string's move constructor wipes the moved-from secret", "[wipe][password]")
{
	std::string source = "hunter2";
	detail::secret_string first{ std::move(source) };
	const detail::secret_string second{ std::move(first) };
	CHECK(second.text == "hunter2");
	CHECK(first.text.empty());// NOLINT(bugprone-use-after-move): checks the moved-from state
	CHECK_FALSE(object_bytes_contain(first.text, "unter2"));
}

TEST_CASE("secret_string takes a long password's buffer", "[wipe][password]")
{
	const std::string password(64, 'x');
	std::string source = password;
	const char *heap = source.data();
	const detail::secret_string secret{ std::move(source) };
	CHECK(secret.text == password);
	CHECK(secret.text.data() == heap);
	CHECK(source.empty());// NOLINT(bugprone-use-after-move): checks the moved-from state
	CHECK_FALSE(object_bytes_contain(source, "xxxx"));
}

TEST_CASE("wipe_string zeroes a short string's bytes left by a move", "[wipe]")
{
	std::string source = "hunter2";
	const std::string target = std::move(source);
	CHECK(target == "hunter2");
	detail::wipe_string(source);
	CHECK_FALSE(object_bytes_contain(source, "unter2"));
}

TEST_CASE("wipe_string zeroes a short string's bytes left by a move assignment", "[wipe]")
{
	std::string source = "hunter2";
	std::string target = "previous";
	target = std::move(source);
	CHECK(target == "hunter2");
	if (!object_bytes_contain(source, "unter2")) {// NOLINT(bugprone-use-after-move): reads what the move left
		SKIP("the move assignment cleared the moved-from bytes");
	}
	detail::wipe_string(source);
	CHECK_FALSE(object_bytes_contain(source, "unter2"));
}
