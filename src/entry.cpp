#include "jhetz/ldap/entry.hpp"

#include <algorithm>
#include <ranges>
#include <unordered_map>
#include <utility>

namespace jhetz::ldap {

namespace {

	// Attributes from() merges by a linear search; an index beyond.
	constexpr std::size_t linear_merge_limit = 32;

}// namespace

attribute::attribute(const attribute_description &type_,
  std::initializer_list<std::string_view> values_,
  const allocator_type &alloc)
  : type(type_, alloc), values(values_.begin(), values_.end(), alloc)
{}

auto entry::find(std::string_view type) const noexcept -> const std::pmr::vector<std::pmr::string> *
{
	const bool has_options = type.contains(';');
	const auto it = std::ranges::find_if(attributes, [&](const attribute &a) {
		return has_options ? detail::same_description(a.type.text(), type) : detail::iequals(a.type.text(), type);
	});
	return it == attributes.end() ? nullptr : &it->values;
}

auto entry::parsed_dn(std::pmr::memory_resource *mr) const -> result<ldap::dn> { return ldap::dn::parse(dn, mr); }

auto entry::from(search_result_entry e) -> entry
{
	const allocator_type alloc = e.get_allocator();
	entry out(alloc);
	out.dn = std::move(e.object_name);
	// Reserved up front, so the attribute names the index points into never move.
	out.attributes.reserve(e.attributes.size());
	const auto add = [&out](partial_attribute &pa) {
		auto &a = out.attributes.emplace_back();
		a.type = attribute_description::unchecked(std::move(pa.type));
		a.values = std::move(pa.values);
	};
	// A server repeats a description rarely: a linear search of the
	// attributes so far beats building an index for a typical entry, and
	// allocates nothing.
	if (e.attributes.size() <= linear_merge_limit) {
		for (auto &pa : e.attributes) {
			const auto it = std::ranges::find_if(
			  out.attributes, [&pa](const attribute &a) { return detail::iequals_fast(a.type.text(), pa.type); });
			if (it == out.attributes.end()) {
				add(pa);
			} else {
				it->values.append_range(pa.values | std::views::as_rvalue);
			}
		}
		return out;
	}
	// Index by description, on the default resource: it dies here, and an
	// arena the entry is decoded into would keep it until released.
	std::pmr::unordered_map<std::string_view, std::size_t, detail::ci_hash, detail::ci_equal> index;
	index.reserve(e.attributes.size());
	for (auto &pa : e.attributes) {
		const auto it = index.find(pa.type);
		if (it == index.end()) {
			add(pa);
			index.emplace(std::string_view(out.attributes.back().type.text()), out.attributes.size() - 1);
		} else {
			out.attributes[it->second].values.append_range(pa.values | std::views::as_rvalue);
		}
	}
	return out;
}

}// namespace jhetz::ldap
