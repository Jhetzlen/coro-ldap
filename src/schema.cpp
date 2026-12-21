#include "jhetz/ldap/schema.hpp"

#include "format_util.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace jhetz::ldap {
namespace {

	auto is_space(char c) -> bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

	// RFC 4512 section 4.1 tokens: "(", ")", "$", 'quoted strings' and bare
	// words; "$" ends a word.
	struct token
	{
		enum class kind { open, close, dollar, quoted, word, end } k;
		std::string text;
	};

	class lexer
	{
	  public:
		explicit lexer(std::string_view s) : s_(s) {}

		auto next() -> result<token>
		{
			while (pos_ < s_.size() && is_space(s_[pos_])) {
				++pos_;
			}
			if (pos_ == s_.size()) {
				return token{ .k = token::kind::end, .text = {} };
			}
			const char c = s_[pos_];
			if (c == '(') {
				return ++pos_, token{ .k = token::kind::open, .text = {} };
			}
			if (c == ')') {
				return ++pos_, token{ .k = token::kind::close, .text = {} };
			}
			if (c == '$') {
				return ++pos_, token{ .k = token::kind::dollar, .text = {} };
			}
			if (c == '\'') {
				++pos_;
				std::string out;
				while (pos_ < s_.size() && s_[pos_] != '\'') {
					if (s_[pos_] == '\\' && s_.size() - pos_ >= 3) {
						const std::string_view hex = s_.substr(pos_ + 1, 2);
						if (hex == "27") {
							out += '\'';
						} else if (hex == "5c" || hex == "5C") {
							out += '\\';
						} else {
							return fail(client_errc::decode_error, "schema: bad escape in a quoted string");
						}
						pos_ += 3;
					} else {
						out += s_[pos_++];
					}
				}
				if (pos_ == s_.size()) {
					return fail(client_errc::decode_error, "schema: unterminated quoted string");
				}
				++pos_;
				return token{ .k = token::kind::quoted, .text = std::move(out) };
			}
			const std::size_t start = pos_;
			while (pos_ < s_.size() && !is_space(s_[pos_]) && s_[pos_] != '(' && s_[pos_] != ')' && s_[pos_] != '$'
				   && s_[pos_] != '\'') {
				++pos_;
			}
			return token{ .k = token::kind::word, .text = std::string(s_.substr(start, pos_ - start)) };
		}

		// Consumes a "$" that comes next (after spaces), if one does.
		auto skip_dollar() -> bool
		{
			std::size_t p = pos_;
			while (p < s_.size() && is_space(s_[p])) {
				++p;
			}
			if (p == s_.size() || s_[p] != '$') {
				return false;
			}
			pos_ = p + 1;
			return true;
		}

	  private:
		std::string_view s_;
		std::size_t pos_ = 0;
	};

	// RFC 4512 keystring or an X- xstring.
	auto is_keyword(std::string_view k) -> bool
	{
		if (k.empty() || !detail::is_alpha(k[0])) {
			return false;
		}
		return std::ranges::all_of(k, [](char c) { return detail::is_keychar(c) || c == '_'; });
	}

	// Keywords without an argument.
	auto is_flag(std::string_view k) -> bool
	{
		static constexpr std::array flags{
			"OBSOLETE", "SINGLE-VALUE", "COLLECTIVE", "NO-USER-MODIFICATION", "ABSTRACT", "STRUCTURAL", "AUXILIARY"
		};
		return std::ranges::any_of(flags, [k](const char *f) { return detail::iequals(k, f); });
	}

	// A definition as an OID and keyword -> values (a list argument gives
	// several values; '$' separators are dropped).
	struct definition
	{
		std::string oid;
		std::vector<std::pair<std::string, std::vector<std::string>>> fields;

		[[nodiscard]] auto get(std::string_view keyword) const -> const std::vector<std::string> *
		{
			for (const auto &[k, v] : fields) {
				if (detail::iequals(k, keyword)) {
					return &v;
				}
			}
			return nullptr;
		}
		[[nodiscard]] auto has(std::string_view keyword) const -> bool { return get(keyword) != nullptr; }
	};

	auto schema_error(const char *why) -> std::unexpected<error>
	{
		return fail(client_errc::decode_error, detail::format("schema: {}", why));
	}

	// The keywords whose argument is an oidlist.
	auto is_oidlist_keyword(std::string_view k) -> bool
	{
		return detail::iequals(k, "SUP") || detail::iequals(k, "MUST") || detail::iequals(k, "MAY")
			   || detail::iequals(k, "AUX") || detail::iequals(k, "NOT");
	}

	// Which definition parse_definition reads: an object class's SUP is
	// an oidlist (oids), an attribute type's one oid.
	enum class definition_kind { attribute_type, object_class, dit_content_rule, matching_rule, ldap_syntax };

	// A keyword's argument (a word, a quoted string, or a list) appended to
	// `values`; with `oidlist`, "cn$sn" is read as a list.
	auto read_values(lexer &lx, std::vector<std::string> &values, bool oidlist) -> result<void>
	{
		constexpr std::size_t max_values = 4096;
		auto v = lx.next();
		if (!v) {
			return std::unexpected(std::move(v.error()));
		}
		if (v->k == token::kind::word || v->k == token::kind::quoted) {
			values.push_back(std::move(v->text));
			while (oidlist && lx.skip_dollar()) {
				auto e = lx.next();
				if (!e) {
					return std::unexpected(std::move(e.error()));
				}
				if (e->k != token::kind::word && e->k != token::kind::quoted) {
					return schema_error("'$' without an oid after it");
				}
				if (values.size() == max_values) {
					return schema_error("list too long");
				}
				values.push_back(std::move(e->text));
			}
			return {};
		}
		if (v->k != token::kind::open) {
			return schema_error("missing value");
		}
		while (true) {
			auto e = lx.next();
			if (!e) {
				return std::unexpected(std::move(e.error()));
			}
			if (e->k == token::kind::close) {
				return {};
			}
			if (e->k == token::kind::end || e->k == token::kind::open) {
				return schema_error("unterminated list");
			}
			if (e->k == token::kind::dollar) {
				continue;
			}
			if (values.size() == max_values) {
				return schema_error("list too long");
			}
			values.push_back(std::move(e->text));
		}
	}

	auto parse_definition(std::string_view text, definition_kind kind) -> result<definition>
	{
		// The whole definition must be UTF-8 (RFC 4512 section 4.1).
		if (const std::size_t bad = detail::invalid_utf8_offset(text); bad != std::string_view::npos) {
			return fail(client_errc::decode_error,
			  detail::format("schema: not valid UTF-8 (ill-formed sequence at offset {})", bad));
		}
		lexer lx(text);
		auto t = lx.next();
		if (!t) {
			return std::unexpected(std::move(t.error()));
		}
		if (t->k != token::kind::open) {
			return schema_error("a definition starts with '('");
		}
		t = lx.next();
		if (!t) {
			return std::unexpected(std::move(t.error()));
		}
		if (t->k != token::kind::word && t->k != token::kind::quoted) {
			return schema_error("missing OID");
		}
		definition d;
		d.oid = std::move(t->text);
		if (!detail::is_oid(d.oid)) {
			return schema_error("invalid OID");
		}
		constexpr std::size_t max_fields = 256;
		while (true) {
			auto k = lx.next();
			if (!k) {
				return std::unexpected(std::move(k.error()));
			}
			if (k->k == token::kind::close) {
				break;
			}
			if (k->k == token::kind::end) {
				return schema_error("missing ')'");
			}
			if (k->k != token::kind::word || !is_keyword(k->text)) {
				return schema_error("expected a keyword");
			}
			if (d.fields.size() == max_fields) {
				return schema_error("too many fields");
			}
			std::vector<std::string> values;
			if (!is_flag(k->text)) {
				const bool oidlist =
				  (kind == definition_kind::object_class || kind == definition_kind::dit_content_rule)
				  && is_oidlist_keyword(k->text);
				if (auto r = read_values(lx, values, oidlist); !r) {
					return std::unexpected(std::move(r.error()));
				}
			}
			d.fields.emplace_back(std::move(k->text), std::move(values));
		}
		auto rest = lx.next();
		if (!rest) {
			return std::unexpected(std::move(rest.error()));
		}
		if (rest->k != token::kind::end) {
			return schema_error("text after the closing ')'");
		}
		return d;
	}

	// "1.2.3{64}" -> "1.2.3"; nullopt unless the length is right after the OID
	// and ends the text.
	auto strip_length(std::string_view s) -> std::optional<std::string>
	{
		const std::size_t open = s.find('{');
		if (open == std::string_view::npos) {
			return std::string(s);
		}
		const std::string_view len = s.substr(open + 1);
		if (len.size() < 2 || len.back() != '}') {
			return std::nullopt;
		}
		if (!std::ranges::all_of(len.substr(0, len.size() - 1), detail::is_digit)) {
			return std::nullopt;
		}
		return std::string(s.substr(0, open));
	}

	// Keeps the values that `valid` accepts.
	template<class Pred> auto kept(const std::vector<std::string> *values, Pred valid) -> std::vector<std::string>
	{
		std::vector<std::string> out;
		if (values != nullptr) {
			for (const auto &n : *values) {
				if (valid(n)) {
					out.push_back(n);
				}
			}
		}
		return out;
	}

	// The NAMEs that are valid descriptors (RFC 4512 section 1.4).
	auto valid_names(const std::vector<std::string> *names) -> std::vector<std::string>
	{
		return kept(names, [](const std::string &n) { return detail::is_descr(n); });
	}

	// The oids (descr / numericoid, RFC 4512 section 1.4) of a SUP, MUST or
	// MAY list.
	auto valid_oids(const std::vector<std::string> *oids) -> std::vector<std::string>
	{
		return kept(oids, [](const std::string &n) { return detail::is_oid(n); });
	}

	// "cn;lang-en" -> "cn".
	auto without_options(std::string_view s) -> std::string_view { return s.substr(0, s.find(';')); }

}// namespace

namespace {

	// RFC 4512 section 4.1.2; userApplications for any other text.
	auto usage_of(std::string_view text) -> attribute_usage
	{
		if (detail::iequals(text, "directoryOperation")) {
			return attribute_usage::directory_operation;
		}
		if (detail::iequals(text, "distributedOperation")) {
			return attribute_usage::distributed_operation;
		}
		if (detail::iequals(text, "dSAOperation")) {
			return attribute_usage::dsa_operation;
		}
		return attribute_usage::user_applications;
	}

	// A keyword's first value; nullopt without the keyword.
	auto first_value(const definition &d, std::string_view keyword) -> std::optional<std::string>
	{
		const auto *values = d.get(keyword);
		return values != nullptr && !values->empty() ? std::optional(values->front()) : std::nullopt;
	}

	// SYNTAX noidlen (RFC 4512 section 4.1.2) without its length; nullopt
	// without the keyword.
	auto syntax_field(const definition &d) -> result<std::optional<std::string>>
	{
		auto text = first_value(d, "SYNTAX");
		if (!text) {
			return std::nullopt;
		}
		auto oid = strip_length(*text);
		if (!oid || !detail::is_numericoid(*oid)) {
			return fail(client_errc::decode_error, "schema: SYNTAX is not a numeric OID");
		}
		return oid;
	}

	// The attribute type of a definition that parsed; fails only for its
	// SYNTAX (server_schema::parse remembers those definitions' names).
	auto to_attribute_type(definition &&d) -> result<attribute_type>
	{
		attribute_type a;
		a.oid = std::move(d.oid);
		a.names = valid_names(d.get("NAME"));
		a.desc = first_value(d, "DESC");
		a.obsolete = d.has("OBSOLETE");
		a.sup = first_value(d, "SUP");
		a.equality = first_value(d, "EQUALITY");
		a.ordering = first_value(d, "ORDERING");
		a.substr = first_value(d, "SUBSTR");
		auto syntax = syntax_field(d);
		if (!syntax) {
			return std::unexpected(std::move(syntax.error()));
		}
		a.syntax = std::move(*syntax);
		a.single_value = d.has("SINGLE-VALUE");
		a.collective = d.has("COLLECTIVE");
		a.no_user_modification = d.has("NO-USER-MODIFICATION");
		if (const auto *s = d.get("USAGE"); s && !s->empty()) {
			a.usage = usage_of(s->front());
		}
		return a;
	}

}// namespace

auto parse_attribute_type(std::string_view text) -> result<attribute_type>
{
	return parse_definition(text, definition_kind::attribute_type).and_then(to_attribute_type);
}

auto parse_object_class(std::string_view text) -> result<object_class_description>
{
	return parse_definition(text, definition_kind::object_class).transform([](definition &&d) {
		object_class_description c;
		c.oid = std::move(d.oid);
		c.names = valid_names(d.get("NAME"));
		c.desc = first_value(d, "DESC");
		c.obsolete = d.has("OBSOLETE");
		c.sup = valid_oids(d.get("SUP"));
		// RFC 4512 4.1.1: one kind, STRUCTURAL by default; the first wins
		// if a server writes several.
		for (const auto &[k, v] : d.fields) {
			if (detail::iequals(k, "ABSTRACT")) {
				c.kind = object_class_kind::abstract;
				break;
			}
			if (detail::iequals(k, "STRUCTURAL")) {
				c.kind = object_class_kind::structural;
				break;
			}
			if (detail::iequals(k, "AUXILIARY")) {
				c.kind = object_class_kind::auxiliary;
				break;
			}
		}
		c.must = valid_oids(d.get("MUST"));
		c.may = valid_oids(d.get("MAY"));
		return c;
	});
}

auto parse_dit_content_rule(std::string_view text) -> result<dit_content_rule>
{
	return parse_definition(text, definition_kind::dit_content_rule).transform([](definition &&d) {
		return dit_content_rule{ .oid = std::move(d.oid),
			.names = valid_names(d.get("NAME")),
			.desc = first_value(d, "DESC"),
			.obsolete = d.has("OBSOLETE"),
			.aux = valid_oids(d.get("AUX")),
			.must = valid_oids(d.get("MUST")),
			.may = valid_oids(d.get("MAY")),
			.precluded = valid_oids(d.get("NOT")) };
	});
}

auto parse_matching_rule(std::string_view text) -> result<matching_rule>
{
	return parse_definition(text, definition_kind::matching_rule).and_then([](definition &&d) -> result<matching_rule> {
		auto syntax = syntax_field(d);
		if (!syntax) {
			return std::unexpected(std::move(syntax.error()));
		}
		return matching_rule{ .oid = std::move(d.oid),
			.names = valid_names(d.get("NAME")),
			.desc = first_value(d, "DESC"),
			.obsolete = d.has("OBSOLETE"),
			.syntax = std::move(*syntax) };
	});
}

auto parse_ldap_syntax(std::string_view text) -> result<ldap_syntax>
{
	return parse_definition(text, definition_kind::ldap_syntax).transform([](definition &&d) {
		return ldap_syntax{ .oid = std::move(d.oid), .desc = first_value(d, "DESC") };
	});
}

// Public API: the subschema's attributes (RFC 4512 4.2).
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto server_schema::parse(std::span<const std::pmr::string> attribute_types,
  std::span<const std::pmr::string> object_classes,
  std::span<const std::pmr::string> dit_content_rules,
  std::span<const std::pmr::string> matching_rules,
  std::span<const std::pmr::string> ldap_syntaxes) -> server_schema
{
	server_schema s;
	for (const auto &text : attribute_types) {
		auto d = parse_definition(text, definition_kind::attribute_type);
		if (!d) {
			++s.skipped_;
			continue;
		}
		// Kept before the definition is moved: its names, if the SYNTAX
		// fails (they are valid descriptors or an OID, never raw text).
		std::vector<std::string> names = valid_names(d->get("NAME"));
		names.push_back(d->oid);
		auto a = to_attribute_type(std::move(*d));
		if (!a) {
			++s.skipped_;
			for (auto &n : names) {
				s.bad_syntax_.insert(std::move(n));
			}
			continue;
		}
		const std::size_t i = s.attributes_.size();
		s.declares_equality_ = s.declares_equality_ || a->equality.has_value();
		s.attribute_index_.emplace(a->oid, i);
		for (const auto &n : a->names) {
			s.attribute_index_.emplace(n, i);
		}
		s.attributes_.push_back(std::move(*a));
	}
	for (const auto &text : object_classes) {
		auto c = parse_object_class(text);
		if (!c) {
			++s.skipped_;
			continue;
		}
		const std::size_t i = s.classes_.size();
		s.class_index_.emplace(c->oid, i);
		for (const auto &n : c->names) {
			s.class_index_.emplace(n, i);
		}
		s.classes_.push_back(std::move(*c));
	}
	for (const auto &text : dit_content_rules) {
		auto r = parse_dit_content_rule(text);
		if (!r) {
			++s.skipped_;
			continue;
		}
		s.rule_index_.emplace(r->oid, s.rules_.size());
		s.rules_.push_back(std::move(*r));
	}
	for (const auto &text : matching_rules) {
		auto r = parse_matching_rule(text);
		if (!r) {
			++s.skipped_;
			continue;
		}
		const std::size_t i = s.matching_rules_.size();
		s.matching_rule_index_.emplace(r->oid, i);
		for (const auto &n : r->names) {
			s.matching_rule_index_.emplace(n, i);
		}
		s.matching_rules_.push_back(std::move(*r));
	}
	for (const auto &text : ldap_syntaxes) {
		auto x = parse_ldap_syntax(text);
		if (!x) {
			++s.skipped_;
			continue;
		}
		s.syntax_index_.emplace(x->oid, s.syntaxes_.size());
		s.syntaxes_.push_back(std::move(*x));
	}
	return s;
}

auto server_schema::find_attribute(std::string_view name) const noexcept -> const attribute_type *
{
	const auto it = attribute_index_.find(without_options(name));
	return it == attribute_index_.end() ? nullptr : &attributes_[it->second];
}

auto server_schema::find_object_class(std::string_view name) const noexcept -> const object_class_description *
{
	const auto it = class_index_.find(name);
	return it == class_index_.end() ? nullptr : &classes_[it->second];
}

auto server_schema::find_dit_content_rule(std::string_view class_oid) const noexcept -> const dit_content_rule *
{
	const auto it = rule_index_.find(class_oid);
	return it == rule_index_.end() ? nullptr : &rules_[it->second];
}

auto server_schema::find_matching_rule(std::string_view name) const noexcept -> const matching_rule *
{
	const auto it = matching_rule_index_.find(name);
	return it == matching_rule_index_.end() ? nullptr : &matching_rules_[it->second];
}

auto server_schema::find_syntax(std::string_view oid) const noexcept -> const ldap_syntax *
{
	const auto it = syntax_index_.find(oid);
	return it == syntax_index_.end() ? nullptr : &syntaxes_[it->second];
}

auto server_schema::skipped_for_syntax(std::string_view name) const noexcept -> bool
{
	return bad_syntax_.contains(without_options(name));
}

namespace {

	// Longest SUP chain followed; a longer one is taken for a cycle.
	constexpr int max_sup_depth = 32;

	// The first definition on a's SUP chain with `field`; nullptr if none, a
	// SUP is missing, or the chain exceeds max_sup_depth.
	auto inherited(const server_schema &s,
	  const attribute_type &a,
	  std::optional<std::string> attribute_type::*field) noexcept -> const std::string *
	{
		const attribute_type *cur = &a;
		for (int depth = 0; depth < max_sup_depth && cur != nullptr; ++depth) {
			if (const auto &v = cur->*field) {
				return &*v;
			}
			if (!cur->sup) {
				return nullptr;
			}
			cur = s.find_attribute(*cur->sup);
		}
		return nullptr;
	}

}// namespace

auto server_schema::syntax_of(const attribute_type &a) const noexcept -> const std::string *
{
	return inherited(*this, a, &attribute_type::syntax);
}

auto detail::declares_equality(const server_schema &s) noexcept -> bool { return s.declares_equality_; }

auto server_schema::equality_of(const attribute_type &a) const noexcept -> const std::string *
{
	return inherited(*this, a, &attribute_type::equality);
}

auto server_schema::ordering_of(const attribute_type &a) const noexcept -> const std::string *
{
	return inherited(*this, a, &attribute_type::ordering);
}

auto server_schema::substr_of(const attribute_type &a) const noexcept -> const std::string *
{
	return inherited(*this, a, &attribute_type::substr);
}

// ---------------------------------------------------------------- report

auto schema_report::ok() const noexcept -> bool { return std::ranges::none_of(issues, &schema_issue::is_error); }

auto schema_report::to_string() const -> std::string
{
	std::string out;
	for (const auto &i : issues) {
		if (!out.empty()) {
			out += '\n';
		}
		detail::format_to(out,
		  "{}{}{}: {}",
		  i.is_error() ? "error: " : "warning: ",
		  i.what == schema_issue::kind::unknown_object_class || i.what == schema_issue::kind::unknown_superclass
			  || i.what == schema_issue::kind::not_auxiliary
			  || i.what == schema_issue::kind::auxiliary_class_not_allowed
			? "object class "
			: "attribute ",
		  i.name,
		  i.detail);
	}
	return out;
}

namespace {

	// Why syntax_of(a) is nullptr.
	auto broken_sup_chain(const server_schema &s, const attribute_type &a) -> std::string
	{
		const attribute_type *cur = &a;
		for (int depth = 0; depth < max_sup_depth; ++depth) {
			if (!cur->sup) {
				return cur == &a ? "syntax unknown: the server declares no SYNTAX and no SUP for it"
								 : "syntax unknown: the server declares no SYNTAX for it or its supertypes";
			}
			const attribute_type *next = s.find_attribute(*cur->sup);
			if (next == nullptr) {
				std::string text = "syntax unknown: SUP ";
				detail::append_sanitized(text, *cur->sup, 64);
				text += s.skipped_for_syntax(*cur->sup)
						  ? " is defined on the server, but skipped: its SYNTAX is not a numeric OID"
						  : " is not defined on the server";
				return text;
			}
			cur = next;
		}
		return detail::format("syntax unknown: the SUP chain is longer than {} (a cycle?)", max_sup_depth);
	}

}// namespace

namespace {

	// c's first NAME that s resolves to c, else its OID: a server may give two
	// classes one NAME, and an issue's name must find the class it reports.
	auto class_name(const server_schema &s, const object_class_description &c) -> std::string_view
	{
		const auto it =
		  std::ranges::find_if(c.names, [&](const std::string &n) { return s.find_object_class(n) == &c; });
		return it == c.names.end() ? std::string_view(c.oid) : std::string_view(*it);
	}

	// Names folded as lookups fold them (ASCII case only).
	using ci_set = std::unordered_set<std::string_view, detail::ci_hash, detail::ci_equal>;

	// A class whose MUSTs apply, and the declared class it was reached from.
	struct reached_class
	{
		const object_class_description *c;
		std::string_view from;
	};

	// The declared classes, then their superclasses breadth first, each once;
	// an undefined SUP is reported once as unknown_superclass.
	auto with_superclasses(const server_schema &s, std::span<const char *const> classes, schema_report &out)
	  -> std::vector<reached_class>
	{
		// Hashed: a server's schema may chain thousands of classes.
		std::vector<reached_class> all;
		std::unordered_set<const object_class_description *> seen;
		for (const char *name : classes) {
			if (const object_class_description *c = s.find_object_class(name); c != nullptr && seen.insert(c).second) {
				all.push_back({ .c = c, .from = {} });
			}
		}
		ci_set unknown;
		for (std::size_t i = 0; i < all.size(); ++i) {
			const reached_class r = all[i];
			const std::string_view declared = r.from.empty() ? class_name(s, *r.c) : r.from;
			for (const auto &sup : r.c->sup) {
				if (const object_class_description *c = s.find_object_class(sup); c != nullptr) {
					if (seen.insert(c).second) {
						all.push_back({ .c = c, .from = declared });
					}
					continue;
				}
				if (!unknown.insert(sup).second) {
					continue;
				}
				out.issues.push_back({ .what = schema_issue::kind::unknown_superclass,
				  .name = sup,
				  .detail = detail::format(
					"a superclass of {} not defined on the server: the attributes it would add are not checked",
					declared) });
			}
		}
		return all;
	}

	// How the members map a MUST attribute (a: its definition, or nullptr).
	struct must_mapping
	{
		bool mapped = false;
		bool required = false;
		std::string_view why;// for mapped but not required
	};

	auto mapping_of(const server_schema &s,
	  const attribute_type *a,
	  std::string_view must,
	  std::span<const detail::field_use> fields) -> must_mapping
	{
		must_mapping out;
		for (const detail::field_use &f : fields) {
			const attribute_type *fa = s.find_attribute(f.name);
			const bool same = a != nullptr && fa != nullptr ? fa == a : detail::iequals(without_options(f.name), must);
			if (!same) {
				continue;
			}
			out.mapped = true;
			if (f.read_only) {
				out.why = "read_only: add(dn, T) never sends it";
			} else if (f.kind == cardinality::optional) {
				out.why = "a std::optional: add(dn, T) sends nothing when it is empty";
			} else if (f.kind == cardinality::multiple) {
				out.why = "a std::vector: add(dn, T) sends nothing when it is empty";
			} else {
				out.required = true;
				return out;
			}
		}
		return out;
	}

	void report_must(const server_schema &s,
	  const reached_class &r,
	  std::string_view must,
	  const must_mapping &m,
	  schema_report &out)
	{
		if (m.required) {
			return;
		}
		std::string text = detail::format("required (MUST) by object class {}", class_name(s, *r.c));
		if (!r.from.empty()) {
			detail::format_to(text, " (a superclass of {})", r.from);
		}
		if (m.mapped) {
			detail::format_to(text, ", but its member is {}", m.why);
		} else {
			text += ", but no member maps it: add(dn, T) fails unless the entry's RDN or the server supplies it";
		}
		out.issues.push_back({ .what = m.mapped ? schema_issue::kind::must_attribute_not_required
												: schema_issue::kind::must_attribute_not_mapped,
		  .name = std::string(must),
		  .detail = std::move(text) });
	}

	// objectClass (RFC 4512 section 3.3, OID 2.5.4.0) by any of its names; a:
	// the definition of `name`, or nullptr.
	auto is_object_class(const server_schema &s, std::string_view name, const attribute_type *a) -> bool
	{
		if (a != nullptr) {
			return a == s.find_attribute("objectClass") || a->oid == "2.5.4.0";
		}
		return detail::iequals(name, "objectClass") || name == "2.5.4.0";
	}

	// RFC 4512 section 4.3.
	auto is_extensible_object(const object_class_description &c) -> bool
	{
		return c.oid == "1.3.6.1.4.1.1466.101.120.111" || std::ranges::any_of(c.names, [](const std::string &n) {
			return detail::iequals(n, "extensibleObject");
		});
	}

	// The active DIT content rules of the entry's structural classes.
	auto content_rules(const server_schema &s, const std::vector<reached_class> &all)
	  -> std::vector<const dit_content_rule *>
	{
		std::unordered_set<const object_class_description *> supers;
		for (const reached_class &r : all) {
			for (const auto &sup : r.c->sup) {
				supers.insert(s.find_object_class(sup));
			}
		}
		std::vector<const dit_content_rule *> out;
		for (const reached_class &r : all) {
			if (!r.from.empty() || r.c->kind != object_class_kind::structural || supers.contains(r.c)) {
				continue;
			}
			if (const dit_content_rule *rule = s.find_dit_content_rule(r.c->oid); rule != nullptr && !rule->obsolete) {
				out.push_back(rule);
			}
		}
		return out;
	}

	// attribute_not_allowed for each writable member the classes and content
	// rule do not allow.
	void report_not_allowed(const server_schema &s,
	  const std::vector<reached_class> &all,
	  std::span<const dit_content_rule *const> rules,
	  std::span<const detail::field_use> fields,
	  schema_report &out)
	{
		const auto is_unknown_class = [](const schema_issue &i) {
			return i.what == schema_issue::kind::unknown_object_class
				   || i.what == schema_issue::kind::unknown_superclass;
		};
		if (std::ranges::any_of(out.issues, is_unknown_class)
			|| std::ranges::any_of(all, [](const reached_class &r) { return is_extensible_object(*r.c); })) {
			return;
		}
		std::unordered_set<const attribute_type *> allowed;
		std::unordered_set<const attribute_type *> precluded;
		const auto add = [&s](std::unordered_set<const attribute_type *> &to, const std::vector<std::string> &names) {
			for (const auto &name : names) {
				to.insert(s.find_attribute(name));
			}
		};
		for (const reached_class &r : all) {
			add(allowed, r.c->must);
			add(allowed, r.c->may);
		}
		for (const dit_content_rule *rule : rules) {
			add(allowed, rule->must);
			add(allowed, rule->may);
			add(precluded, rule->precluded);
		}
		for (const detail::field_use &f : fields) {
			const attribute_type *a = s.find_attribute(f.name);
			if (f.read_only || a == nullptr || is_object_class(s, f.name, a)
				|| a->usage != attribute_usage::user_applications) {
				continue;
			}
			if (precluded.contains(a)) {
				out.issues.push_back({ .what = schema_issue::kind::attribute_not_allowed,
				  .name = std::string(f.name),
				  .detail = "precluded (NOT) by the DIT content rule of the structural object class" });
			} else if (!allowed.contains(a)) {
				out.issues.push_back({ .what = schema_issue::kind::attribute_not_allowed,
				  .name = std::string(f.name),
				  .detail = "in no MUST or MAY of the declared object classes, the auxiliary ones, their superclasses "
							"or the structural class's DIT content rule" });
			}
		}
	}

	// auxiliary_class_not_allowed for each declared AUXILIARY class no rule
	// lists in its AUX.
	void report_auxiliary_not_allowed(const server_schema &s,
	  const std::vector<reached_class> &all,
	  std::span<const dit_content_rule *const> rules,
	  schema_report &out)
	{
		if (rules.empty()) {
			return;
		}
		const auto listed = [&s, rules](const object_class_description *c) {
			return std::ranges::any_of(rules, [&s, c](const dit_content_rule *rule) {
				return std::ranges::any_of(
				  rule->aux, [&s, c](const std::string &name) { return s.find_object_class(name) == c; });
			});
		};
		for (const reached_class &r : all) {
			if (!r.from.empty() || r.c->kind != object_class_kind::auxiliary || listed(r.c)) {
				continue;
			}
			out.issues.push_back({ .what = schema_issue::kind::auxiliary_class_not_allowed,
			  .name = std::string(class_name(s, *r.c)),
			  .detail = "auxiliary, but not in the AUX of the DIT content rule of the structural object class" });
		}
	}

}// namespace

namespace detail {

	void check_object_class(const server_schema &s, std::string_view name, schema_report &out)
	{
		if (s.find_object_class(name) == nullptr) {
			out.issues.push_back({ .what = schema_issue::kind::unknown_object_class,
			  .name = std::string(name),
			  .detail = "not defined on the server" });
		}
	}

	void check_auxiliary_class(const server_schema &s, std::string_view name, schema_report &out)
	{
		const object_class_description *c = s.find_object_class(name);
		if (c == nullptr || c->kind == object_class_kind::auxiliary) {
			return;
		}
		out.issues.push_back({ .what = schema_issue::kind::not_auxiliary,
		  .name = std::string(name),
		  .detail = c->kind == object_class_kind::structural
					  ? "declared auxiliary, but the server defines it STRUCTURAL"
					  : "declared auxiliary, but the server defines it ABSTRACT" });
	}

	void check_field(const server_schema &s,
	  std::string_view name,
	  cardinality kind,
	  bool member_read_only,
	  std::span<const char *const> syntaxes,
	  std::span<const char *const> rejected,
	  schema_report &out)
	{
		const attribute_type *a = s.find_attribute(name);
		if (a == nullptr) {
			out.issues.push_back({ .what = schema_issue::kind::unknown_attribute,
			  .name = std::string(name),
			  .detail = s.skipped_for_syntax(name)
						  ? "defined on the server, but skipped: its SYNTAX is not a numeric OID"
						  : "not defined on the server" });
			return;
		}
		if (!a->names.empty() && !detail::iequals(a->names.front(), name.substr(0, name.find(';')))) {
			std::string text = "not the attribute's primary name: the server answers with ";
			detail::append_sanitized(text, a->names.front(), 128);
			out.issues.push_back(
			  { .what = schema_issue::kind::not_primary_name, .name = std::string(name), .detail = std::move(text) });
		}
		if (kind != cardinality::multiple && !a->single_value) {
			out.issues.push_back({ .what = schema_issue::kind::single_member_multi_valued,
			  .name = std::string(name),
			  .detail =
				"single-valued member, but the attribute is multi-valued (decoding fails if an entry has several "
				"values)" });
		}
		if (!member_read_only && a->no_user_modification) {
			out.issues.push_back({ .what = schema_issue::kind::writable_but_no_user_modification,
			  .name = std::string(name),
			  .detail = "the attribute is NO-USER-MODIFICATION: mark the member ldap::read_only" });
		}
		if (!syntaxes.empty()) {
			const std::string *syn = s.syntax_of(*a);
			if (syn == nullptr) {
				out.issues.push_back({ .what = schema_issue::kind::syntax_mismatch,
				  .name = std::string(name),
				  .detail = broken_sup_chain(s, *a) });
			} else if (std::ranges::none_of(syntaxes, [&](const char *x) { return *syn == x; })) {
				// A numeric OID (parse_attribute_type), but of any length.
				std::string text = "syntax ";
				detail::append_sanitized(text, *syn, 64);
				text += " is not one the member's type reads (";
				for (std::size_t i = 0; i < syntaxes.size(); ++i) {
					detail::format_to(text, "{}{}", i != 0 ? ", " : "", syntaxes[i]);
				}
				text += ')';
				out.issues.push_back({ .what = schema_issue::kind::syntax_mismatch,
				  .name = std::string(name),
				  .detail = std::move(text) });
			}
		} else if (!rejected.empty()) {
			// Any syntax but these. A syntax that cannot be determined is not
			// reported: the member's type reads almost any.
			const std::string *syn = s.syntax_of(*a);
			const auto is = [&](const char *x) { return syn != nullptr && *syn == x; };
			if (std::ranges::any_of(rejected, is)) {
				std::string text = "syntax ";
				detail::append_sanitized(text, *syn, 64);
				text += " is one the member's type refuses";
				if (std::ranges::any_of(detail::binary_syntaxes, is)) {
					text += ": its values are binary, map the member to ldap::binary";
				}
				out.issues.push_back({ .what = schema_issue::kind::syntax_mismatch,
				  .name = std::string(name),
				  .detail = std::move(text) });
			}
		}
		if (!member_read_only && declares_equality(s) && s.equality_of(*a) == nullptr) {
			out.issues.push_back({ .what = schema_issue::kind::no_equality_rule,
			  .name = std::string(name),
			  .detail = "no EQUALITY matching rule: an assertion on it is always Undefined, so repository::update_if's "
						"default guard fails (use ldap::versioned_by)" });
		}
	}

	void check_duplicate_attributes(const server_schema &s, std::span<const std::string_view> names, schema_report &out)
	{
		for (std::size_t i = 1; i < names.size(); ++i) {
			const std::string_view name = names[i];
			const attribute_type *a = s.find_attribute(name);
			if (a == nullptr) {
				continue;
			}
			const std::string_view type = name.substr(0, name.find(';'));
			for (std::size_t j = 0; j < i; ++j) {
				const std::string_view other = names[j];
				if (s.find_attribute(other) != a) {
					continue;
				}
				// `other`'s options on `name`'s type.
				std::string same_type(type);
				same_type += other.substr(std::min(other.find(';'), other.size()));
				if (!same_description(name, same_type) || same_description(name, other)) {
					continue;
				}
				std::string text = "maps the attribute type of member ";
				detail::append_sanitized(text, other, 128);
				if (!a->names.empty()) {
					text += " (";
					detail::append_sanitized(text, a->names.front(), 128);
					text += ')';
				}
				text += ": an update writes it twice and a read decodes only one member";
				out.issues.push_back({ .what = schema_issue::kind::duplicate_attribute,
				  .name = std::string(name),
				  .detail = std::move(text) });
				break;
			}
		}
	}

	void check_class_attributes(const server_schema &s,
	  std::span<const char *const> classes,
	  std::span<const field_use> fields,
	  schema_report &out)
	{
		const std::vector<reached_class> all = with_superclasses(s, classes, out);
		// Each attribute once: by its definition, or by its name if the
		// server does not define it.
		std::unordered_set<const attribute_type *> done_types;
		ci_set done_names;
		for (const reached_class &r : all) {
			for (const auto &m : r.c->must) {
				const attribute_type *a = s.find_attribute(m);
				if (is_object_class(s, m, a)) {
					continue;// add sends the declared classes
				}
				if (a != nullptr) {
					if (a->no_user_modification || !done_types.insert(a).second) {
						continue;// the server's to provide (RFC 4511 4.7), or done
					}
				} else if (!done_names.insert(m).second) {
					continue;
				}
				report_must(s, r, m, mapping_of(s, a, m, fields), out);
			}
		}
		const std::vector<const dit_content_rule *> rules = content_rules(s, all);
		report_not_allowed(s, all, rules, fields, out);
		report_auxiliary_not_allowed(s, all, rules, out);
	}

}// namespace detail

}// namespace jhetz::ldap
