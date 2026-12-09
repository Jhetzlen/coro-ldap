# Project Instructions for AI Agents

This file provides instructions and context for AI coding agents working on this project.

Commit or push only when asked.

## Build & Test

Build dir `build/main`, configured from the repo root (Ninja, Debug, GCC):

```bash
cmake -B build/main -G Ninja -DCMAKE_BUILD_TYPE=Debug -DJHETZ_LDAP_SANITIZE=ON
cmake --build build/main -j
ctest --test-dir build/main -j12        # serial ctest is ~4x slower (fuzz replays); let the build finish first
# Test binaries in build/main/tests: jhetz_ldap_tests (codec), jhetz_ldap_client_tests (in-process network, `net.` prefix)

# Integration tests against a throwaway OpenLDAP slapd in Docker (Debian's 2.6.10; skipped without docker;
# run_slapd.sh alone uses a local slapd). With GSSAPI: run_kdc.sh run_openldap.sh ... --test-dir build/gssapi
tests/integration/run_openldap.sh ctest --test-dir build/main -L integration --output-on-failure

# clang-tidy 23 (.clang-tidy; build/tidy is a Clang build dir, see docs/DEVELOPMENT.md "clang-tidy"):
run-clang-tidy -p build/tidy -j6 -quiet -source-filter '.*/coro-ldap/(src|tests|examples)/.*'

# Formatting: clang-format 23, same as CI
/usr/bin/clang-format -i <files>
```

Fuzzers (`build/fuzz`, Clang, `-DJHETZ_LDAP_BUILD_FUZZERS=ON`) and coverage are described in docs/DEVELOPMENT.md.

## Architecture Overview

coro-ldap is a C++23 LDAP client library with three CMake targets (the C++ namespace is `jhetz::ldap` for all of them):

- **`jhetz::ldap_core`**: the codec, whose only dependency is ICU (UTF-8 decoding, character properties): BER, LDAP messages and controls, DN, filter, URL, schema, matching rules (RFC 4517 with LDAPprep, RFC 4518), and the entry-to-struct mapping.
- **`jhetz::ldap`**: the client: the async `ldap::connection` on Corosio/Capy coroutines, with multiplexed operations, OpenSSL TLS (ldaps://, StartTLS), ldapi://, and SASL (EXTERNAL, SCRAM-SHA-256(-PLUS), NTLM and optional GSSAPI: the system GSS-API on Linux, SSPI on Windows), using ICU for SASLprep.
- **`jhetz::ldap_ad`**: the Active Directory helpers over the client's public API (`include/jhetz/ldap/ad/`, `src/ad/`).
- **`ldap::sync::connection`** (`sync.hpp`, in `jhetz::ldap`): a blocking facade over the async connection.

Layout: `include/jhetz/ldap/` for the public headers (`net/` for the transport), `src/` for the implementation (`src/connection/` for the connection modules, `src/net/` for transport and TLS), `tests/` for all test code (`tests/unit/` for the Catch2 unit tests, `tests/net/` for in-process network tests, `tests/integration/` for slapd, `tests/fuzz/` for the fuzz targets, `tests/support/` for the server-side codec used by the tests and fuzzers (not installed), `tests/install/` and `tests/coverage/`), `examples/`, `packaging/` for the vcpkg ports and Conan recipes, and `versions/` for the vcpkg registry versions. The design notes are in `docs/DESIGN.md`.

## Conventions & Patterns

- Macros only where nothing else works (e.g. a DLL export macro), kept to the minimum; prefer functions, templates and constexpr (Catch2's macros are fine).
- Text handling is full UTF-8 everywhere. Never ship an ASCII-only restriction; implement the RFC preparation instead.
- ICU is the Unicode dependency.
- Don't use `std::optional<T&>`; lookups return pointers (null means not found).
- Linux is the tested platform. Windows is CI-verified for the build and unit tests (`.github/workflows/windows.yml`: MSVC 19.52 Debug, vcpkg ICU/OpenSSL). There is also a local Windows machine with Visual Studio 2022 (MSVC 19.44) and its bundled vcpkg: build and test `_WIN32` changes there with MSVC (from an x64 developer shell, `vcvars64.bat`), e.g. in `build/win` (Debug) or `build/win-rel` (RelWithDebInfo). A Debug build left at `_ITERATOR_DEBUG_LEVEL=2` fails the allocation-counting tests; configure with `CXXFLAGS=/D_ITERATOR_DEBUG_LEVEL=0` as CI does to match it. From Linux, the mingw-w64 syntax check still works. See docs/DEVELOPMENT.md "Windows". No macOS.
- `examples/` holds bare one-action files of about 15-30 lines, with no helpers.
- Format with `/usr/bin/clang-format` (v23).
- Don't touch CI (`.github/workflows`, `gh run`) unless asked.

## Non-Interactive Shell Commands

Shell commands like `cp`, `mv` and `rm` may be aliased to interactive mode (`-i`), so an agent can hang waiting for y/n input. Always use the non-interactive forms:

```bash
cp -f source dest       # NOT: cp source dest
mv -f source dest       # NOT: mv source dest
rm -f file              # NOT: rm file
rm -rf directory        # NOT: rm -r directory
cp -rf source dest      # NOT: cp -r source dest
```

Other commands that may prompt: `scp` and `ssh` (use `-o BatchMode=yes`), `apt-get` (use `-y`), `brew` (set `HOMEBREW_NO_AUTO_UPDATE=1`).
