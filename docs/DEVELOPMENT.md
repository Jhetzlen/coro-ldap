# Development

Building, testing and fuzzing jhetz::ldap. The basics are in the
[README](../README.md).

## Build and test

Linux is the tested platform. Windows (MSVC, clang-cl, MinGW-w64) is
ported in the code; MSVC builds and runs the tests in CI and locally, while
clang-cl and MinGW have not been built: see [Windows](#windows). macOS is not supported (configure rejects Apple Clang,
even for the codec-only target). Standalone CMake project (CMake 3.25+, GCC 16+ or Clang 23+;
Clang needs libstdc++ 16+ too, so install g++-16 next to it; configure
stops with an error on anything older; libc++ is neither supported nor
checked, so use libstdc++). Catch2 v3, and for `jhetz::ldap` Corosio
and Capy, are fetched from GitHub. Both libraries need the ICU 60+ development
files (`libicu-dev`; Arch: `icu`), and `jhetz::ldap` OpenSSL's too
(`libssl-dev`; Arch: `openssl`).

```sh
cmake -B build/main -G Ninja -DCMAKE_BUILD_TYPE=Debug -DJHETZ_LDAP_SANITIZE=ON
cmake --build build/main
ctest --test-dir build/main --output-on-failure
ctest --test-dir build/main -R '^net\.'     # just the transport / connect / connection tests
```

To build against local checkouts instead of downloading, pass
`-DFETCHCONTENT_SOURCE_DIR_CAPY=/path/to/capy -DFETCHCONTENT_SOURCE_DIR_COROSIO=/path/to/corosio`.
Installed `boost_capy` / `boost_corosio` packages on `CMAKE_PREFIX_PATH`
are used when found. Fetched ones build only the targets the library links,
and their install rules are left out, so `cmake --install` installs
the jhetz_ldap package alone. C++20 module scanning is off for the whole build
(`CMAKE_CXX_SCAN_FOR_MODULES`): nothing uses modules, and GCC 16 crashes
compiling Corosio in module mode.

The `net.*` tests need no LDAP server and no fixed ports: they run TCP, TLS
and Unix socket servers in-process on loopback, with a throwaway CA and
certificates generated at run time through the OpenSSL API.

Every public header compiles on its own: the build compiles one generated
file per header in `include/jhetz/ldap/` (targets `jhetz_ldap_header_check`
for the codec's headers, against `jhetz::ldap_core` alone, so a codec header that
needs Corosio or Capy fails, and `jhetz_ldap_client_header_check` for the
others; the list of `jhetz::ldap` headers is in `tests/CMakeLists.txt`).

The server side of the codec is not in the client libraries: `tests/support/`
builds `jhetz::ldap_testing` (request decoding with `testing::decode` and
`testing::decode_filter`, the request controls a server reads, the response
controls it writes, NTLM's CHALLENGE_MESSAGE encoder and
AUTHENTICATE_MESSAGE parser; over `jhetz::ldap_core`) and, with
`JHETZ_LDAP_BUILD_NET`, `jhetz::ldap_testing_net` (`testing::read_message`,
over `jhetz::ldap`), only when the tests or fuzzers are
built, and never installs them (DESIGN.md section 10). The tests, the
fuzz targets and the mock servers (`tests/net/mock_ldap.hpp`)
link them; their headers are under `tests/support/include/jhetz/ldap/testing/`,
and they include the shared internal headers of `src/`.

| Option | Default | |
|---|---|---|
| `JHETZ_LDAP_BUILD_TESTS` | `ON` (`OFF` as a subproject) | unit tests and the `*_fuzz_replay` tests |
| `JHETZ_LDAP_BUILD_EXAMPLES` | `ON` (`OFF` as a subproject) | the programs in `examples/` (see [Examples](#examples)); need `JHETZ_LDAP_BUILD_NET` |
| `JHETZ_LDAP_BUILD_NET` | `ON` (`OFF` with fuzzers) | `jhetz::ldap`, `jhetz::ldap_ad` (Active Directory, DESIGN.md section 12) and their tests; fetches Corosio + Capy, needs OpenSSL |
| `JHETZ_LDAP_WITH_GSSAPI` | `OFF` | SASL GSSAPI (Kerberos) in `jhetz::ldap`, its tests and example; needs the GSS-API library (pkg-config `krb5-gssapi`). The installed package then has the component `gssapi` |
| `JHETZ_LDAP_FETCH_DEPS` | `ON` | ICU and OpenSSL, when not installed, built with a pinned vcpkg in the build tree (see [Dependencies](#dependencies)); the vcpkg port and the Conan recipe turn it off |
| `JHETZ_LDAP_VCPKG_ROOT` | empty | an existing vcpkg for `JHETZ_LDAP_FETCH_DEPS` instead of the pinned clone |
| `JHETZ_LDAP_BUILD_FUZZERS` | `OFF` | libFuzzer targets (Clang only) |
| `JHETZ_LDAP_SANITIZE` | `OFF` | ASan + UBSan on every target |
| `JHETZ_LDAP_WERROR` | `ON` (`OFF` as a subproject, and on clang-cl) | warnings are errors in our own targets (never in Corosio, Capy or Catch2); off when added with `add_subdirectory` or FetchContent, so a newer compiler's new warnings do not break consumers. `/WX` on MSVC; off on clang-cl, not built yet (`/W4` still shows the warnings; `-DJHETZ_LDAP_WERROR=ON` adds `/WX`) |
| `JHETZ_LDAP_COVERAGE` | `OFF` | Clang source-based coverage on our own targets (see [Coverage](#coverage)) |
| `JHETZ_LDAP_CLANG_TIDY` | `OFF` | run clang-tidy (`.clang-tidy`) on our own targets while building them (see [clang-tidy](#clang-tidy)) |
| `BUILD_SHARED_LIBS` | `OFF` | CMake's own: shared `jhetz_ldap_core`, `jhetz_ldap` and `jhetz_ldap_ad`, and fetched Capy and Corosio (see [Shared libraries](#shared-libraries)) |

### Dependencies

`cmake/jhetz_ldap_deps.cmake` finds ICU, and OpenSSL with
`JHETZ_LDAP_BUILD_NET`. It uses the installed ones first: the system's, a
vcpkg or Conan toolchain's, or those that `CMAKE_PREFIX_PATH`, `ICU_ROOT` or
`OPENSSL_ROOT_DIR` point at. If one is missing and `JHETZ_LDAP_FETCH_DEPS` is
on (the default), it clones the vcpkg commit pinned there (the same one as
`.github/vcpkg/vcpkg.json`), shallow, into `<build>/_deps/jhetz_ldap_vcpkg`,
bootstraps it, and runs `vcpkg install --classic` for the missing ones only
(an installed OpenSSL stays in use next to a built ICU), into that
directory. Then it finds them there, with pkg-config reading only that
prefix for OpenSSL. This is what a FetchContent or CPM consumer without ICU
or OpenSSL gets, with nothing else to do:

- The libraries are static on both platforms, so there are no DLLs or
  shared objects to deploy. On Linux they are release-only (an overlay
  triplet `jhetz-ldap-<arch>-linux`). On Windows they use
  `<arch>-windows-static-md` with both configurations, so Debug (`/MDd`)
  and Release (`/MD`) each link their own. A build that sets
  `_ITERATOR_DEBUG_LEVEL` in `CMAKE_CXX_FLAGS` (or `CXXFLAGS`) or
  `CMAKE_CXX_FLAGS_DEBUG`, as CI's `=0`, gets an overlay triplet
  (`jhetz-ldap-<arch>-windows-static-md-idl<N>`) that builds them with the
  same value, since MSVC refuses to link static C++ libraries built with
  another one (LNK2038). ICU then gets
  `U_STATIC_IMPLEMENTATION` on Windows, and libdl and the threads library on
  Linux. RelWithDebInfo and MinSizeRel link the release libraries.
- The first configure takes 10 to 30 minutes, which is ICU and OpenSSL
  building. A later configure of the same build tree finds them again at
  once, and a new build tree is fast too: vcpkg's binary cache
  (`~/.cache/vcpkg/archives`, `%LOCALAPPDATA%cpkgrchives`) serves the
  built packages. `JHETZ_LDAP_VCPKG_ROOT` uses an existing vcpkg instead of
  the clone.
- It needs git, and what vcpkg needs to build them. On Linux that is curl,
  zip, unzip, tar, pkg-config, make, autoconf, autoconf-archive, automake
  and libtool (Debian: `apt install curl zip unzip tar pkg-config make
  autoconf autoconf-archive automake libtool`). A machine that can install
  those can usually install `libicu-dev libssl-dev` instead. On Windows it
  needs Visual Studio's C++ tools, which an MSVC build already has.
- It works on Linux and with MSVC (x64, arm64), and not when cross
  compiling or on MinGW. Under a vcpkg toolchain it is never used: a missing
  ICU or OpenSSL there belongs in the consumer's `vcpkg.json`. vcpkg's
  metrics are off (`-disableMetrics`, `VCPKG_DISABLE_METRICS`).
- `-DJHETZ_LDAP_FETCH_DEPS=OFF` restores the plain error. The vcpkg port
  and the Conan recipe pass it, since a package manager supplies the
  dependencies itself.
- Installing (`JHETZ_LDAP_INSTALL`) from such a build is not supported: the
  installed package config looks ICU and OpenSSL up again on the consumer's
  side, and it would not find them in the build tree. Install packages from
  installed dependencies, or use the vcpkg port or the Conan recipe.

GSSAPI's library (`JHETZ_LDAP_WITH_GSSAPI` off Windows) is not built this
way: it is the system's, or vcpkg's or Conan's `krb5` under their toolchains.

To try the fallback on a machine that has ICU and OpenSSL, hide them from
CMake: on Debian `-DCMAKE_IGNORE_PREFIX_PATH="/usr;/usr/local"
-DCMAKE_IGNORE_PATH="/usr/include;/usr/lib/x86_64-linux-gnu;/usr/lib"` in a
new build tree.

### Shared libraries

`-DBUILD_SHARED_LIBS=ON` builds `jhetz_ldap_core`, `jhetz_ldap` and
`jhetz_ldap_ad` as shared libraries (`libjhetz_ldap.so.0.4.0`, SONAME
`libjhetz_ldap.so.0.4`, since a 0.x minor version may break the ABI; DLLs
on Windows); without it they are static. Both are tested, in CI too. Our
libraries are always position-independent, and so are the fetched Capy and
Corosio unless `CMAKE_POSITION_INDEPENDENT_CODE` is set. `jhetz::ldap_testing`
and `jhetz::ldap_testing_net` stay static.

All static or all shared: jhetz_ldap, Capy and Corosio must have the same
linkage. A shared jhetz_ldap with a static Corosio inside would carry its
own copy of Corosio's and Capy's state (the `io_context` service registry,
the OpenSSL SNI index, thread-locals) next to the application's. A fetched
Capy and Corosio follow `BUILD_SHARED_LIBS` (`BOOST_CAPY_DYN_LINK`,
`BOOST_COROSIO_DYN_LINK`); installed ones must have been built the same
way, which the vcpkg ports (the triplet's linkage) and the Conan recipe
(`shared` propagated to `capy` and `corosio`) see to. ICU and OpenSSL may
be either.

Exports: on Linux every symbol has default visibility (the tests call
internal functions of `src/`, so `-fvisibility=hidden` would need an export
macro on those too). On Windows the three targets set
`WINDOWS_EXPORT_ALL_SYMBOLS`, so a DLL exports every function, and there is
no export macro: the export-all route needs one only for data a consumer
uses through the DLL, and the libraries have none. The error categories are
functions (`result_category()` and the others) returning an object defined
in the DLL; the headers' namespace-scope and static member variables are
`inline constexpr` values, a copy in each module being harmless; nothing
public is `thread_local` (the one thread-local, `ad::discover`'s random
engine, is a function-local in a `.cpp`). Keep it that way: a mutable
global, a non-constexpr static data member or a `thread_local` in a header
would need `__declspec(dllimport)` in consumers, and so an export macro
(`GenerateExportHeader`). A shared Windows build puts every DLL and
executable in `build/bin` (`CMAKE_RUNTIME_OUTPUT_DIRECTORY`, when not set),
so the tests find our DLLs and Capy's and Corosio's; ICU's and OpenSSL's
still come from `PATH`. With DLLs, `jhetz_ldap_alloc_tests`' replaced
`operator new` does not see the allocations made inside `jhetz_ldap_core`
(each DLL has its own), so it checks less there. The same per-module
copies hold for the dependencies' inline variables, so never compare their
addresses: Capy's `executor_ref ==` compares its per-type vtables (inline
variables) by address, and an `executor_ref` made in the application never
equals one made in our DLL. `on_strand()` (`src/strand_util.hpp`) compares
the strands through `executor_ref::target()`, whose type check compares
`type_info`s by value.

## Windows

Status: the code has been ported to Windows (Winsock through Corosio, the
CryptoAPI trust store and chain verification, wide file paths, MSVC-safe
code and CMake), and the build and unit tests are CI-verified: the
`windows` workflow (`.github/workflows/windows.yml`) builds a Debug
`/W4 /WX` build with MSVC on `windows-latest` (Visual Studio 2026, MSVC
19.52 at the time of writing) against vcpkg's ICU and OpenSSL, once with
static libraries and once with DLLs, and runs
every ctest test but the `integration` label (no slapd, Samba or KDC on
Windows; the tests that need the DNS fixtures or Linux interfaces skip).
Each of the two jobs then runs `tests/install/check_vcpkg.sh` on
`x64-windows-static` or `x64-windows`.
Locally, MSVC builds and tests on a Windows machine too: Visual Studio
2022 (17.14, MSVC 19.44) with its bundled vcpkg, configured with
`-DCMAKE_TOOLCHAIN_FILE=<VS>\VC\vcpkg\scripts\buildsystems\vcpkg.cmake`
and `-DVCPKG_TARGET_TRIPLET=x64-windows` from an x64 developer shell
(`vcvars64.bat`), with Ninja. Set `CXXFLAGS=/D_ITERATOR_DEBUG_LEVEL=0`
before the first Debug configure to match CI (see the tests below). On
Linux, the port is checked by the syntax check against the mingw-w64
headers below. clang-cl and MinGW have not been built.

The CI job pins vcpkg (`.github/vcpkg/vcpkg.json`'s `builtin-baseline`;
the runner's vcpkg is not used), builds ICU and OpenSSL release-only
(the `x64-windows-release` overlay triplet next to it: both are used
through their DLLs, so the Debug build links them), keeps vcpkg's files
binary cache and the FetchContent sources with `actions/cache`, and
builds Debug with `_ITERATOR_DEBUG_LEVEL=0` (below). Its test counts and
its static leg's line coverage (OpenCppCoverage, see
[Coverage](#coverage)) are the README's Windows badges.

MSVC warns where GCC and Clang do not: C4459 (a local or parameter hiding a
namespace-scope name, also one from a test or from `src/`), C4127 (a
constant `if` condition: use `if constexpr`), C4189 (a `constexpr` local
used only as a template argument: `[[maybe_unused]]`), and C4702 from the
optimizer on code made unreachable by inlining.

Compilers: MSVC 19.40 (Visual Studio 2022 17.10) or newer, clang-cl on such
a toolset (configure checks `MSVC_VERSION` for both), or MinGW-w64 with GCC
16+. Clang's GNU driver aimed at `x86_64-pc-windows-msvc` (`clang++
--target=...`, not clang-cl) gets no check of the MSVC STL's version: CMake
does not set `MSVC` for it and the libstdc++ probe passes vacuously, so an
old Visual Studio STL shows up only as compile errors.

### Syntax check with mingw-w64

Without root, from Arch's packages (headers only; `build/main` configured
first, for the fetched Capy, Corosio and Catch2; OpenSSL's and ICU's
headers are the host's; needs curl, bsdtar and clang; run from the
repository root):

```sh
M=$PWD/build/mingw; mkdir -p $M/root $M/deps
for p in extra/any/mingw-w64-headers extra/any/mingw-w64-winpthreads extra/x86_64/mingw-w64-gcc; do
  curl -sfL https://archlinux.org/packages/$p/download/ | bsdtar -xf - -C $M/root usr/x86_64-w64-mingw32/include
done
ln -sfn /usr/include/openssl $M/deps/openssl; ln -sfn /usr/include/unicode $M/deps/unicode
I=$M/root/usr/x86_64-w64-mingw32/include; C=$I/c++/$(ls $I/c++ | tail -1); D=$PWD/build/main/_deps
for f in $(ls src/*.cpp src/*/*.cpp tests/support/src/*.cpp tests/unit/*.cpp tests/net/*.cpp examples/*.cpp tests/fuzz/*_replay.cpp \
           | grep -v -e trust_store_default -e sasl_gssapi_gss); do
  clang++ --target=x86_64-w64-mingw32 -std=c++23 -fsyntax-only -nostdinc++ -nostdlibinc \
    -isystem $C -isystem $C/x86_64-w64-mingw32 -isystem $C/backward -isystem $I -isystem $M/deps \
    -D_CRT_SECURE_NO_WARNINGS -DNOMINMAX -DWIN32_LEAN_AND_MEAN -DCERT_CHAIN_PARA_HAS_EXTRA_FIELDS -DSECURITY_WIN32 \
    -DBOOST_CAPY_NO_LIB -DBOOST_CAPY_STATIC_LINK -DBOOST_COROSIO_HAS_OPENSSL \
    -DBOOST_COROSIO_NO_LIB -DBOOST_COROSIO_STATIC_LINK -DJHETZ_LDAPSEARCH='"jhetz-ldapsearch.exe"' \
    -Iinclude -Itests/support/include -Isrc -isystem $D/corosio-src/include -isystem $D/capy-src/include \
    -isystem $D/catch2-src/src -isystem $D/catch2-build/generated-includes \
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wno-c2y-extensions $f || echo "FAIL $f"
done
```

`sasl_gssapi_gss.cpp` is left out (the GSS-API backend, which Windows
builds replace with `sasl_gssapi_sspi.cpp`), and
`trust_store_default.cpp`, which Windows builds replace with
`trust_store_win.cpp`.

### Build with vcpkg

From a "x64 Native Tools Command Prompt for VS 2022", with vcpkg cloned and
bootstrapped in `%VCPKG_ROOT%`:

```bat
%VCPKG_ROOT%\vcpkg install icu openssl --triplet x64-windows
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug ^
  -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake ^
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build
ctest --test-dir build --output-on-failure
```

The vcpkg bundled with Visual Studio (`VC\vcpkg`) has no classic mode
(`vcpkg install icu openssl` fails): put a `vcpkg.json` listing `icu` and
`openssl` (with a `builtin-baseline`, which `vcpkg x-update-baseline
--add-initial-baseline` adds) in a directory of its own, run `vcpkg install
--triplet x64-windows --x-install-root=<dir>` there, and configure with
`-DVCPKG_MANIFEST_MODE=OFF -DVCPKG_INSTALLED_DIR=<dir>` besides the
toolchain file and triplet.

Run the tests from a Release or RelWithDebInfo build, or from a Debug
build without checked iterators (`set CXXFLAGS=/D_ITERATOR_DEBUG_LEVEL=0`
before the first configure, as CI does; Capy, Corosio and Catch2 get it
too): with `_ITERATOR_DEBUG_LEVEL=2`, MSVC's Debug default, every
container allocates a proxy from its allocator, so the
allocation-counting tests (`[pmr]`, `[alloc]`, the read and write
buffers' counts) fail, and the fuzz replays run many times slower.

Catch2, Corosio and Capy are fetched as on Linux. The tests are listed when
ctest runs them (`DISCOVERY_MODE PRE_TEST`), so the ICU and OpenSSL DLLs
must be found at test time only: vcpkg's toolchain copies them next to the
executables, or put `%VCPKG_ROOT%\installed\x64-windows\debug\bin` (`bin`
for Release) on `PATH`. Use the dynamic triplet: with a static ICU
(`x64-windows-static`) consumers must compile with
`U_STATIC_IMPLEMENTATION`, which the build does not set yet (pass
`-DCMAKE_CXX_FLAGS=/DU_STATIC_IMPLEMENTATION` to try it; untested).

What the build does on Windows, for our own targets only: `/W4 /utf-8
/bigobj` on MSVC and clang-cl (`-Wa,-mbig-obj` on MinGW),
`_CRT_SECURE_NO_WARNINGS`, `NOMINMAX` and `WIN32_LEAN_AND_MEAN`, and
`jhetz_ldap` links `crypt32`. Warnings are errors on MSVC (`/WX`) as
with GCC and Clang, but not by default on clang-cl, which has not been
built yet (`-DJHETZ_LDAP_WERROR=ON` turns it on).
Corosio's and Capy's targets get none of these flags, so no `/bigobj`
either; MSVC 19.44 built them without C1128 (too many sections), but if it
comes up, add `/bigobj` to `CMAKE_CXX_FLAGS`. The `compile.*` tests (the mapping's
compile-time diagnostics) are not registered with MSVC or clang-cl.

### Behaviour that differs on Windows

- Default verification: with no `ca_file`, `ca_dir` or `ca_pem`, the
  server's chain is verified by CryptoAPI (`CertGetCertificateChain` and
  `CertVerifyCertificateChainPolicy` with the SSL policy, as wldap32
  does), whose verdict replaces OpenSSL's on the chain: the roots Windows
  fetches on demand (AuthRoot auto-update) are found, and Windows' own
  distrust, NotBefore and name constraint rules apply. The host name is
  still matched by OpenSSL, with `host_matching` as on Linux, and so are
  the leaf's key size and purpose; CryptoAPI holds the rest of the chain
  to OpenSSL's security level (a `CERT_STRONG_SIGN_PARA`). Revocation
  is checked for every certificate but the root, soft-fail: a CRL or OCSP
  responder that cannot be reached in time is not an error, a revoked
  certificate is. The revocation fetches together are bounded by what is
  left of the connect or StartTLS timeout and at most 20 s; AIA and
  AuthRoot fetches have Windows' own per-URL timeout, and can make a
  connect overrun its timeout. CryptoAPI blocks the io thread throughout
  (every other operation on that io_context waits). A rejection's
  context ends in `Windows certificate chain: <reason> (0x<HRESULT>)`.
  DESIGN.md has the reasoning.
- OpenSSL gets no trust anchors from Windows (the `ROOT` store is not
  copied into it): its chain errors are let through for CryptoAPI's
  verdict.
- ldapi:// uses Windows' AF_UNIX, which needs Windows 10 1803 or later.
  Abstract socket names (a leading NUL, `ldapi://%00name`) are Linux only:
  elsewhere the URL is rejected as `invalid_url`. Winsock reads `sun_path`
  in the ANSI code page, so a socket path outside it (non-ASCII on most
  systems) may not reach the right file.
- `tls_options::ca_dir` is read lazily by OpenSSL through char paths: keep
  its path ASCII on Windows. The other TLS files go through
  `std::filesystem::path` and take any name.
- `ad::filetime_clock` works for any `system_clock` period (MSVC's is
  100 ns); `from_sys` is defined up to `time_point::max()` minus the
  1601-to-1970 offset, as documented in `ad/filetime.hpp`.

### SASL GSSAPI on a domain-joined machine

CI builds the SSPI backend and runs its unit tests, but a Kerberos bind
needs a domain, so it is checked by hand on a domain-joined Windows
machine, logged on as a domain user, against a domain controller. With
the build of [Build with vcpkg](#build-with-vcpkg):

```bat
cmake --build build --target jhetz_ldap_example_gssapi
klist purge
build\jhetz_ldap_example_gssapi.exe ldap://dc1.example.org
klist
```

`JHETZ_LDAP_WITH_GSSAPI` is on by default there. The example binds with
StartTLS and the logged-on user's ticket and prints `bound as
u:EXAMPLE\jdoe`; `klist` then lists a service ticket for
`ldap/dc1.example.org`. Use the DC's DNS name, not an address (the SPN is
`ldap/<host>`). Also worth checking by hand:

- plain `ldap://` without StartTLS, with `security_layer =
  gssapi_security_layer::confidentiality` (AD's "require signing" policy
  accepts it) and a search afterwards, so that the wrapped PDUs go both
  ways;
- `sasl_gssapi("jdoe@EXAMPLE.ORG", "<password>")` with a non-ASCII
  password, and a wrong password (`SEC_E_LOGON_DENIED`);
- over TLS with AD's LDAP channel binding policy ("Always"), the
  tls-server-end-point bindings are accepted, and refused with
  `channel_binding = gssapi_channel_binding::none`.

### Linux only

- The integration tests (`run_slapd.sh`, `run_openldap.sh`, `run_kdc.sh`,
  `run_samba_ad.sh`), Clang coverage (`run_coverage.sh`, Clang only and
  rejected for clang-cl; Windows has `run_coverage_windows.py`, see
  [Coverage](#coverage)) and the fuzzers (configure stops on
  `JHETZ_LDAP_BUILD_FUZZERS`). The `*_fuzz_replay` tests do run on Windows.
- `JHETZ_LDAP_SANITIZE` is ASan only on MSVC and clang-cl (no UBSan) and is
  refused with MinGW (no ASan runtime).
- A few `net.*` tests need Linux interfaces (the `getaddrinfo` interposer,
  `getifaddrs` for a link-local address) and skip elsewhere.

### Seen in the first Windows build

- MSVC 19.44 refuses what GCC and Clang accept: a `constexpr` function
  calling ICU's `U_FAILURE` (a plain inline function in C++), `const auto
  *` for a `std::array` iterator (a class there), `request_stop()` on a
  const `std::stop_source` (non-const in the standard, const in
  libstdc++), a `friend class client;` with no prior `sync::client` (bound
  to `ldap::client`), and Catch2 comparing an ordering with `0` (passed as
  an `int`, where MSVC's operators take a literal zero).
- Refused connects: Winsock retries the SYN after an RST and fails with
  `WSAECONNREFUSED` about a second later, where Linux fails at once; a test
  that connects to `refused_port` needs a timeout above that.
- Large writes: Winsock takes a whole overlapped send into its buffer
  while that holds less than `SO_SNDBUF`, so a write of 1 MiB completes on
  AF_UNIX and on TCP with a 64 KiB `SO_SNDBUF`, where Linux fills the
  socket and parks the writer. A test that needs a parked writer writes
  more (`sasl_layer_tests.cpp`) or, over TCP, has `SO_SNDBUF` 0
  (`socket_buffers::small` in `mock_ldap.hpp`): Winsock then buffers
  nothing and the send stays pending once the peer's window closes.
- Timers fire at the system tick (15.6 ms by default), not at 1 ms: a
  test counting 1 ms delays during some work makes the work last long
  enough (`sasl_tests.cpp`'s PBKDF2 offload test).
- The ldapi, `[tls]` (CryptoAPI chain verification included) and
  `ad_filetime` tests pass.

### Open questions for Windows

- AF_UNIX: which error a connect to a missing socket path gives (the ldapi
  test accepts any "no such file" or "connection refused" condition), and
  whether Corosio's `local_endpoint` and Windows agree on paths near
  `max_path_length`.
- Abstract addresses: Windows' AF_UNIX has been said to accept them;
  connect() refuses them off Linux until that is checked.
- Time zones: `std::chrono::locate_zone` on MSVC uses ICU's tzdb, whose
  abbreviations may differ from IANA's (`ad_filetime_tests.cpp` checks the
  offset, not "CET").
- Static ICU (`U_STATIC_IMPLEMENTATION`, above) and a static OpenSSL's
  extra system libraries.
- CryptoAPI chain verification (coro-ldap-1q5), beyond the `[tls]` tests
  (which pass): that `ldaps://` to a public server chaining to a root not
  yet in `ROOT` connects (AuthRoot fetched); that a revoked server certificate fails with `CRYPT_E_REVOKED` while an
  unreachable CRL distribution point passes (the SSL policy honouring
  `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`); that
  `SECURITY_FLAG_IGNORE_CERT_CN_INVALID` with a null `pwszServerName`
  skips the name check (a certificate for another name passes CryptoAPI
  and fails OpenSSL's host check); that OpenSSL always reaches the leaf's
  final verify callback after letting chain errors through (a handshake
  failing with "the system certificate chain check did not run" would
  mean not); that the strong signature lists reject a SHA-1-signed
  intermediate and an RSA-1024 CA at the default security level 2
  (`CERT_TRUST_HAS_WEAK_SIGNATURE`) but not a SHA-1 self-signed root (its
  own signature, which OpenSSL does not check either) nor the
  RSA-PSS-signed chains CNG names `RSA`; how long a connect blocks with
  no network for the AuthRoot, AIA and CRL fetches (revocation within the
  timeout and 20 s, AIA and AuthRoot per URL; whether
  `dwUrlRetrievalTimeout` limits those too, which Microsoft does not
  document); and whether the
  `CERT_CHAIN_PARA_HAS_EXTRA_FIELDS` layout matches on MSVC.
- The Winsock test sockets (`tests/net/platform.hpp`): overlapped, so that
  `SO_RCVTIMEO` bounds a blocking `recv`; the CLI test's `cmd.exe` quoting
  (`shell_quote` refuses `"` and `%`).

## Installing

Either add it to the build (`add_subdirectory` or FetchContent) and
link `jhetz::ldap` (the client) / `jhetz::ldap_core` (the codec only) /
`jhetz::ldap_ad`, or install it and use the CMake package:

```cmake
find_package(jhetz_ldap 0.4 REQUIRED)                  # component `net`, the default
target_link_libraries(app PRIVATE jhetz::ldap)
# The codec only, also from a codec-only install:
find_package(jhetz_ldap 0.4 REQUIRED COMPONENTS core)
target_link_libraries(app PRIVATE jhetz::ldap_core)
# Active Directory operations (ldap::ad over the connection):
find_package(jhetz_ldap 0.4 REQUIRED COMPONENTS net ad)
target_link_libraries(app PRIVATE jhetz::ldap_ad)
```

The components are `net` (`jhetz::ldap`, requested when none is named),
`core` (`jhetz::ldap_core`), `ad` (`jhetz::ldap_ad`) and `gssapi` (SASL
GSSAPI in `jhetz::ldap`). The libraries are `libjhetz_ldap_core.a`,
`libjhetz_ldap.a` and `libjhetz_ldap_ad.a`, or with `BUILD_SHARED_LIBS` the
shared ones (`.so` with SONAME `.so.0.4`; `.dll` and import `.lib`), and the
installed Capy and Corosio must have the same linkage
([Shared libraries](#shared-libraries)).

`cmake --install` installs the headers, the libraries and the `jhetz_ldap`
package (`JHETZ_LDAP_INSTALL`, on when this is the top-level project).
`jhetz::ldap` and `jhetz::ldap_ad` are part of the package only when
Capy and Corosio were found as installed packages (on `CMAKE_PREFIX_PATH`;
configure prefers them to fetching): a fetched Corosio does not export its
targets. Without them the
package is the codec only (`COMPONENTS core`; a plain
`find_package(jhetz_ldap)` fails on it), without the networking headers; fetched
dependencies are never installed with it. The package finds ICU
(`find_dependency(ICU 60 COMPONENTS uc data)`), which the static libraries
need at link time (the shared ones as a dependent library), codec-only too. Corosio at the
pinned commit needs help to install against an installed Capy;
`tests/install/check_install.sh WORK_DIR` does the whole sequence (Capy,
Corosio, jhetz_ldap configured with `-DFETCHCONTENT_FULLY_DISCONNECTED=ON`,
so it fails rather than fetch when the installed packages are not found,
then a consumer in `tests/install/consumer/` with the default component
and `jhetz::ldap_ad`, also codec-only with the `core` component), once
with static and once with shared libraries (`check_install.sh WORK_DIR
static` or `shared` for one), and is the reference for doing it by hand. It takes Capy and Corosio from `FETCHCONTENT_SOURCE_DIR_CAPY` /
`_COROSIO` when set, else clones the commits pinned in `CMakeLists.txt` into
`WORK_DIR`.

## Releasing

`project(jhetz_ldap VERSION X.Y.Z)` in `CMakeLists.txt` is the version; the
installed `jhetz_ldap-config-version.cmake` is generated from it with
`SameMinorVersion` while it is 0.x. A release:

1. Set the version in `project()`, add its section to `CHANGELOG.md` (with
   the Breaking lines added to `docs/API.md` since the last release).
   Nothing else names the version before the tag: `check_install.sh` and
   `check_vcpkg.sh` read it from `project()` and pass it to the test
   consumers' `find_package`, and `check_vcpkg.sh` sets it in its copy of
   the `jhetz-ldap` port. Push this commit to a scratch branch and run
   `ci.yml` and `windows.yml` on it (`gh workflow run ... --ref <branch>`):
   the `install` job and the vcpkg port steps must be green before main.
2. Tag the commit on main and push the tag: `git tag -a vX.Y.Z -m vX.Y.Z`,
   `git push origin vX.Y.Z`.
3. vcpkg: set `"version"` in `packaging/vcpkg/ports/jhetz-ldap/vcpkg.json`
   (drop any `"port-version"`) and the `SHA512` in its `portfile.cmake` to
   `curl -sL https://github.com/Jhetzlen/coro-ldap/archive/refs/tags/vX.Y.Z.tar.gz | sha512sum`.
   Commit, then run `x-add-version` and commit `versions/` in a second
   commit (below, "This repository as a vcpkg git registry").
4. Conan: add `"X.Y.Z": {folder: all}` to
   `packaging/conan/recipes/jhetz-ldap/config.yml` and the tarball's `url`
   and `sha256` (the same `curl ... | sha256sum`) under `sources` in
   `packaging/conan/recipes/jhetz-ldap/all/conandata.yml`; check with
   `conan create packaging/conan/recipes/jhetz-ldap/all --version X.Y.Z`
   (below, "Conan").
5. Push, then set the registry `baseline` in the README's vcpkg snippet (and
   in `packaging/vcpkg/vcpkg-configuration.example.json`) to the pushed
   commit that has the new `versions/` entries, and the Conan and
   FetchContent and CPM snippets' version and tag.

When the Capy or Corosio pins in `CMakeLists.txt` move, update their vcpkg
ports and Conan recipes (a new version in `config.yml`, `url` and `sha256`
in `conandata.yml`, and the `requires` in the corosio and jhetz-ldap
recipes) in the same commit, then `x-add-version`.

## vcpkg

`packaging/vcpkg/ports/` has overlay ports for `capy` and `corosio` (the
commits pinned in `CMakeLists.txt`) and `jhetz-ldap`. All three follow the
triplet's library linkage (static on `x64-linux` and `x64-windows-static`,
shared on `x64-linux-dynamic` and `x64-windows`), so they always agree, and
declare `"supports": "!(osx | ios | uwp | android | emscripten | mingw)"`.
`jhetz-ldap` has the features `net` (`jhetz::ldap` and `jhetz::ldap_ad`; `ad` is not a
feature of its own, it is built with `net`), a default feature, and `gssapi`
(needs `net`). `jhetz-ldap[core]` is the codec only
(`jhetz::ldap_core`, `COMPONENTS core`). ICU and OpenSSL come from vcpkg
(the port passes `JHETZ_LDAP_FETCH_DEPS=OFF`). `gssapi` uses vcpkg's `krb5`
port on Linux, found with pkg-config as in a normal build, so pkg-config
must be installed (Debian `pkg-config`, Fedora and Arch `pkgconf`). On
Windows it is SSPI (`secur32`), with nothing to install and no pkg-config.
The portfile has nothing but the upstream tarball (no local-source hook),
as microsoft/vcpkg requires of its ports. Corosio's port disables
WolfSSL and liburing (the epoll backend). In a manifest:

```json
{ "dependencies": [ "jhetz-ldap" ] }
```

and configure with `-DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
-DVCPKG_OVERLAY_PORTS=<coro-ldap>/packaging/vcpkg/ports`
(`tests/install/vcpkg_consumer/CMakePresets.json` does that).

`tests/install/check_vcpkg.sh WORK_DIR [TRIPLET [gssapi]]` (default
`x64-linux`; `gssapi` uses `jhetz-ldap[gssapi]` and the component `gssapi`)
builds `tests/install/vcpkg_consumer` (the `consumer/main.cpp` of the
install check) against the ports, with `jhetz-ldap` built from this source
tree instead of the release tarball: it copies the ports into `WORK_DIR` and
replaces the copied portfile's `vcpkg_from_github()` with `SOURCE_PATH`, and sets the copied
`vcpkg.json`'s `"version"` to the tree's `project()` version (dropping
`"port-version"`), so the port never disagrees with the tree before the
release's port update. It uses the vcpkg in
`build/tools/vcpkg` (not `VCPKG_ROOT`; `JHETZ_LDAP_VCPKG` overrides it),
with the binary cache and downloads in `build/tools/`:

```bash
git clone https://github.com/microsoft/vcpkg build/tools/vcpkg
build/tools/vcpkg/bootstrap-vcpkg.sh -disableMetrics
tests/install/check_vcpkg.sh build/vcpkg-test   # ICU and OpenSSL build first: ~6 min
tests/install/check_vcpkg.sh build/vcpkg-test-gss x64-linux gssapi
tests/install/check_vcpkg.sh build/vcpkg-test-dyn x64-linux-dynamic
```

The script also runs on Windows under Git Bash with the MSVC environment
(`windows.yml` runs it on `x64-windows` and `x64-windows-static`).
Shared builds start with 0.2.0: the 0.1.0 tarball gives static libraries
even on a dynamic triplet.

The `jhetz-ldap` port downloads the tag `v${VERSION}` (its `vcpkg.json`
version). After a release tag is pushed, set `"version"` in
`packaging/vcpkg/ports/jhetz-ldap/vcpkg.json` (reset `"port-version"` if
any) and the `SHA512` in its `portfile.cmake` to

```bash
curl -sL https://github.com/Jhetzlen/coro-ldap/archive/refs/tags/vX.Y.Z.tar.gz | sha512sum
```

(or install with `SHA512 0`: vcpkg fails and prints the expected hash).
When the Capy or Corosio pins move, update their ports' `REF`, `SHA512`
(`curl -sL https://github.com/cppalliance/<repo>/archive/<sha>.tar.gz |
sha512sum`) and `version-date` (the commit date) in the same commit.

### This repository as a vcpkg git registry

A git registry needs `versions/` (`baseline.json` and one file per port) at
the repository root; the ports can stay in `packaging/vcpkg/ports/`, since a
version points to its port by git tree hash. After committing a port change:

```bash
build/tools/vcpkg/vcpkg x-add-version --all --x-builtin-ports-root=packaging/vcpkg/ports \
    --x-builtin-registry-versions-dir=versions
git add versions && git commit -m "build: vcpkg versions for X.Y.Z"
```

`x-add-version` records the committed tree of each port, so commit the port
first, and add the version in a second commit. A consumer then lists the
registry in its `vcpkg-configuration.json` next to its manifest, as in the
README's Install section and
`packaging/vcpkg/vcpkg-configuration.example.json`, with `baseline` set to
a coro-ldap commit on GitHub that has the `versions/` entries, and drops
`VCPKG_OVERLAY_PORTS`. To try a registry change before pushing, point
`repository` at a local clone (`git clone --bare . build/registry-test/coro-ldap.git`,
then `"repository": "file:///<abs path>/coro-ldap.git"` and the local
commit as `baseline`): vcpkg fetches it as it fetches GitHub, and
`jhetz-ldap` downloads the release tarball.

## Conan

`packaging/conan/` is a Conan 2 local recipes index:
`recipes/<name>/config.yml` lists the versions and
`recipes/<name>/all/` holds `conanfile.py`, `conandata.yml` (source url and
sha256) and `test_package/`. `capy` and `corosio` (`cci.<commit date>`)
build the commits pinned in `CMakeLists.txt` and keep their upstream CMake
names (`find_package(boost_capy / boost_corosio CONFIG)`, `Boost::capy`,
`Boost::corosio`, `Boost::corosio_openssl`). `jhetz-ldap` builds the
release tarball with `FETCHCONTENT_FULLY_DISCONNECTED=ON`, so Capy and
Corosio come from Conan; its options are `net` (default `True`:
`jhetz::ldap` and `jhetz::ldap_ad`; `False` is `jhetz::ldap_core` alone) and
`gssapi` (default `False`; ConanCenter's `krb5`, whose
`krb5::mit-krb5-gssapi` target the build links instead of pkg-config's; on
Windows SSPI's `secur32`), plus `shared` and `fPIC`. The recipes need no
system packages and download nothing at build time (`JHETZ_LDAP_FETCH_DEPS`
off), and their `url` is conan-center-index's, as ConanCenter requires. `shared` is propagated to `capy`
and `corosio` (both have `shared` and `fPIC`, and define
`BOOST_*_DYN_LINK` when shared), and a mismatch is refused; as for vcpkg,
shared builds start with 0.2.0 (the 0.1.0 tarball builds static libraries
whatever `shared` says). ICU and OpenSSL come from ConanCenter; ICU's data is built into
`libicudata` (`icu/*:data_packaging=library`). The package is
`find_package(jhetz_ldap)` with the targets `jhetz::ldap`,
`jhetz::ldap_core` and `jhetz::ldap_ad`.

Check with conan in a venv and a private `CONAN_HOME` under `build/tools`,
on a GCC 16 profile with `compiler.cppstd=23`:

```bash
python3 -m venv build/tools/conan-venv && . build/tools/conan-venv/bin/activate && pip install conan
export CONAN_HOME=$PWD/build/tools/conan-home
conan profile detect && sed -i 's/^compiler.cppstd=.*/compiler.cppstd=23/' $CONAN_HOME/profiles/default
conan create packaging/conan/recipes/capy/all --version cci.20261119 --build=missing
conan create packaging/conan/recipes/corosio/all --version cci.20261120 --build=missing
conan create packaging/conan/recipes/jhetz-ldap/all --version 0.2.0 --build=missing   # ICU, OpenSSL: ~15 min
conan create packaging/conan/recipes/jhetz-ldap/all --version 0.2.0 -o 'jhetz-ldap/*:net=False'
conan create packaging/conan/recipes/jhetz-ldap/all --version 0.2.0 -o 'jhetz-ldap/*:gssapi=True'
conan create packaging/conan/recipes/jhetz-ldap/all --version 0.2.0 -o '*:shared=True' --build=missing
```

A consumer adds a clone as a remote
(`conan remote add coro-ldap <clone>/packaging/conan --type=local-recipes-index`)
and requires `jhetz-ldap/0.2.0`; recipes come from the clone's working tree,
so `git pull` it for a new release.

## Official registries

The ports and recipes are kept in the form microsoft/vcpkg and
conan-center-index accept, but are not submitted there. What a submission
would add:

- **vcpkg**: copy `packaging/vcpkg/ports/{capy,corosio,jhetz-ldap}` into
  `ports/`, run `vcpkg format-manifest` on them and `vcpkg x-add-version
  --all`, and open one pull request per port, `capy` first: each depends on
  the one before. The ports already download only upstream tarballs,
  depend on vcpkg's own `icu`, `openssl` and `krb5`, and turn off our
  downloads. Corosio's `capy-imported.cmake` (a `CMAKE_PROJECT_INCLUDE`)
  is a workaround that reviewers may ask to have as a patch, or fixed in
  Corosio.
- **ConanCenter**: copy `packaging/conan/recipes/{capy,corosio,jhetz-ldap}`
  into conan-center-index's `recipes/`, one pull request each, in the same
  order. The recipes need no system packages, take `krb5`, `icu` and
  `openssl` from ConanCenter, and set `url` to conan-center-index.
- Afterwards, the README's install snippets shrink to
  `"dependencies": ["jhetz-ldap"]` and `jhetz-ldap/<version>` with no
  registry or remote to add.

## Examples

Bare programs in `examples/`, one action each (option
`JHETZ_LDAP_BUILD_EXAMPLES`, targets `jhetz_ldap_example_<name>`). They
expect a local OpenLDAP serving `dc=example,dc=org` with
`cn=admin,dc=example,dc=org` / `secret`; the first argument overrides the
URL (`ldap://localhost`).

| Example | Does |
|---|---|
| `connect.cpp` | connect and simple bind |
| `search.cpp` | search `ou=people` with a filter, print each DN and `cn` |
| `pool.cpp` | the same search through an `ldap::client` pool (`client::search`: a shared lease, retried once on another connection) |
| `modify.cpp` | replace a user's `mail` |
| `add.cpp` | add the user `uid=jane` |
| `move.cpp` | move `uid=jane` from `ou=people` to `ou=alumni` (`modify_dn` with `.new_superior`; `.new_rdn` alone renames) |
| `delete.cpp` | delete the user `uid=jane` from `ou=alumni` (run `add`, `move`, then `delete`) |
| `password.cpp` | reset a user's password (RFC 3062 Password Modify) |
| `transaction.cpp` | add the user `uid=jane` and set the `manager` of `uid=user001` in one RFC 5805 transaction: both applied, or neither (run `delete` or remove `uid=jane` to run it again) |
| `repository.cpp` | a typed `person` struct mapped to `inetOrgPerson` through an `ldap::repository` (schema checked on first use): add `uid=jdoe`, modify its `mail`, read it back, delete it |
| `update_if.cpp` | read `uid=user001` through a `repository`, then set its `mail` with `update_if`: applied only if the entry still holds the values read (RFC 4528 Assertion control), else `assertion_failed` |
| `starttls.cpp` | connect with StartTLS, then bind |
| `cancel.cpp` | search the whole tree; Ctrl-C gives up on it (`capy::when_any` with `ldap::raceable`) |
| `paged.cpp` | page through `ou=people` 100 entries at a time, sorted by `mail` (RFC 2696 paging, RFC 2891 server-side sort) |
| `blocking.cpp` | the same search with the blocking `ldap::sync::connection` |
| `chain.cpp` | connect with StartTLS, bind, search `uid=jdoe` and print its `mail`, as one `and_then` / `transform` / `or_else` chain over the blocking `ldap::sync::connection` |
| `sync_pool.cpp` | the same search through the blocking pool `ldap::sync::client` |
| `sync_repository.cpp` | every person with a `mail` through an `ldap::repository` over the blocking `ldap::sync::connection`, 100 per page, collected (`search_paged`) |
| `referrals.cpp` | search `dc=example,dc=org` and follow its referrals to hosts under `example.org` (`chase_search` with `make_same_policy_connector`) |
| `gssapi.cpp` | StartTLS, then a Kerberos bind with the default ticket (`sasl_gssapi`; built with `JHETZ_LDAP_WITH_GSSAPI`) |
| `ntlm.cpp` | an NTLMv2 bind to Active Directory with a user name and a password (from `LDAP_PASSWORD`) over ldaps:// (`sasl_ntlm`, SASL GSS-SPNEGO; TLS required by default) |
| `dirsync.cpp` | polls DirSync every 30 s until Ctrl-C (`ad::dirsync` on `dc=example,dc=org` over ldaps://; a `corosio::signal_set` raced against `corosio::delay`): print each changed or deleted entry's DN and save the cookie to `dirsync.cookie`, so a restart resumes. For pushed changes instead of polling, see `ad::notification_search` |

`examples/ldapsearch.cpp` (see [API.md](API.md)) is a fuller command-line tool. To try an
example against the throwaway slapd of the integration tests:

```sh
tests/integration/run_slapd.sh sh -c \
  'build/main/jhetz_ldap_example_search $JHETZ_LDAP_IT_LDAP'
```


## Integration tests

`tests/integration/` runs the client against a real OpenLDAP `slapd`
(ldap://, ldaps://, StartTLS, ldapi://; simple and SASL EXTERNAL binds over
ldapi:// and with a TLS client certificate; SASL SCRAM-SHA-256 binds,
also with a non-ASCII username and password, skipped unless cyrus-sasl's scram plugin is installed, e.g. Debian's
libsasl2-modules; plain, streaming, paged and
typed searches with the server's schema; every write operation; the
assertion, pre-read, post-read and (with the sssvlv overlay) server side
sort controls;
cancellation; a fault-injecting proxy that truncates, oversizes or cuts
the server's answer). `run_slapd.sh` starts a throwaway slapd with a test
PKI and the fixture from `make_fixture.py`, runs a command and stops it:

```sh
tests/integration/run_slapd.sh ctest --test-dir build/main -L integration --output-on-failure
```

It needs `slapd` and `openssl`; the defaults suit Debian / Ubuntu's slapd
package, others are set with `SLAPD`, `SLAPD_SCHEMA_DIR` and
`SLAPD_MODULE_PATH`. The sssvlv overlay is loaded when it is in the module
path; without it the server side sort test is skipped. Without slapd the
`integration` test is skipped, so plain `ctest` stays hermetic. CI runs it
in the `integration` job.

slapd listens on `ldap://127.0.0.1:PORT`, `ldaps://localhost:PORT+1` and an
ldapi:// socket in a directory under `TMPDIR` (a socket path holds at most
107 bytes, so keep `TMPDIR` short); `PORT` is `JHETZ_LDAP_IT_PORT` (3389).
The test PKI has a CA, a server certificate for `localhost` and
`127.0.0.1`, a second one signed by an Ed25519 intermediate CA (a test
switches slapd to it through `cn=config`) and a client certificate for SASL
EXTERNAL. `cn=config` is writable as `cn=config` / `secret`; tests that
change it restore it. SCRAM binds map the user name to the `uid` of an entry
under `ou=people`, checked against its cleartext `userPassword`. With the
syncprov overlay (session log of 100) the syncrepl test runs, otherwise it
is skipped.

The fixture (`make_fixture.py`) is `dc=example,dc=org` with `ou=people`
(250 inetOrgPerson / posixAccount users `user000` to `user249`, password
`pw-<uid>`; `uid=jörg` with a non-ASCII password in SASLprep form; `uid=photo`
with a 10000-byte `jpegPhoto` whose byte `i` is `i % 251`), `ou=groups`
(`staff` with 10 members, `big` with 2000) and an empty `ou=alumni`.

Without a local slapd, `run_openldap.sh` runs `run_slapd.sh` itself in
Docker, with Debian trixie's OpenLDAP (slapd 2.6.10, with the sssvlv and
syncprov overlays and cyrus-sasl's SCRAM and GSSAPI plugins):

```sh
tests/integration/run_openldap.sh ctest --test-dir build/main -L integration --output-on-failure
```

It builds the image `coro-ldap-openldap` from
`tests/integration/openldap/Dockerfile` (Debian packages only, on a pinned
`debian:trixie-*-slim`; from Docker's cache after the first time, and kept)
and starts one container, removed on exit (also on failure or Ctrl-C). The
configuration, certificates and fixture are `run_slapd.sh`'s, with its
Debian defaults: the container runs the script as the calling user, with
the host network (slapd listens on 127.0.0.1 only, as without Docker) and
a temporary directory mounted at the same path as its `TMPDIR`, so the
certificate paths and the ldapi:// socket are the same on the host, where
the command runs. Without a working `docker` the command runs without
slapd, so the test is skipped. Both Docker harnesses (this one and
`run_samba_ad.sh`) assume rootful Docker on Linux: `--network host` and
`--user uid:gid` need the containers on the host's network and its uids.

SASL GSSAPI (built with `JHETZ_LDAP_WITH_GSSAPI`) has its own test,
`integration.gssapi` (labels `integration` and `kerberos`), run with a
throwaway MIT Kerberos KDC around slapd: `run_kdc.sh` creates the realm
`EXAMPLE.ORG`, the service principal `ldap/localhost` (slapd's keytab)
and tickets for `user007` and `jörg`, with its configuration in a
temporary directory, and `run_slapd.sh` then configures slapd for GSSAPI:

```sh
tests/integration/run_kdc.sh tests/integration/run_slapd.sh \
  ctest --test-dir build/main -L integration --output-on-failure
```

It needs MIT krb5's KDC tools (`krb5kdc`, `kdb5_util`, `kadmin.local`,
`kinit`) and cyrus-sasl's gssapi plugin for slapd (Debian
`libsasl2-modules-gssapi-mit`, Arch `cyrus-sasl-gssapi`). Without the KDC
tools `run_kdc.sh` runs the command without Kerberos, and without the
plugin slapd does not offer GSSAPI: either way the test is skipped. The
KDC listens on 127.0.0.1, port `JHETZ_LDAP_IT_KDC_PORT` (3750). The
tickets are in a `DIR:` credential cache collection (`KRB5CCNAME`), with
`user007`'s the default; `KRB5_CONFIG`, `KRB5_KDC_PROFILE` and slapd's
replay cache (`KRB5RCACHEDIR`) are in the temporary directory too. Not in
CI.

The Docker slapd has the plugin, so only the KDC tools are needed on the
host: `run_openldap.sh` passes `run_kdc.sh`'s Kerberos environment
(`KRB5_CONFIG`, `KRB5_KTNAME`, `KRB5RCACHEDIR` and the realm) to the
container, with their directories mounted at the same paths, and slapd
reaches the KDC on 127.0.0.1:

```sh
tests/integration/run_kdc.sh tests/integration/run_openldap.sh \
  ctest --test-dir build/gssapi -L integration --output-on-failure
```

`kerberos.channel_binding` (same labels) checks the GSSAPI channel
bindings against an in-process MIT acceptor (`gss_accept_sec_context`)
rather than slapd, whose acceptor is given none: it needs the KDC only.

```sh
tests/integration/run_kdc.sh ctest --test-dir build/gssapi -L kerberos --output-on-failure
```

(`integration.gssapi` is skipped there, without slapd.)

With a local slapd, a plugin outside cyrus-sasl's directory is found
through `SASL_PATH`, a colon-separated list of directories replacing the
default one, so list that one too. To use the plugin without installing
it (Arch), extract the package into a scratch directory, as for a local
slapd:

```sh
mkdir -p /tmp/sasl-gssapi
curl -L https://archlinux.org/packages/extra/x86_64/cyrus-sasl-gssapi/download/ \
  | bsdtar -xf - -C /tmp/sasl-gssapi
SASL_PATH=/tmp/sasl-gssapi/usr/lib/sasl2:/usr/lib/sasl2 \
  SLAPD=<ol>/usr/bin/slapd SLAPD_SCHEMA_DIR=<ol>/etc/openldap/schema \
  SLAPD_MODULE_PATH=<ol>/usr/lib/openldap \
  tests/integration/run_kdc.sh tests/integration/run_slapd.sh \
  ctest --test-dir build/gssapi -L integration --output-on-failure
```

(`<ol>`: the Arch `openldap` package extracted the same way; `build/gssapi`
configured with `-DJHETZ_LDAP_WITH_GSSAPI=ON`.)

### Samba Active Directory

`integration.samba_ad` (labels `integration` and `samba_ad`) runs the
Active Directory paths against Samba AD DCs in Docker:

```sh
tests/integration/run_samba_ad.sh ctest --test-dir build/main -L samba_ad --output-on-failure
```

`run_samba_ad.sh` builds the image `coro-ldap-samba-ad` from
`tests/integration/samba-ad/Dockerfile` (Debian trixie's Samba, 4.22,
on a pinned `debian:trixie-*-slim`; no third-party image) and keeps it;
the domain `CORO.TEST` (NetBIOS `CORO`, DC `DC1.coro.test`, no DNS
server), the throwaway Administrator password and the test users are
provisioned at build time, without privileges or capabilities (the
sysvol's NT ACLs go in `user.NTACL` extended attributes). The first build
takes about a minute, a run then about 15 s. It starts two containers,
which differ only in `ldap server require strong auth`, a global setting
in Samba:

| container | setting | on plain ldap:// | over TLS | Windows equivalent |
|---|---|---|---|---|
| strict (`JHETZ_LDAP_IT_SAMBA_LDAP`, `..._LDAPS`) | `yes` (Samba's default) | SASL binds with signing or sealing only | simple binds; SASL binds with correct channel bindings only | LDAP server signing requirements = require signing, LdapEnforceChannelBinding = 2 ("Always") |
| relaxed (`JHETZ_LDAP_IT_SAMBA_RELAXED_LDAP`, `..._LDAPS`) | `no` | any bind | any bind, channel bindings not checked | signing not required, LdapEnforceChannelBinding = 0 ("Never") |

Samba's third value, `allow_sasl_without_tls_channel_bindings`
(LdapEnforceChannelBinding = 1), is not run. Each container publishes
LDAP and LDAPS on 127.0.0.1 only, from `JHETZ_LDAP_IT_SAMBA_PORT` (4389:
strict 4389 and 4390, relaxed 4391 and 4392; the strict DC's KDC on
4393). The TLS certificate is the
one Samba generates for itself, `CN=DC1.coro.test` without a
subjectAltName; its CA is copied to a temporary directory under `build/`
(`JHETZ_LDAP_IT_SAMBA_CA`), and the tests connect to 127.0.0.1 with
`tls.server_name` = `DC1.coro.test` (`JHETZ_LDAP_IT_SAMBA_TLS_NAME`) and
`host_name_matching::legacy`, which falls back to the CN. Without a
working `docker` the command runs without Samba and the test is skipped.
The containers are removed on exit. Not in CI.

What it covers:

- `ad::change_password` and `ad::reset_password` (unicodePwd) over
  ldaps:// and StartTLS: a reset as Administrator, a change as the user
  (delete and add), a non-BMP password (surrogate pairs), a password the
  policy refuses (`constraint_violation`, `0000052D`, also for a reset)
  and a wrong old password (`constraint_violation`, `00000056`); through
  `ldap::client` and `sync::connection`; on plain ldap:// over the NTLM
  security layer (integrity and confidentiality, both sealed) a change and
  a reset succeed, while without TLS or a layer (simple bind, NTLM bind
  without a layer on the relaxed DC) `client_errc::tls_required` comes
  before the modify is sent. The core's RFC
  3062 `reset_password` is refused by Samba (`protocol_error`: no
  Password Modify extended operation).
- `sasl_ntlm` binds over ldaps:// and StartTLS: a UPN, `DOMAIN\user`, a
  bare user name, a non-ASCII user (`jörg`, also in upper case) with a
  non-BMP password, a wrong password (`invalid_credentials`, `8009030C`
  data 52e); channel binding: accepted when correct, a wrong binding
  refused (`invalid_credentials`, `80090346`) by both DCs,
  `ntlm_channel_binding::none` refused by the strict DC and accepted by
  the relaxed one; on plain ldap:// `tls_required` before sending,
  `stronger_auth_required` from the strict DC with `require_tls = false`,
  accepted by the relaxed one.
- The NTLM security layer (`security_layer` integrity and
  confidentiality) on plain ldap:// to the strict DC, through a relay
  that records the wire: a bind as Administrator, a 300 000-octet
  `jpegPhoto` written and read back; the client's buffers are 128 KiB at
  most and Samba puts the ModifyRequest cut across them back together,
  Samba's answer comes in buffers of 128 KiB at most too; every buffer is
  the signature (Version 1, sequence numbers from 0) then the message,
  sealed with both levels (no plaintext on the wire).
- Ranged retrieval, DirSync and change notification (the AD layer,
  DESIGN.md section 12), against a group of 1600 contacts made at image
  build time and changes made by the tests.
- `sasl_gssapi` against the strict DC's KDC (`integration.samba_ad.gssapi`,
  built in a `-DJHETZ_LDAP_WITH_GSSAPI=ON` directory such as
  `build/gssapi`; labels `samba_ad` and `kerberos`): the script publishes
  the KDC (TCP) on `JHETZ_LDAP_IT_SAMBA_PORT`+4, writes a `krb5.conf` for
  `CORO.TEST` next to the CA (`KRB5_CONFIG`) and gets alice's ticket with
  MIT's `kinit` into a cache there (`KRB5CCNAME`); without `kinit` the
  test is skipped. Both DCs come from the same provisioned image, so they
  share their keys and one ticket serves both. The image registers
  `ldap/dc1.coro.test` on the DC account (Samba's `samba_spnupdate`
  would, but it runs with the `dnsupdate` service the image leaves out).
  Covered: binds to `ldap@dc1.coro.test` on plain ldap:// without a layer
  (relaxed: accepted; strict: refused), with integrity and
  confidentiality on the strict DC (then a search through the layer), and
  over ldaps:// with tls-server-end-point channel bindings on both DCs.

```sh
tests/integration/run_samba_ad.sh ctest --test-dir build/gssapi -L samba_ad --output-on-failure
```

What Samba does not emulate, compared with Windows AD:

- The diagnostic texts: Samba starts them with the same Win32 code
  (`0000052D: Constraint violation - check_password_restrictions: the
  password is too short. ...`, `00000056: Constraint violation -
  check_password_restrictions: The old password specified doesn't
  match!`), Windows follows it with `AtrErr: DSID-...` details. The
  library reads only the code.
- `strongerAuthRequired` for an unsigned bind on plain ldap:// comes
  with `SASL:[GSS-SPNEGO]: Sign or Seal are required.`, not Windows'
  `00002028: LdapErr: ...`. The bind failures (`8009030C`, `80090346`)
  are in Windows' format.
- Channel bindings a client sends are checked even with `require strong
  auth = no`, where Windows' LdapEnforceChannelBinding = 0 checks none;
  only a client sending no MsvAvChannelBindings passes Samba's optional
  check (an explicit Z(16) does not, hence `ntlm_channel_binding::none`
  leaves the pair out). The MsvAvTargetName (`ldap/127.0.0.1` here) is
  not checked.
- With NTLM signing negotiated over LDAP, Samba seals (and expects
  sealed buffers), which its code says Windows does too; unverified
  against Windows here.
- Group Policy, the registry settings themselves (`LDAPServerIntegrity`,
  `LdapEnforceChannelBinding`) and their per-DC reload: Samba reads
  `ldap server require strong auth` at start, so each policy is a
  container of its own.

## Coverage

`tests/coverage/run_coverage.sh` configures and builds `BUILD_DIR` (default
`build/coverage`) with clang++ and `-DJHETZ_LDAP_COVERAGE=ON` (only our
libraries, tests and examples are instrumented; no sanitizers), runs the
whole ctest suite, and with `SLAPD` set (as for `run_slapd.sh`) the
integration tests too, then reports on `src` and `include`:

```sh
SLAPD=/usr/sbin/slapd tests/coverage/run_coverage.sh [--run-only] [BUILD_DIR]
```

- `BUILD_DIR/llvm-cov/summary.txt`: the `llvm-cov report` table (also printed)
- `BUILD_DIR/llvm-cov/html/index.html`: line, region and branch counts per file
- `BUILD_DIR/llvm-cov/summary.json`: `llvm-cov export -summary-only`

`--run-only` stops after the tests and leaves the raw profiles in
`BUILD_DIR/llvm-cov/profraw`. A failing test still gets a report, and the
script exits with the first failing test step's status (a failing report
step exits with its own). An existing `BUILD_DIR`
configured without the option is refused rather than reconfigured. It needs
`llvm-profdata` and `llvm-cov` matching the compiler (the `llvm` package; or
set `LLVM_PROFDATA`, `LLVM_COV` and `CXX`), on Linux with bash 4.4 or
later; `FETCHCONTENT_SOURCE_DIR_CAPY` / `_COROSIO` / `_CATCH2` are passed on.
A profile truncated by a killed process is skipped with a warning. llvm-cov's
"N functions have mismatched data" is expected: placeholder records of inline
and constexpr functions a binary never emitted.

A template that nothing instantiates generates no code, so it is missing
from the report rather than shown as 0% (uncalled inline functions do show
up, with zero counts).

### Windows (OpenCppCoverage)

`JHETZ_LDAP_COVERAGE` needs Clang's driver, so the MSVC build is measured
from its PDBs instead, with [OpenCppCoverage](https://github.com/OpenCppCoverage/OpenCppCoverage)
(`choco install opencppcoverage`), on an existing static Debug build:

```powershell
$env:PATH = "<vcpkg installed>\x64-windows\bin;$env:PATH"   # ICU, OpenSSL DLLs, as for ctest
python tests/coverage/run_coverage_windows.py build/win
```

It takes the test executables from `ctest --show-only=json-v1 -LE
integration` and runs each once, all its test cases in one process (under
ctest, a process per test case would load the PDBs hundreds of times),
with `--cover_children` (the `jhetz-ldapsearch` runs of the sync tests),
`--sources` on `src\` and `include\` and `--modules` on the build directory
(not ICU's and OpenSSL's DLLs). `BUILD_DIR/opencppcoverage/` gets one
binary `.cov` per executable, merged into `cobertura.xml` and
`html/index.html`. The script exits with the first failing executable's
status; `OPENCPPCOVERAGE` names the tool if it is not on `PATH` or in
Program Files. OpenCppCoverage counts lines only (no regions or branches),
from the debug information, so the two percentages are close but not equal.

### CI and the badges

The README's coverage badges are line coverage of `src` and `include`,
published like the test counts as shields.io endpoint files on the
`badges` branch by each workflow's `badges` job (pushes to `main` only,
the only jobs with `contents: write`; `.github/publish_badges.sh`):

- Linux, `coverage-linux.json`: `ci.yml`'s `coverage` job runs
  `run_coverage.sh` with Clang 23 on the unit and `net.*` tests (no
  integration tests), and `.github/badges.py` reads `llvm-cov`'s
  `summary.json`; the HTML report is the `coverage-report` artifact.
- Windows, `coverage-windows.json`: `windows.yml`'s static MSVC leg runs
  `run_coverage_windows.py` after its Test step, and `.github/badges.py`
  reads `cobertura.xml`, counting each source line once across the
  executables (covered if any ran it); the HTML report is the
  `coverage-report-windows` artifact. This step does not fail the job: the
  Test step decides it, and a coverage failure leaves the badge "unknown".

Both use the same colors (`.github/badges.py`): brightgreen from 90%,
green 80, yellowgreen 70, yellow 60, orange 50, red below.

### Accepted gaps

Paths left uncovered on purpose, of three kinds:

- failure paths that only a fault-injection seam in production code
  (globals, macros, or a hook in every OpenSSL and ICU call) would reach,
  each only forwarding the failure;
- size limits that only an input too large to allocate in a test would
  reach;
- guards that the callers or a compile-time check rule out.

Paths reachable through the seams that exist are tested instead:
allocation failure through the io_context's frame allocator
(`failing_frames`) and the memory resources, protocol misuse through the
mock servers and direct mechanism calls.

- ICU failures in SASLprep (`src/sasl_scram.cpp`, `icu_failure`): ICU
  fails only on its own allocation failure, an internal error, or ICU data
  without the SASLprep profile (`usprep_openByType`).
- OpenSSL failures of PBKDF2, HMAC, SHA-256 and `RAND_bytes`
  (`src/sasl_scram.cpp`): only on OpenSSL's own allocation failure, an
  internal error, or a provider configuration without SHA-256 or a random
  generator.
- `TCP_NODELAY` failing (`src/net/connect.cpp`): Corosio's `set_option`
  returns `setsockopt`'s error code, which on a connected TCP socket is set
  only for a kernel reason.
- Resolver failures caught in `resolve_detached` (`src/net/connect.cpp`,
  the catch-all giving `not_enough_memory`): Corosio's resolver and its
  lookup allocate with the global `operator new`, not the frame allocator
  nor `connect()`'s memory resource, and getaddrinfo's own errors arrive
  as an error code.
- `result_of`'s `logic_error` (`src/connection/operations.cpp`, "response
  without an LDAPResult"): unreachable, since the reader refuses a response
  of another operation first (tested: a SearchResultEntry answering a
  bind, in `tests/net/connection_tests.cpp`).
- A SASLprep input over 512 MiB (`src/sasl_scram.cpp`): a test would
  allocate that much.
- A protected buffer longer than its 4-byte length field
  (`src/net/sasl_layer.cpp`, `protect`): one `wrap` would have to return
  more than 4 GiB.
- The consteval `throw` of the `ldap::dn` and `ldap::rdn` literals
  (`include/jhetz/ldap/dn.hpp`): it runs only at compile time.
- `scope_name(search_scope::subordinate_subtree)` (`src/url.cpp`): `parse()`
  never produces that scope and `url` has no setter for it.
- `outcome_name`'s fallback after a switch over every enumerator
  (`src/connection/referral_chase.cpp`), for a value outside the
  enumeration: the chase records only enumerators.

## clang-tidy

The checks are in `.clang-tidy` (each disabled check has its reason there);
`tests/.clang-tidy` inherits it and turns off test-only noise for everything
under `tests/`, except that `tests/support/.clang-tidy` and
`tests/fuzz/.clang-tidy` turn those checks back on (the fuzz targets keep
literal numbers). The header filter keeps the reports to our own headers (never Corosio,
Capy, Catch2), and the dependencies are SYSTEM includes. Static-analyzer
reports are placed in the main file (`report-in-main-source-file`, set through
`ExtraArgs`), so one whose path ends in a dependency header lands on our call
site, where a NOLINT can silence it. Use Clang for the build directory, with GSSAPI on so
`sasl_gssapi.cpp` is covered; `compile_commands.json` is written by default.
`build/tidy` is that directory:

```sh
cmake -B build/tidy -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Debug \
  -DJHETZ_LDAP_WITH_GSSAPI=ON
cmake --build build/tidy -j8      # once, for the generated files and the dependencies
run-clang-tidy -p build/tidy -j6 -quiet -source-filter '.*/coro-ldap/(src|tests|examples)/.*'
```

The fuzz targets are checked through their `*_fuzz_replay` builds. A full
run takes about five minutes. Alternatively, `-DJHETZ_LDAP_CLANG_TIDY=ON`
sets `CXX_CLANG_TIDY` on our own targets (through `jhetz_ldap_warnings`), so
every compile of our sources also runs clang-tidy:

```sh
cmake -B build/tidy-werror -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Debug \
  -DJHETZ_LDAP_CLANG_TIDY=ON -DJHETZ_LDAP_WITH_GSSAPI=ON
cmake --build build/tidy-werror -j6
```

The tree is clean: `.clang-tidy` sets `WarningsAsErrors: '*'` (inherited by
the `.clang-tidy` files under `tests/`), so every
finding is an error,
run-clang-tidy exits non-zero on one and a `-DJHETZ_LDAP_CLANG_TIDY=ON`
build fails on it. The default build (option `OFF`) does not run
clang-tidy. A finding that is a false positive gets
`// NOLINT(check-name): reason` (or `NOLINTNEXTLINE`) rather than a
disabled check.

## Fuzz

| Target | Input | Properties |
|---|---|---|
| `ber_fuzz` | bytes | framer and reader agree; every element walks; values re-encode consistently |
| `message_fuzz` | bytes | a message that decodes encodes, decodes to an equal message (exactly) and re-encodes to the same bytes; paged results, sort result, pre-/post-read and RFC 4533 sync request / state / done controls, and Sync Info Messages, that decode re-encode to equal values; decoding into a `monotonic_buffer_resource` (with `null_memory_resource()` as the default resource meanwhile) gives an equal message, and a copy taken before the arena is released stays valid (ASan); filter text in a search request round-trips exactly |
| `filter_fuzz` | text / bytes | `filter::parse` text -> BER -> equal tree -> same BER, and `to_string` -> `raw` -> equal tree (a fixed point); every builder's text parses back to its tree (escaping) and `attr("cn") == v` carries `v` exactly; decodable BER filters round-trip; `!f` holds exactly `f`'s BER |
| `dn_fuzz` | text | `parse(to_string(d)) == d`; the literal validator agrees with `parse` |
| `url_fuzz` | text | `parse(to_string(u)) == u` and `to_string` is canonical; printed URLs contain only RFC 3986 characters |
| `matching_fuzz` | text (two values, split at an offset in the first byte) | `prepare_string` fails only with `string_prep_failed` and is idempotent (one SPACE more for a value starting with a combining mark); a value matches itself exactly when it prepares; equality rules are symmetric and caseExactMatch TRUE implies caseIgnoreMatch TRUE; orderings are never TRUE both ways; a parsed DN never fails to match itself; the OID, uniqueMember, generalizedTime, uuid, bitString and caseIgnoreList rules are symmetric and never FALSE on a value against itself |
| `ntlm_fuzz` | bytes | the MS-NLMP CHALLENGE_MESSAGE and AUTHENTICATE_MESSAGE parsers fail only with `decode_error`; accepted messages re-encode to messages that parse equal; the client's TargetInfo built from a CHALLENGE_MESSAGE's AV_PAIRs parses back with one MsvAvFlags (MIC bit set) and one MsvAvChannelBindings; a security layer's protected buffer is refused only with `decode_error`, an accepted one's signature re-encodes to its first 16 octets; RC4 applied twice is the identity |
| `ntlm_layer_fuzz` (needs `JHETZ_LDAP_BUILD_NET`) | bytes (a protected buffer, and a message) | for integrity and confidentiality: the client layer's `unwrap()` of the input fails only with `decode_error` or `unexpected_response` and leaves `out` unchanged, and accepts only a genuine server buffer (a fresh server layer wraps the plaintext back into the input); the input wrapped by the client and unwrapped by a server layer (the keys swapped), then back, round-trips twice (sequence numbers 0 and 1), appending to `out`; a wrapped buffer with one bit flipped is refused, `out` unchanged |

```sh
cmake -B build/fuzz -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER=clang++ -DJHETZ_LDAP_BUILD_FUZZERS=ON -DJHETZ_LDAP_BUILD_TESTS=OFF
cmake --build build/fuzz
mkdir -p corpus && cp tests/fuzz/corpus/message_fuzz/* corpus/
UBSAN_OPTIONS=halt_on_error=1 build/fuzz/fuzzers/message_fuzz -max_total_time=60 corpus
# url_fuzz has a dictionary: add -dict=tests/fuzz/url.dict
```

`tests/fuzz/corpus/<target>/` holds the seed inputs (the same ones
`<target>_replay` mutates). Regenerate them after changing the seeds with
`<target>_replay --write-seeds tests/fuzz/corpus/<target>`.

Sanitized and fuzz builds use `-fno-sanitize-recover=all`, so any UBSan
finding aborts and fails the test or fuzz run.

A fuzz build leaves `JHETZ_LDAP_BUILD_NET` off by default: the fuzzers then
cover the codec and URLs. `ntlm_layer_fuzz` needs OpenSSL's HMAC-MD5 from
`jhetz::ldap`, so it is built only with `-DJHETZ_LDAP_BUILD_NET=ON`
(which fetches Corosio and Capy); its `ntlm_layer_fuzz_replay` is built
with the net tests.

Without libFuzzer, the `<target>_replay` tests (part of `ctest`) run the same
entry points on deterministic generated and mutated inputs (about 300,000 for
`ber_fuzz`, 200,000 for `message_fuzz` and `url_fuzz`, 150,000 for `dn_fuzz`,
45,000 for the slower `filter_fuzz`, and 12,000 for `ntlm_layer_fuzz`, whose
inputs each take about twenty HMAC-MD5s and RC4 key schedules).

## ThreadSanitizer

`tests/net/thread_tests.cpp` (tag `[threads]`) uses one connection, one
client and one repository from many tasks on an io_context run by 4 threads;
the integration test `[threads]` does the same against slapd. Run them,
and the other net tests, under TSan in a Clang build of their own
(`JHETZ_LDAP_SANITIZE` is ASan + UBSan, which TSan excludes;
`jhetz_ldap_alloc_tests`, which replaces operator new / delete as the TSan
runtime does, is left out of a `-fsanitize=thread` build):

```sh
CXX=clang++ cmake -B build/tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DJHETZ_LDAP_WERROR=OFF \
      -DJHETZ_LDAP_BUILD_EXAMPLES=OFF \
      -DCMAKE_CXX_FLAGS='-fsanitize=thread -fno-omit-frame-pointer' -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread
cmake --build build/tsan --target jhetz_ldap_client_tests jhetz_ldap_integration_tests
build/tsan/tests/jhetz_ldap_client_tests '[threads]'
build/tsan/tests/jhetz_ldap_client_tests '[net]'
tests/integration/run_openldap.sh build/tsan/tests/jhetz_ldap_integration_tests '[threads]'
```

## Golden vectors

`tests/unit/message_golden_tests.cpp` compares the codec with encodings produced
by an independent implementation (ldap3 2.9.1 / pyasn1 0.6.4); the generating
script is in the file. The NTLMv2 golden NEGOTIATE, CHALLENGE and
AUTHENTICATE messages of `tests/net/sasl_ntlm_tests.cpp` come from
`tests/net/ntlm_golden.py` (written from MS-NLMP, stdlib only; run it with
`python3 -I`); the test comment lists the client choices it copies from the
library. Its second part gives the golden security-layer exchange
(signing, sealing and key exchange over plain ldap://, a fixed
ExportedSessionKey) and three protected buffers, both directions, of
"a golden security layer from an independent implementation"; the script
also asserts MS-NLMP 4.2.4.4's sealed buffer and an RFC 6229 RC4 vector.
