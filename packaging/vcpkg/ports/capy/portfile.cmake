vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO cppalliance/capy
    REF 607c901cd70b76940b3023ba7d9ea6026e6986fc
    SHA512 cb3a1f2c4d41d20beca68c1190a6bd7f1b29bffabf3dc1dbbae6d4f5968c0fa761e636ca04d04b30d23b34a469c568ef4d54a1d4d99f20f401ed0e647e2349f1
    HEAD_REF develop
)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DBUILD_TESTING=OFF
        -DBOOST_CAPY_BUILD_TESTS=OFF
        -DBOOST_CAPY_BUILD_EXAMPLES=OFF
        -DBOOST_CAPY_BUILD_BENCH=OFF
)
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME boost_capy CONFIG_PATH lib/cmake/boost_capy)

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include" "${CURRENT_PACKAGES_DIR}/debug/share")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE_1_0.txt")
