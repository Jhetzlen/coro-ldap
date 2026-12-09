vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO cppalliance/capy
    REF 4a5631123f703cf73e2c4d353ccccce624b181c8
    SHA512 ceda5f76420c939fa1ff9a225c6fe403ca1077c22e1554a76ff0eb08cf086daf2d786b005c38712ee646d2b236f31d9818ee4437ecf55a3a468e0cb1d9417188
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
