vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO cppalliance/corosio
    REF 835606d8e41809b3f5797d41b92eb5beb9e6ea3c
    SHA512 dcd31f126af3a9f1aa090b6326f5524c313ddbbb9d71b086e4f0d179bb89969ce69fe7768d2efb86ceb4ea85c51bf3dc82f6ef234dfa56716b81c0ff8c9be9a6
    HEAD_REF develop
)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        "-DCMAKE_PROJECT_INCLUDE=${CMAKE_CURRENT_LIST_DIR}/capy-imported.cmake"
        -DBUILD_TESTING=OFF
        -DBOOST_COROSIO_BUILD_TESTS=OFF
        -DBOOST_COROSIO_BUILD_EXAMPLES=OFF
        -DBOOST_COROSIO_BUILD_BENCH=OFF
        -DCMAKE_DISABLE_FIND_PACKAGE_WolfSSL=ON
        -DCMAKE_DISABLE_FIND_PACKAGE_liburing=ON
)
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME boost_corosio CONFIG_PATH lib/cmake/boost_corosio)

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE_1_0.txt")
