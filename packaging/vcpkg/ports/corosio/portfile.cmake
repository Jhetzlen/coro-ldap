vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO cppalliance/corosio
    REF cc513727eaca39ef74c331781fb521113377c345
    SHA512 d994e3251fafca96cf740eba4b45dc17656a80d6e328bf2b3aa0f5cbe606c702a932a4a871683d1c82389689c9b99a6375b3bff4458eb2da77c48ef54d60a6a3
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
