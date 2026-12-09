# Injected into a standalone Corosio configure (CMAKE_PROJECT_INCLUDE) by
# check_install.sh: Corosio expects its consumer to provide Boost::capy,
# which a plain standalone build against an installed Capy does not.
find_package(boost_capy CONFIG REQUIRED)
