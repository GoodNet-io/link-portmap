# PortMap plugin unit tests — Apache 2.0.
include(GoogleTest)

add_executable(test_portmap test_portmap.cpp)
target_link_libraries(test_portmap PRIVATE
    GoodNet::sdk
    goodnet_portmap_objects
    GTest::gtest
    GTest::gtest_main)
target_compile_features(test_portmap PRIVATE cxx_std_23)
if(COMMAND goodnet_apply_pch)
    goodnet_apply_pch(test_portmap)
endif()
gtest_discover_tests(test_portmap
    DISCOVERY_TIMEOUT 30
    PROPERTIES TIMEOUT 60)

add_executable(test_upnp_igd test_upnp_igd.cpp)
target_link_libraries(test_upnp_igd PRIVATE
    GoodNet::sdk
    goodnet_portmap_objects
    GTest::gtest
    GTest::gtest_main)
target_compile_features(test_upnp_igd PRIVATE cxx_std_23)
if(COMMAND goodnet_apply_pch)
    goodnet_apply_pch(test_upnp_igd)
endif()
gtest_discover_tests(test_upnp_igd
    DISCOVERY_TIMEOUT 30
    PROPERTIES TIMEOUT 60)
