cmake_minimum_required(VERSION 3.22)

# PortMap plugin — Apache 2.0. Surfaces the `gn.link.portmap`
# extension (NAT-PMP / PCP / UPnP IGD). The plugin is not a Link
# plugin in the kernel taxonomy — it exposes only an extension
# vtable through host_api->register_extension. The build mirrors
# the other "extension-only" plugins (strategies/, handlers/) in
# splitting the implementation into an OBJECT library for in-tree
# tests plus a SHARED entry that the kernel loads through `dlopen`.

if(NOT TARGET GoodNet::sdk)
    project(goodnet_link_portmap
        VERSION   1.0.0
        LANGUAGES CXX)
    find_package(GoodNet REQUIRED)
    include(CTest)
    if(BUILD_TESTING)
        find_package(GTest      REQUIRED)
        find_package(rapidcheck QUIET)
        goodnet_patch_rapidcheck_targets()
        set(GOODNET_BUILD_TESTS ON)
    endif()
endif()

add_library(goodnet_portmap_objects OBJECT
    portmap.cpp
    nat_pmp.cpp
    pcp.cpp
    upnp_igd.cpp
)
target_link_libraries(goodnet_portmap_objects PUBLIC GoodNet::sdk Threads::Threads)
target_compile_features(goodnet_portmap_objects PUBLIC cxx_std_23)
target_compile_options(goodnet_portmap_objects PRIVATE
    -Wall -Wextra -Wpedantic -Wno-unused-parameter)
target_include_directories(goodnet_portmap_objects PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})
set_target_properties(goodnet_portmap_objects PROPERTIES
    POSITION_INDEPENDENT_CODE ON)

# The portmap extension is now bundled inside goodnet_link_ice.
# The standalone .so is kept for explicit opt-in builds only.
add_plugin(goodnet_link_portmap
    plugin_entry.cpp
)
set_target_properties(goodnet_link_portmap PROPERTIES EXCLUDE_FROM_ALL ON)
target_link_libraries(goodnet_link_portmap
    PRIVATE goodnet_portmap_objects Threads::Threads)

if(GOODNET_BUILD_TESTS)
    add_subdirectory(tests)
endif()
