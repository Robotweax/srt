cmake_minimum_required(VERSION 3.20)
project(static_pkgconfig_probe LANGUAGES C CXX)

include("${RUNTIME_MODULE}")
set(main_library "")
if(DEFINED PROBE_ARCHIVE)
    # Model a C++ driver with a runtime library in a private search path.
    set(runtime_directory "${CMAKE_CURRENT_BINARY_DIR}/runtime with spaces")
    file(MAKE_DIRECTORY "${runtime_directory}")
    configure_file("${PROBE_ARCHIVE}"
        "${runtime_directory}/${CMAKE_STATIC_LIBRARY_PREFIX}robotweax-pc-probe${CMAKE_STATIC_LIBRARY_SUFFIX}"
        COPYONLY)
    list(PREPEND CMAKE_CXX_IMPLICIT_LINK_DIRECTORIES "${runtime_directory}")
    list(PREPEND CMAKE_CXX_IMPLICIT_LINK_LIBRARIES robotweax-pc-probe)
else()
    if(CMAKE_CXX_IMPLICIT_LINK_LIBRARIES)
        message(FATAL_ERROR "Static-only compiler probes unexpectedly detected link libraries")
    endif()
    add_library(robotweax-pc-probe STATIC probe.cpp)
    target_compile_features(robotweax-pc-probe PRIVATE cxx_std_11)
    set_target_properties(robotweax-pc-probe PROPERTIES
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/lib/$<0:>")
    set(main_library "-L\"${CMAKE_CURRENT_BINARY_DIR}/lib\" -lrobotweax-pc-probe")
endif()

robotweax_srt_static_pkgconfig_runtime(runtime_flags)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/robotweax-pc-probe.pc"
    "Name: Static pkg-config probe\n"
    "Description: Static C++ runtime packaging regression\n"
    "Version: 1.0\n"
    "Libs: ${main_library}\n"
    "Libs.private: ${runtime_flags}\n")
