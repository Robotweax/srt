# Use a small archive so the two compiler configurations don't rebuild SRT.
set(probe_source "${ROBOTWEAX_SRT_CONSUMER_SOURCE_DIR}/static_pkgconfig")
set(probe_root "${ROBOTWEAX_SRT_TEST_ROOT}/static-pkgconfig")
set(probe_cmake
    "${CMAKE_COMMAND}" -S "${probe_source}" -G "${ROBOTWEAX_SRT_GENERATOR}"
    "-DCMAKE_C_COMPILER=${ROBOTWEAX_SRT_C_COMPILER}"
    "-DCMAKE_CXX_COMPILER=${ROBOTWEAX_SRT_CXX_COMPILER}"
    "-DCMAKE_C_FLAGS=${ROBOTWEAX_SRT_C_FLAGS}"
    "-DCMAKE_CXX_FLAGS=${ROBOTWEAX_SRT_CXX_FLAGS}"
    "-DRUNTIME_MODULE=${ROBOTWEAX_SRT_CONSUMER_SOURCE_DIR}/../../cmake/StaticPkgConfigRuntime.cmake")

foreach(probe IN ITEMS static-only runtime-search)
    set(probe_binary "${probe_root}/${probe}")
    if(probe STREQUAL "static-only")
        run_checked("static-only compiler probe configuration"
            ${probe_cmake} -B "${probe_binary}"
            -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY)
        run_checked("static-only compiler probe archive"
            "${CMAKE_COMMAND}" --build "${probe_binary}"
            --target robotweax-pc-probe)
    else()
        run_checked("private C++ runtime directory configuration"
            ${probe_cmake} -B "${probe_binary}"
            "-DPROBE_ARCHIVE=${probe_root}/static-only/lib/librobotweax-pc-probe.a")
    endif()

    execute_process(COMMAND "${CMAKE_COMMAND}" -E env
            "PKG_CONFIG_PATH=${probe_binary}"
            "${ROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE}"
            --libs --static robotweax-pc-probe
        RESULT_VARIABLE probe_result
        OUTPUT_VARIABLE probe_flags
        ERROR_VARIABLE probe_error
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT probe_result EQUAL 0)
        message(FATAL_ERROR "pkg-config ${probe} probe failed: ${probe_error}")
    endif()
    separate_arguments(probe_link_flags UNIX_COMMAND "${probe_flags}")
    run_checked("pkg-config ${probe} C consumer linkage"
        "${ROBOTWEAX_SRT_C_COMPILER}" ${c_driver_arguments}
        "${probe_source}/probe.c" ${probe_link_flags}
        ${consumer_link_arguments} -o "${probe_binary}/consumer")
    run_checked("pkg-config ${probe} C consumer execution"
        "${probe_binary}/consumer")
endforeach()
