# CMake's imported target handles C++ dependencies automatically. A C driver
# consuming the static archive through pkg-config needs that information too.
function(robotweax_srt_static_pkgconfig_runtime output)
    if(NOT "${ROBOTWEAX_SRT_PKGCONFIG_CXX_LIBS}" STREQUAL "")
        set(${output} "${ROBOTWEAX_SRT_PKGCONFIG_CXX_LIBS}" PARENT_SCOPE)
        return()
    endif()

    set(libraries ${CMAKE_CXX_IMPLICIT_LINK_LIBRARIES})
    if(NOT libraries)
        # STATIC_LIBRARY compiler probes never run the linker, so CMake
        # cannot populate the implicit runtime libraries from their output.
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang"
                AND CMAKE_CXX_FLAGS MATCHES "-stdlib=libstdc[+][+]")
            set(libraries stdc++)
        elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang"
                AND (APPLE OR CMAKE_CXX_FLAGS MATCHES "-stdlib=libc[+][+]"
                    OR CMAKE_SYSTEM_NAME MATCHES "^(Android|FreeBSD|OpenBSD)$"))
            set(libraries c++)
        elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
            set(libraries stdc++)
        else()
            message(WARNING
                "Cannot infer the C++ runtime for static pkg-config consumers. "
                "Set ROBOTWEAX_SRT_PKGCONFIG_CXX_LIBS for this toolchain.")
        endif()
        if(libraries AND NOT APPLE AND NOT WIN32)
            list(APPEND libraries m)
        endif()
    endif()

    list(REMOVE_DUPLICATES libraries)
    set(c_search_paths "")
    foreach(directory IN LISTS CMAKE_C_IMPLICIT_LINK_DIRECTORIES)
        file(REAL_PATH "${directory}" real_directory)
        list(APPEND c_search_paths "${real_directory}")
    endforeach()

    set(link_flags "")
    foreach(library IN LISTS libraries)
        if(library IN_LIST CMAKE_C_IMPLICIT_LINK_LIBRARIES)
            continue()
        endif()
        if(IS_ABSOLUTE "${library}")
            string(APPEND link_flags " \"${library}\"")
        elseif(library MATCHES "^-" AND NOT library MATCHES "^-l.+")
            string(APPEND link_flags " ${library}")
        else()
            string(REGEX REPLACE "^-l" "" name "${library}")
            set(flag "-l${name}")
            # Resolve libraries outside the C driver's search paths. Use the
            # resolved path so the C driver cannot select a different runtime
            # with the same name or rewrite the library option.
            find_library(_robotweax_runtime_path NAMES "${name}"
                PATHS ${CMAKE_CXX_IMPLICIT_LINK_DIRECTORIES}
                NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
            if(_robotweax_runtime_path)
                get_filename_component(directory "${_robotweax_runtime_path}" DIRECTORY)
                file(REAL_PATH "${directory}" real_directory)
                if(NOT real_directory IN_LIST c_search_paths)
                    set(flag "\"${_robotweax_runtime_path}\"")
                endif()
            endif()
            unset(_robotweax_runtime_path CACHE)
            string(APPEND link_flags " ${flag}")
        endif()
    endforeach()
    string(STRIP "${link_flags}" flags)
    set(${output} "${flags}" PARENT_SCOPE)
endfunction()
