# SPDX-License-Identifier: MIT
# Independent consumer of a staged gate-ON install. It uses only the installed
# package and the one private header, never the library source tree.
cmake_minimum_required(VERSION 3.20)
project(robotweax_srt_private_ag1_consumer LANGUAGES C CXX)

find_package(RobotweaxSRT CONFIG REQUIRED)

add_executable(robotweax_srt_private_ag1_consumer main.c)
set_target_properties(robotweax_srt_private_ag1_consumer
    PROPERTIES LINKER_LANGUAGE CXX)
target_compile_features(robotweax_srt_private_ag1_consumer PRIVATE c_std_11)
target_link_libraries(robotweax_srt_private_ag1_consumer PRIVATE RobotweaxSRT::srt)
