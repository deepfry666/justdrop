# SPDX-License-Identifier: MIT
# Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#
# CMake build configuration for JustDrop UMDF 2 PCIe Register & DMA Proxy:
#   - On any OS (macOS / Linux / Windows): builds and registers `regproxy_abi_test`
#     verifying the shared ABI contract, BAR/DMA bounds validation, and DMA kill-switch.
#   - On Windows with WDK (`-DREGPROXY_BUILD_UMDF_DRIVER=ON` and `WDK_ROOT` set):
#     configures the UMDF 2 DLL target `justdrop_regproxy` (MSBuild / `regproxy.vcxproj`
#     remains the primary WDK packaging entry point).

cmake_minimum_required(VERSION 3.20)
project(justdrop_regproxy VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(REGPROXY_BUILD_TESTS "Build portable C++17 ABI & kill-switch unit tests" ON)
option(REGPROXY_BUILD_UMDF_DRIVER "Build UMDF 2 driver DLL on Windows with WDK" OFF)

# Header-only interface target exposing the shared ABI & core logic
add_library(justdrop_regproxy_abi INTERFACE)
target_include_directories(justdrop_regproxy_abi INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

if(REGPROXY_BUILD_TESTS)
    enable_testing()
    add_executable(regproxy_abi_test
        tests/abi_test.cpp
    )
    target_link_libraries(regproxy_abi_test PRIVATE justdrop_regproxy_abi)
    if(MSVC)
        target_compile_options(regproxy_abi_test PRIVATE /W4 /WX)
    else()
        target_compile_options(regproxy_abi_test PRIVATE -Wall -Wextra -Werror)
    endif()
    add_test(NAME regproxy_abi_test COMMAND regproxy_abi_test)
endif()

if(REGPROXY_BUILD_UMDF_DRIVER)
    if(NOT WIN32)
        message(FATAL_ERROR "UMDF 2 driver build requires Windows with the Windows Driver Kit (WDK).")
    endif()

    set(WDK_ROOT "$ENV{WDKContentRoot}" CACHE PATH "Root path to Windows Driver Kit (e.g. C:/Program Files (x86)/Windows Kits/10)")
    if(NOT WDK_ROOT)
        set(WDK_ROOT "C:/Program Files (x86)/Windows Kits/10")
    endif()
    set(WDK_VERSION "10.0.22621.0" CACHE STRING "Windows SDK / WDK version")
    set(UMDF_VERSION "2.15" CACHE STRING "UMDF 2 library version")

    add_library(justdrop_regproxy SHARED
        src/driver.cpp
        src/device.cpp
        src/queue.cpp
        src/dma.cpp
    )
    target_link_libraries(justdrop_regproxy PRIVATE justdrop_regproxy_abi)
    target_compile_definitions(justdrop_regproxy PRIVATE
        UMDF_VERSION_MAJOR=2
        UMDF_VERSION_MINOR=15
        WIN32_LEAN_AND_MEAN
        UNICODE
        _UNICODE
    )
    target_include_directories(justdrop_regproxy PRIVATE
        "${WDK_ROOT}/Include/${WDK_VERSION}/um"
        "${WDK_ROOT}/Include/${WDK_VERSION}/shared"
        "${WDK_ROOT}/Include/wdf/umdf/${UMDF_VERSION}"
    )
    target_link_directories(justdrop_regproxy PRIVATE
        "${WDK_ROOT}/Lib/${WDK_VERSION}/um/x64"
        "${WDK_ROOT}/Lib/wdf/umdf/x64/${UMDF_VERSION}"
    )
    target_link_libraries(justdrop_regproxy PRIVATE
        WdfDriverStubUm.lib
        ntdll.lib
    )
    if(MSVC)
        target_compile_options(justdrop_regproxy PRIVATE /W4 /WX /guard:cf)
        target_link_options(justdrop_regproxy PRIVATE /GUARD:CF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
    endif()
endif()
