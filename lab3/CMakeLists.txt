cmake_minimum_required(VERSION 3.20)
project(rsa LANGUAGES CXX)

# =============================================================================
# Project Configuration
# =============================================================================
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# =============================================================================
# Output directories
#   <build>/rsa_tool(.exe)   : executables (unchanged)
#   <build>/lib/             : rsa_core (.dll/.so + .lib/.a import library)
# $<1:...> prevents Visual Studio from appending /Release or /Debug.
# =============================================================================
set(NT_LIB_DIR "$<1:${CMAKE_BINARY_DIR}/lib>")

# =============================================================================
# Platform & Compiler Detection
# =============================================================================
if(WIN32)
    set(PLATFORM_NAME "windows")
else()
    set(PLATFORM_NAME "ubuntu")
endif()

if(MSVC)
    set(COMPILER_NAME "msvc")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    set(COMPILER_NAME "clang")
else()
    set(COMPILER_NAME "gcc")
endif()

message(STATUS "Platform: ${PLATFORM_NAME}, Compiler: ${COMPILER_NAME}")

# =============================================================================
# Find Dependencies
# =============================================================================

# OpenSSL is built separately per compiler: <base>/{msvc,clang,gcc}
# -DOPENSSL_ROOT_DIR=... (from the build script) takes priority; otherwise use
# the default folder of the compiler currently in use.
if(NOT OPENSSL_ROOT_DIR)
    if(WIN32)
        set(_ossl_base "D:/UIT/NT219/libs/openssl")
    else()
        set(_ossl_base "$ENV{HOME}/NT219/libs/openssl")
    endif()

    if(MSVC)
        set(_ossl_dir "${_ossl_base}/msvc")
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(_ossl_dir "${_ossl_base}/clang")
    else()
        set(_ossl_dir "${_ossl_base}/gcc")
    endif()

    set(OPENSSL_ROOT_DIR "${_ossl_dir}" CACHE PATH "OpenSSL root dir (per compiler)")
endif()

if(NOT IS_DIRECTORY "${OPENSSL_ROOT_DIR}")
    message(FATAL_ERROR "OpenSSL (${COMPILER_NAME}) not found at: ${OPENSSL_ROOT_DIR}\n"
                        "Pass -DOPENSSL_ROOT_DIR=<path to the ${COMPILER_NAME} build>")
endif()
message(STATUS "OpenSSL root (${COMPILER_NAME}): ${OPENSSL_ROOT_DIR}")

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# =============================================================================
# Compiler Warning Flags
# =============================================================================
if(MSVC)
    add_compile_options(/W4 /permissive- /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# =============================================================================
# Targets: choose exe/dll by macro
# =============================================================================
set(NT_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/rsa_tool.cpp)
set(NT_INC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Shared dependencies (linked by every target)
# ---------- Thư viện lõi ----------
add_library(rsa_modes STATIC
  src/helpers.cpp
  src/taskA.cpp
  src/taskB.cpp
  src/taskC.cpp
  src/taskD.cpp
  src/taskE.cpp
)

set_target_properties(rsa_modes PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_include_directories(rsa_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_link_libraries(rsa_modes PUBLIC
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
)

# --- EXE: core + main() ---
add_executable(rsa_tool ${NT_SRC})
target_compile_definitions(rsa_tool PRIVATE NT_BUILD_EXE)
target_include_directories(rsa_tool PRIVATE ${NT_INC})
target_link_libraries(rsa_tool PRIVATE rsa_modes)

# --- DLL / SO: core + C API (nt_*), no main() ---
option(BUILD_DLL "Build shared library rsa_core (.dll/.so)" ON)
if(BUILD_DLL)
    add_library(rsa_core SHARED ${NT_SRC})
    target_compile_definitions(rsa_core PRIVATE NT_BUILD_DLL)
    target_include_directories(rsa_core PUBLIC
        $<BUILD_INTERFACE:${NT_INC}>
        $<INSTALL_INTERFACE:include>)
    target_link_libraries(rsa_core PRIVATE rsa_modes)

    set_target_properties(rsa_core PROPERTIES
    
        # export only NT_API functions
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON

        # put .dll/.so/.lib/.a into <build>/lib
        RUNTIME_OUTPUT_DIRECTORY ${NT_LIB_DIR}
        LIBRARY_OUTPUT_DIRECTORY ${NT_LIB_DIR}
        ARCHIVE_OUTPUT_DIRECTORY ${NT_LIB_DIR}
    )
endif()

# =============================================================================
# Tests (Optional)
# =============================================================================
option(BUILD_TESTS "Build unit tests and KAT runners" ON)

if(BUILD_TESTS)
    enable_testing()

    include(FetchContent)
    FetchContent_Declare(Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.5.3
    )
    FetchContent_MakeAvailable(Catch2)

    set(SKIP_TESTS_FOR_CLANG_WINDOWS FALSE)
    if(WIN32 AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(SKIP_TESTS_FOR_CLANG_WINDOWS TRUE)
        message(WARNING "Windows Clang: Skipping unit tests due to ABI incompatibility with GCC-built Crypto++/OpenSSL")
    endif()

    # Unit test: compile core directly (NT_BUILD_DLL => no main())
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test.cpp" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_executable(test_core tests/test.cpp ${NT_SRC})
        target_compile_definitions(test_core PRIVATE NT_BUILD_DLL)
        target_include_directories(test_core PRIVATE ${NT_INC})
        target_link_libraries(test_core PRIVATE rsa_modes Catch2::Catch2WithMain)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            target_compile_options(test_core PRIVATE -Wno-c2y-extensions)
        endif()
        add_test(NAME unit_tests COMMAND test_core)
    endif()

    # KAT
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME nist_kat COMMAND rsa_tool --kat ${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json)
    endif()

    # CLI negative tests
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME cli_negative
            COMMAND ${CMAKE_COMMAND}
                -DTOOL=$<TARGET_FILE:rsa_tool>
                -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_neg
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake
        )
    endif()
endif()

# =============================================================================
# Installation (Optional)
# =============================================================================
install(TARGETS rsa_tool RUNTIME DESTINATION bin)
if(BUILD_DLL)
    install(TARGETS rsa_core
        ARCHIVE DESTINATION lib
        LIBRARY DESTINATION lib
        RUNTIME DESTINATION bin
    )
    install(FILES include/rsa_tool.hpp include/cryptopp.hpp DESTINATION include)
endif()