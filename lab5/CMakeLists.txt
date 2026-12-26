cmake_minimum_required(VERSION 3.20)
project(hash_digest LANGUAGES CXX)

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
# Output directories
# =============================================================================

set(NT_LIB_DIR "${CMAKE_BINARY_DIR}/lib")


# =============================================================================
# Find Dependencies
# =============================================================================

# OpenSSL is built separately per compiler: <base>/{msvc,clang,gcc}
# -DOPENSSL_ROOT_DIR=... (from the build script) takes priority; otherwise use
# the default folder of the compiler currently in use.
if(NOT OPENSSL_ROOT_DIR)
    if(WIN32)
        set(_ossl_base "D:/UIT/NT219_MMH/libs/openssl-4.0.2")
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

find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

if(MSVC)
    add_compile_options(/W4 /permissive- /utf-8 /EHsc)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Only the digest and PKI modules belong to these binaries.
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(NT_SRC src/hash_digest_tool.cpp)
set(NT_DLL_SRC ${NT_SRC} src/taskA.cpp)
# Shared core
add_library(hash_digest_modes STATIC
    src/helpers.cpp
    src/hasher.cpp
    src/taskA.cpp
    src/taskB.cpp
    src/taskD.cpp
)
set_target_properties(hash_digest_modes PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(hash_digest_modes PUBLIC include)
target_link_libraries(hash_digest_modes PUBLIC OpenSSL::Crypto)

# EXE - CLI
add_executable(hash_digest_tool ${NT_SRC})
target_compile_definitions(hash_digest_tool PRIVATE NT_BUILD_EXE)
target_link_libraries(hash_digest_tool PRIVATE hash_digest_modes)

# DLL - C API for Python
option(BUILD_DLL "Build the shared library for Python" ON)
if(BUILD_DLL)
    # taskA.cpp exports the three A2 functions here. Its C++ core is in hash_digest_modes.
    add_library(hash_digest_core SHARED ${NT_DLL_SRC})
    target_compile_definitions(hash_digest_core PRIVATE NT_BUILD_DLL)
    if(WIN32)
        set_target_properties(hash_digest_core PROPERTIES PREFIX "")
    endif()
    target_link_libraries(hash_digest_core PRIVATE hash_digest_modes)
    set_target_properties(hash_digest_core PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${NT_LIB_DIR}"
        LIBRARY_OUTPUT_DIRECTORY "${NT_LIB_DIR}"
        ARCHIVE_OUTPUT_DIRECTORY "${NT_LIB_DIR}")
endif()

if(WIN32)
    get_filename_component(compiler_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    file(GLOB runtime_dlls "${OPENSSL_ROOT_DIR}/bin/libcrypto-*.dll")
    if(MINGW)
        file(GLOB mingw_dlls "${compiler_bin}/libgcc_s_*-1.dll"
             "${compiler_bin}/libstdc++-6.dll" "${compiler_bin}/libwinpthread-1.dll")
        list(APPEND runtime_dlls ${mingw_dlls})
    endif()
    foreach(target hash_digest_tool hash_digest_core)
        if(TARGET ${target} AND runtime_dlls)
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        ${runtime_dlls} "$<TARGET_FILE_DIR:${target}>" VERBATIM)
        endif()
    endforeach()
endif()

option(BUILD_TESTS "Test the core, CLI and DLL" ON)
if(BUILD_TESTS)
    enable_testing()

    include(FetchContent)
    FetchContent_Declare(Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.5.3
    )
    FetchContent_MakeAvailable(Catch2)

    # Test the same C entry points as the DLL. Catch2 supplies main().
    add_executable(test_core tests/test.cpp ${NT_DLL_SRC})
    target_compile_definitions(test_core PRIVATE NT_BUILD_DLL)
    target_link_libraries(test_core PRIVATE hash_digest_modes Catch2::Catch2WithMain)
    add_dependencies(test_core hash_digest_tool)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 22)
        # Catch2 v3.5.3 uses __COUNTER__ in TEST_CASE.
        set_source_files_properties(tests/test.cpp PROPERTIES COMPILE_OPTIONS -Wno-c2y-extensions)
    endif()

    include(Catch)
    catch_discover_tests(test_core TEST_PREFIX "core.")

    add_test(NAME sha256 COMMAND hash_digest_tool SHA256 -s abc)
    set_tests_properties(sha256 PROPERTIES PASS_REGULAR_EXPRESSION
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    add_test(NAME pki COMMAND hash_digest_tool taskd-selftest)
    if(BUILD_DLL)
        find_package(Python3 COMPONENTS Interpreter)
        if(Python3_FOUND)
            add_test(NAME ctypes_digest
                COMMAND ${CMAKE_COMMAND} -E env "NT_HASH_DIR=$<TARGET_FILE_DIR:hash_digest_core>"
                    "${Python3_EXECUTABLE}" -X utf8 -c "import taskB_ctypes; print(taskB_ctypes.check_hashes())"
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/src")
        endif()
    endif()
endif()
