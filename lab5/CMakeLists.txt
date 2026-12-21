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
# Output directories
#   <build>/ec_tool(.exe)   : executables (unchanged)
#   <build>/lib/             : hash_digest_core (.dll/.so + .lib/.a import library)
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
set(NT_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/hash_digest_tool.cpp)
set(NT_INC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# =============================================================================
# hashclash
# =============================================================================

add_library(md5fastcoll_core STATIC
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block0.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1wang.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1stevens00.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1stevens01.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1stevens10.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/block1stevens11.cpp
  D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/md5.cpp
)

set_target_properties(md5fastcoll_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(md5fastcoll_core PUBLIC D:/UIT/NT219_MMH/libs/hashclash/src/md5fastcoll/)

# =============================================================================
# hash_digest_modes -- this lab's own code (Tasks A-D + md5collide), shared by every
# target below. Links md5fastcoll_core so md5collide.cpp can call find_collision().
# ---------- Thư viện lõi ----------
add_library(hash_digest_modes STATIC
  src/helpers.cpp
  src/hasher.cpp
  src/taskA.cpp
  src/taskC.cpp
  src/taskD.cpp
)

set_target_properties(hash_digest_modes PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(hash_digest_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_link_libraries(hash_digest_modes PUBLIC
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
    md5fastcoll_core
)

target_compile_definitions(hash_digest_modes PRIVATE NT_BUILD_DLL)

# --- EXE: core + main() ---
add_executable(hash_digest_tool ${NT_SRC})
target_compile_definitions(hash_digest_tool PRIVATE NT_BUILD_EXE)
target_include_directories(hash_digest_tool PRIVATE ${NT_INC})
target_link_libraries(hash_digest_tool PRIVATE hash_digest_modes)

# --- DLL / SO: core + C API (nt_*), no main() ---
option(BUILD_DLL "Build shared library hash_digest_core (.dll/.so)" ON)
if(BUILD_DLL)
    add_library(hash_digest_core SHARED ${NT_SRC})
    target_compile_definitions(hash_digest_core PRIVATE NT_BUILD_DLL)
    target_include_directories(hash_digest_core PUBLIC
        $<BUILD_INTERFACE:${NT_INC}>
        $<INSTALL_INTERFACE:include>)

    if(MSVC)
        target_link_options(hash_digest_core PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:hash_digest_modes>")
        target_link_libraries(hash_digest_core PRIVATE hash_digest_modes)
    else()
        target_link_libraries(hash_digest_core PRIVATE
            "-Wl,--whole-archive" hash_digest_modes "-Wl,--no-whole-archive")
    endif()

    set_target_properties(hash_digest_core PROPERTIES
    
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
        target_link_libraries(test_core PRIVATE hash_digest_modes Catch2::Catch2WithMain)
        include(Catch)
        catch_discover_tests(test_core)

        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            target_compile_options(test_core PRIVATE -Wno-c2y-extensions)
        endif()
        add_test(NAME unit_tests COMMAND test_core)
    endif()

    # KAT
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME nist_kat COMMAND hash_digest_tool --kat ${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json)
    endif()

    # CLI negative tests
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME cli_negative
            COMMAND ${CMAKE_COMMAND}
                -DTOOL=$<TARGET_FILE:hash_digest_tool>
                -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_neg
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake
        )
    endif()
endif()