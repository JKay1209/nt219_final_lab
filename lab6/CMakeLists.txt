cmake_minimum_required(VERSION 3.20)
project(lab6 LANGUAGES CXX)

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
# =============================================================================
# <build>/       executables
# <build>/lib/   DLLs, shared objects, archives and import libraries
# Generator expressions keep multi-config builds in the same directories.
set(NT_LIB_DIR "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "$<1:${CMAKE_BINARY_DIR}>")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "$<1:${NT_LIB_DIR}>")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "$<1:${NT_LIB_DIR}>")
set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)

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
# An explicit -DOPENSSL_ROOT_DIR takes precedence over the compiler default.
if(NOT OPENSSL_ROOT_DIR)
    if(WIN32)
        set(_ossl_base "D:/UIT/NT219_MMH/libs/openssl-4.0.2")
    else()
        set(_ossl_base "$ENV{HOME}/NT219/libs/openssl")
    endif()
    set(OPENSSL_ROOT_DIR "${_ossl_base}/${COMPILER_NAME}" CACHE PATH "OpenSSL root dir (per compiler)")
endif()

if(NOT IS_DIRECTORY "${OPENSSL_ROOT_DIR}")
    message(FATAL_ERROR "OpenSSL (${COMPILER_NAME}) not found at ${OPENSSL_ROOT_DIR}. "
                        "Pass -DOPENSSL_ROOT_DIR=<path to the ${COMPILER_NAME} build>")
endif()
message(STATUS "OpenSSL root (${COMPILER_NAME}): ${OPENSSL_ROOT_DIR}")

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

# =============================================================================
# Compiler Warning Flags
# =============================================================================
if(MSVC)
    set(NT_WARNINGS /W4 /permissive- /utf-8)
else()
    set(NT_WARNINGS -Wall -Wextra -Wpedantic -Werror)
endif()

# =============================================================================
# Targets: choose exe/dll by macro
# =============================================================================
set(NT_INC "${CMAKE_CURRENT_SOURCE_DIR}/include")
set(NT_SRC src/rsa.cpp src/ecdsa.cpp src/mldsa.cpp)

# Shared dependencies. Each source provides its own main or its C API.
add_library(signature_modes INTERFACE)
target_include_directories(signature_modes INTERFACE "${NT_INC}")
target_link_libraries(signature_modes INTERFACE OpenSSL::Crypto Threads::Threads)
target_compile_options(signature_modes INTERFACE ${NT_WARNINGS})

# Build sig.cpp without main() once for the DLL, menu and Catch2.
add_library(sig_core OBJECT src/sig.cpp)
target_compile_definitions(sig_core PRIVATE NT_BUILD_DLL)
target_link_libraries(sig_core PRIVATE signature_modes)
set_target_properties(sig_core PROPERTIES POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)

# --- EXE: core + main() ---
function(nt_program target source)
    add_executable(${target} ${source})
    target_compile_definitions(${target} PRIVATE NT_BUILD_EXE)
    target_link_libraries(${target} PRIVATE signature_modes)
endfunction()

nt_program(signature_tool src/signature_tool.cpp)
nt_program(numdemo        src/numdemo.cpp)
nt_program(ossl_sig       src/sig.cpp)
nt_program(rsa_scratch    src/rsa.cpp)
nt_program(ecdsa_scratch  src/ecdsa.cpp)
nt_program(mldsa_scratch  src/mldsa.cpp)

# --- DLL / SO: core + C API (nt_*), no main() ---
option(BUILD_DLL "Build the four shared libraries (.dll/.so)" ON)
if(BUILD_DLL)
    function(nt_library target source)
        add_library(${target} SHARED ${source})
        target_compile_definitions(${target} PRIVATE NT_BUILD_DLL)
        target_link_libraries(${target} PRIVATE signature_modes)
        set_target_properties(${target} PROPERTIES
            CXX_VISIBILITY_PRESET hidden
            VISIBILITY_INLINES_HIDDEN ON
            RUNTIME_OUTPUT_DIRECTORY "$<1:${NT_LIB_DIR}>"
        )
        if(WIN32)
            set_target_properties(${target} PROPERTIES PREFIX "")
        endif()
    endfunction()

    nt_library(nt_sig   $<TARGET_OBJECTS:sig_core>)
    nt_library(nt_rsa   src/rsa.cpp)
    nt_library(nt_ecdsa src/ecdsa.cpp)
    nt_library(nt_mldsa src/mldsa.cpp)
endif()
target_link_libraries(signature_tool PRIVATE sig_core)

add_custom_target(taskA DEPENDS ossl_sig numdemo signature_tool)
add_custom_target(taskB DEPENDS rsa_scratch ossl_sig)
add_custom_target(taskC DEPENDS ecdsa_scratch ossl_sig numdemo)
add_custom_target(taskD DEPENDS mldsa_scratch ossl_sig)
if(BUILD_DLL)
    add_dependencies(taskA nt_sig)
    add_dependencies(taskB nt_rsa nt_sig)
    add_dependencies(taskC nt_ecdsa nt_sig)
    add_dependencies(taskD nt_mldsa nt_sig)
endif()

# =============================================================================
# Tests (Optional)
# =============================================================================
option(BUILD_TESTS "Build unit tests and CLI checks" ON)
include(CTest)

if(BUILD_TESTS AND BUILD_TESTING)
    find_package(Catch2 3 QUIET)
    if(NOT Catch2_FOUND)
        include(FetchContent)
        # Reuse the existing Catch2 checkout for offline builds.
        set(local_catch "${CMAKE_CURRENT_SOURCE_DIR}/../lab5/build/window_gcc/_deps/catch2-src")
        if(NOT FETCHCONTENT_SOURCE_DIR_CATCH2 AND EXISTS "${local_catch}/CMakeLists.txt")
            set(FETCHCONTENT_SOURCE_DIR_CATCH2 "${local_catch}")
        endif()
        FetchContent_Declare(Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG v3.5.3
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(Catch2)
    endif()

    # Catch2 supplies main(). Compile the lab sources with their C API.
    add_executable(test_core tests/test.cpp ${NT_SRC} ${app_manifest})
    target_compile_definitions(test_core PRIVATE NT_BUILD_DLL)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        # Catch2 uses __LINE__ instead of the __COUNTER__ extension under -Wpedantic.
        target_compile_definitions(test_core PRIVATE CATCH_CONFIG_NO_COUNTER)
    endif()
    target_link_libraries(test_core PRIVATE sig_core signature_modes Catch2::Catch2WithMain)

    include(Catch)
    # Use the selected OpenSSL DLL when CTest runs outside the build script.
    if(WIN32 AND CMAKE_VERSION VERSION_GREATER_EQUAL 3.22)
        set(crypto_path "PATH=path_list_prepend:${OPENSSL_ROOT_DIR}/bin")
        set(test_properties PROPERTIES ENVIRONMENT_MODIFICATION "${crypto_path}")
    endif()
    catch_discover_tests(test_core TEST_PREFIX "core." ${test_properties})

    add_test(NAME taskA_numdemo COMMAND numdemo)
    add_test(NAME taskB_selftest COMMAND rsa_scratch selftest)
    add_test(NAME taskC_selftest COMMAND ecdsa_scratch selftest)
    foreach(level 44 65 87)
        add_test(NAME taskD_selftest_${level} COMMAND mldsa_scratch selftest ${level})
    endforeach()
    add_test(NAME taskD_histogram COMMAND mldsa_scratch histogram)
    if(crypto_path)
        get_property(cli_tests DIRECTORY PROPERTY TESTS)
        set_tests_properties(${cli_tests} PROPERTIES ENVIRONMENT_MODIFICATION "${crypto_path}")
    endif()
endif()
