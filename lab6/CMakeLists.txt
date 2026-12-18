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
#   <build>/ec_tool(.exe)   : executables (unchanged)
#   <build>/lib/             : lab6_core (.dll/.so + .lib/.a import library)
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
include_directories(${CMAKE_SOURCE_DIR}/include)

function(nt_target src exe lib)
    add_executable(${exe} src/${src})
    target_compile_definitions(${exe} PRIVATE NT_BUILD_EXE)

    add_library(${lib} SHARED src/${src})
    target_compile_definitions(${lib} PRIVATE NT_BUILD_DLL)
    set_target_properties(${lib} PROPERTIES CXX_VISIBILITY_PRESET hidden)
    if(WIN32)
        set_target_properties(${lib} PROPERTIES PREFIX "") 
    endif()

    foreach(t ${exe} ${lib})
        target_link_libraries(${t} PRIVATE OpenSSL::Crypto)
        set_target_properties(${t} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
            LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
    endforeach()
endfunction()

nt_target(sig.cpp   ossl_sig      nt_sig)    # Task A: OpenSSL EVP (Version I)
nt_target(rsa.cpp   rsa_scratch   nt_rsa)    # Task B, E2, E3
nt_target(ecdsa.cpp ecdsa_scratch nt_ecdsa)  # Task C, E1
nt_target(mldsa.cpp mldsa_scratch nt_mldsa)  # Task D, E4

add_executable(numdemo src/numdemo.cpp)
target_compile_definitions(numdemo PRIVATE NT_BUILD_EXE)
target_link_libraries(numdemo PRIVATE OpenSSL::Crypto)
set_target_properties(numdemo PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)