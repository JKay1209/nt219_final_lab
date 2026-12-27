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

# Prefer the MinGW distribution with explicit EC groups and ML-DSA.
# An explicit -DOPENSSL_ROOT_DIR always takes precedence.
if(NOT OPENSSL_ROOT_DIR AND MINGW)
    get_filename_component(compiler_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    get_filename_component(prefix "${compiler_bin}" DIRECTORY)
    if(EXISTS "${prefix}/include/openssl/evp.h")
        set(OPENSSL_ROOT_DIR "${prefix}")
    endif()
endif()
if(NOT OPENSSL_ROOT_DIR AND WIN32)
    set(OPENSSL_ROOT_DIR "D:/UIT/NT219_MMH/libs/openssl-4.0.2/${COMPILER_NAME}")
endif()
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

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
nt_target(rsa.cpp   rsa_scratch   nt_rsa)    # Task B: RSA signatures
nt_target(ecdsa.cpp ecdsa_scratch nt_ecdsa)  # Task C, E1
nt_target(mldsa.cpp mldsa_scratch nt_mldsa)  # Task D, E4

# Interactive application, separate from the reference CLI.
add_executable(signature_tool src/signature_tool.cpp)
target_compile_definitions(signature_tool PRIVATE NT_BUILD_EXE)
target_link_libraries(signature_tool PRIVATE nt_sig OpenSSL::Crypto)
set_target_properties(signature_tool PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(numdemo src/numdemo.cpp)
target_compile_definitions(numdemo PRIVATE NT_BUILD_EXE)
target_link_libraries(numdemo PRIVATE OpenSSL::Crypto)
set_target_properties(numdemo PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_custom_target(taskA DEPENDS ossl_sig nt_sig numdemo signature_tool)
add_custom_target(taskB DEPENDS rsa_scratch nt_rsa ossl_sig nt_sig)

if(WIN32)
    get_filename_component(compiler_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    file(GLOB runtime_dlls "${OPENSSL_ROOT_DIR}/bin/libcrypto-*.dll")
    if(MINGW)
        file(GLOB mingw_dlls "${compiler_bin}/libgcc_s_*-1.dll"
             "${compiler_bin}/libstdc++-6.dll" "${compiler_bin}/libwinpthread-1.dll")
        list(APPEND runtime_dlls ${mingw_dlls})
    endif()
    foreach(target ossl_sig nt_sig numdemo signature_tool rsa_scratch nt_rsa)
        if(TARGET ${target} AND runtime_dlls)
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        ${runtime_dlls} "$<TARGET_FILE_DIR:${target}>" VERBATIM)
        endif()
    endforeach()
endif()

include(CTest)
if(BUILD_TESTING)
    add_test(NAME taskA_numdemo COMMAND numdemo)
    add_test(NAME taskB_selftest COMMAND rsa_scratch selftest)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME taskB_interop COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/taskB.py"
            "$<TARGET_FILE:rsa_scratch>" "$<TARGET_FILE:nt_rsa>"
            "$<TARGET_FILE:ossl_sig>" "$<TARGET_FILE:nt_sig>")
        add_test(NAME taskA_signatures COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/taskA.py" "$<TARGET_FILE:ossl_sig>" "$<TARGET_FILE:nt_sig>")
        add_test(NAME signature_tool_menu COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/signature_tool.py"
            "$<TARGET_FILE:signature_tool>" "$<TARGET_FILE:ossl_sig>")
    endif()
endif()
