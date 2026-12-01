cmake_minimum_required(VERSION 3.20)
project(aes_lab1 LANGUAGES CXX)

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
# Module Path (for FindCryptoPP.cmake)
# =============================================================================
list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/../cmake")

# =============================================================================
# Find Dependencies
# =============================================================================
find_package(CryptoPP REQUIRED)

if(WIN32)
    if(MSVC)
        set(OPENSSL_ROOT_DIR "D:/UIT/NT219/libs/openssl/msvc" CACHE PATH "OpenSSL root dir" FORCE)
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(OPENSSL_ROOT_DIR "D:/UIT/NT219/libs/openssl/clang" CACHE PATH "OpenSSL root dir" FORCE)
    else()
        set(OPENSSL_ROOT_DIR "D:/UIT/NT219/libs/openssl/gcc" CACHE PATH "OpenSSL root dir" FORCE)
    endif()
else()
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(OPENSSL_ROOT_DIR "$ENV{HOME}/NT219/libs/openssl/clang" CACHE PATH "OpenSSL root dir" FORCE)
    else()
        set(OPENSSL_ROOT_DIR "$ENV{HOME}/NT219/libs/openssl/gcc" CACHE PATH "OpenSSL root dir" FORCE)
    endif()
endif()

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
# Targets: 1 source (src/aes_tool.cpp), chon exe/dll bang macro
# =============================================================================
set(NT_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/aes_tool.cpp)
set(NT_INC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Thu vien dung chung (link cho moi target)
add_library(nt_deps INTERFACE)
target_link_libraries(nt_deps INTERFACE
    CryptoPP::CryptoPP
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
)

# --- EXE: core + main() ---
add_executable(aes_tool ${NT_SRC})
target_compile_definitions(aes_tool PRIVATE NT_BUILD_EXE)
target_include_directories(aes_tool PRIVATE ${NT_INC})
target_link_libraries(aes_tool PRIVATE nt_deps)

# --- DLL / SO: core + C API (nt_*), khong co main() ---
option(BUILD_DLL "Build shared library aes_tool (.dll/.so)" ON)
if(BUILD_DLL)
    add_library(aes_core SHARED ${NT_SRC})
    target_compile_definitions(aes_core PRIVATE NT_BUILD_DLL)
    target_include_directories(aes_core PUBLIC $<BUILD_INTERFACE:${NT_INC}> $<INSTALL_INTERFACE:include>)
    target_link_libraries(aes_core PRIVATE nt_deps)

    # chi export cac ham NT_API
    set_target_properties(aes_core PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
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

    # Unit test: bien dich truc tiep core (NT_BUILD_DLL => khong co main())
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_core.cpp" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_executable(test_core tests/test_core.cpp ${NT_SRC})
        target_compile_definitions(test_core PRIVATE NT_BUILD_DLL)
        target_include_directories(test_core PRIVATE ${NT_INC})
        target_link_libraries(test_core PRIVATE nt_deps Catch2::Catch2WithMain)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            target_compile_options(test_core PRIVATE -Wno-c2y-extensions)
        endif()
        add_test(NAME unit_tests COMMAND test_core)
    endif()

    # KAT
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME nist_kat COMMAND aes_tool --kat ${CMAKE_CURRENT_SOURCE_DIR}/kat/vectors.json)
    endif()

    # CLI negative tests
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake" AND NOT SKIP_TESTS_FOR_CLANG_WINDOWS)
        add_test(NAME cli_negative
            COMMAND ${CMAKE_COMMAND}
                -DTOOL=$<TARGET_FILE:aes_tool>
                -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_neg
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_neg.cmake
        )
    endif()
endif()

# =============================================================================
# Installation (Optional)
# =============================================================================
install(TARGETS aes_tool RUNTIME DESTINATION bin)
if(BUILD_DLL)
    install(TARGETS aes_core
        ARCHIVE DESTINATION lib
        LIBRARY DESTINATION lib
        RUNTIME DESTINATION bin
    )
    install(FILES include/aes_core.hpp include/cryptopp.hpp DESTINATION include)
endif()