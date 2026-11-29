cmake_minimum_required(VERSION 3.16)
project(rsa LANGUAGES CXX)

# ---------- 1. Chuẩn ngôn ngữ ----------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ---------- 2. Kiểu build mặc định = Release ----------
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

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

# ---------- 3. Cờ cảnh báo ----------
if(MSVC)
  add_compile_options(/W0 /utf-8)
else()
  add_compile_options(-w)
endif()

# Dòng lệnh -DOPENSSL_ROOT_DIR=... 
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

find_library(OSSL_CRYPTO_LIB NAMES crypto libcrypto
             HINTS "${OPENSSL_ROOT_DIR}/lib" "${OPENSSL_ROOT_DIR}/lib64"
             NO_DEFAULT_PATH)
find_library(OSSL_SSL_LIB NAMES ssl libssl
             HINTS "${OPENSSL_ROOT_DIR}/lib" "${OPENSSL_ROOT_DIR}/lib64"
             NO_DEFAULT_PATH)
if(NOT OSSL_CRYPTO_LIB OR NOT OSSL_SSL_LIB OR
   NOT EXISTS "${OPENSSL_ROOT_DIR}/include/openssl/opensslv.h")
  message(FATAL_ERROR "OpenSSL not found in ${OPENSSL_ROOT_DIR} (need include/ and lib/ or lib64/)")
endif()
message(STATUS "OpenSSL crypto: ${OSSL_CRYPTO_LIB}")
message(STATUS "OpenSSL ssl   : ${OSSL_SSL_LIB}")

# Target thật (IMPORTED, GLOBAL để alias được)
add_library(ossl_crypto UNKNOWN IMPORTED GLOBAL)
set_target_properties(ossl_crypto PROPERTIES
  IMPORTED_LOCATION "${OSSL_CRYPTO_LIB}"
  INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_ROOT_DIR}/include"
  INTERFACE_LINK_LIBRARIES "${CMAKE_DL_LIBS};Threads::Threads")

add_library(ossl_ssl UNKNOWN IMPORTED GLOBAL)
set_target_properties(ossl_ssl PROPERTIES
  IMPORTED_LOCATION "${OSSL_SSL_LIB}"
  INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_ROOT_DIR}/include"
  INTERFACE_LINK_LIBRARIES ossl_crypto)

# Alias dùng trong phần còn lại của file
add_library(OpenSSL::Crypto ALIAS ossl_crypto)
add_library(OpenSSL::SSL    ALIAS ossl_ssl)

# Chạy được mà không cần LD_LIBRARY_PATH (Linux)
get_filename_component(OSSL_LIBDIR "${OSSL_CRYPTO_LIB}" DIRECTORY)
set(CMAKE_BUILD_RPATH "${OSSL_LIBDIR}")

# key directory
set(KEYS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/keys")
file(MAKE_DIRECTORY "${KEYS_DIR}")

# ---------- 4. Thư viện lõi ----------
# logic lõi
add_library(rsa_modes STATIC
  src/helpers.cpp
  src/taskA.cpp
  src/taskB.cpp
  src/taskC.cpp
  src/taskD.cpp
  src/taskE.cpp
)

target_link_libraries(rsa_modes PUBLIC
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
)

# include headers
target_include_directories(rsa_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(rsa_modes PUBLIC KEYS_DIR="${KEYS_DIR}")

# ---------- 5. Chương trình ----------
add_executable(rsa_tool src/main.cpp)
target_link_libraries(rsa_tool PRIVATE rsa_modes)

# ---------- 6. Test ----------
find_package(Catch2 3 QUIET)
if(NOT Catch2_FOUND)
  include(FetchContent)
  FetchContent_Declare(Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG v3.5.2)
  FetchContent_MakeAvailable(Catch2)
endif()

add_executable(test_core tests/test.cpp)
target_link_libraries(test_core PRIVATE rsa_modes Catch2::Catch2WithMain)

list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
include(Catch)
catch_discover_tests(test_core)