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

# ---------- 3. Cờ cảnh báo ----------
if(MSVC)
  add_compile_options(/W0 /utf-8)
else()
  add_compile_options(-w)
endif()

# Dòng lệnh -DOPENSSL_ROOT_DIR=... 
set(MY_OPENSSL_DIR_MSVC  "D:/UIT/NT219_MMH/libs/openssl-4.0.2/msvc")
set(MY_OPENSSL_DIR_GCC   "D:/UIT/NT219_MMH/libs/openssl-4.0.2/gcc")
set(MY_OPENSSL_DIR_CLANG "D:/UIT/NT219_MMH/libs/openssl-4.0.2/clang")

if(NOT OPENSSL_ROOT_DIR)
  if(MSVC)
    set(OPENSSL_ROOT_DIR "${MY_OPENSSL_DIR_MSVC}")
  elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    set(OPENSSL_ROOT_DIR "${MY_OPENSSL_DIR_CLANG}")
  else()
    set(OPENSSL_ROOT_DIR "${MY_OPENSSL_DIR_GCC}")
  endif()
endif()

find_package(OpenSSL 4.0 REQUIRED)
find_package(Threads REQUIRED)
enable_testing()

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