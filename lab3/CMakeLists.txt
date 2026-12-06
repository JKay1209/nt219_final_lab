cmake_minimum_required(VERSION 3.20)
project(rsa LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
  add_compile_options(/W4 /utf-8)
else()
  add_compile_options(-Wall -Wextra)
endif()

# ---------- OpenSSL (-DOPENSSL_ROOT_DIR) ----------
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
message(STATUS "OpenSSL crypto: ${OPENSSL_CRYPTO_LIBRARY}")

# ---------- Thư viện lõi ----------
add_library(rsa_modes STATIC
  src/helpers.cpp
  src/taskA.cpp
  src/taskB.cpp
  src/taskC.cpp
  src/taskD.cpp
  src/taskE.cpp
)
target_include_directories(rsa_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(rsa_modes PUBLIC OpenSSL::Crypto Threads::Threads)
if(WIN32)
  target_link_libraries(rsa_modes PUBLIC ws2_32 crypt32 bcrypt)
endif()

set(KEYS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/keys")
file(MAKE_DIRECTORY "${KEYS_DIR}")
target_compile_definitions(rsa_modes PUBLIC KEYS_DIR="${KEYS_DIR}")

# ---------- Build ----------
set(NT_LIB_DIR "$<1:${CMAKE_BINARY_DIR}/lib>")

# --- EXE: core + CLI main() ---
add_executable(rsa_tool src/rsa_tool.cpp)
target_compile_definitions(rsa_tool PRIVATE NT_BUILD_EXE)
target_link_libraries(rsa_tool PRIVATE rsa_modes)

# --- DLL / SO: core + C API ---
option(BUILD_DLL "Build shared library rsa_core (.dll/.so)" ON)
if(BUILD_DLL)
  add_library(rsa_core SHARED src/rsa_tool.cpp)
  target_compile_definitions(rsa_core PRIVATE NT_BUILD_DLL)
  target_link_libraries(rsa_core PRIVATE rsa_modes)
  set_target_properties(rsa_core PROPERTIES
    CXX_VISIBILITY_PRESET hidden          # chỉ export các hàm NT_API
    VISIBILITY_INLINES_HIDDEN ON
    RUNTIME_OUTPUT_DIRECTORY ${NT_LIB_DIR}
    LIBRARY_OUTPUT_DIRECTORY ${NT_LIB_DIR}
    ARCHIVE_OUTPUT_DIRECTORY ${NT_LIB_DIR}
  )
endif()

# ---------- Test ----------
enable_testing()
find_package(Catch2 3 QUIET)
if(NOT Catch2_FOUND)
  include(FetchContent)
  FetchContent_Declare(Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG v3.5.2)
  FetchContent_MakeAvailable(Catch2)
  list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
endif()

add_executable(test_core tests/test.cpp)
target_link_libraries(test_core PRIVATE rsa_modes Catch2::Catch2WithMain)
include(Catch)
catch_discover_tests(test_core)