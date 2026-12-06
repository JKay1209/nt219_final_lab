cmake_minimum_required(VERSION 3.20)
project(ecc LANGUAGES CXX)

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
add_library(ecc_modes STATIC
  src/helpers.cpp
  src/ec_math.cpp
  src/ec_keys.cpp
  src/ecdsa.cpp
  src/ecies.cpp
  src/eddsa.cpp
  src/ecc_sig.cpp
  src/sigfile.cpp
  src/x25519_edu.cpp

)
target_include_directories(ecc_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ecc_modes PUBLIC OpenSSL::Crypto Threads::Threads)
if(WIN32)
  target_link_libraries(ecc_modes PUBLIC ws2_32 crypt32 bcrypt)
endif()

set(KEYS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/keys")
file(MAKE_DIRECTORY "${KEYS_DIR}")
target_compile_definitions(ecc_modes PUBLIC KEYS_DIR="${KEYS_DIR}")

# ---------- Build ----------
set(NT_LIB_DIR "$<1:${CMAKE_BINARY_DIR}/lib>")

# --- EXE: core + CLI main() ---
add_executable(ecc_tool src/ecc_tool.cpp)
target_compile_definitions(ecc_tool PRIVATE NT_BUILD_EXE)
target_link_libraries(ecc_tool PRIVATE ecc_modes)

# --- DLL / SO: core + C API ---
option(BUILD_DLL "Build shared library ecc_core (.dll/.so)" ON)
if(BUILD_DLL)
  add_library(ecc_core SHARED src/ecc_tool.cpp)
  target_compile_definitions(ecc_core PRIVATE NT_BUILD_DLL)
  target_link_libraries(ecc_core PRIVATE ecc_modes)
  set_target_properties(ecc_core PROPERTIES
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
target_link_libraries(test_core PRIVATE ecc_modes Catch2::Catch2WithMain)
include(Catch)
catch_discover_tests(test_core)