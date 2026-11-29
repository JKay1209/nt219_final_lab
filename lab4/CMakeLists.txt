# Signature tool: Tasks D (RSA), E (ECDSA), F (EdDSA) and the modules they use.
cmake_minimum_required(VERSION 3.16)
project(lab4_signatures LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(OpenSSL 3.0 REQUIRED)

add_executable(lab03 main.cpp src/helpers.cpp src/sigfile.cpp src/rsa_sig.cpp src/ecdsa.cpp src/eddsa.cpp
               src/ec_math.cpp src/ec_keys.cpp)
target_include_directories(lab03 PRIVATE include)
target_link_libraries(lab03 PRIVATE OpenSSL::Crypto)
if(MSVC)
  target_compile_options(lab03 PRIVATE /W4 /utf-8)
else()
  target_compile_options(lab03 PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()
