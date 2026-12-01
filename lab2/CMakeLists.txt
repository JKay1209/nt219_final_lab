cmake_minimum_required(VERSION 3.20)
project(aes LANGUAGES CXX)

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
  add_compile_options(/W4 /utf-8)
else()
  add_compile_options(-Wall -Wextra)
endif()

# ---------- 4. Thư viện lõi ----------
# logic lõi
add_library(aes_modes STATIC
  src/aes.cpp
  src/sp800_38a.cpp
  src/sp800_38c.cpp
  src/sp800_38d.cpp
)
# include headers
target_include_directories(aes_modes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

set_target_properties(aes_modes PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ---------- 5. Chương trình ----------
set(NT_LIB_DIR "$<1:${CMAKE_BINARY_DIR}/lib>")

# --- EXE: core + CLI main() ---
add_executable(aes_tool src/aes_tool.cpp)
target_compile_definitions(aes_tool PRIVATE NT_BUILD_EXE)
target_link_libraries(aes_tool PRIVATE aes_modes)

# --- DLL / SO: core + C API ---
option(BUILD_DLL "Build shared library aes_core (.dll/.so)" ON)
if(BUILD_DLL)
  add_library(aes_core SHARED src/aes_tool.cpp)
  target_compile_definitions(aes_core PRIVATE NT_BUILD_DLL)
  target_link_libraries(aes_core PRIVATE aes_modes)
  set_target_properties(aes_core PROPERTIES
    CXX_VISIBILITY_PRESET hidden          # chỉ export các hàm NT_API
    VISIBILITY_INLINES_HIDDEN ON
    RUNTIME_OUTPUT_DIRECTORY ${NT_LIB_DIR}
    LIBRARY_OUTPUT_DIRECTORY ${NT_LIB_DIR}
    ARCHIVE_OUTPUT_DIRECTORY ${NT_LIB_DIR}
  )
endif()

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
target_link_libraries(test_core PRIVATE aes_modes Catch2::Catch2WithMain)
target_compile_definitions(test_core PRIVATE KAT_FILE="${CMAKE_SOURCE_DIR}/kat/vectors.json")
add_test(NAME test_core COMMAND test_core)