if(WIN32)
    set(hashclash_default_root "D:/UIT/NT219_MMH/libs/hashclash")
else()
    set(hashclash_default_root "$ENV{HOME}/NT219/libs/hashclash")
endif()

# 1. Tìm thư mục header (md5fastcoll)
find_path(Hashclash_INCLUDE_DIR
    NAMES main.hpp
    PATHS
        "${HASHCLASH_SRC_DIR}"
        "${hashclash_default_root}/src/md5fastcoll"
    NO_DEFAULT_PATH
)

# 2. Tìm thư viện tĩnh libhashclash.a / hashclash.lib
set(HASHCLASH_LIB_FILE "" CACHE FILEPATH "Path to prebuilt libhashclash.a or .lib")
if(NOT HASHCLASH_LIB_FILE AND WIN32)
    set(_default_hc_lib "${hashclash_default_root}/build/lib/libhashclash.a")
    if(EXISTS "${_default_hc_lib}")
        set(HASHCLASH_LIB_FILE "${_default_hc_lib}")
    endif()
endif()

find_library(Hashclash_LIBRARY
    NAMES hashclash libhashclash md5fastcoll_core
    PATHS
        "${hashclash_default_root}/build/lib"
        "${HASHCLASH_SRC_DIR}/../../build/lib"
        "${HASHCLASH_SRC_DIR}/../build/lib"
    NO_DEFAULT_PATH
)

if(HASHCLASH_LIB_FILE AND EXISTS "${HASHCLASH_LIB_FILE}")
    set(Hashclash_LIBRARY "${HASHCLASH_LIB_FILE}" CACHE FILEPATH "" FORCE)
endif()

# 3.Kết quả cho find_package(Hashclash)
include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Hashclash
    REQUIRED_VARS Hashclash_LIBRARY Hashclash_INCLUDE_DIR
)

# 4. Tạo target IMPORTED để link
if(Hashclash_FOUND AND NOT TARGET Hashclash::md5fastcoll_core)
    add_library(Hashclash::md5fastcoll_core UNKNOWN IMPORTED)
    set_target_properties(Hashclash::md5fastcoll_core PROPERTIES
        IMPORTED_LOCATION "${Hashclash_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${Hashclash_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(Hashclash_INCLUDE_DIR Hashclash_LIBRARY HASHCLASH_LIB_FILE)