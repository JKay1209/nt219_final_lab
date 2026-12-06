#pragma once

#if defined(NT_BUILD_EXE) && defined(NT_BUILD_DLL)
    #error "Select only one: NT_BUILD_EXE or NT_BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif

#if defined(NT_BUILD_DLL)
    #if defined(_WIN32)
        #define NT_API extern "C" __declspec(dllexport)
    #else
        #define NT_API extern "C" __attribute__((visibility("default")))
    #endif
#else
    #define NT_API
#endif

#include <cstddef>
#include <cstdint>
#include <istream>
#include <string>
#include <vector>

#include "helpers.hpp"
#include "hash_tool.hpp"

using namespace std;
using namespace hashtool;

// C API for DLL
#if defined(NT_BUILD_DLL)
// Fixed-length: out >= 64 bytes, *outlen is set to the digest size.
// SHAKE: *outlen = requested length (1..1 MiB) on input, out must hold it.
// Return 1 ok, 0 error.
NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len,
                     unsigned char* out, size_t* outlen);
NT_API int nt_digest_file(const char* alg, const char* path,
                          unsigned char* out, size_t* outlen);
NT_API const char* nt_openssl_version(void);
#endif