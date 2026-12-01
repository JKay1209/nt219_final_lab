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

#include "aes.hpp"
#include "sp800_38a.hpp"
#include "sp800_38c.hpp"
#include "sp800_38d.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

namespace aestool
{
    using aes_crypto::aesmodes::Bytes;

    struct Error : runtime_error
    {
        using runtime_error::runtime_error;
    };

    // encoding
    Bytes fromHex(const string& h);
    string toB64(const Bytes& d);
    Bytes fromB64(const string& s);

    // file IO
    bool fileExists(const string& path);
    Bytes readFile(const string& path);
    void writeFile(const string& path, const Bytes& d);

    // mode information
    bool isAead(const string& m);
    bool validMode(const string& m);
    size_t defaultIvLen(const string& m);
    bool ivLenOk(const string& m, size_t n);
    bool keyLenOk(size_t n);
    string algName(const string& m, size_t keyLen);

    // options encrypt / decrypt
    struct Opts
    {
        string mode;
        Bytes key, iv, aad;
        size_t tagLen = 16;
        int seg = 128;
        bool pad = true;
    };

    // iv is always explicit, never prepended. AEAD: returns ct || tag
    Bytes encryptCore(const Opts& o, const Bytes& pt);
    Bytes decryptCore(const Opts& o, const Bytes& ct);

    // nonce-reuse protection (CTR/CCM/GCM)
    bool needsNonceCheck(const string& m);
    bool nonceUsed(const string& dbPath, const Opts& o);
    void nonceRecord(const string& dbPath, const Opts& o);
}

// C API for DLL
#if defined(NT_BUILD_DLL)
NT_API int nt_aes_encrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, size_t tagLen, const uint8_t* pt, size_t ptLen,
                          uint8_t** outCt, size_t* outCtLen, uint8_t** outTag, size_t* outTagLen);
NT_API int nt_aes_decrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t ctLen,
                          const uint8_t* tag, size_t tagLen, uint8_t** outPt, size_t* outPtLen);
NT_API int nt_random_bytes(uint8_t* out, size_t n);
NT_API void nt_free(void* p);
#endif
