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
#include <openssl/crypto.h>
#include <cstring>

// C API for the DLL. Return codes: 0 ok, 1 usage, 2 I/O, 3 malformed, 4 crypto failure, 5 internal.
#if defined(NT_BUILD_DLL)
// alg: rsa-2048|rsa-3072|rsa-4096|P-256|P-384|secp256k1|X25519|Ed25519|Ed448
NT_API int nt_ec_keygen(const char* alg, const char* outDir);

// ECDH: Z = ECDH(priv, peer pub). 
NT_API int nt_ec_ecdh(const char* privPath, const char* pubPath, uint8_t** out, size_t* outLen);

// Wipes then frees memory returned by nt_ec_ecdh.
NT_API void nt_ec_free(uint8_t* p, size_t len);

// alg: rsa-pkcs1-sha256|rsa-pss-sha256|ecdsa-p256-sha256|ecdsa-p384-sha384|
//      ecdsa-secp256k1-sha256|ed25519|ed448   (L3SG container)
NT_API int nt_ec_sign(const char* alg, const char* privPath, const char* inPath, const char* outPath);

// returns 0 = VALID, 4 = INVALID, 3 = format/type error
NT_API int nt_ec_verify(const char* pubPath, const char* inPath, const char* sigPath);

// ECIES (P-256 mode 0x03, X25519 mode 0x04)
NT_API int nt_ec_ecies_encrypt_file(const char* pubPath, const char* inPath, const char* outPath);
NT_API int nt_ec_ecies_decrypt_file(const char* privPath, const char* inPath, const char* outPath);
#endif