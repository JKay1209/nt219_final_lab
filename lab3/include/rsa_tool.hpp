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

// C API cho DLL
#if defined(NT_BUILD_DLL)
NT_API int nt_bn_op(const char* op, const char* a, const char* b, const char* m, char** out);
 
// n byte ngau nhien tu CSPRNG cua OpenSSL (1..1 MiB): khoa AES, IV/nonce
NT_API int nt_rand_bytes(uint8_t* out, size_t n);

// Ghi private/public .pem/.der vao outDir (GHI DE neu da co). bits = 3072 | 4096
NT_API int nt_rsa_keygen(int bits, const char* outDir);

// RSA-OAEP(SHA-256) truc tiep tren buffer, label rong
NT_API int nt_rsa_oaep_encrypt(const char* pubPath, const uint8_t* pt, size_t ptLen,
                               uint8_t** out, size_t* outLen);
NT_API int nt_rsa_oaep_decrypt(const char* privPath, const uint8_t* ct, size_t ctLen,
                               uint8_t** out, size_t* outLen);

// Hybrid RSA-OAEP + AES-256-GCM (Task D). outPath phai chua ton tai
NT_API int nt_rsa_encrypt_file(const char* pubPath, const char* inPath, const char* outPath);
NT_API int nt_rsa_decrypt_file(const char* privPath, const char* inPath, const char* outPath);

// RSASVE KEM + HKDF + AES-256-GCM (Task E). outPath phai chua ton tai
NT_API int nt_rsa_kem_encrypt_file(const char* pubPath, const char* inPath, const char* outPath);
NT_API int nt_rsa_kem_decrypt_file(const char* privPath, const char* inPath, const char* outPath);

// Xoa trang (cleanse) roi giai phong buffer. len = outLen da nhan
NT_API void nt_rsa_free(uint8_t* p, size_t len);
NT_API void nt_bn_free(char* p);
#endif