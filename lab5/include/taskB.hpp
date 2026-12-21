#pragma once

#if defined(_WIN32)
    #if defined(NT_BUILD_DLL)
        #define NT_API extern "C" __declspec(dllexport)
    #elif defined(NT_BUILD_EXE)
        #define NT_API extern "C" 
    #else
        #define NT_API extern "C" __declspec(dllimport)
    #endif
#else
    #if defined(NT_BUILD_DLL)
        #define NT_API extern "C" __attribute__((visibility("default")))
    #else
        #define NT_API extern "C" 
    #endif
#endif

#include <stddef.h>
#include "hasher.hpp"

#define NT_MAX_XOF    (1u << 20)
#define NT_ALG_OK     1      /* allowed algorithm */
#define NT_ALG_XOF    2      /* SHAKE: output length chosen by the caller */
#define NT_ALG_LEGACY 4      /* MD5 / SHA1: broken, for the Task C attacks only */

/* ---------- one-shot ----------
   Fixed-length digest: out >= 64 bytes, *outlen is set to the digest size (input ignored).
   SHAKE: *outlen = requested length (1..NT_MAX_XOF) on input, out must hold it.
   Return 1 ok, 0 error. */
NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len,
                     unsigned char* out, size_t* outlen);
NT_API int nt_digest_file(const char* alg, const char* path,
                          unsigned char* out, size_t* outlen);
NT_API const char* nt_openssl_version(void);

/* ---------- algorithm information ----------
   nt_list_algs: names separated by '\n', NUL-terminated. *need = bytes required (always set).
   Returns 1 if buf (capacity cap) received the list, 0 if buf is NULL / too small / error.
   nt_alg_flags: 0 if the name is not allowed, else a combination of NT_ALG_*. */
NT_API int nt_list_algs(char* buf, size_t cap, size_t* need);
NT_API int nt_alg_flags(const char* alg);

/* ---------- streaming context (opaque handle) ---------- */
typedef struct nt_ctx nt_ctx;

NT_API nt_ctx* nt_ctx_new(const char* alg, size_t xofLen);           /* NULL on error */
NT_API int     nt_ctx_update(nt_ctx* ctx, const unsigned char* data, size_t len);
/* *outlen: IN capacity, OUT written. Too small -> 0 and the context is NOT consumed. */
NT_API int     nt_ctx_final(nt_ctx* ctx, unsigned char* out, size_t* outlen);
NT_API nt_ctx* nt_ctx_copy(const nt_ctx* ctx);
NT_API size_t  nt_ctx_size(const nt_ctx* ctx);                       /* bytes final() will write */
NT_API void    nt_ctx_free(nt_ctx* ctx);                             /* NULL is allowed */