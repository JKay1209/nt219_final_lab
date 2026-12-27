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

#if defined(NT_BUILD_DLL)

// Task A/B: 1 = success, 0 = failure.
#define NT_MAX_XOF    (1u << 20)
#define NT_ALG_OK     1      
#define NT_ALG_XOF    2     
#define NT_ALG_LEGACY 4     

// Task A (A2) - exported by taskA.cpp, called from taskB_ctypes.py.

NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len,
                     unsigned char* out, size_t* outlen);
NT_API int nt_digest_file(const char* alg, const char* path,
                          unsigned char* out, size_t* outlen);
NT_API const char* nt_openssl_version(void);

// Task B - algorithm information and streaming.

NT_API int nt_list_algs(char* buf, size_t cap, size_t* need);
NT_API int nt_alg_flags(const char* alg);

// ---------- streaming context (opaque handle) ---------- 
struct nt_ctx;

NT_API nt_ctx* nt_ctx_new(const char* alg, size_t xofLen);           
NT_API int     nt_ctx_update(nt_ctx* ctx, const unsigned char* data, size_t len);

NT_API int     nt_ctx_final(nt_ctx* ctx, unsigned char* out, size_t* outlen);
NT_API nt_ctx* nt_ctx_copy(const nt_ctx* ctx);
NT_API size_t  nt_ctx_size(const nt_ctx* ctx);                      
NT_API void    nt_ctx_free(nt_ctx* ctx);                  

NT_API int nt_pki_gen_key(const char* outDir);
NT_API int nt_pki_gen_key_ex(const char* outDir, const char* algorithm);
NT_API int nt_pki_gen_csr_ex(const char* outDir, const char* domain, const char* algorithm);
NT_API int nt_pki_gen_csr(const char* outDir, const char* domain);
NT_API int nt_pki_verify_csr(const char* csrPemPath);

#endif

#if defined(NT_BUILD_EXE)
#include <map>
#include <string>

using namespace std;

struct Args {
    string cmd;
    map<string, string> kv;

    bool has(const string& key) const;
    string get(const string& key, const string& fallback = "") const;
    string need(const string& key) const;
};

Args parseArgs(int argc, char** argv);
void usage();
#endif
