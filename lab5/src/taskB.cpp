#include "taskB.hpp"
#include "hash_tool.hpp"

#include <cstring>
#include <memory>

using namespace std;
using namespace hashtool;

static_assert(NT_ALG_OK == ALG_OK && NT_ALG_XOF == ALG_XOF && NT_ALG_LEGACY == ALG_LEGACY, "flags");
static_assert(NT_MAX_XOF == MAX_XOF, "xof limit");

struct nt_ctx {
    Hasher h;
};

// copy a result into the caller's buffer
int deliver(bool ok, const Bytes& r, unsigned char* out, size_t* outlen) {
    if (!ok || r.empty()) return 0;
    memcpy(out, r.data(), r.size());
    *outlen = r.size();
    return 1;
}

NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len, unsigned char* out, size_t* outlen) {
    try {
        if (!alg || !out || !outlen || (!msg && len)) 
            return 0;
        Bytes r;
        return deliver(digest(alg, msg, len, *outlen, r), r, out, outlen);   // *outlen = SHAKE length (input)
    } 
    catch (...) { return 0; }
}

NT_API int nt_digest_file(const char* alg, const char* path, unsigned char* out, size_t* outlen) {
    try {
        if (!alg || !path || !out || !outlen) 
            return 0;
        Bytes r;
        return deliver(digestFile(alg, path, *outlen, r), r, out, outlen);
    } 
    catch (...) { return 0; }
}

NT_API const char* nt_openssl_version(void) {
    try {
        static const string v = opensslVersion();
        return v.c_str();
    } 
    catch (...) { return ""; }
}

NT_API int nt_list_algs(char* buf, size_t cap, size_t* need) {
    try {
        if (!need) 
            return 0;
        string s;
        for (const string& a : listAlgs()) { 
            s += a; 
            s += '\n'; 
        }
        *need = s.size() + 1;
        if (!buf || cap < *need) 
            return 0;
        memcpy(buf, s.c_str(), *need);
        return 1;
    } 
    catch (...) { return 0; }
}

NT_API int nt_alg_flags(const char* alg) {
    try { return alg ? algFlags(alg) : 0; }
    catch (...) { return 0; }
}

NT_API nt_ctx* nt_ctx_new(const char* alg, size_t xofLen) {
    try {
        if (!alg) 
            return nullptr;
        unique_ptr<nt_ctx> c(new nt_ctx);
        return c->h.init(alg, xofLen) ? c.release() : nullptr;
    } 
    catch (...) { return nullptr; }
}

NT_API int nt_ctx_update(nt_ctx* ctx, const unsigned char* data, size_t len) {
    try { return ctx && ctx->h.update(data, len) ? 1 : 0; }
    catch (...) { return 0; }
}

NT_API int nt_ctx_final(nt_ctx* ctx, unsigned char* out, size_t* outlen) {
    try {
        if (!ctx || !out || !outlen || ctx->h.finalized()) 
            return 0;
        const size_t need = ctx->h.digestSize();
        if (need == 0 || *outlen < need) 
            return 0;            
        Bytes r;
        if (!ctx->h.final(r) || r.size() != need) 
            return 0;
        return deliver(true, r, out, outlen);
    } 
    catch (...) { return 0; }
}

NT_API nt_ctx* nt_ctx_copy(const nt_ctx* ctx) {
    try {
        if (!ctx) 
            return nullptr;
        unique_ptr<nt_ctx> c(new nt_ctx);
        return ctx->h.copyTo(c->h) ? c.release() : nullptr;
    } 
    catch (...) { return nullptr; }
}

NT_API size_t nt_ctx_size(const nt_ctx* ctx) { return ctx ? ctx->h.digestSize() : 0; }

NT_API void nt_ctx_free(nt_ctx* ctx) { delete ctx; }
