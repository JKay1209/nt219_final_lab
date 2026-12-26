#include "taskB.hpp"
#include "taskA.hpp"
#include "hasher.hpp"

#include <cstring>
#include <memory>

using namespace std;

struct nt_ctx {
    hasher::Hasher h;
};

namespace taskB {
    // Keep the existing C++ interface for callers linked to the static core.
    int digest(const char* alg, const unsigned char* msg, size_t len, unsigned char* out, size_t* outlen) {
        return taskA::digestBuffer(alg, msg, len, out, outlen);
    }

    int digestFile(const char* alg, const char* path, unsigned char* out, size_t* outlen) {
        return taskA::digestFileBuffer(alg, path, out, outlen);
    }

    const char* opensslVersion() {
        return taskA::opensslVersion();
    }

    int listAlgs(char* buf, size_t cap, size_t* need) {
        if (!need)
            return 0;
        string s;
        for (const string& a : hasher::listAlgs()) {
            s += a;
            s += '\n';
        }
        *need = s.size() + 1;
        if (!buf || cap < *need)
            return 0;
        memcpy(buf, s.c_str(), *need);
        return 1;
    }

    int algFlags(const char* alg) {
        return alg ? hasher::algFlags(alg) : 0;
    }

    nt_ctx* newContext(const char* alg, size_t xofLen) {
        if (!alg)
            return nullptr;
        unique_ptr<nt_ctx> c(new nt_ctx);
        return c->h.init(alg, xofLen) ? c.release() : nullptr;
    }

    int update(nt_ctx* ctx, const unsigned char* data, size_t len) {
        return ctx && ctx->h.update(data, len) ? 1 : 0;
    }

    int final(nt_ctx* ctx, unsigned char* out, size_t* outlen) {
        if (!ctx || !out || !outlen || ctx->h.finalized())
            return 0;
        const size_t need = ctx->h.digestSize();
        if (need == 0 || *outlen < need)
            return 0;
        Bytes r;
        if (!ctx->h.final(r) || r.size() != need)
            return 0;
        memcpy(out, r.data(), need);
        *outlen = need;
        return 1;
    }

    nt_ctx* copy(const nt_ctx* ctx) {
        if (!ctx)
            return nullptr;
        unique_ptr<nt_ctx> c(new nt_ctx);
        return ctx->h.copyTo(c->h) ? c.release() : nullptr;
    }

    size_t size(const nt_ctx* ctx) { return ctx ? ctx->h.digestSize() : 0; }

    void freeContext(nt_ctx* ctx) { delete ctx; }
}
