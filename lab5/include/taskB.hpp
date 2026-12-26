#pragma once

#include <cstddef>

struct nt_ctx;

namespace taskB {
    // Convert the Task A results to buffers owned by the caller.
    int digest(const char* alg, const unsigned char* msg, size_t len, unsigned char* out, size_t* outlen);
    int digestFile(const char* alg, const char* path, unsigned char* out, size_t* outlen);
    const char* opensslVersion();
    int listAlgs(char* buf, size_t cap, size_t* need);
    int algFlags(const char* alg);

    // Streaming API used by the Python Hash class.
    nt_ctx* newContext(const char* alg, size_t xofLen);
    int update(nt_ctx* ctx, const unsigned char* data, size_t len);
    int final(nt_ctx* ctx, unsigned char* out, size_t* outlen);
    nt_ctx* copy(const nt_ctx* ctx);
    size_t size(const nt_ctx* ctx);
    void freeContext(nt_ctx* ctx);
}
