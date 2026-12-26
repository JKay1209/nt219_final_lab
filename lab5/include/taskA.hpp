#pragma once

#include "helpers.hpp"
#include <istream>

namespace taskA {
    // ================= one-call helpers (fixed digests ignore xofLen) =================
    bool digest(const string& alg, const unsigned char* m, size_t n, size_t xofLen, Bytes& out);
    bool digest(const string& alg, const Bytes& m, Bytes& out);                   // fixed-length digest of a buffer
    bool digestStream(const string& alg, istream& in, size_t xofLen, Bytes& out); // 64 KiB chunks
    bool digestFile(const string& alg, const string& path, size_t xofLen, Bytes& out);

    // Task A2: caller-owned output buffers for the C API.
    int digestBuffer(const char* alg, const unsigned char* msg, size_t len, unsigned char* out, size_t* outlen);
    int digestFileBuffer(const char* alg, const char* path, unsigned char* out, size_t* outlen);
    const char* opensslVersion();

    bool avalanche(const string& alg, size_t xofLen, const string& text,
                   Bytes& original, Bytes& changed, size_t& bits);
    bool benchmark(const string& alg, size_t xofLen, size_t runs, Stats& speed, Bytes& out);

    // Return a Status. An empty output path skips writing the binary digest.
    int hashInput(const string& alg, bool file, const string& input, size_t xofLen,
                  const string& output, Bytes& out);

    // The caller can display each result as it becomes available.
    int runKat(const string& path, size_t& passed, size_t& failed,
               void report(const string&, bool) = nullptr);

    struct BenchRow {
        string operation;
        string algorithm;
        uint64_t size;
        size_t runs;
        Stats latency;
        Stats throughput;
    };

    int fileBenchmark(size_t runs, bool quick, const string& output, string& error,
                      void report(const BenchRow&) = nullptr);
}
