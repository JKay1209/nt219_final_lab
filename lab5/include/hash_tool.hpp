#pragma once

#include <cstdint>
#include <istream>
#include <memory>
#include <string>
#include <vector>

#include "helpers.hpp"

using namespace std;

namespace hashtool {
    inline constexpr size_t MAX_XOF = 1u << 20;

    enum AlgFlag : int { ALG_OK = 1, ALG_XOF = 2, ALG_LEGACY = 4 };

    // ================= algorithm policy =================
    vector<string> listAlgs();                // allowed SHA-2 / SHA-3 / SHAKE names provided by OpenSSL (no legacy)
    bool isAllowed(const string& alg);        // exact allowlist (SHA-2, SHA-3, SHAKE, + MD5/SHA1 legacy)
    bool isLegacy(const string& alg);         // MD5, SHA1: only for the Task C attacks
    bool isXof(const string& alg);            // SHAKE128 / SHAKE256 (any spelling)
    int algFlags(const string& alg);          // 0 if not allowed, else a combination of AlgFlag

    // ================= streaming digest =================
    // init() once (fetches the algorithm), update() any number of times, final() once.
    class Hasher {
    public:
        Hasher();
        ~Hasher();
        Hasher(Hasher&&) noexcept;
        Hasher& operator=(Hasher&&) noexcept;
        Hasher(const Hasher&) = delete;
        Hasher& operator=(const Hasher&) = delete;

        // xofLen (1..MAX_XOF) is required for SHAKE, ignored for fixed-length digests
        bool init(const string& alg, size_t xofLen = 0);
        bool update(const void* data, size_t len);     // false after final() or on error
        bool final(Bytes& out);                        // one shot
        bool copyTo(Hasher& dst) const;                // independent clone (hashlib .copy())
        bool finalized() const;
        size_t digestSize() const;                     // bytes final() will produce (0 if not initialised)
        size_t blockSize() const;                      // input block / sponge rate in bytes (0 if not initialised)

    private:
        struct Impl;
        unique_ptr<Impl> p_;
    };

    // ================= one-call helpers (fixed digests ignore xofLen) =================
    bool digest(const string& alg, const unsigned char* m, size_t n, size_t xofLen, Bytes& out);
    bool digest(const string& alg, const Bytes& m, Bytes& out);                   // fixed-length digest of a buffer
    bool digestStream(const string& alg, istream& in, size_t xofLen, Bytes& out); // 64 KiB chunks
    bool digestFile(const string& alg, const string& path, size_t xofLen, Bytes& out);

    // first `bits` (1..64) bits of the digest as an integer (Task C: truncated SHA-256)
    bool digestBits(const string& alg, const unsigned char* m, size_t n, size_t bits, uint64_t& v);

    // HMAC (RFC 2104) over a fixed-length SHA-2 / SHA-3 digest; MD5/SHA1/SHAKE are refused
    bool hmac(const string& alg, const Bytes& key, const Bytes& msg, Bytes& out);

    string opensslVersion();
}