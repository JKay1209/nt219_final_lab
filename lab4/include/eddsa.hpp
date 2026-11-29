// Task F: EdDSA
//   secure      : Ed25519 / Ed448 through one-shot EVP_DigestSign / EVP_DigestVerify (NULL digest)
//   educational : Ed25519 by hand (RFC 8032) with BIGNUM. NOT constant-time: never use for real secrets.

#pragma once

#include <string>

#include "helpers.hpp"

using namespace std;

namespace eddsa {
    // ================= Secure (F-F1) =================
    bool signEvp(EVP_PKEY* priv, const Bytes& msg, Bytes& sig);          // Ed25519 or Ed448 key only
    bool verifyEvp(EVP_PKEY* pub, const Bytes& msg, const Bytes& sig);   // any error counts as invalid

    // ================= Educational Ed25519 (F-F2, F-V1) =================
    namespace edu {
        bool publicKey(const Bytes& seed, Bytes& pub);                   // 32 -> 32 bytes
        bool sign(const Bytes& seed, const Bytes& msg, Bytes& sig);      // 64 bytes R||S
        // rejects S >= L, y >= p and points that do not decode; why receives the reason
        bool verify(const Bytes& pub, const Bytes& msg, const Bytes& sig, string* why = nullptr);
    }

    // ================= Commands (return the exit code) =================
    int cmdEd25519Demo();                  // F-F2, F-T1
    int cmdSigBench(double seconds);       // F-F3, F-T6 (0 < seconds <= 60)
    int runSelfTest();                     // F-T1..F-T6
}
