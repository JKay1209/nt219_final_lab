// Task C (educational): X25519 Montgomery ladder, RFC 7748
// Hand-written with BIGNUM. NOT constant-time: never use for real secrets.

#pragma once

#include "helpers.hpp"

using namespace std;

namespace x25519_edu {
    // RFC 7748 X25519(k, u): k and u are 32-byte little-endian strings; k is clamped inside.
    // An all-zero result (low-order u) is returned as is: the caller must reject it.
    bool scalarMult(const Bytes& k, const Bytes& u, Bytes& out);

    // X25519(k, 9)
    bool publicKey(const Bytes& k, Bytes& out);

    // C-F2 / C-T2: RFC 7748 vectors + cross-check with EVP_PKEY_derive. Returns the exit code.
    int runSelfTest();
}
