// Task D (secure): L3SG signature container v1 and the sign / verify commands (used by Tasks D, E, F)
//
//   0  magic "L3SG" | 4 version 01 | 5 alg | 6 reserved 0000 | 8 key_id (32) | 40 sig_len (BE16) | 42 signature
//   TBS = "LAB03-SIG-v1" || 00 || bytes[4,40) of the container || SHA-512(file)      (113 bytes)

#pragma once

#include <string>

#include "helpers.hpp"

using namespace std;

namespace sigfile {
    struct Alg {
        unsigned char id;
        const char* name;
        const char* key;          // "RSA" (>= 2048 bits) or the canonical key name of keyAlg()
    };

    const Alg* byId(unsigned char id);                   // nullptr if unknown
    const Alg* byName(const string& name);
    bool keyMatches(const Alg& a, EVP_PKEY* k);          // key type (and curve) must match the algorithm

    struct Container {
        unsigned char alg = 0;
        Bytes keyId;
        Bytes sig;
    };

    // D-V1: magic, version, reserved, known alg, exact size. ST_OK or ST_FORMAT (reason in why)
    int parse(const Bytes& file, Container& c, string& why);
    Bytes serialize(unsigned char alg, const Bytes& keyId, const Bytes& sig);

    // TBS (113 bytes); fileDigest = SHA-512(file)
    bool buildTbs(unsigned char alg, const Bytes& keyId, const Bytes& fileDigest, Bytes& tbs);

    // ================= Commands (return the exit code) =================
    int cmdSign(const string& alg, const string& privPath, const string& inPath, const string& outPath,
                bool force);                                                              // D-F1

    // D-F2 (0 VALID, 4 INVALID). strict (E-F2, ECDSA only): reject a high-s (malleable) signature
    // instead of accepting it with a warning; ignored for algorithms without a notion of low-s.
    int cmdVerify(const string& pubPath, const string& inPath, const string& sigPath, bool strict = false);

    int runSelfTest();                                                                    // D-T1..D-T7
}