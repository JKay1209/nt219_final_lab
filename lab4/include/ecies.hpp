// Task C (secure): ECDH self-test and ECIES file encryption
// LAB03-ECIES-HKDF-SHA256-AES256GCM-v1
//   mode 0x03 = P-256, mode 0x04 = X25519
//   package: "L3PK" 01 | mode | 0000 | elen(2) | eph_pub | nonce(12) | ct_len(8) | ciphertext | tag(16)
//   AAD = header (everything before the ciphertext)

#pragma once

#include <string>

#include "helpers.hpp"

using namespace std;

namespace ecies {
    // ================= ECDH =================
    int deriveShared(const string& privPath, const string& pubPath, Bytes& z, string& why);

    // CLI: writes Z to outPath (raw binary, or hex text).
    int cmdDerive(const string& privPath, const string& pubPath, const string& outPath, bool hexOut = false);

    // ================= Commands =================
    int cmdEcdhSelfTest(const string& curve);                                            // C-F1 (P-256, P-384, secp256k1)
    int cmdEncrypt(const string& pubPath, const string& inPath, const string& outPath, bool quiet = false);                                                         // C-F3
    int cmdDecrypt(const string& privPath, const string& inPath, const string& outPath, bool quiet = false);                                                         // C-F4

    int runSelfTest();                                                                  // C-T1..C-T9
}
