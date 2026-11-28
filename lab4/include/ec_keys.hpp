// Task B: elliptic-curve key pairs
//   algorithms: 
// rsa-2048 | rsa-3072 | rsa-4096 | P-256 | P-384 | secp256k1 | X25519 | Ed25519 | Ed448
//
// Generation, loading, PEM/DER writing and the named-curve / public-key.
// (generateKey, saveKeyFiles, loadKey, checkKey, keyIdHex).

#pragma once

#include <string>
#include <vector>

#include "helpers.hpp"

using namespace std;

namespace ec_keys {
    // ================= Helpers =================
    const vector<string>& algorithms();                 
    bool isAlgorithm(const string& name);

    // accepts aliases (prime256v1, secp256r1, p-256, ed25519...) -> canonical name, "" if unknown
    string canonical(const string& name);

    Bytes rawPublic(EVP_PKEY* k);                       // X25519 / Ed25519 / Ed448: 32 / 32 / 57 bytes
    Bytes ecPublic(EVP_PKEY* k, bool compressed);       // EC: SEC 1 point
    int securityBits(EVP_PKEY* k);

    // X25519 low-order inputs (top bit masked, reduced mod p, compared with the blocklist)
    bool isLowOrderX25519(const Bytes& u);

    // ================= Import (B-F4, B-V2) =================
    // Builds a public key from a raw point / raw bytes after validation.
    // status: ST_OK, ST_USAGE (unknown curve) or ST_FORMAT (length, off-curve, identity, low order)
    Key importPublic(const string& curve, const Bytes& raw, int& status, string& why);

    // ================= Commands (return the exit code) =================
    int cmdKeygen(const string& alg, const string& outDir, bool force);                 // B-F1
    int cmdKeyInfo(const string& pubPath);                                              // B-F2
    int cmdKeyCheck(const string& privPath, const string& pubPath);                     // B-F3
    int cmdPubImport(const string& curve, const string& pointHex, const string& out,
                     bool pem, bool force);                                             // B-F4

    int runSelfTest();                                                                  // B-T1..B-T7
}