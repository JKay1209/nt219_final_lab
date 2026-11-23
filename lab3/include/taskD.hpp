// Task D: hybrid file encryption  RSA-OAEP (SHA-256) key transport + AES-256-GCM
//
// Package format, version 1 (big-endian):
//   off 0        magic      4   "L2PK"
//   off 4        version    1   0x01
//   off 5        mode       1   0x01 = RSA-OAEP-SHA256 key transport
//   off 6        reserved   2   0x0000
//   off 8        klen       2   length of wrapped key (= modulus bytes k)
//   off 10       wrapped    klen
//   off 10+klen  nonce      12
//   off 22+klen  ct_len     8
//   off 30+klen  ciphertext ct_len
//   end-16       tag        16
// Header H = bytes [0, 30+klen) is the AAD of AES-GCM.

#pragma once

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>

#include "helpers.hpp"

using namespace std;

namespace taskD {
    static const unsigned char MAGIC[4] = {'L', '2', 'P', 'K'};
    static const uint64_t MAX_CT_LEN = 1ull << 30;     // 1 GiB
    static const size_t CHUNK = 64 * 1024;
    static const size_t KEY_LEN = 32, NONCE_LEN = 12, TAG_LEN = 16;

    // =============== Helpers ================
    void showMenu();

    size_t modulusBytes(EVP_PKEY* k);

    // mode 1: writes private/public .pem/.der into the current directory
    bool genKeyFiles(int bits, const string& dir);

    // ================= RSA-OAEP (SHA-256, MGF1-SHA-256) =================
    // enc = true: encrypt with public key, false: decrypt with private key
    bool oaep(bool enc, EVP_PKEY* key, const Bytes& in, Bytes& out);

    // ================= AES-256-GCM (streaming) =================
    // Processes len bytes from `in` to `out`, AAD = H.
    // enc: the tag is written to `tag`.  dec: the tag is read from `tag`; a wrong tag gives ST_CRYPTO.
    int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
                istream& in, uint64_t len, ostream& out, unsigned char* tag);

    // ================= Encrypt =================
    // writes the package to partPath
    int encryptCore(const string& pubPath, const string& inPath, const string& partPath);

    int encryptFile(const string& pubPath, const string& inPath, const string& outPath);

    // ================= Decrypt =================
    int badFormat(const char* msg);
    // writes the plaintext to partPath (it must not be used before the tag is verified)
    int decryptCore(const string& privPath, const string& inPath, const string& partPath);

    int decryptFile(const string& privPath, const string& inPath, const string& outPath);

    // ================== Modes ==============
    // mode 1
    void modeGenKey();

    // mode 2: view a public or a private key.
    // For a private key only public information is shown (private values are never printed).
    void modeViewKey();

    // mode 3
    void modeEncrypt();

    // mode 4
    void modeDecrypt();

    // mode 5: corrupt a package for the negative tests (D-T4 .. D-T8)
    void modeTamper();

    // ================= mode 6: self-test =================
    void runSelfTest();

    // dispatcher
    bool runMode(int mode);
}