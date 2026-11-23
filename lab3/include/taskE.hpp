// RSA-based KEM (RSASVE) + HKDF-SHA256 + AES-256-GCM
//
// Profile LAB03-RSASVE-HKDF-SHA256-AES256GCM-v1 (a lab profile, NOT RFC 9690 RSA-KEM)
//   Encaps(pk) -> (Ckem, Z)            RSASVE, both k bytes
//   K = HKDF-SHA256(IKM = Z, salt = empty, L = 32,
//         info = label || 0x00 || keyID(32) || I2OSP(k,2) || Ckem)
//   keyID = SHA-256 of the recipient's SPKI DER
//
// Package, mode 0x02 (big-endian):
//   off 0        magic "L2PK" (4) | version 0x01 (1) | mode 0x02 (1) | reserved 0x0000 (2)
//   off 8        klen       2
//   off 10       kem_ct     klen
//   off 10+klen  key_id     32
//   off 42+klen  nonce      12
//   off 54+klen  ct_len     8
//   off 62+klen  ciphertext ct_len
//   end-16       tag        16
// Header H = bytes [0, 62+klen) is the AAD of AES-GCM.
#pragma once

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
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

namespace taskE {
    static const unsigned char MAGIC[4] = {'L', '2', 'P', 'K'};
    static const uint64_t MAX_CT_LEN = 1ull << 30;     // 1 GiB
    static const size_t CHUNK = 64 * 1024;
    static const size_t KEY_LEN = 32, NONCE_LEN = 12, TAG_LEN = 16, ID_LEN = 32;
    static const string LABEL = "LAB02-RSASVE-HKDF-SHA256-AES256GCM-v1";

    // =============== Helpers ================
    void showMenu();

    size_t modulusBytes(EVP_PKEY* k);

    // mode 1: writes private/public .pem/.der into the current directory
    bool genKeyFiles(int bits, const string& dir);

    // keyID = SHA-256 of the SPKI DER encoding (empty on failure)
    Bytes keyId(EVP_PKEY* key);

    // ================= KEM: RSASVE through EVP =================
    bool encapsulate(EVP_PKEY* pk, Bytes& ct, Bytes& Z);

    bool decapsulate(EVP_PKEY* sk, const Bytes& ct, Bytes& Z);

    // ================= KEM: educational version with BIGNUM (only for the interop test) =================
    Bn getBn(EVP_PKEY* k, const char* name);

    // I2OSP with fixed width k
    bool i2osp(const BIGNUM* x, size_t k, Bytes& out);

    // z random with 1 < z < n-1, Ckem = I2OSP(z^e mod n, k), Z = I2OSP(z, k)
    bool eduEncaps(EVP_PKEY* pk, Bytes& ct, Bytes& Z);

    // z = c^d mod n
    bool eduDecaps(EVP_PKEY* sk, const Bytes& ct, Bytes& Z);

    // kem_ct must have k bytes and 0 < c < n (checked before any HKDF)
    bool checkKemCt(EVP_PKEY* key, const Bytes& ct);

    // ================= HKDF-SHA256 =================
    bool hkdf(const Bytes& ikm, const Bytes& salt, const Bytes& info, Bytes& okm);

    // K = HKDF(Z, salt = empty, info = label || 0x00 || keyID || I2OSP(k,2) || Ckem, 32)
    bool deriveAesKey(const Bytes& Z, const Bytes& id, const Bytes& kemCt, Bytes& K, const string& label = LABEL);

    // ================= AES-256-GCM (streaming) =================
    // Processes len bytes from `in` to `out`, AAD = H.
    // enc: the tag is written to `tag`.  dec: the tag is read from `tag`; a wrong tag gives ST_CRYPTO.
    int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
                istream& in, uint64_t len, ostream& out, unsigned char* tag);

    // ================= KEM encrypt =================
    int encryptCore(const string& pubPath, const string& inPath, const string& partPath);

    int kemEncrypt(const string& pubPath, const string& inPath, const string& outPath);
    // ================= KEM decrypt =================
    int badFormat(const char* msg);

    // writes the plaintext to partPath (it must not be used before the tag is verified)
    int decryptCore(const string& privPath, const string& inPath, const string& partPath);

    int kemDecrypt(const string& privPath, const string& inPath, const string& outPath);

    // ================== Modes ==============
    // mode 1
    void modeGenKey();

    // mode 2
    void modeEncrypt();

    // mode 3
    void modeDecrypt();

    // ================= mode 4: self-test =================
    void runSelfTest();

    // dispatcher
    bool runMode(int mode);
}