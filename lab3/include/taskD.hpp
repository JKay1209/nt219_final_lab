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

    // Helpers
    void showMenu();

    size_t modulusBytes(EVP_PKEY* k);

    // mode 1: writes private/public .pem/.der into the current directory
    bool genKeyFiles(int bits, const string& dir, bool quiet = false);

    // == RSA-OAEP (SHA-256, MGF1-SHA-256) ==
    // enc = true: encrypt with public key, false: decrypt with private key
    bool oaep(bool enc, EVP_PKEY* key, const Bytes& in, Bytes& out, const string& label = {});

    // CLI: PEM/DER keys, metadata and automatic OAEP or JSON envelope.
    int keygen(int bits, const string& pub, const string& priv);
    int processEnvelope(bool enc, const string& path, const string& input, const string& output,
                        const string& label, const string& format);

    // == AES-256-GCM (streaming) ==
    // Processes len bytes from `in` to `out`, AAD = H.
    // enc: the tag is written to `tag`.  dec: the tag is read from `tag`; a wrong tag gives ST_CRYPTO.
    int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
                istream& in, uint64_t len, ostream& out, unsigned char* tag);

    // == Encrypt ==
    // writes the package to partPath
    int encryptCore(const string& pubPath, const string& inPath, const string& partPath);

    int encryptFile(const string& pubPath, const string& inPath, const string& outPath);

    // == Decrypt ==
    int badFormat(const char* msg);

    // writes the plaintext to partPath
    int decryptCore(const string& privPath, const string& inPath, const string& partPath);

    int decryptFile(const string& privPath, const string& inPath, const string& outPath);

    void modeGenKey();
    void modeViewKey();
    void modeEncrypt();
    void modeDecrypt();
    void modeTamper();
    void runSelfTest();
}
