#pragma once

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>

#include "helpers.hpp"

using namespace std;

static const size_t MAX_OS2IP_BYTES = 1024;  
static const size_t MAX_DEC_DIGITS  = 10000;

// =============== Helpers ================
static void showMenu();

static void banner();

// =============== OS2IP / I2OSP (RFC 8017) ================
Bn os2ip(const Bytes& m);

// big-endian, fixed width len. Never truncates: false if x >= 256^len
bool i2osp(const BIGNUM* x, size_t len, Bytes& m);

// =============== Educational RSA  ================
struct EduKey {
    Bn n = newBn(), e = newBn(), d = newBn();
    size_t k = 0;   // byte length of n
};

static bool coprime(const BIGNUM* e, const BIGNUM* x, BN_CTX* ctx);

// 512 <= bits <= 1024, e = 65537, d = e^-1 mod lambda(n)
bool eduKeyGen(int bits, EduKey& Key);

// c = m^e mod n, only for 0 <= m < n
bool rawEncrypt(const BIGNUM* m, const EduKey& Key, BN_CTX* ctx, Bn& c);

// m = c^d mod n
bool rawDecrypt(const BIGNUM* c, const EduKey& Key, BN_CTX* ctx, Bn& m);

// ================= Experiments =================
// (i) round trip for every vector: X -> m -> c -> m' -> X'
static bool expRoundTrip(const EduKey& Key, BN_CTX* ctx);

// (ii) range: OS2IP(X) >= n must be rejected before exponentiation
static bool expRange(const EduKey& Key, BN_CTX* ctx);

// (iii) determinism: same message, same ciphertext
static bool expDeterminism(const EduKey& Key, BN_CTX* ctx);
// (iv) malleability: c1*c2 mod n decrypts to m1*m2 mod n; forged without d
static bool malleability(const EduKey& Key, BN_CTX* ctx, unsigned long a, unsigned long b, const char* name);

static bool expMalleability(const EduKey& Key, BN_CTX* ctx);

static bool runExperiments(const EduKey& Key);

// ================= Key loading (PEM/DER, same rules as Task B) =================
Key loadKey(const string& path, bool isPrivate);

Key genKey(int bits);

// ================= RSA-OAEP (SHA-256, MGF1-SHA-256, empty label) =================
static bool oaepSetup(EVP_PKEY_CTX* c);

// returns false on any failure (error queue is cleared, nothing leaks)
bool oaepEncrypt(EVP_PKEY* pk, const Bytes& m, Bytes& out);

bool oaepDecrypt(EVP_PKEY* sk, const Bytes& ct, Bytes& out);

static bool oaepDemo(EVP_PKEY* pk, EVP_PKEY* sk);

// ================== runMode ==============
// mode 1: OS2IP
static void modeOs2ip();

// mode 2: I2OSP
static void modeI2osp();

// mode 3: C-T1..C-T7
static void modeTable();

// mode 4: worked key n = 3233, e = 17, d = 2753
static bool modeWorked();

// mode 5: raw-rsa (C-T10)
static void modeRawRsa();

// mode 6: oaep-demo (C-T11)
static void modeOaep();

// dispatcher
static bool runMode(int mode);