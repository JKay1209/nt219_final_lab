#pragma once

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using namespace std;

#define G(x) (x).get()

// Check OpenSSL call; on failure print error and return false from the calling function
#define CHK(x)                                              \
    do {                                                    \
        if (!(x)) {                                         \
            cerr << "OpenSSL error: " #x << endl;           \
            ERR_print_errors_fp(stderr);                    \
            return false;                                   \
        }                                                   \
    } while (0)

// ---------- RAII ----------
using Bytes = vector<unsigned char>;
using Key   = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bn    = unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Ctx   = unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using Bio   = unique_ptr<BIO, decltype(&BIO_free_all)>;
using PCtx  = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CCtx  = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using MdCtx = unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using Grp   = unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)>;
using Pt    = unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;

Bn   newBn(BIGNUM* p = nullptr);
Ctx  newCtx();
Key  newKey(EVP_PKEY* p = nullptr);
Grp  newGrp(const string& curve);                 // "P-256" | "P-384" | "secp256k1" (null if unknown)
Pt   newPt(const EC_GROUP* g);

// ---------- exit code ----------
enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_FORMAT = 3, ST_CRYPTO = 4, ST_INTERNAL = 5 };

// Cleanses the referenced buffer when it goes out of scope
struct Wipe {
    Bytes& v;
    ~Wipe();
};

// ---------- Big-endian integers ----------
void putBE(Bytes& b, uint64_t v, int n);
uint64_t getBE(const unsigned char* p, int n);

// ---------- Hex ----------
string toHex(const unsigned char* d, size_t n);
string toHex(const Bytes& b);
bool fromHex(const string& s, Bytes& out, size_t maxBytes = 1024);   // "" = 0 byte

// ---------- BIGNUM <-> string / bytes ----------
string parseDec(const BIGNUM* x);                  // decimal
string parseHex(const BIGNUM* x);                  // "0x" + hex
bool parseStr2Dec(const string& s, Bn& out);       // strict non-negative decimal
bool parseStr2Hex(const string& s, Bn& out);       // strict hex (optional "0x"), non-negative
bool parseHex2Bytes(const string& s, Bytes& out);  // "-" = empty
Bn bytes2bn(const Bytes& b);                       // OS2IP
bool bn2bytes(const BIGNUM* x, size_t len, Bytes& out);   // I2OSP, fixed width, never truncates
bool randBn(const BIGNUM* limit, Bn& out);         // uniform in [0, limit), CSPRNG

// ---------- Compare ----------
bool ctEqual(const Bytes& a, const Bytes& b);      // constant-time for equal lengths

// ---------- File ----------
bool readFile(const string& path, Bytes& b, size_t maxBytes = static_cast<size_t>(-1));
bool writeFile(const string& path, const Bytes& b);
bool fileExists(const string& p);
void removeFile(const string& p);
void setPrivatePerms(const string& path);          // 0600 on POSIX, ignored elsewhere

// ---------- Hash ----------
Bytes digest(const EVP_MD* md, const unsigned char* d, size_t n);   // empty on failure
Bytes digest(const EVP_MD* md, const Bytes& b);
bool hashFile(const string& path, const EVP_MD* md, Bytes& out);    // streamed, 64 KiB chunks

// ---------- Key ----------
// Canonical name: "rsa-<bits>", "P-256", "P-384", "secp256k1", "X25519", "Ed25519", "Ed448"; "" if unsupported
string keyAlg(EVP_PKEY* key);

// Policy + validation: supported algorithm, named curve only (explicit parameters rejected),
// RSA >= 2048 bits, EVP_PKEY_public_check must succeed. Prints the reason on failure.
bool checkKey(EVP_PKEY* key);

// Generate a key: rsa-2048|rsa-3072|rsa-4096|P-256|P-384|secp256k1|X25519|Ed25519|Ed448
Key generateKey(const string& alg);

// Writes private.pem/.der (PKCS#8, 0600) and public.pem/.der (SPKI) into dir (created if missing)
bool saveKeyFiles(const string& dir, EVP_PKEY* key, bool quiet = false);

bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem);

// Strict loader: PEM label, no trailing data, no encrypted PKCS#8, then checkKey().
// onlyAlg (optional): "RSA" or "EC" restricts the key family; nullptr accepts every supported algorithm.
Key loadKey(const string& path, bool isPrivate, const char* onlyAlg = nullptr);

Bytes spkiDer(EVP_PKEY* key);                      // SubjectPublicKeyInfo DER (empty on failure)
Bytes keyIdBytes(EVP_PKEY* key);                   // SHA-256(SPKI DER), 32 bytes
string keyIdHex(EVP_PKEY* key);

// ---------- EC points (SEC 1) ----------
Bytes pointToBytes(const EC_GROUP* g, const EC_POINT* p, bool compressed);          // identity -> {0x00}
bool pointFromBytes(const EC_GROUP* g, const Bytes& in, Pt& out);                   // validates (on curve)

// ---------- Random (OpenSSL CSPRNG) ----------
Bytes randBytes(size_t n);

// ---------- Print ----------
void printTest(const string& name, bool ok);
void printResult(const BIGNUM* bn);
void errorMsg(const char* msg);
void printHex(const vector<unsigned char>& v);

// ---------- Read mode (interactive menus) ----------
int readMode();
bool readBN(const string& var, BIGNUM* out);
bool readInt(const char* msg, int& v);
bool readStr(const char* msg, string& s);