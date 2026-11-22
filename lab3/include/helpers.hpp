#pragma once

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>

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

#define G(x) (x).get()   

Bn  newBn(BIGNUM* p = nullptr);  
Ctx newCtx();
Key newKey(EVP_PKEY* p = nullptr);

// ---------- exit code ----------
enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_FORMAT = 3, ST_CRYPTO = 4, ST_INTERNAL = 5 };

struct Wipe {           
    Bytes& v;
    ~Wipe();
};

// ---------- Số nguyên big-endian ----------
void putBE(Bytes& b, uint64_t v, int n);
uint64_t getBE(const unsigned char* p, int n);

// ---------- Hex ----------
string toHex(const unsigned char* d, size_t n);
string toHex(const Bytes& b);
bool fromHex(const string& s, Bytes& out, size_t maxBytes = 1024);   // "" = 0 byte

// ---------- BIGNUM -> chuỗi ----------
string parseDec(const BIGNUM* x);
string parseHex(const BIGNUM* x);
bool parseStr2Dec(const string& s, Bytes& out);
bool parseStr2Hex(const string& s, Bytes& out);

// ---------- File ----------
bool readFile(const string& path, Bytes& b);
bool writeFile(const string& path, const Bytes& b);
bool fileExists(const string& p);
void removeFile(const string& p);

// ------------- Key -------------
bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem);
Key loadKey(const string& path, bool isPrivate);

// ---------- Ngẫu nhiên (CSPRNG của OpenSSL) ----------
Bytes randBytes(size_t n);

// ---------- In kết quả ----------
void printTest(const string& name, bool ok);
void printResult(const BIGNUM* bn);
void errorMsg(const char* msg);
void printHex(const vector<unsigned char>& v);


// ---------- Read mode ------------
static int readMode();
static bool readBN(const string& var, BIGNUM* out);
static bool readInt(const char* msg, int& v);
static bool readStr(const char* msg, string& s);
