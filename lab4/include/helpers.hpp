#pragma once

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

using namespace std;

#define G(x) (x).get()

// Kiem tra loi OpenSSL; that bai -> in loi va return false khoi ham goi
#define CHK(x)                                              \
    do {                                                    \
        if (!(x)) {                                         \
            cerr << "OpenSSL error: " #x << endl;           \
            ERR_print_errors_fp(stderr);                    \
            return false;                                   \
        }                                                   \
    } while (0)

// Ban cho ham tra ve ma thoat (int)
#define CHK_RC(x)                                           \
    do {                                                    \
        if (!(x)) {                                         \
            cerr << "OpenSSL error: " #x << endl;           \
            ERR_clear_error();                              \
            return ST_INTERNAL;                             \
        }                                                   \
    } while (0)

// ---------- Exit code (Lab 4, muc "CLI conventions") ----------
enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_FORMAT = 3, ST_CRYPTO = 4, ST_INTERNAL = 5 };

// ---------- Hang so dung chung ----------
constexpr size_t   MAX_OS2IP_BYTES = 1024;
constexpr size_t   MAX_DEC_DIGITS  = 10000;
constexpr size_t   MAX_KEY_FILE    = 1u << 20;     // 1 MiB
constexpr uint64_t MAX_CT_LEN      = 1ull << 30;   // 1 GiB
constexpr size_t   CHUNK           = 64 * 1024;
constexpr size_t   KEY_LEN = 32, NONCE_LEN = 12, TAG_LEN = 16, ID_LEN = 32;

// ---------- RAII ----------
using Bytes   = vector<unsigned char>;
using Key     = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bn      = unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Ctx     = unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using Bio     = unique_ptr<BIO, decltype(&BIO_free_all)>;
using PCtx    = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CCtx    = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using MdCtx   = unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EcGroup = unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)>;
using EcPoint = unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;
using Sig     = unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)>;

Bn      newBn(BIGNUM* p = nullptr);                 // p == nullptr -> BN_new()
Ctx     newCtx();
Key     newKey(EVP_PKEY* p = nullptr);
MdCtx   newMdCtx();
EcGroup newGroup(int nid);                          // EC_GROUP_new_by_curve_name
EcPoint newPoint(const EC_GROUP* g);
Sig     newSig();

// Xoa vung nho chua bi mat khi ra khoi scope
struct Wipe {
    Bytes& v;
    ~Wipe();
};

// ---------- Big-endian ----------
void putBE(Bytes& b, uint64_t v, int n);
uint64_t getBE(const unsigned char* p, int n);

// ---------- Hex ----------
string toHex(const unsigned char* d, size_t n);
string toHex(const Bytes& b);
bool fromHex(const string& s, Bytes& out, size_t maxBytes = MAX_OS2IP_BYTES);   

// ---------- BIGNUM <-> chuoi / bytes ----------
string parseDec(const BIGNUM* x);
string parseHex(const BIGNUM* x);                   
bool parseStr2Dec(const string& s, Bn& out);        

Bn   os2ip(const Bytes& m);                        
bool i2osp(const BIGNUM* x, size_t len, Bytes& m); 

// So sanh hang so thoi gian
bool ctEq(const Bytes& a, const Bytes& b);

// ---------- File ----------
bool readFile(const string& path, Bytes& b, size_t maxBytes = SIZE_MAX);
bool writeFile(const string& path, const Bytes& b);
bool fileExists(const string& p);
void removeFile(const string& p);

// Quyen 0600 (POSIX, bo qua loi tren Windows)
void setPrivatePerms(const string& path);

// ---------- Thuat toan khoa ----------
enum class Alg { Unknown, RSA, P256, P384, Secp256k1, X25519, Ed25519, Ed448 };

const char* algName(Alg a);                         // "RSA", "P-256", ...
// "rsa-2048|rsa-3072|rsa-4096|P-256|P-384|secp256k1|X25519|Ed25519|Ed448"; rsaBits chi duoc gan cho RSA
bool  algFromName(const string& s, Alg& a, int* rsaBits = nullptr);
Alg   keyAlg(EVP_PKEY* k);                          // Unknown neu khong thuoc danh sach
bool  isEcAlg(Alg a);                               // P-256, P-384, secp256k1
int   curveNid(Alg a);                              // NID cua EC_GROUP, 0 neu khong phai EC
int   securityBits(Alg a, int rsaBits = 0);

// EC: false neu khoa mang tham so tuong minh (explicit parameters)
bool isNamedCurve(EVP_PKEY* k);
// Cac kiem tra B-V1: thuat toan hop le, named curve, RSA >= 2048, public_check (+ private_check)
bool checkKey(EVP_PKEY* k, bool isPrivate);

// Sinh khoa: RSA can bits in {2048, 3072, 4096}; cac thuat toan khac bo qua bits
Key  genKey(Alg a, int bits = 3072);

bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem);   // PKCS#8 / SPKI; private -> 0600
Key  loadKey(const string& path, bool isPrivate);                            // PEM/DER chat che + checkKey
// Ghi 4 file private/public .pem/.der vao dir (tao thu muc neu thieu). Tra ve Status
int  writeKeyFiles(const string& dir, EVP_PKEY* key, bool force);

Bytes spkiDer(EVP_PKEY* key);                       // DER SubjectPublicKeyInfo (rong neu loi)
Bytes keyId(EVP_PKEY* key);                         // SHA-256(SPKI DER), 32 byte (rong neu loi)
string keyIdHex(EVP_PKEY* key);

// ---------- Hash, ngau nhien ----------
Bytes digest(const EVP_MD* md, const Bytes& data);                   // rong neu loi
bool  hashFile(const string& path, const EVP_MD* md, Bytes& out);   // streaming, chunk 64 KiB
Bytes randBytes(size_t n);                                           // CSPRNG cua OpenSSL; rong neu loi (n > 0)

// ---------- HKDF-SHA256 (RFC 5869) ----------
// okm phai duoc cap phat san do dai can lay (vd: Bytes okm(32)); salt rong = chuoi 0
bool hkdf(const Bytes& ikm, const Bytes& salt, const Bytes& info, Bytes& okm);

// ---------- AES-256-GCM streaming ----------
// Xu ly len byte tu `in` sang `out`, AAD = H.
// enc: tag ghi vao `tag`.  dec: tag doc tu `tag`; tag sai -> ST_CRYPTO.
int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
        istream& in, uint64_t len, ostream& out, unsigned char* tag);

// ---------- In ket qua ----------
void printTest(const string& name, bool ok);
void errorMsg(const char* msg);                    
void printHex(const Bytes& v);                     

struct TestCounter {
    int pass = 0, fail = 0;
    bool check(const string& name, bool ok);       
    void summary() const;
    bool allPassed() const { return fail == 0; }
};

// ---------- Doc input tuong tac ----------
int  readMode();                                   
bool readBN(const string& var, BIGNUM* out);
bool readInt(const char* msg, int& v);
bool readStr(const char* msg, string& s);