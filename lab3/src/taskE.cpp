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

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;
using Key   = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bio   = unique_ptr<BIO, decltype(&BIO_free_all)>;
using PCtx  = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CCtx  = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Bn    = unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Ctx   = unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;

#define G(x) (x).get()

// exit codes of the lab handout
enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_FORMAT = 3, ST_CRYPTO = 4, ST_INTERNAL = 5 };

static const unsigned char MAGIC[4] = {'L', '2', 'P', 'K'};
static const uint64_t MAX_CT_LEN = 1ull << 30;     // 1 GiB
static const size_t CHUNK = 64 * 1024;
static const size_t KEY_LEN = 32, NONCE_LEN = 12, TAG_LEN = 16, ID_LEN = 32;
static const string LABEL = "LAB02-RSASVE-HKDF-SHA256-AES256GCM-v1";

// =============== Helpers ================
static void showMenu() {
    cout << "\n================================================\n"
         << "Select mode (1-4):\n"
         << " 1: Generate RSA key files (PEM & DER)\n"
         << " 2: KEM encrypt file (RSASVE + HKDF + AES-256-GCM)\n"
         << " 3: KEM decrypt file\n"
         << " 4: Self-test (E-T1 .. E-T9)\n"
         << " 0: Exit\n"
         << "===============================================\n\n"
         << "Mode: ";
}

static int readMode() {
    int mode;
    if (!(cin >> mode)) {
        if (cin.eof())
            return 0;
        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
        return -1;
    }
    return mode;
}

static bool readInt(const char* msg, int& v) {
    cout << msg;
    if (cin >> v) return true;
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    cout << "Invalid number!\n";
    return false;
}

static bool readStr(const char* msg, string& s) {
    cout << msg;
    return static_cast<bool>(cin >> s);
}

// erase buffer when leaving scope
struct Wipe {
    Bytes& v;
    ~Wipe() {
        if (!v.empty())
            OPENSSL_cleanse(v.data(), v.size());
    }
};

// big-endian integer of n bytes
static void put(Bytes& b, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i)
        b.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

static uint64_t get(const unsigned char* p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v = (v << 8) | p[i];
    return v;
}

static string toHex(const unsigned char* d, size_t n) {
    static const char* h = "0123456789abcdef";
    string s;
    for (size_t i = 0; i < n; ++i) {
        s += h[d[i] >> 4];
        s += h[d[i] & 15];
    }
    return s;
}

static bool readFile(const string& path, Bytes& b) {
    ifstream f(path, ios::binary);
    if (!f)
        return false;
    b.assign((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    return true;
}

static bool writeFile(const string& path, const Bytes& b) {
    ofstream f(path, ios::binary | ios::trunc);
    if (!f)
        return false;
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<streamsize>(b.size()));
    return static_cast<bool>(f);
}

static bool fileExists(const string& p) {
    error_code ec;
    return filesystem::exists(p, ec);
}

static void removeFile(const string& p) {
    error_code ec;
    filesystem::remove(p, ec);
}

static Bytes randBytes(size_t n) {
    Bytes b(n);
    if (n > 0 && RAND_bytes(b.data(), static_cast<int>(n)) != 1)
        b.clear();
    return b;
}

// ============== Keys ===================
static bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem) {
    Bio bio(BIO_new_file(path.c_str(), "wb"), BIO_free_all);
    if (!bio) {
        cerr << "Cannot save file: " << path << endl;
        return false;
    }
    int ok;
    if (isPrivate)
        ok = pem ? PEM_write_bio_PKCS8PrivateKey(G(bio), key, nullptr, nullptr, 0, nullptr, nullptr)
                 : i2d_PKCS8PrivateKey_bio(G(bio), key, nullptr, nullptr, 0, nullptr, nullptr);
    else
        ok = pem ? PEM_write_bio_PUBKEY(G(bio), key) : i2d_PUBKEY_bio(G(bio), key);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        return false;
    }
    return true;
}

static int noPassword(char*, int, int, void*) { return 0; }   // never ask for a password

// load RSA key (PEM or DER, auto detected); public = SPKI, private = PKCS#8
static Key loadKey(const string& path, bool isPrivate) {
    Key key(nullptr, EVP_PKEY_free);
    Bytes raw;
    if (!readFile(path, raw) || raw.empty() || raw.size() > (1u << 20)) {
        cerr << "Cannot read key file (missing, empty or too big): " << path << endl;
        return key;
    }
    Wipe w{raw};

    EVP_PKEY* k = nullptr;
    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
        if (bio)
            k = isPrivate ? PEM_read_bio_PrivateKey(G(bio), nullptr, noPassword, nullptr)
                          : PEM_read_bio_PUBKEY(G(bio), nullptr, nullptr, nullptr);
    } else {
        const unsigned char* p = raw.data();
        if (isPrivate) {
            PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(raw.size()));
            if (info) {
                k = EVP_PKCS82PKEY(info);
                PKCS8_PRIV_KEY_INFO_free(info);
            }
        } else {
            k = d2i_PUBKEY(nullptr, &p, static_cast<long>(raw.size()));
        }
        if (k && p != raw.data() + raw.size()) {       // data after the DER object
            EVP_PKEY_free(k);
            k = nullptr;
        }
    }
    if (!k) {
        cerr << "Cannot parse key\n";
        ERR_clear_error();
        return key;
    }
    key.reset(k);

    if (!EVP_PKEY_is_a(G(key), "RSA")) {
        cerr << "This is NOT an RSA key\n";
        key.reset();
    } else if (EVP_PKEY_get_bits(G(key)) < 2048) {
        cerr << "Key must be at least 2048 bits\n";
        key.reset();
    }
    return key;
}

static size_t modulusBytes(EVP_PKEY* k) {
    return static_cast<size_t>(EVP_PKEY_get_bits(k) + 7) / 8;
}

// mode 1: writes private/public .pem/.der into the current directory
static bool genKeyFiles(int bits, const string& dir) {
    if (bits != 2048 && bits != 3072 && bits != 4096) {
        cerr << "Bits must be 2048, 3072 or 4096\n";
        return false;
    }

    // dir empty -> current directory; the directory is created if it does not exist
    error_code ec;
    filesystem::path base = dir.empty() ? filesystem::current_path(ec) : filesystem::path(dir);
    filesystem::create_directories(base, ec);
    if (ec) {
        cerr << "Cannot create directory: " << base.string() << endl;
        return false;
    }
    base = filesystem::absolute(base, ec);

    Key key(EVP_RSA_gen(static_cast<unsigned int>(bits)), EVP_PKEY_free);
    if (!key) {
        ERR_print_errors_fp(stderr);
        return false;
    }

    string priPem = (base / "private.pem").string();
    string priDer = (base / "private.der").string();
    string pubPem = (base / "public.pem").string();
    string pubDer = (base / "public.der").string();

    bool ok = saveKey(priPem, G(key), true, true) && saveKey(priDer, G(key), true, false) &&
              saveKey(pubPem, G(key), false, true) && saveKey(pubDer, G(key), false, false);

    // private key files: owner read/write only (POSIX)
    for (const string& f : {priPem, priDer})
        filesystem::permissions(f, filesystem::perms::owner_read | filesystem::perms::owner_write,
                                filesystem::perm_options::replace, ec);
    if (ok) {
        cout << "-- Saved in: " << base.string() << " --\n";
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            cout << "   " << (base / f).string() << "\n";
    }
    return ok;
}

// keyID = SHA-256 of the SPKI DER encoding (empty on failure)
static Bytes keyId(EVP_PKEY* key) {
    int len = i2d_PUBKEY(key, nullptr);
    if (len <= 0)
        return Bytes();
    Bytes der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    i2d_PUBKEY(key, &p);
    Bytes md(EVP_MAX_MD_SIZE);
    unsigned int mdLen = 0;
    if (!EVP_Digest(der.data(), der.size(), md.data(), &mdLen, EVP_sha256(), nullptr))
        return Bytes();
    md.resize(mdLen);
    return md;
}

// ================= KEM: RSASVE through EVP =================
static bool encapsulate(EVP_PKEY* pk, Bytes& ct, Bytes& Z) {
    ct.clear();
    Z.clear();
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, pk, nullptr), EVP_PKEY_CTX_free);
    size_t ctLen = 0, zLen = 0;
    if (!c || EVP_PKEY_encapsulate_init(G(c), nullptr) <= 0 || EVP_PKEY_CTX_set_kem_op(G(c), "RSASVE") <= 0 ||
        EVP_PKEY_encapsulate(G(c), nullptr, &ctLen, nullptr, &zLen) <= 0) {      // lengths first
        ERR_clear_error();
        return false;
    }
    ct.assign(ctLen, 0);
    Z.assign(zLen, 0);
    if (EVP_PKEY_encapsulate(G(c), ct.data(), &ctLen, Z.data(), &zLen) <= 0) {
        ERR_clear_error();
        ct.clear();
        OPENSSL_cleanse(Z.data(), Z.size());
        Z.clear();
        return false;
    }
    ct.resize(ctLen);
    Z.resize(zLen);
    return true;
}

static bool decapsulate(EVP_PKEY* sk, const Bytes& ct, Bytes& Z) {
    Z.clear();
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, sk, nullptr), EVP_PKEY_CTX_free);
    size_t zLen = 0;
    if (!c || EVP_PKEY_decapsulate_init(G(c), nullptr) <= 0 || EVP_PKEY_CTX_set_kem_op(G(c), "RSASVE") <= 0 ||
        EVP_PKEY_decapsulate(G(c), nullptr, &zLen, ct.data(), ct.size()) <= 0) {
        ERR_clear_error();
        return false;
    }
    Z.assign(zLen, 0);
    if (EVP_PKEY_decapsulate(G(c), Z.data(), &zLen, ct.data(), ct.size()) <= 0) {
        OPENSSL_cleanse(Z.data(), Z.size());
        Z.clear();
        ERR_clear_error();
        return false;
    }
    Z.resize(zLen);
    return true;
}

// ================= KEM: educational version with BIGNUM (only for the interop test) =================
static Bn getBn(EVP_PKEY* k, const char* name) {
    BIGNUM* raw = nullptr;
    if (EVP_PKEY_get_bn_param(k, name, &raw) != 1) {
        ERR_clear_error();
        return Bn(nullptr, BN_clear_free);
    }
    return Bn(raw, BN_clear_free);
}

// I2OSP with fixed width k
static bool i2osp(const BIGNUM* x, size_t k, Bytes& out) {
    out.assign(k, 0);
    return BN_bn2binpad(x, out.data(), static_cast<int>(k)) == static_cast<int>(k);
}

// z random with 1 < z < n-1, Ckem = I2OSP(z^e mod n, k), Z = I2OSP(z, k)
static bool eduEncaps(EVP_PKEY* pk, Bytes& ct, Bytes& Z) {
    Bn n = getBn(pk, OSSL_PKEY_PARAM_RSA_N), e = getBn(pk, OSSL_PKEY_PARAM_RSA_E);
    Bn z(BN_new(), BN_clear_free), c(BN_new(), BN_clear_free), lim(BN_new(), BN_clear_free);
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    if (!n || !e || !z || !c || !lim || !ctx)
        return false;
    const size_t k = static_cast<size_t>(BN_num_bytes(G(n)));
    if (!BN_copy(G(lim), G(n)) || !BN_sub_word(G(lim), 3) || !BN_rand_range(G(z), G(lim)) ||
        !BN_add_word(G(z), 2) || !BN_mod_exp(G(c), G(z), G(e), G(n), G(ctx)))
        return false;
    return i2osp(G(c), k, ct) && i2osp(G(z), k, Z);
}

// z = c^d mod n
static bool eduDecaps(EVP_PKEY* sk, const Bytes& ct, Bytes& Z) {
    Bn n = getBn(sk, OSSL_PKEY_PARAM_RSA_N), d = getBn(sk, OSSL_PKEY_PARAM_RSA_D);
    Bn c(BN_bin2bn(ct.data(), static_cast<int>(ct.size()), nullptr), BN_clear_free);
    Bn z(BN_new(), BN_clear_free);
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    if (!n || !d || !c || !z || !ctx || !BN_mod_exp(G(z), G(c), G(d), G(n), G(ctx)))
        return false;
    return i2osp(G(z), static_cast<size_t>(BN_num_bytes(G(n))), Z);
}

// kem_ct must have k bytes and 0 < c < n (checked before any HKDF)
static bool checkKemCt(EVP_PKEY* key, const Bytes& ct) {
    Bn n = getBn(key, OSSL_PKEY_PARAM_RSA_N);
    if (!n || ct.size() != modulusBytes(key))
        return false;
    Bn c(BN_bin2bn(ct.data(), static_cast<int>(ct.size()), nullptr), BN_clear_free);
    return c && !BN_is_zero(G(c)) && BN_cmp(G(c), G(n)) < 0;
}

// ================= HKDF-SHA256 =================
static bool hkdf(const Bytes& ikm, const Bytes& salt, const Bytes& info, Bytes& okm) {
    unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> c(kdf ? EVP_KDF_CTX_new(G(kdf)) : nullptr, EVP_KDF_CTX_free);
    if (!c)
        return false;
    char digest[] = "SHA256";
    OSSL_PARAM params[5];
    int i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(ikm.data()), ikm.size());
    if (!salt.empty())                          // empty salt: HKDF uses a string of zero bytes
        params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(salt.data()), salt.size());
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<unsigned char*>(info.data()), info.size());
    params[i] = OSSL_PARAM_construct_end();
    bool ok = EVP_KDF_derive(G(c), okm.data(), okm.size(), params) == 1;
    ERR_clear_error();
    return ok;
}

// K = HKDF(Z, salt = empty, info = label || 0x00 || keyID || I2OSP(k,2) || Ckem, 32)
static bool deriveAesKey(const Bytes& Z, const Bytes& id, const Bytes& kemCt, Bytes& K, const string& label = LABEL) {
    Bytes info(label.begin(), label.end());
    info.push_back(0x00);
    info.insert(info.end(), id.begin(), id.end());
    put(info, kemCt.size(), 2);
    info.insert(info.end(), kemCt.begin(), kemCt.end());
    K.assign(KEY_LEN, 0);
    return hkdf(Z, Bytes(), info, K);
}

// ================= AES-256-GCM (streaming) =================
// Processes len bytes from `in` to `out`, AAD = H.
// enc: the tag is written to `tag`.  dec: the tag is read from `tag`; a wrong tag gives ST_CRYPTO.
static int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
               istream& in, uint64_t len, ostream& out, unsigned char* tag) {
    CCtx c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    if (!c || EVP_CipherInit_ex2(G(c), EVP_aes_256_gcm(), K.data(), nonce, enc ? 1 : 0, nullptr) != 1 ||
        EVP_CipherUpdate(G(c), nullptr, &n, H.data(), static_cast<int>(H.size())) != 1) {     // AAD
        ERR_clear_error();
        return ST_INTERNAL;
    }

    Bytes ibuf(CHUNK), obuf(CHUNK + 16);
    Wipe w1{ibuf}, w2{obuf};
    for (uint64_t done = 0; done < len;) {
        size_t want = static_cast<size_t>(min<uint64_t>(CHUNK, len - done));
        in.read(reinterpret_cast<char*>(ibuf.data()), static_cast<streamsize>(want));
        if (static_cast<size_t>(in.gcount()) != want)
            return ST_IO;
        if (EVP_CipherUpdate(G(c), obuf.data(), &n, ibuf.data(), static_cast<int>(want)) != 1) {
            ERR_clear_error();
            return ST_INTERNAL;
        }
        out.write(reinterpret_cast<const char*>(obuf.data()), n);
        done += want;
    }

    if (!enc && EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(TAG_LEN), tag) != 1)
        return ST_INTERNAL;
    if (EVP_CipherFinal_ex(G(c), obuf.data(), &n) != 1) {          // for decryption this checks the tag
        ERR_clear_error();
        return enc ? ST_INTERNAL : ST_CRYPTO;
    }
    if (enc && EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_LEN), tag) != 1)
        return ST_INTERNAL;
    return ST_OK;
}

// ================= KEM encrypt =================
static int encryptCore(const string& pubPath, const string& inPath, const string& partPath) {
    Key pk = loadKey(pubPath, false);
    if (!pk)
        return ST_FORMAT;
    const size_t k = modulusBytes(G(pk));

    error_code ec;
    uint64_t size = filesystem::file_size(inPath, ec);
    ifstream in(inPath, ios::binary);
    if (ec || !in) {
        cerr << "Cannot read input file\n";
        return ST_IO;
    }
    if (size > MAX_CT_LEN) {
        cerr << "Input too large (limit " << MAX_CT_LEN << " bytes)\n";
        return ST_USAGE;
    }

    // encapsulate, then derive the AES key (Z itself is never used as a key)
    Bytes ct, Z, K;
    Wipe wz{Z}, wk{K};
    Bytes id = keyId(G(pk)), N = randBytes(NONCE_LEN);
    if (id.size() != ID_LEN || N.empty() || !encapsulate(G(pk), ct, Z) || ct.size() != k ||
        !deriveAesKey(Z, id, ct, K))
        return ST_INTERNAL;

    // header H = everything before the ciphertext
    Bytes H(MAGIC, MAGIC + 4);
    H.push_back(0x01);                         // version
    H.push_back(0x02);                         // mode: KEM
    put(H, 0, 2);                              // reserved
    put(H, k, 2);                              // klen
    H.insert(H.end(), ct.begin(), ct.end());
    H.insert(H.end(), id.begin(), id.end());
    H.insert(H.end(), N.begin(), N.end());
    put(H, size, 8);                           // ct_len

    ofstream out(partPath, ios::binary | ios::trunc);
    if (!out) {
        cerr << "Cannot write output file\n";
        return ST_IO;
    }
    out.write(reinterpret_cast<const char*>(H.data()), static_cast<streamsize>(H.size()));

    unsigned char tag[TAG_LEN];
    int rc = gcm(true, K, N.data(), H, in, size, out, tag);
    if (rc != ST_OK)
        return rc;
    out.write(reinterpret_cast<const char*>(tag), TAG_LEN);
    out.flush();
    return out ? ST_OK : ST_IO;
}

static int kemEncrypt(const string& pubPath, const string& inPath, const string& outPath) {
    if (!fileExists(inPath) || !fileExists(pubPath)) {
        cerr << "Input file or key file not found\n";
        return ST_IO;
    }
    if (fileExists(outPath)) {
        cerr << "Output already exists: " << outPath << endl;
        return ST_IO;
    }
    string part = outPath + ".part";
    int rc = encryptCore(pubPath, inPath, part);
    if (rc == ST_OK) {
        error_code ec;
        filesystem::rename(part, outPath, ec);
        if (ec) {
            cerr << "Cannot create output file\n";
            rc = ST_IO;
        }
    }
    if (rc != ST_OK)
        removeFile(part);
    return rc;
}

// ================= KEM decrypt =================
static int badFormat(const char* msg) {
    cerr << "Format error: " << msg << endl;
    return ST_FORMAT;
}

// writes the plaintext to partPath (it must not be used before the tag is verified)
static int decryptCore(const string& privPath, const string& inPath, const string& partPath) {
    Key sk = loadKey(privPath, true);
    if (!sk)
        return ST_FORMAT;
    const size_t k = modulusBytes(G(sk));

    error_code ec;
    uint64_t fsize = filesystem::file_size(inPath, ec);
    ifstream in(inPath, ios::binary);
    if (ec || !in)
        return ST_IO;

    // header checks, in order, before any crypto
    if (fsize < 10 + ID_LEN + NONCE_LEN + 8 + TAG_LEN)
        return badFormat("file too small");
    unsigned char h[10];
    if (!in.read(reinterpret_cast<char*>(h), sizeof h))
        return ST_IO;
    if (memcmp(h, MAGIC, 4) != 0)
        return badFormat("bad magic");
    if (h[4] != 0x01)
        return badFormat("unsupported version");
    if (h[5] != 0x02)
        return badFormat("unsupported mode");
    if (h[6] != 0 || h[7] != 0)
        return badFormat("reserved bytes not zero");
    const size_t klen = static_cast<size_t>(get(h + 8, 2));
    if (klen != k)
        return badFormat("klen does not match the private key size");
    if (fsize < 62 + klen + TAG_LEN)             // lengths are checked before allocating
        return badFormat("package truncated");

    Bytes H(62 + klen);
    memcpy(H.data(), h, sizeof h);
    if (!in.read(reinterpret_cast<char*>(H.data() + 10), static_cast<streamsize>(H.size() - 10)))
        return ST_IO;
    const uint64_t ctLen = get(H.data() + 54 + klen, 8);
    if (ctLen > MAX_CT_LEN || fsize != 62 + klen + ctLen + TAG_LEN)
        return badFormat("package truncated or oversized");

    unsigned char tag[TAG_LEN];
    in.seekg(static_cast<streamoff>(fsize - TAG_LEN));
    if (!in.read(reinterpret_cast<char*>(tag), TAG_LEN))
        return ST_IO;
    in.seekg(static_cast<streamoff>(H.size()));

    Bytes ct(H.begin() + 10, H.begin() + 10 + static_cast<long>(klen));
    Bytes id(H.begin() + 10 + static_cast<long>(klen), H.begin() + 42 + static_cast<long>(klen));
    if (!checkKemCt(G(sk), ct))                  // wrong length, 0 or >= n: rejected before HKDF
        return badFormat("invalid kem_ct");
    if (id != keyId(G(sk)))                      // package is for another key
        return ST_CRYPTO;

    // decapsulation does not detect a modified kem_ct: it just gives another Z. AES-GCM detects it.
    Bytes Z, K;
    Wipe wz{Z}, wk{K};
    if (!decapsulate(G(sk), ct, Z) || !deriveAesKey(Z, id, ct, K))
        return ST_CRYPTO;

    ofstream out(partPath, ios::binary | ios::trunc);
    if (!out) {
        cerr << "Cannot write output file\n";
        return ST_IO;
    }
    int rc = gcm(false, K, H.data() + 42 + klen, H, in, ctLen, out, tag);
    if (rc != ST_OK)
        return rc;
    out.flush();
    return out ? ST_OK : ST_IO;
}

static int kemDecrypt(const string& privPath, const string& inPath, const string& outPath) {
    if (!fileExists(inPath) || !fileExists(privPath)) {
        cerr << "Input file or key file not found\n";
        return ST_IO;
    }
    if (fileExists(outPath)) {
        cerr << "Output already exists: " << outPath << endl;
        return ST_IO;
    }
    // plaintext goes to <out>.part and becomes <out> only after the tag is verified
    string part = outPath + ".part";
    int rc = decryptCore(privPath, inPath, part);
    if (rc == ST_OK) {
        error_code ec;
        filesystem::rename(part, outPath, ec);
        if (ec) {
            cerr << "Cannot create output file\n";
            rc = ST_IO;
        }
    }
    if (rc != ST_OK)
        removeFile(part);
    if (rc == ST_CRYPTO)
        cerr << "decryption failed\n";
    return rc;
}

// ================== Modes ==============
// mode 1
static void modeGenKey() {
    int bits;
    string dir;
    if (!readInt("Bits (2048/3072/4096): ", bits) || !readStr("Output directory (. = current): ", dir))
        return;
    genKeyFiles(bits, dir);
}

// mode 2
static void modeEncrypt() {
    string pub, in, out;
    if (!readStr("Public key file (PEM/DER): ", pub) || !readStr("Input file: ", in) ||
        !readStr("Output package: ", out))
        return;
    int rc = kemEncrypt(pub, in, out);
    if (rc == ST_OK)
        cout << "Encrypted: " << out << endl;
    cout << "Exit code: " << rc << endl;
}

// mode 3
static void modeDecrypt() {
    string priv, in, out;
    if (!readStr("Private key file (PEM/DER): ", priv) || !readStr("Input package: ", in) ||
        !readStr("Output file: ", out))
        return;
    int rc = kemDecrypt(priv, in, out);
    if (rc == ST_OK)
        cout << "Decrypted: " << out << endl;
    cout << "Exit code: " << rc << endl;
}

// ================= mode 4: self-test =================
struct DirGuard {
    string dir;
    ~DirGuard() {
        error_code ec;
        filesystem::remove_all(dir, ec);
    }
};

static void runSelfTest() {
    error_code ec;
    string dir = (filesystem::temp_directory_path(ec) / "task05_selftest").string();
    filesystem::remove_all(dir, ec);
    filesystem::create_directories(dir, ec);
    if (ec) {
        cerr << "Cannot create temp directory\n";
        return;
    }
    DirGuard guard{dir};
    auto P = [&](const string& n) { return dir + "/" + n; };

    int pass = 0, fail = 0;
    auto check = [&](const string& name, bool ok) {
        cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
        (ok ? pass : fail)++;
    };

    cout << "\nGenerating test keys A and B (2048 bit)...\n";
    Key a(EVP_RSA_gen(2048), EVP_PKEY_free), b(EVP_RSA_gen(2048), EVP_PKEY_free);
    if (!a || !b)
        return;
    const char* ext[2] = {"pem", "der"};
    for (int i = 0; i < 2; ++i) {
        saveKey(P(string("a_pub.") + ext[i]), G(a), false, i == 0);
        saveKey(P(string("a_priv.") + ext[i]), G(a), true, i == 0);
    }
    saveKey(P("b_priv.pem"), G(b), true, true);
    const size_t k = 256;
    const string pubA = P("a_pub.pem"), privA = P("a_priv.pem");
    const string plain = P("plain.bin"), pkg = P("pkg.bin"), dec = P("dec.bin"), bad = P("bad.bin");

    cout << "\n--- KEM ---\n";
    {   // E-T1
        bool ok = true;
        set<Bytes> seen;
        for (int i = 0; i < 100; ++i) {
            Bytes ct, Z, Z2;
            ok = ok && encapsulate(G(a), ct, Z) && decapsulate(G(a), ct, Z2) && Z.size() == k &&
                 Z.size() == Z2.size() && CRYPTO_memcmp(Z.data(), Z2.data(), Z.size()) == 0;
            seen.insert(ct);
        }
        check("E-T1 100 encaps/decaps: Z always equal, 100 distinct Ckem", ok && seen.size() == 100);
    }
    {   // E-T2
        bool ok1 = true, ok2 = true;
        for (int i = 0; i < 5; ++i) {
            Bytes ct, Z, Z2;
            ok1 = ok1 && eduEncaps(G(a), ct, Z) && decapsulate(G(a), ct, Z2) && Z == Z2;
            ok2 = ok2 && encapsulate(G(a), ct, Z) && eduDecaps(G(a), ct, Z2) && Z == Z2;
        }
        check("E-T2 edu encaps -> EVP decaps: equal Z", ok1);
        check("E-T2 EVP encaps -> edu decaps: equal Z", ok2);
    }

    cout << "\n--- HKDF ---\n";
    {   // E-T3: RFC 5869 test case 1
        Bytes ikm(22, 0x0b), salt, info, okm(42);
        for (unsigned char i = 0; i <= 0x0c; ++i) salt.push_back(i);
        for (unsigned char i = 0xf0; i <= 0xf9; ++i) info.push_back(i);
        bool ok = hkdf(ikm, salt, info, okm) &&
                  toHex(okm.data(), okm.size()) ==
                      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        check("E-T3 HKDF known answer (RFC 5869 test case 1)", ok);
    }
    {   // E-T4
        Bytes ct, Z, K1, K2, id = keyId(G(a));
        string other = LABEL;
        other.back() = '2';                      // one byte of the label changed
        bool ok = encapsulate(G(a), ct, Z) && deriveAesKey(Z, id, ct, K1) && deriveAesKey(Z, id, ct, K2, other) &&
                  K1.size() == 32 && K2.size() == 32 && K1 != K2;
        check("E-T4 one byte of the label changed -> different key", ok);
    }

    cout << "\n--- File encryption ---\n";
    Bytes msg = randBytes(1000);
    for (int i = 0; i < 2; ++i) {                // E-T5: PEM/DER matrix
        for (int j = 0; j < 2; ++j) {
            removeFile(pkg);
            removeFile(dec);
            Bytes back;
            bool ok = writeFile(plain, msg) && kemEncrypt(P(string("a_pub.") + ext[i]), plain, pkg) == ST_OK &&
                      kemDecrypt(P(string("a_priv.") + ext[j]), pkg, dec) == ST_OK && readFile(dec, back) && back == msg;
            check(string("E-T5 round trip: pub ") + ext[i] + " + priv " + ext[j], ok);
        }
    }

    // base package for the negative tests
    Bytes text(100, 'x'), P0;
    removeFile(pkg);
    if (!writeFile(plain, text) || kemEncrypt(pubA, plain, pkg) != ST_OK || !readFile(pkg, P0)) {
        cout << "Cannot build base package\n";
        return;
    }
    const size_t offId = 10 + k, offNonce = 42 + k, offCt = 62 + k;

    // decrypt a modified package: expect the exit code and no output file
    auto expect = [&](const string& name, const Bytes& pk, const string& priv, int want) {
        removeFile(dec);
        writeFile(bad, pk);
        int rc = kemDecrypt(priv, bad, dec);
        check(name + " (exit " + to_string(rc) + ")", rc == want && !fileExists(dec) && !fileExists(dec + ".part"));
    };
    auto flip = [&](size_t off) {
        Bytes x = P0;
        x[off] ^= 0x01;
        return x;
    };

    cout << "\n--- Negative tests ---\n";
    check("E-T6a kem_ct of wrong length is rejected", !checkKemCt(G(a), Bytes(k - 1, 5)));
    {
        Bytes x = P0; memset(&x[10], 0x00, k);
        expect("E-T6b kem_ct = 0 (3)", x, privA, ST_FORMAT);
        x = P0; memset(&x[10], 0xff, k);
        expect("E-T6c kem_ct >= n (3)", x, privA, ST_FORMAT);
    }
    expect("E-T7 one bit flipped in kem_ct (4)", flip(10 + 100), privA, ST_CRYPTO);
    expect("E-T8a bit flipped in key_id (4)", flip(offId + 3), privA, ST_CRYPTO);
    expect("E-T8b bit flipped in nonce (4)", flip(offNonce + 2), privA, ST_CRYPTO);
    expect("E-T8c bit flipped in ciphertext (4)", flip(offCt + 5), privA, ST_CRYPTO);
    expect("E-T8d bit flipped in tag (4)", flip(P0.size() - 3), privA, ST_CRYPTO);
    expect("E-T9a wrong private key (4)", P0, P("b_priv.pem"), ST_CRYPTO);
    {
        Bytes x = P0; x[5] = 0x01;
        expect("E-T9b mode 0x01 package (3)", x, privA, ST_FORMAT);
        x = P0; x[4] = 0x02;
        expect("E-T9c version 0x02 (3)", x, privA, ST_FORMAT);
    }

    cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
}

// dispatcher
static bool runMode(int mode) {
    switch (mode) {
        case 0: return false;
        case 1: modeGenKey();  break;
        case 2: modeEncrypt(); break;
        case 3: modeDecrypt(); break;
        case 4: runSelfTest(); break;
        default: cout << "Invalid mode!\n\n";
    }
    return true;
}

// ===================== main ===================
int main() {
    do {
        showMenu();
    } while (runMode(readMode()));
    return 0;
}