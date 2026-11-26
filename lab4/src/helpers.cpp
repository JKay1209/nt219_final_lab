#include "helpers.hpp"

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#include <filesystem>
#include <fstream>
#include <string_view>
#include <iostream>

using namespace std;

// ---------- RAII ----------
Bn      newBn(BIGNUM* p) { return Bn(p ? p : BN_new(), BN_clear_free); }
Ctx     newCtx() { return Ctx(BN_CTX_new(), BN_CTX_free); }
Key     newKey(EVP_PKEY* p) { return Key(p, EVP_PKEY_free); }
MdCtx   newMdCtx() { return MdCtx(EVP_MD_CTX_new(), EVP_MD_CTX_free); }
EcGroup newGroup(int nid) { return EcGroup(EC_GROUP_new_by_curve_name(nid), EC_GROUP_free); }
EcPoint newPoint(const EC_GROUP* g) { return EcPoint(EC_POINT_new(g), EC_POINT_free); }
Sig     newSig() { return Sig(ECDSA_SIG_new(), ECDSA_SIG_free); }

// ---------- Xoa bi mat ----------
Wipe::~Wipe() {
    if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
}

// ---------- Big-endian ----------
void putBE(Bytes& b, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i)
        b.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

uint64_t getBE(const unsigned char* p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v = (v << 8) | p[i];
    return v;
}

// ---------- Hex ----------
string toHex(const unsigned char* d, size_t n) {
    static const char* h = "0123456789abcdef";
    string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += h[d[i] >> 4];
        s += h[d[i] & 15];
    }
    return s;
}

string toHex(const Bytes& b) { return toHex(b.data(), b.size()); }

static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool fromHex(const string& s, Bytes& out, size_t maxBytes) {
    out.clear();
    if (s.size() % 2 != 0) {
        cerr << "Error: odd-length hex string\n";
        return false;
    }
    if (s.size() / 2 > maxBytes) {
        cerr << "Error: input longer than " << maxBytes << " bytes\n";
        return false;
    }
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = nibble(s[i]), lo = nibble(s[i + 1]);
        if (hi < 0 || lo < 0) {
            cerr << "Error: non-hex character\n";
            out.clear();
            return false;
        }
        out.push_back(static_cast<unsigned char>(hi * 16 + lo));
    }
    return true;
}

// ---------- BIGNUM <-> chuoi / bytes ----------
string parseDec(const BIGNUM* x) {
    char* s = BN_bn2dec(x);
    string r = s ? s : "";
    OPENSSL_free(s);
    return r;
}

string parseHex(const BIGNUM* x) {
    char* s = BN_bn2hex(x);
    string r = s ? string("0x") + s : "";
    OPENSSL_free(s);
    return r;
}

bool parseStr2Dec(const string& s, Bn& out) {
    if (s.empty() || s.size() > MAX_DEC_DIGITS || s.find_first_not_of("0123456789") != string::npos) {
        cerr << "Error: only non-negative decimal integer (<= " << MAX_DEC_DIGITS << " digits)\n";
        return false;
    }
    BIGNUM* raw = nullptr;
    int used = BN_dec2bn(&raw, s.c_str());
    if (used == 0 || static_cast<size_t>(used) != s.size()) {
        BN_clear_free(raw);
        cerr << "Error: cannot convert decimal into BIGNUM\n";
        return false;
    }
    out.reset(raw);
    return true;
}

Bn os2ip(const Bytes& m) {
    return Bn(BN_bin2bn(m.data(), static_cast<int>(m.size()), nullptr), BN_clear_free);
}

bool i2osp(const BIGNUM* x, size_t len, Bytes& m) {
    m.clear();
    if (BN_is_negative(x)) return false;
    if (len == 0) return BN_is_zero(x);
    m.assign(len, 0);
    if (BN_bn2binpad(x, m.data(), static_cast<int>(len)) < 0) {   // x >= 256^len
        m.clear();
        return false;
    }
    return true;
}

bool ctEq(const Bytes& a, const Bytes& b) {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}

// ---------- File ----------
bool readFile(const string& path, Bytes& b, size_t maxBytes) {
    error_code ec;
    uint64_t sz = filesystem::file_size(path, ec);
    if (ec || sz > maxBytes) return false;
    ifstream f(path, ios::binary);
    if (!f) return false;
    b.assign((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    return true;
}

bool writeFile(const string& path, const Bytes& b) {
    ofstream f(path, ios::binary | ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<streamsize>(b.size()));
    return static_cast<bool>(f);
}

bool fileExists(const string& p) {
    error_code ec;
    return filesystem::exists(p, ec);
}

void removeFile(const string& p) {
    error_code ec;
    filesystem::remove(p, ec);
}


void setPrivatePerms(const string& path) {
    error_code ec;
    filesystem::permissions(path, filesystem::perms::owner_read | filesystem::perms::owner_write,
                            filesystem::perm_options::replace, ec);
}

// ---------- Thuat toan khoa ----------
const char* algName(Alg a) {
    switch (a) {
        case Alg::RSA:       return "RSA";
        case Alg::P256:      return "P-256";
        case Alg::P384:      return "P-384";
        case Alg::Secp256k1: return "secp256k1";
        case Alg::X25519:    return "X25519";
        case Alg::Ed25519:   return "Ed25519";
        case Alg::Ed448:     return "Ed448";
        default:             return "unknown";
    }
}

bool algFromName(const string& s, Alg& a, int* rsaBits) {
    if (s == "rsa-2048" || s == "rsa-3072" || s == "rsa-4096") {
        a = Alg::RSA;
        if (rsaBits) *rsaBits = stoi(s.substr(4));
        return true;
    }
    if (s == "P-256")      { a = Alg::P256;      return true; }
    if (s == "P-384")      { a = Alg::P384;      return true; }
    if (s == "secp256k1")  { a = Alg::Secp256k1; return true; }
    if (s == "X25519")     { a = Alg::X25519;    return true; }
    if (s == "Ed25519")    { a = Alg::Ed25519;   return true; }
    if (s == "Ed448")      { a = Alg::Ed448;     return true; }
    return false;
}

Alg keyAlg(EVP_PKEY* k) {
    if (!k) return Alg::Unknown;
    if (EVP_PKEY_is_a(k, "RSA"))     return Alg::RSA;
    if (EVP_PKEY_is_a(k, "X25519"))  return Alg::X25519;
    if (EVP_PKEY_is_a(k, "ED25519")) return Alg::Ed25519;
    if (EVP_PKEY_is_a(k, "ED448"))   return Alg::Ed448;
    if (EVP_PKEY_is_a(k, "EC")) {
        char name[64];
        size_t len = 0;
        if (!EVP_PKEY_get_group_name(k, name, sizeof name, &len)) {
            ERR_clear_error();
            return Alg::Unknown;
        }
        string s(name);
        if (s == "prime256v1" || s == "P-256")   return Alg::P256;
        if (s == "secp384r1"  || s == "P-384")   return Alg::P384;
        if (s == "secp256k1")                    return Alg::Secp256k1;
    }
    return Alg::Unknown;
}

bool isEcAlg(Alg a) { return a == Alg::P256 || a == Alg::P384 || a == Alg::Secp256k1; }

int curveNid(Alg a) {
    switch (a) {
        case Alg::P256:      return NID_X9_62_prime256v1;
        case Alg::P384:      return NID_secp384r1;
        case Alg::Secp256k1: return NID_secp256k1;
        default:             return 0;
    }
}

int securityBits(Alg a, int rsaBits) {
    switch (a) {
        case Alg::RSA:       return rsaBits >= 4096 ? 152 : rsaBits >= 3072 ? 128 : rsaBits >= 2048 ? 112 : 0;
        case Alg::P256:
        case Alg::Secp256k1:
        case Alg::X25519:
        case Alg::Ed25519:   return 128;
        case Alg::P384:      return 192;
        case Alg::Ed448:     return 224;
        default:             return 0;
    }
}

// OpenSSL 3.0 van bao "prime256v1" cho khoa mang explicit parameters bang P-256,
// nen phai doc co EC_DECODED_FROM_EXPLICIT_PARAMS (B-V1)
bool isNamedCurve(EVP_PKEY* k) {
    int v = 0;
    bool explicitParams = EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS, &v) == 1 && v == 1;
    ERR_clear_error();
    return !explicitParams;
}

static bool runCheck(EVP_PKEY* k, int (*fn)(EVP_PKEY_CTX*)) {
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr), EVP_PKEY_CTX_free);
    bool ok = c && fn(G(c)) == 1;
    ERR_clear_error();
    return ok;
}

bool checkKey(EVP_PKEY* k, bool isPrivate) {
    Alg a = keyAlg(k);
    if (a == Alg::Unknown) {
        cerr << "Unsupported key algorithm or curve\n";
        return false;
    }
    if (isEcAlg(a) && !isNamedCurve(k)) {
        cerr << "Explicit curve parameters are not accepted (named curves only)\n";
        return false;
    }
    if (a == Alg::RSA && EVP_PKEY_get_bits(k) < 2048) {
        cerr << "RSA key must be at least 2048 bits\n";
        return false;
    }
    if (!runCheck(k, EVP_PKEY_public_check)) {
        cerr << "Public key check failed\n";
        return false;
    }
    if (isPrivate && !runCheck(k, EVP_PKEY_private_check)) {
        cerr << "Private key check failed\n";
        return false;
    }
    return true;
}

Key genKey(Alg a, int bits) {
    EVP_PKEY* raw = nullptr;
    switch (a) {
        case Alg::RSA:
            if (bits != 2048 && bits != 3072 && bits != 4096) {
                cerr << "RSA bits must be 2048, 3072 or 4096\n";
                return newKey();
            }
            raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(bits));
            break;
        case Alg::P256:      raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"); break;
        case Alg::P384:      raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384"); break;
        case Alg::Secp256k1: raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1"); break;
        case Alg::X25519:    raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"); break;
        case Alg::Ed25519:   raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"); break;
        case Alg::Ed448:     raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448"); break;
        default:             break;
    }
    if (!raw) ERR_print_errors_fp(stderr);
    return newKey(raw);
}

bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem) {
    if (isPrivate) {                                  // tao file 0600 truoc khi ghi bi mat
        { ofstream touch(path, ios::binary | ios::trunc); }
        setPrivatePerms(path);
    }
    Bio bio(BIO_new_file(path.c_str(), "wb"), BIO_free_all);
    if (!bio) {
        cerr << "Cannot save file: " << path << endl;
        ERR_clear_error();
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

Key loadKey(const string& path, bool isPrivate) {
    Key key = newKey();
    Bytes raw;
    if (!readFile(path, raw, MAX_KEY_FILE) || raw.empty()) {
        cerr << "Cannot read key file (missing, empty or too big): " << path << endl;
        return key;
    }
    Wipe w{raw};

    EVP_PKEY* k = nullptr;
    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        // nhan PEM phai dung: PKCS#8 / SPKI
        const char* label = isPrivate ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN PUBLIC KEY-----";
        if (sv.find(label) == string_view::npos) {
            cerr << "Unexpected PEM label (expected " << label << ")\n";
            return key;
        }
        Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
        if (bio)
            k = isPrivate ? PEM_read_bio_PrivateKey(G(bio), nullptr, nullptr, nullptr)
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
        if (k && p != raw.data() + raw.size()) {      // con du lieu sau doi tuong DER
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
    if (!checkKey(G(key), isPrivate)) key.reset();
    return key;
}

int writeKeyFiles(const string& dir, EVP_PKEY* key, bool force) {
    error_code ec;
    filesystem::path base = dir.empty() ? filesystem::path(".") : filesystem::path(dir);
    filesystem::create_directories(base, ec);
    if (ec) {
        cerr << "Cannot create directory: " << base.string() << endl;
        return ST_IO;
    }
    const char* names[4] = {"private.pem", "private.der", "public.pem", "public.der"};
    for (const char* f : names) {
        string p = (base / f).string();
        if (force) removeFile(p);
        else if (fileExists(p)) {
            cerr << "Refusing to overwrite " << p << " (use --force)\n";
            return ST_IO;
        }
    }
    bool ok = saveKey((base / names[0]).string(), key, true, true) &&
              saveKey((base / names[1]).string(), key, true, false) &&
              saveKey((base / names[2]).string(), key, false, true) &&
              saveKey((base / names[3]).string(), key, false, false);
    if (ok)
        for (const char* f : names) cout << "   " << (base / f).string() << "\n";
    return ok ? ST_OK : ST_IO;
}

Bytes spkiDer(EVP_PKEY* key) {
    int len = i2d_PUBKEY(key, nullptr);
    if (len <= 0) {
        ERR_clear_error();
        return Bytes();
    }
    Bytes der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    if (i2d_PUBKEY(key, &p) != len) {
        ERR_clear_error();
        return Bytes();
    }
    return der;
}

Bytes keyId(EVP_PKEY* key) {
    Bytes der = spkiDer(key);
    return der.empty() ? Bytes() : digest(EVP_sha256(), der);
}

string keyIdHex(EVP_PKEY* key) { return toHex(keyId(key)); }

// ---------- Hash, ngau nhien ----------
Bytes digest(const EVP_MD* md, const Bytes& data) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (!EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr)) {
        ERR_clear_error();
        return Bytes();
    }
    out.resize(len);
    return out;
}

bool hashFile(const string& path, const EVP_MD* md, Bytes& out) {
    out.clear();
    ifstream f(path, ios::binary);
    if (!f) return false;
    MdCtx c = newMdCtx();
    if (!c || EVP_DigestInit_ex(G(c), md, nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    Bytes buf(CHUNK);
    while (f) {
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(buf.size()));
        streamsize n = f.gcount();
        if (n > 0 && EVP_DigestUpdate(G(c), buf.data(), static_cast<size_t>(n)) != 1) {
            ERR_clear_error();
            return false;
        }
    }
    if (!f.eof()) return false;                       // loi doc, khong phai het file
    out.assign(EVP_MAX_MD_SIZE, 0);
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(G(c), out.data(), &len) != 1) {
        ERR_clear_error();
        out.clear();
        return false;
    }
    out.resize(len);
    return true;
}

Bytes randBytes(size_t n) {
    Bytes b(n);
    if (n > 0 && RAND_bytes(b.data(), static_cast<int>(n)) != 1) {
        ERR_clear_error();
        b.clear();
    }
    return b;
}

// ---------- HKDF-SHA256 ----------
bool hkdf(const Bytes& ikm, const Bytes& salt, const Bytes& info, Bytes& okm) {
    unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> c(kdf ? EVP_KDF_CTX_new(G(kdf)) : nullptr, EVP_KDF_CTX_free);
    if (!c) {
        ERR_clear_error();
        return false;
    }
    char digestName[] = "SHA256";
    OSSL_PARAM params[5];
    int i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digestName, 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(ikm.data()), ikm.size());
    if (!salt.empty())                                // salt rong: HKDF dung chuoi byte 0
        params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(salt.data()), salt.size());
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<unsigned char*>(info.data()), info.size());
    params[i] = OSSL_PARAM_construct_end();
    bool ok = EVP_KDF_derive(G(c), okm.data(), okm.size(), params) == 1;
    ERR_clear_error();
    return ok;
}

// ---------- AES-256-GCM streaming ----------
int gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
        istream& in, uint64_t len, ostream& out, unsigned char* tag) {
    CCtx c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    if (!c || EVP_CipherInit_ex2(G(c), EVP_aes_256_gcm(), K.data(), nonce, enc ? 1 : 0, nullptr) != 1 ||
        EVP_CipherUpdate(G(c), nullptr, &n, H.data(), static_cast<int>(H.size())) != 1) {   // AAD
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
    if (EVP_CipherFinal_ex(G(c), obuf.data(), &n) != 1) {          // khi giai ma: kiem tra tag
        ERR_clear_error();
        return enc ? ST_INTERNAL : ST_CRYPTO;
    }
    if (enc && EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_LEN), tag) != 1)
        return ST_INTERNAL;
    return ST_OK;
}

// ---------- In ket qua ----------
void printTest(const string& name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}

void errorMsg(const char* msg) {
    cerr << "Error: " << msg << "\n";
    ERR_clear_error();
}

void printHex(const Bytes& v) {
    static const char* H = "0123456789ABCDEF";
    for (size_t i = 0; i < v.size(); ++i) {
        cout << H[v[i] >> 4] << H[v[i] & 15] << " ";
        if ((i + 1) % 16 == 0 || i + 1 == v.size())
            cout << "\n";
    }
}

bool TestCounter::check(const string& name, bool ok) {
    printTest(name, ok);
    (ok ? pass : fail)++;
    return ok;
}

void TestCounter::summary() const {
    cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
}

// ---------- Doc input ----------
int readMode() {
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

bool readBN(const string& var, BIGNUM* out) {
    string s;
    cout << var;
    if (!(cin >> s))
        return false;
    if (s.empty() || s.size() > MAX_DEC_DIGITS || s.find_first_not_of("0123456789") != string::npos) {
        cout << "Error: only non-negative integer!\n";
        return false;
    }
    int used = BN_dec2bn(&out, s.c_str());
    if (used == 0 || static_cast<size_t>(used) != s.size()) {
        cout << "Error: cannot convert decimal into BIGNUM!\n";
        return false;
    }
    return true;
}

bool readInt(const char* msg, int& v) {
    cout << msg;
    if (cin >> v) return true;
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    cout << "Invalid number!\n";
    return false;
}

bool readStr(const char* msg, string& s) {
    cout << msg;
    return static_cast<bool>(cin >> s);
}