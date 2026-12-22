#include "helpers.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string_view>

static const size_t MAX_OS2IP_BYTES = 1024;
static const size_t MAX_DEC_DIGITS  = 10000;
static const size_t MAX_KEY_FILE    = 1u << 20;

// ---------- RAII ----------
Bn  newBn(BIGNUM* p) { return Bn(p ? p : BN_new(), BN_clear_free); }
Ctx newCtx() { return Ctx(BN_CTX_new(), BN_CTX_free); }
Key newKey(EVP_PKEY* p) { return Key(p, EVP_PKEY_free); }

static int curveNid(const string& c) {
    if (c == "P-256" || c == "prime256v1" || c == "secp256r1") return NID_X9_62_prime256v1;
    if (c == "P-384" || c == "secp384r1") return NID_secp384r1;
    if (c == "secp256k1") return NID_secp256k1;
    return NID_undef;
}

Grp newGrp(const string& curve) {
    int nid = curveNid(curve);
    return Grp(nid == NID_undef ? nullptr : EC_GROUP_new_by_curve_name(nid), EC_GROUP_free);
}

Pt newPt(const EC_GROUP* g) { return Pt(EC_POINT_new(g), EC_POINT_free); }

// ---------- Wipe secrets ----------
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
    const char* h = "0123456789abcdef";
    string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += h[d[i] >> 4];
        s += h[d[i] & 15];
    }
    return s;
}

string toHex(const Bytes& b) {
    return toHex(b.data(), b.size());
}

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

// ---------- BIGNUM <-> string / bytes ----------
string parseDec(const BIGNUM* x) {
    char* s = BN_bn2dec(x);
    string r = s ? s : "";
    OPENSSL_free(s);
    return r;
}

string parseHex(const BIGNUM* bn) {
    char* str = BN_bn2hex(bn);
    string res = str ? str : "";
    res = "0x" + res;
    OPENSSL_free(str);
    return res;
}

// decimal string -> BIGNUM (strict, non-negative)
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

// hex string (optional 0x prefix) -> BIGNUM (strict, non-negative)
bool parseStr2Hex(const string& in, Bn& out) {
    string s = in;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 2 * MAX_OS2IP_BYTES) {
        cerr << "Error: empty or too long hex integer\n";
        return false;
    }
    for (char ch : s)
        if (nibble(ch) < 0) {
            cerr << "Error: non-hex character\n";
            return false;
        }
    BIGNUM* raw = nullptr;
    int used = BN_hex2bn(&raw, s.c_str());
    if (used == 0 || static_cast<size_t>(used) != s.size()) {
        BN_clear_free(raw);
        cerr << "Error: cannot convert hex into BIGNUM\n";
        return false;
    }
    out.reset(raw);
    return true;
}

bool parseHex2Bytes(const string& s, Bytes& out) {
    out.clear();
    if (s == "-")
        return true;
    if (s.size() % 2 != 0) {
        cerr << "Error: odd-length hex string\n";
        return false;
    }
    if (s.size() / 2 > MAX_OS2IP_BYTES) {
        cerr << "Error: input longer than " << MAX_OS2IP_BYTES << " bytes\n";
        return false;
    }
    for (char ch : s) {
        if (!isxdigit(static_cast<unsigned char>(ch))) {
            cerr << "Error: non-hex character\n";
            return false;
        }
    }
    for (size_t i = 0; i < s.size(); i += 2)
        out.push_back(static_cast<unsigned char>(strtoul(s.substr(i, 2).c_str(), nullptr, 16)));
    return true;
}

// OS2IP: big-endian bytes -> BIGNUM
Bn bytes2bn(const Bytes& b) {
    return Bn(BN_bin2bn(b.data(), static_cast<int>(b.size()), nullptr), BN_clear_free);
}

// I2OSP: fixed width, never truncates (false if x < 0 or x >= 256^len)
bool bn2bytes(const BIGNUM* x, size_t len, Bytes& out) {
    out.clear();
    if (!x || BN_is_negative(x))
        return false;
    if (len == 0)
        return BN_is_zero(x);
    out.assign(len, 0);
    if (BN_bn2binpad(x, out.data(), static_cast<int>(len)) < 0) {
        out.clear();
        return false;
    }
    return true;
}

// uniform random in [0, limit)
bool randBn(const BIGNUM* limit, Bn& out) {
    if (!limit || BN_is_zero(limit) || BN_is_negative(limit))
        return false;
    Bn r = newBn();
    if (!r || !BN_rand_range(G(r), limit)) {
        ERR_clear_error();
        return false;
    }
    out = std::move(r);
    return true;
}

// ---------- Compare ----------
bool ctEqual(const Bytes& a, const Bytes& b) {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}

// ---------- File ----------
bool readFile(const string& path, Bytes& b, size_t maxBytes) {
    error_code ec;
    if (maxBytes != static_cast<size_t>(-1)) {
        auto sz = filesystem::file_size(path, ec);
        if (ec || sz > maxBytes) return false;
    }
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

// ---------- Hash ----------
Bytes digest(const EVP_MD* md, const unsigned char* d, size_t n) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (!md || !EVP_Digest(d, n, out.data(), &len, md, nullptr)) {
        ERR_clear_error();
        return Bytes();
    }
    out.resize(len);
    return out;
}

Bytes digest(const EVP_MD* md, const Bytes& b) {
    return digest(md, b.data(), b.size());
}

bool hashFile(const string& path, const EVP_MD* md, Bytes& out) {
    out.clear();
    ifstream in(path, ios::binary);
    if (!in || !md) return false;
    MdCtx c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!c || EVP_DigestInit_ex(G(c), md, nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    Bytes buf(64 * 1024);
    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(buf.size()));
        streamsize got = in.gcount();
        if (got > 0 && EVP_DigestUpdate(G(c), buf.data(), static_cast<size_t>(got)) != 1) {
            ERR_clear_error();
            return false;
        }
    }
    if (!in.eof()) return false;                       // read error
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

// ----------- Key -----------
string keyAlg(EVP_PKEY* k) {
    if (!k) return "";
    if (EVP_PKEY_is_a(k, "RSA")) return "rsa-" + to_string(EVP_PKEY_get_bits(k));
    if (EVP_PKEY_is_a(k, "X25519")) return "X25519";
    if (EVP_PKEY_is_a(k, "ED25519")) return "Ed25519";
    if (EVP_PKEY_is_a(k, "ED448")) return "Ed448";
    if (EVP_PKEY_is_a(k, "EC")) {
        char name[64];
        size_t l = 0;
        if (!EVP_PKEY_get_group_name(k, name, sizeof name, &l)) {
            ERR_clear_error();
            return "";
        }
        switch (curveNid(name)) {
            case NID_X9_62_prime256v1: return "P-256";
            case NID_secp384r1:        return "P-384";
            case NID_secp256k1:        return "secp256k1";
        }
    }
    return "";
}

bool checkKey(EVP_PKEY* k) {
    string alg = keyAlg(k);
    if (alg.empty()) {
        cerr << "Unsupported key algorithm or curve\n";
        return false;
    }
    if (EVP_PKEY_is_a(k, "EC")) {                      // named curve only (G9)
        int explicitParams = 1;
        if (!EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS, &explicitParams) ||
            explicitParams != 0) {
            ERR_clear_error();
            cerr << "Key uses explicit curve parameters (rejected)\n";
            return false;
        }
    }
    if (EVP_PKEY_is_a(k, "RSA") && EVP_PKEY_get_bits(k) < 2048) {
        cerr << "Key must be at least 2048 bits\n";
        return false;
    }
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr), EVP_PKEY_CTX_free);
    bool ok = c && EVP_PKEY_public_check(G(c)) == 1;
    ERR_clear_error();
    if (!ok) cerr << "Public key validation failed\n";
    return ok;
}

Key generateKey(const string& alg) {
    Key key(nullptr, EVP_PKEY_free);
    EVP_PKEY* k = nullptr;
    if (alg == "rsa-2048" || alg == "rsa-3072" || alg == "rsa-4096")
        k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(stoi(alg.substr(4))));
    else if (alg == "P-256" || alg == "P-384" || alg == "secp256k1")
        k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", alg.c_str());
    else if (alg == "X25519" || alg == "Ed25519" || alg == "Ed448")
        k = EVP_PKEY_Q_keygen(nullptr, nullptr, alg.c_str());
    else
        cerr << "Unknown algorithm: " << alg << endl;
    if (!k) {
        ERR_clear_error();
        return key;
    }
    key.reset(k);
    return key;
}

bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem) {
    Bio bio(BIO_new_file(path.c_str(), "wb"), BIO_free_all);
    if (!bio) {
        cerr << "Cannot save file: " << path << endl;
        return false;
    }
    if (isPrivate) 
        setPrivatePerms(path);              // restrict before the secret is written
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

bool saveKeyFiles(const string& dir, EVP_PKEY* key, bool quiet) {
    error_code ec;
    filesystem::path base = dir.empty() ? filesystem::current_path(ec) : filesystem::path(dir);
    filesystem::create_directories(base, ec);
    if (ec) {
        cerr << "Cannot create directory: " << base.string() << endl;
        return false;
    }
    bool ok = saveKey((base / "private.pem").string(), key, true, true) &&
              saveKey((base / "private.der").string(), key, true, false) &&
              saveKey((base / "public.pem").string(), key, false, true) &&
              saveKey((base / "public.der").string(), key, false, false);
              
    if (ok && !quiet) {
        cout << "-- Saved in: " << base.string() << " --\n";
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            cout << "   " << (base / f).string() << "\n";
    }
    return ok;
}

// PEM -> DER: exact label, no headers (so no encrypted PEM), nothing but whitespace after the block
static bool pemToDer(const Bytes& raw, const char* label, Bytes& der) {
    Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
    if (!bio) return false;
    char *name = nullptr, *hdr = nullptr;
    unsigned char* data = nullptr;
    long n = 0;
    if (!PEM_read_bio(G(bio), &name, &hdr, &data, &n)) {
        ERR_clear_error();
        return false;
    }
    bool ok = name && hdr && strcmp(name, label) == 0 && hdr[0] == '\0' && n > 0;
    if (ok) der.assign(data, data + n);
    OPENSSL_cleanse(data, static_cast<size_t>(n));
    OPENSSL_free(name);
    OPENSSL_free(hdr);
    OPENSSL_free(data);
    if (!ok) return false;

    size_t rest = BIO_ctrl_pending(G(bio));
    if (rest > 0) {
        Bytes tail(rest);
        int got = BIO_read(G(bio), tail.data(), static_cast<int>(rest));
        if (got < 0) return false;
        for (int i = 0; i < got; ++i)
            if (!isspace(tail[static_cast<size_t>(i)])) {
                OPENSSL_cleanse(der.data(), der.size());
                der.clear();
                return false;                          // trailing data
            }
    }
    return true;
}

Key loadKey(const string& path, bool isPrivate, const char* onlyAlg) {
    Key key(nullptr, EVP_PKEY_free);
    Bytes raw;
    if (!readFile(path, raw, MAX_KEY_FILE) || raw.empty()) {
        cerr << "Cannot read key file (missing, empty or too big): " << path << endl;
        return key;
    }
    Wipe w{raw};

    Bytes der;
    Wipe wd{der};
    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        if (!pemToDer(raw, isPrivate ? "PRIVATE KEY" : "PUBLIC KEY", der)) {
            cerr << "Invalid PEM (wrong label, headers or trailing data)\n";
            return key;
        }
    } else {
        der = raw;
    }

    EVP_PKEY* k = nullptr;
    const unsigned char* p = der.data();
    if (isPrivate) {
        PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(der.size()));
        if (info) {
            k = EVP_PKCS82PKEY(info);
            PKCS8_PRIV_KEY_INFO_free(info);
        }
    } else {
        k = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
    }
    if (k && p != der.data() + der.size()) {           // data after the DER object
        EVP_PKEY_free(k);
        k = nullptr;
    }
    if (!k) {
        cerr << "Cannot parse key\n";
        ERR_clear_error();
        return key;
    }
    key.reset(k);

    if (onlyAlg && !EVP_PKEY_is_a(G(key), onlyAlg)) {
        cerr << "This is NOT an " << onlyAlg << " key\n";
        key.reset();
    } else if (!checkKey(G(key))) {
        key.reset();
    }
    return key;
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

Bytes keyIdBytes(EVP_PKEY* key) {
    Bytes der = spkiDer(key);
    return der.empty() ? Bytes() : digest(EVP_sha256(), der);
}

string keyIdHex(EVP_PKEY* key) {
    return toHex(keyIdBytes(key));
}

// ---------- EC points (SEC 1) ----------
Bytes pointToBytes(const EC_GROUP* g, const EC_POINT* p, bool compressed) {
    if (EC_POINT_is_at_infinity(g, p)) return Bytes{0x00};
    point_conversion_form_t f = compressed ? POINT_CONVERSION_COMPRESSED : POINT_CONVERSION_UNCOMPRESSED;
    Ctx ctx = newCtx();
    size_t n = EC_POINT_point2oct(g, p, f, nullptr, 0, G(ctx));
    if (n == 0) {
        ERR_clear_error();
        return Bytes();
    }
    Bytes out(n);
    if (EC_POINT_point2oct(g, p, f, out.data(), n, G(ctx)) != n) {
        ERR_clear_error();
        return Bytes();
    }
    return out;
}

// EC_POINT_oct2point checks length, prefix, coordinates < p and that the point is on the curve
bool pointFromBytes(const EC_GROUP* g, const Bytes& in, Pt& out) {
    Pt p = newPt(g);
    Ctx ctx = newCtx();
    if (!p || in.empty() || !EC_POINT_oct2point(g, G(p), in.data(), in.size(), G(ctx))) {
        ERR_clear_error();
        return false;
    }
    out = std::move(p);
    return true;
}

// ---------- Random ----------
Bytes randBytes(size_t n) {
    Bytes b(n);
    if (n > 0 && RAND_bytes(b.data(), static_cast<int>(n)) != 1) b.clear();
    return b;
}

// ---------- Print ----------
void printTest(const string& name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}

void printResult(const BIGNUM* bn) {
    string dec = parseDec(bn);
    string hex = parseHex(bn);

    if (dec.empty() || hex.empty()) {
        cout << "Error: cannot print result!\n";
        return;
    }
    cout << "\nResult (dec): " << dec << endl;
    cout << "\nResult (hex): " << hex;
}

void errorMsg(const char* msg) {
    cout << "Loi: " << msg << "\n\n";
    ERR_clear_error();
}

// hexdump, 16 bytes per line
void printHex(const vector<unsigned char>& v) {
    const char* H = "0123456789ABCDEF";
    for (size_t i = 0; i < v.size(); ++i) {
        cout << H[v[i] >> 4] << H[v[i] & 15] << " ";
        if ((i + 1) % 16 == 0 || i + 1 == v.size())
            cout << "\n";
    }
}

// ---------- Read mode --------------
// EOF -> 0 (exit), invalid input -> -1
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

    if (s.empty() || s.find_first_not_of("0123456789") != string::npos) {
        cout << "Error: only none negative integer!\n";
        return false;
    }

    int temp = BN_dec2bn(&out, s.c_str());
    if (temp == 0 || s.size() > MAX_DEC_DIGITS || static_cast<size_t>(temp) != s.size()) {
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