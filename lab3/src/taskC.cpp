#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;
using Key   = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bn    = unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Ctx   = unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using Bio   = unique_ptr<BIO, decltype(&BIO_free_all)>;
using PCtx  = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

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

static const size_t MAX_OS2IP_BYTES = 1024;   // limit for OS2IP input
static const size_t MAX_DEC_DIGITS  = 10000;

// =============== Helpers ================
static void showMenu() {
    cout << "\n================================================\n"
         << "Select mode (1-6):\n"
         << " 1: OS2IP  (hex string -> integer)\n"
         << " 2: I2OSP  (integer, length -> hex string)\n"
         << " 3: OS2IP / I2OSP test table (C-T1..C-T7)\n"
         << " 4: Textbook RSA, worked key n=3233 (C-T8, C-T9)\n"
         << " 5: Raw-rsa: 4 experiments on a random educational key\n"
         << " 6: RSA-OAEP demo (SHA-256, MGF1-SHA-256)\n"
         << " 0: Exit\n"
         << "===============================================\n"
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

static void banner() {
    cout << "\n=== EDUCATIONAL RSA ===\n";
}

static void printTest(const char* name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}

Bn newBn() { return Bn(BN_new(), BN_clear_free); }

string hexBytes(const unsigned char* d, size_t n) {
    static const char* h = "0123456789abcdef";
    string s;
    for (size_t i = 0; i < n; ++i) {
        s += h[d[i] >> 4];
        s += h[d[i] & 15];
    }
    return s;
}

string toDec(const BIGNUM* x) {
    char* s = BN_bn2dec(x);
    string r = s ? s : "";
    OPENSSL_free(s);
    return r;
}

// "-" means empty string; otherwise even-length hex digits only
static bool parseHex(const string& s, Bytes& out) {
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

// non-negative decimal integer, digits only, consumed fully
static bool parseDec(const string& s, Bn& out) {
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

// =============== OS2IP / I2OSP (RFC 8017) ================
Bn os2ip(const Bytes& m) {
    return Bn(BN_bin2bn(m.data(), static_cast<int>(m.size()), nullptr), BN_clear_free);
}

// big-endian, fixed width len. Never truncates: false if x >= 256^len
bool i2osp(const BIGNUM* x, size_t len, Bytes& m) {
    m.clear();
    if (BN_is_negative(x))
        return false;
    if (len == 0)
        return BN_is_zero(x);
    m.assign(len, 0);
    if (BN_bn2binpad(x, m.data(), static_cast<int>(len)) < 0) {  
        m.clear();
        return false;
    }
    return true;
}

// =============== Educational RSA  ================
struct EduKey {
    Bn n = newBn(), e = newBn(), d = newBn();
    size_t k = 0;   // byte length of n
};

static bool coprime(const BIGNUM* e, const BIGNUM* x, BN_CTX* ctx) {
    Bn t = newBn(), g = newBn();
    return BN_sub(G(t), x, BN_value_one()) && BN_gcd(G(g), e, G(t), ctx) && BN_is_one(G(g));
}

// 512 <= bits <= 1024, e = 65537, d = e^-1 mod lambda(n)
bool eduKeyGen(int bits, EduKey& Key) {
    if (bits < 512 || bits > 1024) {
        cerr << "bit len must be in [512, 1024]\n";
        return false;
    }
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    CHK(ctx);

    Bn p = newBn(), q = newBn(), p1 = newBn(), q1 = newBn(), g = newBn(), phi = newBn(), lam = newBn();
    CHK(BN_set_word(G(Key.e), 65537));

    do {
        CHK(BN_generate_prime_ex2(G(p), bits / 2, 0, nullptr, nullptr, nullptr, G(ctx)));
        CHK(BN_generate_prime_ex2(G(q), bits / 2, 0, nullptr, nullptr, nullptr, G(ctx)));
    } while (BN_cmp(G(p), G(q)) == 0 || !coprime(G(Key.e), G(p), G(ctx)) || !coprime(G(Key.e), G(q), G(ctx)));

    CHK(BN_mul(G(Key.n), G(p), G(q), G(ctx)));
    CHK(BN_sub(G(p1), G(p), BN_value_one()));
    CHK(BN_sub(G(q1), G(q), BN_value_one()));
    CHK(BN_mul(G(phi), G(p1), G(q1), G(ctx)));
    CHK(BN_gcd(G(g), G(p1), G(q1), G(ctx)));
    CHK(BN_div(G(lam), nullptr, G(phi), G(g), G(ctx)));
    CHK(BN_mod_inverse(G(Key.d), G(Key.e), G(lam), G(ctx)));

    Key.k = static_cast<size_t>(BN_num_bytes(G(Key.n)));
    return true;
}

// c = m^e mod n, only for 0 <= m < n
bool rawEncrypt(const BIGNUM* m, const EduKey& Key, BN_CTX* ctx, Bn& c) {
    if (BN_is_negative(m) || BN_cmp(m, G(Key.n)) >= 0) {
        cerr << "Rejected: m >= n (message out of range)\n";
        return false;
    }
    CHK(BN_mod_exp(G(c), m, G(Key.e), G(Key.n), ctx));
    return true;
}

// m = c^d mod n
bool rawDecrypt(const BIGNUM* c, const EduKey& Key, BN_CTX* ctx, Bn& m) {
    CHK(BN_mod_exp(G(m), c, G(Key.d), G(Key.n), ctx));
    return true;
}

// ================= Experiments =================
// (i) round trip for every vector: X -> m -> c -> m' -> X'
static bool expRoundTrip(const EduKey& Key, BN_CTX* ctx) {
    vector<string> vecs = {"000001", "01", "0100", "00ff00", ""};
    Bytes rnd(32);
    CHK(RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) == 1);
    rnd[0] = 0x00;
    vecs.push_back(hexBytes(rnd.data(), rnd.size()));

    bool all = true;
    for (const string& h : vecs) {
        Bytes X, X2;
        if (!parseHex(h, X)) return false;
        Bn m = os2ip(X), c = newBn(), m2 = newBn();
        bool ok = rawEncrypt(G(m), Key, ctx, c) && rawDecrypt(G(c), Key, ctx, m2) && i2osp(G(m2), X.size(), X2) && X2 == X;
        string label = "round trip X = " + (h.empty() ? string("(empty)") : h);
        printTest(label.c_str(), ok);
        all = all && ok;
    }
    return all;
}

// (ii) range: OS2IP(X) >= n must be rejected before exponentiation
static bool expRange(const EduKey& Key, BN_CTX* ctx) {
    Bytes X(Key.k, 0xff);                 // 256^k - 1 >= n
    Bn m = os2ip(X), c = newBn();
    bool rejected = !rawEncrypt(G(m), Key, ctx, c);
    printTest("range: m >= n is rejected", rejected);
    return rejected;
}

// (iii) determinism: same message, same ciphertext
static bool expDeterminism(const EduKey& Key, BN_CTX* ctx) {
    Bn m = newBn(), c1 = newBn(), c2 = newBn();
    CHK(BN_set_word(G(m), 123456789));
    CHK(rawEncrypt(G(m), Key, ctx, c1) && rawEncrypt(G(m), Key, ctx, c2));
    bool same = BN_cmp(G(c1), G(c2)) == 0;
    cout << "   Enc(m) #1 = " << toDec(G(c1)) << endl
         << "   Enc(m) #2 = " << toDec(G(c2)) << endl;
    printTest("determinism: same plaintext -> same ciphertext", same);
    return same;
}

// (iv) malleability: c1*c2 mod n decrypts to m1*m2 mod n; forged without d
static bool malleability(const EduKey& Key, BN_CTX* ctx, unsigned long a, unsigned long b, const char* name) {
    Bn m1 = newBn(), m2 = newBn(), c1 = newBn(), c2 = newBn(), cf = newBn();
    Bn mf = newBn(), expect = newBn();
    CHK(BN_set_word(G(m1), a) && BN_set_word(G(m2), b));
    CHK(rawEncrypt(G(m1), Key, ctx, c1) && rawEncrypt(G(m2), Key, ctx, c2));
    CHK(BN_mod_mul(G(cf), G(c1), G(c2), G(Key.n), ctx));          // forged: uses only c1, c2, n
    CHK(rawDecrypt(G(cf), Key, ctx, mf));                         // d used only to verify
    CHK(BN_mod_mul(G(expect), G(m1), G(m2), G(Key.n), ctx));
    bool ok = BN_cmp(G(mf), G(expect)) == 0;
    cout << "   m1=" << a << " m2=" << b << " -> Dec(c1*c2) = " << toDec(G(mf)) << "\n";
    printTest(name, ok);
    return ok;
}

static bool expMalleability(const EduKey& Key, BN_CTX* ctx) {
    unsigned char r[8];
    CHK(RAND_bytes(r, sizeof r) == 1);
    unsigned long a = (static_cast<unsigned long>(r[0]) << 16 | r[1] << 8 | r[2]) % 100000 + 2;
    unsigned long b = (static_cast<unsigned long>(r[3]) << 16 | r[4] << 8 | r[5]) % 100000 + 2;
    bool o1 = malleability(Key, ctx, 6, 7, "malleability: Dec(c1*c2) = m1*m2 (6 x 7)");
    bool o2 = malleability(Key, ctx, a, b, "malleability: Dec(c1*c2) = m1*m2 (random)");
    return o1 && o2;
}

static bool runExperiments(const EduKey& Key) {
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    CHK(ctx);
    cout << "\nBit length of n: " << BN_num_bits(G(Key.n)) << ", k = " << Key.k << " bytes\n";

    cout << "\n--- (i) Round trip ---\n";
    bool r1 = expRoundTrip(Key, G(ctx));
    cout << "\n--- (ii) Range check ---\n";
    bool r2 = expRange(Key, G(ctx));
    cout << "\n--- (iii) Determinism ---\n";
    bool r3 = expDeterminism(Key, G(ctx));
    cout << "\n--- (iv) Malleability ---\n";
    bool r4 = expMalleability(Key, G(ctx));

    bool ok = r1 && r2 && r3 && r4;
    cout << (ok ? "\nAll experiments behave as expected\n" : "\nSome experiment FAILED\n");
    return ok;
}

// ================= Key loading (PEM/DER, same rules as Task B) =================
Key loadKey(const string& path, bool isPrivate) {
    Key key(nullptr, EVP_PKEY_free);

    ifstream f(path, ios::binary);
    if (!f) {
        cerr << "Cannot open file: " << path << endl;
        return key;
    }
    Bytes raw((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    if (raw.empty() || raw.size() > (1u << 20)) {
        cerr << "Empty file or file is too big\n";
        return key;
    }

    Bytes der;
    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
        char* name = nullptr;
        char* hdr = nullptr;
        unsigned char* buf = nullptr;
        long n = 0;
        if (!bio || !PEM_read_bio(G(bio), &name, &hdr, &buf, &n)) {
            cerr << "Invalid PEM\n";
            ERR_clear_error();
            return key;
        }
        der.assign(buf, buf + n);
        OPENSSL_cleanse(buf, static_cast<size_t>(n));
        OPENSSL_free(name);
        OPENSSL_free(hdr);
        OPENSSL_free(buf);
    } else {
        der = raw;
    }

    const unsigned char* p = der.data();
    EVP_PKEY* k = nullptr;
    if (isPrivate) {
        PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(der.size()));
        if (info) {
            k = EVP_PKCS82PKEY(info);
            PKCS8_PRIV_KEY_INFO_free(info);
        }
    } else {
        k = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
    }
    OPENSSL_cleanse(raw.data(), raw.size());
    if (!k) {
        cerr << "Cannot parse key\n";
        ERR_clear_error();
        return key;
    }
    key.reset(k);

    if (p != der.data() + der.size()) {
        cerr << "There is more info after DER obj\n";
        key.reset();
    } else if (!EVP_PKEY_is_a(G(key), "RSA")) {
        cerr << "This is NOT RSA key\n";
        key.reset();
    } else if (EVP_PKEY_get_bits(G(key)) < 2048) {
        cerr << "Key len must be at least 2048 bits\n";
        key.reset();
    }
    return key;
}

Key genKey(int bits) {
    Key key(nullptr, EVP_PKEY_free);
    PCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* raw = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(G(ctx)) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(G(ctx), bits) <= 0 ||
        EVP_PKEY_generate(G(ctx), &raw) <= 0) {
        ERR_print_errors_fp(stderr);
        return key;
    }
    key.reset(raw);
    return key;
}

// ================= RSA-OAEP (SHA-256, MGF1-SHA-256, empty label) =================
static bool oaepSetup(EVP_PKEY_CTX* c) {
    return EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) > 0 &&
           EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) > 0 &&
           EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()) > 0;
}

// returns false on any failure (error queue is cleared, nothing leaks)
bool oaepEncrypt(EVP_PKEY* pk, const Bytes& m, Bytes& out) {
    out.clear();
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, pk, nullptr), EVP_PKEY_CTX_free);
    size_t len = 0;
    if (!c || EVP_PKEY_encrypt_init(G(c)) <= 0 || !oaepSetup(G(c)) ||
        EVP_PKEY_encrypt(G(c), nullptr, &len, m.data(), m.size()) <= 0) {
        ERR_clear_error();
        return false;
    }
    out.assign(len, 0);
    if (EVP_PKEY_encrypt(G(c), out.data(), &len, m.data(), m.size()) <= 0) {
        ERR_clear_error();
        out.clear();
        return false;
    }
    out.resize(len);
    return true;
}

bool oaepDecrypt(EVP_PKEY* sk, const Bytes& ct, Bytes& out) {
    out.clear();
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, sk, nullptr), EVP_PKEY_CTX_free);
    size_t len = 0;
    if (!c || EVP_PKEY_decrypt_init(G(c)) <= 0 || !oaepSetup(G(c)) ||
        EVP_PKEY_decrypt(G(c), nullptr, &len, ct.data(), ct.size()) <= 0) {
        ERR_clear_error();
        return false;
    }
    out.assign(len, 0);
    if (EVP_PKEY_decrypt(G(c), out.data(), &len, ct.data(), ct.size()) <= 0) {
        OPENSSL_cleanse(out.data(), out.size());
        ERR_clear_error();
        out.clear();
        return false;
    }
    out.resize(len);
    return true;
}

static bool oaepDemo(EVP_PKEY* pk, EVP_PKEY* sk) {
    const size_t k = static_cast<size_t>(EVP_PKEY_get_bits(pk) + 7) / 8;
    const size_t hLen = 32;
    const size_t maxLen = k - 2 * hLen - 2;
    cout << "\nsize k = " << k << " bytes\n" << "hLen = " << hLen << endl << "max message length = k - 2hLen - 2 = " << maxLen << "\n\n";

    bool all = true;
    Bytes msg(32), c1, c2, d1, d2;
    CHK(RAND_bytes(msg.data(), static_cast<int>(msg.size())) == 1);

    cout << "Random message (" << msg.size() << " bytes) = " 
         << hexBytes(msg.data(), msg.size()) << "\n\n";

    // 1. randomized: same message twice -> different ciphertexts, both decrypt
    bool e1 = oaepEncrypt(pk, msg, c1) && oaepEncrypt(pk, msg, c2);
    bool diff = e1 && c1 != c2;
    bool dec = e1 && oaepDecrypt(sk, c1, d1) && oaepDecrypt(sk, c2, d2) && d1 == msg && d2 == msg;
    if (e1) {
        cout << "   ct #1 = " << hexBytes(c1.data(), c1.size()) << "\n\n"
             << "   ct #2 = " << hexBytes(c2.data(), c2.size()) << "\n\n";
    }
    printTest("same message twice -> different ciphertexts", diff);
    printTest("both ciphertexts decrypt to the message", dec);
    all = all && diff && dec;

    // 2. maximum length accepted, one byte more rejected
    Bytes mx(maxLen), over(maxLen + 1), cm, dm, co;
    CHK(RAND_bytes(mx.data(), static_cast<int>(mx.size())) == 1);
    CHK(RAND_bytes(over.data(), static_cast<int>(over.size())) == 1);
    bool okMax = oaepEncrypt(pk, mx, cm) && oaepDecrypt(sk, cm, dm) && dm == mx;
    bool rejOver = !oaepEncrypt(pk, over, co);
    string l1 = to_string(maxLen) + " bytes accepted and decrypted";
    string l2 = to_string(maxLen + 1) + " bytes rejected";
    printTest(l1.c_str(), okMax);
    printTest(l2.c_str(), rejOver);
    all = all && okMax && rejOver;

    // 3. flipped bit -> decryption fails
    bool flipRej = false;
    if (!c1.empty()) {
        Bytes bad = c1, dd;
        bad[bad.size() / 2] ^= 0x01;
        flipRej = !oaepDecrypt(sk, bad, dd);
    }
    printTest("ciphertext with one flipped bit is rejected", flipRej);
    all = all && flipRej;

    OPENSSL_cleanse(msg.data(), msg.size());
    OPENSSL_cleanse(mx.data(), mx.size());
    cout << "\n" << (all ? "OAEP demo: all checks PASS\n" : "OAEP demo: some check FAILED\n");
    return all;
}

// ================== runMode ==============
// mode 1: OS2IP
static void modeOs2ip() {
    string h;
    Bytes X;
    if (!readStr("Hex string (- for empty): ", h) || !parseHex(h, X))
        return;
    Bn x = os2ip(X);
    cout << "\nOS2IP = " << toDec(G(x)) << endl;
}

// mode 2: I2OSP
static void modeI2osp() {
    string s;
    int len;
    Bn x = newBn();
    if (!readStr("Integer (decimal): ", s) || !parseDec(s, x) || !readInt("Length (bytes): ", len))
        return;
    if (len < 0 || static_cast<size_t>(len) > MAX_OS2IP_BYTES) {
        cout << "Invalid length!\n";
        return;
    }
    Bytes out;
    if (!i2osp(G(x), static_cast<size_t>(len), out))
        cout << "\nerror: integer too large\n";
    else
        cout << "\nI2OSP = " << hexBytes(out.data(), out.size()) << endl;
}

// mode 3: C-T1..C-T7
static void modeTable() {
    struct Case { const char* id; const char* hex; size_t width; const char* expect; };
    const Case cases[] = {
        {"C-T1", "000001", 3, "000001"}, {"C-T2", "000001", 1, "01"},
        {"C-T3", "0100", 2, "0100"},     {"C-T4", "0100", 1, nullptr /* too large */},
        {"C-T5", "00ff00", 3, "00ff00"}, {"C-T6", "", 2, "0000"},
    };
    cout << "\n============ OS2IP / I2OSP ================\n";
    for (const Case& c : cases) {
        Bytes in, out;
        parseHex(c.hex[0] ? c.hex : "-", in);
        Bn x = os2ip(in);
        bool fits = i2osp(G(x), c.width, out);
        string got = hexBytes(out.data(), out.size());
        printf(" X=%-8s OS2IP=%-6s I2OSP(.,%zu)=%s\n", c.hex[0] ? c.hex : "(empty)",
               toDec(G(x)).c_str(), c.width, fits ? got.c_str() : "error: integer too large");
        printTest(c.id, c.expect ? (fits && got == c.expect) : !fits);
    }

    // C-T7: 32 random bytes, first byte 00 -> I2OSP(OS2IP(X), 32) == X
    Bytes rnd(32), back;
    if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
        cerr << "RAND_bytes failed\n";
        return;
    }
    rnd[0] = 0x00;
    Bn x = os2ip(rnd);
    bool ok = i2osp(G(x), rnd.size(), back) && back == rnd;
    cout << " X=" << hexBytes(rnd.data(), rnd.size()) << "\n";
    printTest("C-T7 (32 random bytes, first byte 00)", ok);
}

// mode 4: worked key n = 3233, e = 17, d = 2753
static bool modeWorked() {
    banner();
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    CHK(ctx);
    EduKey K;
    CHK(BN_set_word(G(K.n), 3233) && BN_set_word(G(K.e), 17) && BN_set_word(G(K.d), 2753));
    K.k = 2;

    // C-T8: m = 65 -> c = 2790 -> 65
    Bn m = newBn(), c = newBn(), r = newBn();
    CHK(BN_set_word(G(m), 65));
    CHK(rawEncrypt(G(m), K, G(ctx), c) && rawDecrypt(G(c), K, G(ctx), r));
    cout << "\nm = 65 -> c = " << toDec(G(c)) << " -> m' = " << toDec(G(r)) << "\n";
    printTest("C-T8 (c = 2790, decrypts to 65)", toDec(G(c)) == "2790" && toDec(G(r)) == "65");

    // C-T9: m1 = 6, m2 = 7
    Bn m1 = newBn(), m2 = newBn(), c1 = newBn(), c2 = newBn(), cf = newBn(), mf = newBn(), e42 = newBn(), m42 = newBn();
    CHK(BN_set_word(G(m1), 6) && BN_set_word(G(m2), 7) && BN_set_word(G(m42), 42));
    CHK(rawEncrypt(G(m1), K, G(ctx), c1) && rawEncrypt(G(m2), K, G(ctx), c2));
    CHK(BN_mod_mul(G(cf), G(c1), G(c2), G(K.n), G(ctx)));
    CHK(rawEncrypt(G(m42), K, G(ctx), e42) && rawDecrypt(G(cf), K, G(ctx), mf));
    cout << "\nc1 = " << toDec(G(c1)) << ", c2 = " << toDec(G(c2))
         << ", c1*c2 mod n = " << toDec(G(cf)) << ", Enc(42) = " << toDec(G(e42))
         << ", Dec(c1*c2) = " << toDec(G(mf)) << "\n";
    printTest("C-T9 (c1=824, c2=2369, c1*c2=2557=Enc(42), decrypts to 42)",
              toDec(G(c1)) == "824" && toDec(G(c2)) == "2369" && toDec(G(cf)) == "2557" &&
              BN_cmp(G(cf), G(e42)) == 0 && toDec(G(mf)) == "42");
    return true;
}

// mode 5: raw-rsa (C-T10)
static void modeRawRsa() {
    int bits;
    if (!readInt("Bits (512..1024): ", bits))
        return;
    banner();
    EduKey K;
    if (!eduKeyGen(bits, K))
        return;
    runExperiments(K);
}

// mode 6: oaep-demo (C-T11)
static void modeOaep() {
    string pubPath, privPath;
    if (!readStr("Public key file ('R' = randomly generate 3072-bit key): ", pubPath))
        return;

    Key pk(nullptr, EVP_PKEY_free), sk(nullptr, EVP_PKEY_free);
    if (pubPath == "R" || pubPath == "r") {
        sk = genKey(3072);
        if (!sk) return;
        EVP_PKEY_up_ref(G(sk));          // same key object serves as public and private
        pk.reset(G(sk));
    } else {
        if (!readStr("Private key file: ", privPath))
            return;
        pk = loadKey(pubPath, false);
        if (!pk) return;
        sk = loadKey(privPath, true);
        if (!sk) return;
        if (EVP_PKEY_eq(G(pk), G(sk)) != 1) {
            cerr << "Key pair mismatch\n";
            return;
        }
    }
    oaepDemo(G(pk), G(sk));
}

// dispatcher
static bool runMode(int mode) {
    switch (mode) {
        case 0: return false;
        case 1: modeOs2ip();   break;
        case 2: modeI2osp();   break;
        case 3: modeTable();   break;
        case 4: modeWorked();  break;
        case 5: modeRawRsa();  break;
        case 6: modeOaep();    break;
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