#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <filesystem>  
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>    
#include <vector>

using namespace std;

using Key = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bn  = unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Ctx = unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using Bio = unique_ptr<BIO, decltype(&BIO_free_all)>;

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


// =============== Helpers ================
// show menu
static void showMenu() {
    cout << "\n================================================\n"
         << "Select mode (1-5):\n"
         << " 1: Generate educational RSA key\n"
         << " 2: Generate product RSA key\n"
         << " 3: Convert key format PEM <-> DER\n"
         << " 4: Public key info + Key ID\n"
         << " 5: Check key pair info\n"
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

// convert BIGNUM into hex 
string parseHex(const BIGNUM* bn) {
    char *str = BN_bn2hex(bn);
    string res = str ? str : ""; 
    res = "0x" + res;
    OPENSSL_free(str);
    return res;
}

// print BIGNUM in hex and dec
void printResult(const BIGNUM* bn) {
    string hex = parseHex(bn);

    if (hex.empty()) {
        cout << "Error: cannot print result!\n";
        return;
    }
    cout << "\nResult (hex): " << hex;
}

// delete buffer
struct Wipe {
    vector<unsigned char>& v;
    ~Wipe() { 
        if (!v.empty())
            OPENSSL_cleanse(v.data(), v.size()); 
    }
};

void printTest(const char* name, bool ok) { 
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n"; 
}

// print file .der 
void printHex(const vector<unsigned char>& v) {
    static const char* H = "0123456789ABCDEF";
    for (size_t i = 0; i < v.size(); ++i) {
        cout << H[v[i] >> 4] << H[v[i] & 15] << " ";
        if ((i + 1) % 16 == 0 || i + 1 == v.size())
            cout << "\n";
    }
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

// gcd(e, x-1) == 1 ?
bool coprime(const BIGNUM* e, const BIGNUM* x, BN_CTX* ctx) {
    Bn t = newBn(), g = newBn();
    return BN_sub(G(t), x, BN_value_one()) && BN_gcd(G(g), e, G(t), ctx) && BN_is_one(G(g));
}

// ============== File IO ===================
// save key 
bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem) {
    if (isPrivate) {   
        ofstream touch(path, ios::binary | ios::trunc); 
    }

    Bio bio(BIO_new_file(path.c_str(), "wb"), BIO_free_all);
    if (!bio) { 
        cerr << "Cannot save file: " << path << endl; 
        return false; 
    }

    if (isPrivate)  
        CHK(pem ? PEM_write_bio_PKCS8PrivateKey(G(bio), key, nullptr, nullptr, 0, nullptr, nullptr)
                : i2d_PKCS8PrivateKey_bio(G(bio), key, nullptr, nullptr, 0, nullptr, nullptr));
    else            
        CHK(pem ? PEM_write_bio_PUBKEY(G(bio), key) : i2d_PUBKEY_bio(G(bio), key));
    return true;
}

// load key
Key loadKey(const string& path, bool isPrivate) {
    Key key(nullptr, EVP_PKEY_free);

    ifstream f(path, ios::binary);
    if (!f) { 
        cerr << "Cannot open file: " << path << endl; 
        return key; 
    }

    vector<unsigned char> raw((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    Wipe w1{raw};
    if (raw.empty() || raw.size() > (1u << 20)) { 
        cerr << "Empty file or file is too big\n"; 
        return key; 
    }

    vector<unsigned char> der;
    Wipe w2{der};

    // PEM -> DER (kiem tra nhan) hoac coi nhu DER
    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
        char *name = nullptr;
        char *hdr = nullptr;
        unsigned char *buf = nullptr;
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
    } 
    else {
        der = raw;
    }

    // DER -> EVP_PKEY: public = SPKI, private = PKCS#8
    const unsigned char *p = der.data();
    EVP_PKEY *k = nullptr;
    if (isPrivate) {
        PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(der.size()));
        if (info) { 
            k = EVP_PKCS82PKEY(info); 
            PKCS8_PRIV_KEY_INFO_free(info); 
        }
    } 
    else {
        k = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
    }

    if (!k) {
        cerr << "Cannot decrypt key\n";
        ERR_clear_error();
        return key;
    }
    key.reset(k);

    if (p != der.data() + der.size()) {
        cerr << "There is more info after DER obj\n"; 
        key.reset();
        return key;
    }
    
    if (!EVP_PKEY_is_a(G(key), "RSA")) {
        cerr << "This is NOT RSA key\n"; 
        key.reset();
        return key;
    }
    
    if (EVP_PKEY_get_bits(G(key)) < 2048) {
        cerr << "Key len must be more than 2048 bits\n"; 
        key.reset();
        return key;
    }
    return key;
}

// ================= Calculate Params =================
bool rsaFromPrimes(const BIGNUM* p, const BIGNUM* q, const BIGNUM* e) {
    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    CHK(ctx);

    if (BN_cmp(p, q) == 0 || !coprime(e, p, G(ctx)) || !coprime(e, q, G(ctx))) {
        cerr << "Invalid p, q" << endl;
        cerr << "(p == q || gcd(e, p-1) != 1 || gcd(e, q-1) != 1)" << endl;
        return false;
    }

    Bn p1 = newBn(), q1 = newBn(), n = newBn(), phi = newBn(), g = newBn(), lam = newBn();
    Bn dPhi = newBn(), dLam = newBn(), dP = newBn(), dQ = newBn(), qInv = newBn();

    CHK(BN_sub(G(p1), p, BN_value_one()));
    CHK(BN_sub(G(q1), q, BN_value_one()));
    CHK(BN_mul(G(n), p, q, G(ctx)));
    CHK(BN_mul(G(phi), G(p1), G(q1), G(ctx)));                  // phi = (p-1)(q-1)
    CHK(BN_gcd(G(g), G(p1), G(q1), G(ctx)));
    CHK(BN_div(G(lam), nullptr, G(phi), G(g), G(ctx)));         // lambda = phi / gcd(p-1, q-1)
    CHK(BN_mod_inverse(G(dPhi), e, G(phi), G(ctx)));            // d_phi
    CHK(BN_mod_inverse(G(dLam), e, G(lam), G(ctx)));            // d_lambda
    CHK(BN_nnmod(G(dP), G(dPhi), G(p1), G(ctx)));               // dP = d mod (p-1)
    CHK(BN_nnmod(G(dQ), G(dPhi), G(q1), G(ctx)));               // dQ = d mod (q-1)
    CHK(BN_mod_inverse(G(qInv), q, p, G(ctx)));                 // qInv = q^-1 mod p

    cout << "\n===== EDUCATIONAL KEY =====\n";
    cout << "Bit length of n: " << BN_num_bits(G(n)) << endl;
    cout << "n (hex) = " << parseHex(G(n)) << endl;
    cout << "e (hex) = " << parseHex(e) << endl;

    cout << "\n--- Priavte Params ---\n";
    cout << "p = " << parseHex(p) << endl;
    cout << "q = " << parseHex(q) << endl;
    cout << "phi = " << parseHex(G(phi)) << endl;
    cout << "lambda = " << parseHex(G(lam)) << endl;
    cout << "d_phi = " << parseHex(G(dPhi)) << endl; 
    cout << "d_lambda = " << parseHex(G(dLam)) << endl;
    cout << "dP = " << parseHex(G(dP)) << endl; 
    cout << "dQ = " << parseHex(G(dQ)) << endl; 
    cout << "qInv = " << parseHex(G(qInv)) << endl;


    // (i), (ii): e*d = 1 mod phi / mod lambda
    Bn t = newBn();

    CHK(BN_mod_mul(G(t), e, G(dPhi), G(phi), G(ctx)));
    bool okPhi = BN_is_one(G(t));

    CHK(BN_mod_mul(G(t), e, G(dLam), G(lam), G(ctx)));
    bool okLam = BN_is_one(G(t));

    // (iii), (iv) 
    bool okRound = true, okCrt = true;
    Bn m = newBn(), c = newBn(), r1 = newBn(), r2 = newBn(), mp = newBn(), mq = newBn(), h = newBn();
    for (int i = 0; i < 20; ++i) {
        CHK(BN_rand_range(G(m), G(n)));
        CHK(BN_mod_exp(G(c), G(m), e, G(n), G(ctx)));            // c = m^e
        CHK(BN_mod_exp(G(r1), G(c), G(dPhi), G(n), G(ctx)));
        CHK(BN_mod_exp(G(r2), G(c), G(dLam), G(n), G(ctx)));
        if (BN_cmp(G(r1), G(m)) != 0 || BN_cmp(G(r2), G(m)) != 0) 
            okRound = false;

        // CRT: m = mq + q * ((mp - mq) * qInv mod p)
        CHK(BN_mod_exp(G(mp), G(c), G(dP), p, G(ctx)));
        CHK(BN_mod_exp(G(mq), G(c), G(dQ), q, G(ctx)));
        CHK(BN_mod_sub(G(h), G(mp), G(mq), p, G(ctx)));
        CHK(BN_mod_mul(G(h), G(h), G(qInv), p, G(ctx)));
        CHK(BN_mul(G(t), G(h), q, G(ctx)));
        CHK(BN_add(G(t), G(t), G(mq)));
        if (BN_cmp(G(t), G(m)) != 0) 
            okCrt = false;
    }

    cout << "\n--- Test ---\n";
    printTest("(i)   e*d_phi    = 1 (mod phi)", okPhi);
    printTest("(ii)  e*d_lambda = 1 (mod lambda)", okLam);
    printTest("(iii) (m^e)^d = m, ca hai so mu, 20 m ngau nhien", okRound);
    printTest("(iv)  CRT = giai ma truc tiep", okCrt);

    return okPhi && okLam && okRound && okCrt;
}

// ========== Edu RSA key ==========
// 128 <= bits <= 1024
bool rsaParams(const int &bits) {
    if (bits < 128 || bits > 1024) { 
        cerr << "bit len must in [128, 1024]" << endl; 
        return false; 
    }

    Ctx ctx(BN_CTX_new(), BN_CTX_free);
    CHK(ctx);

    Bn p = newBn(), q = newBn(), e = newBn();
    CHK(BN_set_word(G(e), 65537));

    do {   // re-generate neu p == q || gcd(e, p-1) != 1 || gcd(e, q-1) != 1
        CHK(BN_generate_prime_ex2(G(p), bits / 2, 0, nullptr, nullptr, nullptr, G(ctx)));
        CHK(BN_generate_prime_ex2(G(q), bits / 2, 0, nullptr, nullptr, nullptr, G(ctx)));
    } while (BN_cmp(G(p), G(q)) == 0 || !coprime(G(e), G(p), G(ctx)) || !coprime(G(e), G(q), G(ctx)));
    
    return rsaFromPrimes(G(p), G(q), G(e));
}

// ========== Product RSA key ==========
// 2048 / 3072 / 4096 bits 
Key genKey(int bits) {
    Key key(nullptr, EVP_PKEY_free);

    if (bits != 2048 && bits != 3072 && bits != 4096) { 
        cerr << "numbers of bits must be 2048, 3072 hoac 4096\n"; 
        return key; 
    }
    unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *raw = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(G(ctx)) <= 0 || 
        EVP_PKEY_CTX_set_rsa_keygen_bits(G(ctx), bits) <= 0 ||
        EVP_PKEY_generate(G(ctx), &raw) <= 0) {
        ERR_print_errors_fp(stderr);
        return key;
    }
    key.reset(raw);
    return key;
}    

// private/public .pem/.der
bool genKeyFiles(const string& dir, const int &bits) {
    error_code ec;
    filesystem::create_directories(dir, ec);
    if (ec) { 
        cerr << "Khong tao duoc thu muc: " << dir << endl; 
        return false; 
    }

    string priPem = (filesystem::path(dir) / "private.pem").string();
    string priDer = (filesystem::path(dir) / "private.der").string();
    string pubPem = (filesystem::path(dir) / "public.pem").string();
    string pubDer = (filesystem::path(dir) / "public.der").string();

    Key key = genKey(bits);
    if (!key) 
        return false;

    bool ok = saveKey(priPem, G(key), true, true) && 
              saveKey(priDer, G(key), true, false) &&
              saveKey(pubPem, G(key), false, true) && 
              saveKey(pubDer, G(key), false, false);

    if (ok) 
        cout << "File saved: " << priPem << ", " << priDer << ", " << pubPem << ", " << pubDer << endl;
    return ok;
}

// convert key format PER -> DER -> PER
bool convertKey(const string& in, const string& out, bool isPrivate, bool outPem) {
    Key key = loadKey(in, isPrivate);
    if (!key) 
        return false;
    return saveKey(out, G(key), isPrivate, outPem);
}

// get public key ID
string keyId(EVP_PKEY* key) {
    int len = i2d_PUBKEY(key, nullptr);
    if (len <= 0) 
        return "";
    vector<unsigned char> buf(static_cast<size_t>(len));
    unsigned char* p = buf.data();
    i2d_PUBKEY(key, &p);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    if (!EVP_Digest(buf.data(), buf.size(), md, &mdLen, EVP_sha256(), nullptr)) return "";
    return hexBytes(md, mdLen);
}

// get key info
bool keyInfo(const string& path) {
    Key key = loadKey(path, false);
    if (!key) 
        return false;
    BIGNUM* raw = nullptr;

    CHK(EVP_PKEY_get_bn_param(G(key), OSSL_PKEY_PARAM_RSA_E, &raw));
    Bn e(raw, BN_clear_free);

    // DER encoding of the public key (SubjectPublicKeyInfo); same bytes as public.der
    int len = i2d_PUBKEY(G(key), nullptr);
    CHK(len > 0);
    vector<unsigned char> der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    CHK(i2d_PUBKEY(G(key), &p) == len);

    char* eHex = BN_bn2hex(G(e));
    cout << "Algorithm : RSA" << endl;
    cout << "Modulus   : " << EVP_PKEY_get_bits(G(key)) << " bit" << endl;
    cout << "e         : " << eHex << endl;
    cout << "Key ID    : " << keyId(G(key)) << endl;
    OPENSSL_free(eHex);

    cout << "\nDER (SPKI), " << der.size() << " bytes:\n";
    printHex(der);
    return true;
}

bool keyCheck(const string& privPath, const string& pubPath) {
    Key sk = loadKey(privPath, true);
    if (!sk) 
        return false;

    Key pk = loadKey(pubPath, false);
    if (!pk) 
        return false;

    auto run = [](EVP_PKEY* k, int (*fn)(EVP_PKEY_CTX*)) {
        unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr), EVP_PKEY_CTX_free);
        bool ok = c && fn(G(c)) == 1;
        ERR_clear_error();
        return ok;
    };

    bool ok1 = run(G(pk), EVP_PKEY_public_check);
    bool ok2 = run(G(sk), EVP_PKEY_private_check);
    bool ok3 = run(G(sk), EVP_PKEY_pairwise_check);
    bool ok4 = (EVP_PKEY_eq(G(sk), G(pk)) == 1);

    printTest("public_check", ok1);
    printTest("private_check", ok2);
    printTest("pairwise_check", ok3);
    printTest("EVP_PKEY_eq (private vs public)", ok4);

    bool match = ok1 && ok2 && ok3 && ok4;
    cout << (match ? "MATCH\n" : "MISMATCH\n");
    return match;
}

// hexdump 
bool hexDump(const string& path) {
    ifstream f(path, ios::binary);
    if (!f) {
        cerr << "Cannot open file: " << path << endl;
        return false;
    }

    vector<unsigned char> raw((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    Wipe w1{raw};
    if (raw.empty() || raw.size() > (1u << 20)) {
        cerr << "Empty file or file is too big\n";
        return false;
    }

    vector<unsigned char> der;
    Wipe w2{der};

    string_view sv(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (sv.find("-----BEGIN") != string_view::npos) {
        Bio bio(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), BIO_free_all);
        char *name = nullptr;
        char *hdr = nullptr;
        unsigned char *buf = nullptr;
        long n = 0;

        if (!bio || !PEM_read_bio(G(bio), &name, &hdr, &buf, &n)) {
            cerr << "Invalid PEM\n";
            ERR_clear_error();
            return false;
        }

        cout << "PEM label: " << name << endl;
        der.assign(buf, buf + n);

        OPENSSL_cleanse(buf, static_cast<size_t>(n));
        OPENSSL_free(name);
        OPENSSL_free(hdr);
        OPENSSL_free(buf);
    }
    else {
        der = raw;
    }

    static const char* H = "0123456789ABCDEF";
    cout << "DER length: " << der.size() << " bytes\n";
    for (size_t i = 0; i < der.size(); ++i) {
        cout << H[der[i] >> 4] << H[der[i] & 15];
        if ((i + 1) % 16 == 0 || i + 1 == der.size())
            cout << "\n";
    }
    return true;
}

// ================== runMode ==============
// mode 1
static void modeEduKey() {
    int bits;
    if (!readInt("Bits (128..1024): ", bits)) 
        return;
    rsaParams(bits);
}

// mode 2 
static void modeGenKey() {
    int bits;
    string dir;
    if (!readInt("Bits (2048/3072/4096): ", bits) || 
        !readStr("Output directory: ", dir)) 
        return;

    genKeyFiles(dir, bits);
}

// mode 3
static void modeConvert() {
    int type, fmt;
    string in, out;
    if (!readInt("Key type (1 = public, 2 = private): ", type) ||
        !readStr("Input file: ", in) || 
        !readStr("Output file: ", out) ||
        !readInt("Output format (1 = PEM, 2 = DER): ", fmt)) 
        return;

    if ((type != 1 && type != 2) || (fmt != 1 && fmt != 2)) {
        cout << "Invalid choice!\n";
        return;
    }
    if (convertKey(in, out, type == 2, fmt == 1))
        cout << "Converted -> " << out << endl;
}

// mode 4
static void modeInfo() {
    string pub;
    if (!readStr("Public key file: ", pub)) 
        return;
    keyInfo(pub);
}

// mode 5
static void modeCheck() {
    string pri, pub;
    if (!readStr("Private key file: ", pri) || 
        !readStr("Public key file: ", pub)) 
        return;
    keyCheck(pri, pub);
}

// dispatcher
static bool runMode(int mode) {
    switch (mode) {
        case 0: return false;
        case 1: modeEduKey();  break;   // rsaParams
        case 2: modeGenKey();  break;   // genKeyFiles
        case 3: modeConvert(); break;   // convertKey
        case 4: modeInfo();    break;   // keyInfo
        case 5: modeCheck();   break;   // keyCheck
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