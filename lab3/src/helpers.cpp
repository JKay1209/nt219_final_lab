#include "helpers.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <filesystem>
#include <fstream>
#include <iostream>

static const size_t MAX_OS2IP_BYTES = 1024;  
static const size_t MAX_DEC_DIGITS  = 10000;

// ---------- RAII ----------
Bn  newBn(BIGNUM* p) { return Bn(p ? p : BN_new(), BN_clear_free); }
Ctx newCtx() { return Ctx(BN_CTX_new(), BN_CTX_free); }
Key newKey(EVP_PKEY* p) { return Key(p, EVP_PKEY_free); }

// ---------- Xóa bí mật ----------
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

// ---------- BIGNUM -> chuỗi ----------
string parseDec(const BIGNUM* x) {
    char* s = BN_bn2dec(x);
    string r = s ? s : "";
    OPENSSL_free(s);
    return r;
}

string parseHex(const BIGNUM* bn) {
    char *str = BN_bn2hex(bn);
    string res = str ? str : ""; 
    res = "0x" + res;
    OPENSSL_free(str);
    return res;
}

// input: string -> bytes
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

// ---------- File ----------
bool readFile(const string& path, Bytes& b) {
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

// ----------- Key -----------
bool saveKey(const string& path, EVP_PKEY* key, bool isPrivate, bool pem) {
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

Key loadKey(const string& path, bool isPrivate) {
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
            k = isPrivate ? PEM_read_bio_PrivateKey(G(bio), nullptr, 0, nullptr)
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

// ---------- Ngẫu nhiên ----------
Bytes randBytes(size_t n) {
    Bytes b(n);
    if (n > 0 && RAND_bytes(b.data(), static_cast<int>(n)) != 1) b.clear();
    return b;
}

// ---------- In kết quả ----------
// test result
void printTest(const string& name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}

// result
static void printResult(const BIGNUM* bn) {
    string dec = parseDec(bn);
    string hex = parseHex(bn);

    if (dec.empty() || hex.empty()) {
        cout << "Error: cannot print result!\n";
        return;
    }
    cout << "\nResult (dec): " << dec << endl;
    cout << "\nResult (hex): " << hex;
}

// error
static void errorMsg(const char* msg) {
    cout << "Loi: " << msg << "\n\n";
    ERR_clear_error();
}

// print file .der -> hexdump
void printHex(const vector<unsigned char>& v) {
    static const char* H = "0123456789ABCDEF";
    for (size_t i = 0; i < v.size(); ++i) {
        cout << H[v[i] >> 4] << H[v[i] & 15] << " ";
        if ((i + 1) % 16 == 0 || i + 1 == v.size())
            cout << "\n";
    }
}

// ---------- Read mode --------------
// Đọc mode: EOF -> 0 (thoát), nhập sai -> -1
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

// read bignum 
static bool readBN(const string& var, BIGNUM* out) {
    string s;
    cout << var;
    if (!(cin >> s)) 
        return false;

    if (s.empty() || s.find_first_not_of("0123456789") != string::npos) {
        cout << "Error: only none negative integer!\n";
        return false;
    }

    int temp = BN_dec2bn(&out, s.c_str());
    if (temp == 0 || s.size() > 10000 || static_cast<size_t>(temp) != s.size()) {
        cout << "Error: cannot convert decimal into BIGNUM!\n";
        return false;
    }
    return true;
}

// read int
static bool readInt(const char* msg, int& v) {
    cout << msg;
    if (cin >> v) return true;
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    cout << "Invalid number!\n";
    return false;
}

// read string
static bool readStr(const char* msg, string& s) {
    cout << msg;
    return static_cast<bool>(cin >> s);   
}