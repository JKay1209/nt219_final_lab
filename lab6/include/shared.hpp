#pragma once

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

#if defined(NT_BUILD_EXE) && defined(NT_BUILD_DLL)
    #error "Select only one: NT_BUILD_EXE or NT_BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif

#if defined(NT_BUILD_DLL)
  #if defined(_WIN32)
    #define NT_API extern "C" __declspec(dllexport)
  #else
    #define NT_API extern "C" __attribute__((visibility("default")))
  #endif
#else
  #define NT_API extern "C"
#endif

using namespace std;
using Bytes = vector<unsigned char>;

// ======================== Big: integers of any size ========================================
inline BN_CTX *bn_ctx() { thread_local BN_CTX *c = BN_CTX_new(); return c; }

class Big {
    public:
        BIGNUM *b;
        Big() : b(BN_new()) {}
        Big(unsigned long w) : b(BN_new()) { 
            BN_set_word(b, w); 
        }
        Big(const Big &o) : b(BN_dup(o.b)) {}
        Big &operator=(const Big &o) { 
            if (this != &o) 
                BN_copy(b, o.b); 
            return *this; 
        }
        ~Big() { BN_free(b); }

        static Big hex2bn(const string &h) { 
            Big r; 
            BN_hex2bn(&r.b, h.c_str()); 
            return r; 
        }

        static Big Bytes2BN(const Bytes &v) { // OS2IP
            Big r; 
            BN_bin2bn(v.data(), (int)v.size(), r.b); 
            return r; 
        } 

        Bytes BN2Bytes(size_t len) const {  // I2OSP
            Bytes v(len); 
            BN_bn2binpad(b, v.data(), (int)len); 
            return v; 
        }

        string BN2Dec() const { 
            char *s = BN_bn2dec(b); 
            string r(s); 
            OPENSSL_free(s); 
            return r; 
        }

        string BN2Hex() const { 
            char *s = BN_bn2hex(b); 
            string r(s); 
            OPENSSL_free(s); 
            return r; 
        }

        int bits() const { return BN_num_bits(b); }
        bool bit(int i) const { return BN_is_bit_set(b, i); }
        bool is_zero() const { return BN_is_zero(b); }

        friend Big operator+(const Big &x, const Big &y) { 
            Big r;
            BN_add(r.b, x.b, y.b); 
            return r; 
        }

        friend Big operator-(const Big &x, const Big &y) { 
            Big r; 
            BN_sub(r.b, x.b, y.b); 
            return r; 
        }

        friend Big operator*(const Big &x, const Big &y) { 
            Big r; 
            BN_mul(r.b, x.b, y.b, bn_ctx()); 
            return r; 
        }
        friend Big operator/(const Big &x, const Big &y) { 
            Big r; 
            BN_div(r.b, nullptr, x.b, y.b, bn_ctx()); 
            return r; 
        }
        friend Big operator%(const Big &x, const Big &y) { 
            Big r; 
            BN_nnmod(r.b, x.b, y.b, bn_ctx()); 
            return r; 
        } // in [0, y)
        friend Big operator<<(const Big &x, int k) { 
            Big r; 
            BN_lshift(r.b, x.b, k); 
            return r; 
        }
        friend Big operator>>(const Big &x, int k) { 
            Big r; 
            BN_rshift(r.b, x.b, k); 
            return r; 
        }

        friend bool operator==(const Big &x, const Big &y) { 
            return BN_cmp(x.b, y.b) == 0; 
        }

        friend bool operator!=(const Big &x, const Big &y) { 
            return BN_cmp(x.b, y.b) != 0; 
        }

        friend bool operator<(const Big &x, const Big &y) { 
            return BN_cmp(x.b, y.b) < 0; 
        }

        friend bool operator>=(const Big &x, const Big &y) { 
            return BN_cmp(x.b, y.b) >= 0; 
        }

        Big powm(const Big &e, const Big &n) const { // b^e mod n
            Big r; 
            BN_mod_exp(r.b, b, e.b, n.b, bn_ctx()); 
            return r; 
        } 

        Big inv(const Big &n) const { // b^-1 mod n
            Big r; 
            BN_mod_inverse(r.b, b, n.b, bn_ctx()); 
            return r; 
        } 

        static Big gcd(const Big &x, const Big &y) { 
            Big r; 
            BN_gcd(r.b, x.b, y.b, bn_ctx()); 
            return r; 
        }

        static Big random_bits(int bits) { 
            Big r;
            BN_rand(r.b, bits, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); 
            return r; 
        }

        static Big random_below(const Big &n) {  // [0, n)
            Big r; 
            BN_rand_range(r.b, n.b); 
            return r; 
        } 
};

// A0: square-and-multiply for the numerical example, not for private keys.
inline Big powm_sm(Big m, Big e, Big n) {
    Big r = Big(1) % n;
    for (int i = e.bits() - 1; i >= 0; --i) {
        r = r * r % n;
        if (e.bit(i)) r = r * m % n;
    }
    return r;
}

// ====== E(F_p): points and the group law
struct Point {
    Big x, y;
    bool inf = false; // true = the point at infinity O
    static Point O() { 
        Point P; 
        P.inf = true; 
        return P; 
    }
};

struct Curve {  // y^2 = x^3 + a x + b over F_p, G of prime order n
    string name; Big p, a, b, n; Point G; unsigned long h;
    bool on_curve(const Point &P) const {
        return P.inf || (P.y * P.y) % p == (P.x * P.x * P.x + a * P.x + b) % p;
    }

    Point add(const Point &P, const Point &Q) const { // chord-and-tangent rule
        if (P.inf) 
            return Q;
        if (Q.inf) 
            return P;
        if (P.x == Q.x && (P.y + Q.y) % p == Big(0)) // P + (-P) = O
            return Point::O(); 
        Big lam = (P.x == Q.x && P.y == Q.y)
            ? (Big(3) * P.x * P.x + a) * (Big(2) * P.y).inv(p) % p // tangent slope
            : (Q.y + p - P.y) * ((Q.x + p - P.x) % p).inv(p) % p; // chord slope
        Point R;
        R.x = (lam * lam + Big(2) * p - P.x - Q.x) % p;
        R.y = (lam * ((P.x + p - R.x) % p) + p - P.y) % p;
        return R;
    }

    Point mul(const Big &k, const Point &P) const { // double-and-add, left to right
        Point R = Point::O();
        for (int i = k.bits() - 1; i >= 0; i--) {
            R = add(R, R);
            if (k.bit(i)) R = add(R, P);
        }
        return R;
    }
};

// ======= R_q: polynomials for ML-DSA
constexpr int64_t Q = 8380417; // q = 2^23 - 2^13 + 1
constexpr int N = 256;

struct Poly {
    array<int64_t, N> c{}; // c[0] + c[1] X + ... + c[255] X^255, each in [0, q)
    Poly operator+(const Poly &o) const { 
        Poly r; 
        for (int i = 0; i < N; i++) 
            r.c[i] = (c[i] + o.c[i]) % Q; 
        return r; 
    }

    Poly operator-(const Poly &o) const { 
        Poly r; 
        for (int i = 0; i < N; i++) 
            r.c[i] = (c[i] - o.c[i] + Q) % Q; 
        return r; 
    }

    Poly operator*(int scalar) const {
        Poly r;
        for (int i = 0; i < N; i++)
            r.c[i] = (c[i] * scalar % Q + Q) % Q;
        return r;
    }

    Poly operator*(const Poly &o) const { // schoolbook product with X^256 = -1 (Task D uses the NTT)
        Poly r;
        for (int i = 0; i < N; i++)
            for (int j = 0; j < N; j++) {
                int k = i + j;
                int64_t t = c[i] * o.c[j] % Q;
                if (k < N) 
                    r.c[k] = (r.c[k] + t) % Q; 
                else 
                    r.c[k - N] = (r.c[k - N] - t + Q) % Q;
            }
        return r;
    }
};

// ======= bytes, hashes, files, key files
inline Bytes cat(initializer_list<Bytes> parts) {
    Bytes r; 
    for (const Bytes &p : parts) 
        r.insert(r.end(), p.begin(), p.end()); 
    return r;
}

inline Bytes H(const char *alg, const Bytes &in) { // fixed-length hash: "SHA256", "SHA384", ...
    unsigned char out[EVP_MAX_MD_SIZE]; 
    unsigned int n = 0;
    EVP_Digest(in.data(), in.size(), out, &n, EVP_get_digestbyname(alg), nullptr);
    return Bytes(out, out + n);
}

inline Bytes XOF(const char *alg, const Bytes &in, size_t outlen) { // "SHAKE128" / "SHAKE256", any length
    Bytes out(outlen);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_get_digestbyname(alg), nullptr);
    EVP_DigestUpdate(c, in.data(), in.size());
    EVP_DigestFinalXOF(c, out.data(), outlen);
    EVP_MD_CTX_free(c);
    return out;
}

inline Bytes HMAC_(const char *alg, const Bytes &key, const Bytes &data) {
    unsigned char out[EVP_MAX_MD_SIZE]; 
    unsigned int n = 0;
    HMAC(EVP_get_digestbyname(alg), key.data(), (int)key.size(), data.data(), data.size(), out, &n);
    return Bytes(out, out + n);
}

inline Bytes hex2bytes(const string &h) {
    Bytes r; 
    for (size_t i = 0; i + 1 < h.size(); i += 2) 
        r.push_back((unsigned char)stoi(h.substr(i, 2), nullptr, 16));
    return r;
}

inline string tohex(const Bytes &v) {
    static const char *d = "0123456789abcdef"; 
    string s;
    for (unsigned char x : v) { 
        s += d[x >> 4]; 
        s += d[x & 15]; 
    }
    return s;
}

inline Bytes read_file(const char *path) {
    ifstream f(path, ios::binary); 
    return Bytes(istreambuf_iterator<char>(f), {});
}

inline bool write_file(const char *path, const Bytes &v) {
    ofstream f(path, ios::binary);
    if (f.write((const char *)v.data(), (streamsize)v.size()))
        return true;
    return false;
}

// "name = HEX" lines written by `ossl_sig export` (Task A4)
inline map<string, string> load_params(const char *path) {
    map<string, string> m; 
    ifstream f(path); 
    string line;
    while (getline(f, line)) {
        size_t eq = line.find('=');
        if (eq == string::npos)
            continue;
        auto trim = [](string s) {
            s.erase(0, s.find_first_not_of(" \t\r")); 
            s.erase(s.find_last_not_of(" \t\r") + 1); 
            return s; 
        };
        m[trim(line.substr(0, eq))] = trim(line.substr(eq + 1));
    }
    return m;
}
