#include "shared.hpp"
#include "ecdsa.hpp"

#include <openssl/ec.h>

#include <cstring>

using namespace std;

// ===================================================================================
// Core math 
// ===================================================================================

// --------- X25519 -> Wei25519 & P-384 ---------
static Curve ecdsa::wei25519() {
    Big p = (Big(1) << 255) - Big(19), A(486662), i3 = Big(3).inv(p);
    Curve C;
    C.name = "Wei25519"; 
    C.p = p; 
    C.h = 8;
    C.a = (Big(3) + p * p - A * A % p) * i3 % p;
    C.b = (Big(2) * A * A * A + p * p - Big(9) * A) * Big(27).inv(p) % p;
    C.G = Point{(Big(9) + A * i3) % p,
                Big::hex2bn("20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9")};
    C.n = (Big(1) << 252) + Big::hex2bn("14def9dea2f79cd65812631a5cf5d3ed");
    return C;
}

static Curve ecdsa::p384() {
    Curve C;
    C.name = "P-384"; 
    C.h = 1;
    C.p = Big::hex2bn("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");
    C.a = C.p - Big(3);
    C.b = Big::hex2bn("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef");
    C.G = Point{Big::hex2bn("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
                Big::hex2bn("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")};
    C.n = Big::hex2bn("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    return C;
}

static Curve ecdsa::curveByName(const string &name) {
    return (name == "P-384" || name == "secp384r1") ? p384() : wei25519();
}

// --------- hash -> integer, RFC 6979 nonce ---------
static Big ecdsa::bits2int(const Curve &C, const Bytes &b) {
    Big x = Big::Bytes2BN(b);
    int excess = (int)b.size() * 8 - C.n.bits();
    return excess > 0 ? x >> excess : x;
}

static Big ecdsa::rfc6979_k(const Curve &C, const Big &d, const Bytes &h1, const char *hash) {
    size_t qlen = (C.n.bits() + 7) / 8;
    Bytes x = d.BN2Bytes(qlen), 
        h = (bits2int(C, h1) % C.n).BN2Bytes(qlen);
    Bytes V(h1.size(), 0x01), 
        K(h1.size(), 0x00);

    K = HMAC_(hash, K, cat({V, Bytes{0x00}, x, h})); 
    V = HMAC_(hash, K, V);
    K = HMAC_(hash, K, cat({V, Bytes{0x01}, x, h})); 
    V = HMAC_(hash, K, V);

    while (true) {
        Bytes T;
        while (T.size() < qlen) { 
            V = HMAC_(hash, K, V);
            T = cat({T, V}); 
        }
        T.resize(qlen);
        Big k = bits2int(C, T);
        if (!k.is_zero() && k < C.n) 
            return k;
        K = HMAC_(hash, K, cat({V, Bytes{0x00}})); 
        V = HMAC_(hash, K, V);
    }
}

// --------- ECDSA ---------

static ecdsa::Sig ecdsa::sign(const Curve &C, const Big &d, const Bytes &msg, const char *hash,
                const Big *fixed_k = nullptr) {
    Bytes h1 = H(hash, msg);
    Big e = bits2int(C, h1) % C.n;
    Big k = fixed_k ? *fixed_k : rfc6979_k(C, d, h1, hash);
    Big r = C.mul(k, C.G).x % C.n;
    Big s = k.inv(C.n) * (e + r * d) % C.n;
    return {r, s};
}

static bool ecdsa::verify(const Curve &C, const Point &Q, const Bytes &msg, const Sig &sg,
                    const char *hash) {
    if (sg.r.is_zero() || sg.s.is_zero() || sg.r >= C.n || sg.s >= C.n) 
        return false;
    if (Q.inf || !C.on_curve(Q) || !C.mul(C.n, Q).inf) 
        return false;        // public-key validation

    Big e = bits2int(C, H(hash, msg)) % C.n, 
        w = sg.s.inv(C.n);
    Point R = C.add(C.mul(e * w % C.n, C.G), 
        C.mul(sg.r * w % C.n, Q));
    return !R.inf && R.x % C.n == sg.r;
}

static Bytes ecdsa::der_encode(const Sig &sg) {
    ECDSA_SIG *e = ECDSA_SIG_new();
    ECDSA_SIG_set0(e, BN_dup(sg.r.b), BN_dup(sg.s.b));
    unsigned char *p = nullptr; 
    int n = i2d_ECDSA_SIG(e, &p);
    Bytes out(p, p + n); 
    OPENSSL_free(p); 
    ECDSA_SIG_free(e);
    return out;
}

static bool ecdsa::der_decode(const Bytes &der, Sig &sg) {
    const unsigned char *p = der.data();
    ECDSA_SIG *e = d2i_ECDSA_SIG(nullptr, &p, (long)der.size());
    if (!e) 
        return false;
    BN_copy(sg.r.b, ECDSA_SIG_get0_r(e)); 
    BN_copy(sg.s.b, ECDSA_SIG_get0_s(e));
    ECDSA_SIG_free(e);
    return true;
}

// --------- key file I/O ---------
static bool ecdsa::load_key(const string &path, Curve &C, Big &d, Point &Q, bool &hasPriv) {
    auto m = load_params(path.c_str());
    if (!m.count("curve") || !m.count("Q")) 
        return false;
    C = curveByName(m["curve"]);
    if (m.count("p") && Big::hex2bn(m["p"]) != C.p) // explicit params must match
        return false;      

    hasPriv = m.count("d") > 0;
    if (hasPriv)
        d = Big::hex2bn(m["d"]);

    Bytes q = hex2bytes(m["Q"]);
    if (q.empty() || (q.size() - 1) % 2 != 0) 
        return false;

    size_t L = (q.size() - 1) / 2;
    Q = Point{Big::Bytes2BN(Bytes(q.begin() + 1, q.begin() + 1 + L)),
              Big::Bytes2BN(Bytes(q.begin() + 1 + L, q.end()))};
    return true;
}

static bool ecdsa::save_key(const string &path, const Curve &C, const Big *d, const Point &Q) {
    ofstream f(path);
    if (!f) 
        return false;
    f << "curve = " << (C.name == "P-384" ? "secp384r1" : "Wei25519") << "\n";
    if (d) 
        f << "d = " << d -> BN2Hex() << "\n";
    size_t L = (size_t)(C.p.bits() + 7) / 8;
    Bytes q = {0x04};
    Bytes x = Q.x.BN2Bytes(L),
        y = Q.y.BN2Bytes(L);

    q.insert(q.end(), x.begin(), x.end());
    q.insert(q.end(), y.begin(), y.end());
    f << "Q = " << tohex(q) << "\n";
    return (bool)f;
}

// ===================================================================================
// DLL - extern "C" API
// ===================================================================================
#if defined(NT_BUILD_DLL)

// curve: "Wei25519" or "P-384" (any other value falls back to Wei25519).
// Writes a key file (curve, d, Q) to key_txt_out. Returns 1 on success.
NT_API int nt_ecdsa_keygen(const char *curve, const char *key_txt_out) {
    try {
        if (!key_txt_out) 
            return 0;
        Curve C = curveByName(curve ? curve : "");
        Big d = Big::random_below(C.n - Big(1)) + Big(1);   // d in [1, n-1]
        Point Q = C.mul(d, C.G);
        return save_key(key_txt_out, C, &d, Q) ? 1 : 0;
    } 
    catch (...) { return 0; }
}

// hash: "SHA256" (Wei25519) or "SHA384" (P-384). key_txt must contain a private key (d).
// sig/siglen: caller-provided buffer; *siglen is capacity on input, DER length on output.
NT_API int nt_ecdsa_sign(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                          unsigned char *sig, size_t *siglen) {
    try {
        if (!hash || !key_txt || !sig || !siglen || (!msg && len)) 
            return 0;
        Curve C; 
        Big d; 
        Point Q; 
        bool hasPriv;

        if (!load_key(key_txt, C, d, Q, hasPriv) || !hasPriv) 
            return 0;
        Bytes der = der_encode(sign(C, d, Bytes(msg, msg + len), hash));
        if (*siglen < der.size()) 
            return 0;
        memcpy(sig, der.data(), der.size());
        *siglen = der.size();
        return 1;
    } 
    catch (...) { return 0; }
}

// key_txt may be a public OR private key file (only Q is used).
NT_API int nt_ecdsa_verify(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                            const unsigned char *sig, size_t siglen) {
    try {
        if (!hash || !key_txt || (!msg && len) || (!sig && siglen)) 
            return -1;
        Curve C; 
        Big d; 
        Point Q; 
        bool hasPriv;

        if (!load_key(key_txt, C, d, Q, hasPriv)) 
            return -1;
        Sig sg;
        if (!der_decode(Bytes(sig, sig + siglen), sg)) 
            return -1;
        return verify(C, Q, Bytes(msg, msg + len), sg, hash) ? 1 : 0;
    } 
    catch (...) { return -1; }
}

#endif // NT_BUILD_DLL

// ===================================================================================
// EXE - interactive CLI 
// ===================================================================================
#if defined(NT_BUILD_EXE)

#include <iostream>
#include <limits>

static void flush_line() { cin.ignore(numeric_limits<streamsize>::max(), '\n'); }

static void do_keygen() {
    cout << "Curve (1 = Wei25519, 2 = P-384): ";
    int cc; cin >> cc;
    Curve C = (cc == 2) ? p384() : wei25519();
    Big d = Big::random_below(C.n - Big(1)) + Big(1);
    Point Q = C.mul(d, C.G);
    cout << "Output file name (e.g. key.txt): ";
    string path; cin >> path;
    if (save_key(path, C, &d, Q))
        cout << "Key pair written to " << path << " (curve " << C.name << ")\n";
    else
        cout << "ERROR: cannot write " << path << "\n";
}

static void do_sign() {
    string keyPath, hash, msg, sigPath;
    cout << "Private-key file (must contain d): "; cin >> keyPath;
    cout << "Hash (SHA256 for Wei25519, SHA384 for P-384): "; cin >> hash;
    cout << "Message to sign: "; flush_line(); getline(cin, msg);
    cout << "Output signature file: "; cin >> sigPath;

    Curve C; Big d; Point Q; bool hasPriv;
    if (!load_key(keyPath, C, d, Q, hasPriv) || !hasPriv) {
        cout << "ERROR: cannot read a private key from " << keyPath << "\n";
        return;
    }
    Bytes m(msg.begin(), msg.end());
    Bytes der = der_encode(sign(C, d, m, hash.c_str()));
    ofstream f(sigPath, ios::binary);
    if (!f) { cout << "ERROR: cannot write " << sigPath << "\n"; return; }
    f.write((const char *)der.data(), (streamsize)der.size());
    cout << "ECDSA/" << C.name << " signature (" << der.size() << " bytes, DER) written to "
         << sigPath << "\n";
}

static void do_verify() {
    string keyPath, hash, msg, sigPath;
    cout << "Public-key file: "; cin >> keyPath;
    cout << "Hash used when signing: "; cin >> hash;
    cout << "Message: "; flush_line(); getline(cin, msg);
    cout << "Signature file: "; cin >> sigPath;

    Curve C; Big d; Point Q; bool hasPriv;
    if (!load_key(keyPath, C, d, Q, hasPriv)) { cout << "ERROR: cannot read key\n"; return; }
    ifstream f(sigPath, ios::binary);
    if (!f) { cout << "ERROR: cannot open " << sigPath << "\n"; return; }
    Bytes der((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    Sig sg;
    if (!der_decode(der, sg)) { cout << "ERROR: malformed DER signature\n"; return; }
    Bytes m(msg.begin(), msg.end());
    cout << (verify(C, Q, m, sg, hash.c_str()) ? "Signature OK" : "Signature INVALID") << "\n";
}

static void do_selftest() {
    Bytes m = {'L', 'a', 'b', '0', '6'}, m2 = {'L', 'a', 'b', '0', '7'};
    for (Curve C : {wei25519(), p384()}) {
        const char *h = C.name == "P-384" ? "SHA384" : "SHA256";
        Big d = Big::random_below(C.n - Big(1)) + Big(1);
        Point Q = C.mul(d, C.G);
        Sig s = sign(C, d, m, h);
        cout << C.name << " cofactor " << C.h << ": G on curve " << C.on_curve(C.G)
             << ", nG = O " << C.mul(C.n, C.G).inf << "; valid " << verify(C, Q, m, s, h)
             << ", tampered " << verify(C, Q, m2, s, h)
             << ", DER " << der_encode(s).size() << " bytes\n";
    }
}

// Task E1: two signatures with one reused nonce leak the private key.
static void do_nonce_reuse_demo() {
    Curve C = wei25519();
    Big d = Big::random_below(C.n - Big(1)) + Big(1);
    Point Q = C.mul(d, C.G);
    Big k = Big::random_below(C.n - Big(1)) + Big(1);           // the SAME k, reused (insecure)

    string m1s, m2s;
    cout << "Message 1: "; flush_line(); getline(cin, m1s);
    cout << "Message 2: "; getline(cin, m2s);
    Bytes m1(m1s.begin(), m1s.end()), m2(m2s.begin(), m2s.end());

    Sig s1 = sign(C, d, m1, "SHA256", &k), s2 = sign(C, d, m2, "SHA256", &k);
    cout << "both valid: " << verify(C, Q, m1, s1, "SHA256") << " " << verify(C, Q, m2, s2, "SHA256")
         << "  same r (as expected): " << (s1.r == s2.r) << "\n";

    const Big &n = C.n;    // attacker side: public data only (Q, m1, m2, s1, s2)
    Big e1 = bits2int(C, H("SHA256", m1)) % n, e2 = bits2int(C, H("SHA256", m2)) % n;
    Big kk = (e1 + n - e2) * ((s1.s + n - s2.s) % n).inv(n) % n;      // k = (e1-e2)/(s1-s2)
    Big dd = (s1.s * kk + n - e1) % n * s1.r.inv(n) % n;              // d = (s1*k - e1)/r
    cout << "recovered k == k: " << (kk == k) << ", recovered d == d: " << (dd == d) << "\n";
}

static void do_wei25519_check() {
    cout << "Path to an X25519 export file (lines 'priv = hex2bn' and 'pub = hex2bn'): ";
    string path; cin >> path;
    auto m = load_params(path.c_str());
    if (!m.count("priv") || !m.count("pub")) { cout << "ERROR: missing priv/pub fields\n"; return; }
    Curve C = wei25519();
    Bytes kb = hex2bytes(m["priv"]), pub = hex2bytes(m["pub"]);
    kb[0] &= 248; kb[31] &= 127; kb[31] |= 64;                        // RFC 7748 clamping
    Big k = Big::Bytes2BN(Bytes(kb.rbegin(), kb.rend()));
    Point R = C.mul(k, C.G);
    Bytes u = ((R.x + C.p - Big(486662) * Big(3).inv(C.p) % C.p) % C.p).BN2Bytes(32);
    Bytes u_le(u.rbegin(), u.rend());
    cout << "OpenSSL X25519 public key: " << tohex(pub) << "\n"
         << "k*G on Wei25519, as u    : " << tohex(u_le) << "\n"
         << "same point: " << (u_le == pub ? "True" : "False") << "\n";
}

int main() {
    while (true) {
        cout << "\n===== ecdsa_scratch (Lab 06, Task C) =====\n"
             << " 1. Generate a key pair (Wei25519 / P-384)\n"
             << " 2. Sign a message\n"
             << " 3. Verify a signature\n"
             << " 4. Self-test\n"
             << " 5. Wei25519 <-> X25519 equivalence check\n"
             << " 6. Nonce-reuse attack demo (Task E1)\n"
             << " 0. Exit\n"
             << "Choose: ";
        int choice;
        if (!(cin >> choice)) break;

        switch (choice) {
            case 0: return 0;
            case 1: do_keygen(); break;
            case 2: do_sign(); break;
            case 3: do_verify(); break;
            case 4: do_selftest(); break;
            case 5: do_wei25519_check(); break;
            case 6: do_nonce_reuse_demo(); break;
            default: cout << "Invalid choice\n";
        }
    }
    return 0;
}

#endif // NT_BUILD_EXE