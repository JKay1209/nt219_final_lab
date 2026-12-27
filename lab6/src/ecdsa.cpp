#include "ecdsa.hpp"

#include <openssl/ec.h>
#include <cstring>
#include <iostream>
#include <limits>   

using namespace std;


static void flush_line() {
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

namespace ecdsa {
    // --------- X25519 -> Wei25519 & P-384 ---------
    Curve wei25519() {
        Big p = (Big(1) << 255) - Big(19), A(486662), i3 = Big(3).inv(p);
        Curve C;
        C.name = "Wei25519";
        C.p = p;
        C.h = 8;
        C.a = (Big(3) + p - A * A) * i3 % p;
        C.b = (Big(2) * A * A * A - Big(9) * A) * Big(27).inv(p) % p;
        C.G = Point{(Big(9) + A * i3) % p,
                    Big::hex2bn("20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9")};
        C.n = (Big(1) << 252) + Big::hex2bn("14def9dea2f79cd65812631a5cf5d3ed");
        return C;
    }

    Curve p384() {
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

    Curve curveByName(const string &name) {
        if (name == "P-384" || name == "secp384r1" || name == "EC-P384") 
            return p384();
        if (name == "Wei25519" || name == "EC-Wei25519") 
            return wei25519();
        return {};
    }

    static bool valid_hash(const char *hash) {
        return hash && (!strcmp(hash, "SHA256") || !strcmp(hash, "SHA384"));
    }

    // --------- hash -> integer, RFC 6979 nonce ---------
    Big bits2int(const Curve &C, const Bytes &b) {
        Big x = Big::Bytes2BN(b);
        int excess = (int)b.size() * 8 - C.n.bits();
        return excess > 0 ? x >> excess : x;
    }

    Big rfc6979_k(const Curve &C, const Big &d, const Bytes &h1, const char *hash) {
        if (!valid_hash(hash) || h1.empty() || d < Big(1) || d >= C.n) 
            return {};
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
                if (V.empty()) 
                    return {};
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
    Sig sign(const Curve &C, const Big &d, const Bytes &msg, const char *hash, const Big *fixed_k) {
        if (!valid_hash(hash) || d < Big(1) || d >= C.n) 
            return {};
        Bytes h1 = H(hash, msg);
        Big k = fixed_k ? *fixed_k : rfc6979_k(C, d, h1, hash);   // dùng k cố định nếu được truyền vào 
        if (k.is_zero() || k >= C.n) 
            return {};
        Big e = bits2int(C, h1);
        Point R = C.mul(k, C.G);
        if (R.inf) 
            return {};
        Big r = R.x % C.n;
        Big s = k.inv(C.n) * (e + r * d) % C.n;
        if (r.is_zero() || s.is_zero()) 
            return {};
        return {r, s};
    }

    bool verify(const Curve &C, const Point &Q, const Bytes &msg, const Sig &sg, const char *hash) {
        if (!valid_hash(hash) || sg.r < Big(1) || sg.s < Big(1) || sg.r >= C.n || sg.s >= C.n)
            return false;
        if (Q.inf || Q.x < Big(0) || Q.y < Big(0) || Q.x >= C.p || Q.y >= C.p)
            return false;
        if (!C.on_curve(Q) || !C.mul(C.n, Q).inf) 
            return false;

        Bytes digest = H(hash, msg);
        if (digest.empty()) 
            return false;
        Big e = bits2int(C, digest);
        Big w = sg.s.inv(C.n);
        Point R = C.add(C.mul(e * w % C.n, C.G), C.mul(sg.r * w % C.n, Q));
        return !R.inf && R.x % C.n == sg.r;
    }

    // The OpenSSL ECDSA_SIG object is used only to encode and decode DER.
    Bytes der_encode(const Sig &sg) {
        if (sg.r < Big(1) || sg.s < Big(1)) 
            return {};
        ECDSA_SIG *e = ECDSA_SIG_new();
        BIGNUM *r = BN_dup(sg.r.b);
        BIGNUM *s = BN_dup(sg.s.b);
        if (!e || !r || !s || !ECDSA_SIG_set0(e, r, s)) {
            BN_free(r);
            BN_free(s);
            ECDSA_SIG_free(e);
            return {};
        }
        unsigned char *p = nullptr;
        int n = i2d_ECDSA_SIG(e, &p);
        Bytes out;
        if (n > 0) 
            out.assign(p, p + n);
        OPENSSL_free(p);
        ECDSA_SIG_free(e);
        return out;
    }

    bool der_decode(const Bytes &der, Sig &sg) {
        if (der.empty() || der.size() > 104) 
            return false;
        const unsigned char *p = der.data();
        ECDSA_SIG *e = d2i_ECDSA_SIG(nullptr, &p, (long)der.size());
        if (!e) 
            return false;
        bool ok = p == der.data() + der.size() && BN_copy(sg.r.b, ECDSA_SIG_get0_r(e))
                  && BN_copy(sg.s.b, ECDSA_SIG_get0_s(e));
        ECDSA_SIG_free(e);
        return ok && der_encode(sg) == der;
    }

    // --------- key files ---------
    static bool is_hex(const string &value, size_t length) {
        return value.size() == length && length > 0 &&
               value.find_first_not_of("0123456789ABCDEFabcdef") == string::npos;
    }

    static Bytes point_bytes(const Curve &C, const Point &P) {
        size_t len = (C.p.bits() + 7) / 8;
        return cat({Bytes{0x04}, P.x.BN2Bytes(len), P.y.BN2Bytes(len)});
    }

    bool load_key(const string &path, Curve &C, Big &d, Point &Q, bool &hasPriv) {
        auto m = load_params(path.c_str());

        // Wei25519 exported with explicit parameters, P-384 as secp384r1.
        bool explicit_curve = m["curve"] == "explicit";
        C = explicit_curve ? wei25519() : curveByName(m["curve"]);
        if (C.name.empty()) 
            return false;
        size_t len = (C.p.bits() + 7) / 8;
        if (explicit_curve || m.count("p")) {
            for (const char *name : {"p", "a", "b", "n"})
                if (!is_hex(m[name], 2 * len)) 
                    return false;
            if (Big::hex2bn(m["p"]) != C.p || Big::hex2bn(m["a"]) != C.a ||
                Big::hex2bn(m["b"]) != C.b || Big::hex2bn(m["n"]) != C.n) 
                    return false;
            if (!is_hex(m["G"], 2 + 4 * len) || hex2bytes(m["G"]) != point_bytes(C, C.G))
                return false;
        }
        if (!is_hex(m["Q"], 2 + 4 * len)) 
            return false;
        Bytes q = hex2bytes(m["Q"]);
        if (q[0] != 0x04) 
            return false;
        Q = Point{Big::Bytes2BN(Bytes(q.begin() + 1, q.begin() + 1 + len)),
                  Big::Bytes2BN(Bytes(q.begin() + 1 + len, q.end()))};

        hasPriv = m.count("d") > 0;
        d = Big(0);
        if (hasPriv) {
            const string &value = m["d"];
            if (value.size() > 2 * len || !is_hex(value, value.size())) 
                return false;
            d = Big::hex2bn(value);
            if (d < Big(1) || d >= C.n) 
                return false;
        }
        return true;
    }

    bool save_key(const string &path, const Curve &C, const Big *d, const Point &Q) {
        ofstream f(path);
        if (!f) 
            return false;
        f << "curve = " << (C.name == "P-384" ? "secp384r1" : "Wei25519") << endl;
        if (d) 
            f << "d = " << d->BN2Hex() << endl;
        f << "Q = " << tohex(point_bytes(C, Q)) << endl;
        f.close();
        return !f.fail();
    }

    static bool generate(const Curve &C, Big &d, Point &Q) {
        if (C.name.empty()) 
            return false;
        Big range = C.n - Big(1);
        if (BN_priv_rand_range(d.b, range.b) != 1) 
            return false;
        d = d + Big(1);
        Q = C.mul(d, C.G);
        return !Q.inf && C.on_curve(Q);
    }

    bool keygen(const string &curve, const string &path) {
        Curve C = curveByName(curve);
        Big d;
        Point Q;
        return generate(C, d, Q) && save_key(path, C, &d, Q);
    }

    Bytes sign_file(const char *hash, const string &key, const Bytes &msg) {
        Curve C;
        Big d;
        Point Q;
        bool hasPriv;
        if (!load_key(key, C, d, Q, hasPriv) || !hasPriv) 
            return {};
        Point expected = C.mul(d, C.G);
        if (expected.inf || expected.x != Q.x || expected.y != Q.y) 
            return {};
        return der_encode(sign(C, d, msg, hash));
    }

    int verify_file(const char *hash, const string &key, const Bytes &msg, const Bytes &der) {
        Curve C;
        Big d;
        Point Q;
        Sig sg;
        bool hasPriv;
        if (!valid_hash(hash) || !load_key(key, C, d, Q, hasPriv) || !der_decode(der, sg))
            return -1;
        return verify(C, Q, msg, sg, hash) ? 1 : 0;
    }

    // --------- C5: self-test and RFC 6979 Appendix A.2.6 ---------
    int selftest() {
        Bytes msg = {'L', 'a', 'b', '0', '6'};
        Bytes changed = {'L', 'a', 'b', '0', '7'};
        for (const Curve &C : {wei25519(), p384()}) {
            const char *hash = C.name == "P-384" ? "SHA384" : "SHA256";
            Big d;
            Point Q;
            if (!generate(C, d, Q)) 
                return 1;
            bool on = C.on_curve(C.G);
            bool order = C.mul(C.n, C.G).inf;
            Bytes der = der_encode(sign(C, d, msg, hash));
            Sig sg;
            if (!der_decode(der, sg)) 
                return 1;
            bool valid = verify(C, Q, msg, sg, hash);
            bool tampered = verify(C, Q, changed, sg, hash);
            printf("%-9s cofactor %lu: G on curve %d, nG = O %d; valid %d, tampered %d, DER %zu bytes\n",
                   C.name.c_str(), C.h, on, order, valid, tampered, der.size());
            if (!on || !order || !valid || tampered) 
                return 1;
        }

        Big x = Big::hex2bn("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA"
                            "9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5");
        Sig sg = sign(p384(), x, Bytes{'s', 'a', 'm', 'p', 'l', 'e'}, "SHA384");
        bool ok = sg.r == Big::hex2bn("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA7"
                                      "3D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46")
               && sg.s == Big::hex2bn("99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526"
                                      "203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8");
        printf("RFC 6979 P-384/SHA-384 test vector: %s\n", ok ? "OK" : "MISMATCH");
        return ok ? 0 : 1;
    }

    int wei25519_check(const char *path) {
        auto m = load_params(path);
        if (!is_hex(m["priv"], 64) || !is_hex(m["pub"], 64)) {
            fputs("Expected a Task A X25519 export\n", stderr);
            return 1;
        }
        Curve C = wei25519();
        Bytes kb = hex2bytes(m["priv"]), pub = hex2bytes(m["pub"]);
        // RFC 7748 clamping. X25519 uses little-endian byte strings.
        kb[0] &= 248;
        kb[31] &= 127;
        kb[31] |= 64;
        Big k = Big::Bytes2BN(Bytes(kb.rbegin(), kb.rend()));
        Point R = C.mul(k, C.G);
        if (R.inf)
            return 1;
        Big u = (R.x + C.p - Big(486662) * Big(3).inv(C.p) % C.p) % C.p;
        Bytes be = u.BN2Bytes(32);
        Bytes le(be.rbegin(), be.rend());
        printf("OpenSSL X25519 public key: %s\n", tohex(pub).c_str());
        printf("k*G on Wei25519, as u    : %s\n", tohex(le).c_str());
        printf("same point: %s\n", le == pub ? "True" : "False");
        return le == pub ? 0 : 1;
    }

    // ===== Task E1 =====
    // two signatures with one reused nonce leak the private key.
    void nonce_reuse_attack() {
        Curve C = wei25519();
        Big d = Big::random_below(C.n - Big(1)) + Big(1);
        Point Q = C.mul(d, C.G);
        Big k = Big::random_below(C.n - Big(1)) + Big(1);           // the SAME k, reused (insecure)

        string m1s, m2s;
        cout << "Message 1: "; flush_line(); 
        getline(cin, m1s);
        cout << "Message 2: "; flush_line(); 
        getline(cin, m2s);
        Bytes m1(m1s.begin(), m1s.end()),
             m2(m2s.begin(), m2s.end());

        Sig s1 = sign(C, d, m1, "SHA256", &k), 
            s2 = sign(C, d, m2, "SHA256", &k);
        cout << "both valid: " << verify(C, Q, m1, s1, "SHA256") << " " << verify(C, Q, m2, s2, "SHA256")
            << "  same r (as expected): " << (s1.r == s2.r) << endl;

        const Big &n = C.n;    // attacker side: public data only (Q, m1, m2, s1, s2)
        Big e1 = bits2int(C, H("SHA256", m1)) % n, 
            e2 = bits2int(C, H("SHA256", m2)) % n;
        Big kk = (e1 + n - e2) * ((s1.s + n - s2.s) % n).inv(n) % n;      // k = (e1-e2)/(s1-s2)
        Big dd = (s1.s * kk + n - e1) % n * s1.r.inv(n) % n;              // d = (s1*k - e1)/r
        cout << "recovered k == k: " << (kk == k) << ", recovered d == d: " << (dd == d) << endl;
    }
} 


#if defined(NT_BUILD_DLL)

NT_API int nt_ecdsa_keygen(const char *curve, const char *key_txt_out) {
    if (!curve || !key_txt_out) 
        return 0;
    try {
        return ecdsa::keygen(curve, key_txt_out);
    } 
    catch (...) { return 0; }
}

NT_API int nt_ecdsa_sign(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                         unsigned char *sig, size_t *siglen) {
    if (!hash || !key_txt || (!msg && len) || !sig || !siglen) 
        return 0;
    try {
        Bytes data;
        if (len) 
            data.assign(msg, msg + len);
        Bytes der = ecdsa::sign_file(hash, key_txt, data);
        if (der.empty() || *siglen < der.size()) 
            return 0;
        memcpy(sig, der.data(), der.size());
        *siglen = der.size();
        return 1;
    } 
    catch (...) { return 0; }
}

NT_API int nt_ecdsa_verify(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                           const unsigned char *sig, size_t siglen) {
    if (!hash || !key_txt || (!msg && len) || !sig || !siglen || siglen > 104) 
        return -1;
    try {
        Bytes data;
        if (len) 
            data.assign(msg, msg + len);
        return ecdsa::verify_file(hash, key_txt, data, Bytes(sig, sig + siglen));
    } 
        catch (...) { return -1; }
}

NT_API int nt_nonce_reuse_attack() {
    try {
        ecdsa::nonce_reuse_attack();
        return 1;
    } 
    catch (...) { return 0; }
}
#endif


#if defined(NT_BUILD_EXE)

static int process_message(const string &cmd, const string &key, const Bytes &msg,
                           const string &path, const char *hash) {
    if (cmd == "sign") {
        Bytes der = ecdsa::sign_file(hash, key, msg);
        if (der.empty() || path == key || !write_file(path.c_str(), der)) {
            fputs("Cannot sign or write signature\n", stderr);
            return 1;
        }
        printf("ECDSA signature (%zu bytes, DER) written to %s\n", der.size(), path.c_str());
        return 0;
    }
    int result = ecdsa::verify_file(hash, key, msg, read_file(path.c_str()));
    puts(result == 1 ? "Signature OK" : "Signature INVALID");
    if (result < 0) fputs("Check the key, hash and DER signature\n", stderr);
    return result == 1 ? 0 : 1;
}

static int menu() {
    string choice, key, hash, text, path;
    while (true) {
        cout << "\n===== ecdsa_scratch (Lab 06, Task C) =====\n"
             << " 1. Generate a key pair (Wei25519 / P-384)\n"
             << " 2. Sign a message\n"
             << " 3. Verify a signature\n"
             << " 4. Self-test\n"
             << " 5. Wei25519 <-> X25519 equivalence check\n"
             << " 0. Exit\nChoose: ";
        if (!getline(cin, choice) || choice == "0") return 0;
        if (choice == "1") {
            string curve;
            cout << "Curve (1 = Wei25519, 2 = P-384): ";
            getline(cin, curve);
            if (curve == "1") curve = "Wei25519";
            if (curve == "2") curve = "P-384";
            cout << "Output key file: ";
            getline(cin, key);
            if (ecdsa::keygen(curve, key)) cout << "Key pair written to " << key << endl;
            else cout << "Key generation failed\n";
        } else if (choice == "2" || choice == "3") {
            cout << (choice == "2" ? "Private-key file: " : "Public-key file: ");
            getline(cin, key);
            cout << "Hash (SHA256 or SHA384): ";
            getline(cin, hash);
            cout << "Message: ";
            getline(cin, text);
            cout << "Signature file: ";
            getline(cin, path);
            process_message(choice == "2" ? "sign" : "verify", key,
                            Bytes(text.begin(), text.end()), path, hash.c_str());
        } else if (choice == "4") {
            if (ecdsa::selftest()) cout << "Self-test failed\n";
        } else if (choice == "5") {
            cout << "X25519 export file: ";
            getline(cin, path);
            ecdsa::wei25519_check(path.c_str());
        } else cout << "Invalid choice\n";
    }
}

int ecdsa::run_cli(int argc, char **argv) {
    if (argc == 1) return menu();
    string cmd = argv[1];
    if (cmd == "selftest" && argc == 2) return selftest();
    if (cmd == "wei25519-check" && argc == 3) return wei25519_check(argv[2]);
    if (cmd == "keygen" && argc == 4) {
        if (!keygen(argv[2], argv[3])) {
            fputs("Key generation failed\n", stderr);
            return 1;
        }
        printf("Key pair written to %s\n", argv[3]);
        return 0;
    }

    if ((cmd == "sign" || cmd == "verify") && argc == 6) {
        if (!ifstream(argv[3], ios::binary) || (cmd == "sign" && !strcmp(argv[3], argv[4]))) {
            fputs("Invalid message path\n", stderr);
            return 1;
        }
        return process_message(cmd, argv[2], read_file(argv[3]), argv[4], argv[5]);
    }

    if (cmd == "nonce-reuse-attack" && argc == 2) {
        nonce_reuse_attack();
        return 0;
    }

    fputs("usage: ecdsa_scratch selftest | keygen Wei25519|P-384 KEY.txt | "
          "sign|verify KEY.txt msg sig SHA256|SHA384 | wei25519-check X.txt | nonce-reuse-attack\n", stderr);
    return 2;
}

int main(int argc, char **argv) {
    try {
        return ecdsa::run_cli(argc, argv);
    } catch (const exception &e) {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}

#endif
