#include "rsa.hpp"

#include <openssl/rand.h>
#include <chrono>
#include <cstring>
#include <stdexcept>

using namespace std;

namespace rsadsa {
    // ------------ 1. key generation -----------
    bool is_probable_prime(const Big &n, int rounds) {  // Miller-Rabin
        if (rounds <= 0) return false;
        if (n < Big(4))
            return n == Big(2) || n == Big(3);
        if (!n.bit(0))
            return false;

        Big n1 = n - Big(1);
        Big d = n1;
        int r = 0;

        while (!d.bit(0)) {     // n - 1 = 2^r d, d odd
            d = d >> 1;
            r++;
        }

        for (int i = 0; i < rounds; i++) {
            Big a;
            if (BN_priv_rand_range(a.b, (n - Big(3)).b) != 1)
                throw runtime_error("Random base generation failed");
            a = a + Big(2); // base in [2, n-2]
            Big x = a.powm(d, n);
            if (x == Big(1) || x == n1)
                continue;
            bool witness = true;
            for (int j = 1; j < r && witness; j++) {
                x = x.powm(Big(2), n);
                if (x == n1)
                    witness = false;
            }
            if (witness)
                return false;           // a proves n composite
        }
        return true;
    }

    Big gen_prime(int bits, const Big &e) {
        while (true) {
            Big c;
            if (BN_priv_rand(c.b, bits, BN_RAND_TOP_TWO, BN_RAND_BOTTOM_ODD) != 1)
                throw runtime_error("Random candidate generation failed");
            if (is_probable_prime(c) && Big::gcd(e, c - Big(1)) == Big(1))
                return c;
        }
    }

    static Big carmichael(const RsaKey &k) {
        Big p1 = k.p - Big(1);
        Big q1 = k.q - Big(1);
        return p1 * q1 / Big::gcd(p1, q1);
    }

    RsaKey keygen(int bits, unsigned long e_) {
        RsaKey k;
        if ((bits != 2048 && bits != 3072 && bits != 4096) || e_ < 3 || e_ % 2 == 0)
            return k;
        k.e = Big(e_);
        k.p = gen_prime(bits / 2, k.e);
        do {
            k.q = gen_prime(bits / 2, k.e);
        } while (k.q == k.p);

        k.n = k.p * k.q;
        k.d = k.e.inv(carmichael(k));
        return k;
    }

    // --------------------- 2. the RSA primitives --------------------
    Big rsasp1(const RsaKey &k, const Big &m) { // s = m^d mod n with the CRT
        Big sp = m.powm(k.d % (k.p - Big(1)), k.p);
        Big sq = m.powm(k.d % (k.q - Big(1)), k.q);
        Big h = k.q.inv(k.p) * (sp + k.p - sq % k.p) % k.p; // Garner recombination
        return sq + h * k.q;
    }

    Big rsavp1(const RsaKey &k, const Big &s) { // m = s^e mod n
        return s.powm(k.e, k.n); 
    } 

    size_t k_len(const RsaKey &k) {
        return (k.n.bits() + 7) / 8; 
    }

    // ---------- 3. EMSA-PKCS1-v1_5 (RFC 8017, 9.2) ----------
    Bytes digest_info(const char *h) { // DER header of DigestInfo
        if (!strcmp(h, "SHA256"))
            return hex2bytes("3031300d060960864801650304020105000420");
        if (!strcmp(h, "SHA512"))
            return hex2bytes("3051300d060960864801650304020305000440");
        if (strcmp(h, "SHA384")) return {};
        return hex2bytes("3041300d060960864801650304020205000430"); // SHA384
    }

    Bytes emsa_pkcs1(const Bytes &msg, size_t em_len, const char *h) {
        Bytes prefix = digest_info(h);
        if (prefix.empty()) 
            return {};
        Bytes digest = H(h, msg);
        Bytes t = cat({prefix, digest});
        if (digest.empty() || em_len < t.size() + 11) 
            return {};
        Bytes em(em_len, 0xFF);
        em[0] = 0x00;
        em[1] = 0x01;
        em[em_len - t.size() - 1] = 0x00;
        memcpy(em.data() + em_len - t.size(), t.data(), t.size());
        return em;
    }

    // ------------ 4. EMSA-PSS (RFC 8017, 9.1) ----------
    Bytes mgf1(const Bytes &seed, size_t len, const char *h) {
        Bytes out;
        for (uint32_t c = 0; out.size() < len; c++) {
            Bytes counter = {(unsigned char)(c >> 24), (unsigned char)(c >> 16),
                             (unsigned char)(c >> 8), (unsigned char)c};
            Bytes digest = H(h, cat({seed, counter}));
            if (digest.empty()) 
                return {};
            out.insert(out.end(), digest.begin(), digest.end());
        }
        out.resize(len);
        return out;
    }

    Bytes pss_encode(const Bytes &msg, int em_bits, const char *h, size_t salt_len) {
        if (em_bits <= 0 || em_bits > 4096) 
            return {};
        Bytes mh = H(h, msg);
        size_t hl = mh.size(),
               sl = salt_len ? salt_len : hl,
               em_len = (em_bits + 7) / 8;

        if (!hl || em_len < hl + 2 || sl > em_len - hl - 2) 
            return {};
        Bytes salt(sl);
        if (RAND_bytes(salt.data(), (int)sl) != 1) 
            return {};

        Bytes Hh = H(h, cat({Bytes(8, 0), mh, salt})); // H' = H(0^64 || mHash || salt)
        if (Hh.size() != hl) 
            return {};
        Bytes db(em_len - sl - hl - 2, 0);
        db.push_back(0x01);
        db = cat({db, salt}); // PS || 01 || salt

        Bytes mask = mgf1(Hh, em_len - hl - 1, h);
        if (mask.size() != db.size()) 
            return {};
        for (size_t i = 0; i < db.size(); i++)
            db[i] ^= mask[i];
        db[0] &= 0xFF >> (8 * em_len - em_bits); // keep EM < n
        return cat({db, Hh, Bytes{0xBC}});
    }

    bool pss_verify(const Bytes &msg, const Bytes &em, int em_bits, const char *h) {
        if (em_bits <= 0 || em_bits > 4096) 
            return false;
        Bytes mh = H(h, msg);
        size_t hl = mh.size(),
               sl = hl,
               em_len = (em_bits + 7) / 8;

        if (!hl || em.size() != em_len || em_len < hl + sl + 2 || em.back() != 0xBC)
            return false;
        Bytes db(em.begin(), em.begin() + (em_len - hl - 1)),
              Hh(em.begin() + (em_len - hl - 1), em.end() - 1);

        if (db[0] & ~(0xFF >> (8 * em_len - em_bits)) & 0xFF)
            return false;

        Bytes mask = mgf1(Hh, db.size(), h);
        if (mask.size() != db.size()) 
            return false;
        for (size_t i = 0; i < db.size(); i++)
            db[i] ^= mask[i];
        db[0] &= 0xFF >> (8 * em_len - em_bits);

        size_t ps = em_len - hl - sl - 2;
        for (size_t i = 0; i < ps; i++)
            if (db[i] != 0)
                return false;

        if (db[ps] != 0x01)
            return false;

        Bytes salt(db.end() - sl, db.end());
        return H(h, cat({Bytes(8, 0), mh, salt})) == Hh;
    }

    // --------- 5. the two signature schemes ----------
    static bool public_ok(const RsaKey &k) {
        return k.n.bits() >= 2048 && k.n.bits() <= 4096 && k.n.bit(0)
            && k.e >= Big(3) && k.e.bit(0) && k.e < k.n;
    }

    static bool private_ok(const RsaKey &k) {
        return public_ok(k) && !k.d.is_zero() && k.p >= Big(3) && k.q >= Big(3)
            && k.p != k.q && k.p * k.q == k.n && k.e * k.d % carmichael(k) == Big(1);
    }

    Bytes sign(const RsaKey &k, const Bytes &msg, bool pss, size_t salt_len) {
        if (!private_ok(k)) 
            return {};
        Bytes em = pss ? pss_encode(msg, k.n.bits() - 1, "SHA384", salt_len)
                       : emsa_pkcs1(msg, k_len(k));
        if (em.empty()) 
            return {};
        Big m = Big::Bytes2BN(em);
        Big s = rsasp1(k, m);
        if (rsavp1(k, s) != m) 
            return {};
        return s.BN2Bytes(k_len(k));
    }

    bool verify(const RsaKey &k, const Bytes &msg, const Bytes &sig, bool pss) {
        if (!public_ok(k) || sig.size() != k_len(k)) 
            return false;
        Big s = Big::Bytes2BN(sig);
        if (s >= k.n) 
            return false;
        Big m = rsavp1(k, s);
        if (pss) {
            int em_bits = k.n.bits() - 1;
            if (m.bits() > em_bits) 
                return false;
            return pss_verify(msg, m.BN2Bytes((em_bits + 7) / 8), em_bits);
        }
        // Compare every byte, including the padding and DigestInfo.
        return m.BN2Bytes(k_len(k)) == emsa_pkcs1(msg, k_len(k));
    }

    bool save_key(const char *path, const RsaKey &k, bool priv) {
        if (!path || !public_ok(k) || (priv && !private_ok(k))) 
            return false;
        ofstream out(path);
        out << "type = RSA-" << k.n.bits() << endl;
        out << "n = " << k.n.BN2Hex() << endl 
            << "e = " << k.e.BN2Hex() << endl;
        if (priv) {
            out << "d = " << k.d.BN2Hex() << endl;
            out << "p = " << k.p.BN2Hex() << "\nq = " << k.q.BN2Hex() << endl;
        }
        out.close();
        return !out.fail();
    }

    bool save_keypair(const string &dir_path, const RsaKey &k) {
        if (dir_path.empty()) 
            return false;
        return save_key((dir_path + "/private.txt").c_str(), k, true)
            && save_key((dir_path + "/public.txt").c_str(), k, false);
    }

    RsaKey load_key(const char *path) {
        if (!path) 
            return {};
        auto m = load_params(path);
        if (!m.count("n") || !m.count("e")) 
            return {};
        for (const char *name : {"n", "e", "d", "p", "q"}) {
            if (!m.count(name)) 
                continue;
            const string &v = m[name];
            if (v.empty() || v.size() > 1024 || v.find_first_not_of("0123456789abcdefABCDEF") != string::npos)
                return {};
        }
        RsaKey k;
        k.n = Big::hex2bn(m["n"]);
        k.e = Big::hex2bn(m["e"]);
        if (m.count("d") && m.count("p") && m.count("q")) {
            k.d = Big::hex2bn(m["d"]);
            k.p = Big::hex2bn(m["p"]);
            k.q = Big::hex2bn(m["q"]);
        }
        return k;
    }

    static bool time_crt(const RsaKey &k, const Bytes &msg) {
        using Clock = chrono::steady_clock;
        const int rounds = 20;
        Big m = Big::Bytes2BN(emsa_pkcs1(msg, k_len(k)));
        Big crt, plain;
        auto start = Clock::now();
        for (int i = 0; i < rounds; ++i)
            crt = rsasp1(k, m);
        auto middle = Clock::now();
        for (int i = 0; i < rounds; ++i)
            plain = m.powm(k.d, k.n);
        auto end = Clock::now();
        double a = chrono::duration<double, milli>(middle - start).count() / rounds;
        double b = chrono::duration<double, milli>(end - middle).count() / rounds;
        if (a <= 0 || b <= 0 || crt != plain || rsavp1(k, crt) != m) return false;
        printf("RSA-3072 (%d rounds): CRT %.3f ms, plain %.3f ms, plain/CRT %.2fx, identical: 1\n",
               rounds, a, b, b / a);
        return true;
    }

    int selftest() {
        auto start = chrono::steady_clock::now();
        RsaKey k = keygen(3072);
        double t = chrono::duration<double>(chrono::steady_clock::now() - start).count();
        printf("keygen 3072 bits: %.2f s, n has %d bits\n", t, k.n.bits());
        if (k.n.bits() != 3072 || !private_ok(k)) return 1;
        puts("e*d mod lambda(n) = 1");
        Bytes msg = {'L', 'a', 'b', '0', '6'};
        Bytes changed = {'L', 'a', 'b', '0', '7'};
        for (bool pss : {false, true}) {
            Bytes s = sign(k, msg, pss);
            Bytes second = sign(k, msg, pss);
            bool valid = verify(k, msg, s, pss);
            bool tampered = verify(k, changed, s, pss);
            bool same = s == second;
            printf("RSA-%-5s valid: %d tampered: %d deterministic: %d\n",
                   pss ? "PSS" : "PKCS1", valid, tampered, same);
            if (!valid || tampered || same == pss || !verify(k, msg, second, pss)) return 1;
        }
        return time_crt(k, msg) ? 0 : 1;
    }

    // ===== Task E ========
    // Task E2: a glitch in the mod-q half of the CRT; one faulty signature factors n.
    static void attack_crt_fault() {
        RsaKey k = keygen(2048);
        Bytes msg = {'N', 'T', '2', '2', '0', '5'};
        Big m = Big::Bytes2BN(emsa_pkcs1(msg, k_len(k))); // public: anyone can encode msg
        Big sp = m.powm(k.d % (k.p - Big(1)), k.p);
        Big sq = m.powm(k.d % (k.q - Big(1)), k.q);

        if (sq.bit(100))
            BN_clear_bit(sq.b, 100);
        else BN_set_bit(sq.b, 100); // the fault: one bit of sq flips

        Big bad = sq + k.q.inv(k.p) * (sp + k.p - sq % k.p) % k.p * k.q;
        printf("faulty signature valid: %d\n", verify(k, msg, bad.BN2Bytes(k_len(k)), false));

        Big g = Big::gcd((rsavp1(k, bad) + k.n - m) % k.n, k.n); // attacker: n, e, msg, bad only
        printf("gcd(s^e - m, n) is a prime factor of n: %d (%d bits)\n", g == k.p || g == k.q, g.bits());

        Big q2 = k.n / g, lam = (g - Big(1)) * (q2 - Big(1)) / Big::gcd(g - Big(1), q2 - Big(1));
        printf("private exponent recovered: %d\n", k.e.inv(lam) == k.d);
        printf("verify-before-release would catch it (s^e != m): %d\n", rsavp1(k, bad) != m);
    }

    // Task E3: Bleichenbacher 2006, e = 3, a verifier that parses from the left and ignores trailing bytes.
    static bool lax_verify(const RsaKey &k, const Bytes &msg, const Bytes &sig) {
        Bytes em = rsavp1(k, Big::Bytes2BN(sig)).BN2Bytes(k_len(k));
        if (em[0] != 0x00 || em[1] != 0x01)
            return false;
        size_t i = 2;
        while (em[i] == 0xFF)
            i++;
        if (em[i++] != 0x00)
            return false;
        Bytes t = cat({digest_info("SHA384"), H("SHA384", msg)});
        return Bytes(em.begin() + i, em.begin() + i + t.size()) == t; // the bug: what follows t is ignored
    }

    static Big icbrt(const Big &x) {    // smallest s with s^3 >= x
        Big lo(0),
            hi = Big(1) << (x.bits() / 3 + 2);
        while (lo < hi) {
            Big mid = (lo + hi) >> 1;
            if (mid * mid * mid < x)
                lo = mid + Big(1);
            else
                hi = mid;
        }
        return lo;
    }

    static void attack_bb06() {
        RsaKey k = keygen(3072, 3);
        Bytes msg = {'g', 'r', 'a', 'd', 'e', '=', '1', '0'};
        Bytes prefix = cat({Bytes{0x00, 0x01, 0xFF, 0x00}, digest_info("SHA384"), H("SHA384", msg)}); // 71 bytes
        Bytes block = prefix; block.resize(k_len(k), 0x00);
        Big s = icbrt(Big::Bytes2BN(block)); // no private key used
        Bytes forged = s.BN2Bytes(k_len(k));
        printf("forged s: %d bits, s^3 < n: %d\n", s.bits(), s * s * s < k.n);
        printf("lax verifier accepts the forgery: %d\n", lax_verify(k, msg, forged));
        printf("strict verifier (re-encode, compare): %d\n", verify(k, msg, forged, false));
    }
} 

#if defined(NT_BUILD_DLL)

NT_API int nt_rsa_keygen(const char *dir_path, int bits, unsigned long e) {
    if (!dir_path || !*dir_path) 
        return 0;
    try {
        return rsadsa::save_keypair(dir_path, rsadsa::keygen(bits, e));
    } 
    catch (...) { return 0; }
}

NT_API int nt_rsa_sign(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                       unsigned char *sig, size_t *siglen) {
    if (!pad || (strcmp(pad, "pkcs1") && strcmp(pad, "pss"))) 
        return 0;
    if (!key_txt || (!msg && len) || !sig || !siglen) 
        return 0;
    try {
        rsadsa::RsaKey k = rsadsa::load_key(key_txt);
        if (*siglen < rsadsa::k_len(k)) 
            return 0;

        Bytes data;
        if (len) 
            data.assign(msg, msg + len);

        Bytes s = rsadsa::sign(k, data, !strcmp(pad, "pss"));
        if (s.empty()) 
            return 0;
        memcpy(sig, s.data(), s.size());
        *siglen = s.size();
        return 1;
    } 
    catch (...) { return 0; }
}

NT_API int nt_rsa_verify(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                         const unsigned char *sig, size_t siglen) {
    if (!pad || (strcmp(pad, "pkcs1") && strcmp(pad, "pss"))) 
        return 0;
    if (!key_txt || (!msg && len) || !sig || !siglen) 
        return 0;
    try {
        rsadsa::RsaKey k = rsadsa::load_key(key_txt);
        if (siglen != rsadsa::k_len(k)) 
            return 0;
        
        Bytes data;
        if (len) 
            data.assign(msg, msg + len);
        return rsadsa::verify(k, data, Bytes(sig, sig + siglen), !strcmp(pad, "pss"));
    } 
    catch (...) { return 0; }
}

// Task E: E2, E3
// Khong nhan tham so dau vao. Tu sinh khoa rieng va in ket qua ra stdout.
NT_API int nt_rsa_attack_crt_fault(void) {
    try {
        rsadsa::attack_crt_fault();
        return 1;
    }
    catch (...) { return 0; }
}

NT_API int nt_rsa_attack_bb06(void) {
    try {
        rsadsa::attack_bb06();
        return 1;
    }
    catch (...) { return 0; }
}

#endif


#if defined(NT_BUILD_EXE)

int rsadsa::run_cli(int argc, char **argv) {
    string cmd = argc > 1 ? argv[1] : "";
    if (cmd == "selftest" && argc == 2) 
        return selftest();

    if (cmd == "keygen" && argc == 4) {
        string bits = argv[2];
        if (bits != "2048" && bits != "3072" && bits != "4096") {
            fputs("Expected 2048, 3072 or 4096 bits\n", stderr);
            return 2;
        }
        RsaKey k = keygen(stoi(bits));
        if (!save_key(argv[3], k, true)) {
            fprintf(stderr, "Cannot write key to %s\n", argv[3]);
            return 1;
        }
        printf("RSA-%d key written to %s\n", k.n.bits(), argv[3]);
        return 0;
    }

    if ((cmd == "sign" || cmd == "verify") && argc == 6) {
        string pad = argv[2];
        // Checkpoint B only. Verification always expects a SHA-384 sized salt.
        bool experiment = cmd == "sign" && pad == "pss32";
        if (pad != "pkcs1" && pad != "pss" && !experiment) return 2;
        bool pss = pad == "pss" || experiment;
        RsaKey k = load_key(argv[3]);
        if (!public_ok(k) || !ifstream(argv[4], ios::binary)) {
            fputs("Invalid key or unreadable message\n", stderr);
            return 1;
        }
        Bytes msg = read_file(argv[4]);
        if (cmd == "sign") {
            Bytes s = sign(k, msg, pss, experiment ? 32 : 0);
            if (s.empty() || !write_file(argv[5], s)) {
                fputs("Signing or writing signature failed\n", stderr);
                return 1;
            }
            printf("RSA-%s signature written to %s\n", argv[2], argv[5]);
            return 0;
        }
        bool ok = verify(k, msg, read_file(argv[5]), pss);
        puts(ok ? "Signature OK" : "Signature INVALID");
        return ok ? 0 : 1;
    }

    if (cmd == "crt-fault" && argc == 2) {
        attack_crt_fault();
        return 0;
    }
    if (cmd == "bb06" && argc == 2) {
        attack_bb06();
        return 0;
    }

    fputs("usage: rsa_scratch selftest | keygen BITS KEY.txt | sign pkcs1|pss|pss32 KEY.txt msg sig"
          " | verify pkcs1|pss KEY.txt msg sig | crt-fault | bb06\n", stderr);
    return 2;
}

int main(int argc, char **argv) {
    try {
        return rsadsa::run_cli(argc, argv);
    } catch (const exception &e) {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
#endif
