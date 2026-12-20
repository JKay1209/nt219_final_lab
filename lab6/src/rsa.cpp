#include "shared.hpp"
#include "rsa.hpp"

#include <openssl/rand.h>
#include <chrono>
#include <cstring>
#include <sstream>

using namespace std;


// ------------ 1. key generation -----------
static bool rsadsa::is_probable_prime(const Big &n, int rounds = 40) { // Miller-Rabin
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
        Big a = Big::random_below(n - Big(3)) + Big(2); // base in [2, n-2]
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

static Big rsadsa::gen_prime(int bits, const Big &e) {
    while (true) {
        Big c = Big::random_bits(bits);
        BN_set_bit(c.b, bits - 1); 
        BN_set_bit(c.b, bits - 2); 
        BN_set_bit(c.b, 0);             // top two bits, odd
        if (is_probable_prime(c) && Big::gcd(e, c - Big(1)) == Big(1)) 
            return c;
    }
}

static rsadsa::RsaKey rsadsa::keygen(int bits, unsigned long e_ = 65537) {
    RsaKey k; 
    k.e = Big(e_);
    k.p = gen_prime(bits / 2, k.e);
    do { 
        k.q = gen_prime(bits / 2, k.e);
    } while (k.q == k.p);

    k.n = k.p * k.q;
    Big p1 = k.p - Big(1);
    Big q1 = k.q - Big(1);
    Big lambda = p1 * q1 / Big::gcd(p1, q1);    // lcm(p-1, q-1)
    k.d = k.e.inv(lambda); // e d = 1 mod lambda(n)
    return k;
}

// --------------------- 2. the RSA primitives -------------------- 
static Big rsadsa::rsasp1(const RsaKey &k, const Big &m) { // s = m^d mod n with the CRT
    Big sp = m.powm(k.d % (k.p - Big(1)), k.p);
    Big sq = m.powm(k.d % (k.q - Big(1)), k.q);
    Big h = k.q.inv(k.p) * (sp + k.p - sq % k.p) % k.p; // Garner recombination
    return sq + h * k.q;
}

static Big rsadsa::rsavp1(const RsaKey &k, const Big &s) { return s.powm(k.e, k.n); } // m = s^e mod n
static size_t rsadsa::k_len(const RsaKey &k) { return (k.n.bits() + 7) / 8; }

// ---------- 3. EMSA-PKCS1-v1_5 (RFC 8017, 9.2) ----------
static Bytes rsadsa::digest_info(const char *h) { // DER header of DigestInfo
    if (!strcmp(h, "SHA256")) 
        return hex2bytes("3031300d060960864801650304020105000420");
    if (!strcmp(h, "SHA512")) 
        return hex2bytes("3051300d060960864801650304020305000440");
    return hex2bytes("3041300d060960864801650304020205000430"); // SHA384
}

static Bytes rsadsa::emsa_pkcs1(const Bytes &msg, size_t em_len, const char *h = "SHA384") {
    Bytes t = cat({digest_info(h), H(h, msg)});
    Bytes em = {0x00, 0x01};
    em.insert(em.end(), em_len - t.size() - 3, 0xFF); // PS: at least 8 bytes of FF
    em.push_back(0x00);
    return cat({em, t});
}

// ------------ 4. EMSA-PSS (RFC 8017, 9.1) ----------
static Bytes rsadsa::mgf1(const Bytes &seed, size_t len, const char *h = "SHA384") {
    Bytes out;
    for (uint32_t c = 0; out.size() < len; c++)
        out = cat({out, H(h, cat({seed, Bytes{(unsigned char)(c >> 24), (unsigned char)(c >> 16),
                                              (unsigned char)(c >> 8), (unsigned char)c}}))});
    out.resize(len);
    return out;
}

static Bytes rsadsa::pss_encode(const Bytes &msg, int em_bits, const char *h = "SHA384") {
    Bytes mh = H(h, msg); 
    size_t hl = mh.size(),
           sl = hl, 
           em_len = (em_bits + 7) / 8;

    Bytes salt(sl); 
    RAND_bytes(salt.data(), (int)sl);

    Bytes Hh = H(h, cat({Bytes(8, 0), mh, salt})); // H' = H(0^64 || mHash || salt)
    Bytes db(em_len - sl - hl - 2, 0); 
    db.push_back(0x01); db = cat({db, salt}); // PS || 01 || salt

    Bytes mask = mgf1(Hh, em_len - hl - 1, h);
    for (size_t i = 0; i < db.size(); i++) 
        db[i] ^= mask[i];
    db[0] &= 0xFF >> (8 * em_len - em_bits); // keep EM < n
    return cat({db, Hh, Bytes{0xBC}});
}

static bool rsadsa::pss_verify(const Bytes &msg, const Bytes &em, int em_bits, const char *h = "SHA384") {
    Bytes mh = H(h, msg); 
    size_t hl = mh.size(), 
           sl = hl, 
           em_len = (em_bits + 7) / 8;

    if (em.size() != em_len || em_len < hl + sl + 2 || em.back() != 0xBC) 
        return false;
    Bytes db(em.begin(), em.begin() + (em_len - hl - 1)), 
          Hh(em.begin() + (em_len - hl - 1), em.end() - 1);

    if (db[0] & ~(0xFF >> (8 * em_len - em_bits)) & 0xFF) 
        return false;

    Bytes mask = mgf1(Hh, db.size(), h);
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
static Bytes rsadsa::sign(const RsaKey &k, const Bytes &msg, bool pss) {
    Bytes em = pss ? pss_encode(msg, k.n.bits() - 1) : emsa_pkcs1(msg, k_len(k));
    return rsasp1(k, Big::Bytes2BN(em)).BN2Bytes(k_len(k));
}

static bool rsadsa::verify(const RsaKey &k, const Bytes &msg, const Bytes &sig, bool pss) {
    Big s = Big::Bytes2BN(sig);
    if (sig.size() != k_len(k) || s >= k.n) 
        return false;
    if (pss) {
        int em_bits = k.n.bits() - 1;
        return pss_verify(msg, rsavp1(k, s).BN2Bytes((em_bits + 7) / 8), em_bits);
    }
    return rsavp1(k, s).BN2Bytes(k_len(k)) == emsa_pkcs1(msg, k_len(k)); // strict: re-encode, compare
}

// ghi key ra file dạng "name = HEX" (cùng định dạng load_key() đọc vào)
static bool rsadsa::save_keypair(const string &dir_path, const RsaKey &k) {
    auto build = [&](bool includePrivate) {
        ostringstream oss;
        oss << "type = RSA-" << k.n.bits() << "\n";
        oss << "n = " << k.n.BN2Hex() << "\n";
        oss << "e = " << k.e.BN2Hex() << "\n";
        if (includePrivate) {
            oss << "d = " << k.d.BN2Hex() << "\n";
            oss << "p = " << k.p.BN2Hex() << "\n";
            oss << "q = " << k.q.BN2Hex() << "\n";
        }
        string s = oss.str();
        return Bytes(s.begin(), s.end());
    };

    bool ok_priv = write_file((dir_path + "/private.txt").c_str(), build(true));
    bool ok_pub  = write_file((dir_path + "/public.txt").c_str(),  build(false));
    return ok_priv && ok_pub;
}

static rsadsa::RsaKey rsadsa::load_key(const char *path) {  // file written by `ossl_sig export`
    auto m = load_params(path); 
    RsaKey k;
    k.n = Big::hex2bn(m["n"]); 
    k.e = Big::hex2bn(m["e"]);
    if (m.count("d")) { 
        k.d = Big::hex2bn(m["d"]); 
        k.p = Big::hex2bn(m["p"]); 
        k.q = Big::hex2bn(m["q"]); 
    }
    return k;
}

// ------ exported C interface (DLL) ----------
#if defined(NT_BUILD_DLL)
// bits: 2048 | 3072 | 4096. Ghi key (n, e, d, p, q) ra dir_path.
NT_API int nt_rsa_keygen(const char *dir_path, int bits, unsigned long e) {
    if (!dir_path || (bits != 2048 && bits != 3072 && bits != 4096))
        return 0;
    try {
        RsaKey k = keygen(bits, e);
        return save_keypair(string(dir_path), k) ? 1 : 0;
    }
    catch (...) { return 0; }
}

NT_API int nt_rsa_sign(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                       unsigned char *sig, size_t *siglen) {
    RsaKey k = load_key(key_txt);
    if (k.d.is_zero() || *siglen < k_len(k)) 
        return 0;
    Bytes s = sign(k, Bytes(msg, msg + len), !strcmp(pad, "pss"));
    memcpy(sig, s.data(), s.size()); *siglen = s.size();
    return 1;
}

NT_API int nt_rsa_verify(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                         const unsigned char *sig, size_t siglen) {
    return verify(load_key(key_txt), Bytes(msg, msg + len), Bytes(sig, sig + siglen), !strcmp(pad, "pss"));
}
#endif

// =============================================================================================
#if defined(NT_BUILD_EXE)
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

static Big icbrt(const Big &x) { // smallest s with s^3 >= x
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

int main(int argc, char **argv) {
    string cmd = argc > 1 ? argv[1] : "";
    if (cmd == "selftest") {
        auto t0 = chrono::steady_clock::now();
        RsaKey k = keygen(3072);
        double t = chrono::duration<double>(chrono::steady_clock::now() - t0).count();
        printf("keygen 3072 bits: %.2f s, n has %d bits\n", t, k.n.bits());
        Bytes m = {'L', 'a', 'b', '0', '6'}, 
              m2 = {'L', 'a', 'b', '0', '7'};
        for (bool pss : {false, true}) {
            Bytes s = sign(k, m, pss);
            printf("RSA-%-5s valid: %d tampered: %d deterministic: %d\n", pss ? "PSS" : "PKCS1",
                        verify(k, m, s, pss), verify(k, m2, s, pss), sign(k, m, pss) == s);
        }
        return 0;
    }

    if ((cmd == "sign" || cmd == "verify") && argc == 6) {
        RsaKey k = load_key(argv[3]); Bytes msg = read_file(argv[4]); bool pss = !strcmp(argv[2], "pss");
        if (cmd == "sign") { write_file(argv[5], sign(k, msg, pss)); printf("RSA-%s signature written to %s\n", argv[2], argv[5]); return 0; }
        bool ok = verify(k, msg, read_file(argv[5]), pss);
        puts(ok ? "Signature OK" : "Signature INVALID"); return ok ? 0 : 1;
    }

    if (cmd == "keygen" && argc == 4) {
        int bits = atoi(argv[2]);
        if (bits != 2048 && bits != 3072 && bits != 4096) {
            fprintf(stderr, "bits phai la 2048, 3072 hoac 4096\n");
            return 2;
        }
        RsaKey k = keygen(bits);
        if (!save_key(argv[3], k, true)) {
            fprintf(stderr, "khong ghi duoc %s\n", argv[3]);
            return 2;
        }
        printf("RSA-%d key written to %s (n = %d bits)\n", bits, argv[3], k.n.bits());
        return 0;
    }

    if (cmd == "crt-fault") { attack_crt_fault(); return 0; }
    if (cmd == "bb06") { attack_bb06(); return 0; }

    fprintf(stderr, "usage: rsa_scratch selftest | keygen BITS KEY.txt | sign|verify pkcs1|pss KEY.txt msg sig | crt-fault | bb06\n");
    return 2;
}
#endif
