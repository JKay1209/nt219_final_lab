#include "shared.hpp"
#include <openssl/rand.h>
#include <chrono>
#include <cstring>
#include <sstream>

using namespace std;
using Vec = vector<Poly>;   // element of R_q^k or R_q^l
using Mat = vector<Vec>;    // k x l matrix over R_q

constexpr int D = 13;             // dropped bits of t
constexpr int64_t ZETA = 1753;    // primitive 512-th root of unity mod q

struct Params { 
    int k, l, eta, tau, beta; 
    int64_t g1, g2; 
    int omega, lam; 
};

static Params params(int v) {
    if (v == 44) 
        return {4, 4, 2, 39, 78, 1 << 17, (Q - 1) / 88, 80, 128};
    if (v == 87) 
        return {8, 7, 2, 60, 120, 1 << 19, (Q - 1) / 32, 75, 256};
    return {6, 5, 4, 49, 196, 1 << 19, (Q - 1) / 32, 55, 192};      // ML-DSA-65
}

static int64_t mod_pm(int64_t r, int64_t a) {   // centred representative in (-a/2, a/2]
    r %= a; 
    if (r < 0) 
        r += a;
    return r > a / 2 ? r - a : r;
}

static int64_t modq(int64_t r) { 
    r %= Q; 
    return r < 0 ? r + Q : r; 
}

static int bitlen(int64_t x) { 
    int n = 0; 
    while (x) { 
        n++; 
        x >>= 1; 
    } 
    return n; 
}

// ======= 1. NTT (FIPS 204, Alg. 41-42) ===========
static array<int64_t, 256> make_zetas() {
    array<int64_t, 256> z{};
    for (int k = 0; k < 256; k++) {
        int br = 0; 
        for (int i = 0; i < 8; i++) 
            if (k >> i & 1) 
                br |= 1 << (7 - i);     // bit-reverse k
        int64_t r = 1; 
        for (int i = 0; i < br; i++) 
            r = r * ZETA % Q;
        z[k] = r;
    }
    return z;
}
static const array<int64_t, 256> ZETAS = make_zetas();

static Poly ntt(Poly w) {
    int m = 0;
    for (int len = 128; len >= 1; len /= 2)
        for (int start = 0; start < N; start += 2 * len) {
            int64_t z = ZETAS[++m];
            for (int j = start; j < start + len; j++) {
                int64_t t = z * w.c[j + len] % Q;
                w.c[j + len] = modq(w.c[j] - t);
                w.c[j] = (w.c[j] + t) % Q;
            }
        }
    return w;
}

static Poly intt(Poly w) {
    int m = 256;
    for (int len = 1; len < N; len *= 2)
        for (int start = 0; start < N; start += 2 * len) {
            int64_t z = Q - ZETAS[--m];
            for (int j = start; j < start + len; j++) {
                int64_t t = w.c[j];
                w.c[j] = (t + w.c[j + len]) % Q;
                w.c[j + len] = z * modq(t - w.c[j + len]) % Q;
            }
        }
    for (auto &x : w.c) 
        x = x * 8347681 % Q; // 256^-1 mod q
    return w;
}

static Poly pmul(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < N; i++) 
        r.c[i] = a.c[i] * b.c[i] % Q; 
    return r;
}

static Vec ntt(const Vec& v) { 
    Vec r; 
    for (auto& p : v) 
        r.push_back(ntt(p)); 
    return r; 
}

static Vec intt(const Vec& v) {
     Vec r; 
     for (auto& p : v) 
        r.push_back(intt(p));
    return r; 
}

static Vec mat_vec(const Mat& A, const Vec& vh) {   // A v, everything in NTT form
    Vec out;
    for (auto& row : A) {
        Poly acc; 
        for (size_t j = 0; j < row.size(); j++) 
            acc = acc + pmul(row[j], vh[j]);
        out.push_back(acc);
    }
    return out;
}

static int64_t inf_norm(const Vec& v) {
    int64_t m = 0;
    for (auto& p : v) 
        for (const auto &c : p.c) 
            m = max(m, abs(mod_pm(c, Q)));
    return m;
}

// ======= 2. sampling from seeds =======
static Poly rej_ntt_poly(const Bytes& seed) {    // uniform in NTT form (Alg. 30)
    Bytes buf = XOF("SHAKE128", seed, 840); 
    Poly a; 
    int j = 0; 
    size_t i = 0;
    while (j < N) {
        if (i + 3 > buf.size()) 
            buf = XOF("SHAKE128", seed, 2 * buf.size());
        int64_t z = buf[i] | buf[i + 1] << 8 | (buf[i + 2] & 0x7F) << 16; i += 3;
        if (z < Q) 
            a.c[j++] = z;
    }
    return a;
}

static Poly rej_bounded_poly(const Bytes& seed, int eta) {   // coefficients in [-eta, eta] (Alg. 31)
    Bytes buf = XOF("SHAKE256", seed, 272); 
    Poly a; 
    int j = 0; 
    size_t i = 0;
    while (j < N) {
        if (i >= buf.size()) 
            buf = XOF("SHAKE256", seed, 2 * buf.size());
        for (int b : {buf[i] & 15, buf[i] >> 4}) {
            if (j == N) 
                break;
            if (eta == 2 && b < 15)
                a.c[j++] = modq(2 - b % 5);
            if (eta == 4 && b < 9) 
                a.c[j++] = modq(4 - b);
        }
        i++;
    }
    return a;
}

static Mat expand_a(const Bytes& rho, const Params& P) {    // Alg. 32
    Mat A(P.k, Vec(P.l));
    for (int r = 0; r < P.k; r++)
        for (int s = 0; s < P.l; s++)
            A[r][s] = rej_ntt_poly(cat({rho, Bytes{(unsigned char)s, (unsigned char)r}}));
    return A;
}

static Bytes le16(int x) { 
    return Bytes{(unsigned char)(x & 255), (unsigned char)(x >> 8)};
}

static int64_t unpack_bits(const Bytes& d, int w, int i);   // forward declaration, defined below

static Vec expand_mask(const Bytes& rho2, int kappa, const Params& P) {  // y, coeffs in (-g1, g1] (Alg. 34)
    int w = 1 + bitlen(P.g1 - 1); Vec y(P.l);
    for (int r = 0; r < P.l; r++) {
        Bytes v = XOF("SHAKE256", cat({rho2, le16(kappa + r)}), 32 * w);
        for (int i = 0; i < N; i++) 
            y[r].c[i] = modq(P.g1 - unpack_bits(v, w, i));
    }
    return y;
}

static Poly sample_in_ball(const Bytes& seed, int tau) {    // c: tau coefficients +-1 (Alg. 29)
    Bytes buf = XOF("SHAKE256", seed, 8 + 8 * 256); 
    Poly c; 
    size_t pos = 8;
    uint64_t signs = 0; 

    for (int i = 0; i < 8; i++) 
        signs |= (uint64_t)buf[i] << (8 * i);

    for (int i = N - tau; i < N; i++) {
        while (buf[pos] > i) 
            pos++;
        int j = buf[pos++];
        c.c[i] = c.c[j]; 
        c.c[j] = (signs & 1) ? Q - 1 : 1; 
        signs >>= 1;
    }
    return c;
}

// ======= 3. rounding (Alg. 35-40) =======
static void power2round(int64_t r, int64_t& r1, int64_t& r0) {
    r0 = mod_pm(r, 1 << D); 
    r1 = (modq(r) - r0) >> D;
}

static void decompose(int64_t r, int64_t g2, int64_t& r1, int64_t& r0) {
    r = modq(r); 
    r0 = mod_pm(r, 2 * g2);
    if (r - r0 == Q - 1) { 
        r1 = 0; 
        r0 -= 1; 
    } 
    else
        r1 = (r - r0) / (2 * g2);
}

static int64_t high_bits(int64_t r, int64_t g2) { 
    int64_t r1, r0; 
    decompose(r, g2, r1, r0); 
    return r1; 
}

static int64_t low_bits(int64_t r, int64_t g2) { 
    int64_t r1, r0; 
    decompose(r, g2, r1, r0); 
    return r0; 
}

static int make_hint(int64_t z, int64_t r, int64_t g2) { 
    return high_bits(r, g2) != high_bits(r + z, g2); 
}

static int64_t use_hint(int h, int64_t r, int64_t g2) {
    int64_t m = (Q - 1) / (2 * g2), r1, r0; 
    decompose(r, g2, r1, r0);
    if (h) 
        return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
    return r1;
}

// ======= 4. bit-packing (Alg. 16-21) =======
static int64_t unpack_bits(const Bytes& d, int w, int i) {   // i-th w-bit field, little-endian
    int64_t v = 0;
    for (int k = 0; k < w; k++) { int bit = i * w + k; v |= (int64_t)(d[bit / 8] >> (bit % 8) & 1) << k; }
    return v;
}

static Bytes pack_fields(const array<int64_t, N>& f, int w) {
    Bytes out(N * w / 8, 0);
    for (int i = 0; i < N; i++)
        for (int k = 0; k < w; k++) { int bit = i * w + k; out[bit / 8] |= (f[i] >> k & 1) << (bit % 8); }
    return out;
}

static Bytes simple_pack(const Poly& p, int64_t b) { return pack_fields(p.c, bitlen(b)); } // c in [0, b]

static Bytes bit_pack(const Poly& p, int64_t a, int64_t b) {   // store b - c
    array<int64_t, N> f; for (int i = 0; i < N; i++) f[i] = b - mod_pm(p.c[i], Q);
    return pack_fields(f, bitlen(a + b));
}

static Poly bit_unpack(const Bytes& d, int64_t a, int64_t b) {
    Poly p; int w = bitlen(a + b);
    for (int i = 0; i < N; i++) p.c[i] = modq(b - unpack_bits(d, w, i));
    return p;
}

static Bytes w1_encode(const Vec& w1, const Params& P) {
    Bytes out; for (auto& p : w1) out = cat({out, simple_pack(p, (Q - 1) / (2 * P.g2) - 1)});
    return out;
}

// ======= 5. KeyGen, Sign, Verify (Alg. 6-8) =======
struct SecretKey { Bytes rho, K, tr; Vec s1, s2, t0; Mat A; };

static Bytes keygen(const Bytes& xi, const Params& P, SecretKey& sk) {
    Bytes seed = XOF("SHAKE256", cat({xi, Bytes{(unsigned char)P.k, (unsigned char)P.l}}), 128);
    Bytes rho(seed.begin(), seed.begin() + 32),
          rho1(seed.begin() + 32, seed.begin() + 96),
          K(seed.begin() + 96, seed.end());
    sk.A = expand_a(rho, P);
    sk.s1.clear(); 
    sk.s2.clear();

    for (int r = 0; r < P.l; r++) 
        sk.s1.push_back(rej_bounded_poly(cat({rho1, le16(r)}), P.eta));
    for (int r = 0; r < P.k; r++) 
        sk.s2.push_back(rej_bounded_poly(cat({rho1, le16(r + P.l)}), P.eta));

    Vec t = intt(mat_vec(sk.A, ntt(sk.s1)));   // t = A s1 + s2
    Bytes pk = rho; 
    sk.t0.assign(P.k, Poly());
    for (int i = 0; i < P.k; i++) {
        Poly t1; 
        t[i] = t[i] + sk.s2[i];
        for (int j = 0; j < N; j++) {
            int64_t r1, r0; 
            power2round(t[i].c[j], r1, r0);
            t1.c[j] = r1; sk.t0[i].c[j] = modq(r0);
        }
        pk = cat({pk, simple_pack(t1, 1023)});   // 10 bits per coefficient
    }

    sk.rho = rho; 
    sk.K = K; 
    sk.tr = XOF("SHAKE256", pk, 64);
    return pk;
}

static Bytes sign_internal(const SecretKey& sk, const Bytes& mp, const Bytes& rnd, const Params& P,
                            int* tries = nullptr) {
    Vec s1h = ntt(sk.s1), 
        s2h = ntt(sk.s2), 
        t0h = ntt(sk.t0);
    Bytes mu = XOF("SHAKE256", cat({sk.tr, mp}), 64);               // message representative
    Bytes rho2 = XOF("SHAKE256", cat({sk.K, rnd, mu}), 64);         // seed of the masks
    for (int kappa = 0;; kappa += P.l) {
        if (tries) 
            (*tries)++;

        Vec y = expand_mask(rho2, kappa, P);
        Vec w = intt(mat_vec(sk.A, ntt(y)));                        // w = A y
        Vec w1(P.k);
        for (int i = 0; i < P.k; i++)
            for (int j = 0; j < N; j++) 
                w1[i].c[j] = high_bits(w[i].c[j], P.g2);

        Bytes ct = XOF("SHAKE256", cat({mu, w1_encode(w1, P)}), P.lam / 4);   // commitment hash c~
        Poly ch = ntt(sample_in_ball(ct, P.tau));
        Vec z(P.l), 
            r0(P.k), 
            ct0(P.k), 
            wcs2(P.k);

        for (int i = 0; i < P.l; i++) 
            z[i] = y[i] + intt(pmul(ch, s1h[i]));   // z = y + c s1
        for (int i = 0; i < P.k; i++) {
            wcs2[i] = w[i] - intt(pmul(ch, s2h[i]));                 // w - c s2
            for (int j = 0; j < N; j++) 
                r0[i].c[j] = modq(low_bits(wcs2[i].c[j], P.g2));
            ct0[i] = intt(pmul(ch, t0h[i]));
        }

        if (inf_norm(z) >= P.g1 - P.beta || inf_norm(r0) >= P.g2 - P.beta) 
            continue;   // rejection

        Bytes hint(P.omega + P.k, 0); 
        int cnt = 0;

        for (int i = 0; i < P.k; i++) {
            for (int j = 0; j < N; j++)                              // h = MakeHint(-c t0, w - c s2 + c t0)
                if (make_hint(Q - ct0[i].c[j], (wcs2[i].c[j] + ct0[i].c[j]) % Q, P.g2)) {
                    if (cnt < P.omega) hint[cnt] = (unsigned char)j;
                    cnt++;
                }
            if (cnt <= P.omega) 
                hint[P.omega + i] = (unsigned char)cnt;
        }

        if (inf_norm(ct0) >= P.g2 || cnt > P.omega) 
            continue;

        Bytes sig = ct;
        for (auto& p : z) 
            sig = cat({sig, bit_pack(p, P.g1 - 1, P.g1)});

        return cat({sig, hint});
    }
}

static bool verify_internal(const Bytes& pk, const Bytes& mp, const Bytes& sig, const Params& P) {
    int zw = 32 * (1 + bitlen(P.g1 - 1)), 
        lc = P.lam / 4;

    if (pk.size() != 32 + 320u * P.k || sig.size() != (size_t)(lc + P.l * zw + P.omega + P.k))
        return false;

    Bytes rho(pk.begin(), pk.begin() + 32), ct(sig.begin(), sig.begin() + lc);
    Vec t1(P.k), 
        z(P.l);

    for (int i = 0; i < P.k; i++)
        for (int j = 0; j < N; j++)
            t1[i].c[j] = unpack_bits(Bytes(pk.begin() + 32 + 320 * i, pk.begin() + 352 + 320 * i), 10, j);
    for (int i = 0; i < P.l; i++)
        z[i] = bit_unpack(Bytes(sig.begin() + lc + i * zw, sig.begin() + lc + (i + 1) * zw), P.g1 - 1, P.g1);

    // hint: strictly increasing indices per polynomial, no stray bytes (Alg. 21)
    const unsigned char* y = sig.data() + lc + P.l * zw;
    vector<array<int, N>> h(P.k); 
    int idx = 0;

    for (int i = 0; i < P.k; i++) {
        h[i].fill(0); 
        int end = y[P.omega + i];
        if (end < idx || end > P.omega) 
            return false;
        for (int j = idx; j < end; j++) {
            if (j > idx && y[j] <= y[j - 1]) 
                return false;
            h[i][y[j]] = 1;
        }
        idx = end;
    }

    for (int j = idx; j < P.omega; j++) 
        if (y[j]) 
            return false;
    if (inf_norm(z) >= P.g1 - P.beta) 
        return false;

    Mat A = expand_a(rho, P);
    Bytes mu = XOF("SHAKE256", cat({XOF("SHAKE256", pk, 64), mp}), 64);
    Poly ch = ntt(sample_in_ball(ct, P.tau));
    Vec az = mat_vec(A, ntt(z)), w1(P.k);
    for (int i = 0; i < P.k; i++) {
        Poly t = t1[i]; 
        for (auto& c : t.c) 
            c = (c << D) % Q;
        Poly wa = intt(az[i] - pmul(ch, ntt(t)));                    // A z - c t1 2^d
        for (int j = 0; j < N; j++) 
            w1[i].c[j] = use_hint(h[i][j], wa.c[j], P.g2);
    }
    return ct == XOF("SHAKE256", cat({mu, w1_encode(w1, P)}), lc);
}

static Bytes m_prime(const Bytes& msg, const Bytes& ctx) {    // pure ML-DSA: 0 || |ctx| || ctx || M
    return cat({Bytes{0, (unsigned char)ctx.size()}, ctx, msg});
}

// ghi key ra file "name = HEX" (seed, pub) — cùng định dạng check-pk / load_params đọc vào
static bool save_keypair(const string &dir_path, int level, const Bytes &seed, const Bytes &pk) {
    ostringstream pub_oss;
    pub_oss << "type = ML-DSA-" << level << "\n";
    pub_oss << "pub = " << tohex(pk) << "\n";
    string pub_s = pub_oss.str();

    ostringstream priv_oss;
    priv_oss << "type = ML-DSA-" << level << "\n";
    priv_oss << "seed = " << tohex(seed) << "\n";
    priv_oss << "pub = "  << tohex(pk)   << "\n";
    string priv_s = priv_oss.str();

    bool ok_priv = write_file((dir_path + "/private.txt").c_str(), Bytes(priv_s.begin(), priv_s.end()));
    bool ok_pub  = write_file((dir_path + "/public.txt").c_str(),  Bytes(pub_s.begin(), pub_s.end()));
    return ok_priv && ok_pub;
}

#if defined(NT_BUILD_DLL)

// level: 44|65|87. Sinh seed ngẫu nhiên (CSPRNG của OpenSSL), ghi "seed"/"pub" ra key_txt_out.
NT_API int nt_mldsa_keygen(int level, const char *dir_path) {
    if (!dir_path)
        return 0;
    Bytes seed(32);
    if (RAND_bytes(seed.data(), 32) != 1)
        return 0;
    SecretKey sk;
    Bytes pk = keygen(seed, params(level), sk);
    return save_keypair(string(dir_path), level, seed, pk) ? 1 : 0;
}

NT_API int nt_mldsa_sign(int level, const unsigned char* seed32, const unsigned char* msg, size_t len,
                          const unsigned char* ctx, size_t ctxlen, int deterministic,
                          unsigned char* sig, size_t* siglen) {
    if (ctxlen > 255) 
        return 0;
    Params P = params(level); 
    SecretKey sk; 
    keygen(Bytes(seed32, seed32 + 32), P, sk);
    Bytes rnd(32, 0); 
    if (!deterministic) 
        RAND_bytes(rnd.data(), 32);
    Bytes s = sign_internal(sk, m_prime(Bytes(msg, msg + len), Bytes(ctx, ctx + ctxlen)), rnd, P);
    if (*siglen < s.size()) 
        return 0;
    memcpy(sig, s.data(), s.size()); 
    *siglen = s.size(); 
    return 1;
}

NT_API int nt_mldsa_verify(int level, const unsigned char* pk, size_t pklen, const unsigned char* msg,
                            size_t len, const unsigned char* ctx, size_t ctxlen,
                            const unsigned char* sig, size_t siglen) {
    if (ctxlen > 255) 
        return 0;
    return verify_internal(Bytes(pk, pk + pklen), m_prime(Bytes(msg, msg + len), Bytes(ctx, ctx + ctxlen)),
                            Bytes(sig, sig + siglen), params(level));
}
#endif


// =============================================================================================
// Command line + interactive front end: compiled only with -DNT_BUILD_EXE
// =============================================================================================
#if defined(NT_BUILD_EXE)

#include <iostream>
#include <sstream>
#include <iterator>
#include <vector>
#include <string>

// Task E4: the cost of rejection, and what a signer without the check on z would publish.
static void experiment_reject() {
    Params P = params(44); SecretKey sk; Bytes xi(32); RAND_bytes(xi.data(), 32); keygen(xi, P, sk);
    int tries = 0;
    for (int i = 0; i < 100; i++) sign_internal(sk, m_prime(le16(i), {}), Bytes(32, 0), P, &tries);
    printf("ML-DSA-44: %.2f tries per signature on average (FIPS 204 expects 4.25)\n", tries / 100.0);

    Vec s1h = ntt(sk.s1); long out_n = 0, out_a = 0, edge_n = 0, edge_a = 0;
    for (int t = 0; t < 2000; t++) {
        Bytes r2(64), cs(P.lam / 4); RAND_bytes(r2.data(), 64); RAND_bytes(cs.data(), (int)cs.size());
        Vec y = expand_mask(r2, 0, P); Poly ch = ntt(sample_in_ball(cs, P.tau)); // fresh mask, public c
        for (int i = 0; i < P.l; i++) {
            Poly cs1 = intt(pmul(ch, s1h[i]));
            for (int j = 0; j < N; j++) {
                int64_t yc = mod_pm(y[i].c[j], Q), cc = mod_pm(cs1.c[j], Q), zc = yc + cc; // z = y + c s1
                if (cc == 0 || abs(zc) < P.g1 - P.beta) continue;    // kept by FIPS 204
                bool agree = (zc > 0) == (cc > 0);
                if (abs(zc) > P.g1) { out_n++; out_a += agree; }
                else { edge_n++; edge_a += agree; }
            }
        }
    }
    printf("no rejection, |z| > gamma1: %5ld coefficients, sign(z) = sign(c s1) in %5.1f%%\n",
                out_n, 100.0 * out_a / max(out_n, 1L));
    printf("no rejection, gamma1-beta <= |z| <= gamma1: %5ld coefficients, sign(z) = sign(c s1) in %5.1f%%\n",
                edge_n, 100.0 * edge_a / max(edge_n, 1L));
    puts("with rejection every published |z_i| < gamma1 - beta: z is uniform and independent of s1");
}

static void usage() {
    fprintf(stderr,
        "usage: mldsa_scratch selftest [44|65|87] | keygen V SEEDHEX pub | sign V SEEDHEX msg sig |\n"
        "                      verify V pub msg sig | check-pk V KEY.txt | reject\n"
        "       (chay khong tham so -> che do tuong tac, doc lenh tu stdin; go 'exit' de thoat)\n");
}

// tok[0] = ten lenh, tok[1..] = tham so (khong bao gom ten chuong trinh)
static int dispatch(const vector<string>& tok) {
    if (tok.empty()) { usage(); return 2; }

    const string& cmd = tok[0];
    int v = tok.size() > 1 ? atoi(tok[1].c_str()) : 65;
    Params P = params(v);
    using clk = chrono::steady_clock;
    auto ms = [](clk::time_point a) {
        return chrono::duration<double, milli>(clk::now() - a).count();
    };

    if (cmd == "selftest") {
        Bytes xi(32); RAND_bytes(xi.data(), 32); SecretKey sk; int tries = 0;
        Bytes m = {'L', 'a', 'b', '0', '6'}, m2 = {'L', 'a', 'b', '0', '7'}, ctx = {'N', 'T'};
        auto t = clk::now(); Bytes pk = keygen(xi, P, sk); double tk = ms(t);
        Bytes rnd(32); RAND_bytes(rnd.data(), 32);
        t = clk::now(); Bytes sig = sign_internal(sk, m_prime(m, {}), rnd, P, &tries); double ts = ms(t);
        t = clk::now(); bool ok = verify_internal(pk, m_prime(m, {}), sig, P); double tv = ms(t);
        printf("ML-DSA-%d: pk %zu B, sig %zu B; keygen %.1f ms, sign %.1f ms (%d tries), verify %.1f ms; valid %d\n",
                    v, pk.size(), sig.size(), tk, ts, tries, tv, ok);
        printf("  tampered message: %d | other context: %d\n",
                    verify_internal(pk, m_prime(m2, {}), sig, P),
                    verify_internal(pk, m_prime(m, ctx), sig, P));
        return 0;
    }

    if (cmd == "keygen") {
        if (tok.size() != 4) { usage(); return 2; }
        SecretKey sk; Bytes pk = keygen(hex2bytes(tok[2]), P, sk);
        write_file(tok[3].c_str(), pk);
        printf("%zu-byte public key written to %s\n", pk.size(), tok[3].c_str());
        return 0;
    }

    if (cmd == "sign") {
        if (tok.size() != 5) { usage(); return 2; }
        SecretKey sk; keygen(hex2bytes(tok[2]), P, sk);
        Bytes sig = sign_internal(sk, m_prime(read_file(tok[3].c_str()), {}), Bytes(32, 0), P);
        write_file(tok[4].c_str(), sig);
        printf("%zu-byte signature written to %s\n", sig.size(), tok[4].c_str());
        return 0;
    }

    if (cmd == "verify") {
        if (tok.size() != 5) { usage(); return 2; }
        bool ok = verify_internal(read_file(tok[2].c_str()), m_prime(read_file(tok[3].c_str()), {}),
                                   read_file(tok[4].c_str()), P);
        puts(ok ? "Signature OK" : "Signature INVALID");
        return ok ? 0 : 1;
    }

    if (cmd == "check-pk") {
        if (tok.size() != 3) { usage(); return 2; }
        auto m = load_params(tok[2].c_str()); SecretKey sk;
        Bytes pk = keygen(hex2bytes(m["seed"]), P, sk), ref = hex2bytes(m["pub"]);
        printf("public key from the seed: %zu bytes; OpenSSL's: %zu bytes; %s\n",
                    pk.size(), ref.size(), pk == ref ? "same public key" : "DIFFERENT");
        return pk == ref ? 0 : 1;
    }

    if (cmd == "reject") { experiment_reject(); return 0; }

    usage();
    return 2;
}

// Che do tuong tac: doc lenh tu stdin, moi dong giong nhu tham so dong lenh
static int interactiveLoop() {
    printf("mldsa_scratch - che do tuong tac (khong co tham so dong lenh)\n");
    printf("Cac lenh ho tro:\n");
    printf("  selftest [44|65|87]\n");
    printf("  keygen V SEEDHEX pub\n");
    printf("  sign V SEEDHEX msg sig\n");
    printf("  verify V pub msg sig\n");
    printf("  check-pk V KEY.txt\n");
    printf("  reject\n");
    printf("  help | exit | quit\n");

    string line;
    int rc = 0;
    while (true) {
        printf("mldsa> ");
        fflush(stdout);
        if (!getline(cin, line)) {     // EOF (Ctrl+D / Ctrl+Z) -> thoat
            printf("\n");
            break;
        }

        istringstream iss(line);
        vector<string> tok{istream_iterator<string>{iss},
                                      istream_iterator<string>{}};
        if (tok.empty()) continue;
        if (tok[0] == "exit" || tok[0] == "quit") break;
        if (tok[0] == "help") { usage(); continue; }

        rc = dispatch(tok);
    }
    return rc;
}

int main(int argc, char** argv) {
    // Co tham so dong lenh -> xu ly nhu CLI binh thuong (giu nguyen hanh vi cu)
    if (argc >= 2) {
        vector<string> tok;
        for (int i = 1; i < argc; ++i) tok.emplace_back(argv[i]);
        return dispatch(tok);
    }

    // Khong co tham so -> chuyen sang che do nhap tuong tac
    return interactiveLoop();
}

#endif