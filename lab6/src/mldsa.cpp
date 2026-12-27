#include "mldsa.hpp"

#include <openssl/rand.h>
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>

using namespace std;

namespace mldsa {
    Params params(int v) {
        if (v == 44)
            return {4, 4, 2, 39, 78, 1 << 17, (Q - 1) / 88, 80, 128};
        if (v == 87)
            return {8, 7, 2, 60, 120, 1 << 19, (Q - 1) / 32, 75, 256};
        if (v == 65)
            return {6, 5, 4, 49, 196, 1 << 19, (Q - 1) / 32, 55, 192};
        throw invalid_argument("Expected ML-DSA level 44, 65 or 87");
    }

    int64_t mod_pm(int64_t r, int64_t a) {   // centred representative in (-a/2, a/2]
        r %= a;
        if (r < 0)
            r += a;
        return r > a / 2 ? r - a : r;
    }

    int64_t modq(int64_t r) {
        r %= Q;
        return r < 0 ? r + Q : r;
    }

    int bitlen(int64_t x) {
        int n = 0;
        while (x) {
            n++;
            x >>= 1;
        }
        return n;
    }

    size_t public_size(const Params &P) {
        return 32 + 320 * P.k;
    }

    size_t signature_size(const Params &P) {
        int zw = 32 * (1 + bitlen(P.g1 - 1));
        return P.lam / 4 + P.l * zw + P.omega + P.k;
    }

    // ======= 1. NTT (FIPS 204, Alg. 41-42) ===========
    array<int64_t, 256> make_zetas() {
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

    Poly ntt(Poly w) {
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

    Poly intt(Poly w) {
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

    Poly pmul(const Poly &a, const Poly &b) {
        Poly r;
        for (int i = 0; i < N; i++)
            r.c[i] = a.c[i] * b.c[i] % Q;
        return r;
    }

    Vec ntt(const Vec &v) {
        Vec r;
        for (auto &p : v)
            r.push_back(ntt(p));
        return r;
    }

    Vec intt(const Vec &v) {
        Vec r;
        for (auto &p : v)
            r.push_back(intt(p));
        return r;
    }

    Vec mat_vec(const Mat &A, const Vec &vh) {   // A v, everything in NTT form
        Vec out;
        for (auto &row : A) {
            Poly acc;
            for (size_t j = 0; j < row.size(); j++)
                acc = acc + pmul(row[j], vh[j]);
            out.push_back(acc);
        }
        return out;
    }

    int64_t inf_norm(const Vec &v) {
        int64_t m = 0;
        for (auto &p : v)
            for (const auto &c : p.c)
                m = max(m, abs(mod_pm(c, Q)));
        return m;
    }

    // ======= 2. sampling from seeds =======
    Poly rej_ntt_poly(const Bytes &seed) {    // uniform in NTT form (Alg. 30)
        Bytes buf = XOF("SHAKE128", seed, 840);
        Poly a;
        int j = 0;
        size_t i = 0;
        while (j < N) {
            if (i + 3 > buf.size())
                buf = XOF("SHAKE128", seed, 2 * buf.size());
            int64_t z = buf[i] | buf[i + 1] << 8 | (buf[i + 2] & 0x7F) << 16;
            i += 3;
            if (z < Q)
                a.c[j++] = z;
        }
        return a;
    }

    Poly rej_bounded_poly(const Bytes &seed, int eta) {   // coefficients in [-eta, eta] (Alg. 31)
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

    Mat expand_a(const Bytes &rho, const Params &P) {    // Alg. 32
        Mat A(P.k, Vec(P.l));
        for (int r = 0; r < P.k; r++)
            for (int s = 0; s < P.l; s++)
                A[r][s] = rej_ntt_poly(cat({rho, Bytes{(unsigned char)s, (unsigned char)r}}));
        return A;
    }

    Bytes le16(int x) {
        return Bytes{(unsigned char)(x & 255), (unsigned char)(x >> 8)};
    }

    Vec expand_mask(const Bytes &rho2, int kappa, const Params &P) {  // y, coeffs in (-g1, g1] (Alg. 34)
        int w = 1 + bitlen(P.g1 - 1);
        Vec y(P.l);
        for (int r = 0; r < P.l; r++) {
            Bytes v = XOF("SHAKE256", cat({rho2, le16(kappa + r)}), 32 * w);
            for (int i = 0; i < N; i++)
                y[r].c[i] = modq(P.g1 - unpack_bits(v, w, i));
        }
        return y;
    }

    Poly sample_in_ball(const Bytes &seed, int tau) {    // c: tau coefficients +-1 (Alg. 29)
        Bytes buf = XOF("SHAKE256", seed, 136);
        Poly c;
        size_t pos = 8;
        uint64_t signs = 0;

        for (int i = 0; i < 8; i++)
            signs |= (uint64_t)buf[i] << (8 * i);

        for (int i = N - tau; i < N; i++) {
            int j;
            do {
                if (pos == buf.size())
                    buf = XOF("SHAKE256", seed, 2 * buf.size());
                j = buf[pos++];
            } while (j > i);
            c.c[i] = c.c[j];
            c.c[j] = (signs & 1) ? Q - 1 : 1;
            signs >>= 1;
        }
        return c;
    }

    // ======= 3. rounding (Alg. 35-40) =======
    void power2round(int64_t r, int64_t &r1, int64_t &r0) {
        r0 = mod_pm(r, 1 << D);
        r1 = (modq(r) - r0) >> D;
    }

    void decompose(int64_t r, int64_t g2, int64_t &r1, int64_t &r0) {
        r = modq(r);
        r0 = mod_pm(r, 2 * g2);
        if (r - r0 == Q - 1) {
            r1 = 0;
            r0 -= 1;
        }
        else
            r1 = (r - r0) / (2 * g2);
    }

    int64_t high_bits(int64_t r, int64_t g2) {
        int64_t r1, r0;
        decompose(r, g2, r1, r0);
        return r1;
    }

    int64_t low_bits(int64_t r, int64_t g2) {
        int64_t r1, r0;
        decompose(r, g2, r1, r0);
        return r0;
    }

    int make_hint(int64_t z, int64_t r, int64_t g2) {
        return high_bits(r, g2) != high_bits(r + z, g2);
    }

    int64_t use_hint(int h, int64_t r, int64_t g2) {
        int64_t m = (Q - 1) / (2 * g2), r1, r0;
        decompose(r, g2, r1, r0);
        if (h)
            return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
        return r1;
    }

    // ======= 4. bit-packing (Alg. 16-21) =======
    int64_t unpack_bits(const Bytes &d, int w, int i) {   // i-th w-bit field, little-endian
        int64_t v = 0;
        for (int k = 0; k < w; k++) {
            int bit = i * w + k;
            v |= (int64_t)(d[bit / 8] >> (bit % 8) & 1) << k;
        }
        return v;
    }

    Bytes pack_fields(const array<int64_t, N> &f, int w) {
        Bytes out(N * w / 8, 0);
        for (int i = 0; i < N; i++)
            for (int k = 0; k < w; k++) {
                int bit = i * w + k;
                out[bit / 8] |= (f[i] >> k & 1) << (bit % 8);
            }
        return out;
    }

    Bytes simple_pack(const Poly &p, int64_t b) { return pack_fields(p.c, bitlen(b)); } // c in [0, b]

    Bytes bit_pack(const Poly &p, int64_t a, int64_t b) {   // store b - c
        array<int64_t, N> f;
        for (int i = 0; i < N; i++)
            f[i] = b - mod_pm(p.c[i], Q);
        return pack_fields(f, bitlen(a + b));
    }

    Poly bit_unpack(const Bytes &d, int64_t a, int64_t b) {
        Poly p;
        int w = bitlen(a + b);
        for (int i = 0; i < N; i++) p.c[i] = modq(b - unpack_bits(d, w, i));
        return p;
    }

    Bytes w1_encode(const Vec &w1, const Params &P) {
        Bytes out;
        for (auto &p : w1)
            out = cat({out, simple_pack(p, (Q - 1) / (2 * P.g2) - 1)});
        return out;
    }

    // ======= 5. KeyGen, Sign, Verify (Alg. 6-8) =======

    Bytes keygen(const Bytes &xi, const Params &P, SecretKey &sk) {
        if (xi.size() != 32) return {};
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
                t1.c[j] = r1;
                sk.t0[i].c[j] = modq(r0);
            }
            pk = cat({pk, simple_pack(t1, 1023)});   // 10 bits per coefficient
        }

        sk.rho = rho;
        sk.K = K;
        sk.tr = XOF("SHAKE256", pk, 64);
        return pk;
    }

    Bytes sign_internal(const SecretKey &sk, const Bytes &mp, const Bytes &rnd, const Params &P,
                                int *tries) {
        if (rnd.size() != 32 || sk.A.size() != (size_t)P.k || sk.s1.size() != (size_t)P.l ||
            sk.s2.size() != (size_t)P.k || sk.t0.size() != (size_t)P.k) return {};
        if (tries) *tries = 0;
        Vec s1h = ntt(sk.s1),
            s2h = ntt(sk.s2),
            t0h = ntt(sk.t0);
        Bytes mu = XOF("SHAKE256", cat({sk.tr, mp}), 64);               // message representative
        Bytes rho2 = XOF("SHAKE256", cat({sk.K, rnd, mu}), 64);         // seed of the masks
        for (int kappa = 0; kappa + P.l <= 65536; kappa += P.l) {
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
            for (auto &p : z)
                sig = cat({sig, bit_pack(p, P.g1 - 1, P.g1)});

            return cat({sig, hint});
        }
        return {};  // Do not wrap the 16-bit mask counter.
    }

    bool verify_internal(const Bytes &pk, const Bytes &mp, const Bytes &sig, const Params &P) {
        int zw = 32 * (1 + bitlen(P.g1 - 1)),
            lc = P.lam / 4;

        if (pk.size() != public_size(P) || sig.size() != signature_size(P))
            return false;

        Bytes rho(pk.begin(), pk.begin() + 32), ct(sig.begin(), sig.begin() + lc);
        Vec t1(P.k),
            z(P.l);

        for (int i = 0; i < P.k; i++) {
            Bytes block(pk.begin() + 32 + 320 * i, pk.begin() + 352 + 320 * i);
            for (int j = 0; j < N; j++)
                t1[i].c[j] = unpack_bits(block, 10, j);
        }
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
            for (auto &c : t.c)
                c = (c << D) % Q;
            Poly wa = intt(az[i] - pmul(ch, ntt(t)));                    // A z - c t1 2^d
            for (int j = 0; j < N; j++)
                w1[i].c[j] = use_hint(h[i][j], wa.c[j], P.g2);
        }
        return ct == XOF("SHAKE256", cat({mu, w1_encode(w1, P)}), lc);
    }

    Bytes m_prime(const Bytes &msg, const Bytes &ctx) {    // pure ML-DSA: 0 || |ctx| || ctx || M
        if (ctx.size() > 255)   
            throw invalid_argument("ML-DSA context exceeds 255 bytes");
        return cat({Bytes{0, (unsigned char)ctx.size()}, ctx, msg});
    }

    // D6.1: FIPS 204, Algorithm 24. Encode the expanded secret key.
    Bytes sk_encode(const SecretKey &sk, const Params &P) {
        Bytes out = cat({sk.rho, sk.K, sk.tr});
        for (const Poly &p : sk.s1) 
            out = cat({out, bit_pack(p, P.eta, P.eta)});
        for (const Poly &p : sk.s2) 
            out = cat({out, bit_pack(p, P.eta, P.eta)});
        for (const Poly &p : sk.t0) 
            out = cat({out, bit_pack(p, 4095, 4096)});
        return out;
    }

    static Bytes random32() {
        Bytes data(32);
        if (RAND_priv_bytes(data.data(), 32) != 1)
            throw runtime_error("Random byte generation failed");
        return data;
    }

    Bytes sign(const Bytes &seed, const Bytes &msg, const Bytes &ctx, bool deterministic, const Params &P) {
        if (seed.size() != 32 || ctx.size() > 255) 
            return {};
        SecretKey sk;
        keygen(seed, P, sk);
        Bytes rnd = deterministic ? Bytes(32, 0) : random32();
        return sign_internal(sk, m_prime(msg, ctx), rnd, P);
    }

    bool verify(const Bytes &pk, const Bytes &msg, const Bytes &ctx, const Bytes &sig, const Params &P) {
        if (ctx.size() > 255) 
            return false;
        return verify_internal(pk, m_prime(msg, ctx), sig, P);
    }

    // Key files use the same seed and pub fields as ossl_sig export.
    bool save_key(const string &path, int level, const Bytes &seed, const Bytes &pk) {
        if (seed.size() != 32 || pk.size() != public_size(params(level))) 
            return false;
        ofstream f(path);
        if (!f) 
            return false;
        f << "type = ML-DSA-" << level << "\n";
        f << "seed = " << tohex(seed) << "\n";
        f << "pub = " << tohex(pk) << "\n";
        f.close();
        return !f.fail();
    }

    bool keygen_file(int level, const char *path) {
        if (!path || !*path) 
            return false;
        SecretKey sk;
        Bytes seed = random32();
        Bytes pk = keygen(seed, params(level), sk);
        return save_key(path, level, seed, pk);
    }

    static Bytes parse_hex(const string &value, size_t bytes) {
        if (value.size() != 2 * bytes ||
            value.find_first_not_of("0123456789abcdefABCDEF") != string::npos)
            throw invalid_argument("Invalid hex value or length");
        return hex2bytes(value);
    }

    bool check_key(const Params &P, const string &path, bool secret) {
        auto fields = load_params(path.c_str());
        SecretKey sk;
        Bytes pk = keygen(parse_hex(fields["seed"], 32), P, sk);
        Bytes actual = secret ? sk_encode(sk, P) : pk;
        Bytes expected = parse_hex(fields[secret ? "priv" : "pub"], actual.size());
        bool same = actual == expected;
        printf("%s from seed: %zu bytes, %s\n", secret ? "skEncode" : "Public key",
               actual.size(), same ? (secret ? "same private key" : "same public key") : "DIFFERENT");
        return same;
    }

    // D5. Compare both polynomial multiplication methods on random inputs.
    static bool check_ntt() {
        for (int i = 0; i < 8; ++i) {
            Poly a = rej_ntt_poly(random32());
            Poly b = rej_ntt_poly(random32());
            if (intt(ntt(a)).c != a.c || intt(pmul(ntt(a), ntt(b))).c != (a * b).c)
                return false;
        }
        return true;
    }

    int selftest(int level) {
        Params P = params(level);
        if (!check_ntt())
            return 1;
        puts("NTT round trip and schoolbook product: 8/8 OK");
        Bytes seed = random32(), rnd = random32();
        Bytes msg = {'L', 'a', 'b', '0', '6'}, ctx = {'N', 'T'};
        Bytes mp = m_prime(msg, {});
        SecretKey sk;
        int tries = 0;
        using Clock = chrono::steady_clock;
        auto start = Clock::now();
        Bytes pk = keygen(seed, P, sk);
        auto generated = Clock::now();
        Bytes sig = sign_internal(sk, mp, rnd, P, &tries);
        auto signed_at = Clock::now();
        bool ok = verify_internal(pk, mp, sig, P);
        auto end = Clock::now();
        double tk = chrono::duration<double, milli>(generated - start).count();
        double ts = chrono::duration<double, milli>(signed_at - generated).count();
        double tv = chrono::duration<double, milli>(end - signed_at).count();
        printf("ML-DSA-%d: pk %zu B, sig %zu B, keygen %.3f ms, sign %.3f ms (%d tries), verify %.3f ms, valid %d\n",
               level, pk.size(), sig.size(), tk, ts, tries, tv, ok);
        if (!ok || !tries) 
            return 1;
        bool other = verify(pk, msg, ctx, sig, P);
        msg.back() ^= 1;
        bool changed = verify(pk, msg, {}, sig, P);

        // Checkpoint D.5: verify two separately modified copies.
        Bytes bad_z = sig, bad_c = sig;
        int offset = P.lam / 4;
        int len = 32 * bitlen(2 * P.g1 - 1);
        Poly z = bit_unpack(Bytes(sig.begin() + offset, sig.begin() + offset + len), P.g1 - 1, P.g1);
        z.c[0] = modq(z.c[0] + 1);
        Bytes packed = bit_pack(z, P.g1 - 1, P.g1);
        copy(packed.begin(), packed.end(), bad_z.begin() + offset);
        bad_c[0] ^= 1;
        bool altered_z = verify_internal(pk, mp, bad_z, P);
        bool altered_c = verify_internal(pk, mp, bad_c, P);
        printf("tampered message: %d | other context: %d | z[0]+1: %d | changed c-tilde: %d\n",
               changed, other, altered_z, altered_c);
        return changed || other || altered_z || altered_c ? 1 : 0;
    }

    int histogram() {
        Params P = params(65);
        SecretKey sk;
        Bytes pk = keygen(random32(), P, sk);
        map<int, int> counts;
        int total = 0;
        for (int i = 0; i < 1000; ++i) {
            Bytes mp = m_prime(le16(i), {});
            int tries = 0;
            Bytes sig = sign_internal(sk, mp, random32(), P, &tries);
            if (!verify_internal(pk, mp, sig, P)) 
                return 1;
            ++counts[tries];
            total += tries;
        }
        puts("ML-DSA-65: 1000 verified signatures");
        puts("tries | count");
        for (const auto &entry : counts)
            printf("%5d | %d\n", entry.first, entry.second);
        printf("mean: %.3f tries (guide: 5.1)\n", total / 1000.0);
        return 0;
    }

    // ===== Task E4 =====
    // the cost of rejection, and what a signer without the check on z would publish.
    static void rejection_experiment() {
        Params P = params(44); 
        SecretKey sk; 
        Bytes xi(32); 
        RAND_bytes(xi.data(), 32); 
        keygen(xi, P, sk);

        int tries = 0;
        for (int i = 0; i < 100; i++) 
            sign_internal(sk, m_prime(le16(i), {}), Bytes(32, 0), P, &tries);
        printf("ML-DSA-44: %.2f tries per signature on average (FIPS 204 expects 4.25)\n", tries / 100.0);

        Vec s1h = ntt(sk.s1); 
        long out_n = 0, out_a = 0, 
            edge_n = 0, edge_a = 0;
        for (int t = 0; t < 2000; t++) {
            Bytes r2(64), cs(P.lam / 4); 
            RAND_bytes(r2.data(), 64); 
            RAND_bytes(cs.data(), (int)cs.size());

            Vec y = expand_mask(r2, 0, P); 
            Poly ch = ntt(sample_in_ball(cs, P.tau)); // fresh mask, public c

            for (int i = 0; i < P.l; i++) {
                Poly cs1 = intt(pmul(ch, s1h[i]));
                for (int j = 0; j < N; j++) {
                    int64_t yc = mod_pm(y[i].c[j], Q), 
                        cc = mod_pm(cs1.c[j], Q), zc = yc + cc; // z = y + c s1
                    if (cc == 0 || abs(zc) < P.g1 - P.beta) 
                        continue;    // kept by FIPS 204
                    bool agree = (zc > 0) == (cc > 0);
                    if (abs(zc) > P.g1) { 
                        out_n++; 
                        out_a += agree; 
                    }
                    else { 
                        edge_n++; 
                        edge_a += agree; 
                    }
                }
            }
        }
        printf("no rejection, |z| > gamma1: %5ld coefficients, sign(z) = sign(c s1) in %5.1f%%\n",
                    out_n, 100.0 * out_a / max(out_n, 1L));
        printf("no rejection, gamma1-beta <= |z| <= gamma1: %5ld coefficients, sign(z) = sign(c s1) in %5.1f%%\n",
                    edge_n, 100.0 * edge_a / max(edge_n, 1L));
        puts("with rejection every published |z_i| < gamma1 - beta: z is uniform and independent of s1");
    }
} 


#if defined(NT_BUILD_DLL)

NT_API int nt_mldsa_keygen(int level, const unsigned char *seed32, unsigned char *pk, size_t *pklen) {
    if (!seed32 || !pk || !pklen) 
        return 0;
    try {
        mldsa::Params P = mldsa::params(level);
        if (*pklen < mldsa::public_size(P)) 
            return 0;
        mldsa::SecretKey sk;
        Bytes result = mldsa::keygen(Bytes(seed32, seed32 + 32), P, sk);
        if (result.empty()) 
            return 0;
        memcpy(pk, result.data(), result.size());
        *pklen = result.size();
        return 1;
    } 
    catch (...) { return 0; }
}

NT_API int nt_mldsa_keygen_file(int level, const char *key_txt_out) {
    try {
        return mldsa::keygen_file(level, key_txt_out);
    } 
    catch (...) { return 0; }
}

NT_API int nt_mldsa_sign(int level, const unsigned char *seed32, const unsigned char *msg, size_t len,
                         const unsigned char *ctx, size_t ctxlen, int deterministic,
                         unsigned char *sig, size_t *siglen) {
    if (!seed32 || (!msg && len) || (!ctx && ctxlen) || ctxlen > 255 || !sig || !siglen) 
        return 0;
    try {
        mldsa::Params P = mldsa::params(level);
        if (*siglen < mldsa::signature_size(P)) 
            return 0;
        Bytes data, context;
        if (len) data.assign(msg, msg + len);
        if (ctxlen) context.assign(ctx, ctx + ctxlen);
        Bytes result = mldsa::sign(Bytes(seed32, seed32 + 32), data, context, deterministic != 0, P);
        if (result.empty()) 
            return 0;
        memcpy(sig, result.data(), result.size());
        *siglen = result.size();
        return 1;
    } 
    catch (...) { return 0; }
}

NT_API int nt_mldsa_verify(int level, const unsigned char *pk, size_t pklen, const unsigned char *msg,
                           size_t len, const unsigned char *ctx, size_t ctxlen,
                           const unsigned char *sig, size_t siglen) {
    if (!pk || (!msg && len) || (!ctx && ctxlen) || ctxlen > 255 || !sig) 
        return 0;
    try {
        mldsa::Params P = mldsa::params(level);
        if (pklen != mldsa::public_size(P) || siglen != mldsa::signature_size(P)) 
            return 0;
        Bytes data, context;
        if (len) 
            data.assign(msg, msg + len);
        if (ctxlen) 
            context.assign(ctx, ctx + ctxlen);
        return mldsa::verify(Bytes(pk, pk + pklen), data, context, Bytes(sig, sig + siglen), P);
    } 
    catch (...) { return 0; }
}


NT_API int nt_rejection_experiment() {
    try {
        mldsa::rejection_experiment();
        return 1;
    } 
    catch (...) { return 0; }
}

#endif


#if defined(NT_BUILD_EXE)

static void usage() {
    puts("mldsa_scratch commands:\n"
         "  selftest [44|65|87]    (default 65)\n"
         "  keygen V SEEDHEX pub\n"
         "  keygen-file V KEY.txt\n"
         "  sign V SEEDHEX msg sig [context]\n"
         "  verify V pub msg sig [context]\n"
         "  check-pk V KEY.txt\n"
         "  check-sk V KEY.txt\n"
         "  rejection-experiment\n"
         "  histogram\n"
         "  help | exit | quit");
}

static int dispatch(const vector<string> &tok) {
    const string &cmd = tok[0];
    if (cmd == "help") { usage(); return 0; }
    if (cmd == "histogram" && tok.size() == 1) return mldsa::histogram();
    string v = tok.size() > 1 ? tok[1] : "65";
    if (v != "44" && v != "65" && v != "87") { usage(); return 2; }
    int level = stoi(v);
    mldsa::Params P = mldsa::params(level);

    if (cmd == "selftest" && tok.size() <= 2) return mldsa::selftest(level);
    if (cmd == "keygen-file" && tok.size() == 3)
        return mldsa::keygen_file(level, tok[2].c_str()) ? 0 : 1;
    if ((cmd == "check-pk" || cmd == "check-sk") && tok.size() == 3)
        return mldsa::check_key(P, tok[2], cmd == "check-sk") ? 0 : 1;
    if (cmd == "keygen" && tok.size() == 4) {
        mldsa::SecretKey sk;
        Bytes pk = mldsa::keygen(mldsa::parse_hex(tok[2], 32), P, sk);
        if (pk.empty() || !write_file(tok[3].c_str(), pk)) return 1;
        printf("%zu-byte public key written to %s\n", pk.size(), tok[3].c_str());
        return 0;
    }
    if ((cmd == "sign" || cmd == "verify") && (tok.size() == 5 || tok.size() == 6)) {
        if (!ifstream(tok[3], ios::binary)) {
            fputs("Cannot read message\n", stderr);
            return 1;
        }
        Bytes msg = read_file(tok[3].c_str()), ctx;
        if (tok.size() == 6) ctx.assign(tok[5].begin(), tok[5].end());
        if (cmd == "sign") {
            Bytes sig = mldsa::sign(mldsa::parse_hex(tok[2], 32), msg, ctx, true, P);
            if (sig.empty() || tok[3] == tok[4] || !write_file(tok[4].c_str(), sig)) return 1;
            printf("%zu-byte signature written to %s\n", sig.size(), tok[4].c_str());
            return 0;
        }
        bool ok = mldsa::verify(read_file(tok[2].c_str()), msg, ctx, read_file(tok[4].c_str()), P);
        puts(ok ? "Signature OK" : "Signature INVALID");
        return ok ? 0 : 1;
    }
    if (cmd == "rejection-experiment" && tok.size() == 1) {
        mldsa::rejection_experiment();
        return 0;
    }
    usage();
    return 2;
}

int mldsa::run_cli(int argc, char **argv) {
    if (argc > 1) 
        return dispatch(vector<string>(argv + 1, argv + argc));
    usage();
    int rc = 0;
    string line;
    while (cout << "mldsa> " && getline(cin, line)) {
        istringstream input(line);
        vector<string> tok;
        string word;
        while (input >> word) tok.push_back(word);
        if (tok.empty()) continue;
        if (tok[0] == "exit" || tok[0] == "quit") break;
        try {
            rc = dispatch(tok);
        } catch (const exception &e) {
            fprintf(stderr, "%s\n", e.what());
            rc = 1;
        }
    }
    return rc;
}

int main(int argc, char **argv) {
    try {
        return mldsa::run_cli(argc, argv);
    } catch (const exception &e) {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}

#endif
