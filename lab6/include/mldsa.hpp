#pragma once
#include "shared.hpp"

namespace mldsa {
    using Vec = vector<Poly>;   // element of R_q^k , R_q^l
    using Mat = vector<Vec>;    // k x l matrix over R_q

    constexpr int D = 13;             // dropped bits of t
    constexpr int64_t ZETA = 1753;    // primitive 512-th root of unity mod q

    struct Params {
        int k, l, eta, tau, beta;
        int64_t g1, g2;
        int omega, lam;
    };

    Params params(int level);
    size_t public_size(const Params &P);
    size_t signature_size(const Params &P);
    int64_t mod_pm(int64_t r, int64_t a);
    int64_t modq(int64_t r);
    int bitlen(int64_t x);

    // ======= 1. NTT (FIPS 204, Alg. 41-42) ===========
    array<int64_t, 256> make_zetas();
    Poly ntt(Poly w);
    Poly intt(Poly w);
    Poly pmul(const Poly &a, const Poly &b);
    Vec ntt(const Vec &v);
    Vec intt(const Vec &v);
    Vec mat_vec(const Mat &A, const Vec &vh);
    int64_t inf_norm(const Vec &v);

    // ======= 2. sampling from seeds =======
    Poly rej_ntt_poly(const Bytes &seed);
    Poly rej_bounded_poly(const Bytes &seed, int eta);
    Mat expand_a(const Bytes &rho, const Params &P);
    Bytes le16(int x);
    Vec expand_mask(const Bytes &rho2, int kappa, const Params &P);
    Poly sample_in_ball(const Bytes &seed, int tau);

    // ======= 3. rounding (Alg. 35-40) =======
    void power2round(int64_t r, int64_t &r1, int64_t &r0);
    void decompose(int64_t r, int64_t g2, int64_t &r1, int64_t &r0);
    int64_t high_bits(int64_t r, int64_t g2);
    int64_t low_bits(int64_t r, int64_t g2);
    int make_hint(int64_t z, int64_t r, int64_t g2);
    int64_t use_hint(int h, int64_t r, int64_t g2);

    // ======= 4. bit-packing (Alg. 16-21) =======
    int64_t unpack_bits(const Bytes &d, int w, int i);
    Bytes pack_fields(const array<int64_t, N> &f, int w);
    Bytes simple_pack(const Poly &p, int64_t b);
    Bytes bit_pack(const Poly &p, int64_t a, int64_t b);
    Poly bit_unpack(const Bytes &d, int64_t a, int64_t b);
    Bytes w1_encode(const Vec &w1, const Params &P);

    // ======= 5. KeyGen, Sign, Verify (Alg. 6-8) =======
    struct SecretKey { Bytes rho, K, tr; Vec s1, s2, t0; Mat A; };
    Bytes keygen(const Bytes &xi, const Params &P, SecretKey &sk);
    Bytes sign_internal(const SecretKey &sk, const Bytes &mp, const Bytes &rnd, const Params &P, int *tries = nullptr);
    bool verify_internal(const Bytes &pk, const Bytes &mp, const Bytes &sig, const Params &P);
    Bytes m_prime(const Bytes &msg, const Bytes &ctx);

    Bytes sk_encode(const SecretKey &sk, const Params &P);
    Bytes sign(const Bytes &seed, const Bytes &msg, const Bytes &ctx, bool deterministic, const Params &P);
    bool verify(const Bytes &pk, const Bytes &msg, const Bytes &ctx, const Bytes &sig, const Params &P);

    bool save_key(const string &path, int level, const Bytes &seed, const Bytes &pk);
    bool keygen_file(int level, const char *path);
    bool check_key(const Params &P, const string &path, bool secret);
    int selftest(int level);
    int histogram();

    static void rejection_experiment();
}


#if defined(NT_BUILD_DLL)
// level = 44, 65 or 87. seed32 points to exactly 32 bytes.
NT_API int nt_mldsa_keygen(int level, const unsigned char *seed32, unsigned char *pk, size_t *pklen);
NT_API int nt_mldsa_keygen_file(int level, const char *key_txt_out);
NT_API int nt_mldsa_sign(int level, const unsigned char *seed32, const unsigned char *msg, size_t len,
                         const unsigned char *ctx, size_t ctxlen, int deterministic,
                         unsigned char *sig, size_t *siglen);
NT_API int nt_mldsa_verify(int level, const unsigned char *pk, size_t pklen, const unsigned char *msg,
                           size_t len, const unsigned char *ctx, size_t ctxlen,
                           const unsigned char *sig, size_t siglen);

NT_API int nt_rejection_experiment();

#endif


#if defined(NT_BUILD_EXE)
namespace mldsa {
    int run_cli(int argc, char **argv);
}
#endif
