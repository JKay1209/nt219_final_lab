#include "shared.hpp"

#include <chrono>

using namespace std;

namespace mldsa {
    using Vec = vector<Poly>;   // element of R_q^k or R_q^l
    using Mat = vector<Vec>;    // k x l matrix over R_q

    constexpr int D = 13;             // dropped bits of t
    constexpr int64_t ZETA = 1753;    // primitive 512-th root of unity mod q

    struct Params { 
        int k, l, eta, tau, beta; 
        int64_t g1, g2; 
        int omega, lam; 
    };

    static Params params(int v);

    static int64_t mod_pm(int64_t r, int64_t a);

    static int64_t modq(int64_t r);

    static int bitlen(int64_t x);

    // ======= 1. NTT (FIPS 204, Alg. 41-42) ===========
    static array<int64_t, 256> make_zetas();

    static Poly ntt(Poly w);

    static Poly intt(Poly w);

    static Poly pmul(const Poly& a, const Poly& b);

    static Vec ntt(const Vec& v);

    static Vec intt(const Vec& v);

    static Vec mat_vec(const Mat& A, const Vec& vh);

    static int64_t inf_norm(const Vec& v);

    // ======= 2. sampling from seeds =======
    static Poly rej_ntt_poly(const Bytes& seed);

    static Poly rej_bounded_poly(const Bytes& seed, int eta);

    static Mat expand_a(const Bytes& rho, const Params& P);

    static Bytes le16(int x);

    static int64_t unpack_bits(const Bytes& d, int w, int i);   // forward declaration, defined below

    static Vec expand_mask(const Bytes& rho2, int kappa, const Params& P);

    static Poly sample_in_ball(const Bytes& seed, int tau);

    // ======= 3. rounding (Alg. 35-40) =======
    static void power2round(int64_t r, int64_t& r1, int64_t& r0);

    static void decompose(int64_t r, int64_t g2, int64_t& r1, int64_t& r0);

    static int64_t high_bits(int64_t r, int64_t g2);

    static int64_t low_bits(int64_t r, int64_t g2);

    static int make_hint(int64_t z, int64_t r, int64_t g2);

    static int64_t use_hint(int h, int64_t r, int64_t g2);

    // ======= 4. bit-packing (Alg. 16-21) =======
    static int64_t unpack_bits(const Bytes& d, int w, int i);

    static Bytes pack_fields(const array<int64_t, N>& f, int w);

    static Bytes simple_pack(const Poly& p, int64_t b);

    static Bytes bit_pack(const Poly& p, int64_t a, int64_t b);

    static Poly bit_unpack(const Bytes& d, int64_t a, int64_t b);

    static Bytes w1_encode(const Vec& w1, const Params& P);

    // ======= 5. KeyGen, Sign, Verify (Alg. 6-8) =======
    struct SecretKey { Bytes rho, K, tr; Vec s1, s2, t0; Mat A; };

    static Bytes keygen(const Bytes& xi, const Params& P, SecretKey& sk);

    static Bytes sign_internal(const SecretKey& sk, const Bytes& mp, const Bytes& rnd, const Params& P, int* tries = nullptr);

    static bool verify_internal(const Bytes& pk, const Bytes& mp, const Bytes& sig, const Params& P);

    static Bytes m_prime(const Bytes& msg, const Bytes& ctx);

    // ghi key ra file "name = HEX" (seed, pub) — cùng định dạng check-pk / load_params đọc vào
    static bool save_key(const string &path, int level, const Bytes &seed, const Bytes &pk);
}


#if defined(NT_BUILD_DLL)

// level: 44|65|87. Sinh seed ngẫu nhiên (CSPRNG của OpenSSL), ghi "seed"/"pub" ra key_txt_out.
NT_API int nt_mldsa_keygen_file(int level, const char *key_txt_out);

NT_API int nt_mldsa_sign(int level, const unsigned char* seed32, const unsigned char* msg, size_t len,
                          const unsigned char* ctx, size_t ctxlen, int deterministic,
                          unsigned char* sig, size_t* siglen);

NT_API int nt_mldsa_verify(int level, const unsigned char* pk, size_t pklen, const unsigned char* msg,
                            size_t len, const unsigned char* ctx, size_t ctxlen,
                            const unsigned char* sig, size_t siglen);
#endif