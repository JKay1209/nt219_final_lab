#pragma once

#include "shared.hpp"

namespace rsadsa {
    struct RsaKey { Big n, e, d, p, q; };

    // ------------ 1. key generation -----------
    static bool is_probable_prime(const Big &n, int rounds = 40);
    static Big gen_prime(int bits, const Big &e);
    static RsaKey keygen(int bits, unsigned long e_ = 65537);

    // --------------------- 2. the RSA primitives -------------------- 
    static Big rsasp1(const RsaKey &k, const Big &m);
    static Big rsavp1(const RsaKey &k, const Big &s); // m = s^e mod n
    static size_t k_len(const RsaKey &k);

    // ---------- 3. EMSA-PKCS1-v1_5 (RFC 8017, 9.2) ----------
    static Bytes digest_info(const char *h);
    static Bytes emsa_pkcs1(const Bytes &msg, size_t em_len, const char *h = "SHA384");

    // ------------ 4. EMSA-PSS (RFC 8017, 9.1) ----------
    static Bytes mgf1(const Bytes &seed, size_t len, const char *h = "SHA384");
    static Bytes pss_encode(const Bytes &msg, int em_bits, const char *h = "SHA384");
    static bool pss_verify(const Bytes &msg, const Bytes &em, int em_bits, const char *h = "SHA384");

    // --------- 5. the two signature schemes ----------
    static Bytes sign(const RsaKey &k, const Bytes &msg, bool pss);
    static bool verify(const RsaKey &k, const Bytes &msg, const Bytes &sig, bool pss);

    // ghi key ra file dạng "name = HEX" (cùng định dạng load_key() đọc vào)
    static bool save_keypair(const string &dir_path, const RsaKey &k);

    static RsaKey load_key(const char *path);
}

#if defined(NT_BUILD_DLL)
// bits: 2048 | 3072 | 4096. Ghi key (n, e, d, p, q) ra dir_path.
NT_API int nt_rsa_keygen(const char *dir_path, int bits, unsigned long e);

NT_API int nt_rsa_sign(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                       unsigned char *sig, size_t *siglen);

NT_API int nt_rsa_verify(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                         const unsigned char *sig, size_t siglen);
#endif