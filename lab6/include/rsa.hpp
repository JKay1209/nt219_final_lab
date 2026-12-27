#pragma once

#include "shared.hpp"

namespace rsadsa {
    struct RsaKey { Big n, e, d, p, q; };

    //  1. key gen 
    bool is_probable_prime(const Big &n, int rounds = 40);
    Big gen_prime(int bits, const Big &e);
    RsaKey keygen(int bits, unsigned long e_ = 65537);

    //  2. the RSA primitives 
    Big rsasp1(const RsaKey &k, const Big &m);
    Big rsavp1(const RsaKey &k, const Big &s); // m = s^e mod n
    size_t k_len(const RsaKey &k);

    //  3. EMSAPKCS1v1_5 (RFC 8017, 9.2) 
    Bytes digest_info(const char *h);
    Bytes emsa_pkcs1(const Bytes &msg, size_t em_len, const char *h = "SHA384");

    //  4. EMSAPSS (RFC 8017, 9.1) 
    Bytes mgf1(const Bytes &seed, size_t len, const char *h = "SHA384");
    Bytes pss_encode(const Bytes &msg, int em_bits, const char *h = "SHA384", size_t salt_len = 0);
    bool pss_verify(const Bytes &msg, const Bytes &em, int em_bits, const char *h = "SHA384");

    //  5. the two signature schemes 
    Bytes sign(const RsaKey &k, const Bytes &msg, bool pss, size_t salt_len = 0);
    bool verify(const RsaKey &k, const Bytes &msg, const Bytes &sig, bool pss);

    // Keys use the name = HEX format of ossl_sig export.
    bool save_key(const char *path, const RsaKey &k, bool priv);
    bool save_keypair(const string &dir_path, const RsaKey &k);
    RsaKey load_key(const char *path);
    int selftest();

    static void attack_crt_fault();
    static void attack_bb06();
}

#if defined(NT_BUILD_DLL)
// bits: 2048 | 3072 | 4096. save key (n, e, d, p, q) to dir_path.
NT_API int nt_rsa_keygen(const char *dir_path, int bits, unsigned long e);

NT_API int nt_rsa_sign(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                       unsigned char *sig, size_t *siglen);

NT_API int nt_rsa_verify(const char *pad, const char *key_txt, const unsigned char *msg, size_t len,
                         const unsigned char *sig, size_t siglen);

// Task E: E2, E3
// Khong nhan tham so dau vao. Tu sinh khoa rieng va in ket qua ra stdout.
NT_API int nt_rsa_attack_crt_fault(void);
NT_API int nt_rsa_attack_bb06(void);
                         
#endif

#if defined(NT_BUILD_EXE)
namespace rsadsa {
    int run_cli(int argc, char **argv);
}
#endif
