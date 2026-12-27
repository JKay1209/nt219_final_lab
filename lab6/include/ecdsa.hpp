#pragma once
#include "shared.hpp"

namespace ecdsa {
    struct Sig { Big r, s; };

    Curve wei25519();
    Curve p384();
    Curve curveByName(const string &name);
    Big bits2int(const Curve &C, const Bytes &b);
    Big rfc6979_k(const Curve &C, const Big &d, const Bytes &h1, const char *hash);

    Sig sign(const Curve &C, const Big &d, const Bytes &msg, const char *hash, const Big *fixed_k = nullptr);
    bool verify(const Curve &C, const Point &Q, const Bytes &msg, const Sig &sg, const char *hash);
    Bytes der_encode(const Sig &sg);
    bool der_decode(const Bytes &der, Sig &sg);

    bool load_key(const string &path, Curve &C, Big &d, Point &Q, bool &hasPriv);
    bool save_key(const string &path, const Curve &C, const Big *d, const Point &Q);
    bool keygen(const string &curve, const string &path);
    Bytes sign_file(const char *hash, const string &key, const Bytes &msg);
    int verify_file(const char *hash, const string &key, const Bytes &msg, const Bytes &der);
    int selftest();
    int wei25519_check(const char *path);
    
    void nonce_reuse_attack();
}


#if defined(NT_BUILD_DLL)
// Key files use curve, d (private only), and the uncompressed point Q.
NT_API int nt_ecdsa_keygen(const char *curve, const char *key_txt_out);

NT_API int nt_ecdsa_sign(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                         unsigned char *sig, size_t *siglen);

NT_API int nt_ecdsa_verify(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                           const unsigned char *sig, size_t siglen);

// Task E1 is unavailable. Kept for ABI compatibility, returns 0.
NT_API int nt_nonce_reuse_attack();
#endif


#if defined(NT_BUILD_EXE)
namespace ecdsa {
    int run_cli(int argc, char **argv);
}
#endif
