#include "shared.hpp"

using namespace std;

// ===================================================================================
// Core math 
// ===================================================================================

namespace ecdsa {

    // --------- X25519 -> Wei25519 & P-384 ---------
    static Curve wei25519();
    static Curve p384();
    static Curve curveByName(const string &name);

    // --------- hash -> integer, RFC 6979 nonce ---------
    static Big bits2int(const Curve &C, const Bytes &b);

    static Big rfc6979_k(const Curve &C, const Big &d, const Bytes &h1, const char *hash);

    // --------- ECDSA ---------
    struct Sig { Big r, s; };

    static Sig sign(const Curve &C, const Big &d, const Bytes &msg, const char *hash, const Big *fixed_k = nullptr);

    static bool verify(const Curve &C, const Point &Q, const Bytes &msg, const Sig &sg, const char *hash);

    static Bytes der_encode(const Sig &sg);
    static bool der_decode(const Bytes &der, Sig &sg);

    // --------- key file I/O ---------
    static bool load_key(const string &path, Curve &C, Big &d, Point &Q, bool &hasPriv);

    static bool save_key(const string &path, const Curve &C, const Big *d, const Point &Q);
}

// ===================================================================================
// DLL - extern "C" API
// ===================================================================================
#if defined(NT_BUILD_DLL)

NT_API int nt_ecdsa_keygen(const char *curve, const char *key_txt_out);

NT_API int nt_ecdsa_sign(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                          unsigned char *sig, size_t *siglen);

NT_API int nt_ecdsa_verify(const char *hash, const char *key_txt, const unsigned char *msg, size_t len,
                            const unsigned char *sig, size_t siglen);

#endif 