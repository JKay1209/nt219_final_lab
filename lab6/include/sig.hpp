#include "shared.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/param_build.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/ec.h>
#include <openssl/asn1.h>
#include <cstdio>

namespace sig {

    // X25519 -> Wei25519
    static const char *W25519_P = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
    static const char *W25519_A = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144";
    static const char *W25519_B = "7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864";
    static const char *W25519_G = "04" // uncompressed point 04 || x || y
    "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad245a"
    "20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9";
    static const char *W25519_N = "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";

    static EVP_PKEY_CTX *wei25519_keygen_ctx();

    static EVP_PKEY *load_key(const char *pem, bool priv);

    // scheme: "RSA-PKCS1:SHA384" | "RSA-PSS:SHA384" | "ECDSA:SHA256" | "ECDSA:SHA384" | "PURE"
    static int setup(EVP_MD_CTX *mctx, const char *scheme, EVP_PKEY *key, bool sign);

    // Write the numbers inside a private key as "name = hex" lines, for the from-scratch code of Version II.
    static void put_bn(FILE *f, EVP_PKEY *k, const char *ossl, const char *name);
    static void put_oct(FILE *f, EVP_PKEY *k, const char *ossl, const char *name);
    
}

#if defined(NT_BUILD_DLL)

// alg: RSA-3072 | RSA-4096 | EC-Wei25519 | EC-P384 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | ED448 | X25519
NT_API int nt_keygen(const char *alg, const char *priv_pem, const char *pub_pem);

// Returns 1 and the signature length in *siglen (sig must hold *siglen bytes on entry).
NT_API int nt_sign(const char *scheme, const char *priv_pem, const unsigned char *msg, size_t len,
                   unsigned char *sig, size_t *siglen);

// Returns 1 = valid, 0 = invalid signature, -1 = error (bad key file or scheme).
NT_API int nt_verify(const char *scheme, const char *pub_pem, const unsigned char *msg, size_t len,
                     const unsigned char *sig, size_t siglen);

NT_API int nt_export(const char *priv_pem, const char *out_txt);

NT_API const char *nt_openssl_version(void);

#endif