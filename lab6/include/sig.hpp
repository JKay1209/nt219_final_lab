#pragma once

#if defined(NT_BUILD_EXE) && defined(NT_BUILD_DLL)
    #error "Select only one: NT_BUILD_EXE or NT_BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif


#include "shared.hpp"

namespace sig {
    int keygen(const char *alg, const char *priv_pem, const char *pub_pem);
    EVP_PKEY *load_key(const char *path, bool priv);

    int sign_key(const char *scheme, EVP_PKEY *handle, const unsigned char *msg, size_t len,
                 unsigned char *signature, size_t *siglen, const char *context = nullptr);
    int verify_key(const char *scheme, EVP_PKEY *handle, const unsigned char *msg, size_t len,
                   const unsigned char *signature, size_t siglen, const char *context = nullptr);
    int sign_file(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                  unsigned char *signature, size_t *siglen);
    int verify_file(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                    const unsigned char *signature, size_t siglen);

    int export_key(const char *priv_pem, const char *out_txt);
    int import_rsa_public(const char *key_txt, const char *pub_pem);
    const char *openssl_version();

    int cmd_hash(const char *alg, const char *file);
    int cmd_recover(const char *pub_pem, const char *sig_file);
    int cmd_der(const char *sig_file);
    int cmd_mkcert(const char *key_pem, const char *cert_pem, const char *cn);
    int cmd_x509_split(const char *cert_pem, const char *issuer_pem, const char *tbs_out,
                       const char *sig_out, const char *issuer_txt);
    int benchmark(const char *scheme, const char *priv, const char *pub, bool cached);
}


// signature_tool also needs these declarations when built with NT_BUILD_EXE.
NT_API int nt_keygen(const char *alg, const char *priv_pem, const char *pub_pem);

// Returns 1 and the signature length in *siglen (sig must hold *siglen bytes on entry).
NT_API int nt_sign(const char *scheme, const char *priv_pem, const unsigned char *msg, size_t len,
                   unsigned char *sig, size_t *siglen);

// Returns 1 = valid, 0 = invalid signature, -1 = error (bad key file or scheme).
NT_API int nt_verify(const char *scheme, const char *pub_pem, const unsigned char *msg, size_t len,
                     const unsigned char *sig, size_t siglen);

NT_API int nt_export(const char *priv_pem, const char *out_txt);

NT_API const char *nt_openssl_version(void);

// A6. Release each loaded key with nt_key_free. Context strings are optional for ML-DSA.
NT_API void *nt_key_load(const char *pem, int priv);
NT_API void nt_key_free(void *handle);
NT_API int nt_sign_k(const char *scheme, void *key, const unsigned char *msg, size_t len,
                     unsigned char *signature, size_t *siglen);
NT_API int nt_verify_k(const char *scheme, void *key, const unsigned char *msg, size_t len,
                       const unsigned char *signature, size_t siglen);
NT_API int nt_sign_ctx(const char *scheme, void *key, const unsigned char *msg, size_t len,
                       unsigned char *signature, size_t *siglen, const char *context);
NT_API int nt_verify_ctx(const char *scheme, void *key, const unsigned char *msg, size_t len,
                         const unsigned char *signature, size_t siglen, const char *context);

// Commands shared by ossl_sig and signature_tool. Return 0 on success.
NT_API int nt_cmd_recover(const char *pub_pem, const char *sig_file);
NT_API int nt_cmd_der(const char *sig_file);
NT_API int nt_cmd_mkcert(const char *key_pem, const char *cert_pem, const char *cn);
NT_API int nt_cmd_x509_split(const char *cert_pem, const char *issuer_pem, const char *tbs_out,
                             const char *sig_out, const char *issuer_txt);
NT_API int nt_benchmark(const char *scheme, const char *priv, const char *pub, int cached);

#if defined(NT_BUILD_EXE)
namespace sig {
    int run_cli(int argc, char **argv);
}
#endif
