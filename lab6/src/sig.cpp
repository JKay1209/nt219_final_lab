#include "sig.hpp"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <chrono>
#include <cstring>

using namespace std;

namespace sig {
    // X25519 -> Wei25519
    static const char *W25519_P = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
    static const char *W25519_A = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144";
    static const char *W25519_B = "7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864";
    static const char *W25519_G = "04" // uncompressed point 04 || x || y
    "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad245a"
    "20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9";
    static const char *W25519_N = "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";

    static EVP_PKEY_CTX *wei25519_keygen_ctx() {
        BIGNUM *p = nullptr,
               *a = nullptr,
               *b = nullptr,
               *n = nullptr,
               *h = BN_new();

        BN_hex2bn(&p, W25519_P);
        BN_hex2bn(&a, W25519_A);
        BN_hex2bn(&b, W25519_B);
        BN_hex2bn(&n, W25519_N);
        BN_set_word(h, 8); // cofactor 8

        unsigned char g[65];
        long glen = 0;
        unsigned char *gb = OPENSSL_hexstr2buf(W25519_G, &glen);
        if (!gb || glen != 65) {
            OPENSSL_free(gb);
            BN_free(p); BN_free(a); BN_free(b); BN_free(n); BN_free(h);
            return nullptr;
        }
        memcpy(g, gb, 65);
        OPENSSL_free(gb);

        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_EC_FIELD_TYPE, SN_X9_62_prime_field, 0);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_P, p);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_A, a);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_B, b);
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_EC_GENERATOR, g, 65);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_ORDER, n);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_COFACTOR, h);
        OSSL_PARAM *prm = OSSL_PARAM_BLD_to_param(bld);

        // 1. turn the numbers into an EVP_PKEY holding only domain parameters
        EVP_PKEY *dom = nullptr;
        EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        if (pc && EVP_PKEY_fromdata_init(pc) > 0)
            EVP_PKEY_fromdata(pc, &dom, EVP_PKEY_KEY_PARAMETERS, prm);
        EVP_PKEY_CTX_free(pc);

        // 2. a key-generation context for that group
        EVP_PKEY_CTX *ctx = dom ? EVP_PKEY_CTX_new_from_pkey(nullptr, dom, nullptr) : nullptr;
        if (ctx && EVP_PKEY_keygen_init(ctx) <= 0) {
            EVP_PKEY_CTX_free(ctx);
            ctx = nullptr;
        }

        EVP_PKEY_free(dom);
        OSSL_PARAM_free(prm);
        OSSL_PARAM_BLD_free(bld);
        BN_free(p);
        BN_free(a);
        BN_free(b);
        BN_free(n);
        BN_free(h);

        return ctx;
    }

    EVP_PKEY *load_key(const char *path, bool priv) {
        if (!path) return nullptr;
        BIO *bio = BIO_new_file(path, "rb");
        if (!bio) return nullptr;
        EVP_PKEY *key = priv ? PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr)
                             : PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        return key;
    }

    static bool is_mldsa(EVP_PKEY *key) {
        return EVP_PKEY_is_a(key, "ML-DSA-44") || EVP_PKEY_is_a(key, "ML-DSA-65") ||
               EVP_PKEY_is_a(key, "ML-DSA-87");
    }

    static bool setup(EVP_MD_CTX *mctx, const char *scheme, EVP_PKEY *key, bool sign, const char *context) {
        if (!scheme || !key || !mctx) return false;
        string s(scheme);
        bool ml = is_mldsa(key);
        if (s == "PURE") {
            if (!ml && !EVP_PKEY_is_a(key, "ED448")) return false;
        } else if (s == "ECDSA:SHA256" || s == "ECDSA:SHA384") {
            if (!EVP_PKEY_is_a(key, "EC")) return false;
        } else if (s == "RSA-PKCS1:SHA384" || s == "RSA-PSS:SHA384") {
            if (!EVP_PKEY_is_a(key, "RSA")) return false;
        } else return false;

        const char *md = s == "PURE" ? nullptr : strchr(scheme, ':') + 1;
        EVP_PKEY_CTX *pctx = nullptr;
        int ok = sign ? EVP_DigestSignInit_ex(mctx, &pctx, md, nullptr, nullptr, key, nullptr)
                      : EVP_DigestVerifyInit_ex(mctx, &pctx, md, nullptr, nullptr, key, nullptr);
        if (ok <= 0) return false;

        if (context && *context) {
            if (!ml || strlen(context) > 255) return false;
            OSSL_PARAM params[] = {
                OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  const_cast<char *>(context), strlen(context)),
                OSSL_PARAM_construct_end()
            };
            return EVP_PKEY_CTX_set_params(pctx, params) == 1;
        }
        if (s == "RSA-PKCS1:SHA384")
            return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) > 0;
        if (s == "RSA-PSS:SHA384")
            return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0
                && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0;
        return true;
    }

    // Write the numbers inside a private key as "name = hex" lines, for the from-scratch code of Version II.
    static void put_bn(FILE *f, EVP_PKEY *k, const char *ossl, const char *name) {
        BIGNUM *bn = nullptr;
        if (EVP_PKEY_get_bn_param(k, ossl, &bn)) {
            char *h = BN_bn2hex(bn);
            fprintf(f, "%s = %s\n", name, h);
            OPENSSL_free(h);
            BN_free(bn);
        }
    }

    static void put_oct(FILE *f, EVP_PKEY *k, const char *ossl, const char *name) {
        size_t n = 0;
        if (!EVP_PKEY_get_octet_string_param(k, ossl, nullptr, 0, &n) || n == 0)
            return;
        unsigned char *b = (unsigned char *)OPENSSL_malloc(n);
        if (b && EVP_PKEY_get_octet_string_param(k, ossl, b, n, &n)) {
            fprintf(f, "%s = ", name);
            for (size_t i = 0; i < n; i++)
                fprintf(f, "%02X", b[i]);
            fprintf(f, "\n");
        }
        OPENSSL_free(b);
    }

    int keygen(const char *alg, const char *priv_pem, const char *pub_pem) {
        EVP_PKEY *key = nullptr;
        if (!alg || !priv_pem || !pub_pem || !strcmp(priv_pem, pub_pem)) return 0;
        string a(alg);
        if (a == "RSA-3072" || a == "RSA-4096")
            key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)stoi(a.substr(4))); // e = 65537
        else if (a == "EC-P384")
            key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
        else if (a == "EC-Wei25519") {
            EVP_PKEY_CTX *ctx = wei25519_keygen_ctx();
            if (ctx)
                EVP_PKEY_generate(ctx, &key);
            EVP_PKEY_CTX_free(ctx);
        }
        else if (a == "ML-DSA-44" || a == "ML-DSA-65" || a == "ML-DSA-87" || a == "ED448" || a == "X25519")
            key = EVP_PKEY_Q_keygen(nullptr, nullptr, alg);

        if (!key)
            return 0;
        BIO *priv = BIO_new_file(priv_pem, "wb");
        BIO *pub = priv ? BIO_new_file(pub_pem, "wb") : nullptr;
        int ok = priv && pub && PEM_write_bio_PrivateKey(priv, key, nullptr, nullptr, 0, nullptr, nullptr)
                 && PEM_write_bio_PUBKEY(pub, key) && BIO_flush(priv) == 1 && BIO_flush(pub) == 1;
        BIO_free(priv);
        BIO_free(pub);
        EVP_PKEY_free(key);
        return ok;
    }

    int sign_key(const char *scheme, EVP_PKEY *handle, const unsigned char *msg, size_t len,
                 unsigned char *signature, size_t *siglen, const char *context) {
        if (!handle || !signature || !siglen || (!msg && len)) return 0;
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        int ok = setup(ctx, scheme, handle, true, context)
                 && EVP_DigestSign(ctx, signature, siglen, msg, len) == 1;
        EVP_MD_CTX_free(ctx);
        return ok;
    }

    int verify_key(const char *scheme, EVP_PKEY *handle, const unsigned char *msg, size_t len,
                   const unsigned char *signature, size_t siglen, const char *context) {
        if (!handle || (!signature && siglen) || (!msg && len)) return -1;
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        int result = -1;
        if (setup(ctx, scheme, handle, false, context))
            result = siglen && EVP_DigestVerify(ctx, signature, siglen, msg, len) == 1 ? 1 : 0;
        EVP_MD_CTX_free(ctx);
        ERR_clear_error();
        return result;
    }

    int sign_file(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                  unsigned char *signature, size_t *siglen, const char *context) {
        EVP_PKEY *key = load_key(pem, true);
        int ok = sign_key(scheme, key, msg, len, signature, siglen, context);
        EVP_PKEY_free(key);
        return ok;
    }

    int verify_file(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                    const unsigned char *signature, size_t siglen, const char *context) {
        EVP_PKEY *key = load_key(pem, false);
        int result = verify_key(scheme, key, msg, len, signature, siglen, context);
        EVP_PKEY_free(key);
        return result;
    }

    int export_key(const char *priv_pem, const char *out_txt) {
        if (!priv_pem || !out_txt || !strcmp(priv_pem, out_txt))
            return 0;
        EVP_PKEY *k = load_key(priv_pem, true);
        if (!k)
            return 0;
        FILE *f = fopen(out_txt, "w");
        if (!f) {
            EVP_PKEY_free(k);
            return 0;
        }
        fprintf(f, "type = %s\n", EVP_PKEY_get0_type_name(k));
        if (EVP_PKEY_is_a(k, "RSA")) {
            put_bn(f, k, OSSL_PKEY_PARAM_RSA_N, "n");
            put_bn(f, k, OSSL_PKEY_PARAM_RSA_E, "e");
            put_bn(f, k, OSSL_PKEY_PARAM_RSA_D, "d");
            put_bn(f, k, OSSL_PKEY_PARAM_RSA_FACTOR1, "p");
            put_bn(f, k, OSSL_PKEY_PARAM_RSA_FACTOR2, "q");
        }
        else if (EVP_PKEY_is_a(k, "EC")) {
            char grp[64] = "";
            if (EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, nullptr))
                fprintf(f, "curve = %s\n", grp);
            else
                fprintf(f, "curve = explicit\n");

            put_bn(f, k, OSSL_PKEY_PARAM_EC_P, "p");
            put_bn(f, k, OSSL_PKEY_PARAM_EC_A, "a");
            put_bn(f, k, OSSL_PKEY_PARAM_EC_B, "b");
            put_bn(f, k, OSSL_PKEY_PARAM_EC_ORDER, "n");
            put_oct(f, k, OSSL_PKEY_PARAM_EC_GENERATOR, "G");
            put_bn(f, k, OSSL_PKEY_PARAM_PRIV_KEY, "d");
            put_oct(f, k, OSSL_PKEY_PARAM_PUB_KEY, "Q"); // 04 || x || y
        }
        else { // ML-DSA ("seed" = xi), Ed448
            put_oct(f, k, "seed", "seed");
            put_oct(f, k, OSSL_PKEY_PARAM_PUB_KEY, "pub");
            put_oct(f, k, OSSL_PKEY_PARAM_PRIV_KEY, "priv");
        }

        bool ok = !ferror(f);
        if (fclose(f) != 0) ok = false;
        EVP_PKEY_free(k);
        return ok;
    }

    // Checkpoint B: import only the public numbers, even from a private key file.
    int import_rsa_public(const char *key_txt, const char *pub_pem) {
        if (!key_txt || !pub_pem || !strcmp(key_txt, pub_pem)) return 0;
        auto fields = load_params(key_txt);
        for (const char *name : {"n", "e"}) {
            const string &value = fields[name];
            if (value.empty() || value.size() > 1024 ||
                value.find_first_not_of("0123456789abcdefABCDEF") != string::npos) return 0;
        }
        Big n = Big::hex2bn(fields["n"]);
        Big e = Big::hex2bn(fields["e"]);
        if (n.bits() < 2048 || !n.bit(0) || !e.bit(0) || e < Big(3) || e >= n) return 0;

        EVP_PKEY *key = nullptr;
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM *params = nullptr;
        if (bld && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n.b) &&
                   OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e.b))
            params = OSSL_PARAM_BLD_to_param(bld);
        bool ok = ctx && params && EVP_PKEY_fromdata_init(ctx) > 0 &&
                  EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) > 0;
        BIO *out = ok ? BIO_new_file(pub_pem, "wb") : nullptr;
        ok = out && PEM_write_bio_PUBKEY(out, key) == 1 && BIO_flush(out) == 1;
        BIO_free(out);
        EVP_PKEY_free(key);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        EVP_PKEY_CTX_free(ctx);
        return ok;
    }

    const char *openssl_version() {
        return OpenSSL_version(OPENSSL_VERSION);
    }

    int cmd_hash(const char *alg, const char *file) {
        if (!EVP_get_digestbyname(alg) || !ifstream(file, ios::binary)) return 1;
        Bytes h = H(alg, read_file(file));
        printf("%s(%s) = %s\n", alg, file, tohex(h).c_str());
        return 0;
    }

    static void print_hex(const unsigned char *p, size_t n, size_t per_line = 16) {
        for (size_t i = 0; i < n; i++)
            printf("%02x%s", p[i], (i + 1) % per_line && i + 1 < n ? " " : "\n");
    }

    // Undo the RSA permutation with the PUBLIC key, no padding removed: shows the encoded block EM.
    int cmd_recover(const char *pub_pem, const char *sig_file) {
        EVP_PKEY *key = load_key(pub_pem, false);
        Bytes s = read_file(sig_file),
                  em(s.size());
        size_t n = em.size();
        EVP_PKEY_CTX *c = key ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
        int ok = c && EVP_PKEY_verify_recover_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_NO_PADDING) > 0
                   && EVP_PKEY_verify_recover(c, em.data(), &n, s.data(), s.size()) > 0;
        if (ok)
            print_hex(em.data(), n);

        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(key);
        return ok ? 0 : 1;
    }

    // Decode a DER ECDSA signature with the ECDSA_SIG class.
    int cmd_der(const char *sig_file) {
        Bytes d = read_file(sig_file);
        const unsigned char *p = d.data();
        ECDSA_SIG *sg = d2i_ECDSA_SIG(nullptr, &p, (long)d.size());
        if (!sg || p != d.data() + d.size()) {
            ECDSA_SIG_free(sg);
            puts("not a DER ECDSA signature");
            return 1;
        }
        char *r = BN_bn2hex(ECDSA_SIG_get0_r(sg)), *s = BN_bn2hex(ECDSA_SIG_get0_s(sg));
        printf("SEQUENCE (%zu bytes)\n r = %s\n s = %s\n", d.size(), r, s);

        OPENSSL_free(r);
        OPENSSL_free(s);
        ECDSA_SIG_free(sg);
        return 0;
    }

    // A self-signed X.509 certificate (SHA-384), to practise Task C6 without the Lab 05 certificate.
    int cmd_mkcert(const char *key_pem, const char *cert_pem, const char *cn) {
        EVP_PKEY *key = load_key(key_pem, true);
        X509 *x = X509_new();
        X509_set_version(x, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
        X509_gmtime_adj(X509_getm_notBefore(x), 0);
        X509_gmtime_adj(X509_getm_notAfter(x), 30L * 24 * 3600);
        X509_NAME *nm = (X509_NAME *)X509_get_subject_name(x);
        X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
        X509_set_issuer_name(x, nm); // self-signed: issuer = subject
        int ok = key && X509_set_pubkey(x, key) && X509_sign(x, key, EVP_sha384()) > 0;
        BIO *out = ok ? BIO_new_file(cert_pem, "wb") : nullptr;
        ok = out && PEM_write_bio_X509(out, x) == 1 && BIO_flush(out) == 1;
        BIO_free(out);

        X509_free(x);
        EVP_PKEY_free(key);
        printf("%s\n", ok ? "certificate written" : "mkcert failed");
        return ok ? 0 : 1;
    }

    // Split a certificate into what was signed (TBSCertificate, DER) and the signature value.
    static X509 *load_cert(const char *pem) {
        BIO *in = BIO_new_file(pem, "rb");
        if (!in) return nullptr;
        X509 *x = PEM_read_bio_X509(in, nullptr, nullptr, nullptr);
        BIO_free(in);
        return x;
    }

    int cmd_x509_split(const char *cert_pem, const char *issuer_pem, const char *tbs_out,
                       const char *sig_out, const char *issuer_txt) {
        X509 *cert = load_cert(cert_pem),
             *iss = load_cert(issuer_pem);
        if (!cert || !iss) {
            X509_free(cert);
            X509_free(iss);
            puts("cannot read certificates");
            return 1;
        }
        unsigned char *tbs = nullptr;
        int tl = i2d_re_X509_tbs(cert, &tbs); // DER of TBSCertificate

        const ASN1_BIT_STRING *sig = nullptr;
        const X509_ALGOR *alg = nullptr;

        X509_get0_signature(&sig, &alg, cert);

        const unsigned char *sig_data = ASN1_STRING_get0_data(sig);
        int sig_len = ASN1_STRING_length(sig);

        EVP_PKEY *pk = X509_get0_pubkey(iss);
        char grp[64] = "";
        unsigned char q[200];
        size_t ql = 0;
        bool ok = tl > 0 && sig_len > 0 && pk &&
            EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, nullptr) &&
            EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, q, sizeof q, &ql) &&
            write_file(tbs_out, Bytes(tbs, tbs + tl)) &&
            write_file(sig_out, Bytes(sig_data, sig_data + sig_len));
        if (ok) {
            ofstream out(issuer_txt);
            out << "curve = " << grp << "\nQ = " << tohex(Bytes(q, q + ql)) << "\n";
            out.close();
            ok = !out.fail();
        }
        if (!ok) {
            OPENSSL_free(tbs);
            X509_free(cert);
            X509_free(iss);
            return 1;
        }
        char sn[80];
        OBJ_obj2txt(sn, sizeof sn, alg->algorithm, 0);
        printf("TBSCertificate: %d bytes -> %s\nsignature (%s): %d bytes -> %s\nissuer key: %s -> %s\n",
                    tl, tbs_out, sn, sig_len, sig_out, grp, issuer_txt);

        OPENSSL_free(tbs);
        X509_free(cert);
        X509_free(iss);
        return 0;
    }

    // A5 reads a PEM on each call. A6 reuses the same pair of handles.
    static int measure(const char *scheme, const char *priv, const char *pub, bool cached,
                       double rates[2], const char *context) {
        using Clock = chrono::steady_clock;
        const unsigned char msg[] = "NT219_Lab_06_Hello_UIT123!!";
        Bytes signature(8192);
        size_t size = 0;
        void *sk = cached ? nt_key_load(priv, 1) : nullptr;
        void *pk = cached ? nt_key_load(pub, 0) : nullptr;
        bool ok = !cached || (sk && pk);
        for (int phase = 0; phase < 2 && ok; ++phase) {
            auto start = Clock::now();
            double elapsed;
            int count = 0;
            do {
                if (phase == 0) {
                    size = signature.size();
                    ok = cached ? nt_sign_k(scheme, sk, msg, sizeof msg, signature.data(), &size)
                                : sign_file(scheme, priv, msg, sizeof msg, signature.data(), &size);
                } else {
                    int result = cached ? nt_verify_k(scheme, pk, msg, sizeof msg, signature.data(), size)
                                        : verify_file(scheme, pub, msg, sizeof msg, signature.data(), size);
                    ok = result == 1;
                }
                if (!ok) break;
                ++count;
                elapsed = chrono::duration<double>(Clock::now() - start).count();
            } while (elapsed < 1.0);
            if (ok) rates[phase] = count / elapsed;
        }
        // Check context binding separately so A5 and A6 time the same message and settings.
        if (ok && cached) {
            EVP_PKEY *priv_key = static_cast<EVP_PKEY *>(sk);
            EVP_PKEY *pub_key = static_cast<EVP_PKEY *>(pk);
            if (is_mldsa(priv_key)) {
                if (!context || !*context) 
                    context = "NT219_Lab_06";
                size = signature.size();
                ok = sign_key(scheme, priv_key, msg, sizeof msg, signature.data(), &size, context) == 1
                  && verify_key(scheme, pub_key, msg, sizeof msg, signature.data(), size, context) == 1
                  && nt_verify_k(scheme, pk, msg, sizeof msg, signature.data(), size) == 0;
                if (ok) printf("ML-DSA: valid with context '%s', invalid without context\n", context);
            } else if (context && *context) {
                fputs("Context requires an ML-DSA key\n", stderr);
                ok = false;
            }
        }
        nt_key_free(sk);
        nt_key_free(pk);
        if (!ok) { fputs("Benchmark failed\n", stderr); return 1; }
        printf("%s %s sign %.1f/s verify %.1f/s signature %zu B public key file %zu B\n",
               cached ? "A6 cached" : "A5 file", scheme, rates[0], rates[1], size, read_file(pub).size());
        return 0;
    }

    int benchmark(const char *scheme, const char *priv, const char *pub, bool cached) {
        double rates[2];
        return measure(scheme, priv, pub, cached, rates, nullptr);
    }

    int bench(const char *scheme, const char *priv, const char *pub, const char *context) {
        double file[2], cached[2];
        if (measure(scheme, priv, pub, false, file, nullptr)) return 1;
        if (measure(scheme, priv, pub, true, cached, context)) return 1;
        printf("A6/A5 speedup: sign %.2fx, verify %.2fx\n", cached[0] / file[0], cached[1] / file[1]);
        return 0;
    }
}

#if defined(NT_BUILD_DLL)

NT_API int nt_keygen(const char *alg, const char *priv_pem, const char *pub_pem) {
    return sig::keygen(alg, priv_pem, pub_pem);
}

NT_API int nt_sign(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                   unsigned char *signature, size_t *siglen) {
    return sig::sign_file(scheme, pem, msg, len, signature, siglen);
}

NT_API int nt_verify(const char *scheme, const char *pem, const unsigned char *msg, size_t len,
                     const unsigned char *signature, size_t siglen) {
    return sig::verify_file(scheme, pem, msg, len, signature, siglen);
}

NT_API int nt_export(const char *priv_pem, const char *out_txt) {
    return sig::export_key(priv_pem, out_txt);
}

NT_API const char *nt_openssl_version(void) {
    return sig::openssl_version();
}

#endif

NT_API void *nt_key_load(const char *pem, int priv) {
    return sig::load_key(pem, priv != 0);
}

NT_API void nt_key_free(void *handle) {
    EVP_PKEY_free(static_cast<EVP_PKEY *>(handle));
}

NT_API int nt_sign_k(const char *scheme, void *key, const unsigned char *msg, size_t len,
                     unsigned char *signature, size_t *siglen) {
    return sig::sign_key(scheme, static_cast<EVP_PKEY *>(key), msg, len, signature, siglen);
}

NT_API int nt_verify_k(const char *scheme, void *key, const unsigned char *msg, size_t len,
                       const unsigned char *signature, size_t siglen) {
    return sig::verify_key(scheme, static_cast<EVP_PKEY *>(key), msg, len, signature, siglen);
}

#if defined(NT_BUILD_EXE)

int sig::run_cli(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version")) { puts(openssl_version()); return 0; }
    if (argc < 3) {
        fprintf(stderr, "%s\nusage: ossl_sig keygen|sign|verify|export|import|bench|bench-file|hash|recover|der|mkcert|x509-split|version ...\n"
                        "  ossl_sig bench SCHEME priv.pem pub.pem [ML-DSA-context]\n"
                        "  ossl_sig bench-file SCHEME priv.pem pub.pem\n"
                        "  ossl_sig sign|verify SCHEME key.pem message signature [ML-DSA-context]\n", openssl_version());
        return 2;
    }
    string cmd = argv[1];
    vector<unsigned char> signature(8192); // ML-DSA-87: 4627 bytes
    size_t siglen = signature.size();

    if (cmd == "keygen" && argc == 5) {
        if (!keygen(argv[2], argv[3], argv[4])) { fprintf(stderr, "keygen failed\n"); return 1; }
        return 0;
    }
    if (cmd == "sign" && (argc == 6 || argc == 7)) {
        if (!ifstream(argv[4], ios::binary)) return 1;
        auto m = read_file(argv[4]);
        const char *context = argc == 7 ? argv[6] : nullptr;
        if (!sign_file(argv[2], argv[3], m.data(), m.size(), signature.data(), &siglen, context)) {
            fprintf(stderr, "sign failed\n"); return 1;
        }
        signature.resize(siglen);
        if (!write_file(argv[5], signature)) return 1;
        printf("%zu-byte signature written to %s\n", siglen, argv[5]);
        return 0;
    }
    if (cmd == "verify" && (argc == 6 || argc == 7)) {
        if (!ifstream(argv[4], ios::binary)) return 1;
        if (!ifstream(argv[5], ios::binary)) return 1;
        auto m = read_file(argv[4]), s = read_file(argv[5]);
        const char *context = argc == 7 ? argv[6] : nullptr;
        int r = verify_file(argv[2], argv[3], m.data(), m.size(), s.data(), s.size(), context);
        printf("%s\n", r == 1 ? "Signature OK" : r == 0 ? "Signature INVALID" : "error");
        return r == 1 ? 0 : 1;
    }
    if (cmd == "export" && argc == 4)
        return export_key(argv[2], argv[3]) ? 0 : 1;
    if (cmd == "import" && argc == 4)
        return import_rsa_public(argv[2], argv[3]) ? 0 : 1;
    if (cmd == "bench" && (argc == 5 || argc == 6))
        return bench(argv[2], argv[3], argv[4], argc == 6 ? argv[5] : nullptr);
    if (cmd == "bench-file" && argc == 5)
        return benchmark(argv[2], argv[3], argv[4], false);
    if (cmd == "hash" && argc == 4) return cmd_hash(argv[2], argv[3]);
    if (cmd == "recover" && argc == 4) return cmd_recover(argv[2], argv[3]);
    if (cmd == "der" && argc == 3) return cmd_der(argv[2]);
    if (cmd == "mkcert" && argc == 5) return cmd_mkcert(argv[2], argv[3], argv[4]);
    if (cmd == "x509-split" && argc == 7) return cmd_x509_split(argv[2], argv[3], argv[4], argv[5], argv[6]);

    fprintf(stderr, "bad arguments\n");
    return 2;
}

int main(int argc, char **argv) {
    return sig::run_cli(argc, argv);
}

#endif
