#include "shared.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/ec.h>
#include <openssl/asn1.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <chrono>
#include <fstream>
#include <iterator>
#include <vector>
#include <iostream>
#include <sstream>

// ---------------------------------------------------------------------------------------------
// Wei25519: Curve25519 (SafeCurves: safe) written in short Weierstrass form y^2 = x^3 + a x + b,
// so that ECDSA can use it. OpenSSL has no name for it, so we pass explicit domain parameters.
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

// alg: RSA-3072 | RSA-4096 | EC-Wei25519 | EC-P384 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | ED448 | X25519
NT_API int nt_keygen(const char *alg, const char *priv_pem, const char *pub_pem) {
    EVP_PKEY *key = nullptr;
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
    else // ML-DSA-xx (OpenSSL >= 3.5 / 4.0), ED448
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, alg);

    if (!key) 
        return 0;
    FILE *f1 = fopen(priv_pem, "wb"), 
         *f2 = fopen(pub_pem, "wb");

    int ok = f1 && f2 && PEM_write_PrivateKey(f1, key, nullptr, nullptr, 0, nullptr, nullptr)
                     && PEM_write_PUBKEY(f2, key);
    if (f1) 
        fclose(f1);
    if (f2) 
        fclose(f2);

    EVP_PKEY_free(key);
    return ok;
}

static EVP_PKEY *load_key(const char *pem, bool priv) {
    FILE *f = fopen(pem, "rb");
    if (!f) 
        return nullptr;
    EVP_PKEY *k = priv ? PEM_read_PrivateKey(f, nullptr, nullptr, nullptr)
                       : PEM_read_PUBKEY(f, nullptr, nullptr, nullptr);
    fclose(f);
    return k;
}

// scheme: "RSA-PKCS1:SHA384" | "RSA-PSS:SHA384" | "ECDSA:SHA256" | "ECDSA:SHA384" | "PURE"
// PURE = the algorithm hashes internally (ML-DSA, EdDSA): no digest is passed to OpenSSL.
static int setup(EVP_MD_CTX *mctx, const char *scheme, EVP_PKEY *key, bool sign) {
    string s(scheme), 
           pad = s.substr(0, s.find(':'));

    const char *md = (pad == "PURE") ? nullptr : s.c_str() + s.find(':') + 1;
    EVP_PKEY_CTX *pctx = nullptr; // owned by mctx
    int ok = sign ? EVP_DigestSignInit_ex(mctx, &pctx, md, nullptr, nullptr, key, nullptr)
                  : EVP_DigestVerifyInit_ex(mctx, &pctx, md, nullptr, nullptr, key, nullptr);
    if (ok <= 0) 
        return 0;

    if (pad == "RSA-PKCS1")
        return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) > 0;
    if (pad == "RSA-PSS") // MGF1 with the same hash, salt = hash length
        return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0
            && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0;
    return 1; // ECDSA, PURE: nothing to set
}

// Returns 1 and the signature length in *siglen (sig must hold *siglen bytes on entry).
NT_API int nt_sign(const char *scheme, const char *priv_pem, const unsigned char *msg, size_t len,
                   unsigned char *sig, size_t *siglen) {
    EVP_PKEY *key = load_key(priv_pem, true);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = key && mctx && setup(mctx, scheme, key, true)
             && EVP_DigestSign(mctx, sig, siglen, msg, len) > 0; // one-shot: works for every scheme
    EVP_MD_CTX_free(mctx); 
    EVP_PKEY_free(key);
    return ok;
}

// Returns 1 = valid, 0 = invalid signature, -1 = error (bad key file or scheme).
NT_API int nt_verify(const char *scheme, const char *pub_pem, const unsigned char *msg, size_t len,
                     const unsigned char *sig, size_t siglen) {
    EVP_PKEY *key = load_key(pub_pem, false);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int r = -1;
    if (key && mctx && setup(mctx, scheme, key, false))
        r = EVP_DigestVerify(mctx, sig, siglen, msg, len) == 1 ? 1 : 0;

    EVP_MD_CTX_free(mctx); 
    EVP_PKEY_free(key);
    ERR_clear_error();

    return r;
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
    if (EVP_PKEY_get_octet_string_param(k, ossl, b, n, &n)) {
        fprintf(f, "%s = ", name);
        for (size_t i = 0; i < n; i++) 
            fprintf(f, "%02X", b[i]);
        fprintf(f, "\n");
    }
    OPENSSL_free(b);
}

NT_API int nt_export(const char *priv_pem, const char *out_txt) {
    EVP_PKEY *k = load_key(priv_pem, true);
    FILE *f = fopen(out_txt, "w");
    if (!k || !f) { 
        if (f) 
            fclose(f); 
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

    fclose(f); 
    EVP_PKEY_free(k);
    return 1;
}

NT_API const char *nt_openssl_version(void) { return OpenSSL_version(OPENSSL_VERSION); }

// =============================================================================================
// Command-line front end: compiled only with -DNT_BUILD_EXE
#if defined(NT_BUILD_EXE)
static void print_hex(const unsigned char *p, size_t n, size_t per_line = 16) {
    for (size_t i = 0; i < n; i++) 
        printf("%02x%s", p[i], (i + 1) % per_line && i + 1 < n ? " " : "\n");
}

// Undo the RSA permutation with the PUBLIC key, no padding removed: shows the encoded block EM.
static int cmd_recover(const char *pub_pem, const char *sig_file) {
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
static int cmd_der(const char *sig_file) {
    Bytes d = read_file(sig_file); 
    const unsigned char *p = d.data();
    ECDSA_SIG *sg = d2i_ECDSA_SIG(nullptr, &p, (long)d.size());
    if (!sg) { 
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
static int cmd_mkcert(const char *key_pem, const char *cert_pem, const char *cn) {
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
    FILE *f = fopen(cert_pem, "wb");
    ok = ok && f && PEM_write_X509(f, x);

    if (f) 
        fclose(f);

    X509_free(x); 
    EVP_PKEY_free(key);
    printf("%s\n", ok ? "certificate written" : "mkcert failed");
    return ok ? 0 : 1;
}

// Split a certificate into what was signed (TBSCertificate, DER) and the signature value.
static X509 *load_cert(const char *pem) {
    FILE *f = fopen(pem, "rb"); 
    if (!f) 
        return nullptr;
    X509 *x = PEM_read_X509(f, nullptr, nullptr, nullptr); 
    fclose(f); 
    return x;
}

static int cmd_x509_split(const char *cert_pem, const char *issuer_pem, const char *tbs_out,
                           const char *sig_out, const char *issuer_txt) {
    X509 *cert = load_cert(cert_pem), 
         *iss = load_cert(issuer_pem);
    if (!cert || !iss) { 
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

    write_file(tbs_out, Bytes(sig_data, sig_data + sig_len));
    write_file(sig_out, Bytes(sig_data, sig_data + sig_len));

    EVP_PKEY *pk = X509_get0_pubkey(iss);
    char grp[64] = ""; 
    unsigned char q[200]; size_t ql = 0;

    EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, nullptr);
    EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, q, sizeof q, &ql);
   
    FILE *f = fopen(issuer_txt, "w");
    fprintf(f, "curve = %s\nQ = ", grp); for (size_t i = 0; i < ql; i++) fprintf(f, "%02X", q[i]); fprintf(f, "\n");
    fclose(f);
    char sn[80]; 
    OBJ_obj2txt(sn, sizeof sn, alg->algorithm, 0);
    printf("TBSCertificate: %d bytes -> %s\nsignature (%s): %d bytes -> %s\nissuer key: %s -> %s\n",
                tl, tbs_out, sn, sig_len, sig_out, grp, issuer_txt);
   
    OPENSSL_free(tbs); 
    X509_free(cert); 
    X509_free(iss);
    return 0;
}

static vector<unsigned char> slurp(const char *path) {
    ifstream f(path, ios::binary);
    return {istreambuf_iterator<char>(f), {}};
}

static void spit(const char *path, const unsigned char *p, size_t n) {
    ofstream(path, ios::binary).write((const char *)p, n);
}

// ---------------------------------------------------------------- Interactive Menu Mode
static string prompt_str(const string &label, const string &default_val = "") {
    cout << label;
    if (!default_val.empty()) cout << " [" << default_val << "]";
    cout << ": ";
    string line;
    getline(cin, line);
    if (line.empty()) return default_val;
    return line;
}

static void interactive_menu() {
    while (true) {
        cout << "\n===================================================\n";
        cout << "                DIGITAL SIGNATURE TOOL             \n";
        cout << "===================================================\n";
        cout << "1. Keygen     (Create new key pair: RSA / EC / ML-DSA)\n";
        cout << "2. Sign       (Sign a message)\n";
        cout << "3. Verify     (Verify a digital signature)\n";
        cout << "4. Export     (Export key parameters to a .txt file)\n";
        cout << "5. Bench      (Benchmark sign & verify performance)\n";
        cout << "6. Recover    (RSA EM block recovery - NO_PADDING)\n";
        cout << "7. DER        (Inspect DER ECDSA r, s structure)\n";
        cout << "8. MkCert     (Create self-signed X.509 certificate)\n";
        cout << "9. X509-Split (Split TBS & signature from X.509)\n";
        cout << "0. Exit\n";
        cout << "---------------------------------------------------\n";
        string choice = prompt_str("Choose mode (0-9)");

        if (choice == "0" || choice == "exit" || choice == "q") {
            cout << "Exit!\n";
            break;
        }

        if (choice == "1") {
            cout << "\n--- KEY GENERATION ALGORITHM ---\n";
            cout << "1. RSA-3072\n2. RSA-4096\n3. EC-P384\n4. EC-Wei25519\n5. ML-DSA-44\n6. ML-DSA-65\n7. ML-DSA-87\n8. ED448\n";
            string alg_choice = prompt_str("Select algorithm (1-8)", "1");
            string alg = "RSA-3072";
            if (alg_choice == "2") alg = "RSA-4096";
            else if (alg_choice == "3") alg = "EC-P384";
            else if (alg_choice == "4") alg = "EC-Wei25519";
            else if (alg_choice == "5") alg = "ML-DSA-44";
            else if (alg_choice == "6") alg = "ML-DSA-65";
            else if (alg_choice == "7") alg = "ML-DSA-87";
            else if (alg_choice == "8") alg = "ED448";

            string priv = prompt_str("Private key file (.key)", alg + ".key");
            string pub = prompt_str("Public key file (.pub)", alg + ".pub");

            if (nt_keygen(alg.c_str(), priv.c_str(), pub.c_str()))
                cout << " => [OK] Created: " << priv << " & " << pub << "\n";
            else
                cout << " => [FAILED] Cannot create key pair.\n";
        }
        else if (choice == "2") {
            cout << "\n--- SIGN MESSAGE ---\n";
            cout << "Supported schemes: RSA-PKCS1:SHA384 | RSA-PSS:SHA384 | ECDSA:SHA256 | ECDSA:SHA384 | PURE\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string priv = prompt_str("Private key file (.key)", "RSA-3072.key");
            string msg_file = prompt_str("Message file", "msg.txt");
            string sig_file = prompt_str("Output signature file (.sig)", "sig.out");

            Bytes m = read_file(msg_file.c_str());
            if (m.empty()) {
                cout << " [INFO] File " << msg_file << " is empty or does not exist.\n";
                string txt = prompt_str("Enter message directly");
                m = Bytes(txt.begin(), txt.end());
            }

            vector<unsigned char> sig(8192);
            size_t siglen = sig.size();
            if (nt_sign(scheme.c_str(), priv.c_str(), m.data(), m.size(), sig.data(), &siglen)) {
                write_file(sig_file.c_str(), Bytes(sig.begin(), sig.begin() + siglen));
                cout << " => [OK] Created signature: " << siglen << " bytes -> " << sig_file << "\n";
            } else {
                cout << " => [FAILED] Signing error.\n";
            }
        }
        else if (choice == "3") {
            cout << "\n--- VERIFY DIGITAL SIGNATURE ---\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string pub = prompt_str("Public key file (.pub)", "RSA-3072.pub");
            string msg_file = prompt_str("Message file", "msg.txt");
            string sig_file = prompt_str("Signature file (.sig)", "sig.out");

            Bytes m = read_file(msg_file.c_str());
            Bytes s = read_file(sig_file.c_str());

            if (m.empty()) {
                string txt = prompt_str("Enter message directly to verify");
                m = Bytes(txt.begin(), txt.end());
            }

            int r = nt_verify(scheme.c_str(), pub.c_str(), m.data(), m.size(), s.data(), s.size());
            if (r == 1) cout << "\n ===> RESULT: Signature OK (Valid signature!)\n";
            else if (r == 0) cout << "\n ===> RESULT: Signature INVALID (Invalid signature!)\n";
            else cout << "\n ===> RESULT: Verification error (Check key file or scheme)\n";
        }
        else if (choice == "4") {
            cout << "\n--- EXPORT KEY PARAMETERS ---\n";
            string priv = prompt_str("Private key file (.key)", "RSA-3072.key");
            string out = prompt_str("Output file (.txt)", "RSA-3072.txt");

            if (nt_export(priv.c_str(), out.c_str()))
                cout << " => [OK] Exported key parameters to " << out << "\n";
            else
                cout << " => [FAILED] Export failed.\n";
        }
        else if (choice == "5") {
            cout << "\n--- BENCHMARK ---\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string priv = prompt_str("Private key file", "RSA-3072.key");
            string pub = prompt_str("Public key file", "RSA-3072.pub");

            const unsigned char msg[] = "NT2205 Lab 06 benchmark message";
            vector<unsigned char> sig(8192);
            size_t siglen = sig.size();
            using clk = chrono::steady_clock;

            int n = 0;
            auto t0 = clk::now();
            while (chrono::duration<double>(clk::now() - t0).count() < 1.0) {
                siglen = sig.size();
                nt_sign(scheme.c_str(), priv.c_str(), msg, sizeof msg, sig.data(), &siglen);
                n++;
            }
            double ts = chrono::duration<double>(clk::now() - t0).count() / n;

            int v = 0;
            t0 = clk::now();
            while (chrono::duration<double>(clk::now() - t0).count() < 1.0) {
                nt_verify(scheme.c_str(), pub.c_str(), msg, sizeof msg, sig.data(), siglen);
                v++;
            }
            double tv = chrono::duration<double>(clk::now() - t0).count() / v;

            printf("\n === BENCHMARK RESULTS ===\n Scheme: %s\n - Sign speed:     %9.1f ops/sec (%.3f ms/op)\n - Verify speed:   %9.1f ops/sec (%.3f ms/op)\n - Signature size: %zu B\n",
                   scheme.c_str(), 1.0 / ts, ts * 1000.0, 1.0 / tv, tv * 1000.0, siglen);
        }
        else if (choice == "6") {
            string pub = prompt_str("RSA public key file", "RSA-3072.pub");
            string sig = prompt_str("RSA signature file", "rsa-pkcs1.sig");
            cmd_recover(pub.c_str(), sig.c_str());
        }
        else if (choice == "7") {
            string sig = prompt_str("DER ECDSA signature file", "wei.sig");
            cmd_der(sig.c_str());
        }
        else if (choice == "8") {
            string key = prompt_str("Private key file", "EC-Wei25519.key");
            string cert = prompt_str("Output certificate file", "cert.pem");
            string cn = prompt_str("Domain / Common Name", "example.com");
            cmd_mkcert(key.c_str(), cert.c_str(), cn.c_str());
        }
        else if (choice == "9") {
            string cert = prompt_str("Certificate file", "cert.pem");
            string iss = prompt_str("Issuer certificate file", "cert.pem");
            cmd_x509_split(cert.c_str(), iss.c_str(), "tbs.der", "sig.bin", "issuer.txt");
        }
    }
}

int main(int argc, char **argv) {
    // Nếu chạy không tham số dòng lệnh -> Chạy Menu Tương Tác (Interactive Menu)
    if (argc == 1) {
        interactive_menu();
        return 0;
    }

    if (argc == 2 && !strcmp(argv[1], "version")) { puts(nt_openssl_version()); return 0; }
    if (argc < 3) {
        fprintf(stderr, "%s\nusage: ossl_sig keygen|sign|verify|export|bench|hash|recover|der|mkcert|x509-split|version ...\n", nt_openssl_version());
        return 2;
    }
    string cmd = argv[1];
    vector<unsigned char> sig(8192); // ML-DSA-87: 4627 bytes
    size_t siglen = sig.size();

    if (cmd == "keygen" && argc == 5) {
        if (!nt_keygen(argv[2], argv[3], argv[4])) { fprintf(stderr, "keygen failed\n"); return 1; }
        return 0;
    }
    if (cmd == "sign" && argc == 6) {
        auto m = slurp(argv[4]);
        if (!nt_sign(argv[2], argv[3], m.data(), m.size(), sig.data(), &siglen)) {
            fprintf(stderr, "sign failed\n"); return 1;
        }
        spit(argv[5], sig.data(), siglen);
        printf("%zu-byte signature written to %s\n", siglen, argv[5]);
        return 0;
    }
    if (cmd == "verify" && argc == 6) {
        auto m = slurp(argv[4]), s = slurp(argv[5]);
        int r = nt_verify(argv[2], argv[3], m.data(), m.size(), s.data(), s.size());
        printf("%s\n", r == 1 ? "Signature OK" : r == 0 ? "Signature INVALID" : "error");
        return r == 1 ? 0 : 1;
    }
    if (cmd == "export" && argc == 4)
        return nt_export(argv[2], argv[3]) ? 0 : 1;
    if (cmd == "bench" && argc == 5) {
        const unsigned char msg[] = "NT2205 Lab 06 benchmark message";
        using clk = chrono::steady_clock;
        int n = 0; auto t0 = clk::now();
        while (chrono::duration<double>(clk::now() - t0).count() < 1.0) {
            siglen = sig.size(); nt_sign(argv[2], argv[3], msg, sizeof msg, sig.data(), &siglen); n++;
        }
        double ts = chrono::duration<double>(clk::now() - t0).count() / n;
        int v = 0; t0 = clk::now();
        while (chrono::duration<double>(clk::now() - t0).count() < 1.0) {
            nt_verify(argv[2], argv[4], msg, sizeof msg, sig.data(), siglen); v++;
        }
        double tv = chrono::duration<double>(clk::now() - t0).count() / v;
        printf("%-18s sign %9.1f/s verify %9.1f/s signature %5zu B public key file %5zu B\n",
                    argv[2], 1 / ts, 1 / tv, siglen, slurp(argv[4]).size());
        return 0;
    }
    if (cmd == "hash" && argc == 4) {
        Bytes h = H(argv[2], read_file(argv[3]));
        printf("%s(%s) = %s\n", argv[2], argv[3], tohex(h).c_str()); return 0;
    }
    if (cmd == "recover" && argc == 4) return cmd_recover(argv[2], argv[3]);
    if (cmd == "der" && argc == 3) return cmd_der(argv[2]);
    if (cmd == "mkcert" && argc == 5) return cmd_mkcert(argv[2], argv[3], argv[4]);
    if (cmd == "x509-split" && argc == 7) return cmd_x509_split(argv[2], argv[3], argv[4], argv[5], argv[6]);

    fprintf(stderr, "bad arguments\n");
    return 2;
}
#endif // NT_BUILD_EXE
