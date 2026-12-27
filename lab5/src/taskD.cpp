#include "taskD.hpp"
#include "taskA.hpp"
#include "helpers.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <cstring>
#include <algorithm>
#include <memory>

using namespace std;

namespace taskD {
    using Key = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Req = unique_ptr<X509_REQ, decltype(&X509_REQ_free)>;
    using Bio = unique_ptr<BIO, decltype(&BIO_free_all)>;
    using Exts = unique_ptr<STACK_OF(X509_EXTENSION), void (*)(STACK_OF(X509_EXTENSION)*)>;
    using Gens = unique_ptr<GENERAL_NAMES, void (*)(GENERAL_NAMES*)>;

    void freeExts(STACK_OF(X509_EXTENSION)* s) { sk_X509_EXTENSION_pop_free(s, X509_EXTENSION_free); }
    void freeGens(GENERAL_NAMES* g) { GENERAL_NAMES_free(g); }

    bool fileExists(const string& p) {
        error_code ec;
        return filesystem::exists(filesystem::u8path(p), ec);
    }

    bool readFile(const string& path, Bytes& out) {
        return readBinFile(path, out);
    }

    // ================= D3: khoa + CSR =================

    // Write the complete PEM first. copy_file refuses an existing destination.
    static bool writeNewKey(const string& path, const char* pem, long length) {
        TempDirectory temp;
        const auto dir = filesystem::u8path(temp.path);
        error_code ec;
        filesystem::permissions(dir, filesystem::perms::owner_all, ec);
        if (ec) return false;

        const auto file = dir / "key.pem";
        ofstream out(file, ios::binary);
        if (!out) return false;
        filesystem::permissions(file, filesystem::perms::owner_read | filesystem::perms::owner_write, ec);
        if (ec) return false;
        out.write(pem, length);
        out.close();
        if (!out) return false;

        return filesystem::copy_file(file, filesystem::u8path(path), filesystem::copy_options::none, ec);
    }

    static bool validAlgorithm(const string& algorithm) {
        return algorithm == "ecdsa384" || algorithm == "ecdsa256" ||
               algorithm == "rsa3072" || algorithm == "rsa4096" || algorithm == "ed448";
    }

    bool genKeyFile(const string& keyPath, Output log, const string& algorithm) {
        if (!validAlgorithm(algorithm)) return false;
        Key key(nullptr, EVP_PKEY_free);
        if (algorithm == "ed448") {
            key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448"));
        } else if (algorithm == "rsa3072" || algorithm == "rsa4096") {
            const size_t bits = algorithm == "rsa3072" ? 3072 : 4096;
            key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", bits));
        } else {
            const char* curve = algorithm == "ecdsa256" ? "P-256" : "P-384";
            key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve));
        }
        if (!key) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        // Avoid passing file descriptors across Windows runtime libraries.
        Bio bio(BIO_new(BIO_s_mem()), BIO_free_all);
        if (!bio || PEM_write_bio_PrivateKey(bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        char* pem = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &pem);
        return pem && length > 0 && writeNewKey(keyPath, pem, length);
    }

    bool buildCsr(const string& keyPath, const string& domain, const string& csrPemPath,
                  const string& csrDerPath, Output log, const string& algorithm) {
        Bio kbio(BIO_new_file(keyPath.c_str(), "rb"), BIO_free_all);
        if (!kbio) {
            log.error << "ERROR: cannot open key file: " << keyPath << "\n";
            return false;
        }
        Key key(PEM_read_bio_PrivateKey(kbio.get(), nullptr, [](char*, int, int, void*) { return 0; }, nullptr), EVP_PKEY_free);
        if (!key) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        if (!validAlgorithm(algorithm)) return false;
        if (algorithm == "ed448") {
            if (!EVP_PKEY_is_a(key.get(), "ED448")) return false;
        } else if (algorithm == "rsa3072" || algorithm == "rsa4096") {
            const int bits = algorithm == "rsa3072" ? 3072 : 4096;
            if (!EVP_PKEY_is_a(key.get(), "RSA") || EVP_PKEY_get_bits(key.get()) != bits) return false;
        } else {
            char curve[80] = {};
            const string expected = algorithm == "ecdsa256" ? "prime256v1" : "secp384r1";
            if (!EVP_PKEY_is_a(key.get(), "EC") ||
                !EVP_PKEY_get_group_name(key.get(), curve, sizeof curve, nullptr) || curve != expected)
                return false;
        }

        Req req(X509_REQ_new(), X509_REQ_free);
        if (!req || X509_REQ_set_version(req.get(), 0) != 1 || X509_REQ_set_pubkey(req.get(), key.get()) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        X509_NAME* name = const_cast<X509_NAME*>(X509_REQ_get_subject_name(req.get()));
        if (!name ||
            X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                        reinterpret_cast<const unsigned char*>(domain.c_str()), -1, -1, 0) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        // Cac extension bat buoc: SAN = CN (chi SAN moi duoc CA/B kiem tra), keyUsage, EKU.
        const string sanValue = "DNS:" + domain;
        Exts exts(sk_X509_EXTENSION_new_null(), freeExts);
        X509_EXTENSION* san = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, sanValue.c_str());
        X509_EXTENSION* ku = X509V3_EXT_conf_nid(nullptr, nullptr, NID_key_usage, "critical,digitalSignature");
        X509_EXTENSION* eku = X509V3_EXT_conf_nid(nullptr, nullptr, NID_ext_key_usage, "serverAuth");
        if (!exts || !san || !ku || !eku) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        sk_X509_EXTENSION_push(exts.get(), san);
        sk_X509_EXTENSION_push(exts.get(), ku);
        sk_X509_EXTENSION_push(exts.get(), eku);
        if (X509_REQ_add_extensions(req.get(), exts.get()) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        // Ed448 tu xu ly buoc bam khi ky.
        const EVP_MD* md = algorithm == "ed448" ? nullptr : EVP_sha384();
        if (X509_REQ_sign(req.get(), key.get(), md) <= 0) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        Bio pbio(BIO_new_file(csrPemPath.c_str(), "wb"), BIO_free_all);
        if (!pbio || PEM_write_bio_X509_REQ(pbio.get(), req.get()) != 1 || BIO_flush(pbio.get()) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        Bio dbio(BIO_new_file(csrDerPath.c_str(), "wb"), BIO_free_all);
        if (!dbio || i2d_X509_REQ_bio(dbio.get(), req.get()) <= 0 || BIO_flush(dbio.get()) != 1) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        return true;
    }

    bool verifyCsr(const string& csrPemPath, Output log) {
        Bio bio(BIO_new_file(csrPemPath.c_str(), "rb"), BIO_free_all);
        if (!bio) {
            log.error << "ERROR: cannot open CSR: " << csrPemPath << "\n";
            return false;
        }
        Req req(PEM_read_bio_X509_REQ(bio.get(), nullptr, nullptr, nullptr), X509_REQ_free);
        if (!req) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }
        Key pub(X509_REQ_get_pubkey(req.get()), EVP_PKEY_free);
        if (!pub) {
            ERR_print_errors_fp(log.opensslErrors);
            return false;
        }

        const bool sigOk = X509_REQ_verify(req.get(), pub.get()) == 1;
        log.info << (sigOk ? "Certificate request self-signature verify OK\n"
                       : "Certificate request self-signature verify FAILED\n");

        char cn[256] = {0};
        const X509_NAME* subj = X509_REQ_get_subject_name(req.get());
        if (subj) {
            const int idx = X509_NAME_get_index_by_NID(subj, NID_commonName, -1);
            if (idx >= 0) {
                const X509_NAME_ENTRY* entry = X509_NAME_get_entry(subj, idx);
                const ASN1_STRING* data = entry ? X509_NAME_ENTRY_get_data(entry) : nullptr;
                if (data) {
                    const size_t n = min<size_t>(static_cast<size_t>(ASN1_STRING_length(data)), sizeof(cn) - 1);
                    memcpy(cn, ASN1_STRING_get0_data(data), n);
                    cn[n] = '\0';
                }
            }
        }
        log.info << "Subject CN : " << cn << "\n";

        const int base = EVP_PKEY_base_id(pub.get());
        log.info << "Public Key Algorithm: " << OBJ_nid2sn(base) << "\n";
        if (base == EVP_PKEY_EC) {
            char grp[80] = {0};
            size_t glen = 0;
            if (EVP_PKEY_get_utf8_string_param(pub.get(), OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, &glen))
                log.info << "NIST CURVE : " << grp << "\n";
        }
        log.info << "Signature Algorithm: " << OBJ_nid2sn(X509_REQ_get_signature_nid(req.get())) << "\n";

        STACK_OF(X509_EXTENSION)* rawExts = X509_REQ_get_extensions(req.get());
        Exts exts(rawExts, freeExts);
        if (exts) {
            const int pos = X509v3_get_ext_by_NID(exts.get(), NID_subject_alt_name, -1);
            if (pos >= 0) {
                const X509_EXTENSION* ext = X509v3_get_ext(exts.get(), pos);
                Gens gens(static_cast<GENERAL_NAMES*>(X509V3_EXT_d2i(const_cast<X509_EXTENSION*>(ext))), freeGens);
                if (gens) {
                    for (int i = 0; i < sk_GENERAL_NAME_num(gens.get()); ++i) {
                        GENERAL_NAME* gn = sk_GENERAL_NAME_value(gens.get(), i);
                        if (gn->type == GEN_DNS) {
                            ASN1_STRING* s = gn->d.dNSName;
                            log.info << "SAN        : DNS:"
                                 << string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                                           static_cast<size_t>(ASN1_STRING_length(s)))
                                 << "\n";
                        }
                    }
                }
            }
        }
        return sigOk;
    }

    // ================= D4: CNAME =================
    bool predictCname(const string& csrDerPath, const string& domain, string& name, string& value, Output log) {
        Bytes der;
        if (!readFile(csrDerPath, der)) {
            log.error << "ERROR: cannot read " << csrDerPath << "\n";
            return false;
        }
        Bytes md5, sha256;
        if (!taskA::digest("MD5", der, md5) || !taskA::digest("SHA256", der, sha256)) {
            log.error << "ERROR: hashing failed\n";
            return false;
        }
        const string md5hex = toHex(md5), sha256hex = toHex(sha256);
        name = "_" + md5hex + "." + domain;
        value = sha256hex.substr(0, 32) + "." + sha256hex.substr(32, 32) + ".sectigo.com";
        return true;
    }

    int generateKey(const string& outDir, Output log, const string& algorithm) {
        error_code ec;
        if (outDir.empty() || !validAlgorithm(algorithm)) return ST_USAGE;
        filesystem::create_directories(filesystem::u8path(outDir), ec);
        if (ec) return ST_IO;
        const string keyPath = outDir + "/server-" + algorithm + ".key";
        if (fileExists(keyPath)) return ST_IO;
        if (!genKeyFile(keyPath, log, algorithm)) return ST_INTERNAL;
        log.info << "Key written: " << keyPath << "  (" << algorithm << ", PEM)\n";
        return ST_OK;
    }

    int generateCsr(const string& outDir, const string& domain, Output log, const string& algorithm) {
        if (!validAlgorithm(algorithm)) return ST_USAGE;
        if (outDir.empty() || domain.empty() || domain.size() > 64 || domain.rfind("www.", 0) == 0 ||
            domain.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != string::npos ||
            domain.front() == '.' || domain.back() == '.' || domain.find("..") != string::npos) {
            log.error << "ERROR: invalid domain or output directory, omit 'www.'\n";
            return ST_USAGE;
        }
        const string keyPath = outDir + "/server-" + algorithm + ".key";
        if (!fileExists(keyPath)) {
            log.error << "ERROR: missing " << keyPath << " (run gen-key first)\n";
            return ST_IO;
        }
        const string pemPath = outDir + "/server.csr";
        const string derPath = outDir + "/server.der";
        if (!buildCsr(keyPath, domain, pemPath, derPath, log, algorithm)) return ST_INTERNAL;
        log.info << "CSR written: " << pemPath << "  (PEM, paste this into ZeroSSL)\n"
             << "             " << derPath << "  (DER, used for the CNAME hashes)\n";
        return ST_OK;
    }

    int verifyRequest(const string& csrPemPath, Output log) {
        if (!fileExists(csrPemPath)) {
            log.error << "ERROR: file not found: " << csrPemPath << "\n";
            return ST_IO;
        }
        return verifyCsr(csrPemPath, log) ? ST_OK : ST_CRYPTO;
    }

    int getCname(const string& csrDerPath, const string& domain, string& name, string& value, Output log) {
        if (!fileExists(csrDerPath)) {
            log.error << "ERROR: file not found: " << csrDerPath << "\n";
            return ST_IO;
        }
        return predictCname(csrDerPath, domain, name, value, log) ? ST_OK : ST_CRYPTO;
    }

    int generateAll(const string& outDir, const string& domain, string& name, string& value, Output log) {
        int rc = generateKey(outDir, log);
        if (rc != ST_OK) return rc;
        rc = generateCsr(outDir, domain, log);
        if (rc != ST_OK) return rc;
        rc = verifyRequest(outDir + "/server.csr", log);
        if (rc != ST_OK) return rc;
        return getCname(outDir + "/server.der", domain, name, value, log);
    }

    // ================== Self-test (D-T1..D-T4) ==============
    int runSelfTest() {
        const Output console{cout, cerr, stderr};
        TempDirectory temp;
        const string& dir = temp.path;
        int pass = 0, fail = 0;
        auto check = [&](const string& n, bool ok) {
            printTest(n, ok);
            (ok ? pass : fail)++;
        };

        const string domain1 = "nt219-25520960.wuaze.com", domain2 = "second.example.com";
        const string key1 = dir + "/server-ecdsa384.key";

        check("D-T1 key generation succeeds", genKeyFile(key1, console));
        Bytes before, after;
        check("D-T1 existing key is not overwritten",
              readFile(key1, before) && !genKeyFile(key1, console) &&
              readFile(key1, after) && before == after);

        bool isP384 = false;
        {
            Bio bio(BIO_new_file(key1.c_str(), "rb"), BIO_free_all);
            Key k(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr, EVP_PKEY_free);
            if (k && EVP_PKEY_base_id(k.get()) == EVP_PKEY_EC) {
                char grp[80] = {0};
                size_t n = 0;
                if (EVP_PKEY_get_utf8_string_param(k.get(), OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, &n))
                    isP384 = (string(grp) == "secp384r1");
            }
        }
        check("D-T1 key uses curve secp384r1 (P-384)", isP384);

        const string pem1 = dir + "/c1.csr", der1 = dir + "/c1.der";
        check("D-T2 build CSR for domain 1", buildCsr(key1, domain1, pem1, der1, console));
        check("D-T2 CSR self-signature verifies", fileExists(pem1) && verifyCsr(pem1, console));

        string name1, value1;
        check("D-T3 predict CNAME for domain 1", predictCname(der1, domain1, name1, value1, console));
        check("D-T3 name = '_' + 32 hex chars + '.' + domain",
              name1.size() == 1 + 32 + 1 + domain1.size() && name1.front() == '_' &&
                  name1.substr(1 + 32) == "." + domain1);
        check("D-T3 value = a.b.sectigo.com, a and b each 32 hex chars",
              value1.size() == 32 + 1 + 32 + 1 + string("sectigo.com").size() &&
                  value1.compare(value1.size() - 11, 11, "sectigo.com") == 0);

        const string pem2 = dir + "/c2.csr", der2 = dir + "/c2.der";
        check("D-T4 build second CSR", buildCsr(key1, domain2, pem2, der2, console));
        string name2, value2;
        check("D-T4 predict second CNAME", predictCname(der2, domain2, name2, value2, console));
        check("D-T4 a different domain gives a different predicted CNAME", name1 != name2 || value1 != value2);

        Bytes derBuf, fromBuffer, fromFile;
        check("D-T4 digest(buffer) and digestFile(path) agree on the CSR DER",
              readFile(der1, derBuf) && taskA::digest("SHA256", derBuf, fromBuffer) &&
                  taskA::digestFile("SHA256", der1, 0, fromFile) && fromBuffer == fromFile);

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
