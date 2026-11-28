#include "ec_keys.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <sstream>

using namespace std;

namespace ec_keys {

    // ================= Helpers =================
    const vector<string>& algorithms() {
        static const vector<string> a = {"rsa-2048", "rsa-3072", "rsa-4096", "P-256", "P-384",
                                        "secp256k1", "X25519", "Ed25519", "Ed448"};
        return a;
    }

    bool isAlgorithm(const string& name) {
        const auto& a = algorithms();
        return find(a.begin(), a.end(), name) != a.end();
    }

    string canonical(const string& name) {
        string s = name;
        transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
        if (s == "p-256" || s == "prime256v1" || s == "secp256r1") return "P-256";
        if (s == "p-384" || s == "secp384r1") return "P-384";
        if (s == "secp256k1") return "secp256k1";
        if (s == "x25519") return "X25519";
        if (s == "ed25519") return "Ed25519";
        if (s == "ed448") return "Ed448";
        return "";
    }

    Bytes rawPublic(EVP_PKEY* k) {
        size_t len = 0;
        if (EVP_PKEY_get_raw_public_key(k, nullptr, &len) != 1) { ERR_clear_error(); return Bytes(); }
        Bytes b(len);
        if (EVP_PKEY_get_raw_public_key(k, b.data(), &len) != 1) { ERR_clear_error(); return Bytes(); }
        b.resize(len);
        return b;
    }

    // EC public point of a key as an EC_POINT of `g`
    static bool ecPoint(EVP_PKEY* k, const EC_GROUP* g, Pt& out) {
        size_t len = 0;
        if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &len)) {
            ERR_clear_error();
            return false;
        }
        Bytes b(len);
        if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, b.data(), b.size(), &len)) {
            ERR_clear_error();
            return false;
        }
        b.resize(len);
        return pointFromBytes(g, b, out);
    }

    Bytes ecPublic(EVP_PKEY* k, bool compressed) {
        Grp g = newGrp(keyAlg(k));
        Pt p = newPt(G(g));
        if (!g || !p || !ecPoint(k, G(g), p)) return Bytes();
        return pointToBytes(G(g), G(p), compressed);
    }

    int securityBits(EVP_PKEY* k) {
        return EVP_PKEY_get_security_bits(k);
    }

    // Q = dG recomputed with EC_POINT_mul and compared with the public point of `pk`
    static bool qEqualsDG(EVP_PKEY* sk, EVP_PKEY* pk) {
        string alg = keyAlg(sk);
        if (alg.empty() || alg != keyAlg(pk)) return false;
        Grp g = newGrp(alg);
        Ctx ctx = newCtx();
        BIGNUM* raw = nullptr;
        if (!g || !EVP_PKEY_get_bn_param(sk, OSSL_PKEY_PARAM_PRIV_KEY, &raw)) {
            ERR_clear_error();
            return false;
        }
        Bn d(raw, BN_clear_free);
        Pt qPub = newPt(G(g)), qCalc = newPt(G(g));
        bool ok = qPub && qCalc && ecPoint(pk, G(g), qPub) &&
                EC_POINT_mul(G(g), G(qCalc), G(d), nullptr, nullptr, G(ctx)) == 1 &&
                EC_POINT_cmp(G(g), G(qCalc), G(qPub), G(ctx)) == 0;
        ERR_clear_error();
        return ok;
    }

    // X25519 points of small order (RFC 7748 / libsodium list), little endian, canonical form.
    // Non-canonical encodings (top bit set, value >= p) are reduced before the comparison.
    bool isLowOrderX25519(const Bytes& u) {
        static const char* LOW[] = {
            "0000000000000000000000000000000000000000000000000000000000000000",   // 0, order 4
            "0100000000000000000000000000000000000000000000000000000000000000",   // 1, order 1
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",   // order 8
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",   // order 8
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};  // p-1, order 2
        if (u.size() != 32) return false;
        Bytes le = u;
        le[31] &= 0x7f;                                           // RFC 7748: mask the most significant bit
        Bytes be(le.rbegin(), le.rend());
        Bn x = bytes2bn(be), p = newBn();
        Ctx ctx = newCtx();
        if (!BN_set_bit(G(p), 255) || !BN_sub_word(G(p), 19) || !BN_nnmod(G(x), G(x), G(p), G(ctx))) return true;  // fail closed
        if (!bn2bytes(G(x), 32, be)) return true;
        Bytes red(be.rbegin(), be.rend());
        string h = toHex(red);
        for (const char* l : LOW)
            if (h == l) return true;
        return false;
    }

    // ================= Import =================
    static Key importEc(const string& curve, const Bytes& uncompressed) {
        Key key(nullptr, EVP_PKEY_free);
        PCtx c(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
        string name = curve;
        Bytes pub = uncompressed;
        OSSL_PARAM prm[3];
        prm[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(name.c_str()), 0);
        prm[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size());
        prm[2] = OSSL_PARAM_construct_end();
        EVP_PKEY* k = nullptr;
        if (!c || EVP_PKEY_fromdata_init(G(c)) <= 0 || EVP_PKEY_fromdata(G(c), &k, EVP_PKEY_PUBLIC_KEY, prm) <= 0) {
            ERR_clear_error();
            return key;
        }
        key.reset(k);
        return key;
    }

    Key importPublic(const string& curveIn, const Bytes& raw, int& status, string& why) {
        Key none(nullptr, EVP_PKEY_free);
        const string curve = canonical(curveIn);
        status = ST_FORMAT;
        if (curve.empty()) {
            status = ST_USAGE;
            why = "unknown curve (use P-256, P-384, secp256k1, X25519, Ed25519, Ed448)";
            return none;
        }
        Key key(nullptr, EVP_PKEY_free);

        if (curve == "X25519" || curve == "Ed25519" || curve == "Ed448") {
            const size_t want = (curve == "Ed448") ? 57 : 32;
            if (raw.size() != want) {
                why = "wrong length: " + curve + " public key is " + to_string(want) + " bytes";
                return none;
            }
            if (curve == "X25519" && isLowOrderX25519(raw)) {
                why = "low-order X25519 public key";
                return none;
            }
            EVP_PKEY* k = EVP_PKEY_new_raw_public_key_ex(nullptr, curve.c_str(), nullptr, raw.data(), raw.size());
            if (!k) {
                ERR_clear_error();
                why = "cannot build key from raw bytes";
                return none;
            }
            key.reset(k);
        } else {
            Grp g = newGrp(curve);
            Pt p = newPt(G(g));
            if (raw.size() == 1 && raw[0] == 0x00) {
                why = "point at infinity";
                return none;
            }
            if (!g || !p || !pointFromBytes(G(g), raw, p)) {          // length, prefix, x < p, on the curve
                why = "invalid point (wrong length, prefix or not on the curve)";
                return none;
            }
            if (EC_POINT_is_at_infinity(G(g), G(p))) {
                why = "point at infinity";
                return none;
            }
            key = importEc(curve, pointToBytes(G(g), G(p), false));
            if (!key) {
                why = "cannot build key from point";
                return none;
            }
        }
        if (!checkKey(G(key))) {                                      // EVP_PKEY_public_check etc.
            why = "public key validation failed";
            return none;
        }
        status = ST_OK;
        return key;
    }

    // ================= Commands =================
    static const char* FILES[] = {"private.pem", "private.der", "public.pem", "public.der"};

    // B-F1
    int cmdKeygen(const string& alg, const string& outDir, bool force) {
        if (!isAlgorithm(alg)) {
            cerr << "ERROR: --alg must be one of:";
            for (const string& a : algorithms()) cerr << " " << a;
            cerr << "\n";
            return ST_USAGE;
        }
        const string dir = outDir.empty() ? "." : outDir;
        if (!force)
            for (const char* f : FILES)
                if (fileExists((filesystem::path(dir) / f).string())) {
                    cerr << "ERROR: refusing to overwrite " << (filesystem::path(dir) / f).string()
                        << " (use --force)\n";
                    return ST_IO;
                }
        Key key = generateKey(alg);
        if (!key) {
            cerr << "ERROR: key generation failed\n";
            return ST_INTERNAL;
        }
        if (!saveKeyFiles(dir, G(key))) return ST_IO;
        cout << "Algorithm : " << alg << "\nKey ID    : " << keyIdHex(G(key)) << "\n";
        return ST_OK;
    }

    // B-F2
    int cmdKeyInfo(const string& path) {
        if (!fileExists(path)) {
            cerr << "ERROR: file not found: " << path << "\n";
            return ST_IO;
        }
        Key k = loadKey(path, false);
        if (!k) return ST_FORMAT;
        const string alg = keyAlg(G(k));
        const bool rsa = alg.rfind("rsa-", 0) == 0, ec = EVP_PKEY_is_a(G(k), "EC");
        Bytes der = spkiDer(G(k));

        string family = rsa ? "RSA" : (ec ? "EC" : alg), curve = "-", usage = "";
        if (alg == "P-256")          { curve = "P-256 (secp256r1 / prime256v1, FIPS 186-5, SEC 2)"; usage = "ECDH, ECDSA"; }
        else if (alg == "P-384")     { curve = "P-384 (secp384r1, FIPS 186-5)"; usage = "ECDH, ECDSA"; }
        else if (alg == "secp256k1") { curve = "secp256k1 (Koblitz, a = 0, SEC 2)"; usage = "ECDSA"; }
        else if (alg == "X25519")    { curve = "Curve25519, Montgomery (RFC 7748)"; usage = "key agreement only"; }
        else if (alg == "Ed25519")   { curve = "edwards25519 (RFC 8032, FIPS 186-5)"; usage = "signatures only"; }
        else if (alg == "Ed448")     { curve = "edwards448 (RFC 8032, FIPS 186-5)"; usage = "signatures only"; }
        else if (rsa)                { usage = "encryption, signatures"; }

        cout << "Algorithm : " << family << "\n";
        if (rsa) {
            BIGNUM* raw = nullptr;
            cout << "Modulus   : " << EVP_PKEY_get_bits(G(k)) << " bit\n";
            if (EVP_PKEY_get_bn_param(G(k), OSSL_PKEY_PARAM_RSA_E, &raw)) {
                Bn e(raw, BN_clear_free);
                cout << "e         : " << parseHex(G(e)) << "\n";
            }
            ERR_clear_error();
        } else {
            cout << "Curve     : " << curve << "\n";
        }
        cout << "Security  : " << securityBits(G(k)) << " bit\n"
            << "Usage     : " << usage << "\n";
        if (ec) {
            Bytes q = ecPublic(G(k), true);
            cout << "Public key: " << toHex(q) << "  (compressed, " << q.size() << " bytes)\n";
        } else if (!rsa) {
            Bytes q = rawPublic(G(k));
            cout << "Public key: " << toHex(q) << "  (raw, " << q.size() << " bytes)\n";
        }
        cout << "Key ID    : " << keyIdHex(G(k)) << "\n"
            << "SPKI DER  : " << der.size() << " bytes\n";
        return ST_OK;
    }

    // B-F3: Lab 2 checks plus Q = dG for EC keys
    static int keyCheckImpl(const string& privPath, const string& pubPath, bool verbose) {
        Key sk = loadKey(privPath, true);
        if (!sk) return ST_FORMAT;
        Key pk = loadKey(pubPath, false);
        if (!pk) return ST_FORMAT;

        auto run = [](EVP_PKEY* k, int (*fn)(EVP_PKEY_CTX*)) {
            PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr), EVP_PKEY_CTX_free);
            bool ok = c && fn(G(c)) == 1;
            ERR_clear_error();
            return ok;
        };
        bool ok1 = run(G(pk), EVP_PKEY_public_check);
        bool ok2 = run(G(sk), EVP_PKEY_private_check);
        bool ok3 = run(G(sk), EVP_PKEY_pairwise_check);
        bool ok4 = (EVP_PKEY_eq(G(sk), G(pk)) == 1);
        ERR_clear_error();
        const bool ec = EVP_PKEY_is_a(G(sk), "EC");
        bool ok5 = !ec || qEqualsDG(G(sk), G(pk));

        if (verbose) {
            printTest("public_check", ok1);
            printTest("private_check", ok2);
            printTest("pairwise_check", ok3);
            printTest("EVP_PKEY_eq (private vs public)", ok4);
            if (ec) printTest("Q = dG (EC_POINT_mul)", ok5);
        }
        bool match = ok1 && ok2 && ok3 && ok4 && ok5;
        if (verbose) cout << (match ? "MATCH\n" : "MISMATCH\n");
        return match ? ST_OK : ST_CRYPTO;
    }

    int cmdKeyCheck(const string& privPath, const string& pubPath) {
        if (!fileExists(privPath) || !fileExists(pubPath)) {
            cerr << "ERROR: key file not found\n";
            return ST_IO;
        }
        return keyCheckImpl(privPath, pubPath, true);
    }

    // B-F4
    int cmdPubImport(const string& curve, const string& pointHex, const string& out, bool pem, bool force) {
        Bytes raw;
        if (!fromHex(pointHex, raw, 1024)) return ST_USAGE;
        if (!force && fileExists(out)) {
            cerr << "ERROR: output already exists: " << out << " (use --force)\n";
            return ST_IO;
        }
        int status = ST_OK;
        string why;
        Key k = importPublic(curve, raw, status, why);
        if (!k) {
            cerr << "ERROR: " << why << "\n";
            return status;
        }
        if (!saveKey(out, G(k), false, pem)) return ST_IO;
        cout << "Imported " << keyAlg(G(k)) << " -> " << out << "\nKey ID    : " << keyIdHex(G(k)) << "\n";
        return ST_OK;
    }

    // ================= Self-test (B-T1..B-T7) =================
    namespace {
        struct Quiet {                                              // silences cout while a helper prints
            ostringstream sink;
            streambuf* old;
            Quiet() : old(cout.rdbuf(sink.rdbuf())) {}
            ~Quiet() { cout.rdbuf(old); }
        };

        struct DirGuard {
            string dir;
            ~DirGuard() { error_code ec; filesystem::remove_all(dir, ec); }
        };

        // P-256 key whose files carry explicit curve parameters (null if OpenSSL does not honour it)
        Key explicitKey() {
            Key none(nullptr, EVP_PKEY_free);
            PCtx c(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
            char grp[] = "P-256", enc[] = "explicit";
            OSSL_PARAM prm[3] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, grp, 0),
                                OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, enc, 0),
                                OSSL_PARAM_construct_end()};
            EVP_PKEY* k = nullptr;
            if (!c || EVP_PKEY_keygen_init(G(c)) <= 0 || EVP_PKEY_CTX_set_params(G(c), prm) <= 0 ||
                EVP_PKEY_generate(G(c), &k) <= 0) {
                ERR_clear_error();
                return none;
            }
            return Key(k, EVP_PKEY_free);
        }

        // 1: derive succeeds, 0: OpenSSL refuses (all-zero output or invalid peer)
        int deriveWith(const Bytes& peerRaw) {
            Key me = generateKey("X25519");
            Key peer(EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, peerRaw.data(), peerRaw.size()),
                    EVP_PKEY_free);
            if (!me || !peer) { ERR_clear_error(); return 0; }
            PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, G(me), nullptr), EVP_PKEY_CTX_free);
            unsigned char out[32];
            size_t len = sizeof out;
            bool ok = c && EVP_PKEY_derive_init(G(c)) > 0 && EVP_PKEY_derive_set_peer(G(c), G(peer)) > 0 &&
                    EVP_PKEY_derive(G(c), out, &len) > 0;
            OPENSSL_cleanse(out, sizeof out);
            ERR_clear_error();
            return ok ? 1 : 0;
        }
    }

    int runSelfTest() {
        error_code ec;
        string dir = (filesystem::temp_directory_path(ec) / "lab3_taskB_selftest").string();
        filesystem::remove_all(dir, ec);
        filesystem::create_directories(dir, ec);
        if (ec) { cerr << "Cannot create temp directory\n"; return ST_IO; }
        DirGuard guard{dir};

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        cout << "--- B-T1..B-T3, B-T7: nine algorithms (RSA-4096 may take a while) ---\n";
        for (const string& alg : algorithms()) {
            const string sub = dir + "/" + alg;
            Key key = generateKey(alg);
            bool saved = false;
            if (key) { Quiet q; saved = saveKeyFiles(sub, G(key)); }

            // B-T1: four files, all loadable, private keys pass openssl-style check
            bool files = saved;
            for (const char* f : FILES) files = files && fileExists(sub + "/" + f);
            Key sp = loadKey(sub + "/private.pem", true), sd = loadKey(sub + "/private.der", true);
            Key pp = loadKey(sub + "/public.pem", false), pd = loadKey(sub + "/public.der", false);
            bool priv = false;
            if (sp) {
                PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, G(sp), nullptr), EVP_PKEY_CTX_free);
                priv = c && EVP_PKEY_private_check(G(c)) == 1;
                ERR_clear_error();
            }
            check("B-T1 keygen " + alg + ": four files, loadable, private_check",
                files && sp && sd && pp && pd && priv && EVP_PKEY_eq(G(sp), G(sd)) == 1);

            // B-T2: key-check, every PEM/DER combination (includes Q = dG for EC)
            bool all = true;
            for (const char* pr : {"private.pem", "private.der"})
                for (const char* pb : {"public.pem", "public.der"}) {
                    Quiet q;
                    all = all && keyCheckImpl(sub + "/" + pr, sub + "/" + pb, false) == ST_OK;
                }
            check("B-T2 key-check " + alg + " (4 PEM/DER combinations)", all);

            // B-T3: PEM and DER give the same key ID = SHA-256(SPKI DER file)
            Bytes derFile, h;
            bool t3 = pp && pd && readFile(sub + "/public.der", derFile);
            if (t3) h = digest(EVP_sha256(), derFile);
            check("B-T3 key ID equal for PEM/DER and equal to SHA-256 of public.der (" + alg + ")",
                t3 && keyIdHex(G(pp)) == keyIdHex(G(pd)) && keyIdHex(G(pp)) == toHex(h));

            // B-T7: SPKI sizes
            size_t n = pp ? spkiDer(G(pp)).size() : 0;
            size_t expect = alg == "P-256" ? 91 : alg == "P-384" ? 120 : alg == "secp256k1" ? 88
                            : (alg == "X25519" || alg == "Ed25519") ? 44 : alg == "Ed448" ? 69
                            : alg == "rsa-3072" ? 422 : 0;
            cout << "      SPKI " << alg << ": " << n << " bytes\n";
            if (expect) check("B-T7 SPKI size of " + alg + " = " + to_string(expect), n == expect);
        }

        // B-T4: raw import of the RFC 8032 test 1 public key
        cout << "\n--- B-T4: pub-import ---\n";
        {
            Bytes raw;
            fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", raw);
            int st = 0;
            string why;
            Key k = importPublic("Ed25519", raw, st, why);
            bool ok = k && st == ST_OK && saveKey(dir + "/rfc8032.pem", G(k), false, true);
            Key back = ok ? loadKey(dir + "/rfc8032.pem", false) : Key(nullptr, EVP_PKEY_free);
            check("B-T4 Ed25519 RFC 8032 test 1 imported; key-info shows the same 32 bytes",
                ok && back && rawPublic(G(back)) == raw);

            // P-256: import the generator in both encodings, result must be the same key
            Grp g = newGrp("P-256");
            Bytes gu = pointToBytes(G(g), EC_GROUP_get0_generator(G(g)), false);
            Bytes gc = pointToBytes(G(g), EC_GROUP_get0_generator(G(g)), true);
            Key k1 = importPublic("P-256", gu, st, why), k2 = importPublic("P-256", gc, st, why);
            check("B-T4 P-256 generator, uncompressed and compressed, gives the same key",
                k1 && k2 && keyIdHex(G(k1)) == keyIdHex(G(k2)) && ecPublic(G(k1), true) == gc);
        }

        // B-T5: explicit parameters
        cout << "\n--- B-T5: explicit curve parameters ---\n";
        {
            Key ek = explicitKey();
            bool big = ek && spkiDer(G(ek)).size() > 150;           // explicit SPKI is much larger than 91 bytes
            if (!big) {
                cout << "[SKIP] B-T5 OpenSSL did not produce explicit parameters (use: openssl ecparam -name "
                        "prime256v1 -param_enc explicit -genkey)\n";
            } else {
                saveKey(dir + "/explicit_pub.pem", G(ek), false, true);
                check("B-T5 key with explicit parameters is rejected", !loadKey(dir + "/explicit_pub.pem", false));
            }
            ERR_clear_error();
        }

        // B-T6: rejected imports
        cout << "\n--- B-T6: rejected imports ---\n";
        {
            int st = 0;
            string why;
            Grp g = newGrp("P-256");
            Bytes gu = pointToBytes(G(g), EC_GROUP_get0_generator(G(g)), false);
            Bytes off = gu;
            off.back() ^= 0x01;
            check("B-T6 off-curve P-256 point rejected (3)", !importPublic("P-256", off, st, why) && st == ST_FORMAT);
            check("B-T6 identity 00 rejected (3)", !importPublic("P-256", Bytes{0x00}, st, why) && st == ST_FORMAT);
            check("B-T6 X25519 all-zero rejected (3)", !importPublic("X25519", Bytes(32, 0), st, why) && st == ST_FORMAT);
            check("B-T6 wrong length Ed25519 rejected (3)", !importPublic("Ed25519", Bytes(31, 1), st, why) && st == ST_FORMAT);
            check("B-T6 unknown curve rejected (1)", !importPublic("P-521", gu, st, why) && st == ST_USAGE);

            // the blocklist is correct if OpenSSL itself refuses to derive with each entry
            static const char* LOW[] = {
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
            bool lowOk = true;
            for (const char* h : LOW) {
                Bytes b;
                fromHex(h, b);
                lowOk = lowOk && isLowOrderX25519(b) && deriveWith(b) == 0;
            }
            check("B-T6 every blocklist entry is rejected by us and gives no shared secret in OpenSSL", lowOk);
            Key fresh = generateKey("X25519");
            Bytes fp = fresh ? rawPublic(G(fresh)) : Bytes();
            check("B-T6 a fresh X25519 key is not low order and derives normally",
                !fp.empty() && !isLowOrderX25519(fp) && deriveWith(fp) == 1);
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}  