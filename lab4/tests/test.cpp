#include <catch2/catch_test_macros.hpp>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "helpers.hpp"
#include "ec_math.hpp"
#include "ec_keys.hpp"
#include "ecies.hpp"
#include "sigfile.hpp"
#include "rsa_sig.hpp"
#include "ecdsa.hpp"
#include "eddsa.hpp"
#include "x25519_edu.hpp"

using namespace std;

// ---------- scratch directory, cleaned on creation ----------
static string workDir(const string& name) {
    string d = (filesystem::path("lab4_test_work") / name).string();
    filesystem::remove_all(d);
    filesystem::create_directories(d);
    return d;
}

// ---------- silences cout/cerr while a noisy self-test / demo runs ----------
struct Silence {
    ostringstream o, e;
    streambuf *co, *ce;
    Silence() : co(cout.rdbuf(o.rdbuf())), ce(cerr.rdbuf(e.rdbuf())) {}
    ~Silence() { cout.rdbuf(co); cerr.rdbuf(ce); }
};

// ============================== Task A: EC arithmetic ==============================
namespace taskA {
    TEST_CASE("Task A: curve loads and the generator is on the curve") {
        ec_math::Curve c;
        REQUIRE(ec_math::loadCurve("P-256", c));
        ec_math::Point g;
        REQUIRE(ec_math::generator(c, g));
        CHECK(ec_math::onCurve(c, g));
    }

    TEST_CASE("Task A: 2G = G+G and (n-1)G = -G (A-T1, A-T2)") {
        ec_math::Curve c;
        REQUIRE(ec_math::loadCurve("P-256", c));
        ec_math::Point g, dbl, add, neg, R;
        REQUIRE(ec_math::generator(c, g));

        REQUIRE(ec_math::dbl(c, g, dbl));
        REQUIRE(ec_math::add(c, g, g, add));
        CHECK(ec_math::equal(dbl, add));

        REQUIRE(ec_math::neg(c, g, neg));
        Bn k = newBn(), one = newBn();
        BN_one(G(one));
        REQUIRE(BN_sub(G(k), G(c.n), G(one)));
        REQUIRE(ec_math::mul(c, G(k), g, R));
        CHECK(ec_math::equal(R, neg));
    }

    TEST_CASE("Task A: SEC 1 encode/decode round trip (A-T7)") {
        ec_math::Curve c;
        REQUIRE(ec_math::loadCurve("P-256", c));
        ec_math::Point g, decoded;
        REQUIRE(ec_math::generator(c, g));
        for (bool compressed : {true, false}) {
            Bytes enc = ec_math::encode(c, g, compressed);
            string why;
            REQUIRE(ec_math::decode(c, toHex(enc), decoded, why) == ST_OK);
            CHECK(ec_math::equal(decoded, g));
        }
    }

    TEST_CASE("Task A: off-curve / wrong-length points rejected (A-T6, A-T8)") {
        ec_math::Curve c;
        REQUIRE(ec_math::loadCurve("P-256", c));
        ec_math::Point g, tmp;
        REQUIRE(ec_math::generator(c, g));
        string hex = toHex(ec_math::encode(c, g, false)), why;
        string bad = hex;
        bad.back() = (bad.back() == '0') ? '1' : '0';
        CHECK(ec_math::decode(c, bad, tmp, why) == ST_FORMAT);
        CHECK(ec_math::decode(c, hex.substr(0, hex.size() - 2), tmp, why) != ST_OK);
    }

    TEST_CASE("Task A: full self-test (A-T1..A-T9, all three curves)") {
        int rc;
        { Silence s; rc = ec_math::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}

// ============================== Task B: EC key pairs ==============================
namespace taskB {
    TEST_CASE("Task B: generate, save, reload and pairwise-check all nine algorithms") {
        for (const string& alg : ec_keys::algorithms()) {
            Key k = generateKey(alg);
            REQUIRE(k);
            CHECK(checkKey(G(k)));

            string dir = workDir("taskB_" + alg);
            { Silence s; REQUIRE(saveKeyFiles(dir, G(k))); }

            Key priv = loadKey(dir + "/private.pem", true);
            Key pub  = loadKey(dir + "/public.pem", false);
            REQUIRE(priv);
            REQUIRE(pub);
            CHECK(EVP_PKEY_eq(G(priv), G(pub)) == 1);
            CHECK(keyIdHex(G(pub)).size() == 64);
        }
    }

    TEST_CASE("Task B: pub-import rejects off-curve points, identity and low-order X25519 (B-T6)") {
        int status;
        string why;

        Grp g = newGrp("P-256");
        Bytes gu = pointToBytes(G(g), EC_GROUP_get0_generator(G(g)), false);
        Bytes off = gu;
        off.back() ^= 0x01;
        CHECK_FALSE(ec_keys::importPublic("P-256", off, status, why));
        CHECK(status == ST_FORMAT);

        CHECK_FALSE(ec_keys::importPublic("P-256", Bytes{0x00}, status, why));
        CHECK(status == ST_FORMAT);

        CHECK_FALSE(ec_keys::importPublic("X25519", Bytes(32, 0), status, why));
        CHECK(status == ST_FORMAT);

        CHECK_FALSE(ec_keys::importPublic("P-521", gu, status, why));   // unknown curve
        CHECK(status == ST_USAGE);
    }

    TEST_CASE("Task B: full self-test (B-T1..B-T7, nine algorithms)") {
        int rc;
        { Silence s; rc = ec_keys::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}

// ============================== Task C: ECDH, X25519, ECIES ==============================
namespace taskC {
    TEST_CASE("Task C: ECDH by hand matches EVP_PKEY_derive (C-F1)") {
        int rc;
        { Silence s; rc = ecies::cmdEcdhSelfTest("P-256"); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task C: X25519 ladder matches RFC 7748 vectors and EVP (C-F2)") {
        int rc;
        { Silence s; rc = x25519_edu::runSelfTest(); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task C: ECIES round trip (both modes) and tamper detection") {
        string dir = workDir("taskC");
        for (const char* alg : {"P-256", "X25519"}) {
            Key k = generateKey(alg);
            REQUIRE(k);
            string kd = dir + "/" + alg;
            { Silence s; REQUIRE(saveKeyFiles(kd, G(k))); }

            string plain = kd + "/plain.bin", pkg = kd + "/pkg.bin", out = kd + "/out.bin";
            Bytes msg = randBytes(1000);
            REQUIRE(writeFile(plain, msg));

            int rc;
            { Silence s; rc = ecies::cmdEncrypt(kd + "/public.pem", plain, pkg); }
            REQUIRE(rc == ST_OK);
            { Silence s; rc = ecies::cmdDecrypt(kd + "/private.pem", pkg, out); }
            REQUIRE(rc == ST_OK);
            Bytes back;
            REQUIRE(readFile(out, back));
            CHECK(back == msg);

            // tamper the ciphertext: decryption must fail and leave no output
            Bytes raw;
            REQUIRE(readFile(pkg, raw));
            raw[raw.size() / 2] ^= 0x01;
            string bad = kd + "/bad.bin", badOut = kd + "/badout.bin";
            REQUIRE(writeFile(bad, raw));
            removeFile(badOut);
            { Silence s; rc = ecies::cmdDecrypt(kd + "/private.pem", bad, badOut); }
            CHECK(rc == ST_CRYPTO);
            CHECK_FALSE(fileExists(badOut));
        }
    }

    TEST_CASE("Task C: full self-test (C-T1..C-T9)") {
        int rc;
        { Silence s; rc = ecies::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}

// ============================== Task D: RSA signatures, L3SG container ==============================
namespace taskD {
    TEST_CASE("Task D: rsa-sig-demo (textbook forgeries, PKCS#1 v1.5 and PSS cross-checks)") {
        int rc;
        { Silence s; rc = rsa_sig::cmdRsaSigDemo(); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task D: sign/verify RSA through the L3SG container; tampered file is INVALID") {
        string dir = workDir("taskD");
        Key k = generateKey("rsa-2048");
        REQUIRE(k);
        { Silence s; REQUIRE(saveKeyFiles(dir, G(k))); }

        string msg = dir + "/msg.bin", sig = dir + "/sig.l3sg";
        REQUIRE(writeFile(msg, Bytes{'h', 'e', 'l', 'l', 'o'}));

        int rc;
        { Silence s; rc = sigfile::cmdSign("rsa-pss-sha256", dir + "/private.pem", msg, sig); }
        REQUIRE(rc == ST_OK);
        { Silence s; rc = sigfile::cmdVerify(dir + "/public.pem", msg, sig); }
        CHECK(rc == ST_OK);

        REQUIRE(writeFile(msg, Bytes{'h', 'e', 'l', 'l', 'o', '!'}));
        { Silence s; rc = sigfile::cmdVerify(dir + "/public.pem", msg, sig); }
        CHECK(rc == ST_CRYPTO);
    }

    TEST_CASE("Task D: full self-test (D-T1..D-T7)") {
        int rc;
        { Silence s; rc = sigfile::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}

// ============================== Task E: ECDSA ==============================
namespace taskE {
    TEST_CASE("Task E: ecdsa-demo cross-checks hand-written vs EVP, RFC 6979 on P-256") {
        int rc;
        { Silence s; rc = ecdsa::cmdEcdsaDemo("P-256"); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task E: low-s by default; --strict rejects a malleated (r, n-s) signature") {
        Key k = generateKey("P-256");
        REQUIRE(k);
        Key pub = rsa_sig::publicOf(G(k));
        REQUIRE(pub);

        Bytes msg = Bytes{'t', 'e', 's', 't'}, sig;
        REQUIRE(ecdsa::signEvp(G(k), "P-256", msg, sig));

        bool highS = false;
        CHECK(ecdsa::verifyEvp(G(pub), "P-256", msg, sig, false, highS));
        CHECK_FALSE(highS);

        ec_math::Curve c;
        REQUIRE(ec_math::loadCurve("P-256", c));
        Bn r = newBn(), s = newBn(), ns = newBn();
        REQUIRE(ecdsa::derDecode(sig, r, s));
        REQUIRE(BN_sub(G(ns), G(c.n), G(s)));
        Bytes malleated;
        REQUIRE(ecdsa::derEncode(G(r), G(ns), malleated));

        bool hw1 = false, hw2 = false;
        CHECK(ecdsa::verifyEvp(G(pub), "P-256", msg, malleated, false, hw1));
        CHECK(hw1);                                               // flagged high-s
        CHECK_FALSE(ecdsa::verifyEvp(G(pub), "P-256", msg, malleated, true, hw2));  // --strict rejects
    }

    TEST_CASE("Task E: nonce-reuse key recovery (E-F4/E-F5)") {
        string dir = workDir("taskE_reuse");
        int rc;
        { Silence s; rc = ecdsa::cmdEmitReused(dir); }
        REQUIRE(rc == ST_OK);

        string outPriv = dir + "/recovered.pem";
        { Silence s;
          rc = ecdsa::cmdRecover(dir + "/public.pem", dir + "/msg1.bin", dir + "/sig1.l3sg",
                                 dir + "/msg2.bin", dir + "/sig2.l3sg", outPriv); }
        CHECK(rc == ST_OK);

        Key recovered = loadKey(outPriv, true);
        Key pub = loadKey(dir + "/public.pem", false);
        REQUIRE(recovered);
        REQUIRE(pub);
        CHECK(EVP_PKEY_eq(G(recovered), G(pub)) == 1);
    }

    TEST_CASE("Task E: full self-test (E-T1..E-T8)") {
        int rc;
        { Silence s; rc = ecdsa::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}

// ============================== Task F: EdDSA ==============================
namespace taskF {
    TEST_CASE("Task F: hand-written Ed25519 matches RFC 8032 vectors and OpenSSL") {
        int rc;
        { Silence s; rc = eddsa::cmdEd25519Demo(); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task F: Ed25519/Ed448 sign-verify via L3SG, deterministic signatures") {
        string dir = workDir("taskF");
        for (const char* alg : {"Ed25519", "Ed448"}) {
            Key k = generateKey(alg);
            REQUIRE(k);
            string kd = dir + "/" + alg;
            { Silence s; REQUIRE(saveKeyFiles(kd, G(k))); }

            string msg = kd + "/msg.bin", s1 = kd + "/1.sig", s2 = kd + "/2.sig";
            REQUIRE(writeFile(msg, Bytes(1000, 0x5a)));
            const string algName = (string(alg) == "Ed25519") ? "ed25519" : "ed448";

            int rc;
            { Silence s; rc = sigfile::cmdSign(algName, kd + "/private.pem", msg, s1); }
            REQUIRE(rc == ST_OK);
            { Silence s; rc = sigfile::cmdVerify(kd + "/public.pem", msg, s1); }
            CHECK(rc == ST_OK);

            { Silence s; rc = sigfile::cmdSign(algName, kd + "/private.pem", msg, s2); }
            REQUIRE(rc == ST_OK);
            Bytes x, y;
            REQUIRE(readFile(s1, x));
            REQUIRE(readFile(s2, y));
            CHECK(x == y);   // EdDSA: same file -> identical signature
        }
    }

    TEST_CASE("Task F: sig-bench runs and every produced signature verifies") {
        int rc;
        { Silence s; rc = eddsa::cmdSigBench(0.2); }
        CHECK(rc == ST_OK);
    }

    TEST_CASE("Task F: full self-test (F-T1..F-T6)") {
        int rc;
        { Silence s; rc = eddsa::runSelfTest(); }
        CHECK(rc == ST_OK);
    }
}