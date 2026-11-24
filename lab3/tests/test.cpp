#include <catch2/catch_test_macros.hpp>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "helpers.hpp"
#include "taskA.hpp"
#include "taskB.hpp"
#include "taskC.hpp"
#include "taskD.hpp"
#include "taskE.hpp"

#ifndef KEYS_DIR
#define KEYS_DIR "keys"      

#endif

namespace testkeys {
    static string path(const string& set, const string& file) {
        return (filesystem::path(KEYS_DIR) / set / file).string();
    }

    static bool valid(const string& set, int bits) {
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            if (!fileExists(path(set, f))) return false;
        Key sk = loadKey(path(set, "private.pem"), true), pk = loadKey(path(set, "public.pem"), false);
        Key sd = loadKey(path(set, "private.der"), true), pd = loadKey(path(set, "public.der"), false);
        ERR_clear_error();
        return sk && pk && sd && pd && EVP_PKEY_get_bits(G(sk)) == bits &&
               EVP_PKEY_eq(G(sk), G(pk)) == 1 && EVP_PKEY_eq(G(sk), G(sd)) == 1 && EVP_PKEY_eq(G(sk), G(pd)) == 1;
    }

    static bool ensure(const string& set, int bits) {
        if (valid(set, bits)) return true;
        error_code ec;
        filesystem::create_directories(filesystem::path(KEYS_DIR) / set, ec);
        Key key(EVP_RSA_gen(static_cast<unsigned int>(bits)), EVP_PKEY_free);
        if (ec || !key) return false;
        bool ok = ::saveKey(path(set, "private.pem"), G(key), true, true) &&
                  ::saveKey(path(set, "private.der"), G(key), true, false) &&
                  ::saveKey(path(set, "public.pem"), G(key), false, true) &&
                  ::saveKey(path(set, "public.der"), G(key), false, false);
        for (const char* f : {"private.pem", "private.der"})      // owner read/write (POSIX)
            filesystem::permissions(path(set, f), filesystem::perms::owner_read | filesystem::perms::owner_write,
                                    filesystem::perm_options::replace, ec);
        return ok;
    }
}

// Scratch files go to <KEYS_DIR>/_work/<name> and are removed afterwards.
static string workDir(const string& name) {
    string d = (filesystem::path(KEYS_DIR) / "_work" / name).string();
    filesystem::remove_all(d);
    filesystem::create_directories(d);
    return d;
}

// ============================== Task A ==============================
namespace taskA {
    static Bn N(const string& s) { 
        Bn x = newBn(); 
        REQUIRE(parseStr2Dec(s, x)); 
        return x; 
    }

    TEST_CASE("================ Task A: modular arithmetic ==================") {
        Ctx ctx = newCtx();
        Bn r = newBn();
        const string m127 = "170141183460469231731687303715884105727";   // 2^127 - 1

        CHECK(BN_mod_exp(G(r), G(N("7")), G(N("13")), G(N("33")), G(ctx)));          // A-T1
        CHECK(parseDec(G(r)) == "13");

        CHECK(BN_gcd(G(r), G(N("252")), G(N("105")), G(ctx)));                        // A-T2
        CHECK(parseDec(G(r)) == "21");

        REQUIRE(BN_mod_inverse(G(r), G(N("7")), G(N("33")), G(ctx)));                 // A-T3
        CHECK(parseDec(G(r)) == "19");

        CHECK(BN_mod_inverse(G(r), G(N("6")), G(N("33")), G(ctx)) == nullptr);        // A-T4
        ERR_clear_error();

        CHECK(BN_mod_sub(G(r), G(N("3")), G(N("5")), G(N("7")), G(ctx)));             // A-T5
        CHECK(parseDec(G(r)) == "5");

        CHECK(BN_mod_add(G(r), G(N("18446744073709551615")), G(N("1")),
                        G(N("18446744073709551629")), G(ctx)));                      // A-T6
        CHECK(parseDec(G(r)) == "18446744073709551616");

        CHECK(BN_mod_exp(G(r), G(N("123456789012345678901234567890")), G(N("65537")), G(N(m127)), G(ctx)));
        CHECK(parseDec(G(r)) == "43089841487593468092862748681566865937");            // A-T7

        REQUIRE(BN_mod_inverse(G(r), G(N("65537")), G(N(m127)), G(ctx)));             // A-T8
        CHECK(parseDec(G(r)) == "5192217631581220737344928932233215");
    }

    TEST_CASE("----------- Task A: input validation ----------------") {                                           // A-T9
        Bn x = newBn();
        CHECK_FALSE(parseStr2Dec("-3", x));
        CHECK_FALSE(parseStr2Dec("12a", x));
        CHECK_FALSE(parseStr2Dec("", x));
        CHECK_FALSE(parseStr2Dec(string(10001, '1'), x));
        CHECK(parseStr2Dec("0", x));
    }
}

// ============================== Task B ==============================
namespace taskB {
    TEST_CASE("================ Task B: educational parameters (p=61, q=53) ================") {
        Bn p = newBn(), q = newBn(), e = newBn();
        BN_set_word(G(p), 61); BN_set_word(G(q), 53); BN_set_word(G(e), 65537);
        CHECK(rsaFromPrimes(G(p), G(q), G(e)));                    // 4 checks PASS
        CHECK(rsaParams(512));                                     // B-T1
        CHECK_FALSE(rsaParams(64));                                // out of range
    }

    TEST_CASE("------------- Task B: key generation, check, convert ---------------") {
        CHECK_FALSE(genKey(1024));                                 // only 2048/3072/4096

        // B-T2: the persistent key sets (generated in keys/a and keys/b if missing)
        REQUIRE(testkeys::ensure("taskA", 2048));
        REQUIRE(testkeys::ensure("taskB", 2048));
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            REQUIRE(filesystem::exists(testkeys::path("taskA", f)));

        // genKeyFiles itself, into a scratch directory
        string gen = workDir("b_gen");
        REQUIRE(genKeyFiles(gen, 2048));
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            CHECK(filesystem::exists(gen + "/" + f));

        // B-T3 (all four PEM/DER combinations)
        for (const char* priv : {"private.pem", "private.der"})
            for (const char* pub : {"public.pem", "public.der"})
                CHECK(keyCheck(testkeys::path("taskA", priv), testkeys::path("taskA", pub)));

        // B-T4: private key of A against public key of B
        CHECK_FALSE(keyCheck(testkeys::path("taskA", "private.pem"), testkeys::path("taskB", "public.pem")));

        // B-T5: PEM -> DER -> PEM is byte-identical
        string w = workDir("b_conv");
        REQUIRE(convertKey(testkeys::path("taskA", "public.pem"), w + "/x.der", false, false));
        REQUIRE(convertKey(w + "/x.der", w + "/x.pem", false, true));
        Bytes a, b;
        REQUIRE(readFile(testkeys::path("taskA", "public.pem"), a));
        REQUIRE(readFile(w + "/x.pem", b));
        CHECK(a == b);

        // private key as well
        REQUIRE(convertKey(testkeys::path("taskA", "private.pem"), w + "/y.der", true, false));
        REQUIRE(convertKey(w + "/y.der", w + "/y.pem", true, true));
        Bytes pa, pb;
        REQUIRE(readFile(testkeys::path("taskA", "private.pem"), pa));
        REQUIRE(readFile(w + "/y.pem", pb));
        CHECK(pa == pb);

        // B-T6: key ID is the same for PEM and DER
        Key pk = loadKey(testkeys::path("taskA", "public.pem"), false);
        Key pd = loadKey(testkeys::path("taskA", "public.der"), false);
        REQUIRE(pk);
        REQUIRE(pd);
        CHECK(keyId(G(pk)).size() == 64);
        CHECK(keyId(G(pk)) == keyId(G(pd)));

        // B-T7: truncated DER
        Bytes der;
        REQUIRE(readFile(testkeys::path("taskA", "public.der"), der));
        der.resize(der.size() - 5);
        writeFile(w + "/trunc.der", der);
        CHECK_FALSE(loadKey(w + "/trunc.der", false));

        filesystem::remove_all(gen);
        filesystem::remove_all(w);
    }
} 

// ============================== Task C ==============================
namespace taskC {
    static string i2hex(const string& hex, size_t width, bool& fits) {
        Bytes in, out;
        parseHex2Bytes(hex.empty() ? "-" : hex, in);
        Bn x = os2ip(in);
        fits = i2osp(G(x), width, out);
        return toHex(out.data(), out.size());
    }

    TEST_CASE("================ Task C: OS2IP / I2OSP (C-T1..C-T6) ================") {
        bool f;
        CHECK(i2hex("000001", 3, f) == "000001"); CHECK(f);
        CHECK(i2hex("000001", 1, f) == "01");     CHECK(f);
        CHECK(i2hex("0100", 2, f) == "0100");     CHECK(f);
        i2hex("0100", 1, f);                      CHECK_FALSE(f);   // integer too large
        CHECK(i2hex("00ff00", 3, f) == "00ff00"); CHECK(f);
        CHECK(i2hex("", 2, f) == "0000");         CHECK(f);

        Bytes x; parseHex2Bytes("00ff00", x);
        CHECK(parseDec(G(os2ip(x))) == "65280");
    }

    TEST_CASE("--------------- Task C: textbook RSA key n=3233 (C-T8, C-T9) --------------") {
        Ctx ctx = newCtx();
        EduKey K;
        BN_set_word(G(K.n), 3233); BN_set_word(G(K.e), 17); BN_set_word(G(K.d), 2753); K.k = 2;
        Bn m = newBn(), c = newBn(), r = newBn();
        BN_set_word(G(m), 65);
        REQUIRE(rawEncrypt(G(m), K, G(ctx), c));
        CHECK(parseDec(G(c)) == "2790");
        REQUIRE(rawDecrypt(G(c), K, G(ctx), r));
        CHECK(parseDec(G(r)) == "65");

        BN_set_word(G(m), 3233);                                  // m >= n rejected
        CHECK_FALSE(rawEncrypt(G(m), K, G(ctx), c));
        CHECK(malleability(K, G(ctx), 6, 7, "6 x 7"));            // c1*c2 -> 42
    }

    TEST_CASE("-------------- Task C: raw-rsa experiments on random 512-bit key (C-T10) -----------") {
        EduKey K;
        REQUIRE(eduKeyGen(512, K));
        CHECK(runExperiments(K));
        EduKey bad;
        CHECK_FALSE(eduKeyGen(256, bad));
    }

    TEST_CASE("------------ Task C: RSA-OAEP demo (C-T11) ---------------") {
        REQUIRE(testkeys::ensure("taskA", 2048));
        Key pk = loadKey(testkeys::path("taskA", "public.pem"), false);
        Key sk = loadKey(testkeys::path("taskA", "private.pem"), true);
        REQUIRE(pk);
        REQUIRE(sk);
        CHECK(oaepDemo(G(pk), G(sk)));
    }
}

// ============================== Task D ==============================
namespace taskD {
    struct Env {
        string dir = workDir("d");     

        Env() {
            REQUIRE(testkeys::ensure("taskA", 2048));
            REQUIRE(testkeys::ensure("taskB", 2048));
        }
        ~Env() { filesystem::remove_all(dir); }
        string P(const string& n) const { return dir + "/" + n; }

        static string pubA(const char* ext = "pem") { return testkeys::path("taskA", string("public.") + ext); }
        static string privA(const char* ext = "pem") { return testkeys::path("taskA", string("private.") + ext); }
        static string privB() { return testkeys::path("taskB", "private.pem"); }

        // encrypt `data`, return package bytes
        Bytes pack(const Bytes& data, const string& pub) {
            removeFile(P("pkg")); 
            writeFile(P("plain"), data);
            REQUIRE(encryptFile(pub, P("plain"), P("pkg")) == ST_OK);
            Bytes p; 
            REQUIRE(readFile(P("pkg"), p)); return p;
        }
        Bytes pack(const Bytes& data) { return pack(data, pubA()); }

        // decrypt a (possibly modified) package, return exit code
        int unpack(const Bytes& pkg, const string& priv) {
            removeFile(P("out")); 
            writeFile(P("bad"), pkg);
            return decryptFile(priv, P("bad"), P("out"));
        }
        int unpack(const Bytes& pkg) { 
            return unpack(pkg, privA()); 
        }
    };

    TEST_CASE("================ Task D: round trip, PEM/DER matrix, fresh packages (D-T1..D-T3) ================") {
        Env e;
        for (size_t sz : {0, 1, 65537}) {
            Bytes data = randBytes(sz), back;
            e.pack(data);
            REQUIRE(decryptFile(Env::privA(), e.P("pkg"), e.P("out")) == ST_OK);
            REQUIRE(readFile(e.P("out"), back));
            CHECK(back == data);
            removeFile(e.P("out"));
        }
        for (const char* pub : {"pem", "der"})
            for (const char* priv : {"pem", "der"}) {
                Bytes data = randBytes(100);
                CHECK(e.unpack(e.pack(data, Env::pubA(pub)), Env::privA(priv)) == ST_OK);
            }
        Bytes data = randBytes(100);
        CHECK(e.pack(data) != e.pack(data));
    }

    TEST_CASE("-------------- Task D: wrong key fail closed (D-T4..D-T10) -------------") {
        Env e;
        const size_t k = 256;
        Bytes P0 = e.pack(Bytes(100, 'x'));
        auto flip = [&](size_t off) { Bytes x = P0; x[off] ^= 1; return x; };
        auto noOutput = [&] { return !fileExists(e.P("out")) && !fileExists(e.P("out.part")); };

        for (size_t off : {30 + k + 5, P0.size() - 3, 10 + k + 2, size_t(15)}) {   // ct, tag, nonce, wrapped key
            CHECK(e.unpack(flip(off)) == ST_CRYPTO);
            CHECK(noOutput());
        }
        Bytes x = P0; x[0] = 'X';              CHECK(e.unpack(x) == ST_FORMAT);   // bad magic
        x = P0; x[4] = 2;                      CHECK(e.unpack(x) == ST_FORMAT);   // version
        x = P0; x[7] = 1;                      CHECK(e.unpack(x) == ST_FORMAT);   // reserved
        x = P0; x.pop_back();                  CHECK(e.unpack(x) == ST_FORMAT);   // truncated
        x = P0; x.push_back(0);                CHECK(e.unpack(x) == ST_FORMAT);   // oversized
        x = P0; x[22 + k + 7] = 2;             CHECK(e.unpack(x) == ST_FORMAT);   // ct_len = 2
        CHECK(noOutput());
        CHECK(e.unpack(P0, Env::privB()) == ST_CRYPTO);                           // other key, same size

        REQUIRE(testkeys::ensure("taskC", 3072));                                     // D-T10: other size
        CHECK(e.unpack(P0, testkeys::path("taskC", "private.pem")) == ST_FORMAT);
    }

    TEST_CASE("------------- Task D: existing output is not overwritten ---------------") {
        Env e;
        e.pack(Bytes(10, 'x'));
        writeFile(e.P("out"), Bytes{1, 2, 3});
        CHECK(decryptFile(Env::privA(), e.P("pkg"), e.P("out")) == ST_IO);
    }
} 

// ============================== Task E ==============================
namespace taskE {
    TEST_CASE("================ Task E: KEM encaps/decaps and edu interop (E-T1, E-T2) ================") {
        REQUIRE(testkeys::ensure("taskA", 2048));
        Key a = loadKey(testkeys::path("taskA", "private.pem"), true);
        REQUIRE(a);
        for (int i = 0; i < 5; ++i) {
            Bytes ct, Z, Z2;
            REQUIRE(encapsulate(G(a), ct, Z));
            REQUIRE(decapsulate(G(a), ct, Z2));
            CHECK(Z == Z2);
            CHECK(Z.size() == 256);
            REQUIRE(eduEncaps(G(a), ct, Z));          // edu -> EVP
            REQUIRE(decapsulate(G(a), ct, Z2));
            CHECK(Z == Z2);
            REQUIRE(encapsulate(G(a), ct, Z));        // EVP -> edu
            REQUIRE(eduDecaps(G(a), ct, Z2));
            CHECK(Z == Z2);
        }
    }

    TEST_CASE("--------------- Task E: HKDF known answer and label separation (E-T3, E-T4) --------------") {
        Bytes ikm(22, 0x0b), salt, info, okm(42);
        for (unsigned char i = 0; i <= 0x0c; ++i) salt.push_back(i);
        for (unsigned char i = 0xf0; i <= 0xf9; ++i) info.push_back(i);
        REQUIRE(hkdf(ikm, salt, info, okm));
        CHECK(toHex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        REQUIRE(testkeys::ensure("taskA", 2048));
        Key a = loadKey(testkeys::path("taskA", "public.pem"), false);
        REQUIRE(a);
        Bytes ct, Z, K1, K2, id = keyId(G(a));
        string other = LABEL; other.back() = '2';
        REQUIRE(encapsulate(G(a), ct, Z));
        REQUIRE(deriveAesKey(Z, id, ct, K1));
        REQUIRE(deriveAesKey(Z, id, ct, K2, other));
        CHECK(K1.size() == 32);
        CHECK(K1 != K2);
    }

    struct EnvE {
        string dir = workDir("e");     // scratch files only; keys come from keys/

        EnvE() {
            REQUIRE(testkeys::ensure("taskA", 2048));
            REQUIRE(testkeys::ensure("taskB", 2048));
        }
        ~EnvE() { filesystem::remove_all(dir); }
        string P(const string& n) const { return dir + "/" + n; }
        int unpack(const Bytes& pkg, const string& priv) {
            removeFile(P("out")); writeFile(P("bad"), pkg);
            return kemDecrypt(priv, P("bad"), P("out"));
        }
        int unpack(const Bytes& pkg) { return unpack(pkg, testkeys::path("taskA", "private.pem")); }
    };

    TEST_CASE("------------ Task E: KEM file encryption (E-T5..E-T9) -------------") {
        EnvE e;
        const size_t k = 256;
        const string pubA = testkeys::path("taskA", "public.pem"), privA = testkeys::path("taskA", "private.pem");
        Bytes msg = randBytes(1000), back, P0;
        writeFile(e.P("plain"), msg);

        // E-T5: PEM/DER matrix
        for (const char* pub : {"pem", "der"})
            for (const char* priv : {"pem", "der"}) {
                removeFile(e.P("pkg")); removeFile(e.P("dec"));
                REQUIRE(kemEncrypt(testkeys::path("a", string("public.") + pub), e.P("plain"), e.P("pkg")) == ST_OK);
                REQUIRE(kemDecrypt(testkeys::path("a", string("private.") + priv), e.P("pkg"), e.P("dec")) == ST_OK);
                REQUIRE(readFile(e.P("dec"), back));
                CHECK(back == msg);
            }

        removeFile(e.P("pkg"));
        REQUIRE(kemEncrypt(pubA, e.P("plain"), e.P("pkg")) == ST_OK);
        REQUIRE(readFile(e.P("pkg"), P0));

        auto flip = [&](size_t off) { Bytes x = P0; x[off] ^= 1; return x; };
        CHECK(e.unpack(flip(10 + 100)) == ST_CRYPTO);       // kem_ct bit: decaps ok, GCM fails
        CHECK(e.unpack(flip(10 + k + 3)) == ST_CRYPTO);     // key_id
        CHECK(e.unpack(flip(42 + k + 2)) == ST_CRYPTO);     // nonce
        CHECK(e.unpack(flip(62 + k + 5)) == ST_CRYPTO);     // ciphertext
        CHECK(e.unpack(flip(P0.size() - 3)) == ST_CRYPTO);  // tag
        CHECK(e.unpack(P0, testkeys::path("taskB", "private.pem")) == ST_CRYPTO);     // wrong key

        Bytes x = P0; memset(&x[10], 0x00, k);  CHECK(e.unpack(x) == ST_FORMAT);   // kem_ct = 0
        x = P0; memset(&x[10], 0xff, k);        CHECK(e.unpack(x) == ST_FORMAT);   // kem_ct >= n
        x = P0; x[5] = 0x01;                    CHECK(e.unpack(x) == ST_FORMAT);   // mode 0x01
        x = P0; x[4] = 0x02;                    CHECK(e.unpack(x) == ST_FORMAT);   // version
        CHECK_FALSE(fileExists(e.P("out")));
    }
}