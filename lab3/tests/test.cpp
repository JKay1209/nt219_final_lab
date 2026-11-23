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

#define main unused_main    

// ============================== Task A ==============================
namespace taskA {
    static Bn N(const string& s) { 
        Bn x = newBn(); 
        REQUIRE(parseStr2Dec(s, x)); 
        return x; 
    }

    TEST_CASE("Task A: modular arithmetic") {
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

    TEST_CASE("Task A: input validation") {                                           // A-T9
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
    static string P(const string& dir, const string& n) { return dir + "/" + n; }

    TEST_CASE("Task B: educational parameters (p=61, q=53)") {
        Bn p = newBn(), q = newBn(), e = newBn();
        BN_set_word(G(p), 61); BN_set_word(G(q), 53); BN_set_word(G(e), 65537);
        CHECK(rsaFromPrimes(G(p), G(q), G(e)));                    // 4 checks PASS
        CHECK(rsaParams(512));                                     // B-T1
        CHECK_FALSE(rsaParams(64));                                // out of range
    }

    TEST_CASE("Task B: key generation, check, convert") {
        string dir = (filesystem::temp_directory_path() / "lab3_test_b").string();
        filesystem::remove_all(dir);
        CHECK_FALSE(genKey(1024));                                 // only 2048/3072/4096
        REQUIRE(genKeyFiles(dir, 2048));                           // B-T2
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            REQUIRE(filesystem::exists(P(dir, f)));

        CHECK(keyCheck(P(dir, "private.pem"), P(dir, "public.der")));            // B-T3 (mixed formats)
        CHECK(keyCheck(P(dir, "private.der"), P(dir, "public.pem")));

        Key other = genKey(2048);                                                // B-T4
        REQUIRE(other);
        REQUIRE(::saveKey(P(dir, "other_pub.pem"), G(other), false, true));
        CHECK_FALSE(keyCheck(P(dir, "private.pem"), P(dir, "other_pub.pem")));

        REQUIRE(convertKey(P(dir, "public.pem"), P(dir, "x.der"), false, false)); // B-T5
        REQUIRE(convertKey(P(dir, "x.der"), P(dir, "x.pem"), false, true));
        Bytes a, b;
        REQUIRE(readFile(P(dir, "public.pem"), a));
        REQUIRE(readFile(P(dir, "x.pem"), b));
        CHECK(a == b);

        Key pk = loadKey(P(dir, "public.pem"), false);                           // B-T6
        REQUIRE(pk);
        CHECK(keyId(G(pk)).size() == 64);

        Bytes der;                                                               // B-T7 truncated DER
        REQUIRE(readFile(P(dir, "public.der"), der));
        der.resize(der.size() - 5);
        writeFile(P(dir, "trunc.der"), der);
        CHECK_FALSE(loadKey(P(dir, "trunc.der"), false));
        filesystem::remove_all(dir);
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

    TEST_CASE("Task C: OS2IP / I2OSP table (C-T1..C-T6)") {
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

    TEST_CASE("Task C: textbook RSA worked key n=3233 (C-T8, C-T9)") {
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

    TEST_CASE("Task C: raw-rsa experiments on random 512-bit key (C-T10)") {
        EduKey K;
        REQUIRE(eduKeyGen(512, K));
        CHECK(runExperiments(K));
        EduKey bad;
        CHECK_FALSE(eduKeyGen(256, bad));
    }

    TEST_CASE("Task C: RSA-OAEP demo (C-T11)") {
        Key sk = genKey(2048);
        REQUIRE(sk);
        CHECK(oaepDemo(G(sk), G(sk)));
    }
}

// ============================== Task D ==============================
namespace taskD {
    struct Env {
        string dir = (filesystem::temp_directory_path() / "lab3_test_d").string();
        Key a{EVP_RSA_gen(2048), EVP_PKEY_free}, b{EVP_RSA_gen(2048), EVP_PKEY_free};
        Env() {
            filesystem::remove_all(dir);
            filesystem::create_directories(dir);
            saveKey(P("a_pub.pem"), G(a), false, true);
            saveKey(P("a_priv.pem"), G(a), true, true);
            saveKey(P("a_pub.der"), G(a), false, false);
            saveKey(P("a_priv.der"), G(a), true, false);
            saveKey(P("b_priv.pem"), G(b), true, true);
        }
        ~Env() { filesystem::remove_all(dir); }
        string P(const string& n) const { return dir + "/" + n; }

        // encrypt `data`, return package bytes
        Bytes pack(const Bytes& data, const string& pub = "a_pub.pem") {
            removeFile(P("pkg")); writeFile(P("plain"), data);
            REQUIRE(encryptFile(P(pub), P("plain"), P("pkg")) == ST_OK);
            Bytes p; REQUIRE(readFile(P("pkg"), p)); return p;
        }
        // decrypt a (possibly modified) package, return exit code
        int unpack(const Bytes& pkg, const string& priv = "a_priv.pem") {
            removeFile(P("out")); writeFile(P("bad"), pkg);
            return decryptFile(P(priv), P("bad"), P("out"));
        }
    };

    TEST_CASE("Task D: round trip, PEM/DER matrix, fresh packages (D-T1..D-T3)") {
        Env e;
        for (size_t sz : {0, 1, 65537}) {
            Bytes data = randBytes(sz), back;
            e.pack(data);
            REQUIRE(decryptFile(e.P("a_priv.pem"), e.P("pkg"), e.P("out")) == ST_OK);
            REQUIRE(readFile(e.P("out"), back));
            CHECK(back == data);
            removeFile(e.P("out"));
        }
        for (const char* pub : {"a_pub.pem", "a_pub.der"})
            for (const char* priv : {"a_priv.pem", "a_priv.der"}) {
                Bytes data = randBytes(100);
                CHECK(e.unpack(e.pack(data, pub), priv) == ST_OK);
            }
        Bytes data = randBytes(100);
        CHECK(e.pack(data) != e.pack(data));
    }

    TEST_CASE("Task D: tampering and wrong key fail closed (D-T4..D-T10)") {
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
        CHECK(e.unpack(P0, "b_priv.pem") == ST_CRYPTO);                           // other key
    }

    TEST_CASE("Task D: existing output is not overwritten") {
        Env e;
        e.pack(Bytes(10, 'x'));
        writeFile(e.P("out"), Bytes{1, 2, 3});
        CHECK(decryptFile(e.P("a_priv.pem"), e.P("pkg"), e.P("out")) == ST_IO);
    }
} 

// ============================== Task E ==============================
namespace taskE {
    TEST_CASE("Task E: KEM encaps/decaps and edu interop (E-T1, E-T2)") {
        Key a(EVP_RSA_gen(2048), EVP_PKEY_free);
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

    TEST_CASE("Task E: HKDF known answer and label separation (E-T3, E-T4)") {
        Bytes ikm(22, 0x0b), salt, info, okm(42);
        for (unsigned char i = 0; i <= 0x0c; ++i) salt.push_back(i);
        for (unsigned char i = 0xf0; i <= 0xf9; ++i) info.push_back(i);
        REQUIRE(hkdf(ikm, salt, info, okm));
        CHECK(toHex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        Key a(EVP_RSA_gen(2048), EVP_PKEY_free);
        Bytes ct, Z, K1, K2, id = keyId(G(a));
        string other = LABEL; other.back() = '2';
        REQUIRE(encapsulate(G(a), ct, Z));
        REQUIRE(deriveAesKey(Z, id, ct, K1));
        REQUIRE(deriveAesKey(Z, id, ct, K2, other));
        CHECK(K1.size() == 32);
        CHECK(K1 != K2);
    }

    struct EnvE {
        string dir = (filesystem::temp_directory_path() / "lab3_test_e").string();
        Key a{EVP_RSA_gen(2048), EVP_PKEY_free}, b{EVP_RSA_gen(2048), EVP_PKEY_free};
        EnvE() {
            filesystem::remove_all(dir);
            filesystem::create_directories(dir);
            saveKey(P("a_pub.pem"), G(a), false, true);
            saveKey(P("a_priv.pem"), G(a), true, true);
            saveKey(P("b_priv.pem"), G(b), true, true);
        }
        ~EnvE() { filesystem::remove_all(dir); }
        string P(const string& n) const { return dir + "/" + n; }
        int unpack(const Bytes& pkg, const string& priv = "a_priv.pem") {
            removeFile(P("out")); writeFile(P("bad"), pkg);
            return kemDecrypt(P(priv), P("bad"), P("out"));
        }
    };

    TEST_CASE("Task E: KEM file encryption (E-T5..E-T9)") {
        EnvE e;
        const size_t k = 256;
        Bytes msg = randBytes(1000), back, P0;
        writeFile(e.P("plain"), msg);
        REQUIRE(kemEncrypt(e.P("a_pub.pem"), e.P("plain"), e.P("pkg")) == ST_OK);
        REQUIRE(kemDecrypt(e.P("a_priv.pem"), e.P("pkg"), e.P("dec")) == ST_OK);
        REQUIRE(readFile(e.P("dec"), back));
        CHECK(back == msg);
        REQUIRE(readFile(e.P("pkg"), P0));

        auto flip = [&](size_t off) { Bytes x = P0; x[off] ^= 1; return x; };
        CHECK(e.unpack(flip(10 + 100)) == ST_CRYPTO);       // kem_ct bit: decaps ok, GCM fails
        CHECK(e.unpack(flip(10 + k + 3)) == ST_CRYPTO);     // key_id
        CHECK(e.unpack(flip(42 + k + 2)) == ST_CRYPTO);     // nonce
        CHECK(e.unpack(flip(62 + k + 5)) == ST_CRYPTO);     // ciphertext
        CHECK(e.unpack(flip(P0.size() - 3)) == ST_CRYPTO);  // tag
        CHECK(e.unpack(P0, "b_priv.pem") == ST_CRYPTO);     // wrong key

        Bytes x = P0; memset(&x[10], 0x00, k);  CHECK(e.unpack(x) == ST_FORMAT);   // kem_ct = 0
        x = P0; memset(&x[10], 0xff, k);        CHECK(e.unpack(x) == ST_FORMAT);   // kem_ct >= n
        x = P0; x[5] = 0x01;                    CHECK(e.unpack(x) == ST_FORMAT);   // mode 0x01
        x = P0; x[4] = 0x02;                    CHECK(e.unpack(x) == ST_FORMAT);   // version
        CHECK_FALSE(fileExists(e.P("out")));
    }
} 