#pragma once

#include <openssl/bn.h>

#include "helpers.hpp"

using namespace std;

namespace taskA {
    // ================== BIGNUM env ====================
    struct BnEnv {
        BN_CTX* ctx;
        BIGNUM *a, *b, *m, *r;

        BnEnv() : ctx(BN_CTX_new()), a(BN_new()), b(BN_new()), m(BN_new()), r(BN_new()) {}
        ~BnEnv() {
            BN_free(a);
            BN_free(b);
            BN_free(m);
            BN_free(r);
            BN_CTX_free(ctx);
        }

        bool ok() { return ctx && a && b && m && r; }
    };

    // ================== Helpers ====================
    static void showMenu();

    static bool readArgs(BnEnv& e);

    // ================== Các chức năng ====================
    // mode 1-4: (a + b) mod m, (a - b) mod m, (a * b) mod m, a^b mod m
    static void modArith(BnEnv &e, const int &mode);
    // mode 5: a^-1 mod m
    static void modInverse(BnEnv& e);

    // mode 6: gcd(a, b)
    static void gcdOp(BnEnv& e);

    // mode 7: sinh số nguyên tố ngẫu nhiên len bit
    static void genPrime(BnEnv& e);

    // ================== Điều phối ====================
    // Trả về false -> exit
    static bool runMode(BnEnv& e, int mode);
}
