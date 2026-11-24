#include <openssl/bn.h>
#include <openssl/err.h>

#include <iostream>

#include "taskA.hpp"

using namespace std;

// ================== Helpers ====================
void taskA::showMenu() {
    cout << "================================================\n"
         << "Select mode (1-7):\n"
         << " 1: (a + b) mod m\n"
         << " 2: (a - b) mod m\n"
         << " 3: (a * b) mod m\n"
         << " 4: a^b mod m\n"
         << " 5: a^-1 mod m\n"
         << " 6: gcd(a, b)\n"
         << " 7: Generate RSA prime number\n"
         << " 0: Exit\n"
         << "===============================================\n\n"
         << "Mode: ";
}

bool taskA::readArgs(BnEnv& e) {
    return readBN("\nEnter a: ", e.a) 
        && readBN("\nEnter b: ", e.b) 
        && readBN("\nEnter m: ", e.m);
}

// ================== Các chức năng ====================
// mode 1-4: (a + b) mod m, (a - b) mod m, (a * b) mod m, a^b mod m
void taskA::modArith(BnEnv &e, const int &mode) {
    if (!readArgs(e)) 
        return;

    if (BN_is_zero(e.m)) {
        errorMsg("m must >= 1");
        return;
    }

    int ok = 0;
    switch (mode) {
        case 1: 
            cout << "\nMode: (a + b) mod m";
            ok = BN_mod_add(e.r, e.a, e.b, e.m, e.ctx); break;
        case 2: 
            cout << "\nMode: (a - b) mod m";
            ok = BN_mod_sub(e.r, e.a, e.b, e.m, e.ctx); break;
        case 3: 
            cout << "\nMode: (a * b) mod m";
            ok = BN_mod_mul(e.r, e.a, e.b, e.m, e.ctx); break;
        case 4: 
            cout << "\nMode: a^b mod m";
            ok = BN_mod_exp(e.r, e.a, e.b, e.m, e.ctx); 
    }
    if (!ok) {
        errorMsg("FAIL");
        return;
    }
    printResult(e.r);
}

// mode 5: a^-1 mod m
void taskA::modInverse(BnEnv& e) {
    bool ok = true;

    ok = readBN("Enter a: ", e.a);
    ok = readBN("Enter m: ", e.m);

    if (!ok) 
        return;

    if (BN_is_zero(e.m) || BN_is_one(e.m)) {
        errorMsg("m must >= 2");
        return;
    }

    // Trả về NULL nếu gcd(a, m) != 1
    if (!BN_mod_inverse(e.r, e.a, e.m, e.ctx)) {
        ERR_clear_error();
        cout << "Inverse module does not exists.\n\n";
        return;
    }
    cout << "\nMode: a^-1 mod m";
    printResult(e.r);
}

// mode 6: gcd(a, b)
void taskA::gcdOp(BnEnv& e) {
    bool ok = true;

    ok = readBN("Enter a: ", e.a);
    ok = readBN("Enter b: ", e.b);

    if (!ok) 
        return;

    if (!BN_gcd(e.r, e.a, e.b, e.ctx)) {
        errorMsg("Cannot calculate GCD");
        return;
    }

    cout << "\nMode: gcd(a, b)";
    printResult(e.r);
}

// mode 7: sinh số nguyên tố ngẫu nhiên len bit
void taskA::genPrime(BnEnv& e) {
    int len = 0;
    cout << "Enter bit length: ";
    cin >> len;

    if (!BN_generate_prime_ex2(e.r, len, 0, nullptr, nullptr, nullptr, e.ctx)) {
        errorMsg("Cannot generate prime number");
        return;
    }

    cout << "\nMode: Generate RSA prime number" << endl;
    printResult(e.r);
}

// ================== Điều phối ====================
// Trả về false -> exit
bool taskA::runMode(BnEnv& e, int mode) {
    switch (mode) {
        case 0: return false;
        case 1:
        case 2:
        case 3:
        case 4: modArith(e, mode); break;
        case 5: modInverse(e); break;
        case 6: gcdOp(e); break;
        case 7: genPrime(e); break;
        default: cout << "Invalid mode!\n\n";
    }
    return true;
}