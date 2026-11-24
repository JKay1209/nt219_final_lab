#pragma once

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <filesystem>  
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>    

#include "helpers.hpp"

using namespace std;

namespace taskB {
    // =============== Helpers ================
    // show menu
    void showMenu();

    // gcd(e, x-1) == 1 ?
    bool coprime(const BIGNUM* e, const BIGNUM* x, BN_CTX* ctx);

    // ================= Calculate Params =================
    bool rsaFromPrimes(const BIGNUM* p, const BIGNUM* q, const BIGNUM* e);

    // ========== Edu RSA key ==========
    // 128 <= bits <= 1024
    bool rsaParams(const int &bits);

    // ========== Product RSA key ==========
    // 2048 / 3072 / 4096 bits 
    Key genKey(int bits);

    // private/public .pem/.der
    bool genKeyFiles(const string& dir, const int &bits);

    // convert key format PER -> DER -> PER
    bool convertKey(const string& in, const string& out, bool isPrivate, bool outPem);

    // get key info
    bool keyInfo(const string& path);

    string keyId(EVP_PKEY* key);

    bool keyCheck(const string& privPath, const string& pubPath);
    // hexdump 
    bool hexDump(const string& path);

    // ================== runMode ==============
    // mode 1
    void modeEduKey();

    // mode 2 
    void modeGenKey();

    // mode 3
    void modeConvert();

    // mode 4
    void modeInfo();

    // mode 5
    void modeCheck();
}