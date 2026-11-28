// Task D: RSA signatures
//   secure   : RSASSA-PKCS1-v1_5 and RSASSA-PSS (SHA-256, MGF1-SHA-256, salt 32) via EVP_DigestSign / EVP_DigestVerify
//   educational: textbook RSA forgeries, EMSA-PKCS1-v1_5 and EMSA-PSS by hand

#pragma once

#include "helpers.hpp"

using namespace std;

namespace rsa_sig {
    // Sign msg with SHA-256. pss = false: PKCS#1 v1.5; pss = true: PSS (padding, MGF1 digest and salt length 32 set explicitly)
    bool signEvp(EVP_PKEY* priv, bool pss, const Bytes& msg, Bytes& sig);

    // true only for a valid signature; any error counts as invalid
    bool verifyEvp(EVP_PKEY* pub, bool pss, const Bytes& msg, const Bytes& sig);

    // public part of a key (SPKI round trip); null Key on failure
    Key publicOf(EVP_PKEY* k);

    int cmdRsaSigDemo();                                                                // D-F3, D-T1
}
