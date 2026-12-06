#pragma once

#include <array>
#include <string>

#include "helpers.hpp"
#include "hash_tool.hpp"

using namespace std;
using namespace hashtool;

namespace taskC {
    // ================= Educational SHA-256 (FIPS 180-4) =================
    using State = array<uint32_t, 8>;
    extern const State IV;

    State compress(const State& st, const unsigned char* block64);       // one 64-byte block
    Bytes padding(uint64_t msgLen);                                      // padding
    Bytes digestOf(const State& st);                                     // 32 bytes, big-endian
    bool stateOf(const Bytes& tag, State& st);                           // the digest IS the chaining state

    Bytes hash(const Bytes& data, const State& st = IV, uint64_t priorLen = 0);

    // From tag = SHA-256(S), |S| = knownLen: glue = padding(S), forged = SHA-256(S || glue || suffix)
    bool extend(const Bytes& tag, uint64_t knownLen, const Bytes& suffix, Bytes& glue, Bytes& forged);


    // ================= Commands =================
    int cmdBirthday(size_t t);                                               // C1: collision on t-bit SHA-256
    int cmdYuval(size_t t, const string& name, const string& id, const string& outDir);   // C2
    int cmdSha256SelfTest();                                                 // own SHA-256 == OpenSSL, extension check
    int cmdLeAttack();                                                       // C3: four MAC schemes
    int cmdTwins(const string& col1, const string& col2, const string& outDir);           // C4.2 make_twins
    int cmdShow(const string& doc);                                          // C4.2 show.py 
    int cmdPairCheck(const string& a, const string& b);                      // C4.2 / C4.4: MD5, SHA-1, SHA-256, cmp -l

    int usage();
    
    int run(int argc, char** argv);
}