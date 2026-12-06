#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "helpers.hpp"
#include "hash_tool.hpp"

using namespace std;

namespace taskC {
    // ================= Educational SHA-256 (FIPS 180-4) =================
    using State = array<uint32_t, 8>;
    extern const State IV;

    State compress(const State& st, const unsigned char* block64);       // one 64-byte block
    Bytes padding(uint64_t msgLen);                                      // 0x80, zeros, 64-bit bit length
    Bytes digestOf(const State& st);                                     // 32 bytes, big-endian
    bool stateOf(const Bytes& tag, State& st);                           // the digest IS the chaining state

    // SHA-256 of data, optionally continuing from `st` after `priorLen` bytes
    Bytes hash(const Bytes& data, const State& st = IV, uint64_t priorLen = 0);

    // From tag = SHA-256(S), |S| = knownLen: glue = padding(S), forged = SHA-256(S || glue || suffix)
    bool extend(const Bytes& tag, uint64_t knownLen, const Bytes& suffix, Bytes& glue, Bytes& forged);


    // ================= Commands (return the exit code) =================
    int cmdBirthday(size_t t);                                               // C1: collision on t-bit SHA-256
    int cmdYuval(size_t t, const string& name, const string& id, const string& outDir);   // C2
    int cmdSha256SelfTest();                                                 // own SHA-256 == hash_tool, extension check
    int cmdLeAttack();                                                       // C3: four MAC schemes
    int cmdTwins(const string& col1, const string& col2, const string& outDir);           // C4.2 make_twins
    int cmdShow(const string& doc);                                          // C4.2 show.py (switch.txt next to doc)
    int cmdPairCheck(const string& a, const string& b);                      // C4.2 / C4.4: MD5, SHA-1, SHA-256, diff

    int usage();
    // Returns -1 if argv[1] is not a Task C command (so main can try Task A).
    int run(int argc, char** argv);
}