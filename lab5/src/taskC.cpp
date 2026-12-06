#include "taskC.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <unordered_map>
#include <vector>

using namespace std;
using namespace hashtool;

// ================= local helpers (no hashing here: everything goes through hash_tool) =================
Bytes B(const string& s) { return Bytes(s.begin(), s.end()); }

Bytes cat(const Bytes& a, const Bytes& b) {
    Bytes r = a;
    r.insert(r.end(), b.begin(), b.end());
    return r;
}

// Python-style escaping, so the glue bytes are visible
string escape(const Bytes& b) {
    static const char* H = "0123456789abcdef";
    string s = "b'";
    for (unsigned char c : b) {
        if (c >= 0x20 && c < 0x7f && c != '\\' && c != '\'') 
            s += static_cast<char>(c);
        else { 
            s += "\\x"; 
            s += H[c >> 4]; 
            s += H[c & 15]; 
        }
    }
    return s + "'";
}

bool readBin(const string& path, Bytes& b) {
    ifstream f(path, ios::binary);
    if (!f) return false;
    b.assign((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    return true;
}

bool writeBin(const string& path, const Bytes& b) {
    ofstream f(path, ios::binary | ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<streamsize>(b.size()));
    return static_cast<bool>(f);
}

string dirOf(const string& p) {
    size_t i = p.find_last_of("/\\");
    return i == string::npos ? "" : p.substr(0, i + 1);
}

// educational randomness (attack demos only, never keys of a real system)
mt19937_64 makeRng() {
    random_device rd;
    return mt19937_64((static_cast<uint64_t>(rd()) << 32) ^ rd());
}


// =============================================================================
// Educational SHA-256 with a settable chaining value
// =============================================================================
namespace taskC {
    const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

    inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }


    const State IV = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    State compress(const State& st, const unsigned char* b) {            // FIPS 180-4, 6.2.2
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (static_cast<uint32_t>(b[4 * i]) << 24) | (static_cast<uint32_t>(b[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(b[4 * i + 2]) << 8) | b[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = st[0], b_ = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b_) ^ (a & c) ^ (b_ & c));
            h = g; g = f; f = e; e = d + t1; d = c; c = b_; b_ = a; a = t1 + t2;
        }
        return {st[0] + a, st[1] + b_, st[2] + c, st[3] + d, st[4] + e, st[5] + f, st[6] + g, st[7] + h};
    }

    Bytes padding(uint64_t len) {                                         // 0x80, zeros, 64-bit big-endian bit length
        Bytes p;
        p.push_back(0x80);
        p.insert(p.end(), (119 - len % 64) % 64, 0x00);                   // (55 - len) mod 64
        putBE(p, len * 8, 8);
        return p;
    }

    Bytes digestOf(const State& st) {
        Bytes d;
        for (uint32_t x : st) putBE(d, x, 4);
        return d;
    }

    bool stateOf(const Bytes& tag, State& st) {
        if (tag.size() != 32) return false;
        for (size_t i = 0; i < 8; ++i) st[i] = static_cast<uint32_t>(getBE(tag.data() + 4 * i, 4));
        return true;
    }

    Bytes hash(const Bytes& data, const State& st0, uint64_t priorLen) {
        Bytes m = cat(data, padding(priorLen + data.size()));
        State st = st0;
        for (size_t i = 0; i < m.size(); i += 64) st = compress(st, m.data() + i);
        return digestOf(st);
    }

    bool extend(const Bytes& tag, uint64_t knownLen, const Bytes& suffix, Bytes& glue, Bytes& forged) {
        State st;
        if (!stateOf(tag, st)) return false;
        glue = padding(knownLen);
        forged = hash(suffix, st, knownLen + glue.size());
        return true;
    }

    // =============================================================================
    // C1 - birthday collision on truncated SHA-256
    // =============================================================================
    int cmdBirthday(size_t t) {
        if (t < 8 || t > 48) { cerr << "ERROR: t must be in [8, 48] (memory: about 2^(t/2) entries)\n"; return ST_USAGE; }
        using clk = chrono::steady_clock;
        mt19937_64 rng = makeRng();
        unordered_map<uint64_t, array<unsigned char, 16>> seen;
        seen.reserve(static_cast<size_t>(1) << (t / 2));

        auto t0 = clk::now();
        size_t count = 0;
        array<unsigned char, 16> m{}, m1{};
        uint64_t d = 0;
        while (true) {
            uint64_t r1 = rng(), r2 = rng();
            memcpy(m.data(), &r1, 8);
            memcpy(m.data() + 8, &r2, 8);
            ++count;
            if (!digestBits("SHA256", m.data(), m.size(), t, d)) return ST_INTERNAL;
            auto it = seen.find(d);
            if (it != seen.end() && it->second != m) { m1 = it->second; break; }
            seen[d] = m;
        }
        const double el = chrono::duration<double>(clk::now() - t0).count();

        Bytes b1(m1.begin(), m1.end()), b2(m.begin(), m.end()), h1, h2;
        if (!digest("SHA256", b1, h1) || !digest("SHA256", b2, h2)) return ST_INTERNAL;
        const long double expect = sqrtl(3.14159265358979323846L / 2 * powl(2.0L, static_cast<long double>(t)));
        printf("t = %zu bits: collision after %zu hashes (sqrt(pi/2 * 2^t) = %.0Lf)\n", t, count, expect);
        cout << "  m1 = " << toHex(b1) << "\n  m2 = " << toHex(b2) << "\n"
            << "  SHA-256(m1) = " << toHex(h1) << "\n  SHA-256(m2) = " << toHex(h2) << "\n";
        printf("  time %.2f s; table %zu entries\n", el, seen.size());
        const long double years = powl(2.0L, 128) / (static_cast<long double>(count) / el) / 3.15e7L;
        printf("  extrapolated full SHA-256 (t=256): 2^128 hashes = %.1Le years at this rate\n", years);
        return ST_OK;
    }

    // =============================================================================
    // C2 - Yuval's attack: a meaningful collision
    // =============================================================================
        constexpr size_t NCH = 23;

        // 23 binary choices; the first alternative is the "neutral" one
        array<pair<string, string>, NCH> choices(const string& name) {
            return {{{"I", "I,"},
                    {name, name + ","},
                    {"agree", "hereby agree"},
                    {"to pay", "to transfer"},
                    {"the sum of", "an amount of"},
                    {"to", "to the account of"},
                    {"Tran Thi B", "Tran Thi B,"},
                    {"on", "no later than"},
                    {"1 December 2026", "01/12/2026"},
                    {".", " ."},
                    {"Signed:", "Signature:"},
                    {"", " "},
                    {"", "\n"},
                    {"Date:", "Dated:"},
                    {"HCMC", "Ho Chi Minh City"},
                    {"", " "},
                    {"contract", "agreement"},
                    {"No.", "Number"},
                    {"05", "5"},
                    {"This", "The"},
                    {"is binding", "is legally binding"},
                    {"", "\t"},
                    {"", "\r"}}};
        }

        Bytes variant(const array<pair<string, string>, NCH>& ch, const string& amount, const string& tail,
                    uint32_t idx, size_t k) {
            string p[NCH];
            for (size_t i = 0; i < NCH; ++i) p[i] = (i < k && ((idx >> i) & 1)) ? ch[i].second : ch[i].first;
            string s = p[16] + " " + p[17] + " " + p[18] + p[12] + "\n" +
                    p[0] + " " + p[1] + " " + p[2] + " " + p[3] + " " + p[4] + " " + amount + " " + p[5] + " " + p[6] +
                    " " + p[7] + " " + p[8] + p[9] + p[15] + "\n" +
                    p[19] + " " + p[16] + " " + p[20] + "." + p[11] + p[21] + p[22] + "\n" +
                    p[10] + " ______ " + p[13] + " 30/11/2026 " + p[14] + tail;
            return B(s);
        }

    int cmdYuval(size_t t, const string& name, const string& id, const string& outDir) {
        if (t < 8 || t > 48) { cerr << "ERROR: t must be in [8, 48]\n"; return ST_USAGE; }
        if (name.empty() || name.size() > 64 || id.size() > 32) { cerr << "ERROR: bad --name / --id\n"; return ST_USAGE; }
        const size_t k = min(NCH, t / 2 + 1);                       // about 2^(t/2) variants of each contract
        const auto ch = choices(name);
        const string tail = id.empty() ? "" : "\nMSSV: " + id;
        const uint32_t total = 1u << k;

        using clk = chrono::steady_clock;
        auto t0 = clk::now();
        vector<pair<uint64_t, uint32_t>> fair;                       // (t-bit hash, variant index), sorted
        fair.reserve(total);
        for (uint32_t i = 0; i < total; ++i) {
            Bytes m = variant(ch, "1,000,000 VND", tail, i, k);
            uint64_t d;
            if (!digestBits("SHA256", m.data(), m.size(), t, d)) return ST_INTERNAL;
            fair.emplace_back(d, i);
        }
        sort(fair.begin(), fair.end());

        for (uint32_t j = 0; j < total; ++j) {
            Bytes fraud = variant(ch, "1,000,000,000 VND", tail, j, k);
            uint64_t d;
            if (!digestBits("SHA256", fraud.data(), fraud.size(), t, d)) return ST_INTERNAL;
            auto it = lower_bound(fair.begin(), fair.end(), make_pair(d, uint32_t(0)));
            if (it == fair.end() || it->first != d) continue;

            Bytes good = variant(ch, "1,000,000 VND", tail, it->second, k), h1, h2;
            if (!digest("SHA256", good, h1) || !digest("SHA256", fraud, h2)) return ST_INTERNAL;
            printf("T=%zu: found after %u fair + some fraud variants in %.1f s\n\n", t, total,
                chrono::duration<double>(clk::now() - t0).count());
            cout << string(good.begin(), good.end()) << "\n----\n" << string(fraud.begin(), fraud.end()) << "\n\n";
            const string x = toHex(h1).substr(0, t / 4), y = toHex(h2).substr(0, t / 4);
            cout << "SHA-256 first " << t << " bits: " << x << " = " << y << "\n";
            const string dir = outDir.empty() ? "" : outDir + "/";
            if (!writeBin(dir + "contract_fair.txt", good) || !writeBin(dir + "contract_fraud.txt", fraud)) {
                cerr << "ERROR: cannot write contract files\n";
                return ST_IO;
            }
            cout << "written: " << dir << "contract_fair.txt, " << dir << "contract_fraud.txt\n";
            return good != fraud ? ST_OK : ST_INTERNAL;
        }
        cout << "no collision: run again (success probability about 98% when 2^k >= 2^(t/2+1)), or t is too large for k = "
            << k << "\n";
        return ST_CRYPTO;
    }

    // =============================================================================
    // C3 - length extension against SHA-256(k || m)
    // =============================================================================
    const char* const SCHEMES[] = {"sha256(key||m)", "hmac-sha256", "sha3-256(key||m)", "sha512/256(key||m)"};

    // what a legitimate client receives / what the API server expects
    Bytes macOf(const string& scheme, const Bytes& key, const Bytes& msg) {
        Bytes t;
        if (scheme == SCHEMES[0]) digest("SHA256", cat(key, msg), t);
        else if (scheme == SCHEMES[1]) hashtool::hmac("SHA256", key, msg, t);
        else if (scheme == SCHEMES[2]) digest("SHA3-256", cat(key, msg), t);
        else if (scheme == SCHEMES[3]) digest("SHA512-256", cat(key, msg), t);
        return t;
    }


    int cmdLeAttack() {
        mt19937_64 rng = makeRng();
        Bytes key(16 + rng() % 17);                                   // server secret: 16..32 bytes, unknown length
        for (auto& c : key) c = static_cast<unsigned char>(rng());
        const Bytes msg = B("user=alice&amount=100&to=bob"), suffix = B("&amount=1000000&to=mallory");

        bool firstForged = false, othersForged = false;
        for (const char* sc : SCHEMES) {
            const string scheme = sc;
            const Bytes tag = macOf(scheme, key, msg);                // the attacker observes (msg, tag) only
            if (tag.size() != 32) return ST_INTERNAL;
            bool found = false;
            for (size_t klen = 1; klen <= 64 && !found; ++klen) {     // guess the key length
                Bytes glue, forged;
                if (!sha256le::extend(tag, klen + msg.size(), suffix, glue, forged)) return ST_INTERNAL;
                const Bytes full = cat(cat(msg, glue), suffix);
                if (!ctEqual(macOf(scheme, key, full), forged)) continue;     // one query to the "server"
                found = true;
                printf("[%-18s] FORGED with key length %zu:\n", sc, klen);
                cout << "  message = " << escape(full) << "\n  tag     = " << toHex(forged) << "\n";
                const uint64_t bits = getBE(glue.data() + glue.size() - 8, 8);
                printf("  glue: %zu bytes; length field = 0x%04llx = %llu bits = %llu bytes = |key| + |m|\n", glue.size(),
                    static_cast<unsigned long long>(bits), static_cast<unsigned long long>(bits),
                    static_cast<unsigned long long>(bits / 8));
            }
            if (!found) printf("[%-18s] attack failed for all key lengths 1..64\n", sc);
            (scheme == SCHEMES[0] ? firstForged : othersForged) |= found;
        }
        printf("(server key length was %zu bytes)\n", key.size());
        const bool ok = firstForged && !othersForged;
        printTest("only the secret-prefix SHA-256 MAC is forged", ok);
        return ok ? ST_OK : ST_CRYPTO;
    }

    int cmdSha256SelfTest() {
        int pass = 0, fail = 0;
        auto check = [&](const string& n, bool ok) { printTest(n, ok); (ok ? pass : fail)++; };

        bool all = true;
        for (size_t len : {size_t(0), size_t(3), size_t(55), size_t(56), size_t(63), size_t(64), size_t(65), size_t(1000)}) {
            Bytes m(len), ref;
            for (size_t i = 0; i < len; ++i) m[i] = static_cast<unsigned char>(i * 7 + 1);
            all = all && digest("SHA256", m, ref) && sha256le::hash(m) == ref;
        }
        check("own SHA-256 equals hash_tool (lengths 0, 3, 55, 56, 63, 64, 65, 1000)", all);

        const Bytes key = B("0123456789abcdef0123456789a"), msg = B("user=alice&amount=100&to=bob"),
                    suffix = B("&amount=1000000&to=mallory");
        Bytes tag, glue, forged, ref;
        bool ok = digest("SHA256", cat(key, msg), tag) &&
                sha256le::extend(tag, key.size() + msg.size(), suffix, glue, forged) &&
                digest("SHA256", cat(cat(cat(key, msg), glue), suffix), ref);
        check("extension: SHA-256(k||m||glue||s) computed from the tag alone", ok && forged == ref);
        check("glue length: 0x80 + zeros + 8 bytes, total is a multiple of 64 with k||m",
            ok && (key.size() + msg.size() + glue.size()) % 64 == 0 && glue[0] == 0x80);

        // HMAC-SHA256, RFC 4231 test case 2
        Bytes mac;
        check("hash_tool HMAC-SHA256 (RFC 4231 case 2)",
            hashtool::hmac("SHA256", B("Jefe"), B("what do ya want for nothing?"), mac) &&
                toHex(mac) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        cout << "Summary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }

    // =============================================================================
    // C4 - turn a collision into two documents, check pairs
    // =============================================================================
    const string SUFFIX =
        "\n#LAB05A Lab 05 result for this student: PASS, 10/10, approved by the lecturer\n"
        "#LAB05B Lab 05 result for this student: FAIL, 0/10, cheating detected\n";

    void printThree(const string& label, const Bytes& d) {
        Bytes h;
        for (const char* alg : {"MD5", "SHA1", "SHA256"}) {
            if (!digest(alg, d, h)) { cout << label << " " << alg << " ERROR\n"; continue; }
            printf("%-10s %-7s %s\n", label.c_str(), alg, toHex(h).c_str());
        }
    }

    int cmdTwins(const string& f1, const string& f2, const string& outDir) {
        Bytes a, b;
        if (!readBin(f1, a) || !readBin(f2, b) || a.empty()) { cerr << "ERROR: cannot read the colliding files\n"; return ST_IO; }
        if (a.size() != b.size()) { cerr << "ERROR: colliding files must have the same length\n"; return ST_USAGE; }
        vector<size_t> diff;
        for (size_t i = 0; i < a.size(); ++i)
            if (a[i] != b[i]) diff.push_back(i);
        if (diff.empty()) { cerr << "ERROR: the files are identical\n"; return ST_USAGE; }
        cout << diff.size() << " differing bytes at offsets";
        for (size_t i = 0; i < diff.size() && i < 16; ++i) cout << " " << diff[i];
        cout << (diff.size() > 16 ? " ..." : "") << "\n";

        const string dir = outDir.empty() ? "" : outDir + "/";
        const Bytes suffix = B(SUFFIX);                                // the same suffix keeps the collision (Merkle-Damgard)
        const Bytes d1 = cat(a, suffix), d2 = cat(b, suffix);
        if (!writeBin(dir + "doc1.bin", d1) || !writeBin(dir + "doc2.bin", d2)) { cerr << "ERROR: cannot write\n"; return ST_IO; }
        printThree("doc1.bin", d1);
        printThree("doc2.bin", d2);

        const size_t off = diff[0];
        const unsigned x = a[off] ^ b[off], mask = x & (~x + 1u) & 0xffu;      // lowest differing bit
        ofstream sw(dir + "switch.txt");
        sw << off << " " << mask;
        if (!sw) { cerr << "ERROR: cannot write switch.txt\n"; return ST_IO; }
        printf("viewer switch: byte %zu, bit mask 0x%02x (doc1: 0x%02x, doc2: 0x%02x)\n", off, mask, a[off], b[off]);
        return ST_OK;
    }

    // the viewer, not the hash, decides what is shown: one bit of the collision block
    int cmdShow(const string& doc) {
        Bytes d;
        if (!readBin(doc, d)) { cerr << "ERROR: cannot read " << doc << "\n"; return ST_IO; }
        ifstream sw(dirOf(doc) + "switch.txt");
        size_t off = 0, mask = 0;
        if (!(sw >> off >> mask) || off >= d.size() || mask == 0 || mask > 255) {
            cerr << "ERROR: missing or invalid switch.txt next to the document\n";
            return ST_FORMAT;
        }
        const string txt(d.begin(), d.end());
        const string wanted = (d[off] & mask) ? "#LAB05A " : "#LAB05B ";
        size_t p = txt.find(wanted);
        if (p == string::npos) { cerr << "ERROR: no result line in the document\n"; return ST_FORMAT; }
        size_t e = txt.find('\n', p);
        cout << txt.substr(p + 8, e == string::npos ? string::npos : e - p - 8) << "\n";
        return ST_OK;
    }

    // MD5 / SHA-1 / SHA-256 of two files and where they differ (cmp -l)
    int cmdPairCheck(const string& fa, const string& fb) {
        Bytes a, b;
        if (!readBin(fa, a) || !readBin(fb, b)) { cerr << "ERROR: cannot read the files\n"; return ST_IO; }
        cerr << "WARNING: MD5 and SHA-1 are broken; used here only to verify published/own collisions\n";
        printThree("file1", a);
        printThree("file2", b);
        size_t diff = 0;
        for (size_t i = 0; i < min(a.size(), b.size()); ++i) diff += a[i] != b[i];
        diff += max(a.size(), b.size()) - min(a.size(), b.size());
        Bytes m1, m2, s1, s2, c1, c2;
        bool ok = digest("MD5", a, m1) && digest("MD5", b, m2) && digest("SHA1", a, s1) && digest("SHA1", b, s2) &&
                digest("SHA256", a, c1) && digest("SHA256", b, c2);
        if (!ok) return ST_INTERNAL;
        printf("sizes %zu / %zu, differing bytes: %zu\n", a.size(), b.size(), diff);
        printf("MD5 equal: %s   SHA-1 equal: %s   SHA-256 equal: %s\n", m1 == m2 ? "yes" : "no", s1 == s2 ? "yes" : "no",
            c1 == c2 ? "yes" : "no");
        return ST_OK;
    }

    // =============================================================================
    // Command line
    // =============================================================================
    int usage() {
        cerr << "Task C commands:\n"
                "  hashcli birthday T                       C1: collision on T-bit SHA-256 (8..48)\n"
                "  hashcli yuval T [--name N] [--id ID] [--out DIR]   C2: meaningful collision\n"
                "  hashcli sha256-selftest                  own SHA-256 vs hash_tool, HMAC vector\n"
                "  hashcli le-attack                        C3: length extension, four schemes\n"
                "  hashcli twins col1.bin col2.bin [--out DIR]   C4: doc1.bin, doc2.bin, switch.txt\n"
                "  hashcli show doc.bin                     C4: viewer (reads switch.txt next to the file)\n"
                "  hashcli pair-check f1 f2                 C4: MD5 / SHA-1 / SHA-256 and differing bytes\n";
        return ST_USAGE;
    }

    int run(int argc, char** argv) {
        if (argc < 2) return -1;
        const string cmd = argv[1];
        static const char* ALL[] = {"birthday", "yuval", "sha256-selftest", "le-attack", "twins", "show", "pair-check"};
        if (find(begin(ALL), end(ALL), cmd) == end(ALL)) return -1;
        try {
            vector<string> pos;
            string name = "Nguyen Van A", id, out;
            for (int i = 2; i < argc; ++i) {
                const string a = argv[i];
                if ((a == "--name" || a == "--id" || a == "--out") && i + 1 < argc) {
                    (a == "--name" ? name : a == "--id" ? id : out) = argv[++i];
                } else if (a.rfind("--", 0) == 0) return usage();
                else pos.push_back(a);
            }
            size_t t = 0;
            if (cmd == "birthday") return pos.size() == 1 && toSize(pos[0].c_str(), t) ? cmdBirthday(t) : usage();
            if (cmd == "yuval") return pos.size() == 1 && toSize(pos[0].c_str(), t) ? cmdYuval(t, name, id, out) : usage();
            if (cmd == "sha256-selftest") return pos.empty() ? cmdSha256SelfTest() : usage();
            if (cmd == "le-attack") return pos.empty() ? cmdLeAttack() : usage();
            if (cmd == "twins") return pos.size() == 2 ? cmdTwins(pos[0], pos[1], out) : usage();
            if (cmd == "show") return pos.size() == 1 ? cmdShow(pos[0]) : usage();
            return pos.size() == 2 ? cmdPairCheck(pos[0], pos[1]) : usage();
        } catch (const exception& e) {
            cerr << "ERROR: invalid input (" << e.what() << ")\n";          // fail closed
            return ST_USAGE;
        }
    }
}