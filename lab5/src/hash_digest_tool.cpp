#include "hash_digest_tool.hpp"
#include "main.hpp"

#include <iostream>
#include <cstdlib>
#include <fstream>
#include <vector>

using namespace std;

constexpr unsigned int MD5_IV[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};

bool writeBinFile(const string& path, const Bytes& data) {
    ofstream f(path, ios::binary);
    if (!f) 
        return false;
    if (!data.empty())
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<streamsize>(data.size()));
    return static_cast<bool>(f);
}

bool readBinFile(const string& path, Bytes& out) {
    ifstream f(path, ios::binary);
    if (!f) 
        return false;
    out.assign(istreambuf_iterator<char>(f), istreambuf_iterator<char>());
    return !f.bad();
}

string defaultFastcollTool() {
    if (const char* e = getenv("NT_HASHCLASH_FASTCOLL"); e != nullptr && *e != '\0')
        return string(e);
    return "md5_fastcoll";
}


int runProcess(const vector<string>& argvList) {
    if (argvList.empty()) 
        return -1;
    vector<char*> cargv;
    cargv.reserve(argvList.size() + 1);
    for (const string& s : argvList)
        cargv.push_back(const_cast<char*>(s.c_str()));
    cargv.push_back(nullptr);
}

size_t loadBlock(istream& in, unsigned int block[16]) {
    size_t len = 0;
    for (int k = 0; k < 16; ++k) {
        block[k] = 0;
        for (int c = 0; c < 4; ++c) {
            char ch = 0;
            if (in.get(ch)) ++len;
            else ch = 0;
            block[k] += static_cast<unsigned int>(static_cast<unsigned char>(ch)) << (c * 8);
        }
    }
    return len;
}

void appendBlock(Bytes& out, const unsigned int block[16]) {
    for (int k = 0; k < 16; ++k)
        for (int c = 0; c < 4; ++c)
            out.push_back(static_cast<unsigned char>((block[k] >> (c * 8)) & 0xFFu));
}

bool applyPrefix(const string& prefixPath, unsigned int IV[4], Bytes& prefixBytes) {
    ifstream ifs(prefixPath, ios::binary);
    if (!ifs) return false;
    unsigned int block[16];
    while (true) {
        const size_t len = loadBlock(ifs, block);
        if (len == 0) break;
        appendBlock(prefixBytes, block);
        md5_compress(IV, block);
    }
    return true;
}

int runMd5Collide(const string& prefix, const string& out1, const string& out2,
            Bytes& m1, Bytes& m2, Bytes& s1, Bytes& s2) {
        unsigned int IV[4] = {MD5_IV[0], MD5_IV[1], MD5_IV[2], MD5_IV[3]};
        Bytes prefixBytes;
        if (!prefix.empty() && !applyPrefix(prefix, IV, prefixBytes))
            return ST_IO;

        // Runs HashClash's md5fastcoll search (linked in, see md5fastcoll_api.hpp): two 128-byte
        // message blocks that compress IV to the same MD5 chaining value as a second, different
        // pair of blocks. Must be seeded first (see md5fastcoll_seed()'s own comment) --
        // time-based seed1 + fixed seed2, exactly as upstream md5fastcoll's main() does.
        md5fastcoll_seed(static_cast<unsigned int>(time(nullptr)), 0x12345678u);
        unsigned int msg1b0[16], msg1b1[16], msg2b0[16], msg2b1[16];
        find_collision(IV, msg1b0, msg1b1, msg2b0, msg2b1, /*verbose=*/true);

        Bytes d1 = prefixBytes, d2 = prefixBytes;
        appendBlock(d1, msg1b0); 
        appendBlock(d1, msg1b1);
        appendBlock(d2, msg2b0); 
        appendBlock(d2, msg2b1);

        if (!writeBinFile(out1, d1) || !writeBinFile(out2, d2))
            return ST_IO;

        if (!hasher::digest("MD5", d1, m1) || !hasher::digest("MD5", d2, m2) ||
            !hasher::digest("SHA256", d1, s1) || !hasher::digest("SHA256", d2, s2))
            return ST_INTERNAL;

        return (m1 == m2 && s1 != s2) ? ST_OK : ST_CRYPTO;
}

// ---------------- use hashclash library -------------------
void md5fastcoll_seed(uint32 seed1, uint32 seed2)
{
    seed32_1 = seed1;
    seed32_2 = seed2;
}

void find_collision(const uint32 IV[], uint32 msg1block0[], uint32 msg1block1[],
                     uint32 msg2block0[], uint32 msg2block1[], bool verbose)
{
    if (verbose)
        cout << "Generating first block: " << flush;
    find_block0(msg1block0, IV);

    uint32 IHV[4] = { IV[0], IV[1], IV[2], IV[3] };
    md5_compress(IHV, msg1block0);

    if (verbose)
        cout << endl << "Generating second block: " << flush;
    find_block1(msg1block1, IHV);

    for (int t = 0; t < 16; ++t)
    {
        msg2block0[t] = msg1block0[t];
        msg2block1[t] = msg1block1[t];
    }
    msg2block0[4] += 1 << 31; msg2block0[11] += 1 << 15; msg2block0[14] += 1 << 31;
    msg2block1[4] += 1 << 31; msg2block1[11] -= 1 << 15; msg2block1[14] += 1 << 31;
    if (verbose)
        cout << endl;
}


// =============================================================================================
// DLL / SO build
// =============================================================================================
#if defined(NT_BUILD_DLL)

// Task D (PKI) exported directly from here, as asked, instead of touching taskB.hpp/taskB.cpp:
// thin NT_API wrappers around taskD::, using the same extern-"C"-dllexport macro taskB.hpp
// already defines (hash_digest_core is built with CXX_VISIBILITY_PRESET hidden, so only
// NT_API-marked symbols such as these are exported).

NT_API int nt_pki_gen_key(const char* outDir) {
    if (outDir == nullptr) 
        return ST_USAGE;
    try {
        return taskD::cmdGenKey(outDir);
    } 
    catch (...) {
        return ST_INTERNAL;
    }
}

NT_API int nt_pki_gen_csr(const char* outDir, const char* domain) {
    if (outDir == nullptr || domain == nullptr) 
        return ST_USAGE;
    try {
        return taskD::cmdGenCsr(outDir, domain);
    } 
    catch (...) {
        return ST_INTERNAL;
    }
}

NT_API int nt_pki_verify_csr(const char* csrPemPath) {
    if (csrPemPath == nullptr) 
        return ST_USAGE;
    try {
        return taskD::cmdVerify(csrPemPath);
    } 
    catch (...) {
        return ST_INTERNAL;
    }
}

NT_API int nt_md5_collide(const char* tool, const char* prefix, const char* outDir,
                           int* md5Equal, int* sha256Differs) {
    if (outDir == nullptr) 
        return ST_USAGE;
    if (md5Equal != nullptr) 
        *md5Equal = 0;
    if (sha256Differs != nullptr) 
        *sha256Differs = 0;
    try {
        const string t = (tool != nullptr && *tool != '\0') ? string(tool) : defaultFastcollTool();
        const string p = (prefix != nullptr) ? string(prefix) : string();
        const string out1 = string(outDir) + "/col1.bin";
        const string out2 = string(outDir) + "/col2.bin";

        Bytes m1, m2, s1, s2;
        const int rc = runMd5Collide(t, p, out1, out2, m1, m2, s1, s2);
        if (rc == ST_OK || rc == ST_CRYPTO) {
            if (md5Equal != nullptr) 
                *md5Equal = (m1 == m2) ? 1 : 0;
            if (sha256Differs != nullptr) 
                *sha256Differs = (s1 != s2) ? 1 : 0;
        }
        return rc;
    } 
    catch (...) {
        return ST_INTERNAL;
    }
}

#endif  

// =============================================================================================
// EXE build: CLI front end for Tasks A, C and D 
// =============================================================================================
#if defined(NT_BUILD_EXE)

#include <exception>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>

using namespace std;

struct Args {
    string cmd;
    map<string, string> kv;

    bool has(const string& k) const { return kv.count(k) > 0; }

    string get(const string& k, const string& d = "") const {
        auto it = kv.find(k);
        return it == kv.end() ? d : it->second;
    }

    string need(const string& k) const {
        if (!has(k))
            throw runtime_error("missing --" + k);
        return kv.at(k);
    }
};

Args parseArgs(int argc, char** argv) {
    Args a;
    int i = 1;
    if (i < argc)
        a.cmd = argv[i++];
    for (; i < argc; ++i) {
        const string t = argv[i];
        if (t.rfind("--", 0) != 0)
            throw runtime_error("unexpected argument: " + t);
        const string k = t.substr(2);
        if (i + 1 < argc && string(argv[i + 1]).rfind("--", 0) != 0) {
            a.kv[k] = argv[++i];
        } else {
            a.kv[k] = "1";   // boolean flag, e.g. --twins
        }
    }
    return a;
}

void usage() {
    cerr <<
R"(hash_digest_tool - SHA-2 / SHA-3 / SHAKE hashing, PKI (CSR + CNAME) and hash-function attacks

Task A (hashing)
hash_digest_tool                                      interactive menu
hash_digest_tool ALG (-s TEXT | -f FILE | --bench | --avalanche) [-l OUTLEN] [--runs N]
hash_digest_tool --kat vectors.json
hash_digest_tool --version
ALG: SHA224 SHA256 SHA384 SHA512 SHA512-256 SHA3-224 SHA3-256 SHA3-384 SHA3-512
    SHAKE128 SHAKE256 (-l = output bytes, default 32)   legacy: MD5 SHA1

Task C (attacks on hash constructions)
hash_digest_tool birthday T                            collision on T-bit SHA-256 (8..48)
hash_digest_tool yuval T [--name N] [--id ID] [--out DIR]   meaningful collision (Yuval's attack)
hash_digest_tool sha256-selftest                        own SHA-256 vs OpenSSL, HMAC vector
hash_digest_tool le-attack                              length-extension on four MAC schemes
hash_digest_tool twins col1.bin col2.bin [--out DIR]    build two documents from a collision
hash_digest_tool show doc.bin                           viewer that reads switch.txt next to doc
hash_digest_tool pair-check f1 f2                       MD5 / SHA-1 / SHA-256 + differing bytes

hash_digest_tool md5-collide --out-dir D [--prefix FILE] [--tool PATH] [--twins]
                                                        REAL MD5 collision via HashClash's
                                                        md5_fastcoll: writes D/col1.bin and
                                                        D/col2.bin (identical MD5, different
                                                        SHA-256) and verifies it in-process.
                                                        --tool defaults to $NT_HASHCLASH_FASTCOLL
                                                        or "md5_fastcoll" on PATH.
                                                        --twins also feeds the pair into `twins`
                                                        above (doc1.bin/doc2.bin/switch.txt).

Task D (PKI: ECDSA P-384 key, CSR, predicted CNAME)
hash_digest_tool gen-key       --out-dir D
hash_digest_tool gen-csr       --out-dir D --domain example.com
hash_digest_tool verify-csr    --csr D/server.csr
hash_digest_tool predict-cname --der D/server.der --domain example.com
hash_digest_tool pki-all       --out-dir D --domain example.com
hash_digest_tool taskd-selftest

Exit codes: 0 ok, 1 usage/unknown command, 2 I/O, 3 malformed data, 4 crypto/verify failure, 5 internal
)";
}

int cmdGenKey(const Args& a) {
    return taskD::cmdGenKey(a.get("out-dir", "."));
}

int cmdGenCsr(const Args& a) {
    return taskD::cmdGenCsr(a.get("out-dir", "."), a.need("domain"));
}

int cmdVerifyCsr(const Args& a) {
    return taskD::cmdVerify(a.need("csr"));
}

int cmdPredictCname(const Args& a) {
    return taskD::cmdPredictCname(a.need("der"), a.need("domain"));
}

int cmdPkiAll(const Args& a) {
    return taskD::cmdAll(a.get("out-dir", "."), a.need("domain"));
}

// Real MD5 collision, driven by HashClash: generate, then prove it in-process (not just
// trust fastcoll's exit code) by hashing both files with OpenSSL via hasher::digest.
int cmdMd5Collide(const Args& a) {
    const string outDir = a.get("out-dir", ".");
    const string tool   = a.has("tool") ? a.get("tool") : defaultFastcollTool();
    const string prefix = a.get("prefix", "");
    const string out1   = outDir + "/col1.bin";
    const string out2   = outDir + "/col2.bin";

    cout << "Running HashClash fastcoll (" << tool << ") -> " << out1 << ", " << out2 << "\n";

    Bytes m1, m2, s1, s2;
    const int rc = runMd5Collide(tool, prefix, out1, out2, m1, m2, s1, s2);

    if (rc == ST_INTERNAL) {
        cerr << "ERROR: could not run '" << tool << "' (is HashClash built? pass "
                "--tool /path/to/md5_fastcoll or set NT_HASHCLASH_FASTCOLL)\n";
        return ST_INTERNAL;
    }
    if (rc == ST_IO) {
        cerr << "ERROR: fastcoll did not leave two readable files at " << out1 << " / " << out2 << "\n";
        return ST_IO;
    }

    cout << "col1.bin  MD5=" << toHex(m1) << "  SHA256=" << toHex(s1) << "\n";
    cout << "col2.bin  MD5=" << toHex(m2) << "  SHA256=" << toHex(s2) << "\n";

    if (rc == ST_CRYPTO) {
        cerr << "ERROR: this is not a genuine MD5-only collision (MD5 equal: "
                << (m1 == m2 ? "yes" : "no") << ", SHA-256 equal: " << (s1 == s2 ? "yes" : "no") << ")\n";
        return ST_CRYPTO;
    }

    cout << "MD5 collision confirmed: col1.bin and col2.bin share one MD5 digest but have "
            "different SHA-256 digests -- MD5 is broken as a collision-resistant hash.\n";

    if (a.has("twins"))
        return taskC::cmdTwins(out1, out2, outDir);

    return ST_OK;
}


int main(int argc, char** argv) {
    try {
        if (argc >= 2) {
            const string first = argv[1];

            if (first == "help" || first == "--help") {
                usage();
                return ST_OK;
            }

            // ---------- Task D (PKI) + md5-collide: parsed with --key [value] ----------
            static const set<string> EXTRA = {"gen-key",   "gen-csr",       "verify-csr",
                                               "predict-cname", "pki-all",  "taskd-selftest",
                                               "md5-collide"};
            if (EXTRA.count(first)) {
                if (first == "taskd-selftest")
                    return taskD::runSelfTest();
                const Args a = parseArgs(argc, argv);
                if (first == "gen-key") return cmdGenKey(a);
                if (first == "gen-csr") return cmdGenCsr(a);
                if (first == "verify-csr") return cmdVerifyCsr(a);
                if (first == "predict-cname") return cmdPredictCname(a);
                if (first == "md5-collide") return cmdMd5Collide(a);
                return cmdPkiAll(a);   // pki-all
            }

            // ---------- Task C: attacks on hash constructions ----------
            const int rc = taskC::run(argc, argv);
            if (rc != -1)
                return rc;
        }

        return taskA::run(argc, argv);
    } catch (const exception& e) {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";   // fail closed
        return ST_USAGE;
    }
}

#endif 