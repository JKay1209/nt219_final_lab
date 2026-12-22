#include "ec_tool.hpp"
#include "ec_keys.hpp"
#include "ec_math.hpp"
#include "ecdsa.hpp"
#include "ecies.hpp"
#include "eddsa.hpp"
#include "helpers.hpp"
#include "rsa_sig.hpp"
#include "sigfile.hpp"
#include "x25519_edu.hpp"

#include <openssl/err.h>

#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>


using namespace std;

// ============================================================================
// DLL - C API
// ============================================================================
#if defined(NT_BUILD_DLL)


    // never let a C++ exception cross the C boundary
template <class F>
int guard(F f) noexcept {
    try { return f(); }
    catch (...) { ERR_clear_error(); return ST_INTERNAL; }
}


NT_API int nt_ec_keygen(const char* alg, const char* outDir) {
    if (!alg || !outDir)
         return ST_USAGE;
    return guard([&] { return ec_keys::cmdKeygen(alg, outDir); });
}


NT_API int nt_ec_ecdh(const char* privPath, const char* pubPath, uint8_t** out, size_t* outLen) {
    if (out) *out = nullptr;
    if (outLen) *outLen = 0;
    if (!privPath || !pubPath || !out || !outLen)
        return ST_USAGE;
    return guard([&]() -> int {
        Bytes z;
        Wipe wz{z};
        string why;
        int rc = ecies::deriveShared(privPath, pubPath, z, why);
        if (rc != ST_OK) return rc;
        uint8_t* p = static_cast<uint8_t*>(OPENSSL_malloc(z.empty() ? 1 : z.size()));
        if (!p) return ST_INTERNAL;
        if (!z.empty()) memcpy(p, z.data(), z.size());
        *out = p;
        *outLen = z.size();
        return ST_OK;
    });
}

NT_API void nt_ec_free(uint8_t* p, size_t len) {
    OPENSSL_clear_free(p, len);
}

NT_API int nt_ec_sign(const char* alg, const char* privPath, const char* inPath, const char* outPath) {
    if (!alg || !privPath || !inPath || !outPath) 
        return ST_USAGE;
    return guard([&] { return sigfile::cmdSign(alg, privPath, inPath, outPath); });
}

NT_API int nt_ec_verify(const char* pubPath, const char* inPath, const char* sigPath) {
    if (!pubPath || !inPath || !sigPath)
        return ST_USAGE;
    return guard([&] { return sigfile::cmdVerify(pubPath, inPath, sigPath); });
}

NT_API int nt_ec_ecies_encrypt_file(const char* pubPath, const char* inPath, const char* outPath) {
    if (!pubPath || !inPath || !outPath) 
        return ST_USAGE;
    return guard([&] { return ecies::cmdEncrypt(pubPath, inPath, outPath); });
}

NT_API int nt_ec_ecies_decrypt_file(const char* privPath, const char* inPath, const char* outPath) {
    if (!privPath || !inPath || !outPath) return ST_USAGE;
    return guard([&] { return ecies::cmdDecrypt(privPath, inPath, outPath); });
}

#endif 

// ============================================================================
// EXE - CLI
// ============================================================================
#if defined(NT_BUILD_EXE)

struct Error : runtime_error {
    int code;
    explicit Error(const string& m, int c = ST_USAGE) : runtime_error(m), code(c) {}
};

// ================= Args =================
struct Args {
    string cmd;
    map<string, string> kv;
    set<string> flags;
    bool has(const string& k) const { return kv.count(k) > 0; }
    string get(const string& k, const string& d = "") const {
        auto it = kv.find(k);
        return it == kv.end() ? d : it->second;
    }
    string need(const string& k) const {
        if (!has(k)) throw Error("missing --" + k);
        return kv.at(k);
    }
    bool flag(const string& k) const { return flags.count(k) > 0; }
};

const set<string> BOOL_FLAGS = {"check", "hex", "help"};

Args parseArgs(int argc, char** argv) {
    Args a;
    int i = 1;
    if (i < argc && string(argv[i]).rfind("--", 0) != 0) a.cmd = argv[i++];
    for (; i < argc; ++i) {
        string t = argv[i];
        if (t.rfind("--", 0) != 0) throw Error("unexpected argument: " + t);
        string k = t.substr(2);
        if (BOOL_FLAGS.count(k)) { a.flags.insert(k); continue; }
        if (i + 1 >= argc) throw Error("option --" + k + " requires a value");
        a.kv[k] = argv[++i];
    }
    return a;
}


// ================= Benchmark =================
struct Stats { double mean, median, sd, ci95; };

static Stats stats(vector<double> x) {
    size_t n = x.size();
    double m = 0;
    for (double v : x) 
        m += v;
    m /= (double)n;
    double ss = 0;
    for (double v : x) 
        ss += (v - m) * (v - m);
    double sd = n > 1 ? sqrt(ss / (double)(n - 1)) : 0;
    sort(x.begin(), x.end());
    double med = n % 2 ? x[n / 2] : (x[n / 2 - 1] + x[n / 2]) / 2;
    double df = n > 1 ? (double)(n - 1) : 1;
    double t = 1.96 + 2.4 / df;              // xap xi t_{0.975, df}
    return {m, med, sd, t * sd / sqrt((double)n)};
}


void usage() {
    cout <<
R"(lab04 - Elliptic curves, key agreement and digital signatures

Task A (EC arithmetic, educational)
ec-add --curve C --P HEX --Q HEX
ec-dbl --curve C --P HEX
ec-mul --curve C --k DEC [--P HEX] [--check]
ec-validate --curve C --point HEX
ec-encode --curve C --point HEX --form compressed|uncompressed
ec-invalid-curve-demo
    C = P-256 | P-384 | secp256k1

Task B (EC keys)
keygen --alg ALG --out-dir D
    ALG = RSA-2048|RSA-3072|RSA-4096|P-256|P-384|secp256k1|X25519|Ed25519|Ed448
key-info --pub F
key-check --priv F --pub F
pub-import --curve C --point HEX --out F [--outform PEM|DER]

Task C (ECDH, X25519, ECIES)
ecdh --priv F --pub F --out F [--hex]
ecdh-selftest [--curve P-256|P-384|secp256k1]
x25519-selftest
ecies-encrypt --pub F --in F --out F
ecies-decrypt --priv F --in F --out F 

Task D (RSA signatures, L3SG container)
sign --alg NAME --priv F --in F --out F
verify --pub F --in F --sig F [--strict]
rsa-sig-demo
    NAME = rsa-pkcs1-sha256|rsa-pss-sha256|ecdsa-p256-sha256|ecdsa-p384-sha384|
            ecdsa-secp256k1-sha256|ed25519|ed448

Task E (ECDSA)
ecdsa-demo --curve C | --emit-reused DIR
ecdsa-recover --pub F --m1 F --s1 F --m2 F --s2 F --out F 

Task F (EdDSA, benchmark)
ed25519-demo
sig-bench [--seconds T]

Self-tests
taska-test | taskb-test | taskc-test | taskd-test | taske-test | taskf-test | all-tests
)";
}

// ================= Command handlers =================
int cmdMul(const Args& a) {
    return ec_math::cmdMul(a.need("curve"), a.need("k"), a.get("P"), a.flag("check"));
}

int cmdPubImport(const Args& a) {
    const string form = a.get("outform", "PEM");
    if (form != "PEM" && form != "DER") 
        throw Error("--outform must be PEM|DER");
    return ec_keys::cmdPubImport(a.need("curve"), a.need("point"), a.need("out"), form == "PEM");
}

int cmdKeygen(const Args& a) {
    return ec_keys::cmdKeygen(a.need("alg"), a.get("out-dir", "."));
}

int cmdEcdsaDemo(const Args& a) {
    if (a.has("emit-reused")) return ecdsa::cmdEmitReused(a.get("emit-reused"));
    return ecdsa::cmdEcdsaDemo(a.need("curve"));
}

int cmdSigBench(const Args& a) {
    double t = 1.0;
    if (a.has("seconds")) {
        const string s = a.get("seconds");
        char* end = nullptr;
        t = strtod(s.c_str(), &end);
        if (s.empty() || end == s.c_str() || *end != '\0') 
            throw Error("--seconds must be a number");
    }
    return eddsa::cmdSigBench(t);
}

static int cmdBench(const Args& a) {
    size_t runs = 30;
    if (a.has("runs")) {
        try { runs = static_cast<size_t>(stoul(a.get("runs"))); }
        catch (...) { throw Error("--runs must be a number"); }
    }
    if (runs < 2) 
        throw Error("--runs must be >= 2");
    const bool quick = a.flag("quick");

    const string keyDir = "lab4/keys";
    error_code ec;
    filesystem::create_directories(keyDir, ec);
    if (ec) 
        throw Error("cannot create key directory: " + keyDir, ST_IO);

    string tmp = (filesystem::temp_directory_path(ec) / "lab4_bench_tmp").string();
    filesystem::remove_all(tmp, ec);
    filesystem::create_directories(tmp, ec);
    if (ec) 
        throw Error("cannot create temp directory", ST_IO);
    struct DirGuard { string d; ~DirGuard() { error_code e; filesystem::remove_all(d, e); } } guard{tmp};

    using clk = chrono::steady_clock;
    string csv = "operation,alg_or_curve,size_bytes,runs,"
                 "lat_mean_us,lat_median_us,lat_sd_us,lat_ci95_us,"
                 "thr_mean_MBps,thr_median_MBps,thr_sd_MBps,thr_ci95_MBps\n";
    const Stats ZERO{0, 0, 0, 0};

    auto addRow = [&](const string& op, const string& alg, uint64_t size, size_t n,
                       const Stats& lat, const Stats& thr) {
        csv += op + "," + alg + "," + to_string(size) + "," + to_string(n) + "," +
               to_string(lat.mean) + "," + to_string(lat.median) + "," + to_string(lat.sd) + "," + to_string(lat.ci95) + "," +
               to_string(thr.mean) + "," + to_string(thr.median) + "," + to_string(thr.sd) + "," + to_string(thr.ci95) + "\n";
        printf("%-22s %-11s %-12llu %9.2f +- %-7.2f      %10.2f             %zu\n",
               op.c_str(), alg.c_str(), (unsigned long long)size, thr.mean, thr.ci95, lat.mean, n);
        fflush(stdout);
    };

    // ---------- 1. Sign / Verify, moi thuat toan (Task D, E, F) ----------
    vector<eddsa::SigSample> samples;
    const int rc = eddsa::cmdSigBench(quick ? 0.2 : 1.0, &samples);
    if (rc != ST_OK) 
        return rc;

    cout << "\noperation               alg/curve   size         MB/s(mean +- CI95)      latency us/op (mean)      runs\n";
    for (const auto& s : samples)
        addRow(s.op, s.key, 113, s.latUs.size(), stats(s.latUs), ZERO);

    // ---------- 2. ECIES encrypt/decrypt ----------
    for (const char* alg : {"P-256", "X25519"}) {
        Key key = generateKey(alg);
        if (!key) 
            throw Error(string("keygen failed for ") + alg, ST_INTERNAL);
        const string base = keyDir + "/ecies_" + alg;
        if (!saveKeyFiles(base, G(key), true)) 
            throw Error("cannot save ECIES key", ST_IO);
        const string pub = base + "/public.pem", 
                    priv = base + "/private.pem";

        vector<pair<string, uint64_t>> sizes = {{"1KiB", 1024ull}, {"1MiB", 1ull << 20},
                                                 {"10MiB", 10ull << 20}, {"100MiB", 100ull << 20}};
        if (quick) 
            sizes = {{"1KiB", 1024ull}, {"1MiB", 1ull << 20}};

        for (auto& [label, sz] : sizes) {
            size_t nRuns = runs;
            if (sz >= (10ull << 20)) 
                nRuns = quick ? 3 : min<size_t>(runs, 10);
            else if (quick) 
                nRuns = max<size_t>(3, runs / 5);

            const string inPath = tmp + "/pt_" + string(alg) + "_" + label + ".bin";
            if (!writeFile(inPath, randBytes(sz))) 
                throw Error("cannot write plaintext file", ST_IO);

            vector<double> encLat, decLat, encThr, decThr;
            for (size_t i = 0; i < nRuns; ++i) {
                const string pkg = tmp + "/pkg_" + string(alg) + "_" + label + ".bin";
                removeFile(pkg);
                auto t0 = clk::now();
                if (ecies::cmdEncrypt(pub, inPath, pkg, true) != ST_OK) 
                    throw Error("ECIES encrypt failed", ST_INTERNAL);
                double us = chrono::duration<double, micro>(clk::now() - t0).count();
                encLat.push_back(us);
                encThr.push_back((double)sz / us);

                const string out = tmp + "/out_" + string(alg) + "_" + label + ".bin";
                removeFile(out);
                t0 = clk::now();
                if (ecies::cmdDecrypt(priv, pkg, out, true) != ST_OK) 
                    throw Error("ECIES decrypt failed", ST_INTERNAL);
                us = chrono::duration<double, micro>(clk::now() - t0).count();
                decLat.push_back(us);
                decThr.push_back((double)sz / us);
            }
            addRow("ecies-encrypt-" + label, alg, sz, nRuns, stats(encLat), stats(encThr));
            addRow("ecies-decrypt-" + label, alg, sz, nRuns, stats(decLat), stats(decThr));
        }
    }

    if (a.has("out")) {
        if (!writeFile(a.get("out"), Bytes(csv.begin(), csv.end()))) throw Error("cannot write CSV", ST_IO);
        cout << "CSV -> " << a.get("out") << "\n";
    }
    return ST_OK;
}

int runAllTests() {
    struct T { const char* name; int (*fn)(); };
    const T tests[] = {{"Task A", ec_math::runSelfTest},   
                        {"Task B", ec_keys::runSelfTest},
                        {"Task C", ecies::runSelfTest},     
                        {"Task D", sigfile::runSelfTest},
                        {"Task E", ecdsa::runSelfTest},     
                        {"Task F", eddsa::runSelfTest}};
    int bad = 0;
    for (const T& t : tests) {
        cout << "\n================ " << t.name << " ================\n";
        if (t.fn() != ST_OK) { cout << ">>> " << t.name << " FAILED\n"; ++bad; }
    }
    cout << "\n" << (bad == 0 ? "ALL TASKS PASS\n" : "SOME TASKS FAILED\n");
    return bad == 0 ? ST_OK : ST_CRYPTO;
}

// ================= main =================
int main(int argc, char** argv) {
    try {
        Args a = parseArgs(argc, argv);
        if (a.flag("help") || a.cmd.empty() || a.cmd == "help") {
            usage();
            return (a.flag("help") || a.cmd == "help") ? 0 : ST_USAGE;
        }
        const string& c = a.cmd;

        // Task A
        if (c == "ec-add") return ec_math::cmdAdd(a.need("curve"), a.need("P"), a.need("Q"));
        if (c == "ec-dbl") return ec_math::cmdDbl(a.need("curve"), a.need("P"));
        if (c == "ec-mul") return cmdMul(a);
        if (c == "ec-validate") return ec_math::cmdValidate(a.need("curve"), a.need("point"));
        if (c == "ec-encode") return ec_math::cmdEncode(a.need("curve"), a.need("point"), a.need("form"));
        if (c == "ec-invalid-curve-demo") return ec_math::cmdInvalidCurveDemo();

        // Task B
        if (c == "keygen") return cmdKeygen(a);
        if (c == "key-info") return ec_keys::cmdKeyInfo(a.need("pub"));
        if (c == "key-check") return ec_keys::cmdKeyCheck(a.need("priv"), a.need("pub"));
        if (c == "pub-import") return cmdPubImport(a);

        // Task C
        if (c == "ecdh") return ecies::cmdDerive(a.need("priv"), a.need("pub"), a.need("out"), a.flag("hex"));
        if (c == "ecdh-selftest") return ecies::cmdEcdhSelfTest(a.get("curve", "P-256"));
        if (c == "x25519-selftest") return x25519_edu::runSelfTest();
        if (c == "ecies-encrypt") return ecies::cmdEncrypt(a.need("pub"), a.need("in"), a.need("out"));
        if (c == "ecies-decrypt") return ecies::cmdDecrypt(a.need("priv"), a.need("in"), a.need("out"));

        // Task D
        if (c == "sign") return sigfile::cmdSign(a.need("alg"), a.need("priv"), a.need("in"), a.need("out"));
        if (c == "verify") return sigfile::cmdVerify(a.need("pub"), a.need("in"), a.need("sig"), a.flag("strict"));
        if (c == "rsa-sig-demo") return rsa_sig::cmdRsaSigDemo();

        // Task E
        if (c == "ecdsa-demo") return cmdEcdsaDemo(a);
        if (c == "ecdsa-recover") 
            return ecdsa::cmdRecover(a.need("pub"), a.need("m1"), a.need("s1"), a.need("m2"), a.need("s2"), a.need("out"));;

        // Task F
        if (c == "ed25519-demo") return eddsa::cmdEd25519Demo();
        if (c == "sig-bench") return cmdSigBench(a);

        // Self-tests
        if (c == "taska-test") return ec_math::runSelfTest();
        if (c == "taskb-test") return ec_keys::runSelfTest();
        if (c == "taskc-test") return ecies::runSelfTest();
        if (c == "taskd-test") return sigfile::runSelfTest();
        if (c == "taske-test") return ecdsa::runSelfTest();
        if (c == "taskf-test") return eddsa::runSelfTest();
        if (c == "all-tests") return runAllTests();
        if (c == "bench") return cmdBench(a);

        throw Error("unknown subcommand: " + c);
    }
    catch (const Error& e) {
        cerr << "ERROR: " << e.what() << "\n";
        return e.code;
    }
    catch (const exception& e) {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";  
        return ST_USAGE;
    }
}

#endif  