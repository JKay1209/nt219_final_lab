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
    ALG = rsa-2048|rsa-3072|rsa-4096|P-256|P-384|secp256k1|X25519|Ed25519|Ed448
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