#include <cstdlib>
#include <iostream>
#include <map>
#include <string>

#include "ecdsa.hpp"
#include "eddsa.hpp"
#include "sigfile.hpp"

using namespace std;

static int usage() {
    cerr << "lab03 sign --alg <name> --priv <key> --in <file> --out <sig> [--force]\n"
            "lab03 verify --pub <key> --in <file> --sig <sig> [--strict]\n"
            "lab03 ecdsa-demo --curve <P-256|P-384|secp256k1> | --emit-reused <dir>\n"
            "lab03 ecdsa-recover --pub <key> --m1 <f> --s1 <sig> --m2 <f> --s2 <sig> --out <key> [--force]\n"
            "lab03 keygen --alg <name> --out-dir <dir>\n"
            "lab03 ed25519-demo\n"
            "lab03 sig-bench [--seconds T]\n"
            "lab03 taske-test | taskf-test\n";
    return ST_USAGE;
}

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const string cmd = argv[1];
    map<string, string> kv;
    bool force = false, strict = false;
    for (int i = 2; i < argc; ++i) {
        const string a = argv[i];
        if (a == "--force") force = true;
        else if (a == "--strict") strict = true;
        else if (a.rfind("--", 0) == 0 && i + 1 < argc) kv[a.substr(2)] = argv[++i];
        else return usage();
    }
    if (cmd == "sign" && kv.count("alg") && kv.count("priv") && kv.count("in") && kv.count("out"))
        return sigfile::cmdSign(kv["alg"], kv["priv"], kv["in"], kv["out"], force);
    if (cmd == "verify" && kv.count("pub") && kv.count("in") && kv.count("sig"))
        return sigfile::cmdVerify(kv["pub"], kv["in"], kv["sig"], strict);
    if (cmd == "keygen" && kv.count("alg") && kv.count("out-dir")) {
        const string dir = kv["out-dir"];
        if (!force && (fileExists(dir + "/private.pem") || fileExists(dir + "/public.pem"))) {
            cerr << "ERROR: key files already exist (use --force)\n";
            return ST_IO;
        }
        Key k = generateKey(kv["alg"]);
        if (!k) return ST_USAGE;
        return saveKeyFiles(dir, G(k)) ? ST_OK : ST_IO;
    }
    if (cmd == "ecdsa-demo" && kv.count("emit-reused")) return ecdsa::cmdEmitReused(kv["emit-reused"]);
    if (cmd == "ecdsa-demo" && kv.count("curve")) return ecdsa::cmdEcdsaDemo(kv["curve"]);
    if (cmd == "ecdsa-recover" && kv.count("pub") && kv.count("m1") && kv.count("s1") && kv.count("m2") &&
        kv.count("s2") && kv.count("out")) {
        if (!force && fileExists(kv["out"])) {
            cerr << "ERROR: output already exists (use --force)\n";
            return ST_IO;
        }
        return ecdsa::cmdRecover(kv["pub"], kv["m1"], kv["s1"], kv["m2"], kv["s2"], kv["out"]);
    }
    if (cmd == "taske-test") return ecdsa::runSelfTest();
    if (cmd == "ed25519-demo") return eddsa::cmdEd25519Demo();
    if (cmd == "sig-bench") {
        double t = 1.0;
        if (kv.count("seconds")) {
            const char* s = kv["seconds"].c_str();
            char* end = nullptr;
            t = strtod(s, &end);
            if (end == s || *end != '\0') return usage();
        }
        return eddsa::cmdSigBench(t);
    }
    if (cmd == "taskf-test") return eddsa::runSelfTest();
    return usage();
}
