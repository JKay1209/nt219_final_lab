#include "hash_digest_tool.hpp"
#include "taskD.hpp"

#include <iostream>

using namespace std;

static const taskD::Output console{cout, cerr, stderr};

// ============================================================================
// DLL - C API
// ============================================================================
#if defined(NT_BUILD_DLL)
#include "taskB.hpp"

// Task B
NT_API int nt_list_algs(char* buf, size_t cap, size_t* need) {
    try { return taskB::listAlgs(buf, cap, need); }
    catch (...) { return 0; }
}

NT_API int nt_alg_flags(const char* alg) {
    try { return taskB::algFlags(alg); }
    catch (...) { return 0; }
}

NT_API nt_ctx* nt_ctx_new(const char* alg, size_t xofLen) {
    try { return taskB::newContext(alg, xofLen); }
    catch (...) { return nullptr; }
}

NT_API int nt_ctx_update(nt_ctx* ctx, const unsigned char* data, size_t len) {
    try { return taskB::update(ctx, data, len); }
    catch (...) { return 0; }
}

NT_API int nt_ctx_final(nt_ctx* ctx, unsigned char* out, size_t* outlen) {
    try { return taskB::final(ctx, out, outlen); }
    catch (...) { return 0; }
}

NT_API nt_ctx* nt_ctx_copy(const nt_ctx* ctx) {
    try { return taskB::copy(ctx); }
    catch (...) { return nullptr; }
}

NT_API size_t nt_ctx_size(const nt_ctx* ctx) {
    try { return taskB::size(ctx); }
    catch (...) { return 0; }
}

NT_API void nt_ctx_free(nt_ctx* ctx) {
    taskB::freeContext(ctx);
}

// Task D
NT_API int nt_pki_gen_key(const char* outDir) {
    return nt_pki_gen_key_ex(outDir, "ecdsa384");
}

NT_API int nt_pki_gen_key_ex(const char* outDir, const char* algorithm) {
    if (!outDir || !algorithm) return ST_USAGE;
    try { return taskD::generateKey(outDir, console, algorithm); }
    catch (...) { return ST_INTERNAL; }
}

NT_API int nt_pki_gen_csr(const char* outDir, const char* domain) {
    return nt_pki_gen_csr_ex(outDir, domain, "ecdsa384");
}

NT_API int nt_pki_gen_csr_ex(const char* outDir, const char* domain, const char* algorithm) {
    if (!outDir || !domain || !algorithm) return ST_USAGE;
    try { return taskD::generateCsr(outDir, domain, console, algorithm); }
    catch (...) { return ST_INTERNAL; }
}

NT_API int nt_pki_verify_csr(const char* csrPemPath) {
    if (!csrPemPath) return ST_USAGE;
    try { return taskD::verifyRequest(csrPemPath, console); }
    catch (...) { return ST_INTERNAL; }
}

#endif

// ============================================================================
// EXE - CLI
// ============================================================================
#if defined(NT_BUILD_EXE)
#include "hasher.hpp"
#include "taskA.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

using namespace hasher;

// ================= Arguments =================
bool Args::has(const string& key) const {
    return kv.count(key) > 0;
}

string Args::get(const string& key, const string& fallback) const {
    auto it = kv.find(key);
    return it == kv.end() ? fallback : it->second;
}

string Args::need(const string& key) const {
    if (!has(key)) throw runtime_error("missing --" + key);
    return kv.at(key);
}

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
        const bool allowed =
            (a.cmd == "bench" && (k == "quick" || k == "runs" || k == "out")) ||
            (k == "key-alg" && (a.cmd == "gen-key" || a.cmd == "gen-csr")) ||
            (k == "out-dir" && (a.cmd == "gen-key" || a.cmd == "gen-csr" || a.cmd == "pki-all")) ||
            (k == "domain" && (a.cmd == "gen-csr" || a.cmd == "predict-cname" || a.cmd == "pki-all")) ||
            (a.cmd == "verify-csr" && k == "csr") || (a.cmd == "predict-cname" && k == "der");
        if (!allowed) throw runtime_error("unexpected option: " + t);
        if (a.has(k)) throw runtime_error("duplicate argument: " + t);
        if (a.cmd == "bench" && k == "quick") {
            a.kv[k] = "1";
            continue;
        }
        if (i + 1 >= argc || string(argv[i + 1]).rfind("--", 0) == 0 || !*argv[i + 1])
            throw runtime_error("missing value: " + t);
        a.kv[k] = argv[++i];
    }
    return a;
}

void usage() {
    cerr <<
R"(hash_digest_tool - SHA-2 / SHA-3 / SHAKE hashing, PKI (CSR + CNAME)

Task A (hashing)
hash_digest_tool                                      interactive menu
hash_digest_tool ALG (-s TEXT | -f FILE | --bench | --avalanche) [-l OUTLEN] [--runs N]
hash_digest_tool --algo ALG --in FILE [--stream] [--outlen N] [--out digest.bin]
hash_digest_tool --kat vectors.json
hash_digest_tool --version
ALG: SHA224 SHA256 SHA384 SHA512 SHA512-256 SHA3-224 SHA3-256 SHA3-384 SHA3-512
    SHAKE128 SHAKE256 (-l = output bytes, default 32)

Task D (PKI: key, CSR, predicted CNAME)
ALG: ecdsa384 (default), ecdsa256, rsa3072, rsa4096, ed448
hash_digest_tool gen-key       --out-dir D [--key-alg ALG]
hash_digest_tool gen-csr       --out-dir D --domain example.com [--key-alg ALG]
hash_digest_tool verify-csr    --csr D/server.csr
hash_digest_tool predict-cname --der D/server.der --domain example.com
hash_digest_tool pki-all       --out-dir D --domain example.com
hash_digest_tool taskd-selftest

hash_digest_tool bench [--runs N] [--out F.csv] [--quick]

Exit codes: 0 ok, 1 usage/unknown command, 2 I/O, 3 malformed data, 4 crypto/verify failure, 5 internal
)";
}

// ================= Task A output =================
static int cmdHash(const string& alg, bool file, const string& input, size_t len, const string& output) {
    Bytes out;
    const int rc = taskA::hashInput(alg, file, input, len, output, out);
    if (rc == ST_OK) cout << toHex(out) << '\n';
    else if (rc == ST_IO && file && out.empty()) cerr << "Cannot hash file: " << input << '\n';
    return rc;
}

// A.4: flip one input bit, count the flipped output bits
static int cmdAvalanche(const string& alg, size_t xofLen, const string& text) {
    Bytes h1, h2;
    size_t diff;
    if (!taskA::avalanche(alg, xofLen, text, h1, h2, diff)) return ST_USAGE;
    cout << alg << "(m)  = " << toHex(h1) << endl
         << alg << "(m') = " << toHex(h2) << "   (1 input bit flipped)\n"
         << "output bits changed: " << diff << " / " << h1.size() * 8 << "  (expected about "
         << h1.size() * 4 << ")\n";
    return ST_OK;
}

static int cmdKat(const string& path) {
    size_t passed, failed;
    const int rc = taskA::runKat(path, passed, failed, printTest);
    if (rc == ST_IO) cerr << "ERROR: cannot open " << path << '\n';
    else if (rc == ST_FORMAT) cerr << "ERROR: malformed JSON\n";
    else cout << "---- KAT summary: " << passed << " passed, " << failed << " failed, "
              << passed + failed << " total\n";
    return rc;
}

static void printRow(const taskA::BenchRow& row) {
    printf("%-15s %-11s %-12llu %9.2f +- %-7.2f      %10.2f             %zu\n",
           row.operation.c_str(), row.algorithm.c_str(), static_cast<unsigned long long>(row.size),
           row.throughput.mean, row.throughput.ci95, row.latency.mean, row.runs);
    fflush(stdout);
}

static int cmdBench(const string& alg, size_t xofLen, size_t runs,
                    bool quick = false, const string& output = "") {
    // ALG --bench and the menu use one 64 MiB buffer.
    if (!alg.empty()) {
        Bytes out;
        Stats s;
        if (!taskA::benchmark(alg, xofLen, runs, s, out)) return ST_INTERNAL;
        printf("%-11s %8.1f MiB/s (mean)  median %.1f  sd %.1f  ci95 %.1f  runs %zu  ",
               alg.c_str(), s.mean, s.median, s.sd, s.ci95, runs);
        cout << toHex(out) << endl;
        return ST_OK;
    }

    // bench runs all file sizes and algorithms selected by the core.
    cout << "operation       algorithm   size         MB/s(mean +- CI95)      latency us/op (mean)      runs\n";
    string error;
    const int rc = taskA::fileBenchmark(runs, quick, output, error, printRow);
    if (!error.empty()) cerr << "ERROR: " << error << '\n';
    if (rc == ST_OK && !output.empty()) cout << "CSV -> " << output << '\n';
    return rc;
}

static string readLine(const string& prompt) {
    cout << prompt;
    string line;
    if (!getline(cin, line))
        exit(0);
    cout << endl;
    return line;
}

static int readNumber(const string& prompt, int low, int high) {
    while (true) {
        istringstream ss(readLine(prompt));
        int n;
        if (ss >> n && (ss >> ws).eof() && n >= low && n <= high)
            return n;
        cout << "Enter number between [" << low << ", " << high << "]!\n";
    }
}

// pick an algorithm from the allowed list; xofLen asked only for SHAKE
static bool chooseAlg(string& alg, size_t& xofLen) {
    static const vector<string> algs = listAlgs();            // only once
    int count = static_cast<int>(algs.size());
    if (count == 0) {
        cout << "No algorithm found!\n";
        return false;
    }
    for (int i = 0; i < count; i++)
        cout << i + 1 << ". " << algs[static_cast<size_t>(i)] << endl;

    alg = algs[static_cast<size_t>(readNumber("Algorithm: ", 1, count) - 1)];
    xofLen = isXof(alg) ? static_cast<size_t>(readNumber("Output length (bytes): ", 1, 1024)) : 0;
    return true;
}

// ================= Interactive menu =================
static void menuMessage() {
    int type = readNumber("\n1. Text\n2. Hex\nInput type: ", 1, 2);
    string message = readLine("Message: ");
    Bytes data(message.begin(), message.end());
    if (type == 2 && !hexToBytes(message, data)) {
        cout << "Invalid hex!\n";
        return;
    }
    string alg;
    size_t xofLen;
    if (!chooseAlg(alg, xofLen))
        return;
    Bytes out;
    if (!taskA::digest(alg, data.data(), data.size(), xofLen, out))
        cout << "Hashing failed!\n";
    else
        cout << alg << ": " << toHex(out) << endl;
}

static void menuFile() {
    const string path = readLine("File path: ");
    ifstream input(filesystem::u8path(path), ios::binary);
    if (!input) {
        cout << "Cannot open file!\n";
        return;
    }
    string alg;
    size_t xofLen;
    if (!chooseAlg(alg, xofLen))
        return;
    Bytes out;
    if (!taskA::digestStream(alg, input, xofLen, out))
        cout << "Hashing failed!\n";
    else
        cout << alg << ": " << toHex(out) << endl;
}

static void menuBenchmark() {
    string alg;
    size_t xofLen;
    if (chooseAlg(alg, xofLen))
        cmdBench(alg, xofLen ? xofLen : 32, 5);
}

static void menuAvalanche() {
    string alg;
    size_t xofLen;
    if (chooseAlg(alg, xofLen))
        cmdAvalanche(alg, xofLen ? xofLen : 32, readLine("Message: "));
}

static void showMenu() {
    cout << "\n================= SHA2, SHA3 ===================\n"
         << "1. Hashing message (text | hex) \n"
         << "2. Hashing file \n"
         << "3. Benchmark (64 MiB) \n"
         << "4. Avalanche (flip 1 input bit) \n"
         << "0. Exit \n"
         << "=================================================\n";
}

static int runMenu() {
    cout << opensslVersion() << endl;
    while (true) {
        showMenu();
        switch (readNumber("Mode: ", 0, 4)) {
            case 1: menuMessage(); break;
            case 2: menuFile(); break;
            case 3: menuBenchmark(); break;
            case 4: menuAvalanche(); break;
            case 0: return ST_OK;
        }
    }
}

// ================= Command line =================
static int runHash(int argc, char** argv) {
    const string first = argv[1];
    if (first == "--version" && argc == 2) {
        cout << opensslVersion() << '\n';
        return ST_OK;
    }
    if (first == "--kat" && argc == 3) return cmdKat(argv[2]);

    int i = first == "--algo" ? 2 : 1;
    if (i >= argc) return ST_USAGE;
    string alg = argv[i++];
    for (char& c : alg) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
    if (!isAllowed(alg) || isLegacy(alg)) {
        cerr << "Unknown algorithm: " << alg << '\n';
        return ST_USAGE;
    }

    const char *text = nullptr, *file = nullptr, *out = nullptr, *len = nullptr, *runs = nullptr;
    bool bench = false, avalanche = false, stream = false;
    for (; i < argc; ++i) {
        const string flag = argv[i];
        if (flag == "--bench" && !bench) bench = true;
        else if (flag == "--avalanche" && !avalanche) avalanche = true;
        else if (flag == "--stream" && !stream) stream = true;
        else if (++i >= argc || (flag != "-s" && string(argv[i]).rfind("--", 0) == 0))
            return ST_USAGE;
        else if (flag == "-s" && !text) text = argv[i];
        else if ((flag == "--in" || flag == "-f") && !file) file = argv[i];
        else if ((flag == "--outlen" || flag == "-l") && !len) len = argv[i];
        else if (flag == "--runs" && !runs) runs = argv[i];
        else if (flag == "--out" && !out) out = argv[i];
        else return ST_USAGE;
    }
    size_t n = 32, count = 5;
    if (len && (!isXof(alg) || !toSize(len, n) || !n || n > MAX_XOF)) return ST_USAGE;
    if (runs && (!bench || !toSize(runs, count) || !count || count > 1000)) return ST_USAGE;
    if ((stream && !file) || (file && !*file) || (out && !*out)) return ST_USAGE;
    if (bench && !avalanche && !file && !text && !out) return cmdBench(alg, n, count);
    if (avalanche && !bench && !file && !out) return cmdAvalanche(alg, n, text ? text : "abc");
    if (bench || avalanche || bool(file) == bool(text)) return ST_USAGE;
    return cmdHash(alg, file != nullptr, file ? file : text, n, out ? out : "");
}

static int runPki(const Args& a) {
    const string dir = a.get("out-dir", ".");
    const string algorithm = a.get("key-alg", "ecdsa384");
    if (a.cmd == "gen-key") return taskD::generateKey(dir, console, algorithm);
    if (a.cmd == "gen-csr") return taskD::generateCsr(dir, a.need("domain"), console, algorithm);
    if (a.cmd == "verify-csr") return taskD::verifyRequest(a.need("csr"), console);

    string name, value;
    int rc;
    if (a.cmd == "predict-cname")
        rc = taskD::getCname(a.need("der"), a.need("domain"), name, value, console);
    else
        rc = taskD::generateAll(dir, a.need("domain"), name, value, console);
    if (rc == ST_OK) {
        cout << "Name : " << name << "\n"
             << "Value: " << value << "\n"
             << "(ZeroSSL may insert one extra, order-specific label before sectigo.com)\n";
    }
    return rc;
}

int main(int argc, char** argv) {
    try {
        if (argc < 2) return runMenu();
        const string cmd = argv[1];
        if (cmd == "help" || cmd == "--help") {
            usage();
            return ST_OK;
        }
        if (cmd == "taskd-selftest") return taskD::runSelfTest();

        if (cmd == "bench" || cmd == "gen-key" || cmd == "gen-csr" ||
            cmd == "verify-csr" || cmd == "predict-cname" || cmd == "pki-all") {
            const Args a = parseArgs(argc, argv);
            if (cmd == "bench") {
                size_t runs;
                if (!toSize(a.get("runs", "30").c_str(), runs) || runs < 2 || runs > 1000) {
                    cerr << "ERROR: --runs must be 2..1000\n";
                    return ST_USAGE;
                }
                return cmdBench("", 0, runs, a.has("quick"), a.get("out"));
            }
            return runPki(a);
        }

        int rc = runHash(argc, argv);
        if (rc == ST_USAGE) cerr << "See hash_digest_tool --help for supported arguments.\n";
        return rc;
    } catch (const exception& e) {
        cerr << "ERROR: " << e.what() << '\n';
        return ST_USAGE;
    }
}

#endif
