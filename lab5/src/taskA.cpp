#include "taskA.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>

// =============================================================================
// DLL - C API
// =============================================================================
#if defined(NT_BUILD_DLL)

static int finishC(bool ok, const Bytes& r, unsigned char* out, size_t* outlen)
{
    if (!ok || r.empty()) return 0;
    memcpy(out, r.data(), r.size());
    *outlen = r.size();
    return 1;
}

NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len, unsigned char* out, size_t* outlen)
{
    try
    {
        if (!alg || !out || !outlen || (!msg && len)) 
            return 0;
        Bytes r;
        bool ok = digest(alg, msg, len, *outlen, r);         
        return finishC(ok, r, out, outlen);
    }
    catch (...) { return 0; }
}

NT_API int nt_digest_file(const char* alg, const char* path, unsigned char* out, size_t* outlen)
{
    try
    {
        if (!alg || !path || !out || !outlen) 
            return 0;
        Bytes r;
        bool ok = digestFile(alg, path, *outlen, r);
        return finishC(ok, r, out, outlen);
    }
    catch (...) { return 0; }
}

NT_API const char* nt_openssl_version(void) { return OpenSSL_version(OPENSSL_VERSION); }

#endif 

// =============================================================================
// EXE - CLI 
// =============================================================================
#if defined(NT_BUILD_EXE)

#include <chrono>
#include <cmath>
#include <cstdio>
#include <map>
#include <regex>

using namespace taskA;

enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_CRYPTO = 4, ST_INTERNAL = 5 };

// ---------- shared by menu and CLI ----------
static int cmdBench(const string& alg, size_t xofLen, size_t runs)
{
    using clk = chrono::steady_clock;
    Bytes buf(64u << 20, 0xA5), out;
    if (!digest(alg, buf.data(), buf.size(), xofLen, out)) return ST_USAGE;     // warm-up + check
    vector<double> thr;
    for (size_t r = 0; r < runs; ++r)
    {
        auto t0 = clk::now();
        if (!digest(alg, buf.data(), buf.size(), xofLen, out)) return ST_INTERNAL;
        thr.push_back(64.0 / chrono::duration<double>(clk::now() - t0).count());
    }
    double m = 0;
    for (double x : thr) m += x;
    m /= static_cast<double>(thr.size());
    double ss = 0;
    for (double x : thr) ss += (x - m) * (x - m);
    double sd = thr.size() > 1 ? sqrt(ss / static_cast<double>(thr.size() - 1)) : 0;
    sort(thr.begin(), thr.end());
    size_t n = thr.size();
    double med = n % 2 ? thr[n / 2] : (thr[n / 2 - 1] + thr[n / 2]) / 2;
    printf("%-11s %8.1f MB/s (mean)  median %.1f  sd %.1f  runs %zu  ", alg.c_str(), m, med, sd, runs);
    cout << toHex(out) << "\n";
    return ST_OK;
}

// A.4: flip one input bit, count the flipped output bits
static int cmdAvalanche(const string& alg, size_t xofLen, const string& text)
{
    if (text.empty()) { cerr << "ERROR: avalanche needs a non-empty message\n"; return ST_USAGE; }
    string a = text, b = text;
    b[0] = static_cast<char>(b[0] ^ 0x01);
    Bytes h1, h2;
    if (!digest(alg, reinterpret_cast<const unsigned char*>(a.data()), a.size(), xofLen, h1) ||
        !digest(alg, reinterpret_cast<const unsigned char*>(b.data()), b.size(), xofLen, h2))
        return ST_USAGE;
    size_t diff = 0;
    for (size_t i = 0; i < h1.size(); ++i)
        for (unsigned x = h1[i] ^ h2[i]; x; x &= x - 1) ++diff;
    cout << alg << "(m)  = " << toHex(h1) << "\n"
         << alg << "(m') = " << toHex(h2) << "   (1 input bit flipped)\n"
         << "output bits changed: " << diff << " / " << h1.size() * 8 << "  (expected about "
         << h1.size() * 4 << ")\n";
    return ST_OK;
}

// JSON vectors: {"name","alg","msg","repeat"(opt),"digest"}
static int cmdKat(const string& path)
{
    ifstream f(path);
    if (!f) { cerr << "ERROR: cannot open " << path << "\n"; return ST_IO; }
    stringstream ss;
    ss << f.rdbuf();
    const string txt = ss.str();

    const regex kv("\"(\\w+)\"\\s*:\\s*\"([^\"]*)\"");
    int pass = 0, fail = 0;
    size_t pos = 0;
    while ((pos = txt.find('{', pos)) != string::npos)
    {
        size_t end = txt.find('}', pos);
        if (end == string::npos) { cerr << "ERROR: malformed JSON\n"; return ST_USAGE; }
        string obj = txt.substr(pos, end - pos);
        pos = end + 1;
        map<string, string> v;
        for (sregex_iterator it(obj.begin(), obj.end(), kv), e; it != e; ++it) v[(*it)[1]] = (*it)[2];

        bool ok = false;
        try
        {
            const string alg = v.at("alg"), want = v.at("digest");
            const size_t rep = v.count("repeat") ? stoul(v["repeat"]) : 1;
            string msg;
            for (size_t i = 0; i < rep; ++i) msg += v.count("msg") ? v["msg"] : "";
            Bytes out;
            ok = digest(alg, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), want.size() / 2, out) &&
                 toHex(out) == want;
        }
        catch (const exception&) { ok = false; }
        cout << (ok ? "[PASS] " : "[FAIL] ") << (v.count("name") ? v["name"] : "(unnamed)") << "\n";
        (ok ? pass : fail)++;
    }
    cout << "---- KAT summary: " << pass << " passed, " << fail << " failed, " << pass + fail << " total\n";
    return (fail || pass == 0) ? ST_CRYPTO : ST_OK;
}

// ---------- interactive menu (core logic of the original taskA.cpp) ----------
static string readLine(const string& prompt)
{
    cout << prompt;
    string line;
    if (!getline(cin, line)) exit(0);
    cout << endl;
    return line;
}

static int readNumber(const string& prompt, int low, int high)
{
    while (true)
    {
        istringstream ss(readLine(prompt));
        int n;
        if (ss >> n && (ss >> ws).eof() && n >= low && n <= high) return n;
        cout << "Nhap so tu " << low << " den " << high << "!\n";
    }
}

// pick an algorithm; xofLen is asked only for SHAKE
static bool chooseAlg(string& alg, size_t& xofLen)
{
    static const vector<string> algs = listAlgs();            // only once
    int count = static_cast<int>(algs.size());
    if (count == 0) { cout << "No algorithm found!\n"; return false; }
    for (int i = 0; i < count; i++) cout << i + 1 << ". " << algs[static_cast<size_t>(i)] << "\n";
    alg = algs[static_cast<size_t>(readNumber("Algorithm: ", 1, count) - 1)];
    xofLen = isXof(alg) ? static_cast<size_t>(readNumber("Output length (bytes): ", 1, 1024)) : 0;
    return true;
}

static void doHash(istream& in)
{
    string alg;
    size_t xofLen;
    if (!chooseAlg(alg, xofLen)) return;
    Bytes out;
    if (!digestStream(alg, in, xofLen, out)) cout << "Hashing failed!\n";
    else cout << alg << ": " << toHex(out) << "\n";
}

static void Opt1Menu()
{
    int type = readNumber("\n1. Text\n2. Hex\nInput type: ", 1, 2);
    string message = readLine("Message: ");
    if (type == 2)
    {
        Bytes b;
        if (!hexToBytes(message, b)) { cout << "Invalid hex!\n"; return; }
        message.assign(b.begin(), b.end());
    }
    istringstream in(message);
    doHash(in);
}

static void Opt2Menu()
{
    ifstream file(readLine("File path: "), ios::binary);
    if (!file) { cout << "Cannot open file!\n"; return; }
    doHash(file);
}

static void Opt3Menu()
{
    string alg;
    size_t xofLen;
    if (chooseAlg(alg, xofLen)) cmdBench(alg, xofLen ? xofLen : 32, 5);
}

static void Opt4Menu()
{
    string alg;
    size_t xofLen;
    if (!chooseAlg(alg, xofLen)) return;
    cmdAvalanche(alg, xofLen ? xofLen : 32, readLine("Message: "));
}

static void showMenu()
{
    cout << "\n================= SHA2, SHA3 ===================\n"
         << "1. Hashing message (text | hex) \n"
         << "2. Hashing file \n"
         << "3. Benchmark (64 MiB) \n"
         << "4. Avalanche (flip 1 input bit) \n"
         << "0. Exit \n"
         << "=================================================\n";
}

static int runMenu()
{
    while (true)
    {
        showMenu();
        switch (readNumber("Mode: ", 0, 4))
        {
            case 1: Opt1Menu(); break;
            case 2: Opt2Menu(); break;
            case 3: Opt3Menu(); break;
            case 4: Opt4Menu(); break;
            case 0: return ST_OK;
        }
    }
}

// ---------- command line ----------
static int usage()
{
    cerr << "usage: hashcli                      (interactive menu)\n"
            "       hashcli ALG (-s TEXT | -f FILE | --bench | --avalanche) [-l OUTLEN] [--runs N]\n"
            "       hashcli --kat vectors.json | --version\n"
            "ALG: SHA224 SHA256 SHA384 SHA512 SHA512-256 SHA3-224 SHA3-256 SHA3-384 SHA3-512\n"
            "     SHAKE128 SHAKE256 (-l = output bytes, default 32)   legacy: MD5 SHA1\n"
            "exit: 0 ok, 1 usage/unknown algorithm, 2 I/O, 4 KAT failure, 5 internal\n";
    return ST_USAGE;
}

static bool toSize(const char* s, size_t& v)
{
    char* e = nullptr;
    if (!s || !*s || s[0] == '-') return false;
    unsigned long long x = strtoull(s, &e, 10);
    if (*e) return false;
    v = static_cast<size_t>(x);
    return true;
}

static int cli(int argc, char** argv)
{
    const string first = argv[1];
    if (first == "--version") { cout << opensslVersion() << "\n"; return ST_OK; }
    if (first == "--kat") return argc == 3 ? cmdKat(argv[2]) : usage();
    if (first.rfind("-", 0) == 0) return usage();

    const string alg = first;
    string mode, text, file;
    size_t xofLen = 32, runs = 5;
    for (int i = 2; i < argc; ++i)
    {
        const string a = argv[i];
        if ((a == "-s" || a == "-f" || a == "-l" || a == "--runs") && i + 1 < argc)
        {
            const char* v = argv[++i];
            if (a == "-s") { mode = "s"; text = v; }
            else if (a == "-f") { mode = "f"; file = v; }
            else if (a == "-l") { if (!toSize(v, xofLen) || xofLen == 0 || xofLen > MAX_XOF) return usage(); }
            else if (!toSize(v, runs) || runs == 0 || runs > 1000) return usage();
        }
        else if (a == "--bench" || a == "--avalanche") mode = a.substr(2);
        else return usage();
    }
    if (mode.empty()) return usage();
    if (isLegacy(alg)) cerr << "WARNING: " << alg << " is broken; use it only for the Task C attacks\n";

    if (mode == "bench") return cmdBench(alg, xofLen, runs);
    if (mode == "avalanche") return cmdAvalanche(alg, xofLen, text.empty() ? "abc" : text);

    Bytes out;
    if (mode == "f")
    {
        ifstream probe(file, ios::binary);
        if (!probe) { cerr << "ERROR: cannot open " << file << "\n"; return ST_IO; }
        if (!digestStream(alg, probe, xofLen, out)) { cerr << "error: unknown algorithm or I/O failure\n"; return ST_USAGE; }
    }
    else if (!digest(alg, reinterpret_cast<const unsigned char*>(text.data()), text.size(), xofLen, out))
    {
        cerr << "error: unknown algorithm or I/O failure\n";
        return ST_USAGE;
    }
    cout << toHex(out) << "\n";
    return ST_OK;
}

int main(int argc, char** argv)
{
    try { return argc > 1 ? cli(argc, argv) : runMenu(); }
    catch (const exception& e)
    {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";      // fail closed
        return ST_USAGE;
    }
}

#endif 