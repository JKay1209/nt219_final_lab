#include "hasher.hpp"
#include "taskA.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>

using namespace std;
using namespace hasher;

// pick an algorithm from the allowed list; xofLen asked only for SHAKE
bool chooseAlg(string& alg, size_t& xofLen) {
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


// ================= Commands =================
int taskA::cmdHash(const string& alg, bool file, const string& input, size_t xofLen) {
    const int fl = algFlags(alg);
    if (!(fl & ALG_OK)) { 
        cerr << "error: unknown algorithm: " << alg << endl; 
        return ST_USAGE; 
    }
    if (fl & ALG_LEGACY) 
        cerr << "WARNING: " << alg << " is broken; use it only for the Task C attacks\n";
    
    Bytes out;
    if (file) {
        if (!ifstream(input, ios::binary)) { 
            cerr << "ERROR: cannot open " << input << endl; 
            return ST_IO; 
        }
        if (!digestFile(alg, input, xofLen, out)) { 
                cerr << "error: hashing failed\n"; 
                return ST_INTERNAL; 
        }
    } 
    else if (!digest(alg, reinterpret_cast<const unsigned char*>(input.data()), input.size(), xofLen, out)) {
        cerr << "error: hashing failed\n";
        return ST_INTERNAL;
    }
    cout << toHex(out) << endl;
    return ST_OK;
}

int taskA::cmdBench(const string& alg, size_t xofLen, size_t runs) {
    using clk = chrono::steady_clock;
    if (!(algFlags(alg) & ALG_OK)) { 
        cerr << "error: unknown algorithm: " << alg << endl; 
        return ST_USAGE; 
    }
    Bytes buf(64u << 20, 0xA5), out;
    if (!digest(alg, buf.data(), buf.size(), xofLen, out)) 
        return ST_INTERNAL;      

    vector<double> thr;
    for (size_t r = 0; r < runs; ++r) {
        auto t0 = clk::now();
        if (!digest(alg, buf.data(), buf.size(), xofLen, out)) 
            return ST_INTERNAL;
        thr.push_back(64.0 / chrono::duration<double>(clk::now() - t0).count());
    }

    const Stats s = stats(thr);
    printf("%-11s %8.1f MB/s (mean)  median %.1f  sd %.1f  ci95 %.1f  runs %zu  ",
           alg.c_str(), s.mean, s.median, s.sd, s.ci95, runs);
    cout << toHex(out) << endl;
    return ST_OK;
}

// A.4: flip one input bit, count the flipped output bits
int taskA::cmdAvalanche(const string& alg, size_t xofLen, const string& text) {
    if (text.empty()) { 
        cerr << "ERROR: avalanche needs a non-empty message\n"; 
        return ST_USAGE;
    }
    string a = text, b = text;
    b[0] = static_cast<char>(b[0] ^ 0x01);
    Bytes h1, h2;
    if (!digest(alg, reinterpret_cast<const unsigned char*>(a.data()), a.size(), xofLen, h1) ||
        !digest(alg, reinterpret_cast<const unsigned char*>(b.data()), b.size(), xofLen, h2)) {
        cerr << "error: unknown algorithm or hashing failed\n";
        return ST_USAGE;
    }
    size_t diff = 0;
    for (size_t i = 0; i < h1.size(); ++i)
        for (unsigned x = h1[i] ^ h2[i]; x; x &= x - 1) 
            ++diff;
    cout << alg << "(m)  = " << toHex(h1) << endl
         << alg << "(m') = " << toHex(h2) << "   (1 input bit flipped)\n"
         << "output bits changed: " << diff << " / " << h1.size() * 8 << "  (expected about "
         << h1.size() * 4 << ")\n";
    return ST_OK;
}

// vectors: {"name","alg","msg","repeat"(optional),"digest"}
int taskA::cmdKat(const string& path) {
    ifstream f(path);
    if (!f) { 
        cerr << "ERROR: cannot open " << path << endl; 
        return ST_IO; 
    }
    stringstream ss;
    ss << f.rdbuf();
    const string txt = ss.str();

    const regex kv("\"(\\w+)\"\\s*:\\s*\"([^\"]*)\"");
    int pass = 0, fail = 0;
    size_t pos = 0;
    while ((pos = txt.find('{', pos)) != string::npos) {
        size_t end = txt.find('}', pos);
        if (end == string::npos) { 
            cerr << "ERROR: malformed JSON\n"; 
            return ST_FORMAT; 
        }
        string obj = txt.substr(pos, end - pos);
        pos = end + 1;
        map<string, string> v;
        for (sregex_iterator it(obj.begin(), obj.end(), kv), e; it != e; ++it) 
            v[(*it)[1]] = (*it)[2];

        bool ok = false;
        try {
            const string alg = v.at("alg"), want = v.at("digest");
            const size_t rep = v.count("repeat") ? stoul(v["repeat"]) : 1;
            string msg;
            for (size_t i = 0; i < rep; ++i) msg += v.count("msg") ? v["msg"] : "";
            Bytes out;
            ok = digest(alg, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), want.size() / 2, out) &&
                 toHex(out) == want;
        } 
        catch (const exception&) { ok = false; }
        printTest(v.count("name") ? v["name"] : "(unnamed)", ok);
        (ok ? pass : fail)++;
    }
    cout << "---- KAT summary: " << pass << " passed, " << fail << " failed, " << pass + fail << " total\n";
    return (fail || pass == 0) ? ST_CRYPTO : ST_OK;
}

// ================= Interactive menu =================
static void opt1() {                                              // message (text | hex)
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
    if (!digest(alg, data.data(), data.size(), xofLen, out)) 
        cout << "Hashing failed!\n";
    else 
        cout << alg << ": " << toHex(out) << endl;
}

static void opt2() {                                              
    string path = readLine("File path: ");
    if (!ifstream(path, ios::binary)) { 
        cout << "Cannot open file!\n"; 
        return; 
    }
    string alg;
    size_t xofLen;
    if (!chooseAlg(alg, xofLen)) 
        return;
    Bytes out;
    if (!digestFile(alg, path, xofLen, out)) 
        cout << "Hashing failed!\n";
    else 
        cout << alg << ": " << toHex(out) << endl;
}

static void opt3() {
    string alg;
    size_t xofLen;
    if (chooseAlg(alg, xofLen)) 
        taskA::cmdBench(alg, xofLen ? xofLen : 32, 5);
}

static void opt4() {
    string alg;
    size_t xofLen;
    if (chooseAlg(alg, xofLen)) 
        taskA::cmdAvalanche(alg, xofLen ? xofLen : 32, readLine("Message: "));
}

void taskA::showMenu() {
    cout << "\n================= SHA2, SHA3 ===================\n"
         << "1. Hashing message (text | hex) \n"
         << "2. Hashing file \n"
         << "3. Benchmark (64 MiB) \n"
         << "4. Avalanche (flip 1 input bit) \n"
         << "0. Exit \n"
         << "=================================================\n";
}

int taskA::runMenu() {
    cout << opensslVersion() << endl;
    while (true) {
        showMenu();
        switch (readNumber("Mode: ", 0, 4)) {
            case 1: opt1(); break;
            case 2: opt2(); break;
            case 3: opt3(); break;
            case 4: opt4(); break;
            case 0: return ST_OK;
        }
    }
}

// ================= Command line =================
int taskA::usage() {
    cerr << "usage: hashcli                      (interactive menu)\n"
            "       hashcli ALG (-s TEXT | -f FILE | --bench | --avalanche) [-l OUTLEN] [--runs N]\n"
            "       hashcli --kat vectors.json | --version\n"
            "ALG: SHA224 SHA256 SHA384 SHA512 SHA512-256 SHA3-224 SHA3-256 SHA3-384 SHA3-512\n"
            "     SHAKE128 SHAKE256 (-l = output bytes, default 32)   legacy: MD5 SHA1\n"
            "Task C: birthday yuval sha256-selftest le-attack twins show pair-check (hashcli with no args lists them)\n"
            "exit: 0 ok, 1 usage/unknown algorithm, 2 I/O, 3 malformed, 4 KAT failure, 5 internal\n";
    return ST_USAGE;
}

int taskA::run(int argc, char** argv) {
    try {
        if (argc < 2) 
            return runMenu();
        const string first = argv[1];
        if (first == "--version") { 
            cout << opensslVersion() << endl; 
            return ST_OK; 
        }
        if (first == "--kat") 
            return argc == 3 ? cmdKat(argv[2]) : usage();
        if (first.rfind("-", 0) == 0) 
            return usage();

        const string alg = first;
        string mode, text, file;
        size_t xofLen = 32, runs = 5;
        for (int i = 2; i < argc; ++i) {
            const string a = argv[i];
            if ((a == "-s" || a == "-f" || a == "-l" || a == "--runs") && i + 1 < argc) {
                const char* v = argv[++i];
                if (a == "-s") { mode = "s"; text = v; }
                else if (a == "-f") { mode = "f"; file = v; }
                else if (a == "-l") { if (!toSize(v, xofLen) || xofLen == 0 || xofLen > MAX_XOF) return usage(); }
                else if (!toSize(v, runs) || runs == 0 || runs > 1000) return usage();
            } else if (a == "--bench" || a == "--avalanche") mode = a.substr(2);
            else return usage();
        }
        if (mode.empty()) return usage();

        if (mode == "bench") return cmdBench(alg, xofLen, runs);
        if (mode == "avalanche") return cmdAvalanche(alg, xofLen, text.empty() ? "abc" : text);
        return cmdHash(alg, mode == "f", mode == "f" ? file : text, xofLen);
    } catch (const exception& e) {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";      // fail closed
        return ST_USAGE;
    }
}