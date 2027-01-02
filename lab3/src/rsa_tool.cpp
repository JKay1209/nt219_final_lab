#include "rsa_tool.hpp"
#include "helpers.hpp"
#include "taskA.hpp"
#include "taskB.hpp"
#include "taskC.hpp"
#include "taskD.hpp"
#include "taskE.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <chrono>
#include <cmath>

using namespace std;

// ============================================================================
// DLL - C API
// ============================================================================
#if defined(NT_BUILD_DLL)
template <class F>
int guard(F f) noexcept {
    try { return f(); }
    catch (...) { ERR_clear_error(); return ST_INTERNAL; }
}

int oaepBuffer(bool enc, const char* keyPath, const uint8_t* in, size_t inLen,
                uint8_t** out, size_t* outLen) {
    if (out) *out = nullptr;
    if (outLen) *outLen = 0;
    if (!keyPath || !out || !outLen || (!in && inLen)) return ST_USAGE;

    Key key = loadKey(keyPath, !enc);
    if (!key) return ST_FORMAT;
    const size_t k = taskD::modulusBytes(G(key));
    // OAEP-SHA256: mLen <= k - 2*32 - 2 ; ciphertext dung k byte
    if (enc ? inLen > k - 66 : inLen != k) return enc ? ST_USAGE : ST_CRYPTO;

    Bytes src, dst;
    Wipe w1{src}, w2{dst};
    if (inLen) src.assign(in, in + inLen);
    if (!taskD::oaep(enc, G(key), src, dst)) return ST_CRYPTO;

    uint8_t* p = static_cast<uint8_t*>(OPENSSL_malloc(dst.empty() ? 1 : dst.size()));
    if (!p) return ST_INTERNAL;
    if (!dst.empty()) memcpy(p, dst.data(), dst.size());
    *out = p;
    *outLen = dst.size();
    return ST_OK;
}

using FileOp = int (*)(const string&, const string&, const string&);

int fileOp(FileOp op, const char* key, const char* in, const char* out) {
    if (!key || !in || !out) return ST_USAGE;
    return guard([&] { return op(key, in, out); });
}

NT_API int nt_bn_op(const char* op, const char* a, const char* b, const char* m, char** out) {
    if (out) *out = nullptr;
    if (!op || !a || !b || !m || !out) 
        return ST_USAGE;
    return guard([&]() -> int {
        const string o = op;
        const bool needB = (o != "inv"), needM = (o != "gcd");
        if (o != "add" && o != "sub" && o != "mul" && o != "exp" && o != "inv" && o != "gcd")
            return ST_USAGE;
 
        Bn x = newBn(), y = newBn(), mod = newBn(), r = newBn();
        Ctx ctx = newCtx();
        if (!x || !y || !mod || !r || !ctx) 
            return ST_INTERNAL;
        if (!parseStr2Dec(a, x)) 
            return ST_USAGE;
        if (needB && !parseStr2Dec(b, y)) 
            return ST_USAGE;
        if (needM) {
            if (!parseStr2Dec(m, mod)) 
                return ST_USAGE;
            if (BN_is_zero(G(mod)) || (o == "inv" && BN_is_one(G(mod)))) 
                return ST_USAGE;
        }
 
        int ok = 0;
        if (o == "add")      ok = BN_mod_add(G(r), G(x), G(y), G(mod), G(ctx));
        else if (o == "sub") ok = BN_mod_sub(G(r), G(x), G(y), G(mod), G(ctx));
        else if (o == "mul") ok = BN_mod_mul(G(r), G(x), G(y), G(mod), G(ctx));
        else if (o == "exp") ok = BN_mod_exp(G(r), G(x), G(y), G(mod), G(ctx));
        else if (o == "gcd") ok = BN_gcd(G(r), G(x), G(y), G(ctx));
        else {                                              
            if (!BN_mod_inverse(G(r), G(x), G(mod), G(ctx))) { 
                ERR_clear_error(); 
                return ST_CRYPTO; 
            }
            ok = 1;
        }
        if (!ok) { 
            ERR_clear_error(); 
            return ST_INTERNAL; 
        }
 
        const string s = parseDec(G(r)) + "\n" + parseHex(G(r));
        char* p = static_cast<char*>(OPENSSL_malloc(s.size() + 1));
        if (!p) 
            return ST_INTERNAL;
        memcpy(p, s.c_str(), s.size() + 1);
        *out = p;
        return ST_OK;
    });
}
 
NT_API int nt_rand_bytes(uint8_t* out, size_t n) {
    if (!out || n == 0 || n > (1u << 20)) 
        return ST_USAGE;
    return guard([&]() -> int {
        Bytes b = randBytes(n);
        if (b.size() != n) 
            return ST_INTERNAL;
        memcpy(out, b.data(), n);
        OPENSSL_cleanse(b.data(), b.size());
        return ST_OK;
    });
}

NT_API int nt_rsa_keygen(int bits, const char* outDir) {
    if (!outDir || (bits != 3072 && bits != 4096)) 
        return ST_USAGE;
    return guard([&] { return taskD::genKeyFiles(bits, outDir) ? ST_OK : ST_INTERNAL; });
}

NT_API int nt_rsa_oaep_encrypt(const char* pubPath, const uint8_t* pt, size_t ptLen,
                               uint8_t** out, size_t* outLen) {
    return guard([&] { return oaepBuffer(true, pubPath, pt, ptLen, out, outLen); });
}

NT_API int nt_rsa_oaep_decrypt(const char* privPath, const uint8_t* ct, size_t ctLen,
                               uint8_t** out, size_t* outLen) {
    return guard([&] { return oaepBuffer(false, privPath, ct, ctLen, out, outLen); });
}

NT_API int nt_rsa_encrypt_file(const char* pubPath, const char* inPath, const char* outPath) {
    return fileOp(taskD::encryptFile, pubPath, inPath, outPath);
}

NT_API int nt_rsa_decrypt_file(const char* privPath, const char* inPath, const char* outPath) {
    return fileOp(taskD::decryptFile, privPath, inPath, outPath);
}

NT_API int nt_rsa_kem_encrypt_file(const char* pubPath, const char* inPath, const char* outPath) {
    return fileOp(taskE::kemEncrypt, pubPath, inPath, outPath);
}

NT_API int nt_rsa_kem_decrypt_file(const char* privPath, const char* inPath, const char* outPath) {
    return fileOp(taskE::kemDecrypt, privPath, inPath, outPath);
}

NT_API void nt_bn_free(char* p) {
    OPENSSL_free(p);
}

NT_API void nt_rsa_free(uint8_t* p, size_t len) {
    OPENSSL_clear_free(p, len);
}
#endif  

// ============================================================================
// EXE - CLI
// ============================================================================
#if defined(NT_BUILD_EXE)
const size_t MAX_OS2IP_BYTES = 1024;  

struct Error : runtime_error {
    int code;
    explicit Error(const string& m, int c = ST_USAGE) : runtime_error(m), code(c) {}
};

// ================= Args =================
struct Args {
    string cmd;
    vector<string> pos;                 // tham so vi tri (mod-add a b m ...)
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

// ================= Stats Benchmark =================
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
    double t = 1.96 + 2.4 / df;                 // xap xi t_{0.975, df}
    return {m, med, sd, t * sd / sqrt((double)n)};
}


static const set<string> BOOL_FLAGS = {"hex", "force", "show-private", "help"};

static Args parseArgs(int argc, char** argv) {
    Args a;
    int i = 1;
    if (i < argc && string(argv[i]).rfind("--", 0) != 0) a.cmd = argv[i++];
    for (; i < argc; ++i) {
        string t = argv[i];
        if (t.rfind("--", 0) != 0) { a.pos.push_back(t); continue; }   // "-3" hay "" la tham so vi tri, se bi tu choi khi parse
        string k = t.substr(2);
        if (a.has(k) || a.flag(k)) throw Error("duplicate option --" + k);
        if (BOOL_FLAGS.count(k)) { a.flags.insert(k); continue; }
        if (i + 1 >= argc) throw Error("option --" + k + " requires a value");
        a.kv[k] = argv[++i];
    }
    return a;
}

static void usage() {
    cout <<
R"(lab03 - OpenSSL, RSA and RSA-based KEM

Task A (BIGNUM, so thap phan khong dau)
   mod-add | mod-sub | mod-mul | mod-exp <a> <b> <m> [--hex]
   gcd <a> <b> [--hex]
   mod-inverse <a> <m> [--hex]

Task B (khoa RSA)
   rsa-params --bits 128..1024    (Educational)
   keygen --bits 2048|3072|4096 [--out-dir D]
   keygen --bits 3072|4096 --pub public.pem --priv private.pem
   key-convert --type public|private --in F --out F --outform PEM|DER
   key-info --pub F
   key-check --priv F --pub F

 Task C (textbook RSA, OAEP)
   os2ip --hex HEX
   i2osp --int DEC --len L
   raw-rsa --bits 512..1024               (Educational)
   oaep-demo [--pub F --priv F]           (random genkey 3072 bit)

 Task D (RSA-OAEP + AES-256-GCM)
   encrypt --pub F --in F --out F [--label TEXT] [--format raw|hex|base64]
   decrypt --priv F --in F --out F [--label TEXT] [--format raw|hex|base64]
   l2pk-encrypt --pub F --in F --out F
   l2pk-decrypt --priv F --in F --out F
   hybrid-selftest                        (D-T1..D-T10)

 Task E (RSASVE KEM + HKDF + AES-256-GCM)
   kem-encrypt --pub F --in F --out F
   kem-decrypt --priv F --in F --out F
   kem-selftest                           (E-T1..E-T9)

   bench --runs N [--quick] [--out F.csv]  RSA-OAEP and L2PK (1KiB/1MiB/10MiB/100MiB)

Exit code: 0 ok, 1 usage/input, 2 I/O, 3 malformed data, 4 crypto failure, 5 internal
Ket qua ra stdout, thong bao loi ra stderr.
)";
}

// ================= Helpers =================
static size_t toSize(const string& s, const char* name) {
    try { size_t p; unsigned long long v = stoull(s, &p); if (p != s.size() || s.empty() || s[0] == '-') throw 0; return (size_t)v; }
    catch (...) { throw Error(string(name) + " must be a non-negative integer"); }
}

static void needPos(const Args& a, size_t n) {
    if (a.pos.size() != n) throw Error("'" + a.cmd + "' needs exactly " + to_string(n) + " argument(s)");
}

static Bn num(const string& s) {
    Bn x = newBn();
    if (!parseStr2Dec(s, x)) throw Error("invalid integer operand");
    return x;
}

static void printBn(const BIGNUM* x, bool hex) {
    cout << (hex ? parseHex(x) : parseDec(x)) << "\n";
}

static int fromBool(bool ok, int failCode) { return ok ? ST_OK : failCode; }

static void removeIfForce(const Args& a, const string& out) {
    if (a.flag("force")) removeFile(out);
}

// ================= Task A =================
static int cmdModOp(const Args& a) {
    needPos(a, 3);
    Bn x = num(a.pos[0]), y = num(a.pos[1]), m = num(a.pos[2]), r = newBn();
    Ctx ctx = newCtx();
    if (BN_is_zero(G(m))) throw Error("m must be >= 1");
    int ok = 0;
    if (a.cmd == "mod-add")      ok = BN_mod_add(G(r), G(x), G(y), G(m), G(ctx));
    else if (a.cmd == "mod-sub") ok = BN_mod_sub(G(r), G(x), G(y), G(m), G(ctx));
    else if (a.cmd == "mod-mul") ok = BN_mod_mul(G(r), G(x), G(y), G(m), G(ctx));
    else                         ok = BN_mod_exp(G(r), G(x), G(y), G(m), G(ctx));
    if (!ok) { ERR_clear_error(); return ST_INTERNAL; }
    printBn(G(r), a.flag("hex"));
    return ST_OK;
}

static int cmdGcd(const Args& a) {
    needPos(a, 2);
    Bn x = num(a.pos[0]), y = num(a.pos[1]), r = newBn();
    Ctx ctx = newCtx();
    if (!BN_gcd(G(r), G(x), G(y), G(ctx))) { ERR_clear_error(); return ST_INTERNAL; }
    printBn(G(r), a.flag("hex"));
    return ST_OK;
}

static int cmdModInverse(const Args& a) {
    needPos(a, 2);
    Bn x = num(a.pos[0]), m = num(a.pos[1]), r = newBn(), g = newBn();
    Ctx ctx = newCtx();
    if (BN_is_zero(G(m)) || BN_is_one(G(m))) throw Error("m must be >= 2");
    if (!BN_mod_inverse(G(r), G(x), G(m), G(ctx))) {
        ERR_clear_error();
        BN_gcd(G(g), G(x), G(m), G(ctx));
        cout << "no inverse: gcd(a,m) = " << parseDec(G(g)) << "\n";
        return ST_CRYPTO;
    }
    printBn(G(r), a.flag("hex"));
    return ST_OK;
}

// ================= Task B =================
static int cmdRsaParams(const Args& a) {
    size_t bits = toSize(a.need("bits"), "--bits");
    if (bits < 128 || bits > 1024) throw Error("--bits must be in [128, 1024]");
    cout << "EDUCATIONAL KEY - NOT FOR USE\n";
    return fromBool(taskB::rsaParams((int)bits), ST_CRYPTO);
}

static void checkOptions(const Args& a, const set<string>& allowed) {
    if (!a.flags.empty() || !a.pos.empty()) throw Error("unexpected argument");
    for (const auto& item : a.kv)
        if (!allowed.count(item.first)) throw Error("unexpected option --" + item.first);
}

static int cmdKeygen(const Args& a) {
    size_t bits = toSize(a.get("bits", "3072"), "--bits");
    if (a.has("pub") || a.has("priv")) {
        checkOptions(a, {"bits", "pub", "priv"});
        if (bits != 3072 && bits != 4096) throw Error("expected RSA-3072 or RSA-4096");
        return taskD::keygen(static_cast<int>(bits), a.need("pub"), a.need("priv"));
    }
    if (bits != 2048 && bits != 3072 && bits != 4096) throw Error("--bits must be 2048, 3072 or 4096");
    string dir = a.get("out-dir", ".");
    if (!a.flag("force"))
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            if (fileExists((filesystem::path(dir) / f).string()))
                throw Error("refusing to overwrite " + (filesystem::path(dir) / f).string() + " (use --force)", ST_IO);
    if (!taskB::genKeyFiles(dir, static_cast<int>(bits))) return ST_INTERNAL;
    error_code ec;                                              // private key: 0600 (POSIX)
    for (const char* f : {"private.pem", "private.der"})
        filesystem::permissions(filesystem::path(dir) / f,
                                filesystem::perms::owner_read | filesystem::perms::owner_write,
                                filesystem::perm_options::replace, ec);
    return ST_OK;
}

static int cmdKeyConvert(const Args& a) {
    string type = a.need("type"), form = a.need("outform");
    if (type != "public" && type != "private") throw Error("--type must be public|private");
    if (form != "PEM" && form != "DER") throw Error("--outform must be PEM|DER");
    string in = a.need("in"), out = a.need("out");
    if (!fileExists(in)) throw Error("input file not found: " + in, ST_IO);
    removeIfForce(a, out);
    if (fileExists(out)) throw Error("output already exists: " + out + " (use --force)", ST_IO);
    bool ok = taskB::convertKey(in, out, type == "private", form == "PEM");
    if (ok) cout << "Converted -> " << out << "\n";
    return fromBool(ok, ST_FORMAT);
}

static int cmdKeyInfo(const Args& a) {
    string pub = a.need("pub");
    if (!fileExists(pub)) throw Error("file not found: " + pub, ST_IO);
    return fromBool(taskB::keyInfo(pub), ST_FORMAT);
}

static int cmdKeyCheck(const Args& a) {
    string priv = a.need("priv"), pub = a.need("pub");
    if (!fileExists(priv) || !fileExists(pub)) throw Error("key file not found", ST_IO);
    if (!::loadKey(priv, true) || !::loadKey(pub, false)) return ST_FORMAT;   // khong parse duoc -> exit 3
    return fromBool(taskB::keyCheck(priv, pub), ST_CRYPTO);                   // MATCH 0 / MISMATCH 4
}

// ================= Task C =================
static int cmdOs2ip(const Args& a) {
    string h = a.need("hex");
    Bytes X;
    if (!fromHex(h, X, MAX_OS2IP_BYTES)) throw Error("invalid hex string");   // "" = chuoi rong = 0
    Bn x = taskC::os2ip(X);
    cout << parseDec(G(x)) << "\n";
    return ST_OK;
}

static int cmdI2osp(const Args& a) {
    Bn x = num(a.need("int"));
    size_t len = toSize(a.need("len"), "--len");
    if (len > MAX_OS2IP_BYTES) throw Error("--len too large");
    Bytes out;
    if (!taskC::i2osp(G(x), len, out)) throw Error("integer too large");
    cout << toHex(out) << "\n";
    return ST_OK;
}

static int cmdRawRsa(const Args& a) {
    size_t bits = toSize(a.need("bits"), "--bits");
    if (bits < 512 || bits > 1024) throw Error("--bits must be in [512, 1024]");
    cout << "EDUCATIONAL - INSECURE\n";
    taskC::EduKey K;
    if (!taskC::eduKeyGen((int)bits, K)) return ST_INTERNAL;
    return fromBool(taskC::runExperiments(K), ST_CRYPTO);
}

static int cmdOaepDemo(const Args& a) {
    Key pk(nullptr, EVP_PKEY_free), sk(nullptr, EVP_PKEY_free);
    if (a.has("pub") || a.has("priv")) {
        pk = ::loadKey(a.need("pub"), false);
        sk = ::loadKey(a.need("priv"), true);
        if (!pk || !sk) return ST_FORMAT;
        if (EVP_PKEY_eq(G(pk), G(sk)) != 1) throw Error("key pair mismatch", ST_CRYPTO);
    } else {
        sk = taskC::genKey(3072);
        if (!sk) return ST_INTERNAL;
        EVP_PKEY_up_ref(G(sk));
        pk.reset(G(sk));
    }
    return fromBool(taskC::oaepDemo(G(pk), G(sk)), ST_CRYPTO);
}

// ================= Task D / E =================
static int cmdHybrid(const Args& a, bool enc) {
    string key = a.need(enc ? "pub" : "priv"), in = a.need("in"), out = a.need("out");
    removeIfForce(a, out);
    int rc = enc ? taskD::encryptFile(key, in, out) : taskD::decryptFile(key, in, out);
    if (rc == ST_OK) cout << (enc ? "Encrypted: " : "Decrypted: ") << out << "\n";
    return rc;
}

static int cmdKem(const Args& a, bool enc) {
    string key = a.need(enc ? "pub" : "priv"), in = a.need("in"), out = a.need("out");
    removeIfForce(a, out);
    int rc = enc ? taskE::kemEncrypt(key, in, out) : taskE::kemDecrypt(key, in, out);
    if (rc == ST_OK) cout << (enc ? "Encrypted: " : "Decrypted: ") << out << "\n";
    return rc;
}

// ================= Benchmark =================
static int cmdBench(const Args& a) {
    size_t runs = toSize(a.get("runs", "30"), "--runs");
    if (runs < 2) 
        throw Error("--runs must be >= 2");
    const bool quick = a.flag("quick");

    // Thư mục khóa: cố định, không xóa sau khi chạy (cwd = lab3)
    const string keyDir = "lab3/keys/hybrid_key";
    error_code ec;
    filesystem::create_directories(keyDir, ec);
    if (ec) 
        throw Error("cannot create key directory: " + keyDir, ST_IO);

    // Thư mục tạm cho plaintext/package/output: vẫn dùng temp, dọn sau khi xong
    string tmp = (filesystem::temp_directory_path(ec) / "lab3_bench_tmp").string();
    filesystem::remove_all(tmp, ec);
    filesystem::create_directories(tmp, ec);
    if (ec) 
        throw Error("cannot create temp directory", ST_IO);
    struct DirGuard { string d; ~DirGuard() { error_code e; filesystem::remove_all(d, e); } } guard{tmp};

    using clk = chrono::steady_clock;
    string csv = "operation,key_bits,size_bytes,runs,"
                 "lat_mean_us,lat_median_us,lat_sd_us,lat_ci95_us,"
                 "thr_mean_MBps,thr_median_MBps,thr_sd_MBps,thr_ci95_MBps\n";

    const Stats ZERO{0, 0, 0, 0};

    cout << "operation            bits  size         MB/s(mean +- CI95)      latency us/op (mean)      runs\n";

    auto addRow = [&](const string& op, int bits, uint64_t size, size_t n,
                       const Stats& lat, const Stats& thr) {
        csv += op + "," + to_string(bits) + "," + to_string(size) + "," + to_string(n) + "," +
               to_string(lat.mean) + "," + to_string(lat.median) + "," + to_string(lat.sd) + "," + to_string(lat.ci95) + "," +
               to_string(thr.mean) + "," + to_string(thr.median) + "," + to_string(thr.sd) + "," + to_string(thr.ci95) + "\n";

        printf("%-20s %-5d %-12llu %9.2f +- %-7.2f      %10.2f                %zu\n",
               op.c_str(), bits, (unsigned long long)size, thr.mean, thr.ci95, lat.mean, n);
        fflush(stdout);
    };

    const vector<int> keyBits = {2048, 3072, 4096};

    // ---------- RSA-OAEP encrypt / decrypt ----------
    for (int bits : keyBits) {
        Key key = taskB::genKey(bits);
        if (!key) 
            throw Error("keygen failed", ST_INTERNAL);
        Bytes msg = randBytes(32), ct;

        vector<double> encLat, decLat;
        for (size_t i = 0; i < runs; ++i) {
            Bytes out;
            auto t0 = clk::now();
            if (!taskD::oaep(true, G(key), msg, out)) 
                throw Error("oaep encrypt failed", ST_INTERNAL);
            encLat.push_back(chrono::duration<double, micro>(clk::now() - t0).count());
            ct = out;
        }
        for (size_t i = 0; i < runs; ++i) {
            Bytes out;
            auto t0 = clk::now();
            if (!taskD::oaep(false, G(key), ct, out)) 
                throw Error("oaep decrypt failed", ST_INTERNAL);
            decLat.push_back(chrono::duration<double, micro>(clk::now() - t0).count());
        }
        addRow("rsa-oaep-encrypt", bits, msg.size(), runs, stats(encLat), ZERO);
        addRow("rsa-oaep-decrypt", bits, msg.size(), runs, stats(decLat), ZERO);
    }

    // ---------- Hybrid mode (RSA-OAEP + AES-256-GCM): throughput at 1 KiB / 1 MiB / 100 MiB ----------
    map<int, pair<string, string>> hybridKeys;   // bits -> {pub, priv}
    for (int bits : keyBits) {
        const string base = keyDir + "/" + to_string(bits);
        if (!taskD::genKeyFiles(bits, base, true))
            throw Error("cannot generate hybrid key (" + to_string(bits) + " bits) in " + base, ST_INTERNAL);
        hybridKeys[bits] = {base + "/public.pem", base + "/private.pem"};
    }
    
    vector<pair<string, uint64_t>> sizes = {{"1KiB", 1024ull}, {"1MiB", 1ull << 20}, {"10MiB", 10ull << 20},{"100MiB", 100ull << 20}};
    if (quick) 
        sizes = {{"1KiB", 1024ull}, {"1MiB", 1ull << 20}};   

    for (int bits : keyBits) {
        const string& pub = hybridKeys[bits].first;
        const string& priv = hybridKeys[bits].second;

        for (auto& [label, sz] : sizes) {
            size_t nRuns = runs;
            if (sz >= (10ull << 20))
                nRuns = quick ? 3 : min<size_t>(runs, 10);
            else if (quick)
                nRuns = max<size_t>(3, runs / 5);

            const string inPath = tmp + "/pt_" + to_string(bits) + "_" + label + ".bin";
            if (!writeFile(inPath, randBytes(sz)))
                throw Error("cannot write plaintext file", ST_IO);

            vector<double> encLat, decLat, encThr, decThr;
            for (size_t i = 0; i < nRuns; ++i) {
                const string pkg = tmp + "/pkg_" + to_string(bits) + "_" + label + ".bin";
                removeFile(pkg);
                auto t0 = clk::now();
                if (taskD::encryptFile(pub, inPath, pkg) != ST_OK)
                    throw Error("hybrid encrypt failed", ST_INTERNAL);
                double us = chrono::duration<double, micro>(clk::now() - t0).count();
                encLat.push_back(us);
                encThr.push_back((double)sz / us);

                const string out = tmp + "/out_" + to_string(bits) + "_" + label + ".bin";
                removeFile(out);
                t0 = clk::now();
                if (taskD::decryptFile(priv, pkg, out) != ST_OK)
                    throw Error("hybrid decrypt failed", ST_INTERNAL);
                us = chrono::duration<double, micro>(clk::now() - t0).count();
                decLat.push_back(us);
                decThr.push_back((double)sz / us);
            }
            addRow("hybrid-encrypt-" + label, bits, sz, nRuns, stats(encLat), stats(encThr));
            addRow("hybrid-decrypt-" + label, bits, sz, nRuns, stats(decLat), stats(decThr));
        }
    }

    if (a.has("out")) {
        if (!writeFile(a.get("out"), Bytes(csv.begin(), csv.end()))) throw Error("cannot write CSV", ST_IO);
        cout << "CSV -> " << a.get("out") << "\n";
    }
    return ST_OK;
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
        if (c == "mod-add" || c == "mod-sub" || c == "mod-mul" || c == "mod-exp") return cmdModOp(a);
        if (c == "gcd") return cmdGcd(a);
        if (c == "mod-inverse") return cmdModInverse(a);
        if (c == "rsa-params") return cmdRsaParams(a);
        if (c == "keygen") return cmdKeygen(a);
        if (c == "key-convert") return cmdKeyConvert(a);
        if (c == "key-info") return cmdKeyInfo(a);
        if (c == "key-check") return cmdKeyCheck(a);
        if (c == "os2ip") return cmdOs2ip(a);
        if (c == "i2osp") return cmdI2osp(a);
        if (c == "raw-rsa") return cmdRawRsa(a);
        if (c == "oaep-demo") return cmdOaepDemo(a);
        if (c == "encrypt" || c == "decrypt") {
            bool enc = c == "encrypt";
            string key = enc ? "pub" : "priv";
            checkOptions(a, {key, "in", "out", "label", "format"});
            return taskD::processEnvelope(enc, a.need(key), a.need("in"), a.need("out"),
                                          a.get("label"), a.get("format", "raw"));
        }
        if (c == "l2pk-encrypt") return cmdHybrid(a, true);
        if (c == "l2pk-decrypt") return cmdHybrid(a, false);
        if (c == "hybrid-selftest") { taskD::runSelfTest(); return ST_OK; }
        if (c == "kem-encrypt") return cmdKem(a, true);
        if (c == "kem-decrypt") return cmdKem(a, false);
        if (c == "kem-selftest") { taskE::runSelfTest(); return ST_OK; }
        if (c == "bench") return cmdBench(a);
        throw Error("unknown subcommand: " + c);
    }
    catch (const Error& e) {
        cerr << "ERROR: " << e.what() << "\n";
        return e.code;
    }
    catch (const exception& e) {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";      // fail closed
        return ST_USAGE;
    }
}
#endif
