#include "aes_tool.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <string>

using namespace std;
using namespace aes_crypto;
using namespace aes_crypto::aesmodes;

// =============================================================================
// CORE
// =============================================================================
namespace aestool
{
    // ---------- encoding ----------
    Bytes fromHex(const string& h)
    {
        if (h.size() % 2) throw Error("hex has odd length");
        Bytes out;
        out.reserve(h.size() / 2);
        for (size_t i = 0; i < h.size(); i += 2)
        {
            if (!isxdigit((unsigned char)h[i]) || !isxdigit((unsigned char)h[i + 1]))
                throw Error("invalid hex character");
            out.push_back((uint8_t)stoi(h.substr(i, 2), nullptr, 16));
        }
        return out;
    }

    static const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    string toB64(const Bytes& d)
    {
        string o;
        size_t i = 0;
        for (; i + 2 < d.size(); i += 3)
        {
            uint32_t v = (d[i] << 16) | (d[i + 1] << 8) | d[i + 2];
            o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += B64[(v >> 6) & 63]; o += B64[v & 63];
        }
        if (i + 1 == d.size())
        {
            uint32_t v = d[i] << 16;
            o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += "==";
        }
        else if (i + 2 == d.size())
        {
            uint32_t v = (d[i] << 16) | (d[i + 1] << 8);
            o += B64[v >> 18]; o += B64[(v >> 12) & 63];
            o += B64[(v >> 6) & 63]; o += '=';
        }
        return o;
    }

    Bytes fromB64(const string& s)
    {
        if (s.empty() || s.size() % 4) throw Error("invalid base64 length");
        Bytes o;
        for (size_t i = 0; i < s.size(); i += 4)
        {
            uint32_t v = 0;
            int pad = 0;
            for (int k = 0; k < 4; ++k)
            {
                char c = s[i + k];
                if (c == '=') { if (i + 4 != s.size() || k < 2) throw Error("invalid base64 padding"); ++pad; v <<= 6; continue; }
                if (pad) throw Error("invalid base64 padding");
                const char* p = strchr(B64, c);
                if (!p || c == '\0') throw Error("invalid base64 character");
                v = (v << 6) | (uint32_t)(p - B64);
            }
            o.push_back((v >> 16) & 0xFF);
            if (pad < 2) o.push_back((v >> 8) & 0xFF);
            if (pad < 1) o.push_back(v & 0xFF);
        }
        return o;
    }

    // ---------- file IO ----------
    bool fileExists(const string& p) { ifstream f(p, ios::binary); return (bool)f; }

    Bytes readFile(const string& path)
    {
        ifstream f(path, ios::binary);
        if (!f) throw Error("cannot open file: " + path);
        return Bytes(istreambuf_iterator<char>(f), istreambuf_iterator<char>());
    }

    void writeFile(const string& path, const Bytes& d)
    {
        ofstream f(path, ios::binary | ios::trunc);
        if (!f) throw Error("cannot write file: " + path);
        f.write((const char*)d.data(), (streamsize)d.size());
        if (!f) throw Error("write failed: " + path);
    }

    // ---------- mode info ----------
    bool isAead(const string& m) { return m == "gcm" || m == "ccm"; }

    bool validMode(const string& m)
    {
        static const set<string> s = {"ecb", "cbc", "cfb", "ofb", "ctr", "ccm", "gcm"};
        return s.count(m) > 0;
    }

    size_t defaultIvLen(const string& m)
    {
        if (m == "ecb") return 0;
        if (m == "gcm") return 12;
        if (m == "ccm") return 13;
        return 16;
    }

    bool ivLenOk(const string& m, size_t n)
    {
        if (m == "ecb") return n == 0;
        if (m == "gcm") return n >= 1;
        if (m == "ccm") return n >= 7 && n <= 13;
        return n == 16;
    }

    bool keyLenOk(size_t n) { return n == 16 || n == 24 || n == 32; }

    string algName(const string& m, size_t klen)
    {
        string s = "AES-" + to_string(klen * 8) + "-";
        for (char c : m) s += (char)toupper((unsigned char)c);
        return s;
    }

    // ---------- adapter + modes ----------
    namespace
    {
        class AesBC : public BlockCipher
        {
        public:
            explicit AesBC(const Bytes& key) : a_(key) {}
            void encryptBlock(const uint8_t* in, uint8_t* out) override {
                Bytes o = a_.encrypt(Bytes(in, in + 16));
                copy(o.begin(), o.end(), out);
            }
            void decryptBlock(const uint8_t* in, uint8_t* out) override {
                Bytes o = a_.decrypt(Bytes(in, in + 16));
                copy(o.begin(), o.end(), out);
            }
        private:
            mutable aes_crypto::aes a_;
        };
    }

    Bytes encryptCore(const Opts& o, const Bytes& pt)
    {
        if (!keyLenOk(o.key.size())) throw Error("invalid key length");
        if (!ivLenOk(o.mode, o.iv.size())) throw Error("invalid IV/nonce length for mode " + o.mode);
        if (o.mode == "ccm") return SP_800_38C(o.key).ccm_encrypt(pt, o.aad, o.iv, (int)o.tagLen, false);
        SP_800_38A a(o.key, make_unique<AesBC>(o.key));
        if (o.mode == "gcm") return SP_800_38D(o.key, make_unique<AesBC>(o.key)).gcmEncrypt(pt, o.aad, o.iv, o.tagLen, false);
        if (o.mode == "ecb") return a.ecbEncrypt(pt, o.pad);
        if (o.mode == "cbc") return a.cbcEncrypt(pt, o.iv, false, o.pad);
        if (o.mode == "cfb") return a.cfbEncrypt(pt, o.iv, o.seg, false);
        if (o.mode == "ofb") return a.ofbEncrypt(pt, o.iv, false);
        if (o.mode == "ctr") return a.ctrEncrypt(pt, o.iv, false);
        throw Error("unsupported mode");
    }

    Bytes decryptCore(const Opts& o, const Bytes& ct)
    {
        if (!keyLenOk(o.key.size())) throw Error("invalid key length");
        if (!ivLenOk(o.mode, o.iv.size())) throw Error("invalid IV/nonce length for mode " + o.mode);
        if (o.mode == "ccm") return SP_800_38C(o.key).ccm_decrypt(ct, o.aad, o.iv, false, o.iv.size(), (int)o.tagLen);
        SP_800_38A a(o.key, make_unique<AesBC>(o.key));
        if (o.mode == "gcm") return SP_800_38D(o.key, make_unique<AesBC>(o.key)).gcmDecrypt(ct, o.aad, o.iv, false, 0, o.tagLen);
        if (o.mode == "ecb") return a.ecbDecrypt(ct, o.pad);
        if (o.mode == "cbc") return a.cbcDecrypt(ct, o.iv, false, o.pad);
        if (o.mode == "cfb") return a.cfbDecrypt(ct, o.iv, false, o.seg);
        if (o.mode == "ofb") return a.ofbDecrypt(ct, o.iv, false);
        if (o.mode == "ctr") return a.ctrDecrypt(ct, o.iv, false);
        throw Error("unsupported mode");
    }

    // ---------- nonce-reuse protection ----------
    // Trace = KCV (E_K(0^128)) + ":" + nonce. The key is never stored. One used pair per line.
    static string fingerprint(const Opts& o)
    {
        aes_crypto::aes a(o.key);
        return toHex(a.encrypt(Bytes(16, 0))) + ":" + toHex(o.iv);
    }

    bool needsNonceCheck(const string& m) { return m == "ctr" || m == "ccm" || m == "gcm"; }

    bool nonceUsed(const string& db, const Opts& o)
    {
        ifstream f(db);
        string line, fp = fingerprint(o);
        while (getline(f, line)) if (line == fp) return true;
        return false;
    }

    void nonceRecord(const string& db, const Opts& o)
    {
        ofstream f(db, ios::app);
        if (!f) throw Error("cannot update nonce database: " + db);
        f << fingerprint(o) << "\n";
    }
}

// =============================================================================
// DLL - C API
// =============================================================================
#if defined(NT_BUILD_DLL)

using namespace aestool;

static Bytes S(const uint8_t* p, size_t n)
{
    return (p && n) ? Bytes(p, p + n) : Bytes();
}

static uint8_t* dupBytes(const uint8_t* src, size_t n, size_t* outN)
{
    *outN = n;
    uint8_t* p = static_cast<uint8_t*>(malloc(n ? n : 1));
    if (p && n) memcpy(p, src, n);
    return p;
}

static Opts mkOpts(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                   const uint8_t* aad, size_t aadLen, size_t tagLen)
{
    Opts o;
    o.mode = mode ? mode : "";
    o.key = S(key, keyLen);
    o.iv = S(iv, ivLen);
    o.aad = S(aad, aadLen);
    o.tagLen = tagLen ? tagLen : 16;
    return o;
}

// return: 0 ok, 1 input error, 2 decrypt/auth failure. Returned memory must be freed with nt_free.
NT_API int nt_aes_encrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, size_t tagLen, const uint8_t* pt, size_t ptLen,
                          uint8_t** outCt, size_t* outCtLen, uint8_t** outTag, size_t* outTagLen)
{
    try
    {
        if (!outCt || !outCtLen || !outTag || !outTagLen) return 1;
        Opts o = mkOpts(mode, key, keyLen, iv, ivLen, aad, aadLen, tagLen);
        if (!validMode(o.mode)) return 1;
        Bytes r = encryptCore(o, S(pt, ptLen));
        const size_t tl = isAead(o.mode) ? o.tagLen : 0;
        if (r.size() < tl) return 1;
        const size_t cl = r.size() - tl;
        *outCt = dupBytes(r.data(), cl, outCtLen);
        *outTag = dupBytes(r.data() + cl, tl, outTagLen);
        if (!*outCt || !*outTag) { free(*outCt); free(*outTag); *outCt = *outTag = nullptr; return 1; }
        return 0;
    }
    catch (...) { return 1; }
}

NT_API int nt_aes_decrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t ctLen,
                          const uint8_t* tag, size_t tagLen, uint8_t** outPt, size_t* outPtLen)
{
    try
    {
        if (!outPt || !outPtLen) return 1;
        Opts o = mkOpts(mode, key, keyLen, iv, ivLen, aad, aadLen, isAead(mode ? mode : "") ? tagLen : 16);
        if (!validMode(o.mode)) return 1;
        Bytes in = S(ct, ctLen);
        if (isAead(o.mode))
        {
            Bytes t = S(tag, tagLen);
            in.insert(in.end(), t.begin(), t.end());
        }
        Bytes pt = decryptCore(o, in);
        *outPt = dupBytes(pt.data(), pt.size(), outPtLen);
        return *outPt ? 0 : 1;
    }
    catch (const invalid_argument&) { return 1; }
    catch (const runtime_error& e)
    {
        return string(e.what()).find("uthentication") != string::npos ? 2 : 1;
    }
    catch (...) { return 1; }
}

NT_API int nt_random_bytes(uint8_t* out, size_t n)
{
    try
    {
        if (!out && n) return 1;
        Bytes r = randomBytes(n);
        if (n) memcpy(out, r.data(), n);
        return 0;
    }
    catch (...) { return 1; }
}

NT_API void nt_free(void* p)
{
    free(p);
}

#endif // NT_BUILD_DLL

// =============================================================================
// EXE - CLI
// =============================================================================
#if defined(NT_BUILD_EXE)

using namespace aestool;

static const int EXIT_OK = 0, EXIT_USAGE = 1, EXIT_AUTH = 2, EXIT_KAT = 3;

// ================= Args =================
struct Args
{
    string cmd;
    map<string, string> kv;
    set<string> flags;
    bool has(const string& k) const { return kv.count(k) > 0; }
    string get(const string& k, const string& d = "") const
    {
        auto it = kv.find(k);
        return it == kv.end() ? d : it->second;
    }
    bool flag(const string& k) const { return flags.count(k) > 0; }
};

static const set<string> BOOL_FLAGS = {"hex", "verbose", "quick", "help", "no-pad", "allow-ecb"};

static Args parseArgs(int argc, char** argv)
{
    Args a;
    int i = 1;
    if (i < argc && string(argv[i]).rfind("--", 0) != 0) a.cmd = argv[i++];
    for (; i < argc; ++i)
    {
        string t = argv[i];
        if (t.rfind("--", 0) != 0) throw Error("unexpected argument: " + t);
        string k = t.substr(2);
        if (BOOL_FLAGS.count(k)) { a.flags.insert(k); continue; }
        if (i + 1 >= argc) throw Error("option --" + k + " requires a value");
        a.kv[k] = argv[++i];
    }
    return a;
}

static void usage()
{
    cout <<
R"(aestool - AES pure C++ (Lab 2)

  aestool keygen  --bits 128|192|256 [--hex] --out key.bin
  aestool encrypt --mode ecb|cbc|cfb|ofb|ctr|ccm|gcm (--in F | --text "..")
                  (--key F | --key-hex H) [--iv F|HEX | --nonce F|HEX]
                  [--aad F | --aad-text S] [--tag-len N] [--segment 8..128 (cfb)]
                  [--no-pad (ecb/cbc)] [--allow-ecb] [--nonce-db F]
                  [--out F] [--encode hex|base64|raw]
  aestool decrypt --mode .. (--in F | --text ENCODED) (--key ..) [--iv ..]
                  [--aad ..] [--tag-len N] [--out F] [--encode hex|base64|raw]
  aestool --kat vectors.json
  aestool bench   [--mode M] [--size N] [--runs 30] [--max-ops 200] [--out bench.csv] [--quick]

Dinh dang: neu KHONG truyen --iv/--nonce, tool tu sinh ngau nhien va dat o DAU ciphertext;
khi decrypt khong co --iv thi doc IV tu dau ciphertext. AEAD: ciphertext || tag.
CTR: counter 128-bit big-endian, tran thi quay ve 0 (mod 2^128).
Exit code: 0 ok, 1 input error, 2 decrypt/auth failure, 3 KAT failure
)";
}

// ================= Helpers =================
static string encodeOut(const Bytes& d, const string& enc)
{
    if (enc == "hex") return toHex(d);
    if (enc == "base64") return toB64(d);
    if (enc == "raw") return string(d.begin(), d.end());
    throw Error("--encode must be hex|base64|raw");
}

static Bytes decodeIn(const string& s, const string& enc)
{
    if (enc == "hex") return fromHex(s);
    if (enc == "base64") return fromB64(s);
    if (enc == "raw") return Bytes(s.begin(), s.end());
    throw Error("--encode must be hex|base64|raw");
}

static Bytes loadKey(const Args& a)
{
    Bytes k;
    if (a.has("key-hex")) k = fromHex(a.get("key-hex"));
    else if (a.has("key"))
    {
        Bytes d = readFile(a.get("key"));
        string t;
        for (uint8_t c : d) if (!isspace(c)) t.push_back((char)c);
        bool allHex = !t.empty() && all_of(t.begin(), t.end(), [](unsigned char c) { return isxdigit(c); });
        // hex-encoded file if, after removing whitespace, length is 2*{16,24,32} and raw is not a valid key
        if (allHex && keyLenOk(t.size() / 2) && !keyLenOk(d.size())) k = fromHex(t);
        else k = d;
    }
    else throw Error("missing --key or --key-hex");
    if (!keyLenOk(k.size())) throw Error("invalid key length (need 16, 24 or 32 bytes)");
    return k;
}

static bool loadIv(const Args& a, Bytes& iv)
{
    string v = a.has("iv") ? a.get("iv") : a.get("nonce");
    if (v.empty()) return false;
    if (fileExists(v))
    {
        Bytes d = readFile(v);
        string t;
        for (uint8_t c : d) if (!isspace(c)) t.push_back((char)c);
        bool allHex = !t.empty() && all_of(t.begin(), t.end(), [](unsigned char c) { return isxdigit(c); });
        iv = (allHex && t.size() % 2 == 0 && d.size() != t.size() / 2) ? fromHex(t) : d;
    }
    else iv = fromHex(v);
    return true;
}

static Bytes loadAad(const Args& a)
{
    if (a.has("aad")) return readFile(a.get("aad"));
    if (a.has("aad-text")) { string s = a.get("aad-text"); return Bytes(s.begin(), s.end()); }
    return {};
}

static size_t toSize(const string& s, const char* name)
{
    try { size_t p; unsigned long long v = stoull(s, &p); if (p != s.size()) throw 0; return (size_t)v; }
    catch (...) { throw Error(string(name) + " must be a non-negative integer"); }
}

// ================= keygen =================
static int cmdKeygen(const Args& a)
{
    size_t bits = toSize(a.get("bits", "128"), "--bits");
    if (bits != 128 && bits != 192 && bits != 256) throw Error("--bits must be 128|192|256");
    if (!a.has("out")) throw Error("missing --out");
    Bytes k = randomBytes(bits / 8);
    if (a.flag("hex")) { string h = toHex(k) + "\n"; writeFile(a.get("out"), Bytes(h.begin(), h.end())); }
    else writeFile(a.get("out"), k);
    cout << "Key (" << bits << " bits) written to " << a.get("out") << "\n"
         << "WARNING: protect this file (chmod 600); never commit real keys.\n";
    return EXIT_OK;
}

// ================= encrypt / decrypt =================
static void fillCommon(const Args& a, Opts& o)
{
    o.mode = a.get("mode");
    if (!validMode(o.mode)) throw Error("--mode must be ecb|cbc|cfb|ofb|ctr|ccm|gcm");
    o.key = loadKey(a);
    o.aad = loadAad(a);
    if (!isAead(o.mode) && !o.aad.empty()) throw Error("AAD only valid with ccm|gcm");
    if (a.has("tag-len"))
    {
        if (!isAead(o.mode)) throw Error("--tag-len only valid with ccm|gcm");
        o.tagLen = toSize(a.get("tag-len"), "--tag-len");
    }
    if (a.has("segment"))
    {
        if (o.mode != "cfb") throw Error("--segment only valid with cfb");
        o.seg = (int)toSize(a.get("segment"), "--segment");
    }
    o.pad = !a.flag("no-pad");
}

static int cmdEncrypt(const Args& a)
{
    Opts o;
    fillCommon(a, o);

    if (a.has("in") && a.has("text")) throw Error("use only one of --in / --text");
    Bytes pt;
    if (a.has("in")) pt = readFile(a.get("in"));
    else if (a.has("text")) { string t = a.get("text"); pt = Bytes(t.begin(), t.end()); }
    else throw Error("missing --in or --text");

    if (o.mode == "ecb")
    {
        cerr << "WARNING: ECB leaks plaintext patterns and is NOT semantically secure.\n";
        if (pt.size() > 16 * 1024 && !a.flag("allow-ecb"))
            throw Error("ECB blocked for inputs > 16 KiB (override with --allow-ecb)");
    }

    bool given = loadIv(a, o.iv);
    if (o.mode == "ecb") { if (given) throw Error("ECB does not use an IV"); }
    else if (!given)
    {
        o.iv = randomBytes(defaultIvLen(o.mode));
        if (a.flag("verbose")) cerr << "[info] IV/nonce auto-generated (" << o.iv.size() << " bytes)\n";
    }

    const string db = a.get("nonce-db", ".aestool_nonces");
    if (needsNonceCheck(o.mode) && nonceUsed(db, o))
        throw Error("REJECTED: this (key, nonce) pair was already used (nonce reuse is catastrophic)");

    Bytes body = encryptCore(o, pt);
    if (needsNonceCheck(o.mode)) nonceRecord(db, o);

    Bytes result;
    if (!given && o.mode != "ecb") result = o.iv;       // IV at the beginning
    result.insert(result.end(), body.begin(), body.end());

    const string enc = a.get("encode", "hex");
    if (a.has("out"))
    {
        if (a.has("encode")) { string s = encodeOut(result, enc); writeFile(a.get("out"), Bytes(s.begin(), s.end())); }
        else writeFile(a.get("out"), result);
        cerr << "OK: " << result.size() << " bytes -> " << a.get("out") << "\n";
    }
    else if (enc == "raw") cout.write((const char*)result.data(), (streamsize)result.size());
    else
    {
        cout << "alg:        " << algName(o.mode, o.key.size()) << "\n";
        if (!o.iv.empty()) cout << "iv:         " << toHex(o.iv) << "\n";
        cout << "output:     " << encodeOut(result, enc) << "\n";
    }
    return EXIT_OK;
}

static int cmdDecrypt(const Args& a)
{
    Opts o;
    fillCommon(a, o);

    Bytes in;
    if (a.has("in") && a.has("text")) throw Error("use only one of --in / --text");
    if (a.has("in")) in = readFile(a.get("in"));
    else if (a.has("text")) in = decodeIn(a.get("text"), a.get("encode", "hex"));
    else throw Error("missing --in or --text");

    bool given = loadIv(a, o.iv);
    Bytes body = in;
    if (o.mode == "ecb") { if (given) throw Error("ECB does not use an IV"); }
    else if (!given)
    {
        size_t n = defaultIvLen(o.mode);
        if (in.size() < n) throw Error("input too short to contain IV/nonce");
        o.iv.assign(in.begin(), in.begin() + (ptrdiff_t)n);
        body.assign(in.begin() + (ptrdiff_t)n, in.end());
    }

    Bytes pt = decryptCore(o, body);   // throws on failure -> no file written

    if (a.has("out")) { writeFile(a.get("out"), pt); cerr << "OK: plaintext -> " << a.get("out") << "\n"; }
    else if (a.has("encode")) cout << encodeOut(pt, a.get("encode")) << "\n";
    else if (isValidUtf8(pt)) cout << string(pt.begin(), pt.end()) << "\n";
    else cout << toHex(pt) << "\n";
    return EXIT_OK;
}

// ================= KAT =================
using Vec = map<string, string>;

static vector<Vec> loadVectors(const string& path)
{
    Bytes raw = readFile(path);
    string txt(raw.begin(), raw.end());
    vector<Vec> out;
    const regex kv("\"(\\w+)\"\\s*:\\s*\"([^\"]*)\"");
    size_t pos = 0;
    while ((pos = txt.find('{', pos)) != string::npos)
    {
        size_t end = txt.find('}', pos);
        if (end == string::npos) throw Error("malformed JSON vector file");
        string obj = txt.substr(pos, end - pos);
        Vec v;
        for (sregex_iterator it(obj.begin(), obj.end(), kv), e; it != e; ++it) v[(*it)[1]] = (*it)[2];
        out.push_back(v);
        pos = end + 1;
    }
    if (out.empty()) throw Error("no vectors found in " + path);
    return out;
}

static int cmdKat(const string& path)
{
    int pass = 0, fail = 0;
    for (auto& v : loadVectors(path))
    {
        string name = v.count("name") ? v["name"] : "(unnamed)";
        bool ok = false;
        try
        {
            auto g = [&](const char* k) { return v.count(k) ? fromHex(v[k]) : Bytes{}; };
            const string mode = v.at("mode");
            Bytes key = g("key"), pt = g("pt"), ct = g("ct"), tag = g("tag");
            if (mode == "aes")
            {
                aes_crypto::aes a(key);
                ok = a.encrypt(pt) == ct && a.decrypt(ct) == pt;
            }
            else
            {
                Opts o;
                o.mode = mode; o.key = key; o.iv = g("iv"); o.aad = g("aad");
                o.pad = false;                                   // NIST vectors have no padding
                if (v.count("seg")) o.seg = stoi(v["seg"]);
                if (!tag.empty()) o.tagLen = tag.size();
                Bytes expected = ct;
                expected.insert(expected.end(), tag.begin(), tag.end());
                ok = encryptCore(o, pt) == expected && decryptCore(o, expected) == pt;
            }
        }
        catch (const exception&) { ok = false; }
        cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
        ok ? ++pass : ++fail;
    }
    cout << "---- KAT summary: " << pass << " passed, " << fail << " failed, " << (pass + fail) << " total\n";
    return fail ? EXIT_KAT : EXIT_OK;
}

// ================= bench =================
struct Stats { double mean, median, sd, ci95; };
static Stats stats(vector<double> x)
{
    size_t n = x.size();
    double m = 0;
    for (double v : x) m += v;
    m /= (double)n;
    double ss = 0;
    for (double v : x) ss += (v - m) * (v - m);
    double sd = n > 1 ? sqrt(ss / (double)(n - 1)) : 0;
    sort(x.begin(), x.end());
    double med = n % 2 ? x[n / 2] : (x[n / 2 - 1] + x[n / 2]) / 2;
    double df = n > 1 ? (double)(n - 1) : 1;
    double t = 1.96 + 2.4 / df;                       // approximation of t_{0.975, df}
    return {m, med, sd, t * sd / sqrt((double)n)};
}

static int cmdBench(const Args& a)
{
    using clk = chrono::steady_clock;
    const size_t runs = toSize(a.get("runs", "30"), "--runs");
    if (runs < 2) 
        throw Error("--runs must be >= 2");
    const bool quick = a.flag("quick");

    vector<size_t> sizes = {1 << 10, 16 << 10, 256 << 10, 1 << 20};
    vector<string> modes = {"ecb", "cbc", "cfb", "ofb", "ctr", "ccm", "gcm"};
    if (a.has("mode"))
    {
        if (!validMode(a.get("mode"))) 
            throw Error("--mode must be ecb|cbc|cfb|ofb|ctr|ccm|gcm");
        modes = {a.get("mode")};
    }
    if (a.has("size"))
    {
        size_t sz = toSize(a.get("size"), "--size");
        if (sz < 16) 
            throw Error("--size must be >= 16 bytes");
        sizes = {sz};
    }
    const bool fixedKey = a.has("key") || a.has("key-hex");
    Bytes userKey;
    if (fixedKey) userKey = loadKey(a);
    const size_t maxOps = toSize(a.get("max-ops", "200"), "--max-ops");
    if (maxOps < 1) 
        throw Error("--max-ops must be >= 1");
    const double warmSec = a.has("warmup") ? stod(a.get("warmup")) : (quick ? 0.1 : 0.5);

    string csv = "mode,dir,size_bytes,ops_per_block,runs,thr_mean_MBps,thr_median_MBps,thr_sd,thr_ci95,"
                 "lat_mean_us,lat_median_us,lat_sd,lat_ci95\n";
    cout << "mode dir  size      MB/s(mean +- CI95)      latency us/op (mean)      runs\n";

    for (auto& m : modes) for (int dir = 0; dir < 2; ++dir) for (size_t sz : sizes)
    {
        Opts o;
        o.mode = m;
        o.key = fixedKey ? userKey : randomBytes(16);
        o.iv = randomBytes(m == "ccm" ? 7 : defaultIvLen(m));
        Bytes tmp = randomBytes(1024), pt(sz);
        for (size_t i = 0; i < sz; ++i) 
            pt[i] = tmp[i % 1024];
        if (m == "ecb" || m == "cbc") { 
            o.pad = false; 
            pt.resize(sz / 16 * 16); 
        }
        const size_t eff = pt.size();
        Bytes ref = encryptCore(o, pt);

        auto op = [&]()
        {
            volatile size_t s = (dir == 0) ? encryptCore(o, pt).size() : decryptCore(o, ref).size();
            (void)s;
        };

        size_t budget = (quick ? 1u : 4u) * (1u << 20);
        int ops = (int)max<size_t>(1, min<size_t>(maxOps, budget / eff));

        {   // warm-up
            auto w0 = clk::now();
            int n = 0;
            while (n < ops || chrono::duration<double>(clk::now() - w0).count() < warmSec) { op(); ++n; }
        }

        vector<double> thr, lat;
        for (size_t r = 0; r < runs; ++r)
        {
            auto t0 = clk::now();
            for (int i = 0; i < ops; ++i) op();
            double sec = chrono::duration<double>(clk::now() - t0).count();
            lat.push_back(sec / ops * 1e6);
            thr.push_back((double)eff * ops / sec / 1e6);
        }
        Stats T = stats(thr), L = stats(lat);
        csv += m + "," + (dir ? "dec" : "enc") + "," + to_string(eff) + "," + to_string(ops) + "," + to_string(runs) + "," +
               to_string(T.mean) + "," + to_string(T.median) + "," + to_string(T.sd) + "," + to_string(T.ci95) + "," +
               to_string(L.mean) + "," + to_string(L.median) + "," + to_string(L.sd) + "," + to_string(L.ci95) + "\n";
        printf("%-4s %-4s %-9zu %9.2f +- %-7.2f      %10.2f             %zu\n",
               m.c_str(), dir ? "dec" : "enc", eff, T.mean, T.ci95, L.mean, runs);
        fflush(stdout);
    }
    if (a.has("out"))
    {
        writeFile(a.get("out"), Bytes(csv.begin(), csv.end()));
        cout << "CSV -> " << a.get("out") << "\n";
    }
    return EXIT_OK;
}

// ================= main =================
int main(int argc, char** argv)
{
    try
    {
        Args a = parseArgs(argc, argv);
        if (a.flag("help") || (a.cmd.empty() && !a.has("kat"))) { usage(); return a.flag("help") ? 0 : EXIT_USAGE; }
        if (a.has("kat")) return cmdKat(a.get("kat"));
        if (a.cmd == "keygen") return cmdKeygen(a);
        if (a.cmd == "encrypt") return cmdEncrypt(a);
        if (a.cmd == "decrypt") return cmdDecrypt(a);
        if (a.cmd == "bench") return cmdBench(a);
        throw Error("unknown command: " + a.cmd);
    }
    catch (const invalid_argument& e)
    {
        cerr << "ERROR: " << e.what() << "\n";
        return EXIT_USAGE;
    }
    catch (const runtime_error& e)             // Error (I/O, syntax) or authentication failure
    {
        string m = e.what();
        cerr << "ERROR: " << m << "\n";
        bool authFail = m.find("uthentication") != string::npos;   // GCM/CCM tag mismatch
        return authFail ? EXIT_AUTH : EXIT_USAGE;
    }
    catch (const exception& e)
    {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";     // fail closed
        return EXIT_USAGE;
    }
}

#endif 