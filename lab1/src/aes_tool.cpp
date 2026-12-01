#include "aes_tool.hpp"
#include "cryptopp.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>

using namespace std;

// =============================================================================
// CORE 
// =============================================================================
namespace aestool
{
    // helper convert string to CryptoPP::byte*
    static const CryptoPP::byte* P(const string& s)
    {
        return reinterpret_cast<const CryptoPP::byte*>(s.data());
    }

    // convert string to lowercase hex string
    string toHex(const string& str)
    {
        string hex;
        CryptoPP::StringSource(str, true, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex), false));
        return hex;
    }

    string fromHex(const string& in)
    {
        string hex;

        // remove whitespace
        for (char c : in)
            if (!isspace(static_cast<CryptoPP::byte>(c)))
                hex.push_back(c);

        if (hex.size() % 2)
            throw Error("invalid hex length");

        for (char c : hex)
            if (!isxdigit(static_cast<CryptoPP::byte>(c)))
                throw Error("invalid hex character");

        string str;
        CryptoPP::StringSource(hex, true, new CryptoPP::HexDecoder(new CryptoPP::StringSink(str)));
        return str;
    }

    string toB64(const string& str)
    {
        string b64;
        CryptoPP::StringSource(str, true, new CryptoPP::Base64Encoder(new CryptoPP::StringSink(b64), false));
        return b64;
    }

    string fromB64(const string& in)
    {
        string b64;

        for (char c : in)
            if (!isspace(static_cast<CryptoPP::byte>(c)))
                b64.push_back(c);

        if (b64.size() % 4)
            throw Error("invalid base64 length");

        for (char c : b64)
            if (!isalnum(static_cast<CryptoPP::byte>(c)) && c != '+' && c != '/' && c != '=')
                throw Error("invalid base64 character");

        string str;
        CryptoPP::StringSource(b64, true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(str)));
        return str;
    }

    // file IO
    string readFile(const string& path)
    {
        ifstream ipf(path, ios::binary);
        if (!ipf)
            throw Error("Failed to open file: " + path);

        ostringstream oss;
        oss << ipf.rdbuf();

        if (ipf.bad())
            throw Error("Failed to read file: " + path);

        ipf.close();
        return oss.str();
    }

    void writeFile(const string& path, const string& data)
    {
        ofstream opf(path, ios::binary | ios::trunc);
        if (!opf)
            throw Error("Failed to open file for writing: " + path);

        opf.write(data.data(), static_cast<streamsize>(data.size()));

        if (!opf)
            throw Error("Failed to write data to file: " + path);

        opf.close();
    }

    bool fileExists(const string& path)
    {
        ifstream ipf(path);
        return ipf.good();
    }

    // generate random bytes
    string randomBytes(size_t len)
    {
        string rb(len, '\0');
        CryptoPP::AutoSeededRandomPool csprng;
        if (len)
            csprng.GenerateBlock(reinterpret_cast<CryptoPP::byte*>(&rb[0]), len);
        return rb;
    }

    // mode info
    bool validMode(const string& m)
    {
        static const string modes[] = {"ecb", "cbc", "cfb", "ofb", "ctr", "xts", "ccm", "gcm"};
        for (const string& x : modes)
            if (m == x)
                return true;
        return false;
    }

    bool isAead(const string& m)
    {
        return m == "ccm" || m == "gcm";
    }

    bool keyLenOk(const string& m, size_t n)
    {
        if (m == "xts")
            return n == 32 || n == 64;
        return n == 16 || n == 24 || n == 32;
    }

    bool ivLenOk(const string& m, size_t n)
    {
        if (m == "ecb") return n == 0;
        if (m == "gcm") return n == 12;
        if (m == "ccm") return n >= 7 && n <= 13;
        return n == 16;
    }

    size_t defaultIvLen(const string& m)
    {
        if (m == "ecb") return 0;
        if (m == "gcm") return 12;
        if (m == "ccm") return 12;
        return 16;
    }

    string algName(const string& m, size_t keyLen)
    {
        string temp = m;
        transform(temp.begin(), temp.end(), temp.begin(),
                  [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

        size_t bits = (m == "xts" ? keyLen / 2 : keyLen) * 8;
        return "AES-" + to_string(bits) + "-" + temp;
    }

    // validate options
    static void validate(const Opts& o)
    {
        if (!validMode(o.mode))
            throw Error("invalid mode: " + o.mode);
        if (!keyLenOk(o.mode, o.key.size()))
            throw Error("invalid key length for mode " + o.mode);
        if (!ivLenOk(o.mode, o.iv.size()))
            throw Error("invalid IV length for mode " + o.mode);
        if (isAead(o.mode) && o.tagLen != 4 && o.tagLen != 8 && o.tagLen != 16)
            throw Error("invalid tag length for AEAD mode " + o.mode);
    }

    // template call mode in cryptopp lib
    template <class Mode>
    static string crypto(bool is_encrypt, const Opts& o, const string& in, CryptoPP::StreamTransformationFilter::BlockPaddingScheme pad)
    {
        string ciphertext;
        bool IV_required = (o.mode != "ecb");

        if (is_encrypt)
        {
            typename Mode::Encryption m;
            if (IV_required)
                m.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
            else
                m.SetKey(P(o.key), o.key.size());

            CryptoPP::StringSource(in, true, new CryptoPP::StreamTransformationFilter(m, new CryptoPP::StringSink(ciphertext), pad));
        }
        else
        {
            typename Mode::Decryption m;
            if (IV_required)
                m.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
            else
                m.SetKey(P(o.key), o.key.size());

            CryptoPP::StringSource(in, true, new CryptoPP::StreamTransformationFilter(m, new CryptoPP::StringSink(ciphertext), pad));
        }

        return ciphertext;
    }

    static string AEAD_Encrypt(CryptoPP::AuthenticatedSymmetricCipher& e, const string& aad, const string& pt, size_t tagLen)
    {
        string ciphertext;

        CryptoPP::AuthenticatedEncryptionFilter ef(e, new CryptoPP::StringSink(ciphertext), false, static_cast<int>(tagLen));

        ef.ChannelPut(CryptoPP::AAD_CHANNEL, P(aad), aad.size());
        ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);

        ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, P(pt), pt.size());
        ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);

        return ciphertext;
    }

    static string AEAD_Decrypt(CryptoPP::AuthenticatedSymmetricCipher& d, const string& aad, const string& ct, const string& tag)
    {
        string in = ct + tag;
        string plaintext;

        CryptoPP::AuthenticatedDecryptionFilter df(d, new CryptoPP::StringSink(plaintext), CryptoPP::AuthenticatedDecryptionFilter::DEFAULT_FLAGS, static_cast<size_t>(tag.size()));

        df.ChannelPut(CryptoPP::AAD_CHANNEL, P(aad), aad.size());
        df.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);

        df.ChannelPut(CryptoPP::DEFAULT_CHANNEL, P(in), in.size());
        df.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);

        return plaintext;
    }

    template <unsigned tag_len>
    static Cipher CCM_Encrypt(const Opts& o, const string& pt)
    {
        typename CryptoPP::CCM<CryptoPP::AES, tag_len>::Encryption e;
        e.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
        e.SpecifyDataLengths(o.aad.size(), pt.size(), 0);

        string text = AEAD_Encrypt(e, o.aad, pt, tag_len);
        Cipher cipher = {text.substr(0, text.size() - tag_len), text.substr(text.size() - tag_len)};
        return cipher;
    }

    template <unsigned tag_len>
    static string CCM_Decrypt(const Opts& o, const string& ct, const string& tag)
    {
        typename CryptoPP::CCM<CryptoPP::AES, tag_len>::Decryption d;
        d.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
        d.SpecifyDataLengths(o.aad.size(), ct.size(), 0);

        return AEAD_Decrypt(d, o.aad, ct, tag);
    }

    Cipher encrypt(const Opts& o, const string& pt)
    {
        validate(o);
        try
        {
            const auto PKCS = o.pkcs ? CryptoPP::StreamTransformationFilter::PKCS_PADDING
                                     : CryptoPP::StreamTransformationFilter::NO_PADDING;
            const auto NOPAD = CryptoPP::StreamTransformationFilter::NO_PADDING;

            if (o.mode == "ecb") return {crypto<CryptoPP::ECB_Mode<CryptoPP::AES>>(true, o, pt, PKCS), ""};
            if (o.mode == "cbc") return {crypto<CryptoPP::CBC_Mode<CryptoPP::AES>>(true, o, pt, PKCS), ""};
            if (o.mode == "ofb") return {crypto<CryptoPP::OFB_Mode<CryptoPP::AES>>(true, o, pt, NOPAD), ""};
            if (o.mode == "cfb") return {crypto<CryptoPP::CFB_Mode<CryptoPP::AES>>(true, o, pt, NOPAD), ""};
            if (o.mode == "ctr") return {crypto<CryptoPP::CTR_Mode<CryptoPP::AES>>(true, o, pt, NOPAD), ""};

            if (o.mode == "xts")
            {
                if (pt.size() < 16)
                    throw Error("XTS needs at least 16 bytes of input");
                return {crypto<CryptoPP::XTS_Mode<CryptoPP::AES>>(true, o, pt, NOPAD), ""};
            }
            if (o.mode == "gcm")
            {
                CryptoPP::GCM<CryptoPP::AES>::Encryption e;
                e.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
                string text = AEAD_Encrypt(e, o.aad, pt, 16);
                Cipher cipher = {text.substr(0, text.size() - 16), text.substr(text.size() - 16)};
                return cipher;
            }

            if (o.tagLen == 4) return CCM_Encrypt<4>(o, pt);
            if (o.tagLen == 8) return CCM_Encrypt<8>(o, pt);
            return CCM_Encrypt<16>(o, pt);
        }
        catch (const Error&)
        {
            throw;
        }
        catch (const CryptoPP::Exception& e)
        {
            throw Error(string("encryption failed: ") + e.what());
        }
    }

    string decrypt(const Opts& o, const string& ct, const string& tag)
    {
        validate(o);
        try
        {
            const auto PKCS = o.pkcs ? CryptoPP::StreamTransformationFilter::PKCS_PADDING
                                     : CryptoPP::StreamTransformationFilter::NO_PADDING;
            const auto NOPAD = CryptoPP::StreamTransformationFilter::NO_PADDING;

            if (o.mode == "ecb") return crypto<CryptoPP::ECB_Mode<CryptoPP::AES>>(false, o, ct, PKCS);
            if (o.mode == "cbc") return crypto<CryptoPP::CBC_Mode<CryptoPP::AES>>(false, o, ct, PKCS);
            if (o.mode == "ofb") return crypto<CryptoPP::OFB_Mode<CryptoPP::AES>>(false, o, ct, NOPAD);
            if (o.mode == "cfb") return crypto<CryptoPP::CFB_Mode<CryptoPP::AES>>(false, o, ct, NOPAD);
            if (o.mode == "ctr") return crypto<CryptoPP::CTR_Mode<CryptoPP::AES>>(false, o, ct, NOPAD);

            if (o.mode == "xts")
            {
                if (ct.size() < 16)
                    throw Error("XTS needs at least 16 bytes of input");
                return crypto<CryptoPP::XTS_Mode<CryptoPP::AES>>(false, o, ct, NOPAD);
            }

            if (tag.size() != (o.mode == "gcm" ? 16u : o.tagLen))
                throw Error("invalid tag length");
            if (o.mode == "gcm")
            {
                CryptoPP::GCM<CryptoPP::AES>::Decryption d;
                d.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
                return AEAD_Decrypt(d, o.aad, ct, tag);
            }

            if (o.tagLen == 4) return CCM_Decrypt<4>(o, ct, tag);
            if (o.tagLen == 8) return CCM_Decrypt<8>(o, ct, tag);
            return CCM_Decrypt<16>(o, ct, tag);
        }
        catch (const Error&)
        {
            throw;
        }
        catch (const CryptoPP::Exception&)
        {
            throw Error("decryption failed");
        }
    }

    // Key file
    string loadKeyFile(const string& path)
    {
        string data_bin = readFile(path);
        const string hex_id = "KEY - HEX";
        if (data_bin.compare(0, hex_id.size(), hex_id) == 0)
            return fromHex(data_bin.substr(hex_id.size()));
        return data_bin;  // raw binary
    }

    string storeHexKeyFile(const string& key)
    {
        return "KEY - HEX\n" + toHex(key) + "\n";
    }

    static string nonceId(const Opts& o)
    {
        string in = o.key + "|" + o.mode + "|" + o.iv;
        string nonce;
        CryptoPP::SHA256 hash256;
        CryptoPP::StringSource(in, true, new CryptoPP::HashFilter(hash256, new CryptoPP::HexEncoder(new CryptoPP::StringSink(nonce), false)));
        return nonce;
    }

    bool nonceUsed(const string& dbPath, const Opts& o)
    {
        if (!(o.mode == "ctr" || o.mode == "ccm" || o.mode == "gcm"))
            return false;

        if (!fileExists(dbPath))
            return false;

        istringstream iss(readFile(dbPath));
        string line, id = nonceId(o);
        while (getline(iss, line))
        {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                line.pop_back();
            if (line == id)
                return true;
        }
        return false;
    }

    void nonceRecord(const string& dbPath, const Opts& o)
    {
        if (!(o.mode == "ctr" || o.mode == "ccm" || o.mode == "gcm"))
            return;

        ofstream ofp(dbPath, ios::app);
        if (!ofp)
            throw Error("cannot update nonce registry: " + dbPath);

        ofp << nonceId(o) << "\n";
        ofp.close();
    }

    // JSON parser
    vector<map<string, string>> parseJsonObj(const string& s)
    {
        vector<map<string, string>> out;
        size_t i = 0;
        while ((i = s.find('{', i)) != string::npos)
        {
            size_t j = s.find('}', i);
            if (j == string::npos) throw Error("malformed JSON: missing '}'");
            string body = s.substr(i + 1, j - i - 1);
            map<string, string> kv;
            size_t p = 0;
            while (true)
            {
                size_t k1 = body.find('"', p);
                if (k1 == string::npos)
                    break;
                size_t k2 = body.find('"', k1 + 1);

                if (k2 == string::npos)
                    throw Error("malformed JSON key");

                string key = body.substr(k1 + 1, k2 - k1 - 1);
                size_t c = body.find(':', k2);

                if (c == string::npos)
                    throw Error("malformed JSON: missing ':'");

                size_t v = c + 1;
                while (v < body.size() && std::isspace(static_cast<unsigned char>(body[v])))
                    v++;

                string val;
                if (v < body.size() && body[v] == '"')
                {
                    size_t e = body.find('"', v + 1);
                    if (e == string::npos)
                        throw Error("malformed JSON string");

                    val = body.substr(v + 1, e - v - 1);
                    p = e + 1;
                }
                else
                {
                    size_t e = body.find(',', v);
                    if (e == string::npos)
                        e = body.size();

                    val = body.substr(v, e - v);
                    while (!val.empty() && std::isspace(static_cast<unsigned char>(val.back())))
                        val.pop_back();

                    p = e;
                }
                kv[key] = val;
            }
            out.push_back(kv);
            i = j + 1;
        }
        if (out.empty())
            throw Error("malformed JSON: no objects");

        return out;
    }

    string makeJsonObj(const vector<pair<string, string>>& kv)
    {
        string s = "{\n";
        for (size_t i = 0; i < kv.size(); ++i)
        {
            s += "  \"" + kv[i].first + "\": \"" + kv[i].second + "\"";
            s += (i + 1 < kv.size()) ? ",\n" : "\n";
        }
        return s + "}\n";
    }
}

// =============================================================================
// DLL - C API 
// =============================================================================
#if defined(NT_BUILD_DLL)

using namespace aestool;

string S(const uint8_t* p, size_t n) 
{ 
    return (p && n) ? string(reinterpret_cast<const char*>(p), n) : 
    string(); 
}

uint8_t* dup(const string& s, size_t* n)
{
    *n = s.size();
    uint8_t* p = static_cast<uint8_t*>(malloc(s.empty() ? 1 : s.size()));
    if (p && !s.empty()) memcpy(p, s.data(), s.size());
    return p;
}

Opts mkOpts(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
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


// return: 0 ok, 1 loi dau vao, 2 giai ma/xac thuc that bai. Bo nho tra ve phai giai phong bang nt_free.
NT_API int nt_aes_encrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, size_t tagLen, const uint8_t* pt, size_t ptLen,
                          uint8_t** outCt, size_t* outCtLen, uint8_t** outTag, size_t* outTagLen)
{
    try
    {
        if (!outCt || !outCtLen || !outTag || !outTagLen) 
            return 1;
        Cipher r = encrypt(mkOpts(mode, key, keyLen, iv, ivLen, aad, aadLen, tagLen), S(pt, ptLen));
        *outCt = dup(r.text, outCtLen);
        *outTag = dup(r.tag, outTagLen);
        return (*outCt && *outTag) ? 0 : 1;
    }
    catch (...) { return 1; }
}

NT_API int nt_aes_decrypt(const char* mode, const uint8_t* key, size_t keyLen, const uint8_t* iv, size_t ivLen,
                          const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t ctLen,
                          const uint8_t* tag, size_t tagLen, uint8_t** outPt, size_t* outPtLen)
{
    try
    {
        if (!outPt || !outPtLen) 
            return 1;
        string pt = decrypt(mkOpts(mode, key, keyLen, iv, ivLen, aad, aadLen, tagLen), S(ct, ctLen), S(tag, tagLen));
        *outPt = dup(pt, outPtLen);
        return *outPt ? 0 : 1;
    }
    catch (const Error& e)
    {
        string m = e.what();
        return (m == "decryption failed" || m == "authentication failed") ? 2 : 1;
    }
    catch (...) { return 1; }
}

NT_API int nt_random_bytes(uint8_t* out, size_t n)
{
    try { string r = randomBytes(n); if (n) memcpy(out, r.data(), n); return 0; }
    catch (...) { return 1; }
}

NT_API void nt_free(void* p) 
{ 
    free(p);
 }

#endif 

// =============================================================================
// EXE - CLI 
// =============================================================================
#if defined(NT_BUILD_EXE)

using namespace aestool;

// Ma thoat: 0 OK | 1 loi dau vao/cu phap | 2 giai ma / xac thuc that bai | 3 KAT fail
static const int EXIT_OK = 0, EXIT_USAGE = 1, EXIT_AUTH = 2, EXIT_KAT = 3;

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

static const set<string> BOOL_FLAGS = {"aead", "allow-ecb", "verbose", "hex", "quick", "help"};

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
R"(aestool - AES (Crypto++) Lab 1

  aestool keygen  --bits 128|192|256 [--hex] --out key.bin
  aestool encrypt --mode ecb|cbc|ofb|cfb|ctr|xts|ccm|gcm (--in F | --text "..")
                  (--key F | --key-hex H) [--iv F|HEX | --nonce F|HEX] [--aead]
                  [--aad F | --aad-text S] [--tag-len 4|8|16 (ccm)] [--out F]
                  [--meta F.json] [--encode hex|base64|raw] [--allow-ecb]
                  [--nonce-db F]
  aestool decrypt --mode .. (--in F | --text ENCODED_CT) (--key..) [--iv ..]
                  [--tag-hex H] [--aad..] [--meta F.json] [--out F]
  aestool --kat vectors.json        (hoac: aestool kat --kat vectors.json)
  aestool bench   [--runs 30] [--out bench.csv] [--quick]
Exit code: 0 ok, 1 input error, 2 decrypt/auth failure, 3 KAT failure
)";
}

// helpers ================
static string encodeOut(const string& s, const string& enc)
{
    if (enc == "hex") return toHex(s);
    if (enc == "base64") return toB64(s);
    if (enc == "raw") return s;
    throw Error("--encode must be hex|base64|raw");
}

static string decodeIn(const string& s, const string& enc)
{
    if (enc == "hex") return fromHex(s);
    if (enc == "base64") return fromB64(s);
    if (enc == "raw") return s;
    throw Error("--encode must be hex|base64|raw");
}

static string loadKey(const Args& a)
{
    if (a.has("key-hex")) return fromHex(a.get("key-hex"));
    if (a.has("key")) return loadKeyFile(a.get("key"));
    throw Error("missing --key or --key-hex");
}

// --iv / --nonce: ten file (raw hoac hex) hoac chuoi hex truc tiep
static bool loadIv(const Args& a, string& iv)
{
    string v = a.has("iv") ? a.get("iv") : a.get("nonce");
    if (v.empty()) return false;
    if (fileExists(v))
    {
        string d = readFile(v);
        string t;
        for (char c : d) if (!isspace(static_cast<unsigned char>(c))) t.push_back(c);
        bool allHex = !t.empty() && all_of(t.begin(), t.end(), [](unsigned char c) { return isxdigit(c); });
        iv = (allHex && t.size() % 2 == 0 && d.size() != t.size() / 2) ? fromHex(t) : d;
    }
    else
    {
        iv = fromHex(v);
    }
    return true;
}

static string loadAad(const Args& a)
{
    if (a.has("aad")) return readFile(a.get("aad"));
    if (a.has("aad-text")) return a.get("aad-text");
    return "";
}

static string loadInput(const Args& a, bool decrypting)
{
    if (a.has("in") && a.has("text")) throw Error("use only one of --in / --text");
    if (a.has("in")) return readFile(a.get("in"));
    if (a.has("text")) return decrypting ? decodeIn(a.get("text"), a.get("encode", "hex")) : a.get("text");
    throw Error("missing --in or --text");
}

// keygen ================
static int cmdKeygen(const Args& a)
{
    int bits = stoi(a.get("bits", "256"));
    if (bits != 128 && bits != 192 && bits != 256 && bits != 512) throw Error("--bits must be 128|192|256 (512 for XTS)");
    if (!a.has("out")) throw Error("missing --out");
    string k = randomBytes(static_cast<size_t>(bits / 8));
    writeFile(a.get("out"), a.flag("hex") ? storeHexKeyFile(k) : k);
    cout << "Key (" << bits << " bits) written to " << a.get("out") << "\n"
         << "WARNING: protect this file (chmod 600); never commit real keys.\n";
    return EXIT_OK;
}

// encrypt ================
static int cmdEncrypt(const Args& a)
{
    Opts o;
    o.mode = a.get("mode");
    if (!validMode(o.mode)) throw Error("--mode must be ecb|cbc|ofb|cfb|ctr|xts|ccm|gcm");
    if (isAead(o.mode) && !a.flag("aead")) throw Error("mode " + o.mode + " is AEAD: pass --aead");
    if (!isAead(o.mode) && a.flag("aead")) throw Error("--aead only valid with ccm|gcm");
    if (!isAead(o.mode) && (a.has("aad") || a.has("aad-text"))) throw Error("AAD only valid with --aead modes");
    o.key = loadKey(a);
    o.aad = loadAad(a);
    if (a.has("tag-len"))
    {
        if (o.mode != "ccm") throw Error("--tag-len only valid for ccm");
        o.tagLen = stoul(a.get("tag-len"));
    }
    string pt = loadInput(a, false);

    if (o.mode == "ecb")
    {
        cerr << "WARNING: ECB leaks plaintext patterns and is NOT semantically secure. Do not use for real data.\n";
        if (pt.size() > 16 * 1024 && !a.flag("allow-ecb"))
            throw Error("ECB blocked for inputs > 16 KiB (override with --allow-ecb)");
    }
    // IV / nonce
    bool given = loadIv(a, o.iv);
    if (o.mode == "ecb")
    {
        if (given) throw Error("ECB does not use an IV");
    }
    else if (!given)
    {
        o.iv = randomBytes(defaultIvLen(o.mode));   // AutoSeededRandomPool
        if (a.flag("verbose")) cerr << "[info] IV/nonce auto-generated (" << o.iv.size() << " bytes)\n";
    }
    if (!keyLenOk(o.mode, o.key.size())) throw Error("invalid key length for mode " + o.mode);
    if (!ivLenOk(o.mode, o.iv.size())) throw Error("invalid IV/nonce length for mode " + o.mode);

    // Nonce-reuse protection
    const string db = a.get("nonce-db", ".aestool_nonces");
    if (nonceUsed(db, o)) throw Error("REJECTED: this (key, nonce) pair was already used (nonce reuse is catastrophic)");

    Cipher r = encrypt(o, pt);
    nonceRecord(db, o);

    const string enc = a.get("encode", "hex");
    if (a.has("out"))
    {
        writeFile(a.get("out"), r.text);                       // ciphertext raw
        string meta = a.get("meta", a.get("out") + ".json");
        vector<pair<string, string>> kv = {
            {"alg", algName(o.mode, o.key.size())}, {"mode", o.mode}, {"iv", toHex(o.iv)}};
        if (isAead(o.mode))
        {
            kv.push_back({"aad", toHex(o.aad)});
            kv.push_back({"tag", toHex(r.tag)});
            kv.push_back({"tag_len", to_string(r.tag.size())});
        }
        writeFile(meta, makeJsonObj(kv));
        cerr << "ciphertext -> " << a.get("out") << " ; header -> " << meta << "\n";
    }
    if (enc == "raw") { if (!a.has("out")) cout << r.text; }
    else
    {
        cout << "alg:        " << algName(o.mode, o.key.size()) << "\n";
        if (!o.iv.empty()) cout << "iv:         " << toHex(o.iv) << "\n";
        cout << "ciphertext: " << encodeOut(r.text, enc) << "\n";
        if (isAead(o.mode)) cout << "tag:        " << toHex(r.tag) << "\n";
    }
    return EXIT_OK;
}

// decrypt ================
static int cmdDecrypt(const Args& a)
{
    Opts o;
    map<string, string> meta;
    string metaPath = a.get("meta", a.has("in") ? a.get("in") + ".json" : "");
    if (!metaPath.empty() && fileExists(metaPath)) meta = parseJsonObj(readFile(metaPath)).at(0);

    o.mode = a.get("mode", meta.count("mode") ? meta["mode"] : "");
    if (!validMode(o.mode)) throw Error("--mode must be ecb|cbc|ofb|cfb|ctr|xts|ccm|gcm");
    if (meta.count("mode") && meta["mode"] != o.mode) throw Error("header mode does not match --mode");
    if (isAead(o.mode) && !a.flag("aead")) throw Error("mode " + o.mode + " is AEAD: pass --aead");
    o.key = loadKey(a);
    if (a.has("aad") || a.has("aad-text")) o.aad = loadAad(a);
    else if (meta.count("aad")) o.aad = fromHex(meta["aad"]);
    if (!loadIv(a, o.iv))
    {
        if (o.mode == "ecb") o.iv.clear();
        else if (meta.count("iv")) o.iv = fromHex(meta["iv"]);
        else throw Error("missing IV/nonce (no --iv and no header)");
    }
    string tag;
    if (isAead(o.mode))
    {
        if (a.has("tag-hex")) tag = fromHex(a.get("tag-hex"));
        else if (meta.count("tag")) tag = fromHex(meta["tag"]);
        else throw Error("missing authentication tag");
        o.tagLen = tag.size();
    }
    string ct = loadInput(a, true);
    string pt = decrypt(o, ct, tag);   // throw Error neu that bai -> khong ghi file

    if (a.has("out"))
    {
        writeFile(a.get("out"), pt);
        cerr << "plaintext -> " << a.get("out") << "\n";
    }
    else if (a.has("encode"))
    {
        cout << encodeOut(pt, a.get("encode")) << "\n";
    }
    else
    {
        cout << pt << "\n";
    }
    return EXIT_OK;
}

// KAT ================
static int cmdKat(const string& path)
{
    auto vecs = parseJsonObj(readFile(path));
    int pass = 0, fail = 0;
    for (auto& v : vecs)
    {
        string name = v.count("name") ? v["name"] : "(unnamed)";
        bool ok = false;
        try
        {
            Opts o;
            o.mode = v.at("mode");
            o.key = fromHex(v.at("key"));
            o.iv = v.count("iv") ? fromHex(v["iv"]) : "";
            o.aad = v.count("aad") ? fromHex(v["aad"]) : "";
            o.pkcs = false;     // vector NIST khong co padding
            string pt = fromHex(v.at("pt")), ct = fromHex(v.at("ct"));
            string tag = v.count("tag") ? fromHex(v["tag"]) : "";
            if (!tag.empty()) o.tagLen = tag.size();
            Cipher r = encrypt(o, pt);
            bool encOk = (r.text == ct) && (r.tag == tag);
            bool decOk = (decrypt(o, ct, tag) == pt);
            ok = encOk && decOk;
        }
        catch (const exception&)
        {
            ok = false;
        }
        cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
        ok ? ++pass : ++fail;
    }
    cout << "---- KAT summary: " << pass << " passed, " << fail << " failed, " << (pass + fail) << " total\n";
    return fail ? EXIT_KAT : EXIT_OK;
}

// bench ================
struct Stats { double mean, median, sd, ci95; };
static Stats stats(vector<double> x)
{
    size_t n = x.size();
    double m = 0;
    for (double v : x) m += v;
    m /= static_cast<double>(n);
    double ss = 0;
    for (double v : x) ss += (v - m) * (v - m);
    double sd = n > 1 ? sqrt(ss / static_cast<double>(n - 1)) : 0;
    sort(x.begin(), x.end());
    double med = n % 2 ? x[n / 2] : (x[n / 2 - 1] + x[n / 2]) / 2;
    double df = n > 1 ? static_cast<double>(n - 1) : 1;
    double t = 1.96 + 2.4 / df;      // xap xi gia tri t (chinh xac ~1% voi df>=9)
    return {m, med, sd, t * sd / sqrt(static_cast<double>(n))};
}

static int cmdBench(const Args& a)
{
    using clk = chrono::steady_clock;
    const int runs = stoi(a.get("runs", "30"));
    const bool quick = a.flag("quick");
    if (runs < 2)
        throw Error("--runs must be >= 2");

    vector<size_t> sizes = {1 << 10, 4 << 10, 16 << 10, 256 << 10, 1 << 20, 8 << 20};
    vector<string> modes = {"ecb", "cbc", "cfb", "ofb", "ctr", "xts", "ccm", "gcm"};

    string filePt = "";
    bool hasIn = a.has("in");
    if (hasIn)
    {
        filePt = readFile(a.get("in"));
        if (filePt.size() < 16)
            throw Error("input file size must be >= 16 bytes");
        sizes = {filePt.size()};
    }

    if (a.has("mode"))
    {
        string m = a.get("mode");
        if (!validMode(m))
            throw Error("--mode must be ecb|cbc|ofb|cfb|ctr|xts|ccm|gcm");
        modes = {m};
    }
    if (a.has("size"))
    {
        size_t sz = stoull(a.get("size"));
        if (sz < 16)
            throw Error("--size must be >= 16 bytes");
        sizes = {sz};
    }

    const bool fixedKey = a.has("key") || a.has("key-hex");
    string userKey;
    if (fixedKey)
    {
        userKey = loadKey(a);
        for (auto& m : modes)
            if (!keyLenOk(m, userKey.size()))
                throw Error("invalid key length for mode " + m);
    }

    const size_t maxOps = stoull(a.get("max-ops", "500"));
    if (maxOps < 1)
        throw Error("--max-ops must be >= 1");

    const double warmSec = a.has("warmup") ? stod(a.get("warmup")) : (quick ? 0.1 : 0.5);
    if (warmSec < 0)
        throw Error("--warmup must be >= 0");

    string csv = "mode,dir,size_bytes,ops_per_block,runs,thr_mean_MBps,thr_median_MBps,thr_sd,thr_ci95,lat_mean_us,lat_median_us,lat_sd,lat_ci95\n";
    cout << "mode dir  size      MB/s(mean ± CI95)      latency us/op (mean)      runs\n";

    for (auto& m : modes) for (int dir = 0; dir < 2; ++dir) for (size_t sz : sizes)
    {
        Opts o;
        o.mode = m;
        o.key = fixedKey ? userKey : randomBytes(m == "xts" ? 64 : 32);
        o.iv = randomBytes(defaultIvLen(m));
        if (m == "ccm") o.tagLen = 16;

        string pt;
        if (hasIn)
        {
            pt = filePt;
        }
        else
        {
            pt.resize(sz);
            string tmp = randomBytes(1024);
            for (size_t i = 0; i < sz; ++i) pt[i] = tmp[i % 1024];
        }

        Cipher ref = encrypt(o, pt);

        auto op = [&]()
        {
            if (dir == 0) { volatile size_t s = encrypt(o, pt).text.size(); (void)s; }
            else          { volatile size_t s = decrypt(o, ref.text, ref.tag).size(); (void)s; }
        };

        int ops = static_cast<int>(max<size_t>(1, min<size_t>(maxOps, (quick ? 4u : 32u) * (1u << 20) / sz)));

        {
            auto w0 = clk::now();
            int n = 0;
            while (n < ops || chrono::duration<double>(clk::now() - w0).count() < warmSec)
            {
                op();
                ++n;
            }
        }

        vector<double> thr, lat;
        for (int r = 0; r < runs; ++r)
        {
            auto t0 = clk::now();
            for (int i = 0; i < ops; ++i) op();
            double sec = chrono::duration<double>(clk::now() - t0).count();
            lat.push_back(sec / ops * 1e6);
            thr.push_back(static_cast<double>(sz) * ops / sec / 1e6);
        }

        Stats T = stats(thr), L = stats(lat);
        csv += m + "," + (dir ? "dec" : "enc") + "," + to_string(sz) + "," + to_string(ops) + "," + to_string(runs) + "," +
               to_string(T.mean) + "," + to_string(T.median) + "," + to_string(T.sd) + "," + to_string(T.ci95) + "," +
               to_string(L.mean) + "," + to_string(L.median) + "," + to_string(L.sd) + "," + to_string(L.ci95) + "\n";
        printf("%-4s %-4s %-9zu %9.1f ± %-7.1f      %10.2f             %d\n",
               m.c_str(), dir ? "dec" : "enc", sz, T.mean, T.ci95, L.mean, runs);
        fflush(stdout);
    }

    if (a.has("out")) { writeFile(a.get("out"), csv); cout << "CSV -> " << a.get("out") << "\n"; }
    return EXIT_OK;
}

// main ================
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
    catch (const Error& e)
    {
        string m = e.what();
        cerr << "ERROR: " << m << "\n";
        bool authFail = (m == "decryption failed" || m == "authentication failed");
        return authFail ? EXIT_AUTH : EXIT_USAGE;
    }
    catch (const exception& e)
    {
        cerr << "ERROR: invalid input (" << e.what() << ")\n";   // fail closed
        return EXIT_USAGE;
    }
}

#endif 