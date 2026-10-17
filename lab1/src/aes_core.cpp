#include "aes_core.hpp"
#include "cryptopp.hpp"

#include <iostream>
#include <fstream>
#include <sstream>

using namespace std;

namespace aestool
{
    // helper convert string to CryptoPP::byte*
    static const CryptoPP::byte* P(const string& s)
    {
        return reinterpret_cast<const CryptoPP::byte*>(s.data());
    }

    // encoding text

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

        // clean input
        // remove whitespace
        for(char c : in)
            if (!isspace(static_cast<CryptoPP::byte>(c))) 
                hex.push_back(c);

        // check valid length
        if (hex.size() % 2)
            throw Error("invalid hex length");

        // check valid characters
        for(char c : hex)
            if (!isxdigit(static_cast<CryptoPP::byte>(c)))
                throw Error("invalid hex character");

        string str;
        CryptoPP::StringSource(hex, true, new CryptoPP::HexDecoder(new CryptoPP::StringSink(str)));  
        return str;
    }

    // convert string to lowercase base64 string
    string toB64(const string& str)
    {
        string b64;
        CryptoPP::StringSource(str, true, new CryptoPP::Base64Encoder(new CryptoPP::StringSink(b64), false));  
        return b64;
    }

    string fromB64(const string& in)
    {
        string b64;
        
        // clean input
        // remove whitespace 
        for(char c : in)
            if (!isspace(static_cast<CryptoPP::byte>(c))) 
                b64.push_back(c);
        
        // check valid length
        if (b64.size() % 4)
            throw Error("invalid base64 length");

        // check valid characters
        for(char c : b64)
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
        // open file and overwrite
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

    // genberate random bytes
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
        for (string x : modes)
            if (m == x) 
                return true;
        return false;
    }

    bool isAead(const string& m)
    {
        // AEAD modes : CCM and GCM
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
        
        // convert to uppercase
        transform(temp.begin(), temp.end(), temp.begin(),
                  [](unsigned char c) { return std::toupper(c); });

        // indentify num of bits of mode
        size_t bits = (m == "xts" ? keyLen / 2 : keyLen) * 8;

        string name = "AES-" + to_string(bits) + "-" + temp;
        return name;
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
        
        //false: not add AAD into ciphertext
        CryptoPP::AuthenticatedEncryptionFilter ef(e, new CryptoPP::StringSink(ciphertext), false, static_cast<int>(tagLen)); 

        // handle chanel for AAD
        ef.ChannelPut(CryptoPP::AAD_CHANNEL, P(aad), aad.size());
        ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);

        // handle chanel for plaintext
        ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, P(pt), pt.size());
        ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);

        return ciphertext;
    }

    static string AEAD_Decrypt(CryptoPP::AuthenticatedSymmetricCipher& d, const string& aad, const string& ct, const string& tag)
    {
        string in = ct + tag;
        string plaintext; 
        
        CryptoPP::AuthenticatedDecryptionFilter df(d, new CryptoPP::StringSink(plaintext), CryptoPP::AuthenticatedDecryptionFilter::DEFAULT_FLAGS, static_cast<size_t>(tag.size()));
        
        // handle chanel for AAD
        df.ChannelPut(CryptoPP::AAD_CHANNEL, P(aad), aad.size());
        df.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
        
        // handle chanel for ciphertext and tag
        df.ChannelPut(CryptoPP::DEFAULT_CHANNEL, P(in), in.size());
        df.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);

        return plaintext;
    }

    template <unsigned tag_len>
    static Cipher CCM_Encrypt(const Opts& o, const string& pt) {
        typename CryptoPP::CCM<CryptoPP::AES, tag_len>::Encryption e;
        e.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
        e.SpecifyDataLengths(o.aad.size(), pt.size(), 0);

        string text = AEAD_Encrypt(e, o.aad, pt, tag_len);
        string ciphertext = text.substr(0, text.size() - tag_len);
        string tag = text.substr(text.size() - tag_len);
        Cipher cipher = {ciphertext, tag};

        return cipher;
    }

    template <unsigned tag_len>
    static string CCM_Decrypt(const Opts& o, const string& ct, const string& tag) {
        typename CryptoPP::CCM<CryptoPP::AES, tag_len>::Decryption d;
        d.SetKeyWithIV(P(o.key), o.key.size(), P(o.iv), o.iv.size());
        d.SpecifyDataLengths(o.aad.size(), ct.size(), 0);

        string plaintext = AEAD_Decrypt(d, o.aad, ct, tag);

        return plaintext;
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
                string ciphertext = text.substr(0, text.size() - 16);
                string tag = text.substr(text.size() - 16);
                Cipher cipher = {ciphertext, tag};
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
                string plaintext = AEAD_Decrypt(d, o.aad, ct, tag);
                return plaintext;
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
