#include "aes.hpp"
#include "sp800_38a.hpp"
#include "sp800_38c.hpp"
#include "sp800_38d.hpp"

#include <catch2/catch_test_macros.hpp>
#include <fstream>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>

#ifndef KAT_FILE
#define KAT_FILE "kat/vectors.json"   
#endif

using namespace aes_crypto;
using namespace aes_crypto::aesmodes;
using namespace std;

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------
static Bytes fromHex(const string& h) {
    if (h.size() % 2) throw invalid_argument("odd hex length");
    Bytes out;
    for (size_t i = 0; i < h.size(); i += 2)
        out.push_back(static_cast<uint8_t>(stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

static Bytes bytesOf(const string& s) { return Bytes(s.begin(), s.end()); }
string MSG = "AES lab 2 - test sample message: Hello world!!!";

// Adapter AES (tự cài) -> giao diện BlockCipher của các mode
class aesBC : public BlockCipher {
    public:
        explicit aesBC(const Bytes& key) : aes(key) {}
        void encryptBlock(const uint8_t* in, uint8_t* out) {
            Bytes o = aes.encrypt(Bytes(in, in + 16));
            copy(o.begin(), o.end(), out);
        }
        void decryptBlock(const uint8_t* in, uint8_t* out) {
            Bytes o = aes.decrypt(Bytes(in, in + 16));
            copy(o.begin(), o.end(), out);
        }
    private:
        mutable aes_crypto::aes aes;
};

static SP_800_38A mkA(const Bytes& key) { 
    return SP_800_38A(key, make_unique<aesBC>(key)); 
}
static SP_800_38D mkD(const Bytes& key) { 
    return SP_800_38D(key, make_unique<aesBC>(key)); 
}

// ------------------------------------------------------------------
// Đọc kat/vectors.json
// ------------------------------------------------------------------
using Vec = map<string, string>;

static vector<Vec> loadVectors(const string& path) {
    ifstream f(path);
    if (!f) throw runtime_error("cannot open " + path);
    stringstream ss; ss << f.rdbuf();
    const string txt = ss.str();

    vector<Vec> out;
    const regex kv("\"(\\w+)\"\\s*:\\s*\"([^\"]*)\"");
    size_t pos = 0;
    while ((pos = txt.find('{', pos)) != string::npos) {
        size_t end = txt.find('}', pos);
        if (end == string::npos) throw runtime_error("malformed JSON");
        string obj = txt.substr(pos, end - pos);
        Vec v;
        for (sregex_iterator it(obj.begin(), obj.end(), kv), e; it != e; ++it)
            v[(*it)[1]] = (*it)[2];
        out.push_back(v);
        pos = end + 1;
    }
    return out;
}

static void runVector(const Vec& v) {
    auto g = [&](const char* k) { auto it = v.find(k); return it == v.end() ? string() : it->second; };
    const string mode = g("mode");
    const Bytes key = fromHex(g("key")), iv = fromHex(g("iv")), aad = fromHex(g("aad"));
    const Bytes pt = fromHex(g("pt")), ct = fromHex(g("ct")), tag = fromHex(g("tag"));

    if (mode == "aes") {
        aes_crypto::aes a(key);
        CHECK(a.encrypt(pt) == ct);
        CHECK(a.decrypt(ct) == pt);
    } 
    else if (mode == "ecb") {
        auto m = mkA(key);
        CHECK(m.ecbEncrypt(pt, false) == ct);
        CHECK(m.ecbDecrypt(ct, false) == pt);
    } 
    else if (mode == "cbc") {
        auto m = mkA(key);
        CHECK(m.cbcEncrypt(pt, iv, false, false) == ct);
        CHECK(m.cbcDecrypt(ct, iv, false, false) == pt);
    }
    else if (mode == "cfb") {
        const int seg = g("seg").empty() ? 128 : stoi(g("seg"));
        auto m = mkA(key);
        CHECK(m.cfbEncrypt(pt, iv, seg, false) == ct);
        CHECK(m.cfbDecrypt(ct, iv, false, seg) == pt);
    } 
    else if (mode == "ofb") {
        auto m = mkA(key);
        CHECK(m.ofbEncrypt(pt, iv, false) == ct);
        CHECK(m.ofbDecrypt(ct, iv, false) == pt);
    } 
    else if (mode == "ctr") {
        auto m = mkA(key);
        CHECK(m.ctrEncrypt(pt, iv, false) == ct);
        CHECK(m.ctrDecrypt(ct, iv, false) == pt);
    } 
    else if (mode == "gcm") {
        auto m = mkD(key);
        Bytes expected = ct; expected.insert(expected.end(), tag.begin(), tag.end());
        Bytes out = m.gcmEncrypt(pt, aad, iv, tag.size(), false);
        CHECK(out == expected);
        CHECK(m.gcmDecrypt(expected, aad, iv, false, 0, tag.size()) == pt);
    } 
    else if (mode == "ccm") {
        SP_800_38C m(key);
        Bytes expected = ct; expected.insert(expected.end(), tag.begin(), tag.end());
        Bytes out = m.ccm_encrypt(pt, aad, iv, static_cast<int>(tag.size()), false);
        CHECK(out == expected);
        CHECK(m.ccm_decrypt(expected, aad, iv, false, iv.size(), static_cast<int>(tag.size())) == pt);
    } 
    else {
        FAIL("unknown mode in vectors.json: " << mode);
    }
}

TEST_CASE("KAT: vectors.json (FIPS-197, SP800-38A/C/D)") {
    auto vecs = loadVectors(KAT_FILE);
    REQUIRE_FALSE(vecs.empty());
    for (const auto& v : vecs) {
        DYNAMIC_SECTION(v.at("name")) { runVector(v); }
    }
}

// ------------------------------------------------------------------
// Round-trip
// ------------------------------------------------------------------
TEST_CASE("AES core: round trip 128/192/256") {
    for (size_t klen : {16u, 24u, 32u}) {
        Bytes key = randomBytes(klen), blk = randomBytes(16);
        aes_crypto::aes a(key);
        REQUIRE(a.decrypt(a.encrypt(blk)) == blk);
    }
}

TEST_CASE("round trip all modes, all key sizes, partial final block") {
    for (size_t klen : {16u, 24u, 32u}) {
        Bytes key = randomBytes(klen);
        Bytes pt = bytesOf(MSG);
        auto a = mkA(key);

        REQUIRE(a.ecbDecrypt(a.ecbEncrypt(pt)) == pt);
        REQUIRE(a.cbcDecrypt(a.cbcEncrypt(pt)) == pt);
        for (int seg : {8, 64, 128})
            REQUIRE(a.cfbDecrypt(a.cfbEncrypt(pt, nullopt, seg), nullopt, true, seg) == pt);
        REQUIRE(a.ofbDecrypt(a.ofbEncrypt(pt)) == pt);
        REQUIRE(a.ctrDecrypt(a.ctrEncrypt(pt)) == pt);

        auto d = mkD(key);
        REQUIRE(d.gcmDecrypt(d.gcmEncrypt(pt, Bytes{'h'})) == pt);   // thiếu AAD => fail, xem negative test
    }
}