#pragma once

#include "cryptopp.hpp"

#include <string>
#include <vector>
#include <stdexcept>
#include <map>

using namespace std;

namespace aestool
{
    class Error : public std::runtime_error 
    {
        using std::runtime_error::runtime_error;
    };

    // encoding / decoding text
    string toHex(const string& s);
    string fromHex(const string& h);
    string toB64(const string& s);
    string fromB64(const string& b);

    // file IO
    string readFile(const string& path);
    void writeFile(const string& path, const string& data);
    bool fileExists(const string& path);

    // generate random bytes
    string randomBytes(size_t n);

    // Mode Information 
    bool validMode(const string& m);
    bool isAead(const string& m);
    bool keyLenOk(const string& m, size_t n);
    bool ivLenOk(const string& m, size_t n);
    size_t defaultIvLen(const string& m);
    string algName(const string& m, size_t keyLen);

    // options encrypt / decrypt
    struct Opts
    {
        string mode, key, iv, aad;
        size_t tagLen = 16;
        bool pkcs = true;
    };

    struct Cipher
    {
        string text, tag;
    };

    Cipher encrypt(const Opts& o, const string& pt);
    string decrypt(const Opts& o, const string& ct, const string& tag);

    // load key from file
    string loadKeyFile(const string& path);
    string storeHexKeyFile(const string& key);

    // nonce usage
    bool nonceUsed(const string& dbPath, const Opts& o);
    void nonceRecord(const string& dbPath, const Opts& o);

    // handle JSON
    vector<map<string, string>> parseJsonObj(const string& s);
    string makeJsonObj(const vector<pair<string, string>>& obj);
}