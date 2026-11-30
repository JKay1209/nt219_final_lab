#pragma once

#if defined(BUILD_EXE) && defined(BUILD_DLL)
    #error "Select only one: BUILD_EXE or BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif

#if defined(BUILD_DLL)

    #if defined(_WIN32)
        #define API extern "C" __declspec(dllexport)
    #else
        #define API extern "C" __attribute__((visibility("default")))
    #endif

#else

    #define API extern "C"

#endif

#include "cryptopp.hpp"

#include <string>
#include <vector>
#include <stdexcept>
#include <map>

using namespace std;

namespace aestool
{
    class Error : public runtime_error 
    {
        using runtime_error::runtime_error;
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