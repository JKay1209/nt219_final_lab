#pragma once

#include "aes.hpp"
#include <memory>
#include <optional>
#include <string>

using namespace std;

namespace aes_crypto::aesmodes {   
    class SP_800_38A {
        public:
            static constexpr size_t BLOCK_SIZE = 16;

            SP_800_38A(const Bytes& key, unique_ptr<BlockCipher> cipher, bool verbose = false);

            static Bytes ensureBytes(const string& s);
            static Bytes utf8ToBytes(const string& s);
            static string bytesToUtf8(const Bytes& b);  
            static Bytes binaryToBytes(const string& bits);
            static string bytesToBinary(const Bytes& b);  

            static Bytes pkcs7Padding(const Bytes& data);
            static Bytes pkcs7Unpadding(const Bytes& data);  

            const optional<Bytes>& lastIv() const { return iv_; }

            //  ECB
            Bytes ecbEncrypt(const Bytes& plaintext, bool pad = true) const;
            Bytes ecbDecrypt(const Bytes& ciphertext, bool unpad = true) const;

            //  CBC
            Bytes cbcEncrypt(const Bytes& plaintext, const optional<Bytes>& iv = nullopt,
                            bool prependIv = true, bool pad = true);
            Bytes cbcDecrypt(const Bytes& ciphertext, const optional<Bytes>& iv = nullopt,
                            bool hasIv = true, bool unpad = true) const;

            //  CFB 
            Bytes cfbEncrypt(const Bytes& plaintext, const optional<Bytes>& iv = nullopt,
                            int segmentSize = 128, bool prependIv = true);
            Bytes cfbDecrypt(const Bytes& ciphertext, const optional<Bytes>& iv = nullopt,
                            bool hasIv = true, int segmentSize = 128) const;

            //  OFB
            Bytes ofbEncrypt(const Bytes& plaintext, const optional<Bytes>& iv = nullopt,
                            bool prependIv = true);
            Bytes ofbDecrypt(const Bytes& ciphertext, const optional<Bytes>& iv = nullopt,
                            bool hasIv = true) const;

            //  CTR
            Bytes ctrEncrypt(const Bytes& plaintext, const optional<Bytes>& iv = nullopt,
                            bool prependIv = true);
            Bytes ctrDecrypt(const Bytes& ciphertext, const optional<Bytes>& iv = nullopt,
                            bool hasIv = true) const;

        private:
            Bytes key_;
            unique_ptr<BlockCipher> cipher_;
            bool verbose_;
            optional<Bytes> iv_;

            static void requireBlockMultiple(const Bytes& data, const char* name);
            static void requireExactBlock(const Bytes& data, const char* name);
            static void checkSegmentSize(int segmentSize);

            Bytes freshIv(const optional<Bytes>& iv, const char* name = "iv");

            static void splitIv(const Bytes& input, const optional<Bytes>& iv, bool hasIv,
                                size_t minTotal, const char* modeName, Bytes& ivOut, Bytes& bodyOut);
    };
}