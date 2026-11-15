#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace aesmodes 
{
    using Bytes = std::vector<std::uint8_t>;

    class BlockCipher 
    {
        public:
            virtual ~BlockCipher() = default;
            virtual void encryptBlock(const std::uint8_t* in16, std::uint8_t* out16) const = 0;
            virtual void decryptBlock(const std::uint8_t* in16, std::uint8_t* out16) const = 0;
    };

    class SP_800_38A 
    {
        public:
            static constexpr std::size_t BLOCK_SIZE = 16;

            SP_800_38A(const Bytes& key, std::unique_ptr<BlockCipher> cipher, bool verbose = false);

            static Bytes ensureBytes(const std::string& s);
            static Bytes utf8ToBytes(const std::string& s);
            static std::string bytesToUtf8(const Bytes& b);  
            static Bytes binaryToBytes(const std::string& bits);
            static std::string bytesToBinary(const Bytes& b);  

            static Bytes pkcs7Padding(const Bytes& data);
            static Bytes pkcs7Unpadding(const Bytes& data);  

            const std::optional<Bytes>& lastIv() const { return iv_; }

            //  ECB
            Bytes ecbEncrypt(const Bytes& plaintext, bool pad = true) const;
            Bytes ecbDecrypt(const Bytes& ciphertext, bool unpad = true) const;

            //  CBC
            Bytes cbcEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv = std::nullopt,
                            bool prependIv = true, bool pad = true);
            Bytes cbcDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv = std::nullopt,
                            bool hasIv = true, bool unpad = true) const;

            //  CFB 
            Bytes cfbEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv = std::nullopt,
                            int segmentSize = 128, bool prependIv = true);
            Bytes cfbDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv = std::nullopt,
                            bool hasIv = true, int segmentSize = 128) const;

            //  OFB
            Bytes ofbEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv = std::nullopt,
                            bool prependIv = true);
            Bytes ofbDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv = std::nullopt,
                            bool hasIv = true) const;

            //  CTR
            Bytes ctrEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv = std::nullopt,
                            bool prependIv = true);
            Bytes ctrDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv = std::nullopt,
                            bool hasIv = true) const;

        private:
            Bytes key_;
            std::unique_ptr<BlockCipher> cipher_;
            bool verbose_;
            std::optional<Bytes> iv_;

            static void requireBlockMultiple(const Bytes& data, const char* name);
            static void requireExactBlock(const Bytes& data, const char* name);
            static void checkSegmentSize(int segmentSize);

            Bytes freshIv(const std::optional<Bytes>& iv, const char* name = "iv");

            static void splitIv(const Bytes& input, const std::optional<Bytes>& iv, bool hasIv,
                                std::size_t minTotal, const char* modeName, Bytes& ivOut, Bytes& bodyOut);
    };
}