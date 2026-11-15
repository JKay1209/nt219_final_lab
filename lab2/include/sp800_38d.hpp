#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "sp800_38a.hpp"

namespace aesmodes
{
    class SP_800_38D
    {
        public:
            static constexpr std::size_t BLOCK_SIZE = 16;
            static constexpr std::size_t DEFAULT_NONCE_SIZE = 12;
            static constexpr std::size_t DEFAULT_TAG_SIZE = 16;

            SP_800_38D(const Bytes& key, std::unique_ptr<BlockCipher> cipher, bool verbose = false);

            static Bytes utf8ToBytes(const std::string& s);
            static std::string bytesToUtf8(const Bytes& b);

            const std::optional<Bytes>& lastNonce() const { return nonce_; }

            // GCM authenticated encryption.
            // nonce == nullopt -> fresh random 12-byte nonce. Any non-empty nonce length is accepted.
            // tagLength (bytes) in {4, 8, 12, 13, 14, 15, 16}.
            Bytes gcmEncrypt(const Bytes& plaintext,
                             const std::optional<Bytes>& associatedData = std::nullopt,
                             const std::optional<Bytes>& nonce = std::nullopt,
                             std::size_t tagLength = DEFAULT_TAG_SIZE,
                             bool prependNonce = true);

            // GCM authenticated decryption. Throws std::runtime_error if authentication fails.
            // hasNonce=true: input starts with a nonce of nonceLength bytes. Otherwise nonce is required.
            Bytes gcmDecrypt(const Bytes& ciphertextAndTag,
                             const std::optional<Bytes>& associatedData = std::nullopt,
                             const std::optional<Bytes>& nonce = std::nullopt,
                             bool hasNonce = true,
                             std::size_t nonceLength = DEFAULT_NONCE_SIZE,
                             std::size_t tagLength = DEFAULT_TAG_SIZE) const;

            // GMAC: GCM with empty plaintext; the data is only authenticated.
            Bytes gmac(const Bytes& authenticatedData,
                       const std::optional<Bytes>& nonce = std::nullopt,
                       std::size_t tagLength = DEFAULT_TAG_SIZE,
                       bool prependNonce = true);

            // Returns false when the tag is wrong; throws std::invalid_argument on malformed input.
            bool gmacVerify(const Bytes& authenticatedData,
                            const Bytes& tag,
                            const std::optional<Bytes>& nonce = std::nullopt,
                            bool hasNonce = true,
                            std::size_t nonceLength = DEFAULT_NONCE_SIZE,
                            std::size_t tagLength = DEFAULT_TAG_SIZE) const;

        private:
            Bytes key_;
            std::unique_ptr<BlockCipher> cipher_;
            bool verbose_;
            std::optional<Bytes> nonce_;
            std::array<std::uint8_t, BLOCK_SIZE> h_;  // hash subkey H = E_K(0^128)

            static void checkTagLength(std::size_t tagLength);
            static bool constantTimeEqual(const std::uint8_t* a, const std::uint8_t* b, std::size_t n);

            Bytes freshNonce(const std::optional<Bytes>& nonce, const char* name = "nonce");

            std::array<std::uint8_t, BLOCK_SIZE> deriveJ0(const Bytes& nonce) const;
            std::array<std::uint8_t, BLOCK_SIZE> ghash(const Bytes& aad, const std::uint8_t* c,
                                                       std::size_t clen) const;
            void gctr(const std::array<std::uint8_t, BLOCK_SIZE>& icb, const std::uint8_t* in,
                      std::uint8_t* out, std::size_t n) const;

            // Returns ciphertext || tag.
            Bytes sealCore(const Bytes& plaintext, const Bytes& aad, const Bytes& nonce,
                           std::size_t tagLength) const;
                           
            // Verifies the tag, then decrypts into `plaintext`. Returns false (and leaves
            // `plaintext` empty) when authentication fails.
            bool openCore(const std::uint8_t* ciphertextAndTag, std::size_t total, const Bytes& aad,
                          const Bytes& nonce, std::size_t tagLength, Bytes& plaintext) const;
    };
}