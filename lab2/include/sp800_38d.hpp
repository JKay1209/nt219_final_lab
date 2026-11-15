#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "sp800_38a.hpp"
#include "aes.hpp"
using namespace std;

namespace aes_crypto::aesmodes
{
    class SP_800_38D
    {
        public:
            static constexpr size_t BLOCK_SIZE = 16;
            static constexpr size_t DEFAULT_NONCE_SIZE = 12;
            static constexpr size_t DEFAULT_TAG_SIZE = 16;

            SP_800_38D(const Bytes& key, unique_ptr<BlockCipher> cipher, bool verbose = false);

            static Bytes utf8ToBytes(const string& s);
            static string bytesToUtf8(const Bytes& b);

            const optional<Bytes>& lastNonce() const { return nonce_; }

            // GCM authenticated encryption.
            // nonce == nullopt -> fresh random 12-byte nonce. Any non-empty nonce length is accepted.
            // tagLength (bytes) in {4, 8, 12, 13, 14, 15, 16}.
            Bytes gcmEncrypt(const Bytes& plaintext,
                             const optional<Bytes>& associatedData = nullopt,
                             const optional<Bytes>& nonce = nullopt,
                             size_t tagLength = DEFAULT_TAG_SIZE,
                             bool prependNonce = true);

            // GCM authenticated decryption. Throws runtime_error if authentication fails.
            // hasNonce=true: input starts with a nonce of nonceLength bytes. Otherwise nonce is required.
            Bytes gcmDecrypt(const Bytes& ciphertextAndTag,
                             const optional<Bytes>& associatedData = nullopt,
                             const optional<Bytes>& nonce = nullopt,
                             bool hasNonce = true,
                             size_t nonceLength = DEFAULT_NONCE_SIZE,
                             size_t tagLength = DEFAULT_TAG_SIZE) const;

            // GMAC: GCM with empty plaintext; the data is only authenticated.
            Bytes gmac(const Bytes& authenticatedData,
                       const optional<Bytes>& nonce = nullopt,
                       size_t tagLength = DEFAULT_TAG_SIZE,
                       bool prependNonce = true);

            // Returns false when the tag is wrong; throws invalid_argument on malformed input.
            bool gmacVerify(const Bytes& authenticatedData,
                            const Bytes& tag,
                            const optional<Bytes>& nonce = nullopt,
                            bool hasNonce = true,
                            size_t nonceLength = DEFAULT_NONCE_SIZE,
                            size_t tagLength = DEFAULT_TAG_SIZE) const;

        private:
            Bytes key_;
            unique_ptr<BlockCipher> cipher_;
            bool verbose_;
            optional<Bytes> nonce_;
            array<uint8_t, BLOCK_SIZE> h_;  // hash subkey H = E_K(0^128)

            static void checkTagLength(size_t tagLength);
            static bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t n);

            Bytes freshNonce(const optional<Bytes>& nonce, const char* name = "nonce");

            array<uint8_t, BLOCK_SIZE> deriveJ0(const Bytes& nonce) const;
            array<uint8_t, BLOCK_SIZE> ghash(const Bytes& aad, const uint8_t* c,
                                                       size_t clen) const;
            void gctr(const array<uint8_t, BLOCK_SIZE>& icb, const uint8_t* in,
                      uint8_t* out, size_t n) const;

            // Returns ciphertext || tag.
            Bytes sealCore(const Bytes& plaintext, const Bytes& aad, const Bytes& nonce,
                           size_t tagLength) const;
                           
            // Verifies the tag, then decrypts into `plaintext`. Returns false (and leaves
            // `plaintext` empty) when authentication fails.
            bool openCore(const uint8_t* ciphertextAndTag, size_t total, const Bytes& aad,
                          const Bytes& nonce, size_t tagLength, Bytes& plaintext) const;
    };
}