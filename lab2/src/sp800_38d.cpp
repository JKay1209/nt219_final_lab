#include "sp800_38d.hpp"

#include <algorithm>
#include <array>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>

namespace aesmodes
{
    namespace
    {
        constexpr std::size_t BS = SP_800_38D::BLOCK_SIZE;
        using Block = std::array<std::uint8_t, BS>;

        Bytes randomBytes(std::size_t n)
        {
            std::random_device rd;
            Bytes out(n);
            for (auto& b : out)
                b = static_cast<std::uint8_t>(rd() & 0xFF);
            return out;
        }

        std::string toHex(const Bytes& b)
        {
            std::ostringstream os;
            for (auto v : b)
                os << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(v);
            return os.str();
        }

        bool isValidUtf8(const Bytes& s)
        {
            std::size_t i = 0, n = s.size();
            while (i < n)
            {
                std::uint8_t c = s[i];
                std::size_t len;
                std::uint32_t cp;
                if (c < 0x80) { ++i; continue; }
                else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
                else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
                else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
                else return false;
                if (i + len > n) return false;
                for (std::size_t k = 1; k < len; ++k)
                {
                    if ((s[i + k] & 0xC0) != 0x80) return false;
                    cp = (cp << 6) | (s[i + k] & 0x3F);
                }
                if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) ||
                    (len == 4 && cp < 0x10000) || cp > 0x10FFFF ||
                    (cp >= 0xD800 && cp <= 0xDFFF))
                    return false;
                i += len;
            }
            return true;
        }

        void putBe64(std::uint8_t* p, std::uint64_t v)
        {
            for (int i = 7; i >= 0; --i)
            {
                p[i] = static_cast<std::uint8_t>(v & 0xFF);
                v >>= 8;
            }
        }

        // inc32: increment the rightmost 32 bits (big-endian), keep the rest unchanged.
        void inc32(Block& cb)
        {
            for (int i = static_cast<int>(BS) - 1; i >= static_cast<int>(BS) - 4; --i)
            {
                if (++cb[static_cast<std::size_t>(i)] != 0)
                    break;
            }
        }

        // Multiplication in GF(2^128) as defined in SP 800-38D, Algorithm 1.
        // Bit 0 is the most significant bit of byte 0.
        Block gmul(const Block& x, const Block& y)
        {
            Block z{};
            Block v = y;
            for (std::size_t i = 0; i < 128; ++i)
            {
                if ((x[i / 8] >> (7 - (i % 8))) & 1)
                    for (std::size_t k = 0; k < BS; ++k)
                        z[k] ^= v[k];

                const bool lsb = (v[BS - 1] & 1) != 0;
                for (std::size_t k = BS - 1; k > 0; --k)
                    v[k] = static_cast<std::uint8_t>((v[k] >> 1) | (v[k - 1] << 7));
                v[0] = static_cast<std::uint8_t>(v[0] >> 1);
                if (lsb)
                    v[0] ^= 0xE1;
            }
            return z;
        }

        // Y <- (Y xor block) * H for every 16-byte block of d, zero-padding the last block.
        void ghashAbsorb(Block& y, const Block& h, const std::uint8_t* d, std::size_t n)
        {
            for (std::size_t i = 0; i < n; i += BS)
            {
                const std::size_t m = std::min(BS, n - i);
                for (std::size_t k = 0; k < m; ++k)
                    y[k] ^= d[i + k];
                y = gmul(y, h);
            }
        }
    }  // namespace

    // Construction
    SP_800_38D::SP_800_38D(const Bytes& key, std::unique_ptr<BlockCipher> cipher, bool verbose)
        : key_(key), cipher_(std::move(cipher)), verbose_(verbose), h_{}
    {
        if (key_.size() != 16 && key_.size() != 24 && key_.size() != 32)
            throw std::invalid_argument("Invalid AES key length. Supported lengths are 16, 24, or 32 bytes.");
        if (!cipher_)
            throw std::invalid_argument("A BlockCipher instance is required.");

        const Block zero{};
        cipher_->encryptBlock(zero.data(), h_.data());  // H = E_K(0^128)
    }

    // Conversion helpers
    Bytes SP_800_38D::utf8ToBytes(const std::string& s)
    {
        return Bytes(s.begin(), s.end());
    }

    std::string SP_800_38D::bytesToUtf8(const Bytes& b)
    {
        if (!isValidUtf8(b))
            throw std::runtime_error("Data is not valid UTF-8.");
        return std::string(b.begin(), b.end());
    }

    // Validation helpers
    void SP_800_38D::checkTagLength(std::size_t t)
    {
        if (t != 4 && t != 8 && t != 12 && t != 13 && t != 14 && t != 15 && t != 16)
            throw std::invalid_argument("AES-GCM tag_length must be one of 4, 8, 12, 13, 14, 15, 16.");
    }

    bool SP_800_38D::constantTimeEqual(const std::uint8_t* a, const std::uint8_t* b, std::size_t n)
    {
        std::uint8_t diff = 0;
        for (std::size_t i = 0; i < n; ++i)
            diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
        return diff == 0;
    }

    Bytes SP_800_38D::freshNonce(const std::optional<Bytes>& nonce, const char* name)
    {
        Bytes value = nonce ? *nonce : randomBytes(DEFAULT_NONCE_SIZE);
        if (value.empty())
            throw std::invalid_argument(std::string(name) + " must not be empty.");
        nonce_ = value;
        if (verbose_)
            std::cout << name << ": " << toHex(value) << std::endl;
        return value;
    }

    // GCM building blocks
    // GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
    std::array<std::uint8_t, BS> SP_800_38D::ghash(const Bytes& aad, const std::uint8_t* c,
                                                   std::size_t clen) const
    {
        Block y{};
        ghashAbsorb(y, h_, aad.data(), aad.size());
        ghashAbsorb(y, h_, c, clen);

        Block lens{};
        putBe64(lens.data(), static_cast<std::uint64_t>(aad.size()) * 8ULL);
        putBe64(lens.data() + 8, static_cast<std::uint64_t>(clen) * 8ULL);
        for (std::size_t k = 0; k < BS; ++k)
            y[k] ^= lens[k];
        return gmul(y, h_);
    }

    // Pre-counter block J0.
    std::array<std::uint8_t, BS> SP_800_38D::deriveJ0(const Bytes& nonce) const
    {
        Block j0{};
        if (nonce.size() == DEFAULT_NONCE_SIZE)
        {
            std::copy(nonce.begin(), nonce.end(), j0.begin());
            j0[BS - 1] = 1;  // IV || 0^31 || 1
            return j0;
        }

        // J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
        Block y{};
        ghashAbsorb(y, h_, nonce.data(), nonce.size());
        Block lens{};
        putBe64(lens.data() + 8, static_cast<std::uint64_t>(nonce.size()) * 8ULL);
        for (std::size_t k = 0; k < BS; ++k)
            y[k] ^= lens[k];
        return gmul(y, h_);
    }

    // GCTR_K(ICB, X)
    void SP_800_38D::gctr(const std::array<std::uint8_t, BS>& icb, const std::uint8_t* in,
                          std::uint8_t* out, std::size_t n) const
    {
        Block cb = icb;
        Block ks{};
        for (std::size_t i = 0; i < n; i += BS)
        {
            const std::size_t m = std::min(BS, n - i);
            cipher_->encryptBlock(cb.data(), ks.data());
            for (std::size_t k = 0; k < m; ++k)
                out[i + k] = static_cast<std::uint8_t>(in[i + k] ^ ks[k]);
            inc32(cb);
        }
    }

    // Authenticated encryption / decryption cores
    Bytes SP_800_38D::sealCore(const Bytes& plaintext, const Bytes& aad, const Bytes& nonce,
                               std::size_t tagLength) const
    {
        // |P| <= 2^36 - 32 bytes
        if (static_cast<std::uint64_t>(plaintext.size()) > ((1ULL << 36) - 32ULL))
            throw std::invalid_argument("AES-GCM plaintext is too long (max 2^36 - 32 bytes).");

        const Block j0 = deriveJ0(nonce);
        Block icb = j0;
        inc32(icb);

        Bytes out(plaintext.size() + tagLength);
        gctr(icb, plaintext.data(), out.data(), plaintext.size());

        const Block s = ghash(aad, out.data(), plaintext.size());
        Block ekj0{};
        cipher_->encryptBlock(j0.data(), ekj0.data());  // GCTR(J0, S) = S xor E_K(J0)
        for (std::size_t i = 0; i < tagLength; ++i)
            out[plaintext.size() + i] = static_cast<std::uint8_t>(s[i] ^ ekj0[i]);
        return out;
    }

    bool SP_800_38D::openCore(const std::uint8_t* data, std::size_t total, const Bytes& aad,
                              const Bytes& nonce, std::size_t tagLength, Bytes& plaintext) const
    {
        plaintext.clear();
        if (total < tagLength)
            throw std::invalid_argument("AES-GCM input is shorter than the tag.");
        const std::size_t clen = total - tagLength;
        if (static_cast<std::uint64_t>(clen) > ((1ULL << 36) - 32ULL))
            throw std::invalid_argument("AES-GCM ciphertext is too long (max 2^36 - 32 bytes).");

        const Block j0 = deriveJ0(nonce);
        const Block s = ghash(aad, data, clen);
        Block ekj0{};
        cipher_->encryptBlock(j0.data(), ekj0.data());

        Block expected{};
        for (std::size_t i = 0; i < BS; ++i)
            expected[i] = static_cast<std::uint8_t>(s[i] ^ ekj0[i]);
        if (!constantTimeEqual(expected.data(), data + clen, tagLength))
            return false;  // authenticate before releasing any plaintext

        Block icb = j0;
        inc32(icb);
        plaintext.resize(clen);
        gctr(icb, data, plaintext.data(), clen);
        return true;
    }

    // Public API: GCM
    Bytes SP_800_38D::gcmEncrypt(const Bytes& plaintext, const std::optional<Bytes>& associatedData,
                                 const std::optional<Bytes>& nonce, std::size_t tagLength,
                                 bool prependNonce)
    {
        checkTagLength(tagLength);
        const Bytes nonceBytes = freshNonce(nonce);
        const Bytes aad = associatedData ? *associatedData : Bytes{};

        Bytes body = sealCore(plaintext, aad, nonceBytes, tagLength);
        if (!prependNonce)
            return body;

        Bytes out(nonceBytes);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    Bytes SP_800_38D::gcmDecrypt(const Bytes& ciphertextAndTag, const std::optional<Bytes>& associatedData,
                                 const std::optional<Bytes>& nonce, bool hasNonce,
                                 std::size_t nonceLength, std::size_t tagLength) const
    {
        checkTagLength(tagLength);
        const Bytes aad = associatedData ? *associatedData : Bytes{};

        Bytes nonceBytes;
        const std::uint8_t* body = ciphertextAndTag.data();
        std::size_t bodyLen = ciphertextAndTag.size();

        if (hasNonce)
        {
            if (nonceLength == 0)
                throw std::invalid_argument("nonce_length must be at least 1.");
            if (bodyLen < nonceLength + tagLength)
                throw std::invalid_argument("AES-GCM input with prepended nonce must contain nonce + ciphertext/tag.");
            nonceBytes.assign(body, body + nonceLength);
            body += nonceLength;
            bodyLen -= nonceLength;
        }
        else
        {
            if (!nonce)
                throw std::invalid_argument("nonce is required when has_nonce=false.");
            if (nonce->empty())
                throw std::invalid_argument("nonce must not be empty.");
            nonceBytes = *nonce;
        }

        Bytes plaintext;
        if (!openCore(body, bodyLen, aad, nonceBytes, tagLength, plaintext))
            throw std::runtime_error("AES-GCM authentication failed.");
        return plaintext;
    }

    // Public API: GMAC
    Bytes SP_800_38D::gmac(const Bytes& authenticatedData, const std::optional<Bytes>& nonce,
                           std::size_t tagLength, bool prependNonce)
    {
        checkTagLength(tagLength);
        const Bytes nonceBytes = freshNonce(nonce);

        Bytes tag = sealCore(Bytes{}, authenticatedData, nonceBytes, tagLength);
        if (!prependNonce)
            return tag;

        Bytes out(nonceBytes);
        out.insert(out.end(), tag.begin(), tag.end());
        return out;
    }

    bool SP_800_38D::gmacVerify(const Bytes& authenticatedData, const Bytes& tag,
                                const std::optional<Bytes>& nonce, bool hasNonce,
                                std::size_t nonceLength, std::size_t tagLength) const
    {
        checkTagLength(tagLength);

        Bytes nonceBytes;
        const std::uint8_t* t = tag.data();
        std::size_t tLen = tag.size();

        if (hasNonce)
        {
            if (nonceLength == 0)
                throw std::invalid_argument("nonce_length must be at least 1.");
            if (tLen != nonceLength + tagLength)
                throw std::invalid_argument("GMAC token with prepended nonce must be nonce + tag.");
            nonceBytes.assign(t, t + nonceLength);
            t += nonceLength;
            tLen -= nonceLength;
        }
        else
        {
            if (!nonce)
                throw std::invalid_argument("nonce is required when has_nonce=false.");
            if (nonce->empty())
                throw std::invalid_argument("nonce must not be empty.");
            if (tLen != tagLength)
                throw std::invalid_argument("GMAC tag length does not match tag_length.");
            nonceBytes = *nonce;
        }

        Bytes unused;
        return openCore(t, tLen, authenticatedData, nonceBytes, tagLength, unused);
    }
} 