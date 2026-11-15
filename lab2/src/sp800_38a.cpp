#include "sp800_38a.hpp"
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
        constexpr std::size_t BS = SP_800_38A::BLOCK_SIZE;

        void xorInto(const std::uint8_t* a, const std::uint8_t* b, std::uint8_t* out, std::size_t n)
        {
            for (std::size_t i = 0; i < n; ++i)
                out[i] = static_cast<std::uint8_t>(a[i] ^ b[i]);
        }

        void incrementCounterBE(std::array<std::uint8_t, BS>& ctr)
        {
            for (int i = static_cast<int>(BS) - 1; i >= 0; --i)
            {
                if (++ctr[static_cast<std::size_t>(i)] != 0)
                    break;  // wraps mod 2^128
            }
        }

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
                    return false;  // overlong / surrogate / out of range
                i += len;
            }
            return true;
        }
    } 

    SP_800_38A::SP_800_38A(const Bytes& key, std::unique_ptr<BlockCipher> cipher, bool verbose)
        : key_(key), cipher_(std::move(cipher)), verbose_(verbose)
    {
        if (key_.size() != 16 && key_.size() != 24 && key_.size() != 32)
            throw std::invalid_argument("Invalid AES key length. Supported lengths are 16, 24, or 32 bytes.");
        if (!cipher_)
            throw std::invalid_argument("A BlockCipher instance is required.");
    }

    Bytes SP_800_38A::utf8ToBytes(const std::string& s)
    {
        return Bytes(s.begin(), s.end());
    }

    std::string SP_800_38A::bytesToUtf8(const Bytes& b)
    {
        if (!isValidUtf8(b))
            throw std::runtime_error("Data is not valid UTF-8.");
        return std::string(b.begin(), b.end());
    }

    Bytes SP_800_38A::ensureBytes(const std::string& s)
    {
        if (s.rfind("0b", 0) == 0)
            return binaryToBytes(s.substr(2));
        return utf8ToBytes(s);
    }

    Bytes SP_800_38A::binaryToBytes(const std::string& bitsIn)
    {
        std::string bits = bitsIn.rfind("0b", 0) == 0 ? bitsIn.substr(2) : bitsIn;
        if (!std::all_of(bits.begin(), bits.end(), [](char c) { return c == '0' || c == '1'; }))
            throw std::invalid_argument("binary_str must contain only '0' and '1'.");

        std::size_t padLen = 8 - (bits.size() % 8); 
        std::string padded = bits + "1" + std::string(padLen - 1, '0');

        Bytes out(padded.size() / 8);
        for (std::size_t i = 0; i < out.size(); ++i)
        {
            std::uint8_t v = 0;
            for (std::size_t k = 0; k < 8; ++k)
                v = static_cast<std::uint8_t>((v << 1) | (padded[i * 8 + k] - '0'));
            out[i] = v;
        }
        return out;
    }

    std::string SP_800_38A::bytesToBinary(const Bytes& b)
    {
        std::string stream;
        stream.reserve(b.size() * 8);
        for (auto v : b)
            for (int k = 7; k >= 0; --k)
                stream.push_back(((v >> k) & 1) ? '1' : '0');
        std::size_t marker = stream.rfind('1');
        if (marker == std::string::npos)
            throw std::invalid_argument("Invalid reversible binary padding: missing marker bit.");
        return "0b" + stream.substr(0, marker);
    }

    // Validation / IV helpers
    void SP_800_38A::requireBlockMultiple(const Bytes& data, const char* name)
    {
        if (data.empty() || data.size() % BS != 0)
            throw std::invalid_argument(std::string(name) + " length must be a non-zero multiple of 16 bytes.");
    }

    void SP_800_38A::requireExactBlock(const Bytes& data, const char* name)
    {
        if (data.size() != BS)
            throw std::invalid_argument(std::string(name) + " must be exactly 16 bytes.");
    }

    void SP_800_38A::checkSegmentSize(int s)
    {
        if (s <= 0 || s > 128 || s % 8 != 0)
            throw std::invalid_argument("segment_size must be one of the byte-aligned sizes from 8 to 128 bits.");
    }

    Bytes SP_800_38A::freshIv(const std::optional<Bytes>& iv, const char* name)
    {
        Bytes value = iv ? *iv : randomBytes(BS);
        requireExactBlock(value, name);
        iv_ = value;
        if (verbose_)
            std::cout << name << ": " << toHex(value) << std::endl;
        return value;
    }

    void SP_800_38A::splitIv(const Bytes& input, const std::optional<Bytes>& iv, bool hasIv,
                             std::size_t minTotal, const char* modeName, Bytes& ivOut, Bytes& bodyOut)
    {
        if (hasIv)
        {
            if (input.size() < minTotal)
                throw std::invalid_argument(std::string(modeName) + " ciphertext with prepended IV is too short.");
            ivOut.assign(input.begin(), input.begin() + BS);
            bodyOut.assign(input.begin() + BS, input.end());
        }
        else
        {
            if (!iv)
                throw std::invalid_argument("iv is required when has_iv=false.");
            requireExactBlock(*iv, "iv");
            ivOut = *iv;
            bodyOut = input;
        }
    }

    // PKCS#7
    Bytes SP_800_38A::pkcs7Padding(const Bytes& data)
    {
        std::size_t padLen = BS - (data.size() % BS);
        Bytes out(data);
        out.insert(out.end(), padLen, static_cast<std::uint8_t>(padLen));
        return out;
    }

    Bytes SP_800_38A::pkcs7Unpadding(const Bytes& data)
    {
        if (data.empty() || data.size() % BS != 0)
            throw std::invalid_argument("PKCS#7 padded data must be a non-zero multiple of 16 bytes.");
        std::size_t padLen = data.back();
        if (padLen < 1 || padLen > BS)
            throw std::invalid_argument("Invalid PKCS#7 padding length.");
        for (std::size_t i = data.size() - padLen; i < data.size(); ++i)
            if (data[i] != padLen)
                throw std::invalid_argument("Invalid PKCS#7 padding bytes.");
        return Bytes(data.begin(), data.end() - static_cast<std::ptrdiff_t>(padLen));
    }

    // ECB
    Bytes SP_800_38A::ecbEncrypt(const Bytes& plaintext, bool pad) const
    {
        Bytes data = pad ? pkcs7Padding(plaintext) : plaintext;
        if (!pad)
            requireBlockMultiple(data, "plaintext");

        Bytes out(data.size());
        for (std::size_t i = 0; i < data.size(); i += BS)
            cipher_->encryptBlock(&data[i], &out[i]);
        return out;
    }

    Bytes SP_800_38A::ecbDecrypt(const Bytes& ciphertext, bool unpad) const
    {
        requireBlockMultiple(ciphertext, "ciphertext");
        Bytes out(ciphertext.size());
        for (std::size_t i = 0; i < ciphertext.size(); i += BS)
            cipher_->decryptBlock(&ciphertext[i], &out[i]);
        return unpad ? pkcs7Unpadding(out) : out;
    }

    // CBC
    Bytes SP_800_38A::cbcEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv,
                                 bool prependIv, bool pad)
    {
        Bytes ivBytes = freshIv(iv);
        Bytes data = pad ? pkcs7Padding(plaintext) : plaintext;
        if (!pad)
            requireBlockMultiple(data, "plaintext");

        Bytes body(data.size());
        std::uint8_t tmp[BS];
        const std::uint8_t* prev = ivBytes.data();
        for (std::size_t i = 0; i < data.size(); i += BS)
        {
            xorInto(&data[i], prev, tmp, BS);
            cipher_->encryptBlock(tmp, &body[i]);
            prev = &body[i];
        }

        if (!prependIv)
            return body;
        Bytes out(ivBytes);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    Bytes SP_800_38A::cbcDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv,
                                 bool hasIv, bool unpad) const
    {
        if (hasIv && (ciphertext.size() < 2 * BS || ciphertext.size() % BS != 0))
            throw std::invalid_argument("CBC ciphertext with prepended IV must be at least 32 bytes and block-aligned.");

        Bytes ivBytes, data;
        splitIv(ciphertext, iv, hasIv, 2 * BS, "CBC", ivBytes, data);
        if (!hasIv)
            requireBlockMultiple(data, "ciphertext");

        Bytes out(data.size());
        std::uint8_t tmp[BS];
        const std::uint8_t* prev = ivBytes.data();
        for (std::size_t i = 0; i < data.size(); i += BS)
        {
            cipher_->decryptBlock(&data[i], tmp);
            xorInto(tmp, prev, &out[i], BS);
            prev = &data[i];
        }
        return unpad ? pkcs7Unpadding(out) : out;
    }

    // CFB (segment size s bits, byte-aligned)
    Bytes SP_800_38A::cfbEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv,
                                 int segmentSize, bool prependIv)
    {
        checkSegmentSize(segmentSize);
        const std::size_t seg = static_cast<std::size_t>(segmentSize) / 8;
        Bytes ivBytes = freshIv(iv);

        Bytes body(plaintext.size());
        std::uint8_t reg[BS], stream[BS];
        std::copy(ivBytes.begin(), ivBytes.end(), reg);

        for (std::size_t i = 0; i < plaintext.size(); i += seg)
        {
            std::size_t n = std::min(seg, plaintext.size() - i);
            cipher_->encryptBlock(reg, stream);
            xorInto(&plaintext[i], stream, &body[i], n);
            if (n == seg)
            {
                // shift register: drop oldest `seg` bytes, append ciphertext segment
                std::copy(reg + seg, reg + BS, reg);
                std::copy(&body[i], &body[i] + seg, reg + BS - seg);
            }
        }

        if (!prependIv)
            return body;
        Bytes out(ivBytes);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    Bytes SP_800_38A::cfbDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv,
                                 bool hasIv, int segmentSize) const
    {
        checkSegmentSize(segmentSize);
        const std::size_t seg = static_cast<std::size_t>(segmentSize) / 8;

        Bytes ivBytes, data;
        splitIv(ciphertext, iv, hasIv, BS, "CFB", ivBytes, data);

        Bytes out(data.size());
        std::uint8_t reg[BS], stream[BS];
        std::copy(ivBytes.begin(), ivBytes.end(), reg);

        for (std::size_t i = 0; i < data.size(); i += seg)
        {
            std::size_t n = std::min(seg, data.size() - i);
            cipher_->encryptBlock(reg, stream);
            xorInto(&data[i], stream, &out[i], n);
            if (n == seg)
            {
                std::copy(reg + seg, reg + BS, reg);
                std::copy(&data[i], &data[i] + seg, reg + BS - seg);  // feedback = ciphertext
            }
        }
        return out;
    }

    // OFB
    Bytes SP_800_38A::ofbEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv, bool prependIv)
    {
        Bytes ivBytes = freshIv(iv);

        Bytes body(plaintext.size());
        std::uint8_t fb[BS], next[BS];
        std::copy(ivBytes.begin(), ivBytes.end(), fb);
        for (std::size_t i = 0; i < plaintext.size(); i += BS)
        {
            std::size_t n = std::min(BS, plaintext.size() - i);
            cipher_->encryptBlock(fb, next);
            std::copy(next, next + BS, fb);
            xorInto(&plaintext[i], fb, &body[i], n);
        }

        if (!prependIv)
            return body;
        Bytes out(ivBytes);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    Bytes SP_800_38A::ofbDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv, bool hasIv) const
    {
        Bytes ivBytes, data;
        splitIv(ciphertext, iv, hasIv, BS, "OFB", ivBytes, data);

        Bytes out(data.size());
        std::uint8_t fb[BS], next[BS];
        std::copy(ivBytes.begin(), ivBytes.end(), fb);
        for (std::size_t i = 0; i < data.size(); i += BS)
        {
            std::size_t n = std::min(BS, data.size() - i);
            cipher_->encryptBlock(fb, next);
            std::copy(next, next + BS, fb);
            xorInto(&data[i], fb, &out[i], n);
        }
        return out;
    }

    // CTR
    Bytes SP_800_38A::ctrEncrypt(const Bytes& plaintext, const std::optional<Bytes>& iv, bool prependIv)
    {
        Bytes ivBytes = freshIv(iv);

        std::array<std::uint8_t, BS> ctr;
        std::copy(ivBytes.begin(), ivBytes.end(), ctr.begin());

        Bytes body(plaintext.size());
        std::uint8_t ks[BS];
        for (std::size_t i = 0; i < plaintext.size(); i += BS)
        {
            std::size_t n = std::min(BS, plaintext.size() - i);
            cipher_->encryptBlock(ctr.data(), ks);
            xorInto(&plaintext[i], ks, &body[i], n);
            incrementCounterBE(ctr);
        }

        if (!prependIv)
            return body;
        Bytes out(ivBytes);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    Bytes SP_800_38A::ctrDecrypt(const Bytes& ciphertext, const std::optional<Bytes>& iv, bool hasIv) const
    {
        Bytes ivBytes, data;
        splitIv(ciphertext, iv, hasIv, BS, "CTR", ivBytes, data);

        std::array<std::uint8_t, BS> ctr;
        std::copy(ivBytes.begin(), ivBytes.end(), ctr.begin());

        Bytes out(data.size());
        std::uint8_t ks[BS];
        for (std::size_t i = 0; i < data.size(); i += BS)
        {
            std::size_t n = std::min(BS, data.size() - i);
            cipher_->encryptBlock(ctr.data(), ks);
            xorInto(&data[i], ks, &out[i], n);
            incrementCounterBE(ctr);
        }
        return out;
    }
} 