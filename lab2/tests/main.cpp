#include "aes.hpp"
#include "sp800_38a.hpp"
#include "sp800_38c.hpp"
#include "sp800_38d.hpp"

#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <memory>
#include <stdexcept>

#ifdef _WIN32
#include <windows.h>
#endif

using Bytes = std::vector<uint8_t>;

Bytes hex_to_bytes(const std::string& hex) {
    Bytes bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(std::stoi(byteString, nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

void print_hex(const std::string& label, const Bytes& data) {
    std::cout << label << ": ";
    for (auto c : data)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    std::cout << std::dec << "\n";
}

static void verdict(const std::string& label, bool ok) {
    if (ok) std::cout << "[PASS] " << label << "\n";
    else    std::cout << "[FAIL] " << label << "\n";
}

class AESBlockCipher : public aesmodes::BlockCipher {
public:
    explicit AESBlockCipher(const Bytes& key) : aes_(key) {}

    void encryptBlock(const uint8_t* in, uint8_t* out) const override {
        Bytes input(in, in + 16);
        Bytes output = aes_.encrypt(input);
        std::copy(output.begin(), output.end(), out);
    }
    void decryptBlock(const uint8_t* in, uint8_t* out) const override {
        Bytes input(in, in + 16);
        Bytes output = aes_.decrypt(input);
        std::copy(output.begin(), output.end(), out);
    }
private:
    mutable AES aes_;
};

// ============================================================
// AES block cipher 
// ============================================================
void test_aes_block_cipher(const std::string& key_hex,
                           const std::string& pt_hex,
                           const std::string& ct_hex,
                           int key_size)
{
    std::cout << "--- AES-" << key_size << " (FIPS-197 single block) ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes expected_ct = hex_to_bytes(ct_hex);

    try {
        AES aes(key, key_size);

        // Encrypt
        Bytes ciphertext = aes.encrypt(pt);
        print_hex("Kết quả Encrypt ", ciphertext);
        print_hex("NIST Ciphertext ", expected_ct);
        verdict("Mã hóa", ciphertext == expected_ct);

        // Decrypt
        Bytes decrypted = aes.decrypt(expected_ct);
        print_hex("Kết quả Decrypt ", decrypted);
        print_hex("NIST Plaintext  ", pt);
        verdict("Giải mã", decrypted == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

// ============================================================
// SP 800-38A 
// ============================================================
void test_ecb(const std::string& key_hex,
              const std::string& pt_hex,
              const std::string& ct_hex,
              int key_bits)
{
    std::cout << "--- SP 800-38A ECB-AES" << key_bits << " ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes ct_expected = hex_to_bytes(ct_hex);

    try {
        aesmodes::SP_800_38A aes(key, std::make_unique<AESBlockCipher>(key));

        Bytes ct = aes.ecbEncrypt(pt, /*pad=*/false);
        print_hex("Kết quả Encrypt ", ct);
        print_hex("NIST Ciphertext ", ct_expected);
        verdict("ECB Encrypt", ct == ct_expected);

        Bytes dec = aes.ecbDecrypt(ct_expected, /*unpad=*/false);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("ECB Decrypt", dec == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

void test_cbc(const std::string& key_hex,
              const std::string& iv_hex,
              const std::string& pt_hex,
              const std::string& ct_hex,
              int key_bits)
{
    std::cout << "--- SP 800-38A CBC-AES" << key_bits << " ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes iv  = hex_to_bytes(iv_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes ct_expected = hex_to_bytes(ct_hex);

    try {
        aesmodes::SP_800_38A aes(key, std::make_unique<AESBlockCipher>(key));

        Bytes ct = aes.cbcEncrypt(pt, iv, /*prependIv=*/false, /*pad=*/false);
        print_hex("Kết quả Encrypt ", ct);
        print_hex("NIST Ciphertext ", ct_expected);
        verdict("CBC Encrypt", ct == ct_expected);

        Bytes dec = aes.cbcDecrypt(ct_expected, iv, /*hasIv=*/false, /*unpad=*/false);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("CBC Decrypt", dec == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

void test_cfb(const std::string& key_hex,
              const std::string& iv_hex,
              const std::string& pt_hex,
              const std::string& ct_hex,
              int segment_bits)
{
    std::cout << "--- SP 800-38A CFB" << segment_bits << "-AES128 ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes iv  = hex_to_bytes(iv_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes ct_expected = hex_to_bytes(ct_hex);

    try {
        aesmodes::SP_800_38A aes(key, std::make_unique<AESBlockCipher>(key));

        Bytes ct = aes.cfbEncrypt(pt, iv, segment_bits, /*prependIv=*/false);
        print_hex("Kết quả Encrypt ", ct);
        print_hex("NIST Ciphertext ", ct_expected);
        verdict("CFB Encrypt", ct == ct_expected);

        Bytes dec = aes.cfbDecrypt(ct_expected, iv, /*hasIv=*/false, segment_bits);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("CFB Decrypt", dec == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

void test_ofb(const std::string& key_hex,
              const std::string& iv_hex,
              const std::string& pt_hex,
              const std::string& ct_hex)
{
    std::cout << "--- SP 800-38A OFB-AES128 ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes iv  = hex_to_bytes(iv_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes ct_expected = hex_to_bytes(ct_hex);

    try {
        aesmodes::SP_800_38A aes(key, std::make_unique<AESBlockCipher>(key));

        Bytes ct = aes.ofbEncrypt(pt, iv, /*prependIv=*/false);
        print_hex("Kết quả Encrypt ", ct);
        print_hex("NIST Ciphertext ", ct_expected);
        verdict("OFB Encrypt", ct == ct_expected);

        Bytes dec = aes.ofbDecrypt(ct_expected, iv, /*hasIv=*/false);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("OFB Decrypt", dec == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

void test_ctr(const std::string& key_hex,
              const std::string& iv_hex,
              const std::string& pt_hex,
              const std::string& ct_hex)
{
    std::cout << "--- SP 800-38A CTR-AES128 ---\n";
    Bytes key = hex_to_bytes(key_hex);
    Bytes iv  = hex_to_bytes(iv_hex);
    Bytes pt  = hex_to_bytes(pt_hex);
    Bytes ct_expected = hex_to_bytes(ct_hex);

    try {
        aesmodes::SP_800_38A aes(key, std::make_unique<AESBlockCipher>(key));

        Bytes ct = aes.ctrEncrypt(pt, iv, /*prependIv=*/false);
        print_hex("Kết quả Encrypt ", ct);
        print_hex("NIST Ciphertext ", ct_expected);
        verdict("CTR Encrypt", ct == ct_expected);

        Bytes dec = aes.ctrDecrypt(ct_expected, iv, /*hasIv=*/false);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("CTR Decrypt", dec == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

// ============================================================
// SP 800-38D 
// ============================================================
void test_gcm()
{
    std::cout << "--- SP 800-38D GCM-AES128 (NIST TC4) ---\n";

    Bytes key = hex_to_bytes("feffe9928665731c6d6a8f9467308308");
    Bytes iv  = hex_to_bytes("cafebabefacedbaddecaf888");
    Bytes aad = hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    Bytes pt  = hex_to_bytes(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39");
    Bytes ct_expected = hex_to_bytes(
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091");
    Bytes tag_expected = hex_to_bytes("5bc94fbc3221a5db94fae95ae7121a47");

    try {
        aesmodes::SP_800_38D gcm(key, std::make_unique<AESBlockCipher>(key));

        Bytes out = gcm.gcmEncrypt(pt, aad, iv, 16, /*prependNonce=*/false);
        Bytes ct(out.begin(), out.end() - 16);
        Bytes tag(out.end() - 16, out.end());

        print_hex("Kết quả Ciphertext ", ct);
        print_hex("NIST Ciphertext   ", ct_expected);
        verdict("GCM Encrypt (Ciphertext)", ct == ct_expected);

        print_hex("Kết quả Tag ", tag);
        print_hex("NIST Tag    ", tag_expected);
        verdict("GCM Encrypt (Tag)", tag == tag_expected);

        Bytes dec = gcm.gcmDecrypt(out, aad, iv, /*hasNonce=*/false, 0, 16);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("NIST Plaintext  ", pt);
        verdict("GCM Decrypt", dec == pt);

        // Tag sai phải ném exception
        Bytes bad = out; bad.back() ^= 0x01;
        bool threw = false;
        try { gcm.gcmDecrypt(bad, aad, iv, false, 0, 16); }
        catch (const std::exception&) { threw = true; }
        verdict("GCM: tag hỏng phải báo lỗi", threw);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

void test_gmac()
{
    std::cout << "--- SP 800-38D GMAC-AES128 ---\n";

    Bytes key = hex_to_bytes("feffe9928665731c6d6a8f9467308308");
    Bytes iv  = hex_to_bytes("cafebabefacedbaddecaf888");
    Bytes aad = hex_to_bytes("feedfacedeadbeef");

    try {
        aesmodes::SP_800_38D gcm(key, std::make_unique<AESBlockCipher>(key));

        Bytes tag = gcm.gmac(aad, iv, 16, /*prependNonce=*/false);
        print_hex("Kết quả GMAC Tag ", tag);
        verdict("GMAC: tag có 16 byte", tag.size() == 16);

        bool ok = gcm.gmacVerify(aad, tag, iv, false, 0, 16);
        verdict("GMAC: verify tag đúng", ok);

        Bytes bad = tag; bad[0] ^= 0xFF;
        bool bad_ok = gcm.gmacVerify(aad, bad, iv, false, 0, 16);
        verdict("GMAC: verify tag sai -> false", !bad_ok);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

// ============================================================
// SP 800-38C 
// ============================================================
void test_ccm()
{
    std::cout << "--- SP 800-38C CCM-AES128 ---\n";

    Bytes key   = hex_to_bytes("404142434445464748494a4b4c4d4e4f");
    Bytes nonce = hex_to_bytes("101112131415161718191a1b");  // 13 byte
    Bytes aad   = hex_to_bytes("0001020304050607");
    Bytes pt    = hex_to_bytes("202122232425262728292a2b2c2d2e2f");

    try {
        SP_800_38C ccm(key);

        Bytes ct = ccm.ccm_encrypt(pt, aad, nonce, 16, /*prepend_nonce=*/false);
        print_hex("Kết quả Ciphertext+Tag ", ct);
        verdict("CCM: ciphertext dài hơn PT đúng bằng tag",
                ct.size() == pt.size() + 16);

        Bytes dec = ccm.ccm_decrypt(ct, aad, nonce, /*has_nonce=*/false,
                                    nonce.size(), 16);
        print_hex("Kết quả Decrypt ", dec);
        print_hex("Plaintext gốc   ", pt);
        verdict("CCM Decrypt round-trip", dec == pt);

        // Tag sai
        Bytes bad = ct; bad.back() ^= 0x01;
        bool threw = false;
        try { ccm.ccm_decrypt(bad, aad, nonce, false, nonce.size(), 16); }
        catch (const std::exception&) { threw = true; }
        verdict("CCM: tag hỏng phải báo lỗi", threw);

        // AAD sai
        Bytes bad_aad = aad; bad_aad[0] ^= 0xFF;
        threw = false;
        try { ccm.ccm_decrypt(ct, bad_aad, nonce, false, nonce.size(), 16); }
        catch (const std::exception&) { threw = true; }
        verdict("CCM: AAD sai phải báo lỗi", threw);

        // Prepend nonce
        Bytes out = ccm.ccm_encrypt(pt, aad, nonce, 16, /*prepend_nonce=*/true);
        Bytes dec2 = ccm.ccm_decrypt(out, aad, Bytes{}, /*has_nonce=*/true,
                                     nonce.size(), 16);
        verdict("CCM round-trip (prepend nonce)", dec2 == pt);
        std::cout << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

// ============================================================
// main 
// ============================================================
int main() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif

    std::cout << "================ FIPS-197: AES block cipher ================\n";
    // Vector NIST FIPS-197 (single block)
    test_aes_block_cipher(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3243f6a8885a308d313198a2e0370734",
        "3925841d02dc09fbdc118597196a0b32", 128);

    test_aes_block_cipher(
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "6bc1bee22e409f96e93d7e117393172a",
        "bd334f1d6e45f25ff712a214571fa5cc", 192);

    test_aes_block_cipher(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "6bc1bee22e409f96e93d7e117393172a",
        "f3eed1bdb5d2a03c064b5a7e3db181f8", 256);

    std::cout << "================ SP 800-38A: modes =========================\n";
    const std::string key128 = "2b7e151628aed2a6abf7158809cf4f3c";
    const std::string iv128  = "000102030405060708090a0b0c0d0e0f";
    const std::string pt128  = "6bc1bee22e409f96e93d7e117393172a";

    test_ecb(key128, pt128,
             "3ad77bb40d7a3660a89ecaf32466ef97", 128);

    test_cbc(key128, iv128, pt128,
             "7649abac8119b246cee98e9b12e9197d", 128);

    test_cfb(key128, iv128, pt128,
             "3b3fd92eb72dad20333449f8e83cfb4a", 128);

    test_ofb(key128, iv128, pt128,
             "3b3fd92eb72dad20333449f8e83cfb4a");

    test_ctr(key128,
             "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", pt128,
             "874d6191b620e3261bef6864990db6ce");

    std::cout << "================ SP 800-38D: GCM / GMAC ====================\n";
    test_gcm();
    test_gmac();

    std::cout << "================ SP 800-38C: CCM ==========================\n";
    test_ccm();

    std::cout << "================ HOÀN TẤT ==================================\n";
    return 0;
}