#include "AES.hpp" 
#include <iostream>
#include <string>
#include <vector>
#include <iomanip>

#ifdef _WIN32
#include <windows.h>
#endif

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(std::stoi(byteString, nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

void print_hex(const std::string& label, const std::vector<uint8_t>& data) {
    std::cout << label << ": ";
    for (auto c : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    }
    std::cout << std::dec << "\n";
}

void test_aes(const std::string& key_hex, const std::string& pt_hex, const std::string& ct_hex, int key_size) {
    std::cout << "--- TEST CASE AES " << key_size << " ---\n";
    std::vector<uint8_t> key = hex_to_bytes(key_hex);
    std::vector<uint8_t> pt  = hex_to_bytes(pt_hex);
    std::vector<uint8_t> expected_ct = hex_to_bytes(ct_hex);

    try {
        AES aes(key, key_size);

        // 1. Test Mã hóa (Encryption)
        std::vector<uint8_t> ciphertext = aes.encrypt(pt);
        print_hex("Kết quả Encrypt ", ciphertext);
        print_hex("NIST Ciphertext ", expected_ct);
        
        if (ciphertext == expected_ct) {
            std::cout << "[PASS] Mã hóa chính xác!\n";
        } else {
            std::cout << "[FAIL] Mã hóa sai!\n";
        }

        // 2. Test Giải mã (Decryption)
        std::vector<uint8_t> decrypted = aes.decrypt(expected_ct);
        print_hex("Kết quả Decrypt ", decrypted);
        print_hex("NIST Plaintext  ", pt);

        if (decrypted == pt) {
            std::cout << "[PASS] Giải mã chính xác!\n\n";
        } else {
            std::cout << "[FAIL] Giải mã sai!\n\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "Lỗi: " << e.what() << "\n\n";
    }
}

int main() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif

    // AES 128 
    std::string nist_key_128 = "2b7e151628aed2a6abf7158809cf4f3c";
    std::string nist_pt_128  = "3243f6a8885a308d313198a2e0370734";
    std::string nist_ct_128  = "3925841d02dc09fbdc118597196a0b32";
    test_aes(nist_key_128, nist_pt_128, nist_ct_128, 128);

    // AES 192 
    std::string nist_key_192 = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
    std::string nist_pt_192  = "6bc1bee22e409f96e93d7e117393172a"; 
    std::string nist_ct_192  = "bd334f1d6e45f25ff712a214571fa5cc"; 
                                
    test_aes(nist_key_192, nist_pt_192, nist_ct_192, 192);

    // AES 256 
    std::string nist_key_256 = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    std::string nist_pt_256  = "6bc1bee22e409f96e93d7e117393172a";
    std::string nist_ct_256  = "f3eed1bdb5d2a03c064b5a7e3db181f8"; 
    test_aes(nist_key_256, nist_pt_256, nist_ct_256, 256);

    return 0;
}