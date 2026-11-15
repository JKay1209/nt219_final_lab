#pragma once

#include "AES.hpp"
#include <vector>
#include <cstdint>
#include <string>
#include <stdexcept>
#include <random>
#include <algorithm>

class SP_800_38C
{
    private:
        AES aes;
        std::vector<uint8_t> key;
        static constexpr size_t BLOCK_SIZE = 16;

        // Các hàm trợ giúp nội bộ
        std::vector<uint8_t> xor_bytes(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, size_t len);
        std::vector<uint8_t> generate_nonce(size_t length);
        void increment_counter(std::vector<uint8_t>& counter);

        // Các hàm dựng khối dữ liệu theo NIST SP 800-38C
        std::vector<uint8_t> format_b0(const std::vector<uint8_t>& nonce, size_t aad_len, size_t plaintext_len, int tag_length);
        std::vector<uint8_t> format_aad(const std::vector<uint8_t>& aad);
        std::vector<uint8_t> compute_cbc_mac(const std::vector<uint8_t>& nonce, const std::vector<uint8_t>& aad, const std::vector<uint8_t>& plaintext, int tag_length);

    public:
        SP_800_38C(const std::vector<uint8_t>& key);

        // Hàm mã hóa CCM 
        std::vector<uint8_t> ccm_encrypt(
            const std::vector<uint8_t>& plaintext,
            const std::vector<uint8_t>& associated_data = {},
            std::vector<uint8_t> nonce = {},
            int tag_length = 16,
            bool prepend_nonce = true
        );

        // Hàm giải mã CCM 
        std::vector<uint8_t> ccm_decrypt(
            const std::vector<uint8_t>& ciphertext_and_tag,
            const std::vector<uint8_t>& associated_data = {},
            std::vector<uint8_t> nonce = {},
            bool has_nonce = true,
            size_t nonce_length = 13,
            int tag_length = 16
        );
};