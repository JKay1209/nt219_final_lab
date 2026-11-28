#pragma once

#include "aes.hpp"
#include <cstdint>
using namespace std;

namespace aes_crypto::aesmodes {
    class SP_800_38C {
        private:
            aes_crypto::aes aes;
            vector<uint8_t> key;
            static constexpr size_t BLOCK_SIZE = 16;

            // Các hàm trợ giúp nội bộ
            vector<uint8_t> xor_bytes(const vector<uint8_t>& a, const vector<uint8_t>& b, size_t len);
            vector<uint8_t> generate_nonce(size_t length);
            void increment_counter(vector<uint8_t>& counter);

            // Các hàm dựng khối dữ liệu theo NIST SP 800-38C
            vector<uint8_t> format_b0(const vector<uint8_t>& nonce, size_t aad_len, size_t plaintext_len, int tag_length);
            vector<uint8_t> format_aad(const vector<uint8_t>& aad);
            vector<uint8_t> compute_cbc_mac(const vector<uint8_t>& nonce, const vector<uint8_t>& aad, const vector<uint8_t>& plaintext, int tag_length);

        public:
            SP_800_38C(const vector<uint8_t>& key);

            // Hàm mã hóa CCM 
            vector<uint8_t> ccm_encrypt(
                const vector<uint8_t>& plaintext,
                const vector<uint8_t>& associated_data = {},
                vector<uint8_t> nonce = {},
                int tag_length = 16,
                bool prepend_nonce = true
            );

            // Hàm giải mã CCM 
            vector<uint8_t> ccm_decrypt(
                const vector<uint8_t>& ciphertext_and_tag,
                const vector<uint8_t>& associated_data = {},
                vector<uint8_t> nonce = {},
                bool has_nonce = true,
                size_t nonce_length = 13,
                int tag_length = 16
            );
    };
}