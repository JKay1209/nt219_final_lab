#pragma once

#include <array>
#include <cstdint>
#include <vector>
#include <string>
using namespace std;

namespace aes_crypto {
    class aes {
        public:
            static constexpr int BLOCK_SIZE = 16;
            using word = array<uint8_t, 4>;
            using block = array<array<uint8_t, 4>, 4>;

            aes(const vector<uint8_t>& key, int key_length = 0);

            vector<uint8_t> encrypt(const vector<uint8_t>& data);
            vector<uint8_t> decrypt(const vector<uint8_t>& ciphertext);

        private:
            vector<uint8_t> key;
            int key_length = 0;
            vector<word> round_keys;

            static const uint8_t S_BOX[256];
            static const uint8_t INV_S_BOX[256];
            static const uint8_t RCON[10][4];

            int get_valid_key_length(int bits);
            int get_num_rounds(int bits);

            void sub_bytes(block& state);
            void shift_rows(block& state);
            static uint8_t gmul(uint8_t a, uint8_t b);
            void mix_columns(block& state);
            void add_round_key(block& state, int round_num);

            void inv_sub_bytes(block& state);
            void inv_shift_rows(block& state);
            void inv_mix_columns(block& state);

            static word rot_word(const word& w);
            static word sub_word(const word& w);
            vector<word> key_expansion_128(const vector<uint8_t>& k);
            vector<word> key_expansion_192(const vector<uint8_t>& k);
            vector<word> key_expansion_256(const vector<uint8_t>& k);
            vector<word> key_expansion(const vector<uint8_t>& k, int length);

            static block _bytes_to_state(const vector<uint8_t>& data);
            static vector<uint8_t> _state_to_bytes(const block& state);
    };

    namespace aesmodes {
        using Bytes = vector<uint8_t>;
        class BlockCipher 
        {
            public:
                virtual ~BlockCipher() = default;
                virtual void encryptBlock(const uint8_t* in16, uint8_t* out16) const = 0;
                virtual void decryptBlock(const uint8_t* in16, uint8_t* out16) const = 0;
        };

        Bytes randomBytes(size_t n);
        string toHex(const Bytes& b);
        bool isValidUtf8(const Bytes& s);
    };
}
