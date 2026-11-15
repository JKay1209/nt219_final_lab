#pragma once

#include <array>
#include <cstdint>
#include <vector>
#include <string>

class AES {
public:
    static constexpr int BLOCK_SIZE = 16;
    using word = std::array<uint8_t, 4>;
    using block = std::array<std::array<uint8_t, 4>, 4>;

    AES(const std::vector<uint8_t>& key, int key_length = 0);

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext);

private:
    std::vector<uint8_t> key;
    int key_length = 0;
    std::vector<word> round_keys;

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
    std::vector<word> key_expansion_128(const std::vector<uint8_t>& k);
    std::vector<word> key_expansion_192(const std::vector<uint8_t>& k);
    std::vector<word> key_expansion_256(const std::vector<uint8_t>& k);
    std::vector<word> key_expansion(const std::vector<uint8_t>& k, int length);

    static block _bytes_to_state(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> _state_to_bytes(const block& state);
};