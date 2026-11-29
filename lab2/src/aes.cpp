#include "aes.hpp"
#include <stdexcept>
#include <random>
#include <string>
#include <sstream>   
#include <iomanip>   
using namespace std;

aes_crypto::aes::aes(const vector<uint8_t>& key, int key_length) {
    this->key = key;
    if (key_length == 0)
        key_length = static_cast<int>(this->key.size() * 8);

    const size_t expected_key_length = get_valid_key_length(key_length);
    if (this->key.size() != expected_key_length) 
    {
        throw invalid_argument("aes key length mismatch.");
    }

    this->key_length = key_length;
    this->round_keys = key_expansion(this->key, this->key_length);
}

int aes_crypto::aes::get_valid_key_length(int bits) 
{
    switch (bits) 
    {
        case 128: return 16;
        case 192: return 24;
        case 256: return 32;
        default: throw invalid_argument("Invalid aes key length.");
    }
}

int aes_crypto::aes::get_num_rounds(int bits) 
{
    switch (bits) 
    {
        case 128: return 10;
        case 192: return 12;
        case 256: return 14;
        default: throw invalid_argument("Invalid aes key length.");
    }
}

const uint8_t aes_crypto::aes::S_BOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

const uint8_t aes_crypto::aes::INV_S_BOX[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

const uint8_t aes_crypto::aes::RCON[10][4] = 
{
    {0x01, 0x00, 0x00, 0x00}, {0x02, 0x00, 0x00, 0x00}, {0x04, 0x00, 0x00, 0x00},
    {0x08, 0x00, 0x00, 0x00}, {0x10, 0x00, 0x00, 0x00}, {0x20, 0x00, 0x00, 0x00},
    {0x40, 0x00, 0x00, 0x00}, {0x80, 0x00, 0x00, 0x00}, {0x1B, 0x00, 0x00, 0x00}, 
    {0x36, 0x00, 0x00, 0x00}
};

void aes_crypto::aes::sub_bytes(block& state) 
{
    for (int i = 0; i < 4; i++) 
    {
        for (int j = 0; j < 4; j++) 
        {
            int row = state[i][j] / 0x10;
            int col = state[i][j] % 0x10;
            state[i][j] = S_BOX[16 * row + col];
        }
    }
}

void aes_crypto::aes::shift_rows(block& state) 
{
    state[1] = {state[1][1], state[1][2], state[1][3], state[1][0]};
    state[2] = {state[2][2], state[2][3], state[2][0], state[2][1]};
    state[3] = {state[3][3], state[3][0], state[3][1], state[3][2]};
}

void aes_crypto::aes::mix_columns(block& state) 
{
    for (int i = 0; i < 4; i++) 
    {
        word col = {state[0][i], state[1][i], state[2][i], state[3][i]};
        state[0][i] = gmul(0x02, col[0]) ^ gmul(0x03, col[1]) ^ col[2] ^ col[3];
        state[1][i] = col[0] ^ gmul(0x02, col[1]) ^ gmul(0x03, col[2]) ^ col[3];
        state[2][i] = col[0] ^ col[1] ^ gmul(0x02, col[2]) ^ gmul(0x03, col[3]);
        state[3][i] = gmul(0x03, col[0]) ^ col[1] ^ col[2] ^ gmul(0x02, col[3]);
    }
}

void aes_crypto::aes::add_round_key(block& state, int round_num) 
{
    for (int i = 0; i < 4; i++) 
    {
        for (int j = 0; j < 4; j++)
            state[j][i] ^= this->round_keys[round_num * 4 + i][j];
    }
}

void aes_crypto::aes::inv_sub_bytes(block& state) 
{
    for (int i = 0; i < 4; i++) 
    {
        for (int j = 0; j < 4; j++) 
        {
            int row = state[i][j] / 0x10;
            int col = state[i][j] % 0x10;
            state[i][j] = INV_S_BOX[16 * row + col];
        }
    }
}

void aes_crypto::aes::inv_shift_rows(block& state) 
{
    state[1] = {state[1][3], state[1][0], state[1][1], state[1][2]};
    state[2] = {state[2][2], state[2][3], state[2][0], state[2][1]};
    state[3] = {state[3][1], state[3][2], state[3][3], state[3][0]};
}

void aes_crypto::aes::inv_mix_columns(block& state) 
{
    for (int i = 0; i < 4; i++) 
    {
        word col = {state[0][i], state[1][i], state[2][i], state[3][i]};
        state[0][i] = gmul(0x0E, col[0]) ^ gmul(0x0B, col[1]) ^ gmul(0x0D, col[2]) ^ gmul(0x09, col[3]);
        state[1][i] = gmul(0x09, col[0]) ^ gmul(0x0E, col[1]) ^ gmul(0x0B, col[2]) ^ gmul(0x0D, col[3]);
        state[2][i] = gmul(0x0D, col[0]) ^ gmul(0x09, col[1]) ^ gmul(0x0E, col[2]) ^ gmul(0x0B, col[3]);
        state[3][i] = gmul(0x0B, col[0]) ^ gmul(0x0D, col[1]) ^ gmul(0x09, col[2]) ^ gmul(0x0E, col[3]);
    }
}

uint8_t aes_crypto::aes::gmul(uint8_t a, uint8_t b) 
{
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) 
    {
        if (b & 1) 
            p ^= a;
        bool hi_bit_set = a & 0x80;
        a <<= 1;
        if (hi_bit_set) 
            a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

aes_crypto::aes::word aes_crypto::aes::rot_word(const word& w) 
{
    return word{w[1], w[2], w[3], w[0]};
}

aes_crypto::aes::word aes_crypto::aes::sub_word(const word& w) 
{
    return word{S_BOX[w[0]], S_BOX[w[1]], S_BOX[w[2]], S_BOX[w[3]]};
}


vector<aes_crypto::aes::word> aes_crypto::aes::key_expansion_128(const vector<uint8_t>& k) 
{
    vector<word> rks;
    for (int i = 0; i < 16; i += 4)
        rks.push_back(word{k[i], k[i + 1], k[i + 2], k[i + 3]});

    for (int i = 4; i < 44; i++) 
    {
        word temp = rks[i - 1];
        if (i % 4 == 0) 
        {
            temp = sub_word(rot_word(temp));
            for (int j = 0; j < 4; j++)
                temp[j] ^= RCON[(i - 4) / 4][j];
        }
        word next;
        for (int j = 0; j < 4; j++)
            next[j] = rks[i - 4][j] ^ temp[j];
        rks.push_back(next);
    }
    return rks;
}

vector<aes_crypto::aes::word> aes_crypto::aes::key_expansion_192(const vector<uint8_t>& k) 
{
    vector<word> rks;
    for (int i = 0; i < 24; i += 4)
        rks.push_back(word{k[i], k[i + 1], k[i + 2], k[i + 3]});

    for (int i = 6; i < 52; i++) 
    {
        word temp = rks[i - 1];
        if (i % 6 == 0) 
        {
            temp = sub_word(rot_word(temp));
            for (int j = 0; j < 4; j++)
                temp[j] ^= RCON[(i - 6) / 6][j];
        }
        word next;
        for (int j = 0; j < 4; j++)
            next[j] = rks[i - 6][j] ^ temp[j];
        rks.push_back(next);
    }
    return rks;
}

vector<aes_crypto::aes::word> aes_crypto::aes::key_expansion_256(const vector<uint8_t>& k) 
{
    vector<word> rks;
    for (int i = 0; i < 32; i += 4)
        rks.push_back(word{k[i], k[i + 1], k[i + 2], k[i + 3]});

    for (int i = 8; i < 60; i++) 
    {
        word temp = rks[i - 1];
        if (i % 8 == 0) 
        {
            temp = sub_word(rot_word(temp));
            for (int j = 0; j < 4; j++)
                temp[j] ^= RCON[(i - 8) / 8][j];
        } 
        else if (i % 8 == 4) 
            temp = sub_word(temp);
        
        word next;
        for (int j = 0; j < 4; j++)
            next[j] = rks[i - 8][j] ^ temp[j];
        rks.push_back(next);
    }
    return rks;
}

vector<aes_crypto::aes::word> aes_crypto::aes::key_expansion(const vector<uint8_t>& k, int length) 
{
    if (length == 128) return key_expansion_128(k);
    if (length == 192) return key_expansion_192(k);
    if (length == 256) return key_expansion_256(k);
    throw invalid_argument("Unsupported key length");
}

aes_crypto::aes::block aes_crypto::aes::_bytes_to_state(const vector<uint8_t>& data) 
{
    if (data.size() != 16) 
        throw invalid_argument("aes block must be exactly 16 bytes.");
    
    block state;
    for (int row = 0; row < 4; ++row) 
    {
        for (int col = 0; col < 4; ++col)
            state[row][col] = data[4 * col + row];
    }
    return state;
}

vector<uint8_t> aes_crypto::aes::_state_to_bytes(const block& state) 
{
    vector<uint8_t> data(16);
    for (int col = 0; col < 4; ++col) 
    {
        for (int row = 0; row < 4; ++row)
            data[4 * col + row] = state[row][col];
    }
    return data;
}

vector<uint8_t> aes_crypto::aes::encrypt(const vector<uint8_t>& data) 
{
    block state = _bytes_to_state(data);
    int num_rounds = get_num_rounds(this->key_length);

    add_round_key(state, 0);

    for (int round_number = 1; round_number < num_rounds; round_number++) 
    {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_number);
    }

    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, num_rounds);

    return _state_to_bytes(state);
}

vector<uint8_t> aes_crypto::aes::decrypt(const vector<uint8_t>& ciphertext) 
{
    block state = _bytes_to_state(ciphertext);
    int num_rounds = get_num_rounds(this->key_length);

    add_round_key(state, num_rounds);

    for (int round_number = num_rounds - 1; round_number > 0; round_number--) 
    {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, round_number);
        inv_mix_columns(state);
    }

    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, 0);

    return _state_to_bytes(state);
}

aes_crypto::aesmodes::Bytes aes_crypto::aesmodes::randomBytes(size_t n) {
    random_device rd;
    aes_crypto::aesmodes::Bytes out(n);
    for (auto& b : out)
        b = static_cast<uint8_t>(rd() & 0xFF);
    return out;
}

string aes_crypto::aesmodes::toHex(const Bytes& b) {
    ostringstream os;
    for (auto v : b)
        os << hex << setw(2) << setfill('0') << static_cast<int>(v);
    return os.str();
}

bool aes_crypto::aesmodes::isValidUtf8(const Bytes& s) {
    size_t i = 0, n = s.size();
    while (i < n)
    {
        uint8_t c = s[i];
        size_t len;
        uint32_t cp;
        if (c < 0x80) { ++i; continue; }
        else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
        else return false;
        if (i + len > n) return false;
        for (size_t k = 1; k < len; ++k)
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

void aes_crypto::aesmodes::BlockCipher::encryptBlock(const uint8_t*, uint8_t*)
{
throw logic_error("BlockCipher::encryptBlock is not implemented.");
}

void aes_crypto::aesmodes::BlockCipher::decryptBlock(const uint8_t*, uint8_t*)
{
    throw logic_error("BlockCipher::decryptBlock is not implemented.");
}