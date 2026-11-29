#include "sp800_38c.hpp"
#include <array>
#include <random>
#include <stdexcept>
using namespace std;

aes_crypto::aesmodes::SP_800_38C::SP_800_38C(const vector<uint8_t>& key) : aes(key), key(key)
{
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) 
        throw invalid_argument("Invalid AES key length. Supported lengths are 16, 24, or 32 bytes.");
}

vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::xor_bytes(const vector<uint8_t>& a, const vector<uint8_t>& b, size_t len)
{
    vector<uint8_t> result(len);
    for (size_t i = 0; i < len; ++i) 
        result[i] = a[i] ^ b[i];
    return result;
}

vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::generate_nonce(size_t length) 
{
    return randomBytes(length);
}

void aes_crypto::aesmodes::SP_800_38C::increment_counter(vector<uint8_t>& counter)  
{
    for (int i = static_cast<int>(BLOCK_SIZE) - 1; i >= 0; --i) 
        if (++counter[i] != 0) break;
}

// Định dạng khối B0 theo chuẩn NIST SP 800-38C
vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::format_b0(const vector<uint8_t>& nonce, size_t aad_len, size_t plaintext_len, int tag_length)
{
    vector<uint8_t> b0(BLOCK_SIZE, 0);
    size_t L = 15 - nonce.size(); // Số byte biểu diễn độ dài Plaintext (2 <= L <= 8)

    uint8_t flags = 0;
    if (aad_len > 0) flags |= 0x40;                     // Bit Adata
    flags |= (((tag_length - 2) / 2) & 0x07) << 3;       // Bits M'
    flags |= ((L - 1) & 0x07);                           // Bits L'

    b0[0] = flags;
    copy(nonce.begin(), nonce.end(), b0.begin() + 1);

    // Ghi độ dài Plaintext vào L byte cuối (Big-endian)
    for (size_t i = 0; i < L; ++i) 
        b0[BLOCK_SIZE - 1 - i] = static_cast<uint8_t>((plaintext_len >> (8 * i)) & 0xFF);

    return b0;
}

// Định dạng dữ liệu kèm theo (Associated Data - AAD)
vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::format_aad(const vector<uint8_t>& aad)
{
    vector<uint8_t> formatted;
    size_t len = aad.size();

    if (len < 0xFF00) 
    {
        formatted.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        formatted.push_back(static_cast<uint8_t>(len & 0xFF));
    } 
    else 
    {
        formatted.push_back(0xFF);
        formatted.push_back(0xFE);
        for (int i = 3; i >= 0; --i) 
            formatted.push_back(static_cast<uint8_t>((len >> (8 * i)) & 0xFF));
    }

    formatted.insert(formatted.end(), aad.begin(), aad.end());

    // Padding byte 0 cho tròn khối 16-byte
    size_t remainder = formatted.size() % BLOCK_SIZE;
    if (remainder != 0) 
        formatted.insert(formatted.end(), BLOCK_SIZE - remainder, 0x00);

    return formatted;
}

// Tính Tag xác thực MAC bằng CBC-MAC
vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::compute_cbc_mac(const vector<uint8_t>& nonce, const vector<uint8_t>& aad, const vector<uint8_t>& plaintext, int tag_length) 
{
    vector<uint8_t> blocks;

    // 1. Khối B0
    vector<uint8_t> b0 = format_b0(nonce, aad.size(), plaintext.size(), tag_length);
    blocks.insert(blocks.end(), b0.begin(), b0.end());

    // 2. Các khối AAD
    if (!aad.empty())
    {
        vector<uint8_t> formatted_aad = format_aad(aad);
        blocks.insert(blocks.end(), formatted_aad.begin(), formatted_aad.end());
    }

    // 3. Các khối Plaintext
    blocks.insert(blocks.end(), plaintext.begin(), plaintext.end());
    size_t remainder = plaintext.size() % BLOCK_SIZE;
    if (remainder != 0) 
        blocks.insert(blocks.end(), BLOCK_SIZE - remainder, 0x00);

    // Tính CBC-MAC
    vector<uint8_t> y(BLOCK_SIZE, 0);
    for (size_t i = 0; i < blocks.size(); i += BLOCK_SIZE) 
    {
        vector<uint8_t> x(blocks.begin() + i, blocks.begin() + i + BLOCK_SIZE);
        y = aes.encrypt(xor_bytes(y, x, BLOCK_SIZE));
    }

    // Trả về Tag T có độ dài tag_length byte
    return vector<uint8_t>(y.begin(), y.begin() + tag_length);
}

vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::ccm_encrypt(
    const vector<uint8_t>& plaintext,
    const vector<uint8_t>& associated_data,
    vector<uint8_t> nonce,
    int tag_length,
    bool prepend_nonce
) {
    // Kiểm tra ràng buộc Tag Length theo chuẩn SP 800-38C
    if (tag_length != 4 && tag_length != 6 && tag_length != 8 && 
        tag_length != 10 && tag_length != 12 && tag_length != 14 && tag_length != 16) 
        throw invalid_argument("AES-CCM tag_length must be one of 4, 6, 8, 10, 12, 14, 16.");

    // Sinh Nonce ngẫu nhiên 
    if (nonce.empty()) 
        nonce = generate_nonce(13);

    // Kiểm tra ràng buộc chiều dài Nonce (7..13 bytes)
    if (nonce.size() < 7 || nonce.size() > 13) 
        throw invalid_argument("AES-CCM nonce length must be between 7 and 13 bytes.");

    const size_t lenBytes = 15 - nonce.size();
    if (lenBytes < 8 && (static_cast<uint64_t>(plaintext.size()) >> (8 * lenBytes)) != 0)
        throw invalid_argument("AES-CCM plaintext too long for this nonce length.");
    
    // Step 1: Tính CBC-MAC Tag (T)
    vector<uint8_t> mac_tag = compute_cbc_mac(nonce, associated_data, plaintext, tag_length);

    // Step 2: Chuẩn bị khối Counter đếm A_0, A_1, A_2...
    size_t L = 15 - nonce.size();
    vector<uint8_t> ctr_block(BLOCK_SIZE, 0);
    ctr_block[0] = static_cast<uint8_t>((L - 1) & 0x07);
    copy(nonce.begin(), nonce.end(), ctr_block.begin() + 1);

    // Step 3: Mã hóa Tag bằng S_0 = E(K, A_0)
    vector<uint8_t> s0 = aes.encrypt(ctr_block);
    vector<uint8_t> encrypted_tag = xor_bytes(mac_tag, s0, tag_length);

    // Step 4: Mã hóa Plaintext bằng CTR mode (bắt đầu từ A_1)
    vector<uint8_t> ciphertext;
    for (size_t i = 0; i < plaintext.size(); i += BLOCK_SIZE) 
    {
        increment_counter(ctr_block);
        size_t len = min(BLOCK_SIZE, plaintext.size() - i);
        vector<uint8_t> block(plaintext.begin() + i, plaintext.begin() + i + len);

        vector<uint8_t> keystream = aes.encrypt(ctr_block);
        vector<uint8_t> enc_block = xor_bytes(block, keystream, len);
        ciphertext.insert(ciphertext.end(), enc_block.begin(), enc_block.end());
    }

    // Body = Ciphertext || Encrypted_Tag
    vector<uint8_t> body = ciphertext;
    body.insert(body.end(), encrypted_tag.begin(), encrypted_tag.end());

    // Nếu prepend_nonce = true -> Nonce || Body
    if (prepend_nonce) {
        vector<uint8_t> result = nonce;
        result.insert(result.end(), body.begin(), body.end());
        return result;
    }

    return body;
}

vector<uint8_t> aes_crypto::aesmodes::SP_800_38C::ccm_decrypt(
    const vector<uint8_t>& ciphertext_and_tag,
    const vector<uint8_t>& associated_data,
    vector<uint8_t> nonce,
    bool has_nonce,
    size_t nonce_length,
    int tag_length
) {
    if (nonce_length < 7 || nonce_length > 13) 
        throw invalid_argument("nonce_length must be between 7 and 13 bytes.");

    if (tag_length < 4 || tag_length > 16 || tag_length % 2 != 0)
        throw invalid_argument("AES-CCM tag_length must be one of 4, 6, 8, 10, 12, 14, 16.");

    vector<uint8_t> data = ciphertext_and_tag;
    vector<uint8_t> extracted_nonce;

    if (has_nonce) 
    {
        if (data.size() < nonce_length + tag_length) 
            throw invalid_argument("AES-CCM input with prepended nonce must contain nonce + ciphertext/tag.");
        extracted_nonce.assign(data.begin(), data.begin() + nonce_length);
        data.erase(data.begin(), data.begin() + nonce_length);
    } 
    else 
    {
        if (nonce.empty()) 
            throw invalid_argument("nonce is required when has_nonce=False.");
        extracted_nonce = nonce;
    }

    if (data.size() < static_cast<size_t>(tag_length)) 
        throw invalid_argument("Ciphertext too short for given tag_length.");

    // Tách phần Ciphertext và Encrypted Tag
    size_t ciphertext_len = data.size() - tag_length;
    const size_t lenBytes = 15 - extracted_nonce.size();
    if (lenBytes < 8 && (static_cast<uint64_t>(ciphertext_len) >> (8 * lenBytes)) != 0)
        throw invalid_argument("AES-CCM ciphertext too long for this nonce length.");

    vector<uint8_t> ciphertext(data.begin(), data.begin() + ciphertext_len);
    vector<uint8_t> encrypted_tag(data.begin() + ciphertext_len, data.end());

    // Step 1: Giải mã Ciphertext bằng CTR mode
    size_t L = 15 - extracted_nonce.size();
    vector<uint8_t> ctr_block(BLOCK_SIZE, 0);
    ctr_block[0] = static_cast<uint8_t>((L - 1) & 0x07);
    copy(extracted_nonce.begin(), extracted_nonce.end(), ctr_block.begin() + 1);

    vector<uint8_t> plaintext;
    for (size_t i = 0; i < ciphertext.size(); i += BLOCK_SIZE) 
    {
        increment_counter(ctr_block);
        size_t len = min(BLOCK_SIZE, ciphertext.size() - i);
        vector<uint8_t> block(ciphertext.begin() + i, ciphertext.begin() + i + len);

        vector<uint8_t> keystream = aes.encrypt(ctr_block);
        vector<uint8_t> dec_block = xor_bytes(block, keystream, len);
        plaintext.insert(plaintext.end(), dec_block.begin(), dec_block.end());
    }

    // Reset counter block về A_0 để giải mã Tag
    fill(ctr_block.begin() + 1 + extracted_nonce.size(), ctr_block.end(), 0);
    vector<uint8_t> s0 = aes.encrypt(ctr_block);
    vector<uint8_t> decrypted_tag = xor_bytes(encrypted_tag, s0, tag_length);

    // Step 2: Tính toán lại CBC-MAC Tag từ Plaintext vừa giải mã
    vector<uint8_t> expected_tag = compute_cbc_mac(extracted_nonce, associated_data, plaintext, tag_length);

    // Step 3: Xác minh tính toàn vẹn (Verify Tag)
    uint8_t diff = 0;
    for (size_t i = 0; i < static_cast<size_t>(tag_length); ++i)
        diff |= static_cast<uint8_t>(decrypted_tag[i] ^ expected_tag[i]);
    if (diff != 0)
        throw runtime_error("AES-CCM authentication failed: Tag mismatch.");

    return plaintext;
}