/*
openssl genpkey -algorithm RSA ^
    -pkeyopt rsa_keygen_bits:3072 ^
    -out rsa_private.pem
 
openssl pkey -in rsa_private.pem ^
    -outform DER ^
    -out rsa_private.der
 
hexdump -v -e '16/1 "%02X" "\n"' rsa_private.der
- 16/1 : số ký tự trên 1 dòng
- "%02X" "\n": định dạng
*/

#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/core_names.h>
#include <iostream>
using namespace std;

void genKey(EVP_PKEY *&key, unsigned int bits) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    if (!ctx) {
        cout << "Khởi tạo context không thành công!" << endl;
        return;
    }
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits);
    EVP_PKEY_generate(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return;
}

void writeKey(const EVP_PKEY *key) {
    // write private key
    BIO *fp_pri = BIO_new_file("private.der", "wb");
    if (!fp_pri) {
        cout << "Mở file không thành công" << endl;
        return;
    }
    i2d_PKCS8PrivateKey_bio(fp_pri, key, nullptr, nullptr, 0, nullptr, nullptr);
    BIO_free(fp_pri);

    // write public key
    BIO *fp_pub = BIO_new_file("public.der", "wb");
    if (!fp_pub) {
        cout << "Mở file không thành công" << endl;
        return;
    }
    i2d_PUBKEY_bio(fp_pub, key);
    BIO_free(fp_pub);
}

int main() {
    EVP_PKEY *key = nullptr;
    unsigned int bits = 3072;
    genKey(key, bits);
    writeKey(key);
    EVP_PKEY_free(key);
    return 0;
}