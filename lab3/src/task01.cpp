#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <iostream>
#include <string>
using namespace std;

int main() {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* a = BN_new();
    BIGNUM* b = BN_new();
    BIGNUM* m = BN_new();
    BIGNUM* r = BN_new();

    string str_a, str_b, str_m;

    while (true) {
        int mode;
        cout << "================================================\n"
                << "Chon mode (1-7):\n"
                << " 1: (a + b) mod m\n"
                << " 2: (a - b) mod m\n"
                << " 3: (a * b) mod m\n"
                << " 4: a^b mod m\n"
                << " 5: a^-1 mod m\n"
                << " 6: gcd(a, b)\n"
                << " 7: Generate RSA prime p\n"
                << " 0: Exit\n"
                << "===============================================\n\n"
                << "Mode: ";

        cin >> mode;

        switch (mode) {
            case 0: break;

            case 1: // (a + b) mod m
            case 2: // (a - b) mod m
            case 3: // (a * b) mod m
            case 4: // a^b mod m
                cout << "\nNhap a: ";
                cin >> str_a;
                cout << "\nNhap b: ";
                cin >> str_b; 
                cout << "\nNhap m: ";
                cin >> str_m;
                BN_dec2bn(&a, str_a.c_str());
                BN_dec2bn(&b, str_b.c_str());
                BN_dec2bn(&m, str_m.c_str());
                
                if (mode == 1) BN_mod_add(r, a, b, m, ctx);
                else if (mode == 2) BN_mod_sub(r, a, b, m, ctx);
                else if (mode == 3) BN_mod_mul(r, a, b, m, ctx);
                else if (mode == 6) BN_mod_exp(r, a, b, m, ctx);
                break;

            case 5: // a^-1 mod m
                cout << "Nhap a, m: ";
                cin >> str_a >> str_m;
                BN_dec2bn(&a, str_a.c_str());
                BN_dec2bn(&m, str_m.c_str());
                
                // Hàm này trả về r và 1 nếu thành công, NULL nếu gcd(a, m) != 1
                if (!BN_mod_inverse(r, a, m, ctx)) {
                    cout << "Khong ton tai nghich dao module.\n";
                    BN_zero(r);
                }
                break;
            
            case 6: // gcd(a, b)
                cout << "Nhap a, b: ";
                cin >> str_a >> str_b;
                BN_dec2bn(&a, str_a.c_str());
                BN_dec2bn(&b, str_b.c_str());
                BN_gcd(r, a, b, ctx);
                break;

            case 7: { 
                // Sinh số nguyên tố ngẫu nhiên 3072-bit, lưu thẳng vào r
                BN_generate_prime_ex2(r, 3072, 0, nullptr, nullptr, nullptr, ctx);
                break;
            }

            default:
                cout << "Mode khong hop le!\n";
        }

        // In kết quả
        if (mode >= 1 && mode <= 7) {
            char* res = BN_bn2dec(r);
            cout << "\nKet qua (decimal): " << res << "\n\n";
            OPENSSL_free(res); 
        }
        else
            break;
    }

    // Dọn dẹp bộ nhớ
    BN_free(a);
    BN_free(b);
    BN_free(m);
    BN_free(r);
    BN_CTX_free(ctx);

    return 0;
}