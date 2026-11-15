#include <openssl/bn.h>
#include <string>
#include <vector>
#include <iostream>

using namespace std;
using Bytes = vector<unsigned char>;

BIGNUM* os2ip(const Bytes &m) {
    int len = static_cast<int>(m.size());
    return BN_bin2bn(m.data(), len, nullptr);
}

bool i2osp(const BIGNUM* x, size_t len, Bytes &m) {
    if (BN_is_negative(x)) 
        return false;           // chỉ nhận số không âm
    m.assign(len, 0);
    if (len == 0)
        return BN_is_zero(x);   // trường hợp biên
    return BN_bn2binpad(x, m.data(), static_cast<int>(len)) >= 0;  // -1 nếu x cần nhiều hơn len byte
}

static Bytes hex2bytes(const char *h) {
    Bytes b;
    for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
        char two[3] = {h[i], h[i + 1], 0};
        b.push_back(static_cast<unsigned char>(strtoul(two, nullptr, 16)));
    }
    return b;
}

static void check(const char* name, bool ok) {
    printf(" [%s] %s\n", ok ? "PASS" : "FAIL", name);
}

int main() {
    printf("============ OS2IP / I2OSP ================\n");
    struct Case { const char* id; const char* hex; size_t width; const char* expect; };
    const Case cases[] = {
        {"C-T1", "000001", 3, "000001"}, {"C-T2", "000001", 1, "01"},
        {"C-T3", "0100", 2, "0100"}, {"C-T4", "0100", 1, nullptr /* too large */},
        {"C-T5", "00ff00", 3, "00ff00"}, {"C-T6", "", 2, "0000"},
    };
    for (const Case& c : cases) {
    Bytes in = hex2bytes(c.hex), out;
    BIGNUM* x = os2ip(in);
    char* dec = BN_bn2dec(x);
    bool fits = i2osp(x, c.width, out);
    string got;
    for (unsigned char v : out) { char t[3]; snprintf(t, 3, "%02x", v); got += t;}

    printf(" X=%-8s OS2IP=%-6s I2OSP(.,%zu)=%s\n", c.hex[0] ? c.hex : "(empty)",
dec, c.width, fits ? got.c_str() : "error: integer too large");
    check(c.id, c.expect ? (fits && got == c.expect) : !fits);
    OPENSSL_free(dec);
    BN_free(x);
    }
    printf("\n");
}
