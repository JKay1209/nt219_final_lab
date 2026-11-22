#include <openssl/bn.h>
#include <openssl/err.h>

#include <iostream>
#include <limits>
#include <string>

using namespace std;

// ================== BIGNUM env ====================
struct BnEnv {
    BN_CTX* ctx;
    BIGNUM *a, *b, *m, *r;

    BnEnv() : ctx(BN_CTX_new()), a(BN_new()), b(BN_new()), m(BN_new()), r(BN_new()) {}
    ~BnEnv() {
        BN_free(a);
        BN_free(b);
        BN_free(m);
        BN_free(r);
        BN_CTX_free(ctx);
    }

    bool ok() { return ctx && a && b && m && r; }
};

// ================== Helpers ====================
static void showMenu() {
    cout << "================================================\n"
         << "Select mode (1-7):\n"
         << " 1: (a + b) mod m\n"
         << " 2: (a - b) mod m\n"
         << " 3: (a * b) mod m\n"
         << " 4: a^b mod m\n"
         << " 5: a^-1 mod m\n"
         << " 6: gcd(a, b)\n"
         << " 7: Generate RSA prime number\n"
         << " 0: Exit\n"
         << "===============================================\n\n"
         << "Mode: ";
}

// Đọc mode: EOF -> 0 (thoát), nhập sai -> -1
static int readMode() {
    int mode;
    if (!(cin >> mode)) {
        if (cin.eof()) 
            return 0;
        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
        return -1;
    }
    return mode;
}

// Đọc một số nguyên thập phân không âm 
static bool readBN(const string& var, BIGNUM* out) {
    string s;
    cout << var;
    if (!(cin >> s)) 
        return false;

    if (s.empty() || s.find_first_not_of("0123456789") != string::npos) {
        cout << "Error: only none negative integer!\n";
        return false;
    }

    int temp = BN_dec2bn(&out, s.c_str());
    if (temp == 0 || s.size() > 10000 || static_cast<size_t>(temp) != s.size()) {
        cout << "Error: cannot convert decimal into BIGNUM!\n";
        return false;
    }
    return true;
}

static bool readArgs(BnEnv& e) {
    return readBN("\nEnter a: ", e.a) 
        && readBN("\nEnter b: ", e.b) 
        && readBN("\nEnter m: ", e.m);
}

string parseHex(const BIGNUM* bn) {
    char *str = BN_bn2hex(bn);
    string res = str ? str : ""; 
    OPENSSL_free(str);
    return res;
}

string parseDec(const BIGNUM* bn) {
    char *str = BN_bn2dec(bn);
    string res = str ? str : "";
    OPENSSL_free(str);
    return res;
}

static void printResult(const BIGNUM* bn) {
    string dec = parseDec(bn);
    string hex = parseHex(bn);

    if (dec.empty() || hex.empty()) {
        cout << "Error: cannot print result!\n";
        return;
    }
    cout << "\nResult (hex): " << hex;
}

static void errorMsg(const char* msg) {
    cout << "Loi: " << msg << "\n\n";
    ERR_clear_error();
}

// ================== Các chức năng ====================
// mode 1-4: (a + b) mod m, (a - b) mod m, (a * b) mod m, a^b mod m
static void modArith(BnEnv &e, const int &mode) {
    if (!readArgs(e)) 
        return;

    if (BN_is_zero(e.m)) {
        errorMsg("m must >= 1");
        return;
    }

    int ok = 0;
    switch (mode) {
        case 1: 
            cout << "\nMode: (a + b) mod m";
            ok = BN_mod_add(e.r, e.a, e.b, e.m, e.ctx); break;
        case 2: 
            cout << "\nMode: (a - b) mod m";
            ok = BN_mod_sub(e.r, e.a, e.b, e.m, e.ctx); break;
        case 3: 
            cout << "\nMode: (a * b) mod m";
            ok = BN_mod_mul(e.r, e.a, e.b, e.m, e.ctx); break;
        case 4: 
            cout << "\nMode: a^b mod m";
            ok = BN_mod_exp(e.r, e.a, e.b, e.m, e.ctx); 
    }
    if (!ok) {
        errorMsg("FAIL");
        return;
    }
    printResult(e.r);
}
// mode 5: a^-1 mod m
static void modInverse(BnEnv& e) {
    bool ok = true;

    ok = readBN("Enter a: ", e.a);
    ok = readBN("Enter m: ", e.m);

    if (!ok) 
        return;

    if (BN_is_zero(e.m) || BN_is_one(e.m)) {
        errorMsg("m must >= 2");
        return;
    }

    // Trả về NULL nếu gcd(a, m) != 1
    if (!BN_mod_inverse(e.r, e.a, e.m, e.ctx)) {
        ERR_clear_error();
        cout << "Inverse module does not exists.\n\n";
        return;
    }
    cout << "\nMode: a^-1 mod m";
    printResult(e.r);
}

// mode 6: gcd(a, b)
static void gcdOp(BnEnv& e) {
    bool ok = true;

    ok = readBN("Enter a: ", e.a);
    ok = readBN("Enter b: ", e.b);

    if (!ok) 
        return;

    if (!BN_gcd(e.r, e.a, e.b, e.ctx)) {
        errorMsg("Cannot calculate GCD");
        return;
    }

    cout << "\nMode: gcd(a, b)";
    printResult(e.r);
}

// mode 7: sinh số nguyên tố ngẫu nhiên len bit
static void genPrime(BnEnv& e) {
    int len = 0;
    cout << "Enter bit length: ";
    cin >> len;

    if (!BN_generate_prime_ex2(e.r, len, 0, nullptr, nullptr, nullptr, e.ctx)) {
        errorMsg("Cannot generate prime number");
        return;
    }

    cout << "\nMode: Generate RSA prime number" << endl;
    printResult(e.r);
}

// ================== Điều phối ====================
// Trả về false -> exit
static bool runMode(BnEnv& e, int mode) {
    switch (mode) {
        case 0: return false;
        case 1:
        case 2:
        case 3:
        case 4: modArith(e, mode); break;
        case 5: modInverse(e); break;
        case 6: gcdOp(e); break;
        case 7: genPrime(e); break;
        default: cout << "Invalid mode!\n\n";
    }
    return true;
}

int main() {
    BnEnv env;
    if (!env.ok()) {
        cerr << "Cannot create BIGNUM/BN_CTX\n";
        return 1;
    }

    do {
        showMenu();
    } while (runMode(env, readMode()));

    return 0;
}