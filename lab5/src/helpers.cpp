#include "helpers.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <sstream>

using namespace std;

void putBE(Bytes& b, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i) 
        b.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

uint64_t getBE(const unsigned char* p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) 
        v = (v << 8) | p[i];
    return v;
}

string toHex(const unsigned char* p, size_t n) {
    static const char* H = "0123456789abcdef";
    string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { 
        s += H[p[i] >> 4]; 
        s += H[p[i] & 15]; 
    }
    return s;
}

string toHex(const Bytes& b) { return toHex(b.data(), b.size()); }

static int nibble(unsigned char c) {
    if (c >= '0' && c <= '9') 
        return c - '0';
    if (c >= 'a' && c <= 'f') 
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') 
        return c - 'A' + 10;
    return -1;
}

bool hexToBytes(const string& input, Bytes& out) {
    string hex;
    for (unsigned char c : input) {
        if (isspace(c)) 
            continue;
        if (nibble(c) < 0) 
            return false;
        hex += static_cast<char>(c);
    }
    if (hex.size() % 2 != 0) 
        return false;
    out.clear();
    for (size_t i = 0; i < hex.size(); i += 2)
        out.push_back(static_cast<unsigned char>(nibble(static_cast<unsigned char>(hex[i])) * 16 +
                                                 nibble(static_cast<unsigned char>(hex[i + 1]))));
    return true;
}

bool toSize(const char* s, size_t& v) {
    if (!s || !*s || s[0] == '-' || s[0] == '+') 
        return false;
    char* e = nullptr;
    unsigned long long x = strtoull(s, &e, 10);
    if (*e) 
        return false;
    v = static_cast<size_t>(x);
    return true;
}

bool ctEqual(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) 
        return false;
    unsigned char d = 0;
    for (size_t i = 0; i < a.size(); ++i) 
        d |= static_cast<unsigned char>(a[i] ^ b[i]);
    return d == 0;
}

Stats stats(vector<double> x) {
    size_t n = x.size();
    if (n == 0) 
        return {0, 0, 0, 0};
    double m = 0;
    for (double v : x) 
        m += v;
    m /= static_cast<double>(n);
    double ss = 0;
    for (double v : x) 
        ss += (v - m) * (v - m);
    double sd = n > 1 ? sqrt(ss / static_cast<double>(n - 1)) : 0;
    sort(x.begin(), x.end());
    double med = n % 2 ? x[n / 2] : (x[n / 2 - 1] + x[n / 2]) / 2;
    double df = n > 1 ? static_cast<double>(n - 1) : 1;
    double t = 1.96 + 2.4 / df;                          // approximation of t_{0.975, df}
    return {m, med, sd, t * sd / sqrt(static_cast<double>(n))};
}

void printTest(const string& name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}

string readLine(const string& prompt) {
    cout << prompt;
    string line;
    if (!getline(cin, line)) 
        exit(0);
    cout << endl;
    return line;
}

int readNumber(const string& prompt, int low, int high) {
    while (true) {
        istringstream ss(readLine(prompt));
        int n;
        if (ss >> n && (ss >> ws).eof() && n >= low && n <= high) 
            return n;
        cout << "Enter number between [" << low << ", " << high << "]!\n";
    }
}