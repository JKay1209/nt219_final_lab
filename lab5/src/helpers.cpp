#include "helpers.hpp"
#include "hasher.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <charconv>
#include <random>
#include <stdexcept>
#include <filesystem>
#include <fstream>
#include <iostream>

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
    if (!s || !*s) return false;
    const char* end = s + char_traits<char>::length(s);
    size_t value;
    auto result = from_chars(s, end, value);
    if (result.ec != errc{} || result.ptr != end) return false;
    v = value;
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

void removeFile(const string& p) {
    error_code ec;
    filesystem::remove(filesystem::u8path(p), ec);
}
TempDirectory::TempDirectory() {
    random_device random;
    const auto root = filesystem::temp_directory_path();
    for (int attempt = 0; attempt < 10; ++attempt) {
        auto candidate = root / ("lab5_" + to_string(random()));
        if (filesystem::create_directory(candidate)) {
            path = candidate.u8string();
            return;
        }
    }
    throw runtime_error("Cannot create temporary directory");
}

TempDirectory::~TempDirectory() {
    error_code ec;
    filesystem::remove_all(filesystem::u8path(path), ec);
}

bool writeBinFile(const string& path, const Bytes& data) {
    ofstream f(filesystem::u8path(path), ios::binary);
    if (!f)
        return false;
    if (!data.empty())
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<streamsize>(data.size()));
    f.close();
    return static_cast<bool>(f);
}

bool readBinFile(const string& path, Bytes& out) {
    ifstream f(filesystem::u8path(path), ios::binary);
    if (!f)
        return false;
    out.assign(istreambuf_iterator<char>(f), istreambuf_iterator<char>());
    return !f.bad();
}

void printTest(const string& name, bool ok) {
    cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
}
