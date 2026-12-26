#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;

// exit codes
enum Status {
    ST_OK = 0,
    ST_USAGE = 1,
    ST_IO = 2,
    ST_FORMAT = 3,
    ST_CRYPTO = 4,
    ST_INTERNAL = 5
};

// ---------- Big-endian integers ----------
void putBE(Bytes& b, uint64_t v, int n);
uint64_t getBE(const unsigned char* p, int n);

// ---------- Hex ----------
string toHex(const unsigned char* p, size_t n);
string toHex(const Bytes& b);
bool hexToBytes(const string& input, Bytes& out);        // whitespace ignored, strict otherwise

// ---------- Numbers ----------
bool toSize(const char* s, size_t& v);                   // strict non-negative decimal

// ---------- Compare ----------
bool ctEqual(const Bytes& a, const Bytes& b);            // constant-time for equal lengths

// ---------- Statistics  ----------
struct Stats { double mean, median, sd, ci95; };
Stats stats(vector<double> x);

void removeFile(const string& p);
struct TempDirectory {
    string path;
    TempDirectory();
    ~TempDirectory();
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
};

bool writeBinFile(const string& path, const Bytes& data);
bool readBinFile(const string& path, Bytes& out);

void printTest(const string& name, bool ok);
