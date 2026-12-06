#pragma once

#include <cstddef>
#include <string>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;

enum Status { ST_OK = 0, ST_USAGE = 1, ST_IO = 2, ST_FORMAT = 3, ST_CRYPTO = 4, ST_INTERNAL = 5 };

// ---------- Hex ----------
string toHex(const unsigned char* p, size_t n);
string toHex(const Bytes& b);
bool hexToBytes(const string& input, Bytes& out);        // whitespace ignored,
int nibble(unsigned char c);
// ---------- Numbers ----------
bool toSize(const char* s, size_t& v);                   // strict non-negative decimal

// ---------- Statistics (mean, median, sd, 95% CI) ----------
//struct Stats { double mean, median, sd, ci95; };
//Stats stats(vector<double> x);

// ---------- Print ----------
void printTest(const string& name, bool ok);

// ---------- Interactive input (EOF -> exit) ----------
string readLine(const string& prompt);
int readNumber(const string& prompt, int low, int high);

// ------------------- compare time ----------------
bool ctEqual(const Bytes& a, const Bytes& b);  