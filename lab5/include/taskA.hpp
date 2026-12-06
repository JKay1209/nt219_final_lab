#pragma once

#include <string>

#include "helpers.hpp"
#include "hash_tool.hpp"

using namespace std;

namespace taskA {
    // ================= Commands (return the exit code) =================
    int cmdHash(const string& alg, bool file, const string& input, size_t xofLen);   // A3: -s / -f
    int cmdBench(const string& alg, size_t xofLen, size_t runs);                     // A5: 64 MiB
    int cmdAvalanche(const string& alg, size_t xofLen, const string& text);          // A.4
    int cmdKat(const string& path);                                                  // --kat vectors.json

    // ================= Interactive menu (core logic of the original taskA.cpp) =================
    void showMenu();
    int runMenu();

    // ================= Command line =================
    int usage();
    int run(int argc, char** argv);      // no arguments -> menu
}