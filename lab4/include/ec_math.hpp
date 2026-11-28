// Task A: elliptic-curve arithmetic over Fp 
// short Weierstrass y^2 = x^3 + ax + b

#pragma once

#include <openssl/bn.h>
#include <openssl/ec.h>

#include <string>

#include "helpers.hpp"

using namespace std;

namespace ec_math {
    // Domain parameters from OpenSSL
    struct Curve {
        string name;
        Grp grp = Grp(nullptr, EC_GROUP_free);   // invalid-curve demo
        Bn p = newBn(), a = newBn(), b = newBn(), n = newBn(), gx = newBn(), gy = newBn();
        size_t len = 0;                          // bytes per field element
        Ctx ctx = newCtx();
    };

    // Affine point; inf = true is the identity O
    struct Point {
        Bn x = newBn(), y = newBn();
        bool inf = true;
        Point clone() const;
    };

    struct Stats { size_t dbl = 0, add = 0; };   // operation counters (non-trivial ops only)

    // ================= Curve / point basics =================
    bool loadCurve(const string& name, Curve& c);          // P-256 | P-384 | secp256k1
    bool generator(const Curve& c, Point& g);
    bool equal(const Point& A, const Point& B);

    // identity counts as on the curve; otherwise 0 <= x,y < p and y^2 = x^3 + ax + b
    bool onCurve(const Curve& c, const Point& P, string* why = nullptr);

    // ================= Group law (hand-written) =================
    bool neg(const Curve& c, const Point& P, Point& R);
    bool dbl(const Curve& c, const Point& P, Point& R);
    bool add(const Curve& c, const Point& P, const Point& Q, Point& R);

    // left-to-right double-and-add, k >= 0 (k >= n allowed). R may alias nothing but P is copied first
    bool mul(const Curve& c, const BIGNUM* k, const Point& P, Point& R, Stats* st = nullptr);

    // ================= SEC 1 encoding =================
    Bytes encode(const Curve& c, const Point& P, bool compressed);   // identity -> {00}

    // Strict decoding: 00 | 02/03||x | 04||x||y, exact length, coordinates < p, on the curve.
    // Returns ST_OK, ST_USAGE (hex syntax) or ST_FORMAT (length, prefix, x >= p, not on curve).
    int decode(const Curve& c, const string& hex, Point& out, string& why);

    // ================= OpenSSL bridge (cross-check only) =================
    bool toOpenssl(const EC_GROUP* g, BN_CTX* ctx, const Point& P, Pt& out);   // fails if off-curve
    bool fromOpenssl(const EC_GROUP* g, BN_CTX* ctx, const EC_POINT* p, Point& out);
    bool mulOpenssl(const Curve& c, const BIGNUM* k, const Point& P, Point& R);

    // ================= CLI commands (return the exit code) =================
    int cmdAdd(const string& curve, const string& P, const string& Q);                  // A-F1
    int cmdDbl(const string& curve, const string& P);                                   // A-F2
    int cmdMul(const string& curve, const string& k, const string& P, bool check);      // A-F3 (P empty = G)
    int cmdValidate(const string& curve, const string& point);                          // A-F4
    int cmdEncode(const string& curve, const string& point, const string& form);        // A-F5
    int cmdInvalidCurveDemo();                                                          // A-F6
    int runSelfTest();                                                                  // A-T1..A-T9
}