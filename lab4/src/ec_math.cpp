#include "ec_math.hpp"

#include <openssl/err.h>

#include <iostream>

using namespace std;

namespace ec_math {
    bool assign(Point& R, const Point& S) {
        if (&R == &S) return true;
        R.inf = S.inf;
        if (S.inf) return true;
        CHK(BN_copy(G(R.x), G(S.x)) && BN_copy(G(R.y), G(S.y)));
        return true;
    }

    // out = x^3 + ax + b mod p  (out must be allocated)
    bool rhsOf(const Curve& c, const BIGNUM* x, Bn& out) {
        Bn t = newBn();
        CHK(BN_mod_sqr(G(t), x, G(c.p), G(c.ctx)));
        CHK(BN_mod_add(G(t), G(t), G(c.a), G(c.p), G(c.ctx)));
        CHK(BN_mod_mul(G(t), G(t), x, G(c.p), G(c.ctx)));
        CHK(BN_mod_add(G(out), G(t), G(c.b), G(c.p), G(c.ctx)));
        return true;
    }

    // out = y^2 - (x^3 + ax + b) mod p : 0 on the curve, (b' - b) on y^2 = x^3 + ax + b'
    bool residue(const Curve& c, const Point& P, Bn& out) {
        Bn r = newBn(), l = newBn();
        CHK(rhsOf(c, G(P.x), r));
        CHK(BN_mod_sqr(G(l), G(P.y), G(c.p), G(c.ctx)));
        CHK(BN_mod_sub(G(out), G(l), G(r), G(c.p), G(c.ctx)));
        return true;
    }

    Point Point::clone() const {
        Point r;
        r.inf = inf;
        if (!inf) {
            BN_copy(G(r.x), G(x));
            BN_copy(G(r.y), G(y));
        }
        return r;
    }

    // ================= Curve / point basics =================
    bool loadCurve(const string& name, Curve& c) {
        c.grp = newGrp(name);
        if (!c.grp) {
            cerr << "Unknown curve: " << name << " (use P-256, P-384 or secp256k1)\n";
            return false;
        }
        c.name = name;
        CHK(EC_GROUP_get_curve(G(c.grp), G(c.p), G(c.a), G(c.b), G(c.ctx)));
        const BIGNUM* n = EC_GROUP_get0_order(G(c.grp));
        const EC_POINT* g = EC_GROUP_get0_generator(G(c.grp));
        CHK(n && g && BN_copy(G(c.n), n));
        CHK(EC_POINT_get_affine_coordinates(G(c.grp), g, G(c.gx), G(c.gy), G(c.ctx)));
        c.len = static_cast<size_t>(BN_num_bits(G(c.p)) + 7) / 8;
        return true;
    }

    bool generator(const Curve& c, Point& g) {
        CHK(BN_copy(G(g.x), G(c.gx)) && BN_copy(G(g.y), G(c.gy)));
        g.inf = false;
        return true;
    }

    bool equal(const Point& A, const Point& B) {
        if (A.inf || B.inf) return A.inf && B.inf;
        return BN_cmp(G(A.x), G(B.x)) == 0 && BN_cmp(G(A.y), G(B.y)) == 0;
    }

    bool onCurve(const Curve& c, const Point& P, string* why) {
        auto fail = [&](const char* m) {
            if (why) *why = m;
            return false;
        };
        if (P.inf) return true;
        if (BN_is_negative(G(P.x)) || BN_is_negative(G(P.y)) || BN_cmp(G(P.x), G(c.p)) >= 0 ||
            BN_cmp(G(P.y), G(c.p)) >= 0)
            return fail("coordinate out of range (>= p)");
        Bn r = newBn(), l = newBn();
        if (!rhsOf(c, G(P.x), r) || !BN_mod_sqr(G(l), G(P.y), G(c.p), G(c.ctx)))
            return fail("internal error");
        return BN_cmp(G(l), G(r)) == 0 ? true : fail("not on curve");
    }

    // ================= Group law =================
    // -(x, y) = (x, p - y)
    bool neg(const Curve& c, const Point& P, Point& R) {
        if (P.inf) { R.inf = true; return true; }
        Bn zero = newBn(), y = newBn();
        CHK(BN_mod_sub(G(y), G(zero), G(P.y), G(c.p), G(c.ctx)));
        CHK(BN_copy(G(R.x), G(P.x)) && BN_copy(G(R.y), G(y)));
        R.inf = false;
        return true;
    }

    // lambda = (3x^2 + a) / (2y);  x3 = lambda^2 - 2x;  y3 = lambda (x - x3) - y
    bool dbl(const Curve& c, const Point& P, Point& R) {
        if (P.inf || BN_is_zero(G(P.y))) { R.inf = true; return true; }   // 2O = O; y = 0 -> order 2
        Bn t = newBn(), num = newBn(), den = newBn(), lam = newBn(), x3 = newBn(), y3 = newBn();
        BIGNUM* p = G(c.p);
        BN_CTX* ctx = G(c.ctx);
        CHK(BN_mod_sqr(G(t), G(P.x), p, ctx));
        CHK(BN_mod_add(G(num), G(t), G(t), p, ctx));
        CHK(BN_mod_add(G(num), G(num), G(t), p, ctx));                    // 3x^2
        CHK(BN_mod_add(G(num), G(num), G(c.a), p, ctx));                  // + a
        CHK(BN_mod_add(G(den), G(P.y), G(P.y), p, ctx));                  // 2y
        CHK(BN_mod_inverse(G(den), G(den), p, ctx));
        CHK(BN_mod_mul(G(lam), G(num), G(den), p, ctx));
        CHK(BN_mod_sqr(G(x3), G(lam), p, ctx));
        CHK(BN_mod_sub(G(x3), G(x3), G(P.x), p, ctx));
        CHK(BN_mod_sub(G(x3), G(x3), G(P.x), p, ctx));
        CHK(BN_mod_sub(G(t), G(P.x), G(x3), p, ctx));
        CHK(BN_mod_mul(G(y3), G(lam), G(t), p, ctx));
        CHK(BN_mod_sub(G(y3), G(y3), G(P.y), p, ctx));
        CHK(BN_copy(G(R.x), G(x3)) && BN_copy(G(R.y), G(y3)));            // R may alias P: assign last
        R.inf = false;
        return true;
    }

    // lambda = (y2 - y1) / (x2 - x1);  x3 = lambda^2 - x1 - x2;  y3 = lambda (x1 - x3) - y1
    bool add(const Curve& c, const Point& P, const Point& Q, Point& R) {
        if (P.inf) return assign(R, Q);                                   // O + Q = Q
        if (Q.inf) return assign(R, P);                                   // P + O = P
        BIGNUM* p = G(c.p);
        BN_CTX* ctx = G(c.ctx);
        if (BN_cmp(G(P.x), G(Q.x)) == 0) {
            if (BN_cmp(G(P.y), G(Q.y)) == 0) return dbl(c, P, R);         // P = Q
            Bn s = newBn();
            CHK(BN_mod_add(G(s), G(P.y), G(Q.y), p, ctx));
            if (BN_is_zero(G(s))) { R.inf = true; return true; }          // Q = -P
            cerr << "add: same x but y1 != +-y2 (point not on the curve)\n";
            return false;
        }
        Bn num = newBn(), den = newBn(), lam = newBn(), x3 = newBn(), y3 = newBn(), t = newBn();
        CHK(BN_mod_sub(G(num), G(Q.y), G(P.y), p, ctx));
        CHK(BN_mod_sub(G(den), G(Q.x), G(P.x), p, ctx));
        CHK(BN_mod_inverse(G(den), G(den), p, ctx));
        CHK(BN_mod_mul(G(lam), G(num), G(den), p, ctx));
        CHK(BN_mod_sqr(G(x3), G(lam), p, ctx));
        CHK(BN_mod_sub(G(x3), G(x3), G(P.x), p, ctx));
        CHK(BN_mod_sub(G(x3), G(x3), G(Q.x), p, ctx));
        CHK(BN_mod_sub(G(t), G(P.x), G(x3), p, ctx));
        CHK(BN_mod_mul(G(y3), G(lam), G(t), p, ctx));
        CHK(BN_mod_sub(G(y3), G(y3), G(P.y), p, ctx));
        CHK(BN_copy(G(R.x), G(x3)) && BN_copy(G(R.y), G(y3)));
        R.inf = false;
        return true;
    }

    bool mul(const Curve& c, const BIGNUM* k, const Point& P, Point& R, Stats* st) {
        if (BN_is_negative(k)) {
            cerr << "mul: k must be non-negative\n";
            return false;
        }
        Point acc;                                                        // O
        Point base = P.clone();
        for (int i = BN_num_bits(k) - 1; i >= 0; --i) {
            if (st && !acc.inf) st->dbl++;
            if (!dbl(c, acc, acc)) return false;
            if (BN_is_bit_set(k, i)) {
                if (st && !acc.inf && !base.inf) st->add++;
                if (!add(c, acc, base, acc)) return false;
            }
        }
        R = std::move(acc);
        return true;
    }

    // ================= SEC 1 encoding =================
    Bytes encode(const Curve& c, const Point& P, bool compressed) {
        if (P.inf) return Bytes{0x00};
        Bytes x, y, out;
        if (!bn2bytes(G(P.x), c.len, x) || !bn2bytes(G(P.y), c.len, y)) return Bytes();
        if (compressed) {
            out.push_back(BN_is_odd(G(P.y)) ? 0x03 : 0x02);
            out.insert(out.end(), x.begin(), x.end());
        } else {
            out.push_back(0x04);
            out.insert(out.end(), x.begin(), x.end());
            out.insert(out.end(), y.begin(), y.end());
        }
        return out;
    }

    int decode(const Curve& c, const string& hex, Point& out, string& why) {
        Bytes b;
        if (!fromHex(hex, b, 1024)) { why = "invalid hex string"; return ST_USAGE; }
        if (b.empty()) { why = "empty encoding"; return ST_FORMAT; }
        const size_t L = c.len;
        const unsigned char pre = b[0];
        Point P;

        if (pre == 0x00) {
            if (b.size() != 1) { why = "identity must be the single byte 00"; return ST_FORMAT; }
            out = std::move(P);
            return ST_OK;
        }
        if (pre == 0x04) {
            if (b.size() != 1 + 2 * L) { why = "wrong length for uncompressed point"; return ST_FORMAT; }
            P.x = bytes2bn(Bytes(b.begin() + 1, b.begin() + 1 + L));
            P.y = bytes2bn(Bytes(b.begin() + 1 + L, b.end()));
            P.inf = false;
            if (!onCurve(c, P, &why)) return ST_FORMAT;
            out = std::move(P);
            return ST_OK;
        }
        if (pre == 0x02 || pre == 0x03) {
            if (b.size() != 1 + L) { why = "wrong length for compressed point"; return ST_FORMAT; }
            Bn x = bytes2bn(Bytes(b.begin() + 1, b.end()));
            if (BN_cmp(G(x), G(c.p)) >= 0) { why = "coordinate out of range (>= p)"; return ST_FORMAT; }
            Bn r = newBn();
            if (!rhsOf(c, G(x), r)) { why = "internal error"; return ST_FORMAT; }
            Bn y(BN_mod_sqrt(nullptr, G(r), G(c.p), G(c.ctx)), BN_clear_free);
            if (!y) {
                ERR_clear_error();
                why = "not on curve (x has no matching y)";
                return ST_FORMAT;
            }
            const bool wantOdd = (pre == 0x03);
            if ((BN_is_odd(G(y)) != 0) != wantOdd) {
                if (BN_is_zero(G(y))) { why = "invalid compressed point (y = 0, odd requested)"; return ST_FORMAT; }
                if (!BN_sub(G(y), G(c.p), G(y))) { why = "internal error"; return ST_FORMAT; }
            }
            P.x = std::move(x);
            P.y = std::move(y);
            P.inf = false;
            out = std::move(P);
            return ST_OK;
        }
        why = "unknown prefix (expected 00, 02, 03 or 04)";
        return ST_FORMAT;
    }

    // ================= OpenSSL bridge =================
    bool toOpenssl(const EC_GROUP* g, BN_CTX* ctx, const Point& P, Pt& out) {
        Pt p = newPt(g);
        if (!p) return false;
        if (P.inf) {
            if (!EC_POINT_set_to_infinity(g, G(p))) { ERR_clear_error(); return false; }
        } else if (!EC_POINT_set_affine_coordinates(g, G(p), G(P.x), G(P.y), ctx)) {   // checks on-curve
            ERR_clear_error();
            return false;
        }
        out = std::move(p);
        return true;
    }

    bool fromOpenssl(const EC_GROUP* g, BN_CTX* ctx, const EC_POINT* p, Point& out) {
        if (EC_POINT_is_at_infinity(g, p)) { out.inf = true; return true; }
        if (!EC_POINT_get_affine_coordinates(g, p, G(out.x), G(out.y), ctx)) { ERR_clear_error(); return false; }
        out.inf = false;
        return true;
    }

    bool mulOpenssl(const Curve& c, const BIGNUM* k, const Point& P, Point& R) {
        if (!c.grp) return false;
        Pt p = newPt(G(c.grp)), r = newPt(G(c.grp));
        if (!p || !r || !toOpenssl(G(c.grp), G(c.ctx), P, p)) return false;
        if (!EC_POINT_mul(G(c.grp), G(r), nullptr, G(p), k, G(c.ctx))) { ERR_clear_error(); return false; }
        return fromOpenssl(G(c.grp), G(c.ctx), G(r), R);
    }

    // ================= CLI commands =================
    static int decodeOrErr(const Curve& c, const string& hex, Point& P, const char* what) {
        string why;
        int rc = decode(c, hex, P, why);
        if (rc != ST_OK) cerr << "ERROR: " << what << ": " << why << "\n";
        return rc;
    }

    static void printPoint(const Curve& c, const Point& P) {
        cout << toHex(encode(c, P, false)) << "\n";
    }

    int cmdAdd(const string& curve, const string& ph, const string& qh) {
        Curve c;
        if (!loadCurve(curve, c)) return ST_USAGE;
        Point P, Q, R;
        int rc = decodeOrErr(c, ph, P, "P");
        if (rc != ST_OK) return rc;
        rc = decodeOrErr(c, qh, Q, "Q");
        if (rc != ST_OK) return rc;
        if (!add(c, P, Q, R)) return ST_INTERNAL;
        printPoint(c, R);
        return ST_OK;
    }

    int cmdDbl(const string& curve, const string& ph) {
        Curve c;
        if (!loadCurve(curve, c)) return ST_USAGE;
        Point P, R;
        int rc = decodeOrErr(c, ph, P, "P");
        if (rc != ST_OK) return rc;
        if (!dbl(c, P, R)) return ST_INTERNAL;
        printPoint(c, R);
        return ST_OK;
    }

    int cmdMul(const string& curve, const string& ks, const string& ph, bool check) {
        Curve c;
        if (!loadCurve(curve, c)) return ST_USAGE;
        Bn k = newBn();
        if (!parseStr2Dec(ks, k)) return ST_USAGE;
        Point P, R;
        if (ph.empty()) {
            if (!generator(c, P)) return ST_INTERNAL;
        } else {
            int rc = decodeOrErr(c, ph, P, "P");
            if (rc != ST_OK) return rc;
        }
        if (!mul(c, G(k), P, R)) return ST_INTERNAL;
        printPoint(c, R);
        if (check) {
            Point O;
            if (!mulOpenssl(c, G(k), P, O)) return ST_INTERNAL;
            bool same = equal(R, O);
            cout << (same ? "MATCH" : "MISMATCH") << "\n";
            return same ? ST_OK : ST_CRYPTO;
        }
        return ST_OK;
    }

    int cmdValidate(const string& curve, const string& hex) {
        Curve c;
        if (!loadCurve(curve, c)) return ST_USAGE;
        Point P;
        string why;
        int rc = decode(c, hex, P, why);
        if (rc == ST_USAGE) { cerr << "ERROR: " << why << "\n"; return rc; }
        if (rc != ST_OK) { cout << "INVALID: " << why << "\n"; return rc; }
        if (P.inf) { cout << "INVALID: point at infinity\n"; return ST_FORMAT; }   // G10
        cout << "VALID\n";
        return ST_OK;
    }

    int cmdEncode(const string& curve, const string& hex, const string& form) {
        if (form != "compressed" && form != "uncompressed") {
            cerr << "ERROR: --form must be compressed|uncompressed\n";
            return ST_USAGE;
        }
        Curve c;
        if (!loadCurve(curve, c)) return ST_USAGE;
        Point P;
        int rc = decodeOrErr(c, hex, P, "point");
        if (rc != ST_OK) return rc;
        cout << toHex(encode(c, P, form == "compressed")) << "\n";
        return ST_OK;
    }

    // ---------- A-F6: invalid-curve demo ----------
    int cmdInvalidCurveDemo() {
        Curve c;
        if (!loadCurve("P-256", c)) return ST_INTERNAL;

        // E': y^2 = x^3 + ax + (b + 1) over the same field
        Curve e1;
        e1.name = "P-256 with b+1";
        e1.len = c.len;
        if (!BN_copy(G(e1.p), G(c.p)) || !BN_copy(G(e1.a), G(c.a)) || !BN_copy(G(e1.b), G(c.b)) ||
            !BN_add_word(G(e1.b), 1))
            return ST_INTERNAL;

        // a point P' on E': random x until x^3 + ax + b' is a square
        Point P1;
        for (int tries = 0; tries < 200; ++tries) {
            Bn x = newBn(), r = newBn();
            if (!randBn(G(c.p), x) || !rhsOf(e1, G(x), r)) return ST_INTERNAL;
            Bn y(BN_mod_sqrt(nullptr, G(r), G(e1.p), G(e1.ctx)), BN_clear_free);
            if (!y) { ERR_clear_error(); continue; }
            P1.x = std::move(x);
            P1.y = std::move(y);
            P1.inf = false;
            break;
        }
        if (P1.inf) return ST_INTERNAL;

        cout << "Attacker point P' on E': y^2 = x^3 + ax + (b+1)\n"
            << "  P' = " << toHex(encode(e1, P1, false)) << "\n";

        bool all = true;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            all = all && ok;
        };
        string why;
        Bn res = newBn(), one = newBn();
        BN_one(G(one));

        check("P' is on E'", onCurve(e1, P1));
        check("P' is NOT on P-256 (" + (onCurve(c, P1, &why) ? string("?") : why) + ")", !onCurve(c, P1));
        check("y^2 - x^3 - ax - b = 1 on P-256 equation", residue(c, P1, res) && BN_cmp(G(res), G(one)) == 0);

        // hand-written multiplication WITHOUT validation computes on E'
        Bn k = newBn();
        if (!randBn(G(c.n), k)) return ST_INTERNAL;
        Point Q;
        Stats st;
        bool mulOk = mul(e1, G(k), P1, Q, &st);
        cout << "  k  = " << parseHex(G(k)) << "\n"
            << "  kP' = " << toHex(encode(e1, Q, false)) << "  (" << st.dbl << " doublings, " << st.add
            << " additions)\n";
        check("unvalidated k*P' computed", mulOk);
        check("k*P' lies on E' (same constant b' as P')", mulOk && onCurve(e1, Q));
        check("k*P' is NOT on P-256: residue is again 1",
            mulOk && !onCurve(c, Q) && residue(c, Q, res) && BN_cmp(G(res), G(one)) == 0);

        // cross-check against OpenSSL on the attacker's curve
        Grp g1(EC_GROUP_new_curve_GFp(G(e1.p), G(e1.a), G(e1.b), G(e1.ctx)), EC_GROUP_free);
        if (!g1) { ERR_clear_error(); check("OpenSSL builds E' (EC_GROUP_new_curve_GFp)", false); }
        else {
            Pt o1 = newPt(G(g1)), o2 = newPt(G(g1)), o3 = newPt(G(g1));
            Point h2, h3, f2, f3;
            bool ok = toOpenssl(G(g1), G(e1.ctx), P1, o1) && dbl(e1, P1, h2) && add(e1, h2, P1, h3) &&
                    EC_POINT_dbl(G(g1), G(o2), G(o1), G(e1.ctx)) &&
                    EC_POINT_add(G(g1), G(o3), G(o2), G(o1), G(e1.ctx)) &&
                    fromOpenssl(G(g1), G(e1.ctx), G(o2), f2) && fromOpenssl(G(g1), G(e1.ctx), G(o3), f3);
            ERR_clear_error();
            check("hand-written 2P' and 3P' on E' equal OpenSSL (EC_POINT_dbl/add on E')",
                ok && equal(h2, f2) && equal(h3, f3));

            Pt ok1 = newPt(G(g1)), okq = newPt(G(g1));
            check("OpenSSL accepts P' and k*P' as points of E'",
                mulOk && toOpenssl(G(g1), G(e1.ctx), P1, ok1) && toOpenssl(G(g1), G(e1.ctx), Q, okq));

            // scalar multiplication on a group without order/generator may be refused by OpenSSL
            Pt rm = newPt(G(g1));
            Point fm;
            if (toOpenssl(G(g1), G(e1.ctx), P1, ok1) && EC_POINT_mul(G(g1), G(rm), nullptr, G(ok1), G(k), G(e1.ctx)) &&
                fromOpenssl(G(g1), G(e1.ctx), G(rm), fm))
                check("hand-written k*P' equals EC_POINT_mul on E'", mulOk && equal(Q, fm));
            else {
                ERR_clear_error();
                cout << "[SKIP] OpenSSL refuses EC_POINT_mul on E' (group without order)\n";
            }
        }

        // the defences: validation rejects P'
        Pt refused = newPt(G(c.grp));
        check("OpenSSL P-256 group refuses P' (EC_POINT_set_affine_coordinates)",
            !toOpenssl(G(c.grp), G(c.ctx), P1, refused));
        Bytes enc = encode(e1, P1, false);
        Point tmp;
        string reason;
        check("ec-validate rejects P' (" + (decode(c, toHex(enc), tmp, reason) == ST_FORMAT ? reason : string("accepted")) + ")",
            decode(c, toHex(enc), tmp, reason) == ST_FORMAT);
        Pt oct = newPt(G(c.grp));
        check("EC_POINT_oct2point rejects P'", !pointFromBytes(G(c.grp), enc, oct));

        cout << (all ? "\nInvalid-curve demo: all checks PASS\n" : "\nInvalid-curve demo: some check FAILED\n");
        return all ? ST_OK : ST_CRYPTO;
    }

    // ---------- A-T1..A-T9 ----------
    int runSelfTest() {
        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        for (const char* nm : {"P-256", "P-384", "secp256k1"}) {
            Curve c;
            if (!loadCurve(nm, c)) { fail++; continue; }
            const string t = string(" [") + nm + "]";
            Point g, O, R, R2, ng;
            generator(c, g);

            // A-T1: 2G = G + G (and the known value on P-256)
            bool ok = dbl(c, g, R) && add(c, g, g, R2) && equal(R, R2);
            if (string(nm) == "P-256")
                ok = ok && toHex(encode(c, R, false)) ==
                            "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
                            "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
            check("A-T1 2G = G+G" + t, ok);

            // A-T2: (n-1)G = -G
            Bn k = newBn(), one = newBn();
            BN_one(G(one));
            BN_sub(G(k), G(c.n), G(one));
            neg(c, g, ng);
            check("A-T2 (n-1)G = -G" + t, mul(c, G(k), g, R, nullptr) && equal(R, ng) &&
                                            BN_cmp(G(R.x), G(c.gx)) == 0);

            // A-T3: G + (-G) = O; G + O = G
            check("A-T3 G + (-G) = O" + t, add(c, g, ng, R) && R.inf);
            check("A-T3 G + O = G" + t, add(c, g, O, R) && equal(R, g));

            // A-T4: 20 random k against EC_POINT_mul
            bool all = true;
            for (int i = 0; i < 20 && all; ++i) {
                Point H, F;
                Bn r = newBn();
                all = randBn(G(c.n), r) && mul(c, G(r), g, H, nullptr) && mulOpenssl(c, G(r), g, F) && equal(H, F);
            }
            check("A-T4 20 random k match OpenSSL" + t, all);

            // A-T5: nG = O, (n+1)G = G
            BN_copy(G(k), G(c.n));
            bool n0 = mul(c, G(k), g, R, nullptr) && R.inf;
            BN_add_word(G(k), 1);
            bool n1 = mul(c, G(k), g, R, nullptr) && equal(R, g);
            check("A-T5 nG = O and (n+1)G = G" + t, n0 && n1);

            // A-T6: last byte changed -> not on curve
            string hex = toHex(encode(c, g, false));
            string bad = hex;
            bad.back() = (bad.back() == '0') ? '1' : '0';
            string why;
            Point tmp;
            check("A-T6 flipped last byte rejected (not on curve)" + t,
                decode(c, bad, tmp, why) == ST_FORMAT && why == "not on curve");

            // A-T7: compressed <-> uncompressed
            bool enc = true;
            Point M = g.clone();
            for (int i = 0; i < 6 && enc; ++i) {
                Bytes comp = encode(c, M, true), unc = encode(c, M, false);
                Point D;
                enc = (comp[0] == (BN_is_odd(G(M.y)) ? 0x03 : 0x02)) && decode(c, toHex(comp), D, why) == ST_OK &&
                    equal(D, M) && encode(c, D, false) == unc && add(c, M, g, M);
            }
            check("A-T7 compressed/uncompressed round trip, prefix matches parity" + t, enc);

            // A-T8: wrong length, prefix 05, x >= p
            Bytes px;
            bn2bytes(G(c.p), c.len, px);
            string xp = "04" + toHex(px) + hex.substr(2 + 2 * c.len);
            check("A-T8 wrong length / prefix 05 / x >= p rejected" + t,
                decode(c, hex.substr(0, hex.size() - 2), tmp, why) != ST_OK &&
                    decode(c, "05" + hex.substr(2), tmp, why) != ST_OK && decode(c, xp, tmp, why) != ST_OK);
        }

        // A-T9
        cout << "\n--- A-T9: invalid-curve demo ---\n";
        check("A-T9 ec-invalid-curve-demo", cmdInvalidCurveDemo() == ST_OK);

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }

}  