// numdemo.cpp -- NT2205 Lab 06, Task A0: the numerical classes of nt_num.h, with numbers you can check by hand.
// Build: -DNT_BUILD_EXE (a program only; nothing to export)

#include "nt_num.h"
#include <openssl/ec.h>

int main() {
    // ---- S1. Big: arithmetic in Z_n (textbook RSA, p = 61, q = 53)
    std::puts("== S1 Big (BIGNUM inside): Z_n");
    Big p(61), q(53), e(17), m(65);
    Big n = p * q, phi = (p - Big(1)) * (q - Big(1));
    Big d = e.inv(phi); // d = e^-1 mod phi
    Big s = m.powm(d, n); // signature s = m^d mod n
    std::printf("n = %s, d = %s, s = m^d mod n = %s, s^e mod n = %s\n",
                n.str().c_str(), d.str().c_str(), s.str().c_str(), s.powm(e, n).str().c_str());
    Bytes enc = s.to_bytes(4); // I2OSP: integer -> 4 bytes, big-endian
    std::printf("I2OSP(s, 4) = %s, OS2IP back = %s\n", tohex(enc).c_str(), Big::from_bytes(enc).str().c_str());

    // ---- S2. Curve and Point: the group E(F_17), y^2 = x^3 + 2x + 2, G = (5, 1) of order 19
    std::puts("== S2 Curve, Point (built from Big): E(F_p)");
    Curve C{"toy", Big(17), Big(2), Big(2), Big(19), Point{Big(5), Big(1)}, 1};
    for (int k = 1; k <= 6; k++) {
        Point R = C.mul(Big(k), C.G);
        std::printf("%dG = (%s, %s)%s", k, R.x.str().c_str(), R.y.str().c_str(), k % 3 ? " " : "\n");
    }
    std::printf("on curve: %d, 19G = O: %d\n", C.on_curve(C.mul(Big(7), C.G)), C.mul(Big(19), C.G).inf);

    // the same computation with OpenSSL's own group classes, as a reference
    EC_GROUP *g = EC_GROUP_new_curve_GFp(C.p.b, C.a.b, C.b.b, bn_ctx());
    EC_POINT *G = EC_POINT_new(g), *R = EC_POINT_new(g);
    EC_POINT_set_affine_coordinates(g, G, C.G.x.b, C.G.y.b, bn_ctx());
    EC_POINT_mul(g, R, nullptr, G, Big(6).b, bn_ctx());
    Big x, y; EC_POINT_get_affine_coordinates(g, R, x.b, y.b, bn_ctx());
    std::printf("OpenSSL EC_POINT_mul: 6G = (%s, %s)\n", x.str().c_str(), y.str().c_str());
    EC_POINT_free(G); EC_POINT_free(R); EC_GROUP_free(g);

    // ---- S3. ECDSA_SIG: (r, s) <-> DER SEQUENCE { INTEGER r, INTEGER s }
    std::puts("== S3 ECDSA_SIG: DER encoding");
    ECDSA_SIG *sig = ECDSA_SIG_new();
    ECDSA_SIG_set0(sig, BN_dup(Big(0x1234).b), BN_dup(Big(0xABCD).b));
    unsigned char *der = nullptr; int len = i2d_ECDSA_SIG(sig, &der);
    std::printf("DER = %s (%d bytes: 0xABCD needs a leading 00)\n", tohex(Bytes(der, der + len)).c_str(), len);
    OPENSSL_free(der); ECDSA_SIG_free(sig);

    // ---- S4. H and XOF: fixed-length hash and extendable output
    std::puts("== S4 H(), XOF() (EVP inside)");
    Bytes abc = {'a', 'b', 'c'};
    std::printf("SHA384(abc) = %.16s... (%zu bytes)\n", tohex(H("SHA384", abc)).c_str(), H("SHA384", abc).size());
    std::printf("SHAKE256(abc, 64) = %.16s... (%zu bytes)\n", tohex(XOF("SHAKE256", abc, 64)).c_str(), XOF("SHAKE256", abc, 64).size());

    // ---- S5. Poly: R_q = Z_q[X]/(X^256 + 1)
    std::puts("== S5 Poly: R_q");
    Poly X, X255, a, b;
    X.c[1] = 1; X255.c[255] = 1;
    a.c[0] = 1; a.c[1] = 1; // 1 + X
    b.c[0] = 1; b.c[1] = Q - 1; // 1 - X
    Poly w = X255 * X, v = a * b;
    std::printf("X^255 * X = %lld (= -1 mod q), (1+X)(1-X) = %lld + %lld X^2\n",
                (long long)w.c[0], (long long)v.c[0], (long long)v.c[2]);
    std::vector<Poly> u{a, X}, t{X, X}; // vectors in R_q^2
    Poly dot = u[0] * t[0] + u[1] * t[1]; // <u, t> = (1+X)X + X^2 = X + 2X^2
    std::printf("<u, t> = %lld X + %lld X^2\n", (long long)dot.c[1], (long long)dot.c[2]);

    return 0;
}
