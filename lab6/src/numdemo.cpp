#include "shared.hpp"
#include <openssl/ec.h>

using namespace std;

static bool check_der(unsigned long r, unsigned long s, int expected) {
    ECDSA_SIG *sig = ECDSA_SIG_new();
    if (!sig) return false;
    ECDSA_SIG_set0(sig, BN_dup(Big(r).b), BN_dup(Big(s).b));
    unsigned char *der = nullptr;
    int len = i2d_ECDSA_SIG(sig, &der);
    if (len > 0) printf("DER = %s (%d bytes)\n", tohex(Bytes(der, der + len)).c_str(), len);
    OPENSSL_free(der);
    ECDSA_SIG_free(sig);
    return len == expected;
}

int main() {
    // ---- S1. Big: arithmetic in Z_n (textbook RSA, p = 61, q = 53)
    puts("== S1 Big (BIGNUM inside): Z_n");
    Big p(61), q(53), e(17), m(65);
    Big n = p * q, phi = (p - Big(1)) * (q - Big(1));
    Big d = e.inv(phi); // d = e^-1 mod phi
    Big s = m.powm(d, n); // signature s = m^d mod n
    printf("n = %s, d = %s, s = m^d mod n = %s, s^e mod n = %s\n",
                n.BN2Hex().c_str(), d.BN2Hex().c_str(), s.BN2Hex().c_str(), s.powm(e, n).BN2Hex().c_str());
    if (powm_sm(m, d, n) != s || powm_sm(s, e, n) != m || s.powm(e, n) != m) return 1;
    puts("powm_sm == powm: OK");
    Bytes enc = s.BN2Bytes(4); // I2OSP: integer -> 4 bytes, big-endian
    printf("I2OSP(s, 4) = %s, OS2IP back = %s\n", tohex(enc).c_str(), Big::Bytes2BN(enc).BN2Hex().c_str());

    // ---- S2. Curve and Point: the group E(F_17), y^2 = x^3 + 2x + 2, G = (5, 1) of order 19
    puts("== S2 Curve, Point (built from Big): E(F_p)");
    Curve C{"toy", Big(17), Big(2), Big(2), Big(19), Point{Big(5), Big(1)}, 1};
    for (int k = 1; k <= 18; k++) {
        Point R = C.mul(Big(k), C.G);
        if (R.inf || !C.on_curve(R)) return 1;
        if (k == 18 && (R.x != Big(5) || R.y != Big(16))) return 1;
        printf("%dG = (%s, %s)%s", k, R.x.BN2Dec().c_str(), R.y.BN2Dec().c_str(), k % 3 ? " " : "\n");
    }
    if (!C.mul(Big(19), C.G).inf) return 1;
    printf("on curve: %d, 19G = O: %d\n", C.on_curve(C.mul(Big(7), C.G)), C.mul(Big(19), C.G).inf);

    // the same computation with OpenSSL's own group classes, as a reference
    EC_GROUP *g = EC_GROUP_new_curve_GFp(C.p.b, C.a.b, C.b.b, bn_ctx());
    EC_POINT *G = EC_POINT_new(g), *R = EC_POINT_new(g);
    EC_POINT_set_affine_coordinates(g, G, C.G.x.b, C.G.y.b, bn_ctx());
    EC_POINT_mul(g, R, nullptr, G, Big(6).b, bn_ctx());
    Big x, y; EC_POINT_get_affine_coordinates(g, R, x.b, y.b, bn_ctx());
    printf("OpenSSL EC_POINT_mul: 6G = (%s, %s)\n", x.BN2Dec().c_str(), y.BN2Dec().c_str());
    EC_POINT_free(G); EC_POINT_free(R); EC_GROUP_free(g);
    Point six = C.mul(Big(6), C.G);
    if (six.x != x || six.y != y) return 1;

    // ---- S3. ECDSA_SIG: (r, s) <-> DER SEQUENCE { INTEGER r, INTEGER s }
    puts("== S3 ECDSA_SIG: DER encoding");
    if (!check_der(0x12, 0xABCD, 10) || !check_der(0x1234, 0xABCD, 11) ||
        !check_der(0x1234, 0x800000, 12)) return 1;

    // ---- S4. H and XOF: fixed-length hash and extendable output
    puts("== S4 H(), XOF() (EVP inside)");
    Bytes abc = {'a', 'b', 'c'};
    printf("SHA384(abc) = %.16s... (%zu bytes)\n", tohex(H("SHA384", abc)).c_str(), H("SHA384", abc).size());
    printf("SHAKE256(abc, 64) = %.16s... (%zu bytes)\n", tohex(XOF("SHAKE256", abc, 64)).c_str(), XOF("SHAKE256", abc, 64).size());

    // ---- S5. Poly: R_q = Z_q[X]/(X^256 + 1)
    puts("== S5 Poly: R_q");
    Poly X, X255, a, b;
    X.c[1] = 1; X255.c[255] = 1;
    a.c[0] = 1; a.c[1] = 1; // 1 + X
    b.c[0] = 1; b.c[1] = Q - 1; // 1 - X
    Poly w = X255 * X, v = a * b;
    printf("X^255 * X = %lld (= -1 mod q), (1+X)(1-X) = %lld + %lld X^2\n",
                (long long)w.c[0], (long long)v.c[0], (long long)v.c[2]);
    vector<Poly> u{a, X}, t{X, X}; // vectors in R_q^2
    Poly dot = u[0] * t[0] + u[1] * t[1]; // <u, t> = (1+X)X + X^2 = X + 2X^2
    printf("<u, t> = %lld X + %lld X^2\n", (long long)dot.c[1], (long long)dot.c[2]);

    // A = [[2, 1], [1, -2]], u = [1+X, X].
    Poly first = u[0] * 2 + u[1];
    Poly second = u[0] + u[1] * (-2);
    printf("A*u = [%lld + %lld X, %lld + %lld X]\n",
           (long long)first.c[0], (long long)first.c[1],
           (long long)second.c[0], (long long)second.c[1]);
    return first.c[0] == 2 && first.c[1] == 3 && second.c == b.c ? 0 : 1;
}
