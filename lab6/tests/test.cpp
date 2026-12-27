#include <catch2/catch_test_macros.hpp>

#include "sig.hpp"
#include "rsa.hpp"
#include "ecdsa.hpp"
#include "mldsa.hpp"

#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <algorithm>
#include <filesystem>
#include <memory>

using namespace std;

static const Bytes msg = {'L', 'a', 'b', '0', '6', 0, 0xff};
static const Bytes changed = cat({msg, Bytes{'0'}});

// Each Catch2 case owns its files, including when CTest runs in parallel.
struct WorkDir {
    filesystem::path previous = filesystem::current_path();
    filesystem::path dir;

    WorkDir() {
        Bytes id(12);
        REQUIRE(RAND_bytes(id.data(), 12) == 1);
        dir = filesystem::temp_directory_path() / ("lab6-" + tohex(id));
        REQUIRE(filesystem::create_directory(dir));
        filesystem::current_path(dir);
    }

    ~WorkDir() {
        error_code ec;
        filesystem::current_path(previous, ec);
        filesystem::remove_all(dir, ec);
    }
};

static void make_key(const char *alg) {
    REQUIRE(nt_keygen(alg, "sk.pem", "pk.pem") == 1);
    REQUIRE(nt_export("sk.pem", "key.txt") == 1);
}

static Bytes sign_ref(const char *scheme) {
    Bytes out(4627);
    size_t n = out.size();
    REQUIRE(nt_sign(scheme, "sk.pem", msg.data(), msg.size(), out.data(), &n) == 1);
    REQUIRE(n <= out.size());
    out.resize(n);
    return out;
}

static int verify_ref(const char *scheme, const Bytes &data, const Bytes &signature) {
    return nt_verify(scheme, "pk.pem", data.data(), data.size(), signature.data(), signature.size());
}

// ============================== Task A ==============================

TEST_CASE("A0 S1 - Big arithmetic and byte conversion") {
    Big n = Big(61) * Big(53);
    Big e(17), m(65), d = e.inv(Big(3120));
    REQUIRE(n == Big(3233));
    REQUIRE(d == Big(2753));
    Big s = m.powm(d, n);
    REQUIRE(s == Big(588));
    REQUIRE(s.powm(e, n) == m);
    REQUIRE(powm_sm(m, d, n) == s);
    REQUIRE(powm_sm(s, e, n) == m);
    REQUIRE(tohex(s.BN2Bytes(4)) == "0000024c");
    REQUIRE(Big::Bytes2BN(s.BN2Bytes(4)) == s);
}

TEST_CASE("A0 S2 and C1 - all multiples of G over F17") {
    Curve c{"toy", Big(17), Big(2), Big(2), Big(19), Point{Big(5), Big(1)}, 1};
    const int xy[][2] = {
        {5,1}, {6,3}, {10,6}, {3,1}, {9,16}, {16,13}, {0,6}, {13,7}, {7,6},
        {7,11}, {13,10}, {0,11}, {16,4}, {9,1}, {3,16}, {10,11}, {6,14}, {5,16}
    };
    Point sum = Point::O();
    for (int k = 1; k <= 18; ++k) {
        CAPTURE(k);
        Point p = c.mul(Big(k), c.G);
        sum = c.add(sum, c.G);
        REQUIRE_FALSE(p.inf);
        REQUIRE(c.on_curve(p));
        REQUIRE(p.x == Big(xy[k - 1][0]));
        REQUIRE(p.y == Big(xy[k - 1][1]));
        REQUIRE(p.x == sum.x);
        REQUIRE(p.y == sum.y);
    }
    REQUIRE(c.add(sum, c.G).inf);
    REQUIRE(c.mul(c.n, c.G).inf);
}

TEST_CASE("A0 S3 - DER integer sizes and round trips") {
    struct Example { unsigned long r, s; size_t length; };
    for (Example e : {Example{0x12, 0xabcd, 10}, {0x1234, 0xabcd, 11}, {0x1234, 0x800000, 12}}) {
        Bytes der = ecdsa::der_encode({Big(e.r), Big(e.s)});
        REQUIRE(der.size() == e.length);
        ecdsa::Sig decoded;
        REQUIRE(ecdsa::der_decode(der, decoded));
        REQUIRE(decoded.r == Big(e.r));
        REQUIRE(decoded.s == Big(e.s));
        der.push_back(0);
        REQUIRE_FALSE(ecdsa::der_decode(der, decoded));
    }
}

TEST_CASE("A0 S4 - SHA384 and SHAKE256 on abc") {
    Bytes abc = {'a', 'b', 'c'};
    REQUIRE(tohex(H("SHA384", abc)) ==
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7");
    REQUIRE(tohex(XOF("SHAKE256", abc, 64)) ==
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4");
}

TEST_CASE("A0 S5 - polynomial ring and matrix times vector") {
    Poly one, x, high;
    one.c[0] = 1;
    x.c[1] = 1;
    high.c[255] = 1;
    Poly a = one + x, b = one - x;
    REQUIRE((high * x).c == (one * -1).c);
    REQUIRE((a * b).c == (one - x * x).c);
    REQUIRE((a * x + x * x).c == (x + (x * x) * 2).c);
    REQUIRE((a * 2 + x).c == (one * 2 + x * 3).c);
    REQUIRE((a + x * -2).c == b.c);
}

struct Scheme {
    const char *alg;
    const char *name;
    size_t bytes; // DER lengths vary.
};

static const Scheme schemes[] = {
    {"RSA-3072", "RSA-PKCS1:SHA384", 384}, {"RSA-3072", "RSA-PSS:SHA384", 384},
    {"RSA-4096", "RSA-PSS:SHA384", 512}, {"EC-Wei25519", "ECDSA:SHA256", 0},
    {"EC-P384", "ECDSA:SHA384", 0}, {"ED448", "PURE", 114},
    {"ML-DSA-44", "PURE", 2420}, {"ML-DSA-65", "PURE", 3309}, {"ML-DSA-87", "PURE", 4627}
};

TEST_CASE("A3 A4 A6 - OpenSSL signatures and cached keys") {
    WorkDir dir;
    REQUIRE(nt_openssl_version() != nullptr);
    puts(nt_openssl_version());
    for (const auto &s : schemes) {
        CAPTURE(s.alg, s.name);
        make_key(s.alg);
        auto fields = load_params("key.txt");
        REQUIRE_FALSE(fields["type"].empty());
        Bytes signature = sign_ref(s.name);
        if (s.bytes) {
            REQUIRE(signature.size() == s.bytes);
        } else {
            REQUIRE(write_file("sig.der", signature));
            REQUIRE(sig::cmd_der("sig.der") == 0);
        }
        REQUIRE(verify_ref(s.name, msg, signature) == 1);
        REQUIRE(verify_ref(s.name, changed, signature) == 0);

        unique_ptr<void, decltype(&nt_key_free)> sk(nt_key_load("sk.pem", 1), nt_key_free);
        unique_ptr<void, decltype(&nt_key_free)> pk(nt_key_load("pk.pem", 0), nt_key_free);
        REQUIRE(sk.get() != nullptr);
        REQUIRE(pk.get() != nullptr);
        REQUIRE(nt_verify_k(s.name, pk.get(), msg.data(), msg.size(),
                            signature.data(), signature.size()) == 1);
        Bytes out(4627);
        size_t len = out.size();
        REQUIRE(nt_sign_k(s.name, sk.get(), msg.data(), msg.size(), out.data(), &len) == 1);
        out.resize(len);
        REQUIRE(verify_ref(s.name, msg, out) == 1);
    }
}

TEST_CASE("A5 A6 - file and cached key speeds") {
    WorkDir dir;
    for (const auto &s : schemes) {
        CAPTURE(s.alg, s.name);
        make_key(s.alg);
        REQUIRE(sig::bench(s.name, "sk.pem", "pk.pem") == 0);
    }
}

// ============================== Task B ==============================

TEST_CASE("A3 B1 B2 - RSA encoding and padding selection") {
    WorkDir dir;
    make_key("RSA-3072");
    auto k = rsadsa::load_key("key.txt");
    REQUIRE(k.n.bits() == 3072);
    REQUIRE(k.n == k.p * k.q);
    REQUIRE(k.e == Big(65537));
    Bytes first = sign_ref("RSA-PKCS1:SHA384");
    Bytes pss = sign_ref("RSA-PSS:SHA384");
    REQUIRE(first == sign_ref("RSA-PKCS1:SHA384"));
    REQUIRE(pss != sign_ref("RSA-PSS:SHA384"));
    REQUIRE(verify_ref("RSA-PKCS1:SHA384", msg, pss) == 0);
    REQUIRE(verify_ref("RSA-PSS:SHA384", msg, first) == 0);

    Bytes block = rsadsa::rsavp1(k, Big::Bytes2BN(first)).BN2Bytes(384);
    Bytes digest = cat({rsadsa::digest_info("SHA384"), H("SHA384", msg)});
    REQUIRE(block[0] == 0);
    REQUIRE(block[1] == 1);
    size_t end = block.size() - digest.size() - 1;
    REQUIRE(end >= 10);
    REQUIRE(count(block.begin() + 2, block.begin() + end, 0xff) == int(end - 2));
    REQUIRE(block[end] == 0);
    REQUIRE(Bytes(block.begin() + end + 1, block.end()) == digest);
    REQUIRE(block == rsadsa::emsa_pkcs1(msg, 384));
    Bytes encoded = rsadsa::rsavp1(k, Big::Bytes2BN(pss)).BN2Bytes(384);
    REQUIRE(encoded.back() == 0xbc);
    REQUIRE(rsadsa::pss_verify(msg, encoded, 3071));
    REQUIRE(write_file("rsa.sig", first));
    REQUIRE(sig::cmd_recover("pk.pem", "rsa.sig") == 0);
}

TEST_CASE("B3 - PKCS1 and PSS interoperability in both directions") {
    WorkDir dir;
    make_key("RSA-3072");
    auto k = rsadsa::load_key("key.txt");
    for (bool pss : {false, true}) {
        const char *scheme = pss ? "RSA-PSS:SHA384" : "RSA-PKCS1:SHA384";
        Bytes ref = sign_ref(scheme);
        REQUIRE(rsadsa::verify(k, msg, ref, pss));
        Bytes own = rsadsa::sign(k, msg, pss);
        REQUIRE(own.size() == 384);
        REQUIRE(verify_ref(scheme, msg, own) == 1);
        REQUIRE((own == ref) == !pss);
        REQUIRE_FALSE(rsadsa::verify(k, changed, own, pss));
    }
}

TEST_CASE("B3 - generated key export and CRT timing") {
    WorkDir dir;
    REQUIRE(rsadsa::selftest() == 0);
    auto k = rsadsa::keygen(3072);
    REQUIRE(k.n.bits() == 3072);
    Big a = k.p - Big(1), b = k.q - Big(1);
    REQUIRE(k.e * k.d % (a * b / Big::gcd(a, b)) == Big(1));
    REQUIRE(rsadsa::save_key("own.txt", k, true));
    REQUIRE(sig::import_rsa_public("own.txt", "pk.pem") == 1);
    for (bool pss : {false, true}) {
        Bytes own = rsadsa::sign(k, msg, pss);
        REQUIRE(verify_ref(pss ? "RSA-PSS:SHA384" : "RSA-PKCS1:SHA384", msg, own) == 1);
    }
}

TEST_CASE("B3 - PSS salt length 32 versus SHA384 digest length") {
    WorkDir dir;
    make_key("RSA-3072");
    auto k = rsadsa::load_key("key.txt");
    Bytes signature = rsadsa::sign(k, msg, true, 32);
    REQUIRE(signature.size() == 384);
    REQUIRE_FALSE(rsadsa::verify(k, msg, signature, true));
    REQUIRE(verify_ref("RSA-PSS:SHA384", msg, signature) == 0);

    unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pk(sig::load_key("pk.pem", false), EVP_PKEY_free);
    unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    REQUIRE(pk.get() != nullptr);
    REQUIRE(ctx.get() != nullptr);
    EVP_PKEY_CTX *pctx = nullptr;
    REQUIRE(EVP_DigestVerifyInit(ctx.get(), &pctx, EVP_sha384(), nullptr, pk.get()) == 1);
    REQUIRE(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0);
    REQUIRE(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, 32) > 0);
    REQUIRE(EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), msg.data(), msg.size()) == 1);
}

// ============================== Task C ==============================

TEST_CASE("C2 C5 - ECDSA self-test and RFC 6979 P-384 vector") {
    REQUIRE(ecdsa::selftest() == 0);
}

TEST_CASE("C3 - three X25519 public keys match Wei25519") {
    WorkDir dir;
    string previous;
    for (int i = 0; i < 3; ++i) {
        make_key("X25519");
        auto fields = load_params("key.txt");
        REQUIRE(fields["pub"].size() == 64);
        REQUIRE(fields["pub"] != previous);
        previous = fields["pub"];
        REQUIRE(ecdsa::wei25519_check("key.txt") == 0);
    }
}

TEST_CASE("C4 C5 - Wei25519 and P-384 interoperability and public point validation") {
    WorkDir dir;
    for (bool p384 : {false, true}) {
        const char *hash = p384 ? "SHA384" : "SHA256";
        const char *scheme = p384 ? "ECDSA:SHA384" : "ECDSA:SHA256";
        CAPTURE(scheme);
        make_key(p384 ? "EC-P384" : "EC-Wei25519");
        Curve c;
        Big d;
        Point pub;
        bool has_private;
        REQUIRE(ecdsa::load_key("key.txt", c, d, pub, has_private));
        REQUIRE(has_private);
        REQUIRE(c.on_curve(pub));
        REQUIRE(c.mul(c.n, pub).inf);
        REQUIRE(ecdsa::save_key("public.txt", c, nullptr, pub));

        Bytes ref = sign_ref(scheme);
        REQUIRE(ecdsa::verify_file(hash, "public.txt", msg, ref) == 1);
        REQUIRE(ecdsa::verify_file(hash, "public.txt", changed, ref) == 0);
        REQUIRE(ref != sign_ref(scheme));
        Bytes own = ecdsa::sign_file(hash, "key.txt", msg);
        REQUIRE_FALSE(own.empty());
        REQUIRE(own == ecdsa::sign_file(hash, "key.txt", msg));
        REQUIRE(verify_ref(scheme, msg, own) == 1);
        ecdsa::Sig sg;
        REQUIRE(ecdsa::der_decode(own, sg));
        Point invalid{Big(0), Big(0)};
        REQUIRE_FALSE(c.on_curve(invalid));
        REQUIRE_FALSE(ecdsa::verify(c, invalid, msg, sg, hash));
        REQUIRE_FALSE(ecdsa::verify(c, Point::O(), msg, sg, hash));
    }
}

TEST_CASE("C6 - certificate signature covers the exact TBSCertificate bytes") {
    WorkDir dir;
    make_key("EC-P384");
    REQUIRE(sig::cmd_mkcert("sk.pem", "cert.pem", "Lab06 CA") == 0);
    REQUIRE(sig::cmd_x509_split("cert.pem", "cert.pem", "tbs.der", "cert.sig", "issuer.txt") == 0);
    REQUIRE(load_params("issuer.txt").count("d") == 0);
    Bytes tbs = read_file("tbs.der");
    Bytes signature = read_file("cert.sig");
    REQUIRE_FALSE(tbs.empty());
    REQUIRE(ecdsa::verify_file("SHA384", "issuer.txt", tbs, signature) == 1);
    tbs.back() ^= 1;
    REQUIRE(ecdsa::verify_file("SHA384", "issuer.txt", tbs, signature) == 0);
}

// ============================== Task D ==============================

struct Level {
    int id;
    size_t pk, sk, signature;
};

static const Level levels[] = {
    {44, 1312, 2560, 2420}, {65, 1952, 4032, 3309}, {87, 2592, 4896, 4627}
};

TEST_CASE("D1 D5 - NTT products and ML-DSA self-tests with altered inputs") {
    // The core checks eight random products per level, z[0]+1 and a changed challenge.
    for (const auto &v : levels) {
        CAPTURE(v.id);
        REQUIRE(mldsa::selftest(v.id) == 0);
    }
}

TEST_CASE("D2 D4 D5 D6 - ML-DSA public and secret encodings and interoperability") {
    WorkDir dir;
    for (const auto &v : levels) {
        CAPTURE(v.id);
        string alg = "ML-DSA-" + to_string(v.id);
        make_key(alg.c_str());
        auto fields = load_params("key.txt");
        Bytes seed = hex2bytes(fields["seed"]);
        REQUIRE(seed.size() == 32);
        auto p = mldsa::params(v.id);
        mldsa::SecretKey sk;
        Bytes pk = mldsa::keygen(seed, p, sk);
        Bytes encoded = mldsa::sk_encode(sk, p);
        REQUIRE(pk.size() == v.pk);
        REQUIRE(encoded.size() == v.sk);
        // Avoid printing the expanded private key in Catch2 diagnostics.
        bool same_secret = encoded == hex2bytes(fields["priv"]);
        REQUIRE(same_secret);
        REQUIRE(pk == hex2bytes(fields["pub"]));
        Bytes ref = sign_ref("PURE");
        REQUIRE(ref.size() == v.signature);
        REQUIRE(mldsa::verify(pk, msg, {}, ref, p));
        Bytes own = mldsa::sign(seed, msg, {}, true, p);
        REQUIRE(own.size() == v.signature);
        REQUIRE(verify_ref("PURE", msg, own) == 1);
        REQUIRE_FALSE(mldsa::verify(pk, changed, {}, own, p));
    }
}

TEST_CASE("A6 D5 - ML-DSA binds the NT219_Lab_06 context") {
    WorkDir dir;
    make_key("ML-DSA-65");
    auto fields = load_params("key.txt");
    Bytes seed = hex2bytes(fields["seed"]);
    REQUIRE(seed.size() == 32);
    Bytes ctx = {'N','T','2','1','9','_','L','a','b','_','0','6'};
    Bytes out(3309);
    size_t n = out.size();
    REQUIRE(nt_mldsa_sign(65, seed.data(), msg.data(), msg.size(), ctx.data(), ctx.size(),
                          1, out.data(), &n) == 1);
    REQUIRE(n == out.size());
    unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pub(sig::load_key("pk.pem", false), EVP_PKEY_free);
    REQUIRE(pub.get() != nullptr);
    for (const char *context : {"NT219_Lab_06", "", "other"}) {
        int expected = string(context) == "NT219_Lab_06" ? 1 : 0;
        REQUIRE(sig::verify_key("PURE", pub.get(), msg.data(), msg.size(), out.data(), n, context) == expected);
    }
    REQUIRE(verify_ref("PURE", msg, out) == 0);
    unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> sk(sig::load_key("sk.pem", true), EVP_PKEY_free);
    REQUIRE(sk.get() != nullptr);
    REQUIRE(sig::sign_key("PURE", sk.get(), msg.data(), msg.size(), out.data(), &n, "NT219_Lab_06") == 1);
    REQUIRE(sig::verify_key("PURE", pub.get(), msg.data(), msg.size(), out.data(), n, "NT219_Lab_06") == 1);
    REQUIRE(nt_verify_k("PURE", pub.get(), msg.data(), msg.size(), out.data(), n) == 0);
    Bytes pk = hex2bytes(fields["pub"]);
    REQUIRE(mldsa::verify(pk, msg, ctx, out, mldsa::params(65)));
    REQUIRE_FALSE(mldsa::verify(pk, msg, {}, out, mldsa::params(65)));
}

TEST_CASE("D3 D5 - distribution of tries for 1000 verified ML-DSA-65 signatures") {
    REQUIRE(mldsa::histogram() == 0);
}

// ============================== Task E: defensive checks ==============================

TEST_CASE("E1 - RFC 6979 reproduces a signature only for the same input") {
    Curve c = ecdsa::p384();
    Big d = Big::random_below(c.n - Big(1)) + Big(1);
    Point pub = c.mul(d, c.G);
    auto first = ecdsa::sign(c, d, msg, "SHA384");
    auto second = ecdsa::sign(c, d, changed, "SHA384");
    REQUIRE(ecdsa::verify(c, pub, msg, first, "SHA384"));
    REQUIRE(ecdsa::verify(c, pub, changed, second, "SHA384"));
    REQUIRE_FALSE(ecdsa::verify(c, pub, changed, first, "SHA384"));
    REQUIRE(first.r != second.r);
    REQUIRE(ecdsa::der_encode(first) == ecdsa::der_encode(ecdsa::sign(c, d, msg, "SHA384")));
}

TEST_CASE("E2 - CRT result matches direct signing and public verification") {
    WorkDir dir;
    make_key("RSA-3072");
    auto k = rsadsa::load_key("key.txt");
    REQUIRE(k.n.bits() == 3072);
    Big m = Big::Bytes2BN(rsadsa::emsa_pkcs1(msg, rsadsa::k_len(k)));
    Big s = rsadsa::rsasp1(k, m);
    REQUIRE(s == m.powm(k.d, k.n));
    REQUIRE(rsadsa::rsavp1(k, s) == m);
    Bytes signature = s.BN2Bytes(rsadsa::k_len(k));
    REQUIRE(verify_ref("RSA-PKCS1:SHA384", msg, signature) == 1);
    signature.back() ^= 1;
    REQUIRE_FALSE(rsadsa::verify(k, msg, signature, false));
    REQUIRE(verify_ref("RSA-PKCS1:SHA384", msg, signature) == 0);
}

TEST_CASE("E3 - strict PKCS1 verification rejects noncanonical lengths and wrong data") {
    WorkDir dir;
    make_key("RSA-3072");
    auto k = rsadsa::load_key("key.txt");
    Bytes s = sign_ref("RSA-PKCS1:SHA384");
    REQUIRE(rsadsa::verify(k, msg, s, false));
    REQUIRE_FALSE(rsadsa::verify(k, changed, s, false));
    s.push_back(0);
    REQUIRE_FALSE(rsadsa::verify(k, msg, s, false));
    REQUIRE(verify_ref("RSA-PKCS1:SHA384", msg, s) == 0);
    s.resize(383);
    REQUIRE_FALSE(rsadsa::verify(k, msg, s, false));
}

TEST_CASE("E4 - published ML-DSA responses satisfy the norm bound") {
    for (const auto &v : levels) {
        CAPTURE(v.id);
        auto p = mldsa::params(v.id);
        Bytes seed(32);
        REQUIRE(RAND_bytes(seed.data(), 32) == 1);
        mldsa::SecretKey sk;
        Bytes pk = mldsa::keygen(seed, p, sk);
        Bytes s = mldsa::sign(seed, msg, {}, false, p);
        REQUIRE(s.size() == v.signature);
        REQUIRE(mldsa::verify(pk, msg, {}, s, p));
        int width = 32 * mldsa::bitlen(2 * p.g1 - 1);
        auto start = s.begin() + p.lam / 4;
        mldsa::Vec z;
        for (int i = 0; i < p.l; ++i) {
            Bytes block(start, start + width);
            z.push_back(mldsa::bit_unpack(block, p.g1 - 1, p.g1));
            start += width;
        }
        REQUIRE(mldsa::inf_norm(z) < p.g1 - p.beta);
    }
}
