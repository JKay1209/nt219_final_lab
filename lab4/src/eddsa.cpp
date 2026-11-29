#include "eddsa.hpp"
#include "ecdsa.hpp"
#include "rsa_sig.hpp"
#include "sigfile.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>

using namespace std;

namespace eddsa {

    namespace {
        bool isEdKey(EVP_PKEY* k) {
            return k && (EVP_PKEY_is_a(k, "ED25519") || EVP_PKEY_is_a(k, "ED448"));
        }
    }

    // ================= Secure (F-F1) =================
    // EdDSA is one-shot: NULL digest, no Update
    bool signEvp(EVP_PKEY* priv, const Bytes& msg, Bytes& sig) {
        sig.clear();
        if (!isEdKey(priv)) return false;
        MdCtx c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        size_t len = 0;
        bool ok = c && EVP_DigestSignInit(G(c), nullptr, nullptr, nullptr, priv) == 1 &&
                EVP_DigestSign(G(c), nullptr, &len, msg.data(), msg.size()) == 1;
        if (ok) {
            sig.resize(len);
            ok = EVP_DigestSign(G(c), sig.data(), &len, msg.data(), msg.size()) == 1;
            sig.resize(ok ? len : 0);
        }
        ERR_clear_error();
        return ok;
    }

    bool verifyEvp(EVP_PKEY* pub, const Bytes& msg, const Bytes& sig) {
        if (!isEdKey(pub)) return false;
        MdCtx c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        bool ok = c && EVP_DigestVerifyInit(G(c), nullptr, nullptr, nullptr, pub) == 1 &&
                EVP_DigestVerify(G(c), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
        ERR_clear_error();
        return ok;
    }

    // ================= Educational Ed25519 =================
    namespace {
        // -x^2 + y^2 = 1 + d x^2 y^2 over p = 2^255 - 19, base point B of prime order L
        struct Curve {
            Bn p = newBn(), d = newBn(), L = newBn(), bx = newBn(), by = newBn();
            Ctx ctx = newCtx();
            bool ok = false;
        };

        struct Point {                       // affine; identity is (0, 1)
            Bn x = newBn(), y = newBn();
        };

        Bytes reversed(const Bytes& b) { return Bytes(b.rbegin(), b.rend()); }

        // little-endian bytes -> BIGNUM
        Bn le2bn(const Bytes& le) {
            Bytes be = reversed(le);
            Wipe w{be};
            return bytes2bn(be);
        }

        // BIGNUM -> 32 little-endian bytes
        bool bn2le32(const BIGNUM* x, Bytes& le) {
            le.assign(32, 0);
            return BN_bn2lebinpad(x, le.data(), 32) == 32;
        }

        // x^2 = (y^2 - 1) / (d y^2 + 1); picks the root with the requested parity (RFC 8032 5.1.3)
        bool recoverX(Curve& c, const BIGNUM* y, int sign, BIGNUM* x) {
            BN_CTX* ctx = G(c.ctx);
            Bn y2 = newBn(), u = newBn(), v = newBn(), w = newBn(), chk = newBn();
            if (!BN_mod_sqr(G(y2), y, G(c.p), ctx) ||
                !BN_mod_sub(G(u), G(y2), BN_value_one(), G(c.p), ctx) ||
                !BN_mod_mul(G(v), G(c.d), G(y2), G(c.p), ctx) ||
                !BN_mod_add(G(v), G(v), BN_value_one(), G(c.p), ctx) ||
                !BN_mod_inverse(G(v), G(v), G(c.p), ctx) ||
                !BN_mod_mul(G(w), G(u), G(v), G(c.p), ctx)) {
                ERR_clear_error();
                return false;
            }
            if (BN_is_zero(G(w))) {
                BN_zero(x);
                return sign == 0;                                  // "-0" is not a valid encoding
            }
            if (!BN_mod_sqrt(x, G(w), G(c.p), ctx) ||              // NULL: w is not a square
                !BN_mod_sqr(G(chk), x, G(c.p), ctx) || BN_cmp(G(chk), G(w)) != 0) {
                ERR_clear_error();
                return false;
            }
            if (BN_is_odd(x) != sign && !BN_sub(x, G(c.p), x)) return false;
            return true;
        }

        Curve makeCurve() {
            Curve c;
            BN_CTX* ctx = G(c.ctx);
            Bn t = newBn(), c121665 = newBn(), c121666 = newBn(), c5 = newBn(), add = newBn();
            BIGNUM* raw = G(c.L);
            // L = 2^252 + 27742317777372353535851937790883648493
            bool ok = BN_set_bit(G(c.p), 255) && BN_sub_word(G(c.p), 19) &&
                    BN_dec2bn(&raw, "27742317777372353535851937790883648493") > 0 &&
                    BN_set_bit(G(add), 252) && BN_add(G(c.L), G(c.L), G(add)) &&
                    // d = -121665 / 121666
                    BN_set_word(G(c121665), 121665) && BN_set_word(G(c121666), 121666) &&
                    BN_mod_inverse(G(t), G(c121666), G(c.p), ctx) &&
                    BN_mod_mul(G(t), G(t), G(c121665), G(c.p), ctx) && BN_sub(G(c.d), G(c.p), G(t)) &&
                    // B: y = 4/5, x even
                    BN_set_word(G(c5), 5) && BN_mod_inverse(G(t), G(c5), G(c.p), ctx) &&
                    BN_mod_lshift(G(c.by), G(t), 2, G(c.p), ctx);
            c.ok = ok && recoverX(c, G(c.by), 0, G(c.bx));
            ERR_clear_error();
            return c;
        }

        bool setIdentity(Point& P) {
            BN_zero(G(P.x));
            return BN_one(G(P.y)) == 1;
        }

        // Complete addition law (also doubling and the identity); R may alias P or Q
        //   x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2),  y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2)
        bool add(Curve& c, const Point& P, const Point& Q, Point& R) {
            BN_CTX* ctx = G(c.ctx);
            const BIGNUM* p = G(c.p);
            Bn x1y2 = newBn(), x2y1 = newBn(), y1y2 = newBn(), x1x2 = newBn(), k = newBn();
            Bn nx = newBn(), ny = newBn(), dx = newBn(), dy = newBn();
            return BN_mod_mul(G(x1y2), G(P.x), G(Q.y), p, ctx) && BN_mod_mul(G(x2y1), G(Q.x), G(P.y), p, ctx) &&
                BN_mod_mul(G(y1y2), G(P.y), G(Q.y), p, ctx) && BN_mod_mul(G(x1x2), G(P.x), G(Q.x), p, ctx) &&
                BN_mod_mul(G(k), G(x1x2), G(y1y2), p, ctx) && BN_mod_mul(G(k), G(k), G(c.d), p, ctx) &&
                BN_mod_add(G(nx), G(x1y2), G(x2y1), p, ctx) && BN_mod_add(G(ny), G(y1y2), G(x1x2), p, ctx) &&
                BN_mod_add(G(dx), BN_value_one(), G(k), p, ctx) && BN_mod_sub(G(dy), BN_value_one(), G(k), p, ctx) &&
                BN_mod_inverse(G(dx), G(dx), p, ctx) && BN_mod_inverse(G(dy), G(dy), p, ctx) &&
                BN_mod_mul(G(R.x), G(nx), G(dx), p, ctx) && BN_mod_mul(G(R.y), G(ny), G(dy), p, ctx);
        }

        // left-to-right double-and-add
        bool mul(Curve& c, const BIGNUM* k, const Point& P, Point& R) {
            Point acc;
            if (!setIdentity(acc)) return false;
            for (int i = BN_num_bits(k) - 1; i >= 0; --i) {
                if (!add(c, acc, acc, acc)) return false;
                if (BN_is_bit_set(k, i) && !add(c, acc, P, acc)) return false;
            }
            return BN_copy(G(R.x), G(acc.x)) && BN_copy(G(R.y), G(acc.y));
        }

        bool basePoint(const Curve& c, Point& B) {
            return BN_copy(G(B.x), G(c.bx)) && BN_copy(G(B.y), G(c.by));
        }

        // 32 bytes: y little-endian, top bit = parity of x
        bool encode(const Point& P, Bytes& out) {
            if (!bn2le32(G(P.y), out)) return false;
            if (BN_is_odd(G(P.x))) out[31] |= 0x80;
            return true;
        }

        bool decode(Curve& c, const Bytes& in, Point& P) {
            if (in.size() != 32) return false;
            Bytes le = in;
            const int sign = le[31] >> 7;
            le[31] &= 0x7f;
            Bn y = le2bn(le);
            if (!y || BN_cmp(G(y), G(c.p)) >= 0) return false;      // non-canonical y >= p
            return BN_copy(G(P.y), G(y)) && recoverX(c, G(y), sign, G(P.x));
        }

        // SHA-512(a || b || m) interpreted little-endian, reduced mod L
        bool hashModL(Curve& c, const Bytes& a, const Bytes& b, const Bytes& m, BIGNUM* out) {
            Bytes in = a;
            Wipe wi{in};
            in.reserve(a.size() + b.size() + m.size());
            in.insert(in.end(), b.begin(), b.end());
            in.insert(in.end(), m.begin(), m.end());
            Bytes h = digest(EVP_sha512(), in);
            Wipe wh{h};
            if (h.size() != 64) return false;
            Bn x = le2bn(h);
            return x && BN_nnmod(out, G(x), G(c.L), G(c.ctx));
        }

        // h = SHA-512(seed); s = clamp(h[0..31]); prefix = h[32..63]
        bool expandSeed(const Bytes& seed, Bn& s, Bytes& prefix) {
            if (seed.size() != 32) return false;
            Bytes h = digest(EVP_sha512(), seed);
            Wipe wh{h};
            if (h.size() != 64) return false;
            Bytes low(h.begin(), h.begin() + 32);
            Wipe wl{low};
            low[0] &= 0xf8;
            low[31] &= 0x7f;
            low[31] |= 0x40;
            prefix.assign(h.begin() + 32, h.end());
            s = le2bn(low);
            return static_cast<bool>(s);
        }
    }

    namespace edu {
        bool publicKey(const Bytes& seed, Bytes& pub) {
            Curve c = makeCurve();
            Bn s = newBn();
            Bytes prefix;
            Wipe w{prefix};
            Point B, A;
            return c.ok && expandSeed(seed, s, prefix) && basePoint(c, B) && mul(c, G(s), B, A) && encode(A, pub);
        }

        bool sign(const Bytes& seed, const Bytes& msg, Bytes& sig) {
            sig.clear();
            Curve c = makeCurve();
            Bn s = newBn(), r = newBn(), k = newBn(), S = newBn();
            Bytes prefix, aEnc, rEnc, sEnc;
            Wipe w{prefix};
            Point B, A, R;
            if (!c.ok || !expandSeed(seed, s, prefix) || !basePoint(c, B) || !mul(c, G(s), B, A) || !encode(A, aEnc))
                return false;
            // r = SHA-512(prefix || M), R = rB, k = SHA-512(R || A || M), S = r + k s  (all mod L)
            if (!hashModL(c, prefix, Bytes(), msg, G(r)) || !mul(c, G(r), B, R) || !encode(R, rEnc) ||
                !hashModL(c, rEnc, aEnc, msg, G(k)) ||
                !BN_mod_mul(G(S), G(k), G(s), G(c.L), G(c.ctx)) ||
                !BN_mod_add(G(S), G(S), G(r), G(c.L), G(c.ctx)) || !bn2le32(G(S), sEnc))
                return false;
            sig = rEnc;
            sig.insert(sig.end(), sEnc.begin(), sEnc.end());
            return true;
        }

        bool verify(const Bytes& pub, const Bytes& msg, const Bytes& sig, string* why) {
            auto no = [&](const char* reason) {
                if (why) *why = reason;
                return false;
            };
            if (sig.size() != 64) return no("signature is not 64 bytes");
            Curve c = makeCurve();
            if (!c.ok) return no("internal error");
            const Bytes rEnc(sig.begin(), sig.begin() + 32), sEnc(sig.begin() + 32, sig.end());

            Point A, R, B, left, right;
            if (!decode(c, pub, A)) return no("public key does not decode");
            if (!decode(c, rEnc, R)) return no("R does not decode");
            Bn S = le2bn(sEnc), k = newBn();
            if (!S || BN_cmp(G(S), G(c.L)) >= 0) return no("S >= L");

            // accept iff [S]B == R + [k]A
            if (!hashModL(c, rEnc, pub, msg, G(k)) || !basePoint(c, B) || !mul(c, G(S), B, left) ||
                !mul(c, G(k), A, right) || !add(c, R, right, right))
                return no("internal error");
            if (BN_cmp(G(left.x), G(right.x)) != 0 || BN_cmp(G(left.y), G(right.y)) != 0)
                return no("equation [S]B = R + [k]A does not hold");
            return true;
        }
    }

    // ================= F-F2 / F-T1 =================
    namespace {
        struct Vector {
            const char *seed, *pub, *msg, *sig;
        };

        // RFC 8032 Section 7.1, TEST 1..3 (public test data)
        const Vector RFC[] = {
            {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
            {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
            {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
             "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
             "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
             "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"}};

        // S + L (little-endian), still 32 bytes
        bool addL(Bytes& sig) {
            if (sig.size() != 64) return false;
            Curve c = makeCurve();
            Bytes s(sig.begin() + 32, sig.end()), out;
            Bn S = le2bn(s);
            if (!c.ok || !S || !BN_add(G(S), G(S), G(c.L)) || !bn2le32(G(S), out)) return false;
            copy(out.begin(), out.end(), sig.begin() + 32);
            return true;
        }

        Bytes rawPrivate(EVP_PKEY* k) {
            Bytes b(32);
            size_t len = b.size();
            if (EVP_PKEY_get_raw_private_key(k, b.data(), &len) != 1 || len != 32) {
                ERR_clear_error();
                return Bytes();
            }
            return b;
        }

        Bytes rawPub(EVP_PKEY* k) {
            Bytes b(32);
            size_t len = b.size();
            if (EVP_PKEY_get_raw_public_key(k, b.data(), &len) != 1 || len != 32) {
                ERR_clear_error();
                return Bytes();
            }
            return b;
        }
    }

    int cmdEd25519Demo() {
        cout << "Educational Ed25519 (BIGNUM, NOT constant-time)\n";
        int fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            if (!ok) ++fail;
        };

        int n = 1;
        for (const Vector& v : RFC) {
            Bytes seed, pub, msg, sig, myPub, mySig;
            Wipe w{seed};
            const bool in = fromHex(v.seed, seed) && fromHex(v.pub, pub) && fromHex(v.msg, msg) && fromHex(v.sig, sig);
            const string t = "RFC 8032 test " + to_string(n++);
            check(t + ": public key", in && edu::publicKey(seed, myPub) && myPub == pub);
            check(t + ": signature", in && edu::sign(seed, msg, mySig) && mySig == sig);
            check(t + ": verify", in && edu::verify(pub, msg, sig));
        }

        // cross-check with OpenSSL on a random key and message
        Key k = generateKey("Ed25519");
        Bytes seed = k ? rawPrivate(G(k)) : Bytes();
        Wipe w{seed};
        const Bytes pub = k ? rawPub(G(k)) : Bytes();
        const Bytes msg = randBytes(200);
        Bytes myPub, mine, theirs;
        const bool have = !seed.empty() && !pub.empty() && !msg.empty() && edu::publicKey(seed, myPub) &&
                        edu::sign(seed, msg, mine) && signEvp(G(k), msg, theirs);
        check("random key: public key equals OpenSSL", have && myPub == pub);
        check("random message: signature equals OpenSSL (deterministic)", have && mine == theirs);
        check("signed by hand -> verified by OpenSSL", have && verifyEvp(G(k), msg, mine));
        check("signed by OpenSSL -> verified by hand", have && edu::verify(pub, msg, theirs));

        // F-V1 / F-T4: strict rejection
        string why;
        Bytes bad = theirs;
        check("S replaced by S + L: rejected by hand (S >= L)",
              have && addL(bad) && !edu::verify(pub, msg, bad, &why) && why == "S >= L");
        check("S replaced by S + L: rejected by OpenSSL", have && !verifyEvp(G(k), msg, bad));
        Bytes bigY(32, 0xff);                                      // y = p (non-canonical encoding of 0)
        bigY[0] = 0xed;
        bigY[31] = 0x7f;
        bad = theirs;
        if (have) copy(bigY.begin(), bigY.end(), bad.begin());
        check("R with y >= p rejected", have && !edu::verify(pub, msg, bad, &why) && why == "R does not decode");
        check("public key with y >= p rejected",
              have && !edu::verify(bigY, msg, theirs, &why) && why == "public key does not decode");
        Bytes offCurve(32, 0);
        offCurve[0] = 0x02;                                        // y = 2: x^2 is not a square
        check("public key that does not decode rejected",
              have && !edu::verify(offCurve, msg, theirs, &why) && why == "public key does not decode");

        cout << (fail == 0 ? "All checks PASS\n" : "Some checks FAILED\n");
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }

    // ================= F-F3 / F-T6 =================
    namespace {
        struct Scheme {
            const char *name, *key;
        };

        bool benchSign(const Scheme& s, EVP_PKEY* k, const Bytes& msg, Bytes& sig) {
            const string n = s.name;
            if (n.rfind("rsa-", 0) == 0) return rsa_sig::signEvp(k, n == "rsa-pss-sha256", msg, sig);
            if (n.rfind("ecdsa-", 0) == 0) return ecdsa::signEvp(k, s.key, msg, sig);      // low-s, as `sign` does
            return signEvp(k, msg, sig);
        }

        bool benchVerify(const Scheme& s, EVP_PKEY* k, const Bytes& msg, const Bytes& sig) {
            const string n = s.name;
            if (n.rfind("rsa-", 0) == 0) return rsa_sig::verifyEvp(k, n == "rsa-pss-sha256", msg, sig);
            if (n.rfind("ecdsa-", 0) == 0) {
                bool highS = false;
                return ecdsa::verifyEvp(k, s.key, msg, sig, true, highS);
            }
            return verifyEvp(k, msg, sig);
        }

        // 113-byte message (size of the TBS), different for every i
        void setCounter(Bytes& msg, size_t i) {
            for (int j = 0; j < 8; ++j) msg[static_cast<size_t>(j)] = static_cast<unsigned char>(i >> (8 * j));
        }
    }

    int cmdSigBench(double seconds) {
        if (!(seconds > 0 && seconds <= 60)) {
            cerr << "ERROR: --seconds must be in (0, 60]\n";
            return ST_USAGE;
        }
        using Clock = chrono::steady_clock;
        auto since = [](Clock::time_point t) { return chrono::duration<double>(Clock::now() - t).count(); };

        const Scheme SCHEMES[] = {
            {"rsa-pkcs1-sha256", "rsa-2048"},   {"rsa-pss-sha256", "rsa-3072"},
            {"ecdsa-p256-sha256", "P-256"},     {"ecdsa-p384-sha384", "P-384"},
            {"ecdsa-secp256k1-sha256", "secp256k1"},
            {"ed25519", "Ed25519"},             {"ed448", "Ed448"}};

        cout << OpenSSL_version(OPENSSL_VERSION) << ", " << seconds << " s per operation, 113-byte message\n"
             << left << setw(24) << "algorithm" << setw(11) << "key" << right << setw(11) << "keygen/s"
             << setw(11) << "sign/s" << setw(11) << "verify/s" << setw(7) << "SPKI" << setw(10) << "sig"
             << setw(10) << "verified" << "\n";

        for (const Scheme& s : SCHEMES) {
            // key generation
            Key key(nullptr, EVP_PKEY_free);
            size_t nKey = 0;
            auto t = Clock::now();
            do {
                key = generateKey(s.key);
                if (!key) { cerr << "ERROR: keygen failed for " << s.key << "\n"; return ST_INTERNAL; }
                ++nKey;
            } while (since(t) < seconds);
            const double keyRate = static_cast<double>(nKey) / since(t);

            Key pub = rsa_sig::publicOf(G(key));
            if (!pub) return ST_INTERNAL;

            // signing: keep every signature so that all of them can be verified
            Bytes msg(113, 0x5a), sig;
            vector<Bytes> sigs;
            t = Clock::now();
            do {
                setCounter(msg, sigs.size());
                if (!benchSign(s, G(key), msg, sig)) { cerr << "ERROR: signing failed for " << s.name << "\n"; return ST_INTERNAL; }
                sigs.push_back(sig);
            } while (since(t) < seconds);
            const double signRate = static_cast<double>(sigs.size()) / since(t);

            // verification: at least one pass over all signatures, then repeat until the time is used
            size_t nVer = 0;
            t = Clock::now();
            do {
                const size_t i = nVer % sigs.size();
                setCounter(msg, i);
                if (!benchVerify(s, G(pub), msg, sigs[i])) {
                    cerr << "ERROR: a signature of " << s.name << " did not verify\n";
                    return ST_CRYPTO;
                }
                ++nVer;
            } while (nVer < sigs.size() || since(t) < seconds);
            const double verRate = static_cast<double>(nVer) / since(t);

            size_t lo = sigs[0].size(), hi = lo;
            for (const Bytes& x : sigs) {
                lo = min(lo, x.size());
                hi = max(hi, x.size());
            }
            const string len = lo == hi ? to_string(lo) : to_string(lo) + "-" + to_string(hi);

            cout << left << setw(24) << s.name << setw(11) << s.key << right << fixed << setprecision(1)
                 << setw(11) << keyRate << setw(11) << signRate << setw(11) << verRate << setw(7)
                 << spkiDer(G(key)).size() << setw(10) << len << setw(10) << sigs.size() << "\n" << flush;
            cout.unsetf(ios::floatfield);
        }
        return ST_OK;
    }

    // ================= Self-test F-T1..F-T6 =================
    namespace {
        struct Silence {
            ostringstream o, e;
            streambuf *co, *ce;
            Silence() : co(cout.rdbuf(o.rdbuf())), ce(cerr.rdbuf(e.rdbuf())) {}
            ~Silence() { cout.rdbuf(co); cerr.rdbuf(ce); }
        };

        struct DirGuard {
            string dir;
            ~DirGuard() { error_code ec; filesystem::remove_all(dir, ec); }
        };
    }

    int runSelfTest() {
        error_code ec;
        const string dir = (filesystem::temp_directory_path(ec) / "lab4_taskF_selftest").string();
        filesystem::remove_all(dir, ec);
        filesystem::create_directories(dir, ec);
        if (ec) { cerr << "Cannot create temp directory\n"; return ST_IO; }
        DirGuard guard{dir};

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        cout << "--- F-T1: ed25519-demo ---\n";
        check("F-T1 ed25519-demo", cmdEd25519Demo() == ST_OK);

        cout << "\n--- F-T2..F-T5: sign / verify ---\n";
        const string msg = dir + "/msg.bin", msg2 = dir + "/msg2.bin", s1 = dir + "/1.sig", s2 = dir + "/2.sig",
                     mod = dir + "/mod.sig";
        Bytes data(200000);                                       // larger than one 64 KiB chunk
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<unsigned char>(i * 31 + 5);
        Bytes data2 = data;
        data2[70000] ^= 0x01;
        if (!writeFile(msg, data) || !writeFile(msg2, data2)) return ST_IO;

        auto sign = [&](const char* alg, const string& priv, const string& out) {
            Silence s;
            return sigfile::cmdSign(alg, priv, msg, out, true);
        };
        auto verify = [&](const string& pub, const string& in, const string& sig) {
            Silence s;
            return sigfile::cmdVerify(pub, in, sig);
        };

        struct Case { const char *alg, *key; size_t sigLen; };
        for (const Case& t : {Case{"ed25519", "Ed25519", 64}, Case{"ed448", "Ed448", 114}}) {
            const string kd = dir + "/" + t.key + "/", a = t.alg;
            {
                Key k = generateKey(t.key);
                Silence s;
                if (!k || !saveKeyFiles(kd, G(k))) return ST_INTERNAL;
            }
            bool all = true;
            for (const char* pr : {"private.pem", "private.der"})
                for (const char* pb : {"public.pem", "public.der"})
                    all = all && sign(t.alg, kd + pr, s1) == ST_OK && verify(kd + pb, msg, s1) == ST_OK;
            Bytes x, y;
            const bool haveX = sign(t.alg, kd + "private.pem", s1) == ST_OK && readFile(s1, x);
            check("F-T2 " + a + ": sign/verify, PEM/DER keys, " + to_string(t.sigLen) + "-byte signature",
                  all && haveX && x.size() == 42 + t.sigLen);
            check("F-T3 " + a + ": same file signed twice gives identical signatures",
                  haveX && sign(t.alg, kd + "private.pem", s2) == ST_OK && readFile(s2, y) && x == y);
            if (!haveX || x.size() != 42 + t.sigLen) continue;

            auto verifyMod = [&](const Bytes& c) {
                return writeFile(mod, c) ? verify(kd + "public.pem", msg, mod) : ST_IO;
            };
            check("F-T5 " + a + ": one bit of the file flipped -> INVALID (4)",
                  verify(kd + "public.pem", msg2, s1) == ST_CRYPTO);
            Bytes m = x;
            m[42 + 3] ^= 0x01;
            check("F-T5 " + a + ": one bit of R flipped -> INVALID (4)", verifyMod(m) == ST_CRYPTO);
            m = x;
            m[42 + t.sigLen / 2 + 3] ^= 0x01;
            check("F-T5 " + a + ": one bit of S flipped -> INVALID (4)", verifyMod(m) == ST_CRYPTO);

            if (t.sigLen == 64) {
                Bytes sig(x.begin() + 42, x.end());
                const bool ok = addL(sig);
                m = x;
                copy(sig.begin(), sig.end(), m.begin() + 42);
                check("F-T4 verify command: S replaced by S + L -> INVALID (4)", ok && verifyMod(m) == ST_CRYPTO);
            }
        }

        cout << "\n--- F-T6: sig-bench (short run) ---\n";
        check("F-T6 seven rows, every signature verified", cmdSigBench(0.2) == ST_OK);

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
