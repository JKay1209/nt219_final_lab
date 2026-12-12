#include "ecdsa.hpp"
#include "ec_keys.hpp"
#include "sigfile.hpp"

#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <filesystem>
#include <iostream>

using namespace std;

namespace ecdsa {

    // ================= Secure track (EVP) =================

    const EVP_MD* hashFor(const string& curve) {
        if (curve == "P-256" || curve == "secp256k1") return EVP_sha256();
        if (curve == "P-384") return EVP_sha384();
        return nullptr;
    }

    bool derEncode(const BIGNUM* r, const BIGNUM* s, Bytes& der) {
        der.clear();
        if (!r || !s) return false;
        ECDSA_SIG* sig = ECDSA_SIG_new();
        if (!sig) { ERR_clear_error(); return false; }
        BIGNUM* rr = BN_dup(r);
        BIGNUM* ss = BN_dup(s);
        if (!rr || !ss || ECDSA_SIG_set0(sig, rr, ss) != 1) {
            BN_free(rr);
            BN_free(ss);
            ECDSA_SIG_free(sig);
            ERR_clear_error();
            return false;
        }
        // ECDSA_SIG_set0 succeeded: sig now owns rr and ss.
        int len = i2d_ECDSA_SIG(sig, nullptr);
        bool ok = len > 0;
        if (ok) {
            der.resize(static_cast<size_t>(len));
            unsigned char* p = der.data();
            ok = i2d_ECDSA_SIG(sig, &p) == len;
        }
        ECDSA_SIG_free(sig);
        if (!ok) { der.clear(); ERR_clear_error(); }
        return ok;
    }

    bool derDecode(const Bytes& der, Bn& r, Bn& s) {
        if (der.empty()) return false;
        const unsigned char* p = der.data();
        ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
        if (!sig || p != der.data() + der.size()) {   // D-V1-style: no trailing data allowed
            if (sig) ECDSA_SIG_free(sig);
            ERR_clear_error();
            return false;
        }
        const BIGNUM* rr = nullptr;
        const BIGNUM* ss = nullptr;
        ECDSA_SIG_get0(sig, &rr, &ss);
        Bn ro(BN_dup(rr), BN_clear_free), so(BN_dup(ss), BN_clear_free);
        ECDSA_SIG_free(sig);
        if (!ro || !so) return false;
        r = std::move(ro);
        s = std::move(so);
        return true;
    }

    bool normalizeLowS(const string& curve, Bytes& der) {
        ec_math::Curve c;
        if (!ec_math::loadCurve(curve, c)) return false;
        Bn r = newBn(), s = newBn();
        if (!derDecode(der, r, s)) return false;
        if (BN_is_zero(G(r)) || BN_cmp(G(r), G(c.n)) >= 0 || BN_is_zero(G(s)) || BN_cmp(G(s), G(c.n)) >= 0)
            return false;
        Bn half = newBn();
        if (!BN_rshift1(G(half), G(c.n))) return false;      // floor(n/2)
        if (BN_cmp(G(s), G(half)) <= 0) return true;          // already low-s
        Bn ns = newBn();
        if (!BN_sub(G(ns), G(c.n), G(s))) return false;
        return derEncode(G(r), G(ns), der);
    }

    bool signEvp(EVP_PKEY* priv, const string& curve, const Bytes& msg, Bytes& sig) {
        sig.clear();
        const EVP_MD* md = hashFor(curve);
        if (!priv || !md || !EVP_PKEY_is_a(priv, "EC")) return false;
        MdCtx m(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!m || EVP_DigestSignInit(G(m), nullptr, md, nullptr, priv) != 1) {
            ERR_clear_error();
            return false;
        }
        size_t len = 0;
        if (EVP_DigestSign(G(m), nullptr, &len, msg.data(), msg.size()) != 1 || len == 0) {
            ERR_clear_error();
            return false;
        }
        Bytes s(len);
        if (EVP_DigestSign(G(m), s.data(), &len, msg.data(), msg.size()) != 1) {
            ERR_clear_error();
            return false;
        }
        s.resize(len);
        if (!normalizeLowS(curve, s)) return false;            // E-F2
        sig = std::move(s);
        return true;
    }

    bool verifyEvp(EVP_PKEY* pub, const string& curve, const Bytes& msg, const Bytes& sig, bool strict, bool& highS) {
        highS = false;
        const EVP_MD* md = hashFor(curve);
        if (!pub || !md || sig.empty()) return false;

        ec_math::Curve c;
        Bn r = newBn(), s = newBn();
        if (!ec_math::loadCurve(curve, c) || !derDecode(sig, r, s)) return false;

        // D-V1-style strict parse: reject non-canonical DER (e.g. an extra leading zero) by
        // re-encoding and comparing byte for byte, instead of trusting the parse leniently.
        Bytes reenc;
        if (!derEncode(G(r), G(s), reenc) || !ctEqual(reenc, sig)) return false;

        // E-V1: 1 <= r,s < n
        if (BN_is_zero(G(r)) || BN_cmp(G(r), G(c.n)) >= 0 || BN_is_zero(G(s)) || BN_cmp(G(s), G(c.n)) >= 0)
            return false;

        Bn half = newBn();
        if (!BN_rshift1(G(half), G(c.n))) return false;
        highS = BN_cmp(G(s), G(half)) > 0;
        if (strict && highS) return false;                      // E-F2: verify --strict

        MdCtx m(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        bool ok = m && EVP_DigestVerifyInit(G(m), nullptr, md, nullptr, pub) == 1 &&
                EVP_DigestVerify(G(m), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
        ERR_clear_error();
        return ok;
    }

    // ================= Educational track (hand-written) =================

    Bn bits2int(const Bytes& hash, const BIGNUM* n) {
        Bn v = bytes2bn(hash);
        if (!v || !n) return Bn(nullptr, BN_clear_free);
        const int qlen = BN_num_bits(n);
        const int blen = static_cast<int>(hash.size()) * 8;
        if (blen > qlen) {
            if (!BN_rshift(G(v), G(v), blen - qlen)) return Bn(nullptr, BN_clear_free);
        }
        return v;
    }

    bool signHand(const ec_math::Curve& c, const BIGNUM* d, const Bytes& h1, const BIGNUM* k, Bn& r, Bn& s) {
        if (!d || !k || BN_is_zero(k) || BN_is_negative(k) || BN_cmp(k, G(c.n)) >= 0) return false;
        ec_math::Point base, R;
        if (!ec_math::generator(c, base)) return false;
        if (!ec_math::mul(c, k, base, R, nullptr) || R.inf) return false;

        Bn rr = newBn();
        if (!BN_nnmod(G(rr), G(R.x), G(c.n), G(c.ctx)) || BN_is_zero(G(rr))) return false;

        Bn e = bits2int(h1, G(c.n));
        Bn kinv(BN_mod_inverse(nullptr, k, G(c.n), G(c.ctx)), BN_clear_free);
        if (!e || !kinv) { ERR_clear_error(); return false; }

        Bn rd = newBn(), sum = newBn(), ss = newBn();
        if (!BN_mod_mul(G(rd), G(rr), d, G(c.n), G(c.ctx))) return false;
        if (!BN_mod_add(G(sum), G(e), G(rd), G(c.n), G(c.ctx))) return false;
        if (!BN_mod_mul(G(ss), G(kinv), G(sum), G(c.n), G(c.ctx))) return false;
        if (BN_is_zero(G(ss))) return false;

        r = std::move(rr);
        s = std::move(ss);
        return true;
    }

    bool verifyHand(const ec_math::Curve& c, const ec_math::Point& Q, const Bytes& h1, const BIGNUM* r, const BIGNUM* s) {
        if (!r || !s) return false;
        if (BN_is_zero(r) || BN_is_negative(r) || BN_cmp(r, G(c.n)) >= 0) return false;      // E-V1
        if (BN_is_zero(s) || BN_is_negative(s) || BN_cmp(s, G(c.n)) >= 0) return false;

        Bn w(BN_mod_inverse(nullptr, s, G(c.n), G(c.ctx)), BN_clear_free);
        if (!w) { ERR_clear_error(); return false; }
        Bn e = bits2int(h1, G(c.n));
        if (!e) return false;

        Bn u1 = newBn(), u2 = newBn();
        if (!BN_mod_mul(G(u1), G(e), G(w), G(c.n), G(c.ctx))) return false;
        if (!BN_mod_mul(G(u2), r, G(w), G(c.n), G(c.ctx))) return false;

        ec_math::Point base, X1, X2, X;
        if (!ec_math::generator(c, base)) return false;
        if (!ec_math::mul(c, G(u1), base, X1, nullptr)) return false;
        if (!ec_math::mul(c, G(u2), Q, X2, nullptr)) return false;
        if (!ec_math::add(c, X1, X2, X)) return false;
        if (X.inf) return false;                                                            // E-V1: X != O

        Bn xr = newBn();
        if (!BN_nnmod(G(xr), G(X.x), G(c.n), G(c.ctx))) return false;
        return BN_cmp(G(xr), r) == 0;
    }

    // RFC 6979 Section 3.2, steps a-h. h1 is the raw digest (already hashed with `md`).
    bool rfc6979Nonce(const ec_math::Curve& c, const BIGNUM* d, const Bytes& h1, const EVP_MD* md, Bn& kOut) {
        if (!d || !md) return false;
        const size_t hlen = static_cast<size_t>(EVP_MD_size(md));
        const size_t qlen = static_cast<size_t>(BN_num_bits(G(c.n)));
        const size_t rlen = (qlen + 7) / 8;
        if (hlen == 0 || rlen == 0) return false;

        // bits2octets(h1) = int2octets(bits2int(h1) mod q)
        Bn z1 = bits2int(h1, G(c.n));
        if (!z1) return false;
        Bn z1m = newBn();
        if (!BN_nnmod(G(z1m), G(z1), G(c.n), G(c.ctx))) return false;
        Bytes h1Oct;
        if (!bn2bytes(G(z1m), rlen, h1Oct)) return false;

        Bytes xOct;
        if (!bn2bytes(d, rlen, xOct)) return false;

        Bytes V(hlen, 0x01), K(hlen, 0x00);
        auto hmac = [&](const Bytes& key, const Bytes& data, Bytes& out) {
            unsigned int len = 0;
            Bytes mac(EVP_MAX_MD_SIZE, 0);                    // out may alias key or data
            unsigned char* ret = HMAC(md, key.data(), static_cast<int>(key.size()), data.data(), data.size(),
                                    mac.data(), &len);
            if (!ret) { ERR_clear_error(); return false; }
            mac.resize(len);
            out = std::move(mac);
            return true;
        };

        Bytes data = V;
        data.push_back(0x00);
        data.insert(data.end(), xOct.begin(), xOct.end());
        data.insert(data.end(), h1Oct.begin(), h1Oct.end());
        if (!hmac(K, data, K)) return false;
        if (!hmac(K, V, V)) return false;

        data = V;
        data.push_back(0x01);
        data.insert(data.end(), xOct.begin(), xOct.end());
        data.insert(data.end(), h1Oct.begin(), h1Oct.end());
        if (!hmac(K, data, K)) return false;
        if (!hmac(K, V, V)) return false;

        for (int tries = 0; tries < 1000; ++tries) {
            Bytes T;
            while (T.size() < rlen) {
                if (!hmac(K, V, V)) return false;
                T.insert(T.end(), V.begin(), V.end());
            }
            T.resize(rlen);
            Bn k = bits2int(T, G(c.n));
            if (k && !BN_is_zero(G(k)) && BN_cmp(G(k), G(c.n)) < 0) {
                kOut = std::move(k);
                return true;
            }
            Bytes d0 = V;
            d0.push_back(0x00);
            if (!hmac(K, d0, K)) return false;
            if (!hmac(K, V, V)) return false;
        }
        return false;   // astronomically unlikely
    }

    // ================= CLI commands =================

    namespace {
        // fixed-width big-endian hex of a BIGNUM, zero-padded to the curve's field width
        string hx(const BIGNUM* x, size_t len) {
            Bytes b;
            if (!bn2bytes(x, len, b)) return "";
            return toHex(b);
        }

        bool endsWith(const string& h, const string& suf) {
            return h.size() >= suf.size() && h.compare(h.size() - suf.size(), suf.size(), suf) == 0;
        }

        bool startsWith(const string& h, const string& pre) {
            return h.rfind(pre, 0) == 0;
        }
    }

    int cmdEcdsaDemo(const string& curveIn) {
        const string curve = ec_keys::canonical(curveIn);
        if (curve != "P-256" && curve != "P-384" && curve != "secp256k1") {
            cerr << "ERROR: --curve must be P-256, P-384 or secp256k1\n";
            return ST_USAGE;
        }
        ec_math::Curve c;
        if (!ec_math::loadCurve(curve, c)) return ST_INTERNAL;
        const EVP_MD* md = hashFor(curve);

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) { printTest(name, ok); (ok ? pass : fail)++; };

        Key key = generateKey(curve);
        if (!key) return ST_INTERNAL;
        BIGNUM* raw = nullptr;
        if (!EVP_PKEY_get_bn_param(G(key), OSSL_PKEY_PARAM_PRIV_KEY, &raw)) { ERR_clear_error(); return ST_INTERNAL; }
        Bn d(raw, BN_clear_free);
        ec_math::Point Q;
        string why;
        bool haveQ = ec_math::decode(c, toHex(ec_keys::ecPublic(G(key), false)), Q, why) == ST_OK;
        check("key generated, public point decodes", haveQ);

        const Bytes msg2 = Bytes{'d', 'e', 'm', 'o'};
        Bytes h1 = digest(md, msg2);

        cout << "--- hand-written sign/verify vs EVP, cross-checked both ways ---\n";
        Bn k = newBn();
        bool okk = randBn(G(c.n), k) && !BN_is_zero(G(k));
        Bn r = newBn(), s = newBn();
        bool signed_ = okk && signHand(c, G(d), h1, G(k), r, s);
        check("hand-written sign produces a valid (r,s)", signed_);
        check("hand-written verify accepts its own signature", haveQ && signed_ && verifyHand(c, Q, h1, G(r), G(s)));

        Bytes der;
        bool enc = signed_ && derEncode(G(r), G(s), der);
        bool hs = false;
        check("EVP verifies the hand-made signature (hand -> EVP)", enc && verifyEvp(G(key), curve, msg2, der, false, hs));

        Bytes evpSig = der;                               // overwritten below
        bool evpOk = signEvp(G(key), curve, msg2, evpSig);
        Bn er = newBn(), es = newBn();
        bool evpDec = evpOk && derDecode(evpSig, er, es);
        check("hand verify accepts an EVP-made signature (EVP -> hand)", haveQ && evpDec && verifyHand(c, Q, h1, G(er), G(es)));

        // RFC 6979 A.2.5: NIST P-256, SHA-256, message = "sample"
        if (curve == "P-256") {
            cout << "\n--- RFC 6979 A.2.5 (P-256, SHA-256, message \"sample\") ---\n";
            Bn dT = newBn();
            bool parsed = parseStr2Hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", dT);
            Bytes sample = Bytes{'s', 'a', 'm', 'p', 'l', 'e'};
            Bytes h1T = digest(EVP_sha256(), sample);
            Bn kT = newBn();
            bool nonceOk = parsed && rfc6979Nonce(c, G(dT), h1T, EVP_sha256(), kT);
            Bn rT = newBn(), sT = newBn();
            bool sigOk = nonceOk && signHand(c, G(dT), h1T, G(kT), rT, sT);

            string kHex = sigOk ? hx(G(kT), 32) : "", rHex = sigOk ? hx(G(rT), 32) : "", sHex = sigOk ? hx(G(sT), 32) : "";
            cout << "  k = " << kHex << "\n  r = " << rHex << "\n  s = " << sHex << "\n";
            check("RFC 6979: k matches A.2.5 (prefix/suffix)",
                sigOk && startsWith(kHex, "a6e3c57d") && endsWith(kHex, "8aad60"));
            check("RFC 6979: r matches A.2.5 (prefix/suffix)",
                sigOk && startsWith(rHex, "efd48b2a") && endsWith(rHex, "af3716"));
            check("RFC 6979: s matches A.2.5 (prefix/suffix)",
                sigOk && startsWith(sHex, "f7cb1c94") && endsWith(sHex, "3acda8"));

            // Internal consistency regardless of the exact literature values above.
            ec_math::Point QT, base;
            bool qOk = ec_math::generator(c, base) && ec_math::mul(c, G(dT), base, QT, nullptr);
            check("RFC 6979 vector: deterministic (same d, h1 -> same k every run)", [&] {
                Bn k2 = newBn();
                return parsed && rfc6979Nonce(c, G(dT), h1T, EVP_sha256(), k2) && BN_cmp(G(k2), G(kT)) == 0;
            }());
            check("RFC 6979 vector: resulting signature verifies under Q = dG",
                sigOk && qOk && verifyHand(c, QT, h1T, G(rT), G(sT)));
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }

    int cmdEmitReused(const string& dir) {
        cout << "\n*** INSECURE DEMO (E-F4/E-S1): signing two different messages with a REUSED "
                "nonce. ***\n"
            << "*** This path exists only to demonstrate key recovery; sign/signEvp never call it. ***\n\n";
        error_code ec;
        filesystem::create_directories(dir, ec);
        if (ec) { cerr << "ERROR: cannot create directory: " << dir << "\n"; return ST_IO; }

        const string curve = "P-256";
        const unsigned char algId = 0x11;                 // ecdsa-p256-sha256
        ec_math::Curve c;
        if (!ec_math::loadCurve(curve, c)) return ST_INTERNAL;

        Key key = generateKey(curve);
        if (!key) return ST_INTERNAL;
        if (!saveKey(dir + "/public.pem", G(key), false, true)) return ST_IO;

        BIGNUM* raw = nullptr;
        if (!EVP_PKEY_get_bn_param(G(key), OSSL_PKEY_PARAM_PRIV_KEY, &raw)) { ERR_clear_error(); return ST_INTERNAL; }
        Bn d(raw, BN_clear_free);
        Bytes keyId = keyIdBytes(G(key));
        if (keyId.size() != 32) return ST_INTERNAL;

        Bn k = newBn();
        if (!randBn(G(c.n), k) || BN_is_zero(G(k))) return ST_INTERNAL;     // the single, reused nonce

        const Bytes msgs[2] = {Bytes{'f', 'i', 'r', 's', 't', ' ', 'm', 's', 'g'},
                                Bytes{'s', 'e', 'c', 'o', 'n', 'd', ' ', 'm', 's', 'g'}};
        const char* names[2] = {"msg1.bin", "msg2.bin"};
        const char* sigNames[2] = {"sig1.l3sg", "sig2.l3sg"};

        for (int i = 0; i < 2; ++i) {
            if (!writeFile(dir + "/" + names[i], msgs[i])) return ST_IO;
            Bytes fd = digest(EVP_sha512(), msgs[i]);
            if (fd.size() != 64) return ST_INTERNAL;
            Bytes tbs;
            if (!sigfile::buildTbs(algId, keyId, fd, tbs)) return ST_INTERNAL;
            Bytes h1 = digest(EVP_sha256(), tbs);
            Bn r = newBn(), s = newBn();
            if (!signHand(c, G(d), h1, G(k), r, s)) return ST_INTERNAL;     // hand-written, fixed k
            Bytes der;
            if (!derEncode(G(r), G(s), der)) return ST_INTERNAL;
            if (!writeFile(dir + "/" + sigNames[i], sigfile::serialize(algId, keyId, der))) return ST_IO;
            Bytes rb;
            bn2bytes(G(r), static_cast<size_t>(BN_num_bytes(G(r))), rb);
            cout << "  signed " << names[i] << " -> " << sigNames[i] << " (r = " << toHex(rb) << ")\n";
        }
        cout << "\nWritten in " << dir << ": msg1.bin, msg2.bin, sig1.l3sg, sig2.l3sg, public.pem\n";
        return ST_OK;
    }

    int cmdRecover(const string& pubPath, const string& m1, const string& s1In, const string& m2,
                   const string& s2In, const string& outPriv) {
        if (!fileExists(pubPath) || !fileExists(m1) || !fileExists(m2) || !fileExists(s1In) || !fileExists(s2In)) {
            cerr << "ERROR: file not found\n";
            return ST_IO;
        }
        Key pk = loadKey(pubPath, false);
        if (!pk) return ST_FORMAT;
        const string curve = keyAlg(G(pk));
        ec_math::Curve c;
        if (curve.empty() || !ec_math::loadCurve(curve, c)) {
            cerr << "ERROR: not an ECDSA key (P-256/P-384/secp256k1)\n";
            return ST_FORMAT;
        }
        const EVP_MD* md = hashFor(curve);
        if (!md) return ST_FORMAT;

        Bytes raw1, raw2;
        if (!readFile(s1In, raw1) || !readFile(s2In, raw2)) {
            cerr << "ERROR: cannot read signature files\n";
            return ST_IO;
        }
        sigfile::Container c1, c2;
        string why;
        if (sigfile::parse(raw1, c1, why) != ST_OK || sigfile::parse(raw2, c2, why) != ST_OK) {
            cerr << "ERROR: malformed signature container (" << why << ")\n";
            return ST_FORMAT;
        }
        const sigfile::Alg* a1 = sigfile::byId(c1.alg);
        const sigfile::Alg* a2 = sigfile::byId(c2.alg);
        if (!a1 || !a2 || !sigfile::keyMatches(*a1, G(pk)) || !sigfile::keyMatches(*a2, G(pk)) || c1.alg != c2.alg) {
            cerr << "ERROR: algorithm/key type mismatch\n";
            return ST_FORMAT;
        }
        if (!ctEqual(c1.keyId, keyIdBytes(G(pk))) || !ctEqual(c2.keyId, keyIdBytes(G(pk)))) {
            cerr << "ERROR: key ID mismatch\n";
            return ST_CRYPTO;
        }

        Bn r1 = newBn(), s1 = newBn(), r2 = newBn(), s2 = newBn();
        if (!derDecode(c1.sig, r1, s1) || !derDecode(c2.sig, r2, s2)) {
            cerr << "ERROR: cannot decode DER signatures\n";
            return ST_FORMAT;
        }

        if (BN_cmp(G(r1), G(r2)) != 0) {
            cout << "Nonces differ (r1 != r2): no key recovered\n";
            return ST_CRYPTO;
        }
        cout << "Equal r detected (nonce reuse): r = " << parseHex(G(r1)) << "\n";

        Bytes fd1, fd2, tbs1, tbs2;
        if (!hashFile(m1, EVP_sha512(), fd1) || !hashFile(m2, EVP_sha512(), fd2)) {
            cerr << "ERROR: cannot read message files\n";
            return ST_IO;
        }
        if (!sigfile::buildTbs(c1.alg, c1.keyId, fd1, tbs1) || !sigfile::buildTbs(c2.alg, c2.keyId, fd2, tbs2))
            return ST_INTERNAL;
        Bytes h1 = digest(md, tbs1), h2 = digest(md, tbs2);
        Bn e1 = bits2int(h1, G(c.n)), e2 = bits2int(h2, G(c.n));
        if (!e1 || !e2) return ST_INTERNAL;

        // k = (e1 - e2) / (s1 - s2) mod n
        Bn dsig = newBn();
        if (!BN_mod_sub(G(dsig), G(s1), G(s2), G(c.n), G(c.ctx))) return ST_INTERNAL;
        if (BN_is_zero(G(dsig))) {
            cout << "s1 == s2 (degenerate): cannot recover\n";
            return ST_CRYPTO;
        }
        Bn dinv(BN_mod_inverse(nullptr, G(dsig), G(c.n), G(c.ctx)), BN_clear_free);
        if (!dinv) { ERR_clear_error(); return ST_INTERNAL; }
        Bn ediff = newBn(), k = newBn();
        if (!BN_mod_sub(G(ediff), G(e1), G(e2), G(c.n), G(c.ctx))) return ST_INTERNAL;
        if (!BN_mod_mul(G(k), G(ediff), G(dinv), G(c.n), G(c.ctx))) return ST_INTERNAL;

        // d = (s1*k - e1) / r1 mod n
        Bn rinv(BN_mod_inverse(nullptr, G(r1), G(c.n), G(c.ctx)), BN_clear_free);
        if (!rinv) { ERR_clear_error(); return ST_INTERNAL; }
        Bn sk = newBn(), num = newBn(), d = newBn();
        if (!BN_mod_mul(G(sk), G(s1), G(k), G(c.n), G(c.ctx))) return ST_INTERNAL;
        if (!BN_mod_sub(G(num), G(sk), G(e1), G(c.n), G(c.ctx))) return ST_INTERNAL;
        if (!BN_mod_mul(G(d), G(num), G(rinv), G(c.n), G(c.ctx))) return ST_INTERNAL;

        ec_math::Point base, Qcalc, Q;
        if (!ec_math::generator(c, base) || !ec_math::mul(c, G(d), base, Qcalc, nullptr)) return ST_INTERNAL;
        if (ec_math::decode(c, toHex(ec_keys::ecPublic(G(pk), false)), Q, why) != ST_OK) return ST_INTERNAL;
        if (!ec_math::equal(Qcalc, Q)) {
            cerr << "ERROR: recovered key does not satisfy d*G == Q\n";
            return ST_CRYPTO;
        }

        // Build an EVP_PKEY from the recovered scalar on this curve's group using the OpenSSL 3.x
        // provider API (EVP_PKEY_fromdata), instead of the deprecated EC_KEY_* bridge.
        Pt pub = newPt(G(c.grp));
        if (!pub || EC_POINT_mul(G(c.grp), G(pub), G(d), nullptr, nullptr, G(c.ctx)) != 1) {
            ERR_clear_error();
            return ST_INTERNAL;
        }

        Bytes qEnc = pointToBytes(G(c.grp), G(pub), false);   // SEC1 uncompressed
        if (qEnc.empty()) return ST_INTERNAL;

        unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
        if (!bld ||
            !OSSL_PARAM_BLD_push_utf8_string(G(bld), OSSL_PKEY_PARAM_GROUP_NAME, curve.c_str(), 0) ||
            !OSSL_PARAM_BLD_push_octet_string(G(bld), OSSL_PKEY_PARAM_PUB_KEY, qEnc.data(), qEnc.size()) ||
            !OSSL_PARAM_BLD_push_BN(G(bld), OSSL_PKEY_PARAM_PRIV_KEY, G(d))) {
            ERR_clear_error();
            return ST_INTERNAL;
        }
        unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(OSSL_PARAM_BLD_to_param(G(bld)), OSSL_PARAM_free);
        if (!params) {
            ERR_clear_error();
            return ST_INTERNAL;
        }

        PCtx pc(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        if (!pc || EVP_PKEY_fromdata_init(G(pc)) <= 0 ||
            EVP_PKEY_fromdata(G(pc), &raw, EVP_PKEY_KEYPAIR, G(params)) <= 0) {
            ERR_clear_error();
            return ST_INTERNAL;
        }
        
        Key outKey(raw, EVP_PKEY_free);

        if (!saveKey(outPriv, G(outKey), true, true)) return ST_IO;   // PKCS#8 PEM, 0600 (E-F5)
        cout << "Recovered private key -> " << outPriv << "\nKey ID    : " << keyIdHex(G(outKey)) << "\n";
        return ST_OK;
    }

    // ================= Self-test (E-T1..E-T8) =================
    namespace {
        struct DirGuard {
            string dir;
            ~DirGuard() { error_code e; filesystem::remove_all(dir, e); }
        };
    }

    int runSelfTest() {
        error_code ec;
        const string dir = (filesystem::temp_directory_path(ec) / "lab4_taskE_selftest").string();
        filesystem::remove_all(dir, ec);
        filesystem::create_directories(dir, ec);
        if (ec) { 
            cerr << "Cannot create temp directory\n"; 
            return ST_IO; 
        }
        DirGuard guard{dir};

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) { 
            printTest(name, ok); (ok ? pass : fail)++; 
        };

        struct CurveAlg { const char* curve; unsigned char id; const char* name; };
        static const CurveAlg CURVES[] = {{"P-256", 0x11, "ecdsa-p256-sha256"},
                                        {"P-384", 0x12, "ecdsa-p384-sha384"},
                                        {"secp256k1", 0x13, "ecdsa-secp256k1-sha256"}};

        const string msg = dir + "/msg.bin";
        writeFile(msg, Bytes{'E', 'C', 'D', 'S', 'A', ' ', 't', 'e', 's', 't'});
        const string sigPath = dir + "/sig.l3sg";

        cout << "--- E-T1, E-T2: sign/verify through L3SG, PEM/DER keys, three curves ---\n";
        for (const auto& cv : CURVES) {
            const string sub = dir + string("/") + cv.curve;
            Key k = generateKey(cv.curve);
            if (k) saveKeyFiles(sub, G(k));

            bool all = true;
            for (const char* priv : {"private.pem", "private.der"})
                for (const char* pub : {"public.pem", "public.der"}) {
                    bool so = sigfile::cmdSign(cv.name, sub + "/" + priv, msg, sigPath) == ST_OK;
                    bool vo = so && sigfile::cmdVerify(sub + "/" + pub, msg, sigPath) == ST_OK;
                    all = all && so && vo;
                }
            check(string("E-T1 ") + cv.curve + ": sign/verify, PEM/DER keys -> VALID", all);

            Bytes first;
            bool have = sigfile::cmdSign(cv.name, sub + "/private.pem", msg, sigPath) == ST_OK &&
                        readFile(sigPath, first);
            const size_t maxLen = string(cv.curve) == "P-384" ? 104u : 72u;
            check(string("E-T1 ") + cv.curve + ": DER signature within bound (<= " + to_string(maxLen) + " B)",
                have && first.size() > 42 && first.size() - 42 <= maxLen);

            Bytes second;
            bool have2 = sigfile::cmdSign(cv.name, sub + "/private.pem", msg, sigPath) == ST_OK &&
                        readFile(sigPath, second);
            check(string("E-T2 ") + cv.curve + ": two signatures of the same file differ", have && have2 && first != second);
        }

        cout << "\n--- E-T3: ecdsa-demo ---\n";
        check("E-T3 ecdsa-demo --curve P-256", cmdEcdsaDemo("P-256") == ST_OK);

        cout << "\n--- E-F2/E-T5/E-T6/E-T7: low-s, malleability, strict mode, canonical DER ---\n";
        {
            Key sk = loadKey(dir + "/P-256/private.pem", true);
            Key pk = loadKey(dir + "/P-256/public.pem", false);
            ec_math::Curve c256;
            ec_math::loadCurve("P-256", c256);
            const Bytes m = Bytes{'l', 'o', 'w', '-', 's'};

            Bytes sig;
            bool okSign = sk && signEvp(G(sk), "P-256", m, sig);
            bool hw = false;
            bool okv = okSign && pk && verifyEvp(G(pk), "P-256", m, sig, false, hw);
            check("signed output verifies and is low-s by default", okv && !hw);

            bool allLow = okSign;
            for (int i = 0; i < 100 && allLow; ++i) {
                Bytes s2;
                allLow = sk && signEvp(G(sk), "P-256", m, s2);
                Bn r = newBn(), s = newBn();
                allLow = allLow && derDecode(s2, r, s);
                if (allLow) {
                    Bn half = newBn();
                    allLow = BN_rshift1(G(half), G(c256.n)) == 1 && BN_cmp(G(s), G(half)) <= 0;
                }
            }
            check("E-T6 100 signatures: s <= n/2 every time", allLow);

            Bn r = newBn(), s = newBn();
            bool dOk = okSign && derDecode(sig, r, s);
            Bn ns = newBn();
            dOk = dOk && BN_sub(G(ns), G(c256.n), G(s)) == 1;
            Bytes malleated;
            dOk = dOk && derEncode(G(r), G(ns), malleated);
            bool hwD = false, hwS = false;
            bool okDefault = dOk && pk && verifyEvp(G(pk), "P-256", m, malleated, false, hwD);
            bool okStrict = dOk && pk && verifyEvp(G(pk), "P-256", m, malleated, true, hwS);
            check("E-T5 (r, n-s) accepted by default (high-s flagged)", okDefault && hwD);
            check("E-T5 (r, n-s) rejected with --strict", dOk && pk && !okStrict);

            // E-T7: extra leading zero in r (non-canonical DER)
            Bytes badLead;
            {
                Bn rr = newBn(), ss = newBn();
                bool ok7 = okSign && derDecode(sig, rr, ss);
                Bytes rb, sb;
                ok7 = ok7 && bn2bytes(G(rr), static_cast<size_t>(BN_num_bytes(G(rr))), rb) &&
                    bn2bytes(G(ss), static_cast<size_t>(BN_num_bytes(G(ss))), sb);
                if (ok7) {
                    // canonical DER already has one 00 when the top bit of r is set: add one more
                    const size_t zeros = (rb[0] & 0x80) ? 2 : 1;
                    Bytes rInt = {0x02, static_cast<unsigned char>(rb.size() + zeros)};
                    rInt.insert(rInt.end(), zeros, 0x00);
                    rInt.insert(rInt.end(), rb.begin(), rb.end());
                    Bytes sInt = {0x02, static_cast<unsigned char>(sb.size())};
                    sInt.insert(sInt.end(), sb.begin(), sb.end());
                    Bytes seq = rInt;
                    seq.insert(seq.end(), sInt.begin(), sInt.end());
                    badLead = {0x30, static_cast<unsigned char>(seq.size())};
                    badLead.insert(badLead.end(), seq.begin(), seq.end());
                }
            }
            bool hw4 = false;
            check("E-T7 extra leading zero in r -> INVALID", !badLead.empty() && pk && !verifyEvp(G(pk), "P-256", m, badLead, false, hw4));

            Bn zr = newBn(), sKeep = newBn();
            bool z1 = okSign && derDecode(sig, zr, sKeep);
            BN_zero(G(zr));
            Bytes rZero;
            z1 = z1 && derEncode(G(zr), G(sKeep), rZero);
            bool hw5 = false;
            check("E-T7 r = 0 -> INVALID", z1 && pk && !verifyEvp(G(pk), "P-256", m, rZero, false, hw5));

            Bn rKeep = newBn(), nAsS = newBn();
            bool z2 = okSign && derDecode(sig, rKeep, nAsS) && BN_copy(G(nAsS), G(c256.n));
            Bytes sEqN;
            z2 = z2 && derEncode(G(rKeep), G(nAsS), sEqN);
            bool hw6 = false;
            check("E-T7 s = n -> INVALID", z2 && pk && !verifyEvp(G(pk), "P-256", m, sEqN, false, hw6));
        }

        cout << "\n--- E-T4: emit-reused + ecdsa-recover ---\n";
        {
            const string rdir = dir + "/reused";
            bool em = cmdEmitReused(rdir) == ST_OK;
            const string outPriv = dir + "/recovered.pem";
            int rc = em ? cmdRecover(rdir + "/public.pem", rdir + "/msg1.bin", rdir + "/sig1.l3sg", rdir + "/msg2.bin",
                                    rdir + "/sig2.l3sg", outPriv)
                        : ST_INTERNAL;
            check("E-T4 equal r detected and key recovered (d*G == Q)", em && rc == ST_OK);

            bool matches = false;
            if (rc == ST_OK) {
                Key rk = loadKey(outPriv, true);
                Key pub = loadKey(rdir + "/public.pem", false);
                matches = rk && pub && EVP_PKEY_eq(G(rk), G(pub)) == 1;
                ERR_clear_error();
            }
            check("E-T4 recovered key MATCHes the public key (key-check)", matches);
        }

        cout << "\n--- E-T8: ecdsa-recover with two different r ---\n";
        {
            const string rdir2 = dir + "/distinct";
            error_code e2;
            filesystem::create_directories(rdir2, e2);
            Key k1 = generateKey("P-256");
            bool so = k1 && saveKey(rdir2 + "/public.pem", G(k1), false, true);
            ec_math::Curve c256b;
            ec_math::loadCurve("P-256", c256b);
            BIGNUM* raw = nullptr;
            so = so && EVP_PKEY_get_bn_param(G(k1), OSSL_PKEY_PARAM_PRIV_KEY, &raw);
            Bn dd(raw, BN_clear_free);
            const Bytes mm1 = Bytes{'m', '1'}, mm2 = Bytes{'m', '2'};
            writeFile(rdir2 + "/m1.bin", mm1);
            writeFile(rdir2 + "/m2.bin", mm2);
            Bytes keyId = so ? keyIdBytes(G(k1)) : Bytes();
            Bn kA = newBn(), kB = newBn();
            so = so && randBn(G(c256b.n), kA) && randBn(G(c256b.n), kB) && BN_cmp(G(kA), G(kB)) != 0;

            auto makeSig = [&](const Bytes& m, const BIGNUM* kk, const string& path) {
                Bytes fd = digest(EVP_sha512(), m);
                Bytes tbs;
                if (fd.size() != 64 || !sigfile::buildTbs(0x11, keyId, fd, tbs)) return false;
                Bytes h1 = digest(EVP_sha256(), tbs);
                Bn r = newBn(), s = newBn();
                if (!signHand(c256b, G(dd), h1, kk, r, s)) return false;
                Bytes der;
                if (!derEncode(G(r), G(s), der)) return false;
                return writeFile(path, sigfile::serialize(0x11, keyId, der));
            };
            so = so && makeSig(mm1, G(kA), rdir2 + "/s1.l3sg") && makeSig(mm2, G(kB), rdir2 + "/s2.l3sg");

            const string outPriv2 = dir + "/should_not_exist.pem";
            removeFile(outPriv2);
            int rc2 = so ? cmdRecover(rdir2 + "/public.pem", rdir2 + "/m1.bin", rdir2 + "/s1.l3sg", rdir2 + "/m2.bin",
                                    rdir2 + "/s2.l3sg", outPriv2)
                        : ST_INTERNAL;
            check("E-T8 different r: reported as different nonces, no key written", so && rc2 == ST_CRYPTO && !fileExists(outPriv2));
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
