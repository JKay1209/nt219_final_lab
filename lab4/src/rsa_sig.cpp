#include "rsa_sig.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <iostream>

using namespace std;

namespace rsa_sig {

    namespace {
        const int PSS_SALT = 32;

        // padding, MGF1 digest and salt length are set explicitly (both sides)
        bool configure(EVP_PKEY_CTX* pc, bool pss) {
            if (!pc) return false;
            if (!pss) return EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PADDING) > 0;
            return EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0 &&
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, PSS_SALT) > 0 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(pc, EVP_sha256()) > 0;
        }
    }

    // ================= Secure track (EVP) =================
    bool signEvp(EVP_PKEY* priv, bool pss, const Bytes& msg, Bytes& sig) {
        sig.clear();
        if (!priv || !EVP_PKEY_is_a(priv, "RSA")) return false;
        MdCtx m(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        EVP_PKEY_CTX* pc = nullptr;                                      // owned by the MD context
        if (!m || EVP_DigestSignInit(G(m), &pc, EVP_sha256(), nullptr, priv) != 1 || !configure(pc, pss)) {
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
        sig = s;
        return true;
    }

    bool verifyEvp(EVP_PKEY* pub, bool pss, const Bytes& msg, const Bytes& sig) {
        if (!pub || !EVP_PKEY_is_a(pub, "RSA") || sig.empty()) return false;
        MdCtx m(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        EVP_PKEY_CTX* pc = nullptr;
        bool ok = m && EVP_DigestVerifyInit(G(m), &pc, EVP_sha256(), nullptr, pub) == 1 && configure(pc, pss) &&
                EVP_DigestVerify(G(m), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
        ERR_clear_error();
        return ok;
    }

    Key publicOf(EVP_PKEY* k) {
        Bytes der = spkiDer(k);
        const unsigned char* p = der.data();
        EVP_PKEY* r = der.empty() ? nullptr : d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
        if (!r) ERR_clear_error();
        return Key(r, EVP_PKEY_free);
    }

    // ================= Educational track (rsa-sig-demo) =================
    namespace {
        Bytes B(const string& s) { return Bytes(s.begin(), s.end()); }

        string brief(const Bytes& b) {
            string h = toHex(b);
            return h.size() > 24 ? h.substr(0, 24) + "..." : h;
        }

        string brief(const BIGNUM* x) {
            char* s = BN_bn2hex(x);
            string h = s ? s : "";
            OPENSSL_free(s);
            return "0x" + (h.size() > 20 ? h.substr(0, 20) + "..." : h);
        }

        // MGF1 with SHA-256
        Bytes mgf1(const Bytes& seed, size_t len) {
            Bytes out;
            for (uint32_t c = 0; out.size() < len; ++c) {
                Bytes t = seed;
                putBE(t, c, 4);
                Bytes h = digest(EVP_sha256(), t);
                out.insert(out.end(), h.begin(), h.end());
            }
            out.resize(len);
            return out;
        }

        // EM = 00 01 FF..FF 00 DigestInfo(SHA-256, H(M))
        bool emsaPkcs1(const Bytes& msg, size_t k, Bytes& em) {
            static const unsigned char DI[19] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                                0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
            Bytes h = digest(EVP_sha256(), msg);
            const size_t tLen = sizeof DI + 32;
            if (h.size() != 32 || k < tLen + 11) return false;
            em.assign(k, 0xff);
            em[0] = 0x00;
            em[1] = 0x01;
            em[k - tLen - 1] = 0x00;
            copy(DI, DI + sizeof DI, em.begin() + static_cast<long>(k - tLen));
            copy(h.begin(), h.end(), em.end() - 32);
            return true;
        }

        // EMSA-PSS-ENCODE (RFC 8017, 9.1.1), SHA-256, MGF1-SHA-256
        bool emsaPssEncode(const Bytes& msg, size_t emBits, const Bytes& salt, Bytes& em) {
            const size_t hLen = 32, sLen = salt.size(), emLen = (emBits + 7) / 8;
            if (emLen < hLen + sLen + 2) return false;
            Bytes mh = digest(EVP_sha256(), msg);
            Bytes m2(8, 0);
            m2.insert(m2.end(), mh.begin(), mh.end());
            m2.insert(m2.end(), salt.begin(), salt.end());
            Bytes h = digest(EVP_sha256(), m2);
            Bytes db(emLen - hLen - 1, 0);
            db[emLen - sLen - hLen - 2] = 0x01;
            copy(salt.begin(), salt.end(), db.end() - static_cast<long>(sLen));
            Bytes mask = mgf1(h, db.size());
            for (size_t i = 0; i < db.size(); ++i) db[i] ^= mask[i];
            db[0] &= static_cast<unsigned char>(0xff >> (8 * emLen - emBits));
            em = db;
            em.insert(em.end(), h.begin(), h.end());
            em.push_back(0xbc);
            return true;
        }

        // EMSA-PSS-VERIFY (RFC 8017, 9.1.2)
        bool emsaPssVerify(const Bytes& msg, const Bytes& em, size_t emBits, size_t sLen) {
            const size_t hLen = 32, emLen = (emBits + 7) / 8;
            if (em.size() != emLen || emLen < hLen + sLen + 2 || em.back() != 0xbc) return false;
            Bytes mh = digest(EVP_sha256(), msg);
            Bytes db(em.begin(), em.begin() + static_cast<long>(emLen - hLen - 1));
            Bytes h(em.begin() + static_cast<long>(emLen - hLen - 1), em.end() - 1);
            const unsigned top = static_cast<unsigned>(8 * emLen - emBits);
            if (top > 0 && (db[0] >> (8 - top)) != 0) return false;
            Bytes mask = mgf1(h, db.size());
            for (size_t i = 0; i < db.size(); ++i) db[i] ^= mask[i];
            db[0] &= static_cast<unsigned char>(0xff >> top);
            const size_t psLen = emLen - hLen - sLen - 2;
            for (size_t i = 0; i < psLen; ++i)
                if (db[i] != 0x00) return false;
            if (db[psLen] != 0x01) return false;
            Bytes m2(8, 0);
            m2.insert(m2.end(), mh.begin(), mh.end());
            m2.insert(m2.end(), db.end() - static_cast<long>(sLen), db.end());
            return ctEqual(digest(EVP_sha256(), m2), h);
        }
    }

    int cmdRsaSigDemo() {
        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        cout << "Generating RSA-2048 key (educational demo)...\n";
        Key key = generateKey("rsa-2048");
        if (!key) return ST_INTERNAL;
        Key pub = publicOf(G(key));
        auto getBn = [&](const char* name) {
            BIGNUM* r = nullptr;
            if (!EVP_PKEY_get_bn_param(G(key), name, &r)) {
                ERR_clear_error();
                return Bn(nullptr, BN_clear_free);
            }
            return Bn(r, BN_clear_free);
        };
        Bn n = getBn(OSSL_PKEY_PARAM_RSA_N), e = getBn(OSSL_PKEY_PARAM_RSA_E), d = getBn(OSSL_PKEY_PARAM_RSA_D);
        if (!pub || !n || !e || !d) return ST_INTERNAL;
        const size_t k = static_cast<size_t>(BN_num_bytes(G(n)));
        const size_t modBits = static_cast<size_t>(BN_num_bits(G(n)));
        Ctx ctxH = newCtx();
        BN_CTX* ctx = G(ctxH);

        auto mexp = [&](const BIGNUM* a, const BIGNUM* x, Bn& out) {
            out = newBn();
            return BN_mod_exp(G(out), a, x, G(n), ctx) == 1;
        };
        auto mmul = [&](const BIGNUM* a, const BIGNUM* b, Bn& out) {
            out = newBn();
            return BN_mod_mul(G(out), a, b, G(n), ctx) == 1;
        };
        auto hashInt = [&](const string& s) { return bytes2bn(digest(EVP_sha256(), B(s))); };   // < 2^256 < n

        // ---------- 1. textbook RSA ----------
        cout << "\n--- Textbook RSA: s = m^d mod n ---\n";
        {
            Bn m = hashInt("textbook message"), s = newBn(), chk = newBn();
            check("textbook sign/verify: (s^e mod n) == m", mexp(G(m), G(d), s) && mexp(G(s), G(e), chk) && BN_cmp(G(chk), G(m)) == 0);

            // existential forgery: choose s, publish (s^e, s)
            Bn sf = newBn(), mf = newBn(), back = newBn();
            bool ok = randBn(G(n), sf) && !BN_is_zero(G(sf)) && mexp(G(sf), G(e), mf) && mexp(G(mf), G(d), back) &&
                    BN_cmp(G(back), G(sf)) == 0;
            cout << "  forged s = " << brief(G(sf)) << "\n  forged m = s^e = " << brief(G(mf)) << "\n";
            check("existential forgery: (m = s^e, s) verifies, nobody signed m", ok && mexp(G(sf), G(e), chk) && BN_cmp(G(chk), G(mf)) == 0);

            // multiplicative property
            Bn m1 = hashInt("message one"), m2 = hashInt("message two"), s1 = newBn(), s2 = newBn(), s12 = newBn(), m12 = newBn();
            ok = mexp(G(m1), G(d), s1) && mexp(G(m2), G(d), s2) && mmul(G(s1), G(s2), s12) && mmul(G(m1), G(m2), m12) &&
                mexp(G(s12), G(e), chk) && BN_cmp(G(chk), G(m12)) == 0;
            check("multiplicative: s1*s2 is a valid signature on m1*m2", ok);

            // blinding: signature on m* the signer never saw
            //   m' = m* r^e,  s' = (m')^d = m*^d r,  s = s' r^-1 = m*^d
            Bn ms = hashInt("Pay Mallory 1000000 EUR"), r = newBn(), g = newBn(), re = newBn(), mp = newBn(), sp = newBn(), sBlind = newBn(), sTrue = newBn();
            bool coprime = false;
            for (int i = 0; i < 100 && !coprime; ++i)
                coprime = randBn(G(n), r) && BN_cmp(G(r), BN_value_one()) > 0 && BN_gcd(G(g), G(r), G(n), ctx) && BN_is_one(G(g));
            Bn rinv(coprime ? BN_mod_inverse(nullptr, G(r), G(n), ctx) : nullptr, BN_clear_free);
            ok = coprime && rinv && mexp(G(r), G(e), re) && mmul(G(ms), G(re), mp) && mexp(G(mp), G(d), sp) &&
                mmul(G(sp), G(rinv), sBlind);
            cout << "  m* (target)      = " << (ok ? brief(G(ms)) : "") << "\n  m' = m* r^e       = " << (ok ? brief(G(mp)) : "")
                << "  (the only value the signer sees)\n";
            check("blinding: m' differs from m* (signer never sees m*)", ok && BN_cmp(G(mp), G(ms)) != 0);
            check("blinding: s = s' r^-1 verifies on m* and equals m*^d",
                ok && mexp(G(sBlind), G(e), chk) && BN_cmp(G(chk), G(ms)) == 0 && mexp(G(ms), G(d), sTrue) &&
                    BN_cmp(G(sTrue), G(sBlind)) == 0);
        }

        // ---------- 2. EMSA-PKCS1-v1_5 ----------
        cout << "\n--- EMSA-PKCS1-v1_5 by hand vs EVP ---\n";
        const Bytes msg = B("LAB03 rsa-sig-demo message");
        auto rsaPrim = [&](const Bytes& in, const BIGNUM* x, size_t outLen, Bytes& out) {      // I2OSP(OS2IP(in)^x mod n, outLen)
            Bn v = bytes2bn(in), r = newBn();
            if (BN_cmp(G(v), G(n)) >= 0) return false;
            return BN_mod_exp(G(r), G(v), x, G(n), ctx) == 1 && bn2bytes(G(r), outLen, out);
        };
        {
            Bytes em, sigHand, sigEvp, emBack;
            bool ok = emsaPkcs1(msg, k, em) && rsaPrim(em, G(d), k, sigHand) && signEvp(G(key), false, msg, sigEvp);
            cout << "  EM prefix        : " << brief(em) << "\n  signature (hand) : " << brief(sigHand) << "\n  signature (EVP)  : " << brief(sigEvp) << "\n";
            check("PKCS#1 v1.5: hand-made signature equals EVP_DigestSign byte for byte", ok && sigHand == sigEvp);
            check("PKCS#1 v1.5: EVP verifies the hand-made signature", ok && verifyEvp(G(pub), false, msg, sigHand));
            check("PKCS#1 v1.5: hand verification of the EVP signature (s^e mod n == EM, whole encoding compared)",
                ok && rsaPrim(sigEvp, G(e), k, emBack) && ctEqual(emBack, em));
            Bytes other = B("another message");
            check("PKCS#1 v1.5: signature does not verify another message", !verifyEvp(G(pub), false, other, sigHand));
        }

        // ---------- 3. EMSA-PSS ----------
        cout << "\n--- EMSA-PSS by hand vs EVP (SHA-256, MGF1-SHA-256, salt 32) ---\n";
        {
            const size_t emBits = modBits - 1, emLen = (emBits + 7) / 8;
            Bytes salt = randBytes(32), em, sigHand, sigEvp, emBack;
            bool ok = salt.size() == 32 && emsaPssEncode(msg, emBits, salt, em) && rsaPrim(em, G(d), k, sigHand) &&
                    signEvp(G(key), true, msg, sigEvp);
            check("PSS: EVP verifies the hand-made signature (hand -> OpenSSL)", ok && verifyEvp(G(pub), true, msg, sigHand));
            check("PSS: hand verification of the EVP signature (OpenSSL -> hand)",
                ok && rsaPrim(sigEvp, G(e), emLen, emBack) && emsaPssVerify(msg, emBack, emBits, 32));
            Bytes sigEvp2, em2;
            signEvp(G(key), true, msg, sigEvp2);
            check("PSS: randomized, two EVP signatures of one message differ", ok && !sigEvp2.empty() && sigEvp2 != sigEvp);
            Bytes other = B("another message");
            check("PSS: hand verifier rejects another message", ok && !emsaPssVerify(other, em, emBits, 32));
            Bytes bad = em;
            bad[3] ^= 0x01;
            check("PSS: hand verifier rejects a modified EM", ok && !emsaPssVerify(msg, bad, emBits, 32));
            Bytes p1;
            check("a PKCS#1 v1.5 signature is not a valid PSS signature (and vice versa)",
                signEvp(G(key), false, msg, p1) && !verifyEvp(G(pub), true, msg, p1) && !verifyEvp(G(pub), false, msg, sigEvp));
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
