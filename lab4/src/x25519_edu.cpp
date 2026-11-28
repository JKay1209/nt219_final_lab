#include "x25519_edu.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>

#include <iostream>
#include <utility>

using namespace std;

namespace x25519_edu {

    namespace {
        // little-endian bytes <-> BIGNUM
        Bn leToBn(const Bytes& le) {
            Bytes be(le.rbegin(), le.rend());
            return bytes2bn(be);
        }

        bool bnToLe(const BIGNUM* x, Bytes& out) {
            Bytes be;
            if (!bn2bytes(x, 32, be)) return false;
            out.assign(be.rbegin(), be.rend());
            return true;
        }

        // ---------- OpenSSL reference (cross-check only) ----------
        Key evpPriv(const Bytes& k) {
            return Key(EVP_PKEY_new_raw_private_key_ex(nullptr, "X25519", nullptr, k.data(), k.size()), EVP_PKEY_free);
        }

        Key evpPub(const Bytes& u) {
            return Key(EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, u.data(), u.size()), EVP_PKEY_free);
        }

        bool evpPublicOf(const Bytes& k, Bytes& out) {
            Key s = evpPriv(k);
            if (!s) { ERR_clear_error(); return false; }
            size_t len = 32;
            out.assign(32, 0);
            bool ok = EVP_PKEY_get_raw_public_key(G(s), out.data(), &len) == 1 && len == 32;
            ERR_clear_error();
            return ok;
        }

        // false when OpenSSL refuses (invalid peer or all-zero output)
        bool evpDerive(const Bytes& k, const Bytes& u, Bytes& out) {
            out.clear();
            Key s = evpPriv(k), p = evpPub(u);
            if (!s || !p) { ERR_clear_error(); return false; }
            PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, G(s), nullptr), EVP_PKEY_CTX_free);
            Bytes z(32, 0);
            size_t len = z.size();
            bool ok = c && EVP_PKEY_derive_init(G(c)) > 0 && EVP_PKEY_derive_set_peer(G(c), G(p)) > 0 &&
                    EVP_PKEY_derive(G(c), z.data(), &len) > 0 && len == 32;
            ERR_clear_error();
            if (ok) out = z;
            OPENSSL_cleanse(z.data(), z.size());
            return ok;
        }

        Bytes H(const char* hex) {
            Bytes b;
            fromHex(hex, b);
            return b;
        }
    }

    // ================= Montgomery ladder (RFC 7748, Section 5) =================
    bool scalarMult(const Bytes& kIn, const Bytes& uIn, Bytes& out) {
        out.clear();
        if (kIn.size() != 32 || uIn.size() != 32) {
            cerr << "x25519: k and u must be 32 bytes\n";
            return false;
        }
        Bytes k = kIn;
        Wipe wk{k};
        k[0] &= 248;                                    // clamp: multiple of the cofactor 8
        k[31] &= 127;
        k[31] |= 64;                                    // fixed bit length
        Bytes ub = uIn;
        ub[31] &= 0x7f;                                 // RFC 7748: mask the most significant bit of u

        Ctx ctxH = newCtx();
        BN_CTX* ctx = G(ctxH);
        Bn pH = newBn();
        BIGNUM* p = G(pH);
        CHK(BN_set_bit(p, 255) && BN_sub_word(p, 19));  // p = 2^255 - 19

        Bn x1 = leToBn(ub), x2 = newBn(), z2 = newBn(), x3 = newBn(), z3 = newBn();
        Bn a24 = newBn(), A = newBn(), AA = newBn(), B = newBn(), BB = newBn(), E = newBn();
        Bn C = newBn(), D = newBn(), DA = newBn(), CB = newBn(), t = newBn();
        CHK(BN_nnmod(G(x1), G(x1), p, ctx));
        CHK(BN_set_word(G(a24), 121665));               // (486662 - 2) / 4
        BN_one(G(x2));
        BN_zero(G(z2));
        CHK(BN_copy(G(x3), G(x1)));
        BN_one(G(z3));

        auto add = [&](Bn& r, Bn& a, Bn& b) { return BN_mod_add(G(r), G(a), G(b), p, ctx) == 1; };
        auto sub = [&](Bn& r, Bn& a, Bn& b) { return BN_mod_sub(G(r), G(a), G(b), p, ctx) == 1; };
        auto mul = [&](Bn& r, Bn& a, Bn& b) { return BN_mod_mul(G(r), G(a), G(b), p, ctx) == 1; };
        auto sqr = [&](Bn& r, Bn& a) { return BN_mod_sqr(G(r), G(a), p, ctx) == 1; };

        int swap = 0;
        for (int i = 254; i >= 0; --i) {
            const int kt = (k[static_cast<size_t>(i / 8)] >> (i % 8)) & 1;
            swap ^= kt;
            if (swap) { std::swap(x2, x3); std::swap(z2, z3); }      // cswap (educational: not constant-time)
            swap = kt;

            CHK(add(A, x2, z2));
            CHK(sqr(AA, A));
            CHK(sub(B, x2, z2));
            CHK(sqr(BB, B));
            CHK(sub(E, AA, BB));
            CHK(add(C, x3, z3));
            CHK(sub(D, x3, z3));
            CHK(mul(DA, D, A));
            CHK(mul(CB, C, B));
            CHK(add(t, DA, CB));
            CHK(sqr(x3, t));
            CHK(sub(t, DA, CB));
            CHK(sqr(t, t));
            CHK(mul(z3, x1, t));
            CHK(mul(x2, AA, BB));
            CHK(mul(t, a24, E));
            CHK(add(t, AA, t));
            CHK(mul(z2, E, t));
        }
        if (swap) { std::swap(x2, x3); std::swap(z2, z3); }

        if (BN_is_zero(G(z2))) {                        // z2^(p-2) = 0: RFC 7748 result is 0
            out.assign(32, 0);
            return true;
        }
        CHK(BN_mod_inverse(G(t), G(z2), p, ctx));
        CHK(mul(x2, x2, t));
        return bnToLe(G(x2), out);
    }

    bool publicKey(const Bytes& k, Bytes& out) {
        Bytes nine(32, 0);
        nine[0] = 9;
        return scalarMult(k, nine, out);
    }

    // ================= C-F2 / C-T2 =================
    int runSelfTest() {
        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        Bytes out;
        // RFC 7748 Section 5.2, first vector
        bool ok = scalarMult(H("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                            H("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), out) &&
                toHex(out) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
        check("RFC 7748 5.2 vector 1", ok);

        // RFC 7748 Section 5.2, one iteration with k = u = 9
        Bytes nine(32, 0);
        nine[0] = 9;
        ok = scalarMult(nine, nine, out) &&
            toHex(out) == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079";
        check("RFC 7748 5.2 one iteration (k = u = 9)", ok);

        // RFC 7748 Section 6.1
        const Bytes aPriv = H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        const Bytes bPriv = H("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        const string aPubHex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const string bPubHex = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const string sharedHex = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        Bytes aPub, bPub, s1, s2;
        bool pubs = publicKey(aPriv, aPub) && publicKey(bPriv, bPub);
        cout << "  Alice public : " << toHex(aPub) << "\n  Bob public   : " << toHex(bPub) << "\n";
        check("RFC 7748 6.1 Alice public key", pubs && toHex(aPub) == aPubHex);
        check("RFC 7748 6.1 Bob public key", pubs && toHex(bPub) == bPubHex);
        bool sh = pubs && scalarMult(aPriv, bPub, s1) && scalarMult(bPriv, aPub, s2);
        if (sh) cout << "  Shared secret: " << toHex(s1) << "\n";
        check("RFC 7748 6.1 shared secret (both directions)", sh && s1 == s2 && toHex(s1) == sharedHex);

        // cross-check with OpenSSL on the RFC keys
        Bytes ea, eb, es;
        check("EVP gives the same public keys and shared secret (RFC keys)",
            evpPublicOf(aPriv, ea) && evpPublicOf(bPriv, eb) && toHex(ea) == aPubHex && toHex(eb) == bPubHex &&
                evpDerive(aPriv, bPub, es) && toHex(es) == sharedHex);

        // random pairs
        bool rnd = true;
        for (int i = 0; i < 5 && rnd; ++i) {
            Bytes ka = randBytes(32), kb = randBytes(32);
            Wipe wa{ka}, wb{kb};
            Bytes pa, pb, z1, z2, epa, ez;
            rnd = ka.size() == 32 && kb.size() == 32 && publicKey(ka, pa) && publicKey(kb, pb) &&
                scalarMult(ka, pb, z1) && scalarMult(kb, pa, z2) && z1 == z2 && evpPublicOf(ka, epa) &&
                epa == pa && evpDerive(ka, pb, ez) && ez == z1;
            OPENSSL_cleanse(z1.data(), z1.size());
            OPENSSL_cleanse(z2.data(), z2.size());
            OPENSSL_cleanse(ez.data(), ez.size());
        }
        check("5 random pairs: ladder == EVP (public keys and shared secret)", rnd);

        // low-order input: ladder returns zeros, OpenSSL refuses
        {
            Bytes k = randBytes(32), zeros(32, 0), z, e;
            Wipe wk{k};
            bool lo = k.size() == 32 && scalarMult(k, zeros, z) && z == zeros && !evpDerive(k, zeros, e);
            check("u = 0 gives an all-zero output (ladder) and EVP refuses", lo);
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
