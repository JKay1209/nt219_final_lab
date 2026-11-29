#include "sigfile.hpp"
#include "ecdsa.hpp"
#include "eddsa.hpp"
#include "rsa_sig.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace std;

namespace sigfile {

    namespace {
        const Alg TABLE[] = {
            {0x01, "rsa-pkcs1-sha256", "RSA"},
            {0x02, "rsa-pss-sha256", "RSA"},
            {0x11, "ecdsa-p256-sha256", "P-256"},
            {0x12, "ecdsa-p384-sha384", "P-384"},
            {0x13, "ecdsa-secp256k1-sha256", "secp256k1"},
            {0x21, "ed25519", "Ed25519"},
            {0x22, "ed448", "Ed448"}};
        const char LABEL[] = "LAB03-SIG-v1";
        const size_t HDR = 42, MAX_SIG = 65535;

        // curve name for the ECDSA algorithm IDs (matches keyAlg()'s canonical names)
        const char* ecdsaCurve(unsigned char id) {
            switch (id) {
                case 0x11: return "P-256";
                case 0x12: return "P-384";
                case 0x13: return "secp256k1";
                default: return nullptr;
            }
        }

        // ---- extension points for Task F (EdDSA) ----
        // sign: ST_OK, ST_USAGE (not implemented yet) or ST_INTERNAL
        int signDispatch(const Alg& a, EVP_PKEY* priv, const Bytes& tbs, Bytes& sig) {
            switch (a.id) {
                case 0x01: return rsa_sig::signEvp(priv, false, tbs, sig) ? ST_OK : ST_INTERNAL;
                case 0x02: return rsa_sig::signEvp(priv, true, tbs, sig) ? ST_OK : ST_INTERNAL;
                case 0x11:
                case 0x12:
                case 0x13:
                    return ecdsa::signEvp(priv, ecdsaCurve(a.id), tbs, sig) ? ST_OK : ST_INTERNAL;
                case 0x21:
                case 0x22: return eddsa::signEvp(priv, tbs, sig) ? ST_OK : ST_INTERNAL;
                default:
                    cerr << "ERROR: " << a.name << " is implemented in Task F\n";
                    return ST_USAGE;
            }
        }

        // verify: 1 valid, 0 invalid, -1 algorithm not implemented yet
        // strict only affects ECDSA (E-F2): a high-s signature is rejected instead of warned about.
        int verifyDispatch(const Alg& a, EVP_PKEY* pub, const Bytes& tbs, const Bytes& sig, bool strict) {
            switch (a.id) {
                case 0x01: return rsa_sig::verifyEvp(pub, false, tbs, sig) ? 1 : 0;
                case 0x02: return rsa_sig::verifyEvp(pub, true, tbs, sig) ? 1 : 0;
                case 0x11:
                case 0x12:
                case 0x13: {
                    bool highS = false;
                    bool ok = ecdsa::verifyEvp(pub, ecdsaCurve(a.id), tbs, sig, strict, highS);
                    if (ok && highS) cerr << "WARNING: high-s (malleable) signature accepted; re-run with --strict to reject it\n";
                    return ok ? 1 : 0;
                }
                case 0x21:
                case 0x22: return eddsa::verifyEvp(pub, tbs, sig) ? 1 : 0;
                default: return -1;
            }
        }

        // write to <out>.part, then rename
        int writeOut(const string& out, const Bytes& data, bool force) {
            const string part = out + ".part";
            if (!writeFile(part, data)) {
                removeFile(part);
                cerr << "ERROR: cannot write " << out << "\n";
                return ST_IO;
            }
            error_code ec;
            if (fileExists(out)) {
                if (!force) { removeFile(part); cerr << "ERROR: output already exists: " << out << " (use --force)\n"; return ST_IO; }
                filesystem::remove(out, ec);
            }
            filesystem::rename(part, out, ec);
            if (ec) { removeFile(part); cerr << "ERROR: cannot create " << out << "\n"; return ST_IO; }
            return ST_OK;
        }
    }

    // ================= Container =================
    const Alg* byId(unsigned char id) {
        for (const Alg& a : TABLE)
            if (a.id == id) return &a;
        return nullptr;
    }

    const Alg* byName(const string& name) {
        for (const Alg& a : TABLE)
            if (name == a.name) return &a;
        return nullptr;
    }

    bool keyMatches(const Alg& a, EVP_PKEY* k) {
        if (!k) return false;
        if (string(a.key) == "RSA") return EVP_PKEY_is_a(k, "RSA") == 1 && EVP_PKEY_get_bits(k) >= 2048;
        return keyAlg(k) == a.key;
    }

    int parse(const Bytes& f, Container& c, string& why) {
        if (f.size() < HDR) { why = "truncated container"; return ST_FORMAT; }
        if (memcmp(f.data(), "L3SG", 4) != 0) { why = "bad magic"; return ST_FORMAT; }
        if (f[4] != 0x01) { why = "unsupported version"; return ST_FORMAT; }
        if (f[6] != 0 || f[7] != 0) { why = "reserved bytes are not zero"; return ST_FORMAT; }
        if (!byId(f[5])) { why = "unknown algorithm ID"; return ST_FORMAT; }
        const size_t sl = static_cast<size_t>(getBE(f.data() + 40, 2));
        if (sl == 0 || f.size() != HDR + sl) { why = "size does not match sig_len"; return ST_FORMAT; }
        c.alg = f[5];
        c.keyId.assign(f.begin() + 8, f.begin() + 40);
        c.sig.assign(f.begin() + static_cast<long>(HDR), f.end());
        return ST_OK;
    }

    Bytes serialize(unsigned char alg, const Bytes& keyId, const Bytes& sig) {
        Bytes f = {'L', '3', 'S', 'G', 0x01, alg, 0x00, 0x00};
        f.insert(f.end(), keyId.begin(), keyId.end());
        putBE(f, sig.size(), 2);
        f.insert(f.end(), sig.begin(), sig.end());
        return f;
    }

    bool buildTbs(unsigned char alg, const Bytes& keyId, const Bytes& fileDigest, Bytes& tbs) {
        tbs.clear();
        if (keyId.size() != 32 || fileDigest.size() != 64) return false;
        tbs.assign(reinterpret_cast<const unsigned char*>(LABEL), reinterpret_cast<const unsigned char*>(LABEL) + strlen(LABEL));
        tbs.push_back(0x00);
        tbs.push_back(0x01);                                  // bytes [4,40): version, alg, reserved, key_id
        tbs.push_back(alg);
        tbs.push_back(0x00);
        tbs.push_back(0x00);
        tbs.insert(tbs.end(), keyId.begin(), keyId.end());
        tbs.insert(tbs.end(), fileDigest.begin(), fileDigest.end());
        return tbs.size() == 113;
    }

    // ================= D-F1 =================
    int cmdSign(const string& algName, const string& privPath, const string& inPath, const string& outPath, bool force) {
        const Alg* a = byName(algName);
        if (!a) {
            cerr << "ERROR: --alg must be one of:";
            for (const Alg& x : TABLE) cerr << " " << x.name;
            cerr << "\n";
            return ST_USAGE;
        }
        if (!fileExists(privPath) || !fileExists(inPath)) { cerr << "ERROR: file not found\n"; return ST_IO; }
        if (!force && fileExists(outPath)) {
            cerr << "ERROR: output already exists: " << outPath << " (use --force)\n";
            return ST_IO;
        }
        Key sk = loadKey(privPath, true);
        if (!sk) return ST_FORMAT;
        if (!keyMatches(*a, G(sk))) { cerr << "ERROR: key type does not match " << a->name << "\n"; return ST_FORMAT; }

        Bytes keyId = keyIdBytes(G(sk)), fd, tbs, sig;
        if (keyId.size() != 32) return ST_INTERNAL;
        if (!hashFile(inPath, EVP_sha512(), fd)) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        if (!buildTbs(a->id, keyId, fd, tbs)) return ST_INTERNAL;

        int rc = signDispatch(*a, G(sk), tbs, sig);
        if (rc != ST_OK) return rc;
        if (sig.empty() || sig.size() > MAX_SIG) return ST_INTERNAL;
        Key pk = rsa_sig::publicOf(G(sk));                    // never output a signature that does not verify
        if (!pk || verifyDispatch(*a, G(pk), tbs, sig, false) != 1) {
            cerr << "ERROR: self-check of the new signature failed\n";
            return ST_INTERNAL;
        }

        rc = writeOut(outPath, serialize(a->id, keyId, sig), force);
        if (rc != ST_OK) return rc;
        cout << "Signed (" << a->name << ", " << sig.size() << " bytes) -> " << outPath << "\nKey ID    : " << toHex(keyId) << "\n";
        return ST_OK;
    }

    // ================= D-F2 =================
    int cmdVerify(const string& pubPath, const string& inPath, const string& sigPath, bool strict) {
        if (!fileExists(pubPath) || !fileExists(inPath) || !fileExists(sigPath)) { cerr << "ERROR: file not found\n"; return ST_IO; }

        // D-V1: parse everything before any cryptography
        Bytes raw;
        if (!readFile(sigPath, raw, HDR + MAX_SIG)) { cerr << "ERROR: signature file unreadable or too large\n"; return ST_FORMAT; }
        Container c;
        string why;
        if (parse(raw, c, why) != ST_OK) { cerr << "ERROR: malformed signature file (" << why << ")\n"; return ST_FORMAT; }
        const Alg* a = byId(c.alg);

        Key pk = loadKey(pubPath, false);
        if (!pk) return ST_FORMAT;

        // D-V2 / D-S1: the key decides, alg alone is never trusted
        if (!keyMatches(*a, G(pk))) {
            cout << "INVALID: key type does not match algorithm " << a->name << "\n";
            return ST_FORMAT;
        }
        if (!ctEqual(c.keyId, keyIdBytes(G(pk)))) {
            cout << "INVALID: key ID mismatch\n";
            return ST_CRYPTO;
        }
        Bytes fd, tbs;
        if (!hashFile(inPath, EVP_sha512(), fd)) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        if (!buildTbs(c.alg, c.keyId, fd, tbs)) return ST_INTERNAL;

        const int v = verifyDispatch(*a, G(pk), tbs, c.sig, strict);
        if (v < 0) { cerr << "ERROR: " << a->name << " is implemented in Task F\n"; return ST_USAGE; }
        if (v == 1) { cout << "VALID\n"; return ST_OK; }
        cout << "INVALID\n";
        return ST_CRYPTO;
    }

    // ================= Self-test D-T1..D-T7 =================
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
        const string dir = (filesystem::temp_directory_path(ec) / "lab4_taskD_selftest").string();
        filesystem::remove_all(dir, ec);
        filesystem::create_directories(dir, ec);
        if (ec) { cerr << "Cannot create temp directory\n"; return ST_IO; }
        DirGuard guard{dir};

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        // D-T1
        cout << "--- D-T1: rsa-sig-demo ---\n";
        {
            int rc;
            { Silence s; rc = rsa_sig::cmdRsaSigDemo(); }
            check("D-T1 rsa-sig-demo (forgeries, PKCS#1 v1.5 by hand == EVP, PSS cross-verified)", rc == ST_OK);
        }

        // keys: RSA A, RSA B, Ed25519
        const char* NAMES[] = {"A", "B", "ED"};
        const char* ALGS[] = {"rsa-2048", "rsa-2048", "Ed25519"};
        for (int i = 0; i < 3; ++i) {
            Key k = generateKey(ALGS[i]);
            Silence s;
            if (k) saveKeyFiles(dir + "/" + NAMES[i], G(k));
        }
        const string A = dir + "/A/", Bk = dir + "/B/", ED = dir + "/ED/";
        const string msg = dir + "/msg.bin", msg2 = dir + "/msg2.bin", sigP = dir + "/p.sig", sigS = dir + "/s.sig";
        Bytes data(10000);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<unsigned char>(i * 31 + 5);
        writeFile(msg, data);

        auto sign = [&](const char* alg, const string& priv, const string& out) {
            Silence s;
            return cmdSign(alg, priv, msg, out, true);
        };
        auto verify = [&](const string& pub, const string& in, const string& sig) {
            Silence s;
            return cmdVerify(pub, in, sig);
        };

        // D-T2
        cout << "\n--- D-T2..D-T7 ---\n";
        for (const char* alg : {"rsa-pkcs1-sha256", "rsa-pss-sha256"}) {
            bool all = true;
            for (const char* pr : {"private.pem", "private.der"})
                for (const char* pb : {"public.pem", "public.der"})
                    all = all && sign(alg, A + pr, sigP) == ST_OK && verify(A + pb, msg, sigP) == ST_OK;
            check(string("D-T2 ") + alg + ": sign/verify, PEM/DER keys, VALID", all);
        }

        // D-T3
        {
            Bytes x, y;
            bool ok = sign("rsa-pkcs1-sha256", A + "private.pem", sigP) == ST_OK && readFile(sigP, x) &&
                    sign("rsa-pkcs1-sha256", A + "private.pem", sigS) == ST_OK && readFile(sigS, y);
            check("D-T3 PKCS#1 v1.5: identical signatures for the same file", ok && x == y);
            ok = sign("rsa-pss-sha256", A + "private.pem", sigP) == ST_OK && readFile(sigP, x) &&
                sign("rsa-pss-sha256", A + "private.pem", sigS) == ST_OK && readFile(sigS, y);
            check("D-T3 PSS: different signatures for the same file", ok && x != y);
        }

        // D-T4
        Bytes p1, p2;
        bool have = sign("rsa-pkcs1-sha256", A + "private.pem", sigP) == ST_OK && sign("rsa-pss-sha256", A + "private.pem", sigS) == ST_OK &&
                    readFile(sigP, p1) && readFile(sigS, p2);
        check("D-T4 setup: containers 42 + 256 bytes", have && p1.size() == 42 + 256 && p2.size() == 42 + 256);
        const string mod = dir + "/mod.sig";
        auto verifyMod = [&](const Bytes& c, const string& pub, const string& file) {
            writeFile(mod, c);
            return verify(pub, file, mod);
        };
        if (have) {
            Bytes d2 = data;
            d2[1234] ^= 0x01;
            writeFile(msg2, d2);
            check("D-T4 one byte of the file changed -> INVALID (4)", verify(A + "public.pem", msg2, sigP) == ST_CRYPTO);
            Bytes m = p1;
            m[42 + 10] ^= 0x01;
            check("D-T4 one byte of the signature changed -> INVALID (4)", verifyMod(m, A + "public.pem", msg) == ST_CRYPTO);
            m = p1;
            m[8 + 3] ^= 0x01;
            check("D-T4 one byte of key_id changed -> INVALID (4)", verifyMod(m, A + "public.pem", msg) == ST_CRYPTO);
            m = p1; m[5] = 0x02;
            Bytes m3 = p2; m3[5] = 0x01;
            check("D-T4 alg 0x01 <-> 0x02 swapped -> INVALID (4)",
                verifyMod(m, A + "public.pem", msg) == ST_CRYPTO && verifyMod(m3, A + "public.pem", msg) == ST_CRYPTO);

            // D-T5
            check("D-T5 verify with another RSA public key -> INVALID, key ID mismatch (4)", verify(Bk + "public.pem", msg, sigP) == ST_CRYPTO);

            // D-T6
            m = p1; m.pop_back();
            bool t = verifyMod(m, A + "public.pem", msg) == ST_FORMAT;
            m = p1; m.push_back(0);
            t = t && verifyMod(m, A + "public.pem", msg) == ST_FORMAT;
            m = Bytes(p1.begin(), p1.begin() + 20);
            t = t && verifyMod(m, A + "public.pem", msg) == ST_FORMAT;
            check("D-T6 truncated / extra-byte containers -> format error (3)", t);
            m = p1; m[4] = 0x02;
            check("D-T6 version = 2 -> format error (3)", verifyMod(m, A + "public.pem", msg) == ST_FORMAT);
            m = p1; m[5] = 0x7f;
            check("D-T6 unknown alg = 0x7F -> format error (3)", verifyMod(m, A + "public.pem", msg) == ST_FORMAT);
            m = p1; m[0] = 'X';
            Bytes m4 = p1; m4[6] = 0x01;
            check("D-T6 bad magic / reserved != 0 -> format error (3)",
                verifyMod(m, A + "public.pem", msg) == ST_FORMAT && verifyMod(m4, A + "public.pem", msg) == ST_FORMAT);
            check("D-T6 Ed25519 key with alg = 0x01 -> type error (3)", verify(ED + "public.pem", msg, sigP) == ST_FORMAT);
            m = p1; m[5] = 0x21;
            check("D-T6/D-S1 RSA key with alg = 0x21 -> type mismatch, not tried as Ed25519 (3)",
                verifyMod(m, A + "public.pem", msg) == ST_FORMAT);

            // D-T7: what `openssl dgst -sha256 -sign` does to the TBS bytes (EVP_PKEY_sign over SHA-256(TBS), PKCS#1 v1.5)
            Container c;
            string why;
            Key sk = loadKey(A + "private.pem", true), pk = loadKey(A + "public.pem", false);
            Bytes fd, tbs, ext;
            bool ok = sk && pk && parse(p1, c, why) == ST_OK && hashFile(msg, EVP_sha512(), fd) &&
                    buildTbs(c.alg, c.keyId, fd, tbs) && tbs.size() == 113;
            if (ok) {
                Bytes th = digest(EVP_sha256(), tbs);
                PCtx pc(EVP_PKEY_CTX_new_from_pkey(nullptr, G(sk), nullptr), EVP_PKEY_CTX_free);
                size_t len = 0;
                ok = pc && EVP_PKEY_sign_init(G(pc)) > 0 && EVP_PKEY_CTX_set_rsa_padding(G(pc), RSA_PKCS1_PADDING) > 0 &&
                    EVP_PKEY_CTX_set_signature_md(G(pc), EVP_sha256()) > 0 &&
                    EVP_PKEY_sign(G(pc), nullptr, &len, th.data(), th.size()) > 0;
                if (ok) {
                    ext.resize(len);
                    ok = EVP_PKEY_sign(G(pc), ext.data(), &len, th.data(), th.size()) > 0;
                    ext.resize(len);
                }
                ERR_clear_error();
            }
            check("D-T7 external-style signature over the 113-byte TBS verifies with EVP_DigestVerify and equals ours",
                ok && rsa_sig::verifyEvp(G(pk), false, tbs, ext) && ext == c.sig);
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}