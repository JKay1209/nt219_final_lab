#include "ecies.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

#include "ec_keys.hpp"
#include "ec_math.hpp"
#include "x25519_edu.hpp"

using namespace std;

namespace ecies {

    const char LABEL[] = "LAB04-ECIES-HKDF-SHA256-AES256GCM-v1";
    const unsigned char MAGIC[4] = {'L', '3', 'P', 'K'};
    const int MODE_P256 = 0x03, MODE_X25519 = 0x04;
    const size_t NONCE_LEN = 12, TAG_LEN = 16, CHUNK = 64 * 1024, FIXED_HDR = 30;   // 30 + elen = header size
    const char* FAIL_MSG = "ERROR: decryption failed\n";

    int modeOf(const string& alg) { return alg == "P-256" ? MODE_P256 : alg == "X25519" ? MODE_X25519 : 0; }
    size_t elenOf(int mode) { return mode == MODE_P256 ? 65 : 32; }

    // enc(.): SEC 1 uncompressed (P-256) or raw 32 bytes (X25519)
    Bytes encPub(EVP_PKEY* k, int mode) {
        return mode == MODE_P256 ? ec_keys::ecPublic(k, false) : ec_keys::rawPublic(k);
    }

    // Z = ECDH(mine, peer); validate_peer = 1 (C-V1). All-zero X25519 output is refused by OpenSSL (C-V2).
    bool deriveZ(EVP_PKEY* mine, EVP_PKEY* peer, Bytes& z) {
        z.clear();
        PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr), EVP_PKEY_CTX_free);
        size_t len = 0;
        if (!c || EVP_PKEY_derive_init(G(c)) <= 0 || EVP_PKEY_derive_set_peer_ex(G(c), peer, 1) <= 0 ||
            EVP_PKEY_derive(G(c), nullptr, &len) <= 0 || len == 0 || len > 66) {
            ERR_clear_error();
            return false;
        }
        Bytes tmp(len, 0);
        if (EVP_PKEY_derive(G(c), tmp.data(), &len) <= 0) {
            OPENSSL_cleanse(tmp.data(), tmp.size());
            ERR_clear_error();
            return false;
        }
        tmp.resize(len);
        z = tmp;
        OPENSSL_cleanse(tmp.data(), tmp.size());
        return true;
    }

    // info = LABEL || 00 || enc(E) || enc(QR)
    Bytes makeInfo(const Bytes& encE, const Bytes& encR) {
        Bytes info(reinterpret_cast<const unsigned char*>(LABEL),
                reinterpret_cast<const unsigned char*>(LABEL) + strlen(LABEL));
        info.push_back(0x00);
        info.insert(info.end(), encE.begin(), encE.end());
        info.insert(info.end(), encR.begin(), encR.end());
        return info;
    }

    // K = HKDF-SHA256(IKM = Z, salt = empty, info, 32). Empty salt = HashLen zero bytes (RFC 5869).
    bool hkdfSha256(const Bytes& z, const Bytes& info, Bytes& key) {
        key.clear();
        EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
        if (!kdf) { ERR_clear_error(); return false; }
        unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> kc(EVP_KDF_CTX_new(kdf), EVP_KDF_CTX_free);
        EVP_KDF_free(kdf);
        if (!kc) { ERR_clear_error(); return false; }
        char dig[] = "SHA256";
        OSSL_PARAM prm[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, dig, 0),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(z.data()), z.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<unsigned char*>(info.data()), info.size()),
            OSSL_PARAM_construct_end()};
        Bytes k(32, 0);
        if (EVP_KDF_derive(G(kc), k.data(), k.size(), prm) <= 0) {
            OPENSSL_cleanse(k.data(), k.size());
            ERR_clear_error();
            return false;
        }
        key = k;
        OPENSSL_cleanse(k.data(), k.size());
        return true;
    }

    // AES-256-GCM, 12-byte nonce, header as AAD, streamed
    struct Gcm {
        CCtx c{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};

        bool init(bool enc, const Bytes& key, const Bytes& nonce, const Bytes& aad) {
            int l = 0;
            bool ok = c && key.size() == 32 && nonce.size() == NONCE_LEN &&
                    EVP_CipherInit_ex(G(c), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, enc ? 1 : 0) == 1 &&
                    EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(NONCE_LEN), nullptr) == 1 &&
                    EVP_CipherInit_ex(G(c), nullptr, nullptr, key.data(), nonce.data(), enc ? 1 : 0) == 1 &&
                    EVP_CipherUpdate(G(c), nullptr, &l, aad.data(), static_cast<int>(aad.size())) == 1;
            if (!ok) ERR_clear_error();
            return ok;
        }
        bool update(const unsigned char* in, size_t n, unsigned char* out) {
            int l = 0;
            bool ok = EVP_CipherUpdate(G(c), out, &l, in, static_cast<int>(n)) == 1 && static_cast<size_t>(l) == n;
            if (!ok) ERR_clear_error();
            return ok;
        }
        bool finishEnc(Bytes& tag) {
            unsigned char tmp[16];
            int l = 0;
            tag.assign(TAG_LEN, 0);
            bool ok = EVP_CipherFinal_ex(G(c), tmp, &l) == 1 && l == 0 &&
                    EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_LEN), tag.data()) == 1;
            if (!ok) ERR_clear_error();
            return ok;
        }
        bool finishDec(const Bytes& tag) {
            unsigned char tmp[16];
            int l = 0;
            bool ok = tag.size() == TAG_LEN &&
                    EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(TAG_LEN),
                                        const_cast<unsigned char*>(tag.data())) == 1 &&
                    EVP_CipherFinal_ex(G(c), tmp, &l) == 1;
            ERR_clear_error();
            return ok;
        }
    };

    // output is written to <out>.part and removed unless committed
    struct PartFile {
        string path;
        bool keep = false;
        ~PartFile() { if (!keep) removeFile(path); }
    };

    bool commit(const string& part, const string& out) {
        error_code ec;
        filesystem::rename(part, out, ec);
        return !ec;
    }


    // ================= ECDH =================
    bool ecdhCapable(const string& alg) {
        return alg == "P-256" || alg == "P-384" || alg == "secp256k1" || alg == "X25519";
    }

    int deriveShared(const string& privPath, const string& pubPath, Bytes& z, string& why) {
        z.clear();
        Key sk = loadKey(privPath, true);
        if (!sk) { 
            why = "cannot load private key";
             return ST_FORMAT; 
        }
        const string alg = keyAlg(G(sk));
        if (!ecdhCapable(alg)) {
            why = "private key must be P-256, P-384, secp256k1 or X25519";
            return ST_FORMAT;
        }

        Key pk = loadKey(pubPath, false);
        if (!pk) { 
            why = "cannot load peer public key"; 
            return ST_FORMAT; 
        }

        if (keyAlg(G(pk)) != alg) {
            why = "peer public key is not on the same curve/algorithm as the private key";
            return ST_FORMAT;
        }

        if (!deriveZ(G(sk), G(pk), z)) {              
            why = "key agreement failed (invalid or low-order peer public key)";
            return ST_CRYPTO;
        }
        return ST_OK;
    }

    int cmdDerive(const string& privPath, const string& pubPath, const string& outPath, bool hexOut) {
        if (!fileExists(privPath) || !fileExists(pubPath)) {
            cerr << "ERROR: file not found\n";
            return ST_IO;
        }
        Bytes z;
        Wipe wz{z};
        string why;
        int rc = deriveShared(privPath, pubPath, z, why);
        if (rc != ST_OK) {
            cerr << "ERROR: " << why << endl;
            return rc;
        }
        Bytes payload = hexOut ? Bytes(toHex(z).begin(), toHex(z).end()) : z;
        if (!writeFile(outPath, payload)) {
            cerr << "ERROR: cannot write output\n";
            return ST_IO;
        }
        cout << "Shared secret Z (" << z.size() << " bytes) -> " << outPath << endl
             << "WARNING: Z is the raw ECDH output, not uniformly random; derive an actual key "
                "with HKDF (or similar) before using it, never use Z directly as a symmetric key.\n";
        return ST_OK;
    }

    // ================= C-F1 =================
    int cmdEcdhSelfTest(const string& curveIn) {
        const string curve = ec_keys::canonical(curveIn);
        if (curve != "P-256" && curve != "P-384" && curve != "secp256k1") {
            cerr << "ERROR: --curve must be P-256, P-384 or secp256k1\n";
            return ST_USAGE;
        }
        ec_math::Curve c;
        if (!ec_math::loadCurve(curve, c)) return ST_INTERNAL;
        Key a = generateKey(curve), b = generateKey(curve);
        if (!a || !b) return ST_INTERNAL;

        // Z by hand: x(d * Q_peer) with the Task A group law
        auto hand = [&](EVP_PKEY* priv, EVP_PKEY* peer, Bytes& z) {
            BIGNUM* raw = nullptr;
            if (!EVP_PKEY_get_bn_param(priv, OSSL_PKEY_PARAM_PRIV_KEY, &raw)) { ERR_clear_error(); return false; }
            Bn d(raw, BN_clear_free);
            ec_math::Point Q, R;
            string why;
            if (ec_math::decode(c, toHex(ec_keys::ecPublic(peer, false)), Q, why) != ST_OK) return false;
            if (!ec_math::mul(c, G(d), Q, R, nullptr) || R.inf) return false;
            return bn2bytes(G(R.x), c.len, z);
        };

        Bytes z1, z2, z3, z4;
        Wipe w1{z1}, w2{z2}, w3{z3}, w4{z4};
        bool h1 = hand(G(a), G(b), z1), h2 = hand(G(b), G(a), z2);
        bool e1 = deriveZ(G(a), G(b), z3), e2 = deriveZ(G(b), G(a), z4);
        bool ok = true;
        auto check = [&](const string& name, bool v) {
            printTest(name, v);
            ok = ok && v;
        };
        check("ECDH by hand: d_A*Q_B == d_B*Q_A [" + curve + "]", h1 && h2 && !z1.empty() && z1 == z2);
        check("EVP_PKEY_derive: A->B == B->A [" + curve + "]", e1 && e2 && !z3.empty() && z3 == z4);
        check("hand-written Z == EVP_PKEY_derive [" + curve + "]", !z1.empty() && z1 == z3);
        cout << (ok ? "PASS\n" : "FAIL\n");
        return ok ? ST_OK : ST_CRYPTO;
    }

    // ================= C-F3 =================
    int cmdEncrypt(const string& pubPath, const string& inPath, const string& outPath, bool quiet) {
        if (!fileExists(pubPath) || !fileExists(inPath)) {
            cerr << "ERROR: file not found\n";
            return ST_IO;
        }

        Key rk = loadKey(pubPath, false);
        if (!rk) return ST_FORMAT;
        const string alg = keyAlg(G(rk));
        const int mode = modeOf(alg);
        if (!mode) {
            cerr << "ERROR: recipient key must be P-256 or X25519\n";
            return ST_FORMAT;
        }
        error_code ec;
        const uintmax_t size = filesystem::file_size(inPath, ec);
        if (ec) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        ifstream in(inPath, ios::binary);
        if (!in) { cerr << "ERROR: cannot read input\n"; return ST_IO; }

        // ephemeral key, Z, then erase e (C-S1)
        Key eph = generateKey(alg);
        if (!eph) return ST_INTERNAL;
        Bytes encE = encPub(G(eph), mode), encR = encPub(G(rk), mode);
        if (encE.size() != elenOf(mode) || encR.size() != elenOf(mode)) return ST_INTERNAL;
        Bytes z;
        Wipe wz{z};
        if (!deriveZ(G(eph), G(rk), z)) {
            cerr << "ERROR: key agreement failed (invalid recipient key)\n";
            return ST_FORMAT;
        }
        eph.reset();

        // K = HKDF(Z): Z itself is never used as a key (C-S2)
        Bytes key;
        Wipe wk{key};
        if (!hkdfSha256(z, makeInfo(encE, encR), key)) return ST_INTERNAL;
        OPENSSL_cleanse(z.data(), z.size());

        Bytes nonce = randBytes(NONCE_LEN);
        if (nonce.size() != NONCE_LEN) return ST_INTERNAL;

        Bytes hdr(MAGIC, MAGIC + 4);
        hdr.push_back(0x01);
        hdr.push_back(static_cast<unsigned char>(mode));
        putBE(hdr, 0, 2);
        putBE(hdr, encE.size(), 2);
        hdr.insert(hdr.end(), encE.begin(), encE.end());
        hdr.insert(hdr.end(), nonce.begin(), nonce.end());
        putBE(hdr, size, 8);

        Gcm g;
        if (!g.init(true, key, nonce, hdr)) return ST_INTERNAL;

        PartFile part{outPath + ".part"};
        ofstream out(part.path, ios::binary | ios::trunc);
        if (!out) { 
            cerr << "ERROR: cannot write output\n"; 
            return ST_IO; 
        }
        out.write(reinterpret_cast<const char*>(hdr.data()), static_cast<streamsize>(hdr.size()));

        Bytes buf(CHUNK), obuf(CHUNK);
        for (uintmax_t left = size; left > 0;) {
            const size_t n = static_cast<size_t>(min<uintmax_t>(left, CHUNK));
            in.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(n));
            if (static_cast<size_t>(in.gcount()) != n) { cerr << "ERROR: input changed or unreadable\n"; return ST_IO; }
            if (!g.update(buf.data(), n, obuf.data())) return ST_INTERNAL;
            out.write(reinterpret_cast<const char*>(obuf.data()), static_cast<streamsize>(n));
            left -= n;
        }
        Bytes tag;
        if (!g.finishEnc(tag)) 
            return ST_INTERNAL;
        out.write(reinterpret_cast<const char*>(tag.data()), static_cast<streamsize>(tag.size()));
        out.flush();
        if (!out) { 
            cerr << "ERROR: write failed\n"; 
            return ST_IO; 
        }
        out.close();
        if (!commit(part.path, outPath)) { 
            cerr << "ERROR: cannot create output\n"; 
            return ST_IO; 
        }
        part.keep = true;
        if (!quiet)
            cout << "Encrypted (mode " << mode << ", " << alg << ") -> " << outPath << endl;
        return ST_OK;
    }

    // ================= C-F4 =================
    int cmdDecrypt(const string& privPath, const string& inPath, const string& outPath, bool quiet) {
        if (!fileExists(privPath) || !fileExists(inPath)) {
            cerr << "ERROR: file not found\n";
            return ST_IO;
        }

        Key sk = loadKey(privPath, true);
        if (!sk) return ST_FORMAT;
        const string alg = keyAlg(G(sk));
        const int keyMode = modeOf(alg);
        if (!keyMode) {
            cerr << "ERROR: private key must be P-256 or X25519\n";
            return ST_FORMAT;
        }

        error_code ec;
        const uintmax_t total = filesystem::file_size(inPath, ec);
        if (ec) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        ifstream in(inPath, ios::binary);
        if (!in) { cerr << "ERROR: cannot read input\n"; return ST_IO; }

        // ----- header validation, before any cryptography -----
        Bytes hdr(10);
        if (total < 10) { cerr << "ERROR: malformed package\n"; return ST_FORMAT; }
        in.read(reinterpret_cast<char*>(hdr.data()), 10);
        if (!in) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        if (memcmp(hdr.data(), MAGIC, 4) != 0 || hdr[4] != 0x01 || hdr[7] != 0 || hdr[6] != 0) {
            cerr << "ERROR: malformed package (magic, version or reserved field)\n";
            return ST_FORMAT;
        }
        const int mode = hdr[5];
        if (mode != MODE_P256 && mode != MODE_X25519) { cerr << "ERROR: unknown package mode\n"; return ST_FORMAT; }
        if (mode != keyMode) { cerr << "ERROR: package mode does not match the key type\n"; return ST_FORMAT; }
        const size_t elen = static_cast<size_t>(getBE(hdr.data() + 8, 2));
        if (elen != elenOf(mode)) { cerr << "ERROR: invalid eph_pub length\n"; return ST_FORMAT; }
        if (total < FIXED_HDR + elen + TAG_LEN) { cerr << "ERROR: truncated package\n"; return ST_FORMAT; }

        Bytes rest(elen + NONCE_LEN + 8);
        in.read(reinterpret_cast<char*>(rest.data()), static_cast<streamsize>(rest.size()));
        if (!in) { cerr << "ERROR: cannot read input\n"; return ST_IO; }
        const Bytes eph(rest.begin(), rest.begin() + static_cast<long>(elen));
        const Bytes nonce(rest.begin() + static_cast<long>(elen), rest.begin() + static_cast<long>(elen + NONCE_LEN));
        const uint64_t ctLen = getBE(rest.data() + elen + NONCE_LEN, 8);
        if (ctLen > total || total != FIXED_HDR + elen + ctLen + TAG_LEN) {
            cerr << "ERROR: malformed package (length mismatch)\n";
            return ST_FORMAT;
        }
        hdr.insert(hdr.end(), rest.begin(), rest.end());                       // header = AAD

        // ----- validate eph_pub (on curve / not low order), then ECDH -----
        int st = ST_OK;
        string why;
        Key ek = ec_keys::importPublic(mode == MODE_P256 ? "P-256" : "X25519", eph, st, why);
        if (!ek) {
            cerr << "ERROR: invalid ephemeral public key (" << why << ")\n";
            return st == ST_USAGE ? ST_FORMAT : st;
        }
        Bytes z;
        Wipe wz{z};
        if (!deriveZ(G(sk), G(ek), z)) { cerr << FAIL_MSG; return ST_CRYPTO; }
        Bytes encR = encPub(G(sk), mode), key;
        Wipe wk{key};
        if (encR.size() != elen || !hkdfSha256(z, makeInfo(eph, encR), key)) return ST_INTERNAL;
        OPENSSL_cleanse(z.data(), z.size());

        Gcm g;
        if (!g.init(false, key, nonce, hdr)) return ST_INTERNAL;

        PartFile part{outPath + ".part"};
        ofstream out(part.path, ios::binary | ios::trunc);
        if (!out) { cerr << "ERROR: cannot write output\n"; return ST_IO; }
        Bytes buf(CHUNK), obuf(CHUNK);
        for (uint64_t left = ctLen; left > 0;) {
            const size_t n = static_cast<size_t>(min<uint64_t>(left, CHUNK));
            in.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(n));
            if (static_cast<size_t>(in.gcount()) != n) { cerr << FAIL_MSG; return ST_IO; }
            if (!g.update(buf.data(), n, obuf.data())) { cerr << FAIL_MSG; return ST_CRYPTO; }
            out.write(reinterpret_cast<const char*>(obuf.data()), static_cast<streamsize>(n));
            left -= n;
        }
        Bytes tag(TAG_LEN);
        in.read(reinterpret_cast<char*>(tag.data()), static_cast<streamsize>(TAG_LEN));
        if (!in) { cerr << FAIL_MSG; return ST_IO; }
        if (!g.finishDec(tag)) { cerr << FAIL_MSG; return ST_CRYPTO; }          // .part is removed by the guard
        out.flush();
        if (!out) { 
            cerr << "ERROR: write failed\n"; 
            return ST_IO; 
        }
        out.close();
        if (!commit(part.path, outPath)) { 
            cerr << "ERROR: cannot create output\n"; 
            return ST_IO; 
        }
        part.keep = true;
        if (!quiet)
            cout << "Decrypted -> " << outPath << endl;
        return ST_OK;
    }

    // ================= Self-test C-T1..C-T9 =================
    namespace {
        struct Silence {                                            // silences cout and cerr
            ostringstream o, e;
            streambuf *co, *ce;
            Silence() : co(cout.rdbuf(o.rdbuf())), ce(cerr.rdbuf(e.rdbuf())) {}
            ~Silence() { cout.rdbuf(co); cerr.rdbuf(ce); }
        };

        struct DirGuard {
            string dir;
            ~DirGuard() { error_code ec; filesystem::remove_all(dir, ec); }
        };

        bool makeFile(const string& path, size_t size) {
            ofstream f(path, ios::binary | ios::trunc);
            Bytes b(65536);
            size_t pos = 0;
            while (f && pos < size) {
                const size_t n = min(b.size(), size - pos);
                for (size_t i = 0; i < n; ++i) b[i] = static_cast<unsigned char>((pos + i) * 131 + 7);
                f.write(reinterpret_cast<const char*>(b.data()), static_cast<streamsize>(n));
                pos += n;
            }
            return static_cast<bool>(f);
        }

        bool fileEq(const string& a, const string& b) {
            ifstream x(a, ios::binary), y(b, ios::binary);
            if (!x || !y) return false;
            Bytes bx(65536), by(65536);
            while (true) {
                x.read(reinterpret_cast<char*>(bx.data()), static_cast<streamsize>(bx.size()));
                y.read(reinterpret_cast<char*>(by.data()), static_cast<streamsize>(by.size()));
                if (x.gcount() != y.gcount()) return false;
                if (x.gcount() == 0) return true;
                if (memcmp(bx.data(), by.data(), static_cast<size_t>(x.gcount())) != 0) return false;
            }
        }
    }

    int runSelfTest() {
        error_code ec;
        const string dir = (filesystem::temp_directory_path(ec) / "lab4_taskC_selftest").string();
        filesystem::remove_all(dir, ec);
        filesystem::create_directories(dir, ec);
        if (ec) { cerr << "Cannot create temp directory\n"; return ST_IO; }
        DirGuard guard{dir};

        int pass = 0, fail = 0;
        auto check = [&](const string& name, bool ok) {
            printTest(name, ok);
            (ok ? pass : fail)++;
        };

        // C-T1
        cout << "--- C-T1: ecdh-selftest ---\n";
        for (const char* cv : {"P-256", "P-384"}) {
            int rc;
            { Silence s; rc = cmdEcdhSelfTest(cv); }
            check(string("C-T1 ecdh-selftest ") + cv, rc == ST_OK);
        }

        // C-T2
        cout << "\n--- C-T2: x25519-selftest ---\n";
        {
            int rc;
            { Silence s; rc = x25519_edu::runSelfTest(); }
            check("C-T2 x25519-selftest", rc == ST_OK);
        }

        // keys: a recipient pair and a second ("wrong") pair per mode
        const char* ALGS[] = {"P-256", "X25519"};
        for (const char* alg : ALGS) {
            Key k1 = generateKey(alg), k2 = generateKey(alg);
            Silence s;
            if (k1) saveKeyFiles(dir + "/" + alg, G(k1));
            if (k2) saveKeyFiles(dir + "/" + alg + "_other", G(k2));
        }
        const string in = dir + "/in.bin", pkg = dir + "/p.pkg", res = dir + "/out.bin";

        auto roundTrip = [&](const string& kd, const char* pub, const char* priv, size_t size) {
            if (!makeFile(in, size)) return false;
            Silence s;
            int e = cmdEncrypt(kd + "/" + pub, in, pkg);
            int d = cmdDecrypt(kd + "/" + priv, pkg, res);
            return e == ST_OK && d == ST_OK && fileEq(in, res);
        };

        // C-T3
        cout << "\n--- C-T3: round trips ---\n";
        for (const char* alg : ALGS) {
            const string kd = dir + "/" + alg;
            bool all = true;
            for (size_t size : {size_t(0), size_t(1), size_t(100), size_t(70000)})
                for (const char* pub : {"public.pem", "public.der"})
                    for (const char* priv : {"private.pem", "private.der"})
                        all = all && roundTrip(kd, pub, priv, size);
            check(string("C-T3 ") + alg + ": PEM/DER matrix, sizes 0, 1, 100, 70000", all);
            check(string("C-T3 ") + alg + ": 50 MiB file", roundTrip(kd, "public.der", "private.der", size_t(50) << 20));
            removeFile(in);
            removeFile(res);
        }

        // package of a 100-byte file for each mode
        auto makePkg = [&](const char* alg, Bytes& out) {
            if (!makeFile(in, 100)) return false;
            Silence s;
            return cmdEncrypt(dir + "/" + alg + "/public.pem", in, pkg) == ST_OK && readFile(pkg, out);
        };
        auto tryDec = [&](const Bytes& data, const string& privPath) {        // -1 if an output was left behind
            const string m = dir + "/m.pkg", o = dir + "/m.out";
            writeFile(m, data);
            removeFile(o);
            removeFile(o + ".part");
            int rc;
            { Silence s; rc = cmdDecrypt(privPath, m, o); }
            return (fileExists(o) || fileExists(o + ".part")) ? -1 : rc;
        };

        Bytes p3, p4;
        const bool have = makePkg("P-256", p3) && makePkg("X25519", p4);
        check("package sizes = 30 + elen + 100 + 16", have && p3.size() == 30 + 65 + 100 + 16 && p4.size() == 30 + 32 + 100 + 16);

        // C-T4
        cout << "\n--- C-T4: two encryptions differ ---\n";
        for (const char* alg : ALGS) {
            Bytes a, b;
            bool ok = makePkg(alg, a) && makePkg(alg, b);
            const size_t elen = elenOf(modeOf(alg));
            ok = ok && a.size() == b.size() && a != b &&
                !equal(a.begin() + 10, a.begin() + 10 + static_cast<long>(elen), b.begin() + 10) &&           // eph_pub
                !equal(a.begin() + 10 + static_cast<long>(elen), a.begin() + 22 + static_cast<long>(elen),
                        b.begin() + 10 + static_cast<long>(elen));                                            // nonce
            check(string("C-T4 ") + alg + ": different eph_pub and nonce", ok);
        }

        // C-T5
        cout << "\n--- C-T5..C-T9: negative tests ---\n";
        const string p256 = dir + "/P-256/private.pem", x25519 = dir + "/X25519/private.pem";
        const string p256o = dir + "/P-256_other/private.pem", x25519o = dir + "/X25519_other/private.pem";
        if (have) {
            Bytes m = p3;
            m[10 + 64] ^= 0x01;
            check("C-T5 mode 3: bit flipped in eph_pub -> invalid point (3)", tryDec(m, p256) == ST_FORMAT);

            // C-T6
            m = p4;
            m[10 + 5] ^= 0x01;
            check("C-T6 mode 4: bit flipped in eph_pub -> decryption failed (4)", tryDec(m, x25519) == ST_CRYPTO);
            for (int pi = 0; pi < 2; ++pi) {
                const Bytes& src = pi == 0 ? p3 : p4;
                const string& priv = pi == 0 ? p256 : x25519;
                const size_t elen = pi == 0 ? 65 : 32;
                const string tag = pi == 0 ? "mode 3" : "mode 4";
                m = src; m[10 + elen + 3] ^= 0x01;
                check("C-T6 " + tag + ": bit flipped in nonce (4)", tryDec(m, priv) == ST_CRYPTO);
                m = src; m[30 + elen + 10] ^= 0x01;
                check("C-T6 " + tag + ": bit flipped in ciphertext (4)", tryDec(m, priv) == ST_CRYPTO);
                m = src; m.back() ^= 0x01;
                check("C-T6 " + tag + ": bit flipped in tag (4)", tryDec(m, priv) == ST_CRYPTO);
            }

            // C-T7
            m = p4;
            fill(m.begin() + 10, m.begin() + 42, 0);
            int rc = tryDec(m, x25519);
            check("C-T7 mode 4: eph_pub = 32 zero bytes rejected (3/4)", rc == ST_FORMAT || rc == ST_CRYPTO);

            // C-T8
            check("C-T8 mode 3 package with an X25519 key (3)", tryDec(p3, x25519) == ST_FORMAT);
            m = p3;
            m[8] = 0x00;
            m[9] = 33;
            check("C-T8 elen = 33 (3)", tryDec(m, p256) == ST_FORMAT);
            m = p3;
            m.pop_back();
            check("C-T8 truncated package (3)", tryDec(m, p256) == ST_FORMAT);

            // C-T9
            check("C-T9 mode 3: wrong private key (4)", tryDec(p3, p256o) == ST_CRYPTO);
            check("C-T9 mode 4: wrong private key (4)", tryDec(p4, x25519o) == ST_CRYPTO);
        } else {
            check("package creation", false);
        }

        cout << "\nSummary: " << pass << " passed, " << fail << " failed\n";
        return fail == 0 ? ST_OK : ST_CRYPTO;
    }
}
