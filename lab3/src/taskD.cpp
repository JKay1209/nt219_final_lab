// Task D: hybrid file encryption  RSA-OAEP (SHA-256) key transport + AES-256-GCM
//
// Package format, version 1 (big-endian):
//   off 0        magic      4   "L2PK"
//   off 4        version    1   0x01
//   off 5        mode       1   0x01 = RSA-OAEP-SHA256 key transport
//   off 6        reserved   2   0x0000
//   off 8        klen       2   length of wrapped key (= modulus bytes k)
//   off 10       wrapped    klen
//   off 10+klen  nonce      12
//   off 22+klen  ct_len     8
//   off 30+klen  ciphertext ct_len
//   end-16       tag        16
// Header H = bytes [0, 30+klen) is the AAD of AES-GCM.

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <sstream>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "taskB.hpp"
#include "taskD.hpp"

using namespace std;

// =============== Helpers ================
void taskD::showMenu() {
    cout << "\n================================================\n"
         << "Select mode (1-6):\n"
         << " 1: Generate RSA key files (PEM & DER)\n"
         << " 2: View key file\n"
         << " 3: Encrypt file (RSA-OAEP + AES-256-GCM)\n"
         << " 4: Decrypt file\n"
         << " 5: Tamper tool (make a corrupted package)\n"
         << " 6: Self-test (D-T1 .. D-T10)\n"
         << " 0: Exit\n"
         << "===============================================\n\n"
         << "Mode: ";
}

size_t taskD::modulusBytes(EVP_PKEY* k) {
    return static_cast<size_t>(EVP_PKEY_get_bits(k) + 7) / 8;
}

// mode 1: writes private/public .pem/.der into the current directory
bool taskD::genKeyFiles(int bits, const string& dir, bool quiet) {
    if (bits != 2048 && bits != 3072 && bits != 4096) {
        cerr << "Bits must be 2048, 3072 or 4096\n";
        return false;
    }

    // dir empty -> current directory; the directory is created if it does not exist
    error_code ec;
    filesystem::path base = dir.empty() ? filesystem::current_path(ec) : filesystem::path(dir);
    filesystem::create_directories(base, ec);
    if (ec) {
        cerr << "Cannot create directory: " << base.string() << endl;
        return false;
    }
    base = filesystem::absolute(base, ec);

    Key key(EVP_RSA_gen(static_cast<unsigned int>(bits)), EVP_PKEY_free);
    if (!key) {
        ERR_print_errors_fp(stderr);
        return false;
    }

    string priPem = (base / "private.pem").string();
    string priDer = (base / "private.der").string();
    string pubPem = (base / "public.pem").string();
    string pubDer = (base / "public.der").string();

    bool ok = ::saveKey(priPem, G(key), true, true) && 
              ::saveKey(priDer, G(key), true, false) &&
              ::saveKey(pubPem, G(key), false, true) && 
              ::saveKey(pubDer, G(key), false, false);

    // private key files: owner read/write only (POSIX)
    for (const string& f : {priPem, priDer})
        filesystem::permissions(f, filesystem::perms::owner_read | filesystem::perms::owner_write,
                                filesystem::perm_options::replace, ec);
    if (ok && !quiet) {
        cout << "-- Saved in: " << base.string() << " --\n";
        for (const char* f : {"private.pem", "private.der", "public.pem", "public.der"})
            cout << "   " << (base / f).string() << "\n";
    }
    return ok;
}

// ================= RSA-OAEP (SHA-256, MGF1-SHA-256) =================
// enc = true: encrypt with public key, false: decrypt with private key
bool taskD::oaep(bool enc, EVP_PKEY* key, const Bytes& in, Bytes& out, const string& label) {
    out.clear();
    PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr), EVP_PKEY_CTX_free);
    size_t len = 0;
    // hash and MGF1 hash are set explicitly (the default would be SHA-1)
    if (!c || (enc ? EVP_PKEY_encrypt_init(G(c)) : EVP_PKEY_decrypt_init(G(c))) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(G(c), RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(G(c), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(G(c), EVP_sha256()) <= 0) {
        ERR_clear_error();
        return false;
    }
    if (!label.empty()) {
        if (label.size() > INT_MAX) return false;
        // set0 transfers ownership to the context only on success.
        void* copy = OPENSSL_memdup(label.data(), label.size());
        if (!copy || EVP_PKEY_CTX_set0_rsa_oaep_label(G(c), copy, static_cast<int>(label.size())) <= 0) {
            OPENSSL_free(copy);
            ERR_clear_error();
            return false;
        }
    }
    auto op = enc ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
    if (op(G(c), nullptr, &len, in.data(), in.size()) <= 0) {
        ERR_clear_error();
        return false;
    }
    out.assign(len, 0);
    if (op(G(c), out.data(), &len, in.data(), in.size()) <= 0) {
        OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        ERR_clear_error();
        return false;
    }
    out.resize(len);
    return true;
}

// ================= AES-256-GCM (streaming) =================
// Processes len bytes from `in` to `out`, AAD = H.
// enc: the tag is written to `tag`.  dec: the tag is read from `tag`; a wrong tag gives ST_CRYPTO.
int taskD::gcm(bool enc, const Bytes& K, const unsigned char* nonce, const Bytes& H,
               istream& in, uint64_t len, ostream& out, unsigned char* tag) {
    CCtx c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    if (!c || EVP_CipherInit_ex2(G(c), EVP_aes_256_gcm(), K.data(), nonce, enc ? 1 : 0, nullptr) != 1 ||
        EVP_CipherUpdate(G(c), nullptr, &n, H.data(), static_cast<int>(H.size())) != 1) {     // AAD
        ERR_clear_error();
        return ST_INTERNAL;
    }

    Bytes ibuf(CHUNK), obuf(CHUNK + 16);
    Wipe w1{ibuf}, w2{obuf};
    for (uint64_t done = 0; done < len;) {
        size_t want = static_cast<size_t>(min<uint64_t>(CHUNK, len - done));
        in.read(reinterpret_cast<char*>(ibuf.data()), static_cast<streamsize>(want));
        if (static_cast<size_t>(in.gcount()) != want)
            return ST_IO;
        if (EVP_CipherUpdate(G(c), obuf.data(), &n, ibuf.data(), static_cast<int>(want)) != 1) {
            ERR_clear_error();
            return ST_INTERNAL;
        }
        out.write(reinterpret_cast<const char*>(obuf.data()), n);
        done += want;
    }

    if (!enc && EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(TAG_LEN), tag) != 1)
        return ST_INTERNAL;
    if (EVP_CipherFinal_ex(G(c), obuf.data(), &n) != 1) {          // for decryption this checks the tag
        ERR_clear_error();
        return enc ? ST_INTERNAL : ST_CRYPTO;
    }
    if (enc && EVP_CIPHER_CTX_ctrl(G(c), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_LEN), tag) != 1)
        return ST_INTERNAL;
    return ST_OK;
}

// Automatic RSA-OAEP / JSON envelope
// Write inside a private directory beside the destination. A hard link
// publishes the finished file only if the destination does not exist.
static bool saveNew(const string& path, const Bytes& data, EVP_PKEY* key = nullptr,
                    bool priv = false, bool pem = false) {
    Bytes id = randBytes(16);
    if (id.empty()) return false;
    filesystem::path dir = filesystem::path(path).parent_path() / (".rsa-" + toHex(id));
    error_code ec;
    if (!filesystem::create_directory(dir, ec)) return false;
    filesystem::permissions(dir, filesystem::perms::owner_all, ec);
    string tmp = (dir / "data").string();
    bool ok = !ec && (key ? saveKey(tmp, key, priv, pem) : writeFile(tmp, data));
    if (ok) {
        filesystem::permissions(tmp, filesystem::perms::owner_read | filesystem::perms::owner_write, ec);
        if (!ec) filesystem::create_hard_link(tmp, path, ec);
        ok = !ec;
    }
    removeFile(tmp);
    filesystem::remove(dir, ec);
    return ok;
}

int taskD::keygen(int bits, const string& pub, const string& priv) {
    if (filesystem::path(pub).extension() != ".pem" || filesystem::path(priv).extension() != ".pem") {
        cerr << "Expected two .pem output paths\n";
        return ST_USAGE;
    }
    vector<string> paths = {pub, filesystem::path(pub).replace_extension(".der").string(),
                            priv, filesystem::path(priv).replace_extension(".der").string(),
                            filesystem::path(pub).replace_extension(".json").string()};
    for (const auto& p : paths)
        if (fileExists(p)) { cerr << "Output exists\n"; return ST_IO; }

    Key key = taskB::genKey(bits);
    if (!key) { cerr << "Key generation failed\n"; return ST_INTERNAL; }
    time_t now = time(nullptr);
    char date[32];
    tm* utc = gmtime(&now);
    if (!utc || !strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%SZ", utc)) return ST_INTERNAL;
    string meta = "{\"creation_time\":\"" + string(date) + "\",\"modulus_bits\":" +
                  to_string(bits) + ",\"hash\":\"SHA-256\"}\n";
    for (size_t i = 0; i < paths.size(); ++i) {
        bool ok = i == 4 ? saveNew(paths[i], Bytes(meta.begin(), meta.end()))
                         : saveNew(paths[i], {}, G(key), i >= 2, i % 2 == 0);
        if (!ok) {
            for (size_t j = 0; j < i; ++j) removeFile(paths[j]);
            cerr << "Cannot create key files\n";
            return ST_IO;
        }
    }
    cout << "RSA-" << bits << " PEM, DER and metadata saved\n";
    return ST_OK;
}

static string base64(const Bytes& b) {
    string s(4 * ((b.size() + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(s.data()), b.data(), static_cast<int>(b.size()));
    s.resize(n);
    return s;
}

static bool unbase64(const string& s, Bytes& b) {
    if (s.empty() || s.size() % 4 || s.size() > INT_MAX) return false;
    b.resize(s.size() / 4 * 3);
    int n = EVP_DecodeBlock(b.data(), reinterpret_cast<const unsigned char*>(s.data()), static_cast<int>(s.size()));
    if (n <= 0) return false;
    if (s.back() == '=') --n;
    if (s[s.size()-2] == '=') --n;
    if (n < 0) return false;
    b.resize(n);
    return base64(b) == s;
}

// Wire format: canonical JSON, one LF, binary ciphertext.
// Authenticate the exact JSON prefix before the tag field.
static string prefix(int bits) {
    return "{\"mode\":\"RSA-OAEP-AES-GCM\",\"rsa_modulus\":" + to_string(bits) +
           ",\"hash\":\"SHA-256\",\"wrapped_key\":\"";
}

static bool field(const string& line, size_t& pos, const string& start, size_t len, Bytes& value) {
    if (line.compare(pos, start.size(), start) != 0) return false;
    pos += start.size();
    size_t end = line.find('"', pos);
    if (end == string::npos || !unbase64(line.substr(pos, end-pos), value) || value.size() != len)
        return false;
    pos = end + 1;
    return true;
}

static bool hybrid(bool enc, EVP_PKEY* key, const string& label, const Bytes& in, Bytes& out) {
    int bits = EVP_PKEY_get_bits(key);
    Bytes secret, wrapped, iv, tag(taskD::TAG_LEN);
    Wipe wipe{secret};
    string aad;
    size_t offset = 0;
    if (enc) {
        secret = randBytes(taskD::KEY_LEN);
        iv = randBytes(taskD::NONCE_LEN);
        if (secret.empty() || iv.empty() || !taskD::oaep(true, key, secret, wrapped, label)) return false;
        aad = prefix(bits) + base64(wrapped) + "\",\"iv\":\"" + base64(iv) + "\"";
    } else {
        auto limit = in.begin() + min<size_t>(in.size(), 2048);
        auto lf = find(in.begin(), limit, '\n');
        if (lf == limit) return false;
        string line(in.begin(), lf);
        offset = line.size() + 1;
        size_t pos = 0;
        if (!field(line, pos, prefix(bits), taskD::modulusBytes(key), wrapped) ||
            !field(line, pos, ",\"iv\":\"", taskD::NONCE_LEN, iv)) return false;
        aad = line.substr(0, pos);
        if (!field(line, pos, ",\"tag\":\"", taskD::TAG_LEN, tag) || line.substr(pos) != "}" ||
            !taskD::oaep(false, key, wrapped, secret, label) || secret.size() != taskD::KEY_LEN)
            return false;
    }
    size_t n = in.size() - offset;
    if (n > taskD::MAX_CT_LEN || n <= taskD::modulusBytes(key) - 66) return false;
    istringstream src(string(in.begin() + offset, in.end()));
    ostringstream dst;
    if (taskD::gcm(enc, secret, iv.data(), Bytes(aad.begin(), aad.end()), src, n, dst, tag.data()) != ST_OK
        || !dst) return false;
    if (enc) {
        string header = aad + ",\"tag\":\"" + base64(tag) + "\"}\n";
        out.assign(header.begin(), header.end());
    }
    string payload = dst.str();
    out.insert(out.end(), payload.begin(), payload.end());
    return true;
}

int taskD::processEnvelope(bool enc, const string& path, const string& input, const string& output,
                      const string& label, const string& format) {
    if (format != "raw" && format != "hex" && format != "base64") {
        cerr << "Expected raw, hex or base64\n";
        return ST_USAGE;
    }
    if (fileExists(output)) { cerr << "Output exists\n"; return ST_IO; }
    error_code ec;
    if (filesystem::file_size(path, ec) > (1u << 20) || ec) {
        cerr << "Invalid key file\n";
        return ST_FORMAT;
    }
    Key key = loadKey(path, !enc);
    int bits = key ? EVP_PKEY_get_bits(G(key)) : 0;
    if (bits != 3072 && bits != 4096) { cerr << "Expected RSA-3072 or RSA-4096\n"; return ST_FORMAT; }
    size_t k = taskD::modulusBytes(G(key));
    uint64_t maxSize = taskD::MAX_CT_LEN + 2048;
    uint64_t bound = enc ? taskD::MAX_CT_LEN : (format == "raw" ? maxSize : 2*maxSize);
    auto len = filesystem::file_size(input, ec);
    if (ec || len > bound) { cerr << "Invalid input file or size\n"; return ST_IO; }
    Bytes in(static_cast<size_t>(len)), out;
    Wipe w1{in}, w2{out};
    ifstream f(input, ios::binary);
    if (!f || (len && !f.read(reinterpret_cast<char*>(in.data()), static_cast<streamsize>(len))) ||
        f.peek() != EOF || f.bad()) { cerr << "Input read failed\n"; return ST_IO; }
    if (!enc && format != "raw") {
        string s(in.begin(), in.end());
        bool ok = format == "hex" ? fromHex(s, in, maxSize) : unbase64(s, in);
        if (!ok || in.size() > maxSize) { cerr << "Invalid encoding\n"; return ST_FORMAT; }
    }
    bool direct = enc ? in.size() <= k - 66 : in.size() == k;
    bool ok = direct ? taskD::oaep(enc, G(key), in, out, label)
                     : hybrid(enc, G(key), label, in, out);
    if (!ok) {
        ERR_clear_error();
        cerr << (enc ? "Encryption failed\n" : "Decryption failed\n");
        return ST_CRYPTO;
    }
    if (enc && format != "raw") {
        string s = format == "hex" ? toHex(out) : base64(out);
        out.assign(s.begin(), s.end());
    }
    if (!saveNew(output, out)) { cerr << "Cannot create output\n"; return ST_IO; }
    cout << (enc ? "Encrypted" : "Decrypted") << (direct ? " RSA-OAEP" : " RSA-OAEP-AES-GCM")
         << " RSA-" << bits << " " << format << "\n";
    return ST_OK;
}

// ================= Encrypt =================
// writes the package to partPath
int taskD::encryptCore(const string& pubPath, const string& inPath, const string& partPath) {
    Key pk = loadKey(pubPath, false);
    if (!pk)
        return ST_FORMAT;
    const size_t k = modulusBytes(G(pk));

    error_code ec;
    uint64_t size = filesystem::file_size(inPath, ec);
    ifstream in(inPath, ios::binary);
    if (ec || !in) {
        cerr << "Cannot read input file\n";
        return ST_IO;
    }
    if (size > MAX_CT_LEN) {
        cerr << "Input too large (limit " << MAX_CT_LEN << " bytes)\n";
        return ST_USAGE;
    }

    // fresh AES key and nonce for every file
    Bytes K = randBytes(KEY_LEN), N = randBytes(NONCE_LEN), W;
    Wipe wk{K};
    if (K.empty() || N.empty() || !oaep(true, G(pk), K, W) || W.size() != k)
        return ST_INTERNAL;

    // header H = everything before the ciphertext
    Bytes H(MAGIC, MAGIC + 4);
    H.push_back(0x01);                         // version
    H.push_back(0x01);                         // mode
    putBE(H, 0, 2);                              // reserved
    putBE(H, k, 2);                              // klen
    H.insert(H.end(), W.begin(), W.end());
    H.insert(H.end(), N.begin(), N.end());
    putBE(H, size, 8);                           // ct_len

    ofstream out(partPath, ios::binary | ios::trunc);
    if (!out) {
        cerr << "Cannot write output file\n";
        return ST_IO;
    }
    out.write(reinterpret_cast<const char*>(H.data()), static_cast<streamsize>(H.size()));

    unsigned char tag[TAG_LEN];
    int rc = gcm(true, K, N.data(), H, in, size, out, tag);
    if (rc != ST_OK)
        return rc;
    out.write(reinterpret_cast<const char*>(tag), TAG_LEN);
    out.flush();
    return out ? ST_OK : ST_IO;
}

int taskD::encryptFile(const string& pubPath, const string& inPath, const string& outPath) {
    if (!fileExists(inPath) || !fileExists(pubPath)) {
        cerr << "Input file or key file not found\n";
        return ST_IO;
    }
    if (fileExists(outPath)) {
        cerr << "Output already exists: " << outPath << endl;
        return ST_IO;
    }
    // write to <out>.part first, rename when finished
    string part = outPath + ".part";
    int rc = encryptCore(pubPath, inPath, part);
    if (rc == ST_OK) {
        error_code ec;
        filesystem::rename(part, outPath, ec);
        if (ec) {
            cerr << "Cannot create output file\n";
            rc = ST_IO;
        }
    }
    if (rc != ST_OK)
        removeFile(part);
    return rc;
}

// ================= Decrypt =================
int taskD::badFormat(const char* msg) {
    cerr << "Format error: " << msg << endl;
    return ST_FORMAT;
}

// writes the plaintext to partPath (it must not be used before the tag is verified)
int taskD::decryptCore(const string& privPath, const string& inPath, const string& partPath) {
    Key sk = loadKey(privPath, true);
    if (!sk)
        return ST_FORMAT;
    const size_t k = modulusBytes(G(sk));

    error_code ec;
    uint64_t fsize = filesystem::file_size(inPath, ec);
    ifstream in(inPath, ios::binary);
    if (ec || !in)
        return ST_IO;

    // header checks, in order, before any crypto
    if (fsize < 10 + NONCE_LEN + 8 + TAG_LEN)
        return badFormat("file too small");
    unsigned char h[10];
    if (!in.read(reinterpret_cast<char*>(h), sizeof h))
        return ST_IO;
    if (memcmp(h, MAGIC, 4) != 0)
        return badFormat("bad magic");
    if (h[4] != 0x01)
        return badFormat("unsupported version");
    if (h[5] != 0x01)
        return badFormat("unsupported mode");
    if (h[6] != 0 || h[7] != 0)
        return badFormat("reserved bytes not zero");
    const size_t klen = static_cast<size_t>(getBE(h + 8, 2));
    if (klen != k)
        return badFormat("klen does not match the private key size");
    if (fsize < 30 + klen + TAG_LEN)             // lengths are checked before allocating
        return badFormat("package truncated");

    Bytes H(30 + klen);
    memcpy(H.data(), h, sizeof h);
    if (!in.read(reinterpret_cast<char*>(H.data() + 10), static_cast<streamsize>(H.size() - 10)))
        return ST_IO;
    const uint64_t ctLen = getBE(H.data() + 10 + klen + NONCE_LEN, 8);
    if (ctLen > MAX_CT_LEN || fsize != 30 + klen + ctLen + TAG_LEN)
        return badFormat("package truncated or oversized");

    unsigned char tag[TAG_LEN];
    in.seekg(static_cast<streamoff>(fsize - TAG_LEN));
    if (!in.read(reinterpret_cast<char*>(tag), TAG_LEN))
        return ST_IO;
    in.seekg(static_cast<streamoff>(H.size()));

    // unwrap the AES key
    Bytes W(H.begin() + 10, H.begin() + 10 + static_cast<long>(klen)), K;
    Wipe wk{K};
    if (!oaep(false, G(sk), W, K) || K.size() != KEY_LEN)
        return ST_CRYPTO;

    ofstream out(partPath, ios::binary | ios::trunc);
    if (!out) {
        cerr << "Cannot write output file\n";
        return ST_IO;
    }
    int rc = gcm(false, K, H.data() + 10 + klen, H, in, ctLen, out, tag);
    if (rc != ST_OK)
        return rc;
    out.flush();
    return out ? ST_OK : ST_IO;
}

int taskD::decryptFile(const string& privPath, const string& inPath, const string& outPath) {
    if (!fileExists(inPath) || !fileExists(privPath)) {
        cerr << "Input file or key file not found\n";
        return ST_IO;
    }
    if (fileExists(outPath)) {
        cerr << "Output already exists: " << outPath << endl;
        return ST_IO;
    }
    // plaintext goes to <out>.part and becomes <out> only after the tag is verified
    string part = outPath + ".part";
    int rc = decryptCore(privPath, inPath, part);
    if (rc == ST_OK) {
        error_code ec;
        filesystem::rename(part, outPath, ec);
        if (ec) {
            cerr << "Cannot create output file\n";
            rc = ST_IO;
        }
    }
    if (rc != ST_OK)
        removeFile(part);
    if (rc == ST_CRYPTO)
        cerr << "decryption failed\n";        // same message for a bad OAEP unwrap and a bad tag
    return rc;
}

// ================== Modes ==============
// mode 1
void taskD::modeGenKey() {
    int bits;
    string dir;
    if (!readInt("Bits (2048/3072/4096): ", bits) || !readStr("Output directory (. = current): ", dir))
        return;
    genKeyFiles(bits, dir);
}

// mode 2: view a public or a private key.
// For a private key only public information is shown (private values are never printed).
void taskD::modeViewKey() {
    int type;
    string path;
    if (!readInt("Key type (1 = public, 2 = private): ", type) || !readStr("Key file (PEM/DER): ", path))
        return;
    if (type != 1 && type != 2) {
        cout << "Invalid choice!\n";
        return;
    }
    const bool isPrivate = (type == 2);
    Key key = loadKey(path, isPrivate);
    if (!key)
        return;

    // SPKI DER of the public part (works for both key types)
    int len = i2d_PUBKEY(G(key), nullptr);
    if (len <= 0)
        return;
    Bytes der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    i2d_PUBKEY(G(key), &p);

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    if (!EVP_Digest(der.data(), der.size(), md, &mdLen, EVP_sha256(), nullptr))
        return;

    cout << "\nKey type  : " << (isPrivate ? "private (PKCS#8)" : "public (SPKI)") << "\n"
         << "Algorithm : RSA\n"
         << "Modulus   : " << EVP_PKEY_get_bits(G(key)) << " bit\n"
         << "Key ID    : " << toHex(md, mdLen) << "\n";

    if (isPrivate) {
        PCtx c(EVP_PKEY_CTX_new_from_pkey(nullptr, G(key), nullptr), EVP_PKEY_CTX_free);
        bool ok = c && EVP_PKEY_private_check(G(c)) == 1;
        ERR_clear_error();
        cout << "Check     : " << (ok ? "OK" : "FAILED") << "\n"
             << "(private values d, p, q are not printed)\n";
    }

    cout << "Public part, DER (SPKI), " << der.size() << " bytes:\n";
    for (size_t i = 0; i < der.size(); ++i) {
        cout << toHex(&der[i], 1) << ' ';
        if ((i + 1) % 16 == 0 || i + 1 == der.size())
            cout << endl;
    }
}

// mode 3
void taskD::modeEncrypt() {
    string pub, in, out;
    if (!readStr("Public key file (PEM/DER): ", pub) || !readStr("Input file: ", in) ||
        !readStr("Output package: ", out))
        return;
    int rc = encryptFile(pub, in, out);
    if (rc == ST_OK)
        cout << "Encrypted: " << out << endl;
    cout << "Exit code: " << rc << endl;
}

// mode 4
void taskD::modeDecrypt() {
    string priv, in, out;
    if (!readStr("Private key file (PEM/DER): ", priv) || !readStr("Input package: ", in) ||
        !readStr("Output file: ", out))
        return;
    int rc = decryptFile(priv, in, out);
    if (rc == ST_OK)
        cout << "Decrypted: " << out << endl;
    cout << "Exit code: " << rc << endl;
}

// mode 5: corrupt a package for the negative tests (D-T4 .. D-T8)
void taskD::modeTamper() {
    string in, out;
    int op, v = 0, off = 0;
    if (!readStr("Input package: ", in) || !readStr("Output (corrupted copy): ", out) ||
        !readInt("Operation (1 = flip a bit, 2 = remove N last bytes, 3 = append N zero bytes): ", op))
        return;
    if (in == out) {
        cout << "Output must differ from input!\n";
        return;
    }
    Bytes b;
    if (!readFile(in, b) || b.empty()) {
        cout << "Cannot read input (or file is empty)\n";
        return;
    }

    if (op == 1) {
        if (!readInt("Byte offset: ", off) || !readInt("Bit index (0-7): ", v))
            return;
        if (off < 0 || static_cast<size_t>(off) >= b.size() || v < 0 || v > 7) {
            cout << "Out of range!\n";
            return;
        }
        b[static_cast<size_t>(off)] ^= static_cast<unsigned char>(1u << v);
    } else if (op == 2) {
        if (!readInt("Bytes to remove: ", v))
            return;
        if (v < 0 || static_cast<size_t>(v) > b.size()) {
            cout << "Out of range!\n";
            return;
        }
        b.resize(b.size() - static_cast<size_t>(v));
    } else if (op == 3) {
        if (!readInt("Bytes to append: ", v))
            return;
        if (v < 0 || v > (1 << 20)) {
            cout << "Out of range!\n";
            return;
        }
        b.insert(b.end(), static_cast<size_t>(v), 0x00);
    } else {
        cout << "Invalid operation!\n";
        return;
    }
    if (writeFile(out, b))
        cout << "Written: " << out << " (" << b.size() << " bytes)\n";
    else
        cout << "Cannot write output\n";
}

// ================= mode 6: self-test =================
struct DirGuard {
    string dir;
    ~DirGuard() {
        error_code ec;
        filesystem::remove_all(dir, ec);
    }
};

void taskD::runSelfTest() {
    error_code ec;
    string dir = (filesystem::temp_directory_path(ec) / "task04_selftest").string();
    filesystem::remove_all(dir, ec);
    filesystem::create_directories(dir, ec);
    if (ec) {
        cerr << "Cannot create temp directory\n";
        return;
    }
    DirGuard guard{dir};
    auto P = [&](const string& n) { return dir + "/" + n; };

    int pass = 0, fail = 0;
    auto check = [&](const string& name, bool ok) {
        cout << "[" << (ok ? "PASS" : "FAIL") << "] " << name << "\n";
        (ok ? pass : fail)++;
    };

    cout << "\nGenerating test keys A, B (2048 bit) and C (3072 bit)...\n";
    Key a(EVP_RSA_gen(2048), EVP_PKEY_free), b(EVP_RSA_gen(2048), EVP_PKEY_free), c(EVP_RSA_gen(3072), EVP_PKEY_free);
    if (!a || !b || !c)
        return;
    const char* ext[2] = {"pem", "der"};
    for (int i = 0; i < 2; ++i) {
        saveKey(P(string("a_pub.") + ext[i]), G(a), false, i == 0);
        saveKey(P(string("a_priv.") + ext[i]), G(a), true, i == 0);
    }
    saveKey(P("b_priv.pem"), G(b), true, true);
    saveKey(P("c_priv.pem"), G(c), true, true);

    const string pubA = P("a_pub.pem"), privA = P("a_priv.pem");
    const string plain = P("plain.bin"), pkg = P("pkg.bin"), dec = P("dec.bin"), bad = P("bad.bin");

    auto roundTrip = [&](const string& pub, const string& priv, const Bytes& data) {
        removeFile(pkg);
        removeFile(dec);
        Bytes back;
        return writeFile(plain, data) && encryptFile(pub, plain, pkg) == ST_OK &&
               decryptFile(priv, pkg, dec) == ST_OK && readFile(dec, back) && back == data;
    };

    cout << "\n--- D-T1: round trip ---\n";
    for (size_t sz : {0, 1, 11, 65536, 65537, 1 << 20})
        check("round trip, " + to_string(sz) + " bytes", roundTrip(pubA, privA, randBytes(sz)));

    cout << "\n--- D-T2: PEM/DER matrix ---\n";
    Bytes msg = randBytes(1000);
    for (int i = 0; i < 2; ++i)
        for (int j = 0; j < 2; ++j)
            check(string("pub ") + ext[i] + " + priv " + ext[j],
                  roundTrip(P(string("a_pub.") + ext[i]), P(string("a_priv.") + ext[j]), msg));

    cout << "\n--- D-T3: same file twice ---\n";
    {
        Bytes x, y;
        removeFile(pkg);
        removeFile(P("pkg2.bin"));
        bool ok = writeFile(plain, msg) && encryptFile(pubA, plain, pkg) == ST_OK &&
                  encryptFile(pubA, plain, P("pkg2.bin")) == ST_OK && readFile(pkg, x) &&
                  readFile(P("pkg2.bin"), y) && x != y;
        check("two packages of the same file differ", ok);
    }

    // base package for the negative tests
    Bytes text(100, 'x'), P0;
    removeFile(pkg);
    if (!writeFile(plain, text) || encryptFile(pubA, plain, pkg) != ST_OK || !readFile(pkg, P0)) {
        cout << "Cannot build base package\n";
        return;
    }
    const size_t k = 256;                       // 2048-bit key
    const size_t offNonce = 10 + k, offCtLen = 22 + k, offCt = 30 + k;

    // decrypt a modified package: expect the exit code and no output file
    auto expect = [&](const string& name, const Bytes& pk, const string& priv, int want) {
        removeFile(dec);
        writeFile(bad, pk);
        int rc = decryptFile(priv, bad, dec);
        check(name + " (exit " + to_string(rc) + ")", rc == want && !fileExists(dec) && !fileExists(dec + ".part"));
    };
    auto flip = [&](size_t off) {
        Bytes x = P0;
        x[off] ^= 0x01;
        return x;
    };

    cout << "\n--- D-T4..D-T6: tampering -> decryption failed (4) ---\n";
    expect("D-T4 flip bit in ciphertext", flip(offCt + 5), privA, ST_CRYPTO);
    expect("D-T5 flip bit in tag", flip(P0.size() - 3), privA, ST_CRYPTO);
    expect("D-T6a flip bit in nonce", flip(offNonce + 2), privA, ST_CRYPTO);
    expect("D-T6b flip bit in wrapped_key", flip(15), privA, ST_CRYPTO);

    cout << "\n--- D-T7: header errors (3) ---\n";
    {
        Bytes x = P0; x[7] = 1;
        expect("D-T7a reserved != 0", x, privA, ST_FORMAT);
        x = P0; x[4] = 2;
        expect("D-T7b version = 2", x, privA, ST_FORMAT);
        x = P0; x[0] = 'X';
        expect("D-T7c bad magic", x, privA, ST_FORMAT);
    }

    cout << "\n--- D-T8: length attacks (3) ---\n";
    {
        Bytes x = P0; x.pop_back();
        expect("D-T8a truncate by 1 byte", x, privA, ST_FORMAT);
        x = P0; x.push_back(0);
        expect("D-T8b append 1 byte", x, privA, ST_FORMAT);
        x = P0; memset(&x[offCtLen], 0, 8); x[offCtLen + 7] = 2;
        expect("D-T8c ct_len = 2", x, privA, ST_FORMAT);
        x = P0; memset(&x[offCtLen], 0, 8); x[offCtLen] = 0x80;
        expect("D-T8d ct_len = 2^63", x, privA, ST_FORMAT);
    }

    cout << "\n--- D-T9, D-T10: wrong key ---\n";
    expect("D-T9 other key pair, same size (4)", P0, P("b_priv.pem"), ST_CRYPTO);
    expect("D-T10 key of a different size (3)", P0, P("c_priv.pem"), ST_FORMAT);

    cout << "\n--- existing output is not overwritten ---\n";
    {
        removeFile(dec);
        writeFile(dec, Bytes{1, 2, 3});
        Bytes keep;
        bool ok = decryptFile(privA, pkg, dec) == ST_IO && readFile(dec, keep) && keep == Bytes({1, 2, 3});
        check("existing output file is kept", ok);
    }

    cout << "\nSummary: " << pass << " passed, " << fail << " failed"
         << "  (D-T11 interoperability must be tested with another group)\n";
}
