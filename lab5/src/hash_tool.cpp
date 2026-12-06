#include "hash_tool.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <fstream>
#include <set>

using namespace std;

namespace hashtool {

    // ================= algorithm =================

    const set<string>& allowlist() {
        static const set<string> s = {
            "SHA224", "SHA256", "SHA384", "SHA512", "SHA512-256",
            "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256",
            "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
            "SHAKE128", "SHAKE256", "SHAKE-128", "SHAKE-256",
            "MD5", "SHA1"};
        return s;
    }

    void collectAlg(EVP_MD* md, void* arg) {
        const char* n = EVP_MD_get0_name(md);
        if (n && isAllowed(n) && !isLegacy(n)) 
            static_cast<set<string>*>(arg)->insert(n);
    }
    

    bool isAllowed(const string& a) { return allowlist().count(a) > 0; }
    bool isLegacy(const string& a) { return a == "MD5" || a == "SHA1"; }
    bool isXof(const string& a) {
        return a == "SHAKE128" || a == "SHAKE256" || a == "SHAKE-128" || a == "SHAKE-256";
    }

    int algFlags(const string& a) {
        if (!isAllowed(a)) 
            return 0;
        int f = ALG_OK;
        if (isXof(a)) 
            f |= ALG_XOF;
        if (isLegacy(a)) 
            f |= ALG_LEGACY;
        return f;
    }

    vector<string> listAlgs() {
        set<string> names;
        EVP_MD_do_all_provided(nullptr, collectAlg, &names);
        return vector<string>(names.begin(), names.end());
    }

    string opensslVersion() { return OpenSSL_version(OPENSSL_VERSION); }

    // ================= Hasher =================
    struct Hasher::Impl {
        unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md{nullptr, EVP_MD_free};
        unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{nullptr, EVP_MD_CTX_free};
        bool xof = false, done = false;
        size_t xlen = 0;
    };

    Hasher::Hasher() = default;
    Hasher::~Hasher() = default;
    Hasher::Hasher(Hasher&&) noexcept = default;
    Hasher& Hasher::operator=(Hasher&&) noexcept = default;

    bool Hasher::init(const string& alg, size_t xofLen) {
        p_.reset();
        if (!isAllowed(alg)) 
            return false;                         // never fetch arbitrary names
        auto p = make_unique<Impl>();
        p->md.reset(EVP_MD_fetch(nullptr, alg.c_str(), nullptr));  // OpenSSL 3 provider lookup
        p->ctx.reset(EVP_MD_CTX_new());
        if (!p->md || !p->ctx || EVP_DigestInit_ex2(p->ctx.get(), p->md.get(), nullptr) != 1) {
            ERR_clear_error();
            return false;
        }
        p->xof = EVP_MD_xof(p->md.get()) != 0;
        if (p->xof && (xofLen < 1 || xofLen > MAX_XOF)) 
            return false;
        p->xlen = xofLen;
        p_ = std::move(p);
        return true;
    }

    bool Hasher::update(const void* data, size_t len) {
        if (!p_ || p_->done || (!data && len)) 
            return false;
        if (len == 0) 
            return true;
        bool ok = EVP_DigestUpdate(p_->ctx.get(), data, len) == 1;
        if (!ok) 
            ERR_clear_error();
        return ok;
    }

    bool Hasher::final(Bytes& out) {
        out.clear();
        if (!p_ || p_->done)
            return false;
        p_->done = true;
        bool ok;
        if (p_->xof) {
            out.assign(p_->xlen, 0);
            ok = EVP_DigestFinalXOF(p_->ctx.get(), out.data(), p_->xlen) == 1;   // caller chooses length
        } 
        else {
            out.assign(EVP_MAX_MD_SIZE, 0);
            unsigned int n = 0;
            ok = EVP_DigestFinal_ex(p_->ctx.get(), out.data(), &n) == 1;
            out.resize(n);
        }
        if (!ok) { 
            ERR_clear_error(); 
            out.clear(); 
        }
        return ok;
    }

    bool Hasher::copyTo(Hasher& dst) const {
        if (!p_ || p_->done || &dst == this) 
            return false;
        auto q = make_unique<Impl>();
        if (EVP_MD_up_ref(p_->md.get()) != 1) {
            ERR_clear_error(); 
            return false; 
        }
        q->md.reset(p_->md.get());
        q->ctx.reset(EVP_MD_CTX_new());
        if (!q->ctx || EVP_MD_CTX_copy_ex(q->ctx.get(), p_->ctx.get()) != 1) {
            ERR_clear_error();
            return false;
        }
        q->xof = p_->xof;
        q->xlen = p_->xlen;
        dst.p_ = std::move(q);
        return true;
    }

    bool Hasher::finalized() const { return p_ && p_->done; }

    size_t Hasher::digestSize() const {
        if (!p_) 
            return 0;
        if (p_->xof) 
            return p_->xlen;
        int n = EVP_MD_get_size(p_->md.get());
        return n > 0 ? static_cast<size_t>(n) : 0;
    }

    size_t Hasher::blockSize() const {
        if (!p_) 
            return 0;
        int n = EVP_MD_get_block_size(p_->md.get());              // 64/128 for SHA-2, the rate for SHA-3
        return n > 0 ? static_cast<size_t>(n) : 0;
    }

    // ================= one-call helpers =================
    bool digest(const string& alg, const unsigned char* m, size_t n, size_t xofLen, Bytes& out) {
        out.clear();
        if (!m && n) 
            return false;
        Hasher h;
        return h.init(alg, xofLen) && h.update(m, n) && h.final(out);
    }

    bool digest(const string& alg, const Bytes& m, Bytes& out) {
        if (isXof(alg)) { 
            out.clear(); 
            return false; 
        }           
        return digest(alg, m.data(), m.size(), 0, out);
    }

    bool digestStream(const string& alg, istream& in, size_t xofLen, Bytes& out) {
        out.clear();
        Hasher h;
        char buf[1 << 16];
        bool ok = h.init(alg, xofLen);
        while (ok && (in.read(buf, sizeof buf) || in.gcount() > 0))
            ok = h.update(buf, static_cast<size_t>(in.gcount()));
        return ok && !in.bad() && h.final(out);
    }

    bool digestFile(const string& alg, const string& path, size_t xofLen, Bytes& out) {
        ifstream f(path, ios::binary);
        return f && digestStream(alg, f, xofLen, out);
    }

    bool digestBits(const string& alg, const unsigned char* m, size_t n, size_t bits, uint64_t& v) {
        Bytes d;
        if (bits < 1 || bits > 64 || isXof(alg) || !digest(alg, m, n, 0, d) || d.size() < 8) 
            return false;
        v = getBE(d.data(), 8) >> (64 - bits);                    // first `bits` bits, big-endian
        return true;
    }

    // HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m)); block size B comes from the algorithm
    bool hmac(const string& alg, const Bytes& key, const Bytes& msg, Bytes& out) {
        out.clear();
        if (isXof(alg) || isLegacy(alg)) 
            return false;
        Hasher inner, outer;
        if (!inner.init(alg) || !outer.init(alg)) 
            return false;
        const size_t B = inner.blockSize();
        if (B == 0) 
            return false;
        Bytes k = key;
        if (k.size() > B && !digest(alg, key, k)) 
            return false;   // long keys are hashed first
        k.resize(B, 0);
        Bytes ip(B), op(B), ih;
        for (size_t i = 0; i < B; ++i) { 
            ip[i] = k[i] ^ 0x36; 
            op[i] = k[i] ^ 0x5c; 
        }
        const bool ok = inner.update(ip.data(), B) && inner.update(msg.data(), msg.size()) && inner.final(ih) &&
                        outer.update(op.data(), B) && outer.update(ih.data(), ih.size()) && outer.final(out);
        if (!ok) 
            out.clear();
        return ok;
    }
}