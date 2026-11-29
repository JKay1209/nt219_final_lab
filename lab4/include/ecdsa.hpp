// Task E: ECDSA - Signing, Nonces and Attacks
//   secure      : ecdsa-p256-sha256 | ecdsa-p384-sha384 | ecdsa-secp256k1-sha256
//                 via EVP_DigestSign/EVP_DigestVerify + the L3SG container (sigfile.*),
//                 with low-s normalization on sign and --strict high-s rejection on verify.
//   educational : hand-written ECDSA (BIGNUM + ec_math::mul), RFC 6979 deterministic nonces,
//                 a deliberately INSECURE fixed-nonce signer, and nonce-reuse key recovery.
//
// G11: secure signing never uses a fixed/handwritten nonce; the INSECURE path (cmdEmitReused)
// exists only for the recovery demo and is never reachable from cmdSign / signEvp.

#pragma once

#include <string>

#include "ec_math.hpp"
#include "helpers.hpp"

using namespace std;

namespace ecdsa {
    // ================= Secure track (EVP) =================

    // SHA-256 for P-256 / secp256k1, SHA-384 for P-384 (per the L3SG algorithm table). nullptr if unknown.
    const EVP_MD* hashFor(const string& curve);

    // Sign `msg` with EVP_DigestSign (curve's own hash), then normalize to low-s (E-F2).
    // `curve` is the canonical name from keyAlg(): "P-256" | "P-384" | "secp256k1".
    bool signEvp(EVP_PKEY* priv, const string& curve, const Bytes& msg, Bytes& sig);

    // Verify with EVP_DigestVerify. Before trusting EVP, the DER is decoded and re-encoded and
    // compared byte for byte (rejects non-canonical encodings, e.g. an extra leading zero) and
    // 1 <= r,s < n is checked (E-V1-style hygiene kept on the secure path too).
    // highS is set when the signature's s > n/2; with strict = true such a signature is rejected,
    // otherwise it is accepted but flagged so the caller can print a warning (E-F2).
    bool verifyEvp(EVP_PKEY* pub, const string& curve, const Bytes& msg, const Bytes& sig, bool strict, bool& highS);

    // If s > n/2, replace it with n - s and re-encode (DER ECDSA-Sig-Value). No-op (returns true,
    // der unchanged) if already low-s. false on malformed input or out-of-range r/s.
    bool normalizeLowS(const string& curve, Bytes& der);

    // DER ECDSA-Sig-Value <-> (r, s). Thin wrappers around d2i_ECDSA_SIG / i2d_ECDSA_SIG.
    bool derEncode(const BIGNUM* r, const BIGNUM* s, Bytes& der);
    bool derDecode(const Bytes& der, Bn& r, Bn& s);

    // ================= Educational track (hand-written) =================

    // bits2int (SEC 1 / FIPS 186-5): leftmost ceil(log2 n) bits of the hash, as an integer < 2^qlen.
    // Truncates when the hash is longer than the curve order (E-V2, e.g. P-384 with SHA-512).
    Bn bits2int(const Bytes& hash, const BIGNUM* n);

    // RFC 6979 Section 3.2: deterministic nonce k for private scalar d and message hash h1
    // (h1 is the raw digest of the message, hashed with `md`; h1 and md must match).
    bool rfc6979Nonce(const ec_math::Curve& c, const BIGNUM* d, const Bytes& h1, const EVP_MD* md, Bn& k);

    // Hand-written sign/verify (BIGNUM + ec_math::mul / ec_math::add). h1 is the raw message digest.
    // signHand fails (false) if k is invalid, or if the resulting r or s is 0 (caller should resample k).
    bool signHand(const ec_math::Curve& c, const BIGNUM* d, const Bytes& h1, const BIGNUM* k, Bn& r, Bn& s);

    // E-V1: checks 1 <= r,s < n and X != O before accepting.
    bool verifyHand(const ec_math::Curve& c, const ec_math::Point& Q, const Bytes& h1, const BIGNUM* r, const BIGNUM* s);

    // ================= CLI commands (return the exit code) =================

    // E-F3: hand-written sign/verify cross-checked against EVP in both directions, plus the
    // RFC 6979 A.2.5 (P-256, SHA-256, message "sample") nonce/signature check when curve == P-256.
    int cmdEcdsaDemo(const string& curve);

    // E-F4 / E-S1 (INSECURE, educational only): signs two different messages with the SAME nonce
    // using the hand-written signer, writing msg1.bin, msg2.bin, sig1.l3sg, sig2.l3sg, public.pem
    // into `dir`. Always prints an INSECURE banner.
    int cmdEmitReused(const string& dir);

    // E-F5: given two L3SG signatures over two different files under the same ECDSA public key,
    // detects equal r (reused nonce), recovers k and the private scalar d, checks d*G == Q, and
    // writes the recovered private key (PKCS#8 PEM, mode 0600) to outPriv.
    // Returns ST_CRYPTO (no key written) if r1 != r2 or the recovery is otherwise degenerate.
    int cmdRecover(const string& pubPath, const string& m1, const string& s1, const string& m2,
                   const string& s2, const string& outPriv);

    int runSelfTest();   // E-T1..E-T8
}
