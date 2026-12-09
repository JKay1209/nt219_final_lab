// Task D: ECDSA P-384 key + CSR cho ZeroSSL (DNS CNAME validation)
//   Tuong ung Lab05 guide: D3 (key + CSR), D4 (du doan ban ghi CNAME cua ZeroSSL/Sectigo).
//   D4 tai su dung thu vien bam cua Task A/B (hashtool::digest) thay vi tu viet lai MD5/SHA-256.
//
// CSR: CN = domain, SAN = DNS:domain, ky bang SHA-384 (dung chinh sach ECDSA P-384 cho
// certificate huong browser cua mon hoc). Khoa rieng ghi PEM, quyen 0600 (POSIX).
#pragma once

#include <string>

#include "helpers.hpp"

using namespace std;

namespace taskD {
    // ================= Cac buoc chinh =================
    // D3: sinh khoa EC P-384 (named curve), ghi PEM vao keyPath.
    bool genKeyFile(const string& keyPath);

    // D3: dung keyPath de dung CSR voi CN = domain, SAN = DNS:domain, ky SHA-384.
    // Ghi ca PEM (noi dung dan vao ZeroSSL) va DER (dung de tinh hash cho CNAME).
    bool buildCsr(const string& keyPath, const string& domain,
                  const string& csrPemPath, const string& csrDerPath);

    // D3 kiem tra: xac minh chu ky tu ky cua CSR, in thuat toan / duong cong / SAN.
    bool verifyCsr(const string& csrPemPath);

    // D4: du doan ban ghi CNAME ma ZeroSSL/Sectigo yeu cau, tu DER cua CSR:
    //   name  = "_" + MD5(der) + "." + domain
    //   value = SHA256(der)[0:32] + "." + SHA256(der)[32:64] + ".sectigo.com"
    bool predictCname(const string& csrDerPath, const string& domain, string& name, string& value);

    // ================== Lenh (tra ve exit code) ==============
    // outDir/server-ecdsa384.key
    int cmdGenKey(const string& outDir);
    // outDir/server.csr (PEM) + outDir/server.der
    int cmdGenCsr(const string& outDir, const string& domain);
    int cmdVerify(const string& csrPemPath);
    int cmdPredictCname(const string& csrDerPath, const string& domain);
    // lam tron goi: genKey -> genCsr -> verify -> predictCname
    int cmdAll(const string& outDir, const string& domain);

    int runSelfTest();   // D-T1..D-T4
}