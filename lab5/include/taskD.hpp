#pragma once

#include <cstdio>
#include <iosfwd>
#include <string>

#include "helpers.hpp"

using namespace std;

namespace taskD {
    bool fileExists(const string& path);
    bool readFile(const string& path, Bytes& out);

    // Callers supply the destination for diagnostics.
    struct Output {
        ostream& info;
        ostream& error;
        FILE* opensslErrors;
    };

    // ================= Cac buoc chinh =================
    // D3: sinh khoa EC, RSA hoac Ed448, ghi PEM vao keyPath.
    bool genKeyFile(const string& keyPath, Output log, const string& algorithm = "ecdsa384");

    // D3: CSR voi CN = domain, SAN = DNS:domain, ky SHA-384 hoac Ed448.
    // Ghi ca PEM (noi dung dan vao ZeroSSL) va DER (dung de tinh hash cho CNAME).
    bool buildCsr(const string& keyPath, const string& domain,
                  const string& csrPemPath, const string& csrDerPath, Output log,
                  const string& algorithm = "ecdsa384");

    // D3 kiem tra: xac minh chu ky tu ky cua CSR, in thuat toan / duong cong / SAN.
    bool verifyCsr(const string& csrPemPath, Output log);

    // D4: du doan ban ghi CNAME ma ZeroSSL/Sectigo yeu cau, tu DER cua CSR:
    //   name  = "_" + MD5(der) + "." + domain
    //   value = SHA256(der)[0:32] + "." + SHA256(der)[32:64] + ".sectigo.com"
    bool predictCname(const string& csrDerPath, const string& domain, string& name, string& value, Output log);

    int generateKey(const string& outDir, Output log, const string& algorithm = "ecdsa384");
    int generateCsr(const string& outDir, const string& domain, Output log, const string& algorithm = "ecdsa384");
    int verifyRequest(const string& csrPemPath, Output log);

    int getCname(const string& csrDerPath, const string& domain, string& name, string& value, Output log);
    int generateAll(const string& outDir, const string& domain, string& name, string& value, Output log);

    int runSelfTest();   // D-T1..D-T4
}
