#include "sig.hpp"
#include <iostream>

using namespace std;

static string prompt_str(const string &label, const string &default_val = "") {
    cout << label;
    if (!default_val.empty()) cout << " [" << default_val << "]";
    cout << ": ";
    string line;
    getline(cin, line);
    if (line.empty()) return default_val;
    return line;
}

int main() {
    while (true) {
        cout << "\n===================================================\n";
        cout << "                DIGITAL SIGNATURE TOOL             \n";
        cout << "===================================================\n";
        cout << "1. Keygen     (Create new key pair: RSA / EC / ML-DSA)\n";
        cout << "2. Sign       (Sign a message)\n";
        cout << "3. Verify     (Verify a digital signature)\n";
        cout << "4. Export     (Export key parameters to a .txt file)\n";
        cout << "5. Bench      (Compare A5 file and A6 cached key speeds)\n";
        cout << "6. Recover    (RSA EM block recovery - NO_PADDING)\n";
        cout << "7. DER        (Inspect DER ECDSA r, s structure)\n";
        cout << "8. MkCert     (Create self-signed X.509 certificate)\n";
        cout << "9. X509-Split (Split TBS & signature from X.509)\n";
        cout << "0. Exit\n";
        cout << "---------------------------------------------------\n";
        string choice = prompt_str("Choose mode (0-9)");

        if (!cin || choice == "0" || choice == "exit" || choice == "q") {
            cout << "Exit!\n";
            break;
        }

        if (choice == "1") {
            cout << "\n--- KEY GENERATION ALGORITHM ---\n";
            const string algorithms[] = {"RSA-3072", "RSA-4096", "EC-P384", "EC-Wei25519",
                                         "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ED448"};
            for (int i = 0; i < 8; ++i)
                cout << i + 1 << ". " << algorithms[i] << "\n";
            string alg_choice = prompt_str("Select algorithm (1-8)", "1");
            if (alg_choice.size() != 1 || alg_choice[0] < '1' || alg_choice[0] > '8') {
                cout << "Invalid algorithm.\n";
                continue;
            }
            string alg = algorithms[alg_choice[0] - '1'];
            string priv = prompt_str("Private key file (.key)", alg + ".key");
            string pub = prompt_str("Public key file (.pub)", alg + ".pub");

            if (!cin) break;
            if (ifstream(priv) || ifstream(pub)) {
                cout << "Choose new file names to avoid replacing existing keys.\n";
                continue;
            }
            if (sig::keygen(alg.c_str(), priv.c_str(), pub.c_str()))
                cout << " => [OK] Created: " << priv << " & " << pub << "\n";
            else
                cout << " => [FAILED] Cannot create key pair.\n";
        }
        else if (choice == "2") {
            cout << "\n--- SIGN MESSAGE ---\n";
            cout << "Supported schemes: RSA-PKCS1:SHA384 | RSA-PSS:SHA384 | ECDSA:SHA256 | ECDSA:SHA384 | PURE\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string priv = prompt_str("Private key file (.key)", "RSA-3072.key");
            string msg_file = prompt_str("Message file", "msg.txt");
            string sig_file = prompt_str("Output signature file (.sig)", "sig.out");
            string context;
            if (scheme == "PURE") context = prompt_str("ML-DSA context (leave empty for Ed448)");

            Bytes m = read_file(msg_file.c_str());
            if (!ifstream(msg_file, ios::binary)) {
                cout << " [INFO] File " << msg_file << " cannot be opened.\n";
                string txt = prompt_str("Enter message directly");
                m = Bytes(txt.begin(), txt.end());
            }

            vector<unsigned char> sig(8192);
            size_t siglen = sig.size();
            if (sig::sign_file(scheme.c_str(), priv.c_str(), m.data(), m.size(), sig.data(), &siglen, context.c_str())) {
                sig.resize(siglen);
                if (!write_file(sig_file.c_str(), sig)) {
                    cout << " => [FAILED] Cannot write signature.\n";
                    continue;
                }
                cout << " => [OK] Created signature: " << siglen << " bytes -> " << sig_file << "\n";
            } else {
                cout << " => [FAILED] Signing error.\n";
            }
        }
        else if (choice == "3") {
            cout << "\n--- VERIFY DIGITAL SIGNATURE ---\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string pub = prompt_str("Public key file (.pub)", "RSA-3072.pub");
            string msg_file = prompt_str("Message file", "msg.txt");
            string sig_file = prompt_str("Signature file (.sig)", "sig.out");
            string context;
            if (scheme == "PURE") context = prompt_str("ML-DSA context (leave empty for Ed448)");

            Bytes m = read_file(msg_file.c_str());
            Bytes s = read_file(sig_file.c_str());

            if (!ifstream(msg_file, ios::binary)) {
                string txt = prompt_str("Enter message directly to verify");
                m = Bytes(txt.begin(), txt.end());
            }

            int r = sig::verify_file(scheme.c_str(), pub.c_str(), m.data(), m.size(), s.data(), s.size(), context.c_str());
            if (r == 1) cout << "\n ===> RESULT: Signature OK (Valid signature!)\n";
            else if (r == 0) cout << "\n ===> RESULT: Signature INVALID (Invalid signature!)\n";
            else cout << "\n ===> RESULT: Verification error (Check key file or scheme)\n";
        }
        else if (choice == "4") {
            cout << "\n--- EXPORT KEY PARAMETERS (includes private material) ---\n";
            string priv = prompt_str("Private key file (.key)", "RSA-3072.key");
            string out = prompt_str("Output file (.txt)", "RSA-3072.txt");

            if (sig::export_key(priv.c_str(), out.c_str()))
                cout << " => [OK] Exported key parameters to " << out << "\n";
            else
                cout << " => [FAILED] Export failed.\n";
        }
        else if (choice == "5") {
            cout << "\n--- BENCHMARK ---\n";
            string scheme = prompt_str("Enter scheme", "RSA-PKCS1:SHA384");
            string priv = prompt_str("Private key file", "RSA-3072.key");
            string pub = prompt_str("Public key file", "RSA-3072.pub");

            sig::bench(scheme.c_str(), priv.c_str(), pub.c_str());
        }
        else if (choice == "6") {
            string pub = prompt_str("RSA public key file", "RSA-3072.pub");
            string sig = prompt_str("RSA signature file", "rsa-pkcs1.sig");
            sig::cmd_recover(pub.c_str(), sig.c_str());
        }
        else if (choice == "7") {
            string sig = prompt_str("DER ECDSA signature file", "wei.sig");
            sig::cmd_der(sig.c_str());
        }
        else if (choice == "8") {
            string key = prompt_str("Private key file", "EC-Wei25519.key");
            string cert = prompt_str("Output certificate file", "cert.pem");
            string cn = prompt_str("Domain / Common Name", "example.com");
            sig::cmd_mkcert(key.c_str(), cert.c_str(), cn.c_str());
        }
        else if (choice == "9") {
            string cert = prompt_str("Certificate file", "cert.pem");
            string iss = prompt_str("Issuer certificate file", "cert.pem");
            sig::cmd_x509_split(cert.c_str(), iss.c_str(), "tbs.der", "sig.bin", "issuer.txt");
        }
    }
    return 0;
}
