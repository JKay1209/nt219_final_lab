#include "sig.hpp"

#include <iostream>
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <numeric>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <memory>
#include <random>
#include <sstream>
#include <openssl/err.h>

namespace fs = std::filesystem;
using namespace std;
using Clock = chrono::steady_clock;
using Key = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

static string prompt_str(const string &label, const string &default_val = "") {
    cout << label;
    if (!default_val.empty()) 
        cout << " [" << default_val << "]";
    cout << ": ";
    string line;
    getline(cin, line);
    if (line.empty()) 
        return default_val;
    return line;
}

static int runMenu() {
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

struct BenchCase { const char *algorithm, *scheme; };
constexpr BenchCase cases[] = {
    {"RSA-3072", "RSA-PKCS1:SHA384"}, {"RSA-3072", "RSA-PSS:SHA384"},
    {"RSA-4096", "RSA-PSS:SHA384"}, {"EC-Wei25519", "ECDSA:SHA256"},
    {"EC-P384", "ECDSA:SHA384"}, {"ED448", "PURE"},
    {"ML-DSA-44", "PURE"}, {"ML-DSA-65", "PURE"}, {"ML-DSA-87", "PURE"}
};

// Keep the generated keys separate from the user's existing PEM files.
struct TempKeys {
    fs::path dir;
    TempKeys() {
        random_device rng;
        dir = fs::temp_directory_path() / ("lab6-" + to_string(rng()) + "-" + to_string(rng()));
        if (!fs::create_directory(dir)) 
            throw runtime_error("Temporary directory already exists");
    }
    ~TempKeys() {
        error_code ec;
        fs::remove_all(dir, ec);
        if (ec) 
            cerr << "Could not remove temporary keys in " << dir << '\n';
    }
};

struct Stats {
    double mean, median, sd, ci95;
};

Stats summarize(vector<double> values) {
    sort(values.begin(), values.end());
    const size_t n = values.size();
    const double mean = accumulate(values.begin(), values.end(), 0.0) / n;
    const double median = (values[(n - 1) / 2] + values[n / 2]) / 2;
    double squares = 0;
    for (double x : values) 
        squares += (x - mean) * (x - mean);
    const double sd = sqrt(squares / (n - 1));
    return {mean, median, sd, 1.96 * sd / sqrt(double(n))};
}

void reportRow(ostream &csv, const string &operation, const BenchCase &c,
               size_t bytes, const vector<double> &times) {
    vector<double> rates;
    for (double us : times) {
        if (us <= 0) 
            throw runtime_error("Clock resolution too low");
        rates.push_back(bytes / us); // bytes per microsecond = decimal MB/s
    }
    const auto lat = summarize(times), thr = summarize(rates);
    const string alg = string(c.algorithm) + "/" + c.scheme;
    csv << operation << ',' << alg << ',' << bytes << ',' << times.size();
    for (const auto &s : {lat, thr})
        csv << ',' << s.mean << ',' << s.median << ',' << s.sd << ',' << s.ci95;
    csv << '\n';
    printf("%-17s %-30s %10zu %12.3f +- %-10.3f %15.3f %7zu\n",
           operation.c_str(), alg.c_str(), bytes, thr.mean, thr.ci95, lat.mean, times.size());
    fflush(stdout);
}

void measureCase(ostream &csv, const BenchCase &c, const Bytes &msg, int runs,
                 const string &sk, const string &pk) {
    Key priv(sig::load_key(sk.c_str(), true), EVP_PKEY_free);
    Key pub(sig::load_key(pk.c_str(), false), EVP_PKEY_free);
    if (!priv || !pub) 
        throw runtime_error("Cannot load generated keys");
    const int capacity = EVP_PKEY_get_size(priv.get());
    if (capacity <= 0) 
        throw runtime_error("Invalid signature capacity");
    Bytes signature(static_cast<size_t>(capacity));
    vector<double> signTimes[2], verifyTimes[2];
    for (int run = 0; run < runs; ++run) {
        // Alternate the order to avoid always timing the file mode first.
        for (int step = 0; step < 2; ++step) {
            const bool cached = (run + step) % 2 != 0;
            size_t n = signature.size();
            const auto start = Clock::now();
            int ok = cached
                ? sig::sign_key(c.scheme, priv.get(), msg.data(), msg.size(), signature.data(), &n)
                : sig::sign_file(c.scheme, sk.c_str(), msg.data(), msg.size(), signature.data(), &n);
            const auto signedAt = Clock::now();
            if (ok != 1) 
                throw runtime_error("Signing failed");
            ok = cached
                ? sig::verify_key(c.scheme, pub.get(), msg.data(), msg.size(), signature.data(), n)
                : sig::verify_file(c.scheme, pk.c_str(), msg.data(), msg.size(), signature.data(), n);
            const auto end = Clock::now();
            if (ok != 1) 
                throw runtime_error("Verification failed");
            using Us = chrono::duration<double, micro>;
            signTimes[cached].push_back(Us(signedAt - start).count());
            verifyTimes[cached].push_back(Us(end - signedAt).count());
        }
    }
    for (int mode : {0, 1}) {
        const string suffix = mode ? "-A6-cached" : "-A5-file";
        reportRow(csv, "sign" + suffix, c, msg.size(), signTimes[mode]);
        reportRow(csv, "verify" + suffix, c, msg.size(), verifyTimes[mode]);
    }
}

int usage() {
    cerr << "Usage: signature_tool bench [--runs 2..1000] --out FILE [--quick]\n";
    return 2;
}

int runBenchmark(int argc, char **argv) {
    int runs = 30;
    bool quick = false;
    string output;
    for (int i = 2; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--quick") quick = true;
        else if (arg == "--out" && i + 1 < argc) output = argv[++i];
        else if (arg == "--runs" && i + 1 < argc) {
            string value = argv[++i];
            auto end = value.data() + value.size();
            auto result = from_chars(value.data(), end, runs);
            if (result.ec != errc{} || result.ptr != end || runs < 2 || runs > 1000) 
                return usage();
        } else return usage();
    }
    if (output.empty() || output.rfind("--", 0) == 0) return usage();

    TempKeys tmp;
#ifndef _WIN32
    fs::permissions(tmp.dir, fs::perms::owner_all, fs::perm_options::replace);
#endif
    const string sk = (tmp.dir / "sk.pem").string(), pk = (tmp.dir / "pk.pem").string();
    const unsigned char sample[] = "NT219_Lab_06_Hello_UIT123!!";
    const Bytes small(begin(sample), end(sample)); // Same length as sig.cpp, including NUL.
    const Bytes large(1024 * 1024, 0x41);
    stringstream csv;
    csv << fixed << setprecision(6)
        << "operation,algorithm,size_bytes,runs,"
           "lat_mean_us,lat_median_us,lat_sd_us,lat_ci95_us,"
           "thr_mean_MBps,thr_median_MBps,thr_sd_MBps,thr_ci95_MBps\n";
    printf("%-17s %-30s %10s %26s %15s %7s\n", "operation", "algorithm", "size_bytes",
           "MB/s (mean +- CI95)", "lat mean us/op", "runs");
    for (const auto &c : cases) {
        ERR_clear_error();
        if (!sig::keygen(c.algorithm, sk.c_str(), pk.c_str()))
            throw runtime_error(string("Key generation failed for ") + c.algorithm);
        if (!quick) measureCase(csv, c, small, runs, sk, pk);
        measureCase(csv, c, large, runs, sk, pk);
    }
    // Leave any previous CSV intact if a benchmark fails.
    ofstream file(output);
    if (!file) throw runtime_error("Cannot open " + output);
    file << csv.rdbuf();
    file.close();
    if (!file) throw runtime_error("Cannot write " + output);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1) return runMenu();
    if (string(argv[1]) != "bench") return usage();
    try {
        return runBenchmark(argc, argv);
    } catch (const exception &e) {
        cerr << "[ERROR] " << e.what() << '\n';
        // Keep stderr in this executable's C runtime on Windows.
        while (unsigned long code = ERR_get_error()) {
            char text[256];
            ERR_error_string_n(code, text, sizeof text);
            cerr << text << '\n';
        }
        return 1;
    }
}
