#include "taskA.hpp"

#if defined(NT_BUILD_DLL)
#include "hash_digest_tool.hpp"

// A2: C entry points used by Task B through ctypes.
NT_API int nt_digest(const char* alg, const unsigned char* msg, size_t len,
                     unsigned char* out, size_t* outlen) {
    try { return taskA::digestBuffer(alg, msg, len, out, outlen); }
    catch (...) { return 0; }
}

NT_API int nt_digest_file(const char* alg, const char* path, unsigned char* out, size_t* outlen) {
    try { return taskA::digestFileBuffer(alg, path, out, outlen); }
    catch (...) { return 0; }
}

NT_API const char* nt_openssl_version(void) {
    try { return taskA::opensslVersion(); }
    catch (...) { return ""; }
}

#else

#include "hasher.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace taskA {
    using hasher::Hasher;
    using hasher::isXof;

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
        return ok && in.eof() && !in.bad() && h.final(out);
    }

    bool digestFile(const string& alg, const string& path, size_t xofLen, Bytes& out) {
        out.clear();
        ifstream f(filesystem::u8path(path), ios::binary);
        return f && digestStream(alg, f, xofLen, out);
    }

    static int copyDigest(const Bytes& result, unsigned char* out, size_t* outlen) {
        if (result.empty()) return 0;
        memcpy(out, result.data(), result.size());
        *outlen = result.size();
        return 1;
    }

    int digestBuffer(const char* alg, const unsigned char* msg, size_t len,
                     unsigned char* out, size_t* outlen) {
        if (!alg || (!msg && len) || !out || !outlen) return 0;
        Bytes result;
        const size_t xofLen = isXof(alg) ? *outlen : 0;
        if (!digest(alg, msg, len, xofLen, result)) return 0;
        return copyDigest(result, out, outlen);
    }

    int digestFileBuffer(const char* alg, const char* path, unsigned char* out, size_t* outlen) {
        if (!alg || !path || !out || !outlen) return 0;
        Bytes result;
        const size_t xofLen = isXof(alg) ? *outlen : 0;
        if (!digestFile(alg, path, xofLen, result)) return 0;
        return copyDigest(result, out, outlen);
    }

    const char* opensslVersion() {
        static const string version = hasher::opensslVersion();
        return version.c_str();
    }

    bool avalanche(const string& alg, size_t xofLen, const string& text,
                   Bytes& original, Bytes& changed, size_t& bits) {
        if (text.empty()) return false;
        Bytes data(text.begin(), text.end());
        if (!digest(alg, data.data(), data.size(), xofLen, original)) return false;
        data[0] ^= 1;
        if (!digest(alg, data.data(), data.size(), xofLen, changed)) return false;
        bits = 0;
        for (size_t i = 0; i < original.size(); ++i)
            for (unsigned x = original[i] ^ changed[i]; x; x &= x - 1) ++bits;
        return true;
    }

    bool benchmark(const string& alg, size_t xofLen, size_t runs, Stats& speed, Bytes& out) {
        using namespace chrono;
        if (!runs || runs > 1000) return false;
        Bytes data(64u << 20, 0xA5);
        if (!digest(alg, data.data(), data.size(), xofLen, out)) return false;
        vector<double> rates;
        for (size_t i = 0; i < runs; ++i) {
            const auto start = steady_clock::now();
            if (!digest(alg, data.data(), data.size(), xofLen, out)) return false;
            rates.push_back(64.0 / duration<double>(steady_clock::now() - start).count());
        }
        speed = stats(rates);
        return true;
    }

    int hashInput(const string& alg, bool file, const string& input, size_t xofLen,
                  const string& output, Bytes& out) {
        if (file) {
            if (!digestFile(alg, input, xofLen, out)) return ST_IO;
        } else {
            const auto* data = reinterpret_cast<const unsigned char*>(input.data());
            if (!digest(alg, data, input.size(), xofLen, out)) return ST_INTERNAL;
        }

        if (output.empty()) return ST_OK;
        const auto dest = filesystem::u8path(output);
        if (file && filesystem::exists(dest) && filesystem::equivalent(filesystem::u8path(input), dest))
            return ST_USAGE;
        return writeBinFile(output, out) ? ST_OK : ST_IO;
    }

    // ================= Known-answer tests =================
    int runKat(const string& path, size_t& passed, size_t& failed,
               void report(const string&, bool)) {
        passed = failed = 0;
        ifstream f(filesystem::u8path(path));
        if (!f) return ST_IO;
        stringstream ss;
        ss << f.rdbuf();
        const string txt = ss.str();

        const regex kv(R"json("(\w+)"\s*:\s*(?:"([^"]*)"|([0-9]+)))json");
        size_t pos = 0;
        while ((pos = txt.find('{', pos)) != string::npos) {
            size_t end = txt.find('}', pos);
            if (end == string::npos) return ST_FORMAT;
            string obj = txt.substr(pos, end - pos);
            pos = end + 1;
            map<string, string> v;
            for (sregex_iterator it(obj.begin(), obj.end(), kv), e; it != e; ++it)
                v[(*it)[1]] = (*it)[2].matched ? (*it)[2] : (*it)[3];

            bool ok = false;
            try {
                const string alg = v.at("alg"), want = v.at("digest");
                size_t rep = 1;
                if (v.count("repeat") && !toSize(v.at("repeat").c_str(), rep))
                    throw invalid_argument("invalid repeat");
                const string& msg = v.at("msg");
                if (rep > 1000000 || (rep && msg.size() > (1u << 30) / rep))
                    throw invalid_argument("test vector too large");
                Hasher state;
                ok = state.init(alg, want.size() / 2);
                for (size_t i = 0; ok && i < rep; ++i)
                    ok = state.update(msg.data(), msg.size());
                Bytes out;
                ok = ok && state.final(out) && toHex(out) == want;
            }
            catch (const exception&) { ok = false; }
            if (report) report(v.count("name") ? v["name"] : "(unnamed)", ok);
            if (ok) ++passed;
            else ++failed;
        }
        return (failed || !passed) ? ST_CRYPTO : ST_OK;
    }

    // ================= File benchmark =================
    static bool makeDataFile(const string& path, uint64_t size) {
        ofstream f(filesystem::u8path(path), ios::binary | ios::trunc);
        if (!f)
            return false;
        Bytes buf(1u << 16);                      // 64 KiB mau, lap lai
        for (size_t i = 0; i < buf.size(); ++i)
            buf[i] = static_cast<unsigned char>(i * 131 + 7);
        for (uint64_t written = 0; written < size;) {
            size_t n = static_cast<size_t>(min<uint64_t>(buf.size(), size - written));
            if (!f.write(reinterpret_cast<const char*>(buf.data()), static_cast<streamsize>(n)))
                return false;
            written += n;
        }
        f.close();
        return static_cast<bool>(f);
    }

    static bool measure(const string& alg, const string& path, uint64_t size, size_t runs,
                        const Bytes* data, BenchRow& row) {
        using namespace chrono;
        vector<double> latency, throughput;
        for (size_t i = 0; i < runs; ++i) {
            Bytes out;
            const auto start = steady_clock::now();
            const bool ok = data ? digest(alg, *data, out) : digestFile(alg, path, 0, out);
            if (!ok) return false;
            const double us = duration<double, micro>(steady_clock::now() - start).count();
            latency.push_back(us);
            throughput.push_back(static_cast<double>(size) / us);
        }
        row = {data ? "hash-mem" : "hash-stream", alg, size, runs, stats(latency), stats(throughput)};
        return true;
    }

    static string csvStats(const Stats& s) {
        return to_string(s.mean) + "," + to_string(s.median) + "," +
               to_string(s.sd) + "," + to_string(s.ci95);
    }

    int fileBenchmark(size_t runs, bool quick, const string& output, string& error,
                      void report(const BenchRow&)) {
        error.clear();
        if (runs < 2 || runs > 1000) return ST_USAGE;

        TempDirectory dir;
        string csv = "operation,algorithm,size_bytes,runs,"
                     "lat_mean_us,lat_median_us,lat_sd_us,lat_ci95_us,"
                     "thr_mean_MBps,thr_median_MBps,thr_sd_MBps,thr_ci95_MBps\n";

        const char* algorithms[] = {"SHA256", "SHA512", "SHA3-256", "SHA3-512"};
        const pair<string, uint64_t> sizes[] = {
            {"1MiB", 1ull << 20}, {"100MiB", 100ull << 20}, {"1GiB", 1ull << 30}
        };
        const string path = dir.path + "/data.bin";

        for (const auto& item : sizes) {
            const uint64_t size = item.second;
            if (!makeDataFile(path, size)) {
                error = "cannot write data file (" + item.first + ")";
                return ST_IO;
            }
            const size_t count = size >= (100ull << 20) ? min<size_t>(runs, 10) : runs;
            for (const string alg : algorithms) {
                Bytes warmup;
                if (!digestFile(alg, path, 0, warmup)) {
                    error = "hashing failed for " + alg;
                    return ST_INTERNAL;
                }

                // Benchmark streaming first. Skip the in-memory copy for 1 GiB.
                for (bool memory : {false, true}) {
                    if (memory && size > (100ull << 20)) continue;
                    Bytes data;
                    if (memory && !readBinFile(path, data)) {
                        error = "cannot read data file into memory";
                        return ST_IO;
                    }
                    BenchRow row;
                    if (!measure(alg, path, size, count, memory ? &data : nullptr, row)) {
                        error = "hashing failed for " + alg;
                        return ST_INTERNAL;
                    }
                    if (report) report(row);
                    csv += row.operation + "," + alg + "," + to_string(size) + "," + to_string(count) +
                           "," + csvStats(row.latency) + "," + csvStats(row.throughput) + "\n";
                }
            }
            removeFile(path);
            if (quick) break;
        }
        if (!output.empty() && !writeBinFile(output, Bytes(csv.begin(), csv.end()))) {
            error = "cannot write CSV";
            return ST_IO;
        }
        return ST_OK;
    }
}
#endif
