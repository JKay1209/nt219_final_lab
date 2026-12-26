#include <catch2/catch_test_macros.hpp>

#include "helpers.hpp"
#include "hasher.hpp"
#include "taskA.hpp"
#include "taskB.hpp"
#include "taskD.hpp"
#include "hash_digest_tool.hpp"

using namespace std;

static const Bytes abc = {'a', 'b', 'c'};
static const string sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

// ============================== Task A ==============================
TEST_CASE("Task A - SHA-256 of abc", "[taskA]") {
    Bytes out;
    REQUIRE(taskA::digest("SHA256", abc, out));
    REQUIRE(toHex(out) == sha256);
}

TEST_CASE("Task A - SHA3-256 of abc", "[taskA]") {
    Bytes out;
    REQUIRE(taskA::digest("SHA3-256", abc, out));
    REQUIRE(toHex(out) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
}

TEST_CASE("Task A - SHAKE128 with 16 output bytes", "[taskA]") {
    Bytes out;
    REQUIRE(taskA::digest("SHAKE128", abc.data(), abc.size(), 16, out));
    REQUIRE(toHex(out) == "5881092dd818bf5cf8a3ddb793fbcba7");
    REQUIRE_FALSE(taskA::digest("SHAKE128", abc.data(), abc.size(), 0, out));
}

TEST_CASE("Task A - reject unknown algorithms", "[taskA]") {
    Bytes out;
    REQUIRE_FALSE(taskA::digest("BAD", abc, out));
}

TEST_CASE("Task A - streaming SHA-256 rejects updates after final", "[taskA]") {
    hasher::Hasher h;
    Bytes out;
    REQUIRE(h.init("SHA256"));
    REQUIRE(h.update("a", 1));
    REQUIRE(h.update("bc", 2));
    REQUIRE(h.final(out));
    REQUIRE(toHex(out) == sha256);
    REQUIRE_FALSE(h.update("x", 1));
}

TEST_CASE("Task A - hash a binary file", "[taskA]") {
    TempDirectory temp;
    const string path = temp.path + "/input.bin";
    Bytes out;
    REQUIRE(writeBinFile(path, abc));
    REQUIRE(taskA::digestFile("SHA256", path, 0, out));
    REQUIRE(toHex(out) == sha256);
}

TEST_CASE("Task A - C API for Task B", "[taskA][api]") {
    TempDirectory temp;
    const string path = temp.path + "/input.bin";
    const Bytes data = {'a', 0, 'b', 'c'};
    const string expected = "40bb547d936bbd31318ee37ac8799e7ecbb22eda2651f65e3214bffb8ce97bb4";
    REQUIRE(writeBinFile(path, data));
    const char* version = nt_openssl_version();
    REQUIRE(version != nullptr);
    REQUIRE(string(version) == hasher::opensslVersion());

    unsigned char buf[64] = {};
    size_t len = sizeof(buf);
    REQUIRE(nt_digest("SHA256", data.data(), data.size(), buf, &len) == 1);
    REQUIRE(len == 32);
    REQUIRE(toHex(buf, len) == expected);

    unsigned char fileBuf[64] = {};
    len = sizeof(fileBuf);
    REQUIRE(nt_digest_file("SHA256", path.c_str(), fileBuf, &len) == 1);
    REQUIRE(len == 32);
    REQUIRE(toHex(fileBuf, len) == expected);
}

// ============================== Task B ==============================
TEST_CASE("Task B - SHA-256 from a buffer", "[taskB]") {
    unsigned char buf[64];
    size_t len = sizeof(buf);
    REQUIRE(taskB::digest("SHA256", abc.data(), abc.size(), buf, &len) == 1);
    REQUIRE(len == 32);
    REQUIRE(toHex(buf, len) == sha256);
}

TEST_CASE("Task B - SHA-256 from a file", "[taskB]") {
    TempDirectory temp;
    const string path = temp.path + "/input.bin";
    REQUIRE(writeBinFile(path, abc));

    unsigned char buf[64];
    size_t len = sizeof(buf);
    REQUIRE(taskB::digestFile("SHA256", path.c_str(), buf, &len) == 1);
    REQUIRE(len == 32);
    REQUIRE(toHex(buf, len) == sha256);
}

TEST_CASE("Task B - retry final after a short buffer", "[taskB]") {
    nt_ctx* ctx = taskB::newContext("SHA256", 0);
    REQUIRE(ctx != nullptr);
    CHECK(taskB::update(ctx, abc.data(), abc.size()) == 1);

    unsigned char buf[64];
    size_t len = 1;
    CHECK(taskB::final(ctx, buf, &len) == 0);
    len = sizeof(buf);
    const int ok = taskB::final(ctx, buf, &len);
    taskB::freeContext(ctx);

    REQUIRE(ok == 1);
    REQUIRE(len == 32);
    REQUIRE(toHex(buf, len) == sha256);
}

// ============================== Task D ==============================
TEST_CASE("Task D - PKI self-test D-T1 to D-T4", "[taskD]") {
    REQUIRE(taskD::runSelfTest() == ST_OK);
}
