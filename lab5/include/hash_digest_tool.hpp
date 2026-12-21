# pragma once

#if defined(NT_BUILD_EXE) && defined(NT_BUILD_DLL)
    #error "Select only one: NT_BUILD_EXE or NT_BUILD_DLL"
#elif !defined(NT_BUILD_EXE) && !defined(NT_BUILD_DLL)
    #error "Define NT_BUILD_EXE or NT_BUILD_DLL"
#endif

#include "helpers.hpp"
#include "hasher.hpp"
#include "taskA.hpp"
#include "taskB.hpp"
#include "taskC.hpp"
#include "taskD.hpp"

#include <fstream>
#include <vector>

bool writeBinFile(const string& path, const Bytes& data);
bool readBinFile(const string& path, Bytes& out);

int runProcess(const vector<string>& argvList);

size_t loadBlock(istream& in, unsigned int block[16]);
void appendBlock(Bytes& out, const unsigned int block[16]);

bool applyPrefix(const string& prefixPath, unsigned int IV[4], Bytes& prefixBytes);


// ------------------- md5fastcoll lib --------------------
void md5fastcoll_seed(unsigned int seed1, unsigned int seed2);

void md5_compress(unsigned int ihv[4], const unsigned int block[16]);

void find_collision(const unsigned int IV[4],
                     unsigned int msg1block0[16], unsigned int msg1block1[16],
                     unsigned int msg2block0[16], unsigned int msg2block1[16],
                     bool verbose = false);
                     
int runMd5Collide(const string& prefix, const string& out1, const string& out2,
            Bytes& m1, Bytes& m2, Bytes& s1, Bytes& s2);

// =============================================================================================
// DLL / SO build
// =============================================================================================
#if defined(NT_BUILD_DLL)

NT_API int nt_pki_gen_key(const char* outDir);

NT_API int nt_pki_gen_csr(const char* outDir, const char* domain);

NT_API int nt_pki_verify_csr(const char* csrPemPath);

NT_API int nt_md5_collide(const char* tool, const char* prefix, const char* outDir,
                           int* md5Equal, int* sha256Differs);

#endif  

