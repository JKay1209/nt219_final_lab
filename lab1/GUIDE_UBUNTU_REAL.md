# Lab 1 — Ubuntu Real Execution Guide (crypto_all_labs/lab1)

> Phiên bản này điều chỉnh theo **máy và đường dẫn dependency thực tế** của VM hiện tại.
> Đây là guide thao tác, **không phải script tự động**. Nên chạy từng khối lệnh và lưu log.

---

## 0. Thông tin môi trường

```bash
LAB="/home/jiakie/NT219/crypto_all_labs/lab1"
CRYPTOPP="/home/jiakie/NT219/cryptopp"
OPENSSL="/home/jiakie/NT219/openssl"

echo "$LAB"
echo "$CRYPTOPP/gcc/lib/libcryptopp.a"
echo "$OPENSSL/gcc/lib64/libcrypto.so"
```

Cấu trúc expect:

```text
/home/jiakie/NT219/crypto_all_labs/
├── cmake/
├── cryptopp/
│   ├── gcc/{include,lib}
│   └── clang/{include,lib}
├── openssl/
│   ├── gcc -> openssl
│   ├── clang -> openssl
│   └── openssl/{bin,include,lib64}
└── lab1/
    ├── src/
    ├── tests/
    ├── kat/
    ├── CMakeLists.txt
    └── scripts/build_linux.sh
```

Nếu `lab1/` chỉ mới có `CMakeLists.txt` và `script/`, copy nguồn từ repo gốc:

```bash
SRC="/home/jiakie/NT219/crypto-labs/lab1"
LAB="/home/jiakie/NT219/crypto_all_labs/lab1"
cp -r "$SRC/src" "$LAB/"
cp -r "$SRC/tests" "$LAB/"
cp -r "$SRC/kat" "$LAB/"
cp -r "$SRC/docs" "$LAB/" 2>/dev/null || true
```

Copy CMake module (folder `cmake` phải ở cùng cấp với `lab1/`, không đặt trong `lab1/`):

```bash
cp -r /home/jiakie/NT219/crypto-labs/cmake \
      /home/jiakie/NT219/crypto_all_labs/cmake
```

Cài toolchain:

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build g++ clang
```

---

## 1. Build GCC & Clang

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1

chmod +x scripts/build_linux.sh

scripts/build_linux.sh gcc
scripts/build_linux.sh clang
```

Kỳ vọng:

```text
build_ubuntu_gcc/aestool
build_ubuntu_clang/aestool
```

Nếu build script báo Ninja/CMake thiếu:

```bash
sudo apt install -y cmake ninja-build
```

Nếu Crypto++ không tìm thấy, проверим:

```bash
ls /home/jiakie/NT219/cryptopp/gcc/include/cryptopp/aes.h
ls /home/jiakie/NT219/cryptopp/gcc/lib/libcryptopp.a
```

Nếu OpenSSL không tìm thấy:

```bash
ls /home/jiakie/NT219/openssl/gcc/lib64/cmake/OpenSSL/OpenSSLConfig.cmake
```

---

## 2. KAT (Known Answer Tests)

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1
mkdir -p output/ubuntu

./build_ubuntu_gcc/aestool --kat kat/vectors.json \
  > output/ubuntu/kat_ubuntu_gcc.txt 2>&1

./build_ubuntu_clang/aestool --kat kat/vectors.json \
  > output/ubuntu/kat_ubuntu_clang.txt 2>&1
```

Xác thực kết quả:

```bash
grep -E 'passed, .* failed' output/ubuntu/kat_ubuntu_*.txt
# Expected: 9 passed, 0 failed
```

---

## 3. Unit tests (Catch2/CTest)

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1

cd build_ubuntu_gcc
ctest --output-on-failure > ../output/ubuntu/test_ubuntu_gcc.txt 2>&1

cd ../build_ubuntu_clang
ctest --output-on-failure > ../output/ubuntu/test_ubuntu_clang.txt 2>&1
```

Kiểm tra:

```bash
grep -E 'tests passed|tests failed|100%' \
  /home/jiakie/NT219/crypto_all_labs/lab1/output/ubuntu/test_ubuntu_*.txt
```

---

## 4. Chuẩn bị dữ liệu negative test

Tối ưu để tránh trường hợp `/dev/urandom` sinh dữ liệu vô tình toàn ký tự hex và bị parse nhầm:

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1
mkdir -p output/ubuntu/key_bin output/ubuntu/neg_results

./build_ubuntu_gcc/aestool keygen \
  --bits 256 --out output/ubuntu/key_bin/key.bin

python3 - <<'PY'
import os
base = 'output/ubuntu/key_bin'
os.makedirs(base, exist_ok=True)
for name, n in [('iv.bin',16), ('iv_wrong.bin',16), ('short_iv.bin',8), ('key_wrong.bin',32)]:
    with open(f'{base}/{name}', 'wb') as f:
        f.write(os.urandom(n))
with open(f'{base}/plain.txt', 'w') as f:
    f.write('Hello World plaintext for testing negative cases\n')
PY
```

Sinh ciphertext:

```bash
./build_ubuntu_gcc/aestool encrypt --mode cbc \
  --key output/ubuntu/key_bin/key.bin \
  --in output/ubuntu/key_bin/plain.txt \
  --out output/ubuntu/key_bin/ct.bin

./build_ubuntu_gcc/aestool encrypt --mode gcm --aead \
  --key output/ubuntu/key_bin/key.bin \
  --in output/ubuntu/key_bin/plain.txt \
  --out output/ubuntu/key_bin/ct_gcm.bin
```

---

## 5. Negative tests

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1

# Wrong key
./build_ubuntu_gcc/aestool decrypt --mode cbc \
  --key output/ubuntu/key_bin/key_wrong.bin \
  --in output/ubuntu/key_bin/ct.bin 2>&1 \
  | tee output/ubuntu/neg_results/neg_key.txt

# Wrong IV
./build_ubuntu_gcc/aestool decrypt --mode cbc \
  --key output/ubuntu/key_bin/key.bin \
  --iv output/ubuntu/key_bin/iv_wrong.bin \
  --in output/ubuntu/key_bin/ct.bin 2>&1 \
  | tee output/ubuntu/neg_results/neg_iv.txt

# Wrong tag (GCM): read valid tag from sidecar, tamper first byte
TAG=$(python3 - <<'PY'
import json
p='output/ubuntu/key_bin/ct_gcm.bin.json'
print(json.load(open(p))['tag'])
PY
)
BADTAG="00${TAG[2:]}"
./build_ubuntu_gcc/aestool decrypt --mode gcm --aead \
  --key output/ubuntu/key_bin/key.bin \
  --in output/ubuntu/key_bin/ct_gcm.bin \
  --tag-hex "$BADTAG" 2>&1 \
  | tee output/ubuntu/neg_results/neg_tag.txt

# Wrong IV length
./build_ubuntu_gcc/aestool encrypt --mode cbc \
  --key output/ubuntu/key_bin/key.bin \
  --iv output/ubuntu/key_bin/short_iv.bin \
  --in output/ubuntu/key_bin/plain.txt 2>&1 \
  | tee output/ubuntu/neg_results/neg_ivlen.txt

# ECB block for payload > 16KiB without --allow-ecb
dd if=/dev/zero of=output/ubuntu/key_bin/large.bin bs=1K count=32
./build_ubuntu_gcc/aestool encrypt --mode ecb \
  --key output/ubuntu/key_bin/key.bin \
  --in output/ubuntu/key_bin/large.bin 2>&1 \
  | tee output/ubuntu/neg_results/neg_ecb.txt
```

Các kết quả phải chứng minh chương trình **fail-closed**: không ghi plaintext khi sai key/IV/tag, và ECB policy reject.

---

## 6. Benchmark

GUIDE cũ dùng `--mode`, `--key`, `--size`, nhưng code hiện tại chạy matrix tất cả mode/size. Vì vậy guide thực tế nên chạy bench mặc định:

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1
mkdir -p output/ubuntu/benchmarks

./build_ubuntu_gcc/aestool bench \
  --runs 30 \
  --out output/ubuntu/benchmarks/bench_ubuntu_gcc_all.csv

./build_ubuntu_clang/aestool bench \
  --runs 30 \
  --out output/ubuntu/benchmarks/bench_ubuntu_clang_all.csv
```

Để benchmark nhanh hơn trong quá trình kiểm tra:

```bash
./build_ubuntu_gcc/aestool bench --quick --out output/ubuntu/benchmarks/bench_quick.csv
```

Vẽ đồ thị:

```bash
mkdir -p output/ubuntu/benchmarks/graph
for csv in output/ubuntu/benchmarks/*.csv; do
  python3 scripts/plot_bench.py "$csv" \
    --out-dir output/ubuntu/benchmarks/graph --platform linux
done
```

### Nếu finder cần exact `--mode`, `--key`, `--size`

Đây là refactor backlog cho `src/main.cpp::cmdBench()`:

- parse `--mode`, `--size`, `--key`, `--warmup`;
- nếu có `--mode`, chỉ chạy mode đó;
- nếu có `--size`, chỉ chạy size đó;
- nếu có `--key`, load key từ `--key`/`--key-hex` thay vì random bytes;
- thêm raw CSV mode với rows per run nếu cần chính xác `run,encrypt_us,decrypt_us`.

---

## 7. So sánh cross-platform

Nên thêm Windows MSVC/GCC/Clang result vào cùng một table sau khi build Windows. Linux side dùng `build_ubuntu_gcc`, `build_ubuntu_clang`.

CPU performance governor (nếu supported):

```bash
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
```

Ghi metadata:

```bash
lscpu | grep -E 'Model name|CPU\(s\)|Thread'
uname -a
g++ --version | head -1
clang++ --version | head -1
```

So sánh CSV Windows/Ubuntu:

```bash
python3 scripts/plot_bench.py --compare \
  /path/to/win_msvc_gcm_16KB.csv \
  /path/to/win_gcc_gcm_16KB.csv \
  /home/jiakie/NT219/crypto_all_labs/lab1/output/ubuntu/benchmarks/bench_ubuntu_gcc_all.csv \
  --labels "Windows MSVC" "Windows GCC" "Ubuntu GCC" \
  --out-dir /home/jiakie/NT219/crypto_all_labs/lab1/output/compare
```

---

## 8. Security hygiene

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1

grep -r "AutoSeededRandomPool" src/
grep -r "nonce\|IV" src/ | head -30
grep -r "verify\|tag" src/
grep -r "allow-ecb\|16.*KB\|16384" src/
```

Kết luận cần đưa vào báo cáo:

1. RNG: `randomBytes()` dùng `AutoSeededRandomPool`.
2. GCM/CCM bắt nonce 12 bytes; các mode khác bắt IV 16 bytes; ECB không IV.
3. AEAD tamper/tag/AAD/key fail phải throw `Error`, không leak plaintext.
4. ECB block input lớn hơn 16 KiB nếu không `--allow-ecb`.
5. Nonce reuse registry hashing `(key|mode|iv)` bằng SHA256, lưu tại `.aestool_nonces`.

---

## 9. Optional shared library

`CMakeLists.txt` hiện hardcode:

```cmake
add_library(aescore STATIC src/aescore.cpp)
```

GUIDE optional yêu cầu `BUILD_SHARED_LIBS=ON`, nên cần chỉnh:

```cmake
add_library(aescore src/aescore.cpp)
```

Khi đó:

```bash
cmake -S . -B build_ubuntu_gcc_shared -DBUILD_SHARED_LIBS=ON
cmake --build build_ubuntu_gcc_shared
# Output: libaescore.so, aestool
```

---

## 10. Checklist hoàn thành

### Build
- [ ] `scripts/build_linux.sh gcc`
- [ ] `scripts/build_linux.sh clang`
- [ ] `ctest` pass cả hai compiler

### KAT
- [ ] `kat_ubuntu_gcc.txt`: 9/9 PASS
- [ ] `kat_ubuntu_clang.txt`: 9/9 PASS

### Negative tests
- [ ] `neg_key.txt`
- [ ] `neg_iv.txt`
- [ ] `neg_tag.txt`
- [ ] `neg_ivlen.txt`
- [ ] `neg_ecb.txt`
- [ ] ctest `cli_negative`: PASS

### Report
- [ ] Methodology: warm-up 1.5s, runs, statistic mean/median/stddev/CI95
- [ ] Security hygiene evidence (grep)
- [ ] Cross-platform table khi có data Windows
- [ ] Hardware metadata: CPU, RAM, OS, compiler versions

---

## 11. Quick reference

```bash
cd /home/jiakie/NT219/crypto_all_labs/lab1

scripts/build_linux.sh gcc
scripts/build_linux.sh clang

./build_ubuntu_gcc/aestool --kat kat/vectors.json > output/ubuntu/kat_ubuntu_gcc.txt
./build_ubuntu_clang/aestool --kat kat/vectors.json > output/ubuntu/kat_ubuntu_clang.txt

cd build_ubuntu_gcc && ctest --output-on-failure > ../output/ubuntu/test_ubuntu_gcc.txt
cd ../build_ubuntu_clang && ctest --output-on-failure > ../output/ubuntu/test_ubuntu_clang.txt

./build_ubuntu_gcc/aestool bench --runs 30 --out output/ubuntu/benchmarks/bench_ubuntu_gcc_all.csv
```

---

*Tạo file: `crypto_all_labs/lab1/GUIDE_UBUNTU_REAL.md` — Guide thực thi cho môi trường hiện tại.*
