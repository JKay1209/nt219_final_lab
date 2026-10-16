# 1) Sinh key/IV/plaintext
head -c 32 /dev/urandom > outputs/key_bin/key.bin
head -c 32 /dev/urandom > outputs/key_bin/key_wrong.bin
head -c 16 /dev/urandom > outputs/key_bin/iv.bin
head -c 16 /dev/urandom > outputs/key_bin/iv_wrong.bin
head -c 8  /dev/urandom > outputs/key_bin/short_iv.bin
echo "This is example plaintext for negative testing" > outputs/key_bin/plain.txt

# 2) Tạo ciphertext chuẩn (CBC + GCM)
./build_ubuntu_gcc/aestool encrypt --mode cbc --key outputs/key_bin/key.bin \
  --in outputs/key_bin/plain.txt --out outputs/key_bin/ct_cbc.bin
  
./build_ubuntu_gcc/aestool encrypt --mode gcm --aead --key outputs/key_bin/key.bin \
  --in outputs/key_bin/plain.txt --out outputs/key_bin/ct_gcm.bin

# 3) Negative: sai key (CBC)
./build_ubuntu_gcc/aestool decrypt --mode cbc --key outputs/key_bin/key_wrong.bin \
  --in outputs/key_bin/ct_cbc.bin --out outputs/key_bin/out.txt \
  2>&1 | tee outputs/ubuntu/neg_results/neg_key_cbc.txt

# 4) Negative: sai IV (CBC)
./build_ubuntu_gcc/aestool decrypt --mode cbc --key outputs/key_bin/key.bin \
  --iv outputs/key_bin/iv_wrong.bin \
  --in outputs/key_bin/ct_cbc.bin --out outputs/key_bin/out.txt \
  2>&1 | tee outputs/ubuntu/neg_results/neg_iv.txt

# 5) Negative: IV độ dài sai
./build_ubuntu_gcc/aestool encrypt --mode cbc --key outputs/key_bin/key.bin \
  --iv outputs/key_bin/short_iv.bin \
  --in outputs/key_bin/plain.txt --out outputs/key_bin/ct_cbc.bin \
  2>&1 | tee outputs/ubuntu/neg_results/neg_ivlen.txt

# 6) Negative: ECB file lớn không có --allow-ecb
dd if=/dev/zero of=outputs/key_bin/large.bin bs=1K count=32
./build_ubuntu_gcc/aestool encrypt --mode ecb --key outputs/key_bin/key.bin \
  --in outputs/key_bin/large.bin --out outputs/key_bin/ct_cbc.bin \
  2>&1 | tee outputs/ubuntu/neg_results/neg_ecb.txt

# 7) Negative: AEAD tag sai (GCM)
# Lưu backup trước khi giả mạo tag
cp outputs/key_bin/ct_gcm.bin outputs/key_bin/ct_gcm.bin.bak
python3 - <<'PY'
p = "outputs/key_bin/ct_gcm.bin"
b = bytearray(open(p, "rb").read())
if b:
    b[0] ^= 1
    open(p, "wb").write(b)
PY
./build_ubuntu_gcc/aestool decrypt --mode gcm --aead --key outputs/key_bin/key.bin \
  --in outputs/key_bin/ct_gcm.bin --out outputs/key_bin/out.txt \
  2>&1 | tee outputs/ubuntu/neg_results/neg_tag.txt

# Khôi phục file chuẩn
mv outputs/key_bin/ct_gcm.bin.bak outputs/key_bin/ct_gcm.bin
