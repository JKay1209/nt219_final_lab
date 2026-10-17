#!/bin/bash

PAYLOAD_DIR="payloads"
mkdir -p "$PAYLOAD_DIR"

# Tạo các file payload dữ liệu ngẫu nhiên
for size in 1 4 16 256 1024 8192;
do
    dd if=/dev/urandom of="$PAYLOAD_DIR/payload_${size}KB.bin" bs=1K count=$size 2>/dev/null
done

COMPILER=${1: gcc} # default compiler is gcc, can be changed to clang
KEY="outputs/key_bin/key.bin"

# Khai báo map kích thước bytes và số lần chạy (runs) tương ứng
declare -A SIZE=( [1]=1024 [4]=4096 [16]=16384 [256]=262144 [1024]=1048576 [8192]=8388608 )
declare -A RUNS=( [1]=500 [4]=500 [16]=500 [256]=100 [1024]=50 [8192]=50 )

SIZES="1 4 16 256 1024 8192"
MODES="ecb cbc ofb cfb ctr xts ccm gcm"

# Thư mục chứa kết quả và thư mục tạm để gom file
BENCH_DIR="outputs/ubuntu/benchmarks"
TEMP_DIR="$BENCH_DIR/temp_parts"
FINAL_CSV="$BENCH_DIR/bench_ubuntu_${COMPILER}_all.csv"

mkdir -p "$BENCH_DIR"
mkdir -p "$TEMP_DIR"

echo "======================================================="
echo " Bắt đầu benchmark theo từng size (1KB -> 8MB) cho toàn bộ mode"
echo "======================================================="

# Vòng lặp ngoài: Duyệt theo từng KÍCH THƯỚC (Size)
for sz in $SIZES; 
do
    bytes="${SIZE[$sz]}"
    runs="${RUNS[$sz]}"

    echo "-------------------------------------------------------"
    echo " Size: ${sz}KB | Bytes: $bytes | Runs: $runs"
    echo "-------------------------------------------------------"

    # Vòng lặp trong: Duyệt qua tất cả các MODE cho kích thước hiện tại
    for mode in $MODES; 
    do
        extra=""
        if [ "$mode" = "ecb" ]; then 
            extra="--allow-ecb" 
        fi

        echo "-------------------------------------------------------"
        echo " Mode: $mode"
        echo "-------------------------------------------------------"

        # Chạy aes_tool cho mode và size tương ứng
        ./ubuntu_${COMPILER}/aes_tool bench \
            --mode "$mode" \
            --key "$KEY" \
            --in "$PAYLOAD_DIR/payload_${sz}KB.bin" \
            --runs "$runs" \
            --out "$TEMP_DIR/${sz}KB_${mode}.csv" \
            $extra
    done
done

echo "======================================================="
echo "==> Đang tổng hợp toàn bộ dữ liệu thành file duy nhất..."

# 1. Lấy dòng header (tiêu đề) từ file đầu tiên bất kỳ
first_file=$(ls "$TEMP_DIR"/*.csv | head -n 1)
head -n 1 "$first_file" > "$FINAL_CSV"

# 2. Lấy nội dung dữ liệu (bỏ dòng header) từ tất cả các file thành phần gộp vào file tổng
for f in "$TEMP_DIR"/*.csv; 
do
    tail -n +2 "$f" >> "$FINAL_CSV"
done

# 3. Dọn dẹp thư mục tạm
rm -rf "$TEMP_DIR"

echo "==> [HOÀN TẤT] File tổng hợp đã sẵn sàng tại: $FINAL_CSV"
echo "======================================================="