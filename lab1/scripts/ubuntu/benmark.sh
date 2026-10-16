for size in 1 4 16 256 1024 8192; 
do
    dd if=/dev/urandom of=payload_${size}KB.bin bs=1K count=$size
done

KEY=outputs/key_bin/key.bin

cd /home/jiakie/NT219/crypto_all_labs/lab1
mkdir -p outputs/ubuntu/benchmarks

# size_bytes và runs map
declare -A SIZE=( [1]=1024 [4]=4096 [16]=16384 [256]=262144 [1024]=1048576 [8192]=8388608 )
declare -A RUNS=( [1]=1000 [4]=1000 [16]=1000 [256]=100 [1024]=50 [8192]=20 )

MODES="gcm cbc ctr ccm xts ofb cfb ecb"

# benmark (chỉ dùng gcc hoặc clang) -> Sửa path đúng với compiler
for sz in 1 4 16 256 1024 8192; 
do
  bytes=${SIZE[$sz]}
  runs=${RUNS[$sz]}
  for mode in $MODES; 
  do
    extra=""
    if [ "$mode" = "ecb" ]; then extra="--allow-ecb"; fi
    ./build_ubuntu_gcc/aestool bench \
      --mode "$mode" \
      --key "$KEY" \
      --size "$bytes" \
      --runs "$runs" \
      --out "outputs/ubuntu/benchmarks/bench_ubuntu_gcc_${mode}_${sz}KB.csv" \
      $extra
  done
done


