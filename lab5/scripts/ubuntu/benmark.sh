
#!/usr/bin/env bash
# Benchmark Lab 3 - RSA Modes.
#
# Usage:
#   bash scripts/ubuntu/benmark.sh
#   bash scripts/ubuntu/benmark.sh 30
#   bash scripts/ubuntu/benmark.sh 10 --quick
#
# Arguments:
#   $1 = Number of benchmark runs (default: 30)
#   --quick = Shorter warm-up and operation budget

set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="$LAB_DIR/build/ubuntu_gcc"
EXE="$BUILD_DIR/rsa_tool"

RUNS=30
QUICK=0

for arg in "$@"; do
    case "$arg" in
        --quick) QUICK=1 ;;
        *)
            if [[ "$arg" =~ ^[0-9]+$ ]]; then
                RUNS="$arg"
            else
                echo "[ERROR] Unknown argument: $arg"
                exit 1
            fi
            ;;
    esac
done

if [[ ! -x "$EXE" ]]; then
    echo "[ERROR] rsa_tool not found."
    echo "Please build Lab 3 first:"
    echo "bash scripts/ubuntu/build_ubuntu.sh"
    exit 1
fi

OUTPUT_DIR="$LAB_DIR/outputs/ubuntu/benmark"
mkdir -p "$OUTPUT_DIR"

CSV="$OUTPUT_DIR/bench_lab3_ubuntu.csv"

echo "======================================================"
echo " Lab 3 - RSA Benchmark"
echo " Runs       : $RUNS"
echo " Quick      : $QUICK"
echo " Output     : $CSV"
echo "======================================================"

ARGS=(
    bench
    --runs "$RUNS"
    --out "$CSV"
)

if [[ "$QUICK" -eq 1 ]]; then
    ARGS+=(--quick)
fi

# Run benchmark
"$EXE" "${ARGS[@]}"

if [[ ! -s "$CSV" ]]; then
    echo "[ERROR] Benchmark CSV was not generated."
    exit 1
fi

echo
echo "======================================================"
echo " BENCHMARK COMPLETED"
echo " CSV: $CSV"
echo "======================================================"
