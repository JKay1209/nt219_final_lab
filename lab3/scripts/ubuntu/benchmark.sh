#!/usr/bin/env bash
# Benchmark Lab 3 - RSA Modes.
#
# Usage:
#   bash scripts/ubuntu/benchmark.sh
#   bash scripts/ubuntu/benchmark.sh --compiler gcc
#   bash scripts/ubuntu/benchmark.sh 30 --compiler clang
#   bash scripts/ubuntu/benchmark.sh 10 --quick -c gcc
#
# Arguments:
#   $1                        = Number of benchmark runs (default: 30)
#   --compiler <name> | -c    = Compiler build suffix for build/ubuntu_<name> (default: clang)
#   --quick                   = Use only the 1 MiB input

set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

RUNS=30
QUICK=0
COMPILER="clang"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --quick)
            QUICK=1
            shift
            ;;
        --compiler|-c)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "[ERROR] Missing value for $1"
                exit 1
            fi
            COMPILER="$2"
            shift 2
            ;;
        --compiler=*)
            COMPILER="${1#*=}"
            shift
            ;;
        *)
            if [[ "$1" =~ ^[0-9]+$ ]]; then
                RUNS="$1"
                shift
            else
                echo "[ERROR] Unknown argument: $1"
                exit 1
            fi
            ;;
    esac
done

BUILD_DIR="$LAB_DIR/build/ubuntu_${COMPILER}"
EXE="$BUILD_DIR/rsa_tool"

if [[ ! -x "$EXE" ]]; then
    echo "[ERROR] rsa_tool not found in: $BUILD_DIR"
    echo "Please build Lab 3 first:"
    echo "bash scripts/ubuntu/build_ubuntu.sh --compiler $COMPILER"
    exit 1
fi

OUTPUT_DIR="$LAB_DIR/outputs/ubuntu/benchmark"
mkdir -p "$OUTPUT_DIR"

CSV="$OUTPUT_DIR/bench_ubuntu_${COMPILER}.csv" 

echo "======================================================"
echo " Lab 4 - ECC Benchmark"
echo " Compiler   : $COMPILER"
echo " Build Dir  : $BUILD_DIR"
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
echo " Compiler : $COMPILER"
echo " CSV      : $CSV"
echo "======================================================"