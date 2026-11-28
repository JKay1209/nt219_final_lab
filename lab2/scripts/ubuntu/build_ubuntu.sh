
#!/usr/bin/env bash
# build_linux.sh - Build + test Lab 2 (AES Modes) on Linux/Kaggle.
#
# Usage:
#   bash scripts/ubuntu/build_linux.sh gcc
#   bash scripts/ubuntu/build_linux.sh clang
#   bash scripts/ubuntu/build_linux.sh gcc --clean
#   bash scripts/ubuntu/build_linux.sh clang --install-deps
#
# Compilers:
#   gcc   - GCC (default)
#   clang - Clang

set -Eeuo pipefail

# Resolve Lab 2 directory
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$LAB_DIR"

COMPILER="gcc"
CLEAN=0
INSTALL=0

# Parse arguments
for arg in "$@"; do
    case "$arg" in
        gcc|clang) COMPILER="$arg" ;;
        --clean) CLEAN=1 ;;
        --install-deps) INSTALL=1 ;;
        -h|--help)
            sed -n '2,17p' "$0"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $arg"
            exit 1
            ;;
    esac
done

# Install dependencies if requested
if [[ "$INSTALL" -eq 1 ]]; then
    echo "[INFO] Installing dependencies..."

    if [[ "$EUID" -eq 0 ]]; then
        apt-get update
        apt-get install -y build-essential clang cmake ninja-build git
    else
        sudo apt-get update
        sudo apt-get install -y build-essential clang cmake ninja-build git
    fi
fi

# Compiler-specific setup
case "$COMPILER" in
    gcc)
        CXX="g++"
        BUILD_DIR="build/ubuntu_gcc"
        ;;
    clang)
        CXX="clang++"
        BUILD_DIR="build/ubuntu_clang"
        ;;
esac

# Check required tools
for tool in cmake ninja "$CXX"; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "[ERROR] Missing '$tool'."
        echo "Run with --install-deps or install it manually."
        exit 1
    }
done

# Clean build directory if requested
if [[ "$CLEAN" -eq 1 ]]; then
    echo "[INFO] Removing old build directory: $BUILD_DIR"
    rm -rf "$BUILD_DIR"
fi

echo
echo "================================================================================"
echo "Building Lab 2 - AES Modes"
echo "Compiler : $COMPILER ($CXX)"
echo "Build dir: $BUILD_DIR"
echo "================================================================================"
echo

# 1. Configure
echo "== 1/4 Configure =="

cmake -S . -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_COMPILER="$CXX"

# 2. Build
echo
echo "== 2/4 Build =="

cmake --build "$BUILD_DIR" --parallel "$(nproc)"

# 3. Run tests
echo
echo "== 3/4 Test =="

TEST_EXE="$BUILD_DIR/test_core"

if [[ -x "$TEST_EXE" ]]; then
    "$TEST_EXE"
else
    echo "[ERROR] Test executable not found: $TEST_EXE"
    exit 1
fi

# 4. Check application
echo
echo "== 4/4 Check executable =="

EXE="$BUILD_DIR/aes_tool"

if [[ ! -x "$EXE" ]]; then
    echo "[ERROR] Executable not found: $EXE"
    exit 1
fi

"$EXE" --help

echo
echo "================================================================================"
echo "SUCCESS! Lab 2 built successfully."
echo "Binary   : $LAB_DIR/$EXE"
echo "================================================================================"
