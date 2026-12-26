
#!/usr/bin/env bash
# build_ubuntu.sh - Build + test Lab 5 (Hash) on Linux/Kaggle.
#
# Usage:
#   bash scripts/ubuntu/build_ubuntu.sh gcc
#   bash scripts/ubuntu/build_ubuntu.sh clang
#   bash scripts/ubuntu/build_ubuntu.sh gcc --clean
#   bash scripts/ubuntu/build_ubuntu.sh clang --install-deps
#
# Compilers:
#   gcc   - GCC (default)
#   clang - Clang
#
# Environment:
#   OPENSSL_ROOT_DIR - Custom OpenSSL installation root
#   BUILD_JOBS       - Number of parallel build jobs

set -Eeuo pipefail

# Resolve Lab 5 directory
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$LAB_DIR"

COMPILER="gcc"
CLEAN=0
INSTALL=0
BUILD_JOBS="${BUILD_JOBS:-$(nproc)}"

# Parse arguments
for arg in "$@"; do
    case "$arg" in
        gcc|clang) COMPILER="$arg" ;;
        --clean) CLEAN=1 ;;
        --install-deps) INSTALL=1 ;;
        -h|--help)
            sed -n '2,20p' "$0"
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
        apt-get install -y build-essential clang cmake ninja-build git libssl-dev
    else
        sudo apt-get update
        sudo apt-get install -y build-essential clang cmake ninja-build git libssl-dev
    fi
fi

# Compiler-specific setup
case "$COMPILER" in
    gcc)
        CXX="g++"
        BUILD_DIR="build/ubuntu_gcc"
        OPENSSL_COMPILER_SUBDIR="gcc"
        ;;
    clang)
        CXX="clang++"
        BUILD_DIR="build/ubuntu_clang"
        OPENSSL_COMPILER_SUBDIR="clang"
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

# Detect OpenSSL root
if [[ -z "${OPENSSL_ROOT_DIR:-}" ]]; then
    CUSTOM_OPENSSL="$HOME/NT219/libs/openssl/$OPENSSL_COMPILER_SUBDIR"

    if [[ -d "$CUSTOM_OPENSSL" ]]; then
        OPENSSL_ROOT_DIR="$CUSTOM_OPENSSL"
    else
        OPENSSL_ROOT_DIR="/usr"
    fi
fi

# Check OpenSSL command (of the selected root, not the one in PATH)
OSSL_BIN="$OPENSSL_ROOT_DIR/bin/openssl"
if [[ -x "$OSSL_BIN" ]]; then
    echo "[INFO] $("$OSSL_BIN" version)"
else
    echo "[WARNING] $OSSL_BIN not found (OpenSSL 4.0.2 may not be installed there)."
    command -v openssl >/dev/null 2>&1 && echo "[INFO] PATH openssl: $(openssl version)"
fi

# Clean build directory if requested
if [[ "$CLEAN" -eq 1 ]]; then
    echo "[INFO] Removing old build directory: $BUILD_DIR"
    rm -rf "$BUILD_DIR"
fi

echo
echo "================================================================================"
echo "Building Lab 5 - Hash and PKI"
echo "Compiler     : $COMPILER ($CXX)"
echo "Build dir    : $BUILD_DIR"
echo "OpenSSL root : $OPENSSL_ROOT_DIR"
echo "================================================================================"
echo

# 1. Configure
echo "== 1/4 Configure =="

cmake -S . -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR" -DBUILD_DLL=ON -DBUILD_TESTS=ON

# 2. Build
echo
echo "== 2/4 Build =="

cmake --build "$BUILD_DIR" --parallel "$BUILD_JOBS"

# 3. Run tests
echo
echo "== 3/4 Test =="

(
    cd "$BUILD_DIR"
    ctest --output-on-failure
)

# 4. Check application
echo
echo "== 4/4 Check executable =="

EXE="$BUILD_DIR/hash_digest_tool"

if [[ ! -x "$EXE" ]]; then
    echo "[ERROR] Executable not found: $EXE"
    exit 1
fi

"$EXE" --help

echo
echo "================================================================================"
echo "SUCCESS! Lab 5 built successfully."
echo "Binary       : $LAB_DIR/$EXE"
echo "================================================================================"
