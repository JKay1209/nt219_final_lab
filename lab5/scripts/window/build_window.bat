@echo off
setlocal EnableExtensions
cd /d "%~dp0\..\.." || exit /b 1
set "compiler=gcc"
set "clean="
:parse
if "%~1"=="" goto configure
if /i "%~1"=="clean" (
    set "clean=--clean-first"
) else if /i "%~1"=="gcc" (
    set "compiler=gcc"
) else if /i "%~1"=="clang" (
    set "compiler=clang"
) else if /i "%~1"=="msvc" (
    set "compiler=msvc"
) else (
    echo Usage: build_window.bat [gcc^|clang^|msvc] [clean]
    exit /b 1
)
shift
goto parse

:configure
set "build=build\window_%compiler%"
set "config="
set "generator=-G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=g++.exe"
if "%compiler%"=="clang" set "generator=-G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=clang++.exe"
if "%compiler%"=="msvc" (
    set "generator=-G "Visual Studio 18 2026" -A x64"
    set "config=\Release"
)
if not defined OPENSSL_ROOT_DIR set "OPENSSL_ROOT_DIR=D:/UIT/NT219_MMH/libs/openssl-4.0.2/%compiler%"
cmake -S . -B "%build%" %generator% -DCMAKE_BUILD_TYPE=Release ^
    -DOPENSSL_ROOT_DIR:PATH="%OPENSSL_ROOT_DIR%" -DBUILD_DLL=ON -DBUILD_TESTS=ON || exit /b 1
cmake --build "%build%" --config Release --parallel 4 %clean% || exit /b 1
ctest --test-dir "%build%" -C Release --output-on-failure --no-tests=error || exit /b 1
echo EXE: %CD%\%build%%config%\hash_digest_tool.exe
echo DLL: %CD%\%build%\lib%config%\hash_digest_core.dll
