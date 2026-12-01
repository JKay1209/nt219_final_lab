@echo off
setlocal EnableExtensions EnableDelayedExpansion

:: ===========================================================================
:: Build Lab 1 (aestool) on Windows with MSVC, GCC, or Clang
::
:: Usage (from lab1 folder):
::     scripts\build_window.bat [compiler] [clean]
::
:: Examples:
::     scripts\build_windows.bat msvc
::     scripts\build_windows.bat gcc
::     scripts\build_windows.bat clang
::     scripts\build_windows.bat msvc clean
::
:: Env vars (optional):
::     CRYPTOPP_ROOT     Crypto++ root (default: D:\UIT\NT219_MMH\libs\cryptopp)
::     OPENSSL_ROOT_DIR  OpenSSL root per compiler (auto-detected if not set)
::     MSVC_RUNTIME      MultiThreaded (/MT, default) or MultiThreadedDLL (/MD)
:: ===========================================================================

cd /d "%~dp0\..\.." 

:: Parse arguments
set "COMPILER="
set "ACTION="

:PARSE_ARGS
if "%~1"=="" goto :DONE_PARSE
if /I "%~1"=="msvc"  set "COMPILER=msvc"  & shift & goto :PARSE_ARGS
if /I "%~1"=="gcc"   set "COMPILER=gcc"   & shift & goto :PARSE_ARGS
if /I "%~1"=="clang" set "COMPILER=clang" & shift & goto :PARSE_ARGS
if /I "%~1"=="clean" set "ACTION=clean"   & shift & goto :PARSE_ARGS
echo [WARN] Unknown argument: %~1
shift
goto :PARSE_ARGS

:DONE_PARSE

:: Defaults
if "%COMPILER%"=="" set "COMPILER=msvc"

:: Handle clean action
if /I "%ACTION%"=="clean" (
    echo Cleaning build directories...
    for /d %%D in (window_*) do (
        echo Removing %%D
        rmdir /s /q "%%D" 2>nul
    )
    exit /b 0
)

:: Validate compiler choice
set "VALID_COMPILER=0"
if /I "%COMPILER%"=="msvc"   set "VALID_COMPILER=1"
if /I "%COMPILER%"=="gcc"    set "VALID_COMPILER=1"
if /I "%COMPILER%"=="clang"  set "VALID_COMPILER=1"
if "%VALID_COMPILER%"=="0" (
    echo [ERROR] Invalid compiler: %COMPILER%
    echo Usage: scripts\build_windows.bat ^<msvc^|gcc^|clang^> [clean]
    exit /b 1
)

:: Check for cmake
where cmake >nul 2>nul
if errorlevel 1 (
    echo [ERROR] cmake not found in PATH. Install: winget install Kitware.CMake
    exit /b 1
)

:: Set compiler-specific variables
if /I "%COMPILER%"=="msvc" (
    set "BUILD_DIR=build/window_msvc"
    set GENERATOR=-G "Visual Studio 18 2026" -A x64
    set "CMAKE_CXX_COMPILER="
    set "OPENSSL_ROOT_DIR=D:/UIT/NT219_MMH/libs/openssl-4.0.2/msvc"
    if "%MSVC_RUNTIME%"=="" set "MSVC_RUNTIME=MultiThreaded"
    set "RUNTIME_FLAG=-DCMAKE_MSVC_RUNTIME_LIBRARY=%MSVC_RUNTIME%"
    where cl >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] MSVC compiler ^(cl.exe^) not found.
        echo Run from "x64 Native Tools Command Prompt for VS"
        exit /b 1
    )
)

if /I "%COMPILER%"=="gcc" (
    set "BUILD_DIR=build/window_gcc"
    set GENERATOR=-G "MinGW Makefiles"
    set "CMAKE_CXX_COMPILER=-DCMAKE_CXX_COMPILER=g++.exe"
    set "OPENSSL_ROOT_DIR=D:/UIT/NT219_MMH/libs/openssl-4.0.2/gcc"
    set "RUNTIME_FLAG="
    where g++.exe >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] g++.exe not found in PATH.
        echo Use MSYS2 mingw64 shell: C:\msys64\mingw64\bin\g++.exe
        exit /b 1
    )
)

if /I "%COMPILER%"=="clang" (
    set "BUILD_DIR=build/window_clang"
    set GENERATOR=-G "MinGW Makefiles"
    set "CMAKE_CXX_COMPILER=-DCMAKE_CXX_COMPILER=clang++.exe"
    set "OPENSSL_ROOT_DIR=D:/UIT/NT219_MMH/libs/openssl-4.0.2/clang"
    set "RUNTIME_FLAG="
    where g++.exe >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] g++.exe not found in PATH.
        echo Use MSYS2 mingw64 shell: C:\msys64\mingw64\bin\clang++.exe
        exit /b 1
    )
)

:: Default Crypto++ root (FindCryptoPP.cmake will auto-detect compiler-specific libs)
if "%CRYPTOPP_ROOT%"=="" set "CRYPTOPP_ROOT=D:/UIT/NT219_MMH/libs/cryptopp"

echo.
echo ================================================================================
echo Building Lab 1 AES Tool
echo Compiler: %COMPILER%
echo Build dir: %BUILD_DIR%
echo Crypto++ root: %CRYPTOPP_ROOT%
echo OpenSSL root: %OPENSSL_ROOT_DIR%
echo ================================================================================
echo.

:: Configure
echo == 1/4 Configure ==
cmake -S . -B "%BUILD_DIR%" %GENERATOR% %CMAKE_CXX_COMPILER% ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DCRYPTOPP_ROOT_DIR="%CRYPTOPP_ROOT%" ^
    -DOPENSSL_ROOT_DIR="%OPENSSL_ROOT_DIR%" ^
    %RUNTIME_FLAG%
if errorlevel 1 (
    echo [ERROR] Configure failed.
    exit /b 1
)

:: Build
echo == 2/4 Build ==
cmake --build "%BUILD_DIR%" --config Release
if errorlevel 1 (
    echo [ERROR] Build failed.
    exit /b 1
)

:: Test
echo == 3/4 Test (ctest) ==
pushd "%BUILD_DIR%"
ctest -C Release --output-on-failure
if errorlevel 1 (
    popd
    echo [ERROR] Tests failed.
    exit /b 1
)
popd
:: KAT
echo == 4/4 KAT (Known Answer Tests) ==
set "EXE=%BUILD_DIR%\aes_tool.exe"
if not exist "!EXE!" set "EXE=%BUILD_DIR%\Release\aes_tool.exe"
if not exist "!EXE!" (
    echo [ERROR] Executable not found: !EXE!
    exit /b 1
)
"!EXE!" --kat kat\vectors.json
if errorlevel 1 (
    echo [ERROR] KAT failed.
    exit /b 1
)

echo.
echo ================================================================================
echo SUCCESS! Binary: %CD%\!EXE!
echo ================================================================================
exit /b 0