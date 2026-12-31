param(
    [ValidateSet("gcc", "clang", "msvc")]
    [string]$Compiler = "gcc",

    [ValidateSet("x64", "x86")]
    [string]$Arch = "x86",

    [int]$Runs = 30,

    [switch]$Quick
)

$ErrorActionPreference = "Stop"

# ==================== CAU HINH DUONG DAN & THONG TIN ====================

$RepoRoot   = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))

$BenchDir   = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "outputs\window\benchmarks"))
$FinalCsv   = [System.IO.Path]::GetFullPath((Join-Path $BenchDir "bench_lab6_window_${Compiler}.csv"))

$BuildDir = Join-Path $RepoRoot "build\window_${Compiler}"
$ExePath = Join-Path $BuildDir "signature_tool.exe"
if ($Compiler -eq "msvc" -and -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    $ExePath = Join-Path $BuildDir "Release\signature_tool.exe"
}

# =====================================================================

if ($Runs -lt 2 -or $Runs -gt 1000) {
    throw "Gia tri -Runs phai tu 2 den 1000 (hien tai: $Runs)"
}

if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Khong tim thay $ExePath. Hay build Lab 6 truoc."
}

# Wei25519 needs the compiler-specific OpenSSL build with explicit curves.
$OpenSSLBin = "D:\UIT\NT219_MMH\libs\openssl-4.0.2\$Compiler\bin"
$CryptoDll = Join-Path $OpenSSLBin "libcrypto-4-x64.dll"
if (-not (Test-Path -LiteralPath $CryptoDll -PathType Leaf)) {
    throw "Khong tim thay OpenSSL DLL: $CryptoDll"
}

New-Item -ItemType Directory -Force -Path $BenchDir | Out-Null

$QuickFlag = if ($Quick) { 1 } else { 0 }

Write-Host "======================================================="
Write-Host "Lab 6 - DIGITAL SIGNATURE Benchmark"
Write-Host "Compiler    : $Compiler"
Write-Host "Runs        : $Runs"
Write-Host "Quick       : $QuickFlag"
Write-Host "Project_root: $RepoRoot"
Write-Host "Execute     : $ExePath"
Write-Host "OpenSSL DLL : $CryptoDll"
Write-Host "Output      : $FinalCsv"
Write-Host "======================================================="

# Chay benchmark
$toolArgs = @(
    "bench",
    "--runs", $Runs,
    "--out",  $FinalCsv
)

if ($Quick) {
    $toolArgs += "--quick"
}

$OldPath = $env:PATH
try {
    $env:PATH = "$OpenSSLBin;$OldPath"
    & $ExePath @toolArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Loi khi chay $ExePath (runs=$Runs, quick=$QuickFlag, exit=$LASTEXITCODE, out=$FinalCsv)"
    }
}
finally {
    $env:PATH = $OldPath
}

if (-not (Test-Path -LiteralPath $FinalCsv -PathType Leaf) -or ((Get-Item -LiteralPath $FinalCsv).Length -eq 0)) {
    throw "File CSV benchmark khong duoc tao hoac rong: $FinalCsv"
}

Write-Host "======================================================="
Write-Host "Hoan tat: $FinalCsv"
Write-Host "======================================================="
