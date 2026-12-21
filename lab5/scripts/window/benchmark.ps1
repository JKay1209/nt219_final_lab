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
$FinalCsv   = [System.IO.Path]::GetFullPath((Join-Path $BenchDir "bench_lab5_window_${Compiler}.csv"))

if ($Compiler -eq "msvc") {
    $ExePath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "build\window_${Compiler}\Release\aes_tool.exe"))
}
else {
    $ExePath    = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "build\window_${Compiler}\aes_tool.exe"))
}

# =====================================================================

if ($Runs -le 0) {
    throw "Gia tri -Runs phai lon hon 0 (hien tai: $Runs)"
}

New-Item -ItemType Directory -Force -Path $BenchDir | Out-Null

$QuickFlag = if ($Quick) { 1 } else { 0 }

Write-Host "======================================================="
Write-Host "Lab 5 - HASH & DIGEST Benchmark"
Write-Host "Compiler    : $Compiler"
Write-Host "Runs        : $Runs"
Write-Host "Quick       : $QuickFlag"
Write-Host "Project_root: $RepoRoot"
Write-Host "Execute     : $ExePath"
Write-Host "Output      : $FinalCsv"
Write-Host "======================================================="

# 1. Kiem tra binary (in full path de de doi chieu)
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    $checkedFull = ($CandidateExes | ForEach-Object { [System.IO.Path]::GetFullPath($_) }) -join "; "
    throw "Khong tim thay hash_digest_tool.exe. Hay build Lab 5 truoc (Da kiem tra: $checkedFull)"
}

# 2. Chay benchmark
$toolArgs = @(
    "bench",
    "--runs", $Runs,
    "--out",  $FinalCsv
)

if ($Quick) {
    $toolArgs += "--quick"
}

& $ExePath @toolArgs
if ($LASTEXITCODE -ne 0) {
    throw "Loi khi chay $ExePath (runs=$Runs, quick=$QuickFlag, exit=$LASTEXITCODE, out=$FinalCsv)"
}

if (-not (Test-Path -LiteralPath $FinalCsv -PathType Leaf) -or ((Get-Item -LiteralPath $FinalCsv).Length -eq 0)) {
    throw "File CSV benchmark khong duoc tao hoac rong: $FinalCsv"
}

Write-Host "======================================================="
Write-Host "Hoan tat: $FinalCsv"
Write-Host "======================================================="