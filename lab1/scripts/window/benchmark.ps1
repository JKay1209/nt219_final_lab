param(
    [ValidateSet("gcc", "clang", "msvc")]
    [string]$Compiler = "gcc",

    [ValidateSet("x64", "x86")]
    [string]$Arch = "x86"

)

$ErrorActionPreference = "Stop"

# ==================== CAU HINH DUONG DAN & THONG TIN ====================
# File dang nam o: ...\lab1\scripts\window\benchmark.ps1 -> lui 3 cap ve ...\lab1
$RepoRoot   = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))

$PayloadDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "payloads"))
$KeyPath    = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "keys\key.bin"))
$BenchDir   = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "outputs\window\benchmark"))
$FinalCsv   = [System.IO.Path]::GetFullPath((Join-Path $BenchDir "benchmark_window_${Compiler}.csv"))

if ($Compiler -eq "msvc") {
    $ExePath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "build\window_${Compiler}\Release\aes_tool.exe"))
}
else {
    $ExePath    = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "build\window_${Compiler}\aes_tool.exe"))
}

$Sizes = @(1, 4, 16, 256, 1024, 8192)
$SizeBytes = @{
    1    = 1024
    4    = 4096
    16   = 16384
    256  = 262144
    1024 = 1048576
    8192 = 8388608
}
$RunsMap = @{
    1    = 500
    4    = 500
    16   = 500
    256  = 100
    1024 = 50
    8192 = 50
}
$Modes = @(
    "ecb", "cbc", "ofb", "cfb", "ctr", "xts", "ccm", "gcm"
)
$ExtraModeFlags = @{
    "ecb" = "--allow-ecb"
}
# =====================================================================

New-Item -ItemType Directory -Force -Path $PayloadDir, $BenchDir | Out-Null
$TempDir = [System.IO.Path]::GetFullPath((Join-Path $BenchDir "temp_parts"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

Write-Host "======================================================="
Write-Host "Lab1 benchmark"
Write-Host "Compiler    : $Compiler"
Write-Host "Project_root: $RepoRoot"
Write-Host "Payload_dir : $PayloadDir"
Write-Host "Keys_file   : $KeyPath"
Write-Host "Execute     : $ExePath"
Write-Host "Output_dir  : $BenchDir"
Write-Host "======================================================="

# 1. Kiem tra binary (in full path de de doi chieu)
if (-not (Test-Path -LiteralPath $ExePath)) {
    $checkedFull = ($CandidateExes | ForEach-Object { [System.IO.Path]::GetFullPath($_) }) -join "; "
    throw "Khong tim thay binary: $ExePath (Da kiem tra: $checkedFull)"
}

if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "Khong tim thay file key: $KeyPath"
}

# 2. Tao payload ngau nhien (bo qua neu ban tu chuan bi file)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    foreach ($sz in $Sizes) {
        $bytes = $SizeBytes[$sz]
        if (-not $bytes) {
            throw "Thieu SizeBytes cho size=${sz}KB"
        }
        $buf = New-Object byte[] $bytes
        $rng.GetBytes($buf)
        $payloadFile = [System.IO.Path]::GetFullPath((Join-Path $PayloadDir "payload_${sz}KB.bin"))
        [System.IO.File]::WriteAllBytes($payloadFile, $buf)
    }
}
finally {
    $rng.Dispose()
}

# 3. Chay benchmark theo tung size va mode
foreach ($sz in $Sizes) {
    $runs = $RunsMap[$sz]
    if (-not $runs) {
        throw "Thieu RunsMap cho size=${sz}KB"
    }
    $payloadFile = [System.IO.Path]::GetFullPath((Join-Path $PayloadDir "payload_${sz}KB.bin"))

    foreach ($mode in $Modes) {
        $partCsv = [System.IO.Path]::GetFullPath((Join-Path $TempDir "${sz}KB_${mode}.csv"))
        $toolArgs = @(
            "bench",
            "--mode", $mode,
            "--key",  $KeyPath,
            "--in",   $payloadFile,
            "--runs", $runs,
            "--out",  $partCsv
        )

        if ($ExtraModeFlags.ContainsKey($mode)) {
            $toolArgs += $ExtraModeFlags[$mode]
        }

        & $ExePath @toolArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Loi khi chay $ExePath (size=$sz, mode=$mode, exit=$LASTEXITCODE, out=$partCsv)"
        }
    }
}

# 4. Gop CSV
$partFiles = Get-ChildItem -Path (Join-Path $TempDir "*.csv") | Sort-Object Name
if ($partFiles.Count -eq 0) {
    throw "Khong co file CSV thanh phan trong: $TempDir"
}

$header = Get-Content -Path $partFiles[0].FullName -TotalCount 1
Set-Content -Path $FinalCsv -Value $header -Encoding UTF8

foreach ($f in $partFiles) {
    Get-Content -Path $f.FullName | Select-Object -Skip 1 | Add-Content -Path $FinalCsv -Encoding UTF8
}

Remove-Item -Path $TempDir -Recurse -Force

Write-Host "======================================================="
Write-Host "Hoan tat: $FinalCsv"
Write-Host "======================================================="