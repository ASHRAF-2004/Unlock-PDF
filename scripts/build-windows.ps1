<#
.SYNOPSIS
    Build the Unlock PDF Windows release (engine + native GUI) with clang++.

.DESCRIPTION
    No CMake or MSVC required. Uses clang++ (llvm-mingw) and windres, which must
    be on PATH. Produces a staged folder and a versioned .zip under dist/.

    The GUI ("Unlock PDF.exe") is a windows-subsystem binary (no console) with an
    embedded icon, DPI-aware manifest (Common-Controls v6, UTF-8) and version
    info. The engine ("pdf_password_retriever.exe") is the unchanged search core;
    the GUI launches it as a child process and only observes its output.

.PARAMETER Run
    Launch the GUI after a successful build.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.2.0",
    [switch]$Run
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Need($name) {
    $c = Get-Command $name -ErrorAction SilentlyContinue
    if (-not $c) { throw "$name not found on PATH. Install llvm-mingw (clang++, windres)." }
    return $c.Source
}
$clang = Need clang++
$windres = Need windres
Write-Host "clang++ : $clang"
Write-Host "windres : $windres"

$build = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $build | Out-Null

# ---- Shared engine sources ------------------------------------------------
$pdfSrc = @(
    "src/pdf/pdf_parser.cpp",
    "src/pdf/encryption/encryption_handler_registry.cpp",
    "src/pdf/encryption/standard_security_utils.cpp",
    "src/pdf/encryption/rc4_40_handler.cpp",
    "src/pdf/encryption/rc4_128_handler.cpp",
    "src/pdf/encryption/aes128_handler.cpp",
    "src/pdf/encryption/aes256_handler.cpp",
    "src/pdf/encryption/standard_r3_handler.cpp",
    "src/pdf/encryption/pki_handler.cpp",
    "src/pdf/encryption/password_handler.cpp",
    "src/pdf/encryption/open_handler.cpp",
    "src/pdf/encryption/owner_password_handler.cpp",
    "src/pdf/encryption/x509_handler.cpp",
    "src/crypto/aes.cpp",
    "src/crypto/md5.cpp",
    "src/crypto/rc4.cpp",
    "src/crypto/sha2.cpp"
)
$common = @("-std=c++17", "-O2", "-Iinclude", "-DNDEBUG", "-D_CRT_SECURE_NO_WARNINGS")

Write-Host "`n[1/4] Building pdf_password_retriever.exe ..."
& $clang @common "src/main.cpp" "src/util/wordlist_generator.cpp" "src/pdf/pdf_cracker.cpp" `
    "src/pdf/gpu/gpu_cracker.cpp" @pdfSrc -o "$build/pdf_password_retriever.exe"
if ($LASTEXITCODE) { throw "engine build failed" }

Write-Host "[2/4] Building device_probe.exe ..."
& $clang @common "src/device_info.cpp" "src/util/system_info.cpp" `
    @pdfSrc -lws2_32 -o "$build/device_probe.exe"
if ($LASTEXITCODE) { throw "device_probe build failed" }

Write-Host "[3/4] Compiling resources (icon + manifest + version) ..."
& $windres --include-dir "app/win32" "app/win32/resources.rc" -O coff -o "$build/resources.o"
if ($LASTEXITCODE) { throw "windres failed" }

Write-Host "[4/4] Building `"Unlock PDF.exe`" (GUI, no console) ..."
& $clang "-std=c++17" "-O2" "-municode" "-mwindows" "-DNDEBUG" `
    "app/win32/unlock_pdf.cpp" "$build/resources.o" `
    "-lcomctl32" "-lgdi32" "-lcomdlg32" "-lshell32" "-luxtheme" "-lole32" `
    -o "$build/Unlock PDF.exe"
if ($LASTEXITCODE) { throw "GUI build failed" }

# ---- Stage + package ------------------------------------------------------
$stageName = "UnlockPDF-$Version-win64"
$dist = Join-Path $root "dist"
$stage = Join-Path $dist $stageName
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item "$build/Unlock PDF.exe" $stage
Copy-Item "$build/pdf_password_retriever.exe" $stage
Copy-Item "$build/device_probe.exe" $stage

@"
Unlock PDF $Version
PDF password recovery for documents you own.

Run "Unlock PDF.exe". It uses pdf_password_retriever.exe (keep them together).
Drag a locked PDF onto the window, optionally add a wordlist, press Unlock.

(c) Ashraf Ali Hussain Al-Saloul
"@ | Set-Content -Encoding UTF8 (Join-Path $stage "README.txt")

$zip = Join-Path $dist "$stageName.zip"
Remove-Item -Force $zip -ErrorAction SilentlyContinue
Compress-Archive -Path "$stage/*" -DestinationPath $zip
$zipSize = [math]::Round((Get-Item $zip).Length / 1KB, 1)

Write-Host "`nBuilt:" -ForegroundColor Green
Get-ChildItem $stage | ForEach-Object { "  {0,-32} {1,8:N0} bytes" -f $_.Name, $_.Length }
Write-Host "`nPackage: $zip ($zipSize KB)" -ForegroundColor Green

if ($Run) { Start-Process (Join-Path $stage "Unlock PDF.exe") }
