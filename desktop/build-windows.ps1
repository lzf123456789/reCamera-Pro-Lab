$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $Root "engine"
$BinDir = Join-Path $PSScriptRoot "src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

Write-Host "[1/2] Building Go batch OTA engine (Windows amd64)..."
Push-Location $EngineDir
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w" `
    -o (Join-Path $BinDir "recamera-ota-engine-x86_64-pc-windows-msvc.exe") `
    ./cmd/recamera-ota-engine
Pop-Location

Write-Host "[2/2] Building Rust Tauri Windows desktop installer (WebView2)..."
Push-Location (Join-Path $PSScriptRoot "src-tauri")
cargo tauri build
Pop-Location

Write-Host "Done! Installer is under desktop/src-tauri/target/release/bundle/nsis/"
