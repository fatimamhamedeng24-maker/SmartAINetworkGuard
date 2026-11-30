# Builds SmartAINetworkGuard.exe. Run from the project folder:
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
}
$python = ".venv\Scripts\python.exe"
& $python -m pip install --upgrade pip
& $python -m pip install -r requirements.txt

& $python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name SmartAINetworkGuard `
    --collect-submodules keyring.backends `
    --collect-data customtkinter `
    --exclude-module tkinter.test `
    main.py

Write-Host ""
Write-Host "Built: dist\SmartAINetworkGuard.exe"
