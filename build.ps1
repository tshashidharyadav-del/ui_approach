# Build the standalone desktop executable with PyInstaller
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m PyInstaller --clean --noconfirm password_manager.spec
Write-Host "Build complete. Executable is in dist\PasswordManagerVault.exe"
