# Builds standalone Windows executable: D:\slopshield\dist\SlopShieldPro.exe
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[1/3] Building React Frontend (web/dist)..." -ForegroundColor Cyan
Set-Location "$Root\web"
npm install
npm run build

Write-Host "[2/3] Installing PyInstaller & pywebview in backend\.venv..." -ForegroundColor Cyan
Set-Location "$Root\backend"
.\.venv\Scripts\python.exe -m pip install pyinstaller pywebview

Write-Host "[3/3] Compiling SlopShieldPro.exe..." -ForegroundColor Cyan
Set-Location $Root
.\backend\.venv\Scripts\python.exe -m PyInstaller `
  --noconfirm `
  --onefile `
  --windowed `
  --name "SlopShieldPro" `
  --paths "$Root\backend" `
  --paths "$Root" `
  --add-data "$Root\web\dist;web/dist" `
  --add-data "$Root\experiments\results;experiments/results" `
  --collect-all "tree_sitter" `
  --collect-all "tree_sitter_python" `
  --collect-all "tree_sitter_javascript" `
  "$Root\desktop\slopshield_desktop.py"

Write-Host "`nDONE! Your standalone Windows app is ready at: $Root\dist\SlopShieldPro.exe" -ForegroundColor Green
