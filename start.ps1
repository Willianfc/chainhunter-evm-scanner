# start.ps1 — Sobe o ChainHunter localmente (sem Docker).
# Uso:  powershell -ExecutionPolicy Bypass -File start.ps1
#       start.ps1 -SkipInstall   (pula instalação de dependências)

param(
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $Root "backend"
$FrontendDir = Join-Path $Root "frontend"
$VenvDir = Join-Path $Root ".venv"

Write-Host "==> ChainHunter local setup" -ForegroundColor Cyan

# ---------- Backend: venv + deps ----------
if (-not (Test-Path $VenvDir)) {
    Write-Host "==> Criando venv em .venv" -ForegroundColor Cyan
    python -m venv $VenvDir
}

$Py = Join-Path $VenvDir "Scripts\python.exe"
$Uvicorn = Join-Path $VenvDir "Scripts\uvicorn.exe"

if (-not $SkipInstall) {
    Write-Host "==> Instalando dependências do backend" -ForegroundColor Cyan
    & $Py -m pip install --quiet --upgrade pip
    & $Py -m pip install --quiet -r (Join-Path $BackendDir "requirements.txt")
}

# ---------- Frontend: npm install ----------
$PackageJson = Join-Path $FrontendDir "package.json"
$NodeModules = Join-Path $FrontendDir "node_modules"
if (-not $SkipInstall -and -not (Test-Path $NodeModules)) {
    Write-Host "==> Instalando dependências do frontend" -ForegroundColor Cyan
    Push-Location $FrontendDir
    npm install
    Pop-Location
}

# ---------- Variáveis de ambiente ----------
# SQLite local (sem Postgres). Override via ambiente se desejar.
if (-not $env:DATABASE_URL) { $env:DATABASE_URL = "sqlite:///$Root/chainhunter.db" }
if (-not $env:REPORTS_DIR)  { $env:REPORTS_DIR  = Join-Path $Root "reports" }
New-Item -ItemType Directory -Force -Path $env:REPORTS_DIR | Out-Null

# Opcional: carrega .env simples (KEY=VALUE por linha)
$EnvFile = Join-Path $Root ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match '^\s*([^#=]+?)\s*=\s*(.*)$' -and $_.Trim() -ne '') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
        }
    }
    Write-Host "==> .env carregado" -ForegroundColor Cyan
}

# ---------- Start ----------
Write-Host ""
Write-Host "==> Backend  -> http://localhost:8000 (docs: /docs)" -ForegroundColor Green
Write-Host "==> Frontend -> http://localhost:5173" -ForegroundColor Green
Write-Host ""

# Backend em job separado (o uvicorn roda a partir da raiz p/ pacote backend.*)
$backend = Start-Process -FilePath $Uvicorn `
    -ArgumentList "backend.main:app --reload --host 0.0.0.0 --port 8000" `
    -WorkingDirectory $Root -PassThru -NoNewWindow

# Frontend em primeiro plano (Ctrl+C encerra ambos)
Push-Location $FrontendDir
try {
    npm run dev
}
finally {
    Pop-Location
    if ($backend -and -not $backend.HasExited) {
        Stop-Process -Id $backend.Id -Force
        Write-Host "==> Backend encerrado" -ForegroundColor Yellow
    }
}
