#Requires -Version 5.1
<#
.SYNOPSIS
    Restore a demo snapshot onto this machine.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\restore.ps1 -Latest
    powershell -ExecutionPolicy Bypass -File scripts\restore.ps1 -Stamp 20250101_120000
    powershell -ExecutionPolicy Bypass -File scripts\restore.ps1 -Latest -SkipQdrant
#>
[CmdletBinding()]
param(
    [string]$Stamp,
    [switch]$Latest,
    [switch]$SkipQdrant,
    [string]$OutRoot = "data\snapshots"
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Get-DotEnv {
    param([string]$Path)
    $map = @{}
    if (Test-Path $Path) {
        foreach ($line in Get-Content $Path) {
            $t = $line.Trim()
            if ($t -eq "" -or $t.StartsWith("#")) { continue }
            $i = $t.IndexOf("=")
            if ($i -lt 1) { continue }
            $map[$t.Substring(0, $i).Trim()] = $t.Substring($i + 1).Trim()
        }
    }
    return $map
}

$envMap = Get-DotEnv (Join-Path $Root ".env")
$pgUser = if ($envMap["POSTGRES_USER"]) { $envMap["POSTGRES_USER"] } else { "aisi" }
$pgDb   = if ($envMap["POSTGRES_DB"])   { $envMap["POSTGRES_DB"] }   else { "aisi" }

$snapRoot = Join-Path $Root $OutRoot

if ($Latest) {
    $candidates = Get-ChildItem -Path $snapRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "postgres.dump") } |
        Sort-Object Name -Descending
    if (-not $candidates) { Write-Host "ERROR: no snapshot found under $snapRoot" -ForegroundColor Red; exit 1 }
    $Stamp = $candidates[0].Name
}

if (-not $Stamp) {
    Write-Host "Usage: scripts\restore.ps1 -Latest   OR   scripts\restore.ps1 -Stamp <yyyyMMdd_HHmmss>" -ForegroundColor Red
    Write-Host ""
    Write-Host "Available snapshots:"
    Get-ChildItem -Path $snapRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.Name)" }
    exit 1
}

$src = Join-Path $snapRoot $Stamp
$dump = Join-Path $src "postgres.dump"
$qtar = Join-Path $src "qdrant_data.tar.gz"

if (-not (Test-Path $dump)) { Write-Host "ERROR: $dump not found" -ForegroundColor Red; exit 1 }

Write-Host "=== restore snapshot $Stamp ===" -ForegroundColor Cyan
Write-Host "source : $src"

try {
    $null = docker ps --format "{{.Names}}" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "docker daemon not reachable" }
} catch {
    Write-Host "ERROR: Docker Desktop is not running. Start it and retry." -ForegroundColor Red
    exit 1
}

# ---- stop app containers that hold connections ----
Write-Host ""
Write-Host "[0/4] stopping api / web / pipeline ..." -ForegroundColor Yellow
docker compose stop api web pipeline 2>$null | Out-Null

# ---- ensure datastores are up ----
Write-Host "[1/4] starting postgres / qdrant ..." -ForegroundColor Yellow
docker compose up -d postgres qdrant | Out-Null
Start-Sleep -Seconds 5

# ---- restore PostgreSQL ----
Write-Host "[2/4] restoring PostgreSQL ..." -ForegroundColor Yellow
docker compose cp $dump "postgres:/tmp/restore.dump" | Out-Null
docker compose exec -T postgres pg_restore -U $pgUser -d $pgDb --clean --if-exists --no-owner /tmp/restore.dump 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "      note: pg_restore reported warnings (normal when objects do not exist yet)" -ForegroundColor DarkYellow
}
docker compose exec -T postgres rm -f /tmp/restore.dump | Out-Null
Write-Host "      done" -ForegroundColor Green

# ---- restore Qdrant volume ----
if ($SkipQdrant -or -not (Test-Path $qtar)) {
    Write-Host "[3/4] Qdrant skipped -> will re-index from PostgreSQL" -ForegroundColor DarkGray
    Write-Host "      run: curl -X POST 'http://localhost:8000/api/admin/index?limit=2000'" -ForegroundColor DarkGray
} else {
    Write-Host "[3/4] restoring Qdrant volume ..." -ForegroundColor Yellow
    docker compose stop qdrant | Out-Null
    $vol = (docker volume ls --format "{{.Name}}" | Where-Object { $_ -like "*qdrant_data*" } | Select-Object -First 1)
    if (-not $vol) { Write-Host "      ! qdrant volume missing; start qdrant once, then retry" -ForegroundColor DarkYellow }
    else {
        $qAbs = (Resolve-Path $src).Path -replace '\\', '/'
        docker run --rm -v "${vol}:/data" -v "${qAbs}:/backup:ro" postgres:16-alpine `
            sh -c "find /data -mindepth 1 -delete 2>/dev/null; tar xzf /backup/qdrant_data.tar.gz -C /data"
        if ($LASTEXITCODE -eq 0) { Write-Host "      done ($vol)" -ForegroundColor Green }
        else { Write-Host "      ! Qdrant restore failed; re-index from PostgreSQL will be needed" -ForegroundColor DarkYellow }
    }
    docker compose up -d qdrant | Out-Null
}

# ---- bring the app back ----
Write-Host "[4/4] starting api / web ..." -ForegroundColor Yellow
docker compose up -d api web | Out-Null
Start-Sleep -Seconds 8

Write-Host ""
Write-Host "Verifying ..." -ForegroundColor Cyan
try {
    $ready = Invoke-RestMethod -Uri "http://localhost:8000/readyz" -TimeoutSec 15
    Write-Host "  readyz : $($ready.status)" -ForegroundColor Green
    $ready.checks.PSObject.Properties | ForEach-Object { Write-Host "    $($_.Name) = $($_.Value)" }
    $stats = Invoke-RestMethod -Uri "http://localhost:8000/api/stats" -TimeoutSec 15
    Write-Host "  documents=$($stats.documents) chunks=$($stats.chunks) cves=$($stats.cves) pending=$($stats.documents_pending)"
    if ($stats.documents_pending -gt 0) {
        Write-Host "  $($stats.documents_pending) documents still pending indexing - the scheduler will pick them up within 60s" -ForegroundColor Yellow
    }
} catch {
    Write-Host "  ! verification failed: $_" -ForegroundColor Red
    Write-Host "    check: docker compose logs -f api" -ForegroundColor Red
}

Write-Host ""
Write-Host "DONE." -ForegroundColor Cyan
Write-Host "Streamlit : http://localhost:8501"
Write-Host "API docs  : http://localhost:8000/docs"
