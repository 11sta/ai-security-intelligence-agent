#Requires -Version 5.1
<#
.SYNOPSIS
    Backup demo data (PostgreSQL dump + Qdrant storage volume) to a folder.

.DESCRIPTION
    Produces a self-contained snapshot under data\snapshots\<stamp>\ that can be
    copied to another machine and restored with scripts\restore.ps1.

    Binary-safe: the pg dump is written inside the container and then copied out
    with `docker compose cp`, avoiding PowerShell's stdout re-encoding trap.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\snapshot.ps1
    powershell -ExecutionPolicy Bypass -File scripts\snapshot.ps1 -SkipQdrant
#>
[CmdletBinding()]
param(
    [string]$OutRoot = "data\snapshots",
    [switch]$SkipQdrant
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

Write-Host "=== AI-Sec-Intel demo snapshot ===" -ForegroundColor Cyan
Write-Host "project root : $Root"
Write-Host "postgres     : user=$pgUser db=$pgDb"

# ---- check docker ----
try {
    $null = docker ps --format "{{.Names}}" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "docker daemon not reachable" }
} catch {
    Write-Host "ERROR: Docker Desktop is not running. Start it and retry." -ForegroundColor Red
    exit 1
}

$running = docker ps --format "{{.Names}}"
if (-not ($running -match "postgres")) {
    Write-Host "ERROR: postgres container is not running. Run: docker compose up -d postgres qdrant" -ForegroundColor Red
    exit 1
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$dest = Join-Path $Root (Join-Path $OutRoot $stamp)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$destAbs = (Resolve-Path $dest).Path -replace '\\', '/'
Write-Host "output       : $dest"
Write-Host ""

# ---- 1/2 PostgreSQL ----
Write-Host "[1/2] dumping PostgreSQL ..." -ForegroundColor Yellow
docker compose exec -T postgres pg_dump -U $pgUser -d $pgDb -Fc -f /tmp/aisi_demo.dump
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: pg_dump failed" -ForegroundColor Red; exit 1 }
docker compose cp "postgres:/tmp/aisi_demo.dump" (Join-Path $dest "postgres.dump")
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: docker compose cp failed" -ForegroundColor Red; exit 1 }
docker compose exec -T postgres rm -f /tmp/aisi_demo.dump | Out-Null
$pgSize = [math]::Round((Get-Item (Join-Path $dest "postgres.dump")).Length / 1KB, 1)
Write-Host "      -> postgres.dump ($pgSize KB)" -ForegroundColor Green

# ---- 2/2 Qdrant volume ----
if ($SkipQdrant) {
    Write-Host "[2/2] Qdrant skipped (-SkipQdrant)" -ForegroundColor DarkGray
} else {
    Write-Host "[2/2] archiving Qdrant storage volume ..." -ForegroundColor Yellow
    $vol = (docker volume ls --format "{{.Name}}" | Where-Object { $_ -like "*qdrant_data*" } | Select-Object -First 1)
    if (-not $vol) {
        Write-Host "      ! Qdrant volume not found; it will be rebuilt by re-indexing." -ForegroundColor DarkYellow
    } else {
        Write-Host "      volume: $vol"
        # postgres:16-alpine is already pulled, so we reuse it as the tar helper (no extra image download)
        docker run --rm -v "${vol}:/data:ro" -v "${destAbs}:/backup" postgres:16-alpine `
            tar czf /backup/qdrant_data.tar.gz -C /data .
        if ($LASTEXITCODE -ne 0) {
            Write-Host "      ! Qdrant archive failed; re-index from PostgreSQL will be needed." -ForegroundColor DarkYellow
        } else {
            $qSize = [math]::Round((Get-Item (Join-Path $dest "qdrant_data.tar.gz")).Length / 1KB, 1)
            Write-Host "      -> qdrant_data.tar.gz ($qSize KB)" -ForegroundColor Green
        }
    }
}

# ---- meta ----
$stats = @{}
try {
    $resp = Invoke-RestMethod -Uri "http://localhost:8000/api/stats" -TimeoutSec 10
    $stats = @{
        documents      = $resp.documents
        chunks         = $resp.chunks
        cves           = $resp.cves
        pocs           = $resp.pocs
        papers         = $resp.papers
        attack_chains  = $resp.attack_chains
    }
    Write-Host ""
    Write-Host "API stats    : $($stats | ConvertTo-Json -Compress)" -ForegroundColor DarkGray
} catch {
    Write-Host ""
    Write-Host "API stats    : unavailable (backend not running) - data still backed up" -ForegroundColor DarkGray
}

$meta = [ordered]@{
    created_at       = (Get-Date).ToString("o")
    postgres_dump    = "postgres.dump"
    qdrant_archive   = if ($SkipQdrant) { $null } else { "qdrant_data.tar.gz" }
    qdrant_volume    = $vol
    postgres_user    = $pgUser
    postgres_db      = $pgDb
    # CRITICAL for portability: the restore target must use the same embedding
    # model and dimension, otherwise the stored vectors live in a different
    # space and retrieval silently returns garbage.
    embedding_backend = if ($envMap["EMBEDDING_BACKEND"]) { $envMap["EMBEDDING_BACKEND"] } else { "none" }
    embedding_model   = if ($envMap["EMBEDDING_MODEL"])   { $envMap["EMBEDDING_MODEL"] }   else { "bge-m3" }
    embedding_dim     = if ($envMap["EMBEDDING_DIM"])     { $envMap["EMBEDDING_DIM"] }     else { "1024" }
    rerank_backend    = if ($envMap["RERANK_BACKEND"])    { $envMap["RERANK_BACKEND"] }    else { "llm" }
    llm_providers     = if ($envMap["LLM_PROVIDERS"])     { $envMap["LLM_PROVIDERS"] }     else { "deepseek,ollama" }
    restore_note      = "Set EMBEDDING_BACKEND / EMBEDDING_MODEL / EMBEDDING_DIM to the values above on the target machine, or re-index from PostgreSQL."
    api_stats        = $stats
}
$meta | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $dest "meta.json") -Encoding UTF8

Write-Host ""
Write-Host "DONE. Snapshot: $dest" -ForegroundColor Cyan
Write-Host "Restore on the target machine with:" -ForegroundColor Cyan
Write-Host "    powershell -ExecutionPolicy Bypass -File scripts\restore.ps1 -Stamp $stamp"
Write-Host ""
Write-Host "TIP: remember to copy .env as well (it is git-ignored and NOT inside the snapshot)." -ForegroundColor Yellow
