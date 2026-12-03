#Requires -Version 5.1
<#
.SYNOPSIS
    打包依赖镜像（postgres + qdrant）为 tar 文件，供离线移植到 Linux（如 U 盘拷贝）。

.DESCRIPTION
    在 Windows Docker Desktop 上运行。产物是两个 tar 文件，
    拷到 Ubuntu 后执行 `docker load -i xxx.tar` 即可导入，无需联网 pull。

.PARAMETER OutputDir
    tar 文件输出目录，默认 .\docker_images

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\pack_images.ps1
    powershell -ExecutionPolicy Bypass -File scripts\pack_images.ps1 -OutputDir D:\docker_images
#>
[CmdletBinding()]
param(
    [string]$OutputDir = ".\docker_images"
)

$ErrorActionPreference = "Stop"

$images = @(
    @{ Name = "postgres:16-alpine";        File = "postgres_16-alpine.tar" },
    @{ Name = "qdrant/qdrant:v1.12.4";     File = "qdrant_v1.12.4.tar" }
)

# 确保镜像已存在，不存在先 pull
foreach ($img in $images) {
    docker image inspect $img.Name *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "镜像不存在，先拉取：$($img.Name)" -ForegroundColor Yellow
        docker pull $img.Name
        if ($LASTEXITCODE -ne 0) {
            Write-Host "拉取失败：$($img.Name)" -ForegroundColor Red
            exit 1
        }
    } else {
        Write-Host "镜像已存在：$($img.Name)" -ForegroundColor DarkGray
    }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$abs = (Resolve-Path $OutputDir).Path

Write-Host ""
foreach ($img in $images) {
    $out = Join-Path $abs $img.File
    Write-Host "打包 $($img.Name) -> $out" -ForegroundColor Cyan
    docker save $img.Name -o $out
    if ($LASTEXITCODE -ne 0) {
        Write-Host "打包失败：$($img.Name)" -ForegroundColor Red
        exit 1
    }
    $size = [math]::Round((Get-Item $out).Length / 1MB, 1)
    Write-Host "  完成（$size MB）" -ForegroundColor Green
}

Write-Host ""
Write-Host "=============================================================" -ForegroundColor White
Write-Host "  打包完成。把目录 $abs 整个拷到 Ubuntu" -ForegroundColor Green
Write-Host "=============================================================" -ForegroundColor White
Write-Host ""
Write-Host "在 Ubuntu 上执行（无需联网）：" -ForegroundColor Cyan
foreach ($img in $images) {
    Write-Host "  docker load -i $($img.File)" -ForegroundColor Gray
}
Write-Host "  docker compose up -d postgres qdrant" -ForegroundColor Gray
Write-Host ""
Write-Host "提示：应用镜像（api/web）没打包，它们用 Dockerfile 构建，" -ForegroundColor DarkGray
Write-Host "      Ubuntu 上联网时执行 docker compose build api web 即可。" -ForegroundColor DarkGray
Write-Host ""
