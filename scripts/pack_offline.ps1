#Requires -Version 5.1
<#
.SYNOPSIS
    兼容旧入口：只打包可核验源码，不导出数据库、数据卷或本地配置。
.DESCRIPTION
    离线镜像/数据分发须独立选择已批准成品；此入口不再隐式snapshot。
#>
[CmdletBinding()]
param([switch]$SkipImages, [string]$DistRoot = "dist")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$venvPython = Join-Path $Root ".venv\Scripts\python.exe"
$pythonCommand = if (Test-Path -LiteralPath $venvPython) { $venvPython } else { "python" }
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$destination = Join-Path $DistRoot "ai-sec-intel-code-$stamp.zip"
Write-Host "只打包代码；数据库和镜像另行交付。"
& $pythonCommand -m scripts.package_source --output $destination
if ($LASTEXITCODE -ne 0) { throw "源码打包失败；未执行数据库导出或镜像构建" }
