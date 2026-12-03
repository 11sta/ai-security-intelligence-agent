#Requires -Version 5.1
<#
.SYNOPSIS
    一键初始化：创建虚拟环境 → 装依赖 → 建 .env → 起数据库 → 建表 → 灌数据 → 自检。

.DESCRIPTION
    幂等：重复运行不会破坏已有数据。
    第一次跑请直接执行： powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1

.PARAMETER SkipInstall
    跳过 pip install（依赖已装好时用，能省 2 分钟）

.PARAMETER Force
    强制重新安装依赖；仅与 -SeedDemo 一起使用时才重灌演示数据

.PARAMETER SeedDemo
    显式将合成演示数据写入选定的演示库。默认不灌数据

.PARAMETER SkipSeed
    不灌演示数据（等采集流水线写入真实数据）

.PARAMETER AllInDocker
    连 api 和 web 也跑在 Docker 里，不在 PyCharm 里跑

.PARAMETER UseMirror
    用清华镜像源装依赖（pypi.org 连不上时用，国内/墙后环境）

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -SkipInstall
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -AllInDocker
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -UseMirror
#>
[CmdletBinding()]
param(
    [switch]$SkipInstall,
    [switch]$Force,
    [switch]$SkipSeed,
    [switch]$SeedDemo,
    [switch]$AllInDocker,
    [switch]$UseMirror
)

$ErrorActionPreference = "Stop"
if ($SkipSeed -and $SeedDemo) { throw "-SkipSeed 与 -SeedDemo 不能同时使用" }

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$script:StepNo = 0
$script:Warnings = @()

function Write-Step {
    param([string]$Text)
    $script:StepNo++
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $script:StepNo, $Text) -ForegroundColor Cyan
}

function Write-Ok   { param([string]$T) Write-Host "    OK   $T" -ForegroundColor Green }
function Write-Info { param([string]$T) Write-Host "         $T" -ForegroundColor DarkGray }
function Write-Warn2 {
    param([string]$T)
    Write-Host "    WARN $T" -ForegroundColor Yellow
    $script:Warnings += $T
}
function Write-Bad  { param([string]$T) Write-Host "    FAIL $T" -ForegroundColor Red }
function Write-Fix  { param([string]$T) Write-Host "         -> $T" -ForegroundColor Magenta }

function Test-Port {
    param([int]$Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect("127.0.0.1", $Port)
        $client.Close()
        return $true
    } catch {
        return $false
    }
}

function Wait-Port {
    param([int]$Port, [string]$Name, [int]$TimeoutSec = 90)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Port $Port) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

Write-Host ""
Write-Host "=============================================================" -ForegroundColor White
Write-Host "  AI 安全知识情报系统  ——  一键初始化" -ForegroundColor White
Write-Host "=============================================================" -ForegroundColor White
Write-Host "  项目目录: $Root"

# =============================================================== 1. Python
Write-Step "检查 Python 版本"

$baseExe = $null
$baseArgs = @()
# 注意：不要用 $args 作为变量名（PowerShell 自动变量）
$candidates = @(
    @("py", "-3.12"),
    @("py", "-3.11"),
    @("py", "-3"),
    @("python")
)
foreach ($cand in $candidates) {
    $exe = $cand[0]
    $pyArgs = @()
    if ($cand.Count -gt 1) { $pyArgs = @($cand[1..($cand.Count - 1)]) }

    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    try {
        $verText = & $exe @pyArgs -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -ne 0) { continue }
        if ($verText -eq "3.11" -or $verText -eq "3.12") {
            $baseExe = $exe
            $baseArgs = $pyArgs
            Write-Ok "$exe $($pyArgs -join ' ')  ->  Python $verText"
            break
        }
    } catch { continue }
}

if (-not $baseExe) {
    Write-Bad "没有找到 Python 3.11 或 3.12"
    Write-Fix "安装 Python 3.12: https://www.python.org/downloads/release/python-3129/"
    Write-Fix "安装时务必勾选 'Add python.exe to PATH'，装完重开 PowerShell"
    exit 1
}

# =============================================================== 2. venv
Write-Step "准备虚拟环境 .venv"

$venvPy = Join-Path $Root ".venv\Scripts\python.exe"
if (Test-Path $venvPy) {
    $existing = & $venvPy -c "import sys; print('%d.%d' % sys.version_info[:2])"
    if ($existing -eq "3.11" -or $existing -eq "3.12") {
        Write-Ok "已存在，Python $existing"
    } else {
        Write-Warn2 "已存在的 .venv 是 Python $existing，需要重建"
        Remove-Item -Recurse -Force (Join-Path $Root ".venv")
        & $baseExe @baseArgs -m venv (Join-Path $Root ".venv")
        Write-Ok "已重建"
    }
} else {
    & $baseExe @baseArgs -m venv (Join-Path $Root ".venv")
    if (-not (Test-Path $venvPy)) { Write-Bad "创建虚拟环境失败"; exit 1 }
    Write-Ok "已创建 .venv"
}

# =============================================================== 3. 依赖
Write-Step "安装 Python 依赖"

$depsOk = $false
try {
    & $venvPy -c "import fastapi, sqlalchemy, qdrant_client, langgraph, streamlit, pandas" 2>$null
    if ($LASTEXITCODE -eq 0) { $depsOk = $true }
} catch { $depsOk = $false }

if ($depsOk -and -not $Force) {
    Write-Ok "核心依赖已就绪（跳过安装；想强制重装用 -Force）"
} elseif ($SkipInstall) {
    Write-Warn2 "指定了 -SkipInstall 但依赖不完整"
    Write-Fix "去掉 -SkipInstall 重新运行"
} else {
    Write-Info "正在安装（首次约 3-8 分钟，请耐心等待）..."
    & $venvPy -m pip install --upgrade pip --quiet

    $pipIndex = @()
    if ($UseMirror) {
        $pipIndex = @("-i", "https://pypi.tuna.tsinghua.edu.cn/simple")
        Write-Info "使用清华镜像源（墙后/国内环境）"
    }

    # requirements.txt 是历史快照；当前声明才是开发环境安装入口。
    & $venvPy -m pip install -e ".[dev]" @pipIndex
    if ($LASTEXITCODE -ne 0) {
        Write-Bad "依赖安装失败"
        Write-Fix "确认 Python 版本是 3.12；网络受限时加 -UseMirror 重试"
        exit 1
    }
    Write-Ok "依赖安装完成"
}

# =============================================================== 4. .env
& $venvPy -m pip check
if ($LASTEXITCODE -ne 0) { Write-Bad "依赖一致性检查失败"; exit 1 }

Write-Step "检查配置文件 .env"

$envPath = Join-Path $Root ".env"
$envExample = Join-Path $Root ".env.example"
if (-not (Test-Path $envPath)) {
    Copy-Item $envExample $envPath
    Write-Ok "已从 .env.example 创建 .env"
} else {
    Write-Ok "已存在"
}

$envMap = @{}
foreach ($line in Get-Content $envPath) {
    $t = $line.Trim()
    if ($t -eq "" -or $t.StartsWith("#")) { continue }
    $i = $t.IndexOf("=")
    if ($i -lt 1) { continue }
    $envMap[$t.Substring(0, $i).Trim()] = $t.Substring($i + 1).Trim()
}

$hasKey = $false
foreach ($k in @("DEEPSEEK_API_KEY", "DASHSCOPE_API_KEY", "ZHIPU_API_KEY", "OPENAI_API_KEY")) {
    if ($envMap[$k]) { $hasKey = $true }
}

if ($hasKey) {
    Write-Ok "已配置云端 LLM API Key"
} else {
    Write-Warn2 ".env 里还没有填任何 LLM API Key"
    Write-Fix "用记事本打开 $envPath"
    Write-Fix "找到 DEEPSEEK_API_KEY= 这一行，填上你的 key（https://platform.deepseek.com/）"
    Write-Info "（没有 key 也能继续，但问答功能会不可用；检索功能正常）"
}

$embBackend = if ($envMap["EMBEDDING_BACKEND"]) { $envMap["EMBEDDING_BACKEND"] } else { "none" }
if ($embBackend -eq "none" -or $embBackend -eq "") {
    Write-Warn2 "EMBEDDING_BACKEND=$embBackend （只做关键词检索，能跑但召回质量一般）"
    Write-Fix "先跑通，再改成 ollama 或 api（见 docs\GETTING_STARTED.md 第 5 节）"
} else {
    Write-Ok "Embedding 后端: $embBackend"
}

# =============================================================== 5. Docker
Write-Step "启动数据库与向量库（Docker）"

$dockerOk = $false
try {
    $null = docker ps --format "{{.Names}}" 2>&1
    if ($LASTEXITCODE -eq 0) { $dockerOk = $true }
} catch { $dockerOk = $false }

if (-not $dockerOk) {
    Write-Bad "连不上 Docker"
    Write-Fix "① 启动 Docker Desktop（开始菜单搜索，等右下角鲸鱼图标变绿）"
    Write-Fix "② 等 1-2 分钟后重新运行本脚本"
    Write-Fix "③ 若仍失败，重启 Docker Desktop"
    exit 1
}
Write-Ok "Docker 可用"

docker compose up -d postgres qdrant | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Bad "docker compose up 失败"
    Write-Fix "手动执行看详细错误： docker compose up -d postgres qdrant"
    exit 1
}

Write-Info "等待服务就绪 ..."
$pgOk = Wait-Port -Port 5432 -Name "PostgreSQL" -TimeoutSec 90
$qdOk = Wait-Port -Port 6333 -Name "Qdrant" -TimeoutSec 90
if ($pgOk) { Write-Ok "PostgreSQL 已就绪 (5432)" } else { Write-Bad "PostgreSQL 未就绪" }
if ($qdOk) { Write-Ok "Qdrant 已就绪 (6333)" } else { Write-Bad "Qdrant 未就绪" }
if (-not ($pgOk -and $qdOk)) {
    Write-Fix "查看日志： docker compose logs postgres"
    Write-Fix "查看日志： docker compose logs qdrant"
    exit 1
}

# =============================================================== 6. 建表
Write-Step "创建数据库表"
& $venvPy -m scripts.reset_db --keep
if ($LASTEXITCODE -ne 0) {
    Write-Bad "建表失败"
    Write-Fix "检查 .env 里的 DATABASE_URL 或 POSTGRES_* 配置"
    exit 1
}
Write-Ok "表结构就绪"

# =============================================================== 7. Qdrant 集合
Write-Step "创建向量集合"
& $venvPy -m scripts.init_qdrant
if ($LASTEXITCODE -ne 0) {
    Write-Bad "创建 Qdrant 集合失败"
    exit 1
}
Write-Ok "向量集合就绪"

# =============================================================== 8. 演示数据
if (-not $SeedDemo) {
    Write-Step "保留现有数据，不灌演示数据（默认）"
    Write-Info "等采集流水线写入真实数据后，索引会自动完成"
} else {
    Write-Step "灌入演示数据并建索引"
    $seedArgs = @("-m", "scripts.seed_demo_data")
    if ($Force) { $seedArgs += "--force" }
    & $venvPy @seedArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Bad "灌数据失败"
        Write-Fix "查看上面的报错；常见的坑见 docs\GETTING_STARTED.md 第 6 节"
        exit 1
    }
    Write-Ok "演示数据就绪"
}

# =============================================================== 9. 自检
Write-Step "环境自检"
& $venvPy -m scripts.check_env

# =============================================================== 收尾
Write-Host ""
Write-Host "=============================================================" -ForegroundColor White
if ($script:Warnings.Count -gt 0) {
    Write-Host "  初始化完成（有 $($script:Warnings.Count) 项提醒）" -ForegroundColor Yellow
} else {
    Write-Host "  初始化完成，全部正常" -ForegroundColor Green
}
Write-Host "=============================================================" -ForegroundColor White
Write-Host ""

if ($script:Warnings.Count -gt 0) {
    Write-Host "需要注意：" -ForegroundColor Yellow
    foreach ($w in $script:Warnings) { Write-Host "  - $w" -ForegroundColor Yellow }
    Write-Host ""
}

if ($AllInDocker) {
    Write-Host "正在启动 api 和 web（Docker 方式）..." -ForegroundColor Cyan
    docker compose up -d --build api web
    if ($LASTEXITCODE -ne 0) {
        Write-Host "启动失败，查看日志： docker compose logs -f api" -ForegroundColor Red
        exit 1
    }
    Write-Host "等待服务健康检查（约 40 秒）..." -ForegroundColor Cyan
    Start-Sleep -Seconds 40
    try {
        $ready = Invoke-RestMethod -Uri "http://localhost:8000/readyz" -TimeoutSec 20
        Write-Host "  后端状态: $($ready.status)" -ForegroundColor Green
    } catch {
        Write-Host "  后端还在启动中，稍等再刷新页面" -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "浏览器打开:  http://localhost:8501" -ForegroundColor Green
    Write-Host ""
} else {
    Write-Host "接下来 — 开两个 PowerShell 窗口（都先激活虚拟环境），或在 PyCharm 里配置：" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  窗口 A（后端）:" -ForegroundColor White
    Write-Host "      .\.venv\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "      uvicorn app.main:app --reload --port 8000" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  窗口 B（前端）:" -ForegroundColor White
    Write-Host "      .\.venv\Scripts\Activate.ps1" -ForegroundColor Gray
    Write-Host "      streamlit run web\streamlit_app.py" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  然后浏览器打开  http://localhost:8501" -ForegroundColor Green
    Write-Host ""
    Write-Host "  懒得开两个窗口？直接跑：" -ForegroundColor DarkGray
    Write-Host "      powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -AllInDocker -SkipInstall" -ForegroundColor DarkGray
    Write-Host ""
}

Write-Host "验证成功的样子（问一句「Ollama 有哪些高危漏洞？」）：" -ForegroundColor Cyan
Write-Host "  1. Agent 时间线在动（Supervisor -> QAAgent -> CriticAgent）" -ForegroundColor Gray
Write-Host "  2. 返回一段中文回答" -ForegroundColor Gray
Write-Host "  3. 回答里有 [1] [2] 这样的引用标记" -ForegroundColor Gray
Write-Host "  4. 展开「引用溯源」能看到来源标题和链接" -ForegroundColor Gray
Write-Host ""
Write-Host "出问题先看: docs\GETTING_STARTED.md 第 6 节（报错对照表）" -ForegroundColor DarkGray
Write-Host ""
