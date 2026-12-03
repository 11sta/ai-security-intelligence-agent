"""环境自检 —— 第一次跑项目时，先运行这个。

    python -m scripts.check_env

它会逐项检查并告诉你「哪一项不合格、怎么修」。
"""

from __future__ import annotations

import importlib.util
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

OK = "✅"
WARN = "⚠️ "
FAIL = "❌"

results: list[tuple[str, str, str, str]] = []  # (状态, 项目, 详情, 修复建议)


def add(status: str, item: str, detail: str, fix: str = "") -> None:
    results.append((status, item, detail, fix))


# ---------------------------------------------------------------- 检查项


def check_python() -> None:
    version = sys.version_info
    text = f"{version.major}.{version.minor}.{version.micro}"
    if (version.major, version.minor) in ((3, 11), (3, 12)):
        add(OK, "Python 版本", text, "")
    elif (version.major, version.minor) == (3, 13):
        add(
            WARN,
            "Python 版本",
            f"{text}（3.13 部分依赖可能缺 wheel）",
            "建议改用 Python 3.12：https://www.python.org/downloads/release/python-3129/",
        )
    else:
        add(
            FAIL,
            "Python 版本",
            f"{text}（本项目需要 3.11 或 3.12）",
            '装 Python 3.12 后：py -3.12 -m venv .venv 然后重新 pip install -e ".[dev]"\n'
            "    下载地址：https://www.python.org/downloads/release/python-3129/",
        )


def check_venv() -> None:
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if in_venv:
        add(OK, "虚拟环境", sys.prefix, "")
    else:
        add(WARN, "虚拟环境", "当前不在虚拟环境里", "先激活： .venv\\Scripts\\Activate.ps1")


def check_deps() -> None:
    required = {
        "fastapi": "fastapi",
        "uvicorn": "uvicorn",
        "sqlalchemy": "sqlalchemy",
        "asyncpg": "asyncpg",
        "qdrant_client": "qdrant-client",
        "langgraph": "langgraph",
        "langchain_core": "langchain-core",
        "apscheduler": "apscheduler",
        "loguru": "loguru",
        "httpx": "httpx",
        "streamlit": "streamlit",
        "pandas": "pandas",
        "pydantic_settings": "pydantic-settings",
    }
    missing = [pkg for mod, pkg in required.items() if importlib.util.find_spec(mod) is None]
    if not missing:
        add(OK, "Python 依赖", f"{len(required)} 个核心依赖全部就绪", "")
    else:
        add(FAIL, "Python 依赖", f"缺少 {len(missing)} 个：{', '.join(missing)}", 'pip install -e ".[dev]"')


def check_project_layout() -> None:
    needed = ["app/main.py", "shared/models.py", "web/streamlit_app.py", "docker-compose.yml"]
    missing = [p for p in needed if not (ROOT / p).exists()]
    if not missing:
        add(OK, "项目结构", f"工作目录 {ROOT}", "")
    else:
        add(FAIL, "项目结构", f"缺少文件：{', '.join(missing)}", "确认你在项目根目录下运行本脚本")


def check_env_file() -> None:
    env = ROOT / ".env"
    if not env.exists():
        add(FAIL, ".env 配置文件", "不存在", "copy .env.example .env   然后用记事本打开填 DEEPSEEK_API_KEY")
        return

    text = env.read_text(encoding="utf-8", errors="ignore")

    def value_of(key: str) -> str:
        for line in text.splitlines():
            line = line.strip()
            if line.startswith(f"{key}="):
                return line.split("=", 1)[1].strip()
        return ""

    providers = value_of("LLM_PROVIDERS") or "deepseek,ollama"
    has_key = any(
        value_of(k) for k in ("DEEPSEEK_API_KEY", "DASHSCOPE_API_KEY", "ZHIPU_API_KEY", "OPENAI_API_KEY")
    )
    has_ollama = "ollama" in providers

    if has_key:
        add(OK, ".env → LLM", "已配置云端 API Key", "")
    elif has_ollama:
        add(
            WARN,
            ".env → LLM",
            "未配置云端 Key，将依赖本地 Ollama",
            "确保已启动 Ollama 并执行过： ollama pull qwen2.5:7b-instruct",
        )
    else:
        add(
            FAIL,
            ".env → LLM",
            "没有可用的 LLM provider",
            "在 .env 里填 DEEPSEEK_API_KEY=sk-xxx（推荐），或启动本地 Ollama",
        )

    backend = value_of("EMBEDDING_BACKEND") or "none"
    if backend in ("none", ""):
        add(
            WARN,
            "Embedding 后端",
            f"{backend}（只做关键词检索，能跑但召回质量一般）",
            "演示前建议改成 ollama 或 api，见 .env.example 注释",
        )
    else:
        add(OK, "Embedding 后端", backend, "")

    if value_of("DATABASE_URL") or value_of("POSTGRES_HOST"):
        add(OK, ".env → 数据库", "已配置", "")
    else:
        add(WARN, ".env → 数据库", "未配置，将使用默认 localhost:5432", "")


def _docker_ok() -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except FileNotFoundError:
        return False, "未安装 docker"
    except subprocess.TimeoutExpired:
        return False, "docker 命令超时"
    if proc.returncode != 0:
        message = (proc.stderr or "").strip().splitlines()
        return False, message[0][:120] if message else "docker 守护进程不可用"
    return True, proc.stdout.strip()


def check_docker() -> None:
    ok, detail = _docker_ok()
    if ok:
        running = [n for n in detail.splitlines() if n]
        if running:
            add(OK, "Docker", f"运行中，当前容器：{', '.join(running)}", "")
        else:
            add(OK, "Docker", "守护进程运行中，暂无容器", "下一步： docker compose up -d postgres qdrant")
    else:
        add(
            FAIL,
            "Docker",
            detail,
            "① 启动 Docker Desktop（开始菜单搜索 Docker Desktop，等鲸鱼图标变绿）\n"
            "    ② 等 1-2 分钟再重跑本脚本",
        )


def check_containers() -> None:
    ok, detail = _docker_ok()
    if not ok:
        add(WARN, "依赖容器", "Docker 不可用，跳过", "")
        return

    running = set(detail.splitlines())
    missing = [name for name in ("postgres", "qdrant") if not any(name in r for r in running)]
    if not missing:
        add(OK, "依赖容器", "postgres 与 qdrant 已在运行", "")
    else:
        add(WARN, "依赖容器", f"未运行：{', '.join(missing)}", "docker compose up -d postgres qdrant")


def _port_busy(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def check_ports() -> None:
    # 5432/6333 被占用是好事（说明容器起来了），8000/8501 被占用说明服务已在跑
    for port, label, expect_in_use in (
        (5432, "PostgreSQL", True),
        (6333, "Qdrant", True),
        (8000, "API", False),
        (8501, "Streamlit", False),
    ):
        busy = _port_busy(port)
        if busy == expect_in_use:
            add(OK, f"端口 {port}", f"{label} {'已在监听' if busy else '空闲可用'}", "")
        elif expect_in_use and not busy:
            add(WARN, f"端口 {port}", f"{label} 未监听", "docker compose up -d postgres qdrant")
        else:
            add(
                WARN,
                f"端口 {port}",
                f"{label} 已被占用（可能是上次未退出的进程）",
                "换成别的端口： uvicorn app.main:app --port 8010\n"
                "    同时把 .env 的 API_BASE_URL 改成 http://localhost:8010",
            )


def check_api() -> None:
    if not _port_busy(8000):
        add(WARN, "后端服务", "未运行（正常，还没启动）", "uvicorn app.main:app --reload")
        return
    try:
        import httpx

        resp = httpx.get("http://localhost:8000/readyz", timeout=10)
        data = resp.json()
        checks = data.get("checks", {})
        bad = [k for k, v in checks.items() if not str(v).startswith("ok")]
        if not bad:
            add(OK, "后端服务", f"/readyz 全部正常：{checks}", "")
        else:
            add(WARN, "后端服务", f"运行中，但以下依赖异常：{bad}", str({k: checks[k] for k in bad}))
    except Exception as exc:  # noqa: BLE001
        add(WARN, "后端服务", f"端口在监听但 /readyz 无响应：{exc}", "看后端终端的报错")


# ---------------------------------------------------------------- 主流程


def main() -> int:
    print("=" * 72)
    print("  AI 安全知识情报系统 —— 环境自检")
    print("=" * 72)
    print()

    check_python()
    check_venv()
    check_project_layout()
    check_deps()
    check_env_file()
    check_docker()
    check_containers()
    check_ports()
    check_api()

    fails = 0
    warns = 0
    for status, item, detail, fix in results:
        print(f"{status} {item}")
        print(f"    {detail}")
        if fix:
            print(f"    修复： {fix}")
        print()
        if status == FAIL:
            fails += 1
        elif status == WARN:
            warns += 1

    print("=" * 72)
    if fails:
        print(f"结果：{fails} 项必须修复，{warns} 项建议处理")
        print("请先按上面的『修复』提示处理 ❌ 项，然后重新运行本脚本。")
    elif warns:
        print(f"结果：没有阻塞问题，{warns} 项建议处理。可以继续了。")
        print("下一步： python -m scripts.reset_db --keep（保留已有数据）")
    else:
        print("结果：全部通过 ✅")
        print("下一步： python -m scripts.reset_db --keep（保留已有数据）")
    print("=" * 72)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
