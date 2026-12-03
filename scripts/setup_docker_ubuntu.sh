#!/usr/bin/env bash
# =============================================================================
# 在 Ubuntu 22.04 上联网部署 Docker 依赖（postgres + qdrant）
#
# 用法：
#   chmod +x scripts/setup_docker_ubuntu.sh
#   ./scripts/setup_docker_ubuntu.sh
#
# 前置：项目代码已 clone 到本机，且在项目根目录下运行本脚本。
# 说明：本脚本只起数据库和向量库；应用（api/web）建议在 PyCharm/终端里跑，
#       这样方便打断点调试。要连应用一起用 Docker 跑，把最后一行换成：
#         docker compose up -d --build
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "============================================================="
echo "  AI 安全知识情报系统 —— Ubuntu 依赖容器部署"
echo "============================================================="
echo "  项目目录: $ROOT"
echo ""

# ---------------------------------------------------------------- 1. 检查 Docker
echo "[1] 检查 Docker"
if ! command -v docker >/dev/null 2>&1; then
    echo "    未检测到 Docker，使用官方脚本安装 ..."
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker "$USER"
    echo "    安装完成。请先退出重新登录（或执行 newgrp docker），再重跑本脚本。"
    exit 0
fi
echo "    Docker 已安装: $(docker --version)"

# ---------------------------------------------------------------- 2. 检查 daemon
echo "[2] 检查 Docker 服务"
if ! docker ps >/dev/null 2>&1; then
    echo "    Docker 守护进程未运行，尝试启动 ..."
    sudo systemctl start docker
    sleep 3
    if ! docker ps >/dev/null 2>&1; then
        echo "    启动失败。请手动排查：sudo systemctl status docker"
        exit 1
    fi
    echo "    已启动"
fi
echo "    Docker 服务正常"

# ---------------------------------------------------------------- 3. 起容器
echo "[3] 启动 postgres + qdrant"
docker compose up -d postgres qdrant

# ---------------------------------------------------------------- 4. 等待就绪
echo "[4] 等待服务健康检查（最多 90 秒）"
ready=0
for i in $(seq 1 45); do
    pg_ok=0; qd_ok=0
    (echo > /dev/tcp/127.0.0.1/5432) >/dev/null 2>&1 && pg_ok=1
    (echo > /dev/tcp/127.0.0.1/6333) >/dev/null 2>&1 && qd_ok=1
    if [ "$pg_ok" = "1" ] && [ "$qd_ok" = "1" ]; then
        ready=1
        break
    fi
    sleep 2
done

if [ "$ready" = "1" ]; then
    echo "    PostgreSQL (5432) 与 Qdrant (6333) 均已就绪"
else
    echo "    等待超时，请检查：docker compose logs postgres qdrant"
    exit 1
fi

# ---------------------------------------------------------------- 5. 完成
docker compose ps
echo ""
echo "============================================================="
echo "  依赖容器就绪 ✅"
echo "============================================================="
echo ""
echo "接下来初始化数据（在项目根目录、已激活虚拟环境的前提下）："
echo "  python -m scripts.reset_db"
echo "  python -m scripts.init_qdrant"
echo "  python -m scripts.seed_demo_data"
echo ""
echo "然后起服务："
echo "  uvicorn app.main:app --reload --port 8000      # 后端"
echo "  streamlit run web/streamlit_app.py             # 前端"
echo ""
echo "浏览器打开 http://localhost:8501"
echo ""

# ---------------------------------------------------------------- 备注
# 如果 pull 镜像很慢（国内/墙后），可配置镜像加速后重跑本脚本：
#   sudo mkdir -p /etc/docker
#   sudo tee /etc/docker/daemon.json >/dev/null <<'EOF'
#   { "registry-mirrors": ["https://docker.m.daocloud.io"] }
#   EOF
#   sudo systemctl restart docker
