#!/usr/bin/env bash
# 从快照恢复（演示现场翻车救援）
#
#   bash scripts/restore.sh <时间戳>        # 时间戳来自 snapshot.sh 的输出，如 20250101_120000
#   bash scripts/restore.sh --latest
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNAP="$ROOT/data/snapshots"

if [[ "${1:-}" == "--latest" ]]; then
  STAMP="$(ls -1 "$SNAP"/pg_*.dump 2>/dev/null | sort | tail -1 | sed -E 's/.*pg_(.*)\.dump/\1/')"
  [[ -z "$STAMP" ]] && { echo "找不到任何快照"; exit 1; }
else
  STAMP="${1:-}"
fi
[[ -z "$STAMP" ]] && { echo "用法: bash scripts/restore.sh <时间戳|--latest>"; exit 1; }

DUMP="$SNAP/pg_${STAMP}.dump"
[[ -f "$DUMP" ]] || { echo "快照不存在: $DUMP"; exit 1; }

PG_USER="${POSTGRES_USER:-aisi}"
PG_DB="${POSTGRES_DB:-aisi}"

echo "==> 恢复 PostgreSQL（$DUMP）"
docker compose -f "$ROOT/docker-compose.yml" exec -T postgres \
  pg_restore -U "$PG_USER" -d "$PG_DB" --clean --if-exists --no-owner < "$DUMP"

echo "==> 重建 Qdrant 索引（向量数据以 PG 为准，重新索引即可）"
python -m scripts.init_qdrant --recreate
python -m scripts.seed_demo_data --no-index 2>/dev/null || true
curl -fsS -X POST "http://localhost:8000/api/admin/index?limit=1000" || \
  echo "    (API 未启动，索引将在服务启动后由调度器自动完成)"

echo
echo "恢复完成。建议核对： curl http://localhost:8000/api/stats"
