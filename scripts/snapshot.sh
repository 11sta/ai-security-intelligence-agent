#!/usr/bin/env bash
# 备份演示数据（D13 必做：现场数据被清空时的救命步骤）
#
#   bash scripts/snapshot.sh
#
# 产出：data/snapshots/{pg_<时间>.dump, qdrant_<时间>.snapshot, meta.json}
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/data/snapshots"
STAMP="$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT"

PG_USER="${POSTGRES_USER:-aisi}"
PG_DB="${POSTGRES_DB:-aisi}"
QDRANT_URL="${QDRANT_URL:-http://localhost:6333}"
COLLECTION="${QDRANT_COLLECTION:-intel_knowledge}"

echo "==> 1/2 备份 PostgreSQL"
docker compose -f "$ROOT/docker-compose.yml" exec -T postgres \
  pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$OUT/pg_${STAMP}.dump"
echo "    -> $OUT/pg_${STAMP}.dump"

echo "==> 2/2 创建 Qdrant 快照"
curl -fsS -X POST "${QDRANT_URL}/collections/${COLLECTION}/snapshots" \
  | tee "$OUT/qdrant_${STAMP}.json" > /dev/null || echo "    (Qdrant 快照失败，可忽略)"

cat > "$OUT/meta_${STAMP}.json" <<EOF
{
  "created_at": "$(date -Iseconds)",
  "postgres_dump": "pg_${STAMP}.dump",
  "qdrant_collection": "${COLLECTION}",
  "note": "恢复：bash scripts/restore.sh ${STAMP}"
}
EOF

echo
echo "完成。快照目录内容："
ls -lh "$OUT" | tail -5
echo
echo "恢复命令： bash scripts/restore.sh ${STAMP}"
