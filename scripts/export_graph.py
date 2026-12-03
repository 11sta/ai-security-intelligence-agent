"""导出 LangGraph 状态图（技术报告直接用）。

用法：
    python -m scripts.export_graph                 # 输出 Mermaid 到 docs/assets/graph.mmd
    python -m scripts.export_graph --png           # 额外尝试输出 PNG（需网络或 graphviz）
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.graph import graph_mermaid  # noqa: E402

OUT_DIR = ROOT / "docs" / "assets"


def main() -> None:
    parser = argparse.ArgumentParser(description="导出 LangGraph 状态图")
    parser.add_argument("--png", action="store_true", help="同时尝试导出 PNG")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    mermaid = graph_mermaid()
    mmd_path = OUT_DIR / "graph.mmd"
    mmd_path.write_text(mermaid, encoding="utf-8")
    print(f"已写入 {mmd_path}")

    if args.png:
        try:
            from app.graph import build_graph

            png = build_graph().get_graph().draw_mermaid_png()
            png_path = OUT_DIR / "graph.png"
            png_path.write_bytes(png)
            print(f"已写入 {png_path}")
        except Exception as exc:  # noqa: BLE001
            print(f"PNG 导出失败（可忽略，Mermaid 已生成）：{exc}")


if __name__ == "__main__":
    main()
