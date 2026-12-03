"""Fetch a frozen, human-annotatable eval sample set from the NVD API 2.0.

Why fetch instead of sampling the live DB: the store currently holds only NVD
backfill (171 real CVEs) whose ``Vulnerability.title/summary`` are empty by design
(NVD is an assertion-layer source) and whose CPE vendor/product were not parsed.
AI relevance needs the description text and CPE vendor/product, so we pull them
straight from NVD and freeze them here.

The sample is two balanced halves:

* **AI-relevant** — keyword-search hits on AI/ML frameworks and attack surface, and
* **non-AI** — recently published CVEs with no AI filter (the negative control).

Each row is pre-annotated with a *candidate* AI-relevance label derived from the
deterministic rules below; the human confirms/corrects it (and flags field issues).
The corrected labels become the ground truth for the next stage (accuracy / recall /
field-correctness eval) and, separately, measure the rule's own accuracy.

AI-relevance rules (v1, deterministic, three confidence tiers):

    AI-core    CPE vendor/product hits the AI framework/engine allow-list
               (tensorflow, pytorch/torch, transformers, huggingface, llama*,
                vllm, ollama, langchain, openai, anthropic, onnx*, tensorrt,
                openvino, cuda/cudnn, triton, jax, keras, mxnet, scikit-learn,
                xgboost, lightgbm, milvus, qdrant, weaviate, faiss, ...)
    AI-supply  CPE hits an ML-ecosystem core dependency (numpy, scipy, pandas,
               h5py, protobuf, opencv, pillow, grpcio) — candidate, needs a human
               to judge whether the *context* is AI-facing.
    NOTE (2026-10-18, D-020 follow-up): the former "AI-attack" tier was removed.
    Per M05, attack mechanism is NOT a category — labels are assigned by product
    function role only. Description-keyword hits now map to "unknown" (legal enum
    in pipeline/relevance/rules.py) and MUST go through AI/human adjudication;
    see docs/eval_label_adjudication_v2.csv for the frozen final values.

A CVE is non-AI when none of the tiers fire.

Runs inside the worker container (reuses the app's https+allow-list net layer and
the container's outbound network):

    docker compose cp scripts/fetch_eval_samples.py worker:/app/_fetch_eval.py
    docker compose exec -T worker python /app/_fetch_eval.py --out /app/data/eval_samples.csv

The CSV is written locally by this script; copy it out with ``docker compose cp``.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
import urllib.parse

sys.path.insert(0, "/app")

from app.collectors.net import allowed_hosts_for, open_https

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_HOSTS = allowed_hosts_for(NVD_BASE)

# AI framework / inference-engine / vector-store vendors and products (tier A).
AI_CORE_PRODUCTS = {
    "tensorflow",
    "tensorflow_gpu",
    "tensorflow_lite",
    "tensorflow_serving",
    "pytorch",
    "torch",
    "torchserve",
    "torchvision",
    "transformers",
    "huggingface",
    "huggingface_hub",
    "llama",
    "llama.cpp",
    "llama_cpp",
    "vllm",
    "ollama",
    "langchain",
    "langchain_core",
    "openai",
    "openai_python",
    "anthropic",
    "claude",
    "gpt",
    "onnx",
    "onnxruntime",
    "tensorrt",
    "openvino",
    "cuda",
    "cudnn",
    "nccl",
    "triton",
    "jax",
    "jaxlib",
    "keras",
    "mxnet",
    "scikit-learn",
    "scikit_learn",
    "xgboost",
    "lightgbm",
    "catboost",
    "milvus",
    "qdrant",
    "weaviate",
    "faiss",
    "chroma",
    "chromadb",
    "sentence-transformers",
    "llamaindex",
    "llama_index",
    "autogen",
    "gradio",
    "streamlit",
    "dify",
    "fastchat",
    "text-generation-inference",
    "text_generation_inference",
    "nvidia-triton-inference-server",
    "triton-inference-server",
}
AI_CORE_VENDORS = {
    "openai",
    "anthropic",
    "huggingface",
    "ollama",
    "langchain",
    "langchain-ai",
    "vllm_project",
    "milvus",
    "qdrant",
    "weaviate",
    "streamlit",
}
AI_SUPPLY_PRODUCTS = {
    "numpy",
    "scipy",
    "pandas",
    "h5py",
    "protobuf",
    "opencv",
    "opencv-python",
    "pillow",
    "grpcio",
    "pyarrow",
    "dask",
    "polars",
}
AI_ATTACK_KEYWORDS = (
    "prompt injection",
    "prompt-injection",
    "model backdoor",
    "model poisoning",
    "adversarial",
    "data poisoning",
    "poisoning attack",
    "training data",
    "training dataset",
    "model extraction",
    "membership inference",
    "retrieval-augmented",
    "retrieval augmented",
    "large language model",
    "llm",
    "multimodal",
    "multi-modal",
    "hallucination",
    "embedding",
    "neural network",
    "machine learning",
    "deep learning",
    "transformer model",
    "diffusion model",
    "generative ai",
    "generative model",
    "agent framework",
    "autonomous agent",
)


def _keyword_hit(desc: str, kw: str) -> bool:
    """Word-boundary match so a short keyword can never hit inside a longer word
    (e.g. ``rag`` must not match ``fragment``, ``llm`` must not match ``millimeter``)."""
    return re.search(rf"(?<!\w){re.escape(kw)}(?!\w)", desc) is not None


def _fetch(path: str) -> dict:
    url = NVD_BASE + path
    headers = {"Accept": "application/json"}
    with open_https(url, headers, timeout=30, allowed_hosts=NVD_HOSTS) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _en_description(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _cvss(cve: dict) -> str:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        for m in metrics.get(key, []):
            data = m.get("cvssData", {})
            if data.get("baseScore") is not None:
                return f"{data['baseScore']} ({data.get('baseSeverity', '?')})"
    return ""


def _cwes(cve: dict) -> str:
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en":
                out.append(d["value"])
    return ";".join(sorted(set(out)))


def _cpes(cve: dict) -> list[dict]:
    """Return [{vendor, product, criteria}] for the vulnerable CPE matches."""
    out = []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) >= 5 and parts[0] == "cpe":
                    out.append(
                        {
                            "vendor": parts[3],
                            "product": parts[4],
                            "criteria": m["criteria"],
                        }
                    )
    return out


def _classify(cve: dict) -> tuple[str, str]:
    """Return (candidate_label, reason) using the deterministic v1 rules."""
    desc = _en_description(cve).lower()
    cpes = _cpes(cve)

    for c in cpes:
        p = c["product"].lower()
        v = c["vendor"].lower()
        if p in AI_CORE_PRODUCTS or v in AI_CORE_VENDORS:
            return "AI-core", f"CPE {c['vendor']}:{c['product']}"
    for c in cpes:
        if c["product"].lower() in AI_SUPPLY_PRODUCTS:
            return "AI-supply", f"CPE supply dep {c['vendor']}:{c['product']}"
    # 2026-10-18: "AI-attack" tier removed (illegal enum, M05 conflict).
    # Keyword-only evidence cannot determine a product-role label; emit the
    # legal "unknown" value so the row is forced through adjudication.
    for kw in AI_ATTACK_KEYWORDS:
        if _keyword_hit(desc, kw):
            return "unknown", f"description keyword '{kw}' (needs adjudication)"
    return "non-AI", ""


def _to_rows(cves: list[dict]) -> list[dict]:
    rows = []
    for item in cves:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        label, reason = _classify(cve)
        cpes = _cpes(cve)
        cpe_vendor = ";".join(sorted({c["vendor"] for c in cpes}))
        cpe_product = ";".join(sorted({c["product"] for c in cpes}))
        rows.append(
            {
                "cve_id": cve_id,
                "published": (cve.get("published") or "")[:10],
                "candidate_label": label,
                "candidate_reason": reason,
                "human_label": "",  # human fills: AI-core / AI-Apply / AI-supply / non-AI
                "description": _en_description(cve).replace("\n", " ")[:600],
                "cpe_vendor": cpe_vendor,
                "cpe_product": cpe_product,
                "cvss": _cvss(cve),
                "cwe": _cwes(cve),
                "field_issues": "",  # human fills: missing/conflicting/wrong field
            }
        )
    return rows


def _search(keyword: str, limit: int) -> list[dict]:
    path = f"?keywordSearch={urllib.parse.quote(keyword)}&resultsPerPage={limit}"
    data = _fetch(path)
    return data.get("vulnerabilities", [])


def _recent(limit: int) -> list[dict]:
    # last 7 days by published date, no AI filter.
    import datetime

    end = datetime.datetime.now(datetime.UTC)
    start = end - datetime.timedelta(days=7)
    path = (
        f"?pubStartDate={start:%Y-%m-%dT%H:%M:%S.000}"
        f"&pubEndDate={end:%Y-%m-%dT%H:%M:%S.000}"
        f"&resultsPerPage={limit}"
    )
    data = _fetch(path)
    return data.get("vulnerabilities", [])


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch frozen NVD eval samples")
    parser.add_argument("--out", default="/app/data/eval_samples.csv")
    args = parser.parse_args()

    # AI-core / AI-attack via descriptive keywords.
    keywords = [
        "machine learning",
        "large language model",
        "prompt injection",
        "neural network",
        "tensorflow",
    ]
    # AI-supply via ML-ecosystem dependency names (classified by CPE product).
    supply_terms = ["numpy", "scipy", "pandas", "protobuf", "opencv", "pillow", "h5py"]

    ai_items: dict[str, dict] = {}
    for kw in keywords:
        try:
            for item in _search(kw, 8):
                ai_items.setdefault(item["cve"]["id"], item)
        except Exception as exc:  # noqa: BLE001
            print(f"search {kw!r} failed: {exc}", file=sys.stderr)
        time.sleep(7)

    supply_items: dict[str, dict] = {}
    for term in supply_terms:
        try:
            for item in _search(term, 5):
                supply_items.setdefault(item["cve"]["id"], item)
        except Exception as exc:  # noqa: BLE001
            print(f"supply search {term!r} failed: {exc}", file=sys.stderr)
        time.sleep(7)

    recent_items: dict[str, dict] = {}
    try:
        for item in _recent(40):
            recent_items.setdefault(item["cve"]["id"], item)
    except Exception as exc:  # noqa: BLE001
        print(f"recent fetch failed: {exc}", file=sys.stderr)

    rows = _to_rows(
        list(ai_items.values()) + list(supply_items.values()) + list(recent_items.values())
    )

    def _pick(label: str, limit: int) -> list[dict]:
        return [r for r in rows if r["candidate_label"] == label][:limit]

    keep = (
        _pick("AI-core", 20) + _pick("AI-supply", 15) + _pick("AI-attack", 15) + _pick("non-AI", 30)
    )
    seen: set[str] = set()
    deduped = []
    for r in keep:
        if r["cve_id"] not in seen:
            seen.add(r["cve_id"])
            deduped.append(r)

    fields = [
        "cve_id",
        "published",
        "candidate_label",
        "candidate_reason",
        "human_label",
        "description",
        "cpe_vendor",
        "cpe_product",
        "cvss",
        "cwe",
        "field_issues",
    ]
    with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(deduped)

    print(f"wrote {len(deduped)} rows to {args.out}")
    from collections import Counter

    print("  label dist:", dict(Counter(r["candidate_label"] for r in deduped)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
