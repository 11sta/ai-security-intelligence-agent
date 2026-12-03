"""Generate an AI-assisted annotation draft for the frozen eval sample set.

This is *not* the rule re-running itself: it encodes my domain judgment (from
reading each CVE's description + CPE) into ``human_label`` so the human reviewer
can confirm/correct instead of annotating 76 rows from scratch. The notes flag
two kinds of things:

* **rule recall gap** — where the deterministic rule's candidate is wrong because
  the allow-list missed a product, or a singular keyword missed a plural form;
* **boundary** — where the label is defensible but the CVE sits on the AI/non-AI
  edge and needs a human call.

The human's corrected labels are the ground truth; they also measure the rule's
recall/precision (rule candidate vs human label).
"""

from __future__ import annotations

import csv
import pathlib

# cve_id -> (my_label, note). Rows not listed here keep the rule's candidate and
# an empty note (I agree with the rule).
OVERRIDES: dict[str, tuple[str, str]] = {
    # --- rule recall gaps: AI tool/framework missing from the CPE allow-list ---
    "CVE-2024-36420": ("AI-core", "rule=AI-attack; Flowise is an LLM flow builder -> AI-core"),
    "CVE-2024-36421": ("AI-core", "rule=AI-attack; Flowise LLM tool -> AI-core"),
    "CVE-2024-36422": ("AI-core", "rule=AI-attack; Flowise LLM tool -> AI-core"),
    "CVE-2024-36423": ("AI-core", "rule=AI-attack; Flowise LLM tool -> AI-core"),
    "CVE-2019-10844": (
        "AI-core",
        "rule=AI-attack; Sony Neural Network Libraries (nnabla) is an AI framework",
    ),
    "CVE-2022-26076": ("AI-core", "rule=AI-attack; Intel oneDNN is a deep-neural-network library"),
    "CVE-2023-39660": ("AI-core", "rule=non-AI; pandas-ai is an LLM data-analysis tool"),
    "CVE-2023-39661": ("AI-core", "rule=non-AI; pandas-ai is an LLM data-analysis tool"),
    # --- rule recall gaps: singular keyword missed the plural form ---
    "CVE-2023-34094": (
        "AI-core",
        "rule=non-AI; ChuanhuChatGPT is an LLM GUI ('large language models' plural missed)",
    ),
    "CVE-2024-31224": (
        "AI-core",
        "rule=non-AI; GPT Academic is an LLM tool ('large language models' plural missed)",
    ),
    # --- boundary cases: label defensible, but needs a human call ---
    "CVE-2018-7577": (
        "AI-core",
        "boundary: Snappy compression bug, TF listed as an affected consumer",
    ),
    "CVE-2021-3121": ("AI-supply", "boundary: GoGo Protobuf (Go impl); consul is non-AI"),
    "CVE-2018-3823": (
        "AI-attack",
        "boundary: classic XSS in the ML module, attack surface = ML users",
    ),
    "CVE-2018-3824": ("AI-attack", "boundary: classic XSS in the ML module"),
    "CVE-2018-17247": ("AI-attack", "boundary: classic XXE in the ML module"),
    "CVE-2019-8760": ("AI-attack", "boundary: Face ID biometric-ML bypass, not an algorithm flaw"),
    "CVE-2018-3738": ("non-AI", "boundary: protobufjs (JS impl), not an ML-ecosystem dependency"),
    "CVE-2019-15544": ("non-AI", "boundary: rust-protobuf, not an ML-ecosystem dependency"),
}


def main() -> int:
    src = pathlib.Path(__file__).resolve().parents[1] / "docs" / "eval_samples.csv"
    dst = src.with_name("eval_annotation_draft.csv")

    with open(src, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    for r in rows:
        cid = r["cve_id"]
        if cid in OVERRIDES:
            r["human_label"], note = OVERRIDES[cid]
        else:
            r["human_label"] = r["candidate_label"]
            note = ""
        r["note"] = note

    fields = [
        "cve_id",
        "candidate_label",
        "human_label",
        "note",
        "description",
        "cpe_vendor",
        "cpe_product",
        "cvss",
        "cwe",
        "field_issues",
    ]
    with open(dst, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    disagree = [r for r in rows if r["candidate_label"] != r["human_label"]]
    print(f"draft written: {dst} ({len(rows)} rows)")
    print(f"rule-vs-human disagreements: {len(disagree)}")
    for r in disagree:
        print(f"  {r['cve_id']}: {r['candidate_label']} -> {r['human_label']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
