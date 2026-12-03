"""Source-bound score contexts; classification never selects an applicable scenario."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from copy import deepcopy
from typing import TYPE_CHECKING, Any

from pipeline.enrich.cvss4 import score_scope

if TYPE_CHECKING:
    from pipeline.enrich.cvss_review import CveFieldReview


def review_score_contexts(review: CveFieldReview) -> dict[str, Any]:
    """Expose every declaration, including invalid/older/duplicate evidence.

    Scenario text remains literal source data. Different text is not proof of
    disjoint affected products or of applicability to any particular asset.
    Missing scenarios/providers are unknown, never an invented GENERAL context.
    """
    rank = {"2.0": 0, "3.0": 1, "3.1": 2, "4.0": 3}
    latest = max((rank[m.version] for m in review.available_fields.metrics), default=-1)
    rows: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for metric in review.metrics:
        original = deepcopy(metric.declaration)
        declaration = original.get(metric.metric_key, {})
        data = declaration if isinstance(declaration, dict) else {}
        valid = metric.state != "REVIEW"
        providers = {
            m.source
            for m in review.available_fields.metrics
            if (m.version, m.score, m.vector)
            == (data.get("version"), data.get("baseScore"), data.get("vectorString"))
        }
        provider = metric.declaration.get("source")
        if not isinstance(provider, str) or not provider.strip():
            provider = next(iter(providers)) if len(providers) == 1 else None
        scenarios = original.get("scenarios")
        explicit = (
            isinstance(scenarios, list)
            and bool(scenarios)
            and all(
                isinstance(s, dict)
                and isinstance(s.get("lang"), str)
                and bool(s["lang"].strip())
                and isinstance(s.get("value"), str)
                and bool(s["value"].strip())
                for s in scenarios
            )
        )
        vector_scope = (
            score_scope(data.get("vectorString"))
            if valid and data.get("version") == "4.0"
            else ("CVSS-B" if valid else None)
        )
        evidence = review.evidence.model_dump(mode="json")
        identity = json.dumps(
            [evidence["source_id"], evidence["raw_sha256"], evidence["parser_version"], metric.pointer],
            ensure_ascii=False,
        )
        row = {
            "declaration_id": hashlib.sha256(identity.encode()).hexdigest(),
            "pointer": metric.pointer,
            "evidence": evidence,
            "provider": provider,
            "scenarios": scenarios,
            "scenario_state": "EXPLICIT" if explicit else "UNKNOWN_OR_MALFORMED",
            "provider_type": metric.declaration.get("type"),
            "version": data.get("version"),
            "score": data.get("baseScore"),
            "vector": data.get("vectorString"),
            "score_scope": "CVSS-B" if valid else None,
            "metric_state": metric.state,
            "latest_candidate": valid and rank.get(str(data.get("version")), -2) == latest,
            "original_declaration": original,
        }
        if vector_scope is not None and vector_scope != "CVSS-B":
            row["vector_scope"] = vector_scope
            row["calculated_vector"] = metric.calculated_vector
        rows.append(row)
        if row["latest_candidate"]:
            key = json.dumps([provider, scenarios, data.get("version"), row["score_scope"]], sort_keys=True)
            groups[key].append(row)
    candidates = [row for row in rows if row["latest_candidate"]]
    values = {(r["score"], r["vector"]) for r in candidates}
    ambiguous = len(values) > 1
    if not candidates:
        classification = "NO_VALID_SCORE"
    elif not ambiguous:
        classification = "SINGLE_VALUE"
    elif any(r["provider"] is None or r["scenario_state"] != "EXPLICIT" for r in candidates):
        classification = "INSUFFICIENT_CONTEXT"
    elif any(len({(r["score"], r["vector"]) for r in group}) > 1 for group in groups.values()):
        classification = "CONFLICT_WITHIN_DECLARED_CONTEXT"
    else:
        classification = "DISTINCT_DECLARED_CONTEXTS"
    return {
        "policy": "cvss-source-context-review-v1",
        "cve_id": review.available_fields.cve_id,
        "classification": classification,
        "declaration_count": len(rows),
        "latest_candidate_count": len(candidates),
        "latest_context_count": len(groups),
        "single_value": None
        if ambiguous or not candidates
        else {
            "version": candidates[0]["version"],
            "score": candidates[0]["score"],
            "vector": candidates[0]["vector"],
        },
        "scalar_projection_state": review.projection_review["state"],
        "machine_quality_state": review.quality_state,
        "handoff_state": review.handoff_state,
        "declarations": rows,
        "delivery_allowed": False,
        "asset_applicability_verified": False,
    }
