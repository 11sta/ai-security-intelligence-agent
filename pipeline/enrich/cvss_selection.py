"""Versioned, conservative scalar views over losslessly retained CVSS contexts.

No asset inference, numeric ranking, source writes or changes to legacy facts.
An explicit null group revokes a previously selected scalar; absent input keeps it.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any, Literal

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cve import CveFact, cve_projection

POLICY: Literal["cvss-context-projection-v1"] = "cvss-context-projection-v1"
CVSS_GROUP = ("cvss_score", "cvss_vector", "cvss_version")


class CvssContextEvidence(FactModel):
    policy: Literal["cvss-context-projection-v1"] = POLICY
    context: dict[str, Any]


class CvssSelection(FactModel):
    policy: Literal["cvss-context-projection-v1"] = POLICY
    state: Literal["SELECTED", "AMBIGUOUS_SCENARIO", "TRUE_CONFLICT", "NO_VALID_EVIDENCE", "INCOMPARABLE"]
    operation: Literal["SET", "CLEAR", "KEEP"]
    declaration_ids: tuple[str, ...]
    selected_declaration_id: str | None = None
    score_scope: str | None = None
    value: dict[str, Any] | None = None


def context_from_raw(
    content: bytes, *, format: Literal["cna", "nvd"], evidence: Evidence
) -> CvssContextEvidence:
    from pipeline.enrich.cvss_review import review_cve

    review = review_cve(content, format=format, evidence=evidence)
    if review.quality_state != "STRUCTURED_FIELDS_VALIDATED":
        raise ValueError("invalid CVSS declaration cannot authorize nullable projection")
    return CvssContextEvidence(context=review.score_context_review)


def select_cvss(fact: CveFact, binding: CvssContextEvidence) -> CvssSelection:
    binding = CvssContextEvidence.model_validate(binding.model_dump())
    context = binding.context
    if context.get("cve_id") != fact.cve_id:
        raise ValueError("CVSS context identity differs from fact")
    rows = context.get("declarations")
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ValueError("bounded CVSS declarations required")
    if any(not isinstance(r, dict) or r.get("metric_state") == "REVIEW" for r in rows):
        raise ValueError("invalid declarations cannot authorize scalar changes")
    declared = Counter((r.get("version"), r.get("score"), r.get("vector"), r.get("provider")) for r in rows)
    expected = Counter((m.version, m.score, m.vector, m.source) for m in fact.metrics)
    if declared != expected:
        raise ValueError("CVSS contexts differ from complete fact metrics")
    ids = tuple(sorted(r["declaration_id"] for r in rows))
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate CVSS declaration identity")
    if not rows:
        # This binding explicitly re-evaluated the current source version. An
        # absent binding (legacy/other-source update) means KEEP, not this case.
        return CvssSelection(state="NO_VALID_EVIDENCE", operation="CLEAR", declaration_ids=())
    # Versions and metric groups are not a numeric ranking or an applicability rule.
    if len({(r["version"], r["score_scope"]) for r in rows}) > 1:
        return CvssSelection(state="INCOMPARABLE", operation="CLEAR", declaration_ids=ids)
    values = {(r["score"], r["vector"]) for r in rows}
    if len(values) == 1:
        chosen = min(rows, key=lambda r: r["declaration_id"])
        return CvssSelection(
            state="SELECTED",
            operation="SET",
            declaration_ids=ids,
            selected_declaration_id=chosen["declaration_id"],
            score_scope=chosen["score_scope"],
            value={"score": chosen["score"], "vector": chosen["vector"], "version": chosen["version"]},
        )
    groups: dict[str, set[tuple[float, str]]] = defaultdict(set)
    for row in rows:
        if row.get("scenario_state") == "EXPLICIT" and row.get("provider"):
            key = json.dumps([row["provider"], row["scenarios"]], sort_keys=True)
            groups[key].add((row["score"], row["vector"]))
    state = "TRUE_CONFLICT" if any(len(v) > 1 for v in groups.values()) else "AMBIGUOUS_SCENARIO"
    return CvssSelection(state=state, operation="CLEAR", declaration_ids=ids)


def contextual_projection(
    fact: CveFact, binding: CvssContextEvidence, *, include_patch_evidence: bool = True
) -> tuple[dict[str, Any], CvssSelection]:
    selection = select_cvss(fact, binding)
    if selection.state == "TRUE_CONFLICT":
        raise ValueError("conflicting CVSS within the same declared context")
    # Only the scalar view omits metrics; original assertions and raw stay intact.
    view = fact.model_copy(update={"metrics": ()})
    if selection.operation == "SET":
        value = selection.value or {}
        metric = next(
            m
            for m in fact.metrics
            if (m.score, m.vector, m.version) == (value["score"], value["vector"], value["version"])
        )
        view = fact.model_copy(update={"metrics": (metric,)})
    projection = cve_projection(view, include_patch_evidence=include_patch_evidence)
    if selection.operation == "CLEAR":
        projection.update(dict.fromkeys(CVSS_GROUP))
        projection["severity"] = "unknown"
        projection["enrichment_steps"]["cvss"] = False
    return projection, selection


def combined_contextual_projection(
    rows: tuple[tuple[CveFact, CvssContextEvidence], ...],
) -> tuple[dict[str, Any], CvssSelection]:
    """Select one whole group across current source heads, never field by field.

    This conservative policy has no cross-version/provider/asset preference.
    Original per-source facts and contexts are not merged or rewritten.
    """
    if not rows or len({fact.cve_id for fact, _ in rows}) != 1:
        raise ValueError("one CVE identity and contextual source heads required")
    for fact, context in rows:
        select_cvss(fact, context)
    metrics = tuple(metric for fact, _ in rows for metric in fact.metrics)
    declarations = [d for _, context in rows for d in context.context["declarations"]]
    combined = CvssContextEvidence(context={"cve_id": rows[0][0].cve_id, "declarations": declarations})
    view, selection = contextual_projection(rows[0][0].model_copy(update={"metrics": metrics}), combined)
    group = {key: view[key] for key in (*CVSS_GROUP, "severity") if key in view}
    return group, selection
