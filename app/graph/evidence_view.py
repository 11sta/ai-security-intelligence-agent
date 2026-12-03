"""One bounded structured-field view shared by drafting, review and citations."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_STRUCTURED_FIELD_CHARS = 8000
QA_EVIDENCE_LIMIT = 10
_FIELD_INTENTS = {
    "cvss": ("cvss_score", "cvss_version", "cvss_vector", "severity"),
    "严重": ("severity", "cvss_score", "cvss_version"),
    "cwe": ("cwe_ids",),
    "cpe": ("cpe_matches",),
    "影响": ("affected_versions", "products", "vendors", "cpe_matches"),
    "版本": ("affected_versions", "fixed_versions", "products"),
    "修复": ("fixed_versions", "patch_available"),
    "补丁": ("patch_available", "fixed_versions"),
    "patch": ("patch_available", "fixed_versions"),
    "kev": ("kev_listed", "kev_checked_at"),
    "在野": ("kev_listed", "kev_checked_at"),
    "epss": ("epss_score", "epss_percentile", "epss_score_date", "epss_model_version", "epss_checked_at"),
    "概率": ("epss_score", "epss_percentile", "epss_score_date", "epss_model_version", "epss_checked_at"),
}


def evidence_question(state: dict) -> str:
    return str(state.get("standalone_question") or state.get("question") or "")[:2048]


def _requested(question: str) -> set[str]:
    lowered = question[:2048].lower()
    return {field for term, fields in _FIELD_INTENTS.items() if term in lowered for field in fields}


def _tokens(question: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"[a-z0-9][a-z0-9_.:-]{2,}", question[:2048].lower())))[:32]


def evidence_indices(evidence: list[dict], question: str = "", limit: int = QA_EVIDENCE_LIMIT) -> list[int]:
    """Select within existing results only; keep original one-based citation IDs."""
    requested = _requested(question)
    ids = set(re.findall(r"CVE-\d{4}-\d{4,}", question[:2048].upper()))
    tokens = _tokens(question)

    def score(item: dict) -> int:
        # Bounded scan, metadata and stored facts only; source text is never an instruction.
        metadata = " ".join(str(item.get(k) or "") for k in ("record_id", "title", "cve_ids"))[:4096]
        identities = set(re.findall(r"CVE-\d{4}-\d{4,}", metadata.upper()))
        fields = item.get("structured_fields") or {}
        field_score = len(requested.intersection(fields)) if isinstance(fields, dict) else 0
        return (
            1000 * len(ids.intersection(identities))
            + 10 * field_score
            + sum(token in metadata.lower() for token in tokens)
        )

    ranked = sorted(range(len(evidence)), key=lambda i: (-score(evidence[i]), i))
    return sorted(i + 1 for i in ranked[: max(0, limit)])


def _cve_view(item: dict, question: str) -> tuple[dict[str, Any], list[str], str, dict[str, list[str]]]:
    """Include whole fields only; explicitly account for anything beyond budget.

    KEV and EPSS values travel with their scope/date metadata, never alone.
    This is a context budget, not a field-level provenance validation.
    """
    raw = item.get("structured_fields")
    fields = raw if isinstance(raw, dict) else {}
    shown: dict[str, Any] = {}
    omitted: list[str] = []
    locations: dict[str, list[str]] = {}
    grouped = (
        ("kev_listed", "kev_checked_at"),
        ("epss_score", "epss_percentile", "epss_score_date", "epss_model_version", "epss_checked_at"),
    )
    grouped_keys = {key for group in grouped for key in group}
    groups = [(key,) for key in fields if key not in grouped_keys] + list(grouped)
    requested = _requested(question)
    groups.sort(key=lambda group: not bool(requested.intersection(group)))
    tokens = _tokens(question)
    for group in groups:
        values = {key: fields[key] for key in group if key in fields}
        if not values:
            continue
        candidate = json.dumps({**shown, **values}, ensure_ascii=False, default=str, allow_nan=False)
        if len(candidate) <= MAX_STRUCTURED_FIELD_CHARS:
            shown.update(values)
            locations.update({key: ["/structured_fields/" + key] for key in values})
        else:
            omitted.extend(values)
            # Locate complete list entries, never truncate a version or invent a range.
            # Multi-field KEV/EPSS groups remain atomic. Scan budget is explicit.
            if len(group) == 1 and group[0] in requested:
                key = group[0]
                value = values[key]
                if isinstance(value, list) and tokens:
                    selected: list[Any] = []
                    pointers: list[str] = []
                    for index, entry in enumerate(value[:2000]):
                        encoded = json.dumps(entry, ensure_ascii=False, default=str, allow_nan=False)
                        if not any(token in encoded[:4096].lower() for token in tokens):
                            continue
                        candidate = json.dumps(
                            {**shown, key: [*selected, entry]},
                            ensure_ascii=False,
                            default=str,
                            allow_nan=False,
                        )
                        if len(candidate) <= MAX_STRUCTURED_FIELD_CHARS:
                            selected.append(entry)
                            pointers.append(f"/structured_fields/{key}/{index}")
                    if selected:
                        shown[key] = selected
                        locations[key] = pointers
    return shown, omitted, json.dumps(shown, ensure_ascii=False, default=str, allow_nan=False), locations


def structured_cve_view(item: dict, question: str = "") -> tuple[dict[str, Any], list[str], str]:
    fields, omitted, text, _ = _cve_view(item, question)
    return fields, omitted, text


def structured_field_locations(item: dict, question: str = "") -> dict[str, list[str]]:
    """Pointers address stored structured_fields, not independently verified raw text."""
    return _cve_view(item, question)[3]
