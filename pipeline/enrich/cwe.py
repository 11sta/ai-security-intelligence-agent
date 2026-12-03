"""CWE identity syntax and explicit NVD absence, not taxonomy lookup or NLP."""

from __future__ import annotations

import re

UNKNOWN = frozenset({"NVD-CWE-noinfo", "NVD-CWE-Other"})


def validate_cwe_id(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("CWE identifier must be text")
    if re.fullmatch(r"CWE-[1-9][0-9]{0,4}", value) is None:
        raise ValueError("invalid bounded CWE identifier")
    return value


def validate_cwe_ids(values: tuple[str, ...]) -> None:
    if len(values) > 1000:
        raise ValueError("CWE result budget exceeded")
    for value in values:
        validate_cwe_id(value)


def extract_cwes(groups: object, *, cna: bool) -> tuple[str, ...]:
    """Validate supplied identifiers; keep prose/unknown in raw, never guess.

    CNA explicit cweId wins over legacy value/prose. NVD values must be an
    exact ID or a documented sentinel, not arbitrary labels or typo variants.
    """
    if not isinstance(groups, list):
        raise TypeError("CWE source groups must be a list")
    if len(groups) > 1000:
        raise ValueError("CWE input budget exceeded")
    ids: list[str] = []
    total = 0
    for group in groups:
        if not isinstance(group, dict):
            raise TypeError("CWE source group must be an object")
        field = "descriptions" if cna else "description"
        if field not in group:
            raise ValueError("CWE source descriptions missing")
        descriptions = group[field]
        if not isinstance(descriptions, list):
            raise TypeError("CWE source descriptions must be a list")
        total += len(descriptions)
        if total > 1000:
            raise ValueError("CWE input budget exceeded")
        for item in descriptions:
            if not isinstance(item, dict):
                raise TypeError("CWE source description must be an object")
            if cna and "cweId" in item:
                ids.append(validate_cwe_id(item["cweId"]))
                continue
            if "value" not in item:
                if not cna or "description" not in item:
                    raise ValueError("CWE source value missing")
                value = item["description"]
            else:
                value = item["value"]
            if not isinstance(value, str):
                raise TypeError("CWE source value must be text")
            if not 1 <= len(value) <= 4096 or not value.strip():
                raise ValueError("invalid bounded CWE description")
            if value in UNKNOWN:
                continue
            # Never extract a CWE mention from prose. The old value field is
            # accepted only as an exact identity, not as a fuzzy classifier.
            if not cna or ("value" in item and value.upper().startswith(("CWE-", "NVD-CWE"))):
                ids.append(validate_cwe_id(value))
    return tuple(sorted(set(ids)))
