"""Explicit fixed-version derivation correction; normal source conflicts stay strict."""

from __future__ import annotations

import hashlib
import json

from pipeline.enrich.fixes import CNA_PROJECTION_PARSER, extract_fixed_claims
from pipeline.enrich.increment import CveVersionState, state_resolution
from pipeline.enrich.resolver import ResolvedCve, resolve_cve


def state_digest(state: CveVersionState) -> str:
    state_resolution(state)
    return hashlib.sha256(
        json.dumps(
            state.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()


def correct_fixed_derivation(
    state: CveVersionState, incoming: ResolvedCve, *, expected_sha256: str
) -> CveVersionState:
    """Same raw/source date, constrained fields, new parser, exact prior state only."""
    if state_digest(state) != expected_sha256:
        raise ValueError("correction prior state differs; no automatic retry")
    checked = resolve_cve(incoming.assertions, epss=incoming.epss, epss_evidence=incoming.epss_evidence)
    if (
        checked.model_dump(mode="json")["c_projection"] != incoming.model_dump(mode="json")["c_projection"]
        or checked.cve_id != state.cve_id
    ):
        raise ValueError("correction identity/projection differs")
    old = {(a.fact.authority, a.evidence.source_id): a for a in state.assertions}
    new = {(a.fact.authority, a.evidence.source_id): a for a in checked.assertions}
    if old.keys() != new.keys() or len(new) != len(checked.assertions):
        raise ValueError("correction cannot add/drop sources or versions")
    corrected = False
    for key, prior in old.items():
        current = new[key]
        if prior == current:
            continue
        if (
            prior.fact.authority != "CNA"
            or current.evidence.parser_version != CNA_PROJECTION_PARSER
            or prior.evidence.parser_version == CNA_PROJECTION_PARSER
        ):
            raise ValueError("only a new fixed-version CNA derivation can be corrected")
        if prior.evidence.model_dump(exclude={"parser_version"}) != current.evidence.model_dump(
            exclude={"parser_version"}
        ):
            raise ValueError("correction cannot replace raw/locator/capture evidence")
        excluded = {"fixed_versions", "fixed_version_claims"}
        if prior.fact.model_dump(exclude=excluded) != current.fact.model_dump(exclude=excluded):
            raise ValueError("correction cannot change source dates or other facts")
        expected = (
            extract_fixed_claims(prior.fact.description, product=prior.fact.products[0])
            if len(prior.fact.products) == 1
            else ()
        )
        if current.fact.fixed_version_claims != expected or current.fact.fixed_versions != tuple(
            f"{c.product}: {c.version}" for c in expected
        ):
            raise ValueError("correction must match deterministic literal fix evidence")
        if prior.fact.fixed_versions and prior.fact.fixed_versions != current.fact.fixed_versions:
            raise ValueError("correction cannot replace already declared fixes")
        corrected = True
    if not corrected:
        raise ValueError("correction has no eligible parser upgrade")
    return CveVersionState(
        cve_id=checked.cve_id,
        assertions=tuple(new[key] for key in sorted(new)),
        c_projection=checked.model_dump(mode="json")["c_projection"],
        epss=checked.epss,
        epss_evidence=checked.epss_evidence,
    )
