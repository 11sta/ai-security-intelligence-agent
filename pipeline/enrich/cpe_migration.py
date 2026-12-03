"""Read-only preparation of an explicit accepted-state CPE policy upgrade.

This is a proposal, not a writer permit. No C cursor or dossier is changed here.
Source versions, capture evidence, CVSS and EPSS cannot change during migration;
newer source facts are applied afterwards through the normal increment path.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Literal

from pydantic import Field

from pipeline.contracts import FactModel
from pipeline.enrich.cpe_applicability import POLICY, context_from_raw
from pipeline.enrich.increment import CveVersionState, state_resolution
from pipeline.enrich.reparse import state_digest
from pipeline.enrich.resolver import cpe_applicability, resolve_cve


class CpeMigrationPlan(FactModel):
    policy: Literal["cpe-applicability-v1"] = POLICY
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    previous_state_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    proposed_state_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    proposed_state: CveVersionState
    changed_projection_fields: tuple[str, ...]
    database_written: Literal[False] = False


def migration_digest(plan: CpeMigrationPlan) -> str:
    """Canonical fingerprint for trusted operator approval, not file formatting."""
    plan = CpeMigrationPlan.model_validate_json(plan.model_dump_json())
    return hashlib.sha256(
        json.dumps(
            plan.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()


class CpeMigrationApproval(FactModel):
    # The parent WritePermit separately pins target/channel batch. A plan alone
    # never grants write authority; the caller must confirm operator approval.
    plan: CpeMigrationPlan
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def validate_cpe_migration(state: CveVersionState, approval: CpeMigrationApproval) -> CveVersionState:
    """CAS and constrained state upgrade, inside the existing source lock.

    Preparation verifies raw bytes; execution pins that exact approved proposal
    and rechecks every state delta. It never fetches evidence inside a transaction.
    """
    approval = CpeMigrationApproval.model_validate_json(approval.model_dump_json())
    plan = approval.plan
    if migration_digest(plan) != approval.plan_sha256:
        raise ValueError("CPE migration proposal fingerprint differs")
    if state_digest(state) != plan.previous_state_sha256 or state.cve_id != plan.cve_id:
        raise ValueError("CPE migration prior state differs; no automatic retry")
    target = plan.proposed_state
    if target.cve_id != state.cve_id or state_digest(target) != plan.proposed_state_sha256:
        raise ValueError("CPE migration target state differs")
    old = {(a.fact.authority, a.evidence.source_id): a for a in state.assertions}
    new = {(a.fact.authority, a.evidence.source_id): a for a in target.assertions}
    if old.keys() != new.keys() or state.epss != target.epss or state.epss_evidence != target.epss_evidence:
        raise ValueError("CPE migration cannot replace source heads or EPSS")
    upgraded = False
    for key, prior in old.items():
        current = new[key]
        if prior.fact.authority not in {"CNA", "NVD"}:
            if prior != current:
                raise ValueError("CPE migration cannot alter unrelated source heads")
            continue
        context = current.cpe_context
        if (
            context is None
            or context.evidence != prior.evidence
            or context.format != ("cna" if prior.fact.authority == "CNA" else "nvd")
            or prior.model_copy(update={"cpe_context": context}) != current
            or prior.cpe_context is not None
            and prior.cpe_context != context
        ):
            raise ValueError("CPE migration can only attach bound applicability context")
        upgraded |= prior.cpe_context is None
    if not upgraded:
        raise ValueError("no legacy structured CPE policy to migrate")
    old_projection = state.c_projection
    new_projection = target.c_projection
    changed = tuple(sorted(k for k in old_projection if old_projection[k] != new_projection.get(k)))
    if (
        old_projection.keys() != new_projection.keys()
        or changed != plan.changed_projection_fields
        or set(changed) - {"cpe_matches", "enrichment_steps"}
        or new_projection["cpe_matches"] != []
        or new_projection["enrichment_steps"].get("cpe") is not False
        or {k: v for k, v in old_projection["enrichment_steps"].items() if k != "cpe"}
        != {k: v for k, v in new_projection["enrichment_steps"].items() if k != "cpe"}
    ):
        raise ValueError("CPE migration projection delta differs")
    comparison = cpe_applicability(state_resolution(target))
    if comparison is None or comparison["relation"] == "CONFLICT":
        raise ValueError("CPE migration retains an unresolved applicability conflict")
    return target


def prepare_cpe_migration(
    state: CveVersionState,
    *,
    expected_sha256: str,
    read_raw: Callable[[str], bytes],
) -> CpeMigrationPlan:
    """Bind a proposal to exact prior state and every retained structured raw.

    read_raw receives a SHA, never an upstream URL or source-controlled path.
    Missing/corrupt evidence stops preparation. No partial plan is returned.
    """
    state = CveVersionState.model_validate_json(state.model_dump_json())
    previous = state_resolution(state)
    if state_digest(state) != expected_sha256:
        raise ValueError("CPE migration prior state differs; prepare again explicitly")
    assertions = []
    upgraded = False
    for assertion in state.assertions:
        if assertion.fact.authority not in {"CNA", "NVD"}:
            assertions.append(assertion)
            continue
        context = context_from_raw(
            read_raw(assertion.evidence.raw_sha256),
            format="cna" if assertion.fact.authority == "CNA" else "nvd",
            evidence=assertion.evidence,
        )
        if assertion.cpe_context is not None and assertion.cpe_context != context:
            raise ValueError("accepted CPE context differs from retained raw")
        upgraded |= assertion.cpe_context is None
        assertions.append(assertion.model_copy(update={"cpe_context": context}))
    if not upgraded:
        raise ValueError("no legacy structured CPE policy to migrate")
    resolved = resolve_cve(tuple(assertions), epss=state.epss, epss_evidence=state.epss_evidence)
    proposed = CveVersionState(
        cve_id=resolved.cve_id,
        assertions=resolved.assertions,
        c_projection=resolved.model_dump(mode="json")["c_projection"],
        epss=resolved.epss,
        epss_evidence=resolved.epss_evidence,
    )
    old_projection = previous.model_dump(mode="json")["c_projection"]
    new_projection = proposed.c_projection
    if old_projection.keys() != new_projection.keys():
        raise ValueError("CPE migration cannot change projection structure")
    changed = tuple(sorted(k for k in old_projection if old_projection[k] != new_projection[k]))
    if set(changed) - {"cpe_matches", "enrichment_steps"}:
        raise ValueError("CPE migration cannot change unrelated projection fields")
    old_steps = dict(old_projection["enrichment_steps"])
    new_steps = dict(new_projection["enrichment_steps"])
    old_steps.pop("cpe", None)
    new_steps.pop("cpe", None)
    if old_steps != new_steps:
        raise ValueError("CPE migration cannot change unrelated enrichment steps")
    if resolved.cve_id != state.cve_id:
        raise ValueError("CPE migration raw belongs to another identity")
    # state_digest revalidates all heads and the recomputed projection.
    return CpeMigrationPlan(
        cve_id=state.cve_id,
        previous_state_sha256=expected_sha256,
        proposed_state_sha256=state_digest(proposed),
        proposed_state=proposed,
        changed_projection_fields=changed,
    )
