"""Bounded independent source versions for one stable C delivery channel.

C retains the current accepted assertions in A-owned source.cursor state; the
full raw/history stays in A. Capture time never orders source content versions.
This module neither imports ORM models nor approves a database write.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, SerializerFunctionWrapHandler, model_serializer

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cve import source_version_order
from pipeline.enrich.epss import EpssFact
from pipeline.enrich.resolver import FactAssertion, ResolvedCve, resolve_cve


class CveVersionState(FactModel):
    schema_version: Literal[1] = 1
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    assertions: tuple[FactAssertion, ...] = Field(min_length=1, max_length=100)
    c_projection: dict[str, Any]
    # EPSS 事实与证据随版本状态持久化，保证重放时 c_projection 逐字节一致。
    # 缺省 None = 历史状态（无 EPSS），序列化字节不变。
    epss: EpssFact | None = None
    epss_evidence: Evidence | None = None

    @model_serializer(mode="wrap")
    def _omit_absent_epss(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if self.epss is None and self.epss_evidence is None:
            value.pop("epss", None)
            value.pop("epss_evidence", None)
        return value


def _select(previous: FactAssertion, incoming: FactAssertion) -> FactAssertion:
    if previous.fact.ghsa_id != incoming.fact.ghsa_id:
        raise ValueError("cannot replace an independent advisory identity within one source head")
    if previous.fact.nvidia_bulletin != incoming.fact.nvidia_bulletin:
        raise ValueError("cannot replace an independent NVIDIA bulletin within one source head")
    old, new = source_version_order(previous.fact), source_version_order(incoming.fact)
    same = (
        previous.fact == incoming.fact
        and previous.evidence.raw_sha256 == incoming.evidence.raw_sha256
        and previous.evidence.parser_version == incoming.evidence.parser_version
    )
    if same:
        if previous.cpe_context is None and incoming.cpe_context is not None:
            raise ValueError("identical source version requires explicit CPE policy migration")
        if previous.cpe_context is not None and (
            incoming.cpe_context is None
            or incoming.cpe_context.payload != previous.cpe_context.payload
            or incoming.cpe_context.format != previous.cpe_context.format
        ):
            raise ValueError("identical source version cannot change accepted CPE evidence policy")
        if previous.cvss_context is None and incoming.cvss_context is not None:
            raise ValueError("identical source version requires explicit CVSS policy migration")
        return previous  # Later capture time alone is not a new source version.
    if previous.fact.kev_catalog_version is not None and (
        previous.fact.kev_catalog_version == incoming.fact.kev_catalog_version
    ):
        raise ValueError("conflicting content at the same source version")
    if old is None or new is None:
        raise ValueError("changed source content has missing source version")
    if new < old:
        return previous
    if new == old:
        raise ValueError("conflicting content at the same source version")
    if previous.cvss_context is not None and incoming.cvss_context is None:
        raise ValueError("cannot downgrade accepted contextual CVSS policy")
    if previous.cpe_context is not None and incoming.cpe_context is None:
        raise ValueError("cannot downgrade accepted applicability policy")
    return incoming


def _heads(assertions: tuple[FactAssertion, ...]) -> dict[tuple[str, str], FactAssertion]:
    if not 1 <= len(assertions) <= 100:
        raise ValueError("bounded source assertions required")
    heads: dict[tuple[str, str], FactAssertion] = {}
    for assertion in assertions:
        checked = FactAssertion.model_validate_json(assertion.model_dump_json())
        key = (checked.fact.authority, checked.evidence.source_id)
        previous = heads.get(key)
        heads[key] = checked if previous is None else _select(previous, checked)
    return heads


def state_resolution(state: CveVersionState) -> ResolvedCve:
    """Revalidate stored JSON state, including projection and discarded copies."""
    state = CveVersionState.model_validate_json(state.model_dump_json())
    resolved = resolve_cve(state.assertions, epss=state.epss, epss_evidence=state.epss_evidence)
    if resolved.cve_id != state.cve_id or (
        resolved.model_dump(mode="json")["c_projection"] != state.c_projection
    ):
        raise ValueError("stored CVE source version state differs from assertions")
    heads = _heads(state.assertions)
    if len(heads) != len(state.assertions):
        raise ValueError("stored CVE state must contain only unique source heads")
    return resolved


def advance_cve(state: CveVersionState | None, incoming: ResolvedCve) -> CveVersionState:
    """Keep absent/older sources; accept newer independent evidence or refuse.

    EPSS is projected to nullable C cves columns; its fact/evidence are carried on
    the version state so replay re-projects identically. KEV changes with no source
    timestamp cannot be ordered; catalog membership/capture time never substitutes
    for a source version.
    """
    incoming = ResolvedCve.model_validate_json(incoming.model_dump_json())
    checked = resolve_cve(incoming.assertions, epss=incoming.epss, epss_evidence=incoming.epss_evidence)
    if checked.model_dump(mode="json")["c_projection"] != incoming.model_dump(mode="json")["c_projection"]:
        raise ValueError("incoming CVE projection differs from assertions")
    heads = _heads(incoming.assertions)
    if state is not None:
        previous = state_resolution(state)
        if previous.cve_id != incoming.cve_id:
            raise ValueError("cannot advance another CVE identity")
        retained = _heads(state.assertions)
        for key, assertion in heads.items():
            old = retained.get(key)
            retained[key] = assertion if old is None else _select(old, assertion)
        heads = retained
    if len(heads) > 100:
        raise ValueError("CVE source head budget exceeded")
    resolved = resolve_cve(
        tuple(heads[key] for key in sorted(heads)),
        epss=incoming.epss,
        epss_evidence=incoming.epss_evidence,
    )
    return CveVersionState(
        cve_id=resolved.cve_id,
        assertions=resolved.assertions,
        c_projection=resolved.model_dump(mode="json")["c_projection"],
        epss=resolved.epss,
        epss_evidence=resolved.epss_evidence,
    )
