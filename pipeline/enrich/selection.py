"""Hash-bound coverage metadata; not human truth or an authority to write C."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import Field, TypeAdapter

from pipeline.contracts import FactModel
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.resolver import ResolvedCve, assertion_projection
from pipeline.storage import EvidenceStore

_JSON_VALUE: TypeAdapter[Any] = TypeAdapter(Any)


class SelectionBinding(FactModel):
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class EvidenceSelectionError(ValueError):
    """Preparation is blocked; diagnostics are retained under this hash."""

    def __init__(self, binding: SelectionBinding) -> None:
        self.report_sha256 = binding.report_sha256
        super().__init__(f"enrichment selection requires review: {binding.report_sha256}")


def field_dispositions(records: tuple[ResolvedCve, ...]) -> list[dict[str, Any]]:
    """Recompute source-scoped field use from facts, never trust editable labels."""
    fields = []
    for record in records:
        for assertion in record.assertions:
            projected = assertion_projection(
                assertion,
                include_patch_evidence=(
                    assertion.fact.authority != "CNA"
                    or assertion.evidence.parser_version
                    in {CNA_PROJECTION_PARSER, CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER}
                ),
            )
            for field, value in projected.items():
                if field in {"cve_id", "enrichment_steps"}:
                    continue
                selected = record.c_projection.get(field)
                scoped_identity = assertion.fact.authority == "NVD" and field in {
                    "published_at",
                    "modified_at",
                }
                scoped_range = (
                    assertion.fact.authority == "NVD"
                    and field == "affected_versions"
                    and record.selected_cna is not None
                    and bool(record.selected_cna.affected_versions)
                )
                scoped_applicability = field == "cpe_matches" and assertion.cpe_context is not None
                scoped_classification = (
                    field == "cwe_ids" and assertion.cwe_context is not None and selected != value
                )
                if assertion.fact.authority == "NVD":
                    selector = {
                        "published_at": "/cve/published",
                        "modified_at": "/cve/lastModified",
                        "cwe_ids": "/cve/weaknesses",
                        "cpe_matches": "/cve/configurations",
                        "affected_versions": "/cve/configurations",
                    }.get(field, "/cve/metrics")
                elif assertion.fact.authority == "CNA":
                    selector = {
                        "title": "/containers/cna/title",
                        "description": "/containers/cna/descriptions",
                        "published_at": "/cveMetadata/datePublished",
                        "modified_at": "/cveMetadata/dateUpdated",
                        "cwe_ids": "/containers/cna/problemTypes",
                        "cpe_matches": "/containers/cna/affected",
                        "vendors": "/containers/cna/affected",
                        "products": "/containers/cna/affected",
                        "affected_versions": "/containers/cna/affected",
                        "fixed_versions": "/containers/cna",
                        "patch_available": "/containers/cna",
                    }.get(field, "/containers/cna/metrics")
                else:
                    selector = ""
                fields.append(
                    {
                        "cve_id": record.cve_id,
                        "field": field,
                        "source_id": assertion.evidence.source_id,
                        "raw_sha256": assertion.evidence.raw_sha256,
                        "json_container_selector": selector,
                        "selector_scope": "CONTAINER_LOCATOR_NOT_ATOMIC_FIELD_PROOF",
                        "disposition": "RETAINED_PUBLISHER_CLASSIFICATION"
                        if scoped_classification
                        else "RETAINED_SOURCE_CLOCK_NOT_CANONICAL_IDENTITY"
                        if scoped_identity
                        else "RETAINED_SOURCE_APPLICABILITY_NOT_FLAT_ASSET_LIST"
                        if scoped_applicability
                        else "RETAINED_SOURCE_RANGE_CNA_PRIORITY"
                        if scoped_range
                        else "ADOPTED_OR_EQUAL"
                        if _JSON_VALUE.dump_python(selected, mode="json")
                        == _JSON_VALUE.dump_python(value, mode="json")
                        else "RETAINED_NOT_PROJECTED"
                        if field not in record.c_projection
                        else "CONFLICT_RETAINED",
                        "boundary": "Source-scoped projected value, not independent accuracy",
                        **(
                            {
                                "uri_derivations": [
                                    {
                                        **d.model_dump(mode="json"),
                                        "json_pointer": f"/containers/cna/affected/{d.affected_index}/cpes/{d.cpe_index}",
                                    }
                                    for d in assertion.fact.cna_cpe_uri_declarations
                                ]
                            }
                            if field == "cpe_matches" and assertion.fact.cna_cpe_uri_declarations
                            else {}
                        ),
                    }
                )
    return fields


def retain_selection(store: EvidenceStore, report: dict[str, Any]) -> SelectionBinding:
    encoded = json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False).encode()
    if len(encoded) > 2_000_000:
        raise ValueError("enrichment selection report exceeds budget")
    digest = hashlib.sha256(encoded).hexdigest()
    path = f"enrichment-selection/{digest}.json"
    try:
        store.write_new(path, encoded)
    except FileExistsError:
        if store.read_review(path, digest) != encoded:
            raise ValueError("selection report differs") from None
    return SelectionBinding(report_sha256=digest)


def read_selection(store: EvidenceStore, binding: SelectionBinding) -> dict[str, Any]:
    report: dict[str, Any] = json.loads(
        store.read_review(f"enrichment-selection/{binding.report_sha256}.json", binding.report_sha256)
    )
    return report
