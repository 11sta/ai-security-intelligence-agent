"""Offline batch-quality diagnostics, never human truth or permission to write.

Reuses the existing parsers and Resolver. A retained-byte match proves only local
reproducibility, not publisher authenticity, relevance accuracy or C runtime use.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from pydantic import TypeAdapter

from pipeline.contracts import (
    ArxivAuthorLimitError,
    DocumentFact,
    Evidence,
    arxiv_author,
    document_projection,
)
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER
from pipeline.enrich.cve import parse_cna, parse_kev_catalog, parse_nvd, source_version_time
from pipeline.enrich.epss import MAX_EPSS_BYTES, EpssFact, parse_epss
from pipeline.enrich.epss import PARSER_VERSION as EPSS_PARSER_VERSION
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER, LEGACY_CNA_PROJECTION_PARSER
from pipeline.enrich.github_patch import parse_github_patch
from pipeline.enrich.nvidia_patch import NVIDIA_REPAIR_PARSER, parse_nvidia_repairs
from pipeline.enrich.resolver import FactAssertion, ResolvedCve, assertion_projection, cpe_applicability
from pipeline.enrich.selection import field_dispositions
from pipeline.enrich.source_document import SOURCE_DOCUMENT_METADATA, SOURCE_DOCUMENT_PARSER, source_document
from pipeline.ingest import DeliveryBatch, batch_digest, prepare_delivery
from pipeline.parsers.arxiv import parse_arxiv_feed
from pipeline.parsers.nvidia_md import NVIDIA_PARSER, nvidia_document
from pipeline.processing import normalize_text
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.arxiv import parse_arxiv
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.feed import parse_feed
from pipeline.sources.policy import parse_policy_html
from pipeline.sources.registry import SOURCES
from pipeline.sources.standard_pdf import PDF_METADATA_FIELDS, PDF_PARSER, parse_standard_pdf
from pipeline.storage import EvidenceStore

DOC_FIELDS = (
    "title",
    "summary",
    "body_text",
    "url",
    "lang",
    "author",
    "published_at",
    "cve_ids",
)
CVE_FIELDS = (
    "title",
    "description",
    "published_at",
    "modified_at",
    "vendors",
    "products",
    "affected_versions",
    "fixed_versions",
    "cvss_score",
    "cvss_vector",
    "cvss_version",
    "severity",
    "cwe_ids",
    "cpe_matches",
    "kev_listed",
    "patch_available",
)
_JSON_VALUE: TypeAdapter[Any] = TypeAdapter(Any)
UTILIZATION_POLICY = "parsed-field-utilization-v1"


def _utilization(
    record: ResolvedCve, fields: list[dict[str, Any]], issues: list[dict[str, str]]
) -> list[dict[str, Any]]:
    """Account for parsed input use; raw retention is not full parsing or accuracy."""
    dispositions = field_dispositions((record,))
    rows = []
    for field in fields:
        name = field["field"]
        traces = [row for row in dispositions if row["field"] == name]
        eligible = [row for row in traces if not row["disposition"].startswith("RETAINED_SOURCE_")]
        if field["reason"] in {
            "CVSS_CONTEXT_UNSELECTED_NOT_ABSENT",
            "APPLICABILITY_RETAINED_FLAT_PROJECTION_DISABLED",
        }:
            state = "RETAINED_CONTEXT_NOT_SCALAR"
        elif field["status"] == "CONFLICT_RETAINED":
            state = "CONFLICT_RETAINED"
        elif field["status"] == "SUPPORTED":
            state = "ADOPTED" if field["evidence_indices"] else "UNSUPPORTED_OUTPUT"
        elif field["reason"] == "CNA_DECLARED_CPE_NOT_MAPPED_BY_CURRENT_PARSER":
            state = "PARSER_UNSUPPORTED"
        elif eligible:
            state = "AVAILABLE_NOT_USED"
        elif field["reason"] in {"NVD_NOT_PROVIDED", "CATALOG_NOT_CHECKED"}:
            state = "SOURCE_NOT_CONNECTED"
        else:
            state = "NOT_DECLARED_IN_PARSED_INPUTS"
        if state in {"AVAILABLE_NOT_USED", "PARSER_UNSUPPORTED", "UNSUPPORTED_OUTPUT"}:
            _issue(issues, f"ENRICHMENT_{state}:{name}")
        rows.append({"field": name, "state": state, "reason": field["reason"], "evidence": traces})
    rows.append(
        {
            "field": "epss",
            "state": "ADOPTED" if record.epss is not None else "SOURCE_NOT_CONNECTED",
            "reason": "CHECKED_SEPARATELY_AGAINST_RETAINED_SNAPSHOT"
            if record.epss is not None
            else "NO_BOUND_EPSS_INPUT_NOT_ZERO_PROBABILITY",
            "evidence": [record.epss_evidence.model_dump(mode="json")]
            if record.epss_evidence is not None
            else [],
        }
    )
    return rows


def _same(left: Any, right: Any) -> bool:
    return bool(_JSON_VALUE.dump_python(left, mode="json") == _JSON_VALUE.dump_python(right, mode="json"))


def _state(issues: list[dict[str, str]]) -> str:
    if any(row["level"] == "REJECT" for row in issues):
        return "REJECT"
    return "REVIEW" if issues else "AUTOMATED_READY"


def _issue(issues: list[dict[str, str]], code: str, *, reject: bool = False) -> None:
    issues.append({"code": code, "level": "REJECT" if reject else "REVIEW"})


def _document_candidates(content: bytes, doc: DocumentFact) -> tuple[DocumentFact, ...] | None:
    if doc.evidence.parser_version == SOURCE_DOCUMENT_PARSER:
        return (source_document(content, evidence=doc.evidence),)
    definition = SOURCES.get(doc.evidence.source_id)
    if definition is None:
        return None
    version = doc.evidence.parser_version
    if definition.parser == "arxiv" and version == "arxiv-atom-v1":
        # Replay the actual persistent parser, whose whitespace/summary contract
        # differs from capture-only parsing. Do not relabel it pipeline-review-v1.
        return tuple(
            DocumentFact(
                external_id=item.native_id,
                doc_type=item.document_type,
                title=item.title,
                summary=None,
                body_text=item.body_text,
                body_kind=item.body_kind,
                url=str(item.canonical_url),
                lang=item.language,
                author=arxiv_author(item.metadata),
                published_at=item.published_at,
                modified_at=item.modified_at,
                evidence=doc.evidence,
                metadata=item.metadata,
            )
            for item in parse_arxiv_feed(content)
            if item.native_id == doc.external_id
        )
    if definition.parser == "arxiv" and version == "pipeline-review-v1":
        return parse_arxiv(content, evidence=doc.evidence)
    if definition.parser == "advisory" and version in {"pipeline-review-v1", "repository-advisory-v1"}:
        return parse_advisories(content, repository=definition.repository, evidence=doc.evidence)
    if definition.parser == "feed" and version in {"pipeline-feed-v3", "registered-text-v1"}:
        return parse_feed(
            content, evidence=doc.evidence, doc_type=doc.doc_type, policy=definition.feed_policy
        )
    if definition.parser == "cac_policy" and version in {"pipeline-cac-html-v1", "registered-text-v1"}:
        return parse_policy_html(content, evidence=doc.evidence)
    if definition.parser == "standard_pdf" and version == PDF_PARSER:
        return parse_standard_pdf(content, evidence=doc.evidence)
    if definition.parser == "nvidia_md" and version == NVIDIA_PARSER:
        return (nvidia_document(content, evidence=doc.evidence),)
    return None


def _json_pointer(content: bytes, pointer: str) -> Any:
    if not pointer.startswith("/") or len(pointer) > 2048 or len(pointer.split("/")) > 32:
        raise ValueError("bounded JSON pointer required")
    value = json.loads(content)
    for token in pointer[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict):
            value = value[token]
        elif isinstance(value, list) and token.isascii() and token.isdecimal() and len(token) <= 8:
            value = value[int(token)]
        else:
            raise ValueError("invalid JSON selector")
    return value


def _document_provenance(doc: DocumentFact, content: bytes, issues: list[dict[str, str]]) -> None:
    """Recognize the approved scoped format; do not reinterpret legacy labels."""
    provenance = doc.metadata.get("field_provenance")
    if not provenance:
        return
    if not isinstance(provenance, dict) or provenance.get("schema_version") != "object-scoped-v2":
        _issue(issues, "UNSCOPED_DOCUMENT_VERSUS_DOSSIER_PROVENANCE")
        return
    document_fields = provenance.get("document_fields")
    dossiers = provenance.get("dossier_fields")
    if not isinstance(document_fields, dict) or not isinstance(dossiers, dict):
        _issue(issues, "INVALID_SCOPED_PROVENANCE_SHAPE", reject=True)
        return
    for field in ("title", "body_text"):
        trace = document_fields.get(field)
        if not isinstance(trace, dict):
            _issue(issues, "MISSING_SCOPED_DOCUMENT_TRACE:" + field)
            continue
        try:
            matches = (
                trace.get("source_id") == doc.evidence.source_id
                and trace.get("raw_sha256") == doc.evidence.raw_sha256
                and trace.get("source_url") == doc.evidence.locator
                and datetime.fromisoformat(trace.get("captured_at", "")) == doc.evidence.captured_at
            )
        except (ValueError, TypeError):
            matches = False
        if not matches:
            _issue(issues, "DOCUMENT_TRACE_DIFFERS_FROM_EVIDENCE:" + field, reject=True)
        pointer = trace.get("json_pointer")
        if not isinstance(pointer, str):
            _issue(issues, "DOCUMENT_TRACE_SELECTOR_NOT_RECHECKED:" + field)
            continue
        selected = _json_pointer(content, pointer)
        expected = doc.title if field == "title" else doc.body_text
        if (
            not isinstance(selected, str)
            or (selected if field == "title" else normalize_text(selected)) != expected
        ):
            _issue(issues, "DOCUMENT_TRACE_SELECTOR_DIFFERS_FROM_FIELD:" + field, reject=True)
    for trace in dossiers.values():
        if (
            not isinstance(trace, dict)
            or trace.get("object_scope") != "cves"
            or trace.get("cve_id") not in doc.cve_ids
        ):
            _issue(issues, "DOSSIER_TRACE_SCOPE_DIFFERS_FROM_DOCUMENT_MENTIONS", reject=True)


def _document(doc: DocumentFact, content: bytes, issues: list[dict[str, str]]) -> list[dict[str, Any]]:
    candidates = _document_candidates(content, doc)
    expected = None
    expected_kind = None
    if candidates is None:
        _issue(issues, "DOCUMENT_PARSER_NOT_SUPPORTED_FOR_RECHECK")
    else:
        matches = [row for row in candidates if row.external_id == doc.external_id]
        if len(matches) != 1:
            _issue(issues, "DOCUMENT_IDENTITY_NOT_IN_RAW", reject=True)
        else:
            expected = document_projection(matches[0])
            expected_kind = matches[0].body_kind
            if doc.evidence.parser_version == "arxiv-atom-v1" and (
                doc.metadata.get("authors") != matches[0].metadata.get("authors")
            ):
                _issue(issues, "ARXIV_AUTHORS_DIFFER_FROM_RAW", reject=True)
            if doc.evidence.parser_version == SOURCE_DOCUMENT_PARSER and (
                any(doc.metadata.get(key) != matches[0].metadata.get(key) for key in SOURCE_DOCUMENT_METADATA)
                or doc.classification != matches[0].classification
                or doc.vendors != matches[0].vendors
                or doc.products != matches[0].products
                or doc.modified_at != matches[0].modified_at
            ):
                _issue(issues, "STRUCTURED_SOURCE_DOCUMENT_DIFFERS_FROM_RAW", reject=True)
            if doc.evidence.parser_version == PDF_PARSER and any(
                doc.metadata.get(key) != matches[0].metadata.get(key) for key in PDF_METADATA_FIELDS
            ):
                _issue(issues, "PDF_PAGE_EVIDENCE_DIFFERS_FROM_RAW", reject=True)
            if doc.evidence.parser_version == NVIDIA_PARSER and any(
                doc.metadata.get(key) != matches[0].metadata.get(key)
                for key in (
                    "published_date",
                    "updated_date",
                    "date_scope",
                    "cve_rows",
                    "affected_rows",
                    "upstream_commit",
                )
            ):
                _issue(issues, "NVIDIA_DECLARATIONS_DIFFER_FROM_RAW", reject=True)
    _document_provenance(doc, content, issues)
    projection = document_projection(doc)
    fields = []
    for field in DOC_FIELDS:
        value = projection[field]
        status = "UNVERIFIED" if expected is None else "SUPPORTED"
        if expected is not None and value != expected[field]:
            status = "MISMATCH"
            _issue(issues, "DOCUMENT_FIELD_DIFFERS_FROM_RAW:" + field, reject=True)
        elif value is None or value == []:
            status = "UNKNOWN"
        fields.append(
            {
                "field": field,
                "status": status,
                "evidence_indices": [0],
                "reason": "SOURCE_VALUE_ABSENT_NOT_INVENTED" if status == "UNKNOWN" else status,
            }
        )
    body_status = (
        "UNVERIFIED"
        if expected_kind is None
        else ("SUPPORTED" if expected_kind == doc.body_kind else "MISMATCH")
    )
    if body_status == "MISMATCH":
        _issue(issues, "BODY_SCOPE_DIFFERS_FROM_RAW", reject=True)
    fields.append(
        {
            "field": "body_kind",
            "status": body_status,
            "evidence_indices": [0],
            "reason": doc.body_kind,
        }
    )
    return fields


def _assertion(row: FactAssertion, content: bytes, issues: list[dict[str, str]]) -> bool:
    fact, version = row.fact, row.evidence.parser_version
    if row.cwe_context is not None:
        from pipeline.enrich.cwe_evidence import context_from_raw as cwe_context_from_raw

        if (
            fact.authority not in {"CNA", "NVD"}
            or cwe_context_from_raw(
                content, format="cna" if fact.authority == "CNA" else "nvd", evidence=row.evidence
            )
            != row.cwe_context
        ):
            _issue(issues, "CWE_DECLARATIONS_DIFFER_FROM_RAW", reject=True)
        if row.cwe_context.invalid_assertions:
            _issue(issues, "CWE_INVALID_ASSERTION", reject=True)

    if row.cpe_context is not None:
        from pipeline.enrich.cpe_applicability import context_from_raw as cpe_context_from_raw

        if (
            fact.authority not in {"CNA", "NVD"}
            or cpe_context_from_raw(
                content, format="cna" if fact.authority == "CNA" else "nvd", evidence=row.evidence
            )
            != row.cpe_context
        ):
            _issue(issues, "CPE_APPLICABILITY_CONTEXT_DIFFERS_FROM_RAW", reject=True)
    if row.cvss_context is not None:
        from pipeline.enrich.cvss_selection import context_from_raw

        if (
            fact.authority not in {"CNA", "NVD"}
            or context_from_raw(
                content, format="cna" if fact.authority == "CNA" else "nvd", evidence=row.evidence
            )
            != row.cvss_context
        ):
            _issue(issues, "CVSS_CONTEXT_DIFFERS_FROM_RAW", reject=True)
    if fact.authority == "CNA" and version in {
        CNA_PROJECTION_PARSER,
        LEGACY_CNA_PROJECTION_PARSER,
        CNA_CPE_PROJECTION_PARSER,
        CNA_CPE_URI_PROJECTION_PARSER,
    }:
        payload = json.loads(content)
        declared = any(p.get("cpes") for p in payload["containers"]["cna"].get("affected", []))
        expected = parse_cna(
            content,
            include_patch_evidence=version != LEGACY_CNA_PROJECTION_PARSER,
            include_cpe_evidence=version in {CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER},
            include_cpe_uri_evidence=version == CNA_CPE_URI_PROJECTION_PARSER,
        )
        if expected != fact:
            _issue(issues, "CNA_FACT_DIFFERS_FROM_RAW", reject=True)
        return declared
    if fact.authority == "NVD" and version == "pipeline-nvd-v1":
        if parse_nvd(content) != fact:
            _issue(issues, "NVD_FACT_DIFFERS_FROM_RAW", reject=True)
    elif fact.authority == "KEV" and version == "pipeline-kev-catalog-v2":
        catalog = parse_kev_catalog(content)
        if (fact.kev_catalog_version, fact.kev_released_at, fact.kev_listed) != (
            catalog.version,
            catalog.released_at,
            fact.cve_id in catalog.members,
        ):
            _issue(issues, "KEV_FACT_DIFFERS_FROM_COMPLETE_CATALOG", reject=True)
    elif fact.authority == "GHSA" and version == "pipeline-github-patch-v1" and fact.ghsa_id:
        if parse_github_patch(content, cve_id=fact.cve_id, ghsa_id=fact.ghsa_id) != fact:
            _issue(issues, "GITHUB_REPAIR_DIFFERS_FROM_RAW", reject=True)
    elif fact.authority == "NVIDIA" and version == NVIDIA_REPAIR_PARSER:
        if fact not in parse_nvidia_repairs(content, evidence=row.evidence):
            _issue(issues, "NVIDIA_REPAIR_DIFFERS_FROM_RAW", reject=True)
    else:
        _issue(issues, "STRUCTURED_PARSER_NOT_SUPPORTED_FOR_RECHECK:" + fact.authority)
    return False


def _cve_fields(record: ResolvedCve, *, cna_cpe: bool, scoped_sources: bool = False) -> list[dict[str, Any]]:
    applicability = cpe_applicability(record)
    ghsa = [a.fact for a in record.assertions if a.fact.authority == "GHSA"]
    latest_ghsa = (
        max(ghsa, key=lambda fact: fact.modified_at.timestamp() if fact.modified_at else 0) if ghsa else None
    )
    nvidia = [a.fact for a in record.assertions if a.fact.authority == "NVIDIA"]
    latest_nvidia = (
        max(nvidia, key=lambda fact: fact.nvidia_updated_on.toordinal() if fact.nvidia_updated_on else 0)
        if nvidia
        else None
    )
    selected = (record.selected_cna, record.selected_nvd, record.kev, latest_ghsa, latest_nvidia)
    projections = [
        assertion_projection(
            a,
            include_patch_evidence=(
                a.fact.authority != "CNA"
                or a.evidence.parser_version
                in {CNA_PROJECTION_PARSER, CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER}
            ),
        )
        if a.fact in selected
        else {}
        for a in record.assertions
    ]
    if scoped_sources:
        for assertion, projection in zip(record.assertions, projections, strict=True):
            if assertion.fact.authority == "NVD":
                # Independent publication/update clocks are not competing CNA
                # identity claims. NVD ranges are a fallback, not a replacement
                # for CNA's publisher-scoped applicability declaration.
                projection.pop("published_at", None)
                projection.pop("modified_at", None)
                if record.selected_cna is not None and record.selected_cna.affected_versions:
                    projection.pop("affected_versions", None)
    from pipeline.enrich.resolver import cwe_classifications

    cwe_summary = cwe_classifications(record)
    fields = []
    for field in CVE_FIELDS:
        value = record.c_projection.get(field)
        candidates = [i for i, row in enumerate(projections) if field in row and _same(row[field], value)]
        present = value is not None and value != []
        conflicts = present and any(field in row and not _same(row[field], value) for row in projections)
        if field == "cpe_matches" and applicability is not None:
            conflicts = False  # A flat-list inequality is not a scope contradiction.
        if field in {"cvss_score", "cvss_vector", "cvss_version", "severity"} and any(
            a.cvss_context is not None for a in record.assertions
        ):
            # Context selection retains alternate source declarations; they are
            # not contradictory universal scalar claims. Same-context conflicts
            # are rejected by the selector itself.
            conflicts = False
        if field == "cwe_ids" and cwe_summary is not None:
            conflicts = False  # CWE classification membership is not exclusive.
            candidates = [
                i
                for i, a in enumerate(record.assertions)
                if a.cwe_context is not None and a.fact in (record.selected_cna, record.selected_nvd)
            ]
        status = "CONFLICT_RETAINED" if conflicts else "SUPPORTED" if present else "UNKNOWN"
        reason = "FIELD_SCOPED_PUBLISHER_DECLARATION" if present else "NOT_DECLARED_IN_PROVIDED_INPUTS"
        if field in {"cvss_score", "cvss_vector", "cvss_version", "severity"} and any(
            a.cvss_context is not None for a in record.assertions
        ):
            reason = (
                "CVSS_CONTEXT_PROJECTION_V1_SELECTED"
                if present and value != "unknown"
                else "CVSS_CONTEXT_UNSELECTED_NOT_ABSENT"
            )
        if field == "cwe_ids" and cwe_summary is not None:
            reason = "PUBLISHER_CWE_DECLARATIONS_RETAINED" if present else "CWE_NOT_DECLARED"
        if field == "cpe_matches" and not present:
            reason = (
                "CNA_DECLARED_CPE_NOT_MAPPED_BY_CURRENT_PARSER"
                if cna_cpe
                else ("NVD_NOT_PROVIDED" if record.selected_nvd is None else "NVD_NO_MAPPED_CPE")
            )
        if field == "cpe_matches" and applicability is not None:
            reason = "APPLICABILITY_RETAINED_FLAT_PROJECTION_DISABLED"
            candidates = [i for i, a in enumerate(record.assertions) if a.cpe_context is not None]
        if field == "kev_listed":
            reason = (
                "CATALOG_NOT_CHECKED"
                if value is None
                else "HISTORICAL_CATALOG_MEMBERSHIP_NOT_REAL_WORLD_EXPLOIT_STATUS"
            )
        if field == "fixed_versions" and present:
            reason = "PUBLISHER_LITERAL_VERSION_PRERELEASE_NOT_PROMOTED_TO_STABLE"
            if candidates and all(record.assertions[i].fact.authority == "NVIDIA" for i in candidates):
                reason = "NVIDIA_UPDATED_VERSION_WITH_DECLARED_PRODUCT_PLATFORM_AND_RANGE"
        fields.append({"field": field, "status": status, "reason": reason, "evidence_indices": candidates})
    return fields


def _epss_index(
    store: EvidenceStore,
    evidence: Evidence,
    scope: tuple[str, ...],
    cache: dict[str, dict[str, EpssFact]],
    budget: list[int],
) -> dict[str, EpssFact]:
    """Re-parse one retained snapshot once; batch CVE scope keeps it bounded."""
    key = evidence.raw_sha256
    if key in cache:
        return cache[key]
    content = store.read_raw(f"{key[:2]}/{key}.bin", key)
    budget[0] += len(content)
    if len(content) > MAX_EPSS_BYTES or budget[0] > MAX_EPSS_BYTES:
        raise ValueError("EPSS quality re-check input exceeds the parser byte budget")
    cache[key] = {fact.cve_id: fact for fact in parse_epss(content, include_ids=frozenset(scope))}
    return cache[key]


def _epss_binding(
    record: ResolvedCve, snapshot: dict[str, EpssFact], issues: list[dict[str, str]]
) -> dict[str, Any]:
    """Bind an EPSS fact to its retained snapshot; projected to nullable C cves columns.

    C cves now has nullable epss_score/percentile/date/model/checked_at columns, so
    the verified fact is projected. Absence still never becomes a zero probability.
    """
    asserted, evidence = record.epss, record.epss_evidence
    if asserted is None or evidence is None:
        raise ValueError("EPSS fact without retained evidence")
    row: dict[str, Any] = {
        "field": "epss",
        "state": "SUPPORTED",
        "reason": "EPSS_PROJECTED_TO_C_CVE_NULLABLE_COLUMNS",
        "parser_version": evidence.parser_version,
        "evidence": evidence.model_dump(mode="json"),
        "fact": asserted.model_dump(mode="json"),
        "reparsed_fact": None,
        "c_projection_included": True,
        "consumer": "C_CVE_NULLABLE_COLUMNS",
    }
    if evidence.parser_version != EPSS_PARSER_VERSION:
        _issue(issues, "EPSS_PARSER_VERSION_NOT_RECHECKABLE", reject=True)
        row["state"] = "UNSUPPORTED_PARSER_VERSION"
        return row
    actual = snapshot.get(record.cve_id)
    if actual is None:
        # Absence in the retained snapshot never becomes a zero probability.
        _issue(issues, "EPSS_FACT_ABSENT_FROM_RETAINED_SNAPSHOT", reject=True)
        row["state"] = "ABSENT_FROM_SNAPSHOT"
        return row
    row["reparsed_fact"] = actual.model_dump(mode="json")
    if actual != asserted:
        _issue(issues, "EPSS_FACT_DIFFERS_FROM_RAW", reject=True)
        row["state"] = "MISMATCH"
    return row


def audit_batch(
    store: EvidenceStore,
    batch: DeliveryBatch,
    *,
    scoped_sources: bool = False,
    assess_utilization: bool = False,
) -> dict[str, Any]:
    """Reproducible diagnostics; no DB/import of C, write permit, labels or network."""
    digest = batch_digest(batch)
    result: dict[str, Any] = {
        "schema_version": "a-quality-v1",
        "batch_sha256": digest,
        "objects": [],
        "human_quality": None,
        "publisher_authenticity_verified": False,
        "database_written": False,
        "indexing_verified": False,
        "scope": "automated_local_reproducibility_only",
    }
    if scoped_sources:
        result["field_scope_policy"] = "independent-source-versions-v1"
    try:
        prepare_delivery(batch)
        batch = DeliveryBatch.model_validate_json(batch.model_dump_json())
        if batch_digest(batch) != digest:
            raise ValueError("batch changed during quality snapshot")
    except (ValueError, TypeError, KeyError):
        return {
            **result,
            "state": "REJECT",
            "issues": [{"level": "REJECT", "code": "INVALID_BATCH_PREFLIGHT"}],
        }
    cache: dict[str, bytes] = {}

    def raw(evidence: Evidence) -> bytes:
        key = evidence.raw_sha256
        if key not in cache:
            content = store.read_raw(f"{key[:2]}/{key}.bin", key)
            if sum(map(len, cache.values())) + len(content) > 16_000_000:
                raise ValueError("quality raw input budget exceeded")
            cache[key] = content
        return cache[key]

    all_issues: list[dict[str, str]] = []
    for doc in batch.documents:
        issues: list[dict[str, str]] = []
        fields: list[dict[str, Any]] = []
        try:
            fields = _document(doc, raw(doc.evidence), issues)
        except ArxivAuthorLimitError:
            _issue(issues, "ARXIV_AUTHOR_EXCEEDS_C_LIMIT_REQUIRES_REVIEW")
        except (
            ValueError,
            TypeError,
            KeyError,
            OSError,
            AttributeError,
            IndexError,
            ParseError,
            DefusedXmlException,
            TransientCollectorError,
        ):
            _issue(issues, "DOCUMENT_RAW_UNAVAILABLE_OR_INVALID", reject=True)
        unresolved = set(doc.cve_ids) - {r.cve_id for r in batch.cves}
        if unresolved:
            _issue(issues, "MENTION_DOSSIER_NOT_IN_BATCH_REQUIRES_TARGET_CHECK")
        if doc.metadata.get("synthetic") or doc.metadata.get("test_data"):
            _issue(issues, "TEST_DATA_MARKER", reject=True)
        result["objects"].append(
            {
                "scope": "document",
                "id": doc.external_id,
                "state": _state(issues),
                "issues": issues,
                "fields": fields,
                "evidence": [doc.evidence.model_dump(mode="json")],
            }
        )
        all_issues.extend(issues)
    epss_scope = tuple(sorted({row.cve_id for row in batch.cves if row.epss is not None}))
    epss_cache: dict[str, dict[str, EpssFact]] = {}
    epss_budget = [0]
    epss_rows: list[dict[str, Any]] = []
    for record in batch.cves:
        issues = []
        epss_row: dict[str, Any] | None = None
        if record.epss is not None:
            try:
                if record.epss_evidence is None:
                    raise ValueError("EPSS fact without retained evidence")
                epss_row = _epss_binding(
                    record,
                    _epss_index(store, record.epss_evidence, epss_scope, epss_cache, epss_budget),
                    issues,
                )
            except (ValueError, TypeError, KeyError, OSError):
                _issue(issues, "EPSS_RAW_UNAVAILABLE_OR_INVALID", reject=True)
                epss_row = {
                    "field": "epss",
                    "state": "RAW_UNAVAILABLE",
                    "reason": "EPSS_RAW_UNAVAILABLE_OR_INVALID",
                    "parser_version": (
                        record.epss_evidence.parser_version if record.epss_evidence is not None else None
                    ),
                    "evidence": (
                        record.epss_evidence.model_dump(mode="json")
                        if record.epss_evidence is not None
                        else None
                    ),
                    "fact": record.epss.model_dump(mode="json"),
                    "reparsed_fact": None,
                    "c_projection_included": True,
                    "consumer": "C_CVE_NULLABLE_COLUMNS",
                }
            epss_rows.append(epss_row)
        cna_cpe = False
        for assertion in record.assertions:
            try:
                declared = _assertion(assertion, raw(assertion.evidence), issues)
                if assertion.fact == record.selected_cna:
                    cna_cpe = declared or cna_cpe
            except (ValueError, TypeError, KeyError, OSError, AttributeError, IndexError):
                _issue(issues, "STRUCTURED_RAW_UNAVAILABLE_OR_INVALID", reject=True)
        fields = _cve_fields(record, cna_cpe=cna_cpe, scoped_sources=scoped_sources)
        applicability = cpe_applicability(record)
        if applicability is not None and applicability["relation"] == "CONFLICT":
            _issue(issues, "CPE_APPLICABILITY_EXPLICIT_STATUS_CONFLICT")
        if any(field["status"] == "CONFLICT_RETAINED" for field in fields):
            _issue(issues, "PUBLISHER_CONFLICT_RETAINED_NOT_UNIFIED")
        entry: dict[str, Any] = {
            "scope": "cve",
            "id": record.cve_id,
            "state": _state(issues),
            "issues": issues,
            "fields": fields,
            "evidence": [
                {
                    **a.evidence.model_dump(mode="json"),
                    "authority": a.fact.authority,
                    "source_version": stamp.isoformat() if (stamp := source_version_time(a.fact)) else None,
                    "catalog_version": a.fact.kev_catalog_version,
                    **(
                        {
                            "bulletin": a.fact.nvidia_bulletin,
                            "calendar_version": a.fact.nvidia_updated_on.isoformat(),
                        }
                        if a.fact.authority == "NVIDIA" and a.fact.nvidia_updated_on
                        else {}
                    ),
                }
                for a in record.assertions
            ],
        }
        from pipeline.enrich.resolver import cwe_classifications

        if (classifications := cwe_classifications(record)) is not None:
            entry["cwe_classifications"] = classifications
        # Conditional key: batches without EPSS keep their historical report bytes.
        if epss_row is not None:
            entry["epss"] = epss_row
        if applicability is not None:
            invalid = any(
                i["level"] == "REJECT"
                and i["code"]
                in {"CPE_APPLICABILITY_CONTEXT_DIFFERS_FROM_RAW", "STRUCTURED_RAW_UNAVAILABLE_OR_INVALID"}
                for i in issues
            )
            entry["cpe_applicability"] = {
                **applicability,
                "evidence_quality": "INVALID" if invalid else "VALID",
            }
        contextual = [a for a in record.assertions if a.cvss_context is not None]
        if contextual:
            from pipeline.enrich.cvss_selection import combined_contextual_projection, select_cvss

            entry["cvss_selection"] = [
                {
                    "source": a.evidence.model_dump(mode="json"),
                    "selection": select_cvss(a.fact, a.cvss_context).model_dump(mode="json"),
                }
                for a in contextual
                if a.cvss_context is not None
            ]
            entry["cvss_resolution"] = combined_contextual_projection(
                tuple(
                    (a.fact, a.cvss_context)
                    for a in contextual
                    if a.fact in (record.selected_cna, record.selected_nvd) and a.cvss_context is not None
                )
            )[1].model_dump(mode="json")
        if assess_utilization:
            entry["utilization"] = _utilization(record, fields, issues)
            entry["state"] = _state(issues)
        result["objects"].append(entry)
        all_issues.extend(issues)
    if not result["objects"]:
        _issue(all_issues, "EMPTY_BATCH_NOT_QUALITY_ACCEPTANCE")
    if epss_rows:
        result["epss_binding"] = {
            "schema_version": "a-epss-binding-v1",
            "scope": list(epss_scope),
            "snapshots": sorted(epss_cache),
            "checked": len(epss_rows),
            "supported": sum(row["state"] == "SUPPORTED" for row in epss_rows),
            "absent_from_snapshot": sum(row["state"] == "ABSENT_FROM_SNAPSHOT" for row in epss_rows),
            "mismatch": sum(row["state"] == "MISMATCH" for row in epss_rows),
            "unavailable": sum(
                row["state"] in {"RAW_UNAVAILABLE", "UNSUPPORTED_PARSER_VERSION"} for row in epss_rows
            ),
            "parser_version": EPSS_PARSER_VERSION,
            "c_projection_included": True,
            "c_consumer_fields": [
                "epss_score",
                "epss_percentile",
                "epss_score_date",
                "epss_model_version",
                "epss_checked_at",
            ],
            "reason": "EPSS_PROJECTED_TO_C_CVE_NULLABLE_COLUMNS",
        }
    if assess_utilization:
        utilization = [row for obj in result["objects"] for row in obj.get("utilization", [])]
        states = sorted({row["state"] for row in utilization})
        result["enrichment_utilization"] = {
            "policy": UTILIZATION_POLICY,
            "scope": "PROVIDED_PARSED_INPUTS_NOT_ALL_RAW_SECTIONS_OR_C_CONSUMPTION",
            "denominator": len(utilization),
            "adopted": sum(row["state"] == "ADOPTED" for row in utilization),
            "counts": {state: sum(row["state"] == state for row in utilization) for state in states},
            "sufficiency_state": "NO_CVE_INPUTS"
            if not utilization
            else "COMPLETE_PARSED_FIELD_COVERAGE"
            if all(row["state"] == "ADOPTED" for row in utilization)
            else "INCOMPLETE",
            "independent_accuracy": None,
            "human_quality": None,
        }
    result.update(state=_state(all_issues), issues=all_issues)
    return result


def retain_report(store: EvidenceStore, report: dict[str, Any]) -> tuple[str, str]:
    """Retain content-addressed diagnostics, never approval or a write permit."""
    encoded = json.dumps(report, ensure_ascii=False, allow_nan=False, sort_keys=True).encode()
    if len(encoded) > 2_000_000:
        raise ValueError("quality report exceeds budget")
    digest = hashlib.sha256(encoded).hexdigest()
    output = f"quality/{digest[:2]}/{digest}.json"
    try:
        store.write_new(output, encoded)
    except FileExistsError:
        if store.read_review(output, digest) != encoded:
            raise ValueError("retained quality report differs") from None
    return output, digest


def audit_saved_job(store: EvidenceStore, *, relative: str, job_sha256: str) -> dict[str, Any]:
    """Read hash-bound Job/raw, retain a separate immutable report; never deliver."""
    if relative != f"deliveries/{job_sha256}.job.json":
        raise ValueError("job path and fingerprint differ")
    job = DeliveryJob.model_validate_json(store.read_review(relative, job_sha256))
    checked = (
        recompute_quality_report(store, job)
        if job.enrichment_selection is not None
        or job.a_retention_policy is not None
        or job.a_field_backfill_policy is not None
        or job.a_retained_intake_policy is not None
        or any("a_ssvc_retention" in row for row in job.cve_versions)
        or any("a_field_backfill" in row for row in job.cve_versions)
        or any("a_retained_intake" in row for row in job.cve_versions)
        or any(a.evidence.locator.startswith("file:") for row in job.batch.cves for a in row.assertions)
        else audit_batch(store, job.batch)
    )
    report = {**checked, "job_sha256": job_sha256}
    output, digest = retain_report(store, report)
    return {
        "state": report["state"],
        "output": output,
        "report_sha256": digest,
        "batch_sha256": report["batch_sha256"],
        "human_quality": None,
        "database_written": False,
    }
