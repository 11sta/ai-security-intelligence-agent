"""A-EVAL-015 immutable evidence pack builder (read-only inputs).

Given a frozen A-EVAL run (``manifest.json`` + the checked DeliveryJob files it
references), this module copies the *original* evidence for every frozen sample
into a self-contained, portable pack and emits a manifest that binds each
sample/field to:

* the relative path of the copied original,
* its SHA-256 (re-verified after copy),
* the source id / family, parser and source versions, capture time,
* the original locator (local file or remote URL),
* the field-level declaration locator (``json_container_selector``) read from
  the enrichment-selection report the Job references.

Inputs are never mutated: the builder only reads the freeze run and ``data/raw``
and writes a new pack directory. Missing originals are recorded explicitly;
they are never fetched, invented or substituted. No database, network, model
or policy access.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from pydantic import Field, model_validator

from pipeline.contracts import FactModel
from pipeline.evaluation.schema import (
    SCHEMA_VERSION,
    canonical_digest,
    canonical_json,
)

PACK_KIND = "a-eval-evidence-pack"


class PackedFile(FactModel):
    """One copied original-evidence file within the pack."""

    relative_path: str = Field(min_length=1, max_length=512)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_id: str = Field(min_length=1, max_length=64)
    source_family: str = Field(min_length=1, max_length=32)
    size_bytes: int = Field(ge=0)
    parser_version: str | None = Field(default=None, max_length=64)
    source_version: str | None = Field(default=None, max_length=64)
    captured_at: str | None = Field(default=None, max_length=40)
    original_locator: str | None = Field(default=None, max_length=2048)


class PackedClaim(FactModel):
    """Field-level binding for one sample (which original backs the field)."""

    field: str = Field(min_length=1, max_length=120)
    source_family: str = Field(min_length=1, max_length=32)
    evidence_sha256: tuple[str, ...] = ()
    json_container_selector: str | None = Field(default=None, max_length=200)
    disposition: str | None = Field(default=None, max_length=40)
    gate_state: str | None = Field(default=None, max_length=120)
    admitted: bool | None = None


class PackedSample(FactModel):
    """One frozen sample with its copied evidence and source job."""

    sample_id: str = Field(min_length=1, max_length=80)
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    doc_external_id: str | None = Field(default=None, max_length=512)
    job_relative_path: str | None = Field(default=None, max_length=512)
    evidence_sha256: tuple[str, ...] = ()
    claims: tuple[PackedClaim, ...] = ()


class MissingEvidence(FactModel):
    """An original that the freeze references but is not present locally."""

    sample_id: str = Field(min_length=1, max_length=80)
    source_id: str = Field(default="", max_length=64)
    source_family: str = Field(default="", max_length=32)
    raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    original_locator: str | None = Field(default=None, max_length=2048)
    reason: str = Field(min_length=1, max_length=300)


class EvidencePackManifest(FactModel):
    """Self-describing, immutable manifest for an evidence pack."""

    pack_kind: str = Field(default=PACK_KIND, min_length=1, max_length=40)
    schema_version: str = Field(default=SCHEMA_VERSION, min_length=1, max_length=40)
    pack_id: str = Field(min_length=1, max_length=80)
    source_run_id: str = Field(min_length=1, max_length=80)
    created_at: str = Field(min_length=1, max_length=40)
    files: tuple[PackedFile, ...] = ()
    samples: tuple[PackedSample, ...] = ()
    missing: tuple[MissingEvidence, ...] = ()
    stats: dict[str, int] = Field(default_factory=dict)
    pack_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    def digest_payload(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json")
        payload.pop("pack_sha256", None)
        return payload

    @model_validator(mode="after")
    def _digest_matches(self) -> EvidencePackManifest:
        if self.pack_sha256 is not None:
            expected = canonical_digest(self.digest_payload())
            if self.pack_sha256 != expected:
                raise ValueError("pack_sha256 does not match canonical content")
        return self


# ---------------------------------------------------------------------------
# Evidence extraction
# ---------------------------------------------------------------------------


def _norm_family(source_id: str, authority: str | None) -> str:
    fam = (authority or source_id or "?").upper()
    if fam in ("CVE_PROJECT", "CNA"):
        return "CNA"
    if fam in ("NVD",):
        return "NVD"
    if fam in ("CISA_KEV", "KEV"):
        return "KEV"
    if fam in ("FIRST_EPSS", "EPSS"):
        return "EPSS"
    return fam


def _sample_evidence(job: dict[str, Any], sample: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect raw evidence dicts for one sample (deduplicated by raw_sha256)."""
    b = job["batch"]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(ev: dict[str, Any] | None, family: str) -> None:
        if not ev:
            return
        h = ev.get("raw_sha256") or ""
        key = h or ev.get("locator") or str(len(out))
        if key in seen:
            return
        seen.add(key)
        out.append({**ev, "source_family": family})

    cve = sample.get("cve_id")
    if cve:
        doc = next(
            (d for d in b.get("documents", []) if d.get("external_id") == f"cve-source:{cve}"),
            None,
        )
        if doc:
            add(doc.get("evidence"), _norm_family("cve_project", "CNA"))
        entry = next((e for e in b.get("cves", []) if e.get("cve_id") == cve), None)
        if entry:
            for a in entry.get("assertions", []):
                fact, ev = a.get("fact") or {}, a.get("evidence") or {}
                add(ev, _norm_family(ev.get("source_id", ""), fact.get("authority")))
            add(entry.get("epss_evidence"), _norm_family("first_epss", "EPSS"))
    else:
        ext = sample.get("doc_external_id")
        doc = next((d for d in b.get("documents", []) if d.get("external_id") == ext), None)
        if doc:
            add(doc.get("evidence"), _norm_family(doc.get("evidence", {}).get("source_id", ""), "DOCUMENT"))
    return out


def _field_selectors(repo_root: Path, job: dict[str, Any]) -> dict[tuple[str, str], str]:
    """Map (cve_id, field) -> json_container_selector from the selection report."""
    ref = (job.get("enrichment_selection") or {}).get("report_sha256")
    if not ref:
        return {}
    report = repo_root / "data" / "pipeline-review" / "enrichment-selection" / f"{ref}.json"
    if not report.exists():
        return {}
    rep = json.loads(report.read_text(encoding="utf-8"))
    selectors: dict[tuple[str, str], str] = {}
    for f in rep.get("fields", []):
        sel = f.get("json_container_selector")
        if sel:
            selectors[(f.get("cve_id", ""), f.get("field", ""))] = sel
    return selectors


def _file_for_locator(locator: str) -> Path | None:
    u = urlparse(locator or "")
    if u.scheme == "file":
        return Path(unquote(u.path.lstrip("/")))
    return None


# ---------------------------------------------------------------------------
# Public builder
# ---------------------------------------------------------------------------


def build_evidence_pack(
    *,
    freeze_dir: Path,
    repo_root: Path,
    output_dir: Path,
    created_at: str,
    overwrite: bool = False,
) -> EvidencePackManifest:
    """Build a portable, immutable evidence pack for one frozen run.

    ``freeze_dir`` is the frozen run (must contain ``manifest.json``).
    ``repo_root`` is the C repository root (used to locate ``data/raw`` and the
    Job files referenced by relative path). ``output_dir`` is created and must
    not already contain a pack unless ``overwrite`` is set.
    """
    freeze_manifest = json.loads((freeze_dir / "manifest.json").read_text(encoding="utf-8"))
    samples = freeze_manifest.get("samples", [])
    run_id = freeze_manifest.get("run_id", "")

    if output_dir.exists() and (output_dir / "evidence_manifest.json").exists() and not overwrite:
        raise FileExistsError(f"evidence pack already exists: {output_dir}")
    (output_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (output_dir / "jobs").mkdir(parents=True, exist_ok=True)

    # Index local raw captures by hash (single source of truth for originals).
    raw_index: dict[str, Path] = {}
    for f in (repo_root / "data" / "raw").rglob("*"):
        if f.is_file():
            raw_index.setdefault(f.stem, f)

    packed: dict[str, PackedFile] = {}
    missing: list[MissingEvidence] = []
    packed_samples: list[PackedSample] = []
    jobs_copied: dict[str, str] = {}

    # Cache parsed jobs and field selectors per job relative path.
    job_cache: dict[str, dict[str, Any]] = {}
    sel_cache: dict[str, dict[tuple[str, str], str]] = {}

    for sample in samples:
        sid = sample["sample_id"]
        job_rel = sample.get("job_relative")
        if not job_rel or job_rel not in job_cache:
            job_path = repo_root / job_rel
            job = json.loads(job_path.read_text(encoding="utf-8"))
            job_cache[job_rel] = job
            sel_cache[job_rel] = _field_selectors(repo_root, job)
        job = job_cache[job_rel]
        selectors = sel_cache[job_rel]

        ev_items = _sample_evidence(job, sample)
        sample_hashes: list[str] = []
        claims: list[PackedClaim] = []

        for ev in ev_items:
            h = ev.get("raw_sha256") or ""
            family = ev.get("source_family", "?")
            src = ev.get("source_id", "")
            locator = ev.get("locator")
            if not h:
                # No content hash: cannot verify; retain locator as missing.
                missing.append(
                    MissingEvidence(
                        sample_id=sid,
                        source_id=src,
                        source_family=family,
                        original_locator=locator,
                        reason="NO_RAW_SHA256_CANNOT_VERIFY",
                    )
                )
                continue
            source = raw_index.get(h)
            if source is None:
                source = _file_for_locator(locator or "")
            if source is None or not source.exists():
                missing.append(
                    MissingEvidence(
                        sample_id=sid,
                        source_id=src,
                        source_family=family,
                        raw_sha256=h,
                        original_locator=locator,
                        reason="ORIGINAL_NOT_PRESENT_LOCALLY",
                    )
                )
                continue
            content = source.read_bytes()
            if hashlib.sha256(content).hexdigest() != h:
                missing.append(
                    MissingEvidence(
                        sample_id=sid,
                        source_id=src,
                        source_family=family,
                        raw_sha256=h,
                        original_locator=locator,
                        reason="CONTENT_HASH_MISMATCH",
                    )
                )
                continue
            rel = f"evidence/{family}/{h}{source.suffix}"
            dest = output_dir / rel
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
            if h not in sample_hashes:
                sample_hashes.append(h)
            if h not in packed:
                packed[h] = PackedFile(
                    relative_path=rel,
                    sha256=h,
                    source_id=src,
                    source_family=family,
                    size_bytes=len(content),
                    parser_version=ev.get("parser_version"),
                    source_version=ev.get("source_version"),
                    captured_at=ev.get("captured_at"),
                    original_locator=locator,
                )

        # Field-level claims with declaration locators.
        cve = sample.get("cve_id")
        if cve:
            entry = next((e for e in job["batch"].get("cves", []) if e.get("cve_id") == cve), None)
            if entry:
                # Reuse the field->evidence binding from the DELIVERY claims if
                # present in the freeze; otherwise derive family from the entry.
                for field in _entry_field_names(entry):
                    fam = _claim_family_for(field, entry)
                    sel = selectors.get((cve, field))
                    claims.append(
                        PackedClaim(
                            field=field,
                            source_family=fam,
                            evidence_sha256=tuple(_field_hashes(entry, field, raw_index)),
                            json_container_selector=sel,
                        )
                    )

        # Copy the source Job (portable, lets reviewers open the full delivery).
        if job_rel and job_rel not in jobs_copied:
            jh = sample.get("job_sha256") or hashlib.sha256((repo_root / job_rel).read_bytes()).hexdigest()
            jrel = f"jobs/{jh}.job.json"
            shutil.copyfile(repo_root / job_rel, output_dir / jrel)
            jobs_copied[job_rel] = jrel

        packed_samples.append(
            PackedSample(
                sample_id=sid,
                cve_id=cve,
                doc_external_id=sample.get("doc_external_id"),
                job_relative_path=jobs_copied.get(job_rel),
                evidence_sha256=tuple(sample_hashes),
                claims=tuple(claims),
            )
        )

    files = tuple(packed.values())
    stats = {
        "samples": len(packed_samples),
        "files": len(files),
        "missing": len(missing),
        "jobs": len(jobs_copied),
    }
    pack_id = f"a-eval-015-{run_id}"
    manifest = EvidencePackManifest(
        pack_id=pack_id,
        source_run_id=run_id,
        created_at=created_at,
        files=files,
        samples=tuple(packed_samples),
        missing=tuple(missing),
        stats=stats,
    )
    manifest = manifest.model_copy(update={"pack_sha256": canonical_digest(manifest.digest_payload())})

    (output_dir / "evidence_manifest.json").write_text(
        canonical_json(manifest.model_dump(mode="json")), encoding="utf-8"
    )
    return manifest


# ---------------------------------------------------------------------------
# Lightweight field binding for pack claims (mirrors freeze resolver hierarchy)
# ---------------------------------------------------------------------------


def _entry_field_names(entry: dict[str, Any]) -> list[str]:
    proj = entry.get("c_projection") or {}
    order = [
        "title",
        "description",
        "published_at",
        "modified_at",
        "vendors",
        "products",
        "affected_versions",
        "fixed_versions",
        "cwe_ids",
        "cpe_matches",
        "cvss_score",
        "cvss_vector",
        "cvss_version",
        "severity",
        "kev_listed",
        "epss_score",
        "epss_percentile",
    ]
    return [f for f in order if f in proj]


def _claim_family_for(field: str, entry: dict[str, Any]) -> str:
    if field.startswith("epss"):
        return "EPSS"
    if field == "kev_listed":
        return "KEV"
    if field in {"cwe_ids", "cpe_matches", "cvss_score", "cvss_vector", "cvss_version", "severity"}:
        # Resolver hierarchy: CNA first, then NVD; detect which carries the value.
        proj = (entry.get("c_projection") or {}).get(field)
        for a in entry.get("assertions", []):
            fact = a.get("fact") or {}
            if field in {"cwe_ids", "cpe_matches"}:
                vals = set(fact.get(field) or [])
                pv = set(proj or [])
                if pv and pv <= vals:
                    return _norm_family("", fact.get("authority"))
            elif field in {"cvss_score", "cvss_vector", "cvss_version", "severity"}:
                for m in fact.get("metrics") or []:
                    key = {"cvss_score": "score", "cvss_vector": "vector", "cvss_version": "version"}.get(
                        field, field
                    )
                    if m.get(key) == proj:
                        return _norm_family("", fact.get("authority"))
    return "CNA"


def _field_hashes(entry: dict[str, Any], field: str, raw_index: dict[str, Path]) -> list[str]:
    want = _claim_family_for(field, entry)
    hashes: list[str] = []
    for a in entry.get("assertions", []):
        fact, ev = a.get("fact") or {}, a.get("evidence") or {}
        fam = _norm_family(ev.get("source_id", ""), fact.get("authority"))
        if fam == want and ev.get("raw_sha256"):
            hashes.append(ev["raw_sha256"])
    if field.startswith("epss"):
        ee = entry.get("epss_evidence") or {}
        if ee.get("raw_sha256"):
            hashes = [ee["raw_sha256"]]
    if field == "kev_listed":
        for a in entry.get("assertions", []):
            ev = a.get("evidence") or {}
            if _norm_family(ev.get("source_id", ""), "KEV") == "KEV" and ev.get("raw_sha256"):
                hashes = [ev["raw_sha256"]]
    return hashes
