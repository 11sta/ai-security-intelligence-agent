"""Explicit one-source A execution without Celery, app, shared, or import-time I/O.

The existing runner owns commits, savepoints, quarantine and checkpoint order.
This entry only validates admission and connects existing components. It never
creates sources/schema, enables a source, or writes C's delivery/index tables.
"""

from __future__ import annotations

import re
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.persistence.models import IngestRun, Source
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunner, IngestionRunResult
from pipeline.sources.legacy.factory import SourcePipeline, build_pipeline


async def execute_source(
    session: Session,
    source_code: str,
    *,
    raw_store: RawEvidenceStore,
    repo_root: str,
    live: bool = False,
    write_local: bool = False,
    job_id: UUID | None = None,
    nvd_api_key: str | None = None,
    ai_product_registry_path: str = "configs/ai_products.yaml",
    components: SourcePipeline | None = None,
    include_test_data: bool = False,
) -> IngestionRunResult:
    """Run a registered, enabled source; dependencies/target are caller-owned.

    ``components`` supports hermetic injected collectors and fetchers, but does
    not bypass admission. A real caller must separately validate the exact DB,
    role, batch and indexing isolation before supplying its Session. No retry.
    """
    if not live or not write_local:
        raise PermissionError("explicit collection and local-write consent required")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", source_code) is None:
        raise ValueError("source code must be a safe registry/path component")
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None:
        raise ValueError("unknown registered source")
    config = source.config or {}
    if (config.get("test_data") or source.code.startswith("mvp_fixture")) and not include_test_data:
        raise PermissionError("test data requires explicit isolated-test opt-in")
    if (
        not source.enabled
        or config.get("implementation_status") != "ready"
        or config.get("verification_status") != "sample_validated"
    ):
        raise PermissionError("source requires enabled + ready + sample_validated")
    if source.adapter == "cve_git":
        root = Path(repo_root).resolve()
        checkout = Path(repo_root) / source_code
        if checkout.is_symlink() or not checkout.resolve().is_relative_to(root):
            raise ValueError("registered repository must remain inside its owned root")
    run = None
    if job_id is not None:
        run = session.get(IngestRun, job_id)
        if run is None or run.source_id != source.id:
            raise ValueError("job does not belong to the selected source")
        if run.status != "queued":
            raise ValueError("only explicitly queued jobs may be adopted")
    selected = components or build_pipeline(
        source,
        repo_root=repo_root,
        nvd_api_key=nvd_api_key,
        ai_product_registry_path=ai_product_registry_path,
    )
    if selected.parser is None:
        raise ValueError("business processing requires a registered parser")
    runner = IngestionRunner(session, raw_store=raw_store, parser=selected.parser)
    return await runner.run_source(source.code, selected.collector, selected.fetcher, ingest_run=run)
