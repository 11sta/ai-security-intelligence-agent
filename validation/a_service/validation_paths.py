"""Locate the single integrated pipeline without importing either application."""

from pathlib import Path

SERVICE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SERVICE_ROOT
    if (SERVICE_ROOT / "pipeline/persistence/models.py").is_file()
    else SERVICE_ROOT.parents[1]
)
PIPELINE_ROOT = PROJECT_ROOT / "pipeline"
C_BASELINE_ROOT = PROJECT_ROOT / "validation/c_baseline"


def pipeline_root() -> Path:
    if not (PIPELINE_ROOT / "persistence/models.py").is_file():
        raise RuntimeError("integrated pipeline source is missing")
    return PIPELINE_ROOT
