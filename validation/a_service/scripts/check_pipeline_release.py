"""Offline installed-wheel isolation and fixed-C file ownership acceptance.

Host dependencies are reused explicitly; this is NOT a dependency-resolved C
runtime acceptance. No editable paths, DB, network or service startup are allowed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import venv
import zipfile
from pathlib import Path

from scripts.build_pipeline_release import _copy_code, build_release
from tests.fixtures.c_contract import C_COMMIT, verify_release_snapshot, verify_shared
from validation_paths import C_BASELINE_ROOT, PROJECT_ROOT

C_ROOT = C_BASELINE_ROOT


def dependency_roots() -> list[str]:
    """Record dependency locations without executing editable or .pth hooks in probes."""
    roots: list[str] = []
    for entry in (sysconfig.get_path("purelib"), sysconfig.get_path("platlib"), *sys.path):
        if not entry:
            continue
        path = Path(entry).resolve()
        if path.name in {"site-packages", "dist-packages"} and path.is_dir():
            # A regular host pipeline would eclipse the independently installed
            # namespace wheel. Dependency roots must not supply either project.
            if any((path / package).exists() for package in ("app", "shared", "pipeline")):
                continue
            value = str(path)
            if value not in roots:
                roots.append(value)
    if not roots:
        raise RuntimeError("no installed dependency directory is available")
    return roots


MAPPINGS = {
    **{
        f"app.contracts.{name}": f"pipeline.neutral.{name}"
        for name in ("intel", "documents", "events")
    },
    **{
        f"app.parsers.{name}": f"pipeline.parsers.{name}"
        for name in ("cve5", "nvd", "kev", "arxiv")
    },
    **{
        f"app.ingestion.{name}": f"pipeline.persistence.{name}"
        for name in (
            "upsert",
            "nvd_upsert",
            "kev_upsert",
            "documents",
            "cve5_parser_adapter",
            "nvd_parser_adapter",
            "kev_parser_adapter",
        )
    },
    **{
        f"app.relevance.{name}": f"pipeline.relevance.{name}"
        for name in ("registry", "rules", "service")
    },
    **{
        f"app.collectors.{name}": f"pipeline.sources.legacy.{name}"
        for name in (
            "net",
            "git_workspace",
            "git_fetcher",
            "cve_list_v5",
            "nvd_api",
            "kev_catalog",
            "arxiv",
            "factory",
        )
    },
}

PROBE = r"""
import sys, json, pathlib, importlib, importlib.abc, importlib.metadata, socket, subprocess
from uuid import UUID
p = json.loads(sys.argv[1])
site = pathlib.Path(p['site']).resolve()
sys.path[:0] = [str(site), *p['dependencies']]
assert not any('editable' in name for name in sys.modules)
import sqlalchemy, sqlalchemy.ext.asyncio
def forbidden(*args, **kwargs):
    raise AssertionError('installed import attempted connection/engine/DDL/process')
socket.create_connection = forbidden
socket.socket.connect = forbidden
subprocess.Popen = forbidden
sqlalchemy.create_engine = forbidden
sqlalchemy.ext.asyncio.create_async_engine = forbidden
sqlalchemy.MetaData.create_all = forbidden
sqlalchemy.MetaData.drop_all = forbidden
if p['mode'] == 'pipeline':
    class NoLegacy(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname.split('.')[0] in {'app', 'shared'}:
                raise AssertionError('pipeline imported app/shared')
    sys.meta_path.insert(0, NoLegacy())
paths = {}
if p['mode'] != 'uninstalled':
    for name in p['modules']:
        module = importlib.import_module(name)
        path = pathlib.Path(module.__file__).resolve()
        assert path.is_relative_to(site), (name, str(path))
        paths[name] = str(path)
    from pipeline.persistence.models import Base, SourceRecord
    assert len(Base.metadata.tables) == 14
    assert "a_quarantine_replay_attempts" in Base.metadata.tables
    from pipeline.parsers.cve5 import CVE5ParseError, parse_cve_bytes
    record_id = UUID(int=1)
    parsed = parse_cve_bytes(b'{"dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-0001"}}', source_record_id=record_id)
    assert parsed.source_record_id == record_id and parsed.identifiers[0].identifier_value == 'CVE-2026-0001'
    try:
        parse_cve_bytes(b'not-json', source_record_id=record_id)
    except CVE5ParseError:
        pass
    else:
        raise AssertionError('parser error contract changed')
    from pipeline.enrich.cvss4 import base_score as cvss4_score
    from pipeline.enrich import cvss4_data
    assert cvss4_score('CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N') == 5.1
    assert 'Redistribution and use in source and binary forms' in cvss4_data.__doc__
    assert 'c5b0d409ae9f57c44264c6ce5f27d89298e1d32a' in cvss4_data.__doc__
if p['mode'] == 'a':
    for old, new in p['mappings'].items():
        legacy, current = importlib.import_module(old), importlib.import_module(new)
        assert legacy is current, old
        assert all(getattr(legacy, name) is value for name, value in vars(current).items())
    from app.models.core import Base as OldBase, SourceRecord as OldRecord
    from app.collectors.errors import DataCollectorError as OldError
    from pipeline.sources.errors import DataCollectorError
    assert OldBase is Base and OldRecord is SourceRecord and OldError is DataCollectorError
    for old, new in p['symbol_mappings'].items():
        legacy, current = importlib.import_module(old), importlib.import_module(new)
        for name in legacy.__all__:
            assert getattr(legacy, name) is getattr(current, name), (old, name)
if p['mode'] in {'coexist', 'uninstalled'}:
    import app, shared, pipeline
    for module in (app, shared, pipeline):
        assert pathlib.Path(module.__file__).resolve().is_relative_to(site)
    assert app.__version__ == '0.1.0'
    if p['mode'] == 'coexist':
        assert shared.Base is not Base
        distributions = {dist.metadata['Name']: dist for dist in importlib.metadata.distributions(path=[str(site)])}
        c_files = {str(name) for name in distributions['ai-sec-intel'].files}
        receiver_files = {str(name) for name in distributions['ai-security-pipeline'].files}
        assert not c_files & receiver_files, 'installed RECORD ownership overlaps'
        assert 'pipeline/__init__.py' in c_files and 'pipeline/__init__.py' not in receiver_files
    else:
        assert importlib.util.find_spec('pipeline.persistence') is None
print(json.dumps({'mode': p['mode'], 'paths': paths, 'cwd': str(pathlib.Path.cwd())}))
"""


def purge_bytecode(site: Path) -> int:
    """Remove install-time bytecode before the shared-package uninstall probe.

    C and the delivery receiver own different files inside the same ``pipeline``
    directory, so pip must move ``__pycache__`` entries one by one. pip snapshots
    that directory when building the uninstall set and moves it item by item; when
    the snapshot goes stale the move fails with ``WinError 3`` on a ``.pyc`` name
    that no longer exists (observed only under concurrent suite load, never when
    the gate runs serially). Bytecode is an install-time derivative, not part of
    the source-file ownership contract asserted here, so the uninstall probe runs
    from the deterministic "installed but never imported" state.
    """
    removed = 0
    for cache in sorted(site.rglob("__pycache__")):
        if cache.is_dir():
            shutil.rmtree(cache)
            removed += 1
    return removed


def check_release(workspace: Path, *, c_root: Path = C_ROOT) -> dict:
    workspace = workspace.resolve()
    allowed = (PROJECT_ROOT / "data/test-tmp").resolve()
    if workspace == allowed or not workspace.is_relative_to(allowed):
        raise ValueError("acceptance workspace must be a new child of data/test-tmp")
    workspace.mkdir(parents=True, exist_ok=False)
    report: dict = {"commands": [], "probes": [], "c_commit": C_COMMIT, "python": sys.version}
    temporary = Path(tempfile.mkdtemp(prefix="wi-", dir=allowed))
    report["temporary"] = str(temporary)
    env = os.environ.copy()
    env.update(TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary))

    def run(command: list[str], *, cwd: Path | None = None) -> bytes:
        result = subprocess.run(
            command, env=env, cwd=cwd, capture_output=True, timeout=60, check=False
        )
        index = len(report["commands"])
        report["commands"].append({"command": command, "exit_code": result.returncode})
        (workspace / f"{index}.stdout").write_bytes(result.stdout)
        (workspace / f"{index}.stderr").write_bytes(result.stderr)
        (workspace / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        if result.returncode:
            raise RuntimeError(
                f"release acceptance exit={result.returncode}; evidence at {workspace}"
            )
        return result.stdout

    verify_shared(c_root / "shared")
    verify_release_snapshot(c_root)
    report["fixed_c_source_verified"] = True
    pipeline_wheel = build_release(workspace / "pipeline-build")
    a_wheel = build_release(workspace / "a-build", kind="a")
    c_stage = workspace / "c-source"
    c_stage.mkdir()
    c_hashes: dict[str, str] = {}
    for package in ("app", "shared", "pipeline", "web"):
        c_hashes.update(_copy_code(c_root / package, c_stage / package))
    shutil.copyfile(c_root / "pyproject.toml", c_stage / "pyproject.toml")
    run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--disable-pip-version-check",
            "--no-index",
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(workspace / "c-dist"),
            str(c_stage),
        ]
    )
    c_wheel = next((workspace / "c-dist").glob("*.whl"))
    with zipfile.ZipFile(pipeline_wheel) as archive:
        receiver_files = set(archive.namelist())
        modules = sorted(
            name[:-3].replace("/", ".")
            for name in receiver_files
            if name.endswith(".py")
            and not name.endswith("/__init__.py")
            and name.startswith(
                (
                    "pipeline/neutral/",
                    "pipeline/parsers/",
                    "pipeline/persistence/",
                    "pipeline/relevance/",
                    "pipeline/sources/legacy/",
                )
            )
        ) + [
            "pipeline.sources.collection",
            "pipeline.enrich.cvss3",
            "pipeline.enrich.cvss4",
            "pipeline.enrich.cvss4_data",
            "pipeline.enrich.cvss2",
            "pipeline.enrich.epss",
            "pipeline.enrich.resolver",
            "pipeline.enrich.increment",
            "pipeline.enrich.fixes",
            "pipeline.enrich.reparse",
            "pipeline.enrich.versions",
            "pipeline.enrich.cwe",
            "pipeline.enrich.cpe",
            "pipeline.enrich.kev_check",
            "pipeline.enrich.github_patch",
            "pipeline.enrich.nvidia_patch",
            "pipeline.kev_check_delivery",
            "pipeline.handover",
            "pipeline.adoption",
            "pipeline.enrich.cve",
            "pipeline.sources.errors",
            "pipeline.collect",
            "pipeline.cycle",
            "pipeline.c_delivery_cli",
            "pipeline.processing_scheduler",
            "pipeline.processing_runtime",
            "pipeline.cycle_review",
            "pipeline.cycle_review_cli",
            "pipeline.cycle_recovery",
            "pipeline.cycle_recovery_cli",
            "pipeline.monitoring",
            "pipeline.monitoring_cli",
            "pipeline.monitoring_alerts",
            "pipeline.alert_log",
            "pipeline.alert_log_cli",
            "pipeline.quarantine_review",
            "pipeline.quarantine_review_cli",
            "pipeline.quarantine_execution",
            "pipeline.quarantine_execution_cli",
        ]
    with zipfile.ZipFile(c_wheel) as archive:
        assert not receiver_files.intersection(archive.namelist()), (
            "C/A wheel file ownership overlaps"
        )
        assert {name for name in archive.namelist() if name.endswith(".py")} == set(c_hashes)
        assert all(
            hashlib.sha256(archive.read(name)).hexdigest() == digest
            for name, digest in c_hashes.items()
        )
    report.update(
        c_files=c_hashes,
        c_manifest_sha256=hashlib.sha256((c_root / "pyproject.toml").read_bytes()).hexdigest(),
        wheels={
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (pipeline_wheel, a_wheel, c_wheel)
        },
        dependencies=dependency_roots(),
        dependency_versions={
            dist.metadata["Name"]: dist.version for dist in importlib.metadata.distributions()
        },
    )
    for mode, wheels in (
        ("pipeline", [pipeline_wheel]),
        ("a", [a_wheel]),
        ("c-first", [c_wheel, pipeline_wheel]),
        ("pipeline-first", [pipeline_wheel, c_wheel]),
    ):
        venv_root = workspace / mode
        venv.EnvBuilder(with_pip=False, system_site_packages=True).create(venv_root)
        python = venv_root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        site = venv_root / (
            "Lib/site-packages"
            if os.name == "nt"
            else f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
        )
        for wheel in wheels:
            run(
                [
                    str(python),
                    "-I",
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-index",
                    "--no-deps",
                    "--ignore-installed",
                    str(wheel),
                ]
            )
        coexist = mode in {"c-first", "pipeline-first"}
        if coexist:
            assert all(
                hashlib.sha256((site / name).read_bytes()).hexdigest() == digest
                for name, digest in c_hashes.items()
            )
        payload = {
            "mode": "coexist" if coexist else mode,
            "site": str(site),
            "dependencies": report["dependencies"],
            "modules": modules,
            "mappings": MAPPINGS,
            "symbol_mappings": {
                "app.models.core": "pipeline.persistence.models",
                "app.collectors.base": "pipeline.sources.collection",
                "app.collectors.errors": "pipeline.sources.errors",
                "app.ingestion.checkpoint": "pipeline.persistence.checkpoint",
                "app.ingestion.runner": "pipeline.persistence.runner",
                "app.ingestion.write_gate": "pipeline.persistence.write_gate",
                "app.storage.raw_store": "pipeline.persistence.raw_store",
            },
        }
        # Truly outside the repository, with -S disabling host editable .pth hooks.
        with tempfile.TemporaryDirectory(prefix="pipeline-installed-") as outside:
            output = run(
                [str(python), "-I", "-B", "-S", "-c", PROBE, json.dumps(payload)], cwd=Path(outside)
            )
            report["probes"].append(json.loads(output))
            if mode == "c-first":
                report[f"{mode}_bytecode_removed"] = purge_bytecode(site)
                run([str(python), "-I", "-m", "pip", "uninstall", "-y", "ai-security-pipeline"])
                assert all(
                    hashlib.sha256((site / name).read_bytes()).hexdigest() == digest
                    for name, digest in c_hashes.items()
                )
                payload["mode"] = "uninstalled"
                report["probes"].append(
                    json.loads(
                        run(
                            [str(python), "-I", "-B", "-S", "-c", PROBE, json.dumps(payload)],
                            cwd=Path(outside),
                        )
                    )
                )
    report["passed"] = True
    (workspace / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    report = check_release(args.workspace)
    print(json.dumps({"passed": report["passed"], "probes": len(report["probes"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
