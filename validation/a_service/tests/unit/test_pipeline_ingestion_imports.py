"""MIG-3 definitions import without legacy app/C packages or runtime setup."""

import json
import subprocess
import sys


def test_migrated_ingestion_closure_imports_without_app_shared_or_io(tmp_path) -> None:
    code = """
import importlib.abc
import inspect
import json
import socket
import subprocess
import sys
import sqlalchemy
import sqlalchemy.ext.asyncio

def forbidden(*args, **kwargs):
    raise AssertionError('MIG-3 import attempted IO, engine, connection, DDL or process startup')

class NoLegacyApplication(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'app', 'shared'}:
            raise AssertionError('MIG-3 pipeline closure depends on app/shared')
        return None

sys.meta_path.insert(0, NoLegacyApplication())
socket.create_connection = forbidden
socket.socket.connect = forbidden
subprocess.run = forbidden
subprocess.Popen = forbidden
sqlalchemy.create_engine = forbidden
sqlalchemy.ext.asyncio.create_async_engine = forbidden
sqlalchemy.MetaData.create_all = forbidden
sqlalchemy.MetaData.drop_all = forbidden

from pipeline.persistence.upsert import upsert_cve
from pipeline.persistence.nvd_upsert import upsert_nvd_item
from pipeline.persistence.kev_upsert import upsert_kev_entry
from pipeline.persistence.documents import ArxivSourceParser, upsert_document
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.relevance.registry import load_product_registry
from pipeline.relevance.rules import assess_relevance
from pipeline.relevance.service import RelevanceService
from pipeline.sources.legacy.factory import build_pipeline

targets = [upsert_cve, upsert_nvd_item, upsert_kev_entry, upsert_document,
           RelevanceService.assess_and_persist, CVE5SourceParser.parse_and_upsert,
           NvdSourceParser.parse_and_upsert, KevSourceParser.parse_and_upsert,
           ArxivSourceParser.parse_and_upsert]
assert all('session' in inspect.signature(target).parameters for target in targets)
assert load_product_registry.__module__ == 'pipeline.relevance.registry'
assert assess_relevance.__module__ == 'pipeline.relevance.rules'
assert build_pipeline.__module__ == 'pipeline.sources.legacy.factory'
assert not any(name.split('.')[0] in {'app', 'shared'} for name in sys.modules)
print(json.dumps({'independent': True, 'session_injected': True, 'modules': 18}))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code],
        cwd=tmp_path,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "independent": True,
        "session_injected": True,
        "modules": 18,
    }
