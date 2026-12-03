"""Fresh-process import tripwires; parent pytest already imported legacy A."""

import json
import subprocess
import sys


def test_pipeline_state_import_needs_neither_app_nor_c_and_performs_no_io_setup(tmp_path):
    code = """
import importlib.abc
import json
import socket
import sys
import sqlalchemy
import sqlalchemy.ext.asyncio

def forbidden(*args, **kwargs):
    raise AssertionError("import attempted an engine, schema or connection")

class NoApplication(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"app", "shared"}:
            raise AssertionError("pipeline state depends on app/shared")
        return None

sys.meta_path.insert(0, NoApplication())
socket.create_connection = forbidden
socket.socket.connect = forbidden
sqlalchemy.create_engine = forbidden
sqlalchemy.ext.asyncio.create_async_engine = forbidden
sqlalchemy.MetaData.create_all = forbidden
sqlalchemy.MetaData.drop_all = forbidden

from pipeline.persistence.runner import IngestionRunner
from pipeline.persistence.models import Base
from pipeline.persistence.checkpoint import commit_processing
from pipeline.sources.errors import DataCollectorError

assert IngestionRunner.__module__ == "pipeline.persistence.runner"
assert commit_processing.__module__ == "pipeline.persistence.checkpoint"
assert DataCollectorError.__module__ == "pipeline.sources.errors"
assert not any(name.split(".")[0] in {"app", "shared"} for name in sys.modules)
print(json.dumps({"a_tables": len(Base.metadata.tables), "engine_created": False}))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code],
        cwd=tmp_path,
        capture_output=True,
        # Keep stderr bytes intact: a platform-encoded traceback must not be
        # lost to a reader-thread decoding error. JSON stdout accepts bytes.
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"a_tables": 14, "engine_created": False}
