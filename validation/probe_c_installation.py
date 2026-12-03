"""Installed-byte probe, executed outside source with isolated Python paths."""

import hashlib
import importlib
import importlib.metadata
import json
import sys
from pathlib import Path

manifest = json.loads(Path("/opt/acceptance/source-manifest.json").read_text())
distribution = importlib.metadata.distribution("ai-sec-intel")
installed = {
    str(path): path
    for path in distribution.files or []
    if str(path).endswith(".py") and str(path).split("/")[0] in {"app", "shared", "pipeline", "web"}
}
expected = {path for path in manifest if path.endswith(".py")}
assert set(installed) == expected
for relative in expected:
    assert (
        hashlib.sha256(Path(distribution.locate_file(installed[relative])).read_bytes()).hexdigest()
        == manifest[relative]
    )
for name in ("app.rag.indexer", "pipeline.index_recovery", "shared.models"):
    module = importlib.import_module(name)
    assert (
        Path(module.__file__).resolve()
        == Path(distribution.locate_file(name.replace(".", "/") + ".py")).resolve()
    )

assert not any(Path("/srv", name).exists() for name in ("app", "shared", "pipeline", "web", "data"))
print(json.dumps({"installed_python_files": len(expected), "python": sys.version, "source_free": True}))
