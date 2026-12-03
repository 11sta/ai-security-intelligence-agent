"""Release script must import without the repository tests package on sys.path."""

import os
import subprocess
import sys
from pathlib import Path


def test_pg_checker_has_no_runtime_dependency_on_tests(tmp_path):
    script = Path(__file__).resolve().parents[2] / "scripts" / "check_concurrency_pg.py"
    env = os.environ.copy()
    env.update(
        DATABASE_URL="sqlite://",
        REDIS_URL="redis://localhost:6379/0",
        ENVIRONMENT="test",
        ALLOW_ANONYMOUS_API="false",
        SERVICE_API_KEY="import-test-only",
    )
    # Import only, never invoke main, create a database or contact a broker.
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util, sys; "
                "spec = importlib.util.spec_from_file_location('pg_check', sys.argv[1]); "
                "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); "
                "assert not any(n == 'tests' or n.startswith('tests.') for n in sys.modules)"
            ),
            str(script),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
