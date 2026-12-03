"""Deprecated unsafe business-stack fixture writer; use the isolated pytest E2E.

Kept as a non-mutating compatibility entry point so old commands fail clearly,
instead of silently writing synthetic data or polling jobs in the business stack.
"""

import sys


def main() -> int:
    print(
        "Deprecated: no containers or database were changed. Set RUN_CONTAINER_E2E=1 "
        "and run .venv311/Scripts/python.exe -m pytest -m e2e -q "
        "--basetemp=data/test-tmp/<unique-run> after building the current image.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
