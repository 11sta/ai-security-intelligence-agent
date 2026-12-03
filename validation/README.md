# A compatibility and acceptance fixtures

The integrated repository root is the sole production source. Its `app`, `shared`,
`web` and `pipeline` are not replaced by these fixtures.

`a_service` preserves the original A API/Celery compatibility facades, all original
tests, eleven migrations and acceptance tools. Run it in a separate process and
working directory: its historical `app`, `scripts` and `tests` names must never be
added to a production C process. It contains **no second pipeline**; tests and wheel
builders use the integrated root's pipeline through `validation_paths.py`.

`c_baseline` is a code-only, immutable historical release fixture, not a second
application or deployment. Its 53 source files come from reviewed commit
`d4a6d1313534b1ac32e1a6e5340d5e9c0a0b0ed1`. The sealed manifest covers every file;
the original four shared-file fingerprints are retained. No credentials, database
data or upstream intelligence are included. This replaces an external temporary
Git checkout while preserving installed-file ownership/compatibility validation.

Original candidate-review CSVs remain local-only and Git-ignored, not ground truth
or distributable source. The dataset-integrity test requires the unchanged local
input; a clean checkout without that input must report it unavailable, not invent
labels or silently skip it. Evidence, review results and failed runs are retained
outside production packages and never indexed.

Consolidation acceptance is complete (MERGE-01, 2026-10-15). The current-image
opt-in run passed all 1242 A checks, including all seven container tests; the
root C suite passed 710 checks. After recoverable old-A retirement, the complete
default run passed again (1235 A passes plus seven expected container skips,
710 root passes), including five outside-source installation probes. Full static
gates and source/installed-file/image identity checks passed independently.

Old source is recoverably archived at ../maintenance-archive/old-a-20261015-01
relative to this repository root; its 606-file manifest and original entry backups
remain local, not a second executable project. The 203 original/target mappings
remain in source-map.json. Runtime environments, human inputs, data and failed
acceptance evidence were not removed. The previous four-table assertion did not
recur in the full run; its root cause is not claimed fixed and its stack remains.
See docs/ROADMAP.md for exact commands, JUnit, image IDs and unpublished changes.
These checks do not certify C production deployment, real QA or live monitoring.
