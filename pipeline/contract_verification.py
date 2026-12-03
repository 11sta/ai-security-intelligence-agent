"""Pinned C source fingerprints (LF-normalized), not copied/reinvented ORM or credentials."""

from __future__ import annotations

import hashlib
from pathlib import Path

# 原始基线：shared/models.py 加入 nullable kev_checked_at 之前的状态。
# models.py 由 kev 基线去除 kev_checked_at 与三态注释两行得到（LF）。
C_COMMIT = "d4a6d1313534b1ac32e1a6e5340d5e9c0a0b0ed1"
C_SHARED_HASHES = {
    "__init__.py": "6258c167ae69936d75bdd5e742dd088ba55bf4e89719bb07008d946d3a534112",
    "db.py": "363891d209eec70d9aaa3e69bdd590c7b6fb2d72ddf3709b7fb6673a406b15ba",
    "models.py": "48a8799a49075bf4f553d71f70b78b1303974b305bc208df29b4bdf2723719c1",
    "enums.py": "536856b6e0d286ed951d536d6795759e92e1ba86d35a5ec7c0930222caba16a7",
}

# kev 基线：d09f9cb（shared/models.py 首次加入完整项目，含 nullable kev_checked_at）。
# 与当前 HEAD 6d4bbfd 的 models.py 字节一致。
CURRENT_C_COMMIT = "d09f9cb4dbe1bc7840a5934c49a43ed1912f8a82"
CURRENT_C_SHARED_HASHES = {
    **C_SHARED_HASHES,
    "models.py": "42f9c018f378ca7b3b3b660e805b5dc7b13169388882124e465c76c3575e7440",
}

# EPSS 消费契约：CveRecord 新增 5 个可空、无默认列
# （epss_score/epss_percentile/epss_score_date/epss_model_version/epss_checked_at）。
# 仅新增列，不改四表 writer 既有列与权限。
EPSS_C_COMMIT = "63fd1635a2d060596b9322a8ec0fc41b74b72ac0"
EPSS_C_SHARED_HASHES = {
    **C_SHARED_HASHES,
    "models.py": "d14018b71a0bf96e0b7ea78361aeb55feb35245742ced7fbfdef587f9fbffa57",
}

# Reviewed merged snapshot: only the models.py module docstring corrects the
# table count from 13 to 14; every subsequent byte is identical to EPSS_C_COMMIT.
# Keep the entire snapshot pinned. This authorizes no schema or data migration.
EPSS_DOC_C_COMMIT = "4329aa2843198d74a2ba4c234799d446a13b0dc1"
EPSS_DOC_C_SHARED_HASHES = {
    **C_SHARED_HASHES,
    "models.py": "2a4041e45ea2cb925d7ab30f791776b7db7849b31908f15cc827f94da95b91fd",
}


def verify_shared(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("C contract source must not be a symlink")
    actual = {}
    for filename in C_SHARED_HASHES:
        file = path / filename
        if file.is_symlink():
            raise ValueError("C contract source must not be a symlink")
        with file.open("rb") as stream:
            content = stream.read(65537)
        if len(content) > 65536:
            raise ValueError("C contract source differs from the reviewed commit")
        actual[filename] = hashlib.sha256(content).hexdigest()
    # Compare complete snapshots, never independent per-file allowlists. No
    # environment variable, Git HEAD, or upstream document can approve a version.
    accepted = (C_SHARED_HASHES, CURRENT_C_SHARED_HASHES, EPSS_C_SHARED_HASHES, EPSS_DOC_C_SHARED_HASHES)
    if actual not in accepted:
        raise ValueError("C contract source differs from the reviewed commit")
