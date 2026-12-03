"""Synthetic read-path regression; no SQL engine, model or network is used."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.api import intel
from app.repo import cves
from app.schemas import CveOut
from app.tools.enrich_tools import _render_context, _render_values
from app.tools.search_tools import cve_lookup

IDENTITY = "CVE-2026-99999"
STAMP = datetime(2026, 1, 1, tzinfo=UTC)


def row(**changes):
    values = dict(
        cve_id=IDENTITY,
        title="Synthetic record",
        description="Synthetic source facts",
        published_at=STAMP,
        cvss_score=Decimal("9.8"),
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_version="3.1",
        cwe_ids=["CWE-79"],
        cpe_matches=["cpe:2.3:a:example:product:*:*:*:*:*:*:*:*"],
        affected_versions=['product: {"version":"1.0.0","status":"affected"}'],
        enrichment_steps={"cvss": True, "cwe": True, "cpe": False},
        severity="critical",
        vendors=["example"],
        products=["product"],
        exploit_maturity="unknown",
        kev_listed=False,
        kev_checked_at=STAMP,
        epss_score=None,
        epss_percentile=None,
        epss_score_date=None,
        epss_model_version=None,
        epss_checked_at=None,
        ai_security_category="unknown",
        poc_count=0,
        paper_count=0,
        doc_count=0,
        fixed_versions=["product: 1.1.0"],
        patch_available=None,
    )
    return SimpleNamespace(**(values | changes))


class Result:
    def __init__(self, value):
        self.value = value

    def scalars(self):
        return self

    def all(self):
        return self.value

    def scalar(self):
        return self.value

    def scalar_one_or_none(self):
        return self.value


@pytest.mark.parametrize("route", ["single", "list", "detail", "tool"])
async def test_actual_repository_and_consumer_paths_preserve_existing_fields(monkeypatch, route):
    stored = row()
    values = [Result([stored]), Result(1)] if route == "list" else [Result(stored)]
    if route in {"detail", "tool"}:
        # Detail reads CVE, POC, paper, asset, attack-chain, and source rows.
        values.extend(Result([]) for _ in range(5))
    session = SimpleNamespace(execute=AsyncMock(side_effect=values))

    @asynccontextmanager
    async def memory_session():
        yield session

    monkeypatch.setattr(cves, "session_scope", memory_session)
    if route == "single":
        output = (await intel.get_cve_one(IDENTITY)).model_dump(mode="json")
    elif route == "list":
        page = await intel.get_cves(
            page=1,
            page_size=20,
            severity=None,
            ai_security_only=False,
            kev_only=False,
            has_poc=False,
            q=None,
        )
        output = page["items"][0]
    elif route == "detail":
        output = (await intel.get_cve_full(IDENTITY))["cve"]
    else:
        output = (await cve_lookup(IDENTITY))["cve"]
    for field in ("cvss_version", "cwe_ids", "cpe_matches", "affected_versions", "enrichment_steps"):
        assert output[field] == getattr(stored, field)
    context = _render_context({"cve": output}, [])
    assert "版本: 3.1" in context
    assert "CWE-79" in context and stored.cpe_matches[0] in context
    assert stored.affected_versions[0] in context
    assert "未列入该历史目录" in context


def test_legacy_payload_defaults_and_orm_nulls_remain_readable():
    legacy = CveOut(cve_id=IDENTITY, cvss_score=0.0)
    assert legacy.cvss_score == 0.0 and legacy.cvss_version is None
    assert legacy.cwe_ids == legacy.cpe_matches == legacy.affected_versions == []
    assert legacy.enrichment_steps == {}
    other = CveOut(cve_id=IDENTITY)
    legacy.cwe_ids.append("CWE-79")
    assert other.cwe_ids == []
    projected = cves._cve_out(
        row(
            cvss_version=None,
            cvss_score=Decimal("0.0"),
            cwe_ids=None,
            cpe_matches=None,
            affected_versions=None,
            enrichment_steps=None,
        )
    )
    assert projected.cvss_score == 0.0
    assert projected.cwe_ids == projected.cpe_matches == projected.affected_versions == []
    assert projected.enrichment_steps == {}


def test_projection_does_not_alias_mutable_orm_fields():
    stored = row()
    projected = cves._cve_out(stored)
    projected.cwe_ids.append("CWE-89")
    projected.enrichment_steps["cvss"] = False
    assert stored.cwe_ids == ["CWE-79"]
    assert stored.enrichment_steps["cvss"] is True


@pytest.mark.parametrize("listed", [False, True])
@pytest.mark.parametrize("stamp", [None, STAMP, STAMP.isoformat()])
def test_kev_unknown_and_historical_membership_are_distinct(listed, stamp):
    detail = {"cve": {"cve_id": IDENTITY, "kev_listed": listed, "kev_checked_at": stamp}}
    text = _render_context(detail, [])
    if stamp is None:
        assert "KEV: 未查验" in text
        assert "已列入该历史目录" not in text and "未列入该历史目录" not in text
    else:
        assert ("已列入该历史目录" if listed else "未列入该历史目录") in text
        assert STAMP.isoformat() in text
        assert "非成员不代表未被利用" in text
    assert detail["cve"]["kev_checked_at"] == stamp


def test_context_handles_old_response_and_bounds_declaration_display():
    assert "KEV: 未查验" in _render_context({"cve": {"cve_id": IDENTITY}}, [])
    assert _render_values(None) == _render_values([]) == "未知"
    assert "仅展示10/11条" in _render_values(["synthetic"] * 11)
    assert "条目截断" in _render_values(["x" * 513])
    assert len(_render_values(["x" * 10000] * 1000)) < 6000


@pytest.mark.parametrize(
    "score,percentile,checked_at,date_val,model",
    [
        (None, None, None, None, None),
        (Decimal("0.25000"), Decimal("0.80000"), STAMP, STAMP.date(), "v2026.02.01"),
    ],
)
def test_epss_null_and_verified_are_distinct(score, percentile, checked_at, date_val, model):
    detail = {
        "cve": {
            "cve_id": IDENTITY,
            "epss_score": score,
            "epss_percentile": percentile,
            "epss_checked_at": checked_at,
            "epss_score_date": date_val,
            "epss_model_version": model,
        }
    }
    text = _render_context(detail, [])
    if checked_at is None:
        assert "EPSS: 未查验" in text
        assert "不代表概率 0" in text
    else:
        assert "EPSS: 0.25000" in text or "EPSS: 0.25" in text
        assert "百分位" in text
        assert STAMP.isoformat() in text


def test_epss_checked_but_absent_from_snapshot_is_not_zero():
    detail = {
        "cve": {
            "cve_id": IDENTITY,
            "epss_score": None,
            "epss_percentile": None,
            "epss_checked_at": STAMP,
            "epss_score_date": STAMP.date(),
            "epss_model_version": "v2026.02.01",
        }
    }
    text = _render_context(detail, [])
    assert "无此 CVE 分数" in text


def test_epss_numeric_decimal_to_float_projection():
    projected = cves._cve_out(
        row(
            epss_score=Decimal("0.25000"),
            epss_percentile=Decimal("0.80000"),
            epss_score_date=STAMP.date(),
            epss_model_version="v2026.02.01",
            epss_checked_at=STAMP,
        )
    )
    assert projected.epss_score == 0.25
    assert projected.epss_percentile == 0.8
    assert projected.epss_score_date == STAMP.date()
    assert projected.epss_model_version == "v2026.02.01"
    assert projected.epss_checked_at == STAMP
