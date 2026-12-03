"""Bounded offline FIRST CSV parser; results stay A-side until C extension is agreed."""

from __future__ import annotations

import csv
import gzip
import io
import re
from datetime import date, datetime

from pydantic import AwareDatetime, Field, field_validator, model_validator

from pipeline.contracts import FactModel

MAX_EPSS_BYTES = 64_000_000
# Single source for the parser identity stamped onto EPSS evidence; persistence and
# quality re-checks both compare against this exact value.
PARSER_VERSION = "epss-csv-v1"


class EpssFact(FactModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    score: float = Field(ge=0, le=1)
    percentile: float = Field(ge=0, le=1)
    score_date: date
    score_timestamp: AwareDatetime | None = None
    model_version: str = Field(min_length=1, max_length=64)

    @field_validator("score", "percentile", mode="before")
    @classmethod
    def probabilities_not_booleans(cls, value: object) -> object:
        if isinstance(value, bool):
            raise TypeError("boolean is not an EPSS probability or percentile")
        return value

    @field_validator("model_version")
    @classmethod
    def model_not_blank_or_control(cls, value: str) -> str:
        if (
            not value.strip()
            or value != value.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("EPSS model must be nonblank without edge whitespace or controls")
        return value

    @model_validator(mode="after")
    def consistent_score_date(self) -> EpssFact:
        # Preserve the date in the supplied offset; never fabricate UTC or
        # replace score_date with evidence capture time.
        if self.score_timestamp is not None and self.score_timestamp.date() != self.score_date:
            raise ValueError("EPSS score date and timestamp disagree")
        return self


def parse_epss(content: bytes, *, include_ids: frozenset[str] | None = None) -> tuple[EpssFact, ...]:
    """Validate the full snapshot, retaining only configured local CVE scores.

    No scope is useful for small fixtures/offline samples, not unrestricted bulk
    materialization. Missing scoped CVEs remain absent, never get zero scores.
    """
    if include_ids is not None and any(
        re.fullmatch(r"CVE-\d{4}-\d{4,}", value) is None for value in include_ids
    ):
        raise ValueError("invalid local EPSS CVE scope")
    if not content or len(content) > MAX_EPSS_BYTES:
        raise ValueError("empty or oversized EPSS response")
    if content.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as archive:
            content = archive.read(MAX_EPSS_BYTES + 1)
    if len(content) > MAX_EPSS_BYTES:
        raise ValueError("inflated EPSS data exceeds budget")
    stream = io.StringIO(content.decode("utf-8-sig"))
    header = stream.readline().strip()
    match = re.fullmatch(r"#model_version:([^,]+),score_date:([^,]+)", header)
    if match is None:
        raise ValueError("EPSS date/model header missing or unsupported")
    model, day = match.groups()
    timestamp = datetime.fromisoformat(day) if "T" in day else None
    if timestamp is not None and timestamp.tzinfo is None:
        raise ValueError("EPSS score timestamp must have a timezone")
    score_date = timestamp.date() if timestamp else date.fromisoformat(day)
    reader = csv.DictReader(stream)
    if reader.fieldnames != ["cve", "epss", "percentile"]:
        raise ValueError("unexpected EPSS columns")
    facts: list[EpssFact] = []
    seen: set[str] = set()
    for row in reader:
        if set(row) != {"cve", "epss", "percentile"} or None in row.values():
            raise ValueError("malformed EPSS row")
        fact = EpssFact(
            cve_id=row["cve"],
            score=float(row["epss"]),
            percentile=float(row["percentile"]),
            score_date=score_date,
            score_timestamp=timestamp,
            model_version=model,
        )
        if fact.cve_id in seen:
            raise ValueError("duplicate EPSS CVE")
        seen.add(fact.cve_id)
        if include_ids is None or fact.cve_id in include_ids:
            facts.append(fact)
            if len(facts) > 10000:
                raise ValueError("EPSS retained-result budget exceeded; use local CVE scope")
    if not seen:
        raise ValueError("empty EPSS snapshot cannot imply zero probability")
    return tuple(facts)
