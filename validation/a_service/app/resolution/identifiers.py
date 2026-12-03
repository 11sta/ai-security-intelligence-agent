"""Resolve entities only from explicit, trusted identifier relationships.

Text similarity, matching products, CWE values, and titles are intentionally not
accepted here. Those signals may build a review candidate, but must never merge
two vulnerability rows automatically.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.models import Identifier, Vulnerability

_UPPERCASE_TYPES = frozenset({"CVE", "GHSA"})
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_GHSA = re.compile(r"^GHSA-[23456789CFGHJMPQRVWX]{4}(?:-[23456789CFGHJMPQRVWX]{4}){2}$")


class EntityResolutionConflict(ValueError):
    """Trusted identifiers unexpectedly point at different entities."""


@dataclass(frozen=True)
class TrustedIdentifier:
    identifier_type: str
    identifier_value: str
    relation_type: str = "alias"
    confidence: float = 1.0

    def normalized(self) -> TrustedIdentifier:
        kind = self.identifier_type.strip().upper()
        value = self.identifier_value.strip()
        if kind in _UPPERCASE_TYPES:
            value = value.upper()
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("identifier confidence must be between 0 and 1")
        if kind == "CVE" and not _CVE.fullmatch(value):
            raise ValueError(f"invalid CVE identifier: {value!r}")
        if kind == "GHSA" and not _GHSA.fullmatch(value):
            raise ValueError(f"invalid GHSA identifier: {value!r}")
        if not kind or not value:
            raise ValueError("identifier type and value must be non-empty")
        return TrustedIdentifier(kind, value, self.relation_type, self.confidence)


def resolve_vulnerability(
    session: Session,
    identifiers: list[TrustedIdentifier],
) -> Vulnerability | None:
    """Resolve exact identifiers, returning None when no trusted link exists.

    More than one matched entity is treated as a data conflict for review. It is
    never repaired by merging rows automatically.
    """
    normalized = _normalize_unique(identifiers)
    if not normalized:
        return None
    pairs = [(item.identifier_type, item.identifier_value) for item in normalized]
    matches = list(
        session.scalars(
            select(Identifier).where(
                tuple_(Identifier.identifier_type, Identifier.identifier_value).in_(pairs)
            )
        )
    )
    entity_ids = {match.vulnerability_id for match in matches}
    if len(entity_ids) > 1:
        raise EntityResolutionConflict(
            "trusted identifiers resolve to multiple vulnerability entities"
        )
    if not entity_ids:
        return None
    return session.get(Vulnerability, next(iter(entity_ids)))


def link_trusted_identifiers(
    session: Session,
    vulnerability: Vulnerability,
    identifiers: list[TrustedIdentifier],
    *,
    source_record_id: uuid.UUID,
) -> list[Identifier]:
    """Attach missing explicit aliases after checking for cross-entity conflicts."""
    normalized = _normalize_unique(identifiers)
    resolved = resolve_vulnerability(session, normalized)
    if resolved is not None and resolved.id != vulnerability.id:
        raise EntityResolutionConflict(
            "identifier is already linked to a different vulnerability entity"
        )

    linked: list[Identifier] = []
    for item in normalized:
        existing = session.scalar(
            select(Identifier).where(
                Identifier.identifier_type == item.identifier_type,
                Identifier.identifier_value == item.identifier_value,
            )
        )
        if existing is not None:
            linked.append(existing)
            continue
        row = Identifier(
            vulnerability_id=vulnerability.id,
            identifier_type=item.identifier_type,
            identifier_value=item.identifier_value,
            relation_type=item.relation_type,
            source_record_id=source_record_id,
            confidence=item.confidence,
        )
        session.add(row)
        session.flush()
        linked.append(row)
    return linked


def _normalize_unique(identifiers: list[TrustedIdentifier]) -> list[TrustedIdentifier]:
    unique: dict[tuple[str, str], TrustedIdentifier] = {}
    for identifier in identifiers:
        normalized = identifier.normalized()
        unique[(normalized.identifier_type, normalized.identifier_value)] = normalized
    return list(unique.values())
