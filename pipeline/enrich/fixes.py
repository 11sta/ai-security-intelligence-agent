"""Conservative source-declared fixes, with literal description evidence."""

from __future__ import annotations

import re

from pydantic import Field

from pipeline.contracts import FactModel

RULE = "cna-fixed-statement-v1"
LEGACY_CNA_PROJECTION_PARSER = "pipeline-cna-fixed-v1"
CNA_PROJECTION_PARSER = "pipeline-cna-patch-v2"
_DECLARATION = re.compile(
    r"\bThis (?:issue|vulnerability)(?P<scope> applies only to [^.!?\n]{1,200}? and)? "
    r"(?:is|was|has been) fixed in (?:version )?"
    r"(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*)\.(?=\s|$)",
    re.IGNORECASE,
)
_AMBIGUOUS = re.compile(
    r"\b(?:not|never|may|might|could|would|will|possibly|example|suppose)\b", re.IGNORECASE
)


class FixedVersionClaim(FactModel):
    rule: str = Field(default=RULE, pattern=r"^cna-fixed-statement-v1$")
    product: str = Field(min_length=1, max_length=255)
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*$", max_length=128)
    statement: str = Field(min_length=1, max_length=500)
    start: int = Field(ge=0)
    end: int = Field(gt=0)


def extract_fixed_claims(description: str, *, product: str) -> tuple[FixedVersionClaim, ...]:
    """One explicit positive declaration only; scope remains in the literal sentence.

    This is a source assertion, not release-existence verification. No inference
    from unaffected entries, range bounds, engine defaults or mitigation advice.
    """
    if len(description) > 200_000 or not product or len(product) > 255:
        raise ValueError("bounded description and product required")
    matches = list(_DECLARATION.finditer(description))
    if len(matches) != 1:
        return ()
    match = matches[0]
    prefix = description[max(0, match.start() - 100) : match.start()].rsplit(". ", 1)[-1]
    if (
        _AMBIGUOUS.search(match.group("scope") or "")
        or _AMBIGUOUS.search(prefix)
        or '"' in prefix
        or "'" in prefix
    ):
        return ()
    return (
        FixedVersionClaim(
            product=product,
            version=match.group("version"),
            statement=match.group(),
            start=match.start(),
            end=match.end(),
        ),
    )
