"""Conservative cross-source vulnerability identity resolution."""

from app.resolution.identifiers import (
    EntityResolutionConflict,
    TrustedIdentifier,
    link_trusted_identifiers,
    resolve_vulnerability,
)

__all__ = [
    "EntityResolutionConflict",
    "TrustedIdentifier",
    "link_trusted_identifiers",
    "resolve_vulnerability",
]
