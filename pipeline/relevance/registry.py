"""Validated AI product registry for deterministic relevance rules."""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator

PrimaryLabel = Literal["AI-core", "AI-Apply", "AI-supply"]


class PackageIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ecosystem: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=255)
    purl: str = Field(pattern=r"^pkg:")


class AIProductDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(min_length=1, max_length=255)
    primary_label: PrimaryLabel
    aliases: tuple[str, ...] = Field(min_length=1)
    repositories: tuple[HttpUrl, ...] = ()
    advisory_domains: tuple[str, ...] = ()
    packages: tuple[PackageIdentity, ...] = ()
    cpe_prefixes: tuple[str, ...] = ()
    mapping_evidence: str = Field(min_length=1)

    @model_validator(mode="after")
    def normalize_constraints(self) -> AIProductDefinition:
        aliases = [alias.casefold().strip() for alias in self.aliases]
        if len(aliases) != len(set(aliases)):
            raise ValueError(f"duplicate aliases in product {self.id}")
        for domain in self.advisory_domains:
            if not domain or "/" in domain or ":" in domain:
                raise ValueError(f"advisory domain must be a bare host: {domain!r}")
        return self

    @property
    def normalized_aliases(self) -> frozenset[str]:
        return frozenset({self.name.casefold(), *(alias.casefold() for alias in self.aliases)})

    @property
    def repository_keys(self) -> frozenset[tuple[str, str]]:
        keys: set[tuple[str, str]] = set()
        for repository in self.repositories:
            parts = urlsplit(str(repository))
            keys.add(((parts.hostname or "").casefold(), parts.path.rstrip("/").casefold()))
        return frozenset(keys)


class AIProductRegistry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    rule_version: str = Field(min_length=1, max_length=50)
    products: tuple[AIProductDefinition, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def reject_ambiguous_identities(self) -> AIProductRegistry:
        ids = [product.id for product in self.products]
        if len(ids) != len(set(ids)):
            raise ValueError("AI product ids must be unique")

        identities: dict[tuple[str, str], str] = {}
        purls: dict[str, str] = {}
        repos: dict[tuple[str, str], str] = {}
        for product in self.products:
            for package in product.packages:
                key = (package.ecosystem.casefold(), package.name.casefold())
                _claim(identities, key, product.id, "package")
                _claim(purls, package.purl.casefold(), product.id, "purl")
            for key in product.repository_keys:
                _claim(repos, key, product.id, "repository")
        return self


def _claim(index: dict, key: object, product_id: str, identity_type: str) -> None:
    owner = index.get(key)
    if owner is not None and owner != product_id:
        raise ValueError(f"ambiguous {identity_type} identity {key!r}: {owner}, {product_id}")
    index[key] = product_id


def load_product_registry(path: str | Path = "configs/ai_products.yaml") -> AIProductRegistry:
    with Path(path).open(encoding="utf-8") as config_file:
        return AIProductRegistry.model_validate(yaml.safe_load(config_file))


__all__ = [
    "AIProductDefinition",
    "AIProductRegistry",
    "PackageIdentity",
    "PrimaryLabel",
    "load_product_registry",
]
