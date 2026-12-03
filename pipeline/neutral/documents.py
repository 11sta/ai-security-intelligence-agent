"""Document facts, independent of CVE identities and downstream vector indexes."""

from typing import Any, Literal

from pydantic import AwareDatetime, Field, HttpUrl, model_validator

from pipeline.neutral.intel import ContractModel

DocumentType = Literal[
    "cve", "advisory", "community", "blog", "paper", "standard", "regulation", "poc", "other"
]


class ParsedDocument(ContractModel):
    native_id: str = Field(min_length=1, max_length=255)
    document_type: DocumentType
    title: str = Field(min_length=1, max_length=1000)
    summary: str | None = Field(default=None, max_length=200_000)
    body_text: str = Field(min_length=1, max_length=200_000)
    body_kind: Literal["abstract", "full_text"]
    canonical_url: HttpUrl
    language: str = Field(default="en", min_length=1, max_length=20)
    published_at: AwareDatetime
    modified_at: AwareDatetime
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def valid_dates(self) -> "ParsedDocument":
        if self.modified_at < self.published_at:
            raise ValueError("document modification precedes publication")
        return self


class ObservedDocument(ContractModel):
    """Registered text observations; unknown dates stay unknown, not fabricated.

    Separate from the unchanged legacy ParsedDocument date/body contract.
    Versions order local observations, not publisher versions when undated.
    """

    native_id: str = Field(min_length=1, max_length=255)
    document_type: Literal["community", "blog", "regulation", "standard", "advisory"]
    title: str = Field(min_length=1, max_length=1000)
    summary: str | None = Field(default=None, max_length=200_000)
    body_text: str = Field(min_length=1, max_length=200_000)
    body_kind: Literal["excerpt", "full_text"]
    canonical_url: HttpUrl
    language: str = Field(default="und", min_length=1, max_length=20)
    published_at: AwareDatetime | None = None
    modified_at: AwareDatetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def valid_dates(self) -> "ObservedDocument":
        if (
            self.published_at is not None
            and self.modified_at is not None
            and self.modified_at < self.published_at
        ):
            raise ValueError("document modification precedes publication")
        return self
