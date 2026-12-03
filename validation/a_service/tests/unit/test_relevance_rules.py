from pathlib import Path
from uuid import uuid4

from app.contracts.intel import AffectedProduct, ParsedIntelItem, Reference
from app.relevance.registry import load_product_registry
from app.relevance.rules import assess_relevance

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = load_product_registry(ROOT / "configs" / "ai_products.yaml")


def _item(**kwargs) -> ParsedIntelItem:
    values = {
        "identifiers": ({"identifier_type": "CVE", "identifier_value": "CVE-2026-9999"},),
        "title": "A vulnerability",
        "source_record_id": uuid4(),
    }
    values.update(kwargs)
    return ParsedIntelItem.model_validate(values)


def test_exact_package_identity_confirms_ai_core() -> None:
    decision = assess_relevance(
        _item(
            products=(
                AffectedProduct(
                    ecosystem="PyPI",
                    package_name="vllm",
                    purl="pkg:pypi/vllm",
                ),
            )
        ),
        REGISTRY,
    )

    assert decision.scope_status == "include"
    assert decision.primary_label == "AI-core"
    assert decision.matched_product_ids == ("vllm",)
    assert decision.review_status == "auto_confirmed"


def test_alias_only_creates_review_candidate_not_confirmed_fact() -> None:
    decision = assess_relevance(
        _item(title="Potential issue discussed near LangChain integrations"),
        REGISTRY,
    )

    assert decision.scope_status == "review"
    assert decision.primary_label == "unknown"
    assert decision.candidate_label == "AI-Apply"
    assert decision.review_status == "needs_review"


def test_no_registry_match_is_review_never_automatic_exclusion() -> None:
    decision = assess_relevance(_item(title="Generic database vulnerability"), REGISTRY)

    assert decision.scope_status == "review"
    assert decision.primary_label == "unknown"
    assert decision.matched_product_ids == ()


def test_mechanism_tag_is_independent_from_scope_decision() -> None:
    decision = assess_relevance(
        _item(title="Prompt injection discussed in an unknown product"),
        REGISTRY,
    )

    assert decision.scope_status == "review"
    assert "prompt_injection" in decision.mechanism_tags


def test_official_repository_reference_is_confirmed_identity() -> None:
    decision = assess_relevance(
        _item(
            references=(
                Reference(url="https://github.com/ollama/ollama/security/advisories/GHSA-test"),
            )
        ),
        REGISTRY,
    )

    assert decision.scope_status == "include"
    assert decision.matched_product_ids == ("ollama",)


def test_repository_prefix_collision_does_not_confirm_identity() -> None:
    decision = assess_relevance(
        _item(references=(Reference(url="https://github.com/ollama/ollama-unrelated"),)),
        REGISTRY,
    )
    assert decision.scope_status == "review"
