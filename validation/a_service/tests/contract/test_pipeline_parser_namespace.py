"""The migration preserves module/object identity, including private patch targets."""

import importlib

import pytest


@pytest.mark.parametrize(
    "legacy,current",
    [
        ("app.contracts.intel", "pipeline.neutral.intel"),
        ("app.contracts.documents", "pipeline.neutral.documents"),
        ("app.contracts.events", "pipeline.neutral.events"),
        ("app.parsers.cve5", "pipeline.parsers.cve5"),
        ("app.parsers.nvd", "pipeline.parsers.nvd"),
        ("app.parsers.kev", "pipeline.parsers.kev"),
        ("app.parsers.arxiv", "pipeline.parsers.arxiv"),
    ],
)
def test_legacy_parser_module_is_the_same_implementation(legacy, current):
    before = importlib.import_module(legacy)
    after = importlib.import_module(current)
    assert before is after
    assert before.__name__ == current
    for name, value in vars(after).items():
        assert getattr(before, name) is value


def test_private_patch_target_and_package_exports_remain_compatible(monkeypatch):
    import app.contracts as legacy_contracts
    import app.parsers as legacy_parsers
    import app.parsers.cve5 as legacy
    from pipeline.neutral.intel import ParsedIntelItem
    from pipeline.parsers import cve5

    assert legacy_contracts.ParsedIntelItem is ParsedIntelItem
    assert legacy_parsers.CVE5Parser is cve5.CVE5Parser
    marker = object()
    monkeypatch.setattr(legacy, "_HTTP_URL", marker)
    assert cve5._HTTP_URL is marker


def test_a_neutral_models_do_not_replace_c_projection_models():
    from pipeline.contracts import DocumentFact, FactModel
    from pipeline.enrich.cve import CveFact
    from pipeline.neutral.documents import ParsedDocument
    from pipeline.neutral.intel import ContractModel, ParsedIntelItem

    assert ParsedDocument is not DocumentFact
    assert ParsedIntelItem is not CveFact
    assert ContractModel is not FactModel
