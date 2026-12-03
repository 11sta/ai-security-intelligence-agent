"""Fixed capture-only registrations reused from retained A evidence/configuration.

No key here means enabled/ready/sample-validated; no placeholders count as sources.
PDF text-layer processing is bounded; registrations do not imply runtime acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import urlencode

from pipeline.sources.feed import FeedPolicy
from pipeline.sources.http import Endpoint
from pipeline.sources.policy import CAC_GENAI_URL

CNA_POSTPROCESS_SOURCES = frozenset(
    {"checkpoint_ai_research", "vllm_vendor", "ollama_vendor", "nvidia_psirt"}
)


@dataclass(frozen=True)
class SourceDefinition:
    endpoint: Endpoint
    parser: str
    repository: str = ""
    feed_policy: FeedPolicy | None = None
    allowed_response_links: frozenset[str] = frozenset()

    def accepts_response_link(self, link: str) -> bool:
        """Accept only absent or exactly reviewed informational headers; never follow."""
        return not link or link in self.allowed_response_links


_ARXIV_QUERY = urlencode(
    {
        "search_query": 'ti:"indirect prompt injection" AND cat:cs.CR',
        "start": 0,
        "max_results": 100,
        "sortBy": "lastUpdatedDate",
        "sortOrder": "descending",
    }
)
SOURCES = MappingProxyType(
    {
        "nvidia_psirt": SourceDefinition(
            Endpoint("https://github.com/NVIDIA/product-security.git", frozenset({"github.com"})),
            "nvidia_md",
            repository="https://github.com/NVIDIA/product-security.git",
        ),
        "checkpoint_ai_research": SourceDefinition(
            Endpoint(
                "https://research.checkpoint.com/category/ai-research/feed/",
                frozenset({"research.checkpoint.com"}),
            ),
            "feed",
            feed_policy=FeedPolicy("blog", frozenset({"research.checkpoint.com"}), "/"),
            allowed_response_links=frozenset(
                {'<https://research.checkpoint.com/category/ai-research/>; rel="canonical"'}
            ),
        ),
        # Candidate capture registrations only. RSS content type was observed
        # through web research, not full transport/sample/cadence acceptance.
        "hf_community": SourceDefinition(
            Endpoint(
                "https://discuss.huggingface.co/latest.rss",
                frozenset({"discuss.huggingface.co"}),
            ),
            "feed",
            feed_policy=FeedPolicy("community", frozenset({"discuss.huggingface.co"}), "/t/"),
        ),
        "langchain_forum": SourceDefinition(
            Endpoint(
                "https://forum.langchain.com/latest.rss",
                frozenset({"forum.langchain.com"}),
            ),
            "feed",
            feed_policy=FeedPolicy("community", frozenset({"forum.langchain.com"}), "/t/"),
        ),
        "hf_blog": SourceDefinition(
            Endpoint("https://huggingface.co/blog/feed.xml", frozenset({"huggingface.co"})),
            "feed",
            feed_policy=FeedPolicy("blog", frozenset({"huggingface.co"}), "/blog/"),
        ),
        "arxiv_ai_security": SourceDefinition(
            Endpoint(
                "https://export.arxiv.org/api/query?" + _ARXIV_QUERY,
                frozenset({"export.arxiv.org"}),
            ),
            "arxiv",
        ),
        "ollama_vendor": SourceDefinition(
            Endpoint(
                "https://api.github.com/repos/ollama/ollama/security-advisories?state=published&sort=updated&direction=desc&per_page=100",
                frozenset({"api.github.com"}),
                6_000_000,
            ),
            "advisory",
            "ollama/ollama",
        ),
        "vllm_vendor": SourceDefinition(
            Endpoint(
                "https://api.github.com/repos/vllm-project/vllm/security-advisories?state=published&sort=updated&direction=desc&per_page=100",
                frozenset({"api.github.com"}),
                6_000_000,
            ),
            "advisory",
            "vllm-project/vllm",
        ),
        "first_epss": SourceDefinition(
            Endpoint(
                "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                frozenset({"epss.empiricalsecurity.com"}),
                64_000_000,
            ),
            "epss",
        ),
        "cisa_kev": SourceDefinition(
            Endpoint(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                frozenset({"www.cisa.gov"}),
                6_000_000,
            ),
            "kev",
        ),
        "nist_aml_2025": SourceDefinition(
            Endpoint(
                "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf",
                frozenset({"nvlpubs.nist.gov"}),
                6_000_000,
            ),
            "standard_pdf",
        ),
        "cac_genai_2023": SourceDefinition(
            Endpoint(
                CAC_GENAI_URL,
                frozenset({"www.cac.gov.cn"}),
                3_000_000,
            ),
            "cac_policy",
        ),
        # CVE identity主线: original publisher evidence (CVE Program). Bootstrap is
        # bounded because one year is ~75k files and each blob read costs a git
        # subprocess; the cycle receipt also caps record references at 500.
        "cve_project": SourceDefinition(
            Endpoint(
                "https://github.com/CVEProject/cvelistV5.git",
                frozenset({"github.com"}),
            ),
            "cve_git",
            repository="https://github.com/CVEProject/cvelistV5.git",
        ),
    }
)
