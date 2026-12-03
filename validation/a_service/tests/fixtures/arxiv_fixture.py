"""Explicitly synthetic Atom evidence for isolated databases only."""

from html import escape


def atom_feed(
    *,
    abstract="Indirect prompt injection against large language models.",
    title="Indirect Prompt Injection",
    modified="2026-10-01T00:00:00Z",
    article_version=1,
    total=1,
    start=0,
) -> bytes:
    entry = f"""<entry><id>http://arxiv.org/abs/2601.12345v{article_version}</id>
    <title>{escape(title)}</title><summary>{escape(abstract)}</summary>
    <published>2026-01-01T00:00:00Z</published><updated>{modified}</updated>
    <author><name>Fixture Author</name></author><category term="cs.CR"/></entry>"""
    return f"""<feed xmlns="http://www.w3.org/2005/Atom"
    xmlns:o="http://a9.com/-/spec/opensearch/1.1/">
    <o:totalResults>{total}</o:totalResults><o:startIndex>{start}</o:startIndex>
    {entry if total else ""}</feed>""".encode()
