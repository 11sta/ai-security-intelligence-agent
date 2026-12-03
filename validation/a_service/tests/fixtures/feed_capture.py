"""Explicit synthetic RSS2 examples; not upstream snapshots or human labels.

Structure follows RSS2 and Discourse's list RSS template. Public publisher URLs
exercise registered identity checks only; no network calls or true topic claims.
"""

from html import escape


def rss(source_id: str, *, version: int = 1, empty: bool = False) -> bytes:
    community = source_id in {"hf_community", "langchain_forum"}
    host = "discuss.huggingface.co" if community else "huggingface.co"
    if source_id == "langchain_forum":
        host = "forum.langchain.com"
    endpoint = f"https://{host}/latest.rss" if community else f"https://{host}/blog/feed.xml"
    channel = f"https://{host}/latest" if community else f"https://{host}/blog"
    link = (
        f"https://{host}/t/synthetic-topic/12345" if community else f"https://{host}/blog/synthetic"
    )
    if source_id == "checkpoint_ai_research":
        host = "research.checkpoint.com"
        endpoint = f"https://{host}/category/ai-research/feed/"
        channel = f"https://{host}/category/ai-research/"
        link = f"https://{host}/2026/synthetic-ai-research/"
    body = escape(
        f"<p>Synthetic {source_id} v{version}, mentions CVE-2026-12345.</p>"
        "<pre>    synthetic_code()</pre><script>synthetic_unsafe()</script>"
    )
    item = (
        ""
        if empty
        else f"""
    <item><guid isPermaLink="false">{host}-synthetic-12345</guid>
      <title>Synthetic publisher item</title><link>{link}</link>
      <description>{body}</description><dc:creator>Synthetic Author</dc:creator>
      <pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate>
    </item>"""
    )
    return f"""<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"
      xmlns:dc="http://purl.org/dc/elements/1.1/">
      <channel><title>Synthetic publisher feed</title><link>{channel}</link>
      <description>Synthetic fixture only</description>
      <atom:link rel="self" href="{endpoint}" type="application/rss+xml"/>
      {item}</channel></rss>""".encode()
