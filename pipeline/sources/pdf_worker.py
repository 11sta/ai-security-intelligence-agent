"""Network-free, bounded PDF text extraction subprocess (no pipeline imports)."""

from __future__ import annotations

import io
import json
import logging
import sys
import warnings

import pypdf


def main() -> int:
    logging.disable(logging.CRITICAL)
    warnings.filterwarnings("ignore")
    if sys.platform != "win32":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    if pypdf.__version__ != "6.21.1":
        raise ValueError("PDF extraction dependency differs from parser version")
    content = sys.stdin.buffer.read(6_000_001)
    if not content.startswith(b"%PDF-") or len(content) > 6_000_000:
        raise ValueError("invalid PDF input budget")
    reader = pypdf.PdfReader(io.BytesIO(content), strict=True)
    if reader.is_encrypted or not 1 <= len(reader.pages) <= 200:
        raise ValueError("encrypted PDF or page budget exceeded")
    pages = []
    total = 0
    for page in reader.pages:
        stream = page.get_contents()
        if stream is not None and len(stream.get_data()) > 2_000_000:
            raise ValueError("PDF page content stream budget exceeded")
        body = page.extract_text() or ""
        total += len(body)
        if len(body) > 100_000 or total > 1_000_000:
            raise ValueError("PDF text budget exceeded")
        pages.append(body)
    metadata = reader.metadata
    title = metadata.title if metadata is not None else None
    if not isinstance(title, str) or not title.strip() or len(title) > 800:
        title = "NIST.AI.100-2e2025"
    sys.stdout.buffer.write(json.dumps({"title": title, "pages": pages}, ensure_ascii=False).encode("utf-8"))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # Arbitrary parser exceptions can contain paths or PDF content.
        sys.stderr.write("PDF_TEXT_EXTRACTION_FAILED:" + type(exc).__name__ + "\n")
        raise SystemExit(2) from None
